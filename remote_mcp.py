"""
Zero-dependency remote Streamable HTTP MCP endpoint for File Studio / file-lock.

Mounted at `/mcp` on the existing Render Singapore Starlette app.
Strictly authenticated per-user via `Authorization: Bearer lfc_mcp_<token>`.
Intentionally excludes password lock/unlock tools and permanent deletion tools.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import io
import ipaddress
import json
import math
import mimetypes
import re
import secrets
import socket
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

from starlette.concurrency import run_in_threadpool
from starlette.responses import JSONResponse, Response

from auth_service import AuthError
from file_lock import FileLockError, is_pdf_encrypted, safe_rename_preserving_ext, sanitize_filename
from vault_service import VaultError

try:
    import segno
except Exception:
    segno = None  # type: ignore[assignment]

SUPPORTED_PROTOCOL_VERSIONS = (
    "2025-11-25",
    "2025-06-18",
    "2025-03-26",
    "2024-11-05",
)
DEFAULT_PROTOCOL_VERSION = "2025-06-18"
DIGILOCKER_MAX_BYTES = 10 * 1024 * 1024
DIGILOCKER_ALLOWED_EXTS = {".pdf", ".jpg", ".jpeg", ".png"}
MAX_TEXT_CREATE_BYTES = 5 * 1024 * 1024
MAX_MCP_BASE64_BYTES = 10 * 1024 * 1024
MAX_MCP_URL_FETCH_BYTES = 15 * 1024 * 1024
MAX_MCP_UPLOAD_TICKET_BYTES = 25 * 1024 * 1024
MAX_MCP_EXPORT_BYTES = 25 * 1024 * 1024
MAX_MCP_EXPORT_TOTAL_BYTES = 150 * 1024 * 1024
MAX_MCP_EXPORT_TTL_SECONDS = 24 * 3600
DEFAULT_MCP_EXPORT_TTL_SECONDS = 3600
MAX_MCP_REQUEST_BODY_BYTES = 16 * 1024 * 1024
_EXPORT_ID_RE = re.compile(r"^[A-Za-z0-9_-]{12,32}$")
_EXPORT_META: dict[str, tuple[float, int, str]] = {}
_EXPORT_LOCK = threading.Lock()
_USED_UPLOAD_JTIS: dict[str, float] = {}
_USED_UPLOAD_LOCK = threading.Lock()
SIZE_RE = re.compile(r"^\s*(\d+(?:\.\d+)?)\s*([kKmMgGbB]{0,2})\s*$")

MCP_CORS_HEADERS = {
    "Access-Control-Allow-Origin": "*",
    "Access-Control-Allow-Methods": "GET, POST, DELETE, OPTIONS",
    "Access-Control-Allow-Headers": "Authorization, Content-Type, Accept, MCP-Protocol-Version, Mcp-Session-Id",
    "Access-Control-Expose-Headers": "MCP-Protocol-Version, Mcp-Session-Id",
    "Access-Control-Max-Age": "600",
    "Cache-Control": "no-store, no-cache, must-revalidate, max-age=0",
    "Pragma": "no-cache",
    "X-Content-Type-Options": "nosniff",
}

SERVER_INFO = {
    "name": "filelock-cloud",
    "title": "file-lock Cloud Vault",
    "version": "1.0.0",
}

SERVER_INSTRUCTIONS = (
    "Remote password-free MCP connector for File Studio / file-lock. Default workflow for attached or "
    "external files is stateless **input -> process -> export output**: call `process_vault_file` "
    "(passing the attached ChatGPT `file` object via `openai/fileParams`, `content_base64`, or HTTPS "
    "`source_url`) to rename, convert, compress, expand, convert to Markdown, and/or generate a QR code "
    "WITHOUT saving to the user's Vault. Use `rename_file` for standalone file renaming, `scan_to_pdf` "
    "for cleaned scanned PDFs, and `export_vault_zip` to bundle Vault files as a downloadable ZIP. "
    "Always give the user the returned `download_url` as a clickable Markdown download link so they can "
    "download the output directly in ChatGPT. Only set `save_to_vault=true` (or use Vault management tools) "
    "when the user explicitly asks to store or organize files in their file-lock Vault. Password lock/unlock, "
    "permanent deletion, and local PC hardware scanning are intentionally excluded."
)

TOOL_DEFINITIONS: list[dict[str, Any]] = [
    {
        "name": "list_vault_folders",
        "description": "List all folders in the user's Vault.",
        "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
    },
    {
        "name": "list_vault_files",
        "description": "List file metadata in the user's Vault (never returns raw bytes).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "folder_id": {"type": "string", "description": "Optional folder ID filter."},
                "search": {"type": "string", "description": "Optional case-insensitive substring search across name, summary, and tags."},
                "starred_only": {"type": "boolean", "default": False},
                "include_trashed": {"type": "boolean", "default": False},
            },
            "additionalProperties": False,
        },
    },
    {
        "name": "list_recent_history",
        "description": "List the user's 7-day tool task history and currently downloadable retained files.",
        "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
    },
    {
        "name": "digilocker_check_vault",
        "description": "Check Vault files against DigiLocker Drive rules (PDF/JPG/PNG <= 10 MB, no .locked or .zip).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "folder_id": {"type": "string"},
                "file_ids": {"type": "array", "items": {"type": "string"}},
            },
            "additionalProperties": False,
        },
    },
    {
        "name": "rename_vault_file",
        "description": "Rename a Vault file while preserving its real extension (including compound .ext.locked).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "file_id": {"type": "string"},
                "new_name": {"type": "string"},
            },
            "required": ["file_id", "new_name"],
            "additionalProperties": False,
        },
    },
    {
        "name": "move_vault_file",
        "description": "Move a Vault file to an existing folder ID (or null/empty to unfile) or create a new folder.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "file_id": {"type": "string"},
                "folder_id": {"type": ["string", "null"]},
                "new_folder_name": {"type": "string"},
            },
            "required": ["file_id"],
            "additionalProperties": False,
        },
    },
    {
        "name": "resort_vault_file",
        "description": "Auto-sort a Vault file into the best matching topic folder.",
        "inputSchema": {
            "type": "object",
            "properties": {"file_id": {"type": "string"}},
            "required": ["file_id"],
            "additionalProperties": False,
        },
    },
    {
        "name": "summarize_vault_file",
        "description": "Generate and store a summary, key points, and tags for a Vault file.",
        "inputSchema": {
            "type": "object",
            "properties": {"file_id": {"type": "string"}},
            "required": ["file_id"],
            "additionalProperties": False,
        },
    },
    {
        "name": "convert_vault_file",
        "description": "Convert a Vault JPG/PNG/PDF/DOC/DOCX file to another format and save the result to the Vault.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "file_id": {"type": "string"},
                "to": {"type": "string", "enum": ["pdf", "jpg", "png", "doc", "docx"]},
                "name": {"type": "string", "description": "Optional output filename/stem."},
                "dpi": {"type": "integer", "minimum": 72, "maximum": 400, "default": 200},
                "page_size": {"type": "string", "enum": ["fit", "a4", "letter"], "default": "fit"},
                "quality": {"type": "integer", "minimum": 30, "maximum": 100, "default": 92},
            },
            "required": ["file_id", "to"],
            "additionalProperties": False,
        },
    },
    {
        "name": "compress_vault_file",
        "description": "Compress a Vault PDF/DOCX/JPG/PNG file by preset or target size (e.g. '9MB', '250KB') and save to the Vault.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "file_id": {"type": "string"},
                "preset": {"type": "string", "enum": ["light", "balanced", "maximum", "custom"], "default": "balanced"},
                "target": {"type": "string", "description": "Target max size like '9MB' or '250KB'."},
                "quality": {"type": "integer", "minimum": 10, "maximum": 95},
                "max_dim": {"type": "integer", "minimum": 128, "maximum": 8000},
                "allow_rasterize": {"type": "boolean", "default": False, "description": "If false (default), preserves crisp selectable PDF text/fonts instead of rasterizing pages."},
                "name": {"type": "string"},
            },
            "required": ["file_id"],
            "additionalProperties": False,
        },
    },
    {
        "name": "expand_vault_file",
        "description": "Expand/upscale a Vault file or match a target size (e.g. '500KB', '2MB') and save to the Vault.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "file_id": {"type": "string"},
                "preset": {"type": "string", "enum": ["moderate", "high", "maximum", "custom"], "default": "high"},
                "target": {"type": "string"},
                "match": {"type": "string", "enum": ["exact", "at_least"], "default": "exact"},
                "name": {"type": "string"},
            },
            "required": ["file_id"],
            "additionalProperties": False,
        },
    },
    {
        "name": "merge_vault_files",
        "description": "Merge 2 or more Vault files into a single output file and save to the Vault.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "file_ids": {"type": "array", "items": {"type": "string"}, "minItems": 2},
                "to": {"type": "string", "enum": ["pdf", "jpg", "png", "doc", "docx"], "default": "pdf"},
                "layout": {"type": "string", "enum": ["vertical", "horizontal", "grid"], "default": "vertical"},
                "match_scale": {"type": "string", "enum": ["original", "fit_width"], "default": "original"},
                "gap": {"type": "integer", "minimum": 0, "maximum": 100, "default": 0},
                "page_size": {"type": "string", "enum": ["fit", "a4", "letter"], "default": "fit"},
                "page_break": {"type": "boolean", "default": True},
                "name": {"type": "string"},
                "save_to_vault": {"type": "boolean", "default": True, "description": "If false, exports a temporary download_url + resource_link without saving to Vault."},
                "ttl_hours": {"type": "integer", "minimum": 1, "maximum": 24, "default": 1},
            },
            "required": ["file_ids"],
            "additionalProperties": False,
        },
    },
    {
        "name": "vault_file_to_markdown",
        "description": "Convert a Vault PDF/DOC/DOCX to clean Markdown, returning text + token metrics (and optionally saving .md to Vault).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "file_id": {"type": "string"},
                "preset": {"type": "string", "enum": ["clean", "compact", "raw"], "default": "clean"},
                "tokenizer": {"type": "string", "default": "o200k_base"},
                "save_to_vault": {"type": "boolean", "default": True},
                "name": {"type": "string"},
            },
            "required": ["file_id"],
            "additionalProperties": False,
        },
    },
    {
        "name": "create_vault_share_link",
        "description": "Create a temporary expiring download URL for a Vault file (1 to 168 hours).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "file_id": {"type": "string"},
                "ttl_hours": {"type": "integer", "minimum": 1, "maximum": 168, "default": 24},
            },
            "required": ["file_id"],
            "additionalProperties": False,
        },
    },
    {
        "name": "create_vault_file_from_text",
        "description": "Save a new Markdown or text file directly into the user's Vault.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "name": {"type": "string", "description": "File name (e.g. 'notes.md' or 'summary.txt')."},
                "content": {"type": "string", "description": "UTF-8 text content."},
                "folder_id": {"type": "string"},
                "new_folder_name": {"type": "string"},
            },
            "required": ["name", "content"],
            "additionalProperties": False,
        },
    },
    {
        "name": "upload_vault_file",
        "title": "Upload file to Vault",
        "description": (
            "Upload any binary file (PDF, DOC, DOCX, JPG, PNG, etc.) into the user's encrypted Vault. "
            "Use this whenever the user attaches a file in chat before calling convert/compress/share/QR tools. "
            "Pass exactly one of: `file` (ChatGPT attached/generated file object via openai/fileParams), "
            "`content_base64` (up to 10 MB decoded), or a public HTTPS `source_url` (up to 15 MB)."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "file": {
                    "type": "object",
                    "description": "File attached or generated in ChatGPT (auto-populated via openai/fileParams with download_url and file_id).",
                    "properties": {
                        "download_url": {"type": "string"},
                        "file_id": {"type": "string"},
                        "mime_type": {"type": "string"},
                        "file_name": {"type": "string"},
                        "name": {"type": "string"},
                    },
                    "required": ["download_url", "file_id"],
                },
                "name": {"type": "string", "description": "Optional target filename including extension (e.g. 'syllabus.pdf'). Inferred if omitted."},
                "content_base64": {"type": "string", "description": "Base64-encoded file bytes (or data URI)."},
                "source_url": {"type": "string", "description": "Public HTTPS URL to download the file from."},
                "mime_type": {"type": "string"},
                "folder_id": {"type": "string"},
                "new_folder_name": {"type": "string"},
                "auto_sort": {"type": "boolean", "default": False},
            },
            "additionalProperties": False,
        },
        "annotations": {
            "readOnlyHint": False,
            "destructiveHint": False,
        },
        "_meta": {
            "openai/fileParams": ["file"],
        },
    },
    {
        "name": "create_vault_upload_url",
        "description": (
            "Create a temporary single-use HTTPS upload URL (valid 15 min, up to 25 MB) that accepts "
            "raw binary PUT or multipart POST `file` upload into the user's Vault — ideal for larger files."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "name": {"type": "string", "description": "Target filename including extension (e.g. 'syllabus.pdf')."},
                "folder_id": {"type": "string"},
                "new_folder_name": {"type": "string"},
                "ttl_minutes": {"type": "integer", "minimum": 1, "maximum": 60, "default": 15},
            },
            "required": ["name"],
            "additionalProperties": False,
        },
    },
    {
        "name": "generate_vault_qr_code",
        "description": (
            "Generate a scannable Share Link QR code PNG for a Vault file. Creates an expiring download link "
            "(1-168 hours) and returns the PNG inline as an image block. Set `save_to_vault=true` only if the user "
            "explicitly wants the QR PNG saved in Vault (defaults to false for speed)."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "file_id": {"type": "string"},
                "ttl_hours": {"type": "integer", "minimum": 1, "maximum": 168, "default": 24},
                "scale": {"type": "integer", "minimum": 4, "maximum": 14, "default": 8},
                "save_to_vault": {"type": "boolean", "default": False},
            },
            "required": ["file_id"],
            "additionalProperties": False,
        },
    },
    {
        "name": "process_vault_file",
        "title": "Process file and export download link",
        "description": (
            "Primary stateless input -> process -> export tool. Accepts an attached ChatGPT `file` "
            "(via openai/fileParams), `content_base64`, HTTPS `source_url`, OR an existing Vault `file_id`, "
            "optionally renames, converts, compresses, expands, and/or converts to Markdown in a single pass, "
            "and exports a direct temporary HTTPS `download_url` + MCP `resource_link` (and optional inline QR PNG) "
            "ready to download in ChatGPT. Does NOT save to the user's Vault unless `save_to_vault=true`."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "file_id": {"type": "string", "description": "Existing Vault file ID (mutually exclusive with file/content_base64/source_url)."},
                "file": {
                    "type": "object",
                    "description": "File attached or generated in ChatGPT (auto-populated via openai/fileParams with download_url and file_id).",
                    "properties": {
                        "download_url": {"type": "string"},
                        "file_id": {"type": "string"},
                        "mime_type": {"type": "string"},
                        "file_name": {"type": "string"},
                        "name": {"type": "string"},
                    },
                    "required": ["download_url", "file_id"],
                },
                "content_base64": {"type": "string", "description": "Base64-encoded file bytes (or data URI, up to 10 MB decoded)."},
                "source_url": {"type": "string", "description": "Public HTTPS URL to download the file from (up to 15 MB)."},
                "name": {"type": "string", "description": "Optional output filename/stem (real extension is preserved)."},
                "mime_type": {"type": "string"},
                "convert_to": {"type": "string", "enum": ["pdf", "jpg", "png", "doc", "docx"]},
                "dpi": {"type": "integer", "minimum": 72, "maximum": 400, "default": 200},
                "page_size": {"type": "string", "enum": ["fit", "a4", "letter"], "default": "fit"},
                "quality": {"type": "integer", "minimum": 10, "maximum": 100, "default": 92},
                "compress_preset": {"type": "string", "enum": ["light", "balanced", "maximum", "custom"]},
                "compress_target": {"type": "string", "description": "Target max size like '9MB' or '250KB'."},
                "max_dim": {"type": "integer", "minimum": 128, "maximum": 8000},
                "allow_rasterize": {"type": "boolean", "default": False, "description": "If false (default), preserves crisp selectable PDF text/fonts instead of rasterizing pages."},
                "expand_preset": {"type": "string", "enum": ["moderate", "high", "maximum", "custom"]},
                "expand_target": {"type": "string", "description": "Target expanded size like '500KB' or '2MB'."},
                "expand_match": {"type": "string", "enum": ["exact", "at_least"], "default": "exact"},
                "pdf_raster_dpi": {"type": "integer", "minimum": 0, "maximum": 400, "default": 0},
                "to_markdown": {"type": "boolean", "default": False},
                "markdown_preset": {"type": "string", "enum": ["clean", "compact", "raw"], "default": "clean"},
                "tokenizer": {"type": "string", "default": "o200k_base"},
                "order": {"type": "string", "enum": ["convert_first", "compress_first", "expand_first"], "default": "convert_first"},
                "save_to_vault": {"type": "boolean", "default": False, "description": "Defaults to false (temporary download only). Set true only if the user asks to save in their Vault."},
                "save_source": {"type": "boolean", "default": False, "description": "If true (and save_to_vault=true), also save the unmodified input file in Vault."},
                "create_share_link": {"type": "boolean", "default": False},
                "generate_qr": {"type": "boolean", "default": False, "description": "Returns a scannable QR PNG inline pointing at the exported download_url."},
                "save_qr_to_vault": {"type": "boolean", "default": False},
                "ttl_hours": {"type": "integer", "minimum": 1, "maximum": 24, "default": 1},
                "scale": {"type": "integer", "minimum": 4, "maximum": 14, "default": 8},
                "folder_id": {"type": "string"},
                "new_folder_name": {"type": "string"},
            },
            "additionalProperties": False,
        },
        "annotations": {
            "readOnlyHint": False,
            "destructiveHint": False,
        },
        "_meta": {
            "openai/fileParams": ["file"],
        },
    },
    {
        "name": "rename_file",
        "title": "Rename file (extension-preserving)",
        "description": (
            "Rename any attached file (`file` via openai/fileParams, `content_base64`, or HTTPS `source_url`) "
            "or existing Vault `file_id` while preserving its real file extension (including compound `.ext.locked`). "
            "Defaults to stateless export returning a downloadable `download_url` + `resource_link`; set "
            "`save_to_vault=true` with `file_id` to rename in place inside the Vault."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "new_name": {"type": "string", "description": "Desired new filename or stem (extension is preserved automatically)."},
                "file_id": {"type": "string"},
                "file": {
                    "type": "object",
                    "description": "File attached or generated in ChatGPT (auto-populated via openai/fileParams).",
                    "properties": {
                        "download_url": {"type": "string"},
                        "file_id": {"type": "string"},
                        "mime_type": {"type": "string"},
                        "file_name": {"type": "string"},
                        "name": {"type": "string"},
                    },
                    "required": ["download_url", "file_id"],
                },
                "content_base64": {"type": "string"},
                "source_url": {"type": "string"},
                "save_to_vault": {"type": "boolean", "default": False},
                "ttl_hours": {"type": "integer", "minimum": 1, "maximum": 24, "default": 1},
            },
            "required": ["new_name"],
            "additionalProperties": False,
        },
        "annotations": {"readOnlyHint": False, "destructiveHint": False},
        "_meta": {"openai/fileParams": ["file"]},
    },
    {
        "name": "scan_to_pdf",
        "title": "Scan images/PDF to cleaned PDF",
        "description": (
            "Clean, enhance, rotate, and compile image or PDF pages into a scanned PDF. Accepts an attached "
            "`file` (via openai/fileParams), `content_base64`, HTTPS `source_url`, OR Vault `file_ids`. "
            "Defaults to stateless export returning `download_url` + `resource_link` (optional inline QR PNG)."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "file": {
                    "type": "object",
                    "properties": {
                        "download_url": {"type": "string"},
                        "file_id": {"type": "string"},
                        "mime_type": {"type": "string"},
                        "file_name": {"type": "string"},
                        "name": {"type": "string"},
                    },
                    "required": ["download_url", "file_id"],
                },
                "content_base64": {"type": "string"},
                "source_url": {"type": "string"},
                "file_ids": {"type": "array", "items": {"type": "string"}, "minItems": 1},
                "page_size": {"type": "string", "enum": ["fit", "a4", "letter"], "default": "a4"},
                "filter_mode": {"type": "string", "enum": ["original", "enhanced", "grayscale", "bw"], "default": "enhanced"},
                "quality": {"type": "integer", "minimum": 55, "maximum": 95, "default": 86},
                "rotations": {"type": "array", "items": {"type": "integer"}},
                "name": {"type": "string"},
                "location_label": {"type": "string"},
                "source_label": {"type": "string"},
                "save_to_vault": {"type": "boolean", "default": False},
                "folder_id": {"type": "string"},
                "new_folder_name": {"type": "string"},
                "generate_qr": {"type": "boolean", "default": False},
                "ttl_hours": {"type": "integer", "minimum": 1, "maximum": 24, "default": 1},
                "scale": {"type": "integer", "minimum": 4, "maximum": 14, "default": 8},
            },
            "additionalProperties": False,
        },
        "annotations": {"readOnlyHint": False, "destructiveHint": False},
        "_meta": {"openai/fileParams": ["file"]},
    },
    {
        "name": "export_vault_zip",
        "title": "Export Vault files as ZIP download",
        "description": "Bundle selected Vault `file_ids` (or a `folder_id`, or all non-trashed files) into a downloadable ZIP link.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "file_ids": {"type": "array", "items": {"type": "string"}},
                "folder_id": {"type": "string"},
                "zip_name": {"type": "string", "default": "vault_files"},
                "ttl_hours": {"type": "integer", "minimum": 1, "maximum": 24, "default": 1},
                "generate_qr": {"type": "boolean", "default": False},
                "scale": {"type": "integer", "minimum": 4, "maximum": 14, "default": 8},
            },
            "additionalProperties": False,
        },
        "annotations": {"readOnlyHint": True, "destructiveHint": False},
    },
    {
        "name": "manage_vault_folder",
        "description": "Create, update (rename/description/color), or remove a Vault folder (`remove_folder` keeps all files intact as Unfiled).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "action": {"type": "string", "enum": ["create", "update", "remove_folder"]},
                "folder_id": {"type": "string"},
                "name": {"type": "string"},
                "description": {"type": "string"},
                "color": {"type": "string"},
            },
            "required": ["action"],
            "additionalProperties": False,
        },
    },
    {
        "name": "update_vault_file_flags",
        "description": "Star/unstar, move to Trash or restore from Trash (soft, reversible), or restore a duplicate Vault file.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "file_id": {"type": "string"},
                "starred": {"type": "boolean"},
                "trashed": {"type": "boolean"},
                "restore_duplicate": {"type": "boolean"},
            },
            "required": ["file_id"],
            "additionalProperties": False,
        },
    },
    {
        "name": "undo_vault_sort",
        "description": "Undo a previous AI/auto-sort move by `event_id`.",
        "inputSchema": {
            "type": "object",
            "properties": {"event_id": {"type": "string"}},
            "required": ["event_id"],
            "additionalProperties": False,
        },
    },
    {
        "name": "scan_vault_duplicates",
        "description": "Scan non-trashed Vault files by SHA-256 hash and move exact duplicates into the Duplicates folder.",
        "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
    },
    {
        "name": "email_vault_share_link",
        "description": "Send a temporary expiring download link for a Vault or retained history file to a recipient email address.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "file_id": {"type": "string"},
                "recipient": {"type": "string"},
                "is_vault_file": {"type": "boolean", "default": True},
                "note": {"type": "string"},
                "ttl_hours": {"type": "integer", "minimum": 1, "maximum": 168, "default": 24},
            },
            "required": ["file_id", "recipient"],
            "additionalProperties": False,
        },
    },
    {
        "name": "revoke_vault_share_link",
        "description": "Immediately revoke an existing Vault share link by `share_id`.",
        "inputSchema": {
            "type": "object",
            "properties": {"share_id": {"type": "string"}},
            "required": ["share_id"],
            "additionalProperties": False,
        },
    },
    {
        "name": "save_history_to_vault",
        "description": "Copy a currently retained 7-day history file into the user's encrypted Vault.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "retained_file_id": {"type": "string"},
                "folder_id": {"type": "string"},
                "new_folder_name": {"type": "string"},
                "auto_sort": {"type": "boolean"},
            },
            "required": ["retained_file_id"],
            "additionalProperties": False,
        },
    },
]

_READ_ONLY_TOOLS = {
    "list_vault_folders",
    "list_vault_files",
    "list_recent_history",
    "digilocker_check_vault",
    "export_vault_zip",
}
_DESTRUCTIVE_TOOLS = {
    "revoke_vault_share_link",
}
_OPEN_WORLD_TOOLS = {
    "email_vault_share_link",
}

# Ensure every advertised tool explicitly declares all three OpenAI/MCP safety hint booleans.
for _tool in TOOL_DEFINITIONS:
    _tname = _tool["name"]
    _tool["annotations"] = {
        "readOnlyHint": _tname in _READ_ONLY_TOOLS,
        "destructiveHint": _tname in _DESTRUCTIVE_TOOLS,
        "openWorldHint": _tname in _OPEN_WORLD_TOOLS,
    }


def _parse_size_bytes(raw: str) -> int:
    m = SIZE_RE.match(str(raw or ""))
    if not m:
        raise ValueError(f"Invalid size '{raw}'. Examples: '250KB', '9MB'.")
    num = float(m.group(1))
    unit = m.group(2).upper()
    if not math.isfinite(num) or num <= 0:
        raise ValueError("Target size must be greater than 0.")
    mult_map = {"": 1024, "B": 1, "K": 1024, "KB": 1024, "M": 1024 * 1024, "MB": 1024 * 1024}
    if unit not in mult_map:
        raise ValueError("Use B, KB, or MB units.")
    return max(1024, int(round(num * mult_map[unit])))


def _fmt_bytes(n: int) -> str:
    val = float(max(0, int(n)))
    for unit in ("B", "KB", "MB", "GB"):
        if val < 1024.0 or unit == "GB":
            return f"{int(val)} B" if unit == "B" else f"{val:.2f} {unit}"
        val /= 1024.0
    return f"{int(n)} B"


def _save_job_output_to_vault(
    app_mod: Any,
    user_id: str,
    out_dir: Path,
    item: dict[str, Any],
    *,
    requested_name: str | None,
    folder_id: str | None,
    source: str,
) -> dict[str, Any]:
    raw_name = str(item.get("output_name") or Path(str(item.get("download_url", ""))).name)
    fpath = out_dir / raw_name
    if not fpath.is_file():
        fpath = out_dir / Path(str(item.get("download_url", ""))).name
    if not fpath.is_file():
        raise ValueError("Processing did not produce an output file.")
    data = fpath.read_bytes()
    final_name = safe_rename_preserving_ext(raw_name, requested_name) if requested_name else sanitize_filename(raw_name)
    mime = mimetypes.guess_type(final_name)[0] or "application/octet-stream"
    ingested = app_mod.VAULT_SERVICE.ingest_file(
        user_id,
        final_name,
        data,
        mime_type=mime,
        source=source,
        target_folder_id=folder_id,
        auto_sort=False,
        check_duplicates=False,
        skip_extract=True,
    )
    return {
        "file": ingested["file"],
        "original_bytes": int(item.get("original_bytes", 0) or 0),
        "output_bytes": len(data),
        "note": item.get("note", ""),
    }


def _export_secret(app_mod: Any) -> bytes:
    return hashlib.sha256(app_mod.AUTH_SERVICE._master_secret_bytes + b":mcp_download_export").digest()


def _export_dir(app_mod: Any) -> Path:
    d = Path(app_mod.JOBS_DIR) / "_mcp_exports"
    d.mkdir(parents=True, exist_ok=True)
    return d


def _sign_export_token(app_mod: Any, payload: dict[str, Any]) -> str:
    raw = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
    p_b64 = base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")
    sig = hmac.new(_export_secret(app_mod), p_b64.encode("ascii"), hashlib.sha256).digest()
    s_b64 = base64.urlsafe_b64encode(sig).decode("ascii").rstrip("=")
    return f"{p_b64}.{s_b64}"


def _verify_export_token(app_mod: Any, token: str) -> dict[str, Any] | None:
    try:
        p_b64, s_b64 = str(token or "").strip().split(".", 1)
        expected = hmac.new(_export_secret(app_mod), p_b64.encode("ascii"), hashlib.sha256).digest()
        expected_b64 = base64.urlsafe_b64encode(expected).decode("ascii").rstrip("=")
        if not hmac.compare_digest(s_b64, expected_b64):
            return None
        padded = p_b64 + "=" * (-len(p_b64) % 4)
        data = json.loads(base64.urlsafe_b64decode(padded).decode("utf-8"))
        if not isinstance(data, dict) or time.time() >= float(data.get("exp", 0)):
            return None
        eid = str(data.get("id") or "")
        if not _EXPORT_ID_RE.match(eid):
            return None
        return data
    except Exception:
        return None


def _prune_exports_locked(now: float) -> None:
    expired = [k for k, (exp, _sz, _p) in _EXPORT_META.items() if exp <= now]
    for k in expired:
        _, _, path_str = _EXPORT_META.pop(k)
        try:
            Path(path_str).unlink(missing_ok=True)
        except OSError:
            pass
    total_sz = sum(sz for _exp, sz, _p in _EXPORT_META.values())
    if total_sz > MAX_MCP_EXPORT_TOTAL_BYTES:
        for k, (_exp, sz, path_str) in sorted(_EXPORT_META.items(), key=lambda kv: kv[1][0]):
            _EXPORT_META.pop(k, None)
            total_sz -= sz
            try:
                Path(path_str).unlink(missing_ok=True)
            except OSError:
                pass
            if total_sz <= MAX_MCP_EXPORT_TOTAL_BYTES:
                break


def _store_ephemeral_export(
    app_mod: Any,
    mcp_base_url: str,
    file_name: str,
    mime_type: str,
    data: bytes,
    *,
    ttl_seconds: int = DEFAULT_MCP_EXPORT_TTL_SECONDS,
) -> dict[str, Any]:
    if len(data) > MAX_MCP_EXPORT_BYTES:
        raise ValueError(f"Processed output exceeds {MAX_MCP_EXPORT_BYTES // (1024 * 1024)} MB export limit.")
    safe_name = sanitize_filename(file_name)
    mime = str(mime_type or mimetypes.guess_type(safe_name)[0] or "application/octet-stream")
    eid = secrets.token_urlsafe(12)
    exp_dir = _export_dir(app_mod)
    out_path = exp_dir / f"{eid}.bin"
    ttl_clamped = max(60, min(MAX_MCP_EXPORT_TTL_SECONDS, int(ttl_seconds)))
    exp = time.time() + ttl_clamped
    out_path.write_bytes(data)
    now = time.time()
    with _EXPORT_LOCK:
        _EXPORT_META[eid] = (exp, len(data), str(out_path))
        _prune_exports_locked(now)
    tok = _sign_export_token(app_mod, {"id": eid, "name": safe_name, "mime": mime, "exp": exp})
    url_name = urllib.parse.quote(safe_name, safe="")
    dl_url = f"{mcp_base_url.rstrip('/')}/mcp-download/{tok}/{url_name}"
    return {
        "download_url": dl_url,
        "filename": safe_name,
        "mime_type": mime,
        "size": len(data),
        "expires_at": exp,
    }


def _make_qr_png_bytes(url: str, *, scale: int = 8) -> bytes:
    if segno is None:
        raise ValueError("QR generator (segno) is not installed.")
    qr = segno.make(url, error="m")
    buf = io.BytesIO()
    qr.save(buf, kind="png", scale=scale, border=3)
    return buf.getvalue()


def _upload_ticket_secret(app_mod: Any) -> bytes:
    return hashlib.sha256(app_mod.AUTH_SERVICE._master_secret_bytes + b":mcp_upload_ticket").digest()


def _sign_upload_ticket(app_mod: Any, payload: dict[str, Any]) -> str:
    raw = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
    p_b64 = base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")
    sig = hmac.new(_upload_ticket_secret(app_mod), p_b64.encode("ascii"), hashlib.sha256).digest()
    s_b64 = base64.urlsafe_b64encode(sig).decode("ascii").rstrip("=")
    return f"{p_b64}.{s_b64}"


def _verify_upload_ticket(app_mod: Any, token: str) -> dict[str, Any] | None:
    try:
        p_b64, s_b64 = str(token or "").strip().split(".", 1)
        expected = hmac.new(_upload_ticket_secret(app_mod), p_b64.encode("ascii"), hashlib.sha256).digest()
        expected_b64 = base64.urlsafe_b64encode(expected).decode("ascii").rstrip("=")
        if not hmac.compare_digest(s_b64, expected_b64):
            return None
        padded = p_b64 + "=" * (-len(p_b64) % 4)
        data = json.loads(base64.urlsafe_b64decode(padded).decode("utf-8"))
        if not isinstance(data, dict) or time.time() >= float(data.get("exp", 0)):
            return None
        jti = str(data.get("jti") or "")
        if not jti:
            return None
        return data
    except Exception:
        return None


def _is_public_routable_ip(ip_str: str) -> bool:
    try:
        ip = ipaddress.ip_address(ip_str)
    except ValueError:
        return False
    return bool(ip.is_global and not (ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_reserved or ip.is_unspecified))


_MIME_TO_EXT = {
    "application/pdf": ".pdf",
    "image/jpeg": ".jpg",
    "image/png": ".png",
    "image/webp": ".webp",
    "application/msword": ".doc",
    "application/vnd.openxmlformats-officedocument.wordprocessingml.document": ".docx",
    "text/plain": ".txt",
    "text/markdown": ".md",
}


def _assert_safe_https_url(url: str, *, label: str = "source_url") -> str:
    parsed = urllib.parse.urlparse(str(url or "").strip())
    if parsed.scheme.lower() != "https" or not parsed.hostname:
        raise ValueError(f"{label} must be a public https:// URL.")
    host = parsed.hostname
    if host.lower() in ("localhost", "127.0.0.1", "::1") or host.lower().endswith(".local"):
        raise ValueError(f"{label} host is not allowed.")
    port = parsed.port or 443
    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except OSError as exc:
        raise ValueError(f"Could not resolve {label} host.") from exc
    if not infos:
        raise ValueError(f"Could not resolve {label} host.")
    for info in infos:
        ip_addr = info[4][0]
        if not _is_public_routable_ip(ip_addr):
            raise ValueError(f"{label} resolves to a non-public IP address (blocked).")
    return parsed.geturl()


def _parse_content_disposition_filename(header_val: str | None) -> str:
    raw = str(header_val or "").strip()
    if not raw:
        return ""
    m_star = re.search(r"filename\*\s*=\s*UTF-8''([^;\r\n]+)", raw, flags=re.IGNORECASE)
    if m_star:
        return urllib.parse.unquote(m_star.group(1).strip().strip('"'))
    m_plain = re.search(r'filename\s*=\s*"([^"]+)"', raw, flags=re.IGNORECASE)
    if m_plain:
        return m_plain.group(1).strip()
    m_bare = re.search(r"filename\s*=\s*([^;\r\n]+)", raw, flags=re.IGNORECASE)
    if m_bare:
        return m_bare.group(1).strip().strip('"')
    return ""


def _resolve_upload_filename(
    requested_name: str | None,
    *,
    file_name_hint: str = "",
    cd_filename: str = "",
    url_hint: str = "",
    mime: str = "",
) -> str:
    url_base = ""
    if url_hint:
        try:
            url_base = Path(urllib.parse.unquote(urllib.parse.urlparse(url_hint).path)).name
        except Exception:
            url_base = ""
    candidates = [str(requested_name or "").strip(), str(file_name_hint or "").strip(), str(cd_filename or "").strip(), url_base]
    chosen = next((Path(c.replace("\\", "/")).name for c in candidates if c), "")
    fname = sanitize_filename(chosen or "upload")
    if not Path(fname).suffix:
        ext = ""
        for cand in candidates[1:]:
            sfx = Path(cand.replace("\\", "/")).suffix.lower()
            if sfx and len(sfx) <= 10 and re.match(r"^\.[a-z0-9]+$", sfx):
                ext = sfx
                break
        if not ext and mime and mime != "application/octet-stream":
            ext = _MIME_TO_EXT.get(mime.lower()) or (mimetypes.guess_extension(mime.lower()) or "")
        if ext:
            fname = sanitize_filename(f"{fname}{ext}")
    return fname


class _SafeNoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _fetch_safe_https_bytes(
    source_url: str,
    max_bytes: int = MAX_MCP_URL_FETCH_BYTES,
    *,
    label: str = "source_url",
) -> tuple[bytes, str, str]:
    cur_url = source_url
    opener = urllib.request.build_opener(_SafeNoRedirect)
    for _ in range(5):
        safe_url = _assert_safe_https_url(cur_url, label=label)
        req = urllib.request.Request(safe_url, headers={"User-Agent": "filelock-mcp/1.0"})
        try:
            with opener.open(req, timeout=20) as resp:
                ctype = str(resp.headers.get("Content-Type") or "").split(";", 1)[0].strip()
                cd_name = _parse_content_disposition_filename(resp.headers.get("Content-Disposition"))
                cl_raw = str(resp.headers.get("Content-Length") or "").strip()
                if cl_raw.isdigit() and int(cl_raw) > max_bytes:
                    raise ValueError(f"Remote file exceeds {max_bytes // (1024 * 1024)} MB limit.")
                chunks: list[bytes] = []
                total = 0
                while True:
                    chunk = resp.read(65536)
                    if not chunk:
                        break
                    total += len(chunk)
                    if total > max_bytes:
                        raise ValueError(f"Remote file exceeds {max_bytes // (1024 * 1024)} MB limit.")
                    chunks.append(chunk)
                return b"".join(chunks), ctype, cd_name
        except urllib.error.HTTPError as exc:
            if exc.code in (301, 302, 303, 307, 308):
                loc = exc.headers.get("Location")
                if not loc:
                    raise ValueError(f"Redirect missing Location header while fetching {label}.") from exc
                cur_url = urllib.parse.urljoin(safe_url, loc)
                continue
            raise ValueError(f"Failed to download {label} (HTTP {exc.code}).") from exc
        except urllib.error.URLError as exc:
            raise ValueError(f"Failed to download {label}.") from exc
    raise ValueError(f"Too many redirects while fetching {label}.")


def _decode_base64_payload(raw_b64: str) -> tuple[bytes, str]:
    s = str(raw_b64 or "").strip()
    mime_hint = ""
    if s.startswith("data:") and ";base64," in s[:128]:
        head, s = s.split(";base64,", 1)
        mime_hint = head[5:].split(";", 1)[0].strip()
    s = re.sub(r"\s+", "", s)
    if not s:
        raise ValueError("content_base64 is empty.")
    try:
        data = base64.b64decode(s, validate=True)
    except Exception as exc:
        raise ValueError("content_base64 is not valid base64 data.") from exc
    if len(data) > MAX_MCP_BASE64_BYTES:
        raise ValueError(f"File exceeds {MAX_MCP_BASE64_BYTES // (1024 * 1024)} MB base64 upload limit. Use create_vault_upload_url instead.")
    return data, mime_hint


def _sniff_mime_from_bytes(data: bytes) -> str:
    head = data[:16]
    if head.startswith(b"%PDF-"):
        return "application/pdf"
    if head.startswith(b"\x89PNG\r\n\x1a\n"):
        return "image/png"
    if head.startswith(b"\xff\xd8\xff"):
        return "image/jpeg"
    if head.startswith(b"RIFF") and head[8:12] == b"WEBP":
        return "image/webp"
    if head.startswith(b"\xd0\xcf\x11\xe0"):
        return "application/msword"
    if head.startswith(b"PK\x03\x04"):
        if b"word/" in data[:4096] or b"word/document.xml" in data[:16384]:
            return "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
        return "application/zip"
    return ""


def _resolve_upload_input(args: dict[str, Any]) -> tuple[str, str, bytes]:
    file_arg = args.get("file")
    raw_b64 = args.get("content_base64")
    src_url = args.get("source_url")
    provided = sum(1 for v in (file_arg, raw_b64, src_url) if v not in (None, ""))
    if provided != 1:
        raise ValueError("Provide exactly one of file, content_base64, or source_url.")
    file_name_hint = ""
    file_mime_hint = ""
    cd_filename = ""
    url_hint = ""
    if file_arg not in (None, ""):
        if not isinstance(file_arg, dict) or not str(file_arg.get("download_url") or "").strip():
            raise ValueError("file must be an object containing download_url (and file_id).")
        dl_url = str(file_arg["download_url"]).strip()
        file_name_hint = str(file_arg.get("file_name") or file_arg.get("name") or "").strip()
        file_mime_hint = str(file_arg.get("mime_type") or "").strip()
        data, mime_hint, cd_filename = _fetch_safe_https_bytes(dl_url, label="file.download_url")
        url_hint = dl_url
    elif raw_b64:
        data, mime_hint = _decode_base64_payload(str(raw_b64))
    else:
        src_url_str = str(src_url).strip()
        data, mime_hint, cd_filename = _fetch_safe_https_bytes(src_url_str, label="source_url")
        url_hint = src_url_str
    if not data:
        raise ValueError("Uploaded file is empty.")
    raw_mime = str(args.get("mime_type") or "").strip() or file_mime_hint or mime_hint
    if raw_mime.lower() == "application/octet-stream":
        raw_mime = ""
    if not raw_mime:
        raw_mime = _sniff_mime_from_bytes(data)
    fname = _resolve_upload_filename(
        args.get("name"),
        file_name_hint=file_name_hint,
        cd_filename=cd_filename,
        url_hint=url_hint,
        mime=raw_mime,
    )
    mime = raw_mime or mimetypes.guess_type(fname)[0] or "application/octet-stream"
    return fname, mime, data


def _build_qr_payload(
    app_mod: Any,
    uid: str,
    base_url: str,
    file_meta: dict[str, Any],
    *,
    ttl_hours: int,
    scale: int,
    save_to_vault: bool,
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    if segno is None:
        raise ValueError("QR generator (segno) is not installed.")
    fid = str(file_meta["id"])
    vault = app_mod.VAULT_SERVICE
    info = vault.create_share_link(uid, fid, ttl_hours, verify_file=False)
    share_url = f"{base_url.rstrip('/')}/api/share/v/{urllib.parse.quote(info['token'], safe='')}"
    qr = segno.make(share_url, error="m")
    buf = io.BytesIO()
    qr.save(buf, kind="png", scale=scale, border=3)
    png_bytes = buf.getvalue()
    png_b64 = base64.b64encode(png_bytes).decode("ascii")
    out: dict[str, Any] = {
        "file_id": fid,
        "filename": file_meta["name"],
        "share_url": share_url,
        "share_id": info["share_id"],
        "expires_at": info["expires_at"],
        "qr_bytes": len(png_bytes),
    }
    if save_to_vault:
        stem = Path(sanitize_filename(file_meta["name"])).stem or "file"
        qr_name = f"{stem}_qr.png"
        ing = vault.ingest_file(
            uid,
            qr_name,
            png_bytes,
            mime_type="image/png",
            source="mcp-qr",
            target_folder_id=file_meta.get("folder_id"),
            auto_sort=False,
            check_duplicates=False,
            skip_extract=True,
        )
        qr_share = vault.create_share_link(uid, ing["file"]["id"], ttl_hours, verify_file=False)
        out["qr_file"] = ing["file"]
        out["qr_share_url"] = f"{base_url.rstrip('/')}/api/share/v/{urllib.parse.quote(qr_share['token'], safe='')}"
    return out, [{"type": "image", "data": png_b64, "mimeType": "image/png"}]


def _execute_tool(app_mod: Any, user: dict[str, Any], base_url: str, mcp_base_url: str, name: str, args: dict[str, Any]) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    uid = user["id"]
    vault = app_mod.VAULT_SERVICE
    auth = app_mod.AUTH_SERVICE

    if name == "list_vault_folders":
        overview = vault.get_overview(uid)
        return {"folders": overview["folders"]}

    if name == "list_vault_files":
        overview = vault.get_overview(uid)
        folder_id = args.get("folder_id")
        search = str(args.get("search") or "").strip().lower()
        starred_only = bool(args.get("starred_only", False))
        include_trashed = bool(args.get("include_trashed", False))
        out = []
        for f in overview["files"]:
            if f.get("trashed") and not include_trashed:
                continue
            if starred_only and not f.get("starred"):
                continue
            if folder_id and f.get("folder_id") != folder_id:
                continue
            if search:
                hay = " ".join([
                    str(f.get("name") or ""),
                    str(f.get("summary") or ""),
                    " ".join(f.get("tags") or []),
                ]).lower()
                if search not in hay:
                    continue
            out.append(f)
        return {"count": len(out), "files": out}

    if name == "list_recent_history":
        return {"tasks": auth.list_user_history(uid)}

    if name == "digilocker_check_vault":
        from concurrent.futures import ThreadPoolExecutor

        overview = vault.get_overview(uid)
        folder_id = args.get("folder_id")
        wanted_ids = set(args.get("file_ids") or [])
        report: list[dict[str, Any]] = []
        ready_count = 0
        pdf_probe_indices: list[tuple[int, str]] = []
        for f in overview["files"]:
            if f.get("trashed"):
                continue
            if wanted_ids and f["id"] not in wanted_ids:
                continue
            if folder_id and f.get("folder_id") != folder_id:
                continue
            fname = str(f.get("name") or "")
            ext = Path(fname).suffix.lower()
            sz = int(f.get("size") or 0)
            if ext == ".locked":
                rec = {"id": f["id"], "name": fname, "size": sz, "ready": False, "status": "locked",
                       "reason": "Unlock first — DigiLocker Drive rejects .locked files."}
            elif ext not in DIGILOCKER_ALLOWED_EXTS:
                rec = {"id": f["id"], "name": fname, "size": sz, "ready": False, "status": "unsupported",
                       "reason": "DigiLocker Drive accepts PDF, JPG, or PNG only."}
            elif sz > DIGILOCKER_MAX_BYTES:
                rec = {"id": f["id"], "name": fname, "size": sz, "ready": False, "status": "too_large",
                       "reason": f"Exceeds 10 MB limit ({_fmt_bytes(sz)}). Use compress_vault_file with target='9MB'."}
            else:
                status = "ready"
                reason = "Meets DigiLocker Drive rules (PDF/JPG/PNG <= 10 MB)."
                if ext == ".pdf" and f.get("is_locked"):
                    status = "pdf_locked"
                    reason = "Valid PDF format/size, but password-locked — unlock for DigiLocker preview."
                elif ext == ".pdf":
                    pdf_probe_indices.append((len(report), f["id"]))
                rec = {"id": f["id"], "name": fname, "size": sz, "ready": True, "status": status, "reason": reason}
                ready_count += 1
            report.append(rec)

        deep_check_skipped = False
        if pdf_probe_indices and (len(pdf_probe_indices) <= 3 or (wanted_ids and len(pdf_probe_indices) <= 6)):
            def _probe_enc(fid: str) -> bool:
                try:
                    _, pt = vault.read_file_bytes(uid, fid)
                    return is_pdf_encrypted(pt)
                except Exception:
                    return False

            with ThreadPoolExecutor(max_workers=min(4, len(pdf_probe_indices))) as pool:
                results = list(pool.map(lambda p: _probe_enc(p[1]), pdf_probe_indices))
            for (ridx, _fid), is_enc in zip(pdf_probe_indices, results, strict=True):
                if is_enc:
                    report[ridx]["status"] = "pdf_locked"
                    report[ridx]["reason"] = "Valid PDF format/size, but password-locked — unlock for DigiLocker preview."
        elif pdf_probe_indices:
            deep_check_skipped = True

        summary: dict[str, Any] = {"total": len(report), "ready": ready_count, "needs_prep": len(report) - ready_count}
        if deep_check_skipped:
            summary["note"] = "Skipped deep PDF encryption scans for bulk listing to keep response fast; pass specific file_ids (<= 6) to inspect."
        return {
            "files": report,
            "summary": summary,
        }

    if name == "rename_vault_file":
        updated = vault.update_file(uid, str(args["file_id"]), name=str(args["new_name"]))
        return {"file": updated}

    if name == "move_vault_file":
        kwargs: dict[str, Any] = {}
        if "new_folder_name" in args and str(args.get("new_folder_name") or "").strip():
            kwargs["new_folder_name"] = str(args["new_folder_name"]).strip()
        elif "folder_id" in args:
            kwargs["folder_id"] = args["folder_id"] or None
        updated = vault.update_file(uid, str(args["file_id"]), **kwargs)
        return {"file": updated}

    if name == "resort_vault_file":
        return vault.resort_file(uid, str(args["file_id"]))

    if name == "summarize_vault_file":
        return vault.summarize_vault_file(uid, str(args["file_id"]))

    if name in ("convert_vault_file", "compress_vault_file", "expand_vault_file"):
        meta, pt = vault.read_file_bytes(uid, str(args["file_id"]))
        with tempfile.TemporaryDirectory(prefix="lfc_mcp_") as tmp:
            jdir = Path(tmp)
            in_dir = jdir / "in"
            out_dir = jdir / "out"
            in_dir.mkdir(parents=True, exist_ok=True)
            out_dir.mkdir(parents=True, exist_ok=True)
            src = in_dir / sanitize_filename(meta["name"])
            src.write_bytes(pt)
            if name == "convert_vault_file":
                target_fmt = str(args["to"]).lower()
                if target_fmt not in {"pdf", "jpg", "png", "doc", "docx"}:
                    raise ValueError(f"Unsupported target format '{target_fmt}'.")
                res = app_mod._convert_sync(
                    [src],
                    "mcp",
                    jdir,
                    target_fmt,
                    False,
                    max(72, min(400, int(args.get("dpi", 200)))),
                    str(args.get("page_size", "fit")),
                    max(30, min(100, int(args.get("quality", 92)))),
                )
                src_label = "mcp-convert"
            elif name == "compress_vault_file":
                target_b = _parse_size_bytes(args["target"]) if args.get("target") else None
                cmode = "target_size" if target_b is not None else "preset"
                preset = str(args.get("preset", "balanced"))
                res = app_mod._compress_sync(
                    [src], "mcp", jdir, cmode, preset, args.get("quality"), args.get("max_dim"), target_b,
                    allow_rasterize=bool(args.get("allow_rasterize", False)),
                )
                src_label = "mcp-compress"
            else:
                target_b = _parse_size_bytes(args["target"]) if args.get("target") else None
                emode = "exact_size" if target_b is not None else "preset"
                preset = str(args.get("preset", "high"))
                match_mode = str(args.get("match", "exact"))
                res = app_mod._expand_sync(
                    [src], "mcp", jdir, emode, preset, None, None, 0, target_b, False, False, match_mode
                )
                src_label = "mcp-expand"
            return _save_job_output_to_vault(
                app_mod,
                uid,
                out_dir,
                res["items"][0],
                requested_name=args.get("name"),
                folder_id=meta.get("folder_id"),
                source=src_label,
            )

    if name == "merge_vault_files":
        fids = list(args.get("file_ids") or [])
        if len(fids) < 2:
            raise ValueError("merge_vault_files requires at least 2 file_ids.")
        with tempfile.TemporaryDirectory(prefix="lfc_mcp_") as tmp:
            jdir = Path(tmp)
            in_dir = jdir / "in"
            out_dir = jdir / "out"
            in_dir.mkdir(parents=True, exist_ok=True)
            out_dir.mkdir(parents=True, exist_ok=True)
            saved: list[Path] = []
            seen: set[str] = set()
            first_folder: str | None = None
            for idx, fid in enumerate(fids):
                meta, pt = vault.read_file_bytes(uid, str(fid))
                if idx == 0:
                    first_folder = meta.get("folder_id")
                cand = sanitize_filename(meta["name"])
                if cand in seen:
                    p = Path(cand)
                    cand = f"{p.stem}_{idx + 1}{p.suffix}"
                seen.add(cand)
                dst = in_dir / cand
                dst.write_bytes(pt)
                saved.append(dst)
            res = app_mod._merge_sync(
                saved,
                "mcp",
                jdir,
                str(args.get("to", "pdf")).lower(),
                str(args.get("layout", "vertical")),
                str(args.get("match_scale", "original")),
                max(0, min(100, int(args.get("gap", 0)))),
                str(args.get("page_size", "fit")),
                bool(args.get("page_break", True)),
                200,
            )
            item = res["items"][0]
            if not bool(args.get("save_to_vault", True)):
                raw_name = str(item.get("output_name") or Path(str(item.get("download_url", ""))).name)
                fpath = out_dir / raw_name
                if not fpath.is_file():
                    fpath = out_dir / Path(str(item.get("download_url", ""))).name
                out_b = fpath.read_bytes()
                final_name = safe_rename_preserving_ext(raw_name, args.get("name")) if args.get("name") else sanitize_filename(raw_name)
                final_mime = mimetypes.guess_type(final_name)[0] or "application/octet-stream"
                ttl_h = max(1, min(24, int(args.get("ttl_hours", 1))))
                exp = _store_ephemeral_export(app_mod, mcp_base_url, final_name, final_mime, out_b, ttl_seconds=ttl_h * 3600)
                return (
                    {
                        "filename": final_name,
                        "mime_type": final_mime,
                        "download_url": exp["download_url"],
                        "expires_at": exp["expires_at"],
                        "saved_to_vault": False,
                        "original_bytes": int(item.get("original_bytes", 0) or 0),
                        "output_bytes": len(out_b),
                        "note": item.get("note", ""),
                    },
                    [{"type": "resource_link", "uri": exp["download_url"], "name": final_name, "mimeType": final_mime, "size": len(out_b)}],
                )
            return _save_job_output_to_vault(
                app_mod,
                uid,
                out_dir,
                item,
                requested_name=args.get("name"),
                folder_id=first_folder,
                source="mcp-merge",
            )

    if name == "vault_file_to_markdown":
        meta, pt = vault.read_file_bytes(uid, str(args["file_id"]))
        with tempfile.TemporaryDirectory(prefix="lfc_mcp_") as tmp:
            jdir = Path(tmp)
            in_dir = jdir / "in"
            out_dir = jdir / "out"
            in_dir.mkdir(parents=True, exist_ok=True)
            out_dir.mkdir(parents=True, exist_ok=True)
            src = in_dir / sanitize_filename(meta["name"])
            src.write_bytes(pt)
            res = app_mod._markdown_sync(
                [src],
                "mcp",
                jdir,
                str(args.get("preset", "clean")),
                str(args.get("tokenizer", "o200k_base")),
                False,
            )
            out: dict[str, Any] = {
                "markdown": res.get("markdown_preview", ""),
                "markdown_metrics": res.get("markdown_metrics", {}),
            }
            if bool(args.get("save_to_vault", True)):
                saved = _save_job_output_to_vault(
                    app_mod,
                    uid,
                    out_dir,
                    res["items"][0],
                    requested_name=args.get("name"),
                    folder_id=meta.get("folder_id"),
                    source="mcp-markdown",
                )
                out["saved_file"] = saved["file"]
            return out

    if name == "create_vault_share_link":
        ttl = max(1, min(168, int(args.get("ttl_hours", 24))))
        info = vault.create_share_link(uid, str(args["file_id"]), ttl)
        return {
            "share_id": info["share_id"],
            "share_url": f"{base_url.rstrip('/')}/api/share/v/{info['token']}",
            "expires_at": info["expires_at"],
        }

    if name == "create_vault_file_from_text":
        fname = sanitize_filename(str(args["name"]))
        if not Path(fname).suffix:
            fname = f"{fname}.md"
        content_bytes = str(args["content"]).encode("utf-8")
        if len(content_bytes) > MAX_TEXT_CREATE_BYTES:
            raise ValueError("Text content exceeds 5 MB limit.")
        mime = mimetypes.guess_type(fname)[0] or "text/plain"
        ingested = vault.ingest_file(
            uid,
            fname,
            content_bytes,
            mime_type=mime,
            source="mcp-text",
            target_folder_id=args.get("folder_id") or None,
            new_folder_name=args.get("new_folder_name") or None,
            auto_sort=not bool(args.get("folder_id") or args.get("new_folder_name")),
            check_duplicates=False,
        )
        return {"file": ingested["file"], "folder_name": ingested.get("folder_name")}, []

    if name == "upload_vault_file":
        fname, mime, data = _resolve_upload_input(args)
        auto_sort = bool(args.get("auto_sort", False))
        ingested = vault.ingest_file(
            uid,
            fname,
            data,
            mime_type=mime,
            source="mcp-upload",
            target_folder_id=args.get("folder_id") or None,
            new_folder_name=args.get("new_folder_name") or None,
            auto_sort=auto_sort,
            check_duplicates=False,
            skip_extract=not auto_sort,
        )
        return {"file": ingested["file"], "folder_name": ingested.get("folder_name"), "bytes_uploaded": len(data)}, []

    if name == "create_vault_upload_url":
        fname = sanitize_filename(str(args["name"]))
        ttl_min = max(1, min(60, int(args.get("ttl_minutes", 15))))
        exp = time.time() + ttl_min * 60
        ticket = _sign_upload_ticket(
            app_mod,
            {
                "jti": secrets.token_urlsafe(12),
                "uid": uid,
                "name": fname,
                "folder_id": args.get("folder_id") or None,
                "new_folder_name": args.get("new_folder_name") or None,
                "exp": exp,
            },
        )
        upload_url = f"{mcp_base_url.rstrip('/')}/mcp-upload/{ticket}"
        return {
            "upload_url": upload_url,
            "methods": ["PUT", "POST"],
            "filename": fname,
            "max_bytes": MAX_MCP_UPLOAD_TICKET_BYTES,
            "expires_at": exp,
            "instructions": "Send raw file bytes via HTTP PUT (or multipart POST with field 'file') to upload_url. Returns {file: {id, name, ...}}.",
        }, []

    if name == "generate_vault_qr_code":
        fid = str(args["file_id"])
        meta = vault.get_file_row(uid, fid)
        ttl = max(1, min(168, int(args.get("ttl_hours", 24))))
        scale = max(4, min(14, int(args.get("scale", 8))))
        return _build_qr_payload(
            app_mod,
            uid,
            base_url,
            meta,
            ttl_hours=ttl,
            scale=scale,
            save_to_vault=bool(args.get("save_to_vault", False)),
        )

    if name == "process_vault_file":
        existing_id = str(args.get("file_id") or "").strip()
        upload_keys = [k for k in ("file", "content_base64", "source_url") if args.get(k) not in (None, "")]
        if bool(existing_id) == bool(upload_keys):
            raise ValueError("Provide either file_id OR exactly one of file, content_base64, or source_url.")

        save_to_vault = bool(args.get("save_to_vault", False))
        steps_executed: list[str] = []
        notes: list[str] = []
        source_file_obj: dict[str, Any] | None = None
        existing_meta: dict[str, Any] | None = None
        target_folder_id = args.get("folder_id") or None
        new_folder_name = (str(args.get("new_folder_name") or "").strip() or None) if not target_folder_id else None

        if existing_id:
            existing_meta, data = vault.read_file_bytes(uid, existing_id)
            fname = sanitize_filename(str(existing_meta["name"]))
            mime = str(existing_meta.get("mime_type") or mimetypes.guess_type(fname)[0] or "application/octet-stream")
            if not target_folder_id and not new_folder_name:
                target_folder_id = existing_meta.get("folder_id")
        else:
            upload_args = dict(args)
            if (
                args.get("convert_to")
                or args.get("compress_target")
                or args.get("compress_preset")
                or args.get("expand_target")
                or args.get("expand_preset")
                or args.get("to_markdown")
            ):
                # Don't let requested output stem override source extension before processing
                upload_args.pop("name", None)
            fname, mime, data = _resolve_upload_input(upload_args)
            steps_executed.append("input")
            if save_to_vault and bool(args.get("save_source", False)):
                ing_src = vault.ingest_file(
                    uid,
                    fname,
                    data,
                    mime_type=mime,
                    source="mcp-upload",
                    target_folder_id=target_folder_id,
                    new_folder_name=new_folder_name,
                    auto_sort=False,
                    check_duplicates=False,
                    skip_extract=True,
                )
                source_file_obj = ing_src["file"]
                target_folder_id = source_file_obj.get("folder_id")
                new_folder_name = None

        orig_bytes = len(data)
        convert_to = str(args.get("convert_to") or "").strip().lower()
        compress_target_raw = str(args.get("compress_target") or "").strip()
        compress_preset = str(args.get("compress_preset") or "").strip().lower()
        expand_target_raw = str(args.get("expand_target") or "").strip()
        expand_preset = str(args.get("expand_preset") or "").strip().lower()
        want_compress = bool(compress_target_raw or compress_preset)
        want_expand = bool(expand_target_raw or expand_preset)
        want_convert = bool(convert_to)
        want_markdown = bool(args.get("to_markdown", False))
        if want_convert and convert_to not in {"pdf", "jpg", "png", "doc", "docx"}:
            raise ValueError(f"Unsupported convert_to format '{convert_to}'.")

        order = str(args.get("order") or "convert_first").strip().lower()
        pipeline: list[str] = []
        if order == "compress_first":
            if want_compress:
                pipeline.append("compress")
            if want_convert:
                pipeline.append("convert")
            if want_expand:
                pipeline.append("expand")
        elif order == "expand_first":
            if want_expand:
                pipeline.append("expand")
            if want_convert:
                pipeline.append("convert")
            if want_compress:
                pipeline.append("compress")
        else:
            if want_convert:
                pipeline.append("convert")
            if want_compress:
                pipeline.append("compress")
            if want_expand:
                pipeline.append("expand")
        if want_markdown:
            pipeline.append("markdown")

        markdown_preview: str | None = None
        markdown_metrics: dict[str, Any] | None = None
        out_bytes: bytes
        final_name: str
        final_mime: str
        if not pipeline:
            out_bytes = data
            final_name = safe_rename_preserving_ext(fname, args.get("name")) if args.get("name") else fname
            final_mime = mimetypes.guess_type(final_name)[0] or mime or "application/octet-stream"
        else:
            with tempfile.TemporaryDirectory(prefix="lfc_mcp_pipe_") as tmp:
                jdir = Path(tmp)
                cur_src = jdir / sanitize_filename(fname)
                cur_src.write_bytes(data)
                del data
                last_name = cur_src.name

                for idx, step in enumerate(pipeline):
                    step_dir = jdir / f"step_{idx}"
                    step_out = step_dir / "out"
                    step_out.mkdir(parents=True, exist_ok=True)
                    if step == "convert":
                        dpi = max(72, min(400, int(args.get("dpi", 200))))
                        page_size = str(args.get("page_size", "fit"))
                        conv_q = max(30, min(100, int(args.get("quality", 92))))
                        res = app_mod._convert_sync([cur_src], "mcp", step_dir, convert_to, False, dpi, page_size, conv_q)
                        steps_executed.append(f"convert:{convert_to}")
                    elif step == "compress":
                        target_b = _parse_size_bytes(compress_target_raw) if compress_target_raw else None
                        cmode = "target_size" if target_b is not None else "preset"
                        preset = compress_preset or "balanced"
                        comp_q = int(args["quality"]) if args.get("quality") is not None else None
                        if comp_q is not None:
                            comp_q = max(10, min(95, comp_q))
                        res = app_mod._compress_sync(
                            [cur_src], "mcp", step_dir, cmode, preset, comp_q, args.get("max_dim"), target_b,
                            allow_rasterize=bool(args.get("allow_rasterize", False)),
                        )
                        steps_executed.append(f"compress:{compress_target_raw or preset}")
                    elif step == "expand":
                        target_b = _parse_size_bytes(expand_target_raw) if expand_target_raw else None
                        emode = "exact_size" if target_b is not None else "preset"
                        preset = expand_preset or "high"
                        match_mode = str(args.get("expand_match", "exact"))
                        rast_dpi = max(0, min(400, int(args.get("pdf_raster_dpi", 0))))
                        res = app_mod._expand_sync([cur_src], "mcp", step_dir, emode, preset, None, None, rast_dpi, target_b, False, False, match_mode)
                        steps_executed.append(f"expand:{expand_target_raw or preset}")
                    else:
                        res = app_mod._markdown_sync(
                            [cur_src],
                            "mcp",
                            step_dir,
                            str(args.get("markdown_preset", "clean")),
                            str(args.get("tokenizer", "o200k_base")),
                            False,
                        )
                        markdown_preview = str(res.get("markdown_preview", ""))
                        markdown_metrics = res.get("markdown_metrics", {})
                        steps_executed.append("markdown")

                    item = res["items"][0]
                    if item.get("note"):
                        notes.append(str(item["note"]))
                    raw_out_name = str(item.get("output_name") or Path(str(item.get("download_url", ""))).name)
                    cand_path = step_out / raw_out_name
                    if not cand_path.is_file():
                        cand_path = step_out / Path(str(item.get("download_url", ""))).name
                    if not cand_path.is_file():
                        raise ValueError(f"Step '{step}' did not produce an output file.")
                    cur_src = cand_path
                    last_name = raw_out_name

                out_bytes = cur_src.read_bytes()
                final_name = safe_rename_preserving_ext(last_name, args.get("name")) if args.get("name") else sanitize_filename(last_name)
                final_mime = mimetypes.guess_type(final_name)[0] or "application/octet-stream"

        final_bytes_len = len(out_bytes)
        ttl_hours = max(1, min(24, int(args.get("ttl_hours", 1))))
        saved_pct = round(((orig_bytes - final_bytes_len) / orig_bytes) * 100.0, 1) if orig_bytes > 0 else 0.0

        final_file_obj: dict[str, Any] | None = None
        share_url = ""
        share_id: str | None = None
        expires_at: float = 0.0

        if save_to_vault:
            if not pipeline and existing_meta is not None:
                final_file_obj = existing_meta
            elif not pipeline and source_file_obj is not None:
                final_file_obj = source_file_obj
            else:
                ing_final = vault.ingest_file(
                    uid,
                    final_name,
                    out_bytes,
                    mime_type=final_mime,
                    source="mcp-process" if pipeline else "mcp-upload",
                    target_folder_id=target_folder_id,
                    new_folder_name=new_folder_name,
                    auto_sort=False,
                    check_duplicates=False,
                    skip_extract=True,
                )
                final_file_obj = ing_final["file"]
            info = vault.create_share_link(uid, str(final_file_obj["id"]), ttl_hours, verify_file=False)
            share_url = f"{base_url.rstrip('/')}/api/share/v/{urllib.parse.quote(info['token'], safe='')}"
            share_id = info["share_id"]
            expires_at = float(info["expires_at"])
        else:
            export_info = _store_ephemeral_export(
                app_mod,
                mcp_base_url,
                final_name,
                final_mime,
                out_bytes,
                ttl_seconds=ttl_hours * 3600,
            )
            share_url = export_info["download_url"]
            expires_at = float(export_info["expires_at"])
            steps_executed.append("export")

        out_payload: dict[str, Any] = {
            "filename": final_name,
            "mime_type": final_mime,
            "download_url": share_url,
            "expires_at": expires_at,
            "saved_to_vault": save_to_vault,
            "steps_executed": steps_executed,
            "original_bytes": orig_bytes,
            "output_bytes": final_bytes_len,
            "saved_percent": saved_pct,
        }
        if share_id:
            out_payload["share_id"] = share_id
            out_payload["share_url"] = share_url
        if notes:
            out_payload["notes"] = notes
        if markdown_preview is not None:
            out_payload["markdown"] = markdown_preview
        if markdown_metrics is not None:
            out_payload["markdown_metrics"] = markdown_metrics
        if final_file_obj is not None:
            out_payload["file"] = final_file_obj
        if source_file_obj is not None:
            out_payload["source_file"] = source_file_obj

        extra_blocks: list[dict[str, Any]] = [
            {
                "type": "resource_link",
                "uri": share_url,
                "name": final_name,
                "mimeType": final_mime,
                "size": final_bytes_len,
            }
        ]

        if bool(args.get("generate_qr", False)):
            scale = max(4, min(14, int(args.get("scale", 8))))
            qr_bytes = _make_qr_png_bytes(share_url, scale=scale)
            steps_executed.append("qr")
            out_payload["qr_bytes"] = len(qr_bytes)
            if save_to_vault and bool(args.get("save_qr_to_vault", False)) and final_file_obj is not None:
                stem = Path(sanitize_filename(final_name)).stem or "file"
                ing_qr = vault.ingest_file(
                    uid,
                    f"{stem}_qr.png",
                    qr_bytes,
                    mime_type="image/png",
                    source="mcp-qr",
                    target_folder_id=final_file_obj.get("folder_id"),
                    auto_sort=False,
                    check_duplicates=False,
                    skip_extract=True,
                )
                qr_share = vault.create_share_link(uid, ing_qr["file"]["id"], ttl_hours, verify_file=False)
                out_payload["qr_file"] = ing_qr["file"]
                out_payload["qr_share_url"] = f"{base_url.rstrip('/')}/api/share/v/{urllib.parse.quote(qr_share['token'], safe='')}"
            extra_blocks.append({"type": "image", "data": base64.b64encode(qr_bytes).decode("ascii"), "mimeType": "image/png"})

        return out_payload, extra_blocks

    if name == "rename_file":
        new_name_req = str(args["new_name"]).strip()
        if not new_name_req:
            raise ValueError("new_name cannot be empty.")
        existing_id = str(args.get("file_id") or "").strip()
        upload_keys = [k for k in ("file", "content_base64", "source_url") if args.get(k) not in (None, "")]
        if bool(existing_id) == bool(upload_keys):
            raise ValueError("Provide either file_id OR exactly one of file, content_base64, or source_url.")
        save_to_vault = bool(args.get("save_to_vault", False))
        ttl_hours = max(1, min(24, int(args.get("ttl_hours", 1))))

        if existing_id and save_to_vault:
            old_meta = vault.get_file_row(uid, existing_id)
            updated = vault.update_file(uid, existing_id, name=new_name_req)
            return {
                "old_name": old_meta["name"],
                "filename": updated["name"],
                "saved_to_vault": True,
                "file": updated,
            }, []

        if existing_id:
            old_meta, data = vault.read_file_bytes(uid, existing_id)
            old_name = str(old_meta["name"])
            mime = str(old_meta.get("mime_type") or mimetypes.guess_type(old_name)[0] or "application/octet-stream")
        else:
            up_args = dict(args)
            up_args.pop("name", None)
            old_name, mime, data = _resolve_upload_input(up_args)

        final_name = safe_rename_preserving_ext(old_name, new_name_req)
        final_mime = mimetypes.guess_type(final_name)[0] or mime or "application/octet-stream"
        if save_to_vault:
            ing = vault.ingest_file(
                uid,
                final_name,
                data,
                mime_type=final_mime,
                source="mcp-rename",
                auto_sort=False,
                check_duplicates=False,
                skip_extract=True,
            )
            info = vault.create_share_link(uid, ing["file"]["id"], ttl_hours, verify_file=False)
            dl_url = f"{base_url.rstrip('/')}/api/share/v/{urllib.parse.quote(info['token'], safe='')}"
            return (
                {
                    "old_name": old_name,
                    "filename": final_name,
                    "saved_to_vault": True,
                    "file": ing["file"],
                    "download_url": dl_url,
                    "expires_at": float(info["expires_at"]),
                    "output_bytes": len(data),
                },
                [{"type": "resource_link", "uri": dl_url, "name": final_name, "mimeType": final_mime, "size": len(data)}],
            )
        exp = _store_ephemeral_export(app_mod, mcp_base_url, final_name, final_mime, data, ttl_seconds=ttl_hours * 3600)
        return (
            {
                "old_name": old_name,
                "filename": final_name,
                "saved_to_vault": False,
                "download_url": exp["download_url"],
                "expires_at": exp["expires_at"],
                "output_bytes": len(data),
            },
            [{"type": "resource_link", "uri": exp["download_url"], "name": final_name, "mimeType": final_mime, "size": len(data)}],
        )

    if name == "scan_to_pdf":
        fids = list(args.get("file_ids") or [])
        upload_keys = [k for k in ("file", "content_base64", "source_url") if args.get(k) not in (None, "")]
        if bool(fids) == bool(upload_keys):
            raise ValueError("Provide either file_ids OR exactly one of file, content_base64, or source_url.")
        page_size = str(args.get("page_size", "a4")).strip().lower()
        if page_size not in {"fit", "a4", "letter"}:
            page_size = "a4"
        filter_mode = str(args.get("filter_mode", "enhanced")).strip().lower()
        if filter_mode not in {"original", "enhanced", "grayscale", "bw"}:
            filter_mode = "enhanced"
        quality = max(55, min(95, int(args.get("quality", 86))))
        rotations = [int(x) % 360 for x in (args.get("rotations") or [])]
        loc_label = re.sub(r"[^A-Za-z0-9.,°\-+ /:]", "", str(args.get("location_label") or "")).strip()[:100]
        src_label = re.sub(r"[^A-Za-z0-9,./+\- ]", "", str(args.get("source_label") or "")).strip()[:60]
        out_stem = str(args.get("name") or f"scan_{time.strftime('%Y%m%d_%H%M%S', time.localtime())}").strip()

        with tempfile.TemporaryDirectory(prefix="lfc_mcp_scan_") as tmp:
            jdir = Path(tmp)
            in_dir = jdir / "in"
            out_dir = jdir / "out"
            in_dir.mkdir(parents=True, exist_ok=True)
            out_dir.mkdir(parents=True, exist_ok=True)
            saved_paths: list[Path] = []
            seen: set[str] = set()
            first_folder: str | None = None
            if fids:
                for idx, fid in enumerate(fids):
                    meta, pt = vault.read_file_bytes(uid, str(fid))
                    if idx == 0:
                        first_folder = meta.get("folder_id")
                    cand = sanitize_filename(meta["name"])
                    if cand in seen:
                        p = Path(cand)
                        cand = f"{p.stem}_{idx + 1}{p.suffix}"
                    seen.add(cand)
                    dst = in_dir / cand
                    dst.write_bytes(pt)
                    saved_paths.append(dst)
            else:
                up_args = dict(args)
                up_args.pop("name", None)
                fname, _mime, data = _resolve_upload_input(up_args)
                dst = in_dir / sanitize_filename(fname)
                dst.write_bytes(data)
                saved_paths.append(dst)

            res = app_mod._scan_pages_to_pdf_sync(
                saved_paths,
                "mcp",
                jdir,
                page_size,
                filter_mode,
                quality,
                rotations,
                out_stem,
                loc_label,
                src_label,
            )
            item = res["items"][0]
            out_path = out_dir / str(item["output_name"])
            out_bytes = out_path.read_bytes()
            final_name = safe_rename_preserving_ext(str(item["output_name"]), args.get("name")) if args.get("name") else sanitize_filename(str(item["output_name"]))
            save_to_vault = bool(args.get("save_to_vault", False))
            ttl_hours = max(1, min(24, int(args.get("ttl_hours", 1))))
            final_file_obj = None
            if save_to_vault:
                ing = vault.ingest_file(
                    uid,
                    final_name,
                    out_bytes,
                    mime_type="application/pdf",
                    source="mcp-scan",
                    target_folder_id=args.get("folder_id") or first_folder or None,
                    new_folder_name=args.get("new_folder_name") or None,
                    auto_sort=False,
                    check_duplicates=False,
                    skip_extract=True,
                )
                final_file_obj = ing["file"]
                info = vault.create_share_link(uid, final_file_obj["id"], ttl_hours, verify_file=False)
                dl_url = f"{base_url.rstrip('/')}/api/share/v/{urllib.parse.quote(info['token'], safe='')}"
                expires_at = float(info["expires_at"])
            else:
                exp = _store_ephemeral_export(app_mod, mcp_base_url, final_name, "application/pdf", out_bytes, ttl_seconds=ttl_hours * 3600)
                dl_url = exp["download_url"]
                expires_at = float(exp["expires_at"])

            payload_out: dict[str, Any] = {
                "filename": final_name,
                "mime_type": "application/pdf",
                "download_url": dl_url,
                "expires_at": expires_at,
                "saved_to_vault": save_to_vault,
                "pages": item.get("pages", 1),
                "output_bytes": len(out_bytes),
                "note": item.get("note", ""),
            }
            if final_file_obj is not None:
                payload_out["file"] = final_file_obj
            extra: list[dict[str, Any]] = [
                {"type": "resource_link", "uri": dl_url, "name": final_name, "mimeType": "application/pdf", "size": len(out_bytes)}
            ]
            if bool(args.get("generate_qr", False)):
                scale = max(4, min(14, int(args.get("scale", 8))))
                qr_b = _make_qr_png_bytes(dl_url, scale=scale)
                payload_out["qr_bytes"] = len(qr_b)
                extra.append({"type": "image", "data": base64.b64encode(qr_b).decode("ascii"), "mimeType": "image/png"})
            return payload_out, extra

    if name == "export_vault_zip":
        fids = list(args.get("file_ids") or []) or None
        folder_id = str(args.get("folder_id") or "").strip() or None
        zip_name = str(args.get("zip_name") or "vault_files").strip()
        ttl_hours = max(1, min(24, int(args.get("ttl_hours", 1))))
        clean_zip, zip_bytes = vault.build_zip(uid, file_ids=fids, folder_id=folder_id, zip_name=zip_name)
        exp = _store_ephemeral_export(app_mod, mcp_base_url, clean_zip, "application/zip", zip_bytes, ttl_seconds=ttl_hours * 3600)
        payload_out = {
            "filename": clean_zip,
            "mime_type": "application/zip",
            "download_url": exp["download_url"],
            "expires_at": exp["expires_at"],
            "output_bytes": len(zip_bytes),
            "saved_to_vault": False,
        }
        extra = [{"type": "resource_link", "uri": exp["download_url"], "name": clean_zip, "mimeType": "application/zip", "size": len(zip_bytes)}]
        if bool(args.get("generate_qr", False)):
            scale = max(4, min(14, int(args.get("scale", 8))))
            qr_b = _make_qr_png_bytes(exp["download_url"], scale=scale)
            payload_out["qr_bytes"] = len(qr_b)
            extra.append({"type": "image", "data": base64.b64encode(qr_b).decode("ascii"), "mimeType": "image/png"})
        return payload_out, extra

    if name == "manage_vault_folder":
        action = str(args["action"]).strip().lower()
        if action == "create":
            folder = vault.create_folder(uid, str(args.get("name") or ""), description=str(args.get("description") or ""), color=str(args.get("color") or ""))
            return {"folder": folder}, []
        fid = str(args.get("folder_id") or "").strip()
        if not fid:
            raise ValueError("folder_id is required for update/remove_folder.")
        if action == "update":
            folder = vault.update_folder(uid, fid, name=args.get("name"), description=args.get("description"), color=args.get("color"))
            return {"folder": folder}, []
        if action == "remove_folder":
            removed = vault.delete_folder(uid, fid)
            return {"removed": removed, "folder_id": fid, "files_preserved": True}, []
        raise ValueError(f"Unsupported folder action '{action}'.")

    if name == "update_vault_file_flags":
        kwargs_f: dict[str, Any] = {}
        if "starred" in args and args["starred"] is not None:
            kwargs_f["starred"] = bool(args["starred"])
        if "trashed" in args and args["trashed"] is not None:
            kwargs_f["trashed"] = bool(args["trashed"])
        if bool(args.get("restore_duplicate", False)):
            kwargs_f["restore_duplicate"] = True
        if not kwargs_f:
            raise ValueError("Provide at least one of starred, trashed, or restore_duplicate.")
        updated = vault.update_file(uid, str(args["file_id"]), **kwargs_f)
        return {"file": updated}, []

    if name == "undo_vault_sort":
        return vault.undo_sort(uid, str(args["event_id"])), []

    if name == "scan_vault_duplicates":
        return vault.scan_duplicates(uid), []

    if name == "email_vault_share_link":
        if not app_mod._check_rate_limit(uid, "mcp_share_email", 8, 600.0):
            raise ValueError("Too many shared emails sent recently. Please wait a few minutes.")
        from auth_service import normalize_email
        recipient = normalize_email(str(args["recipient"]))
        fid = str(args["file_id"]).strip()
        is_vault_file = bool(args.get("is_vault_file", True))
        note = re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f]", "", str(args.get("note") or "")).strip()[:300]
        ttl = max(1, min(168, int(args.get("ttl_hours", 24))))
        if is_vault_file:
            meta = vault.get_file_row(uid, fid)
            info = vault.create_share_link(uid, fid, ttl, verify_file=False)
            share_url = f"{base_url.rstrip('/')}/api/share/v/{urllib.parse.quote(info['token'], safe='')}"
            share_filename = meta["name"]
            share_hours = ttl
        else:
            info = auth.create_share_link(uid, fid, ttl)
            share_url = f"{base_url.rstrip('/')}/api/share/d/{urllib.parse.quote(info['token'], safe='')}"
            share_filename = info["filename"]
            share_hours = info["expires_hours"]
        app_mod.EMAIL_SERVICE.send_file_share_email(recipient, user["email"], share_filename, share_url, share_hours, note)
        return {
            "sent": True,
            "recipient": recipient,
            "share_id": info["share_id"],
            "share_url": share_url,
            "expires_at": info["expires_at"],
        }, []

    if name == "revoke_vault_share_link":
        revoked = vault.revoke_share_link(uid, str(args["share_id"]))
        return {"revoked": revoked, "share_id": str(args["share_id"])}, []

    if name == "save_history_to_vault":
        retained_id = str(args["retained_file_id"]).strip()
        folder_id = str(args.get("folder_id") or "").strip() or None
        new_folder_name = str(args.get("new_folder_name") or "").strip() or None
        auto_sort = bool(args.get("auto_sort", not folder_id and not new_folder_name))
        fname, pt = auth.decrypt_retained_file(uid, retained_id)
        ing = vault.ingest_file(
            uid,
            fname,
            pt,
            source="mcp-history",
            target_folder_id=folder_id,
            new_folder_name=new_folder_name,
            auto_sort=auto_sort,
            skip_extract=not auto_sort,
        )
        return {"file": ing["file"], "folder_name": ing.get("folder_name")}, []

    raise KeyError(f"Unknown tool: {name}")


def _jsonrpc_error(msg_id: Any, code: int, message: str) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": msg_id, "error": {"code": code, "message": message}}


def _jsonrpc_result(msg_id: Any, result: dict[str, Any]) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": msg_id, "result": result}


def _negotiate_version(client_version: str | None) -> str:
    if client_version in SUPPORTED_PROTOCOL_VERSIONS:
        return str(client_version)
    return DEFAULT_PROTOCOL_VERSION


async def _handle_single_rpc(
    app_mod: Any,
    user: dict[str, Any],
    base_url: str,
    mcp_base_url: str,
    payload: Any,
) -> tuple[dict[str, Any] | None, str | None]:
    if not isinstance(payload, dict) or payload.get("jsonrpc") != "2.0":
        return _jsonrpc_error(None, -32600, "Invalid JSON-RPC 2.0 request."), None

    method = payload.get("method")
    msg_id = payload.get("id")
    params = payload.get("params") if isinstance(payload.get("params"), dict) else {}
    is_notification = "id" not in payload

    if not isinstance(method, str):
        return _jsonrpc_error(msg_id, -32600, "Missing method."), None

    if method == "initialize":
        ver = _negotiate_version(params.get("protocolVersion"))
        return (
            _jsonrpc_result(
                msg_id,
                {
                    "protocolVersion": ver,
                    "capabilities": {"tools": {"listChanged": False}},
                    "serverInfo": SERVER_INFO,
                    "instructions": SERVER_INSTRUCTIONS,
                },
            ),
            ver,
        )

    if method in ("notifications/initialized", "notifications/cancelled"):
        return None, None

    if method == "ping":
        return (_jsonrpc_result(msg_id, {}) if not is_notification else None), None

    if method == "tools/list":
        return _jsonrpc_result(msg_id, {"tools": TOOL_DEFINITIONS}), None

    if method == "tools/call":
        tname = params.get("name")
        targs = params.get("arguments")
        if not isinstance(tname, str):
            return _jsonrpc_error(msg_id, -32602, "Missing tool name."), None
        if targs is None:
            targs = {}
        if not isinstance(targs, dict):
            return _jsonrpc_error(msg_id, -32602, "Tool arguments must be an object."), None
        if not any(t["name"] == tname for t in TOOL_DEFINITIONS):
            return _jsonrpc_error(msg_id, -32602, f"Unknown tool: {tname}"), None
        try:
            raw_res = await run_in_threadpool(_execute_tool, app_mod, user, base_url, mcp_base_url, tname, targs)
            if isinstance(raw_res, tuple) and len(raw_res) == 2:
                res, extra_blocks = raw_res
            else:
                res, extra_blocks = raw_res, []
            content_blocks: list[dict[str, Any]] = [
                {"type": "text", "text": json.dumps(res, indent=2, ensure_ascii=False)}
            ]
            content_blocks.extend(extra_blocks)
            return (
                _jsonrpc_result(
                    msg_id,
                    {
                        "content": content_blocks,
                        "structuredContent": res,
                        "isError": False,
                    },
                ),
                None,
            )
        except (VaultError, AuthError, FileLockError) as exc:
            err_msg = exc.message
            return (
                _jsonrpc_result(
                    msg_id,
                    {"content": [{"type": "text", "text": err_msg}], "isError": True},
                ),
                None,
            )
        except Exception as exc:
            return (
                _jsonrpc_result(
                    msg_id,
                    {"content": [{"type": "text", "text": str(exc) or exc.__class__.__name__}], "isError": True},
                ),
                None,
            )

    if is_notification:
        return None, None
    return _jsonrpc_error(msg_id, -32601, f"Method not found: {method}"), None


async def handle_mcp_request(app_mod: Any, request: Any) -> Response:
    method = request.method.upper()
    if method == "OPTIONS":
        return Response(status_code=204, headers=MCP_CORS_HEADERS)
    if method == "DELETE":
        return Response(status_code=204, headers=MCP_CORS_HEADERS)
    if method == "GET":
        headers = {**MCP_CORS_HEADERS, "Allow": "POST, DELETE, OPTIONS"}
        return JSONResponse(
            {"error": "Use HTTP POST for stateless Streamable HTTP MCP requests."},
            status_code=405,
            headers=headers,
        )

    from mcp_oauth import oauth_base_url
    rm_url = f"{oauth_base_url(app_mod, request)}/.well-known/oauth-protected-resource/mcp"
    auth_hdr = request.headers.get("authorization", "").strip()
    token = ""
    if auth_hdr.lower().startswith("bearer "):
        token = auth_hdr[7:].strip()
    if not token:
        headers = {
            **MCP_CORS_HEADERS,
            "WWW-Authenticate": f'Bearer realm="filelock-mcp", resource_metadata="{rm_url}"',
        }
        return JSONResponse(
            _jsonrpc_error(None, -32001, "Missing Bearer MCP token. Authorize via OAuth or create one in File Studio -> AI Connectors."),
            status_code=401,
            headers=headers,
        )

    t_req = time.perf_counter()
    auth_timings: dict[str, Any] = {}
    user = await run_in_threadpool(app_mod.AUTH_SERVICE.get_user_by_mcp_token, token, auth_timings)
    auth_ms = (time.perf_counter() - t_req) * 1000.0
    if not user:
        headers = {
            **MCP_CORS_HEADERS,
            "WWW-Authenticate": f'Bearer realm="filelock-mcp", error="invalid_token", resource_metadata="{rm_url}"',
        }
        return JSONResponse(
            _jsonrpc_error(None, -32001, "Invalid or revoked MCP token."),
            status_code=401,
            headers=headers,
        )

    client_ip = app_mod._get_client_ip(request)
    if not app_mod._check_rate_limit(client_ip, "mcp", 120, 60.0):
        return JSONResponse(
            _jsonrpc_error(None, -32029, "Rate limit exceeded. Please wait a moment."),
            status_code=429,
            headers=MCP_CORS_HEADERS,
        )

    try:
        raw_body = await request.body()
        if len(raw_body) > MAX_MCP_REQUEST_BODY_BYTES:
            return JSONResponse(
                _jsonrpc_error(None, -32600, "Request body exceeds 16 MB limit."),
                status_code=413,
                headers=MCP_CORS_HEADERS,
            )
        payload = json.loads(raw_body.decode("utf-8"))
    except Exception:
        return JSONResponse(
            _jsonrpc_error(None, -32700, "Parse error: invalid JSON."),
            status_code=400,
            headers=MCP_CORS_HEADERS,
        )

    base_url = app_mod._get_base_url(request)
    mcp_base_url = oauth_base_url(app_mod, request)
    negotiated_ver = request.headers.get("mcp-protocol-version") or None
    cache_hit = int(auth_timings.get("cache_hit", 0))

    if isinstance(payload, list):
        if not payload:
            return JSONResponse(_jsonrpc_error(None, -32600, "Empty batch."), status_code=400, headers=MCP_CORS_HEADERS)
        t_exec = time.perf_counter()
        responses: list[dict[str, Any]] = []
        for item in payload:
            resp, ver = await _handle_single_rpc(app_mod, user, base_url, mcp_base_url, item)
            if ver:
                negotiated_ver = ver
            if resp is not None:
                responses.append(resp)
        exec_ms = (time.perf_counter() - t_exec) * 1000.0
        total_ms = (time.perf_counter() - t_req) * 1000.0
        print(
            f"[MCP] batch={len(payload)} auth_ms={auth_ms:.1f} cache={cache_hit} "
            f"exec_ms={exec_ms:.1f} total_ms={total_ms:.1f}",
            flush=True,
        )
        resp_headers = dict(MCP_CORS_HEADERS)
        if negotiated_ver in SUPPORTED_PROTOCOL_VERSIONS:
            resp_headers["MCP-Protocol-Version"] = negotiated_ver
        if not responses:
            return Response(status_code=202, headers=resp_headers)
        return JSONResponse(responses, headers=resp_headers)

    rpc_method = str(payload.get("method") or "") if isinstance(payload, dict) else ""
    rpc_params = payload.get("params") if isinstance(payload, dict) and isinstance(payload.get("params"), dict) else {}
    tool_name = str(rpc_params.get("name") or "-") if rpc_method == "tools/call" else "-"
    if rpc_method == "tools/call":
        print(f"[MCP_START] tool={tool_name}", flush=True)
    t_exec = time.perf_counter()
    resp, ver = await _handle_single_rpc(app_mod, user, base_url, mcp_base_url, payload)
    exec_ms = (time.perf_counter() - t_exec) * 1000.0
    total_ms = (time.perf_counter() - t_req) * 1000.0
    if rpc_method and not rpc_method.startswith("notifications/"):
        is_err = bool(isinstance(resp, dict) and (resp.get("error") or (resp.get("result") or {}).get("isError")))
        print(
            f"[MCP] method={rpc_method} tool={tool_name} auth_ms={auth_ms:.1f} cache={cache_hit} "
            f"exec_ms={exec_ms:.1f} total_ms={total_ms:.1f} status={'err' if is_err else 'ok'}",
            flush=True,
        )
    if ver:
        negotiated_ver = ver
    resp_headers = dict(MCP_CORS_HEADERS)
    if negotiated_ver in SUPPORTED_PROTOCOL_VERSIONS:
        resp_headers["MCP-Protocol-Version"] = negotiated_ver
    if resp is None:
        return Response(status_code=202, headers=resp_headers)
    return JSONResponse(resp, headers=resp_headers)


async def handle_mcp_ticket_upload(app_mod: Any, request: Any) -> Response:
    upload_cors = {
        "Access-Control-Allow-Origin": "*",
        "Access-Control-Allow-Methods": "PUT, POST, OPTIONS",
        "Access-Control-Allow-Headers": "Content-Type, Accept",
        "Cache-Control": "no-store, no-cache, must-revalidate, max-age=0",
        "Pragma": "no-cache",
        "X-Content-Type-Options": "nosniff",
    }
    if request.method.upper() == "OPTIONS":
        return Response(status_code=204, headers=upload_cors)

    ticket = request.path_params.get("ticket", "")
    ctx = _verify_upload_ticket(app_mod, ticket)
    if not ctx:
        return JSONResponse({"error": "Invalid or expired upload URL."}, status_code=401, headers=upload_cors)

    now = time.time()
    jti = str(ctx["jti"])
    with _USED_UPLOAD_LOCK:
        stale = [k for k, exp in _USED_UPLOAD_JTIS.items() if exp <= now]
        for k in stale:
            _USED_UPLOAD_JTIS.pop(k, None)
        if jti in _USED_UPLOAD_JTIS:
            return JSONResponse({"error": "This upload URL has already been used."}, status_code=409, headers=upload_cors)

    ctype = request.headers.get("content-type", "").lower()
    is_multipart = request.method.upper() == "POST" and "multipart/form-data" in ctype
    cl_raw = request.headers.get("content-length", "").strip()
    cl_limit = MAX_MCP_UPLOAD_TICKET_BYTES + (2 * 1024 * 1024 if is_multipart else 0)
    if cl_raw.isdigit() and int(cl_raw) > cl_limit:
        return JSONResponse({"error": "File exceeds 25 MB upload limit."}, status_code=413, headers=upload_cors)

    data = b""
    mime_hint = ""
    if is_multipart:
        form = await request.form()
        uf = form.get("file")
        if uf is None or not hasattr(uf, "read"):
            file_items = [v for _, v in form.multi_items() if hasattr(v, "read")]
            if len(file_items) == 1:
                uf = file_items[0]
        if uf is None or not hasattr(uf, "read"):
            return JSONResponse({"error": "Multipart upload requires a 'file' field."}, status_code=400, headers=upload_cors)
        try:
            data = await uf.read(MAX_MCP_UPLOAD_TICKET_BYTES + 1)
            mime_hint = str(getattr(uf, "content_type", "") or "").strip()
        finally:
            try:
                await uf.close()
            except Exception:
                pass
    else:
        chunks: list[bytes] = []
        total = 0
        async for chunk in request.stream():
            if not chunk:
                continue
            total += len(chunk)
            if total > MAX_MCP_UPLOAD_TICKET_BYTES:
                return JSONResponse({"error": "File exceeds 25 MB upload limit."}, status_code=413, headers=upload_cors)
            chunks.append(chunk)
        data = b"".join(chunks)
        mime_hint = ctype.split(";", 1)[0].strip()

    if not data:
        return JSONResponse({"error": "Upload body is empty."}, status_code=400, headers=upload_cors)
    if len(data) > MAX_MCP_UPLOAD_TICKET_BYTES:
        return JSONResponse({"error": "File exceeds 25 MB upload limit."}, status_code=413, headers=upload_cors)

    with _USED_UPLOAD_LOCK:
        if jti in _USED_UPLOAD_JTIS:
            return JSONResponse({"error": "This upload URL has already been used."}, status_code=409, headers=upload_cors)
        _USED_UPLOAD_JTIS[jti] = float(ctx.get("exp", now + 900))

    fname = sanitize_filename(str(ctx["name"]))
    mime = mime_hint if mime_hint and mime_hint != "application/octet-stream" else (mimetypes.guess_type(fname)[0] or "application/octet-stream")
    try:
        t_up = time.perf_counter()
        ingested = await run_in_threadpool(
            lambda: app_mod.VAULT_SERVICE.ingest_file(
                str(ctx["uid"]),
                fname,
                data,
                mime_type=mime,
                source="mcp-upload",
                target_folder_id=ctx.get("folder_id") or None,
                new_folder_name=ctx.get("new_folder_name") or None,
                auto_sort=False,
                check_duplicates=False,
                skip_extract=True,
            )
        )
        print(f"[MCP_UPLOAD] status=201 bytes={len(data)} total_ms={(time.perf_counter() - t_up) * 1000.0:.1f}", flush=True)
        return JSONResponse(
            {"uploaded": True, "file": ingested["file"], "bytes_uploaded": len(data)},
            status_code=201,
            headers=upload_cors,
        )
    except Exception as exc:
        return JSONResponse({"error": f"Upload failed: {exc}"}, status_code=400, headers=upload_cors)


async def handle_mcp_export_download(app_mod: Any, request: Any) -> Response:
    dl_cors = {
        "Access-Control-Allow-Origin": "*",
        "Access-Control-Allow-Methods": "GET, HEAD, OPTIONS",
        "Access-Control-Allow-Headers": "Content-Type, Accept",
        "Cache-Control": "private, no-store, no-cache, must-revalidate, max-age=0",
        "Pragma": "no-cache",
        "X-Content-Type-Options": "nosniff",
    }
    method = request.method.upper()
    if method == "OPTIONS":
        return Response(status_code=204, headers=dl_cors)

    token = request.path_params.get("token", "")
    ctx = _verify_export_token(app_mod, token)
    if not ctx:
        return JSONResponse({"error": "Invalid or expired download link."}, status_code=404, headers=dl_cors)

    eid = str(ctx["id"])
    exp_path = _export_dir(app_mod) / f"{eid}.bin"
    if not exp_path.is_file():
        return JSONResponse({"error": "Download link expired or file no longer available."}, status_code=404, headers=dl_cors)

    raw_name = sanitize_filename(str(ctx.get("name") or "download.bin"))
    ascii_name = re.sub(r'[^A-Za-z0-9._ -]+', "_", raw_name).strip() or "download.bin"
    utf8_name = urllib.parse.quote(raw_name, safe="")
    mime = str(ctx.get("mime") or mimetypes.guess_type(raw_name)[0] or "application/octet-stream")
    size = exp_path.stat().st_size
    headers = {
        **dl_cors,
        "Content-Type": mime,
        "Content-Length": str(size),
        "Content-Disposition": f'attachment; filename="{ascii_name}"; filename*=UTF-8\'\'{utf8_name}',
        "Accept-Ranges": "none",
    }
    if method == "HEAD":
        return Response(status_code=200, headers=headers)
    data = await run_in_threadpool(exp_path.read_bytes)
    print(f"[MCP_DOWNLOAD] status=200 bytes={len(data)}", flush=True)
    return Response(content=data, status_code=200, headers=headers)
