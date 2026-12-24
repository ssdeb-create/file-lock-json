"""
Zero-dependency remote Streamable HTTP MCP endpoint for File Studio / file-lock.

Mounted at `/mcp` on the existing Render Singapore Starlette app.
Strictly authenticated per-user via `Authorization: Bearer lfc_mcp_<token>`.
Intentionally excludes password lock/unlock tools and permanent deletion tools.
"""
from __future__ import annotations

import json
import math
import mimetypes
import re
import tempfile
from pathlib import Path
from typing import Any

from starlette.concurrency import run_in_threadpool
from starlette.responses import JSONResponse, Response

from auth_service import AuthError
from file_lock import FileLockError, is_pdf_encrypted, safe_rename_preserving_ext, sanitize_filename
from vault_service import VaultError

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
    "Remote password-free MCP connector scoped strictly to the authenticated user's File Studio / "
    "file-lock Vault and 7-day history. Password lock/unlock and permanent deletion are excluded "
    "for security. All file outputs are saved back into the user's encrypted Vault."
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
]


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
    )
    return {
        "file": ingested["file"],
        "original_bytes": int(item.get("original_bytes", 0) or 0),
        "output_bytes": len(data),
        "note": item.get("note", ""),
    }


def _execute_tool(app_mod: Any, user: dict[str, Any], base_url: str, name: str, args: dict[str, Any]) -> dict[str, Any]:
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
        overview = vault.get_overview(uid)
        folder_id = args.get("folder_id")
        wanted_ids = set(args.get("file_ids") or [])
        report = []
        ready_count = 0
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
                    try:
                        _, pt = vault.read_file_bytes(uid, f["id"])
                        if is_pdf_encrypted(pt):
                            status = "pdf_locked"
                            reason = "Valid PDF format/size, but password-locked — unlock for DigiLocker preview."
                    except Exception:
                        pass
                rec = {"id": f["id"], "name": fname, "size": sz, "ready": True, "status": status, "reason": reason}
                ready_count += 1
            report.append(rec)
        return {
            "files": report,
            "summary": {"total": len(report), "ready": ready_count, "needs_prep": len(report) - ready_count},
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
                    [src], "mcp", jdir, cmode, preset, args.get("quality"), args.get("max_dim"), target_b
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
            return _save_job_output_to_vault(
                app_mod,
                uid,
                out_dir,
                res["items"][0],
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
        return {"file": ingested["file"], "folder_name": ingested.get("folder_name")}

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
            res = await run_in_threadpool(_execute_tool, app_mod, user, base_url, tname, targs)
            return (
                _jsonrpc_result(
                    msg_id,
                    {
                        "content": [{"type": "text", "text": json.dumps(res, indent=2, ensure_ascii=False)}],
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

    user = await run_in_threadpool(app_mod.AUTH_SERVICE.get_user_by_mcp_token, token)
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
        if len(raw_body) > 4 * 1024 * 1024:
            return JSONResponse(
                _jsonrpc_error(None, -32600, "Request body exceeds 4 MB limit."),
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
    negotiated_ver = request.headers.get("mcp-protocol-version") or None

    if isinstance(payload, list):
        if not payload:
            return JSONResponse(_jsonrpc_error(None, -32600, "Empty batch."), status_code=400, headers=MCP_CORS_HEADERS)
        responses: list[dict[str, Any]] = []
        for item in payload:
            resp, ver = await _handle_single_rpc(app_mod, user, base_url, item)
            if ver:
                negotiated_ver = ver
            if resp is not None:
                responses.append(resp)
        resp_headers = dict(MCP_CORS_HEADERS)
        if negotiated_ver in SUPPORTED_PROTOCOL_VERSIONS:
            resp_headers["MCP-Protocol-Version"] = negotiated_ver
        if not responses:
            return Response(status_code=202, headers=resp_headers)
        return JSONResponse(responses, headers=resp_headers)

    resp, ver = await _handle_single_rpc(app_mod, user, base_url, payload)
    if ver:
        negotiated_ver = ver
    resp_headers = dict(MCP_CORS_HEADERS)
    if negotiated_ver in SUPPORTED_PROTOCOL_VERSIONS:
        resp_headers["MCP-Protocol-Version"] = negotiated_ver
    if resp is None:
        return Response(status_code=202, headers=resp_headers)
    return JSONResponse(resp, headers=resp_headers)
