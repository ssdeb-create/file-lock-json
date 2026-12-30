from __future__ import annotations

import argparse
from contextlib import asynccontextmanager
from pathlib import Path
import socket
import sys
import threading
import time
import types

from starlette.applications import Starlette
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.responses import JSONResponse, Response
from starlette.routing import Mount, Route, WebSocketRoute
from starlette.staticfiles import StaticFiles
import uvicorn

from auth_service import AuthRetentionService
from backup_service import BackupService
from db import Database, load_local_env_files
from file_lock import sanitize_filename as _fl_sanitize_filename
from mailer import EmailService
from vault_service import VaultService

APP_DIR = Path(__file__).resolve().parent
load_local_env_files(APP_DIR)

from lfc_core.config import (  # noqa: E402
    AUTH_COOKIE_NAME,
    DOC_FORMATS,
    IMAGE_FORMATS,
    JOBS_DIR,
    SCAN_IMPORT_EXTS,
    STATIC_DIR,
    SUPPORTED_INPUT_EXTS,
    SUPPORTED_TARGET_FORMATS,
    W_NS,
    runtime,
)
from lfc_core.imaging import (  # noqa: E402
    compress_docx_zip as _compress_docx_zip,
    pdf_to_images,
    scan_pages_to_pdf_sync as _scan_pages_to_pdf_sync,
)
from lfc_core.jobs import (  # noqa: E402
    compress_single_file,
    compress_sync as _compress_sync,
    convert_sync as _convert_sync,
    expand_single_file,
    expand_sync as _expand_sync,
    merge_files,
    merge_sync as _merge_sync,
)
from lfc_core.markdown import (  # noqa: E402
    extract_docx_to_markdown as _extract_docx_to_markdown,
    extract_pdf_to_markdown as _extract_pdf_to_markdown,
    markdown_sync as _markdown_sync,
)
from lfc_core.naming import sanitize_filename  # noqa: E402
from lfc_core.office import (  # noqa: E402
    build_docx_exact_size as _build_docx_exact_size,
    build_docx_from_pdf as _build_docx_from_pdf,
    images_to_word,
    libreoffice_convert as _libreoffice_convert,
    merge_docx_files as _merge_docx_files,
)
from lfc_core.security import (  # noqa: E402
    apply_cors_headers as _apply_cors_headers,
    check_rate_limit as _check_rate_limit,
    extract_hostname as _extract_hostname,
    get_base_url as _get_base_url,
    get_client_ip as _get_client_ip,
    is_allowed_external_origin as _is_allowed_external_origin,
    is_direct_cors_path as _is_direct_cors_path,
    is_https_request as _is_https_request,
    is_same_or_allowed_origin as _is_same_or_allowed_origin,
    validate_scan_upload_content as _validate_scan_upload_content,
    validate_upload_content as _validate_upload_content,
)
from lfc_core.shred import (  # noqa: E402
    secure_delete_dir,
    secure_delete_file,
    wipe_all_jobs_on_disk,
)
from routes.auth import (  # noqa: E402
    api_auth_2fa_disable,
    api_auth_2fa_dismiss_pending,
    api_auth_2fa_revoke_devices,
    api_auth_2fa_setup_confirm,
    api_auth_2fa_setup_start,
    api_auth_2fa_status,
    api_auth_change_password,
    api_auth_forgot_password,
    api_auth_login,
    api_auth_login_resend_2fa,
    api_auth_login_verify_2fa,
    api_auth_logout,
    api_auth_register,
    api_auth_resend_verification,
    api_auth_reset_password,
    api_auth_status,
    api_auth_upload_token,
    api_auth_verify,
    api_auth_verify_reset_code,
    api_history_delete_file,
    api_history_delete_task,
    api_history_download_bundle,
    api_history_download_file,
    api_history_list,
    api_history_lock_file,
    api_history_rename_file,
    api_history_unlock_file,
    api_share_create_link,
    api_share_download,
    api_share_email,
    api_share_revoke_link,
)
from routes.backup import (  # noqa: E402
    api_backup_classify,
    api_backup_create_pairing_token,
    api_backup_download_target,
    api_backup_drive_callback,
    api_backup_drive_connect,
    api_backup_drive_disconnect,
    api_backup_drive_status,
    api_backup_drive_token,
    api_backup_drive_upload,
    api_backup_get_settings,
    api_backup_list_downloads,
    api_backup_list_pairing_tokens,
    api_backup_list_runs,
    api_backup_record_run,
    api_backup_revoke_pairing_token,
    api_backup_status,
    api_backup_update_settings,
    pwa_manifest,
    pwa_service_worker,
)
from routes.jobs import (  # noqa: E402
    api_compress,
    api_convert,
    api_create_session,
    api_download,
    api_expand,
    api_local_scanner_devices,
    api_local_scanner_escl_probe,
    api_local_scanner_scan,
    api_local_scanner_status,
    api_markdown,
    api_merge,
    api_scan_pdf,
    api_scanner_bridge_launcher,
    api_scanner_bridge_script,
    api_session_files_lock,
    api_session_files_rename,
    api_session_files_unlock,
    api_session_ping,
    api_session_unlock_upload,
    api_session_wipe,
    reaper_loop as _reaper_loop,
    wipe_session as _wipe_session,
)
from routes.mcp import (  # noqa: E402
    api_mcp_create_token,
    api_mcp_endpoint,
    api_mcp_export_download,
    api_mcp_list_tokens,
    api_mcp_revoke_token,
    api_mcp_ticket_upload,
    oauth_authorization_server_metadata,
    oauth_authorize_endpoint,
    oauth_protected_resource_metadata,
    oauth_register_endpoint,
    oauth_token_endpoint,
)
from routes.vault import (  # noqa: E402
    api_vault_classify_local,
    api_vault_create_folder,
    api_vault_delete_file,
    api_vault_delete_folder,
    api_vault_download_file,
    api_vault_empty_trash,
    api_vault_from_retained,
    api_vault_lock_file,
    api_vault_overview,
    api_vault_protect_pdf,
    api_vault_qr_export,
    api_vault_resort_file,
    api_vault_scan_duplicates,
    api_vault_share_create,
    api_vault_share_download,
    api_vault_share_revoke,
    api_vault_summarize_file,
    api_vault_undo_sort,
    api_vault_unlock_file,
    api_vault_update_file,
    api_vault_update_folder,
    api_vault_upload_files,
    api_vault_zip,
)
from routes.ws import (  # noqa: E402
    health,
    healthz,
    home,
    reset_password_redirect,
    robots_txt,
    sitemap_xml,
    verify_email_redirect,
    ws_ticket,
)

__all__ = [
    "APP_DIR",
    "AUTH_COOKIE_NAME",
    "AUTH_SERVICE",
    "BACKUP_SERVICE",
    "DB",
    "DOC_FORMATS",
    "EMAIL_SERVICE",
    "GOOGLE_SITE_VERIFICATION",
    "HAS_WIN32_WORD",
    "IMAGE_FORMATS",
    "JOBS_DIR",
    "PUBLIC_BASE_URL",
    "SCAN_IMPORT_EXTS",
    "STATIC_DIR",
    "STRICT_IP_BINDING",
    "SUPPORTED_INPUT_EXTS",
    "SUPPORTED_TARGET_FORMATS",
    "TRUST_PROXY_IP",
    "VAULT_SERVICE",
    "W_NS",
    "_ALLOWED_HOSTNAMES",
    "_ALLOWED_ORIGINS",
    "_ALLOWED_ORIGIN_PATTERNS",
    "_RATE_BUCKETS",
    "_REAPER_STOP",
    "_SESSIONS",
    "_SESSIONS_LOCK",
    "_build_docx_exact_size",
    "_build_docx_from_pdf",
    "_check_rate_limit",
    "_compress_docx_zip",
    "_compress_sync",
    "_convert_sync",
    "_expand_sync",
    "_extract_docx_to_markdown",
    "_extract_hostname",
    "_extract_pdf_to_markdown",
    "_fl_sanitize_filename",
    "_get_base_url",
    "_get_client_ip",
    "_is_https_request",
    "_libreoffice_convert",
    "_markdown_sync",
    "_merge_docx_files",
    "_merge_sync",
    "_reaper_loop",
    "_scan_pages_to_pdf_sync",
    "_validate_scan_upload_content",
    "_validate_upload_content",
    "_wipe_session",
    "app",
    "compress_single_file",
    "expand_single_file",
    "find_available_port",
    "get_lan_ipv4_addresses",
    "images_to_word",
    "merge_files",
    "pdf_to_images",
    "routes",
    "sanitize_filename",
    "secure_delete_dir",
    "secure_delete_file",
    "wipe_all_jobs_on_disk",
]

DB = Database(APP_DIR)
EMAIL_SERVICE = EmailService()
AUTH_SERVICE = AuthRetentionService(APP_DIR, DB, EMAIL_SERVICE)
VAULT_SERVICE = VaultService(DB, AUTH_SERVICE._master_secret_bytes)
BACKUP_SERVICE = BackupService(APP_DIR, DB, AUTH_SERVICE._master_secret_bytes)

runtime.db = DB
runtime.email_service = EMAIL_SERVICE
runtime.auth_service = AUTH_SERVICE
runtime.vault_service = VAULT_SERVICE
runtime.backup_service = BACKUP_SERVICE

HAS_WIN32_WORD = runtime.has_win32_word
TRUST_PROXY_IP = runtime.trust_proxy_ip
STRICT_IP_BINDING = runtime.strict_ip_binding
PUBLIC_BASE_URL = runtime.public_base_url
GOOGLE_SITE_VERIFICATION = runtime.google_site_verification
_ALLOWED_HOSTNAMES = runtime.allowed_hostnames
_ALLOWED_ORIGINS = runtime.allowed_origins
_ALLOWED_ORIGIN_PATTERNS = runtime.allowed_origin_patterns
_SESSIONS = runtime.sessions
_SESSIONS_LOCK = runtime.sessions_lock
_RATE_BUCKETS = runtime.rate_buckets
_REAPER_STOP = runtime.reaper_stop

_RUNTIME_FIELD_MAP = {
    "DB": "db",
    "EMAIL_SERVICE": "email_service",
    "AUTH_SERVICE": "auth_service",
    "VAULT_SERVICE": "vault_service",
    "BACKUP_SERVICE": "backup_service",
    "HAS_WIN32_WORD": "has_win32_word",
    "TRUST_PROXY_IP": "trust_proxy_ip",
    "STRICT_IP_BINDING": "strict_ip_binding",
    "PUBLIC_BASE_URL": "public_base_url",
    "GOOGLE_SITE_VERIFICATION": "google_site_verification",
    "JOBS_DIR": "jobs_dir",
    "_ALLOWED_HOSTNAMES": "allowed_hostnames",
    "_ALLOWED_ORIGINS": "allowed_origins",
    "_ALLOWED_ORIGIN_PATTERNS": "allowed_origin_patterns",
    "_SESSIONS": "sessions",
    "_SESSIONS_LOCK": "sessions_lock",
    "_RATE_BUCKETS": "rate_buckets",
    "_REAPER_STOP": "reaper_stop",
}


class _AppModule(types.ModuleType):
    """Mirrors attribute assignments (such as test mocks on `app_mod.*`) onto `runtime`."""

    def __setattr__(self, name: str, value) -> None:
        super().__setattr__(name, value)
        field = _RUNTIME_FIELD_MAP.get(name)
        if field is not None:
            setattr(runtime, field, value)


if __name__ in sys.modules:
    sys.modules[__name__].__class__ = _AppModule

routes = [
    Route("/", home, methods=["GET"]),
    Route("/verify-email", verify_email_redirect, methods=["GET"]),
    Route("/reset-password", reset_password_redirect, methods=["GET"]),
    Route("/healthz", healthz, methods=["GET"]),
    Route("/robots.txt", robots_txt, methods=["GET"]),
    Route("/sitemap.xml", sitemap_xml, methods=["GET"]),
    Route("/manifest.webmanifest", pwa_manifest, methods=["GET"]),
    Route("/sw.js", pwa_service_worker, methods=["GET"]),
    Route("/api/health", health, methods=["GET"]),
    Route("/api/backup/settings", api_backup_get_settings, methods=["GET"]),
    Route("/api/backup/settings", api_backup_update_settings, methods=["PUT"]),
    Route("/api/backup/drive/status", api_backup_drive_status, methods=["GET"]),
    Route("/api/backup/drive/connect", api_backup_drive_connect, methods=["POST"]),
    Route("/api/backup/drive/callback", api_backup_drive_callback, methods=["GET"]),
    Route("/api/backup/drive/disconnect", api_backup_drive_disconnect, methods=["POST"]),
    Route("/api/backup/drive/token", api_backup_drive_token, methods=["POST"]),
    Route("/api/backup/drive/upload", api_backup_drive_upload, methods=["POST"]),
    Route("/api/backup/classify", api_backup_classify, methods=["POST"]),
    Route("/api/backup/runs", api_backup_record_run, methods=["POST"]),
    Route("/api/backup/runs", api_backup_list_runs, methods=["GET"]),
    Route("/api/backup/status", api_backup_status, methods=["GET"]),
    Route("/api/backup/pairing-tokens", api_backup_list_pairing_tokens, methods=["GET"]),
    Route("/api/backup/pairing-token", api_backup_create_pairing_token, methods=["POST"]),
    Route("/api/backup/pairing-token/{token_id}", api_backup_revoke_pairing_token, methods=["DELETE"]),
    Route("/api/backup/downloads", api_backup_list_downloads, methods=["GET"]),
    Route("/api/backup/downloads/{target}", api_backup_download_target, methods=["GET"]),
    Route("/api/auth/status", api_auth_status, methods=["GET"]),
    Route("/api/auth/upload-token", api_auth_upload_token, methods=["GET"]),
    Route("/api/auth/register", api_auth_register, methods=["POST"]),
    Route("/api/auth/resend-verification", api_auth_resend_verification, methods=["POST"]),
    Route("/api/auth/verify", api_auth_verify, methods=["POST"]),
    Route("/api/auth/login", api_auth_login, methods=["POST"]),
    Route("/api/auth/login/verify-2fa", api_auth_login_verify_2fa, methods=["POST"]),
    Route("/api/auth/login/resend-2fa", api_auth_login_resend_2fa, methods=["POST"]),
    Route("/api/auth/forgot-password", api_auth_forgot_password, methods=["POST"]),
    Route("/api/auth/verify-reset-code", api_auth_verify_reset_code, methods=["POST"]),
    Route("/api/auth/reset-password", api_auth_reset_password, methods=["POST"]),
    Route("/api/auth/change-password", api_auth_change_password, methods=["POST"]),
    Route("/api/auth/2fa/status", api_auth_2fa_status, methods=["GET"]),
    Route("/api/auth/2fa/setup/start", api_auth_2fa_setup_start, methods=["POST"]),
    Route("/api/auth/2fa/setup/confirm", api_auth_2fa_setup_confirm, methods=["POST"]),
    Route("/api/auth/2fa/setup/dismiss-pending", api_auth_2fa_dismiss_pending, methods=["POST"]),
    Route("/api/auth/2fa/disable", api_auth_2fa_disable, methods=["POST"]),
    Route("/api/auth/2fa/devices/revoke", api_auth_2fa_revoke_devices, methods=["POST"]),
    Route("/api/auth/logout", api_auth_logout, methods=["POST"]),
    Route("/api/history", api_history_list, methods=["GET"]),
    Route("/api/history/files/{file_id}", api_history_download_file, methods=["GET"]),
    Route("/api/history/tasks/{task_id}/bundle", api_history_download_bundle, methods=["GET"]),
    Route("/api/history/files/{file_id}", api_history_delete_file, methods=["DELETE"]),
    Route("/api/history/files/{file_id}/rename", api_history_rename_file, methods=["POST"]),
    Route("/api/history/files/{file_id}/lock", api_history_lock_file, methods=["POST"]),
    Route("/api/history/files/{file_id}/unlock", api_history_unlock_file, methods=["POST"]),
    Route("/api/history/tasks/{task_id}", api_history_delete_task, methods=["DELETE"]),
    Route("/api/share/link", api_share_create_link, methods=["POST"]),
    Route("/api/share/link/{share_id}", api_share_revoke_link, methods=["DELETE"]),
    Route("/api/share/email", api_share_email, methods=["POST"]),
    Route("/api/share/d/{token}", api_share_download, methods=["GET"]),
    Route("/api/share/v/{token}", api_vault_share_download, methods=["GET"]),
    Route("/api/vault/overview", api_vault_overview, methods=["GET"]),
    Route("/api/vault/folders", api_vault_create_folder, methods=["POST"]),
    Route("/api/vault/folders/{folder_id}", api_vault_update_folder, methods=["PATCH"]),
    Route("/api/vault/folders/{folder_id}", api_vault_delete_folder, methods=["DELETE"]),
    Route("/api/vault/files", api_vault_upload_files, methods=["POST"]),
    Route("/api/vault/files/from-retained", api_vault_from_retained, methods=["POST"]),
    Route("/api/vault/files/{file_id}", api_vault_download_file, methods=["GET"]),
    Route("/api/vault/files/{file_id}", api_vault_update_file, methods=["PATCH"]),
    Route("/api/vault/files/{file_id}", api_vault_delete_file, methods=["DELETE"]),
    Route("/api/vault/files/{file_id}/resort", api_vault_resort_file, methods=["POST"]),
    Route("/api/vault/files/{file_id}/summarize", api_vault_summarize_file, methods=["POST"]),
    Route("/api/vault/files/{file_id}/protect-pdf", api_vault_protect_pdf, methods=["POST"]),
    Route("/api/vault/files/{file_id}/lock", api_vault_lock_file, methods=["POST"]),
    Route("/api/vault/files/{file_id}/unlock", api_vault_unlock_file, methods=["POST"]),
    Route("/api/vault/files/{file_id}/qr", api_vault_qr_export, methods=["POST"]),
    Route("/api/vault/share/link", api_vault_share_create, methods=["POST"]),
    Route("/api/vault/share/link/{share_id}", api_vault_share_revoke, methods=["DELETE"]),
    Route("/api/vault/trash/empty", api_vault_empty_trash, methods=["POST"]),
    Route("/api/vault/duplicates/scan", api_vault_scan_duplicates, methods=["POST"]),
    Route("/api/vault/sort-events/{event_id}/undo", api_vault_undo_sort, methods=["POST"]),
    Route("/api/vault/zip", api_vault_zip, methods=["POST"]),
    Route("/api/vault/classify-local", api_vault_classify_local, methods=["POST"]),
    Route("/api/session", api_create_session, methods=["POST"]),
    Route("/api/session/ping", api_session_ping, methods=["POST"]),
    Route("/api/session/wipe", api_session_wipe, methods=["POST"]),
    Route("/api/session/files/rename", api_session_files_rename, methods=["POST"]),
    Route("/api/session/files/lock", api_session_files_lock, methods=["POST"]),
    Route("/api/session/files/unlock", api_session_files_unlock, methods=["POST"]),
    Route("/api/session/unlock-upload", api_session_unlock_upload, methods=["POST"]),
    WebSocketRoute("/api/ws/ticket", ws_ticket),
    Route("/api/convert", api_convert, methods=["POST"]),
    Route("/api/compress", api_compress, methods=["POST"]),
    Route("/api/expand", api_expand, methods=["POST"]),
    Route("/api/merge", api_merge, methods=["POST"]),
    Route("/api/scan-pdf", api_scan_pdf, methods=["POST"]),
    Route("/api/scanner-bridge/script", api_scanner_bridge_script, methods=["GET"]),
    Route("/api/scanner-bridge/launcher", api_scanner_bridge_launcher, methods=["GET"]),
    Route("/api/local-scanner/status", api_local_scanner_status, methods=["GET"]),
    Route("/api/local-scanner/devices", api_local_scanner_devices, methods=["GET"]),
    Route("/api/local-scanner/escl/probe", api_local_scanner_escl_probe, methods=["POST"]),
    Route("/api/local-scanner/scan", api_local_scanner_scan, methods=["POST"]),
    Route("/api/markdown", api_markdown, methods=["POST"]),
    Route("/api/download/{job_id}/{filename}", api_download, methods=["GET"]),
    Route("/api/mcp/tokens", api_mcp_list_tokens, methods=["GET"]),
    Route("/api/mcp/tokens", api_mcp_create_token, methods=["POST"]),
    Route("/api/mcp/tokens/{token_id}", api_mcp_revoke_token, methods=["DELETE"]),
    Route("/mcp", api_mcp_endpoint, methods=["GET", "POST", "DELETE", "OPTIONS"]),
    Route("/mcp-upload/{ticket}", api_mcp_ticket_upload, methods=["PUT", "POST", "OPTIONS"]),
    Route("/mcp-download/{token}/{filename}", api_mcp_export_download, methods=["GET", "HEAD", "OPTIONS"]),
    Route("/.well-known/oauth-protected-resource", oauth_protected_resource_metadata, methods=["GET", "OPTIONS"]),
    Route("/.well-known/oauth-protected-resource/mcp", oauth_protected_resource_metadata, methods=["GET", "OPTIONS"]),
    Route("/.well-known/oauth-authorization-server", oauth_authorization_server_metadata, methods=["GET", "OPTIONS"]),
    Route("/oauth/register", oauth_register_endpoint, methods=["POST", "OPTIONS"]),
    Route("/oauth/authorize", oauth_authorize_endpoint, methods=["GET", "POST"]),
    Route("/oauth/token", oauth_token_endpoint, methods=["POST", "OPTIONS"]),
    Mount("/static", app=StaticFiles(directory=str(STATIC_DIR)), name="static"),
]


class _SecurityMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request, call_next):
        path = request.url.path
        if path == "/healthz" and request.method == "GET":
            return await call_next(request)

        host_hdr = request.headers.get("host", "")
        hostname = _extract_hostname(host_hdr)
        if hostname not in runtime.allowed_hostnames:
            return JSONResponse({"error": "Blocked untrusted Host header."}, status_code=403)

        if path.startswith("/mcp-upload/") or path.startswith("/mcp-download/") or path in (
            "/mcp",
            "/.well-known/oauth-protected-resource",
            "/.well-known/oauth-protected-resource/mcp",
            "/.well-known/oauth-authorization-server",
            "/oauth/register",
            "/oauth/authorize",
            "/oauth/token",
        ):
            response = await call_next(request)
            response.headers.setdefault("X-Frame-Options", "DENY")
            response.headers.setdefault("X-Content-Type-Options", "nosniff")
            response.headers.setdefault("Referrer-Policy", "no-referrer")
            if _is_https_request(request):
                response.headers.setdefault("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
            return response

        origin = request.headers.get("origin", "").strip()
        is_direct_cors = _is_direct_cors_path(path)
        allowed_ext_origin = bool(origin and _is_allowed_external_origin(origin))

        if request.method == "OPTIONS" and is_direct_cors:
            if not allowed_ext_origin:
                return JSONResponse({"error": "Cross-origin preflight blocked."}, status_code=403)
            preflight = Response(status_code=204)
            _apply_cors_headers(preflight, origin)
            return preflight

        is_public_backup_get = request.method == "GET" and (
            path == "/api/backup/drive/callback"
            or path == "/api/backup/downloads"
            or path.startswith("/api/backup/downloads/")
        )
        if path.startswith("/api/") and not (
            ((path.startswith("/api/share/d/") or path.startswith("/api/share/v/")) and request.method == "GET")
            or is_public_backup_get
        ):
            sec_fetch = request.headers.get("sec-fetch-site", "").strip().lower()
            if sec_fetch and sec_fetch != "same-origin":
                if not (is_direct_cors and allowed_ext_origin):
                    return JSONResponse({"error": "Cross-site API request blocked."}, status_code=403)

            if origin:
                if not _is_same_or_allowed_origin(origin, host_hdr):
                    return JSONResponse({"error": "Cross-origin API request blocked."}, status_code=403)
            else:
                referer = request.headers.get("referer", "").strip()
                if referer and not _is_same_or_allowed_origin(referer, host_hdr):
                    return JSONResponse({"error": "Cross-site Referer blocked."}, status_code=403)

            if path != "/api/session/wipe":
                if request.headers.get("x-requested-with", "") != "LocalFileStudio":
                    return JSONResponse({"error": "Missing required client header."}, status_code=403)

        response = await call_next(request)
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Cross-Origin-Opener-Policy"] = "same-origin"
        response.headers["Cross-Origin-Resource-Policy"] = "same-origin"
        if is_direct_cors and allowed_ext_origin:
            _apply_cors_headers(response, origin)
        response.headers["Permissions-Policy"] = "camera=(self), microphone=(), geolocation=(self), web-share=(self), clipboard-write=(self), usb=(self), bluetooth=(self), serial=(self)"
        response.headers["Content-Security-Policy"] = (
            f"default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' blob: data:; "
            f"media-src 'self' blob:; frame-src 'self' blob:; "
            f"connect-src 'self' ws://{host_hdr} wss://{host_hdr} http://127.0.0.1:8766 http://localhost:8766; object-src 'none'; "
            "base-uri 'self'; form-action 'self'; frame-ancestors 'none'"
        )
        if _is_https_request(request):
            response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
        if path == "/" or path.startswith("/static/") or path.startswith("/api/"):
            if path == "/static/sw.js":
                response.headers["Service-Worker-Allowed"] = "/"
                response.headers["Cache-Control"] = "no-cache"
            elif path.startswith("/api/backup/downloads/") and response.status_code == 200:
                response.headers.setdefault("Cache-Control", "public, max-age=300")
            else:
                response.headers["Cache-Control"] = "no-store, no-cache, must-revalidate, max-age=0"
                response.headers["Pragma"] = "no-cache"
        return response


@asynccontextmanager
async def _lifespan(app_instance):
    wipe_all_jobs_on_disk()
    runtime.reaper_stop.clear()

    def _warmup_db() -> None:
        if runtime.reaper_stop.is_set():
            return
        t0 = time.perf_counter()
        try:
            runtime.db.init_schema()
            runtime.auth_service.purge_expired()
            print(f"[STARTUP] Database warmup finished in {(time.perf_counter() - t0) * 1000.0:.1f}ms", flush=True)
        except Exception as exc:
            print(f"[WARN] Database startup init skipped/deferred: {exc}", flush=True)

    warmup_thread: threading.Thread | None = None
    if runtime.db.backend == "postgres":
        # Non-blocking warmup so /healthz and /api/health respond immediately on cold boot
        warmup_thread = threading.Thread(target=_warmup_db, name="db-warmup", daemon=True)
        warmup_thread.start()
    else:
        _warmup_db()

    reaper = threading.Thread(target=_reaper_loop, name="session-reaper", daemon=True)
    reaper.start()
    try:
        yield
    finally:
        runtime.reaper_stop.set()
        reaper.join(timeout=2.0)
        if warmup_thread is not None:
            warmup_thread.join(timeout=2.0)
        with runtime.sessions_lock:
            sids = list(runtime.sessions.keys())
        for sid in sids:
            _wipe_session(sid)
        wipe_all_jobs_on_disk()
        vault_storage = getattr(runtime.vault_service, "storage", None)
        s3_client = getattr(vault_storage, "s3_client", None)
        if s3_client is not None and hasattr(s3_client, "close"):
            try:
                s3_client.close()
            except Exception:
                pass
        if runtime.db.backend == "postgres" and hasattr(runtime.db, "close_pool"):
            runtime.db.close_pool()


app = Starlette(debug=False, routes=routes, lifespan=_lifespan)
app.add_middleware(_SecurityMiddleware)


def find_available_port(host: str, preferred: int = 8765) -> int:
    for port in range(preferred, preferred + 20):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            if s.connect_ex(("127.0.0.1", port)) != 0:
                return port
    return preferred


def get_lan_ipv4_addresses() -> list[str]:
    ips: list[str] = []
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect(("10.255.255.255", 1))
            primary = s.getsockname()[0]
            if primary and not primary.startswith("127."):
                ips.append(primary)
    except OSError:
        pass
    try:
        for info in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET):
            addr = info[4][0]
            if addr and not addr.startswith("127.") and addr not in ips:
                ips.append(addr)
    except OSError:
        pass
    return ips


if __name__ == "__main__":
    import webbrowser

    if sys.stdout is None or sys.stderr is None:
        log_f = open(APP_DIR / "server.log", "a", encoding="utf-8", buffering=1)
        if sys.stdout is None:
            sys.stdout = log_f
        if sys.stderr is None:
            sys.stderr = log_f

    parser = argparse.ArgumentParser(description="Local Offline File Converter & Compressor")
    parser.add_argument("--host", default="127.0.0.1", help="Bind host (127.0.0.1 for local-only, 0.0.0.0 for LAN)")
    parser.add_argument("--port", type=int, default=0, help="Port (0 auto-selects starting from 8765)")
    parser.add_argument("--open-browser", action="store_true", help="Open the local UI automatically in default browser")
    args = parser.parse_args()

    chosen_port = args.port if args.port > 0 else find_available_port(args.host, 8765)
    url = f"http://127.0.0.1:{chosen_port}"
    print(f"LOCAL FILE CONVERTER RUNNING AT {url} (OFFLINE MODE)", flush=True)
    if args.host == "0.0.0.0":
        lan_ips = get_lan_ipv4_addresses()
        runtime.allowed_hostnames.update(ip.lower() for ip in lan_ips)
        if lan_ips:
            primary_url = f"http://{lan_ips[0]}:{chosen_port}"
            print("LAN LINKS (for phone / other devices on same Wi-Fi):", flush=True)
            for ip in lan_ips:
                print(f"  -> http://{ip}:{chosen_port}", flush=True)
            try:
                (APP_DIR / "Phone-Link.txt").write_text(primary_url + "\n", encoding="utf-8")
                (APP_DIR / "Phone-Link.url").write_text(f"[InternetShortcut]\nURL={primary_url}\n", encoding="utf-8")
            except OSError:
                pass
    if args.open_browser:
        threading.Timer(1.2, lambda: webbrowser.open(url)).start()
    uvicorn.run(
        app,
        host=args.host,
        port=chosen_port,
        log_level="warning",
        access_log=False,
        server_header=False,
        use_colors=False,
    )
