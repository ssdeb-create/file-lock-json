from __future__ import annotations

from pathlib import Path
from typing import Any

from starlette.concurrency import run_in_threadpool
from starlette.datastructures import UploadFile
from starlette.responses import JSONResponse, RedirectResponse, Response, StreamingResponse

from backup_service import (
    BackupError,
    BackupService,
    MAX_DRIVE_UPLOAD_BYTES,
    _append_query,
)
from lfc_core.config import runtime
from lfc_core.security import (
    check_rate_limit,
    get_authenticated_user,
    get_base_url,
    get_client_ip,
    is_https_request,
)


def _get_backup_service() -> BackupService:
    svc = getattr(runtime, "backup_service", None)
    master = getattr(runtime.auth_service, "_master_secret_bytes", b"") if runtime.auth_service is not None else b""
    if isinstance(svc, BackupService) and svc.db is runtime.db and svc.master_secret == bytes(master or b""):
        return svc
    svc = BackupService(runtime.app_dir, runtime.db, master)
    runtime.backup_service = svc
    return svc


def _request_origin(request) -> str:
    host_hdr = request.headers.get("host", "127.0.0.1:8765").strip()
    scheme = "https" if is_https_request(request) else "http"
    return f"{scheme}://{host_hdr}".rstrip("/")


def _extract_bearer_token(request) -> str:
    auth_hdr = request.headers.get("authorization", "").strip()
    if auth_hdr.lower().startswith("bearer "):
        return auth_hdr[7:].strip()
    return ""


def get_backup_authenticated_user(request) -> dict[str, Any] | None:
    """Accepts signed-in browser cookie (`lfc_auth`), `Bearer lfc_bak_...`, or `Bearer lfc_mcp_...`."""
    user = get_authenticated_user(request)
    if user is not None:
        return user
    bearer = _extract_bearer_token(request)
    if not bearer:
        return None
    if bearer.startswith("lfc_bak_"):
        return _get_backup_service().resolve_user_by_backup_token(bearer)
    if bearer.startswith("lfc_mcp_") and runtime.auth_service is not None:
        return runtime.auth_service.get_user_by_mcp_token(bearer)
    return None


def _error_json(exc: BackupError) -> JSONResponse:
    body: dict[str, Any] = {"error": exc.message, "code": exc.code}
    for k, v in exc.extra.items():
        if k != "returnUrl":
            body[k] = v
    return JSONResponse(body, status_code=exc.status_code)


async def _read_json_dict(request) -> dict[str, Any]:
    body = await request.json()
    if not isinstance(body, dict):
        raise BackupError("JSON object expected.", 400, "invalid_json")
    return body


def _prefers_html(request) -> bool:
    accept = (request.headers.get("accept") or "").lower()
    return "text/html" in accept and "application/json" not in accept


async def api_backup_get_settings(request):
    user = await run_in_threadpool(get_backup_authenticated_user, request)
    if not user:
        return JSONResponse({"error": "Sign in required.", "code": "unauthorized"}, status_code=401)
    try:
        res = await run_in_threadpool(_get_backup_service().get_settings, user)
        return JSONResponse(res)
    except BackupError as exc:
        return _error_json(exc)


async def api_backup_update_settings(request):
    user = await run_in_threadpool(get_backup_authenticated_user, request)
    if not user:
        return JSONResponse({"error": "Sign in required.", "code": "unauthorized"}, status_code=401)
    try:
        payload = await _read_json_dict(request)
        res = await run_in_threadpool(_get_backup_service().update_settings, user, payload)
        return JSONResponse(res)
    except BackupError as exc:
        return _error_json(exc)
    except ValueError:
        return JSONResponse({"error": "Invalid JSON body.", "code": "invalid_json"}, status_code=400)


async def api_backup_drive_status(request):
    user = await run_in_threadpool(get_backup_authenticated_user, request)
    if not user:
        return JSONResponse({"error": "Sign in required.", "code": "unauthorized"}, status_code=401)
    try:
        res = await run_in_threadpool(_get_backup_service().get_drive_status, user)
        return JSONResponse(res)
    except BackupError as exc:
        return _error_json(exc)


async def api_backup_drive_connect(request):
    user = await run_in_threadpool(get_backup_authenticated_user, request)
    if not user:
        return JSONResponse({"error": "Sign in required.", "code": "unauthorized"}, status_code=401)
    client_ip = get_client_ip(request)
    if not check_rate_limit(client_ip, "backup_drive_connect", 20, 300.0):
        return JSONResponse({"error": "Too many Drive connect attempts.", "code": "rate_limited"}, status_code=429)
    try:
        redirect_after = ""
        raw_body = await request.body()
        if raw_body.strip():
            body = await _read_json_dict(request)
            redirect_after = str(body.get("redirectAfter") or "")
        origin = _request_origin(request)
        res = await run_in_threadpool(
            lambda: _get_backup_service().start_drive_connect(user, origin, redirect_after=redirect_after)
        )
        return JSONResponse(res)
    except BackupError as exc:
        return _error_json(exc)
    except ValueError:
        return JSONResponse({"error": "Invalid JSON body.", "code": "invalid_json"}, status_code=400)


async def api_backup_drive_callback(request):
    code = request.query_params.get("code", "").strip()
    state = request.query_params.get("state", "").strip()
    oauth_error = request.query_params.get("error", "").strip()
    session_user = await run_in_threadpool(get_authenticated_user, request)
    try:
        res, return_url = await run_in_threadpool(
            lambda: _get_backup_service().complete_drive_callback(
                code=code,
                state=state,
                oauth_error=oauth_error,
                session_user=session_user,
            )
        )
        if _prefers_html(request) and return_url:
            return RedirectResponse(
                url=_append_query(return_url, {"backup_drive": "connected"}),
                status_code=302,
            )
        return JSONResponse(res)
    except BackupError as exc:
        return_url = str(exc.extra.get("returnUrl") or "")
        if _prefers_html(request) and return_url:
            return RedirectResponse(
                url=_append_query(return_url, {"backup_drive": "error", "reason": exc.code}),
                status_code=302,
            )
        return _error_json(exc)


async def api_backup_drive_disconnect(request):
    user = await run_in_threadpool(get_backup_authenticated_user, request)
    if not user:
        return JSONResponse({"error": "Sign in required.", "code": "unauthorized"}, status_code=401)
    try:
        res = await run_in_threadpool(_get_backup_service().disconnect_drive, user)
        return JSONResponse(res)
    except BackupError as exc:
        return _error_json(exc)


async def api_backup_drive_token(request):
    user = await run_in_threadpool(get_backup_authenticated_user, request)
    if not user:
        return JSONResponse({"error": "Sign in required.", "code": "unauthorized"}, status_code=401)
    client_ip = get_client_ip(request)
    if not check_rate_limit(client_ip, "backup_drive_token", 60, 60.0):
        return JSONResponse({"error": "Too many token requests.", "code": "rate_limited"}, status_code=429)
    try:
        res = await run_in_threadpool(_get_backup_service().get_valid_drive_token, user)
        return JSONResponse(res)
    except BackupError as exc:
        return _error_json(exc)


async def api_backup_drive_upload(request):
    user = await run_in_threadpool(get_backup_authenticated_user, request)
    if not user:
        return JSONResponse({"error": "Sign in required.", "code": "unauthorized"}, status_code=401)
    client_ip = get_client_ip(request)
    if not check_rate_limit(client_ip, "backup_drive_upload", 60, 60.0):
        return JSONResponse({"error": "Too many uploads. Please wait.", "code": "rate_limited"}, status_code=429)
    upload: UploadFile | None = None
    try:
        form = await request.form()
        cand = form.get("file")
        if not isinstance(cand, UploadFile):
            return JSONResponse({"error": "Multipart 'file' field is required.", "code": "missing_file"}, status_code=400)
        upload = cand
        relative_path = str(form.get("relativePath") or form.get("relative_path") or upload.filename or "").strip()
        mime_type = str(form.get("mimeType") or form.get("mime_type") or upload.content_type or "").strip()
        chunks: list[bytes] = []
        total = 0
        while True:
            chunk = await upload.read(1024 * 1024)
            if not chunk:
                break
            total += len(chunk)
            if total > MAX_DRIVE_UPLOAD_BYTES:
                return JSONResponse(
                    {"error": f"File exceeds {MAX_DRIVE_UPLOAD_BYTES // (1024 * 1024)} MB limit.", "code": "file_too_large"},
                    status_code=413,
                )
            chunks.append(chunk)
        file_bytes = b"".join(chunks)
        chunks.clear()
        res = await run_in_threadpool(
            lambda: _get_backup_service().upload_file_to_drive(
                user,
                relative_path=relative_path,
                file_bytes=file_bytes,
                mime_type=mime_type,
            )
        )
        return JSONResponse(res)
    except BackupError as exc:
        return _error_json(exc)
    except Exception:
        return JSONResponse({"error": "Drive upload failed.", "code": "drive_upload_error"}, status_code=400)
    finally:
        if upload is not None:
            try:
                await upload.close()
            except Exception:
                pass


async def api_backup_classify(request):
    user = await run_in_threadpool(get_backup_authenticated_user, request)
    if not user:
        return JSONResponse({"error": "Sign in required.", "code": "unauthorized"}, status_code=401)
    client_ip = get_client_ip(request)
    if not check_rate_limit(client_ip, "backup_classify", 120, 60.0):
        return JSONResponse({"error": "Too many classification requests.", "code": "rate_limited"}, status_code=429)
    try:
        payload = await _read_json_dict(request)
        res = await run_in_threadpool(_get_backup_service().classify_backup_file, user, payload)
        return JSONResponse(res)
    except BackupError as exc:
        return _error_json(exc)
    except ValueError:
        return JSONResponse({"error": "Invalid JSON body.", "code": "invalid_json"}, status_code=400)


async def api_backup_record_run(request):
    user = await run_in_threadpool(get_backup_authenticated_user, request)
    if not user:
        return JSONResponse({"error": "Sign in required.", "code": "unauthorized"}, status_code=401)
    try:
        payload = await _read_json_dict(request)
        res = await run_in_threadpool(_get_backup_service().record_run, user, payload)
        return JSONResponse(res)
    except BackupError as exc:
        return _error_json(exc)
    except ValueError:
        return JSONResponse({"error": "Invalid JSON body.", "code": "invalid_json"}, status_code=400)


async def api_backup_list_runs(request):
    user = await run_in_threadpool(get_backup_authenticated_user, request)
    if not user:
        return JSONResponse({"error": "Sign in required.", "code": "unauthorized"}, status_code=401)
    try:
        raw_lim = request.query_params.get("limit", "25")
        limit = int(raw_lim) if raw_lim.isdigit() else 25
        device_type = request.query_params.get("deviceType", "")
        runs = await run_in_threadpool(
            lambda: _get_backup_service().list_runs(user, limit=limit, device_type=device_type)
        )
        return JSONResponse({"runs": runs})
    except BackupError as exc:
        return _error_json(exc)


async def api_backup_status(request):
    user = await run_in_threadpool(get_backup_authenticated_user, request)
    if not user:
        return JSONResponse({"error": "Sign in required.", "code": "unauthorized"}, status_code=401)
    try:
        res = await run_in_threadpool(_get_backup_service().get_combined_status, user)
        return JSONResponse(res)
    except BackupError as exc:
        return _error_json(exc)


async def api_backup_list_pairing_tokens(request):
    user = await run_in_threadpool(get_backup_authenticated_user, request)
    if not user:
        return JSONResponse({"error": "Sign in required.", "code": "unauthorized"}, status_code=401)
    tokens = await run_in_threadpool(_get_backup_service().list_pairing_tokens, user)
    return JSONResponse({"tokens": tokens})


async def api_backup_create_pairing_token(request):
    user = await run_in_threadpool(get_backup_authenticated_user, request)
    if not user:
        return JSONResponse({"error": "Sign in required.", "code": "unauthorized"}, status_code=401)
    client_ip = get_client_ip(request)
    if not check_rate_limit(client_ip, "backup_pairing_create", 20, 300.0):
        return JSONResponse({"error": "Too many pairing token requests.", "code": "rate_limited"}, status_code=429)
    try:
        payload = await _read_json_dict(request)
        label = str(payload.get("label") or "Backup Device")
        device_type = str(payload.get("deviceType") or "pc-win11")
        expires_days = 180 if payload.get("expiresInDays") is None else payload.get("expiresInDays")
        backend_url = get_base_url(request)
        tok = await run_in_threadpool(
            lambda: _get_backup_service().create_pairing_token(
                user,
                label=label,
                device_type=device_type,
                expires_in_days=expires_days,
                backend_url=backend_url,
            )
        )
        return JSONResponse(tok)
    except BackupError as exc:
        return _error_json(exc)
    except ValueError:
        return JSONResponse({"error": "Invalid JSON body.", "code": "invalid_json"}, status_code=400)


async def api_backup_revoke_pairing_token(request):
    user = await run_in_threadpool(get_backup_authenticated_user, request)
    if not user:
        return JSONResponse({"error": "Sign in required.", "code": "unauthorized"}, status_code=401)
    token_id = request.path_params["token_id"]
    revoked = await run_in_threadpool(_get_backup_service().revoke_pairing_token, user, token_id)
    if not revoked:
        return JSONResponse({"error": "Pairing token not found.", "code": "not_found"}, status_code=404)
    return JSONResponse({"revoked": True})


async def api_backup_list_downloads(request):
    res = await run_in_threadpool(_get_backup_service().list_downloads)
    return JSONResponse(res)


async def api_backup_download_target(request):
    target = request.path_params["target"]
    try:
        resolved = await run_in_threadpool(_get_backup_service().resolve_download_target, target)
    except BackupError as exc:
        return _error_json(exc)
    if resolved["mode"] == "redirect":
        return RedirectResponse(url=resolved["url"], status_code=302)
    artifact_path: Path = resolved["path"]

    def _stream_file():
        with open(artifact_path, "rb") as fh:
            while True:
                chunk = fh.read(262_144)
                if not chunk:
                    break
                yield chunk

    return StreamingResponse(
        _stream_file(),
        media_type=resolved["mediaType"],
        headers={
            "Content-Length": str(resolved["size"]),
            "Content-Disposition": f'attachment; filename="{resolved["filename"]}"',
            "X-Content-Type-Options": "nosniff",
            "X-File-SHA256": resolved["sha256"],
            "Cache-Control": "public, max-age=300",
        },
    )


async def pwa_manifest(request):
    manifest_path = runtime.static_dir / "manifest.webmanifest"
    if not manifest_path.is_file():
        return JSONResponse({"error": "Manifest not found."}, status_code=404)
    data = await run_in_threadpool(manifest_path.read_bytes)
    return Response(
        content=data,
        media_type="application/manifest+json",
        headers={"Cache-Control": "public, max-age=3600"},
    )


async def pwa_service_worker(request):
    sw_path = runtime.static_dir / "sw.js"
    if not sw_path.is_file():
        return JSONResponse({"error": "Service worker not found."}, status_code=404)
    data = await run_in_threadpool(sw_path.read_bytes)
    return Response(
        content=data,
        media_type="application/javascript; charset=utf-8",
        headers={
            "Service-Worker-Allowed": "/",
            "Cache-Control": "no-cache",
        },
    )
