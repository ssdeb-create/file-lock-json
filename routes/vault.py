from __future__ import annotations

import io
import tempfile
import urllib.parse
from pathlib import Path
from typing import Any

from starlette.background import BackgroundTask
from starlette.concurrency import run_in_threadpool
from starlette.datastructures import UploadFile
from starlette.responses import JSONResponse, Response, StreamingResponse

import ai_sorter
from auth_service import AuthError
from lfc_core.config import MAX_UPLOAD_FILES, runtime
from lfc_core.naming import sanitize_filename
from lfc_core.security import (
    check_rate_limit,
    get_authenticated_user,
    get_base_url,
    get_client_ip,
    get_job_authenticated_user,
    validate_upload_content,
)
from lfc_core.shred import secure_delete_dir
from vault_service import MAX_VAULT_FILE_BYTES, VaultError

try:
    import segno
except ImportError:
    segno = None  # type: ignore[assignment]

SAFE_INLINE_MIMES = {
    "image/png", "image/jpeg", "image/jpg", "image/webp", "image/gif",
    "application/pdf", "text/plain", "text/markdown", "text/csv",
    "audio/mpeg", "audio/wav", "audio/ogg", "audio/mp4",
    "video/mp4", "video/webm",
}
TEXT_PREVIEW_EXTS = {
    ".txt", ".md", ".markdown", ".csv", ".tsv", ".json", ".yaml", ".yml",
    ".toml", ".log", ".ini", ".cfg", ".xml", ".html", ".htm", ".css",
    ".js", ".jsx", ".ts", ".tsx", ".mjs", ".py", ".rb", ".go", ".rs",
    ".java", ".c", ".h", ".cpp", ".hpp", ".cs", ".sh", ".ps1", ".sql",
}


def vault_require_user(request) -> dict[str, Any] | None:
    return get_authenticated_user(request)


async def api_vault_overview(request):
    user = await run_in_threadpool(vault_require_user, request)
    if not user:
        return JSONResponse({"error": "Sign in required."}, status_code=401)
    try:
        overview = await run_in_threadpool(runtime.vault_service.get_overview, user["id"])
        overview["vault_ready"] = runtime.vault_service.is_ready()
        return JSONResponse(overview)
    except VaultError as exc:
        return JSONResponse({"error": exc.message, "code": exc.code}, status_code=exc.status_code)
    except Exception as exc:
        return JSONResponse({"error": f"Could not load Vault: {exc}"}, status_code=500)


async def api_vault_create_folder(request):
    user = await run_in_threadpool(vault_require_user, request)
    if not user:
        return JSONResponse({"error": "Sign in required."}, status_code=401)
    try:
        body = await request.json()
        folder = await run_in_threadpool(
            runtime.vault_service.create_folder,
            user["id"],
            str(body.get("name", "")),
            str(body.get("description", "")),
            str(body.get("color", "")),
        )
        return JSONResponse({"folder": folder})
    except VaultError as exc:
        return JSONResponse({"error": exc.message, "code": exc.code}, status_code=exc.status_code)
    except Exception as exc:
        return JSONResponse({"error": f"Could not create folder: {exc}"}, status_code=400)


async def api_vault_update_folder(request):
    user = await run_in_threadpool(vault_require_user, request)
    if not user:
        return JSONResponse({"error": "Sign in required."}, status_code=401)
    fid = request.path_params["folder_id"]
    try:
        body = await request.json()
        folder = await run_in_threadpool(
            lambda: runtime.vault_service.update_folder(
                user["id"],
                fid,
                name=body.get("name") if "name" in body else None,
                description=body.get("description") if "description" in body else None,
                color=body.get("color") if "color" in body else None,
            )
        )
        return JSONResponse({"folder": folder})
    except VaultError as exc:
        return JSONResponse({"error": exc.message, "code": exc.code}, status_code=exc.status_code)
    except Exception as exc:
        return JSONResponse({"error": f"Could not update folder: {exc}"}, status_code=400)


async def api_vault_delete_folder(request):
    user = await run_in_threadpool(vault_require_user, request)
    if not user:
        return JSONResponse({"error": "Sign in required."}, status_code=401)
    fid = request.path_params["folder_id"]
    deleted = await run_in_threadpool(runtime.vault_service.delete_folder, user["id"], fid)
    if not deleted:
        return JSONResponse({"error": "Folder not found."}, status_code=404)
    return JSONResponse({"deleted": True})


async def api_vault_upload_files(request):
    user = await run_in_threadpool(get_job_authenticated_user, request)
    if not user:
        return JSONResponse({"error": "Sign in required."}, status_code=401)
    client_ip = get_client_ip(request)
    if not check_rate_limit(client_ip, "vault_upload", 60, 60.0):
        return JSONResponse({"error": "Too many uploads. Please wait a moment."}, status_code=429)
    try:
        form = await request.form()
        uploads = [v for k, v in form.multi_items() if k == "files" and isinstance(v, UploadFile)]
        if not uploads:
            return JSONResponse({"error": "Please select at least one file to upload."}, status_code=400)
        if len(uploads) > MAX_UPLOAD_FILES:
            for uf in uploads:
                try:
                    await uf.close()
                except Exception:
                    pass
            return JSONResponse({"error": f"Upload up to {MAX_UPLOAD_FILES} files at a time."}, status_code=400)
        target_folder_id = str(form.get("folder_id", "") or "").strip() or None
        new_folder_name = str(form.get("new_folder_name", "") or "").strip() or None
        auto_sort = str(form.get("auto_sort", "true")).strip().lower() != "false"
        source = str(form.get("source", "upload") or "upload").strip().lower()[:32]
        if source in {"protected", "unlocked"} or source not in {
            "upload", "tool", "scan", "camera", "scanner", "markdown", "history", "local", "import", "cli"
        }:
            source = "upload"

        folders_cache = await run_in_threadpool(runtime.vault_service.list_folders, user["id"])
        results: list[dict[str, Any]] = []
        errors: list[dict[str, str]] = []
        try:
            for uf in uploads:
                chunks: list[bytes] = []
                total_len = 0
                exceeded = False
                while True:
                    chunk = await uf.read(1024 * 1024)
                    if not chunk:
                        break
                    total_len += len(chunk)
                    if total_len > MAX_VAULT_FILE_BYTES:
                        exceeded = True
                        break
                    chunks.append(chunk)
                fname = uf.filename or "file"
                if exceeded:
                    chunks.clear()
                    errors.append({"file": fname, "error": f"Exceeds {MAX_VAULT_FILE_BYTES // (1024 * 1024)} MB Vault limit."})
                    continue
                content = b"".join(chunks)
                chunks.clear()
                try:
                    safe_fn = sanitize_filename(fname)
                    await run_in_threadpool(
                        validate_upload_content, safe_fn, Path(safe_fn).suffix.lower(), content
                    )
                    res = await run_in_threadpool(
                        lambda fn=fname, ct=content, mt=(uf.content_type or ""): runtime.vault_service.ingest_file(
                            user["id"],
                            fn,
                            ct,
                            mime_type=mt,
                            source=source,
                            target_folder_id=target_folder_id,
                            new_folder_name=new_folder_name,
                            auto_sort=auto_sort,
                            existing_folders=folders_cache,
                        )
                    )
                    results.append(res)
                except VaultError as exc:
                    errors.append({"file": fname, "error": exc.message})
                except ValueError as exc:
                    errors.append({"file": fname, "error": str(exc)})
                except Exception as exc:
                    print(f"[VAULT_UPLOAD_ERR] {fname}: {exc}", flush=True)
                    errors.append({"file": fname, "error": "Could not store uploaded file."})
                finally:
                    del content
        finally:
            for uf in uploads:
                try:
                    await uf.close()
                except Exception:
                    pass

        status = 200 if results else 400
        return JSONResponse({"results": results, "errors": errors}, status_code=status)
    except Exception:
        return JSONResponse({"error": "Upload failed."}, status_code=400)


async def api_vault_from_retained(request):
    user = await run_in_threadpool(vault_require_user, request)
    if not user:
        return JSONResponse({"error": "Sign in required."}, status_code=401)
    try:
        body = await request.json()
        retained_id = str(body.get("retained_file_id", "")).strip()
        if not retained_id:
            return JSONResponse({"error": "Missing retained_file_id."}, status_code=400)
        folder_id = str(body.get("folder_id", "") or "").strip() or None
        new_folder_name = str(body.get("new_folder_name", "") or "").strip() or None
        auto_sort = bool(body.get("auto_sort", not folder_id and not new_folder_name))
        source = str(body.get("source", "tool") or "tool").strip().lower()[:32]
        if source in {"protected", "unlocked"} or source not in {
            "upload", "tool", "scan", "camera", "scanner", "markdown", "history", "local", "import", "cli"
        }:
            source = "tool"
        fname, pt = await run_in_threadpool(runtime.auth_service.decrypt_retained_file, user["id"], retained_id)
        res = await run_in_threadpool(
            lambda: runtime.vault_service.ingest_file(
                user["id"],
                fname,
                pt,
                source=source,
                target_folder_id=folder_id,
                new_folder_name=new_folder_name,
                auto_sort=auto_sort,
            )
        )
        return JSONResponse(res)
    except AuthError as exc:
        return JSONResponse({"error": exc.message, "code": exc.code}, status_code=exc.status_code)
    except VaultError as exc:
        return JSONResponse({"error": exc.message, "code": exc.code}, status_code=exc.status_code)
    except Exception as exc:
        return JSONResponse({"error": f"Could not save file to Vault: {exc}"}, status_code=400)


async def api_vault_download_file(request):
    user = await run_in_threadpool(vault_require_user, request)
    if not user:
        return JSONResponse({"error": "Sign in required."}, status_code=401)
    file_id = request.path_params["file_id"]
    inline = request.query_params.get("inline", "") == "1"
    try:
        meta, pt = await run_in_threadpool(runtime.vault_service.read_file_bytes, user["id"], file_id)
        safe_dl = sanitize_filename(meta["name"])
        ext = Path(meta["name"]).suffix.lower()
        mime = (meta["mime_type"] or "application/octet-stream").lower()
        if inline:
            if ext in TEXT_PREVIEW_EXTS or mime in {"application/json", "application/xml"}:
                resp_mime = "text/plain; charset=utf-8"
                disp = "inline"
            elif mime in SAFE_INLINE_MIMES:
                resp_mime = mime
                disp = "inline"
            else:
                resp_mime = "application/octet-stream"
                disp = "attachment"
        else:
            resp_mime = "application/octet-stream"
            disp = "attachment"
        return Response(
            content=pt,
            media_type=resp_mime,
            headers={
                "Content-Disposition": f'{disp}; filename="{safe_dl}"',
                "Cache-Control": "no-store, no-cache, must-revalidate, max-age=0",
                "X-Content-Type-Options": "nosniff",
            },
        )
    except VaultError as exc:
        return JSONResponse({"error": exc.message, "code": exc.code}, status_code=exc.status_code)
    except Exception as exc:
        return JSONResponse({"error": f"Could not read file: {exc}"}, status_code=500)


async def api_vault_update_file(request):
    user = await run_in_threadpool(vault_require_user, request)
    if not user:
        return JSONResponse({"error": "Sign in required."}, status_code=401)
    file_id = request.path_params["file_id"]
    try:
        body = await request.json()
        if not isinstance(body, dict):
            return JSONResponse({"error": "JSON object expected."}, status_code=400)
        starred_val: bool | None = None
        if "starred" in body and body["starred"] is not None:
            if not isinstance(body["starred"], bool):
                return JSONResponse({"error": "'starred' must be a boolean."}, status_code=400)
            starred_val = body["starred"]
        trashed_val: bool | None = None
        if "trashed" in body and body["trashed"] is not None:
            if not isinstance(body["trashed"], bool):
                return JSONResponse({"error": "'trashed' must be a boolean."}, status_code=400)
            trashed_val = body["trashed"]
        updated = await run_in_threadpool(
            lambda: runtime.vault_service.update_file(
                user["id"],
                file_id,
                name=body.get("name") if "name" in body else None,
                folder_id=body.get("folder_id") if "folder_id" in body else "__UNCHANGED__",
                new_folder_name=body.get("new_folder_name") if "new_folder_name" in body else None,
                starred=starred_val,
                trashed=trashed_val,
                restore_duplicate=bool(body.get("restore_duplicate", False)),
            )
        )
        return JSONResponse({"file": updated})
    except VaultError as exc:
        return JSONResponse({"error": exc.message, "code": exc.code}, status_code=exc.status_code)
    except Exception as exc:
        return JSONResponse({"error": f"Could not update file: {exc}"}, status_code=400)


async def api_vault_delete_file(request):
    user = await run_in_threadpool(vault_require_user, request)
    if not user:
        return JSONResponse({"error": "Sign in required."}, status_code=401)
    file_id = request.path_params["file_id"]
    deleted = await run_in_threadpool(runtime.vault_service.delete_file_forever, user["id"], file_id)
    if not deleted:
        return JSONResponse({"error": "Vault file not found."}, status_code=404)
    return JSONResponse({"deleted": True})


async def api_vault_resort_file(request):
    user = await run_in_threadpool(get_job_authenticated_user, request)
    if not user:
        return JSONResponse({"error": "Sign in required."}, status_code=401)
    file_id = request.path_params["file_id"]
    try:
        res = await run_in_threadpool(runtime.vault_service.resort_file, user["id"], file_id)
        return JSONResponse(res)
    except VaultError as exc:
        return JSONResponse({"error": exc.message, "code": exc.code}, status_code=exc.status_code)
    except Exception:
        return JSONResponse({"error": "Re-sort failed."}, status_code=500)


async def api_vault_summarize_file(request):
    user = await run_in_threadpool(get_job_authenticated_user, request)
    if not user:
        return JSONResponse({"error": "Sign in required."}, status_code=401)
    file_id = request.path_params["file_id"]
    try:
        res = await run_in_threadpool(runtime.vault_service.summarize_vault_file, user["id"], file_id)
        return JSONResponse(res)
    except VaultError as exc:
        return JSONResponse({"error": exc.message, "code": exc.code}, status_code=exc.status_code)
    except Exception:
        return JSONResponse({"error": "Summary failed."}, status_code=500)


async def api_vault_protect_pdf(request):
    user = await run_in_threadpool(vault_require_user, request)
    if not user:
        return JSONResponse({"error": "Sign in required."}, status_code=401)
    file_id = request.path_params["file_id"]
    try:
        body = await request.json()
        password = str(body.get("password", ""))
        save_to_vault = bool(body.get("save_to_vault", True))
        res = await run_in_threadpool(
            lambda: runtime.vault_service.protect_pdf(user["id"], file_id, password, save_to_vault=save_to_vault)
        )
        if save_to_vault:
            return JSONResponse(res)
        return Response(
            content=res["pdf_bytes"],
            media_type="application/pdf",
            headers={
                "Content-Disposition": f'attachment; filename="{sanitize_filename(res["filename"])}"',
                "Cache-Control": "no-store",
                "X-Content-Type-Options": "nosniff",
            },
        )
    except VaultError as exc:
        return JSONResponse({"error": exc.message, "code": exc.code}, status_code=exc.status_code)
    except Exception as exc:
        return JSONResponse({"error": f"Could not lock PDF: {exc}"}, status_code=400)


async def api_vault_lock_file(request):
    user = await run_in_threadpool(vault_require_user, request)
    if not user:
        return JSONResponse({"error": "Sign in required."}, status_code=401)
    file_id = request.path_params["file_id"]
    try:
        body = await request.json()
        password = str(body.get("password", ""))
        save_to_vault = bool(body.get("save_to_vault", True))
        res = await run_in_threadpool(
            lambda: runtime.vault_service.lock_file(user["id"], file_id, password, save_to_vault=save_to_vault)
        )
        if save_to_vault:
            return JSONResponse(res)
        return Response(
            content=res["file_bytes"],
            media_type="application/octet-stream",
            headers={
                "Content-Disposition": f'attachment; filename="{sanitize_filename(res["filename"])}"',
                "Cache-Control": "no-store",
                "X-Content-Type-Options": "nosniff",
            },
        )
    except VaultError as exc:
        return JSONResponse({"error": exc.message, "code": exc.code}, status_code=exc.status_code)
    except Exception as exc:
        return JSONResponse({"error": f"Could not lock file: {exc}"}, status_code=400)


async def api_vault_unlock_file(request):
    user = await run_in_threadpool(vault_require_user, request)
    if not user:
        return JSONResponse({"error": "Sign in required."}, status_code=401)
    file_id = request.path_params["file_id"]
    try:
        body = await request.json()
        password = str(body.get("password", ""))
        save_to_vault = bool(body.get("save_to_vault", True))
        res = await run_in_threadpool(
            lambda: runtime.vault_service.unlock_file(user["id"], file_id, password, save_to_vault=save_to_vault)
        )
        if save_to_vault:
            return JSONResponse(res)
        return Response(
            content=res["file_bytes"],
            media_type="application/octet-stream",
            headers={
                "Content-Disposition": f'attachment; filename="{sanitize_filename(res["filename"])}"',
                "Cache-Control": "no-store",
                "X-Content-Type-Options": "nosniff",
            },
        )
    except VaultError as exc:
        return JSONResponse({"error": exc.message, "code": exc.code}, status_code=exc.status_code)
    except Exception as exc:
        return JSONResponse({"error": f"Could not unlock file: {exc}"}, status_code=400)


async def api_vault_qr_export(request):
    user = await run_in_threadpool(vault_require_user, request)
    if not user:
        return JSONResponse({"error": "Sign in required."}, status_code=401)
    if segno is None:
        return JSONResponse({"error": "QR generator dependency (segno) is not installed."}, status_code=503)
    file_id = request.path_params["file_id"]
    try:
        body = await request.json()
        qr_mode = str(body.get("mode", "encrypted")).strip().lower()
        if qr_mode == "share_link":
            ttl_hours = int(body.get("ttl_hours", 24) or 24)
            info = await run_in_threadpool(runtime.vault_service.create_share_link, user["id"], file_id, ttl_hours)
            base_url = get_base_url(request)
            share_url = f"{base_url}/api/share/v/{urllib.parse.quote(info['token'], safe='')}"
            qr = segno.make(share_url, error="m")
            buf = io.BytesIO()
            qr.save(buf, kind="svg", scale=6, border=2, dark="#1c2421", light="#ffffff")
            return JSONResponse({
                "mode": "share_link",
                "svg": buf.getvalue().decode("utf-8"),
                "share_id": info["share_id"],
                "share_url": share_url,
                "expires_at": info["expires_at"],
            })
        password = str(body.get("password", ""))
        payload = await run_in_threadpool(runtime.vault_service.build_encrypted_qr_payload, user["id"], file_id, password)
        qr = segno.make(payload, error="l")
        buf = io.BytesIO()
        qr.save(buf, kind="svg", scale=4, border=2, dark="#1c2421", light="#ffffff")
        return JSONResponse({
            "mode": "encrypted",
            "svg": buf.getvalue().decode("utf-8"),
            "payload_bytes": len(payload),
        })
    except VaultError as exc:
        return JSONResponse({"error": exc.message, "code": exc.code}, status_code=exc.status_code)
    except Exception as exc:
        return JSONResponse({"error": f"Could not generate QR code: {exc}"}, status_code=400)


async def api_vault_share_create(request):
    user = await run_in_threadpool(vault_require_user, request)
    if not user:
        return JSONResponse({"error": "Sign in required."}, status_code=401)
    try:
        body = await request.json()
        file_id = str(body.get("file_id", "")).strip()
        ttl_hours = int(body.get("ttl_hours", 24) or 24)
        info = await run_in_threadpool(runtime.vault_service.create_share_link, user["id"], file_id, ttl_hours)
        base_url = get_base_url(request)
        share_url = f"{base_url}/api/share/v/{urllib.parse.quote(info['token'], safe='')}"
        return JSONResponse({
            "share_id": info["share_id"],
            "share_url": share_url,
            "expires_at": info["expires_at"],
        })
    except VaultError as exc:
        return JSONResponse({"error": exc.message, "code": exc.code}, status_code=exc.status_code)
    except Exception as exc:
        return JSONResponse({"error": f"Could not create Vault share link: {exc}"}, status_code=400)


async def api_vault_share_revoke(request):
    user = await run_in_threadpool(vault_require_user, request)
    if not user:
        return JSONResponse({"error": "Sign in required."}, status_code=401)
    share_id = request.path_params["share_id"]
    revoked = await run_in_threadpool(runtime.vault_service.revoke_share_link, user["id"], share_id)
    if not revoked:
        return JSONResponse({"error": "Share link not found."}, status_code=404)
    return JSONResponse({"revoked": True})


async def api_vault_share_download(request):
    client_ip = get_client_ip(request)
    if not check_rate_limit(client_ip, "share_download", 60, 60.0):
        return JSONResponse({"error": "Too many download requests."}, status_code=429)
    raw_token = request.path_params["token"]
    try:
        fname, _mime, pt = await run_in_threadpool(runtime.vault_service.resolve_and_decrypt_shared_file, raw_token)
        safe_dl = sanitize_filename(fname)
        return Response(
            content=pt,
            media_type="application/octet-stream",
            headers={
                "Content-Disposition": f'attachment; filename="{safe_dl}"',
                "Cache-Control": "no-store, no-cache, must-revalidate, max-age=0",
                "X-Content-Type-Options": "nosniff",
                "Referrer-Policy": "no-referrer",
            },
        )
    except VaultError as exc:
        return JSONResponse({"error": exc.message, "code": exc.code}, status_code=exc.status_code)
    except Exception:
        return JSONResponse({"error": "Could not load shared Vault file."}, status_code=500)


async def api_vault_empty_trash(request):
    user = await run_in_threadpool(vault_require_user, request)
    if not user:
        return JSONResponse({"error": "Sign in required."}, status_code=401)
    removed = await run_in_threadpool(runtime.vault_service.empty_trash, user["id"])
    return JSONResponse({"removed": removed})


async def api_vault_scan_duplicates(request):
    user = await run_in_threadpool(vault_require_user, request)
    if not user:
        return JSONResponse({"error": "Sign in required."}, status_code=401)
    try:
        res = await run_in_threadpool(runtime.vault_service.scan_duplicates, user["id"])
        return JSONResponse(res)
    except Exception as exc:
        return JSONResponse({"error": f"Duplicate scan failed: {exc}"}, status_code=500)


async def api_vault_undo_sort(request):
    user = await run_in_threadpool(vault_require_user, request)
    if not user:
        return JSONResponse({"error": "Sign in required."}, status_code=401)
    event_id = request.path_params["event_id"]
    try:
        res = await run_in_threadpool(runtime.vault_service.undo_sort, user["id"], event_id)
        return JSONResponse(res)
    except VaultError as exc:
        return JSONResponse({"error": exc.message, "code": exc.code}, status_code=exc.status_code)


async def api_vault_zip(request):
    user = await run_in_threadpool(vault_require_user, request)
    if not user:
        return JSONResponse({"error": "Sign in required."}, status_code=401)
    tmp_dir: Path | None = None
    try:
        body = await request.json()
        if not isinstance(body, dict):
            return JSONResponse({"error": "JSON object expected."}, status_code=400)
        raw_fids = body.get("file_ids")
        if raw_fids is not None:
            if not isinstance(raw_fids, list) or not all(isinstance(x, str) and x.strip() for x in raw_fids):
                return JSONResponse({"error": "'file_ids' must be a list of non-empty strings."}, status_code=400)
            file_ids = [x.strip() for x in raw_fids]
        else:
            file_ids = None
        folder_id = str(body.get("folder_id", "") or "").strip() or None
        zip_name = str(body.get("zip_name", "vault_files"))
        runtime.jobs_dir.mkdir(parents=True, exist_ok=True)
        tmp_dir = Path(tempfile.mkdtemp(prefix="lfc_vzip_", dir=str(runtime.jobs_dir)))
        zip_path = tmp_dir / "vault_export.zip"
        fname = await run_in_threadpool(
            lambda: runtime.vault_service.build_zip_to_path(
                user["id"],
                zip_path,
                file_ids=file_ids,
                folder_id=folder_id,
                zip_name=zip_name,
            )
        )
        zip_size = zip_path.stat().st_size

        def _iter_zip():
            with open(zip_path, "rb") as f:
                while True:
                    chunk = f.read(65536)
                    if not chunk:
                        break
                    yield chunk

        return StreamingResponse(
            _iter_zip(),
            media_type="application/zip",
            headers={
                "Content-Length": str(zip_size),
                "Content-Disposition": f'attachment; filename="{fname}"',
                "Cache-Control": "no-store",
                "X-Content-Type-Options": "nosniff",
            },
            background=BackgroundTask(secure_delete_dir, tmp_dir),
        )
    except VaultError as exc:
        if tmp_dir is not None:
            secure_delete_dir(tmp_dir)
        return JSONResponse({"error": exc.message, "code": exc.code}, status_code=exc.status_code)
    except Exception as exc:
        if tmp_dir is not None:
            secure_delete_dir(tmp_dir)
        return JSONResponse({"error": f"Could not create ZIP: {exc}"}, status_code=500)


async def api_vault_classify_local(request):
    user = await run_in_threadpool(vault_require_user, request)
    if not user:
        return JSONResponse({"error": "Sign in required."}, status_code=401)
    client_ip = get_client_ip(request)
    if not check_rate_limit(client_ip, "vault_classify", 60, 60.0):
        return JSONResponse({"error": "Too many classification requests. Please wait a moment."}, status_code=429)
    try:
        body = await request.json()
        file_name = str(body.get("file_name", "file"))[:255]
        mime_type = str(body.get("mime_type", "application/octet-stream"))[:120]
        size = max(0, int(body.get("size", 0) or 0))
        excerpt = str(body.get("excerpt", ""))[:10000]
        folders = body.get("folders") if isinstance(body.get("folders"), list) else []
        clean_folders = [
            {"name": str(f.get("name", ""))[:48], "description": str(f.get("description", ""))[:200]}
            for f in folders[:100]
            if isinstance(f, dict) and str(f.get("name", "")).strip()
        ]
        decision = await run_in_threadpool(
            ai_sorter.classify_file,
            file_name,
            mime_type,
            size,
            excerpt,
            clean_folders,
        )
        return JSONResponse(decision)
    except Exception as exc:
        return JSONResponse({"error": f"Classification failed: {exc}"}, status_code=400)
