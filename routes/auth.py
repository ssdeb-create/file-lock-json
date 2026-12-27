from __future__ import annotations

import time
import urllib.parse
from typing import Any

from starlette.concurrency import run_in_threadpool
from starlette.responses import JSONResponse, Response

import ai_sorter
from auth_service import (
    AuthError,
    FILE_RETENTION_SECONDS,
    HISTORY_RETENTION_SECONDS,
    normalize_email,
)
from lfc_core.config import AUTH_COOKIE_NAME, _XML_CTRL_RE, runtime
from lfc_core.naming import sanitize_filename
from lfc_core.security import (
    check_rate_limit,
    clear_auth_cookie,
    format_server_timing,
    get_authenticated_user,
    get_base_url,
    get_client_ip,
    set_auth_cookie,
)
from mailer import EmailConfigError, EmailDeliveryError
from vault_service import VaultError


async def api_auth_upload_token(request):
    user = await run_in_threadpool(get_authenticated_user, request)
    if not user:
        return JSONResponse({"error": "Sign in required."}, status_code=401)
    try:
        sess_tok = request.cookies.get(AUTH_COOKIE_NAME, "").strip()
        token, exp = runtime.auth_service.issue_upload_token(
            user["id"], ttl_seconds=600, session_token=sess_tok
        )
        return JSONResponse({"upload_token": token, "expires_at": exp})
    except AuthError as exc:
        return JSONResponse({"error": exc.message, "code": exc.code}, status_code=exc.status_code)


async def api_auth_status(request):
    t0 = time.perf_counter()
    timings: dict[str, Any] = {}
    user = await run_in_threadpool(get_authenticated_user, request, timings)
    total_ms = (time.perf_counter() - t0) * 1000.0
    timings["total_ms"] = total_ms
    resp = JSONResponse({
        "authenticated": user is not None,
        "user": user,
        "auth_ready": runtime.auth_service.is_ready(),
        "vault_ready": runtime.vault_service.is_ready(),
        "vault_storage": runtime.vault_service.storage.info(),
        "ai_engine": ai_sorter.ai_engine_info(),
        "email_ready": runtime.email_service.is_configured(),
        "email_provider": runtime.email_service.active_provider(),
        "storage_mode": runtime.db.backend,
        "retention_hours": FILE_RETENTION_SECONDS // 3600,
        "history_days": HISTORY_RETENTION_SECONDS // 86400,
    })
    st = format_server_timing(timings)
    if st:
        resp.headers["Server-Timing"] = st
    if request.cookies.get(AUTH_COOKIE_NAME, "").strip():
        print(
            f"[TIMING] auth_status auth={user is not None} total={total_ms:.1f}ms "
            f"cache={timings.get('cache_hit', '-')} db={timings.get('db_session_ms', 0.0):.1f}ms "
            f"acq={timings.get('db_acquire_ms', 0.0):.1f}ms reused={timings.get('db_reused', '-')}",
            flush=True,
        )
    return resp


async def api_auth_register(request):
    client_ip = get_client_ip(request)
    if not check_rate_limit(client_ip, "auth_register", 10, 300.0):
        return JSONResponse({"error": "Too many registration attempts. Please wait a few minutes."}, status_code=429)
    try:
        body = await request.json()
        email = str(body.get("email", ""))
        password = str(body.get("password", ""))
        norm = normalize_email(email)
        if not check_rate_limit(norm, "auth_register_email", 5, 900.0):
            return JSONResponse({"error": "Too many verification emails requested for this address. Please wait."}, status_code=429)
        res = await run_in_threadpool(runtime.auth_service.register_user, email, password, get_base_url(request))
        return JSONResponse(res)
    except AuthError as exc:
        return JSONResponse({"error": exc.message, "code": exc.code}, status_code=exc.status_code)
    except (EmailConfigError, EmailDeliveryError) as exc:
        return JSONResponse({"error": str(exc)}, status_code=503)
    except Exception as exc:
        return JSONResponse({"error": f"Registration failed: {exc}"}, status_code=400)


async def api_auth_resend_verification(request):
    client_ip = get_client_ip(request)
    if not check_rate_limit(client_ip, "auth_resend", 8, 600.0):
        return JSONResponse({"error": "Too many verification requests. Please wait a few minutes."}, status_code=429)
    try:
        body = await request.json()
        email = str(body.get("email", ""))
        norm = normalize_email(email)
        if not check_rate_limit(norm, "auth_resend_email", 4, 600.0):
            return JSONResponse({"error": "Please wait before requesting another verification email."}, status_code=429)
        res = await run_in_threadpool(runtime.auth_service.resend_verification, email, get_base_url(request))
        return JSONResponse(res)
    except AuthError as exc:
        return JSONResponse({"error": exc.message, "code": exc.code}, status_code=exc.status_code)
    except (EmailConfigError, EmailDeliveryError) as exc:
        return JSONResponse({"error": str(exc)}, status_code=503)
    except Exception as exc:
        return JSONResponse({"error": f"Could not resend verification email: {exc}"}, status_code=400)


async def api_auth_verify(request):
    client_ip = get_client_ip(request)
    if not check_rate_limit(client_ip, "auth_verify", 20, 300.0):
        return JSONResponse({"error": "Too many verification attempts. Please wait."}, status_code=429)
    try:
        body = await request.json()
        token = str(body.get("token", "")).strip()
        email = str(body.get("email", ""))
        if not token and email:
            norm = normalize_email(email)
            if not check_rate_limit(norm, "auth_verify_email", 10, 300.0):
                return JSONResponse({"error": "Too many verification attempts for this email. Please wait."}, status_code=429)
        base_url = get_base_url(request)
        if token:
            user, raw_session = await run_in_threadpool(runtime.auth_service.verify_email_token, token, base_url)
        else:
            email = str(body.get("email", ""))
            code = str(body.get("code", ""))
            user, raw_session = await run_in_threadpool(runtime.auth_service.verify_email_code, email, code, base_url)
        resp = JSONResponse({"authenticated": True, "user": user, "message": "Email verified! You are now signed in."})
        set_auth_cookie(resp, raw_session, request)
        return resp
    except AuthError as exc:
        return JSONResponse({"error": exc.message, "code": exc.code}, status_code=exc.status_code)
    except Exception as exc:
        return JSONResponse({"error": f"Verification failed: {exc}"}, status_code=400)


async def api_auth_login(request):
    t0 = time.perf_counter()
    timings: dict[str, Any] = {}
    client_ip = get_client_ip(request)
    if not check_rate_limit(client_ip, "auth_login", 15, 300.0):
        return JSONResponse({"error": "Too many sign-in attempts. Please wait a few minutes."}, status_code=429)

    def _attach_timing(resp: Response, status_code: int) -> Response:
        timings["total_ms"] = (time.perf_counter() - t0) * 1000.0
        st = format_server_timing(timings)
        if st:
            resp.headers["Server-Timing"] = st
        print(
            f"[TIMING] auth_login status={status_code} total={timings['total_ms']:.1f}ms "
            f"lookup={timings.get('lookup_ms', 0.0):.1f}ms pbkdf2={timings.get('pbkdf2_ms', 0.0):.1f}ms "
            f"session={timings.get('session_insert_ms', 0.0):.1f}ms "
            f"acq={timings.get('db_acquire_ms', 0.0):.1f}ms reused={timings.get('db_reused', '-')}",
            flush=True,
        )
        return resp

    try:
        body = await request.json()
        email = str(body.get("email", ""))
        password = str(body.get("password", ""))
        norm = normalize_email(email)
        if not check_rate_limit(norm, "auth_login_email", 10, 300.0):
            return JSONResponse({"error": "Too many sign-in attempts for this account. Please wait."}, status_code=429)
        user, raw_session = await run_in_threadpool(runtime.auth_service.authenticate_login, email, password, timings)
        resp = JSONResponse({"authenticated": True, "user": user})
        set_auth_cookie(resp, raw_session, request)
        return _attach_timing(resp, 200)
    except AuthError as exc:
        payload: dict[str, Any] = {"error": exc.message, "code": exc.code}
        if exc.code == "needs_verification":
            payload["needs_verification"] = True
        return _attach_timing(JSONResponse(payload, status_code=exc.status_code), exc.status_code)
    except Exception as exc:
        return _attach_timing(JSONResponse({"error": f"Sign in failed: {exc}"}, status_code=400), 400)


async def api_auth_forgot_password(request):
    client_ip = get_client_ip(request)
    if not check_rate_limit(client_ip, "auth_forgot", 10, 3600.0):
        return JSONResponse({"error": "Too many password reset requests. Please try again later."}, status_code=429)
    try:
        body = await request.json()
        email = str(body.get("email", ""))
        norm = normalize_email(email)
        if not check_rate_limit(norm, "auth_forgot_email", 3, 900.0):
            return JSONResponse({"error": "Please wait 15 minutes before requesting another password reset email."}, status_code=429)
        res = await run_in_threadpool(runtime.auth_service.send_forgot_password, email, get_base_url(request))
        return JSONResponse(res)
    except AuthError as exc:
        return JSONResponse({"error": exc.message, "code": exc.code}, status_code=exc.status_code)
    except (EmailConfigError, EmailDeliveryError) as exc:
        return JSONResponse({"error": str(exc)}, status_code=503)
    except Exception:
        return JSONResponse({"error": "Password reset request failed."}, status_code=400)


async def api_auth_reset_password(request):
    client_ip = get_client_ip(request)
    if not check_rate_limit(client_ip, "auth_reset_pw", 15, 300.0):
        return JSONResponse({"error": "Too many password reset attempts. Please wait a few minutes."}, status_code=429)
    try:
        body = await request.json()
        token = str(body.get("token", "")).strip()
        email = str(body.get("email", "")).strip()
        if not token and email:
            norm = normalize_email(email)
            if not check_rate_limit(norm, "auth_reset_email", 10, 300.0):
                return JSONResponse({"error": "Too many password reset attempts for this email. Please wait."}, status_code=429)
        code = str(body.get("code", "")).strip()
        new_password = str(body.get("new_password", ""))
        user, raw_session, email_notified = await run_in_threadpool(
            lambda: runtime.auth_service.reset_password(
                new_password=new_password,
                raw_email=email,
                raw_code=code,
                token=token,
                base_url=get_base_url(request),
            )
        )
        msg = "Password has been reset and you are now signed in."
        if email_notified:
            msg += f" A confirmation email was sent to {user['email']}."
        resp = JSONResponse({"authenticated": True, "user": user, "email_notified": email_notified, "message": msg})
        set_auth_cookie(resp, raw_session, request)
        return resp
    except AuthError as exc:
        return JSONResponse({"error": exc.message, "code": exc.code}, status_code=exc.status_code)
    except Exception:
        return JSONResponse({"error": "Password reset failed."}, status_code=400)


async def api_auth_change_password(request):
    user = await run_in_threadpool(get_authenticated_user, request)
    if not user:
        return JSONResponse({"error": "Sign in required to change password."}, status_code=401)
    client_ip = get_client_ip(request)
    if not check_rate_limit(client_ip, "auth_change_pw", 10, 600.0):
        return JSONResponse({"error": "Too many password change attempts. Please wait."}, status_code=429)
    try:
        body = await request.json()
        current_password = str(body.get("current_password", ""))
        new_password = str(body.get("new_password", ""))
        updated_user, raw_session, email_notified = await run_in_threadpool(
            runtime.auth_service.change_password,
            user["id"],
            current_password,
            new_password,
            get_base_url(request),
        )
        msg = "Password updated successfully."
        if email_notified:
            msg += f" A no-reply confirmation email was sent to {updated_user['email']}."
        resp = JSONResponse({"ok": True, "user": updated_user, "email_notified": email_notified, "message": msg})
        set_auth_cookie(resp, raw_session, request)
        return resp
    except AuthError as exc:
        return JSONResponse({"error": exc.message, "code": exc.code}, status_code=exc.status_code)
    except Exception as exc:
        return JSONResponse({"error": f"Password change failed: {exc}"}, status_code=400)


async def api_auth_logout(request):
    tok = request.cookies.get(AUTH_COOKIE_NAME, "").strip()
    if tok:
        try:
            await run_in_threadpool(runtime.auth_service.logout_session, tok)
        except Exception:
            pass
    resp = JSONResponse({"authenticated": False})
    clear_auth_cookie(resp, request)
    return resp


async def api_history_list(request):
    user = await run_in_threadpool(get_authenticated_user, request)
    if not user:
        return JSONResponse({"error": "Sign in required to view task history."}, status_code=401)
    try:
        items = await run_in_threadpool(runtime.auth_service.list_user_history, user["id"])
        return JSONResponse({
            "tasks": items,
            "retention_hours": FILE_RETENTION_SECONDS // 3600,
            "history_days": HISTORY_RETENTION_SECONDS // 86400,
        })
    except AuthError as exc:
        return JSONResponse({"error": exc.message, "code": exc.code}, status_code=exc.status_code)
    except Exception as exc:
        return JSONResponse({"error": f"Failed to load history: {exc}"}, status_code=500)


async def api_history_download_file(request):
    user = await run_in_threadpool(get_authenticated_user, request)
    if not user:
        return JSONResponse({"error": "Sign in required to download retained files."}, status_code=401)
    file_id = request.path_params["file_id"]
    try:
        fname, pt = await run_in_threadpool(runtime.auth_service.decrypt_retained_file, user["id"], file_id)
        safe_dl = sanitize_filename(fname)
        return Response(
            content=pt,
            media_type="application/octet-stream",
            headers={
                "Content-Disposition": f'attachment; filename="{safe_dl}"',
                "Cache-Control": "no-store, no-cache, must-revalidate, max-age=0",
                "Pragma": "no-cache",
                "X-Content-Type-Options": "nosniff",
            },
        )
    except AuthError as exc:
        return JSONResponse({"error": exc.message, "code": exc.code}, status_code=exc.status_code)
    except Exception:
        return JSONResponse({"error": "Failed to decrypt retained file."}, status_code=500)


async def api_history_download_bundle(request):
    user = await run_in_threadpool(get_authenticated_user, request)
    if not user:
        return JSONResponse({"error": "Sign in required to download retained files."}, status_code=401)
    task_id = request.path_params["task_id"]
    try:
        zip_name, zip_bytes = await run_in_threadpool(runtime.auth_service.build_task_bundle_zip, user["id"], task_id)
        safe_dl = sanitize_filename(zip_name)
        return Response(
            content=zip_bytes,
            media_type="application/zip",
            headers={
                "Content-Disposition": f'attachment; filename="{safe_dl}"',
                "Cache-Control": "no-store, no-cache, must-revalidate, max-age=0",
                "Pragma": "no-cache",
                "X-Content-Type-Options": "nosniff",
            },
        )
    except AuthError as exc:
        return JSONResponse({"error": exc.message, "code": exc.code}, status_code=exc.status_code)
    except Exception:
        return JSONResponse({"error": "Failed to build retained bundle."}, status_code=500)


async def api_history_delete_file(request):
    user = await run_in_threadpool(get_authenticated_user, request)
    if not user:
        return JSONResponse({"error": "Sign in required."}, status_code=401)
    file_id = request.path_params["file_id"]
    deleted = await run_in_threadpool(runtime.auth_service.delete_retained_file, user["id"], file_id)
    if not deleted:
        return JSONResponse({"error": "Retained file not found."}, status_code=404)
    return JSONResponse({"deleted": True})


async def api_history_delete_task(request):
    user = await run_in_threadpool(get_authenticated_user, request)
    if not user:
        return JSONResponse({"error": "Sign in required."}, status_code=401)
    task_id = request.path_params["task_id"]
    deleted = await run_in_threadpool(runtime.auth_service.delete_history_task, user["id"], task_id)
    if not deleted:
        return JSONResponse({"error": "Task history entry not found."}, status_code=404)
    return JSONResponse({"deleted": True})


async def api_history_rename_file(request):
    user = await run_in_threadpool(get_authenticated_user, request)
    if not user:
        return JSONResponse({"error": "Sign in required."}, status_code=401)
    file_id = request.path_params["file_id"]
    try:
        body = await request.json()
        new_name = str(body.get("name", ""))
        res = await run_in_threadpool(runtime.auth_service.rename_retained_file, user["id"], file_id, new_name)
        return JSONResponse(res)
    except AuthError as exc:
        return JSONResponse({"error": exc.message, "code": exc.code}, status_code=exc.status_code)
    except Exception as exc:
        return JSONResponse({"error": f"Could not rename file: {exc}"}, status_code=400)


async def api_history_lock_file(request):
    user = await run_in_threadpool(get_authenticated_user, request)
    if not user:
        return JSONResponse({"error": "Sign in required."}, status_code=401)
    file_id = request.path_params["file_id"]
    try:
        body = await request.json()
        password = str(body.get("password", ""))
        res = await run_in_threadpool(runtime.auth_service.lock_retained_file, user["id"], file_id, password)
        return JSONResponse(res)
    except AuthError as exc:
        return JSONResponse({"error": exc.message, "code": exc.code}, status_code=exc.status_code)
    except Exception as exc:
        return JSONResponse({"error": f"Could not lock file: {exc}"}, status_code=400)


async def api_history_unlock_file(request):
    user = await run_in_threadpool(get_authenticated_user, request)
    if not user:
        return JSONResponse({"error": "Sign in required."}, status_code=401)
    file_id = request.path_params["file_id"]
    try:
        body = await request.json()
        password = str(body.get("password", ""))
        res = await run_in_threadpool(runtime.auth_service.unlock_retained_file, user["id"], file_id, password)
        return JSONResponse(res)
    except AuthError as exc:
        return JSONResponse({"error": exc.message, "code": exc.code}, status_code=exc.status_code)
    except Exception as exc:
        return JSONResponse({"error": f"Could not unlock file: {exc}"}, status_code=400)


async def api_share_create_link(request):
    user = await run_in_threadpool(get_authenticated_user, request)
    if not user:
        return JSONResponse({"error": "Please sign in to create a share link."}, status_code=401)
    client_ip = get_client_ip(request)
    if not check_rate_limit(client_ip, "share_link", 30, 300.0):
        return JSONResponse({"error": "Too many share links created. Please wait a moment."}, status_code=429)
    try:
        body = await request.json()
        file_id = str(body.get("file_id", "")).strip()
        ttl_hours = int(body.get("ttl_hours", 24) or 24)
        if not file_id:
            return JSONResponse({"error": "Missing file_id."}, status_code=400)
        info = await run_in_threadpool(runtime.auth_service.create_share_link, user["id"], file_id, ttl_hours)
        base_url = get_base_url(request)
        share_url = f"{base_url}/api/share/d/{urllib.parse.quote(info['token'], safe='')}"
        return JSONResponse({
            "share_id": info["share_id"],
            "share_url": share_url,
            "filename": info["filename"],
            "output_bytes": info["output_bytes"],
            "expires_at": info["expires_at"],
            "expires_hours": info["expires_hours"],
        })
    except AuthError as exc:
        return JSONResponse({"error": exc.message, "code": exc.code}, status_code=exc.status_code)
    except Exception as exc:
        return JSONResponse({"error": f"Could not create share link: {exc}"}, status_code=400)


async def api_share_revoke_link(request):
    user = await run_in_threadpool(get_authenticated_user, request)
    if not user:
        return JSONResponse({"error": "Sign in required."}, status_code=401)
    share_id = request.path_params["share_id"]
    revoked = await run_in_threadpool(runtime.auth_service.revoke_share_link, user["id"], share_id)
    if not revoked:
        return JSONResponse({"error": "Share link not found."}, status_code=404)
    return JSONResponse({"revoked": True})


async def api_share_email(request):
    user = await run_in_threadpool(get_authenticated_user, request)
    if not user:
        return JSONResponse({"error": "Please sign in to send files by email."}, status_code=401)
    client_ip = get_client_ip(request)
    if not check_rate_limit(client_ip, "share_email_ip", 10, 600.0) or not check_rate_limit(
        user["id"], "share_email_user", 8, 600.0
    ):
        return JSONResponse({"error": "Too many shared emails sent recently. Please wait a few minutes."}, status_code=429)
    try:
        body = await request.json()
        file_id = str(body.get("file_id", "")).strip()
        is_vault = bool(body.get("is_vault_file", False))
        recipient = normalize_email(str(body.get("recipient", "")))
        note = _XML_CTRL_RE.sub("", str(body.get("note", ""))).strip()[:300]
        if not file_id:
            return JSONResponse({"error": "Missing file_id."}, status_code=400)
        base_url = get_base_url(request)
        if is_vault:
            meta = await run_in_threadpool(
                lambda: runtime.vault_service.get_file_row(user["id"], file_id, include_trashed=False)
            )
            info = await run_in_threadpool(
                lambda: runtime.vault_service.create_share_link(user["id"], file_id, 24, verify_file=True)
            )
            share_url = f"{base_url}/api/share/v/{urllib.parse.quote(info['token'], safe='')}"
            share_filename = meta["name"]
            share_hours = 24
        else:
            info = await run_in_threadpool(runtime.auth_service.create_share_link, user["id"], file_id, 24)
            share_url = f"{base_url}/api/share/d/{urllib.parse.quote(info['token'], safe='')}"
            share_filename = info["filename"]
            share_hours = info["expires_hours"]
        try:
            await run_in_threadpool(
                runtime.email_service.send_file_share_email,
                recipient,
                user["email"],
                share_filename,
                share_url,
                share_hours,
                note,
            )
        except Exception:
            try:
                if is_vault:
                    await run_in_threadpool(runtime.vault_service.revoke_share_link, user["id"], info["share_id"])
                else:
                    await run_in_threadpool(runtime.auth_service.revoke_share_link, user["id"], info["share_id"])
            except Exception:
                pass
            raise
        return JSONResponse({
            "sent": True,
            "share_id": info["share_id"],
            "share_url": share_url,
            "expires_at": info["expires_at"],
            "message": f"Download link sent to {recipient}.",
        })
    except AuthError as exc:
        return JSONResponse({"error": exc.message, "code": exc.code}, status_code=exc.status_code)
    except VaultError as exc:
        return JSONResponse({"error": exc.message, "code": exc.code}, status_code=exc.status_code)
    except (EmailConfigError, EmailDeliveryError) as exc:
        return JSONResponse({"error": str(exc)}, status_code=503)
    except Exception as exc:
        return JSONResponse({"error": f"Could not send email: {exc}"}, status_code=400)


async def api_share_download(request):
    client_ip = get_client_ip(request)
    if not check_rate_limit(client_ip, "share_download", 60, 60.0):
        return JSONResponse({"error": "Too many download requests. Please wait a moment."}, status_code=429)
    raw_token = request.path_params["token"]
    try:
        fname, pt = await run_in_threadpool(runtime.auth_service.resolve_and_decrypt_shared_file, raw_token)
        safe_dl = sanitize_filename(fname)
        return Response(
            content=pt,
            media_type="application/octet-stream",
            headers={
                "Content-Disposition": f'attachment; filename="{safe_dl}"',
                "Cache-Control": "no-store, no-cache, must-revalidate, max-age=0",
                "Pragma": "no-cache",
                "X-Content-Type-Options": "nosniff",
                "Referrer-Policy": "no-referrer",
            },
        )
    except AuthError as exc:
        return JSONResponse({"error": exc.message, "code": exc.code}, status_code=exc.status_code)
    except Exception:
        return JSONResponse({"error": "Could not load shared file."}, status_code=500)
