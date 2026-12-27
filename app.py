from __future__ import annotations

import argparse
import asyncio
from contextlib import asynccontextmanager
import gc
import hmac
import io
import json
import math
import os
from pathlib import Path
import re
import secrets
import socket
import threading
import time
import urllib.parse
import zipfile
from typing import Any

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from starlette.applications import Starlette
from starlette.concurrency import run_in_threadpool
from starlette.datastructures import UploadFile
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.responses import JSONResponse, Response
from starlette.routing import Mount, Route, WebSocketRoute
from starlette.staticfiles import StaticFiles
from starlette.websockets import WebSocket, WebSocketDisconnect
import uvicorn

from file_lock import (
    FileLockError,
    lock_file_bytes,
    safe_rename_preserving_ext,
    sanitize_filename as _fl_sanitize_filename,
    split_filename_parts,
    unlock_file_bytes,
)
from lfc_core.config import (
    _XML_CTRL_RE,
    APP_DIR,
    DOC_FORMATS,
    HAS_WIN32_WORD,
    IMAGE_FORMATS,
    JOBS_DIR,
    MAX_ACTIVE_SESSIONS,
    MAX_EXPAND_BYTES,
    MAX_RAM_VAULT_BYTES,
    MAX_UPLOAD_FILE_BYTES,
    MAX_UPLOAD_FILES,
    SCAN_IMPORT_EXTS,
    SESSION_HEARTBEAT_TTL_SECONDS,
    STATIC_DIR,
    SUPPORTED_INPUT_EXTS,
    SUPPORTED_TARGET_FORMATS,
    W_NS,
    WS_DISCONNECT_GRACE_SECONDS,
    runtime,
)
from lfc_core.imaging import (
    compress_docx_zip as _compress_docx_zip,
    pdf_to_images,
    scan_pages_to_pdf_sync as _scan_pages_to_pdf_sync,
)
from lfc_core.jobs import (
    compress_single_file,
    compress_sync as _compress_sync,
    convert_sync as _convert_sync,
    expand_single_file,
    expand_sync as _expand_sync,
    merge_files,
    merge_sync as _merge_sync,
)
from lfc_core.markdown import (
    extract_docx_to_markdown as _extract_docx_to_markdown,
    extract_pdf_to_markdown as _extract_pdf_to_markdown,
    markdown_sync as _markdown_sync,
)
from lfc_core.naming import sanitize_filename
from lfc_core.office import (
    build_docx_exact_size as _build_docx_exact_size,
    build_docx_from_pdf as _build_docx_from_pdf,
    images_to_word,
    libreoffice_convert as _libreoffice_convert,
    merge_docx_files as _merge_docx_files,
)
from lfc_core.security import (
    RateLimitError,
    authenticate_session as _authenticate_session,
    check_rate_limit as _check_rate_limit,
    extract_hostname as _extract_hostname,
    extract_session_creds as _extract_session_creds,
    get_client_ip as _get_client_ip,
    is_https_request as _is_https_request,
    save_uploads as _save_uploads,
    validate_scan_upload_content as _validate_scan_upload_content,
)
from lfc_core.shred import (
    create_job_dir,
    secure_delete_dir,
    secure_delete_file,
    wipe_all_jobs_on_disk,
)
import scanner_bridge

__all__ = [
    "APP_DIR",
    "DOC_FORMATS",
    "HAS_WIN32_WORD",
    "IMAGE_FORMATS",
    "JOBS_DIR",
    "SCAN_IMPORT_EXTS",
    "STATIC_DIR",
    "SUPPORTED_INPUT_EXTS",
    "SUPPORTED_TARGET_FORMATS",
    "W_NS",
    "_ALLOWED_HOSTNAMES",
    "_RATE_BUCKETS",
    "_REAPER_STOP",
    "_SESSIONS",
    "_SESSIONS_LOCK",
    "_build_docx_exact_size",
    "_build_docx_from_pdf",
    "_compress_docx_zip",
    "_compress_sync",
    "_convert_sync",
    "_expand_sync",
    "_extract_docx_to_markdown",
    "_extract_hostname",
    "_extract_pdf_to_markdown",
    "_fl_sanitize_filename",
    "_libreoffice_convert",
    "_markdown_sync",
    "_merge_docx_files",
    "_merge_sync",
    "_scan_pages_to_pdf_sync",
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
    "wipe_session",
]

# Local standalone edition runs strictly offline without DB/auth/external CORS origins.
runtime.trust_proxy_ip = False
_ALLOWED_HOSTNAMES = runtime.allowed_hostnames
_SESSIONS = runtime.sessions
_SESSIONS_LOCK = runtime.sessions_lock
_RATE_BUCKETS = runtime.rate_buckets
_REAPER_STOP = runtime.reaper_stop

_STATIC_FILE_CACHE: dict[Path, tuple[int, bytes]] = {}


def _get_cached_app_file_bytes(base_dir: Path, rel_name: str) -> bytes | None:
    fpath = base_dir / rel_name
    if not fpath.is_file():
        return None
    mtime_ns = fpath.stat().st_mtime_ns
    cached = _STATIC_FILE_CACHE.get(fpath)
    if cached is not None and cached[0] == mtime_ns:
        return cached[1]
    data = fpath.read_bytes()
    _STATIC_FILE_CACHE[fpath] = (mtime_ns, data)
    return data


def _wipe_job_dict(job_entry: dict[str, Any]) -> None:
    files_map = job_entry.get("files", {})
    for finfo in files_map.values():
        finfo["ct"] = None
        enc_path = finfo.get("enc_path")
        if enc_path is not None:
            secure_delete_file(Path(enc_path))
            finfo["enc_path"] = None
    files_map.clear()


def _wipe_session_jobs_unlocked(sess: dict[str, Any]) -> None:
    jobs_map = sess.get("jobs", {})
    for jentry in jobs_map.values():
        _wipe_job_dict(jentry)
    jobs_map.clear()


def wipe_session(session_id: str) -> bool:
    with runtime.sessions_lock:
        sess = runtime.sessions.pop(session_id, None)
        if not sess:
            return False
        sess["wiped"] = True
        key_buf = sess.get("aes_key")
        if isinstance(key_buf, bytearray):
            for i in range(len(key_buf)):
                key_buf[i] = 0
        jobs_map = sess.get("jobs", {})
        detached = list(jobs_map.values())
        jobs_map.clear()
    for jentry in detached:
        _wipe_job_dict(jentry)
    gc.collect()
    return True


def _is_session_expired_unlocked(sess: dict[str, Any], now: float) -> bool:
    if sess.get("active_jobs", 0) > 0 or sess.get("ws_connected"):
        return False
    ws_disc = sess.get("ws_disconnected_at")
    if ws_disc is not None:
        return (now - ws_disc) > WS_DISCONNECT_GRACE_SECONDS
    return (now - sess.get("last_seen", 0)) > SESSION_HEARTBEAT_TTL_SECONDS


def wipe_if_expired(session_id: str, now: float) -> bool:
    with runtime.sessions_lock:
        sess = runtime.sessions.get(session_id)
        if not sess or not _is_session_expired_unlocked(sess, now):
            return False
        runtime.sessions.pop(session_id, None)
        sess["wiped"] = True
        key_buf = sess.get("aes_key")
        if isinstance(key_buf, bytearray):
            for i in range(len(key_buf)):
                key_buf[i] = 0
        jobs_map = sess.get("jobs", {})
        detached = list(jobs_map.values())
        jobs_map.clear()
    for jentry in detached:
        _wipe_job_dict(jentry)
    gc.collect()
    return True


def _reap_expired_sessions_once() -> None:
    now = time.time()
    with runtime.sessions_lock:
        expired_ids = [
            sid for sid, sess in runtime.sessions.items()
            if _is_session_expired_unlocked(sess, now)
        ]
    for sid in expired_ids:
        wipe_if_expired(sid, now)


def _reaper_loop() -> None:
    while not runtime.reaper_stop.wait(3.0):
        try:
            _reap_expired_sessions_once()
        except Exception:
            pass


def _vault_job_outputs(sess: dict[str, Any], job_id: str, out_dir: Path, result: dict[str, Any]) -> None:
    """Encrypts produced outputs into AES-256-GCM under the tab's RAM-only key before plaintext wipe."""
    sid = sess["session_id"]
    with runtime.sessions_lock:
        if sess.get("wiped"):
            raise PermissionError("Session wiped while processing.")
        aes_key_copy = bytes(sess["aes_key"])
    aesgcm = AESGCM(aes_key_copy)
    expected_names: set[str] = set()
    for item in result.get("items", []):
        dl = item.get("download_url", "")
        if dl:
            expected_names.add(Path(dl).name)
    bundle = result.get("bundle_url")
    bundle_key = Path(bundle).name if bundle else None
    if bundle_key:
        expected_names.add(bundle_key)

    display_by_key: dict[str, str] = {}
    for item in result.get("items", []):
        dl = item.get("download_url", "")
        if dl:
            display_by_key[Path(dl).name] = str(item.get("output_name") or Path(dl).name)

    vault_files: dict[str, dict[str, Any]] = {}
    for fname in expected_names:
        fpath = (out_dir / fname).resolve()
        if not str(fpath).startswith(str(out_dir.resolve())) or not fpath.is_file():
            continue
        pt = fpath.read_bytes()
        nonce = os.urandom(12)
        aad = f"{sid}:{job_id}:{fname}".encode("utf-8")
        ct = aesgcm.encrypt(nonce, pt, aad)
        is_bundle = bool(bundle_key and fname == bundle_key)
        dname = display_by_key.get(fname, fname)
        if len(ct) <= MAX_RAM_VAULT_BYTES:
            vault_files[fname] = {
                "nonce": nonce,
                "ct": ct,
                "enc_path": None,
                "size": len(pt),
                "display_name": dname,
                "is_bundle": is_bundle,
                "is_locked": False,
                "lock_format": None,
            }
        else:
            enc_path = JOBS_DIR / f"enc_{secrets.token_hex(16)}.enc"
            enc_path.write_bytes(ct)
            vault_files[fname] = {
                "nonce": nonce,
                "ct": None,
                "enc_path": enc_path,
                "size": len(pt),
                "display_name": dname,
                "is_bundle": is_bundle,
                "is_locked": False,
                "lock_format": None,
            }

    with runtime.sessions_lock:
        if sess.get("wiped"):
            for finfo in vault_files.values():
                if finfo.get("enc_path") is not None:
                    secure_delete_file(Path(finfo["enc_path"]))
            raise PermissionError("Session wiped while processing.")
        _wipe_session_jobs_unlocked(sess)
        sess["jobs"][job_id] = {"files": vault_files, "bundle_key": bundle_key, "bundle_dirty": False}


async def api_create_session(request):
    client_ip = _get_client_ip(request)
    if not _check_rate_limit(client_ip, "session_create", 30, 60.0):
        return JSONResponse({"error": "Too many session requests. Please wait a moment."}, status_code=429)

    evicted_sess: dict[str, Any] | None = None
    with runtime.sessions_lock:
        if len(runtime.sessions) >= MAX_ACTIVE_SESSIONS:
            oldest = min(
                (s for s in runtime.sessions.values() if s.get("active_jobs", 0) <= 0),
                key=lambda s: s.get("last_seen", 0),
                default=None,
            )
            if oldest is not None:
                runtime.sessions.pop(oldest["session_id"], None)
                oldest["wiped"] = True
                kb = oldest.get("aes_key")
                if isinstance(kb, bytearray):
                    for i in range(len(kb)):
                        kb[i] = 0
                evicted_sess = oldest

        sid = secrets.token_urlsafe(24)
        token = secrets.token_urlsafe(32)
        now = time.time()
        runtime.sessions[sid] = {
            "session_id": sid,
            "token": token,
            "aes_key": bytearray(AESGCM.generate_key(bit_length=256)),
            "ip": client_ip,
            "created_at": now,
            "last_seen": now,
            "ws_connected": False,
            "ws_disconnected_at": None,
            "active_jobs": 0,
            "jobs": {},
            "wiped": False,
        }
    if evicted_sess is not None:
        await run_in_threadpool(_wipe_session_jobs_unlocked, evicted_sess)
    return JSONResponse({
        "ticket_id": sid,
        "session_id": sid,
        "session_token": token,
        "status": "LIVE",
        "ttl_seconds": SESSION_HEARTBEAT_TTL_SECONDS,
    })


async def api_session_ping(request):
    try:
        sess = _authenticate_session(request)
        with runtime.sessions_lock:
            sess["ws_disconnected_at"] = None
            sess["last_seen"] = time.time()
        return JSONResponse({"ok": True})
    except PermissionError as exc:
        return JSONResponse({"error": str(exc)}, status_code=401)


async def api_session_wipe(request):
    sid, tok = _extract_session_creds(request)
    if not sid or not tok:
        try:
            body = await request.json()
            if isinstance(body, dict):
                sid = str(body.get("session_id", "")).strip()
                tok = str(body.get("session_token", "")).strip()
        except Exception:
            pass

    if sid and tok:
        client_ip = _get_client_ip(request)
        with runtime.sessions_lock:
            sess = runtime.sessions.get(sid)
            ip_ok = (not runtime.strict_ip_binding) or (sess is not None and sess["ip"] == client_ip)
            valid = bool(sess and hmac.compare_digest(sess["token"], tok) and ip_ok)
        if valid:
            await run_in_threadpool(wipe_session, sid)
            return JSONResponse({"wiped": True, "ticket_closed": True})
        if sess is not None:
            return JSONResponse({"error": "Invalid session credentials."}, status_code=403)
    return JSONResponse({"wiped": True, "ticket_closed": True})


async def ws_ticket(websocket: WebSocket):
    host_hdr = websocket.headers.get("host", "")
    hostname = _extract_hostname(host_hdr)
    if hostname not in runtime.allowed_hostnames:
        await websocket.close(code=1008)
        return

    origin = websocket.headers.get("origin", "").strip()
    if origin and urllib.parse.urlparse(origin).netloc.lower() != host_hdr.strip().lower():
        await websocket.close(code=1008)
        return

    await websocket.accept()
    sid = ""
    ws_authed = False
    try:
        raw_auth = await asyncio.wait_for(websocket.receive_text(), timeout=10.0)
        auth = json.loads(raw_auth)
        sid = str(auth.get("session_id", "")).strip()
        tok = str(auth.get("session_token", "")).strip()
        if not sid or not tok:
            await websocket.close(code=1008)
            return

        client_ip = _get_client_ip(websocket)
        should_close_unauth = False
        with runtime.sessions_lock:
            sess = runtime.sessions.get(sid)
            ip_ok = (not runtime.strict_ip_binding) or (sess is not None and sess["ip"] == client_ip)
            if not sess or sess.get("wiped") or not hmac.compare_digest(sess["token"], tok) or not ip_ok:
                should_close_unauth = True
            else:
                sess["ws_count"] = int(sess.get("ws_count", 0)) + 1
                sess["ws_connected"] = True
                sess["ws_disconnected_at"] = None
                sess["last_seen"] = time.time()
                ws_authed = True
        if should_close_unauth:
            await websocket.close(code=1008)
            return

        await websocket.send_json({"type": "ticket_live", "ticket_id": sid, "status": "LIVE"})

        while True:
            try:
                msg_raw = await asyncio.wait_for(websocket.receive_text(), timeout=25.0)
                should_close_wiped = False
                with runtime.sessions_lock:
                    sess_cur = runtime.sessions.get(sid)
                    if not sess_cur or sess_cur.get("wiped"):
                        should_close_wiped = True
                    else:
                        sess_cur["last_seen"] = time.time()
                if should_close_wiped:
                    await websocket.close(code=1000)
                    return
                if "ping" in msg_raw:
                    await websocket.send_json({"type": "pong", "ticket_id": sid, "status": "LIVE"})
            except asyncio.TimeoutError:
                should_close_wiped = False
                with runtime.sessions_lock:
                    sess_cur = runtime.sessions.get(sid)
                    if not sess_cur or sess_cur.get("wiped"):
                        should_close_wiped = True
                if should_close_wiped:
                    await websocket.close(code=1000)
                    return
                await websocket.send_json({"type": "ping", "ticket_id": sid, "status": "LIVE"})
    except (WebSocketDisconnect, Exception):
        pass
    finally:
        if ws_authed and sid:
            with runtime.sessions_lock:
                sess_end = runtime.sessions.get(sid)
                if sess_end and not sess_end.get("wiped"):
                    new_cnt = max(0, int(sess_end.get("ws_count", 1)) - 1)
                    sess_end["ws_count"] = new_cnt
                    if new_cnt == 0:
                        sess_end["ws_connected"] = False
                        sess_end["ws_disconnected_at"] = time.time()


async def home(request):
    html_bytes = await run_in_threadpool(_get_cached_app_file_bytes, STATIC_DIR, "index.html")
    if html_bytes is None:
        return JSONResponse({"error": "Frontend assets missing."}, status_code=500)
    return Response(content=html_bytes, media_type="text/html; charset=utf-8")


async def healthz(request):
    return JSONResponse({"status": "ok"})


async def health(request):
    return JSONResponse({
        "status": "ok",
        "mode": "local-standalone",
        "database": False,
        "auth_required": False,
        "offline": True,
        "internet_required": False,
        "zero_retention": True,
        "word_com_available": HAS_WIN32_WORD,
        "formats": sorted(SUPPORTED_TARGET_FORMATS),
        "features": ["convert", "compress", "expand", "merge", "scan-pdf", "markdown", "file-lock"],
        "app_dir": str(APP_DIR),
    })


async def _run_protected_job(
    request,
    uploads: list[UploadFile],
    worker_fn,
    *,
    allowed_exts: set[str] | None = None,
    validator_fn=None,
    custom_summary: str | None = None,
):
    sess = _authenticate_session(request)
    client_ip = _get_client_ip(request)
    if not _check_rate_limit(client_ip, "process", 40, 60.0):
        raise RateLimitError("Rate limit exceeded. Please wait a moment before submitting more files.")

    with runtime.sessions_lock:
        if sess.get("wiped"):
            raise PermissionError("Session wiped.")
        sess["active_jobs"] += 1

    job_id, job_dir = create_job_dir()
    try:
        saved = await _save_uploads(
            uploads,
            job_dir / "in",
            allowed_exts=allowed_exts,
            validator_fn=validator_fn,
        )
        result = await run_in_threadpool(worker_fn, saved, job_id, job_dir)
        await run_in_threadpool(_vault_job_outputs, sess, job_id, job_dir / "out", result)
        if custom_summary:
            result["summary_note"] = custom_summary
        return result
    finally:
        with runtime.sessions_lock:
            sess["active_jobs"] = max(0, sess.get("active_jobs", 1) - 1)
            sess["last_seen"] = time.time()
        try:
            await asyncio.shield(run_in_threadpool(secure_delete_dir, job_dir))
        except BaseException:
            secure_delete_dir(job_dir)


async def api_convert(request):
    try:
        form = await request.form()
        uploads = [v for k, v in form.multi_items() if k == "files" and isinstance(v, UploadFile)]
        if not uploads:
            return JSONResponse({"error": "Please attach at least one file."}, status_code=400)

        target = str(form.get("target_format", "")).strip().lower()
        if target not in SUPPORTED_TARGET_FORMATS:
            return JSONResponse({"error": f"Invalid target format '{target}'."}, status_code=400)

        merge = str(form.get("merge", "false")).lower() == "true"
        dpi = max(72, min(400, int(form.get("dpi", 200) or 200)))
        page_size = str(form.get("page_size", "fit")).lower()
        quality = max(30, min(100, int(form.get("quality", 92) or 92)))

        result = await _run_protected_job(
            request,
            uploads,
            lambda saved, job_id, job_dir: _convert_sync(saved, job_id, job_dir, target, merge, dpi, page_size, quality),
        )
        return JSONResponse(result)
    except RateLimitError as exc:
        return JSONResponse({"error": str(exc)}, status_code=429)
    except PermissionError as exc:
        return JSONResponse({"error": str(exc)}, status_code=401)
    except ValueError as exc:
        return JSONResponse({"error": str(exc)}, status_code=400)
    except Exception as exc:
        print(f"[JOB_ERR] {exc}", flush=True)
        return JSONResponse({"error": "Processing failed."}, status_code=400)


async def api_compress(request):
    try:
        form = await request.form()
        uploads = [v for k, v in form.multi_items() if k == "files" and isinstance(v, UploadFile)]
        if not uploads:
            return JSONResponse({"error": "Please attach at least one file."}, status_code=400)

        compress_mode = str(form.get("compress_mode", "preset")).strip().lower()
        if compress_mode not in {"preset", "target_size"}:
            compress_mode = "preset"

        preset = str(form.get("preset", "balanced")).strip().lower()
        if preset not in {"light", "balanced", "maximum", "custom"}:
            preset = "balanced"

        raw_q = form.get("quality")
        custom_q = int(raw_q) if raw_q not in (None, "", "null") else None
        raw_dim = form.get("max_dim")
        max_dim = int(raw_dim) if raw_dim not in (None, "", "null") else None
        allow_rasterize = str(form.get("allow_rasterize", "false")).strip().lower() == "true"

        target_bytes: int | None = None
        if compress_mode == "target_size":
            raw_val = form.get("target_size")
            if raw_val in (None, "", "null"):
                return JSONResponse({"error": "Please enter a numerical target size (e.g., 100 KB or 0.5 MB)."}, status_code=400)
            target_val = float(raw_val)
            if not math.isfinite(target_val) or target_val <= 0:
                return JSONResponse({"error": "Target size must be greater than 0."}, status_code=400)
            unit = str(form.get("target_unit", "kb")).strip().lower()
            mult = 1024 * 1024 if unit == "mb" else 1024
            target_bytes = max(1024, int(round(target_val * mult)))

        result = await _run_protected_job(
            request,
            uploads,
            lambda saved, job_id, job_dir: _compress_sync(
                saved,
                job_id,
                job_dir,
                compress_mode,
                preset,
                custom_q,
                max_dim,
                target_bytes,
                allow_rasterize=allow_rasterize,
            ),
        )
        return JSONResponse(result)
    except RateLimitError as exc:
        return JSONResponse({"error": str(exc)}, status_code=429)
    except PermissionError as exc:
        return JSONResponse({"error": str(exc)}, status_code=401)
    except ValueError as exc:
        return JSONResponse({"error": str(exc)}, status_code=400)
    except Exception as exc:
        print(f"[JOB_ERR] {exc}", flush=True)
        return JSONResponse({"error": "Processing failed."}, status_code=400)


async def api_expand(request):
    try:
        form = await request.form()
        uploads = [v for k, v in form.multi_items() if k == "files" and isinstance(v, UploadFile)]
        if not uploads:
            return JSONResponse({"error": "Please attach at least one file."}, status_code=400)

        expand_mode = str(form.get("expand_mode", "exact_size")).strip().lower()
        if expand_mode not in {"exact_size", "preset"}:
            expand_mode = "exact_size"

        preset = str(form.get("preset", "high")).strip().lower()
        if preset not in {"moderate", "high", "maximum", "custom"}:
            preset = "high"

        raw_scale = form.get("scale")
        custom_scale = float(raw_scale) if raw_scale not in (None, "", "null") else None
        raw_q = form.get("quality")
        custom_q = int(raw_q) if raw_q not in (None, "", "null") else None
        raw_pdf_dpi = form.get("pdf_raster_dpi")
        pdf_raster_dpi = int(raw_pdf_dpi) if raw_pdf_dpi not in (None, "", "null") else 0

        preserve_dims = str(form.get("preserve_dims", "false")).strip().lower() == "true"
        shrink_if_larger = str(form.get("shrink_if_larger", "false")).strip().lower() == "true"
        match_mode = str(form.get("match_mode", "exact")).strip().lower()
        if match_mode not in {"exact", "at_least"}:
            match_mode = "exact"

        target_bytes: int | None = None
        if expand_mode == "exact_size":
            raw_val = form.get("target_size")
            if raw_val in (None, "", "null"):
                return JSONResponse({"error": "Please enter the exact size required (e.g., 200 KB or 2 MB)."}, status_code=400)
            target_val = float(raw_val)
            if not math.isfinite(target_val) or target_val <= 0:
                return JSONResponse({"error": "Exact size required must be greater than 0."}, status_code=400)
            unit = str(form.get("target_unit", "kb")).strip().lower()
            mult = 1024 * 1024 if unit == "mb" else 1024
            computed = int(round(target_val * mult))
            if computed > MAX_EXPAND_BYTES:
                return JSONResponse({"error": "Maximum expand target size is 200 MB per file."}, status_code=400)
            target_bytes = max(1024, computed)

        result = await _run_protected_job(
            request,
            uploads,
            lambda saved, job_id, job_dir: _expand_sync(
                saved,
                job_id,
                job_dir,
                expand_mode,
                preset,
                custom_scale,
                custom_q,
                pdf_raster_dpi,
                target_bytes,
                preserve_dims,
                shrink_if_larger,
                match_mode,
            ),
        )
        return JSONResponse(result)
    except RateLimitError as exc:
        return JSONResponse({"error": str(exc)}, status_code=429)
    except PermissionError as exc:
        return JSONResponse({"error": str(exc)}, status_code=401)
    except ValueError as exc:
        return JSONResponse({"error": str(exc)}, status_code=400)
    except Exception as exc:
        print(f"[JOB_ERR] {exc}", flush=True)
        return JSONResponse({"error": "Processing failed."}, status_code=400)


async def api_merge(request):
    try:
        form = await request.form()
        uploads = [v for k, v in form.multi_items() if k == "files" and isinstance(v, UploadFile)]
        if not uploads:
            return JSONResponse({"error": "Please attach files to merge."}, status_code=400)

        target = str(form.get("target_format", "")).strip().lower()
        if target not in SUPPORTED_TARGET_FORMATS:
            return JSONResponse({"error": f"Invalid merge format '{target}'."}, status_code=400)

        layout = str(form.get("layout", "vertical")).strip().lower()
        if layout not in {"vertical", "horizontal", "grid"}:
            layout = "vertical"
        match_scale = str(form.get("match_scale", "original")).strip().lower()
        if match_scale not in {"original", "fit_width"}:
            match_scale = "original"
        gap = max(0, min(100, int(form.get("gap", 0) or 0)))
        page_size = str(form.get("page_size", "fit")).strip().lower()
        page_break = str(form.get("page_break", "true")).lower() == "true"
        dpi = max(72, min(400, int(form.get("dpi", 200) or 200)))

        result = await _run_protected_job(
            request,
            uploads,
            lambda saved, job_id, job_dir: _merge_sync(
                saved, job_id, job_dir, target, layout, match_scale, gap, page_size, page_break, dpi
            ),
        )
        return JSONResponse(result)
    except RateLimitError as exc:
        return JSONResponse({"error": str(exc)}, status_code=429)
    except PermissionError as exc:
        return JSONResponse({"error": str(exc)}, status_code=401)
    except ValueError as exc:
        return JSONResponse({"error": str(exc)}, status_code=400)
    except Exception as exc:
        print(f"[JOB_ERR] {exc}", flush=True)
        return JSONResponse({"error": "Processing failed."}, status_code=400)


async def api_scan_pdf(request):
    try:
        form = await request.form()
        uploads = [v for k, v in form.multi_items() if k == "files" and isinstance(v, UploadFile)]
        if not uploads:
            return JSONResponse({"error": "Capture, scan, or add at least one page first."}, status_code=400)

        page_size = str(form.get("page_size", "a4")).strip().lower()
        if page_size not in {"fit", "a4", "letter"}:
            page_size = "a4"

        filter_mode = str(form.get("filter_mode", "enhanced")).strip().lower()
        if filter_mode not in {"original", "enhanced", "grayscale", "bw"}:
            filter_mode = "enhanced"

        quality = max(55, min(95, int(form.get("quality", 86) or 86)))

        rotations: list[int] = []
        raw_rot = str(form.get("rotations", "")).strip()
        if raw_rot:
            try:
                parsed = json.loads(raw_rot)
                if isinstance(parsed, list):
                    rotations = [int(x) % 360 for x in parsed[:MAX_UPLOAD_FILES]]
            except Exception:
                rotations = []

        include_loc = str(form.get("include_location", "false")).strip().lower() == "true"
        location_label = ""
        if include_loc:
            raw_loc = _XML_CTRL_RE.sub("", str(form.get("location_label", ""))).strip()
            location_label = re.sub(r"[^A-Za-z0-9.,°\-+ /:]", "", raw_loc)[:100].strip()

        raw_src = _XML_CTRL_RE.sub("", str(form.get("source_label", ""))).strip()
        source_label = re.sub(r"[^A-Za-z0-9,./+\- ]", "", raw_src)[:60].strip()

        job_title = _XML_CTRL_RE.sub("", str(form.get("job_title", ""))).strip()[:120]
        out_stem = job_title or f"scan_{time.strftime('%Y%m%d_%H%M%S', time.localtime())}"
        summary_parts = [f"{len(uploads)} input item{'s' if len(uploads) != 1 else ''}"]
        if source_label:
            summary_parts.append(source_label)
        if location_label:
            summary_parts.append(f"Location: {location_label}")

        result = await _run_protected_job(
            request,
            uploads,
            lambda saved, job_id, job_dir: _scan_pages_to_pdf_sync(
                saved,
                job_id,
                job_dir,
                page_size,
                filter_mode,
                quality,
                rotations,
                out_stem,
                location_label,
                source_label,
            ),
            custom_summary=" · ".join(summary_parts),
            allowed_exts=SCAN_IMPORT_EXTS,
            validator_fn=_validate_scan_upload_content,
        )
        return JSONResponse(result)
    except RateLimitError as exc:
        return JSONResponse({"error": str(exc)}, status_code=429)
    except PermissionError as exc:
        return JSONResponse({"error": str(exc)}, status_code=401)
    except ValueError as exc:
        return JSONResponse({"error": str(exc)}, status_code=400)
    except Exception as exc:
        print(f"[JOB_ERR] {exc}", flush=True)
        return JSONResponse({"error": "Processing failed."}, status_code=400)


async def api_markdown(request):
    try:
        form = await request.form()
        uploads = [v for k, v in form.multi_items() if k == "files" and isinstance(v, UploadFile)]
        if not uploads:
            return JSONResponse({"error": "Please attach at least one PDF, DOC, or DOCX file."}, status_code=400)

        preset = str(form.get("preset", "clean")).strip().lower()
        if preset == "raw":
            preset = "preserve"
        if preset not in {"clean", "compact", "preserve"}:
            preset = "clean"

        tokenizer_name = str(form.get("tokenizer", "o200k_base")).strip().lower()
        if tokenizer_name not in {"o200k_base", "cl100k_base"}:
            tokenizer_name = "o200k_base"

        combine = str(form.get("combine", "false")).strip().lower() == "true"

        result = await _run_protected_job(
            request,
            uploads,
            lambda saved, job_id, job_dir: _markdown_sync(saved, job_id, job_dir, preset, tokenizer_name, combine),
        )
        return JSONResponse(result)
    except RateLimitError as exc:
        return JSONResponse({"error": str(exc)}, status_code=429)
    except PermissionError as exc:
        return JSONResponse({"error": str(exc)}, status_code=401)
    except ValueError as exc:
        return JSONResponse({"error": str(exc)}, status_code=400)
    except Exception as exc:
        print(f"[JOB_ERR] {exc}", flush=True)
        return JSONResponse({"error": "Processing failed."}, status_code=400)


def _is_local_scanner_enabled(request) -> bool:
    client = request.client
    if client is None or not client.host:
        return False
    return client.host in {"127.0.0.1", "::1"}


async def api_scanner_bridge_script(request):
    data = await run_in_threadpool(_get_cached_app_file_bytes, APP_DIR, "scanner_bridge.py")
    if data is None:
        return JSONResponse({"error": "Scanner helper script is unavailable."}, status_code=404)
    return Response(
        content=data,
        media_type="text/x-python; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="scanner_bridge.py"'},
    )


async def api_scanner_bridge_launcher(request):
    data = await run_in_threadpool(_get_cached_app_file_bytes, APP_DIR, "Start-ScannerBridge.bat")
    if data is None:
        return JSONResponse({"error": "Scanner helper launcher is unavailable."}, status_code=404)
    return Response(
        content=data,
        media_type="application/octet-stream",
        headers={"Content-Disposition": 'attachment; filename="Start-ScannerBridge.bat"'},
    )


async def api_local_scanner_status(request):
    if not _is_local_scanner_enabled(request):
        return JSONResponse({"ok": False, "error": "Direct hardware scanner access is restricted to loopback requests."}, status_code=404)
    return JSONResponse(scanner_bridge.get_bridge_status())


async def api_local_scanner_devices(request):
    if not _is_local_scanner_enabled(request):
        return JSONResponse({"error": "Direct hardware scanner access is restricted to loopback requests."}, status_code=404)
    try:
        devices, warnings = await run_in_threadpool(scanner_bridge.list_all_devices)
        return JSONResponse({"devices": devices, "warnings": warnings})
    except Exception as exc:
        return JSONResponse({"error": str(exc)}, status_code=500)


async def api_local_scanner_escl_probe(request):
    if not _is_local_scanner_enabled(request):
        return JSONResponse({"error": "Direct hardware scanner access is restricted to loopback requests."}, status_code=404)
    try:
        payload = await request.json()
        if not isinstance(payload, dict):
            raise ValueError("JSON object expected.")
        safe_url = scanner_bridge.normalize_escl_base_url(
            str(payload.get("url", "")), allow_loopback=False
        )
        info = await run_in_threadpool(
            scanner_bridge.probe_escl,
            safe_url,
            bool(payload.get("allow_insecure_tls", False)),
            bool(payload.get("register", True)),
        )
        return JSONResponse({"device": info})
    except Exception as exc:
        return JSONResponse({"error": str(exc)}, status_code=400)


async def api_local_scanner_scan(request):
    if not _is_local_scanner_enabled(request):
        return JSONResponse({"error": "Direct hardware scanner access is restricted to loopback requests."}, status_code=404)
    try:
        payload = await request.json()
        if not isinstance(payload, dict):
            raise ValueError("JSON object expected.")
        if str(payload.get("backend", "")).strip().lower() == "escl":
            dev_id = str(payload.get("device_id", "")).strip()
            escl_raw = str(payload.get("escl_url", "")).strip() or (
                dev_id[5:] if dev_id.startswith("escl:") else ""
            )
            if escl_raw:
                payload = dict(payload)
                payload["escl_url"] = scanner_bridge.normalize_escl_base_url(
                    escl_raw, allow_loopback=False
                )
        pages = await run_in_threadpool(scanner_bridge.execute_scan, payload)
        if not pages:
            return JSONResponse(
                {"error": "No pages were returned by the scanner. Place a page on the glass or feeder and try again."},
                status_code=400,
            )
        return JSONResponse({"pages": pages})
    except ValueError as exc:
        return JSONResponse({"error": str(exc)}, status_code=400)
    except Exception as exc:
        return JSONResponse({"error": str(exc)}, status_code=500)


def _read_and_decrypt_session_file(sess: dict[str, Any], job_id: str, storage_key: str) -> tuple[str, bytes, bool]:
    with runtime.sessions_lock:
        if sess.get("wiped"):
            raise FileNotFoundError("File not found, expired, or wiped.")
        job_entry = sess.get("jobs", {}).get(job_id)
        finfo = job_entry.get("files", {}).get(storage_key) if job_entry else None
        if finfo is None:
            raise FileNotFoundError("File not found, expired, or wiped.")
        nonce = finfo["nonce"]
        ct = finfo.get("ct")
        enc_path = finfo.get("enc_path")
        aes_key = bytes(sess["aes_key"])
        sid = sess["session_id"]
        display_name = str(finfo.get("display_name") or storage_key)
        is_bundle = bool(finfo.get("is_bundle"))

    if ct is None and enc_path is not None:
        ep = Path(enc_path)
        if not ep.is_file():
            raise FileNotFoundError("File not found or wiped.")
        ct = ep.read_bytes()
    if ct is None:
        raise FileNotFoundError("File not found or wiped.")

    aad = f"{sid}:{job_id}:{storage_key}".encode("utf-8")
    pt = AESGCM(aes_key).decrypt(nonce, ct, aad)
    return display_name, pt, is_bundle


def _replace_session_file_bytes(
    sess: dict[str, Any],
    job_id: str,
    storage_key: str,
    new_bytes: bytes,
    new_display_name: str,
    *,
    is_locked: bool,
    lock_format: str | None,
) -> None:
    sid = sess["session_id"]
    with runtime.sessions_lock:
        if sess.get("wiped"):
            raise PermissionError("Session wiped.")
        aes_key = bytes(sess["aes_key"])
    nonce = os.urandom(12)
    aad = f"{sid}:{job_id}:{storage_key}".encode("utf-8")
    ct = AESGCM(aes_key).encrypt(nonce, new_bytes, aad)
    new_enc_path: Path | None = None
    mem_ct: bytes | None = ct
    if len(ct) > MAX_RAM_VAULT_BYTES:
        new_enc_path = JOBS_DIR / f"enc_{secrets.token_hex(16)}.enc"
        new_enc_path.write_bytes(ct)
        mem_ct = None

    old_enc_path: Path | None = None
    with runtime.sessions_lock:
        job_entry = sess.get("jobs", {}).get(job_id)
        finfo = job_entry.get("files", {}).get(storage_key) if job_entry else None
        if finfo is None or sess.get("wiped"):
            if new_enc_path is not None:
                secure_delete_file(new_enc_path)
            raise FileNotFoundError("File not found, expired, or wiped.")
        if finfo.get("enc_path") is not None:
            old_enc_path = Path(finfo["enc_path"])
        finfo["nonce"] = nonce
        finfo["ct"] = mem_ct
        finfo["enc_path"] = new_enc_path
        finfo["size"] = len(new_bytes)
        finfo["display_name"] = new_display_name
        finfo["is_locked"] = is_locked
        finfo["lock_format"] = lock_format
        job_entry["bundle_dirty"] = True
        sess["last_seen"] = time.time()

    if old_enc_path is not None:
        secure_delete_file(old_enc_path)


async def api_session_files_rename(request):
    try:
        sess = _authenticate_session(request)
    except PermissionError as exc:
        return JSONResponse({"error": str(exc)}, status_code=401)
    try:
        body = await request.json()
        job_id = str(body.get("job_id", "")).strip()
        storage_key = Path(str(body.get("download_url", ""))).name
        new_name = str(body.get("name", ""))
        if not job_id or not storage_key:
            return JSONResponse({"error": "Missing file reference."}, status_code=400)
        with runtime.sessions_lock:
            job_entry = sess.get("jobs", {}).get(job_id)
            finfo = job_entry.get("files", {}).get(storage_key) if job_entry else None
            if finfo is None or finfo.get("is_bundle"):
                return JSONResponse({"error": "File not found, expired, or wiped."}, status_code=404)
            current_name = str(finfo.get("display_name") or storage_key)
            resolved = safe_rename_preserving_ext(current_name, new_name)
            finfo["display_name"] = resolved
            job_entry["bundle_dirty"] = True
            sess["last_seen"] = time.time()
        return JSONResponse({
            "job_id": job_id,
            "download_url": f"/api/download/{job_id}/{storage_key}",
            "output_name": resolved,
            "old_name": current_name,
        })
    except FileLockError as exc:
        return JSONResponse({"error": exc.message, "code": exc.code}, status_code=exc.status_code)
    except Exception as exc:
        return JSONResponse({"error": f"Could not rename file: {exc}"}, status_code=400)


async def api_session_files_lock(request):
    try:
        sess = _authenticate_session(request)
    except PermissionError as exc:
        return JSONResponse({"error": str(exc)}, status_code=401)
    client_ip = _get_client_ip(request)
    if not _check_rate_limit(client_ip, "process", 40, 60.0):
        return JSONResponse({"error": "Rate limit exceeded. Please wait a moment."}, status_code=429)
    try:
        body = await request.json()
        job_id = str(body.get("job_id", "")).strip()
        storage_key = Path(str(body.get("download_url", ""))).name
        password = str(body.get("password", ""))
        if not job_id or not storage_key:
            return JSONResponse({"error": "Missing file reference."}, status_code=400)

        def _do_lock():
            cur_name, pt, is_bundle = _read_and_decrypt_session_file(sess, job_id, storage_key)
            if is_bundle:
                raise FileLockError("Lock individual files instead of the batch zip.", status_code=400)
            locked_name, _mime, locked_bytes, lock_fmt = lock_file_bytes(cur_name, pt, password)
            _replace_session_file_bytes(
                sess,
                job_id,
                storage_key,
                locked_bytes,
                locked_name,
                is_locked=True,
                lock_format=lock_fmt,
            )
            return {
                "job_id": job_id,
                "download_url": f"/api/download/{job_id}/{storage_key}",
                "output_name": locked_name,
                "output_bytes": len(locked_bytes),
                "is_locked": True,
                "lock_format": lock_fmt,
            }

        res = await run_in_threadpool(_do_lock)
        return JSONResponse(res)
    except FileNotFoundError as exc:
        return JSONResponse({"error": str(exc)}, status_code=404)
    except FileLockError as exc:
        return JSONResponse({"error": exc.message, "code": exc.code}, status_code=exc.status_code)
    except PermissionError as exc:
        return JSONResponse({"error": str(exc)}, status_code=401)
    except Exception as exc:
        return JSONResponse({"error": f"Could not lock file: {exc}"}, status_code=400)


async def api_session_files_unlock(request):
    try:
        sess = _authenticate_session(request)
    except PermissionError as exc:
        return JSONResponse({"error": str(exc)}, status_code=401)
    client_ip = _get_client_ip(request)
    if not _check_rate_limit(client_ip, "process", 40, 60.0):
        return JSONResponse({"error": "Rate limit exceeded. Please wait a moment."}, status_code=429)
    try:
        body = await request.json()
        job_id = str(body.get("job_id", "")).strip()
        storage_key = Path(str(body.get("download_url", ""))).name
        password = str(body.get("password", ""))
        if not job_id or not storage_key:
            return JSONResponse({"error": "Missing file reference."}, status_code=400)

        def _do_unlock():
            cur_name, pt, is_bundle = _read_and_decrypt_session_file(sess, job_id, storage_key)
            if is_bundle:
                raise FileLockError("Unlock individual files instead of the batch zip.", status_code=400)
            unlocked_name, _mime, unlocked_bytes = unlock_file_bytes(cur_name, pt, password)
            _replace_session_file_bytes(
                sess,
                job_id,
                storage_key,
                unlocked_bytes,
                unlocked_name,
                is_locked=False,
                lock_format=None,
            )
            return {
                "job_id": job_id,
                "download_url": f"/api/download/{job_id}/{storage_key}",
                "output_name": unlocked_name,
                "output_bytes": len(unlocked_bytes),
                "is_locked": False,
                "lock_format": None,
            }

        res = await run_in_threadpool(_do_unlock)
        return JSONResponse(res)
    except FileNotFoundError as exc:
        return JSONResponse({"error": str(exc)}, status_code=404)
    except FileLockError as exc:
        return JSONResponse({"error": exc.message, "code": exc.code}, status_code=exc.status_code)
    except PermissionError as exc:
        return JSONResponse({"error": str(exc)}, status_code=401)
    except Exception as exc:
        return JSONResponse({"error": f"Could not unlock file: {exc}"}, status_code=400)


async def api_session_unlock_upload(request):
    try:
        _authenticate_session(request)
    except PermissionError as exc:
        return JSONResponse({"error": str(exc)}, status_code=401)
    client_ip = _get_client_ip(request)
    if not _check_rate_limit(client_ip, "process", 40, 60.0):
        return JSONResponse({"error": "Rate limit exceeded. Please wait a moment."}, status_code=429)
    form = await request.form()
    uf = form.get("file")
    password = str(form.get("password", ""))
    if uf is None or not hasattr(uf, "read"):
        return JSONResponse({"error": "Select a locked file (.locked or password-protected PDF)."}, status_code=400)
    try:
        raw_bytes = await uf.read()
        if len(raw_bytes) > MAX_UPLOAD_FILE_BYTES:
            return JSONResponse({"error": "File exceeds 100 MB safety limit."}, status_code=413)
        orig_name = uf.filename or "file"
        unlocked_name, _mime, unlocked_bytes = await run_in_threadpool(
            unlock_file_bytes, orig_name, raw_bytes, password
        )
        safe_dl = sanitize_filename(unlocked_name)
        return Response(
            content=unlocked_bytes,
            media_type="application/octet-stream",
            headers={
                "Content-Disposition": f'attachment; filename="{safe_dl}"',
                "X-Unlocked-Filename": safe_dl,
                "Cache-Control": "no-store, no-cache, must-revalidate, max-age=0",
                "Pragma": "no-cache",
                "X-Content-Type-Options": "nosniff",
            },
        )
    except FileLockError as exc:
        return JSONResponse({"error": exc.message, "code": exc.code}, status_code=exc.status_code)
    except Exception as exc:
        return JSONResponse({"error": f"Could not unlock file: {exc}"}, status_code=400)
    finally:
        try:
            await uf.close()
        except Exception:
            pass


async def api_download(request):
    try:
        sess = _authenticate_session(request)
    except PermissionError as exc:
        return JSONResponse({"error": str(exc)}, status_code=401)

    client_ip = _get_client_ip(request)
    if not _check_rate_limit(client_ip, "download", 120, 60.0):
        return JSONResponse({"error": "Download rate limit exceeded."}, status_code=429)

    job_id = request.path_params["job_id"]
    fname = Path(request.path_params["filename"]).name

    with runtime.sessions_lock:
        job_entry = sess.get("jobs", {}).get(job_id)
        finfo = job_entry.get("files", {}).get(fname) if job_entry else None
        if finfo is None:
            return JSONResponse({"error": "File not found, expired, or wiped."}, status_code=404)
        is_bundle = bool(finfo.get("is_bundle"))
        bundle_dirty = bool(job_entry.get("bundle_dirty")) if job_entry else False
        display_name = str(finfo.get("display_name") or fname)
        nonce = finfo["nonce"]
        ct = finfo.get("ct")
        enc_path = finfo.get("enc_path")
        aes_key = bytes(sess["aes_key"])
        sid = sess["session_id"]
        sibling_entries: list[tuple[str, str, bytes, bytes | None, Path | None, bool]] = []
        if is_bundle and bundle_dirty:
            for sk, sf in job_entry.get("files", {}).items():
                if sf.get("is_bundle"):
                    continue
                sibling_entries.append((
                    sk,
                    str(sf.get("display_name") or sk),
                    sf["nonce"],
                    sf.get("ct"),
                    Path(sf["enc_path"]) if sf.get("enc_path") is not None else None,
                    bool(sf.get("is_locked")),
                ))

    def _dedup_bundle_name(raw_name: str, seen: set[str]) -> str:
        cand = sanitize_filename(raw_name)
        idx = 2
        if cand.lower().endswith(".locked"):
            stem, ext_full = split_filename_parts(cand)
            while cand in seen:
                cand = f"{stem}_{idx}{ext_full}"
                idx += 1
        else:
            stem, ext = cand.rsplit(".", 1) if "." in cand else (cand, "")
            while cand in seen:
                cand = f"{stem}_{idx}.{ext}" if ext else f"{stem}_{idx}"
                idx += 1
        seen.add(cand)
        return cand

    if is_bundle and bundle_dirty and sibling_entries:
        def _build_dynamic_bundle() -> bytes:
            aesgcm = AESGCM(aes_key)
            buf = io.BytesIO()
            seen: set[str] = set()
            with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
                for sk, sname, snonce, sct, sep, sis_locked in sibling_entries:
                    if sct is None and sep is not None and sep.is_file():
                        sct = sep.read_bytes()
                    if sct is None:
                        continue
                    saad = f"{sid}:{job_id}:{sk}".encode("utf-8")
                    spt = aesgcm.decrypt(snonce, sct, saad)
                    if not sis_locked and sk.lower().endswith("_pages.zip") and zipfile.is_zipfile(io.BytesIO(spt)):
                        with zipfile.ZipFile(io.BytesIO(spt), "r") as inner_zf:
                            for member in inner_zf.infolist():
                                if member.is_dir():
                                    continue
                                m_name = _dedup_bundle_name(Path(member.filename).name, seen)
                                zf.writestr(m_name, inner_zf.read(member.filename))
                        continue
                    cand = _dedup_bundle_name(sname, seen)
                    zf.writestr(cand, spt)
            return buf.getvalue()

        try:
            pt = await run_in_threadpool(_build_dynamic_bundle)
        except Exception:
            return JSONResponse({"error": "Decryption verification failed."}, status_code=403)
    else:
        def _decrypt_single() -> bytes:
            raw_ct = ct
            if raw_ct is None and enc_path is not None:
                ep = Path(enc_path)
                if not ep.is_file():
                    raise FileNotFoundError("File not found or wiped.")
                raw_ct = ep.read_bytes()
            if raw_ct is None:
                raise FileNotFoundError("File not found or wiped.")
            aad = f"{sid}:{job_id}:{fname}".encode("utf-8")
            return AESGCM(aes_key).decrypt(nonce, raw_ct, aad)

        try:
            pt = await run_in_threadpool(_decrypt_single)
        except FileNotFoundError:
            return JSONResponse({"error": "File not found or wiped."}, status_code=404)
        except Exception:
            return JSONResponse({"error": "Decryption verification failed."}, status_code=403)

    safe_dl = sanitize_filename(display_name)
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


routes = [
    Route("/", home, methods=["GET"]),
    Route("/healthz", healthz, methods=["GET"]),
    Route("/api/health", health, methods=["GET"]),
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

        if path.startswith("/api/"):
            sec_fetch = request.headers.get("sec-fetch-site", "").strip().lower()
            if sec_fetch and sec_fetch != "same-origin":
                return JSONResponse({"error": "Cross-site API request blocked."}, status_code=403)

            origin = request.headers.get("origin", "").strip()
            if origin:
                if urllib.parse.urlparse(origin).netloc.lower() != host_hdr.strip().lower():
                    return JSONResponse({"error": "Cross-origin API request blocked."}, status_code=403)
            else:
                referer = request.headers.get("referer", "").strip()
                if referer and urllib.parse.urlparse(referer).netloc.lower() != host_hdr.strip().lower():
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
        response.headers["Permissions-Policy"] = "camera=(self), microphone=(), geolocation=(self), usb=(self), bluetooth=(self), serial=(self)"
        response.headers["Content-Security-Policy"] = (
            f"default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' blob: data:; "
            f"media-src 'self' blob:; frame-src 'self' blob:; "
            f"connect-src 'self' ws://{host_hdr} wss://{host_hdr} http://127.0.0.1:8766 http://localhost:8766; object-src 'none'; "
            "base-uri 'self'; form-action 'self'; frame-ancestors 'none'"
        )
        if _is_https_request(request):
            response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
        if path == "/" or path.startswith("/static/") or path.startswith("/api/"):
            response.headers["Cache-Control"] = "no-store, no-cache, must-revalidate, max-age=0"
            response.headers["Pragma"] = "no-cache"
        return response


@asynccontextmanager
async def _lifespan(app_instance):
    wipe_all_jobs_on_disk()
    runtime.reaper_stop.clear()
    reaper = threading.Thread(target=_reaper_loop, name="session-reaper", daemon=True)
    reaper.start()
    try:
        yield
    finally:
        runtime.reaper_stop.set()
        reaper.join(timeout=2.0)
        with runtime.sessions_lock:
            sids = list(runtime.sessions.keys())
        for sid in sids:
            wipe_session(sid)
        wipe_all_jobs_on_disk()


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
    import sys
    import webbrowser

    if sys.stdout is None or sys.stderr is None:
        log_f = open(APP_DIR / "server.log", "a", encoding="utf-8", buffering=1)
        if sys.stdout is None:
            sys.stdout = log_f
        if sys.stderr is None:
            sys.stderr = log_f

    parser = argparse.ArgumentParser(description="Local Offline File Studio (No DB, No Sign-In)")
    parser.add_argument("--host", default="127.0.0.1", help="Bind host (127.0.0.1 for local-only, 0.0.0.0 for LAN)")
    parser.add_argument("--port", type=int, default=0, help="Port (0 auto-selects starting from 8765)")
    parser.add_argument("--open-browser", action="store_true", help="Open the local UI automatically in default browser")
    args = parser.parse_args()

    chosen_port = args.port if args.port > 0 else find_available_port(args.host, 8765)
    url = f"http://127.0.0.1:{chosen_port}"
    print(f"LOCAL FILE STUDIO RUNNING AT {url} (OFFLINE, NO DB, ZERO-RETENTION)", flush=True)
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
