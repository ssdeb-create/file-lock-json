from __future__ import annotations

import asyncio
import gc
import hmac
import io
import json
import math
import os
import re
import secrets
import time
import zipfile
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from starlette.concurrency import run_in_threadpool
from starlette.datastructures import UploadFile
from starlette.responses import JSONResponse, Response

import remote_mcp
import scanner_bridge
from auth_service import SCAN_RETENTION_SECONDS
from file_lock import (
    FileLockError,
    lock_file_bytes,
    safe_rename_preserving_ext,
    split_filename_parts,
    unlock_file_bytes,
)
from lfc_core.config import (
    _XML_CTRL_RE,
    MAX_ACTIVE_SESSIONS,
    MAX_EXPAND_BYTES,
    MAX_RAM_VAULT_BYTES,
    MAX_UPLOAD_FILE_BYTES,
    MAX_UPLOAD_FILES,
    MAX_UPLOAD_TOTAL_BYTES,
    SCAN_IMPORT_EXTS,
    SESSION_HEARTBEAT_TTL_SECONDS,
    SUPPORTED_INPUT_EXTS,
    SUPPORTED_TARGET_FORMATS,
    WS_DISCONNECT_GRACE_SECONDS,
    runtime,
)
from lfc_core.imaging import scan_pages_to_pdf_sync
from lfc_core.jobs import compress_sync, convert_sync, expand_sync, merge_sync
from lfc_core.markdown import markdown_sync
from lfc_core.naming import sanitize_filename
from lfc_core.security import (
    RateLimitError,
    authenticate_session,
    check_rate_limit,
    extract_session_creds,
    get_client_ip,
    get_job_authenticated_user,
    save_uploads,
    validate_scan_upload_content,
    validate_upload_content,
)
from lfc_core.shred import create_job_dir, secure_delete_dir, secure_delete_file
from routes.ws import get_cached_app_file_bytes


def wipe_job_dict(job_entry: dict[str, Any]) -> None:
    files_map = job_entry.get("files", {})
    for finfo in files_map.values():
        finfo["ct"] = None
        enc_path = finfo.get("enc_path")
        if enc_path is not None:
            secure_delete_file(Path(enc_path))
            finfo["enc_path"] = None
    files_map.clear()


def wipe_session_jobs_unlocked(sess: dict[str, Any]) -> None:
    jobs_map = sess.get("jobs", {})
    for jentry in jobs_map.values():
        wipe_job_dict(jentry)
    jobs_map.clear()


def _is_session_expired_unlocked(sess: dict[str, Any], now: float) -> bool:
    if sess.get("active_jobs", 0) > 0:
        return False
    if sess.get("ws_connected"):
        return False
    ws_disc = sess.get("ws_disconnected_at")
    if ws_disc is not None:
        return (now - ws_disc) > WS_DISCONNECT_GRACE_SECONDS
    return (now - sess.get("last_seen", 0)) > SESSION_HEARTBEAT_TTL_SECONDS


def _finalize_wipe_unlocked(sess: dict[str, Any]) -> list[dict[str, Any]]:
    sess["wiped"] = True
    key_buf = sess.get("aes_key")
    if isinstance(key_buf, bytearray):
        for i in range(len(key_buf)):
            key_buf[i] = 0
    jobs_map = sess.get("jobs", {})
    detached = list(jobs_map.values())
    jobs_map.clear()
    return detached


def _wipe_detached_jobs(detached: list[dict[str, Any]]) -> None:
    for jentry in detached:
        wipe_job_dict(jentry)
    gc.collect()


def wipe_session(session_id: str) -> bool:
    with runtime.sessions_lock:
        sess = runtime.sessions.pop(session_id, None)
        if not sess:
            return False
        detached = _finalize_wipe_unlocked(sess)
    _wipe_detached_jobs(detached)
    return True


def wipe_if_expired(session_id: str, now: float) -> bool:
    with runtime.sessions_lock:
        sess = runtime.sessions.get(session_id)
        if not sess or not _is_session_expired_unlocked(sess, now):
            return False
        runtime.sessions.pop(session_id, None)
        detached = _finalize_wipe_unlocked(sess)
    _wipe_detached_jobs(detached)
    return True


def reap_expired_sessions_once() -> None:
    now = time.time()
    with runtime.sessions_lock:
        expired_ids = [
            sid for sid, sess in runtime.sessions.items()
            if _is_session_expired_unlocked(sess, now)
        ]
    for sid in expired_ids:
        wipe_if_expired(sid, now)


def reaper_loop() -> None:
    last_purge = time.monotonic()
    last_export_prune = time.monotonic()
    while not runtime.reaper_stop.wait(3.0):
        try:
            reap_expired_sessions_once()
        except Exception:
            pass
        now_m = time.monotonic()
        if (now_m - last_export_prune) >= 60.0:
            last_export_prune = now_m
            try:
                remote_mcp.prune_expired_exports()
            except Exception:
                pass
        if (now_m - last_purge) >= (12 * 3600):
            last_purge = now_m
            try:
                if runtime.auth_service is not None:
                    runtime.auth_service.purge_expired()
            except Exception:
                pass


def vault_job_outputs(sess: dict[str, Any], job_id: str, out_dir: Path, result: dict[str, Any]) -> None:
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
        if not fpath.is_relative_to(out_dir.resolve()) or not fpath.is_file():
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
            enc_path = runtime.jobs_dir / f"enc_{secrets.token_hex(16)}.enc"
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

    try:
        with runtime.sessions_lock:
            if sess.get("wiped"):
                raise PermissionError("Session wiped while processing.")
            wipe_session_jobs_unlocked(sess)
            sess["jobs"][job_id] = {"files": vault_files, "bundle_key": bundle_key, "bundle_dirty": False}
    except Exception:
        for finfo in vault_files.values():
            if finfo.get("enc_path") is not None:
                secure_delete_file(Path(finfo["enc_path"]))
        raise


async def api_create_session(request):
    client_ip = get_client_ip(request)
    if not check_rate_limit(client_ip, "session_create", 30, 60.0):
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
                old_sid = oldest["session_id"]
                runtime.sessions.pop(old_sid, None)
                oldest["wiped"] = True
                kb = oldest.get("aes_key")
                if isinstance(kb, bytearray):
                    for i in range(len(kb)):
                        kb[i] = 0
                evicted_sess = oldest
            else:
                return JSONResponse({"error": "Server is temporarily busy. Please try again in a moment."}, status_code=503)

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
        await run_in_threadpool(wipe_session_jobs_unlocked, evicted_sess)
    return JSONResponse({
        "ticket_id": sid,
        "session_id": sid,
        "session_token": token,
        "status": "LIVE",
        "ttl_seconds": SESSION_HEARTBEAT_TTL_SECONDS,
    })


async def api_session_ping(request):
    try:
        sess = authenticate_session(request)
        with runtime.sessions_lock:
            sess["ws_disconnected_at"] = None
            sess["last_seen"] = time.time()
        return JSONResponse({"ok": True})
    except PermissionError as exc:
        return JSONResponse({"error": str(exc)}, status_code=401)


async def api_session_wipe(request):
    sid, tok = extract_session_creds(request)
    if not sid or not tok:
        try:
            body = await request.json()
            if isinstance(body, dict):
                sid = str(body.get("session_id", "")).strip()
                tok = str(body.get("session_token", "")).strip()
        except Exception:
            pass

    if sid and tok:
        client_ip = get_client_ip(request)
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


def clean_job_title(raw_title: Any) -> str:
    txt = _XML_CTRL_RE.sub("", str(raw_title or "")).strip()
    return txt[:120]


def default_job_title(mode: str, input_names: list[str], detail: str) -> str:
    label = input_names[0] if len(input_names) == 1 else f"{len(input_names)} files"
    if mode == "convert":
        return f"Convert {label} {detail}".strip()[:120]
    if mode == "compress":
        return f"Compress {label} {detail}".strip()[:120]
    if mode == "expand":
        return f"Expand {label} {detail}".strip()[:120]
    if mode == "merge":
        return f"Merge {label} {detail}".strip()[:120]
    return f"{mode.title()} {label}"[:120]


def parse_vault_file_ids(form) -> list[str]:
    raw = str(form.get("vault_file_ids", "") or "").strip()
    if not raw:
        return []
    try:
        parsed = json.loads(raw)
        if not isinstance(parsed, list):
            return []
        return [str(x).strip() for x in parsed if str(x).strip()][:MAX_UPLOAD_FILES]
    except Exception:
        return [p.strip() for p in raw.split(",") if p.strip()][:MAX_UPLOAD_FILES]


def materialize_vault_files(
    user_id: str,
    vault_file_ids: list[str],
    in_dir: Path,
    existing_names: set[str],
    starting_total_bytes: int = 0,
) -> tuple[list[Path], list[str]]:
    saved: list[Path] = []
    names: list[str] = []
    total_bytes = starting_total_bytes
    for fid in vault_file_ids:
        meta, content = runtime.vault_service.read_file_bytes(user_id, fid)
        raw_name = meta["name"]
        safe = sanitize_filename(raw_name)
        ext = Path(safe).suffix.lower()
        if ext not in SUPPORTED_INPUT_EXTS:
            raise ValueError(
                f"Vault file '{raw_name}' ({ext or 'unknown'}) is not supported by this tool. "
                "Allowed: jpg, jpeg, png, doc, docx, pdf."
            )
        if len(content) > MAX_UPLOAD_FILE_BYTES:
            raise ValueError(f"Vault file '{raw_name}' exceeds 100 MB per-file safety limit.")
        total_bytes += len(content)
        if total_bytes > MAX_UPLOAD_TOTAL_BYTES:
            raise ValueError("Combined batch size exceeds 250 MB limit.")
        validate_upload_content(safe, ext, content)
        stem, ext = split_filename_parts(safe)
        candidate = safe
        idx = 2
        existing_lower = {n.lower() for n in existing_names}
        while candidate.lower() in existing_lower:
            candidate = f"{stem}_{idx}{ext}"
            idx += 1
        existing_names.add(candidate)
        dest = in_dir / candidate
        dest.write_bytes(content)
        saved.append(dest)
        names.append(re.sub(r"[\x00-\x1f\x7f]", "", Path(raw_name).name)[:255] or "file")
    return saved, names


async def run_protected_job(
    request,
    uploads: list[UploadFile],
    worker_fn,
    mode: str,
    job_title: str,
    default_detail: str,
    file_retention_seconds: int | None = None,
    custom_summary: str | None = None,
    vault_file_ids: list[str] | None = None,
    allowed_exts: set[str] | None = None,
    validator_fn=None,
):
    sess = authenticate_session(request)
    client_ip = get_client_ip(request)
    if not check_rate_limit(client_ip, "process", 40, 60.0):
        raise RateLimitError("Rate limit exceeded. Please wait a moment before submitting more files.")

    v_ids = vault_file_ids or []
    auth_user = await run_in_threadpool(
        lambda: get_job_authenticated_user(request, allow_upload_token=True)
    )
    if v_ids and auth_user is None:
        raise PermissionError("Please sign in to process files directly from your Vault.")
    if len(uploads) + len(v_ids) > MAX_UPLOAD_FILES:
        raise ValueError(f"Too many files in one batch (maximum {MAX_UPLOAD_FILES}).")

    exact_input_filenames = [
        re.sub(r"[\x00-\x1f\x7f]", "", Path(uf.filename or "file").name)[:255] or "file"
        for uf in uploads
    ]

    with runtime.sessions_lock:
        if sess.get("wiped"):
            raise PermissionError("Session wiped.")
        sess["active_jobs"] += 1

    job_id = ""
    job_dir: Path | None = None
    try:
        job_id, job_dir = create_job_dir()
        saved = (
            await save_uploads(uploads, job_dir / "in", allowed_exts=allowed_exts, validator_fn=validator_fn)
            if uploads
            else []
        )
        if v_ids and auth_user is not None:
            existing_names = {p.name for p in saved}
            current_bytes = sum(p.stat().st_size for p in saved)
            v_saved, v_names = await run_in_threadpool(
                materialize_vault_files,
                auth_user["id"],
                v_ids,
                job_dir / "in",
                existing_names,
                current_bytes,
            )
            saved.extend(v_saved)
            exact_input_filenames.extend(v_names)

        resolved_title = clean_job_title(job_title) or default_job_title(mode, exact_input_filenames, default_detail)
        result = await run_in_threadpool(worker_fn, saved, job_id, job_dir)
        await run_in_threadpool(vault_job_outputs, sess, job_id, job_dir / "out", result)
        if auth_user is not None and runtime.auth_service.is_ready():
            try:
                retention_info = await run_in_threadpool(
                    runtime.auth_service.record_signed_in_task,
                    auth_user["id"],
                    resolved_title,
                    mode,
                    exact_input_filenames,
                    job_dir / "out",
                    result,
                    file_retention_seconds,
                    custom_summary,
                )
                result["signed_in"] = True
                result["task_id"] = retention_info["task_id"]
                result["job_title"] = retention_info["job_title"]
                result["retention_seconds"] = retention_info["retention_seconds"]
                result["retention_expires_at"] = retention_info["retention_expires_at"]
                result["history_expires_at"] = retention_info["history_expires_at"]
                result["retention_warnings"] = retention_info["warnings"]
            except Exception as exc:
                result["signed_in"] = True
                result["job_title"] = resolved_title
                result["retention_warnings"] = [f"Could not save task history / retained output: {exc}"]
        else:
            result["signed_in"] = False
        return result
    finally:
        with runtime.sessions_lock:
            sess["active_jobs"] = max(0, sess.get("active_jobs", 1) - 1)
            sess["last_seen"] = time.time()
        if job_dir is not None:
            try:
                await asyncio.shield(run_in_threadpool(secure_delete_dir, job_dir))
            except BaseException:
                secure_delete_dir(job_dir)


async def api_convert(request):
    form = None
    try:
        form = await request.form()
        uploads = [v for k, v in form.multi_items() if k == "files" and isinstance(v, UploadFile)]
        vault_ids = parse_vault_file_ids(form)
        if not uploads and not vault_ids:
            return JSONResponse({"error": "Please attach at least one file or select from Vault."}, status_code=400)

        target = str(form.get("target_format", "")).strip().lower()
        if target not in SUPPORTED_TARGET_FORMATS:
            return JSONResponse({"error": f"Invalid target format '{target}'."}, status_code=400)

        merge = str(form.get("merge", "false")).lower() == "true"
        dpi = max(72, min(400, int(form.get("dpi", 200) or 200)))
        page_size = str(form.get("page_size", "fit")).strip().lower()
        if page_size not in {"fit", "a4", "letter"}:
            page_size = "fit"
        quality = max(30, min(100, int(form.get("quality", 92) or 92)))
        job_title = str(form.get("job_title", ""))

        result = await run_protected_job(
            request,
            uploads,
            lambda saved, job_id, job_dir: convert_sync(saved, job_id, job_dir, target, merge, dpi, page_size, quality),
            mode="convert",
            job_title=job_title,
            default_detail=f"to {target.upper()}",
            vault_file_ids=vault_ids,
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
    finally:
        if form is not None:
            try:
                await form.close()
            except Exception:
                pass


async def api_compress(request):
    form = None
    try:
        form = await request.form()
        uploads = [v for k, v in form.multi_items() if k == "files" and isinstance(v, UploadFile)]
        vault_ids = parse_vault_file_ids(form)
        if not uploads and not vault_ids:
            return JSONResponse({"error": "Please attach at least one file or select from Vault."}, status_code=400)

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

        job_title = str(form.get("job_title", ""))
        detail = (
            f"under {form.get('target_size')} {str(form.get('target_unit', 'kb')).upper()}"
            if compress_mode == "target_size"
            else f"({preset.title()})"
        )
        result = await run_protected_job(
            request,
            uploads,
            lambda saved, job_id, job_dir: compress_sync(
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
            mode="compress",
            job_title=job_title,
            default_detail=detail,
            vault_file_ids=vault_ids,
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
    finally:
        if form is not None:
            try:
                await form.close()
            except Exception:
                pass


async def api_expand(request):
    form = None
    try:
        form = await request.form()
        uploads = [v for k, v in form.multi_items() if k == "files" and isinstance(v, UploadFile)]
        vault_ids = parse_vault_file_ids(form)
        if not uploads and not vault_ids:
            return JSONResponse({"error": "Please attach at least one file or select from Vault."}, status_code=400)

        expand_mode = str(form.get("expand_mode", "exact_size")).strip().lower()
        if expand_mode not in {"exact_size", "preset"}:
            expand_mode = "exact_size"

        preset = str(form.get("preset", "high")).strip().lower()
        if preset not in {"moderate", "high", "maximum", "custom"}:
            preset = "high"

        raw_scale = form.get("scale")
        custom_scale = float(raw_scale) if raw_scale not in (None, "", "null") else None
        if custom_scale is not None and (not math.isfinite(custom_scale) or custom_scale <= 0):
            return JSONResponse({"error": "Scale must be a finite number greater than 0."}, status_code=400)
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

        job_title = str(form.get("job_title", ""))
        detail = (
            f"to {form.get('target_size')} {str(form.get('target_unit', 'kb')).upper()}"
            if expand_mode == "exact_size"
            else f"({preset.title()})"
        )
        result = await run_protected_job(
            request,
            uploads,
            lambda saved, job_id, job_dir: expand_sync(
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
            mode="expand",
            job_title=job_title,
            default_detail=detail,
            vault_file_ids=vault_ids,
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
    finally:
        if form is not None:
            try:
                await form.close()
            except Exception:
                pass


async def api_merge(request):
    form = None
    try:
        form = await request.form()
        uploads = [v for k, v in form.multi_items() if k == "files" and isinstance(v, UploadFile)]
        vault_ids = parse_vault_file_ids(form)
        if not uploads and not vault_ids:
            return JSONResponse({"error": "Please attach files to merge or select from Vault."}, status_code=400)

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
        job_title = str(form.get("job_title", ""))

        result = await run_protected_job(
            request,
            uploads,
            lambda saved, job_id, job_dir: merge_sync(
                saved, job_id, job_dir, target, layout, match_scale, gap, page_size, page_break, dpi
            ),
            mode="merge",
            job_title=job_title,
            default_detail=f"into 1 {target.upper()}",
            vault_file_ids=vault_ids,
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
    finally:
        if form is not None:
            try:
                await form.close()
            except Exception:
                pass


async def api_scan_pdf(request):
    form = None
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
                    rotations = [int(x) % 360 for x in parsed[:100]]
            except Exception:
                rotations = []

        include_loc = str(form.get("include_location", "false")).strip().lower() == "true"
        location_label = ""
        if include_loc:
            raw_loc = _XML_CTRL_RE.sub("", str(form.get("location_label", ""))).strip()
            location_label = re.sub(r"[^A-Za-z0-9.,°\-+ /:]", "", raw_loc)[:100].strip()

        raw_src = _XML_CTRL_RE.sub("", str(form.get("source_label", ""))).strip()
        source_label = re.sub(r"[^A-Za-z0-9,./+\- ]", "", raw_src)[:60].strip()

        job_title = str(form.get("job_title", "")).strip()
        out_stem = clean_job_title(job_title) or f"scan_{time.strftime('%Y%m%d_%H%M%S', time.localtime())}"
        summary_parts = [f"{len(uploads)} input item{'s' if len(uploads) != 1 else ''}"]
        if source_label:
            summary_parts.append(source_label)
        if location_label:
            summary_parts.append(f"Location: {location_label}")

        result = await run_protected_job(
            request,
            uploads,
            lambda saved, job_id, job_dir: scan_pages_to_pdf_sync(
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
            mode="scan",
            job_title=job_title or f"Scanned PDF ({len(uploads)} item{'s' if len(uploads) != 1 else ''})",
            default_detail="to PDF",
            file_retention_seconds=SCAN_RETENTION_SECONDS,
            custom_summary=" · ".join(summary_parts),
            allowed_exts=SCAN_IMPORT_EXTS,
            validator_fn=validate_scan_upload_content,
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
    finally:
        if form is not None:
            try:
                await form.close()
            except Exception:
                pass


def is_local_scanner_enabled(request) -> bool:
    """Only allow direct OS hardware scanner endpoints on local loopback runs (never cloud)."""
    if os.environ.get("RENDER") or os.environ.get("FLY_APP_NAME") or runtime.trust_proxy_ip:
        return False
    client = request.client
    if client is None or not client.host:
        return False
    return client.host in {"127.0.0.1", "::1"}


async def api_scanner_bridge_script(request):
    data = await run_in_threadpool(get_cached_app_file_bytes, "scanner_bridge.py")
    if data is None:
        return JSONResponse({"error": "Scanner helper script is unavailable."}, status_code=404)
    return Response(
        content=data,
        media_type="text/x-python; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="scanner_bridge.py"'},
    )


async def api_scanner_bridge_launcher(request):
    data = await run_in_threadpool(get_cached_app_file_bytes, "Start-ScannerBridge.bat")
    if data is None:
        return JSONResponse({"error": "Scanner helper launcher is unavailable."}, status_code=404)
    return Response(
        content=data,
        media_type="application/octet-stream",
        headers={"Content-Disposition": 'attachment; filename="Start-ScannerBridge.bat"'},
    )


async def api_local_scanner_status(request):
    if not is_local_scanner_enabled(request):
        return JSONResponse(
            {"ok": False, "error": "Direct hardware scanner access is only available on local PC runs. Use the Scanner Helper instead."},
            status_code=404,
        )
    return JSONResponse(scanner_bridge.get_bridge_status())


async def api_local_scanner_devices(request):
    if not is_local_scanner_enabled(request):
        return JSONResponse({"error": "Direct hardware scanner access is unavailable here."}, status_code=404)
    try:
        devices, warnings = await run_in_threadpool(scanner_bridge.list_all_devices)
        return JSONResponse({"devices": devices, "warnings": warnings})
    except Exception as exc:
        return JSONResponse({"error": str(exc)}, status_code=500)


async def api_local_scanner_escl_probe(request):
    if not is_local_scanner_enabled(request):
        return JSONResponse({"error": "Direct hardware scanner access is unavailable here."}, status_code=404)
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
    if not is_local_scanner_enabled(request):
        return JSONResponse({"error": "Direct hardware scanner access is unavailable here."}, status_code=404)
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


async def api_markdown(request):
    form = None
    try:
        form = await request.form()
        uploads = [v for k, v in form.multi_items() if k == "files" and isinstance(v, UploadFile)]
        vault_ids = parse_vault_file_ids(form)
        if not uploads and not vault_ids:
            return JSONResponse({"error": "Please attach at least one PDF, DOC, or DOCX file or select from Vault."}, status_code=400)

        preset = str(form.get("preset", "clean")).strip().lower()
        if preset == "raw":
            preset = "preserve"
        if preset not in {"clean", "compact", "preserve"}:
            preset = "clean"

        tokenizer_name = str(form.get("tokenizer", "o200k_base")).strip().lower()
        if tokenizer_name not in {"o200k_base", "cl100k_base"}:
            tokenizer_name = "o200k_base"

        combine = str(form.get("combine", "false")).strip().lower() == "true"
        job_title = str(form.get("job_title", ""))

        result = await run_protected_job(
            request,
            uploads,
            lambda saved, job_id, job_dir: markdown_sync(saved, job_id, job_dir, preset, tokenizer_name, combine),
            mode="markdown",
            job_title=job_title,
            default_detail="to Markdown",
            vault_file_ids=vault_ids,
            allowed_exts={".pdf", ".doc", ".docx"},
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
    finally:
        if form is not None:
            try:
                await form.close()
            except Exception:
                pass


def read_and_decrypt_session_file(sess: dict[str, Any], job_id: str, storage_key: str) -> tuple[str, bytes, bool]:
    with runtime.sessions_lock:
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


def replace_session_file_bytes(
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
        new_enc_path = runtime.jobs_dir / f"enc_{secrets.token_hex(16)}.enc"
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
        sess = authenticate_session(request)
    except PermissionError as exc:
        return JSONResponse({"error": str(exc)}, status_code=401)
    try:
        body = await request.json()
        if not isinstance(body, dict):
            return JSONResponse({"error": "JSON object expected."}, status_code=400)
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
        sess = authenticate_session(request)
    except PermissionError as exc:
        return JSONResponse({"error": str(exc)}, status_code=401)
    client_ip = get_client_ip(request)
    if not check_rate_limit(client_ip, "process", 40, 60.0):
        return JSONResponse({"error": "Rate limit exceeded. Please wait a moment."}, status_code=429)
    try:
        body = await request.json()
        if not isinstance(body, dict):
            return JSONResponse({"error": "JSON object expected."}, status_code=400)
        job_id = str(body.get("job_id", "")).strip()
        storage_key = Path(str(body.get("download_url", ""))).name
        password = str(body.get("password", ""))
        if not job_id or not storage_key:
            return JSONResponse({"error": "Missing file reference."}, status_code=400)

        def _do_lock():
            cur_name, pt, is_bundle = read_and_decrypt_session_file(sess, job_id, storage_key)
            if is_bundle:
                raise FileLockError("Lock individual files instead of the batch zip.", status_code=400)
            locked_name, _mime, locked_bytes, lock_fmt = lock_file_bytes(cur_name, pt, password)
            replace_session_file_bytes(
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
        sess = authenticate_session(request)
    except PermissionError as exc:
        return JSONResponse({"error": str(exc)}, status_code=401)
    client_ip = get_client_ip(request)
    if not check_rate_limit(client_ip, "process", 40, 60.0):
        return JSONResponse({"error": "Rate limit exceeded. Please wait a moment."}, status_code=429)
    try:
        body = await request.json()
        if not isinstance(body, dict):
            return JSONResponse({"error": "JSON object expected."}, status_code=400)
        job_id = str(body.get("job_id", "")).strip()
        storage_key = Path(str(body.get("download_url", ""))).name
        password = str(body.get("password", ""))
        if not job_id or not storage_key:
            return JSONResponse({"error": "Missing file reference."}, status_code=400)

        def _do_unlock():
            cur_name, pt, is_bundle = read_and_decrypt_session_file(sess, job_id, storage_key)
            if is_bundle:
                raise FileLockError("Unlock individual files instead of the batch zip.", status_code=400)
            unlocked_name, _mime, unlocked_bytes = unlock_file_bytes(cur_name, pt, password)
            replace_session_file_bytes(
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
        authenticate_session(request)
    except PermissionError as exc:
        return JSONResponse({"error": str(exc)}, status_code=401)
    client_ip = get_client_ip(request)
    if not check_rate_limit(client_ip, "process", 40, 60.0):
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
        try:
            await form.close()
        except Exception:
            pass


async def api_download(request):
    try:
        sess = authenticate_session(request)
    except PermissionError as exc:
        return JSONResponse({"error": str(exc)}, status_code=401)

    client_ip = get_client_ip(request)
    if not check_rate_limit(client_ip, "download", 120, 60.0):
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
                        raise FileNotFoundError("A bundled file was modified concurrently. Please retry download.")
                    saad = f"{sid}:{job_id}:{sk}".encode("utf-8")
                    spt = aesgcm.decrypt(snonce, sct, saad)
                    if not sis_locked and re.search(r"_pages(?:_\d+)?\.zip$", sk.lower()) and zipfile.is_zipfile(io.BytesIO(spt)):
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
        except FileNotFoundError as exc:
            return JSONResponse({"error": str(exc)}, status_code=409)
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
