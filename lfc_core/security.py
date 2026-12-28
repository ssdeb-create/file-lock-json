from __future__ import annotations

import base64
import hashlib
import hmac
import io
import ipaddress
import json
import math
import os
import time
import urllib.parse
import zipfile
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from starlette.concurrency import run_in_threadpool
from starlette.datastructures import UploadFile
from starlette.responses import Response

from lfc_core.config import (
    AUTH_COOKIE_NAME,
    AUTH_SESSION_TTL_SECONDS,
    MAX_RATE_BUCKET_KEYS,
    MAX_UPLOAD_FILE_BYTES,
    MAX_UPLOAD_FILES,
    MAX_UPLOAD_TOTAL_BYTES,
    MAX_ZIP_UNCOMPRESSED_BYTES,
    SUPPORTED_INPUT_EXTS,
    TRUSTED_DEVICE_COOKIE_NAME,
    TRUSTED_DEVICE_TTL_SECONDS,
    runtime,
)
from lfc_core.naming import sanitize_filename


class RateLimitError(Exception):
    pass


def hkdf_sha256(master: bytes, info: bytes, *, salt: bytes = b"local-file-studio-v1", length: int = 32) -> bytes:
    return HKDF(
        algorithm=hashes.SHA256(),
        length=length,
        salt=salt,
        info=info,
    ).derive(master)


def sign_json_token(secret: bytes, payload: dict[str, Any], *, sort_keys: bool = True) -> str:
    raw = json.dumps(payload, separators=(",", ":"), sort_keys=sort_keys).encode("utf-8")
    p_b64 = base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")
    sig = hmac.new(secret, p_b64.encode("ascii"), hashlib.sha256).digest()
    s_b64 = base64.urlsafe_b64encode(sig).decode("ascii").rstrip("=")
    return f"{p_b64}.{s_b64}"


def verify_json_token(secret: bytes, token: str, *, check_exp: bool = True) -> dict[str, Any] | None:
    try:
        p_b64, s_b64 = str(token or "").strip().split(".", 1)
        expected = hmac.new(secret, p_b64.encode("ascii"), hashlib.sha256).digest()
        expected_b64 = base64.urlsafe_b64encode(expected).decode("ascii").rstrip("=")
        if not hmac.compare_digest(s_b64, expected_b64):
            return None
        padded = p_b64 + "=" * (-len(p_b64) % 4)
        data = json.loads(base64.urlsafe_b64decode(padded).decode("utf-8"))
        if not isinstance(data, dict):
            return None
        if check_exp:
            exp_val = float(data.get("exp", 0))
            if not math.isfinite(exp_val) or time.time() >= exp_val:
                return None
        return data
    except Exception:
        return None


def _parse_valid_ip(raw: str) -> str:
    try:
        return str(ipaddress.ip_address(raw.strip()))
    except ValueError:
        return ""


def get_client_ip(request) -> str:
    if runtime.trust_proxy_ip:
        hdr = os.environ.get("LFC_TRUSTED_IP_HEADER", "cf-connecting-ip").strip().lower()
        if hdr and hdr != "x-forwarded-for":
            val = _parse_valid_ip(request.headers.get(hdr, ""))
            if val:
                return val
        xff = request.headers.get("x-forwarded-for", "").strip()
        if xff:
            parts = [p.strip() for p in xff.split(",") if p.strip()]
            if parts:
                ip_val = _parse_valid_ip(parts[-1])
                if ip_val:
                    return ip_val
    return request.client.host if request.client and request.client.host else "unknown"


def check_rate_limit(client_ip: str, bucket: str, limit: int, window_seconds: float = 60.0) -> bool:
    now = time.monotonic()
    key = (client_ip, bucket)
    with runtime.rate_lock:
        if key not in runtime.rate_buckets and len(runtime.rate_buckets) >= MAX_RATE_BUCKET_KEYS:
            stale_keys = [
                k for k, q in runtime.rate_buckets.items()
                if not q or (now - q[-1]) > max(window_seconds, 300.0)
            ]
            for sk in stale_keys:
                runtime.rate_buckets.pop(sk, None)
            if len(runtime.rate_buckets) >= MAX_RATE_BUCKET_KEYS:
                same_bucket = [kv for kv in runtime.rate_buckets.items() if kv[0][1] == bucket]
                pool = same_bucket if same_bucket else list(runtime.rate_buckets.items())
                oldest_key = min(pool, key=lambda kv: kv[1][-1] if kv[1] else 0.0)[0]
                runtime.rate_buckets.pop(oldest_key, None)
        dq = runtime.rate_buckets[key]
        while dq and (now - dq[0]) > window_seconds:
            dq.popleft()
        if len(dq) >= limit:
            return False
        dq.append(now)
    return True


def extract_session_creds(request) -> tuple[str, str]:
    sid = request.headers.get("x-session-id", "").strip()
    tok = request.headers.get("x-session-token", "").strip()
    return sid, tok


def authenticate_session(request) -> dict[str, Any]:
    sid, tok = extract_session_creds(request)
    if not sid or not tok:
        raise PermissionError("Missing tab session credentials.")
    client_ip = get_client_ip(request)
    with runtime.sessions_lock:
        sess = runtime.sessions.get(sid)
        if not sess or sess.get("wiped"):
            raise PermissionError("Session expired or wiped.")
        if not hmac.compare_digest(sess["token"], tok):
            raise PermissionError("Invalid session token.")
        if runtime.strict_ip_binding and sess["ip"] != client_ip:
            raise PermissionError("Session IP mismatch.")
        sess["last_seen"] = time.time()
        return sess


def extract_hostname(host_header: str) -> str:
    h = (host_header or "").strip().lower()
    if not h or any(ch.isspace() or ord(ch) < 32 for ch in h) or ";" in h or "@" in h or "/" in h or "\\" in h:
        return ""
    if h.startswith("["):
        end = h.find("]")
        if end == -1:
            return ""
        hostname = h[1:end]
        rest = h[end + 1 :]
        if rest:
            if not rest.startswith(":") or not rest[1:].isascii() or not rest[1:].isdigit():
                return ""
            port = int(rest[1:])
            if port < 1 or port > 65535:
                return ""
        return hostname
    if ":" in h:
        hostname, port_s = h.split(":", 1)
        if not port_s.isascii() or not port_s.isdigit():
            return ""
        port = int(port_s)
        if port < 1 or port > 65535:
            return ""
        return hostname
    return h


def normalize_origin(origin: str) -> str:
    parsed = urllib.parse.urlparse((origin or "").strip())
    scheme = parsed.scheme.lower()
    if scheme not in {"http", "https"} or not parsed.netloc:
        return ""
    return f"{scheme}://{parsed.netloc.lower()}"


def is_allowed_external_origin(origin: str) -> bool:
    norm = normalize_origin(origin)
    if not norm:
        return False
    if norm in runtime.allowed_origins:
        return True
    return any(pat.fullmatch(norm) for pat in runtime.allowed_origin_patterns)


def is_same_or_allowed_origin(origin: str, host_hdr: str) -> bool:
    parsed = urllib.parse.urlparse((origin or "").strip())
    if parsed.scheme.lower() in {"http", "https"} and parsed.netloc.lower() and parsed.netloc.lower() == host_hdr.strip().lower():
        return True
    return is_allowed_external_origin(origin)


def is_direct_cors_path(path: str) -> bool:
    return any(path == p or path.startswith(p) for p in runtime.direct_cors_prefixes)


def apply_cors_headers(response: Response, origin: str) -> None:
    norm = normalize_origin(origin)
    if not norm:
        return
    response.headers["Access-Control-Allow-Origin"] = norm
    response.headers["Access-Control-Allow-Methods"] = "GET, POST, PATCH, DELETE, OPTIONS"
    response.headers["Access-Control-Allow-Headers"] = (
        "Content-Type, X-Requested-With, X-Session-Id, X-Session-Token, X-Upload-Auth"
    )
    response.headers["Access-Control-Expose-Headers"] = "Content-Disposition, X-Unlocked-Filename"
    existing_vary = response.headers.get("Vary", "").strip()
    if not existing_vary:
        response.headers["Vary"] = "Origin"
    elif "origin" not in {v.strip().lower() for v in existing_vary.split(",")}:
        response.headers["Vary"] = f"{existing_vary}, Origin"
    response.headers["Cross-Origin-Resource-Policy"] = "cross-origin"


def is_https_request(request) -> bool:
    if runtime.trust_proxy_ip:
        xfp = request.headers.get("x-forwarded-proto", "").split(",")[0].strip().lower()
        if xfp:
            return xfp == "https"
    return request.url.scheme == "https"


def get_base_url(request) -> str:
    if runtime.public_base_url:
        return runtime.public_base_url
    host_hdr = request.headers.get("host", "127.0.0.1:8765").strip()
    scheme = "https" if is_https_request(request) else "http"
    return f"{scheme}://{host_hdr}"


def set_auth_cookie(response: Response, raw_token: str, request) -> None:
    response.set_cookie(
        key=AUTH_COOKIE_NAME,
        value=raw_token,
        max_age=AUTH_SESSION_TTL_SECONDS,
        httponly=True,
        samesite="lax",
        secure=is_https_request(request),
        path="/",
    )


def clear_auth_cookie(response: Response, request) -> None:
    response.delete_cookie(
        key=AUTH_COOKIE_NAME,
        path="/",
        samesite="lax",
        secure=is_https_request(request),
    )


def set_trusted_device_cookie(response: Response, raw_token: str, request) -> None:
    response.set_cookie(
        key=TRUSTED_DEVICE_COOKIE_NAME,
        value=raw_token,
        max_age=TRUSTED_DEVICE_TTL_SECONDS,
        httponly=True,
        samesite="lax",
        secure=is_https_request(request),
        path="/",
    )


def clear_trusted_device_cookie(response: Response, request) -> None:
    response.delete_cookie(
        key=TRUSTED_DEVICE_COOKIE_NAME,
        path="/",
        samesite="lax",
        secure=is_https_request(request),
    )


def format_server_timing(timings: dict[str, Any]) -> str:
    parts: list[str] = []
    for key, val in timings.items():
        if isinstance(val, (int, float)) and key.endswith("_ms"):
            metric = key[:-3]
            parts.append(f"{metric};dur={val:.1f}")
    if "cache_hit" in timings:
        parts.append(f"cache;desc=\"{'hit' if timings['cache_hit'] else 'miss'}\"")
    if "db_reused" in timings:
        parts.append(f"pool;desc=\"{'reused' if timings['db_reused'] else 'new'}\"")
    return ", ".join(parts)


def get_authenticated_user(request, timings: dict[str, Any] | None = None) -> dict[str, Any] | None:
    tok = request.cookies.get(AUTH_COOKIE_NAME, "").strip()
    if tok and runtime.auth_service is not None:
        try:
            user = runtime.auth_service.get_user_by_session(tok, timings=timings)
            if user is not None:
                return user
        except Exception:
            pass
    return None


def get_job_authenticated_user(request, *, allow_upload_token: bool = True) -> dict[str, Any] | None:
    user = get_authenticated_user(request)
    if user is not None:
        return user
    if allow_upload_token and runtime.auth_service is not None:
        upload_tok = request.headers.get("x-upload-auth", "").strip()
        if upload_tok:
            return runtime.auth_service.get_user_by_upload_token(upload_tok)
    return None


def validate_upload_content(filename: str, ext: str, content: bytes) -> None:
    """Validates magic bytes and container structure so disguised payloads are rejected in RAM."""
    if ext in (".jpg", ".jpeg"):
        if not content.startswith(b"\xff\xd8\xff"):
            raise ValueError(f"File '{filename}' is not a valid JPEG image.")
    elif ext == ".png":
        if not content.startswith(b"\x89PNG\r\n\x1a\n"):
            raise ValueError(f"File '{filename}' is not a valid PNG image.")
    elif ext == ".pdf":
        if b"%PDF-" not in content[:1024]:
            raise ValueError(f"File '{filename}' is not a valid PDF document.")
    elif ext == ".doc":
        if not content.startswith(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"):
            raise ValueError(f"File '{filename}' is not a valid Word .doc file.")
    elif ext == ".docx":
        if not content.startswith(b"PK"):
            raise ValueError(f"File '{filename}' is not a valid .docx archive.")
        try:
            with zipfile.ZipFile(io.BytesIO(content), "r") as zf:
                names = set(zf.namelist())
                if "[Content_Types].xml" not in names or not any(n.startswith("word/") for n in names):
                    raise ValueError(f"File '{filename}' is missing required Word .docx structure.")
                total_uncomp = 0
                for info in zf.infolist():
                    if info.file_size > MAX_ZIP_UNCOMPRESSED_BYTES:
                        raise ValueError(f"File '{filename}' exceeds safe archive extraction limit.")
                    with zf.open(info, "r") as zfh:
                        while True:
                            chunk = zfh.read(262_144)
                            if not chunk:
                                break
                            total_uncomp += len(chunk)
                            if total_uncomp > MAX_ZIP_UNCOMPRESSED_BYTES:
                                raise ValueError(f"File '{filename}' exceeds safe archive extraction limit.")
        except zipfile.BadZipFile as exc:
            raise ValueError(f"File '{filename}' is a corrupted .docx archive.") from exc


def validate_scan_upload_content(filename: str, ext: str, content: bytes) -> None:
    """Validates magic bytes for Scan to PDF inputs (including TIFF, BMP, WebP, and PDF)."""
    if ext in (".jpg", ".jpeg", ".png", ".pdf"):
        validate_upload_content(filename, ext, content)
    elif ext == ".bmp":
        if not content.startswith(b"BM"):
            raise ValueError(f"File '{filename}' is not a valid BMP image.")
    elif ext == ".webp":
        if len(content) < 12 or not content.startswith(b"RIFF") or content[8:12] != b"WEBP":
            raise ValueError(f"File '{filename}' is not a valid WebP image.")
    elif ext in (".tif", ".tiff"):
        if not content.startswith((b"II*\x00", b"MM\x00*", b"II+\x00", b"MM\x00+")):
            raise ValueError(f"File '{filename}' is not a valid TIFF image.")
    else:
        raise ValueError(
            f"Unsupported scan file type '{filename}'. Allowed: jpg, jpeg, png, tif, tiff, bmp, webp, pdf."
        )


async def save_uploads(
    files: list[UploadFile],
    in_dir: Path,
    allowed_exts: set[str] | None = None,
    validator_fn=None,
) -> list[Path]:
    if len(files) > MAX_UPLOAD_FILES:
        for uf in files:
            try:
                await uf.close()
            except Exception:
                pass
        raise ValueError(f"Too many files in one batch (maximum {MAX_UPLOAD_FILES}).")
    exts = allowed_exts if allowed_exts is not None else SUPPORTED_INPUT_EXTS
    validate = validator_fn if validator_fn is not None else validate_upload_content
    saved: list[Path] = []
    seen: set[str] = set()
    total_bytes = 0
    try:
        for uf in files:
            safe = sanitize_filename(uf.filename or "upload")
            ext = Path(safe).suffix.lower()
            if ext not in exts:
                allowed_list = ", ".join(sorted(e.lstrip(".") for e in exts))
                raise ValueError(f"Unsupported file type '{safe}'. Allowed: {allowed_list}.")
            candidate = safe
            idx = 2
            while candidate.lower() in seen:
                p = Path(safe)
                candidate = f"{p.stem}_{idx}{p.suffix}"
                idx += 1
            seen.add(candidate.lower())
            buf = bytearray()
            while True:
                chunk = await uf.read(1024 * 1024)
                if not chunk:
                    break
                buf.extend(chunk)
                if len(buf) > MAX_UPLOAD_FILE_BYTES:
                    raise ValueError(f"File '{safe}' exceeds 100 MB per-file safety limit.")
                if (total_bytes + len(buf)) > MAX_UPLOAD_TOTAL_BYTES:
                    raise ValueError("Combined upload size exceeds 250 MB batch limit.")
            if not buf:
                raise ValueError(f"File '{safe}' is empty.")
            content = bytes(buf)
            total_bytes += len(content)
            dest = in_dir / candidate

            def _validate_and_write(
                fn_name: str = safe,
                fn_ext: str = ext,
                data: bytes = content,
                out_dest: Path = dest,
            ) -> None:
                validate(fn_name, fn_ext, data)
                out_dest.write_bytes(data)

            await run_in_threadpool(_validate_and_write)
            saved.append(dest)
        return saved
    finally:
        for uf in files:
            try:
                await uf.close()
            except Exception:
                pass
