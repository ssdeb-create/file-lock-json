from __future__ import annotations

import json
import mimetypes
import os
import re
import secrets
import struct
from pathlib import Path

import pymupdf
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

LOCK_MAGIC = b"LFCLCK01"
LOCK_EXT = ".locked"
LOCK_MIME = "application/octet-stream"
MIN_LOCK_PASSWORD_LEN = 8
MAX_LOCK_PASSWORD_LEN = 128
DEFAULT_PBKDF2_ITERS = 150_000
MIN_PBKDF2_ITERS = 50_000
MAX_PBKDF2_ITERS = 1_000_000
MAX_HEADER_BYTES = 16_384
SALT_LEN = 16
NONCE_LEN = 12


class FileLockError(Exception):
    def __init__(self, message: str, status_code: int = 400, code: str = "file_lock_error") -> None:
        super().__init__(message)
        self.message = message
        self.status_code = status_code
        self.code = code


_WIN_RESERVED_NAMES = frozenset(
    {"CON", "PRN", "AUX", "NUL"}
    | {f"COM{i}" for i in range(1, 10)}
    | {f"LPT{i}" for i in range(1, 10)}
)
MAX_PDF_PASSWORD_LEN = 40


def _avoid_reserved_stem(stem: str) -> str:
    clean = (stem or "file").rstrip(" .") or "file"
    if clean.upper() in _WIN_RESERVED_NAMES:
        return f"_{clean}"
    return clean


def sanitize_filename(name: str) -> str:
    base = Path(str(name or "file").replace("\\", "/")).name
    cleaned = re.sub(r"[^A-Za-z0-9._ -]", "_", base).strip(" .")
    if not cleaned:
        return "file"
    if len(cleaned) > 190:
        stem, ext = split_filename_parts(cleaned)
        if len(ext) > 64:
            ext = ext[-64:]
        max_stem = max(1, 190 - len(ext))
        cleaned = f"{stem[:max_stem].rstrip(' .') or 'file'}{ext}"
    stem, ext = split_filename_parts(cleaned)
    stem = _avoid_reserved_stem(stem)
    return f"{stem}{ext}"


def split_filename_parts(name: str) -> tuple[str, str]:
    """Splits filename into (stem, preserved_ext), keeping compound `.ext.locked` and dotfiles intact."""
    base = Path(str(name or "file").replace("\\", "/")).name.strip()
    if not base:
        return "file", ""
    lower = base.lower()
    if lower.endswith(LOCK_EXT):
        inner = base[: -len(LOCK_EXT)]
        inner_p = Path(inner)
        if inner_p.suffix:
            ext = f"{inner_p.suffix.lower()}{LOCK_EXT}"
            stem = inner[: -len(inner_p.suffix)].rstrip(" .") or "file"
            return stem, ext
        stem = inner.rstrip(" .") or "file"
        return stem, LOCK_EXT
    p = Path(base)
    ext = p.suffix.lower()
    if not ext:
        return base.rstrip(" .") or "file", ""
    stem = base[: -len(p.suffix)].rstrip(" .") or "file"
    return stem, ext


def safe_rename_preserving_ext(current_name: str, requested_name: str) -> str:
    """Renames a file while preserving its real extension (including `.ext.locked`)."""
    raw = str(requested_name or "").replace("\\", "/").strip()
    if not raw:
        raise FileLockError("Enter a file name.", status_code=400, code="empty_filename")
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in raw):
        raise FileLockError("File name contains invalid control characters.", status_code=400, code="invalid_filename")

    _, orig_ext = split_filename_parts(current_name)
    base_req = Path(raw).name.strip()
    if not base_req:
        raise FileLockError("Enter a valid file name.", status_code=400, code="invalid_filename")

    if orig_ext:
        if base_req.lower().endswith(orig_ext.lower()):
            stem_raw = base_req[: -len(orig_ext)]
        elif orig_ext.lower().endswith(LOCK_EXT):
            inner_ext = orig_ext[: -len(LOCK_EXT)]
            if inner_ext and base_req.lower().endswith(inner_ext.lower()):
                stem_raw = base_req[: -len(inner_ext)]
            elif base_req.lower().endswith(LOCK_EXT):
                stem_raw = base_req[: -len(LOCK_EXT)]
            else:
                stem_raw = base_req
        else:
            stem_raw = base_req
    else:
        stem_raw = base_req

    stem_clean = re.sub(r"[^A-Za-z0-9._ -]", "_", stem_raw).strip(" .")
    if not stem_clean:
        raise FileLockError("Enter a valid file name (letters, numbers, spaces, -, _).", status_code=400, code="invalid_filename")

    max_stem = max(1, 190 - len(orig_ext))
    stem_clean = _avoid_reserved_stem(stem_clean[:max_stem].rstrip(" .") or "file")
    return f"{stem_clean}{orig_ext}"


def validate_lock_password(password: str, *, for_unlock: bool = False) -> str:
    if not isinstance(password, str):
        raise FileLockError("Password must be text.", status_code=400, code="invalid_password")
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in password):
        raise FileLockError("Password contains invalid control characters.", status_code=400, code="invalid_password")
    if for_unlock:
        if not password:
            raise FileLockError("Enter the password to unlock this file.", status_code=400, code="missing_password")
        return password
    if len(password) < MIN_LOCK_PASSWORD_LEN:
        raise FileLockError(
            f"Choose a password of at least {MIN_LOCK_PASSWORD_LEN} characters.",
            status_code=400,
            code="weak_lock_password",
        )
    if len(password) > MAX_LOCK_PASSWORD_LEN:
        raise FileLockError(
            f"Password must not exceed {MAX_LOCK_PASSWORD_LEN} characters.",
            status_code=400,
            code="weak_lock_password",
        )
    return password


def is_locked_container(data: bytes) -> bool:
    return isinstance(data, (bytes, bytearray)) and len(data) > len(LOCK_MAGIC) + 4 and bytes(data[: len(LOCK_MAGIC)]) == LOCK_MAGIC


def is_pdf_filename_or_bytes(filename: str, data: bytes) -> bool:
    if filename.lower().endswith(".pdf"):
        return True
    return data.lstrip()[:5] == b"%PDF-"


def is_pdf_encrypted(data: bytes) -> bool:
    if b"%PDF-" not in data[:1024]:
        return False
    try:
        doc = pymupdf.open(stream=data, filetype="pdf")
    except Exception:
        return False
    try:
        return bool(doc.is_encrypted)
    finally:
        doc.close()


def is_file_locked(filename: str, data: bytes) -> bool:
    if is_locked_container(data):
        return True
    if is_pdf_filename_or_bytes(filename, data):
        return is_pdf_encrypted(data)
    return False


def _derive_key(password: str, salt: bytes, iters: int) -> bytes:
    kdf = PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=salt, iterations=iters)
    return kdf.derive(password.encode("utf-8"))


def _build_locked_pdf_name(filename: str) -> str:
    safe = sanitize_filename(filename)
    stem, ext = split_filename_parts(safe)
    if ext != ".pdf":
        ext = ".pdf"
    if not stem.lower().endswith("_locked"):
        stem = f"{stem}_locked"
    return f"{stem}{ext}"


def _build_unlocked_pdf_name(filename: str) -> str:
    safe = sanitize_filename(filename)
    stem, ext = split_filename_parts(safe)
    if ext != ".pdf":
        ext = ".pdf"
    if stem.lower().endswith("_locked") and len(stem) > len("_locked"):
        stem = stem[: -len("_locked")].rstrip(" ._-") or "file"
    return f"{stem}{ext}"


def _build_locked_container_name(filename: str) -> str:
    safe = sanitize_filename(filename)
    if safe.lower().endswith(LOCK_EXT):
        return safe
    return f"{safe}{LOCK_EXT}"


def _derive_orig_name_from_locked(filename: str, header_name: str | None) -> str:
    candidate = sanitize_filename(header_name or "")
    if header_name and candidate and not candidate.lower().endswith(LOCK_EXT):
        return candidate
    safe = sanitize_filename(filename)
    if safe.lower().endswith(LOCK_EXT) and len(safe) > len(LOCK_EXT):
        return safe[: -len(LOCK_EXT)]
    return "unlocked_file"


def lock_file_bytes(
    filename: str,
    data: bytes,
    password: str,
    mime_type: str = "",
) -> tuple[str, str, bytes, str]:
    """
    Password-locks file bytes.
    - PDFs: native AES-256 PDF encryption (opens in any PDF viewer).
    - All other files: authenticated AES-256-GCM `.locked` container.

    Returns: (locked_filename, locked_mime, locked_bytes, lock_format)
    """
    pw = validate_lock_password(password, for_unlock=False)
    safe_name = sanitize_filename(filename)
    if is_locked_container(data):
        raise FileLockError("This file is already password-locked.", status_code=400, code="already_locked")

    if is_pdf_filename_or_bytes(safe_name, data):
        if len(pw) > MAX_PDF_PASSWORD_LEN:
            raise FileLockError(
                f"PDF passwords must not exceed {MAX_PDF_PASSWORD_LEN} characters for broad PDF viewer compatibility.",
                status_code=400,
                code="weak_lock_password",
            )
        try:
            doc = pymupdf.open(stream=data, filetype="pdf")
        except Exception as exc:
            raise FileLockError(f"Could not open PDF: {exc}", status_code=400, code="invalid_pdf") from exc
        try:
            if doc.is_encrypted:
                raise FileLockError("This PDF is already password-protected.", status_code=400, code="already_locked")
            owner_pw = secrets.token_urlsafe(24)
            out_bytes = doc.tobytes(
                encryption=pymupdf.PDF_ENCRYPT_AES_256,
                user_pw=pw,
                owner_pw=owner_pw,
                permissions=pymupdf.PDF_PERM_PRINT | pymupdf.PDF_PERM_COPY | pymupdf.PDF_PERM_ACCESSIBILITY,
                garbage=3,
                deflate=True,
            )
        finally:
            doc.close()
        return _build_locked_pdf_name(safe_name), "application/pdf", out_bytes, "pdf_aes256"

    guessed_mime = (mime_type or "").strip() or mimetypes.guess_type(safe_name)[0] or "application/octet-stream"
    header_obj = {
        "v": 1,
        "algo": "AES-256-GCM",
        "kdf": "PBKDF2-HMAC-SHA256",
        "iters": DEFAULT_PBKDF2_ITERS,
        "orig_name": safe_name,
        "mime": guessed_mime,
    }
    header_bytes = json.dumps(header_obj, separators=(",", ":"), ensure_ascii=True).encode("utf-8")
    header_len_bytes = struct.pack(">I", len(header_bytes))
    aad = LOCK_MAGIC + header_len_bytes + header_bytes
    salt = os.urandom(SALT_LEN)
    nonce = os.urandom(NONCE_LEN)
    key = _derive_key(pw, salt, DEFAULT_PBKDF2_ITERS)
    ct = AESGCM(key).encrypt(nonce, data, aad)
    envelope = aad + salt + nonce + ct
    return _build_locked_container_name(safe_name), LOCK_MIME, envelope, "lfc_aes256_gcm"


def unlock_file_bytes(
    filename: str,
    data: bytes,
    password: str,
) -> tuple[str, str, bytes]:
    """
    Unlocks a `.locked` AES-256-GCM container or a password-protected PDF.

    Returns: (unlocked_filename, unlocked_mime, plaintext_bytes)
    """
    pw = validate_lock_password(password, for_unlock=True)
    safe_name = sanitize_filename(filename)

    if is_locked_container(data):
        header_len_start = len(LOCK_MAGIC)
        header_len_end = header_len_start + 4
        if len(data) < header_len_end:
            raise FileLockError("Corrupted locked file.", status_code=400, code="corrupt_locked_file")
        header_len = struct.unpack(">I", data[header_len_start:header_len_end])[0]
        if header_len == 0 or header_len > MAX_HEADER_BYTES:
            raise FileLockError("Corrupted locked file header.", status_code=400, code="corrupt_locked_file")
        header_end = header_len_end + header_len
        salt_end = header_end + SALT_LEN
        nonce_end = salt_end + NONCE_LEN
        if len(data) < nonce_end + 16:
            raise FileLockError("Corrupted or truncated locked file.", status_code=400, code="corrupt_locked_file")

        header_bytes = data[header_len_end:header_end]
        try:
            header = json.loads(header_bytes.decode("utf-8"))
        except Exception as exc:
            raise FileLockError("Invalid locked file metadata.", status_code=400, code="corrupt_locked_file") from exc

        if not isinstance(header, dict) or header.get("v") != 1 or header.get("algo") != "AES-256-GCM":
            raise FileLockError("Unsupported locked file version.", status_code=400, code="unsupported_lock_version")
        try:
            iters = int(header.get("iters", 0))
        except (TypeError, ValueError, OverflowError) as exc:
            raise FileLockError("Invalid lock parameters.", status_code=400, code="corrupt_locked_file") from exc
        if iters < MIN_PBKDF2_ITERS or iters > MAX_PBKDF2_ITERS:
            raise FileLockError("Unsupported key derivation iteration count.", status_code=400, code="corrupt_locked_file")

        salt = data[header_end:salt_end]
        nonce = data[salt_end:nonce_end]
        ct = data[nonce_end:]
        aad = data[:header_end]
        key = _derive_key(pw, salt, iters)
        try:
            pt = AESGCM(key).decrypt(nonce, ct, aad)
        except InvalidTag as exc:
            raise FileLockError("Incorrect password or corrupted file.", status_code=403, code="wrong_password") from exc

        orig_name = _derive_orig_name_from_locked(safe_name, str(header.get("orig_name") or ""))
        orig_mime = str(header.get("mime") or "").strip() or mimetypes.guess_type(orig_name)[0] or "application/octet-stream"
        return orig_name, orig_mime, pt

    if is_pdf_filename_or_bytes(safe_name, data):
        try:
            doc = pymupdf.open(stream=data, filetype="pdf")
        except Exception as exc:
            raise FileLockError(f"Could not open PDF: {exc}", status_code=400, code="invalid_pdf") from exc
        try:
            if not doc.is_encrypted:
                raise FileLockError("This PDF is not password-protected.", status_code=400, code="not_locked")
            if doc.authenticate(pw) == 0:
                raise FileLockError("Incorrect password for this PDF.", status_code=403, code="wrong_password")
            out_bytes = doc.tobytes(encryption=pymupdf.PDF_ENCRYPT_NONE, garbage=3, deflate=True)
        finally:
            doc.close()
        return _build_unlocked_pdf_name(safe_name), "application/pdf", out_bytes

    raise FileLockError("This file is not password-locked.", status_code=400, code="not_locked")
