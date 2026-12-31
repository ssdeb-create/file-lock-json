from __future__ import annotations

import base64
import hashlib
import hmac
import io
import json
import math
import os
import re
import secrets
import sqlite3
import struct
import threading
import time
import urllib.parse
import zipfile
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from db import Database
from file_lock import FileLockError, lock_file_bytes, safe_rename_preserving_ext, split_filename_parts, unlock_file_bytes
from lfc_core.config import AUTH_SESSION_TTL_SECONDS, TRUSTED_DEVICE_TTL_SECONDS
from lfc_core.naming import make_qr_png_bytes
from lfc_core.security import hkdf_sha256, sign_json_token, verify_json_token
from mailer import EmailConfigError, EmailService

HISTORY_RETENTION_SECONDS = 7 * 86400
FILE_RETENTION_SECONDS = 1 * 86400
SCAN_RETENTION_SECONDS = 7 * 86400
SESSION_CACHE_TTL_SECONDS = max(0.0, min(300.0, float(os.environ.get("LFC_SESSION_CACHE_TTL_SECONDS", "45"))))
VERIFICATION_TTL_SECONDS = 15 * 60
PASSWORD_RESET_TTL_SECONDS = 15 * 60
TWO_FACTOR_TTL_SECONDS = 15 * 60
MAX_VERIFICATION_ATTEMPTS = 5
MAX_PASSWORD_RESET_ATTEMPTS = 5
MAX_TWO_FACTOR_ATTEMPTS = 5

MAX_RETAINED_FILE_BYTES = int(os.environ.get("LFC_MAX_RETAINED_FILE_BYTES", str(50 * 1024 * 1024)))
MAX_RETAINED_USER_BYTES = int(os.environ.get("LFC_MAX_RETAINED_USER_BYTES", str(150 * 1024 * 1024)))
MAX_RETAINED_GLOBAL_BYTES = int(os.environ.get("LFC_MAX_RETAINED_GLOBAL_BYTES", str(700 * 1024 * 1024)))

_EMAIL_RE = re.compile(r"^[a-z0-9.!#$%&'*+/=?^_`{|}~-]+@[a-z0-9-]+(?:\.[a-z0-9-]+)+$")
TOTP_STEP_SECONDS = 30
TOTP_ISSUER = "File Studio"


class AuthError(Exception):
    def __init__(self, message: str, status_code: int = 400, code: str = "auth_error") -> None:
        super().__init__(message)
        self.message = message
        self.status_code = status_code
        self.code = code


def normalize_email(raw: str) -> str:
    email = (raw or "").strip().lower()
    if not email or len(email) > 254 or any(c.isspace() for c in email) or not _EMAIL_RE.match(email):
        raise AuthError("Please enter a valid email address.", status_code=400, code="invalid_email")
    return email


def mask_email(email: str) -> str:
    em = (email or "").strip().lower()
    if "@" not in em:
        return ""
    local, domain = em.split("@", 1)
    if not local:
        return f"***@{domain}"
    return f"{local[0]}***@{domain}"


def generate_totp_secret() -> str:
    return base64.b32encode(os.urandom(20)).decode("ascii").rstrip("=")


def format_totp_secret(secret_b32: str) -> str:
    cleaned = re.sub(r"[^A-Z2-7]", "", (secret_b32 or "").strip().upper())
    return " ".join(cleaned[i : i + 4] for i in range(0, len(cleaned), 4))


def totp_code_for_step(secret_b32: str, step: int, digits: int = 6) -> str:
    cleaned = re.sub(r"[^A-Z2-7]", "", (secret_b32 or "").strip().upper())
    if not cleaned:
        raise ValueError("Empty TOTP secret.")
    padded = cleaned + ("=" * ((8 - len(cleaned) % 8) % 8))
    key = base64.b32decode(padded, casefold=True)
    msg = struct.pack(">Q", int(step))
    digest = hmac.new(key, msg, hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    code_int = (struct.unpack(">I", digest[offset : offset + 4])[0] & 0x7FFFFFFF) % (10 ** digits)
    return f"{code_int:0{digits}d}"


def verify_totp_code(
    secret_b32: str,
    raw_code: str,
    *,
    last_step: int | None = None,
    window: int = 1,
    now: float | None = None,
) -> int | None:
    code = re.sub(r"\s+", "", raw_code or "")
    if not re.fullmatch(r"\d{6}", code) or not secret_b32:
        return None
    cur_step = int((time.time() if now is None else now) // TOTP_STEP_SECONDS)
    matched_step: int | None = None
    for delta in range(window, -window - 1, -1):
        step = cur_step + delta
        if step < 0:
            continue
        if last_step is not None and step <= int(last_step):
            continue
        expected = totp_code_for_step(secret_b32, step)
        if hmac.compare_digest(expected, code) and matched_step is None:
            matched_step = step
    return matched_step


def build_totp_uri(secret_b32: str, account_email: str, issuer: str = TOTP_ISSUER) -> str:
    label = urllib.parse.quote(f"{issuer}:{account_email}", safe=":@")
    q_issuer = urllib.parse.quote(issuer, safe="")
    return f"otpauth://totp/{label}?secret={secret_b32}&issuer={q_issuer}&algorithm=SHA1&digits=6&period={TOTP_STEP_SECONDS}"


def build_totp_qr_data_url(otpauth_uri: str) -> str:
    try:
        png = make_qr_png_bytes(otpauth_uri, scale=6)
        return "data:image/png;base64," + base64.b64encode(png).decode("ascii")
    except Exception:
        return ""


def validate_password_policy(password: str) -> None:
    if not isinstance(password, str):
        raise AuthError("Password must be text.", status_code=400, code="invalid_password")
    if len(password) < 16:
        raise AuthError("Password must be at least 16 characters long.", status_code=400, code="weak_password")
    if len(password) > 128:
        raise AuthError("Password must not exceed 128 characters.", status_code=400, code="weak_password")
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in password):
        raise AuthError("Password contains invalid control characters.", status_code=400, code="invalid_password")
    has_upper = any(ch.isalpha() and ch.isupper() for ch in password)
    has_lower = any(ch.isalpha() and ch.islower() for ch in password)
    has_digit = any(ch.isdigit() for ch in password)
    has_special = any((not ch.isalnum()) and (not ch.isspace()) for ch in password)
    missing: list[str] = []
    if not has_upper:
        missing.append("an uppercase letter")
    if not has_lower:
        missing.append("a lowercase letter")
    if not has_digit:
        missing.append("a number/digit")
    if not has_special:
        missing.append("a special character")
    if missing:
        raise AuthError(
            "Password must be 16+ characters and include " + ", ".join(missing) + ".",
            status_code=400,
            code="weak_password",
        )


def hash_password(password: str) -> str:
    salt = os.urandom(16)
    iters = 310_000
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iters)
    return "pbkdf2_sha256${}${}${}".format(
        iters,
        base64.urlsafe_b64encode(salt).decode("ascii"),
        base64.urlsafe_b64encode(dk).decode("ascii"),
    )


_DUMMY_PASSWORD_HASH: str | None = None
_DUMMY_PASSWORD_LOCK = threading.Lock()


def _get_dummy_password_hash() -> str:
    global _DUMMY_PASSWORD_HASH
    if _DUMMY_PASSWORD_HASH is None:
        with _DUMMY_PASSWORD_LOCK:
            if _DUMMY_PASSWORD_HASH is None:
                _DUMMY_PASSWORD_HASH = hash_password(secrets.token_urlsafe(24))
    return _DUMMY_PASSWORD_HASH


def _is_unique_violation(exc: Exception) -> bool:
    if isinstance(exc, sqlite3.IntegrityError) and "unique" in str(exc).lower():
        return True
    if getattr(exc, "sqlstate", None) == "23505":
        return True
    return type(exc).__name__ == "UniqueViolation"


def verify_password_hash(password: str, stored_hash: str) -> bool:
    try:
        scheme, iter_s, salt_b64, dk_b64 = stored_hash.split("$", 3)
        if scheme != "pbkdf2_sha256":
            return False
        iters = int(iter_s)
        salt = base64.urlsafe_b64decode(salt_b64.encode("ascii"))
        expected = base64.urlsafe_b64decode(dk_b64.encode("ascii"))
        actual = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iters)
        return hmac.compare_digest(actual, expected)
    except Exception:
        return False


def _decode_master_secret(raw: str) -> bytes:
    cleaned = raw.strip()
    if not cleaned:
        return b""
    if len(cleaned) == 64 and all(c in "0123456789abcdefABCDEF" for c in cleaned):
        return bytes.fromhex(cleaned)
    try:
        padded = cleaned + ("=" * ((4 - len(cleaned) % 4) % 4))
        raw_bytes = base64.urlsafe_b64decode(padded.encode("ascii"))
        if len(raw_bytes) >= 32:
            return raw_bytes
    except Exception:
        pass
    return hashlib.sha256(cleaned.encode("utf-8")).digest()


def _derive_subkey(master: bytes, info: bytes) -> bytes:
    return hkdf_sha256(master, info)


class AuthRetentionService:
    """Handles user accounts, email verification, password recovery, 7-day history, and 1-day retained files."""

    def __init__(
        self,
        app_dir: Path,
        db: Database,
        email_service: EmailService,
        master_secret: str | None = None,
    ) -> None:
        self.app_dir = app_dir
        self.db = db
        self.email_service = email_service
        self._master_secret_bytes = self._load_master_secret(master_secret)
        self._upload_user_cache_lock = threading.Lock()
        self._upload_user_cache: dict[str, tuple[float, dict[str, Any]]] = {}
        self._user_invalidated_mono: dict[str, float] = {}
        self._session_cache_lock = threading.Lock()
        # Maps token_hash -> (cache_exp_monotonic, session_exp_epoch, user_dict)
        self._session_cache: dict[str, tuple[float, float, dict[str, Any]]] = {}
        self._mcp_token_cache_lock = threading.Lock()
        # Maps token_hash -> (cache_exp_monotonic, token_id, exp_epoch, user_dict)
        self._mcp_token_cache: dict[str, tuple[float, str, float | None, dict[str, Any]]] = {}
        self._mcp_touch_inflight_lock = threading.Lock()
        self._mcp_touch_inflight: set[str] = set()
        if self._master_secret_bytes:
            self._file_key = _derive_subkey(self._master_secret_bytes, b"lfc-retained-file-enc-v1")
            self._hmac_key = _derive_subkey(self._master_secret_bytes, b"lfc-verification-hmac-v1")
            self._upload_auth_key = _derive_subkey(self._master_secret_bytes, b"lfc-upload-auth-v1")
            self._pii_key = _derive_subkey(self._master_secret_bytes, b"lfc-2fa-pii-enc-v1")
        else:
            self._file_key = b""
            self._hmac_key = b""
            self._upload_auth_key = b""
            self._pii_key = b""

    def _load_master_secret(self, explicit: str | None) -> bytes:
        raw = (explicit if explicit is not None else os.environ.get("LFC_AUTH_MASTER_KEY", "")).strip()
        if raw:
            return _decode_master_secret(raw)
        is_hosted = bool(
            os.environ.get("RENDER", "").strip()
            or os.environ.get("RENDER_SERVICE_ID", "").strip()
            or os.environ.get("RENDER_EXTERNAL_HOSTNAME", "").strip()
            or os.environ.get("FLY_APP_NAME", "").strip()
        )
        if is_hosted:
            return b""
        key_file = self.app_dir / ".lfc_master.key"
        try:
            if key_file.is_file():
                existing = key_file.read_text(encoding="utf-8").strip()
                if existing:
                    return _decode_master_secret(existing)
            generated = base64.urlsafe_b64encode(secrets.token_bytes(32)).decode("ascii")
            try:
                fd = os.open(str(key_file), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
                try:
                    os.write(fd, generated.encode("utf-8"))
                finally:
                    os.close(fd)
                return _decode_master_secret(generated)
            except FileExistsError:
                existing = key_file.read_text(encoding="utf-8").strip()
                if existing:
                    return _decode_master_secret(existing)
                return b""
        except OSError:
            return b""

    def is_ready(self) -> bool:
        return bool(self._master_secret_bytes)

    def _require_ready(self) -> None:
        if not self.is_ready():
            raise AuthError(
                "Server auth encryption key (LFC_AUTH_MASTER_KEY) is not configured in environment variables.",
                status_code=503,
                code="server_unconfigured",
            )

    def _hash_code(self, user_id: str, code: str) -> str:
        self._require_ready()
        return hmac.new(self._hmac_key, f"{user_id}:{code}".encode("utf-8"), hashlib.sha256).hexdigest()

    def _hash_challenge_code(self, challenge_id: str, channel: str, code: str) -> str:
        self._require_ready()
        return hmac.new(
            self._hmac_key,
            f"2fa:{challenge_id}:{channel}:{code}".encode("utf-8"),
            hashlib.sha256,
        ).hexdigest()

    def _encrypt_pii(self, value: str, aad: str) -> bytes:
        self._require_ready()
        nonce = os.urandom(12)
        ct = AESGCM(self._pii_key).encrypt(nonce, value.encode("utf-8"), aad.encode("utf-8"))
        return nonce + ct

    def _decrypt_pii(self, blob: Any, aad: str) -> str:
        if blob is None:
            return ""
        raw = self.db.from_blob(blob)
        if not raw or len(raw) < 28:
            return ""
        self._require_ready()
        nonce, ct = raw[:12], raw[12:]
        try:
            return AESGCM(self._pii_key).decrypt(nonce, ct, aad.encode("utf-8")).decode("utf-8")
        except Exception:
            return ""

    @staticmethod
    def _hash_token(token: str) -> str:
        return hashlib.sha256(token.encode("utf-8")).hexdigest()

    def _issue_trusted_device(self, user_id: str, label: str = "") -> str:
        now = time.time()
        raw_token = secrets.token_urlsafe(32)
        dev_id = secrets.token_urlsafe(12)
        clean_label = re.sub(r"[\x00-\x1f\x7f]+", " ", str(label or "")).strip()[:80]
        self.db.execute(
            """
            INSERT INTO trusted_devices (id, user_id, token_hash, label, created_at, last_used_at, expires_at)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (dev_id, user_id, self._hash_token(raw_token), clean_label, now, now, now + TRUSTED_DEVICE_TTL_SECONDS),
        )
        return raw_token

    def is_trusted_device(self, user_id: str, raw_device_token: str) -> bool:
        cleaned = (raw_device_token or "").strip()
        if not cleaned or len(cleaned) < 20 or not self.is_ready():
            return False
        now = time.time()
        row = self.db.fetchone(
            """
            SELECT id, last_used_at, expires_at
            FROM trusted_devices
            WHERE token_hash = ? AND user_id = ? AND expires_at > ?
            LIMIT 1
            """,
            (self._hash_token(cleaned), user_id, now),
        )
        if not row:
            return False
        if (now - float(row["last_used_at"])) > 300.0:
            self.db.execute("UPDATE trusted_devices SET last_used_at = ? WHERE id = ?", (now, row["id"]))
        return True

    def count_trusted_devices(self, user_id: str) -> int:
        row = self.db.fetchone(
            "SELECT COUNT(*) AS cnt FROM trusted_devices WHERE user_id = ? AND expires_at > ?",
            (user_id, time.time()),
        )
        return int(row["cnt"]) if row else 0

    def revoke_trusted_devices(self, user_id: str, keep_token: str = "") -> int:
        cleaned = (keep_token or "").strip()
        if cleaned:
            keep_hash = self._hash_token(cleaned)
            return self.db.execute(
                "DELETE FROM trusted_devices WHERE user_id = ? AND token_hash <> ?",
                (user_id, keep_hash),
            )
        return self.db.execute("DELETE FROM trusted_devices WHERE user_id = ?", (user_id,))

    def _public_user_from_row(self, row: dict[str, Any]) -> dict[str, Any]:
        uid = str(row.get("id") or "")
        enabled = bool(row.get("two_factor_enabled"))
        pending = (not enabled) and (
            bool(row.get("two_factor_setup_pending")) or bool(row.get("pending_recovery_email_enc"))
        )
        rec_hint = ""
        if enabled and uid:
            rec_email = self._decrypt_pii(row.get("recovery_email_enc"), f"2fa-email:{uid}")
            rec_hint = mask_email(rec_email)
        return {
            "id": row["id"],
            "email": row["email"],
            "is_verified": bool(row["is_verified"]),
            "created_at": float(row["created_at"]),
            "two_factor_enabled": enabled,
            "two_factor_setup_pending": pending,
            "recovery_email_hint": rec_hint,
            "authenticator_enabled": enabled and bool(row.get("totp_secret_enc")),
        }

    def _create_and_send_verification(self, user_id: str, email: str, base_url: str) -> None:
        self._require_ready()
        now = time.time()
        code = f"{secrets.randbelow(1_000_000):06d}"
        token = secrets.token_urlsafe(32)
        ver_id = secrets.token_urlsafe(18)
        code_hash = self._hash_code(user_id, code)
        token_hash = self._hash_token(token)
        expires_at = now + VERIFICATION_TTL_SECONDS

        verify_url = f"{base_url.rstrip('/')}/verify-email?token={token}"
        self.db.execute(
            """
            INSERT INTO email_verifications (id, user_id, email, code_hash, token_hash, attempts, expires_at, consumed_at, created_at)
            VALUES (?, ?, ?, ?, ?, 0, ?, NULL, ?)
            """,
            (ver_id, user_id, email, code_hash, token_hash, expires_at, now),
        )
        try:
            self.email_service.send_verification_email(email, code, verify_url)
        except Exception:
            self.db.execute("DELETE FROM email_verifications WHERE id = ?", (ver_id,))
            raise
        self.db.execute(
            "UPDATE email_verifications SET consumed_at = ? WHERE user_id = ? AND id <> ? AND consumed_at IS NULL AND created_at < ?",
            (now, user_id, ver_id, now),
        )

    def register_user(
        self,
        raw_email: str,
        password: str,
        base_url: str,
        *,
        enable_2fa: bool = False,
        raw_recovery_email: str = "",
    ) -> dict[str, Any]:
        self._require_ready()
        email = normalize_email(raw_email)
        validate_password_policy(password)

        pending_rec_email = ""
        if enable_2fa:
            pending_rec_email = normalize_email(raw_recovery_email)
            if pending_rec_email == email:
                raise AuthError(
                    "Recovery email must be different from your primary account email.",
                    status_code=400,
                    code="invalid_recovery_email",
                )

        existing = self.db.fetchone(
            """
            SELECT id, email, is_verified, password_hash, password_enc,
                   two_factor_setup_pending, pending_recovery_email_enc, updated_at
            FROM users WHERE email = ?
            """,
            (email,),
        )
        if existing and bool(existing["is_verified"]):
            return {
                "ok": True,
                "email": email,
                "verification_sent": True,
                "two_factor_setup_pending": bool(enable_2fa),
                "message": f"If {email} is not already registered, a verification code and link have been sent.",
            }

        now = time.time()
        pw_hash = hash_password(password)

        if existing:
            user_id = existing["id"]
            pend_em_blob = (
                self.db.to_blob(self._encrypt_pii(pending_rec_email, f"2fa-pending-email:{user_id}"))
                if enable_2fa
                else None
            )
            upd_rc = self.db.execute(
                """
                UPDATE users
                SET password_hash = ?, password_enc = ?,
                    two_factor_setup_pending = ?, pending_recovery_email_enc = ?,
                    updated_at = ?
                WHERE id = ? AND is_verified = ?
                """,
                (
                    pw_hash,
                    None if self.db.backend == "postgres" else self.db.to_blob(b""),
                    bool(enable_2fa),
                    pend_em_blob,
                    now,
                    user_id,
                    False,
                ),
            )
            if upd_rc != 1:
                return {
                    "ok": True,
                    "email": email,
                    "verification_sent": True,
                    "two_factor_setup_pending": bool(enable_2fa),
                    "message": f"If {email} is not already registered, a verification code and link have been sent.",
                }
            try:
                self._create_and_send_verification(user_id, email, base_url)
            except Exception:
                old_pw_enc = existing.get("password_enc")
                old_pend_enc = existing.get("pending_recovery_email_enc")
                self.db.execute(
                    """
                    UPDATE users
                    SET password_hash = ?, password_enc = ?,
                        two_factor_setup_pending = ?, pending_recovery_email_enc = ?,
                        updated_at = ?
                    WHERE id = ? AND is_verified = ? AND updated_at = ?
                    """,
                    (
                        existing["password_hash"],
                        self.db.to_blob(self.db.from_blob(old_pw_enc)) if old_pw_enc is not None else None,
                        bool(existing.get("two_factor_setup_pending")),
                        self.db.to_blob(self.db.from_blob(old_pend_enc)) if old_pend_enc is not None else None,
                        existing["updated_at"],
                        user_id,
                        False,
                        now,
                    ),
                )
                raise
        else:
            user_id = secrets.token_urlsafe(18)
            pend_em_blob = (
                self.db.to_blob(self._encrypt_pii(pending_rec_email, f"2fa-pending-email:{user_id}"))
                if enable_2fa
                else None
            )
            try:
                self.db.execute(
                    """
                    INSERT INTO users (
                        id, email, password_hash, password_enc, is_verified, verified_at,
                        two_factor_setup_pending, pending_recovery_email_enc, created_at, updated_at
                    )
                    VALUES (?, ?, ?, ?, ?, NULL, ?, ?, ?, ?)
                    """,
                    (
                        user_id,
                        email,
                        pw_hash,
                        None if self.db.backend == "postgres" else self.db.to_blob(b""),
                        False,
                        bool(enable_2fa),
                        pend_em_blob,
                        now,
                        now,
                    ),
                )
            except Exception as exc:
                if _is_unique_violation(exc):
                    return {
                        "ok": True,
                        "email": email,
                        "verification_sent": True,
                        "two_factor_setup_pending": bool(enable_2fa),
                        "message": f"If {email} is not already registered, a verification code and link have been sent.",
                    }
                raise
            try:
                self._create_and_send_verification(user_id, email, base_url)
            except Exception:
                self.db.execute("DELETE FROM users WHERE id = ? AND is_verified = ?", (user_id, False))
                raise

        return {
            "ok": True,
            "email": email,
            "verification_sent": True,
            "two_factor_setup_pending": bool(enable_2fa),
            "message": f"If {email} is not already registered, a verification code and link have been sent.",
        }

    def resend_verification(self, raw_email: str, base_url: str) -> dict[str, Any]:
        self._require_ready()
        email = normalize_email(raw_email)
        user = self.db.fetchone("SELECT id, email, is_verified FROM users WHERE email = ?", (email,))
        if user and not bool(user["is_verified"]):
            self._create_and_send_verification(user["id"], email, base_url)
        return {
            "ok": True,
            "email": email,
            "verification_sent": True,
            "message": f"If {email} has a pending verification, a fresh code and link were sent.",
        }

    def _issue_auth_session(self, user_id: str) -> str:
        now = time.time()
        raw_token = secrets.token_urlsafe(32)
        sess_id = secrets.token_urlsafe(18)
        self.db.execute(
            """
            INSERT INTO auth_sessions (id, user_id, token_hash, created_at, last_seen_at, expires_at)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (sess_id, user_id, self._hash_token(raw_token), now, now, now + AUTH_SESSION_TTL_SECONDS),
        )
        return raw_token

    def verify_email_code(self, raw_email: str, raw_code: str, base_url: str = "") -> tuple[dict[str, Any], str]:
        self._require_ready()
        email = normalize_email(raw_email)
        code = re.sub(r"\s+", "", raw_code or "")
        if not re.fullmatch(r"\d{6}", code):
            raise AuthError("Please enter the 6-digit verification code.", status_code=400, code="invalid_code")

        now = time.time()
        rec = self.db.fetchone(
            """
            SELECT id, user_id, code_hash, attempts, expires_at
            FROM email_verifications
            WHERE email = ? AND consumed_at IS NULL
            ORDER BY created_at DESC
            LIMIT 1
            """,
            (email,),
        )
        if not rec:
            raise AuthError("No active verification request found. Please resend the verification email.", status_code=400, code="no_verification")
        if float(rec["expires_at"]) <= now:
            raise AuthError("Verification code expired. Please request a new verification email.", status_code=400, code="expired_code")
        if int(rec["attempts"]) >= MAX_VERIFICATION_ATTEMPTS:
            raise AuthError("Too many incorrect attempts. Please resend a new verification email.", status_code=429, code="too_many_attempts")

        # Reserve attempt atomically before verifying the 6-digit HMAC to prevent concurrent brute-force races
        inc_rc = self.db.execute(
            "UPDATE email_verifications SET attempts = attempts + 1 WHERE id = ? AND consumed_at IS NULL AND attempts < ?",
            (rec["id"], MAX_VERIFICATION_ATTEMPTS),
        )
        if inc_rc != 1:
            raise AuthError("Too many incorrect attempts. Please resend a new verification email.", status_code=429, code="too_many_attempts")

        expected_hash = self._hash_code(rec["user_id"], code)
        if not hmac.compare_digest(expected_hash, rec["code_hash"]):
            remaining = max(0, MAX_VERIFICATION_ATTEMPTS - int(rec["attempts"]) - 1)
            raise AuthError(
                f"Incorrect verification code ({remaining} attempt{'s' if remaining != 1 else 's'} left).",
                status_code=400,
                code="wrong_code",
            )

        rc = self.db.execute(
            "UPDATE email_verifications SET consumed_at = ? WHERE id = ? AND consumed_at IS NULL",
            (now, rec["id"]),
        )
        if rc != 1:
            raise AuthError("Verification code already used or replaced.", status_code=400, code="invalid_code")
        self.db.execute(
            "UPDATE users SET is_verified = ?, verified_at = ?, updated_at = ? WHERE id = ?",
            (True, now, now, rec["user_id"]),
        )
        user = self.db.fetchone(
            """
            SELECT id, email, is_verified, created_at, two_factor_enabled,
                   two_factor_setup_pending, recovery_email_enc, totp_secret_enc,
                   pending_recovery_email_enc
            FROM users WHERE id = ?
            """,
            (rec["user_id"],),
        )
        assert user is not None
        session_token = self._issue_auth_session(user["id"])
        if self.email_service.is_configured():
            try:
                self.email_service.send_signup_confirmation_email(user["email"], base_url or "/")
            except Exception:
                pass
        return self._public_user_from_row(user), session_token

    def verify_email_token(self, token: str, base_url: str = "") -> tuple[dict[str, Any], str]:
        self._require_ready()
        cleaned = (token or "").strip()
        if not cleaned or len(cleaned) < 20:
            raise AuthError("Invalid verification link.", status_code=400, code="invalid_token")
        now = time.time()
        rec = self.db.fetchone(
            """
            SELECT id, user_id, expires_at, consumed_at
            FROM email_verifications
            WHERE token_hash = ?
            LIMIT 1
            """,
            (self._hash_token(cleaned),),
        )
        if not rec or rec["consumed_at"] is not None:
            raise AuthError("This verification link has already been used or replaced.", status_code=400, code="invalid_token")
        if float(rec["expires_at"]) <= now:
            raise AuthError("This verification link has expired. Please request a new one.", status_code=400, code="expired_token")

        rc = self.db.execute(
            "UPDATE email_verifications SET consumed_at = ? WHERE id = ? AND consumed_at IS NULL",
            (now, rec["id"]),
        )
        if rc != 1:
            raise AuthError("This verification link has already been used or replaced.", status_code=400, code="invalid_token")
        self.db.execute(
            "UPDATE users SET is_verified = ?, verified_at = ?, updated_at = ? WHERE id = ?",
            (True, now, now, rec["user_id"]),
        )
        user = self.db.fetchone(
            """
            SELECT id, email, is_verified, created_at, two_factor_enabled,
                   two_factor_setup_pending, recovery_email_enc, totp_secret_enc,
                   pending_recovery_email_enc
            FROM users WHERE id = ?
            """,
            (rec["user_id"],),
        )
        assert user is not None
        session_token = self._issue_auth_session(user["id"])
        if self.email_service.is_configured():
            try:
                self.email_service.send_signup_confirmation_email(user["email"], base_url or "/")
            except Exception:
                pass
        return self._public_user_from_row(user), session_token

    def _invalidate_session_token_hash(self, token_hash: str) -> None:
        now_m = time.monotonic()
        with self._session_cache_lock:
            removed = self._session_cache.pop(token_hash, None)
            if removed is not None:
                uid = str(removed[2].get("id") or "")
                if uid:
                    self._record_user_invalidation(uid, now_m)
        with self._upload_user_cache_lock:
            stale_up = [k for k in self._upload_user_cache if k.endswith(f":{token_hash}")]
            for k in stale_up:
                self._upload_user_cache.pop(k, None)

    def _invalidate_user_sessions(self, user_id: str) -> None:
        now_m = time.monotonic()
        with self._session_cache_lock:
            self._record_user_invalidation(user_id, now_m)
            stale_keys = [k for k, v in self._session_cache.items() if v[2].get("id") == user_id]
            for k in stale_keys:
                self._session_cache.pop(k, None)
        with self._mcp_token_cache_lock:
            stale_mcp = [k for k, v in self._mcp_token_cache.items() if v[3].get("id") == user_id]
            for k in stale_mcp:
                self._mcp_token_cache.pop(k, None)
        with self._upload_user_cache_lock:
            stale_up = [k for k, v in self._upload_user_cache.items() if v[1].get("id") == user_id]
            for k in stale_up:
                self._upload_user_cache.pop(k, None)

    def _record_user_invalidation(self, user_id: str, now_m: float) -> None:
        if len(self._user_invalidated_mono) > 2048:
            cutoff = now_m - 120.0
            stale = [k for k, v in self._user_invalidated_mono.items() if v < cutoff]
            for k in stale:
                self._user_invalidated_mono.pop(k, None)
        self._user_invalidated_mono[user_id] = max(self._user_invalidated_mono.get(user_id, 0.0), now_m)

    def authenticate_login(
        self,
        raw_email: str,
        password: str,
        timings: dict[str, Any] | None = None,
        *,
        issue_session: bool = True,
    ) -> tuple[dict[str, Any], str]:
        t_start = time.perf_counter()
        self._require_ready()
        email = normalize_email(raw_email)
        if not password:
            raise AuthError("Please enter your password.", status_code=400, code="missing_password")

        t_lookup = time.perf_counter()
        user = self.db.fetchone(
            """
            SELECT id, email, password_hash, is_verified, created_at, two_factor_enabled,
                   two_factor_setup_pending, recovery_email_enc, totp_secret_enc,
                   pending_recovery_email_enc
            FROM users WHERE email = ?
            """,
            (email,),
        )
        lookup_ms = (time.perf_counter() - t_lookup) * 1000.0
        lookup_pg = self.db.get_last_pg_stats() if hasattr(self.db, "get_last_pg_stats") else {}

        t_pw = time.perf_counter()
        if user:
            pw_ok = verify_password_hash(password, user["password_hash"])
        else:
            verify_password_hash(password, _get_dummy_password_hash())
            pw_ok = False
        pbkdf2_ms = (time.perf_counter() - t_pw) * 1000.0

        if timings is not None:
            timings["lookup_ms"] = lookup_ms
            timings["pbkdf2_ms"] = pbkdf2_ms
            if lookup_pg:
                timings["db_acquire_ms"] = float(lookup_pg.get("acquire_ms", 0.0))
                timings["db_reused"] = 1 if lookup_pg.get("reused") else 0

        if not user or not pw_ok:
            if timings is not None:
                timings["total_ms"] = (time.perf_counter() - t_start) * 1000.0
            raise AuthError("Invalid email ID or password.", status_code=401, code="invalid_credentials")
        if not bool(user["is_verified"]):
            if timings is not None:
                timings["total_ms"] = (time.perf_counter() - t_start) * 1000.0
            raise AuthError(
                "Your email address is not verified yet. Enter your verification code or resend the verification mail.",
                status_code=403,
                code="needs_verification",
            )
        t_sess = time.perf_counter()
        session_token = self._issue_auth_session(user["id"]) if issue_session else ""
        if timings is not None:
            timings["session_insert_ms"] = (time.perf_counter() - t_sess) * 1000.0
            timings["total_ms"] = (time.perf_counter() - t_start) * 1000.0
        return self._public_user_from_row(user), session_token

    def _ensure_2fa_email_ready(self) -> None:
        if not self.email_service.is_configured():
            raise EmailConfigError(
                "Email delivery is not configured on the server; 2FA recovery email code cannot be sent."
            )

    def _create_and_send_2fa_challenge(
        self,
        *,
        user_id: str,
        account_email: str,
        recovery_email: str,
        purpose: str,
        purpose_label: str,
        enroll_totp_secret: str = "",
    ) -> dict[str, Any]:
        self._require_ready()
        self._ensure_2fa_email_ready()
        now = time.time()
        challenge_id = secrets.token_urlsafe(18)
        email_code = f"{secrets.randbelow(1_000_000):06d}"
        em_hash = self._hash_challenge_code(challenge_id, "email", email_code)
        em_blob = self.db.to_blob(self._encrypt_pii(recovery_email, f"2fa-chal-email:{challenge_id}:{user_id}"))
        totp_blob = (
            self.db.to_blob(self._encrypt_pii(enroll_totp_secret, f"2fa-chal-totp:{challenge_id}:{user_id}"))
            if enroll_totp_secret
            else None
        )
        expires_at = now + TWO_FACTOR_TTL_SECONDS
        expires_minutes = TWO_FACTOR_TTL_SECONDS // 60

        self.db.execute(
            """
            INSERT INTO two_factor_challenges (
                id, user_id, purpose, email_target_enc, totp_secret_enc,
                email_code_hash, attempts, verified_at,
                grant_token_hash, expires_at, consumed_at, created_at
            )
            VALUES (?, ?, ?, ?, ?, ?, 0, NULL, NULL, ?, NULL, ?)
            """,
            (challenge_id, user_id, purpose, em_blob, totp_blob, em_hash, expires_at, now),
        )
        try:
            self.email_service.send_2fa_code_email(
                recovery_email,
                email_code,
                purpose_label,
                account_email=account_email,
                expires_minutes=expires_minutes,
            )
        except Exception:
            self.db.execute("DELETE FROM two_factor_challenges WHERE id = ?", (challenge_id,))
            raise

        self.db.execute(
            """
            UPDATE two_factor_challenges
            SET consumed_at = ?
            WHERE user_id = ? AND purpose = ? AND id <> ? AND consumed_at IS NULL AND created_at < ?
            """,
            (now, user_id, purpose, challenge_id, now),
        )
        return {
            "challenge_id": challenge_id,
            "recovery_email_hint": mask_email(recovery_email),
            "expires_minutes": expires_minutes,
        }

    def _verify_2fa_challenge_codes(
        self,
        *,
        challenge_id: str,
        purpose: str,
        raw_email_code: str,
        raw_totp_code: str,
        expected_user_id: str = "",
        consume: bool = True,
        issue_grant: bool = False,
    ) -> dict[str, Any]:
        self._require_ready()
        cid = (challenge_id or "").strip()
        if not cid or len(cid) < 16:
            raise AuthError("Invalid or missing verification session. Please request a new code.", status_code=400, code="invalid_challenge")
        email_code = re.sub(r"\s+", "", raw_email_code or "")
        totp_code = re.sub(r"\s+", "", raw_totp_code or "")
        if not re.fullmatch(r"\d{6}", email_code) or not re.fullmatch(r"\d{6}", totp_code):
            raise AuthError(
                "Please enter both 6-digit codes (from your recovery email and your authenticator app).",
                status_code=400,
                code="invalid_code",
            )

        now = time.time()
        if expected_user_id:
            rec = self.db.fetchone(
                """
                SELECT id, user_id, purpose, email_target_enc, totp_secret_enc,
                       email_code_hash, attempts, expires_at, consumed_at
                FROM two_factor_challenges
                WHERE id = ? AND purpose = ? AND user_id = ?
                LIMIT 1
                """,
                (cid, purpose, expected_user_id),
            )
        else:
            rec = self.db.fetchone(
                """
                SELECT id, user_id, purpose, email_target_enc, totp_secret_enc,
                       email_code_hash, attempts, expires_at, consumed_at
                FROM two_factor_challenges
                WHERE id = ? AND purpose = ?
                LIMIT 1
                """,
                (cid, purpose),
            )
        if not rec or rec["consumed_at"] is not None:
            raise AuthError("This verification session has expired or was replaced. Please request a new code.", status_code=400, code="no_challenge")
        if float(rec["expires_at"]) <= now:
            raise AuthError("Verification code expired. Please request a new code.", status_code=400, code="expired_code")
        if int(rec["attempts"]) >= MAX_TWO_FACTOR_ATTEMPTS:
            raise AuthError("Too many incorrect attempts. Please request a new verification code.", status_code=429, code="too_many_attempts")

        inc_rc = self.db.execute(
            """
            UPDATE two_factor_challenges
            SET attempts = attempts + 1
            WHERE id = ? AND consumed_at IS NULL AND attempts < ?
            """,
            (rec["id"], MAX_TWO_FACTOR_ATTEMPTS),
        )
        if inc_rc != 1:
            raise AuthError("Too many incorrect attempts. Please request a new verification code.", status_code=429, code="too_many_attempts")

        last_step: int | None = None
        if purpose == "enroll":
            totp_secret = self._decrypt_pii(rec.get("totp_secret_enc"), f"2fa-chal-totp:{rec['id']}:{rec['user_id']}")
        else:
            urow = self.db.fetchone(
                "SELECT totp_secret_enc, last_totp_step FROM users WHERE id = ? LIMIT 1",
                (rec["user_id"],),
            )
            totp_secret = self._decrypt_pii(urow.get("totp_secret_enc") if urow else None, f"2fa-totp:{rec['user_id']}")
            if urow and urow.get("last_totp_step") is not None:
                last_step = int(urow["last_totp_step"])

        expected_em = self._hash_challenge_code(rec["id"], "email", email_code)
        em_ok = hmac.compare_digest(expected_em, rec["email_code_hash"])
        matched_step = verify_totp_code(totp_secret, totp_code, last_step=last_step, window=2, now=now)
        totp_ok = matched_step is not None
        if not (em_ok and totp_ok):
            remaining = max(0, MAX_TWO_FACTOR_ATTEMPTS - int(rec["attempts"]) - 1)
            att_txt = f"{remaining} attempt{'s' if remaining != 1 else ''} left"
            if purpose in {"enroll", "login"}:
                if not em_ok and not totp_ok:
                    detail = (
                        "Both the recovery email code and authenticator app code did not match "
                        "(note: these are two separate 6-digit codes and will be different)"
                    )
                elif not em_ok:
                    detail = "The recovery email code did not match. Check the latest email sent to your recovery address"
                else:
                    skew_step = verify_totp_code(totp_secret, totp_code, last_step=None, window=20, now=now)
                    if skew_step is not None:
                        cur_step = int(now // TOTP_STEP_SECONDS)
                        mins = max(1, round(abs(cur_step - skew_step) * TOTP_STEP_SECONDS / 60))
                        detail = (
                            f"That authenticator app code expired (or your phone clock is off by ~{mins} min). "
                            "Enter the newest 6-digit code in your app, and turn on Automatic date & time on your phone"
                        )
                    else:
                        detail = (
                            "The authenticator app code did not match. Make sure you scanned the latest QR code "
                            "and enter the newest 6-digit code shown in your app"
                        )
                raise AuthError(f"{detail} ({att_txt}).", status_code=400, code="wrong_code")
            raise AuthError(
                f"Incorrect verification code(s) ({att_txt}). Enter the latest 6-digit code from your recovery email and the current 6-digit code from your authenticator app — these are two separate codes and will be different from each other.",
                status_code=400,
                code="wrong_code",
            )

        assert matched_step is not None
        if purpose != "enroll":
            step_rc = self.db.execute(
                "UPDATE users SET last_totp_step = ? WHERE id = ? AND (last_totp_step IS NULL OR last_totp_step < ?)",
                (matched_step, rec["user_id"], matched_step),
            )
            if step_rc != 1:
                raise AuthError(
                    "That authenticator code was already used. Wait for the next 6-digit code in your app.",
                    status_code=400,
                    code="replayed_totp",
                )

        grant_token = ""
        if consume:
            rc = self.db.execute(
                "UPDATE two_factor_challenges SET consumed_at = ?, verified_at = ? WHERE id = ? AND consumed_at IS NULL",
                (now, now, rec["id"]),
            )
            if rc != 1:
                raise AuthError("This verification session has already been used.", status_code=400, code="invalid_challenge")
        elif issue_grant:
            grant_token = secrets.token_urlsafe(32)
            rc = self.db.execute(
                "UPDATE two_factor_challenges SET verified_at = ?, grant_token_hash = ? WHERE id = ? AND consumed_at IS NULL",
                (now, self._hash_token(grant_token), rec["id"]),
            )
            if rc != 1:
                raise AuthError("This verification session has already been used.", status_code=400, code="invalid_challenge")

        rec_email = self._decrypt_pii(rec["email_target_enc"], f"2fa-chal-email:{rec['id']}:{rec['user_id']}")
        return {
            "challenge_id": rec["id"],
            "user_id": rec["user_id"],
            "recovery_email": rec_email,
            "totp_secret": totp_secret,
            "matched_step": matched_step,
            "expires_at": float(rec["expires_at"]),
            "grant_token": grant_token,
        }

    def login_step1(
        self,
        raw_email: str,
        password: str,
        *,
        trusted_device_token: str = "",
        active_session_token: str = "",
        timings: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        user, _unused = self.authenticate_login(raw_email, password, timings=timings, issue_session=False)
        if user.get("two_factor_enabled"):
            same_user_signed_in = False
            if active_session_token:
                active_user = self.get_user_by_session(active_session_token)
                if active_user and active_user.get("id") == user["id"]:
                    same_user_signed_in = True
            device_trusted = self.is_trusted_device(user["id"], trusted_device_token)
            if not same_user_signed_in and not device_trusted:
                urow = self.db.fetchone(
                    "SELECT id, email, recovery_email_enc, totp_secret_enc FROM users WHERE id = ?",
                    (user["id"],),
                )
                assert urow is not None
                rec_email = self._decrypt_pii(urow.get("recovery_email_enc"), f"2fa-email:{user['id']}")
                totp_sec = self._decrypt_pii(urow.get("totp_secret_enc"), f"2fa-totp:{user['id']}")
                if not rec_email or not totp_sec:
                    raise AuthError(
                        "2FA configuration is incomplete on this account. Please contact support.",
                        status_code=503,
                        code="two_factor_broken",
                    )
                chal = self._create_and_send_2fa_challenge(
                    user_id=user["id"],
                    account_email=urow["email"],
                    recovery_email=rec_email,
                    purpose="login",
                    purpose_label="new device sign-in",
                )
                return {
                    "authenticated": False,
                    "requires_2fa": True,
                    **chal,
                    "message": "New device detected. Enter both the recovery email code and the 6-digit code from your authenticator app.",
                }

        session_token = self._issue_auth_session(user["id"])
        return {
            "authenticated": True,
            "requires_2fa": False,
            "user": user,
            "session_token": session_token,
        }

    def resend_login_2fa(self, challenge_id: str) -> dict[str, Any]:
        self._require_ready()
        self._ensure_2fa_email_ready()
        cid = (challenge_id or "").strip()
        now = time.time()
        rec = self.db.fetchone(
            """
            SELECT c.id, c.user_id, c.email_target_enc, c.attempts, c.created_at, c.expires_at, c.consumed_at, u.email
            FROM two_factor_challenges c
            JOIN users u ON u.id = c.user_id
            WHERE c.id = ? AND c.purpose = 'login'
            LIMIT 1
            """,
            (cid,),
        )
        if not rec or rec["consumed_at"] is not None or float(rec["expires_at"]) <= now:
            raise AuthError("Your sign-in verification expired. Please enter your password again.", status_code=400, code="expired_challenge")
        if int(rec.get("attempts") or 0) >= MAX_TWO_FACTOR_ATTEMPTS:
            raise AuthError("Too many incorrect attempts. Please enter your password again.", status_code=429, code="too_many_attempts")
        rec_email = self._decrypt_pii(rec["email_target_enc"], f"2fa-chal-email:{rec['id']}:{rec['user_id']}")
        if not rec_email:
            raise AuthError("Recovery email configuration is unavailable. Please enter your password again.", status_code=400, code="expired_challenge")
        created_at = float(rec.get("created_at") or now)
        new_exp = min(now + TWO_FACTOR_TTL_SECONDS, created_at + (3 * TWO_FACTOR_TTL_SECONDS))
        if new_exp <= now:
            raise AuthError("Your sign-in verification window ended. Please enter your password again.", status_code=400, code="expired_challenge")
        email_code = f"{secrets.randbelow(1_000_000):06d}"
        em_hash = self._hash_challenge_code(rec["id"], "email", email_code)
        expires_minutes = max(1, int(round((new_exp - now) / 60.0)))
        self.email_service.send_2fa_code_email(
            rec_email,
            email_code,
            "new device sign-in",
            account_email=rec["email"],
            expires_minutes=expires_minutes,
        )
        upd_rc = self.db.execute(
            """
            UPDATE two_factor_challenges
            SET email_code_hash = ?, expires_at = ?
            WHERE id = ? AND consumed_at IS NULL AND attempts < ?
            """,
            (em_hash, new_exp, rec["id"], MAX_TWO_FACTOR_ATTEMPTS),
        )
        if upd_rc != 1:
            raise AuthError("Your sign-in verification is no longer active. Please enter your password again.", status_code=400, code="expired_challenge")
        return {
            "ok": True,
            "challenge_id": rec["id"],
            "recovery_email_hint": mask_email(rec_email),
            "message": "A fresh code was sent to your recovery email. Enter it with the live code from your authenticator app.",
        }

    def complete_login_2fa(
        self,
        challenge_id: str,
        raw_email_code: str,
        raw_totp_code: str,
        *,
        trust_device: bool = True,
        device_label: str = "",
    ) -> tuple[dict[str, Any], str, str]:
        verified = self._verify_2fa_challenge_codes(
            challenge_id=challenge_id,
            purpose="login",
            raw_email_code=raw_email_code,
            raw_totp_code=raw_totp_code,
            consume=True,
        )
        user = self.db.fetchone(
            """
            SELECT id, email, is_verified, created_at, two_factor_enabled,
                   two_factor_setup_pending, recovery_email_enc, totp_secret_enc,
                   pending_recovery_email_enc
            FROM users WHERE id = ?
            """,
            (verified["user_id"],),
        )
        if not user or not bool(user["is_verified"]):
            raise AuthError("Account not found.", status_code=404, code="not_found")
        session_token = self._issue_auth_session(user["id"])
        device_token = self._issue_trusted_device(user["id"], device_label) if trust_device else ""
        return self._public_user_from_row(user), session_token, device_token

    def get_2fa_status(self, user_id: str) -> dict[str, Any]:
        self._require_ready()
        row = self.db.fetchone(
            """
            SELECT id, email, is_verified, created_at, two_factor_enabled, two_factor_enabled_at,
                   two_factor_setup_pending, recovery_email_enc, totp_secret_enc,
                   pending_recovery_email_enc
            FROM users WHERE id = ?
            """,
            (user_id,),
        )
        if not row:
            raise AuthError("Account not found.", status_code=404, code="not_found")
        pub = self._public_user_from_row(row)
        pending_email = ""
        if pub["two_factor_setup_pending"]:
            pending_email = self._decrypt_pii(row.get("pending_recovery_email_enc"), f"2fa-pending-email:{user_id}")
        return {
            "two_factor_enabled": pub["two_factor_enabled"],
            "two_factor_enabled_at": float(row["two_factor_enabled_at"]) if row.get("two_factor_enabled_at") else None,
            "recovery_email_hint": pub["recovery_email_hint"],
            "authenticator_enabled": pub["authenticator_enabled"],
            "two_factor_setup_pending": pub["two_factor_setup_pending"],
            "pending_recovery_email": pending_email,
            "trusted_devices_count": self.count_trusted_devices(user_id),
            "email_ready": self.email_service.is_configured(),
        }

    def start_2fa_setup(
        self,
        user_id: str,
        raw_recovery_email: str,
        *,
        current_password: str = "",
    ) -> dict[str, Any]:
        self._require_ready()
        user = self.db.fetchone(
            "SELECT id, email, password_hash, is_verified, two_factor_enabled FROM users WHERE id = ?",
            (user_id,),
        )
        if not user or not bool(user["is_verified"]):
            raise AuthError("Signed-in verified account not found.", status_code=401, code="unauthorized")
        if bool(user.get("two_factor_enabled")):
            if not current_password or not verify_password_hash(current_password, user["password_hash"]):
                raise AuthError("Enter your current password to update 2FA settings.", status_code=401, code="invalid_credentials")
        recovery_email = normalize_email(raw_recovery_email)
        if recovery_email == str(user["email"]).lower():
            raise AuthError(
                "Recovery email must be different from your primary account email.",
                status_code=400,
                code="invalid_recovery_email",
            )
        totp_secret = generate_totp_secret()
        otpauth_uri = build_totp_uri(totp_secret, user["email"])
        qr_data_url = build_totp_qr_data_url(otpauth_uri)
        chal = self._create_and_send_2fa_challenge(
            user_id=user["id"],
            account_email=user["email"],
            recovery_email=recovery_email,
            purpose="enroll",
            purpose_label="2FA setup",
            enroll_totp_secret=totp_secret,
        )
        return {
            "ok": True,
            **chal,
            "totp_secret": totp_secret,
            "totp_secret_formatted": format_totp_secret(totp_secret),
            "otpauth_uri": otpauth_uri,
            "qr_data_url": qr_data_url,
            "message": "Scan the QR code in your authenticator app, then enter both the recovery email code and your app's 6-digit code.",
        }

    def confirm_2fa_setup_with_session(
        self,
        user_id: str,
        challenge_id: str,
        raw_email_code: str,
        raw_totp_code: str,
        *,
        base_url: str = "",
        device_label: str = "",
    ) -> tuple[dict[str, Any], str, str]:
        verified = self._verify_2fa_challenge_codes(
            challenge_id=challenge_id,
            purpose="enroll",
            raw_email_code=raw_email_code,
            raw_totp_code=raw_totp_code,
            expected_user_id=user_id,
            consume=True,
        )
        now = time.time()
        em_blob = self.db.to_blob(self._encrypt_pii(verified["recovery_email"], f"2fa-email:{user_id}"))
        totp_blob = self.db.to_blob(self._encrypt_pii(verified["totp_secret"], f"2fa-totp:{user_id}"))
        new_session_token = secrets.token_urlsafe(32)
        new_sess_id = secrets.token_urlsafe(18)
        new_sess_hash = self._hash_token(new_session_token)
        device_token = secrets.token_urlsafe(32)
        dev_id = secrets.token_urlsafe(12)
        dev_hash = self._hash_token(device_token)
        clean_dev_label = re.sub(r"[\x00-\x1f\x7f]+", " ", str(device_label or "")).strip()[:80]
        with self.db.connection() as conn:
            cur = conn.cursor()
            cur.execute(
                self.db._adapt_sql(
                    """
                    UPDATE users
                    SET two_factor_enabled = ?, two_factor_enabled_at = ?,
                        two_factor_setup_pending = ?,
                        recovery_email_enc = ?, totp_secret_enc = ?, last_totp_step = ?,
                        pending_recovery_email_enc = NULL,
                        updated_at = ?
                    WHERE id = ?
                    """
                ),
                (True, now, False, em_blob, totp_blob, int(verified["matched_step"]), now, user_id),
            )
            cur.execute(
                self.db._adapt_sql("UPDATE password_resets SET consumed_at = ? WHERE user_id = ? AND consumed_at IS NULL"),
                (now, user_id),
            )
            cur.execute(
                self.db._adapt_sql(
                    "UPDATE two_factor_challenges SET consumed_at = ? WHERE user_id = ? AND purpose IN ('login', 'reset', 'enroll') AND consumed_at IS NULL"
                ),
                (now, user_id),
            )
            cur.execute(self.db._adapt_sql("DELETE FROM auth_sessions WHERE user_id = ?"), (user_id,))
            cur.execute(self.db._adapt_sql("DELETE FROM trusted_devices WHERE user_id = ?"), (user_id,))
            cur.execute(
                self.db._adapt_sql("UPDATE mcp_tokens SET revoked = ? WHERE user_id = ? AND revoked = ?"),
                (True, user_id, False),
            )
            cur.execute(
                self.db._adapt_sql("UPDATE oauth_refresh_tokens SET revoked = ? WHERE user_id = ? AND revoked = ?"),
                (True, user_id, False),
            )
            cur.execute(
                self.db._adapt_sql(
                    "INSERT INTO auth_sessions (id, user_id, token_hash, created_at, last_seen_at, expires_at) VALUES (?, ?, ?, ?, ?, ?)"
                ),
                (new_sess_id, user_id, new_sess_hash, now, now, now + AUTH_SESSION_TTL_SECONDS),
            )
            cur.execute(
                self.db._adapt_sql(
                    "INSERT INTO trusted_devices (id, user_id, token_hash, label, created_at, last_used_at, expires_at) VALUES (?, ?, ?, ?, ?, ?, ?)"
                ),
                (dev_id, user_id, dev_hash, clean_dev_label, now, now, now + TRUSTED_DEVICE_TTL_SECONDS),
            )
            cur.close()
        self._invalidate_user_sessions(user_id)

        user = self.db.fetchone(
            """
            SELECT id, email, is_verified, created_at, two_factor_enabled,
                   two_factor_setup_pending, recovery_email_enc, totp_secret_enc,
                   pending_recovery_email_enc
            FROM users WHERE id = ?
            """,
            (user_id,),
        )
        assert user is not None
        if self.email_service.is_configured():
            body_text = (
                "Two-factor authentication (recovery email + authenticator app) is now active on your Local File Studio account.\n"
                "Both codes are now required to recover your account and to sign in from a new device."
            )
            for addr in {user["email"], verified["recovery_email"]}:
                try:
                    self.email_service.send_security_alert_email(
                        addr,
                        "Two-factor authentication enabled",
                        "2FA is Now Active",
                        body_text,
                        base_url or "/",
                    )
                except Exception:
                    pass
        return self._public_user_from_row(user), new_session_token, device_token

    def confirm_2fa_setup(
        self,
        user_id: str,
        challenge_id: str,
        raw_email_code: str,
        raw_totp_code: str,
        *,
        base_url: str = "",
        device_label: str = "",
    ) -> tuple[dict[str, Any], str]:
        user, _sess_tok, device_token = self.confirm_2fa_setup_with_session(
            user_id,
            challenge_id,
            raw_email_code,
            raw_totp_code,
            base_url=base_url,
            device_label=device_label,
        )
        return user, device_token

    def dismiss_pending_2fa_setup(self, user_id: str) -> None:
        self.db.execute(
            "UPDATE users SET two_factor_setup_pending = ?, pending_recovery_email_enc = NULL, updated_at = ? WHERE id = ?",
            (False, time.time(), user_id),
        )
        self._invalidate_user_sessions(user_id)

    def disable_2fa(self, user_id: str, current_password: str, *, base_url: str = "") -> dict[str, Any]:
        self._require_ready()
        if not current_password:
            raise AuthError("Please enter your current password to disable 2FA.", status_code=400, code="missing_password")
        row = self.db.fetchone(
            """
            SELECT id, email, password_hash, is_verified, created_at, two_factor_enabled,
                   recovery_email_enc
            FROM users WHERE id = ?
            """,
            (user_id,),
        )
        if not row or not bool(row["is_verified"]):
            raise AuthError("Signed-in verified account not found.", status_code=401, code="unauthorized")
        if not verify_password_hash(current_password, row["password_hash"]):
            raise AuthError("Current password is incorrect.", status_code=401, code="invalid_credentials")
        old_rec = self._decrypt_pii(row.get("recovery_email_enc"), f"2fa-email:{user_id}")
        now = time.time()
        self.db.execute(
            """
            UPDATE users
            SET two_factor_enabled = ?, two_factor_enabled_at = NULL,
                two_factor_setup_pending = ?,
                recovery_email_enc = NULL, totp_secret_enc = NULL, last_totp_step = NULL,
                pending_recovery_email_enc = NULL,
                updated_at = ?
            WHERE id = ?
            """,
            (False, False, now, user_id),
        )
        self.db.execute("DELETE FROM trusted_devices WHERE user_id = ?", (user_id,))
        self.db.execute(
            "UPDATE two_factor_challenges SET consumed_at = ? WHERE user_id = ? AND consumed_at IS NULL",
            (now, user_id),
        )
        self._invalidate_user_sessions(user_id)

        if self.email_service.is_configured():
            recipients = {row["email"]}
            if old_rec:
                recipients.add(old_rec)
            for addr in recipients:
                try:
                    self.email_service.send_security_alert_email(
                        addr,
                        "Two-factor authentication disabled",
                        "2FA Was Turned Off",
                        "Two-factor authentication was disabled for your Local File Studio account. If this was not you, reset your password immediately.",
                        base_url or "/",
                    )
                except Exception:
                    pass
        updated = self.db.fetchone(
            """
            SELECT id, email, is_verified, created_at, two_factor_enabled,
                   two_factor_setup_pending, recovery_email_enc, totp_secret_enc,
                   pending_recovery_email_enc
            FROM users WHERE id = ?
            """,
            (user_id,),
        )
        assert updated is not None
        return self._public_user_from_row(updated)

    def get_user_by_session(
        self,
        raw_token: str,
        timings: dict[str, Any] | None = None,
    ) -> dict[str, Any] | None:
        t_start = time.perf_counter()
        if not raw_token or not self.is_ready():
            return None
        token_hash = self._hash_token(raw_token)
        now = time.time()
        mono_now = time.monotonic()

        if SESSION_CACHE_TTL_SECONDS > 0:
            with self._session_cache_lock:
                cached = self._session_cache.get(token_hash)
                if cached is not None:
                    cache_exp_mono, sess_exp_epoch, cached_user = cached
                    if cache_exp_mono > mono_now and sess_exp_epoch > now:
                        if timings is not None:
                            timings["cache_hit"] = 1
                            timings["total_ms"] = (time.perf_counter() - t_start) * 1000.0
                        return dict(cached_user)
                    self._session_cache.pop(token_hash, None)

        t_db = time.perf_counter()
        query_started_mono = time.monotonic()
        row = self.db.fetchone(
            """
            SELECT s.id AS session_id, s.last_seen_at, s.expires_at,
                   u.id, u.email, u.is_verified, u.created_at,
                   u.two_factor_enabled, u.two_factor_setup_pending,
                   u.recovery_email_enc, u.totp_secret_enc,
                   u.pending_recovery_email_enc
            FROM auth_sessions s
            JOIN users u ON u.id = s.user_id
            WHERE s.token_hash = ? AND s.expires_at > ? AND u.is_verified = ?
            LIMIT 1
            """,
            (token_hash, now, True),
        )
        db_session_ms = (time.perf_counter() - t_db) * 1000.0
        pg_stats = self.db.get_last_pg_stats() if hasattr(self.db, "get_last_pg_stats") else {}
        if timings is not None:
            timings["cache_hit"] = 0
            timings["db_session_ms"] = db_session_ms
            if pg_stats:
                timings["db_acquire_ms"] = float(pg_stats.get("acquire_ms", 0.0))
                timings["db_reused"] = 1 if pg_stats.get("reused") else 0

        if not row:
            if timings is not None:
                timings["total_ms"] = (time.perf_counter() - t_start) * 1000.0
            return None
        if (now - float(row["last_seen_at"])) > 60.0:
            t_touch = time.perf_counter()
            self.db.execute("UPDATE auth_sessions SET last_seen_at = ? WHERE id = ?", (now, row["session_id"]))
            if timings is not None:
                timings["db_touch_ms"] = (time.perf_counter() - t_touch) * 1000.0

        user_obj = self._public_user_from_row(row)
        if SESSION_CACHE_TTL_SECONDS > 0:
            sess_exp = float(row["expires_at"])
            with self._session_cache_lock:
                inv_at = self._user_invalidated_mono.get(row["id"], 0.0)
                if query_started_mono >= inv_at:
                    if len(self._session_cache) > 1024:
                        exp_keys = [k for k, v in self._session_cache.items() if v[0] <= mono_now or v[1] <= now]
                        for k in exp_keys:
                            self._session_cache.pop(k, None)
                        if len(self._session_cache) > 1024:
                            self._session_cache.clear()
                    self._session_cache[token_hash] = (mono_now + SESSION_CACHE_TTL_SECONDS, sess_exp, dict(user_obj))
        if timings is not None:
            timings["total_ms"] = (time.perf_counter() - t_start) * 1000.0
        return dict(user_obj)

    def logout_session(self, raw_token: str) -> None:
        if not raw_token:
            return
        token_hash = self._hash_token(raw_token)
        row = self.db.fetchone("SELECT user_id FROM auth_sessions WHERE token_hash = ?", (token_hash,))
        self.db.execute("DELETE FROM auth_sessions WHERE token_hash = ?", (token_hash,))
        self._invalidate_session_token_hash(token_hash)
        if row and row.get("user_id"):
            with self._session_cache_lock:
                self._record_user_invalidation(str(row["user_id"]), time.monotonic())

    def issue_upload_token(self, user_id: str, ttl_seconds: int = 600, session_token: str = "") -> tuple[str, float]:
        self._require_ready()
        exp = time.time() + max(60, min(1800, int(ttl_seconds)))
        obj: dict[str, Any] = {"uid": str(user_id), "exp": exp}
        if session_token:
            obj["sh"] = self._hash_token(session_token)
        return sign_json_token(self._upload_auth_key, obj, sort_keys=False), exp

    def get_user_by_upload_token(self, raw_token: str) -> dict[str, Any] | None:
        if not raw_token or not self.is_ready():
            return None
        try:
            data = verify_json_token(self._upload_auth_key, raw_token, check_exp=False)
            if not data:
                return None
            uid = str(data.get("uid", "")).strip()
            exp = float(data.get("exp", 0))
            sh = str(data.get("sh", "")).strip()
            now_epoch = time.time()
            if not uid or not math.isfinite(exp) or now_epoch >= exp:
                return None
            now_m = time.monotonic()
            cache_key = f"{uid}:{sh}"
            with self._upload_user_cache_lock:
                cached = self._upload_user_cache.get(cache_key)
                if cached is not None and cached[0] > now_m:
                    return dict(cached[1])
            query_started_mono = time.monotonic()
            if sh:
                row = self.db.fetchone(
                    """
                    SELECT u.id, u.email, u.is_verified, u.created_at
                    FROM auth_sessions s
                    JOIN users u ON u.id = s.user_id
                    WHERE s.token_hash = ? AND s.user_id = ? AND s.expires_at > ? AND u.is_verified = ?
                    LIMIT 1
                    """,
                    (sh, uid, now_epoch, True),
                )
            else:
                row = self.db.fetchone(
                    "SELECT id, email, is_verified, created_at FROM users WHERE id = ?",
                    (uid,),
                )
            if not row or not bool(row["is_verified"]):
                return None
            user_obj = {
                "id": row["id"],
                "email": row["email"],
                "is_verified": bool(row["is_verified"]),
                "created_at": float(row["created_at"]),
            }
            with self._session_cache_lock:
                inv_at = self._user_invalidated_mono.get(uid, 0.0)
                if query_started_mono >= inv_at:
                    with self._upload_user_cache_lock:
                        if len(self._upload_user_cache) > 512:
                            self._upload_user_cache.clear()
                        self._upload_user_cache[cache_key] = (min(now_m + 60.0, now_m + max(1.0, exp - now_epoch)), user_obj)
            return dict(user_obj)
        except Exception:
            return None

    def create_mcp_token(
        self,
        user_id: str,
        label: str = "MCP Client",
        expires_at: float | None = None,
    ) -> dict[str, Any]:
        self._require_ready()
        clean_label = re.sub(r"[\x00-\x1f\x7f]", "", str(label or "MCP Client")).strip()[:64] or "MCP Client"
        active_row = self.db.fetchone(
            "SELECT COUNT(*) AS cnt FROM mcp_tokens WHERE user_id = ? AND revoked = ? AND (expires_at IS NULL OR expires_at > ?)",
            (user_id, False, time.time()),
        )
        if active_row and int(active_row["cnt"]) >= 10:
            raise AuthError("Maximum of 10 active MCP tokens reached. Revoke an unused token first.", status_code=400)
        raw_token = f"lfc_mcp_{secrets.token_urlsafe(32)}"
        token_hash = self._hash_token(raw_token)
        token_prefix = raw_token[:16]
        tid = secrets.token_urlsafe(12)
        now = time.time()
        exp_val = float(expires_at) if expires_at is not None else None
        self.db.execute(
            """
            INSERT INTO mcp_tokens (id, user_id, label, token_prefix, token_hash, created_at, last_used_at, expires_at, revoked)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (tid, user_id, clean_label, token_prefix, token_hash, now, None, exp_val, False),
        )
        return {
            "id": tid,
            "label": clean_label,
            "token_prefix": token_prefix,
            "token": raw_token,
            "created_at": now,
            "last_used_at": None,
            "expires_at": exp_val,
        }

    def list_mcp_tokens(self, user_id: str) -> list[dict[str, Any]]:
        self._require_ready()
        rows = self.db.fetchall(
            """
            SELECT id, label, token_prefix, created_at, last_used_at, expires_at
            FROM mcp_tokens
            WHERE user_id = ? AND revoked = ? AND (expires_at IS NULL OR expires_at > ?)
            ORDER BY created_at DESC
            """,
            (user_id, False, time.time()),
        )
        return [
            {
                "id": r["id"],
                "label": r["label"],
                "token_prefix": r["token_prefix"],
                "created_at": float(r["created_at"]),
                "last_used_at": float(r["last_used_at"]) if r.get("last_used_at") is not None else None,
                "expires_at": float(r["expires_at"]) if r.get("expires_at") is not None else None,
            }
            for r in rows
        ]

    def revoke_mcp_token(self, user_id: str, token_id: str) -> bool:
        self._require_ready()
        rc = self.db.execute(
            "UPDATE mcp_tokens SET revoked = ? WHERE id = ? AND user_id = ? AND revoked = ?",
            (True, token_id, user_id, False),
        )
        now_m = time.monotonic()
        with self._session_cache_lock:
            self._record_user_invalidation(user_id, now_m)
        with self._mcp_token_cache_lock:
            stale = [k for k, v in self._mcp_token_cache.items() if v[1] == token_id]
            for k in stale:
                self._mcp_token_cache.pop(k, None)
        return rc > 0

    def get_user_by_mcp_token(
        self,
        raw_token: str,
        timings: dict[str, Any] | None = None,
    ) -> dict[str, Any] | None:
        t_start = time.perf_counter()
        tok = (raw_token or "").strip()
        if not tok.startswith("lfc_mcp_") or len(tok) < 24 or not self.is_ready():
            return None
        th = self._hash_token(tok)
        now = time.time()
        mono_now = time.monotonic()

        if SESSION_CACHE_TTL_SECONDS > 0:
            with self._mcp_token_cache_lock:
                cached = self._mcp_token_cache.get(th)
                if cached is not None:
                    cache_exp_mono, _tid, tok_exp_epoch, cached_user = cached
                    if cache_exp_mono > mono_now and (tok_exp_epoch is None or tok_exp_epoch > now):
                        if timings is not None:
                            timings["cache_hit"] = 1
                            timings["total_ms"] = (time.perf_counter() - t_start) * 1000.0
                        return dict(cached_user)
                    self._mcp_token_cache.pop(th, None)

        query_started_mono = time.monotonic()
        row = self.db.fetchone(
            """
            SELECT t.id AS token_id, t.last_used_at, t.expires_at, t.revoked, u.id, u.email, u.is_verified, u.created_at
            FROM mcp_tokens t
            JOIN users u ON u.id = t.user_id
            WHERE t.token_hash = ?
            LIMIT 1
            """,
            (th,),
        )
        tok_exp = float(row["expires_at"]) if row and row.get("expires_at") is not None else None
        if not row or bool(row.get("revoked")) or not bool(row.get("is_verified")) or (tok_exp is not None and tok_exp <= now):
            if timings is not None:
                timings["cache_hit"] = 0
                timings["total_ms"] = (time.perf_counter() - t_start) * 1000.0
            return None

        last_used = row.get("last_used_at")
        token_id = row["token_id"]
        if last_used is None or (now - float(last_used)) >= 300.0:
            def _touch() -> None:
                try:
                    self.db.execute("UPDATE mcp_tokens SET last_used_at = ? WHERE id = ?", (now, token_id))
                except Exception:
                    pass
                finally:
                    with self._mcp_touch_inflight_lock:
                        self._mcp_touch_inflight.discard(str(token_id))

            if self.db.backend == "postgres":
                with self._mcp_touch_inflight_lock:
                    tid_s = str(token_id)
                    should_spawn = tid_s not in self._mcp_touch_inflight
                    if should_spawn:
                        self._mcp_touch_inflight.add(tid_s)
                if should_spawn:
                    threading.Thread(target=_touch, name="mcp-touch-last-used", daemon=True).start()
            else:
                _touch()

        user_obj = {
            "id": row["id"],
            "email": row["email"],
            "is_verified": bool(row["is_verified"]),
            "created_at": float(row["created_at"]),
        }
        if SESSION_CACHE_TTL_SECONDS > 0:
            with self._session_cache_lock:
                inv_at = self._user_invalidated_mono.get(row["id"], 0.0)
                if query_started_mono >= inv_at:
                    with self._mcp_token_cache_lock:
                        if len(self._mcp_token_cache) > 1024:
                            exp_keys = [k for k, v in self._mcp_token_cache.items() if v[0] <= mono_now or (v[2] is not None and v[2] <= now)]
                            for k in exp_keys:
                                self._mcp_token_cache.pop(k, None)
                            if len(self._mcp_token_cache) > 1024:
                                self._mcp_token_cache.clear()
                        self._mcp_token_cache[th] = (mono_now + SESSION_CACHE_TTL_SECONDS, str(token_id), tok_exp, dict(user_obj))
        if timings is not None:
            timings["cache_hit"] = 0
            timings["total_ms"] = (time.perf_counter() - t_start) * 1000.0
        return dict(user_obj)

    def send_forgot_password(self, raw_email: str, base_url: str) -> dict[str, Any]:
        self._require_ready()
        email = normalize_email(raw_email)
        user = self.db.fetchone(
            """
            SELECT id, email, is_verified, two_factor_enabled, recovery_email_enc, totp_secret_enc
            FROM users WHERE email = ?
            """,
            (email,),
        )
        generic_msg = f"If {email} is a verified registered account, a password reset code and link have been sent."
        if not user or not bool(user["is_verified"]):
            return {"ok": True, "message": generic_msg}

        now = time.time()
        if bool(user.get("two_factor_enabled")):
            rec_email = self._decrypt_pii(user.get("recovery_email_enc"), f"2fa-email:{user['id']}")
            totp_sec = self._decrypt_pii(user.get("totp_secret_enc"), f"2fa-totp:{user['id']}")
            if not rec_email or not totp_sec:
                raise AuthError(
                    "2FA configuration is incomplete on this account. Please contact support.",
                    status_code=503,
                    code="two_factor_broken",
                )
            chal = self._create_and_send_2fa_challenge(
                user_id=user["id"],
                account_email=user["email"],
                recovery_email=rec_email,
                purpose="reset",
                purpose_label="account recovery",
            )
            self.db.execute(
                "UPDATE password_resets SET consumed_at = ? WHERE user_id = ? AND consumed_at IS NULL",
                (now, user["id"]),
            )
            if self.email_service.is_configured():
                try:
                    self.email_service.send_security_alert_email(
                        user["email"],
                        "Password reset requested (2FA required)",
                        "Password Reset Requested",
                        "A password reset was requested for your Local File Studio account. Because 2FA is active, a code was sent to your recovery email and must be paired with your authenticator app code. If this was not you, your password has not changed.",
                        base_url or "/",
                    )
                except Exception:
                    pass
            return {
                "ok": True,
                "requires_2fa": True,
                **chal,
                "message": "Two-factor protection is active. Enter both your recovery email code and a 6-digit code from your authenticator app to unlock the new password fields.",
            }

        code = f"{secrets.randbelow(1_000_000):06d}"
        token = secrets.token_urlsafe(32)
        reset_id = secrets.token_urlsafe(18)
        code_hash = self._hash_code(user["id"], code)
        token_hash = self._hash_token(token)
        expires_at = now + PASSWORD_RESET_TTL_SECONDS

        self.db.execute(
            """
            INSERT INTO password_resets (id, user_id, email, code_hash, token_hash, attempts, verified_at, grant_token_hash, expires_at, consumed_at, created_at)
            VALUES (?, ?, ?, ?, ?, 0, NULL, NULL, ?, NULL, ?)
            """,
            (reset_id, user["id"], user["email"], code_hash, token_hash, expires_at, now),
        )
        reset_url = f"{base_url.rstrip('/')}/reset-password?token={token}"
        try:
            self.email_service.send_password_reset_email(user["email"], code, reset_url, expires_minutes=15)
        except Exception:
            self.db.execute("DELETE FROM password_resets WHERE id = ?", (reset_id,))
            raise
        self.db.execute(
            "UPDATE password_resets SET consumed_at = ? WHERE user_id = ? AND id <> ? AND consumed_at IS NULL AND created_at < ?",
            (now, user["id"], reset_id, now),
        )
        return {"ok": True, "message": generic_msg}

    def verify_reset_code(
        self,
        *,
        raw_email: str = "",
        raw_code: str = "",
        token: str = "",
        challenge_id: str = "",
        raw_email_code: str = "",
        raw_totp_code: str = "",
    ) -> dict[str, Any]:
        self._require_ready()
        if (challenge_id or "").strip():
            verified = self._verify_2fa_challenge_codes(
                challenge_id=challenge_id,
                purpose="reset",
                raw_email_code=raw_email_code,
                raw_totp_code=raw_totp_code,
                consume=False,
                issue_grant=True,
            )
            return {
                "ok": True,
                "verified": True,
                "requires_2fa": True,
                "reset_grant": verified["grant_token"],
                "expires_at": verified["expires_at"],
            }

        now = time.time()
        cleaned_tok = (token or "").strip()
        if cleaned_tok:
            if len(cleaned_tok) < 20:
                raise AuthError("Invalid password reset link.", status_code=400, code="invalid_reset_token")
            rec = self.db.fetchone(
                """
                SELECT r.id, r.user_id, r.expires_at, r.consumed_at, u.two_factor_enabled
                FROM password_resets r
                JOIN users u ON u.id = r.user_id
                WHERE r.token_hash = ?
                LIMIT 1
                """,
                (self._hash_token(cleaned_tok),),
            )
            if not rec or rec["consumed_at"] is not None:
                raise AuthError("This password reset link has already been used or replaced.", status_code=400, code="invalid_reset_token")
            if float(rec["expires_at"]) <= now:
                raise AuthError("This password reset link has expired. Please request a new one.", status_code=400, code="expired_reset_token")
            if bool(rec.get("two_factor_enabled")):
                raise AuthError(
                    "Two-factor authentication is enabled on this account. Both your recovery email code and authenticator app code are required to reset your password.",
                    status_code=403,
                    code="two_factor_required",
                )
            grant_token = secrets.token_urlsafe(32)
            rc = self.db.execute(
                "UPDATE password_resets SET verified_at = ?, grant_token_hash = ? WHERE id = ? AND consumed_at IS NULL",
                (now, self._hash_token(grant_token), rec["id"]),
            )
            if rc != 1:
                raise AuthError("This password reset link has already been used.", status_code=400, code="invalid_reset_token")
            return {
                "ok": True,
                "verified": True,
                "requires_2fa": False,
                "reset_grant": grant_token,
                "expires_at": float(rec["expires_at"]),
            }

        email = normalize_email(raw_email)
        u_check = self.db.fetchone("SELECT id, two_factor_enabled FROM users WHERE email = ?", (email,))
        if u_check and bool(u_check.get("two_factor_enabled")):
            raise AuthError(
                "Two-factor authentication is enabled on this account. Enter both your recovery email code and authenticator app code.",
                status_code=403,
                code="two_factor_required",
            )
        code = re.sub(r"\s+", "", raw_code or "")
        if not re.fullmatch(r"\d{6}", code):
            raise AuthError("Please enter the 6-digit password reset code.", status_code=400, code="invalid_code")
        rec = self.db.fetchone(
            """
            SELECT id, user_id, code_hash, attempts, expires_at
            FROM password_resets
            WHERE email = ? AND consumed_at IS NULL
            ORDER BY created_at DESC
            LIMIT 1
            """,
            (email,),
        )
        if not rec:
            raise AuthError("No active password reset request found. Please request a new email.", status_code=400, code="no_reset")
        if float(rec["expires_at"]) <= now:
            raise AuthError("Password reset code expired. Please request a new one.", status_code=400, code="expired_code")
        if int(rec["attempts"]) >= MAX_PASSWORD_RESET_ATTEMPTS:
            raise AuthError("Too many incorrect attempts. Please request a new password reset email.", status_code=429, code="too_many_attempts")
        inc_rc = self.db.execute(
            "UPDATE password_resets SET attempts = attempts + 1 WHERE id = ? AND consumed_at IS NULL AND attempts < ?",
            (rec["id"], MAX_PASSWORD_RESET_ATTEMPTS),
        )
        if inc_rc != 1:
            raise AuthError("Too many incorrect attempts. Please request a new password reset email.", status_code=429, code="too_many_attempts")
        expected_hash = self._hash_code(rec["user_id"], code)
        if not hmac.compare_digest(expected_hash, rec["code_hash"]):
            remaining = max(0, MAX_PASSWORD_RESET_ATTEMPTS - int(rec["attempts"]) - 1)
            raise AuthError(
                f"Incorrect reset code ({remaining} attempt{'s' if remaining != 1 else 's'} left).",
                status_code=400,
                code="wrong_code",
            )
        grant_token = secrets.token_urlsafe(32)
        rc = self.db.execute(
            "UPDATE password_resets SET verified_at = ?, grant_token_hash = ? WHERE id = ? AND consumed_at IS NULL",
            (now, self._hash_token(grant_token), rec["id"]),
        )
        if rc != 1:
            raise AuthError("This reset code has already been used.", status_code=400, code="invalid_code")
        return {
            "ok": True,
            "verified": True,
            "requires_2fa": False,
            "reset_grant": grant_token,
            "expires_at": float(rec["expires_at"]),
        }

    def _revoke_all_user_tokens(self, user_id: str) -> None:
        self.db.execute("DELETE FROM auth_sessions WHERE user_id = ?", (user_id,))
        self.db.execute("DELETE FROM trusted_devices WHERE user_id = ?", (user_id,))
        self.db.execute("UPDATE mcp_tokens SET revoked = ? WHERE user_id = ? AND revoked = ?", (True, user_id, False))
        self.db.execute("UPDATE oauth_refresh_tokens SET revoked = ? WHERE user_id = ? AND revoked = ?", (True, user_id, False))
        self._invalidate_user_sessions(user_id)

    def reset_password_with_device(
        self,
        *,
        new_password: str,
        raw_email: str = "",
        raw_code: str = "",
        token: str = "",
        reset_grant: str = "",
        challenge_id: str = "",
        raw_email_code: str = "",
        raw_totp_code: str = "",
        base_url: str = "",
        device_label: str = "",
    ) -> tuple[dict[str, Any], str, str, bool]:
        self._require_ready()
        validate_password_policy(new_password)
        now = time.time()
        cleaned_grant = (reset_grant or "").strip()
        cleaned_chal = (challenge_id or "").strip()
        cleaned_tok = (token or "").strip()

        grant_source: tuple[str, str, str] | None = None  # (table, id, hash)
        target_user_id = ""
        used_2fa_proof = False

        if cleaned_grant:
            if len(cleaned_grant) < 20:
                raise AuthError("Invalid password reset verification. Please verify your code again.", status_code=400, code="invalid_grant")
            gh = self._hash_token(cleaned_grant)
            chal_rec = self.db.fetchone(
                """
                SELECT id, user_id, expires_at, verified_at, consumed_at
                FROM two_factor_challenges
                WHERE grant_token_hash = ? AND purpose = 'reset'
                LIMIT 1
                """,
                (gh,),
            )
            if chal_rec:
                if chal_rec["consumed_at"] is not None or chal_rec["verified_at"] is None:
                    raise AuthError("This verification session has already been used.", status_code=400, code="invalid_grant")
                if float(chal_rec["expires_at"]) <= now:
                    raise AuthError("Reset verification expired. Please request new codes.", status_code=400, code="expired_grant")
                target_user_id = chal_rec["user_id"]
                used_2fa_proof = True
                grant_source = ("two_factor_challenges", chal_rec["id"], gh)
            else:
                pr_rec = self.db.fetchone(
                    """
                    SELECT r.id, r.user_id, r.expires_at, r.verified_at, r.consumed_at, u.two_factor_enabled
                    FROM password_resets r
                    JOIN users u ON u.id = r.user_id
                    WHERE r.grant_token_hash = ?
                    LIMIT 1
                    """,
                    (gh,),
                )
                if not pr_rec or pr_rec["consumed_at"] is not None or pr_rec["verified_at"] is None:
                    raise AuthError("Invalid or already used reset verification. Please verify your code again.", status_code=400, code="invalid_grant")
                if float(pr_rec["expires_at"]) <= now:
                    raise AuthError("Reset verification expired. Please request a new reset code.", status_code=400, code="expired_grant")
                if bool(pr_rec.get("two_factor_enabled")):
                    raise AuthError(
                        "Two-factor authentication is enabled on this account. Both your recovery email code and authenticator app code are required.",
                        status_code=403,
                        code="two_factor_required",
                    )
                target_user_id = pr_rec["user_id"]
                grant_source = ("password_resets", pr_rec["id"], gh)
        elif cleaned_chal:
            verified = self._verify_2fa_challenge_codes(
                challenge_id=cleaned_chal,
                purpose="reset",
                raw_email_code=raw_email_code,
                raw_totp_code=raw_totp_code,
                consume=True,
            )
            target_user_id = verified["user_id"]
            used_2fa_proof = True
        elif cleaned_tok:
            if len(cleaned_tok) < 20:
                raise AuthError("Invalid password reset link.", status_code=400, code="invalid_reset_token")
            rec = self.db.fetchone(
                """
                SELECT r.id, r.user_id, r.expires_at, r.consumed_at, u.two_factor_enabled
                FROM password_resets r
                JOIN users u ON u.id = r.user_id
                WHERE r.token_hash = ?
                LIMIT 1
                """,
                (self._hash_token(cleaned_tok),),
            )
            if not rec or rec["consumed_at"] is not None:
                raise AuthError("This password reset link has already been used or replaced.", status_code=400, code="invalid_reset_token")
            if float(rec["expires_at"]) <= now:
                raise AuthError("This password reset link has expired. Please request a new one.", status_code=400, code="expired_reset_token")
            if bool(rec.get("two_factor_enabled")):
                raise AuthError(
                    "Two-factor authentication is enabled on this account. Both your recovery email code and authenticator app code are required to reset your password.",
                    status_code=403,
                    code="two_factor_required",
                )
            rc = self.db.execute(
                "UPDATE password_resets SET consumed_at = ? WHERE id = ? AND consumed_at IS NULL",
                (now, rec["id"]),
            )
            if rc != 1:
                raise AuthError("This password reset link has already been used.", status_code=400, code="invalid_reset_token")
            target_user_id = rec["user_id"]
        else:
            email = normalize_email(raw_email)
            u_check = self.db.fetchone("SELECT id, two_factor_enabled FROM users WHERE email = ?", (email,))
            if u_check and bool(u_check.get("two_factor_enabled")):
                raise AuthError(
                    "Two-factor authentication is enabled on this account. Both your recovery email code and authenticator app code are required to reset your password.",
                    status_code=403,
                    code="two_factor_required",
                )
            code = re.sub(r"\s+", "", raw_code or "")
            if not re.fullmatch(r"\d{6}", code):
                raise AuthError("Please enter the 6-digit password reset code.", status_code=400, code="invalid_code")
            rec = self.db.fetchone(
                """
                SELECT id, user_id, code_hash, attempts, expires_at
                FROM password_resets
                WHERE email = ? AND consumed_at IS NULL
                ORDER BY created_at DESC
                LIMIT 1
                """,
                (email,),
            )
            if not rec:
                raise AuthError("No active password reset request found. Please request a new email.", status_code=400, code="no_reset")
            if float(rec["expires_at"]) <= now:
                raise AuthError("Password reset code expired. Please request a new one.", status_code=400, code="expired_code")
            if int(rec["attempts"]) >= MAX_PASSWORD_RESET_ATTEMPTS:
                raise AuthError("Too many incorrect attempts. Please request a new password reset email.", status_code=429, code="too_many_attempts")
            inc_rc = self.db.execute(
                "UPDATE password_resets SET attempts = attempts + 1 WHERE id = ? AND consumed_at IS NULL AND attempts < ?",
                (rec["id"], MAX_PASSWORD_RESET_ATTEMPTS),
            )
            if inc_rc != 1:
                raise AuthError("Too many incorrect attempts. Please request a new password reset email.", status_code=429, code="too_many_attempts")
            expected_hash = self._hash_code(rec["user_id"], code)
            if not hmac.compare_digest(expected_hash, rec["code_hash"]):
                remaining = max(0, MAX_PASSWORD_RESET_ATTEMPTS - int(rec["attempts"]) - 1)
                raise AuthError(
                    f"Incorrect reset code ({remaining} attempt{'s' if remaining != 1 else 's'} left).",
                    status_code=400,
                    code="wrong_code",
                )
            rc = self.db.execute(
                "UPDATE password_resets SET consumed_at = ? WHERE id = ? AND consumed_at IS NULL",
                (now, rec["id"]),
            )
            if rc != 1:
                raise AuthError("This reset code has already been used.", status_code=400, code="invalid_code")
            target_user_id = rec["user_id"]

        user = self.db.fetchone(
            """
            SELECT id, email, is_verified, created_at, two_factor_enabled,
                   two_factor_setup_pending, recovery_email_enc, totp_secret_enc,
                   pending_recovery_email_enc
            FROM users WHERE id = ?
            """,
            (target_user_id,),
        )
        if not user or not bool(user["is_verified"]):
            raise AuthError("Verified account not found.", status_code=404, code="not_found")
        if bool(user.get("two_factor_enabled")) and not used_2fa_proof:
            raise AuthError(
                "Two-factor authentication is enabled on this account. Both your recovery email code and authenticator app code are required.",
                status_code=403,
                code="two_factor_required",
            )

        new_hash = hash_password(new_password)
        pw_enc_val = None if self.db.backend == "postgres" else self.db.to_blob(b"")
        new_session_token = secrets.token_urlsafe(32)
        new_sess_id = secrets.token_urlsafe(18)
        new_sess_hash = self._hash_token(new_session_token)
        new_device_token = ""
        new_dev_id = ""
        new_dev_hash = ""
        if bool(user.get("two_factor_enabled")):
            new_device_token = secrets.token_urlsafe(32)
            new_dev_id = secrets.token_urlsafe(12)
            new_dev_hash = self._hash_token(new_device_token)
        clean_dev_label = re.sub(r"[\x00-\x1f\x7f]+", " ", str(device_label or "")).strip()[:80]

        with self.db.connection() as conn:
            cur = conn.cursor()
            if grant_source is not None:
                tbl, gid, ghash = grant_source
                cur.execute(
                    self.db._adapt_sql(
                        f"UPDATE {tbl} SET consumed_at = ? WHERE id = ? AND grant_token_hash = ? AND consumed_at IS NULL"
                    ),
                    (now, gid, ghash),
                )
                if cur.rowcount != 1:
                    cur.close()
                    raise AuthError("This reset verification has already been used.", status_code=400, code="invalid_grant")
            if used_2fa_proof:
                cur.execute(
                    self.db._adapt_sql("UPDATE users SET password_hash = ?, password_enc = ?, updated_at = ? WHERE id = ?"),
                    (new_hash, pw_enc_val, now, user["id"]),
                )
            else:
                cur.execute(
                    self.db._adapt_sql(
                        "UPDATE users SET password_hash = ?, password_enc = ?, updated_at = ? WHERE id = ? AND two_factor_enabled = ?"
                    ),
                    (new_hash, pw_enc_val, now, user["id"], False),
                )
                if cur.rowcount != 1:
                    cur.close()
                    raise AuthError(
                        "Two-factor authentication is enabled on this account. Both your recovery email code and authenticator app code are required.",
                        status_code=403,
                        code="two_factor_required",
                    )
            cur.execute(
                self.db._adapt_sql("UPDATE password_resets SET consumed_at = ? WHERE user_id = ? AND consumed_at IS NULL"),
                (now, user["id"]),
            )
            cur.execute(
                self.db._adapt_sql(
                    "UPDATE two_factor_challenges SET consumed_at = ? WHERE user_id = ? AND purpose IN ('reset', 'login', 'enroll') AND consumed_at IS NULL"
                ),
                (now, user["id"]),
            )
            cur.execute(self.db._adapt_sql("DELETE FROM auth_sessions WHERE user_id = ?"), (user["id"],))
            cur.execute(self.db._adapt_sql("DELETE FROM trusted_devices WHERE user_id = ?"), (user["id"],))
            cur.execute(
                self.db._adapt_sql("UPDATE mcp_tokens SET revoked = ? WHERE user_id = ? AND revoked = ?"),
                (True, user["id"], False),
            )
            cur.execute(
                self.db._adapt_sql("UPDATE oauth_refresh_tokens SET revoked = ? WHERE user_id = ? AND revoked = ?"),
                (True, user["id"], False),
            )
            cur.execute(
                self.db._adapt_sql(
                    "INSERT INTO auth_sessions (id, user_id, token_hash, created_at, last_seen_at, expires_at) VALUES (?, ?, ?, ?, ?, ?)"
                ),
                (new_sess_id, user["id"], new_sess_hash, now, now, now + AUTH_SESSION_TTL_SECONDS),
            )
            if new_device_token:
                cur.execute(
                    self.db._adapt_sql(
                        "INSERT INTO trusted_devices (id, user_id, token_hash, label, created_at, last_used_at, expires_at) VALUES (?, ?, ?, ?, ?, ?, ?)"
                    ),
                    (new_dev_id, user["id"], new_dev_hash, clean_dev_label, now, now, now + TRUSTED_DEVICE_TTL_SECONDS),
                )
            cur.close()
        self._invalidate_user_sessions(user["id"])

        email_notified = False
        if self.email_service.is_configured():
            recipients = [user["email"]]
            if bool(user.get("two_factor_enabled")):
                rec_email = self._decrypt_pii(user.get("recovery_email_enc"), f"2fa-email:{user['id']}")
                if rec_email and rec_email != user["email"]:
                    recipients.append(rec_email)
            for addr in recipients:
                try:
                    self.email_service.send_password_changed_email(addr, base_url or "/")
                    if addr == user["email"]:
                        email_notified = True
                except Exception:
                    pass
        return self._public_user_from_row(user), new_session_token, new_device_token, email_notified

    def reset_password(
        self,
        *,
        new_password: str,
        raw_email: str = "",
        raw_code: str = "",
        token: str = "",
        reset_grant: str = "",
        challenge_id: str = "",
        raw_email_code: str = "",
        raw_totp_code: str = "",
        base_url: str = "",
    ) -> tuple[dict[str, Any], str, bool]:
        user, sess_tok, _dev_tok, email_notified = self.reset_password_with_device(
            new_password=new_password,
            raw_email=raw_email,
            raw_code=raw_code,
            token=token,
            reset_grant=reset_grant,
            challenge_id=challenge_id,
            raw_email_code=raw_email_code,
            raw_totp_code=raw_totp_code,
            base_url=base_url,
        )
        return user, sess_tok, email_notified

    def change_password(
        self,
        user_id: str,
        current_password: str,
        new_password: str,
        base_url: str = "",
    ) -> tuple[dict[str, Any], str, bool]:
        self._require_ready()
        if not current_password:
            raise AuthError("Please enter your current password.", status_code=400, code="missing_password")
        user = self.db.fetchone(
            """
            SELECT id, email, password_hash, is_verified, created_at,
                   two_factor_enabled, two_factor_setup_pending, recovery_email_enc, totp_secret_enc,
                   pending_recovery_email_enc
            FROM users WHERE id = ?
            """,
            (user_id,),
        )
        if not user or not bool(user["is_verified"]):
            raise AuthError("Signed-in verified account not found.", status_code=401, code="unauthorized")
        if not verify_password_hash(current_password, user["password_hash"]):
            raise AuthError("Current password is incorrect.", status_code=401, code="invalid_credentials")
        validate_password_policy(new_password)
        if new_password == current_password:
            raise AuthError("New password must be different from your current password.", status_code=400, code="same_password")

        now = time.time()
        new_hash = hash_password(new_password)
        pw_enc_val = None if self.db.backend == "postgres" else self.db.to_blob(b"")
        new_session_token = secrets.token_urlsafe(32)
        new_sess_id = secrets.token_urlsafe(18)
        new_sess_hash = self._hash_token(new_session_token)
        with self.db.connection() as conn:
            cur = conn.cursor()
            cur.execute(
                self.db._adapt_sql("UPDATE users SET password_hash = ?, password_enc = ?, updated_at = ? WHERE id = ?"),
                (new_hash, pw_enc_val, now, user["id"]),
            )
            cur.execute(
                self.db._adapt_sql("UPDATE password_resets SET consumed_at = ? WHERE user_id = ? AND consumed_at IS NULL"),
                (now, user["id"]),
            )
            cur.execute(
                self.db._adapt_sql(
                    "UPDATE two_factor_challenges SET consumed_at = ? WHERE user_id = ? AND purpose IN ('reset', 'login', 'enroll') AND consumed_at IS NULL"
                ),
                (now, user["id"]),
            )
            cur.execute(self.db._adapt_sql("DELETE FROM auth_sessions WHERE user_id = ?"), (user["id"],))
            cur.execute(self.db._adapt_sql("DELETE FROM trusted_devices WHERE user_id = ?"), (user["id"],))
            cur.execute(
                self.db._adapt_sql("UPDATE mcp_tokens SET revoked = ? WHERE user_id = ? AND revoked = ?"),
                (True, user["id"], False),
            )
            cur.execute(
                self.db._adapt_sql("UPDATE oauth_refresh_tokens SET revoked = ? WHERE user_id = ? AND revoked = ?"),
                (True, user["id"], False),
            )
            cur.execute(
                self.db._adapt_sql(
                    "INSERT INTO auth_sessions (id, user_id, token_hash, created_at, last_seen_at, expires_at) VALUES (?, ?, ?, ?, ?, ?)"
                ),
                (new_sess_id, user["id"], new_sess_hash, now, now, now + AUTH_SESSION_TTL_SECONDS),
            )
            cur.close()
        self._invalidate_user_sessions(user["id"])

        email_notified = False
        if self.email_service.is_configured():
            recipients = [user["email"]]
            if bool(user.get("two_factor_enabled")):
                rec_email = self._decrypt_pii(user.get("recovery_email_enc"), f"2fa-email:{user['id']}")
                if rec_email and rec_email != user["email"]:
                    recipients.append(rec_email)
            for addr in recipients:
                try:
                    self.email_service.send_password_changed_email(addr, base_url or "/")
                    if addr == user["email"]:
                        email_notified = True
                except Exception:
                    pass
        return self._public_user_from_row(user), new_session_token, email_notified

    def purge_expired(self) -> dict[str, int]:
        if not self.is_ready():
            return {"retained_files": 0, "task_history": 0, "auth_sessions": 0, "verifications": 0, "share_links": 0}
        now = time.time()
        self.db.init_schema()
        with self.db.connection() as conn:
            cur = conn.cursor()
            cur.execute(self.db._adapt_sql("DELETE FROM share_links WHERE expires_at <= ? OR revoked = ?"), (now, True))
            cur.execute(self.db._adapt_sql("DELETE FROM retained_files WHERE expires_at <= ?"), (now,))
            rf = cur.rowcount
            cur.execute(self.db._adapt_sql("DELETE FROM task_history WHERE expires_at <= ?"), (now,))
            th = cur.rowcount
            cur.execute(self.db._adapt_sql("DELETE FROM auth_sessions WHERE expires_at <= ?"), (now,))
            au = cur.rowcount
            cur.execute(
                self.db._adapt_sql(
                    "DELETE FROM email_verifications WHERE expires_at <= ? OR (consumed_at IS NOT NULL AND consumed_at <= ?)"
                ),
                (now, now - 86400),
            )
            ev = cur.rowcount
            cur.execute(
                self.db._adapt_sql(
                    "DELETE FROM password_resets WHERE expires_at <= ? OR (consumed_at IS NOT NULL AND consumed_at <= ?)"
                ),
                (now, now - 86400),
            )
            cur.execute(
                self.db._adapt_sql(
                    "DELETE FROM two_factor_challenges WHERE expires_at <= ? OR (consumed_at IS NOT NULL AND consumed_at <= ?)"
                ),
                (now, now - 86400),
            )
            cur.execute(
                self.db._adapt_sql("DELETE FROM trusted_devices WHERE expires_at <= ?"),
                (now,),
            )
            cur.execute(
                self.db._adapt_sql("DELETE FROM vault_share_links WHERE expires_at <= ? OR revoked = ?"),
                (now, True),
            )
            cur.execute(
                self.db._adapt_sql("DELETE FROM oauth_codes WHERE expires_at <= ? OR used = ?"),
                (now, True),
            )
            cur.execute(
                self.db._adapt_sql("DELETE FROM oauth_refresh_tokens WHERE expires_at <= ? OR revoked = ?"),
                (now, True),
            )
            cur.execute(
                self.db._adapt_sql(
                    """
                    DELETE FROM mcp_tokens
                    WHERE revoked = ?
                       OR (expires_at IS NOT NULL AND expires_at <= ?
                           AND id NOT IN (
                               SELECT mcp_token_id FROM oauth_refresh_tokens
                               WHERE revoked = ? AND expires_at > ?
                           ))
                    """
                ),
                (True, now, False, now),
            )
            cur.execute(self.db._adapt_sql("DELETE FROM mcp_upload_jtis WHERE expires_at <= ?"), (now,))
            cur.close()
        return {"retained_files": rf, "task_history": th, "auth_sessions": au, "verifications": ev}

    def record_signed_in_task(
        self,
        user_id: str,
        job_title: str,
        mode: str,
        input_filenames: list[str],
        out_dir: Path,
        result: dict[str, Any],
        file_retention_seconds: int | None = None,
        custom_summary: str | None = None,
    ) -> dict[str, Any]:
        """Stores 7-day task history metadata and AES-256-GCM encrypted output files (7d for scans, 1d otherwise; NEVER uploaded originals)."""
        self._require_ready()
        self.purge_expired()

        now = time.time()
        effective_retention = int(file_retention_seconds) if file_retention_seconds and file_retention_seconds > 0 else FILE_RETENTION_SECONDS
        retention_label = f"{effective_retention // 86400}-day" if effective_retention % 86400 == 0 else f"{max(1, effective_retention // 3600)}h"
        task_id = secrets.token_urlsafe(18)
        clean_title = (job_title or "").strip()[:120] or f"{mode.title()} Job"
        items = result.get("items", [])
        output_filenames = [str(item.get("output_name", "")) for item in items if item.get("output_name")]
        summary = (custom_summary or "").strip()[:240] or (
            f"{len(output_filenames)} created file{'s' if len(output_filenames) == 1 else 's'} from {len(input_filenames)} uploaded file{'s' if len(input_filenames) == 1 else ''}"
        )

        retained_warnings: list[str] = []
        retained_count = 0
        out_dir_resolved = out_dir.resolve()
        aesgcm = AESGCM(self._file_key)

        with self.db.connection() as conn:
            cur = conn.cursor()
            cur.execute(
                self.db._adapt_sql(
                    """
                    INSERT INTO task_history (id, user_id, job_title, mode, input_filenames_json, output_filenames_json, summary, created_at, expires_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """
                ),
                (
                    task_id,
                    user_id,
                    clean_title,
                    mode,
                    json.dumps(input_filenames),
                    json.dumps(output_filenames),
                    summary,
                    now,
                    now + HISTORY_RETENTION_SECONDS,
                ),
            )
            cur.execute(
                self.db._adapt_sql(
                    "SELECT COALESCE(SUM(output_bytes), 0) AS used FROM retained_files WHERE user_id = ? AND expires_at > ?"
                ),
                (user_id, now),
            )
            uu_row = cur.fetchone()
            user_used = int(self.db._row_to_dict(cur, uu_row)["used"]) if uu_row else 0
            cur.execute(
                self.db._adapt_sql("SELECT COALESCE(SUM(output_bytes), 0) AS used FROM retained_files WHERE expires_at > ?"),
                (now,),
            )
            ug_row = cur.fetchone()
            global_used = int(self.db._row_to_dict(cur, ug_row)["used"]) if ug_row else 0

            for item in items:
                dl = str(item.get("download_url", ""))
                fname = Path(dl).name if dl else str(item.get("output_name", ""))
                if not fname:
                    continue
                fpath = (out_dir / fname).resolve()
                try:
                    fpath.relative_to(out_dir_resolved)
                except ValueError:
                    continue
                if not fpath.is_file():
                    continue

                raw_bytes = fpath.read_bytes()
                sz = len(raw_bytes)
                if sz > MAX_RETAINED_FILE_BYTES:
                    retained_warnings.append(f"'{fname}' exceeds the {MAX_RETAINED_FILE_BYTES // (1024 * 1024)} MB {retention_label} retention limit; download it now.")
                    continue
                if (user_used + sz) > MAX_RETAINED_USER_BYTES:
                    retained_warnings.append(f"'{fname}' skipped from {retention_label} retention (user storage quota reached); download it now.")
                    continue
                if (global_used + sz) > MAX_RETAINED_GLOBAL_BYTES:
                    retained_warnings.append(f"'{fname}' skipped from {retention_label} retention (server storage cap reached); download it now.")
                    continue

                file_id = secrets.token_urlsafe(18)
                nonce = os.urandom(12)
                aad = f"rf:{user_id}:{task_id}:{file_id}:{fname}".encode("utf-8")
                ct = aesgcm.encrypt(nonce, raw_bytes, aad)
                file_exp = now + effective_retention

                cur.execute(
                    self.db._adapt_sql(
                        """
                        INSERT INTO retained_files (
                            id, task_id, user_id, output_filename, original_filename,
                            original_bytes, output_bytes, note, nonce, encrypted_blob, created_at, expires_at
                        )
                        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """
                    ),
                    (
                        file_id,
                        task_id,
                        user_id,
                        fname,
                        str(item.get("original_name", ""))[:255],
                        int(item.get("original_bytes", 0) or 0),
                        sz,
                        str(item.get("note", ""))[:255],
                        self.db.to_blob(nonce),
                        self.db.to_blob(ct),
                        now,
                        file_exp,
                    ),
                )
                user_used += sz
                global_used += sz
                retained_count += 1
                item["retained_file_id"] = file_id
                item["retention_expires_at"] = file_exp
            cur.close()

        return {
            "task_id": task_id,
            "job_title": clean_title,
            "retained_count": retained_count,
            "retention_seconds": effective_retention,
            "retention_expires_at": now + effective_retention,
            "history_expires_at": now + HISTORY_RETENTION_SECONDS,
            "warnings": retained_warnings,
        }

    def list_user_history(self, user_id: str) -> list[dict[str, Any]]:
        self._require_ready()
        now = time.time()
        self.db.init_schema()
        with self.db.connection() as conn:
            cur = conn.cursor()
            cur.execute(
                self.db._adapt_sql(
                    """
                    SELECT id, job_title, mode, input_filenames_json, output_filenames_json, summary, created_at, expires_at
                    FROM task_history
                    WHERE user_id = ? AND expires_at > ?
                    ORDER BY created_at DESC
                    LIMIT 100
                    """
                ),
                (user_id, now),
            )
            tasks = [self.db._row_to_dict(cur, r) for r in cur.fetchall()]
            if not tasks:
                cur.close()
                return []

            cur.execute(
                self.db._adapt_sql(
                    """
                    SELECT id, task_id, output_filename, original_filename, original_bytes, output_bytes, note, created_at, expires_at
                    FROM retained_files
                    WHERE user_id = ? AND expires_at > ?
                    ORDER BY created_at ASC
                    """
                ),
                (user_id, now),
            )
            retained_rows = [self.db._row_to_dict(cur, r) for r in cur.fetchall()]
            cur.close()
        files_by_task: dict[str, list[dict[str, Any]]] = {}
        for r in retained_rows:
            exp = float(r["expires_at"])
            files_by_task.setdefault(r["task_id"], []).append({
                "file_id": r["id"],
                "output_filename": r["output_filename"],
                "original_filename": r["original_filename"],
                "original_bytes": int(r["original_bytes"]),
                "output_bytes": int(r["output_bytes"]),
                "note": r["note"],
                "is_locked": bool(
                    str(r["output_filename"] or "").lower().endswith(".locked")
                    or "password-locked" in str(r.get("note") or "").lower()
                ),
                "created_at": float(r["created_at"]),
                "expires_at": exp,
                "seconds_remaining": max(0, int(exp - now)),
                "download_url": f"/api/history/files/{r['id']}",
            })

        history: list[dict[str, Any]] = []
        for t in tasks:
            tid = t["id"]
            avail_files = files_by_task.get(tid, [])
            try:
                in_names = json.loads(t["input_filenames_json"])
            except Exception:
                in_names = []
            try:
                out_names = json.loads(t["output_filenames_json"])
            except Exception:
                out_names = []

            history.append({
                "task_id": tid,
                "job_title": t["job_title"],
                "mode": t["mode"],
                "input_filenames": in_names,
                "output_filenames": out_names,
                "summary": t["summary"],
                "created_at": float(t["created_at"]),
                "expires_at": float(t["expires_at"]),
                "files": avail_files,
                "bundle_url": f"/api/history/tasks/{tid}/bundle" if len(avail_files) > 1 else None,
            })
        return history

    def decrypt_retained_file(self, user_id: str, file_id: str) -> tuple[str, bytes]:
        self._require_ready()
        now = time.time()
        row = self.db.fetchone(
            """
            SELECT id, task_id, user_id, output_filename, nonce, encrypted_blob, expires_at
            FROM retained_files
            WHERE id = ? AND user_id = ?
            LIMIT 1
            """,
            (file_id, user_id),
        )
        if not row:
            raise AuthError("Retained file not found.", status_code=404, code="not_found")
        if float(row["expires_at"]) <= now:
            self.db.execute("DELETE FROM share_links WHERE file_id = ?", (file_id,))
            self.db.execute("DELETE FROM retained_files WHERE id = ?", (file_id,))
            raise AuthError("This created file has expired after its retention window.", status_code=410, code="expired")

        nonce = self.db.from_blob(row["nonce"])
        ct = self.db.from_blob(row["encrypted_blob"])
        aad = f"rf:{user_id}:{row['task_id']}:{row['id']}:{row['output_filename']}".encode("utf-8")
        pt = AESGCM(self._file_key).decrypt(nonce, ct, aad)
        return row["output_filename"], pt

    def _replace_task_output_filename(self, user_id: str, task_id: str, old_name: str, new_name: str) -> None:
        if old_name == new_name:
            return
        task_row = self.db.fetchone(
            "SELECT output_filenames_json FROM task_history WHERE id = ? AND user_id = ? LIMIT 1",
            (task_id, user_id),
        )
        if not task_row:
            return
        try:
            names = json.loads(task_row["output_filenames_json"] or "[]")
            if not isinstance(names, list):
                names = []
        except Exception:
            names = []
        replaced = False
        updated: list[str] = []
        for nm in names:
            if not replaced and nm == old_name:
                updated.append(new_name)
                replaced = True
            else:
                updated.append(nm)
        if not replaced:
            updated.append(new_name)
        self.db.execute(
            "UPDATE task_history SET output_filenames_json = ? WHERE id = ? AND user_id = ?",
            (json.dumps(updated), task_id, user_id),
        )

    def _get_active_retained_row(self, user_id: str, file_id: str) -> dict[str, Any]:
        self._require_ready()
        now = time.time()
        row = self.db.fetchone(
            """
            SELECT id, task_id, user_id, output_filename, original_filename, original_bytes,
                   output_bytes, note, nonce, encrypted_blob, created_at, expires_at
            FROM retained_files
            WHERE id = ? AND user_id = ?
            LIMIT 1
            """,
            (file_id, user_id),
        )
        if not row:
            raise AuthError("Retained file not found.", status_code=404, code="not_found")
        if float(row["expires_at"]) <= now:
            self.db.execute("DELETE FROM share_links WHERE file_id = ?", (file_id,))
            self.db.execute("DELETE FROM retained_files WHERE id = ?", (file_id,))
            raise AuthError("This created file has expired after its retention window.", status_code=410, code="expired")
        return row

    def rename_retained_file(self, user_id: str, file_id: str, new_name: str) -> dict[str, Any]:
        row = self._get_active_retained_row(user_id, file_id)
        old_name = str(row["output_filename"])
        try:
            resolved_name = safe_rename_preserving_ext(old_name, new_name)
        except FileLockError as exc:
            raise AuthError(exc.message, status_code=exc.status_code, code=exc.code) from exc
        if resolved_name == old_name:
            return {
                "file_id": file_id,
                "task_id": row["task_id"],
                "output_filename": old_name,
                "old_filename": old_name,
            }

        aesgcm = AESGCM(self._file_key)
        old_aad = f"rf:{user_id}:{row['task_id']}:{file_id}:{old_name}".encode("utf-8")
        pt = aesgcm.decrypt(self.db.from_blob(row["nonce"]), self.db.from_blob(row["encrypted_blob"]), old_aad)
        new_nonce = os.urandom(12)
        new_aad = f"rf:{user_id}:{row['task_id']}:{file_id}:{resolved_name}".encode("utf-8")
        new_ct = aesgcm.encrypt(new_nonce, pt, new_aad)
        self.db.execute(
            "UPDATE retained_files SET output_filename = ?, nonce = ?, encrypted_blob = ? WHERE id = ? AND user_id = ?",
            (resolved_name, self.db.to_blob(new_nonce), self.db.to_blob(new_ct), file_id, user_id),
        )
        self._replace_task_output_filename(user_id, row["task_id"], old_name, resolved_name)
        return {
            "file_id": file_id,
            "task_id": row["task_id"],
            "output_filename": resolved_name,
            "old_filename": old_name,
        }

    @staticmethod
    def _update_lock_note(note: str, locked: bool, lock_format: str | None = None) -> str:
        clean = re.sub(r"\s*·?\s*Password-locked(?:\s*\([^)]*\))?", "", str(note or ""), flags=re.IGNORECASE).strip(" ·")
        if locked:
            tag = "Password-locked (AES-256 PDF)" if lock_format == "pdf_aes256" else "Password-locked (AES-256-GCM)"
            merged = f"{clean} · {tag}" if clean else tag
            return merged[:255]
        return clean[:255] or "Unlocked"

    def lock_retained_file(self, user_id: str, file_id: str, password: str) -> dict[str, Any]:
        row = self._get_active_retained_row(user_id, file_id)
        old_name = str(row["output_filename"])
        aesgcm = AESGCM(self._file_key)
        old_aad = f"rf:{user_id}:{row['task_id']}:{file_id}:{old_name}".encode("utf-8")
        pt = aesgcm.decrypt(self.db.from_blob(row["nonce"]), self.db.from_blob(row["encrypted_blob"]), old_aad)
        try:
            locked_name, _locked_mime, locked_bytes, lock_format = lock_file_bytes(old_name, pt, password)
        except FileLockError as exc:
            raise AuthError(exc.message, status_code=exc.status_code, code=exc.code) from exc

        old_sz = int(row.get("output_bytes") or 0)
        new_sz = len(locked_bytes)
        if new_sz > MAX_RETAINED_FILE_BYTES:
            raise AuthError(
                f"Locked file exceeds the {MAX_RETAINED_FILE_BYTES // (1024 * 1024)} MB retention limit.",
                status_code=413,
                code="file_too_large",
            )
        delta = new_sz - old_sz
        new_note = self._update_lock_note(row.get("note") or "", True, lock_format)
        new_nonce = os.urandom(12)
        new_aad = f"rf:{user_id}:{row['task_id']}:{file_id}:{locked_name}".encode("utf-8")
        new_ct = aesgcm.encrypt(new_nonce, locked_bytes, new_aad)
        now = time.time()
        with self.db.connection() as conn:
            cur = conn.cursor()
            if delta > 0:
                cur.execute(
                    self.db._adapt_sql("SELECT COALESCE(SUM(output_bytes), 0) AS total FROM retained_files WHERE user_id = ? AND expires_at > ?"),
                    (user_id, now),
                )
                u_row = self.db._row_to_dict(cur, cur.fetchone())
                if int((u_row or {}).get("total") or 0) + delta > MAX_RETAINED_USER_BYTES:
                    cur.close()
                    raise AuthError("User storage quota reached; cannot lock file in place.", status_code=413, code="quota_exceeded")
                cur.execute(
                    self.db._adapt_sql("SELECT COALESCE(SUM(output_bytes), 0) AS total FROM retained_files WHERE expires_at > ?"),
                    (now,),
                )
                g_row = self.db._row_to_dict(cur, cur.fetchone())
                if int((g_row or {}).get("total") or 0) + delta > MAX_RETAINED_GLOBAL_BYTES:
                    cur.close()
                    raise AuthError("Server storage cap reached; cannot lock file in place.", status_code=413, code="quota_exceeded")
            cur.execute(
                self.db._adapt_sql(
                    """
                    UPDATE retained_files
                    SET output_filename = ?, output_bytes = ?, note = ?, nonce = ?, encrypted_blob = ?
                    WHERE id = ? AND user_id = ? AND output_filename = ?
                    """
                ),
                (locked_name, new_sz, new_note, self.db.to_blob(new_nonce), self.db.to_blob(new_ct), file_id, user_id, old_name),
            )
            rc = cur.rowcount
            cur.close()
        if rc != 1:
            raise AuthError("This file was modified concurrently. Refresh and try again.", status_code=409, code="conflict")
        self._replace_task_output_filename(user_id, row["task_id"], old_name, locked_name)
        return {
            "file_id": file_id,
            "task_id": row["task_id"],
            "output_filename": locked_name,
            "output_bytes": new_sz,
            "note": new_note,
            "is_locked": True,
            "lock_format": lock_format,
        }

    def unlock_retained_file(self, user_id: str, file_id: str, password: str) -> dict[str, Any]:
        row = self._get_active_retained_row(user_id, file_id)
        old_name = str(row["output_filename"])
        aesgcm = AESGCM(self._file_key)
        old_aad = f"rf:{user_id}:{row['task_id']}:{file_id}:{old_name}".encode("utf-8")
        pt = aesgcm.decrypt(self.db.from_blob(row["nonce"]), self.db.from_blob(row["encrypted_blob"]), old_aad)
        try:
            unlocked_name, _unlocked_mime, unlocked_bytes = unlock_file_bytes(old_name, pt, password)
        except FileLockError as exc:
            raise AuthError(exc.message, status_code=exc.status_code, code=exc.code) from exc

        new_sz = len(unlocked_bytes)
        new_note = self._update_lock_note(row.get("note") or "", False)
        new_nonce = os.urandom(12)
        new_aad = f"rf:{user_id}:{row['task_id']}:{file_id}:{unlocked_name}".encode("utf-8")
        new_ct = aesgcm.encrypt(new_nonce, unlocked_bytes, new_aad)
        self.db.execute(
            """
            UPDATE retained_files
            SET output_filename = ?, output_bytes = ?, note = ?, nonce = ?, encrypted_blob = ?
            WHERE id = ? AND user_id = ?
            """,
            (unlocked_name, new_sz, new_note, self.db.to_blob(new_nonce), self.db.to_blob(new_ct), file_id, user_id),
        )
        self._replace_task_output_filename(user_id, row["task_id"], old_name, unlocked_name)
        return {
            "file_id": file_id,
            "task_id": row["task_id"],
            "output_filename": unlocked_name,
            "output_bytes": new_sz,
            "note": new_note,
            "is_locked": False,
            "lock_format": None,
        }

    def build_task_bundle_zip(self, user_id: str, task_id: str) -> tuple[str, bytes]:
        self._require_ready()
        now = time.time()
        task = self.db.fetchone(
            "SELECT id, job_title FROM task_history WHERE id = ? AND user_id = ? AND expires_at > ?",
            (task_id, user_id, now),
        )
        if not task:
            raise AuthError("Task not found or expired.", status_code=404, code="not_found")

        rows = self.db.fetchall(
            """
            SELECT id, output_filename, nonce, encrypted_blob
            FROM retained_files
            WHERE task_id = ? AND user_id = ? AND expires_at > ?
            ORDER BY created_at ASC
            """,
            (task_id, user_id, now),
        )
        if not rows:
            raise AuthError("No retained files remain available for this task (1-day window expired).", status_code=404, code="expired")

        aesgcm = AESGCM(self._file_key)
        buf = io.BytesIO()
        seen: set[str] = set()
        with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            for row in rows:
                fname = row["output_filename"]
                stem, suffix = split_filename_parts(fname)
                candidate = fname
                idx = 2
                while candidate.lower() in seen:
                    candidate = f"{stem}_{idx}{suffix}"
                    idx += 1
                seen.add(candidate.lower())
                aad = f"rf:{user_id}:{task_id}:{row['id']}:{fname}".encode("utf-8")
                pt = aesgcm.decrypt(self.db.from_blob(row["nonce"]), self.db.from_blob(row["encrypted_blob"]), aad)
                zf.writestr(candidate, pt)
        slug = re.sub(r"[^A-Za-z0-9._-]+", "_", task["job_title"]).strip("_")[:48] or "task_files"
        return f"{slug}.zip", buf.getvalue()

    def delete_retained_file(self, user_id: str, file_id: str) -> bool:
        self.db.execute("DELETE FROM share_links WHERE file_id = ? AND user_id = ?", (file_id, user_id))
        rc = self.db.execute("DELETE FROM retained_files WHERE id = ? AND user_id = ?", (file_id, user_id))
        return rc > 0

    def delete_history_task(self, user_id: str, task_id: str) -> bool:
        file_rows = self.db.fetchall("SELECT id FROM retained_files WHERE task_id = ? AND user_id = ?", (task_id, user_id))
        for fr in file_rows:
            self.db.execute("DELETE FROM share_links WHERE file_id = ? AND user_id = ?", (fr["id"], user_id))
        self.db.execute("DELETE FROM retained_files WHERE task_id = ? AND user_id = ?", (task_id, user_id))
        rc = self.db.execute("DELETE FROM task_history WHERE id = ? AND user_id = ?", (task_id, user_id))
        return rc > 0

    def create_share_link(self, user_id: str, file_id: str, ttl_hours: int = 24) -> dict[str, Any]:
        self._require_ready()
        self.purge_expired()
        now = time.time()
        row = self.db.fetchone(
            "SELECT id, output_filename, output_bytes, expires_at FROM retained_files WHERE id = ? AND user_id = ?",
            (file_id, user_id),
        )
        if not row:
            raise AuthError("File not found or no longer available to share.", status_code=404, code="not_found")
        file_exp = float(row["expires_at"])
        if file_exp <= now:
            raise AuthError("This file has expired and can no longer be shared.", status_code=410, code="expired")

        clamped_hours = max(1, min(168, int(ttl_hours or 24)))
        link_exp = min(file_exp, now + clamped_hours * 3600)
        share_id = secrets.token_urlsafe(12)
        raw_token = secrets.token_urlsafe(32)
        self.db.execute(
            """
            INSERT INTO share_links (id, token_hash, file_id, user_id, created_at, expires_at, revoked)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (share_id, self._hash_token(raw_token), file_id, user_id, now, link_exp, False),
        )
        return {
            "share_id": share_id,
            "token": raw_token,
            "file_id": file_id,
            "filename": row["output_filename"],
            "output_bytes": int(row["output_bytes"]),
            "expires_at": link_exp,
            "expires_hours": max(1, int(round((link_exp - now) / 3600.0))),
        }

    def revoke_share_link(self, user_id: str, share_id: str) -> bool:
        rc = self.db.execute("DELETE FROM share_links WHERE id = ? AND user_id = ?", (share_id, user_id))
        return rc > 0

    def resolve_and_decrypt_shared_file(self, raw_token: str) -> tuple[str, bytes]:
        self._require_ready()
        if not raw_token or len(raw_token) < 20:
            raise AuthError("Invalid share link.", status_code=404, code="invalid_share")
        now = time.time()
        link = self.db.fetchone(
            "SELECT id, file_id, user_id, expires_at, revoked FROM share_links WHERE token_hash = ?",
            (self._hash_token(raw_token),),
        )
        if not link or bool(link["revoked"]):
            raise AuthError("This share link is invalid or has been revoked.", status_code=404, code="invalid_share")
        if float(link["expires_at"]) <= now:
            self.db.execute("DELETE FROM share_links WHERE id = ?", (link["id"],))
            raise AuthError("This share link has expired.", status_code=410, code="expired_share")
        return self.decrypt_retained_file(link["user_id"], link["file_id"])

    @staticmethod
    def _public_user(row: dict[str, Any]) -> dict[str, Any]:
        return {
            "id": row["id"],
            "email": row["email"],
            "is_verified": bool(row["is_verified"]),
            "created_at": float(row["created_at"]),
        }
