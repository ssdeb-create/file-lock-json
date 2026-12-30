from __future__ import annotations

import base64
import hashlib
import inspect
import json
import mimetypes
import os
import re
import secrets
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

import ai_sorter
from db import Database
from lfc_core.config import runtime
from lfc_core.security import hkdf_sha256

DRIVE_SCOPE_FILE = "https://www.googleapis.com/auth/drive.file"
DRIVE_OAUTH_SCOPES = f"{DRIVE_SCOPE_FILE} openid email"
GOOGLE_AUTH_URL = "https://accounts.google.com/o/oauth2/v2/auth"
GOOGLE_TOKEN_URL = "https://oauth2.googleapis.com/token"
GOOGLE_USERINFO_URL = "https://www.googleapis.com/oauth2/v2/userinfo"
GOOGLE_REVOKE_URL = "https://oauth2.googleapis.com/revoke"
DRIVE_API_BASE = "https://www.googleapis.com/drive/v3"
DRIVE_UPLOAD_URL = "https://www.googleapis.com/upload/drive/v3/files?uploadType=multipart"

OAUTH_STATE_TTL_SECONDS = 15 * 60
MAX_PAIRING_TOKENS_PER_USER = 10
MAX_DRIVE_UPLOAD_BYTES = 50 * 1024 * 1024
MAX_CLASSIFY_BASE64_BYTES = 10 * 1024 * 1024
MAX_SOURCE_FOLDERS = 25
MAX_EXCLUDE_ITEMS = 64

VALID_SCHEDULE_MODES = ("daily", "interval", "manual")
VALID_DATE_MATCH_MODES = ("Both", "Created", "Modified")
VALID_DEVICE_TYPES = ("pc-win11", "pc-linux", "android")
VALID_RUN_STATUSES = ("running", "ok", "ok-empty", "partial", "error")
VALID_MOBILE_CATEGORIES = ("photos", "documents", "downloads")

_TIME_RE = re.compile(r"^(?:[01]\d|2[0-3]):[0-5]\d$")
_CTRL_RE = re.compile(r"[\x00-\x1f\x7f]")
_BAD_FOLDER_CHARS_RE = re.compile(r'[/\\:*?"<>|\x00-\x1f\x7f]')

DAY_NAME_MAP: dict[str, int] = {
    "sun": 0,
    "sunday": 0,
    "mon": 1,
    "monday": 1,
    "tue": 2,
    "tues": 2,
    "tuesday": 2,
    "wed": 3,
    "wednesday": 3,
    "thu": 4,
    "thur": 4,
    "thurs": 4,
    "thursday": 4,
    "fri": 5,
    "friday": 5,
    "sat": 6,
    "saturday": 6,
}

DEFAULT_SETTINGS: dict[str, Any] = {
    "enabled": False,
    "scheduleMode": "daily",
    "scheduleTime": "23:45",
    "intervalHours": 24,
    "daysOfWeek": [0, 1, 2, 3, 4, 5, 6],
    "useMcp": True,
    "mcpSortUseOcr": True,
    "mcpSortUseAi": False,
    "remoteRootFolder": "DailyBackup",
    "folderLayout": "domain/date",
    "dateMatchMode": "Both",
    "maxFileSizeMB": 500,
    "sourceFolders": ["AUTO_DOCUMENTS", "AUTO_PICTURES", "AUTO_DOWNLOADS"],
    "mobileCategories": ["photos", "documents", "downloads"],
    "platformOverrides": {
        "pc": {"excludeDirs": [], "excludeFilePatterns": []},
        "android": {"wifiOnly": True, "chargingOnly": False},
    },
}

UNSUPPORTED_MAC_TARGETS = {
    "macos",
    "mac",
    "darwin",
    "osx",
    "apple",
    "ios",
    "ipados",
    "mac-arm64",
    "mac-x64",
    "macos-arm64",
    "macos-x64",
    "mac-os",
}

DOWNLOAD_TARGET_ALIASES: dict[str, str] = {
    "windows-11": "windows-11",
    "win11": "windows-11",
    "windows": "windows-11",
    "windows11": "windows-11",
    "pc-win11": "windows-11",
    "linux": "linux",
    "linux-x64": "linux",
    "pc-linux": "linux",
    "android": "android",
    "apk": "android",
}

DEVICE_PLATFORM_LABEL: dict[str, str] = {
    "pc-win11": "windows-11",
    "pc-linux": "linux",
    "android": "android",
}

DOWNLOAD_SPECS: tuple[dict[str, Any], ...] = (
    {
        "target": "windows-11",
        "label": "Windows 11 Desktop App",
        "defaultFilename": "filelock-backup-windows-11-x64.zip",
        "candidateFilenames": (
            "filelock-backup-windows-11-x64.zip",
            "filelock-backup-win11-x64.exe",
            "file-lock-backup-windows-11-x64.zip",
            "file-lock-backup-win11-x64.exe",
            "file-lock-backup-win11.zip",
            "file-lock-windows-11.zip",
        ),
        "mediaType": "application/zip",
        "envUrlKey": "LFC_RELEASE_URL_WIN11",
        "installNotes": (
            "Requires Windows 11 (build 22000+). Extract and run "
            "installers/install-windows11.ps1 to install the agent and launcher."
        ),
    },
    {
        "target": "linux",
        "label": "Linux Desktop App (x64)",
        "defaultFilename": "filelock-backup-linux-x64.tar.gz",
        "candidateFilenames": (
            "filelock-backup-linux-x64.tar.gz",
            "filelock-backup-linux-x64.zip",
            "file-lock-backup-linux-x64.tar.gz",
            "file-lock-backup-linux-x64.zip",
            "file-lock-linux-x64.tar.gz",
        ),
        "mediaType": "application/gzip",
        "envUrlKey": "LFC_RELEASE_URL_LINUX",
        "installNotes": (
            "Requires Linux x64. Extract and run installers/install-linux.sh "
            "to install the agent, .desktop entry, and systemd --user timer (or cron fallback)."
        ),
    },
    {
        "target": "android",
        "label": "Android App (APK)",
        "defaultFilename": "file-lock.apk",
        "candidateFilenames": ("file-lock.apk",),
        "mediaType": "application/vnd.android.package-archive",
        "envUrlKey": "LFC_RELEASE_URL_ANDROID",
        "installNotes": (
            "Android 8.0+ APK. Install on your device, sign in with your File Lock "
            "account, and configure Auto Backup (same-email Google Drive + MCP toggle)."
        ),
    },
)


class BackupError(Exception):
    def __init__(
        self,
        message: str,
        status_code: int = 400,
        code: str = "backup_error",
        extra: dict[str, Any] | None = None,
    ) -> None:
        super().__init__(message)
        self.message = message
        self.status_code = status_code
        self.code = code
        self.extra = extra or {}


def _hash_token(raw: str) -> str:
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def _parse_json(raw: Any, fallback: Any) -> Any:
    if isinstance(raw, (list, dict)):
        return raw
    try:
        parsed = json.loads(str(raw or ""))
        return parsed if isinstance(parsed, type(fallback)) else fallback
    except Exception:
        return fallback


def _is_strict_int(val: Any) -> bool:
    return isinstance(val, int) and not isinstance(val, bool)


def _escape_drive_query(val: str) -> str:
    return val.replace("\\", "\\\\").replace("'", "\\'")


def _sanitize_remote_root(raw: Any) -> str:
    s = str(raw or "").strip()
    if not s:
        raise BackupError("remoteRootFolder cannot be empty.", 400, "invalid_settings")
    if s in (".", "..") or _BAD_FOLDER_CHARS_RE.search(s):
        raise BackupError(
            "remoteRootFolder must be a single folder name without slashes or special characters.",
            400,
            "invalid_settings",
        )
    if len(s) > 64:
        raise BackupError("remoteRootFolder must be at most 64 characters.", 400, "invalid_settings")
    return s


def _sanitize_relative_path(raw_path: str, remote_root: str) -> list[str]:
    text = str(raw_path or "").strip()
    if not text or _CTRL_RE.search(text):
        raise BackupError("Invalid relativePath.", 400, "invalid_path")
    parts = [p.strip() for p in re.split(r"[/\\]+", text) if p.strip()]
    if not parts:
        raise BackupError("relativePath cannot be empty.", 400, "invalid_path")
    if len(parts) > 12:
        raise BackupError("relativePath nesting depth exceeds limit.", 400, "invalid_path")
    clean_parts: list[str] = []
    for part in parts:
        if part in (".", "..") or ":" in part or _BAD_FOLDER_CHARS_RE.search(part):
            raise BackupError(f"Invalid path segment '{part}' in relativePath.", 400, "invalid_path")
        clean_parts.append(part[:160])
    if clean_parts[0].lower() != remote_root.lower():
        clean_parts.insert(0, remote_root)
    return clean_parts


def _normalize_days_of_week(raw: Any) -> list[int]:
    if not isinstance(raw, list) or not raw:
        raise BackupError("daysOfWeek must be a non-empty list (0=Sun..6=Sat or day names).", 400, "invalid_settings")
    out: set[int] = set()
    for item in raw:
        if _is_strict_int(item):
            if 0 <= item <= 6:
                out.add(item)
            else:
                raise BackupError("daysOfWeek integers must be between 0 (Sun) and 6 (Sat).", 400, "invalid_settings")
        elif isinstance(item, str):
            key = item.strip().lower()
            if key in DAY_NAME_MAP:
                out.add(DAY_NAME_MAP[key])
            elif key.isdigit() and 0 <= int(key) <= 6:
                out.add(int(key))
            else:
                raise BackupError(f"Invalid day of week: '{item}'.", 400, "invalid_settings")
        else:
            raise BackupError("daysOfWeek entries must be integers 0..6 or day names.", 400, "invalid_settings")
    return sorted(out)


def _normalize_string_list(raw: Any, field_name: str, *, max_items: int, max_len: int) -> list[str]:
    if not isinstance(raw, list):
        raise BackupError(f"{field_name} must be a list of strings.", 400, "invalid_settings")
    if len(raw) > max_items:
        raise BackupError(f"{field_name} supports at most {max_items} entries.", 400, "invalid_settings")
    out: list[str] = []
    seen: set[str] = set()
    for item in raw:
        if not isinstance(item, str):
            raise BackupError(f"{field_name} entries must be strings.", 400, "invalid_settings")
        cleaned = item.strip()
        if not cleaned:
            continue
        if _CTRL_RE.search(cleaned) or len(cleaned) > max_len:
            raise BackupError(f"Invalid entry in {field_name}.", 400, "invalid_settings")
        low = cleaned.lower()
        if low not in seen:
            seen.add(low)
            out.append(cleaned)
    return out


def _normalize_platform_overrides(raw: Any, existing: dict[str, Any]) -> dict[str, Any]:
    if not isinstance(raw, dict):
        raise BackupError("platformOverrides must be an object.", 400, "invalid_settings")
    base_pc = dict(existing.get("pc") or {}) if isinstance(existing.get("pc"), dict) else {}
    base_android = dict(existing.get("android") or {}) if isinstance(existing.get("android"), dict) else {}
    pc_out = {
        "excludeDirs": list(base_pc.get("excludeDirs") or []),
        "excludeFilePatterns": list(base_pc.get("excludeFilePatterns") or []),
    }
    android_out = {
        "wifiOnly": bool(base_android.get("wifiOnly", True)),
        "chargingOnly": bool(base_android.get("chargingOnly", False)),
    }
    if "pc" in raw:
        pc_in = raw["pc"]
        if not isinstance(pc_in, dict):
            raise BackupError("platformOverrides.pc must be an object.", 400, "invalid_settings")
        if "excludeDirs" in pc_in:
            pc_out["excludeDirs"] = _sanitize_exclude_list(pc_in["excludeDirs"], "platformOverrides.pc.excludeDirs")
        if "excludeFilePatterns" in pc_in:
            pc_out["excludeFilePatterns"] = _sanitize_exclude_list(
                pc_in["excludeFilePatterns"], "platformOverrides.pc.excludeFilePatterns"
            )
    if "android" in raw:
        and_in = raw["android"]
        if not isinstance(and_in, dict):
            raise BackupError("platformOverrides.android must be an object.", 400, "invalid_settings")
        if "wifiOnly" in and_in:
            if not isinstance(and_in["wifiOnly"], bool):
                raise BackupError("platformOverrides.android.wifiOnly must be boolean.", 400, "invalid_settings")
            android_out["wifiOnly"] = and_in["wifiOnly"]
        if "chargingOnly" in and_in:
            if not isinstance(and_in["chargingOnly"], bool):
                raise BackupError("platformOverrides.android.chargingOnly must be boolean.", 400, "invalid_settings")
            android_out["chargingOnly"] = and_in["chargingOnly"]
    return {"pc": pc_out, "android": android_out}


def _sanitize_exclude_list(raw: Any, field: str) -> list[str]:
    return _normalize_string_list(raw, field, max_items=MAX_EXCLUDE_ITEMS, max_len=120)


def _is_https_url(raw: str) -> bool:
    try:
        parsed = urllib.parse.urlparse(raw.strip())
        return parsed.scheme.lower() == "https" and bool(parsed.netloc)
    except Exception:
        return False


def _validate_return_url(raw: str, request_origin: str) -> str:
    candidate = str(raw or "").strip()
    if not candidate:
        base = runtime.public_base_url or request_origin
        return f"{base.rstrip('/')}/?tab=backup"
    if candidate.startswith("/") and not candidate.startswith("//"):
        base = runtime.public_base_url or request_origin
        return f"{base.rstrip('/')}{candidate}"
    parsed = urllib.parse.urlparse(candidate)
    if parsed.scheme.lower() not in ("http", "https") or not parsed.netloc:
        raise BackupError("Invalid redirectAfter URL.", 400, "invalid_redirect")
    origin = f"{parsed.scheme.lower()}://{parsed.netloc.lower()}"
    allowed = {request_origin.rstrip("/").lower()}
    if runtime.public_base_url:
        allowed.add(runtime.public_base_url.rstrip("/").lower())
    allowed.update(o.rstrip("/").lower() for o in runtime.allowed_origins)
    if origin in allowed or any(p.fullmatch(origin) for p in runtime.allowed_origin_patterns):
        return candidate
    raise BackupError("redirectAfter origin is not allowed.", 400, "invalid_redirect")


def _append_query(url: str, params: dict[str, str]) -> str:
    parsed = urllib.parse.urlparse(url)
    pairs = urllib.parse.parse_qsl(parsed.query, keep_blank_values=True)
    keys_to_set = set(params.keys())
    pairs = [(k, v) for k, v in pairs if k not in keys_to_set]
    for k, v in params.items():
        pairs.append((k, v))
    return urllib.parse.urlunparse(parsed._replace(query=urllib.parse.urlencode(pairs)))


def _derive_folder_layout(use_mcp: bool, requested: str | None = None) -> str:
    if use_mcp:
        return "domain/date"
    req = str(requested or "").strip().lower()
    if req in ("direct/date", "date"):
        return req
    return "date"


def _is_macos_label(val: str) -> bool:
    low = (val or "").strip().lower()
    return low in UNSUPPORTED_MAC_TARGETS or any(
        tok in low for tok in ("macos", "darwin", "osx", "iphone", "ipad")
    )


def _normalize_device_type(raw: Any) -> str:
    dt = str(raw or "").strip().lower()
    if not dt:
        raise BackupError("deviceType is required (pc-win11, pc-linux, or android).", 400, "invalid_device_type")
    if _is_macos_label(dt):
        raise BackupError(
            "macOS is not supported. Auto Backup supports Windows 11, Linux, and Android only.",
            400,
            "unsupported_platform",
        )
    aliases = {
        "pc-win11": "pc-win11",
        "win11": "pc-win11",
        "windows-11": "pc-win11",
        "windows": "pc-win11",
        "pc-linux": "pc-linux",
        "linux": "pc-linux",
        "android": "android",
    }
    norm = aliases.get(dt)
    if not norm:
        raise BackupError(
            f"Unsupported deviceType '{dt}'. Expected one of: pc-win11, pc-linux, android.",
            400,
            "unsupported_platform",
        )
    return norm


class BackupService:
    """Handles Auto Backup settings, same-email Google Drive OAuth, run telemetry, pairing tokens, and downloads."""

    def __init__(self, app_dir: Path, db: Database, master_secret: bytes) -> None:
        self.app_dir = app_dir
        self.releases_dir = app_dir / "releases"
        self.db = db
        self.master_secret = bytes(master_secret or b"")
        self._drive_key = (
            hkdf_sha256(self.master_secret, b"lfc-backup-drive-tokens-v1") if self.master_secret else b""
        )
        self._hash_cache: dict[tuple[str, int, int], str] = {}

    def _require_key(self) -> None:
        if not self._drive_key:
            raise BackupError(
                "Server encryption key (LFC_AUTH_MASTER_KEY) is not configured.",
                503,
                "server_unconfigured",
            )

    def _encrypt_token(self, user_id: str, expected_email: str, kind: str, plaintext: str) -> bytes:
        self._require_key()
        nonce = os.urandom(12)
        aad = f"drive:{user_id}:{expected_email.lower()}:{kind}".encode("utf-8")
        return nonce + AESGCM(self._drive_key).encrypt(nonce, plaintext.encode("utf-8"), aad)

    def _decrypt_token(self, user_id: str, expected_email: str, kind: str, packed: Any) -> str:
        if packed is None:
            return ""
        raw = self.db.from_blob(packed)
        if not raw or len(raw) <= 28:
            return ""
        self._require_key()
        nonce, ct = raw[:12], raw[12:]
        aad = f"drive:{user_id}:{expected_email.lower()}:{kind}".encode("utf-8")
        try:
            return AESGCM(self._drive_key).decrypt(nonce, ct, aad).decode("utf-8")
        except Exception as exc:
            raise BackupError("Stored Drive credentials could not be decrypted. Please reconnect.", 409, "drive_reconnect_required") from exc

    @staticmethod
    def _oauth_client_creds() -> tuple[str, str]:
        cid = os.environ.get("GOOGLE_OAUTH_CLIENT_ID", "").strip()
        csec = os.environ.get("GOOGLE_OAUTH_CLIENT_SECRET", "").strip()
        return cid, csec

    def is_oauth_configured(self) -> bool:
        cid, csec = self._oauth_client_creds()
        return bool(cid and csec)

    # ---------- Settings ----------

    @staticmethod
    def _serialize_settings_row(row: dict[str, Any] | None) -> dict[str, Any]:
        if not row:
            return {
                "enabled": DEFAULT_SETTINGS["enabled"],
                "scheduleMode": DEFAULT_SETTINGS["scheduleMode"],
                "scheduleTime": DEFAULT_SETTINGS["scheduleTime"],
                "intervalHours": DEFAULT_SETTINGS["intervalHours"],
                "daysOfWeek": list(DEFAULT_SETTINGS["daysOfWeek"]),
                "useMcp": DEFAULT_SETTINGS["useMcp"],
                "mcpSortUseOcr": DEFAULT_SETTINGS["mcpSortUseOcr"],
                "mcpSortUseAi": DEFAULT_SETTINGS["mcpSortUseAi"],
                "remoteRootFolder": DEFAULT_SETTINGS["remoteRootFolder"],
                "folderLayout": DEFAULT_SETTINGS["folderLayout"],
                "dateMatchMode": DEFAULT_SETTINGS["dateMatchMode"],
                "maxFileSizeMB": DEFAULT_SETTINGS["maxFileSizeMB"],
                "sourceFolders": list(DEFAULT_SETTINGS["sourceFolders"]),
                "mobileCategories": list(DEFAULT_SETTINGS["mobileCategories"]),
                "platformOverrides": {
                    "pc": {"excludeDirs": [], "excludeFilePatterns": []},
                    "android": {"wifiOnly": True, "chargingOnly": False},
                },
                "updatedAt": None,
            }
        use_mcp = bool(row.get("use_mcp", True))
        layout = _derive_folder_layout(use_mcp, row.get("folder_layout"))
        overrides_raw = _parse_json(row.get("platform_overrides_json"), {})
        pc_raw = overrides_raw.get("pc") if isinstance(overrides_raw.get("pc"), dict) else {}
        and_raw = overrides_raw.get("android") if isinstance(overrides_raw.get("android"), dict) else {}
        return {
            "enabled": bool(row.get("enabled", False)),
            "scheduleMode": str(row.get("schedule_mode") or "daily"),
            "scheduleTime": str(row.get("schedule_time") or "23:45"),
            "intervalHours": int(row.get("interval_hours") if row.get("interval_hours") is not None else 24),
            "daysOfWeek": _parse_json(row.get("days_of_week_json"), list(DEFAULT_SETTINGS["daysOfWeek"])),
            "useMcp": use_mcp,
            "mcpSortUseOcr": bool(row.get("mcp_sort_use_ocr", True)),
            "mcpSortUseAi": bool(row.get("mcp_sort_use_ai", False)),
            "remoteRootFolder": str(row.get("remote_root_folder") or "DailyBackup"),
            "folderLayout": layout,
            "dateMatchMode": str(row.get("date_match_mode") or "Both"),
            "maxFileSizeMB": int(row.get("max_file_size_mb") if row.get("max_file_size_mb") is not None else 500),
            "sourceFolders": _parse_json(row.get("source_folders_json"), list(DEFAULT_SETTINGS["sourceFolders"])),
            "mobileCategories": _parse_json(row.get("mobile_categories_json"), list(DEFAULT_SETTINGS["mobileCategories"])),
            "platformOverrides": {
                "pc": {
                    "excludeDirs": list(pc_raw.get("excludeDirs") or []),
                    "excludeFilePatterns": list(pc_raw.get("excludeFilePatterns") or []),
                },
                "android": {
                    "wifiOnly": bool(and_raw.get("wifiOnly", True)),
                    "chargingOnly": bool(and_raw.get("chargingOnly", False)),
                },
            },
            "updatedAt": float(row["updated_at"]) if row.get("updated_at") is not None else None,
        }

    def get_settings(self, user: dict[str, Any]) -> dict[str, Any]:
        expected_email = str(user["email"]).strip().lower()
        row = self.db.fetchone(
            "SELECT * FROM backup_settings WHERE user_id = ? LIMIT 1",
            (user["id"],),
        )
        return {
            "expectedEmail": expected_email,
            "settings": self._serialize_settings_row(row),
        }

    def update_settings(self, user: dict[str, Any], payload: dict[str, Any]) -> dict[str, Any]:
        expected_email = str(user["email"]).strip().lower()
        if "expectedEmail" in payload and payload["expectedEmail"] is not None:
            sent_email = str(payload["expectedEmail"]).strip().lower()
            if sent_email != expected_email:
                raise BackupError(
                    "expectedEmail is locked to your signed-in File Lock account email and cannot be changed.",
                    403,
                    "email_mismatch",
                )

        current = self.get_settings(user)["settings"]
        merged = dict(current)

        if "enabled" in payload:
            if not isinstance(payload["enabled"], bool):
                raise BackupError("enabled must be a boolean.", 400, "invalid_settings")
            merged["enabled"] = payload["enabled"]

        if "scheduleMode" in payload:
            mode = str(payload["scheduleMode"] or "").strip().lower()
            if mode not in VALID_SCHEDULE_MODES:
                raise BackupError(f"scheduleMode must be one of: {', '.join(VALID_SCHEDULE_MODES)}.", 400, "invalid_settings")
            merged["scheduleMode"] = mode

        if "scheduleTime" in payload:
            st = str(payload["scheduleTime"] or "").strip()
            if not _TIME_RE.match(st):
                raise BackupError("scheduleTime must be in 24-hour HH:MM format (e.g. '23:45').", 400, "invalid_settings")
            merged["scheduleTime"] = st

        if "intervalHours" in payload:
            ih = payload["intervalHours"]
            if not _is_strict_int(ih) or not (1 <= ih <= 168):
                raise BackupError("intervalHours must be an integer between 1 and 168.", 400, "invalid_settings")
            merged["intervalHours"] = ih

        if "daysOfWeek" in payload:
            merged["daysOfWeek"] = _normalize_days_of_week(payload["daysOfWeek"])

        if "useMcp" in payload:
            if not isinstance(payload["useMcp"], bool):
                raise BackupError("useMcp must be a boolean.", 400, "invalid_settings")
            merged["useMcp"] = payload["useMcp"]

        if "mcpSortUseOcr" in payload:
            if not isinstance(payload["mcpSortUseOcr"], bool):
                raise BackupError("mcpSortUseOcr must be a boolean.", 400, "invalid_settings")
            merged["mcpSortUseOcr"] = payload["mcpSortUseOcr"]

        if "mcpSortUseAi" in payload:
            if not isinstance(payload["mcpSortUseAi"], bool):
                raise BackupError("mcpSortUseAi must be a boolean.", 400, "invalid_settings")
            merged["mcpSortUseAi"] = payload["mcpSortUseAi"]

        if "remoteRootFolder" in payload:
            merged["remoteRootFolder"] = _sanitize_remote_root(payload["remoteRootFolder"])

        req_layout = payload.get("folderLayout") if "folderLayout" in payload else merged.get("folderLayout")
        merged["folderLayout"] = _derive_folder_layout(bool(merged["useMcp"]), str(req_layout or ""))

        if "dateMatchMode" in payload:
            dm_raw = str(payload["dateMatchMode"] or "").strip()
            dm_map = {m.lower(): m for m in VALID_DATE_MATCH_MODES}
            if dm_raw.lower() not in dm_map:
                raise BackupError(f"dateMatchMode must be one of: {', '.join(VALID_DATE_MATCH_MODES)}.", 400, "invalid_settings")
            merged["dateMatchMode"] = dm_map[dm_raw.lower()]

        if "maxFileSizeMB" in payload:
            ms = payload["maxFileSizeMB"]
            if not _is_strict_int(ms) or not (0 <= ms <= 5000):
                raise BackupError("maxFileSizeMB must be an integer between 0 and 5000.", 400, "invalid_settings")
            merged["maxFileSizeMB"] = ms

        if "sourceFolders" in payload:
            merged["sourceFolders"] = _normalize_string_list(
                payload["sourceFolders"], "sourceFolders", max_items=MAX_SOURCE_FOLDERS, max_len=300
            )

        if "mobileCategories" in payload:
            raw_cats = payload["mobileCategories"]
            if not isinstance(raw_cats, list):
                raise BackupError("mobileCategories must be a list of strings.", 400, "invalid_settings")
            clean_cats: list[str] = []
            for cat in raw_cats:
                c = str(cat or "").strip().lower()
                if c not in VALID_MOBILE_CATEGORIES:
                    raise BackupError(
                        f"Invalid mobileCategories value '{cat}'. Allowed: {', '.join(VALID_MOBILE_CATEGORIES)}.",
                        400,
                        "invalid_settings",
                    )
                if c not in clean_cats:
                    clean_cats.append(c)
            merged["mobileCategories"] = clean_cats

        if "platformOverrides" in payload:
            merged["platformOverrides"] = _normalize_platform_overrides(
                payload["platformOverrides"], current.get("platformOverrides") or {}
            )

        now = time.time()
        self.db.execute(
            """
            INSERT INTO backup_settings (
                user_id, enabled, schedule_mode, schedule_time, interval_hours,
                days_of_week_json, use_mcp, mcp_sort_use_ocr, mcp_sort_use_ai,
                remote_root_folder, folder_layout, date_match_mode, max_file_size_mb,
                source_folders_json, mobile_categories_json, platform_overrides_json, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT (user_id) DO UPDATE SET
                enabled = excluded.enabled,
                schedule_mode = excluded.schedule_mode,
                schedule_time = excluded.schedule_time,
                interval_hours = excluded.interval_hours,
                days_of_week_json = excluded.days_of_week_json,
                use_mcp = excluded.use_mcp,
                mcp_sort_use_ocr = excluded.mcp_sort_use_ocr,
                mcp_sort_use_ai = excluded.mcp_sort_use_ai,
                remote_root_folder = excluded.remote_root_folder,
                folder_layout = excluded.folder_layout,
                date_match_mode = excluded.date_match_mode,
                max_file_size_mb = excluded.max_file_size_mb,
                source_folders_json = excluded.source_folders_json,
                mobile_categories_json = excluded.mobile_categories_json,
                platform_overrides_json = excluded.platform_overrides_json,
                updated_at = excluded.updated_at
            """,
            (
                user["id"],
                bool(merged["enabled"]),
                merged["scheduleMode"],
                merged["scheduleTime"],
                int(merged["intervalHours"]),
                json.dumps(merged["daysOfWeek"]),
                bool(merged["useMcp"]),
                bool(merged["mcpSortUseOcr"]),
                bool(merged["mcpSortUseAi"]),
                merged["remoteRootFolder"],
                merged["folderLayout"],
                merged["dateMatchMode"],
                int(merged["maxFileSizeMB"]),
                json.dumps(merged["sourceFolders"]),
                json.dumps(merged["mobileCategories"]),
                json.dumps(merged["platformOverrides"]),
                now,
            ),
        )
        merged["updatedAt"] = now
        return {"expectedEmail": expected_email, "settings": merged}

    # ---------- Google Drive Same-Email Binding ----------

    def get_drive_status(self, user: dict[str, Any]) -> dict[str, Any]:
        expected_email = str(user["email"]).strip().lower()
        oauth_configured = self.is_oauth_configured()
        row = self.db.fetchone(
            "SELECT expected_email, drive_email, scope, token_expires_at, connected_at, updated_at "
            "FROM backup_drive_connections WHERE user_id = ? LIMIT 1",
            (user["id"],),
        )
        if not row:
            hint = (
                f"Connect Google Drive using {expected_email} with drive.file access."
                if oauth_configured
                else "Google Drive OAuth client credentials are not yet configured on the server (set GOOGLE_OAUTH_CLIENT_ID and GOOGLE_OAUTH_CLIENT_SECRET)."
            )
            return {
                "connected": False,
                "driveEmail": None,
                "expectedEmail": expected_email,
                "emailMatches": False,
                "scope": DRIVE_SCOPE_FILE,
                "grantedScope": None,
                "tokenExpiresAt": None,
                "oauthConfigured": oauth_configured,
                "connectUrl": "/api/backup/drive/connect",
                "authHint": hint,
            }
        drive_email = str(row.get("drive_email") or "").strip().lower()
        matches = bool(drive_email and drive_email == expected_email)
        return {
            "connected": matches,
            "driveEmail": drive_email or None,
            "expectedEmail": expected_email,
            "emailMatches": matches,
            "scope": DRIVE_SCOPE_FILE,
            "grantedScope": str(row.get("scope") or ""),
            "tokenExpiresAt": float(row["token_expires_at"]) if row.get("token_expires_at") is not None else None,
            "oauthConfigured": oauth_configured,
            "connectUrl": "/api/backup/drive/connect",
            "authHint": (
                f"Connected to {drive_email} (matches your File Lock account)."
                if matches
                else f"Connected Drive email ({drive_email}) does not match {expected_email}. Please reconnect with {expected_email}."
            ),
        }

    def start_drive_connect(
        self,
        user: dict[str, Any],
        request_origin: str,
        *,
        redirect_after: str = "",
    ) -> dict[str, Any]:
        self._require_key()
        client_id, _client_secret = self._oauth_client_creds()
        if not client_id or not _client_secret:
            raise BackupError(
                "Google Drive OAuth is not configured on this server (missing GOOGLE_OAUTH_CLIENT_ID / GOOGLE_OAUTH_CLIENT_SECRET).",
                503,
                "drive_oauth_not_configured",
            )
        expected_email = str(user["email"]).strip().lower()
        redirect_uri = (
            os.environ.get("GOOGLE_OAUTH_REDIRECT_URI", "").strip()
            or f"{request_origin.rstrip('/')}/api/backup/drive/callback"
        )
        env_return = os.environ.get("LFC_BACKUP_DRIVE_RETURN_URL", "").strip()
        return_url = _validate_return_url(redirect_after or env_return, request_origin)
        raw_state = secrets.token_urlsafe(32)
        now = time.time()
        expires_at = now + OAUTH_STATE_TTL_SECONDS
        self.db.execute(
            "DELETE FROM backup_drive_oauth_states WHERE expires_at <= ? OR used = ?",
            (now, True),
        )
        self.db.execute(
            """
            INSERT INTO backup_drive_oauth_states (
                state_hash, user_id, expected_email, redirect_uri, return_url, expires_at, used, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (_hash_token(raw_state), user["id"], expected_email, redirect_uri, return_url, expires_at, False, now),
        )
        params = {
            "client_id": client_id,
            "redirect_uri": redirect_uri,
            "response_type": "code",
            "scope": DRIVE_OAUTH_SCOPES,
            "access_type": "offline",
            "prompt": "consent",
            "login_hint": expected_email,
            "include_granted_scopes": "false",
            "state": raw_state,
        }
        auth_url = f"{GOOGLE_AUTH_URL}?{urllib.parse.urlencode(params)}"
        return {
            "authUrl": auth_url,
            "state": raw_state,
            "redirectUri": redirect_uri,
            "scope": DRIVE_OAUTH_SCOPES,
            "expectedEmail": expected_email,
            "expiresAt": expires_at,
        }

    # Overridable/mockable Google HTTP helpers (pure stdlib, no extra dependencies)
    def _http_post_form(self, url: str, data: dict[str, str], timeout: float = 20.0) -> dict[str, Any]:
        encoded = urllib.parse.urlencode(data).encode("utf-8")
        req = urllib.request.Request(
            url,
            data=encoded,
            method="POST",
            headers={"Content-Type": "application/x-www-form-urlencoded", "Accept": "application/json"},
        )
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                return json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            body_text = exc.read().decode("utf-8", errors="ignore")[:300]
            raise BackupError(f"Google OAuth request failed ({exc.code}).", 502, "oauth_upstream_error", {"detail": body_text}) from exc
        except Exception as exc:
            raise BackupError("Could not reach Google OAuth endpoint.", 502, "oauth_network_error") from exc

    def _http_get_json(self, url: str, access_token: str, timeout: float = 20.0) -> dict[str, Any]:
        req = urllib.request.Request(
            url,
            method="GET",
            headers={"Authorization": f"Bearer {access_token}", "Accept": "application/json"},
        )
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                return json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            raise BackupError(f"Google API request failed ({exc.code}).", 502, "drive_upstream_error") from exc
        except Exception as exc:
            raise BackupError("Could not reach Google API endpoint.", 502, "drive_network_error") from exc

    def _drive_exchange_code(self, code: str, redirect_uri: str) -> dict[str, Any]:
        client_id, client_secret = self._oauth_client_creds()
        if not client_id or not client_secret:
            raise BackupError("Google Drive OAuth is not configured.", 503, "drive_oauth_not_configured")
        return self._http_post_form(
            GOOGLE_TOKEN_URL,
            {
                "code": code,
                "client_id": client_id,
                "client_secret": client_secret,
                "redirect_uri": redirect_uri,
                "grant_type": "authorization_code",
            },
        )

    def _drive_refresh_token(self, refresh_token: str) -> dict[str, Any]:
        client_id, client_secret = self._oauth_client_creds()
        if not client_id or not client_secret:
            raise BackupError("Google Drive OAuth is not configured.", 503, "drive_oauth_not_configured")
        return self._http_post_form(
            GOOGLE_TOKEN_URL,
            {
                "refresh_token": refresh_token,
                "client_id": client_id,
                "client_secret": client_secret,
                "grant_type": "refresh_token",
            },
        )

    def _drive_fetch_email(self, access_token: str) -> tuple[str, bool]:
        try:
            info = self._http_get_json(GOOGLE_USERINFO_URL, access_token)
            email = str(info.get("email") or "").strip().lower()
            verified = bool(info.get("verified_email", False))
            if email:
                return email, verified
        except BackupError:
            pass
        about = self._http_get_json(f"{DRIVE_API_BASE}/about?fields=user(emailAddress)", access_token)
        u_obj = about.get("user") if isinstance(about.get("user"), dict) else {}
        email = str(u_obj.get("emailAddress") or "").strip().lower()
        return email, bool(email)

    def _drive_revoke_token(self, token: str) -> None:
        if not token:
            return
        try:
            self._http_post_form(GOOGLE_REVOKE_URL, {"token": token}, timeout=8.0)
        except Exception:
            pass

    def _drive_ensure_folder(self, access_token: str, name: str, parent_id: str | None = None) -> str:
        safe_name = _escape_drive_query(name)
        q_parts = [
            "mimeType = 'application/vnd.google-apps.folder'",
            f"name = '{safe_name}'",
            "trashed = false",
        ]
        if parent_id:
            q_parts.append(f"'{_escape_drive_query(parent_id)}' in parents")
        else:
            q_parts.append("'root' in parents")
        query = urllib.parse.urlencode({"q": " and ".join(q_parts), "fields": "files(id,name)", "pageSize": "5"})
        found = self._http_get_json(f"{DRIVE_API_BASE}/files?{query}", access_token)
        files = found.get("files") if isinstance(found.get("files"), list) else []
        if files and files[0].get("id"):
            return str(files[0]["id"])
        meta: dict[str, Any] = {
            "name": name,
            "mimeType": "application/vnd.google-apps.folder",
        }
        if parent_id:
            meta["parents"] = [parent_id]
        req = urllib.request.Request(
            f"{DRIVE_API_BASE}/files?fields=id,name",
            data=json.dumps(meta).encode("utf-8"),
            method="POST",
            headers={"Authorization": f"Bearer {access_token}", "Content-Type": "application/json", "Accept": "application/json"},
        )
        try:
            with urllib.request.urlopen(req, timeout=20.0) as resp:
                created = json.loads(resp.read().decode("utf-8"))
                fid = str(created.get("id") or "")
                if not fid:
                    raise BackupError("Drive folder creation did not return an ID.", 502, "drive_upstream_error")
                return fid
        except BackupError:
            raise
        except Exception as exc:
            raise BackupError(f"Could not create Google Drive folder '{name}'.", 502, "drive_upstream_error") from exc

    def _drive_upload_multipart(
        self,
        access_token: str,
        file_name: str,
        data: bytes,
        mime_type: str,
        parent_id: str,
    ) -> dict[str, Any]:
        boundary = f"lfc_{secrets.token_hex(16)}"
        meta_json = json.dumps({"name": file_name, "parents": [parent_id]}).encode("utf-8")
        body = (
            f"--{boundary}\r\n"
            "Content-Type: application/json; charset=UTF-8\r\n\r\n"
        ).encode("utf-8") + meta_json + (
            f"\r\n--{boundary}\r\n"
            f"Content-Type: {mime_type}\r\n\r\n"
        ).encode("utf-8") + data + f"\r\n--{boundary}--\r\n".encode("utf-8")
        req = urllib.request.Request(
            f"{DRIVE_UPLOAD_URL}&fields=id,name,mimeType,size",
            data=body,
            method="POST",
            headers={
                "Authorization": f"Bearer {access_token}",
                "Content-Type": f"multipart/related; boundary={boundary}",
                "Accept": "application/json",
            },
        )
        try:
            with urllib.request.urlopen(req, timeout=60.0) as resp:
                return json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            raise BackupError(f"Google Drive upload failed ({exc.code}).", 502, "drive_upload_error") from exc
        except Exception as exc:
            raise BackupError("Could not upload file to Google Drive.", 502, "drive_network_error") from exc

    def complete_drive_callback(
        self,
        *,
        code: str,
        state: str,
        oauth_error: str = "",
        session_user: dict[str, Any] | None = None,
    ) -> tuple[dict[str, Any], str]:
        self._require_key()
        raw_state = (state or "").strip()
        if not raw_state or len(raw_state) < 20:
            raise BackupError("Invalid or missing OAuth state.", 400, "invalid_state")
        now = time.time()
        sh = _hash_token(raw_state)
        state_row = self.db.fetchone(
            "SELECT * FROM backup_drive_oauth_states WHERE state_hash = ? LIMIT 1",
            (sh,),
        )
        if not state_row:
            raise BackupError("Invalid or expired Google Drive OAuth session.", 400, "invalid_state")
        return_url = str(state_row.get("return_url") or "")
        rc = self.db.execute(
            "UPDATE backup_drive_oauth_states SET used = ? WHERE state_hash = ? AND used = ? AND expires_at > ?",
            (True, sh, False, now),
        )
        if rc != 1:
            raise BackupError("Google Drive OAuth session has expired or was already used.", 400, "invalid_state", {"returnUrl": return_url})

        user_id = str(state_row["user_id"])
        expected_email = str(state_row["expected_email"]).strip().lower()
        if session_user is not None and str(session_user.get("id") or "") != user_id:
            raise BackupError(
                "Signed-in browser account does not match the account that started Drive linking.",
                403,
                "session_user_mismatch",
                {"returnUrl": return_url},
            )
        user_row = self.db.fetchone(
            "SELECT id, email, is_verified FROM users WHERE id = ? LIMIT 1",
            (user_id,),
        )
        if not user_row or not bool(user_row.get("is_verified")):
            raise BackupError("File Lock account not found or not verified.", 401, "unauthorized", {"returnUrl": return_url})
        db_email = str(user_row["email"]).strip().lower()
        if db_email != expected_email:
            raise BackupError("Account email changed during OAuth flow. Please retry.", 403, "email_mismatch", {"returnUrl": return_url})

        if oauth_error:
            raise BackupError(f"Google authorization was denied or failed ({oauth_error}).", 400, "oauth_error", {"returnUrl": return_url})
        clean_code = (code or "").strip()
        if not clean_code:
            raise BackupError("Missing authorization code from Google.", 400, "missing_code", {"returnUrl": return_url})

        token_data = self._drive_exchange_code(clean_code, str(state_row["redirect_uri"]))
        access_token = str(token_data.get("access_token") or "").strip()
        refresh_token = str(token_data.get("refresh_token") or "").strip()
        granted_scope = str(token_data.get("scope") or "").strip()
        expires_in = token_data.get("expires_in")
        if not access_token:
            raise BackupError("Google did not return an access token.", 502, "oauth_upstream_error", {"returnUrl": return_url})

        granted_scopes = set(granted_scope.split()) if granted_scope else set()
        if DRIVE_SCOPE_FILE not in granted_scopes:
            self._drive_revoke_token(access_token)
            raise BackupError(
                f"Required Google Drive permission ({DRIVE_SCOPE_FILE}) was not granted.",
                403,
                "missing_scope",
                {"returnUrl": return_url},
            )

        drive_email, email_verified = self._drive_fetch_email(access_token)
        drive_email = str(drive_email or "").strip().lower()
        if not drive_email or not email_verified:
            self._drive_revoke_token(access_token)
            raise BackupError(
                "Could not verify the Google account email for Drive connection.",
                403,
                "email_unverified",
                {"returnUrl": return_url, "expectedEmail": expected_email},
            )

        if drive_email != expected_email:
            # Strictly refuse to store mismatched Drive credentials!
            self._drive_revoke_token(access_token)
            if refresh_token:
                self._drive_revoke_token(refresh_token)
            raise BackupError(
                f"Google Drive email ({drive_email}) does not match your signed-in File Lock email ({expected_email}). "
                "Please reconnect using the exact same email address.",
                403,
                "email_mismatch",
                {
                    "expectedEmail": expected_email,
                    "driveEmail": drive_email,
                    "emailMatches": False,
                    "returnUrl": return_url,
                },
            )

        existing = self.db.fetchone(
            "SELECT drive_email, refresh_token_enc FROM backup_drive_connections WHERE user_id = ? LIMIT 1",
            (user_id,),
        )
        access_enc = self.db.to_blob(self._encrypt_token(user_id, expected_email, "access", access_token))
        if refresh_token:
            refresh_enc: Any = self.db.to_blob(self._encrypt_token(user_id, expected_email, "refresh", refresh_token))
        elif existing and str(existing.get("drive_email") or "").strip().lower() == expected_email:
            refresh_enc = self.db.to_blob(self.db.from_blob(existing["refresh_token_enc"])) if existing.get("refresh_token_enc") else None
        else:
            refresh_enc = None

        try:
            exp_ts = now + max(60, int(expires_in)) if expires_in is not None else now + 3600
        except (TypeError, ValueError):
            exp_ts = now + 3600

        self.db.execute(
            """
            INSERT INTO backup_drive_connections (
                user_id, expected_email, drive_email, scope,
                access_token_enc, refresh_token_enc, token_expires_at,
                connected_at, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT (user_id) DO UPDATE SET
                expected_email = excluded.expected_email,
                drive_email = excluded.drive_email,
                scope = excluded.scope,
                access_token_enc = excluded.access_token_enc,
                refresh_token_enc = excluded.refresh_token_enc,
                token_expires_at = excluded.token_expires_at,
                updated_at = excluded.updated_at
            """,
            (user_id, expected_email, drive_email, granted_scope, access_enc, refresh_enc, exp_ts, now, now),
        )
        return (
            {
                "connected": True,
                "driveEmail": drive_email,
                "expectedEmail": expected_email,
                "emailMatches": True,
                "scope": DRIVE_SCOPE_FILE,
                "grantedScope": granted_scope,
                "tokenExpiresAt": exp_ts,
            },
            return_url,
        )

    def disconnect_drive(self, user: dict[str, Any]) -> dict[str, Any]:
        expected_email = str(user["email"]).strip().lower()
        row = self.db.fetchone(
            "SELECT expected_email, access_token_enc, refresh_token_enc FROM backup_drive_connections WHERE user_id = ? LIMIT 1",
            (user["id"],),
        )
        if row and self._drive_key:
            stored_em = str(row.get("expected_email") or expected_email).strip().lower()
            try:
                tok = self._decrypt_token(user["id"], stored_em, "refresh", row.get("refresh_token_enc")) or self._decrypt_token(
                    user["id"], stored_em, "access", row.get("access_token_enc")
                )
                if tok:
                    self._drive_revoke_token(tok)
            except Exception:
                pass
        self.db.execute("DELETE FROM backup_drive_connections WHERE user_id = ?", (user["id"],))
        self.db.execute("DELETE FROM backup_drive_oauth_states WHERE user_id = ?", (user["id"],))
        return {"disconnected": True, "connected": False, "expectedEmail": expected_email}

    def get_valid_drive_token(self, user: dict[str, Any]) -> dict[str, Any]:
        expected_email = str(user["email"]).strip().lower()
        row = self.db.fetchone(
            "SELECT * FROM backup_drive_connections WHERE user_id = ? LIMIT 1",
            (user["id"],),
        )
        if not row:
            raise BackupError("Google Drive is not connected for this account.", 404, "drive_not_connected")
        drive_email = str(row.get("drive_email") or "").strip().lower()
        stored_expected = str(row.get("expected_email") or "").strip().lower()
        if drive_email != expected_email or stored_expected != expected_email:
            self.db.execute("DELETE FROM backup_drive_connections WHERE user_id = ?", (user["id"],))
            raise BackupError(
                "Connected Google Drive email does not match your signed-in File Lock email. Connection cleared; please reconnect.",
                403,
                "email_mismatch",
                {"expectedEmail": expected_email, "driveEmail": drive_email},
            )

        access_token = self._decrypt_token(user["id"], expected_email, "access", row.get("access_token_enc"))
        refresh_token = self._decrypt_token(user["id"], expected_email, "refresh", row.get("refresh_token_enc"))
        exp_ts = float(row["token_expires_at"]) if row.get("token_expires_at") is not None else 0.0
        now = time.time()

        if not access_token or exp_ts <= (now + 120.0):
            if not refresh_token:
                raise BackupError("Drive access token expired and no refresh token is stored. Please reconnect Google Drive.", 401, "drive_token_expired")
            refreshed = self._drive_refresh_token(refresh_token)
            new_access = str(refreshed.get("access_token") or "").strip()
            if not new_access:
                raise BackupError("Could not refresh Google Drive access token.", 502, "oauth_upstream_error")
            live_email, email_verified = self._drive_fetch_email(new_access)
            live_email = str(live_email or "").strip().lower()
            if not live_email or not email_verified or live_email != expected_email:
                self.db.execute("DELETE FROM backup_drive_connections WHERE user_id = ?", (user["id"],))
                raise BackupError(
                    "Refreshed Google Drive token belongs to a different email address. Connection revoked.",
                    403,
                    "email_mismatch",
                    {"expectedEmail": expected_email, "driveEmail": live_email},
                )
            access_token = new_access
            new_refresh = str(refreshed.get("refresh_token") or "").strip()
            if new_refresh:
                refresh_token = new_refresh
            expires_in = refreshed.get("expires_in")
            try:
                exp_ts = now + max(60, int(expires_in)) if expires_in is not None else now + 3600
            except (TypeError, ValueError):
                exp_ts = now + 3600
            new_scope = str(refreshed.get("scope") or row.get("scope") or DRIVE_SCOPE_FILE)
            self.db.execute(
                """
                UPDATE backup_drive_connections
                SET scope = ?, access_token_enc = ?, refresh_token_enc = ?, token_expires_at = ?, updated_at = ?
                WHERE user_id = ?
                """,
                (
                    new_scope,
                    self.db.to_blob(self._encrypt_token(user["id"], expected_email, "access", access_token)),
                    self.db.to_blob(self._encrypt_token(user["id"], expected_email, "refresh", refresh_token)),
                    exp_ts,
                    now,
                    user["id"],
                ),
            )
        return {
            "accessToken": access_token,
            "tokenType": "Bearer",
            "expiresAt": exp_ts,
            "driveEmail": drive_email,
            "expectedEmail": expected_email,
            "emailMatches": True,
            "scope": DRIVE_SCOPE_FILE,
        }

    def upload_file_to_drive(
        self,
        user: dict[str, Any],
        *,
        relative_path: str,
        file_bytes: bytes,
        mime_type: str = "",
    ) -> dict[str, Any]:
        if not file_bytes:
            raise BackupError("Uploaded file is empty.", 400, "empty_file")
        if len(file_bytes) > MAX_DRIVE_UPLOAD_BYTES:
            raise BackupError(f"File exceeds {MAX_DRIVE_UPLOAD_BYTES // (1024 * 1024)} MB upload limit.", 413, "file_too_large")
        settings = self.get_settings(user)["settings"]
        parts = _sanitize_relative_path(relative_path, settings["remoteRootFolder"])
        token_info = self.get_valid_drive_token(user)
        access_token = token_info["accessToken"]
        parent_id = ""
        for folder_name in parts[:-1]:
            parent_id = self._drive_ensure_folder(access_token, folder_name, parent_id or None)
        file_name = parts[-1]
        resolved_mime = _CTRL_RE.sub("", (mime_type or "").strip())[:120] or (
            mimetypes.guess_type(file_name)[0] or "application/octet-stream"
        )
        uploaded = self._drive_upload_multipart(access_token, file_name, file_bytes, resolved_mime, parent_id)
        return {
            "ok": True,
            "fileId": str(uploaded.get("id") or ""),
            "name": str(uploaded.get("name") or file_name),
            "relativePath": "/".join(parts),
            "driveEmail": token_info["driveEmail"],
        }

    # ---------- Classification Bridge (MCP/Sorter) ----------

    def classify_backup_file(self, user: dict[str, Any], payload: dict[str, Any]) -> dict[str, Any]:
        settings = self.get_settings(user)["settings"]
        use_mcp = payload["useMcp"] if isinstance(payload.get("useMcp"), bool) else bool(settings["useMcp"])
        if not use_mcp:
            return {
                "folder": None,
                "folderDescription": "",
                "isNewFolder": False,
                "summary": "",
                "tags": [],
                "reason": "MCP sorting is disabled.",
                "confidence": None,
                "engine": "disabled",
                "useMcp": False,
                "folderLayout": _derive_folder_layout(False, settings.get("folderLayout")),
            }

        file_name = str(payload.get("fileName") or payload.get("file_name") or "file").strip()[:255] or "file"
        mime_type = str(payload.get("mimeType") or payload.get("mime_type") or "").strip()[:120]
        if not mime_type:
            mime_type = mimetypes.guess_type(file_name)[0] or "application/octet-stream"
        try:
            size = max(0, int(payload.get("size", 0) or 0))
        except (TypeError, ValueError):
            size = 0
        excerpt = str(payload.get("excerpt") or "")[:10000]
        use_ai = payload["useAi"] if isinstance(payload.get("useAi"), bool) else bool(settings["mcpSortUseAi"])
        use_ocr = payload["useOcr"] if isinstance(payload.get("useOcr"), bool) else bool(settings["mcpSortUseOcr"])
        image_data_url: str | None = None

        raw_b64 = payload.get("contentBase64")
        if isinstance(raw_b64, str) and raw_b64.strip():
            b64_text = raw_b64.strip()
            if b64_text.startswith("data:") and "," in b64_text:
                b64_text = b64_text.split(",", 1)[1]
            # Bound base64 length before decoding
            if len(b64_text) > int(MAX_CLASSIFY_BASE64_BYTES * 1.4) + 1024:
                raise BackupError("contentBase64 exceeds 10 MB limit.", 413, "file_too_large")
            try:
                raw_bytes = base64.b64decode(b64_text, validate=False)
            except Exception as exc:
                raise BackupError("Invalid contentBase64 payload.", 400, "invalid_base64") from exc
            if len(raw_bytes) > MAX_CLASSIFY_BASE64_BYTES:
                raise BackupError("Decoded contentBase64 exceeds 10 MB limit.", 413, "file_too_large")
            size = size or len(raw_bytes)
            extract_kwargs: dict[str, Any] = {
                "max_chars": 6000,
                "include_image_data_url": use_ai,
            }
            if "include_ocr" in inspect.signature(ai_sorter.extract_file_content).parameters:
                extract_kwargs["include_ocr"] = use_ocr
            extracted = ai_sorter.extract_file_content(
                file_name,
                mime_type,
                raw_bytes,
                **extract_kwargs,
            )
            if not excerpt:
                excerpt = str(extracted.get("excerpt") or "")
            if use_ai:
                image_data_url = extracted.get("image_data_url")

        raw_folders = payload.get("folders") if isinstance(payload.get("folders"), list) else []
        clean_folders = [
            {"name": str(f.get("name", ""))[:48], "description": str(f.get("description", ""))[:200]}
            for f in raw_folders[:100]
            if isinstance(f, dict) and str(f.get("name", "")).strip()
        ]

        if use_ai:
            decision = ai_sorter.classify_file(
                file_name,
                mime_type,
                size,
                excerpt,
                clean_folders,
                image_data_url=image_data_url,
            )
        else:
            decision = ai_sorter._classify_local(file_name, mime_type, size, excerpt, clean_folders)

        return {
            "folder": str(decision.get("folder") or "Unsorted"),
            "folderDescription": str(decision.get("folderDescription") or ""),
            "isNewFolder": bool(decision.get("isNewFolder", True)),
            "summary": str(decision.get("summary") or ""),
            "tags": list(decision.get("tags") or [])[:5],
            "reason": str(decision.get("reason") or ""),
            "confidence": decision.get("confidence"),
            "engine": str(decision.get("engine") or "local-smart"),
            "useMcp": True,
            "folderLayout": "domain/date",
        }

    # ---------- Backup Runs & Combined Status ----------

    @staticmethod
    def _serialize_run(row: dict[str, Any]) -> dict[str, Any]:
        return {
            "id": str(row["id"]),
            "deviceType": str(row["device_type"]),
            "platform": str(row["platform"]),
            "status": str(row["status"]),
            "fileCount": int(row.get("file_count") or 0),
            "skippedCount": int(row.get("skipped_count") or 0),
            "useMcp": bool(row.get("use_mcp", True)),
            "folderLayout": str(row.get("folder_layout") or ("domain/date" if row.get("use_mcp") else "date")),
            "remoteSummary": str(row.get("remote_summary") or ""),
            "errorMessage": str(row.get("error_message") or ""),
            "startedAt": float(row["started_at"]),
            "finishedAt": float(row["finished_at"]) if row.get("finished_at") is not None else None,
            "createdAt": float(row["created_at"]),
            "updatedAt": float(row["updated_at"]),
        }

    def record_run(self, user: dict[str, Any], payload: dict[str, Any]) -> dict[str, Any]:
        device_type = _normalize_device_type(payload.get("deviceType"))
        raw_plat = str(payload.get("platform") or "").strip().lower()
        if raw_plat and _is_macos_label(raw_plat):
            raise BackupError(
                "macOS is not supported. Auto Backup supports Windows 11, Linux, and Android only.",
                400,
                "unsupported_platform",
            )
        platform_label = DEVICE_PLATFORM_LABEL[device_type]
        status = str(payload.get("status") or "ok").strip().lower()
        if status not in VALID_RUN_STATUSES:
            raise BackupError(f"status must be one of: {', '.join(VALID_RUN_STATUSES)}.", 400, "invalid_run")

        def _non_neg_int(key: str, default: int = 0) -> int:
            v = payload.get(key, default)
            if v is None:
                return default
            if not _is_strict_int(v) or v < 0:
                raise BackupError(f"{key} must be a non-negative integer.", 400, "invalid_run")
            return v

        file_count = _non_neg_int("fileCount", 0)
        skipped_count = _non_neg_int("skippedCount", 0)
        user_settings = self.get_settings(user)["settings"]
        use_mcp = payload["useMcp"] if isinstance(payload.get("useMcp"), bool) else bool(user_settings["useMcp"])
        folder_layout = _derive_folder_layout(use_mcp, payload.get("folderLayout"))
        remote_summary = _CTRL_RE.sub(" ", str(payload.get("remoteSummary") or "")).strip()[:400]
        error_message = _CTRL_RE.sub(" ", str(payload.get("errorMessage") or "")).strip()[:1000]
        now = time.time()

        started_raw = payload.get("startedAt")
        started_at = float(started_raw) if isinstance(started_raw, (int, float)) and not isinstance(started_raw, bool) else now
        finished_raw = payload.get("finishedAt")
        if isinstance(finished_raw, (int, float)) and not isinstance(finished_raw, bool):
            finished_at: float | None = float(finished_raw)
        else:
            finished_at = None if status == "running" else now

        existing_id = str(payload.get("id") or "").strip()
        if existing_id:
            rc = self.db.execute(
                """
                UPDATE backup_runs
                SET device_type = ?, platform = ?, status = ?, file_count = ?, skipped_count = ?,
                    use_mcp = ?, folder_layout = ?, remote_summary = ?, error_message = ?,
                    finished_at = ?, updated_at = ?
                WHERE id = ? AND user_id = ?
                """,
                (
                    device_type,
                    platform_label,
                    status,
                    file_count,
                    skipped_count,
                    use_mcp,
                    folder_layout,
                    remote_summary,
                    error_message,
                    finished_at,
                    now,
                    existing_id,
                    user["id"],
                ),
            )
            if rc != 1:
                raise BackupError("Backup run not found.", 404, "not_found")
            row = self.db.fetchone("SELECT * FROM backup_runs WHERE id = ? AND user_id = ?", (existing_id, user["id"]))
            assert row is not None
            return {"run": self._serialize_run(row)}

        run_id = secrets.token_urlsafe(12)
        self.db.execute(
            """
            INSERT INTO backup_runs (
                id, user_id, device_type, platform, status, file_count, skipped_count,
                use_mcp, folder_layout, remote_summary, error_message,
                started_at, finished_at, created_at, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                run_id,
                user["id"],
                device_type,
                platform_label,
                status,
                file_count,
                skipped_count,
                use_mcp,
                folder_layout,
                remote_summary,
                error_message,
                started_at,
                finished_at,
                now,
                now,
            ),
        )
        row = self.db.fetchone("SELECT * FROM backup_runs WHERE id = ? AND user_id = ?", (run_id, user["id"]))
        assert row is not None
        return {"run": self._serialize_run(row)}

    def list_runs(self, user: dict[str, Any], *, limit: int = 25, device_type: str = "") -> list[dict[str, Any]]:
        clamped = max(1, min(100, int(limit or 25)))
        dt = device_type.strip().lower()
        if dt:
            norm_dt = _normalize_device_type(dt)
            rows = self.db.fetchall(
                "SELECT * FROM backup_runs WHERE user_id = ? AND device_type = ? ORDER BY created_at DESC LIMIT ?",
                (user["id"], norm_dt, clamped),
            )
        else:
            rows = self.db.fetchall(
                "SELECT * FROM backup_runs WHERE user_id = ? ORDER BY created_at DESC LIMIT ?",
                (user["id"], clamped),
            )
        return [self._serialize_run(r) for r in rows]

    def get_combined_status(self, user: dict[str, Any]) -> dict[str, Any]:
        expected_email = str(user["email"]).strip().lower()
        drive = self.get_drive_status(user)
        settings = self.get_settings(user)["settings"]
        recent = self.list_runs(user, limit=10)
        latest_by_platform: dict[str, dict[str, Any] | None] = {dt: None for dt in VALID_DEVICE_TYPES}
        for dt in VALID_DEVICE_TYPES:
            row = self.db.fetchone(
                "SELECT * FROM backup_runs WHERE user_id = ? AND device_type = ? ORDER BY created_at DESC LIMIT 1",
                (user["id"], dt),
            )
            if row:
                latest_by_platform[dt] = self._serialize_run(row)
        tokens_row = self.db.fetchone(
            "SELECT COUNT(*) AS cnt FROM backup_device_tokens "
            "WHERE user_id = ? AND revoked = ? AND (expires_at IS NULL OR expires_at > ?)",
            (user["id"], False, time.time()),
        )
        return {
            "expectedEmail": expected_email,
            "drive": drive,
            "settings": settings,
            "latestRunByPlatform": latest_by_platform,
            "recentRuns": recent,
            "pairingTokenCount": int(tokens_row["cnt"]) if tokens_row else 0,
        }

    # ---------- Device Pairing Tokens ----------

    def create_pairing_token(
        self,
        user: dict[str, Any],
        *,
        label: str = "Desktop Agent",
        device_type: str = "pc-win11",
        expires_in_days: int = 180,
        backend_url: str = "",
    ) -> dict[str, Any]:
        norm_dt = _normalize_device_type(device_type)
        clean_label = _CTRL_RE.sub("", str(label or "Backup Device")).strip()[:64] or "Backup Device"
        if not _is_strict_int(expires_in_days) or not (1 <= expires_in_days <= 365):
            raise BackupError("expiresInDays must be an integer between 1 and 365.", 400, "invalid_settings")
        now = time.time()
        cnt_row = self.db.fetchone(
            "SELECT COUNT(*) AS cnt FROM backup_device_tokens "
            "WHERE user_id = ? AND revoked = ? AND (expires_at IS NULL OR expires_at > ?)",
            (user["id"], False, now),
        )
        if cnt_row and int(cnt_row["cnt"]) >= MAX_PAIRING_TOKENS_PER_USER:
            raise BackupError(
                f"Maximum of {MAX_PAIRING_TOKENS_PER_USER} active pairing tokens reached. Revoke an unused token first.",
                400,
                "token_limit_reached",
            )
        raw_token = f"lfc_bak_{secrets.token_urlsafe(32)}"
        tid = secrets.token_urlsafe(12)
        exp = now + (expires_in_days * 86400)
        self.db.execute(
            """
            INSERT INTO backup_device_tokens (
                id, user_id, label, device_type, token_prefix, token_hash,
                created_at, last_used_at, expires_at, revoked
            ) VALUES (?, ?, ?, ?, ?, ?, ?, NULL, ?, ?)
            """,
            (tid, user["id"], clean_label, norm_dt, raw_token[:16], _hash_token(raw_token), now, exp, False),
        )
        return {
            "id": tid,
            "label": clean_label,
            "deviceType": norm_dt,
            "tokenPrefix": raw_token[:16],
            "token": raw_token,
            "createdAt": now,
            "expiresAt": exp,
            "backendUrl": backend_url.rstrip("/"),
        }

    def list_pairing_tokens(self, user: dict[str, Any]) -> list[dict[str, Any]]:
        rows = self.db.fetchall(
            """
            SELECT id, label, device_type, token_prefix, created_at, last_used_at, expires_at
            FROM backup_device_tokens
            WHERE user_id = ? AND revoked = ? AND (expires_at IS NULL OR expires_at > ?)
            ORDER BY created_at DESC
            """,
            (user["id"], False, time.time()),
        )
        return [
            {
                "id": str(r["id"]),
                "label": str(r["label"]),
                "deviceType": str(r["device_type"]),
                "tokenPrefix": str(r["token_prefix"]),
                "createdAt": float(r["created_at"]),
                "lastUsedAt": float(r["last_used_at"]) if r.get("last_used_at") is not None else None,
                "expiresAt": float(r["expires_at"]) if r.get("expires_at") is not None else None,
            }
            for r in rows
        ]

    def revoke_pairing_token(self, user: dict[str, Any], token_id: str) -> bool:
        rc = self.db.execute(
            "UPDATE backup_device_tokens SET revoked = ? WHERE id = ? AND user_id = ? AND revoked = ?",
            (True, token_id, user["id"], False),
        )
        return rc > 0

    def resolve_user_by_backup_token(self, raw_token: str) -> dict[str, Any] | None:
        tok = (raw_token or "").strip()
        if not tok.startswith("lfc_bak_") or len(tok) < 24:
            return None
        now = time.time()
        row = self.db.fetchone(
            """
            SELECT t.id AS token_id, t.last_used_at, t.expires_at, t.revoked,
                   u.id, u.email, u.is_verified, u.created_at
            FROM backup_device_tokens t
            JOIN users u ON u.id = t.user_id
            WHERE t.token_hash = ?
            LIMIT 1
            """,
            (_hash_token(tok),),
        )
        if not row or bool(row.get("revoked")) or not bool(row.get("is_verified")):
            return None
        exp = float(row["expires_at"]) if row.get("expires_at") is not None else None
        if exp is not None and exp <= now:
            return None
        last_used = row.get("last_used_at")
        if last_used is None or (now - float(last_used)) >= 300.0:
            try:
                self.db.execute("UPDATE backup_device_tokens SET last_used_at = ? WHERE id = ?", (now, row["token_id"]))
            except Exception:
                pass
        return {
            "id": str(row["id"]),
            "email": str(row["email"]),
            "is_verified": bool(row["is_verified"]),
            "created_at": float(row["created_at"]),
        }

    # ---------- Public Downloads (NO macOS!) ----------

    def _compute_sha256(self, file_path: Path) -> tuple[int, str]:
        st = file_path.stat()
        key = (str(file_path.resolve()), st.st_mtime_ns, st.st_size)
        cached = self._hash_cache.get(key)
        if cached is not None:
            return st.st_size, cached
        h = hashlib.sha256()
        with open(file_path, "rb") as fh:
            while True:
                chunk = fh.read(1024 * 1024)
                if not chunk:
                    break
                h.update(chunk)
        digest = h.hexdigest()
        if len(self._hash_cache) > 64:
            self._hash_cache.clear()
        self._hash_cache[key] = digest
        return st.st_size, digest

    def _find_release_artifact(self, spec: dict[str, Any]) -> Path | None:
        if not self.releases_dir.is_dir():
            return None
        base = self.releases_dir.resolve()
        for fname in spec["candidateFilenames"]:
            cand = (base / fname).resolve()
            try:
                cand.relative_to(base)
            except ValueError:
                continue
            if cand.is_file():
                return cand
        return None

    @staticmethod
    def _configured_release_url(spec: dict[str, Any]) -> str | None:
        direct = os.environ.get(spec["envUrlKey"], "").strip()
        if direct and _is_https_url(direct):
            return direct
        gh_base = os.environ.get("LFC_GITHUB_RELEASE_BASE_URL", "").strip().rstrip("/")
        if gh_base and _is_https_url(gh_base):
            return f"{gh_base}/{spec['defaultFilename']}"
        return None

    def list_downloads(self) -> dict[str, Any]:
        version = os.environ.get("LFC_RELEASE_VERSION", "1.0.0").strip()[:40] or "1.0.0"
        items: list[dict[str, Any]] = []
        for spec in DOWNLOAD_SPECS:
            artifact = self._find_release_artifact(spec)
            release_url = self._configured_release_url(spec)
            if artifact is not None:
                size, sha256 = self._compute_sha256(artifact)
                filename = artifact.name
                available = True
            else:
                size, sha256 = None, None
                filename = spec["defaultFilename"]
                available = bool(release_url)
            items.append(
                {
                    "target": spec["target"],
                    "label": spec["label"],
                    "filename": filename,
                    "version": version,
                    "size": size,
                    "sha256": sha256,
                    "available": available,
                    "downloadUrl": f"/api/backup/downloads/{spec['target']}",
                    "releaseUrl": release_url,
                    "installNotes": spec["installNotes"],
                }
            )
        return {
            "supportedPlatforms": ["windows-11", "linux", "android"],
            "excludedNotice": "Desktop app supports Windows 11 and Linux systems only (macOS is not supported).",
            "downloads": items,
        }

    def resolve_download_target(self, raw_target: str) -> dict[str, Any]:
        cleaned = (raw_target or "").strip().lower()
        if _is_macos_label(cleaned):
            raise BackupError(
                "macOS is not supported. Auto Backup desktop app supports Windows 11 and Linux only.",
                400,
                "unsupported_platform",
            )
        canonical = DOWNLOAD_TARGET_ALIASES.get(cleaned)
        if not canonical:
            raise BackupError(f"Unknown download target '{raw_target}'.", 404, "not_found")
        spec = next(s for s in DOWNLOAD_SPECS if s["target"] == canonical)
        artifact = self._find_release_artifact(spec)
        if artifact is not None:
            size, sha256 = self._compute_sha256(artifact)
            ext_low = artifact.name.lower()
            if ext_low.endswith(".apk"):
                media_type = "application/vnd.android.package-archive"
            elif ext_low.endswith(".zip"):
                media_type = "application/zip"
            elif ext_low.endswith(".exe"):
                media_type = "application/vnd.microsoft.portable-executable"
            elif ext_low.endswith(".tar.gz") or ext_low.endswith(".tgz"):
                media_type = "application/gzip"
            else:
                media_type = spec["mediaType"]
            return {
                "mode": "file",
                "target": canonical,
                "path": artifact,
                "filename": artifact.name,
                "mediaType": media_type,
                "size": size,
                "sha256": sha256,
            }
        release_url = self._configured_release_url(spec)
        if release_url:
            return {"mode": "redirect", "target": canonical, "url": release_url}
        raise BackupError(
            f"No downloadable artifact is currently published for '{canonical}'.",
            404,
            "artifact_unavailable",
        )
