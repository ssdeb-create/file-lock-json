"""Configuration, paths, state persistence, and safe token storage."""

from __future__ import annotations

import json
import os
import platform
import secrets
import stat
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from . import DEFAULT_API_BASE_URL, DEFAULT_MANIFEST_FOLDER, DEFAULT_REMOTE_ROOT, DEFAULT_WEB_URL

DEFAULT_EXCLUDE_DIRS: list[str] = [
    "$RECYCLE.BIN",
    "System Volume Information",
    "DockerTools",
    "R-4.6.2",
    "DailyDriveSync",
    "WindowsPowerShell",
    "PowerShell",
    "__pycache__",
    ".git",
    "node_modules",
    ".venv",
    "venv",
    ".cache",
    ".pytest_cache",
    ".ruff_cache",
    ".next",
    "dist",
    "build",
    "FileLockBackup",
]

DEFAULT_EXCLUDE_PATTERNS: list[str] = [
    "desktop.ini",
    "Thumbs.db",
    "*.tmp",
    "*.crdownload",
    "*.part",
    "*.partial",
    "*.lnk",
    "~$*",
    ".*",
]

DEFAULT_SOURCE_FOLDERS: list[str] = [
    "AUTO_DOCUMENTS",
    "AUTO_PICTURES",
    "AUTO_DOWNLOADS",
]

VALID_DATE_MATCH_MODES = ("Both", "Created", "Modified")
VALID_SCHEDULE_MODES = ("daily", "interval", "manual")


def get_app_data_dir() -> Path:
    """Return the per-user data/config directory for File Lock Auto Backup."""
    override = os.environ.get("FILELOCK_BACKUP_HOME", "").strip()
    if override:
        return Path(override).expanduser().resolve()

    if os.name == "nt" or platform.system().lower() == "windows":
        base = os.environ.get("LOCALAPPDATA") or str(Path.home() / "AppData" / "Local")
        return Path(base) / "FileLockBackup"

    xdg = os.environ.get("XDG_CONFIG_HOME", "").strip()
    base = Path(xdg).expanduser() if xdg else (Path.home() / ".config")
    return base / "filelock-backup"


def get_config_path(data_dir: Path | None = None) -> Path:
    return (data_dir or get_app_data_dir()) / "config.json"


def get_state_path(data_dir: Path | None = None) -> Path:
    return (data_dir or get_app_data_dir()) / "state.json"


def get_token_path(data_dir: Path | None = None) -> Path:
    return (data_dir or get_app_data_dir()) / "session.json"


def _restrict_file_permissions(path: Path) -> None:
    """Restrict sensitive files to owner read/write where supported."""
    try:
        os.chmod(path, stat.S_IRUSR | stat.S_IWUSR)
    except OSError:
        pass


def _write_json_atomic(path: Path, data: dict[str, Any], *, private: bool = False) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    text = json.dumps(data, indent=2, ensure_ascii=False)
    tmp.write_text(text, encoding="utf-8")
    if private:
        _restrict_file_permissions(tmp)
    os.replace(tmp, path)
    if private:
        _restrict_file_permissions(path)


@dataclass
class BackupConfig:
    apiBaseUrl: str = DEFAULT_API_BASE_URL
    webUrl: str = DEFAULT_WEB_URL
    expectedEmail: str = ""
    enabled: bool = True
    scheduleMode: str = "daily"
    scheduleTime: str = "23:45"
    intervalHours: int = 24
    daysOfWeek: list[int] = field(default_factory=lambda: [0, 1, 2, 3, 4, 5, 6])
    useMcp: bool = True
    mcpSortUseOcr: bool = True
    mcpSortUseAi: bool = False
    remoteRootFolder: str = DEFAULT_REMOTE_ROOT
    manifestFolder: str = DEFAULT_MANIFEST_FOLDER
    dateMatchMode: str = "Both"
    maxFileSizeMB: int = 500
    maxCatchUpDays: int = 3
    sourceFolders: list[str] = field(default_factory=lambda: list(DEFAULT_SOURCE_FOLDERS))
    excludeDirs: list[str] = field(default_factory=lambda: list(DEFAULT_EXCLUDE_DIRS))
    excludeFilePatterns: list[str] = field(default_factory=lambda: list(DEFAULT_EXCLUDE_PATTERNS))
    stagingRoot: str = ""
    logDir: str = ""
    taskName: str = "FileLock-AutoBackup"
    bridgePort: int = 8767
    mcpServerScript: str = ""
    keepStaging: bool = False

    def __post_init__(self) -> None:
        base = get_app_data_dir()
        if not self.stagingRoot:
            self.stagingRoot = str(base / "staging")
        if not self.logDir:
            self.logDir = str(base / "logs")
        self.apiBaseUrl = (self.apiBaseUrl or DEFAULT_API_BASE_URL).rstrip("/")
        self.webUrl = (self.webUrl or DEFAULT_WEB_URL).rstrip("/")
        self.remoteRootFolder = (self.remoteRootFolder or DEFAULT_REMOTE_ROOT).strip().strip("/\\") or DEFAULT_REMOTE_ROOT
        if self.dateMatchMode not in VALID_DATE_MATCH_MODES:
            self.dateMatchMode = "Both"
        if self.scheduleMode not in VALID_SCHEDULE_MODES:
            self.scheduleMode = "daily"
        self.intervalHours = max(1, min(168, int(self.intervalHours or 24)))
        self.maxFileSizeMB = max(0, int(self.maxFileSizeMB or 0))
        self.maxCatchUpDays = max(1, min(30, int(self.maxCatchUpDays or 3)))

    @property
    def folder_layout(self) -> str:
        return "domain/date" if self.useMcp else "date"

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["folderLayout"] = self.folder_layout
        return d

    def apply_remote_settings(self, payload: dict[str, Any]) -> None:
        """Merge settings returned by GET /api/backup/settings into local config."""
        if not isinstance(payload, dict):
            return
        # Handle either top-level dict or {"settings": {...}}.
        s = payload.get("settings") if isinstance(payload.get("settings"), dict) else payload

        if "enabled" in s and s["enabled"] is not None:
            self.enabled = bool(s["enabled"])
        if s.get("scheduleMode") in VALID_SCHEDULE_MODES:
            self.scheduleMode = str(s["scheduleMode"])
        if isinstance(s.get("scheduleTime"), str) and s["scheduleTime"].strip():
            self.scheduleTime = s["scheduleTime"].strip()
        if s.get("intervalHours") is not None:
            self.intervalHours = max(1, min(168, int(s["intervalHours"])))
        if isinstance(s.get("daysOfWeek"), list):
            parsed_days: list[int] = []
            for item in s["daysOfWeek"]:
                if isinstance(item, int) and 0 <= item <= 6:
                    parsed_days.append(item)
                elif isinstance(item, str) and item.isdigit() and 0 <= int(item) <= 6:
                    parsed_days.append(int(item))
            if parsed_days:
                self.daysOfWeek = sorted(set(parsed_days))
        if "useMcp" in s and s["useMcp"] is not None:
            self.useMcp = bool(s["useMcp"])
        if "mcpSortUseOcr" in s and s["mcpSortUseOcr"] is not None:
            self.mcpSortUseOcr = bool(s["mcpSortUseOcr"])
        if "mcpSortUseAi" in s and s["mcpSortUseAi"] is not None:
            self.mcpSortUseAi = bool(s["mcpSortUseAi"])
        if isinstance(s.get("remoteRootFolder"), str) and s["remoteRootFolder"].strip():
            self.remoteRootFolder = s["remoteRootFolder"].strip().strip("/\\") or DEFAULT_REMOTE_ROOT
        if s.get("dateMatchMode") in VALID_DATE_MATCH_MODES:
            self.dateMatchMode = str(s["dateMatchMode"])
        if s.get("maxFileSizeMB") is not None:
            self.maxFileSizeMB = max(0, int(s["maxFileSizeMB"]))
        if isinstance(s.get("sourceFolders"), list):
            folders = [str(f).strip() for f in s["sourceFolders"] if str(f).strip()]
            if folders:
                self.sourceFolders = folders
        if isinstance(s.get("expectedEmail"), str) and s["expectedEmail"].strip():
            self.expectedEmail = s["expectedEmail"].strip()


def load_config(data_dir: Path | None = None) -> BackupConfig:
    path = get_config_path(data_dir)
    env_api = os.environ.get("FILELOCK_API_BASE_URL", "").strip()
    env_web = os.environ.get("FILELOCK_WEB_URL", "").strip()

    if path.is_file():
        raw = json.loads(path.read_text(encoding="utf-8"))
        known = set(BackupConfig.__dataclass_fields__.keys())
        filtered = {k: v for k, v in raw.items() if k in known}
        cfg = BackupConfig(**filtered)
    else:
        cfg = BackupConfig()

    if env_api:
        cfg.apiBaseUrl = env_api.rstrip("/")
    if env_web:
        cfg.webUrl = env_web.rstrip("/")
    return cfg


def save_config(cfg: BackupConfig, data_dir: Path | None = None) -> Path:
    path = get_config_path(data_dir)
    _write_json_atomic(path, cfg.to_dict(), private=False)
    return path


def load_session(data_dir: Path | None = None) -> dict[str, str]:
    env_token = os.environ.get("FILELOCK_SESSION_TOKEN", "").strip()
    env_email = os.environ.get("FILELOCK_EXPECTED_EMAIL", "").strip()
    data: dict[str, str] = {}
    path = get_token_path(data_dir)
    if path.is_file():
        try:
            raw = json.loads(path.read_text(encoding="utf-8"))
            if isinstance(raw, dict):
                data = {k: str(v) for k, v in raw.items() if v is not None}
        except (OSError, json.JSONDecodeError):
            data = {}
    if env_token:
        data["token"] = env_token
    if env_email:
        data["email"] = env_email
    return data


def save_session(
    token: str,
    email: str = "",
    *,
    bridge_token: str = "",
    data_dir: Path | None = None,
) -> Path:
    path = get_token_path(data_dir)
    existing = load_session(data_dir)
    dedicated_bridge = (bridge_token or existing.get("bridgeToken") or "").strip()
    if not dedicated_bridge:
        dedicated_bridge = secrets.token_urlsafe(32)
    payload = {
        "token": token.strip(),
        "email": (email or existing.get("email") or "").strip(),
        "bridgeToken": dedicated_bridge,
        "updatedAt": datetime.now(timezone.utc).isoformat(),
    }
    _write_json_atomic(path, payload, private=True)
    return path


def clear_session(data_dir: Path | None = None) -> None:
    path = get_token_path(data_dir)
    try:
        path.unlink(missing_ok=True)
    except OSError:
        pass


def load_state(data_dir: Path | None = None) -> dict[str, Any]:
    path = get_state_path(data_dir)
    if not path.is_file():
        return {}
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
        return raw if isinstance(raw, dict) else {}
    except (OSError, json.JSONDecodeError):
        return {}


def save_state(
    *,
    completed_date: str,
    status: str,
    file_count: int,
    skipped_count: int = 0,
    use_mcp: bool = True,
    remote_target: str = "",
    error: str = "",
    data_dir: Path | None = None,
) -> Path:
    path = get_state_path(data_dir)
    payload: dict[str, Any] = {
        "lastCompletedDate": completed_date,
        "lastStatus": status,
        "lastFileCount": int(file_count),
        "lastSkippedCount": int(skipped_count),
        "lastUseMcp": bool(use_mcp),
        "lastRemoteTarget": remote_target,
        "lastError": error,
        "updatedAt": datetime.now(timezone.utc).isoformat(),
    }
    _write_json_atomic(path, payload, private=False)
    return path
