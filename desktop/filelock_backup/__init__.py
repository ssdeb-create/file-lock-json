"""File Lock Auto Backup desktop agent (Windows 11 and Linux only)."""

from __future__ import annotations

__version__ = "1.0.0"

DEFAULT_WEB_URL = "https://file-lock-json.vercel.app"
DEFAULT_API_BASE_URL = "https://file-lock-json-sg.onrender.com"
DEFAULT_REMOTE_ROOT = "DailyBackup"
DEFAULT_MANIFEST_FOLDER = "_manifests"
DEFAULT_BRIDGE_PORT = 8767
SUPPORTED_PLATFORMS = ("windows-11", "linux")
