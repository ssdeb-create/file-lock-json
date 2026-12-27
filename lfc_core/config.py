from __future__ import annotations

import os
import re
import threading
from collections import defaultdict, deque
from pathlib import Path
from typing import Any

from PIL import Image

try:
    import pythoncom
    import win32com.client

    HAS_WIN32_WORD = True
except ImportError:
    pythoncom = None  # type: ignore[assignment]
    win32com = None  # type: ignore[assignment]
    HAS_WIN32_WORD = False

APP_DIR = Path(__file__).resolve().parent.parent
STATIC_DIR = APP_DIR / "static"
JOBS_DIR = APP_DIR / "jobs"
JOBS_DIR.mkdir(parents=True, exist_ok=True)
STATIC_DIR.mkdir(parents=True, exist_ok=True)

SUPPORTED_INPUT_EXTS = {".jpg", ".jpeg", ".png", ".doc", ".docx", ".pdf"}
SCAN_IMPORT_EXTS = {".jpg", ".jpeg", ".png", ".tif", ".tiff", ".bmp", ".webp", ".pdf"}
MAX_SCAN_PAGES = 100
MAX_SCAN_PDF_RENDER_EDGE = 3200
SUPPORTED_TARGET_FORMATS = {"jpg", "jpeg", "png", "doc", "docx", "pdf"}
IMAGE_FORMATS = {"jpg", "jpeg", "png"}
DOC_FORMATS = {"doc", "docx"}

_XML_CTRL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f]")
MAX_EXPAND_BYTES = 200 * 1024 * 1024
MAX_EXPAND_IMG_DIM = 8192
MAX_EXPAND_IMG_PIXELS = 48_000_000

Image.MAX_IMAGE_PIXELS = 89_478_485

MAX_UPLOAD_FILES = 25
MAX_UPLOAD_FILE_BYTES = 100 * 1024 * 1024
MAX_UPLOAD_TOTAL_BYTES = 250 * 1024 * 1024
MAX_ZIP_UNCOMPRESSED_BYTES = 500 * 1024 * 1024
MAX_RAM_VAULT_BYTES = 64 * 1024 * 1024
SESSION_HEARTBEAT_TTL_SECONDS = 90
WS_DISCONNECT_GRACE_SECONDS = 25.0
MAX_ACTIVE_SESSIONS = 128
MAX_RATE_BUCKET_KEYS = 8192

AUTH_COOKIE_NAME = "lfc_auth"
AUTH_SESSION_TTL_SECONDS = 7 * 86400
TRUSTED_DEVICE_COOKIE_NAME = "lfc_device"
TRUSTED_DEVICE_TTL_SECONDS = 30 * 86400

W_NS = "http://schemas.openxmlformats.org/wordprocessingml/2006/main"
R_NS = "http://schemas.openxmlformats.org/officeDocument/2006/relationships"
WP_NS = "http://schemas.openxmlformats.org/drawingml/2006/wordprocessingDrawing"
A_NS = "http://schemas.openxmlformats.org/drawingml/2006/main"
PIC_NS = "http://schemas.openxmlformats.org/drawingml/2006/picture"


def _build_allowed_hostnames() -> set[str]:
    hosts: set[str] = {"127.0.0.1", "localhost", "::1"}
    for env_h in os.environ.get("LFC_ALLOWED_HOSTS", "").split(","):
        cleaned_h = env_h.strip().lower()
        if cleaned_h:
            hosts.add(cleaned_h)
    render_host = os.environ.get("RENDER_EXTERNAL_HOSTNAME", "").strip().lower()
    if render_host:
        hosts.add(render_host)
    fly_app = os.environ.get("FLY_APP_NAME", "").strip().lower()
    if fly_app:
        hosts.add(f"{fly_app}.fly.dev")
    return hosts


def _build_allowed_origins() -> set[str]:
    origins: set[str] = set()
    for env_o in os.environ.get("LFC_ALLOWED_ORIGINS", "").split(","):
        cleaned_o = env_o.strip().rstrip("/").lower()
        if cleaned_o:
            origins.add(cleaned_o)
    return origins


def _build_allowed_origin_patterns() -> list[re.Pattern[str]]:
    patterns: list[re.Pattern[str]] = []
    for env_pat in os.environ.get("LFC_ALLOWED_ORIGIN_PATTERNS", "").split(","):
        cleaned_pat = env_pat.strip()
        if cleaned_pat:
            try:
                patterns.append(re.compile(cleaned_pat, re.IGNORECASE))
            except re.error:
                pass
    return patterns


class RuntimeState:
    """Shared mutable application state accessible without circular `app` imports."""

    def __init__(self) -> None:
        self.app_dir = APP_DIR
        self.static_dir = STATIC_DIR
        self.jobs_dir = JOBS_DIR

        self.has_win32_word = HAS_WIN32_WORD
        self.word_lock = threading.Lock()

        self.sessions_lock = threading.Lock()
        self.sessions: dict[str, dict[str, Any]] = {}
        self.rate_lock = threading.Lock()
        self.rate_buckets: dict[tuple[str, str], deque[float]] = defaultdict(deque)
        self.reaper_stop = threading.Event()

        self.allowed_hostnames = _build_allowed_hostnames()
        self.allowed_origins = _build_allowed_origins()
        self.allowed_origin_patterns = _build_allowed_origin_patterns()
        self.direct_cors_prefixes = (
            "/api/session",
            "/api/convert",
            "/api/compress",
            "/api/expand",
            "/api/merge",
            "/api/scan-pdf",
            "/api/markdown",
            "/api/download/",
            "/api/vault/files",
        )

        self.google_site_verification = re.sub(
            r"[^A-Za-z0-9._-]",
            "",
            os.environ.get("LFC_GOOGLE_SITE_VERIFICATION", "").strip(),
        )
        self.trust_proxy_ip = os.environ.get("LFC_TRUST_PROXY_IP", "false").strip().lower() in {
            "1",
            "true",
            "yes",
        }
        self.strict_ip_binding = os.environ.get("LFC_STRICT_IP_BINDING", "true").strip().lower() in {
            "1",
            "true",
            "yes",
        }
        self.public_base_url = os.environ.get("LFC_PUBLIC_BASE_URL", "").strip().rstrip("/")

        self.db: Any = None
        self.email_service: Any = None
        self.auth_service: Any = None
        self.vault_service: Any = None
        self.export_dir_override: Path | None = None


runtime = RuntimeState()
