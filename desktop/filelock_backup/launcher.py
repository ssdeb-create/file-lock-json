"""PWA / app-mode launcher helper for File Lock (Windows 11 and Linux only)."""

from __future__ import annotations

import os
import shutil
import subprocess
import webbrowser
from pathlib import Path
from typing import Any

from .platform_guard import PlatformInfo, require_supported_platform


def _find_chromium_app_browser(platform_info: PlatformInfo) -> str | None:
    if platform_info.os_name == "windows":
        candidates = [
            Path(os.environ.get("PROGRAMFILES(X86)", r"C:\Program Files (x86)")) / "Microsoft" / "Edge" / "Application" / "msedge.exe",
            Path(os.environ.get("PROGRAMFILES", r"C:\Program Files")) / "Microsoft" / "Edge" / "Application" / "msedge.exe",
            Path(os.environ.get("PROGRAMFILES", r"C:\Program Files")) / "Google" / "Chrome" / "Application" / "chrome.exe",
            Path(os.environ.get("LOCALAPPDATA", "")) / "Google" / "Chrome" / "Application" / "chrome.exe",
        ]
        for c in candidates:
            if str(c) and c.is_file():
                return str(c)
        return shutil.which("msedge") or shutil.which("chrome")

    for name in ("google-chrome", "chromium", "chromium-browser", "microsoft-edge", "brave-browser"):
        found = shutil.which(name)
        if found:
            return found
    return None


def build_app_launch_command(url: str, platform_info: PlatformInfo | None = None) -> list[str] | None:
    """Return a Chromium/Edge --app=<url> command if available, else None."""
    info = platform_info or require_supported_platform()
    browser = _find_chromium_app_browser(info)
    if not browser:
        return None
    return [browser, f"--app={url}"]


def open_filelock_ui(web_url: str, *, section: str = "backup", platform_info: PlatformInfo | None = None) -> dict[str, Any]:
    """Open the File Lock web UI in app-mode (Edge/Chrome) or default browser."""
    info = platform_info or require_supported_platform()
    target_url = web_url.rstrip("/")
    if section:
        target_url = f"{target_url}/#{section.lstrip('#')}"

    cmd = build_app_launch_command(target_url, info)
    if cmd:
        subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        return {"ok": True, "mode": "app-window", "command": cmd[0], "url": target_url}

    webbrowser.open(target_url)
    return {"ok": True, "mode": "default-browser", "url": target_url}


def build_linux_desktop_entry(
    *,
    exec_path: str,
    web_url: str,
    name: str = "File Lock & Auto Backup",
    icon: str = "drive-harddisk",
) -> str:
    return "\n".join(
        [
            "[Desktop Entry]",
            "Type=Application",
            "Version=1.0",
            f"Name={name}",
            "Comment=File Lock workspace and periodic Google Drive Auto Backup",
            f'Exec="{exec_path}" open-ui',
            f"Icon={icon}",
            "Terminal=false",
            "Categories=Utility;Office;Security;",
            f"X-FileLock-WebURL={web_url}",
            "",
        ]
    )
