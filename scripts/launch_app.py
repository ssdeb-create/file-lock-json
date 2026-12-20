"""Launches Local File Studio on localhost and opens it in a standalone Edge/Chrome app window."""

from __future__ import annotations

import os
import shutil
import socket
import subprocess
import sys
import time
import urllib.request
import webbrowser
from pathlib import Path

APP_DIR = Path(__file__).resolve().parent.parent


def find_free_port(preferred: int = 8765) -> int:
    for port in range(preferred, preferred + 20):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            if s.connect_ex(("127.0.0.1", port)) != 0:
                return port
    return preferred


def wait_for_healthz(url: str, timeout: float = 15.0) -> bool:
    deadline = time.monotonic() + timeout
    health_url = f"{url}/healthz"
    while time.monotonic() < deadline:
        try:
            with urllib.request.urlopen(health_url, timeout=1.0) as resp:
                if resp.status == 200:
                    return True
        except Exception:
            time.sleep(0.2)
    return False


def find_app_browser() -> str | None:
    candidates = [
        r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
        r"C:\Program Files\Microsoft\Edge\Application\msedge.exe",
        r"C:\Program Files\Google\Chrome\Application\chrome.exe",
        r"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe",
        os.path.expandvars(r"%LOCALAPPDATA%\Google\Chrome\Application\chrome.exe"),
    ]
    for path in candidates:
        if path and Path(path).exists():
            return path
    return shutil.which("msedge") or shutil.which("chrome")


def main() -> int:
    port = find_free_port(8765)
    url = f"http://127.0.0.1:{port}"
    cmd = [sys.executable, str(APP_DIR / "app.py"), "--host", "127.0.0.1", "--port", str(port)]
    proc = subprocess.Popen(cmd, cwd=str(APP_DIR))
    try:
        if wait_for_healthz(url):
            browser = find_app_browser()
            if browser:
                subprocess.Popen([browser, f"--app={url}"])
                print(f"Opened app window at {url}")
            else:
                webbrowser.open(url)
                print(f"Opened browser at {url}")
            print("Keep this window open while using Local File Studio. Press Ctrl+C to stop.")
        else:
            print(f"Server did not respond on {url}/healthz in time.", file=sys.stderr)
        return proc.wait()
    except KeyboardInterrupt:
        print("\nStopping Local File Studio...")
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
        return 0


if __name__ == "__main__":
    raise SystemExit(main())
