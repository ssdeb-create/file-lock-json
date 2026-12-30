"""Tiny loopback-only HTTP control bridge for File Lock UI integration (127.0.0.1:8767)."""

from __future__ import annotations

import hmac
import http.server
import json
import socketserver
from typing import Any

from . import DEFAULT_BRIDGE_PORT, __version__
from .config import BackupConfig, load_config, load_session, load_state, save_config
from .launcher import open_filelock_ui
from .platform_guard import PlatformInfo, require_supported_platform
from .runner import run_backup
from .scheduler import install_schedule, uninstall_schedule

ALLOWED_ORIGINS = {
    "https://file-lock-json.vercel.app",
    "http://127.0.0.1:8765",
    "http://localhost:8765",
    "http://[::1]:8765",
}
ALLOWED_HOSTS = {
    "127.0.0.1",
    "localhost",
    "[::1]",
}
MAX_BODY_BYTES = 64 * 1024


def _is_host_allowed(raw_host: str, port: int) -> bool:
    host = (raw_host or "").strip().lower()
    if host in (f"127.0.0.1:{port}", f"localhost:{port}", f"[::1]:{port}"):
        return True
    if host in ALLOWED_HOSTS:
        return True
    return False


def create_bridge_server(
    *,
    port: int = DEFAULT_BRIDGE_PORT,
    platform_info: PlatformInfo | None = None,
) -> socketserver.ThreadingTCPServer:
    """Create a loopback-only HTTP control server bound strictly to 127.0.0.1."""
    info = platform_info or require_supported_platform()

    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

        def _send_json(self, status: int, body: dict[str, Any], origin: str = "") -> None:
            raw = json.dumps(body, ensure_ascii=False).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=UTF-8")
            self.send_header("Content-Length", str(len(raw)))
            self.send_header("Cache-Control", "no-store")
            if origin and origin in ALLOWED_ORIGINS:
                self.send_header("Access-Control-Allow-Origin", origin)
                self.send_header("Access-Control-Allow-Private-Network", "true")
                self.send_header("Vary", "Origin")
            self.end_headers()
            self.wfile.write(raw)

        def _check_security(self, *, require_token: bool = True) -> tuple[bool, str]:
            origin = (self.headers.get("Origin") or "").strip()
            bound_port = self.server.server_address[1]
            if not _is_host_allowed(self.headers.get("Host") or "", bound_port):
                self._send_json(403, {"error": "Invalid Host header.", "code": "invalid_host"})
                return False, ""
            if origin and origin not in ALLOWED_ORIGINS:
                self._send_json(403, {"error": "Origin not allowed.", "code": "invalid_origin"})
                return False, ""
            if self.headers.get("X-Requested-With") != "LocalFileStudio":
                self._send_json(403, {"error": "Missing X-Requested-With header.", "code": "missing_csrf_header"}, origin)
                return False, origin
            if require_token:
                sess = load_session()
                expected_bridge = (sess.get("bridgeToken") or "").strip()
                provided = (self.headers.get("X-FileLock-Bridge-Token") or "").strip()
                if not expected_bridge or not provided or not hmac.compare_digest(provided, expected_bridge):
                    self._send_json(401, {"error": "Unauthorized bridge request.", "code": "unauthorized"}, origin)
                    return False, origin
            return True, origin

        def _read_json(self) -> dict[str, Any]:
            length_raw = self.headers.get("Content-Length") or "0"
            try:
                length = int(length_raw)
            except ValueError as exc:
                raise ValueError("Invalid Content-Length.") from exc
            if length < 0 or length > MAX_BODY_BYTES:
                raise ValueError("Request body too large.")
            if length == 0:
                return {}
            raw = self.rfile.read(length)
            val = json.loads(raw.decode("utf-8"))
            if not isinstance(val, dict):
                raise ValueError("Expected JSON object.")
            return val

        def do_OPTIONS(self) -> None:  # noqa: N802
            origin = (self.headers.get("Origin") or "").strip()
            if origin not in ALLOWED_ORIGINS:
                self._send_json(403, {"error": "Origin not allowed.", "code": "invalid_origin"})
                return
            self.send_response(204)
            self.send_header("Access-Control-Allow-Origin", origin)
            self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
            self.send_header("Access-Control-Allow-Headers", "Content-Type, X-Requested-With, X-FileLock-Bridge-Token")
            if self.headers.get("Access-Control-Request-Private-Network") == "true":
                self.send_header("Access-Control-Allow-Private-Network", "true")
            self.send_header("Vary", "Origin")
            self.end_headers()

        def do_GET(self) -> None:  # noqa: N802
            if self.path == "/status":
                ok, origin = self._check_security(require_token=False)
                if not ok:
                    return
                cfg = load_config()
                state = load_state()
                self._send_json(
                    200,
                    {
                        "ok": True,
                        "version": __version__,
                        "deviceType": info.device_type,
                        "platform": info.description,
                        "useMcp": cfg.useMcp,
                        "folderLayout": cfg.folder_layout,
                        "scheduleMode": cfg.scheduleMode,
                        "scheduleTime": cfg.scheduleTime,
                        "enabled": cfg.enabled,
                        "lastState": state,
                        "paired": bool(load_session().get("token")),
                    },
                    origin,
                )
                return
            self._send_json(404, {"error": "Not found.", "code": "not_found"})

        def do_POST(self) -> None:  # noqa: N802
            ok, origin = self._check_security(require_token=True)
            if not ok:
                return
            try:
                body = self._read_json()
            except Exception as exc:
                self._send_json(400, {"error": str(exc), "code": "invalid_json"}, origin)
                return

            try:
                if self.path == "/toggle-mcp":
                    cfg: BackupConfig = load_config()
                    if "useMcp" in body:
                        cfg.useMcp = bool(body["useMcp"])
                    else:
                        cfg.useMcp = not cfg.useMcp
                    save_config(cfg)
                    self._send_json(200, {"ok": True, "useMcp": cfg.useMcp, "folderLayout": cfg.folder_layout}, origin)
                    return

                if self.path == "/run":
                    result = run_backup(dry_run=bool(body.get("dryRun", False)), platform_info=info)
                    self._send_json(200, result, origin)
                    return

                if self.path == "/schedule":
                    cfg = load_config()
                    if body.get("action") == "uninstall":
                        res = uninstall_schedule(task_name=cfg.taskName, platform_info=info)
                    else:
                        res = install_schedule(
                            task_name=cfg.taskName,
                            schedule_mode=cfg.scheduleMode,
                            schedule_time=cfg.scheduleTime,
                            interval_hours=cfg.intervalHours,
                            days_of_week=cfg.daysOfWeek,
                            platform_info=info,
                        )
                    self._send_json(200, {"ok": True, **res}, origin)
                    return

                if self.path == "/open-ui":
                    cfg = load_config()
                    res = open_filelock_ui(cfg.webUrl, section=str(body.get("section") or "backup"), platform_info=info)
                    self._send_json(200, res, origin)
                    return

                self._send_json(404, {"error": "Not found.", "code": "not_found"}, origin)
            except Exception as exc:
                self._send_json(500, {"ok": False, "error": f"{type(exc).__name__}: {exc}"}, origin)

    class LoopbackServer(socketserver.ThreadingTCPServer):
        allow_reuse_address = True

    return LoopbackServer(("127.0.0.1", port), Handler)


def serve_bridge(port: int = DEFAULT_BRIDGE_PORT) -> None:
    server = create_bridge_server(port=port)
    print(f"File Lock Auto Backup bridge listening on http://127.0.0.1:{port}", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
