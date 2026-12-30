"""HTTP client for the File Lock Auto Backup REST API (matches backend contract #8)."""

from __future__ import annotations

import json
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Callable

REQUESTED_WITH_HEADER = "LocalFileStudio"


class BackendApiError(RuntimeError):
    """Raised when the File Lock backend returns an HTTP error."""

    def __init__(self, status: int, message: str, code: str = "") -> None:
        self.status = status
        self.code = code
        super().__init__(f"Backend API error (HTTP {status}{f'/{code}' if code else ''}): {message}")


TransportFn = Callable[[urllib.request.Request, float], tuple[int, dict[str, str], bytes]]


def _default_transport(req: urllib.request.Request, timeout: float = 30.0) -> tuple[int, dict[str, str], bytes]:
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            headers = {k.lower(): v for k, v in resp.headers.items()}
            return resp.status, headers, resp.read()
    except urllib.error.HTTPError as exc:
        body = exc.read() if exc.fp else b""
        headers = {k.lower(): v for k, v in (exc.headers.items() if exc.headers else [])}
        return exc.code, headers, body


class FileLockApiClient:
    """Thin stdlib HTTP client speaking File Lock's /api/backup/* contract."""

    def __init__(
        self,
        base_url: str,
        *,
        token: str = "",
        transport: TransportFn | None = None,
        timeout: float = 30.0,
    ) -> None:
        self.base_url = (base_url or "").rstrip("/")
        self.token = (token or "").strip()
        self._transport = transport or _default_transport
        self._timeout = timeout

    def _request(
        self,
        method: str,
        path: str,
        *,
        payload: dict[str, Any] | None = None,
        require_auth: bool = True,
        include_csrf_header: bool = True,
        timeout: float | None = None,
    ) -> dict[str, Any]:
        if require_auth and not self.token:
            raise BackendApiError(401, "Not paired/signed in. Run 'filelock-backup login' with a pairing token.", "unauthenticated")

        url = f"{self.base_url}{path}"
        headers: dict[str, str] = {"Accept": "application/json"}
        if include_csrf_header:
            headers["X-Requested-With"] = REQUESTED_WITH_HEADER
        if self.token and require_auth:
            headers["Authorization"] = f"Bearer {self.token}"

        data: bytes | None = None
        if payload is not None:
            data = json.dumps(payload).encode("utf-8")
            headers["Content-Type"] = "application/json; charset=UTF-8"

        req = urllib.request.Request(url, data=data, headers=headers, method=method)
        status, _, raw_body = self._transport(req, timeout or self._timeout)
        text = raw_body.decode("utf-8", errors="replace") if raw_body else ""
        parsed: dict[str, Any] = {}
        if text.strip():
            try:
                val = json.loads(text)
                if isinstance(val, dict):
                    parsed = val
            except json.JSONDecodeError:
                parsed = {}

        if status >= 400:
            msg = str(parsed.get("error") or text[:300] or f"HTTP {status}")
            code = str(parsed.get("code") or "")
            raise BackendApiError(status, msg, code)
        return parsed

    def get_settings(self) -> dict[str, Any]:
        return self._request("GET", "/api/backup/settings")

    def update_settings(self, updates: dict[str, Any]) -> dict[str, Any]:
        return self._request("PUT", "/api/backup/settings", payload=updates)

    def get_status(self) -> dict[str, Any]:
        return self._request("GET", "/api/backup/status")

    def get_drive_status(self) -> dict[str, Any]:
        return self._request("GET", "/api/backup/drive/status")

    def get_drive_token(self) -> dict[str, Any]:
        return self._request("POST", "/api/backup/drive/token", payload={})

    def classify_file(self, file_payload: dict[str, Any]) -> dict[str, Any]:
        return self._request("POST", "/api/backup/classify", payload=file_payload)

    def report_run(self, run_payload: dict[str, Any]) -> dict[str, Any]:
        return self._request("POST", "/api/backup/runs", payload=run_payload)

    def list_runs(self, *, limit: int = 25, device_type: str = "") -> dict[str, Any]:
        params = {"limit": str(max(1, min(200, int(limit))))}
        if device_type:
            params["deviceType"] = device_type
        return self._request("GET", f"/api/backup/runs?{urllib.parse.urlencode(params)}")

    def get_downloads(self) -> dict[str, Any]:
        return self._request("GET", "/api/backup/downloads", require_auth=False, include_csrf_header=False)
