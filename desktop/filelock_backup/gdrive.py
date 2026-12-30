"""Google Drive REST API v3 uploader with strict same-email verification (`drive.file` scope)."""

from __future__ import annotations

import json
import mimetypes
import urllib.error
import urllib.parse
import urllib.request
import uuid
from pathlib import Path
from typing import Any, Callable

DRIVE_API_BASE = "https://www.googleapis.com/drive/v3"
DRIVE_UPLOAD_BASE = "https://www.googleapis.com/upload/drive/v3"
FOLDER_MIME = "application/vnd.google-apps.folder"
RESUMABLE_THRESHOLD_BYTES = 5 * 1024 * 1024  # 5 MiB


class DriveEmailMismatchError(PermissionError):
    """Raised when the Drive OAuth token belongs to a different email than the signed-in File Lock account."""


class DriveUploadError(RuntimeError):
    """Raised on Google Drive API failures."""


def _escape_drive_query(value: str) -> str:
    return value.replace("\\", "\\\\").replace("'", "\\'")


def verify_same_email(drive_email: str, expected_email: str) -> None:
    """Strictly verify Drive account email matches signed-in File Lock user email (case-insensitive)."""
    actual = (drive_email or "").strip().lower()
    expected = (expected_email or "").strip().lower()
    if not expected:
        raise DriveEmailMismatchError(
            "Expected File Lock account email is missing. Sign in to File Lock before uploading."
        )
    if not actual:
        raise DriveEmailMismatchError(
            "Google Drive token did not return a verified email address. Reconnect Google Drive."
        )
    if actual != expected:
        raise DriveEmailMismatchError(
            f"Google Drive email mismatch: token belongs to '{drive_email}', "
            f"but signed-in File Lock account is '{expected_email}'. Upload aborted."
        )


TransportFn = Callable[[urllib.request.Request, float], tuple[int, dict[str, str], bytes]]


def _default_transport(req: urllib.request.Request, timeout: float = 60.0) -> tuple[int, dict[str, str], bytes]:
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            headers = {k.lower(): v for k, v in resp.headers.items()}
            return resp.status, headers, resp.read()
    except urllib.error.HTTPError as exc:
        body = exc.read() if exc.fp else b""
        headers = {k.lower(): v for k, v in (exc.headers.items() if exc.headers else [])}
        return exc.code, headers, body


class GoogleDriveClient:
    """Minimal Google Drive v3 client using short-lived access tokens (`drive.file` scope).

    Never deletes existing Drive files and always verifies account email before creating or uploading.
    """

    def __init__(
        self,
        access_token: str,
        *,
        expected_email: str,
        transport: TransportFn | None = None,
        timeout: float = 60.0,
    ) -> None:
        if not (access_token or "").strip():
            raise DriveUploadError("Google Drive access token is empty.")
        self._token = access_token.strip()
        self._expected_email = expected_email.strip()
        self._transport = transport or _default_transport
        self._timeout = timeout
        self._folder_cache: dict[tuple[str, str], str] = {}
        self._verified_email: str | None = None

    def _auth_headers(self, extra: dict[str, str] | None = None) -> dict[str, str]:
        headers = {"Authorization": f"Bearer {self._token}"}
        if extra:
            headers.update(extra)
        return headers

    def get_account_email(self) -> str:
        url = f"{DRIVE_API_BASE}/about?fields=user(emailAddress)"
        req = urllib.request.Request(url, headers=self._auth_headers(), method="GET")
        status, _, body = self._transport(req, self._timeout)
        if status >= 400:
            raise DriveUploadError(f"Drive about check failed (HTTP {status}): {body.decode('utf-8', 'replace')[:300]}")
        data = json.loads(body.decode("utf-8"))
        return str((data.get("user") or {}).get("emailAddress") or "")

    def verify_account(self) -> str:
        actual = self.get_account_email()
        verify_same_email(actual, self._expected_email)
        self._verified_email = actual
        return actual

    def _require_verified(self) -> None:
        if self._verified_email is None:
            self.verify_account()

    def ensure_folder(self, name: str, parent_id: str | None = None) -> str:
        self._require_verified()
        cache_key = (parent_id or "root", name)
        if cache_key in self._folder_cache:
            return self._folder_cache[cache_key]

        escaped = _escape_drive_query(name)
        q_parts = [
            f"name = '{escaped}'",
            f"mimeType = '{FOLDER_MIME}'",
            "trashed = false",
        ]
        if parent_id:
            q_parts.append(f"'{_escape_drive_query(parent_id)}' in parents")
        else:
            q_parts.append("'root' in parents")
        params = urllib.parse.urlencode({"q": " and ".join(q_parts), "fields": "files(id,name)", "pageSize": "5"})
        req = urllib.request.Request(f"{DRIVE_API_BASE}/files?{params}", headers=self._auth_headers(), method="GET")
        status, _, body = self._transport(req, self._timeout)
        if status >= 400:
            raise DriveUploadError(f"Drive folder lookup failed (HTTP {status}): {body.decode('utf-8', 'replace')[:300]}")
        files = json.loads(body.decode("utf-8")).get("files") or []
        if files:
            folder_id = str(files[0]["id"])
            self._folder_cache[cache_key] = folder_id
            return folder_id

        meta: dict[str, Any] = {"name": name, "mimeType": FOLDER_MIME}
        if parent_id:
            meta["parents"] = [parent_id]
        raw = json.dumps(meta).encode("utf-8")
        create_req = urllib.request.Request(
            f"{DRIVE_API_BASE}/files?fields=id",
            data=raw,
            headers=self._auth_headers({"Content-Type": "application/json; charset=UTF-8"}),
            method="POST",
        )
        c_status, _, c_body = self._transport(create_req, self._timeout)
        if c_status >= 400:
            raise DriveUploadError(
                f"Drive folder create failed for '{name}' (HTTP {c_status}): {c_body.decode('utf-8', 'replace')[:300]}"
            )
        folder_id = str(json.loads(c_body.decode("utf-8"))["id"])
        self._folder_cache[cache_key] = folder_id
        return folder_id

    def ensure_path(self, rel_path: str) -> str:
        parts = [p for p in rel_path.replace("\\", "/").split("/") if p]
        parent_id: str | None = None
        for part in parts:
            parent_id = self.ensure_folder(part, parent_id)
        if parent_id is None:
            raise DriveUploadError(f"Invalid empty Drive path: '{rel_path}'")
        return parent_id

    def _find_existing_file(self, name: str, parent_id: str) -> str | None:
        q = (
            f"name = '{_escape_drive_query(name)}' and "
            f"'{_escape_drive_query(parent_id)}' in parents and "
            f"mimeType != '{FOLDER_MIME}' and trashed = false"
        )
        params = urllib.parse.urlencode({"q": q, "fields": "files(id,name)", "pageSize": "1"})
        req = urllib.request.Request(f"{DRIVE_API_BASE}/files?{params}", headers=self._auth_headers(), method="GET")
        status, _, body = self._transport(req, self._timeout)
        if status >= 400:
            return None
        files = json.loads(body.decode("utf-8")).get("files") or []
        return str(files[0]["id"]) if files else None

    def upload_file(self, local_path: Path, parent_id: str) -> dict[str, Any]:
        self._require_verified()
        if not local_path.is_file():
            raise FileNotFoundError(f"Local file not found for Drive upload: {local_path}")
        size = local_path.stat().st_size
        mime_type = mimetypes.guess_type(local_path.name)[0] or "application/octet-stream"
        existing_id = self._find_existing_file(local_path.name, parent_id)

        if size <= RESUMABLE_THRESHOLD_BYTES:
            return self._upload_multipart(local_path, parent_id, mime_type, existing_id=existing_id)
        return self._upload_resumable(local_path, parent_id, mime_type, size, existing_id=existing_id)

    def _upload_multipart(
        self,
        local_path: Path,
        parent_id: str,
        mime_type: str,
        *,
        existing_id: str | None = None,
    ) -> dict[str, Any]:
        boundary = f"filelock_{uuid.uuid4().hex}"
        meta: dict[str, Any] = {"name": local_path.name}
        if not existing_id:
            meta["parents"] = [parent_id]

        file_bytes = local_path.read_bytes()
        parts = [
            f"--{boundary}\r\nContent-Type: application/json; charset=UTF-8\r\n\r\n".encode("utf-8"),
            json.dumps(meta).encode("utf-8"),
            f"\r\n--{boundary}\r\nContent-Type: {mime_type}\r\n\r\n".encode("utf-8"),
            file_bytes,
            f"\r\n--{boundary}--\r\n".encode("utf-8"),
        ]
        body = b"".join(parts)

        if existing_id:
            url = f"{DRIVE_UPLOAD_BASE}/files/{urllib.parse.quote(existing_id)}?uploadType=multipart&fields=id,name,size"
            method = "PATCH"
        else:
            url = f"{DRIVE_UPLOAD_BASE}/files?uploadType=multipart&fields=id,name,size"
            method = "POST"

        req = urllib.request.Request(
            url,
            data=body,
            headers=self._auth_headers({"Content-Type": f"multipart/related; boundary={boundary}"}),
            method=method,
        )
        status, _, resp_body = self._transport(req, max(self._timeout, 120.0))
        if status >= 400:
            raise DriveUploadError(
                f"Drive upload failed for '{local_path.name}' (HTTP {status}): {resp_body.decode('utf-8', 'replace')[:300]}"
            )
        return json.loads(resp_body.decode("utf-8"))

    def _upload_resumable(
        self,
        local_path: Path,
        parent_id: str,
        mime_type: str,
        size: int,
        *,
        existing_id: str | None = None,
    ) -> dict[str, Any]:
        meta: dict[str, Any] = {"name": local_path.name}
        if not existing_id:
            meta["parents"] = [parent_id]

        if existing_id:
            init_url = f"{DRIVE_UPLOAD_BASE}/files/{urllib.parse.quote(existing_id)}?uploadType=resumable&fields=id,name,size"
            init_method = "PATCH"
        else:
            init_url = f"{DRIVE_UPLOAD_BASE}/files?uploadType=resumable&fields=id,name,size"
            init_method = "POST"

        init_req = urllib.request.Request(
            init_url,
            data=json.dumps(meta).encode("utf-8"),
            headers=self._auth_headers(
                {
                    "Content-Type": "application/json; charset=UTF-8",
                    "X-Upload-Content-Type": mime_type,
                    "X-Upload-Content-Length": str(size),
                }
            ),
            method=init_method,
        )
        status, headers, resp_body = self._transport(init_req, self._timeout)
        if status >= 400 or "location" not in headers:
            raise DriveUploadError(
                f"Drive resumable init failed for '{local_path.name}' (HTTP {status}): "
                f"{resp_body.decode('utf-8', 'replace')[:300]}"
            )
        upload_url = headers["location"]

        data = local_path.read_bytes()
        put_req = urllib.request.Request(
            upload_url,
            data=data,
            headers={
                "Content-Type": mime_type,
                "Content-Length": str(size),
            },
            method="PUT",
        )
        p_status, _, p_body = self._transport(put_req, max(self._timeout, 300.0))
        if p_status >= 400:
            raise DriveUploadError(
                f"Drive resumable upload failed for '{local_path.name}' (HTTP {p_status}): "
                f"{p_body.decode('utf-8', 'replace')[:300]}"
            )
        return json.loads(p_body.decode("utf-8"))

    def upload_directory(self, staging_dir: Path, remote_root: str) -> dict[str, Any]:
        """Mirror staging_dir contents under remote_root on Drive without deleting existing Drive files."""
        self.verify_account()
        root_id = self.ensure_path(remote_root)
        uploaded: list[dict[str, Any]] = []

        for file_path in sorted(p for p in staging_dir.rglob("*") if p.is_file()):
            rel_parent = file_path.relative_to(staging_dir).parent
            if str(rel_parent) in ("", "."):
                parent_id = root_id
                remote_rel = f"{remote_root}/{file_path.name}"
            else:
                rel_folder = rel_parent.as_posix()
                parent_id = self.ensure_path(f"{remote_root}/{rel_folder}")
                remote_rel = f"{remote_root}/{rel_folder}/{file_path.name}"
            res = self.upload_file(file_path, parent_id)
            uploaded.append({"local": str(file_path), "remote": remote_rel, "driveFileId": res.get("id")})

        return {
            "driveEmail": self._verified_email,
            "remoteRoot": remote_root,
            "uploadedCount": len(uploaded),
            "uploaded": uploaded,
        }
