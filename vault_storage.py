from __future__ import annotations

import datetime
import hashlib
import hmac
import http.client
import os
import threading
import urllib.parse
from typing import Any


class VaultStorageError(RuntimeError):
    pass


def _hmac_sha256(key: bytes, msg: bytes) -> bytes:
    return hmac.new(key, msg, hashlib.sha256).digest()


def _sigv4_signing_key(secret_key: str, date_stamp: str, region: str, service: str = "s3") -> bytes:
    k_date = _hmac_sha256(("AWS4" + secret_key).encode("utf-8"), date_stamp.encode("utf-8"))
    k_region = _hmac_sha256(k_date, region.encode("utf-8"))
    k_service = _hmac_sha256(k_region, service.encode("utf-8"))
    return _hmac_sha256(k_service, b"aws4_request")


def _encode_s3_path(bucket: str, key: str) -> str:
    b = urllib.parse.quote(bucket.strip("/"), safe="-_.~")
    parts = [urllib.parse.quote(p, safe="-_.~") for p in key.strip("/").split("/") if p]
    return "/" + b + ("/" + "/".join(parts) if parts else "")


class S3PathStyleClient:
    """
    Zero-dependency path-style SigV4 client compatible with Neon Object Storage.
    Reuses persistent HTTP/TLS keep-alive connections to avoid repeated TLS handshakes.
    """

    def __init__(
        self,
        endpoint_url: str,
        access_key_id: str,
        secret_access_key: str,
        bucket: str,
        region: str = "us-east-1",
        timeout: int = 30,
    ) -> None:
        parsed = urllib.parse.urlparse(endpoint_url.strip().rstrip("/"))
        if parsed.scheme not in {"http", "https"} or not parsed.netloc:
            raise VaultStorageError("Invalid S3 endpoint URL.")
        self.scheme = parsed.scheme
        self.netloc = parsed.netloc
        self.host = parsed.hostname or parsed.netloc
        self.port = parsed.port or (443 if self.scheme == "https" else 80)
        self.base_path = parsed.path.rstrip("/")
        self.endpoint_url = f"{self.scheme}://{self.netloc}{self.base_path}"
        self.access_key_id = access_key_id.strip()
        self.secret_access_key = secret_access_key.strip()
        self.bucket = bucket.strip()
        self.region = (region or "us-east-1").strip()
        self.timeout = timeout
        self._tls = threading.local()
        self._conns_lock = threading.Lock()
        self._all_conns: dict[int, http.client.HTTPConnection] = {}

    def _get_conn(self) -> http.client.HTTPConnection:
        conn = getattr(self._tls, "conn", None)
        if conn is not None:
            return conn
        if self.scheme == "https":
            conn = http.client.HTTPSConnection(self.host, self.port, timeout=self.timeout)
        else:
            conn = http.client.HTTPConnection(self.host, self.port, timeout=self.timeout)
        tid = threading.get_ident()
        self._tls.conn = conn
        with self._conns_lock:
            old = self._all_conns.pop(tid, None)
            if len(self._all_conns) >= 32:
                evict_tid, evict_conn = next(iter(self._all_conns.items()))
                self._all_conns.pop(evict_tid, None)
            else:
                evict_conn = None
            self._all_conns[tid] = conn
        for stale in (old, evict_conn):
            if stale is not None and stale is not conn:
                try:
                    stale.close()
                except Exception:
                    pass
        return conn

    def _reset_conn(self) -> None:
        conn = getattr(self._tls, "conn", None)
        tid = threading.get_ident()
        if conn is not None:
            with self._conns_lock:
                if self._all_conns.get(tid) is conn:
                    self._all_conns.pop(tid, None)
            try:
                conn.close()
            except Exception:
                pass
            self._tls.conn = None

    def close(self) -> None:
        with self._conns_lock:
            conns = list(self._all_conns.values())
            self._all_conns.clear()
        for conn in conns:
            try:
                conn.close()
            except Exception:
                pass
        self._tls.conn = None

    def _signed_request(
        self,
        method: str,
        key: str,
        body: bytes = b"",
        content_type: str = "application/octet-stream",
    ) -> bytes:
        now = datetime.datetime.now(datetime.timezone.utc)
        amz_date = now.strftime("%Y%m%dT%H%M%SZ")
        date_stamp = now.strftime("%Y%m%d")
        payload_hash = hashlib.sha256(body).hexdigest()

        canonical_uri = self.base_path + _encode_s3_path(self.bucket, key)
        headers_to_sign: dict[str, str] = {
            "host": self.netloc,
            "x-amz-content-sha256": payload_hash,
            "x-amz-date": amz_date,
        }
        if method == "PUT":
            headers_to_sign["content-type"] = content_type

        sorted_keys = sorted(headers_to_sign.keys())
        canonical_headers = "".join(f"{k}:{headers_to_sign[k]}\n" for k in sorted_keys)
        signed_headers = ";".join(sorted_keys)

        canonical_request = "\n".join(
            [
                method,
                canonical_uri,
                "",
                canonical_headers,
                signed_headers,
                payload_hash,
            ]
        )
        credential_scope = f"{date_stamp}/{self.region}/s3/aws4_request"
        string_to_sign = "\n".join(
            [
                "AWS4-HMAC-SHA256",
                amz_date,
                credential_scope,
                hashlib.sha256(canonical_request.encode("utf-8")).hexdigest(),
            ]
        )
        signing_key = _sigv4_signing_key(self.secret_access_key, date_stamp, self.region, "s3")
        signature = hmac.new(signing_key, string_to_sign.encode("utf-8"), hashlib.sha256).hexdigest()
        auth_header = (
            f"AWS4-HMAC-SHA256 Credential={self.access_key_id}/{credential_scope}, "
            f"SignedHeaders={signed_headers}, Signature={signature}"
        )

        req_headers = {
            "Host": self.netloc,
            "Authorization": auth_header,
            "x-amz-date": amz_date,
            "x-amz-content-sha256": payload_hash,
            "Connection": "keep-alive",
        }
        if method == "PUT":
            req_headers["Content-Type"] = content_type
            req_headers["Content-Length"] = str(len(body))

        last_err: Exception | None = None
        for attempt in range(2):
            try:
                conn = self._get_conn()
                conn.request(method, canonical_uri, body=body if method == "PUT" else None, headers=req_headers)
                resp = conn.getresponse()
                data = resp.read()
                status = resp.status
                reason = resp.reason
                if resp.will_close:
                    self._reset_conn()
                if 200 <= status < 300:
                    return data
                if method == "DELETE" and status == 404:
                    return b""
                detail = data.decode("utf-8", errors="replace")[:300]
                raise VaultStorageError(f"Object storage {method} failed (HTTP {status}): {detail or reason}")
            except VaultStorageError:
                raise
            except (http.client.HTTPException, OSError) as exc:
                last_err = exc
                self._reset_conn()
                if attempt == 0:
                    continue
        raise VaultStorageError(f"Object storage connection failed: {last_err}")

    def put_object(self, key: str, data: bytes, content_type: str = "application/octet-stream") -> None:
        self._signed_request("PUT", key, body=data, content_type=content_type)

    def get_object(self, key: str) -> bytes:
        return self._signed_request("GET", key)

    def delete_object(self, key: str) -> None:
        self._signed_request("DELETE", key)


class VaultStorageAdapter:
    """
    Stores encrypted Vault file payloads in Neon Object Storage (S3-compatible) when
    configured via AWS_ENDPOINT_URL_S3 / AWS_ACCESS_KEY_ID / AWS_SECRET_ACCESS_KEY,
    and automatically falls back to encrypted DB BYTEA/BLOB storage otherwise.
    """

    def __init__(
        self,
        *,
        s3_endpoint: str | None = None,
        s3_access_key: str | None = None,
        s3_secret_key: str | None = None,
        s3_region: str | None = None,
        s3_bucket: str | None = None,
        db_backend: str = "postgres",
    ) -> None:
        self.db_backend = db_backend
        endpoint = (s3_endpoint if s3_endpoint is not None else (os.environ.get("AWS_ENDPOINT_URL_S3") or os.environ.get("LFC_S3_ENDPOINT") or "")).strip()
        access_key = (s3_access_key if s3_access_key is not None else (os.environ.get("AWS_ACCESS_KEY_ID") or os.environ.get("LFC_S3_ACCESS_KEY_ID") or "")).strip()
        secret_key = (s3_secret_key if s3_secret_key is not None else (os.environ.get("AWS_SECRET_ACCESS_KEY") or os.environ.get("LFC_S3_SECRET_ACCESS_KEY") or "")).strip()
        region = (s3_region if s3_region is not None else (os.environ.get("AWS_REGION") or os.environ.get("LFC_S3_REGION") or "us-east-1")).strip()
        bucket = (s3_bucket if s3_bucket is not None else (os.environ.get("LFC_VAULT_BUCKET") or "vault")).strip()

        self.s3_client: S3PathStyleClient | None = None
        if endpoint and access_key and secret_key and bucket:
            try:
                self.s3_client = S3PathStyleClient(
                    endpoint_url=endpoint,
                    access_key_id=access_key,
                    secret_access_key=secret_key,
                    bucket=bucket,
                    region=region,
                )
                self.active_backend = "s3"
                self.bucket = bucket
                self.region = region
            except VaultStorageError as exc:
                print(f"[VAULT_S3_WARN] Invalid S3 configuration, falling back to DB storage: {exc}", flush=True)
                self.active_backend = "db"
                self.bucket = ""
                self.region = ""
        else:
            self.active_backend = "db"
            self.bucket = ""
            self.region = ""

    def info(self) -> dict[str, Any]:
        if self.active_backend == "s3":
            return {
                "backend": "s3",
                "label": f"Neon Object Storage ({self.bucket})",
                "bucket": self.bucket,
                "region": self.region,
                "object_storage_enabled": True,
            }
        label = "Neon Postgres (encrypted)" if self.db_backend == "postgres" else "Local SQLite (encrypted)"
        return {
            "backend": "db",
            "label": label,
            "bucket": None,
            "region": None,
            "object_storage_enabled": False,
        }

    def put_encrypted(self, user_id: str, file_id: str, ciphertext: bytes) -> tuple[str, str | None, bytes]:
        """Returns (storage_backend, storage_key, db_blob)."""
        if self.s3_client is not None:
            key = f"vault/{user_id}/{file_id}.bin"
            self.s3_client.put_object(key, ciphertext, content_type="application/octet-stream")
            return "s3", key, b""
        return "db", None, ciphertext

    def get_encrypted(self, storage_backend: str, storage_key: str | None, db_blob: bytes) -> bytes:
        if storage_backend == "s3":
            if self.s3_client is None or not storage_key:
                raise VaultStorageError("Object storage credentials are not configured to read this file.")
            return self.s3_client.get_object(storage_key)
        return db_blob

    def delete_object_if_s3(self, storage_backend: str, storage_key: str | None) -> None:
        if storage_backend == "s3" and storage_key and self.s3_client is not None:
            try:
                self.s3_client.delete_object(storage_key)
            except VaultStorageError as exc:
                print(f"[VAULT_S3_WARN] Failed to delete S3 object '{storage_key}': {exc}", flush=True)
