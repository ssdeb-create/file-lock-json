from __future__ import annotations

import hashlib
import json
import mimetypes
import re
import secrets
import sqlite3
import time
import zipfile
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

import ai_sorter
from db import Database
from file_lock import FileLockError, lock_file_bytes, safe_rename_preserving_ext, split_filename_parts, unlock_file_bytes
from vault_storage import VaultStorageAdapter

DUPLICATES_FOLDER = "Duplicates"
ALLOWED_COLORS = ("sage", "amber", "cyan", "violet", "rose", "emerald", "sky", "orange")
MAX_VAULT_FILE_BYTES = 50 * 1024 * 1024  # 50 MB safety cap per Vault upload
SHARE_LINK_DEFAULT_TTL_HOURS = 24


class VaultError(Exception):
    def __init__(self, message: str, status_code: int = 400, code: str = "vault_error") -> None:
        super().__init__(message)
        self.message = message
        self.status_code = status_code
        self.code = code


def _safe_filename(raw: str) -> str:
    name = re.sub(r"[\x00-\x1f\x7f\\/:*?\"<>|]+", "_", Path(raw or "file").name).strip()
    name = name.lstrip(".") or "file"
    return name[:200]


def _safe_folder_name(raw: str) -> str:
    cleaned = re.sub(r"[\x00-\x1f\x7f\\/:*?\"<>|]+", " ", str(raw or "")).strip()
    cleaned = re.sub(r"\s+", " ", cleaned)
    return cleaned[:48] or "Unsorted"


def _guess_mime(file_name: str, provided: str | None = None) -> str:
    p = (provided or "").strip().lower()
    if p and p != "application/octet-stream":
        return p[:120]
    guessed, _ = mimetypes.guess_type(file_name or "")
    return (guessed or "application/octet-stream").lower()[:120]


def _hash_token(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def _parse_json_list(raw: Any) -> list[str]:
    if isinstance(raw, list):
        return [str(x) for x in raw]
    try:
        parsed = json.loads(str(raw or "[]"))
        return [str(x) for x in parsed] if isinstance(parsed, list) else []
    except Exception:
        return []


def _as_bool(val: Any) -> bool:
    return bool(val)


class VaultService:
    """
    Persistent encrypted Sortly-style Vault for signed-in users.
    - Folders & metadata live in Postgres (or SQLite locally).
    - Encrypted file bytes live in Neon Object Storage (S3) when configured,
      otherwise encrypted BYTEA/BLOB in Postgres/SQLite.
    - Files and Trash never auto-expire (deleted only manually by the user).
    """

    def __init__(
        self,
        db: Database,
        master_secret: bytes,
        storage: VaultStorageAdapter | None = None,
    ) -> None:
        self.db = db
        self._has_key = bool(master_secret)
        self._vault_key = hashlib.sha256(master_secret + b"|lfc-vault-v1").digest() if self._has_key else b""
        self.storage = storage or VaultStorageAdapter(db_backend=db.backend)

    def is_ready(self) -> bool:
        return self._has_key

    def _require_ready(self) -> None:
        if not self._has_key:
            raise VaultError(
                "Vault encryption key is not configured (set LFC_AUTH_MASTER_KEY).",
                status_code=503,
                code="vault_not_configured",
            )

    def _encrypt(self, user_id: str, file_id: str, plaintext: bytes) -> tuple[bytes, bytes]:
        self._require_ready()
        nonce = secrets.token_bytes(12)
        aad = f"{user_id}:{file_id}".encode("utf-8")
        ct = AESGCM(self._vault_key).encrypt(nonce, plaintext, aad)
        return nonce, ct

    def _decrypt(self, user_id: str, file_id: str, nonce: bytes, ciphertext: bytes) -> bytes:
        self._require_ready()
        aad = f"{user_id}:{file_id}".encode("utf-8")
        return AESGCM(self._vault_key).decrypt(nonce, ciphertext, aad)

    def _encrypt_excerpt(self, user_id: str, file_id: str, excerpt: str) -> bytes | None:
        txt = (excerpt or "").strip()[:4000]
        if not txt or not self._has_key:
            return None
        nonce = secrets.token_bytes(12)
        aad = f"{user_id}:{file_id}:excerpt".encode("utf-8")
        return nonce + AESGCM(self._vault_key).encrypt(nonce, txt.encode("utf-8"), aad)

    def _decrypt_excerpt(self, user_id: str, file_id: str, packed: Any) -> str | None:
        if not packed or not self._has_key:
            return None
        raw = self.db.from_blob(packed)
        if len(raw) <= 28:
            return None
        nonce, ct = raw[:12], raw[12:]
        aad = f"{user_id}:{file_id}:excerpt".encode("utf-8")
        try:
            return AESGCM(self._vault_key).decrypt(nonce, ct, aad).decode("utf-8", errors="ignore")
        except Exception:
            return None

    @staticmethod
    def _serialize_folder(row: dict[str, Any]) -> dict[str, Any]:
        return {
            "id": row["id"],
            "name": row["name"],
            "description": row.get("description") or "",
            "color": row.get("color") or "sage",
            "created_by_ai": _as_bool(row.get("created_by_ai")),
            "parent_id": row.get("parent_id"),
            "created_at": row["created_at"],
            "updated_at": row["updated_at"],
        }

    @staticmethod
    def _serialize_file(row: dict[str, Any]) -> dict[str, Any]:
        return {
            "id": row["id"],
            "folder_id": row.get("folder_id"),
            "name": row["name"],
            "mime_type": row.get("mime_type") or "application/octet-stream",
            "size": int(row.get("size") or 0),
            "storage_backend": row.get("storage_backend") or "db",
            "summary": row.get("summary") or "",
            "key_points": _parse_json_list(row.get("key_points_json")),
            "tags": _parse_json_list(row.get("tags_json")),
            "starred": _as_bool(row.get("starred")),
            "trashed": _as_bool(row.get("trashed")),
            "trashed_at": row.get("trashed_at"),
            "content_hash": row.get("content_hash"),
            "duplicate_of": row.get("duplicate_of"),
            "source": row.get("source") or "upload",
            "is_locked": str(row.get("name") or "").lower().endswith(".locked") or (row.get("source") == "protected"),
            "created_at": row["created_at"],
            "updated_at": row["updated_at"],
        }

    @staticmethod
    def _serialize_event(row: dict[str, Any]) -> dict[str, Any]:
        return {
            "id": row["id"],
            "file_id": row.get("file_id"),
            "file_name": row["file_name"],
            "folder_id": row.get("folder_id"),
            "folder_name": row["folder_name"],
            "previous_folder_id": row.get("previous_folder_id"),
            "reason": row.get("reason") or "",
            "confidence": float(row["confidence"]) if row.get("confidence") is not None else None,
            "created_folder": _as_bool(row.get("created_folder")),
            "undone": _as_bool(row.get("undone")),
            "created_at": row["created_at"],
        }

    def list_folders(self, user_id: str) -> list[dict[str, Any]]:
        rows = self.db.fetchall(
            "SELECT id, name, description, color, created_by_ai, parent_id, created_at, updated_at "
            "FROM vault_folders WHERE user_id = ? ORDER BY LOWER(name) ASC",
            (user_id,),
        )
        return [self._serialize_folder(r) for r in rows]

    def list_files(self, user_id: str) -> list[dict[str, Any]]:
        rows = self.db.fetchall(
            "SELECT id, folder_id, name, mime_type, size, storage_backend, summary, key_points_json, "
            "tags_json, starred, trashed, trashed_at, content_hash, duplicate_of, source, created_at, updated_at "
            "FROM vault_files WHERE user_id = ? ORDER BY created_at DESC",
            (user_id,),
        )
        return [self._serialize_file(r) for r in rows]

    def list_activity(self, user_id: str, limit: int = 60) -> list[dict[str, Any]]:
        rows = self.db.fetchall(
            "SELECT id, file_id, file_name, folder_id, folder_name, previous_folder_id, "
            "reason, confidence, created_folder, undone, created_at "
            "FROM vault_sort_events WHERE user_id = ? ORDER BY created_at DESC LIMIT ?",
            (user_id, max(1, min(200, int(limit)))),
        )
        return [self._serialize_event(r) for r in rows]

    def get_overview(self, user_id: str) -> dict[str, Any]:
        # Single connection context avoids 3 separate BEGIN/COMMIT round-trips
        self.db.init_schema()
        with self.db.connection() as conn:
            cur = conn.cursor()
            cur.execute(
                self.db._adapt_sql(
                    "SELECT id, name, description, color, created_by_ai, parent_id, created_at, updated_at "
                    "FROM vault_folders WHERE user_id = ? ORDER BY LOWER(name) ASC"
                ),
                (user_id,),
            )
            folders = [self._serialize_folder(self.db._row_to_dict(cur, r)) for r in cur.fetchall()]

            cur.execute(
                self.db._adapt_sql(
                    "SELECT id, folder_id, name, mime_type, size, storage_backend, summary, key_points_json, "
                    "tags_json, starred, trashed, trashed_at, content_hash, duplicate_of, source, created_at, updated_at "
                    "FROM vault_files WHERE user_id = ? ORDER BY created_at DESC"
                ),
                (user_id,),
            )
            files = [self._serialize_file(self.db._row_to_dict(cur, r)) for r in cur.fetchall()]

            cur.execute(
                self.db._adapt_sql(
                    "SELECT id, file_id, file_name, folder_id, folder_name, previous_folder_id, "
                    "reason, confidence, created_folder, undone, created_at "
                    "FROM vault_sort_events WHERE user_id = ? ORDER BY created_at DESC LIMIT 60"
                ),
                (user_id,),
            )
            activity = [self._serialize_event(self.db._row_to_dict(cur, r)) for r in cur.fetchall()]
            cur.close()

        total_bytes = sum(f["size"] for f in files)
        return {
            "folders": folders,
            "files": files,
            "activity": activity,
            "stats": {
                "folder_count": len(folders),
                "file_count": sum(1 for f in files if not f["trashed"]),
                "trash_count": sum(1 for f in files if f["trashed"]),
                "duplicate_count": sum(1 for f in files if not f["trashed"] and f["duplicate_of"]),
                "total_bytes": total_bytes,
            },
            "storage": self.storage.info(),
            "ai": ai_sorter.ai_engine_info(),
        }

    def get_or_create_folder(
        self,
        user_id: str,
        name: str,
        description: str = "",
        color: str = "",
        created_by_ai: bool = False,
    ) -> tuple[dict[str, Any], bool]:
        clean = _safe_folder_name(name)
        existing = self.db.fetchone(
            "SELECT id, name, description, color, created_by_ai, parent_id, created_at, updated_at "
            "FROM vault_folders WHERE user_id = ? AND LOWER(name) = LOWER(?)",
            (user_id, clean),
        )
        if existing:
            return self._serialize_folder(existing), False

        fid = secrets.token_urlsafe(12)
        now = time.time()
        chosen_color = color if color in ALLOWED_COLORS else secrets.choice(ALLOWED_COLORS)
        try:
            self.db.execute(
                "INSERT INTO vault_folders (id, user_id, name, description, color, created_by_ai, parent_id, created_at, updated_at) "
                "VALUES (?, ?, ?, ?, ?, ?, NULL, ?, ?)",
                (
                    fid,
                    user_id,
                    clean,
                    str(description or "").strip()[:240],
                    chosen_color,
                    bool(created_by_ai),
                    now,
                    now,
                ),
            )
            created = self.db.fetchone(
                "SELECT id, name, description, color, created_by_ai, parent_id, created_at, updated_at "
                "FROM vault_folders WHERE id = ? AND user_id = ?",
                (fid, user_id),
            )
            assert created is not None
            return self._serialize_folder(created), True
        except Exception:
            # Handle concurrent creation race safely
            existing2 = self.db.fetchone(
                "SELECT id, name, description, color, created_by_ai, parent_id, created_at, updated_at "
                "FROM vault_folders WHERE user_id = ? AND LOWER(name) = LOWER(?)",
                (user_id, clean),
            )
            if existing2:
                return self._serialize_folder(existing2), False
            raise

    def create_folder(self, user_id: str, name: str, description: str = "", color: str = "") -> dict[str, Any]:
        if not str(name or "").strip():
            raise VaultError("Folder name is required.", status_code=400)
        folder, _ = self.get_or_create_folder(user_id, name, description=description, color=color, created_by_ai=False)
        return folder

    def update_folder(
        self,
        user_id: str,
        folder_id: str,
        *,
        name: str | None = None,
        description: str | None = None,
        color: str | None = None,
    ) -> dict[str, Any]:
        row = self.db.fetchone(
            "SELECT id, name, description, color, created_by_ai, parent_id, created_at, updated_at "
            "FROM vault_folders WHERE id = ? AND user_id = ?",
            (folder_id, user_id),
        )
        if not row:
            raise VaultError("Folder not found.", status_code=404)
        new_name = _safe_folder_name(name) if name is not None and str(name).strip() else row["name"]
        new_desc = str(description).strip()[:240] if description is not None else (row.get("description") or "")
        new_color = color if (color and color in ALLOWED_COLORS) else (row.get("color") or "sage")
        if new_name.lower() != row["name"].lower():
            clash = self.db.fetchone(
                "SELECT id FROM vault_folders WHERE user_id = ? AND LOWER(name) = LOWER(?) AND id <> ?",
                (user_id, new_name, folder_id),
            )
            if clash:
                raise VaultError(f"A folder named '{new_name}' already exists.", status_code=409)
        now = time.time()
        try:
            self.db.execute(
                "UPDATE vault_folders SET name = ?, description = ?, color = ?, updated_at = ? WHERE id = ? AND user_id = ?",
                (new_name, new_desc, new_color, now, folder_id, user_id),
            )
        except Exception as exc:
            if (isinstance(exc, sqlite3.IntegrityError) and "unique" in str(exc).lower()) or getattr(exc, "sqlstate", None) == "23505":
                raise VaultError(f"A folder named '{new_name}' already exists.", status_code=409) from exc
            raise
        updated = self.db.fetchone(
            "SELECT id, name, description, color, created_by_ai, parent_id, created_at, updated_at "
            "FROM vault_folders WHERE id = ? AND user_id = ?",
            (folder_id, user_id),
        )
        assert updated is not None
        return self._serialize_folder(updated)

    def delete_folder(self, user_id: str, folder_id: str) -> bool:
        # Files stay intact in Vault (folder_id set to NULL) rather than being destroyed.
        with self.db.connection() as conn:
            cur = conn.cursor()
            cur.execute(
                self.db._adapt_sql("UPDATE vault_files SET folder_id = NULL, updated_at = ? WHERE user_id = ? AND folder_id = ?"),
                (time.time(), user_id, folder_id),
            )
            cur.execute(
                self.db._adapt_sql("DELETE FROM vault_folders WHERE id = ? AND user_id = ?"),
                (folder_id, user_id),
            )
            rc = cur.rowcount
            cur.close()
        return rc > 0

    def _record_sort_event(
        self,
        *,
        user_id: str,
        file_id: str,
        file_name: str,
        folder_id: str | None,
        folder_name: str,
        previous_folder_id: str | None,
        reason: str,
        confidence: float | None,
        created_folder: bool,
    ) -> dict[str, Any]:
        eid = secrets.token_urlsafe(12)
        now = time.time()
        self.db.execute(
            "INSERT INTO vault_sort_events "
            "(id, user_id, file_id, file_name, folder_id, folder_name, previous_folder_id, reason, confidence, created_folder, undone, created_at) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                eid,
                user_id,
                file_id,
                file_name,
                folder_id,
                folder_name,
                previous_folder_id,
                reason[:300],
                confidence,
                bool(created_folder),
                False,
                now,
            ),
        )
        return {
            "id": eid,
            "file_id": file_id,
            "file_name": file_name,
            "folder_id": folder_id,
            "folder_name": folder_name,
            "previous_folder_id": previous_folder_id,
            "reason": reason[:300],
            "confidence": confidence,
            "created_folder": bool(created_folder),
            "undone": False,
            "created_at": now,
        }

    def ingest_file(
        self,
        user_id: str,
        file_name: str,
        data: bytes,
        *,
        mime_type: str | None = None,
        source: str = "upload",
        target_folder_id: str | None = None,
        new_folder_name: str | None = None,
        auto_sort: bool = True,
        check_duplicates: bool = True,
        existing_folders: list[dict[str, Any]] | None = None,
        skip_extract: bool = False,
    ) -> dict[str, Any]:
        """
        Optimized single-pass ingestion:
        - Extracts content at most ONCE (no thumbnails when no external LLM key is set).
        - Uploads encrypted payload using keep-alive S3 client.
        - Batches folder creation, file insert, and sort-event insert into ONE DB transaction.
        - Returns full folder/file/event objects + timing breakdown so UI needs zero extra refresh.
        """
        t_start = time.perf_counter()
        if not data:
            raise VaultError("File is empty.", status_code=400)
        if len(data) > MAX_VAULT_FILE_BYTES:
            raise VaultError(f"File exceeds {MAX_VAULT_FILE_BYTES // (1024 * 1024)} MB Vault upload limit.", status_code=400)

        self._require_ready()
        clean_name = _safe_filename(file_name)
        mime = _guess_mime(clean_name, mime_type)
        file_size = len(data)
        content_hash = hashlib.sha256(data).hexdigest()

        need_folders = bool(auto_sort or target_folder_id or new_folder_name or check_duplicates or not skip_extract)
        if existing_folders is not None:
            folders_cache = list(existing_folders)
        elif need_folders:
            folders_cache = self.list_folders(user_id)
        else:
            folders_cache = []
        folders_by_id = {f["id"]: f for f in folders_cache}
        folders_by_lower = {f["name"].strip().lower(): f for f in folders_cache}

        t_extract = 0.0
        t_classify = 0.0
        folder_obj: dict[str, Any] | None = None
        pending_new_folder: dict[str, Any] | None = None
        created_folder = False
        duplicate_of: str | None = None
        summary = ""
        key_points: list[str] = []
        tags: list[str] = []
        reason = ""
        confidence: float | None = None
        engine = "manual"
        is_duplicate = False

        if new_folder_name and str(new_folder_name).strip():
            clean_fname = _safe_folder_name(new_folder_name)
            existing_f = folders_by_lower.get(clean_fname.lower())
            if existing_f:
                folder_obj = existing_f
            else:
                now_f = time.time()
                pending_new_folder = {
                    "id": secrets.token_urlsafe(12),
                    "name": clean_fname,
                    "description": "",
                    "color": secrets.choice(ALLOWED_COLORS),
                    "created_by_ai": False,
                    "parent_id": None,
                    "created_at": now_f,
                    "updated_at": now_f,
                }
                folder_obj = pending_new_folder
                created_folder = True
            reason = f"Saved directly to '{folder_obj['name']}'."
        elif target_folder_id:
            existing_f = folders_by_id.get(target_folder_id)
            if not existing_f:
                raise VaultError("Selected folder not found.", status_code=404)
            folder_obj = existing_f
            reason = f"Saved directly to '{folder_obj['name']}'."
        else:
            dup_match = None
            if check_duplicates:
                dup_match = self.db.fetchone(
                    "SELECT id, name FROM vault_files WHERE user_id = ? AND content_hash = ? AND trashed = ? ORDER BY created_at ASC LIMIT 1",
                    (user_id, content_hash, False),
                )
            if dup_match:
                existing_dup = folders_by_lower.get(DUPLICATES_FOLDER.lower())
                if existing_dup:
                    folder_obj = existing_dup
                else:
                    now_f = time.time()
                    pending_new_folder = {
                        "id": secrets.token_urlsafe(12),
                        "name": DUPLICATES_FOLDER,
                        "description": "Exact copies of files already in your Vault",
                        "color": "amber",
                        "created_by_ai": False,
                        "parent_id": None,
                        "created_at": now_f,
                        "updated_at": now_f,
                    }
                    folder_obj = pending_new_folder
                    created_folder = True
                duplicate_of = dup_match["id"]
                is_duplicate = True
                reason = f"Exact duplicate of '{dup_match['name']}' (matching SHA-256 hash)."
                confidence = 1.0
                engine = "sha256"

        # Single extraction pass (skipped on fast-path uploads when classification isn't needed)
        raw_excerpt_for_cache = ""
        excerpt_enc: bytes | None = None
        if skip_extract and not (not folder_obj and auto_sort):
            t_extract = 0.0
        else:
            te0 = time.perf_counter()
            extracted = ai_sorter.extract_file_content(
                clean_name,
                mime,
                data,
                max_chars=6000 if (auto_sort and not folder_obj) else 2500,
            )
            t_extract = (time.perf_counter() - te0) * 1000.0

            if not folder_obj and auto_sort:
                tc0 = time.perf_counter()
                decision = ai_sorter.classify_file(
                    clean_name,
                    mime,
                    file_size,
                    extracted["excerpt"],
                    folders_cache,
                    image_data_url=extracted["image_data_url"],
                )
                t_classify = (time.perf_counter() - tc0) * 1000.0
                clean_fname = _safe_folder_name(decision["folder"])
                existing_f = folders_by_lower.get(clean_fname.lower())
                if existing_f:
                    folder_obj = existing_f
                else:
                    now_f = time.time()
                    pending_new_folder = {
                        "id": secrets.token_urlsafe(12),
                        "name": clean_fname,
                        "description": str(decision.get("folderDescription") or "")[:240],
                        "color": secrets.choice(ALLOWED_COLORS),
                        "created_by_ai": bool(decision.get("isNewFolder", True)),
                        "parent_id": None,
                        "created_at": now_f,
                        "updated_at": now_f,
                    }
                    folder_obj = pending_new_folder
                    created_folder = True
                summary = decision.get("summary") or ""
                key_points = decision.get("keyPoints") or []
                tags = decision.get("tags") or []
                reason = decision.get("reason") or ""
                confidence = decision.get("confidence")
                engine = decision.get("engine") or "local-smart"
            else:
                s_out, kp_out, tag_out = ai_sorter._extractive_summary(clean_name, mime, extracted["excerpt"], max_summary_len=210)
                summary = s_out
                key_points = kp_out
                tags = tag_out

            # Release extracted buffers early, saving encrypted excerpt for instant Re-sort/Summarize
            raw_excerpt_for_cache = extracted["excerpt"][:4000]
            del extracted

        # Encrypt & upload payload
        tu0 = time.perf_counter()
        file_id = secrets.token_urlsafe(12)
        nonce, ct = self._encrypt(user_id, file_id, data)
        del data
        if raw_excerpt_for_cache:
            excerpt_enc = self._encrypt_excerpt(user_id, file_id, raw_excerpt_for_cache)
        storage_backend, storage_key, db_blob = self.storage.put_encrypted(user_id, file_id, ct)
        del ct
        t_upload = (time.perf_counter() - tu0) * 1000.0

        now = time.time()
        folder_id = folder_obj["id"] if folder_obj else None
        folder_name = folder_obj["name"] if folder_obj else "Unfiled"
        event_obj: dict[str, Any] | None = None

        # Single atomic DB transaction for folder + file + sort event!
        td0 = time.perf_counter()
        self.db.init_schema()
        try:
            with self.db.connection() as conn:
                cur = conn.cursor()
                if pending_new_folder is not None:
                    cur.execute(
                        self.db._adapt_sql(
                            "INSERT INTO vault_folders (id, user_id, name, description, color, created_by_ai, parent_id, created_at, updated_at) "
                            "VALUES (?, ?, ?, ?, ?, ?, NULL, ?, ?) ON CONFLICT (user_id, LOWER(name)) DO NOTHING"
                        ),
                        (
                            pending_new_folder["id"],
                            user_id,
                            pending_new_folder["name"],
                            pending_new_folder["description"],
                            pending_new_folder["color"],
                            bool(pending_new_folder["created_by_ai"]),
                            pending_new_folder["created_at"],
                            pending_new_folder["updated_at"],
                        ),
                    )
                    if cur.rowcount == 0:
                        # Concurrent creation won — reuse existing folder id
                        cur.execute(
                            self.db._adapt_sql(
                                "SELECT id, name, description, color, created_by_ai, parent_id, created_at, updated_at "
                                "FROM vault_folders WHERE user_id = ? AND LOWER(name) = LOWER(?)"
                            ),
                            (user_id, pending_new_folder["name"]),
                        )
                        existing_row = cur.fetchone()
                        if existing_row is not None:
                            folder_obj = self._serialize_folder(self.db._row_to_dict(cur, existing_row))
                            folder_id = folder_obj["id"]
                            folder_name = folder_obj["name"]
                            created_folder = False
                            pending_new_folder = None

                cur.execute(
                    self.db._adapt_sql(
                        "INSERT INTO vault_files ("
                        "id, user_id, folder_id, name, mime_type, size, storage_backend, storage_key, "
                        "nonce, encrypted_blob, summary, key_points_json, tags_json, starred, trashed, "
                        "trashed_at, content_hash, duplicate_of, source, created_at, updated_at, cached_excerpt_enc"
                        ") VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, ?, ?, ?, ?, ?, ?)"
                    ),
                    (
                        file_id,
                        user_id,
                        folder_id,
                        clean_name,
                        mime,
                        file_size,
                        storage_backend,
                        storage_key,
                        self.db.to_blob(nonce),
                        self.db.to_blob(db_blob),
                        summary[:320],
                        json.dumps(key_points[:5]),
                        json.dumps(tags[:5]),
                        False,
                        False,
                        content_hash,
                        duplicate_of,
                        str(source or "upload")[:32],
                        now,
                        now,
                        self.db.to_blob(excerpt_enc) if excerpt_enc is not None else None,
                    ),
                )

                if folder_id and (auto_sort or is_duplicate):
                    eid = secrets.token_urlsafe(12)
                    cur.execute(
                        self.db._adapt_sql(
                            "INSERT INTO vault_sort_events "
                            "(id, user_id, file_id, file_name, folder_id, folder_name, previous_folder_id, reason, confidence, created_folder, undone, created_at) "
                            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)"
                        ),
                        (
                            eid,
                            user_id,
                            file_id,
                            clean_name,
                            folder_id,
                            folder_name,
                            None,
                            reason[:300],
                            confidence,
                            bool(created_folder),
                            False,
                            now,
                        ),
                    )
                    event_obj = {
                        "id": eid,
                        "file_id": file_id,
                        "file_name": clean_name,
                        "folder_id": folder_id,
                        "folder_name": folder_name,
                        "previous_folder_id": None,
                        "reason": reason[:300],
                        "confidence": confidence,
                        "created_folder": bool(created_folder),
                        "undone": False,
                        "created_at": now,
                    }
                cur.close()
        except Exception:
            self.storage.delete_object_if_s3(storage_backend, storage_key)
            raise
        t_db = (time.perf_counter() - td0) * 1000.0

        file_obj = {
            "id": file_id,
            "folder_id": folder_id,
            "name": clean_name,
            "mime_type": mime,
            "size": file_size,
            "storage_backend": storage_backend,
            "summary": summary[:320],
            "key_points": key_points[:5],
            "tags": tags[:5],
            "starred": False,
            "trashed": False,
            "trashed_at": None,
            "content_hash": content_hash,
            "duplicate_of": duplicate_of,
            "source": str(source or "upload")[:32],
            "is_locked": clean_name.lower().endswith(".locked") or str(source or "") == "protected",
            "created_at": now,
            "updated_at": now,
        }
        if created_folder and folder_obj and existing_folders is not None:
            existing_folders.append(folder_obj)

        return {
            "file": file_obj,
            "folder": folder_obj,
            "folder_name": folder_name,
            "created_folder": created_folder,
            "is_duplicate": is_duplicate,
            "reason": reason,
            "confidence": confidence,
            "engine": engine,
            "event": event_obj,
            "timing_ms": {
                "extract": round(t_extract, 1),
                "classify": round(t_classify, 1),
                "upload": round(t_upload, 1),
                "db": round(t_db, 1),
                "total": round((time.perf_counter() - t_start) * 1000.0, 1),
            },
        }

    def get_file_row(
        self,
        user_id: str,
        file_id: str,
        include_blob: bool = False,
        *,
        include_trashed: bool = True,
    ) -> dict[str, Any]:
        cols = (
            "id, folder_id, name, mime_type, size, storage_backend, storage_key, nonce, encrypted_blob, "
            "summary, key_points_json, tags_json, starred, trashed, trashed_at, content_hash, duplicate_of, "
            "source, created_at, updated_at"
            if include_blob
            else "id, folder_id, name, mime_type, size, storage_backend, summary, key_points_json, "
            "tags_json, starred, trashed, trashed_at, content_hash, duplicate_of, source, created_at, updated_at"
        )
        where_extra = "" if include_trashed else " AND trashed = ?"
        params: tuple[Any, ...] = (file_id, user_id) if include_trashed else (file_id, user_id, False)
        row = self.db.fetchone(
            f"SELECT {cols} FROM vault_files WHERE id = ? AND user_id = ?{where_extra}",
            params,
        )
        if not row:
            raise VaultError("Vault file not found.", status_code=404)
        return row

    def read_file_bytes(self, user_id: str, file_id: str) -> tuple[dict[str, Any], bytes]:
        row = self.get_file_row(user_id, file_id, include_blob=True)
        nonce = self.db.from_blob(row["nonce"])
        db_blob = self.db.from_blob(row["encrypted_blob"])
        ct = self.storage.get_encrypted(row.get("storage_backend") or "db", row.get("storage_key"), db_blob)
        pt = self._decrypt(user_id, file_id, nonce, ct)
        return self._serialize_file(row), pt

    def update_file(
        self,
        user_id: str,
        file_id: str,
        *,
        name: str | None = None,
        folder_id: Any = "__UNCHANGED__",
        new_folder_name: str | None = None,
        starred: bool | None = None,
        trashed: bool | None = None,
        restore_duplicate: bool = False,
    ) -> dict[str, Any]:
        row = self.get_file_row(user_id, file_id)
        sets: list[str] = []
        params: list[Any] = []

        if name is not None and str(name).strip():
            try:
                resolved = safe_rename_preserving_ext(row["name"], str(name))
            except FileLockError as exc:
                raise VaultError(exc.message, status_code=exc.status_code, code=exc.code) from exc
            sets.append("name = ?")
            params.append(resolved)

        if restore_duplicate:
            sets.append("duplicate_of = NULL")
            if trashed is None:
                sets.append("trashed = ?")
                params.append(False)
                sets.append("trashed_at = NULL")
            if folder_id == "__UNCHANGED__":
                # Move out of Duplicates if currently there
                cur_fid = row.get("folder_id")
                if cur_fid:
                    cur_f = self.db.fetchone(
                        "SELECT name FROM vault_folders WHERE id = ? AND user_id = ?",
                        (cur_fid, user_id),
                    )
                    if cur_f and cur_f["name"].lower() == DUPLICATES_FOLDER.lower():
                        folder_id = None

        if new_folder_name and str(new_folder_name).strip():
            f_obj, _ = self.get_or_create_folder(user_id, new_folder_name, created_by_ai=False)
            sets.append("folder_id = ?")
            params.append(f_obj["id"])
        elif folder_id != "__UNCHANGED__":
            if folder_id is None or folder_id == "":
                sets.append("folder_id = NULL")
            else:
                f_row = self.db.fetchone("SELECT id FROM vault_folders WHERE id = ? AND user_id = ?", (folder_id, user_id))
                if not f_row:
                    raise VaultError("Target folder not found.", status_code=404)
                sets.append("folder_id = ?")
                params.append(folder_id)

        if starred is not None:
            sets.append("starred = ?")
            params.append(bool(starred))

        if trashed is not None:
            sets.append("trashed = ?")
            params.append(bool(trashed))
            sets.append("trashed_at = ?")
            params.append(time.time() if trashed else None)
            if trashed:
                sets.append("duplicate_of = NULL")

        if not sets:
            return self._serialize_file(row)

        sets.append("updated_at = ?")
        params.append(time.time())
        params.extend([file_id, user_id])
        if trashed:
            with self.db.connection() as conn:
                cur = conn.cursor()
                cur.execute(
                    self.db._adapt_sql("UPDATE vault_files SET duplicate_of = NULL WHERE user_id = ? AND duplicate_of = ?"),
                    (user_id, file_id),
                )
                cur.execute(
                    self.db._adapt_sql(f"UPDATE vault_files SET {', '.join(sets)} WHERE id = ? AND user_id = ?"),
                    tuple(params),
                )
                cur.close()
        else:
            self.db.execute(f"UPDATE vault_files SET {', '.join(sets)} WHERE id = ? AND user_id = ?", tuple(params))
        return self._serialize_file(self.get_file_row(user_id, file_id))

    def delete_file_forever(self, user_id: str, file_id: str) -> bool:
        self.db.init_schema()
        with self.db.connection() as conn:
            cur = conn.cursor()
            cur.execute(
                self.db._adapt_sql("SELECT id, storage_backend, storage_key FROM vault_files WHERE id = ? AND user_id = ?"),
                (file_id, user_id),
            )
            raw_row = cur.fetchone()
            if not raw_row:
                cur.close()
                return False
            row = self.db._row_to_dict(cur, raw_row)
            cur.execute(
                self.db._adapt_sql("UPDATE vault_files SET duplicate_of = NULL WHERE user_id = ? AND duplicate_of = ?"),
                (user_id, file_id),
            )
            cur.execute(
                self.db._adapt_sql("DELETE FROM vault_files WHERE id = ? AND user_id = ?"),
                (file_id, user_id),
            )
            rc = cur.rowcount
            cur.close()
        if rc > 0:
            self.storage.delete_object_if_s3(row.get("storage_backend") or "db", row.get("storage_key"))
        return rc > 0

    def empty_trash(self, user_id: str) -> int:
        self.db.init_schema()
        rows: list[dict[str, Any]] = []
        with self.db.connection() as conn:
            cur = conn.cursor()
            if self.db.backend == "postgres":
                cur.execute(
                    self.db._adapt_sql(
                        "UPDATE vault_files SET duplicate_of = NULL WHERE user_id = ? AND duplicate_of IN "
                        "(SELECT id FROM vault_files WHERE user_id = ? AND trashed = ?)"
                    ),
                    (user_id, user_id, True),
                )
                cur.execute(
                    self.db._adapt_sql(
                        "DELETE FROM vault_files WHERE user_id = ? AND trashed = ? "
                        "RETURNING id, storage_backend, storage_key"
                    ),
                    (user_id, True),
                )
                rows = [self.db._row_to_dict(cur, r) for r in cur.fetchall()]
                removed = len(rows)
            else:
                cur.execute(
                    self.db._adapt_sql("SELECT id, storage_backend, storage_key FROM vault_files WHERE user_id = ? AND trashed = ?"),
                    (user_id, True),
                )
                rows = [self.db._row_to_dict(cur, r) for r in cur.fetchall()]
                if not rows:
                    cur.close()
                    return 0
                id_list = [r["id"] for r in rows]
                placeholders = ",".join("?" for _ in id_list)
                cur.execute(
                    self.db._adapt_sql(
                        f"UPDATE vault_files SET duplicate_of = NULL WHERE user_id = ? AND duplicate_of IN ({placeholders})"
                    ),
                    (user_id, *id_list),
                )
                cur.execute(
                    self.db._adapt_sql(
                        f"DELETE FROM vault_files WHERE user_id = ? AND trashed = ? AND id IN ({placeholders})"
                    ),
                    (user_id, True, *id_list),
                )
                removed = cur.rowcount
            cur.close()
        if removed > 0:
            for r in rows:
                self.storage.delete_object_if_s3(r.get("storage_backend") or "db", r.get("storage_key"))
        return removed

    def resort_file(self, user_id: str, file_id: str) -> dict[str, Any]:
        """
        Fast Re-sort:
        - Reads metadata + encrypted cached_excerpt + folders in ONE DB transaction.
        - Avoids downloading 8-50 MB from Object Storage whenever excerpt is cached!
        - Backfills cached_excerpt_enc once for legacy rows without it.
        - Writes (optional new folder) + file update + sort event in ONE DB transaction.
        """
        t0 = time.perf_counter()
        self.db.init_schema()
        with self.db.connection() as conn:
            cur = conn.cursor()
            cur.execute(
                self.db._adapt_sql(
                    "SELECT id, folder_id, name, mime_type, size, storage_backend, storage_key, "
                    "summary, key_points_json, tags_json, starred, trashed, trashed_at, "
                    "content_hash, duplicate_of, source, created_at, updated_at, cached_excerpt_enc "
                    "FROM vault_files WHERE id = ? AND user_id = ?"
                ),
                (file_id, user_id),
            )
            frow = cur.fetchone()
            if frow is None:
                cur.close()
                raise VaultError("Vault file not found.", status_code=404)
            row_dict = self.db._row_to_dict(cur, frow)

            cur.execute(
                self.db._adapt_sql(
                    "SELECT id, name, description, color, created_by_ai, parent_id, created_at, updated_at "
                    "FROM vault_folders WHERE user_id = ? ORDER BY LOWER(name) ASC"
                ),
                (user_id,),
            )
            existing_folders = [self._serialize_folder(self.db._row_to_dict(cur, r)) for r in cur.fetchall()]
            cur.close()

        meta = self._serialize_file(row_dict)
        cached_excerpt = self._decrypt_excerpt(user_id, file_id, row_dict.get("cached_excerpt_enc"))
        new_excerpt_enc: bytes | None = None
        image_data_url: str | None = None
        used_cache = False

        if cached_excerpt is not None and not ai_sorter.has_external_ai():
            excerpt = cached_excerpt
            used_cache = True
        else:
            _, data = self.read_file_bytes(user_id, file_id)
            extracted = ai_sorter.extract_file_content(meta["name"], meta["mime_type"], data, max_chars=6000)
            del data
            excerpt = extracted["excerpt"]
            image_data_url = extracted["image_data_url"]
            new_excerpt_enc = self._encrypt_excerpt(user_id, file_id, excerpt)

        decision = ai_sorter.classify_file(
            meta["name"],
            meta["mime_type"],
            meta["size"],
            excerpt,
            existing_folders,
            image_data_url=image_data_url,
        )

        folders_by_lower = {f["name"].strip().lower(): f for f in existing_folders}
        clean_fname = _safe_folder_name(decision["folder"])
        existing_f = folders_by_lower.get(clean_fname.lower())
        pending_new_folder: dict[str, Any] | None = None
        created_folder = False
        now = time.time()

        if existing_f:
            folder_obj = existing_f
        else:
            pending_new_folder = {
                "id": secrets.token_urlsafe(12),
                "name": clean_fname,
                "description": str(decision.get("folderDescription") or "")[:240],
                "color": secrets.choice(ALLOWED_COLORS),
                "created_by_ai": bool(decision.get("isNewFolder", True)),
                "parent_id": None,
                "created_at": now,
                "updated_at": now,
            }
            folder_obj = pending_new_folder
            created_folder = True

        prev_folder_id = meta.get("folder_id")
        new_summary = (decision.get("summary") or meta.get("summary") or "")[:320]
        new_kps = (decision.get("keyPoints") or meta.get("key_points") or [])[:5]
        new_tags = (decision.get("tags") or meta.get("tags") or [])[:5]
        reason = str(decision.get("reason") or "")[:300]
        confidence = decision.get("confidence")
        eid = secrets.token_urlsafe(12)

        with self.db.connection() as conn:
            cur = conn.cursor()
            if pending_new_folder is not None:
                cur.execute(
                    self.db._adapt_sql(
                        "INSERT INTO vault_folders (id, user_id, name, description, color, created_by_ai, parent_id, created_at, updated_at) "
                        "VALUES (?, ?, ?, ?, ?, ?, NULL, ?, ?) ON CONFLICT (user_id, LOWER(name)) DO NOTHING"
                    ),
                    (
                        pending_new_folder["id"],
                        user_id,
                        pending_new_folder["name"],
                        pending_new_folder["description"],
                        pending_new_folder["color"],
                        bool(pending_new_folder["created_by_ai"]),
                        pending_new_folder["created_at"],
                        pending_new_folder["updated_at"],
                    ),
                )
                if cur.rowcount == 0:
                    cur.execute(
                        self.db._adapt_sql(
                            "SELECT id, name, description, color, created_by_ai, parent_id, created_at, updated_at "
                            "FROM vault_folders WHERE user_id = ? AND LOWER(name) = LOWER(?)"
                        ),
                        (user_id, pending_new_folder["name"]),
                    )
                    exr = cur.fetchone()
                    if exr is not None:
                        folder_obj = self._serialize_folder(self.db._row_to_dict(cur, exr))
                        created_folder = False

            if new_excerpt_enc is not None:
                cur.execute(
                    self.db._adapt_sql(
                        "UPDATE vault_files SET folder_id = ?, summary = ?, key_points_json = ?, tags_json = ?, "
                        "duplicate_of = NULL, cached_excerpt_enc = ?, updated_at = ? WHERE id = ? AND user_id = ?"
                    ),
                    (
                        folder_obj["id"],
                        new_summary,
                        json.dumps(new_kps),
                        json.dumps(new_tags),
                        self.db.to_blob(new_excerpt_enc),
                        now,
                        file_id,
                        user_id,
                    ),
                )
            else:
                cur.execute(
                    self.db._adapt_sql(
                        "UPDATE vault_files SET folder_id = ?, summary = ?, key_points_json = ?, tags_json = ?, "
                        "duplicate_of = NULL, updated_at = ? WHERE id = ? AND user_id = ?"
                    ),
                    (
                        folder_obj["id"],
                        new_summary,
                        json.dumps(new_kps),
                        json.dumps(new_tags),
                        now,
                        file_id,
                        user_id,
                    ),
                )

            cur.execute(
                self.db._adapt_sql(
                    "INSERT INTO vault_sort_events "
                    "(id, user_id, file_id, file_name, folder_id, folder_name, previous_folder_id, reason, confidence, created_folder, undone, created_at) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)"
                ),
                (
                    eid,
                    user_id,
                    file_id,
                    meta["name"],
                    folder_obj["id"],
                    folder_obj["name"],
                    prev_folder_id,
                    reason,
                    confidence,
                    bool(created_folder),
                    False,
                    now,
                ),
            )
            cur.close()

        meta.update({
            "folder_id": folder_obj["id"],
            "summary": new_summary,
            "key_points": new_kps,
            "tags": new_tags,
            "duplicate_of": None,
            "updated_at": now,
        })
        event = {
            "id": eid,
            "file_id": file_id,
            "file_name": meta["name"],
            "folder_id": folder_obj["id"],
            "folder_name": folder_obj["name"],
            "previous_folder_id": prev_folder_id,
            "reason": reason,
            "confidence": confidence,
            "created_folder": bool(created_folder),
            "undone": False,
            "created_at": now,
        }
        return {
            "file": meta,
            "folder": folder_obj,
            "folder_name": folder_obj["name"],
            "created_folder": created_folder,
            "reason": reason,
            "confidence": confidence,
            "engine": decision.get("engine") or "local-smart",
            "event": event,
            "used_cache": used_cache,
            "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 1),
        }

    def undo_sort(self, user_id: str, event_id: str) -> dict[str, Any]:
        ev = self.db.fetchone(
            "SELECT id, file_id, previous_folder_id, undone FROM vault_sort_events WHERE id = ? AND user_id = ?",
            (event_id, user_id),
        )
        if not ev:
            raise VaultError("Sort event not found.", status_code=404)
        if _as_bool(ev.get("undone")):
            return {"undone": True, "already": True}
        file_id = ev.get("file_id")
        prev_fid = ev.get("previous_folder_id")
        # Only restore previous_folder_id if it still exists
        if prev_fid:
            exists = self.db.fetchone("SELECT id FROM vault_folders WHERE id = ? AND user_id = ?", (prev_fid, user_id))
            if not exists:
                prev_fid = None
        with self.db.connection() as conn:
            cur = conn.cursor()
            cur.execute(
                self.db._adapt_sql("UPDATE vault_sort_events SET undone = ? WHERE id = ? AND user_id = ? AND undone = ?"),
                (True, event_id, user_id, False),
            )
            if cur.rowcount != 1:
                cur.close()
                return {"undone": True, "already": True}
            if file_id:
                cur.execute(
                    self.db._adapt_sql("UPDATE vault_files SET folder_id = ?, updated_at = ? WHERE id = ? AND user_id = ?"),
                    (prev_fid, time.time(), file_id, user_id),
                )
            cur.close()
        return {"undone": True, "file_id": file_id, "previous_folder_id": prev_fid}

    def summarize_vault_file(self, user_id: str, file_id: str) -> dict[str, Any]:
        """Fast Summarize using encrypted cached_excerpt (0 S3 download on repeat/new uploads)."""
        self.db.init_schema()
        row = self.db.fetchone(
            "SELECT id, folder_id, name, mime_type, size, storage_backend, summary, key_points_json, "
            "tags_json, starred, trashed, trashed_at, content_hash, duplicate_of, source, created_at, updated_at, cached_excerpt_enc "
            "FROM vault_files WHERE id = ? AND user_id = ?",
            (file_id, user_id),
        )
        if not row:
            raise VaultError("Vault file not found.", status_code=404)
        meta = self._serialize_file(row)
        cached_excerpt = self._decrypt_excerpt(user_id, file_id, row.get("cached_excerpt_enc"))
        new_excerpt_enc: bytes | None = None
        image_data_url: str | None = None

        if cached_excerpt is not None and not ai_sorter.has_external_ai():
            excerpt = cached_excerpt
        else:
            _, data = self.read_file_bytes(user_id, file_id)
            extracted = ai_sorter.extract_file_content(meta["name"], meta["mime_type"], data, max_chars=10000)
            del data
            excerpt = extracted["excerpt"]
            image_data_url = extracted["image_data_url"]
            new_excerpt_enc = self._encrypt_excerpt(user_id, file_id, excerpt)

        res = ai_sorter.summarize_file(meta["name"], meta["mime_type"], excerpt, image_data_url=image_data_url)
        now = time.time()
        if new_excerpt_enc is not None:
            self.db.execute(
                "UPDATE vault_files SET summary = ?, key_points_json = ?, tags_json = ?, cached_excerpt_enc = ?, updated_at = ? "
                "WHERE id = ? AND user_id = ?",
                (res["summary"][:320], json.dumps(res["keyPoints"][:5]), json.dumps(res["tags"][:5]), self.db.to_blob(new_excerpt_enc), now, file_id, user_id),
            )
        else:
            self.db.execute(
                "UPDATE vault_files SET summary = ?, key_points_json = ?, tags_json = ?, updated_at = ? "
                "WHERE id = ? AND user_id = ?",
                (res["summary"][:320], json.dumps(res["keyPoints"][:5]), json.dumps(res["tags"][:5]), now, file_id, user_id),
            )
        meta.update({
            "summary": res["summary"][:320],
            "key_points": res["keyPoints"][:5],
            "tags": res["tags"][:5],
            "updated_at": now,
        })
        return {
            "summary": res["summary"],
            "key_points": res["keyPoints"],
            "tags": res["tags"],
            "engine": res["engine"],
            "file": meta,
        }

    def scan_duplicates(self, user_id: str) -> dict[str, Any]:
        rows = self.db.fetchall(
            "SELECT id, folder_id, name, content_hash, duplicate_of, created_at "
            "FROM vault_files WHERE user_id = ? AND trashed = ? ORDER BY created_at ASC",
            (user_id, False),
        )
        seen_hashes: dict[str, dict[str, Any]] = {}
        moved = 0
        dup_folder: dict[str, Any] | None = None
        for r in rows:
            h = r.get("content_hash")
            if not h:
                _, data = self.read_file_bytes(user_id, r["id"])
                h = hashlib.sha256(data).hexdigest()
                self.db.execute("UPDATE vault_files SET content_hash = ? WHERE id = ? AND user_id = ?", (h, r["id"], user_id))
            if h not in seen_hashes:
                seen_hashes[h] = r
                continue
            orig = seen_hashes[h]
            if r.get("duplicate_of") == orig["id"]:
                continue
            if dup_folder is None:
                dup_folder, _ = self.get_or_create_folder(
                    user_id,
                    DUPLICATES_FOLDER,
                    description="Exact copies of files already in your Vault",
                    color="amber",
                    created_by_ai=False,
                )
            prev_fid = r.get("folder_id")
            self.db.execute(
                "UPDATE vault_files SET folder_id = ?, duplicate_of = ?, updated_at = ? WHERE id = ? AND user_id = ?",
                (dup_folder["id"], orig["id"], time.time(), r["id"], user_id),
            )
            self._record_sort_event(
                user_id=user_id,
                file_id=r["id"],
                file_name=r["name"],
                folder_id=dup_folder["id"],
                folder_name=dup_folder["name"],
                previous_folder_id=prev_fid,
                reason=f"Duplicate of '{orig['name']}' (matching SHA-256 hash).",
                confidence=1.0,
                created_folder=False,
            )
            moved += 1
        return {"checked": len(rows), "moved": moved, "folder_name": DUPLICATES_FOLDER}

    def build_zip_to_path(
        self,
        user_id: str,
        out_path: Path,
        *,
        file_ids: list[str] | None = None,
        folder_id: str | None = None,
        zip_name: str = "vault_files",
        max_files: int | None = None,
        max_bytes: int | None = None,
    ) -> str:
        if file_ids:
            if max_files is not None and len(file_ids) > max_files:
                raise VaultError(f"ZIP export exceeds the {max_files}-file limit. Narrow by folder_id or file_ids.", status_code=413)
            targets = [self.get_file_row(user_id, fid, include_trashed=False) for fid in file_ids[:100]]
        elif folder_id:
            targets = self.db.fetchall(
                "SELECT id, name FROM vault_files WHERE user_id = ? AND folder_id = ? AND trashed = ? ORDER BY created_at DESC",
                (user_id, folder_id, False),
            )
        else:
            targets = self.db.fetchall(
                "SELECT id, name FROM vault_files WHERE user_id = ? AND trashed = ? ORDER BY created_at DESC",
                (user_id, False),
            )
        if not targets:
            raise VaultError("No files selected to zip.", status_code=400)
        if max_files is not None and len(targets) > max_files:
            raise VaultError(f"ZIP export exceeds the {max_files}-file limit. Narrow by folder_id or file_ids.", status_code=413)

        used: set[str] = set()
        total_bytes = 0
        with zipfile.ZipFile(out_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            for item in targets:
                meta, pt = self.read_file_bytes(user_id, item["id"])
                total_bytes += len(pt)
                if max_bytes is not None and total_bytes > max_bytes:
                    raise VaultError(
                        f"ZIP export exceeds the {max_bytes // (1024 * 1024)} MB limit. Narrow by folder_id or file_ids.",
                        status_code=413,
                    )
                arc = _safe_filename(meta["name"])
                stem, suffix = split_filename_parts(arc)
                candidate = arc
                idx = 2
                while candidate.lower() in used:
                    candidate = f"{stem}_{idx}{suffix}"
                    idx += 1
                used.add(candidate.lower())
                zf.writestr(candidate, pt)
        clean_zip = re.sub(r"[^A-Za-z0-9._-]+", "_", str(zip_name or "vault_files")).strip("_") or "vault_files"
        if not clean_zip.lower().endswith(".zip"):
            clean_zip += ".zip"
        return clean_zip

    def build_zip(
        self,
        user_id: str,
        *,
        file_ids: list[str] | None = None,
        folder_id: str | None = None,
        zip_name: str = "vault_files",
    ) -> tuple[str, bytes]:
        import tempfile
        with tempfile.TemporaryFile() as tmpf:
            if file_ids:
                targets = [self.get_file_row(user_id, fid, include_trashed=False) for fid in file_ids[:100]]
            elif folder_id:
                targets = self.db.fetchall(
                    "SELECT id, name FROM vault_files WHERE user_id = ? AND folder_id = ? AND trashed = ? ORDER BY created_at DESC",
                    (user_id, folder_id, False),
                )
            else:
                targets = self.db.fetchall(
                    "SELECT id, name FROM vault_files WHERE user_id = ? AND trashed = ? ORDER BY created_at DESC",
                    (user_id, False),
                )
            if not targets:
                raise VaultError("No files selected to zip.", status_code=400)
            used: set[str] = set()
            with zipfile.ZipFile(tmpf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
                for item in targets:
                    meta, pt = self.read_file_bytes(user_id, item["id"])
                    arc = _safe_filename(meta["name"])
                    stem, suffix = split_filename_parts(arc)
                    candidate = arc
                    idx = 2
                    while candidate.lower() in used:
                        candidate = f"{stem}_{idx}{suffix}"
                        idx += 1
                    used.add(candidate.lower())
                    zf.writestr(candidate, pt)
            tmpf.seek(0)
            data = tmpf.read()
        clean_zip = re.sub(r"[^A-Za-z0-9._-]+", "_", str(zip_name or "vault_files")).strip("_") or "vault_files"
        if not clean_zip.lower().endswith(".zip"):
            clean_zip += ".zip"
        return clean_zip, data

    def protect_pdf(
        self,
        user_id: str,
        file_id: str,
        password: str,
        *,
        save_to_vault: bool = True,
    ) -> dict[str, Any]:
        meta, pt = self.read_file_bytes(user_id, file_id)
        is_pdf = meta["mime_type"] == "application/pdf" or meta["name"].lower().endswith(".pdf") or pt[:5] == b"%PDF-"
        if not is_pdf:
            raise VaultError("Only PDF files can be password-protected.", status_code=400)
        try:
            locked_name, _locked_mime, out_bytes, _fmt = lock_file_bytes(
                meta["name"],
                pt,
                password,
                mime_type="application/pdf",
            )
        except FileLockError as exc:
            raise VaultError(exc.message, status_code=exc.status_code, code=exc.code) from exc

        if len(out_bytes) > MAX_VAULT_FILE_BYTES:
            raise VaultError("Protected PDF exceeds the 50 MB Vault per-file limit.", status_code=413)
        if save_to_vault:
            ingested = self.ingest_file(
                user_id,
                locked_name,
                out_bytes,
                mime_type="application/pdf",
                source="protected",
                target_folder_id=meta.get("folder_id"),
                auto_sort=False,
                check_duplicates=False,
            )
            return {"saved": True, "filename": locked_name, "bytes_len": len(out_bytes), "vault_result": ingested}
        return {"saved": False, "filename": locked_name, "pdf_bytes": out_bytes}

    def lock_file(
        self,
        user_id: str,
        file_id: str,
        password: str,
        *,
        save_to_vault: bool = True,
    ) -> dict[str, Any]:
        meta, pt = self.read_file_bytes(user_id, file_id)
        try:
            locked_name, locked_mime, locked_bytes, lock_format = lock_file_bytes(
                meta["name"], pt, password, mime_type=meta.get("mime_type") or ""
            )
        except FileLockError as exc:
            raise VaultError(exc.message, status_code=exc.status_code, code=exc.code) from exc

        if len(locked_bytes) > MAX_VAULT_FILE_BYTES:
            raise VaultError("Locked file exceeds the 50 MB Vault per-file limit.", status_code=413)
        if save_to_vault:
            ingested = self.ingest_file(
                user_id,
                locked_name,
                locked_bytes,
                mime_type=locked_mime,
                source="protected",
                target_folder_id=meta.get("folder_id"),
                auto_sort=False,
                check_duplicates=False,
            )
            return {
                "saved": True,
                "filename": locked_name,
                "bytes_len": len(locked_bytes),
                "lock_format": lock_format,
                "vault_result": ingested,
            }
        return {
            "saved": False,
            "filename": locked_name,
            "mime_type": locked_mime,
            "lock_format": lock_format,
            "file_bytes": locked_bytes,
        }

    def unlock_file(
        self,
        user_id: str,
        file_id: str,
        password: str,
        *,
        save_to_vault: bool = True,
    ) -> dict[str, Any]:
        meta, pt = self.read_file_bytes(user_id, file_id)
        try:
            unlocked_name, unlocked_mime, unlocked_bytes = unlock_file_bytes(meta["name"], pt, password)
        except FileLockError as exc:
            raise VaultError(exc.message, status_code=exc.status_code, code=exc.code) from exc

        if len(unlocked_bytes) > MAX_VAULT_FILE_BYTES:
            raise VaultError("Unlocked file exceeds the 50 MB Vault per-file limit.", status_code=413)
        if save_to_vault:
            ingested = self.ingest_file(
                user_id,
                unlocked_name,
                unlocked_bytes,
                mime_type=unlocked_mime,
                source="unlocked",
                target_folder_id=meta.get("folder_id"),
                auto_sort=False,
                check_duplicates=False,
            )
            return {
                "saved": True,
                "filename": unlocked_name,
                "bytes_len": len(unlocked_bytes),
                "vault_result": ingested,
            }
        return {
            "saved": False,
            "filename": unlocked_name,
            "mime_type": unlocked_mime,
            "file_bytes": unlocked_bytes,
        }

    def create_share_link(
        self,
        user_id: str,
        vault_file_id: str,
        ttl_hours: int = SHARE_LINK_DEFAULT_TTL_HOURS,
        *,
        verify_file: bool = True,
    ) -> dict[str, Any]:
        if verify_file:
            self.get_file_row(user_id, vault_file_id, include_trashed=False)
        raw_token = secrets.token_urlsafe(32)
        tok_hash = _hash_token(raw_token)
        sid = secrets.token_urlsafe(12)
        now = time.time()
        exp = now + max(1, min(168, int(ttl_hours))) * 3600
        self.db.execute(
            "INSERT INTO vault_share_links (id, token_hash, vault_file_id, user_id, created_at, expires_at, revoked) "
            "VALUES (?, ?, ?, ?, ?, ?, ?)",
            (sid, tok_hash, vault_file_id, user_id, now, exp, False),
        )
        return {"share_id": sid, "token": raw_token, "expires_at": exp}

    def revoke_share_link(self, user_id: str, share_id: str) -> bool:
        rc = self.db.execute(
            "UPDATE vault_share_links SET revoked = ? WHERE id = ? AND user_id = ?",
            (True, share_id, user_id),
        )
        return rc > 0

    def resolve_and_decrypt_shared_file(self, raw_token: str) -> tuple[str, str, bytes]:
        if not raw_token or len(raw_token) < 16:
            raise VaultError("Invalid share link.", status_code=404)
        tok_hash = _hash_token(raw_token)
        now = time.time()
        row = self.db.fetchone(
            "SELECT s.id AS share_id, s.vault_file_id, s.user_id, s.expires_at, s.revoked, f.trashed "
            "FROM vault_share_links s JOIN vault_files f ON f.id = s.vault_file_id AND f.user_id = s.user_id "
            "WHERE s.token_hash = ?",
            (tok_hash,),
        )
        if not row or _as_bool(row.get("revoked")) or _as_bool(row.get("trashed")) or float(row["expires_at"]) <= now:
            raise VaultError("Share link expired or revoked.", status_code=404)
        meta, pt = self.read_file_bytes(row["user_id"], row["vault_file_id"])
        return meta["name"], meta["mime_type"], pt

    def build_encrypted_qr_payload(self, user_id: str, file_id: str, password: str) -> str:
        """Encrypts small Vault files into a portable AES-256-GCM PBKDF2 JSON payload for QR encoding."""
        import base64
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

        pw = str(password or "")
        if len(pw) < 6:
            raise VaultError("Use a QR password of at least 6 characters.", status_code=400)
        meta, pt = self.read_file_bytes(user_id, file_id)
        if len(pt) > 1800:
            raise VaultError(
                "This file is larger than direct QR code capacity (~1.8 KB raw). Switch to Share Link QR instead.",
                status_code=413,
                code="qr_too_large",
            )
        salt = secrets.token_bytes(16)
        iv = secrets.token_bytes(12)
        kdf = PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=salt, iterations=100_000)
        key = kdf.derive(pw.encode("utf-8"))
        ct = AESGCM(key).encrypt(iv, pt, None)
        def b64u(b: bytes) -> str:
            return base64.urlsafe_b64encode(b).decode("ascii").rstrip("=")
        payload = json.dumps(
            {
                "v": 1,
                "name": meta["name"],
                "type": meta["mime_type"],
                "salt": b64u(salt),
                "iv": b64u(iv),
                "data": b64u(ct),
            },
            separators=(",", ":"),
        )
        if len(payload.encode("utf-8")) > 2953:
            raise VaultError(
                "Encrypted QR payload exceeds QR capacity (2,953 bytes). Switch to Share Link QR instead.",
                status_code=413,
                code="qr_too_large",
            )
        return payload
