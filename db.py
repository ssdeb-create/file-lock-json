from __future__ import annotations

import os
import sqlite3
import ssl
import threading
import time
import urllib.parse
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Iterator

try:
    import psycopg
    from psycopg.rows import dict_row
    HAS_PSYCOPG = True
except Exception:
    psycopg = None  # type: ignore[assignment]
    dict_row = None  # type: ignore[assignment]
    HAS_PSYCOPG = False

try:
    import pg8000.dbapi as pg8000_dbapi
    HAS_PG8000 = True
except Exception:
    pg8000_dbapi = None  # type: ignore[assignment]
    HAS_PG8000 = False


def load_local_env_files(app_dir: Path) -> None:
    """Loads .env and .env.local into os.environ without overriding already-set environment variables."""
    for fname in (".env", ".env.local"):
        fpath = app_dir / fname
        if not fpath.is_file():
            continue
        try:
            for raw_line in fpath.read_text(encoding="utf-8").splitlines():
                line = raw_line.strip()
                if not line or line.startswith("#"):
                    continue
                if line.startswith("export "):
                    line = line[7:].strip()
                if "=" not in line:
                    continue
                key, val = line.split("=", 1)
                key = key.strip()
                val = val.strip()
                if not key:
                    continue
                if len(val) >= 2 and ((val[0] == val[-1] == '"') or (val[0] == val[-1] == "'")):
                    val = val[1:-1]
                os.environ.setdefault(key, val)
        except OSError:
            pass


def _resolve_database_url() -> str:
    for key in ("DATABASE_URL", "LFC_DATABASE_URL"):
        val = os.environ.get(key, "").strip()
        if val:
            if val.startswith("postgres://"):
                return "postgresql://" + val[len("postgres://"):]
            return val
    return ""


class Database:
    """Unified PostgreSQL (Neon) and SQLite database adapter with automatic schema init."""

    def __init__(self, app_dir: Path, database_url: str | None = None, sqlite_path: Path | None = None) -> None:
        self.app_dir = app_dir
        if database_url is None:
            load_local_env_files(app_dir)
        self.database_url = (database_url if database_url is not None else _resolve_database_url()).strip()
        if self.database_url:
            if not HAS_PSYCOPG and not HAS_PG8000:
                raise RuntimeError("psycopg[binary] or pg8000 is required when DATABASE_URL is configured.")
            self.backend = "postgres"
            self.sqlite_path = None
        else:
            self.backend = "sqlite"
            env_sqlite = os.environ.get("LFC_SQLITE_PATH", "").strip()
            self.sqlite_path = sqlite_path or (Path(env_sqlite) if env_sqlite else (app_dir / "local_studio.db"))
        self._sqlite_lock = threading.RLock()
        self._pg_pool_max = max(1, min(16, int(os.environ.get("LFC_PG_POOL_MAX", "4"))))
        self._pg_pool_cond = threading.Condition()
        self._pg_idle: list[tuple[Any, float]] = []
        self._pg_total = 0
        self._closing = False
        self._pg_stats = threading.local()
        self._init_lock = threading.Lock()
        self._initialized = False
        self._sqlite_wal_set = False

    def _adapt_sql(self, sql: str) -> str:
        if self.backend == "postgres":
            return sql.replace("?", "%s")
        return sql

    def _connect_pg(self):
        if HAS_PSYCOPG and psycopg is not None:
            return psycopg.connect(
                self.database_url,
                connect_timeout=15,
                row_factory=dict_row,
                autocommit=False,
            )
        assert pg8000_dbapi is not None
        parsed = urllib.parse.urlparse(self.database_url)
        q = urllib.parse.parse_qs(parsed.query)
        sslmode = (q.get("sslmode", ["require"])[0] or "require").strip().lower()
        ssl_ctx = None if sslmode == "disable" else ssl.create_default_context()
        return pg8000_dbapi.connect(
            user=urllib.parse.unquote(parsed.username or ""),
            password=urllib.parse.unquote(parsed.password or ""),
            host=parsed.hostname or "localhost",
            port=parsed.port or 5432,
            database=urllib.parse.unquote((parsed.path or "/neondb").lstrip("/") or "neondb"),
            ssl_context=ssl_ctx,
            timeout=15,
        )

    def _connect_sqlite(self) -> sqlite3.Connection:
        assert self.sqlite_path is not None
        self.sqlite_path.parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(str(self.sqlite_path), timeout=30.0, check_same_thread=False)
        try:
            conn.row_factory = sqlite3.Row
            conn.execute("PRAGMA foreign_keys = ON")
            conn.execute("PRAGMA synchronous = NORMAL")
            if not self._sqlite_wal_set:
                conn.execute("PRAGMA journal_mode = WAL")
                self._sqlite_wal_set = True
        except Exception:
            conn.close()
            raise
        return conn

    @staticmethod
    def _is_pg_conn_broken(conn: Any) -> bool:
        return bool(getattr(conn, "closed", False) or getattr(conn, "broken", False))

    @staticmethod
    def _is_pg_disconnect_error(exc: Exception) -> bool:
        disconnect_types: list[type[BaseException]] = [OSError, ConnectionError, BrokenPipeError]
        if HAS_PSYCOPG and psycopg is not None:
            disconnect_types.extend([psycopg.OperationalError, psycopg.InterfaceError])
        if HAS_PG8000 and pg8000_dbapi is not None:
            disconnect_types.extend([pg8000_dbapi.OperationalError, pg8000_dbapi.InterfaceError])
        return isinstance(exc, tuple(disconnect_types))

    @classmethod
    def _is_retryable_pg_error(cls, exc: Exception) -> bool:
        if not cls._is_pg_disconnect_error(exc):
            return False
        sqlstate = getattr(exc, "sqlstate", None)
        return sqlstate in (None, "57P01", "57P02", "57P03", "08000", "08003", "08006")

    def get_last_pg_stats(self) -> dict[str, Any]:
        stats = getattr(self._pg_stats, "last", None)
        return dict(stats) if isinstance(stats, dict) else {}

    def close_pool(self) -> None:
        with self._pg_pool_cond:
            self._closing = True
            idle = list(self._pg_idle)
            self._pg_idle.clear()
            self._pg_total = max(0, self._pg_total - len(idle))
            self._pg_pool_cond.notify_all()
        for conn, _ in idle:
            try:
                conn.close()
            except Exception:
                pass

    def _checkout_pg_conn(self) -> tuple[Any, bool]:
        t0 = time.perf_counter()
        deadline = time.monotonic() + 15.0
        with self._pg_pool_cond:
            while True:
                while self._pg_idle:
                    conn, last_used = self._pg_idle.pop()
                    if self._is_pg_conn_broken(conn):
                        self._pg_total = max(0, self._pg_total - 1)
                        try:
                            conn.close()
                        except Exception:
                            pass
                        continue
                    self._pg_stats.last = {
                        "reused": True,
                        "acquire_ms": (time.perf_counter() - t0) * 1000.0,
                        "idle_s": max(0.0, time.monotonic() - last_used),
                    }
                    return conn, True
                if self._pg_total < self._pg_pool_max:
                    self._pg_total += 1
                    break
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise TimeoutError("Timed out waiting for a PostgreSQL connection from the pool.")
                self._pg_pool_cond.wait(timeout=remaining)

        last_exc: Exception | None = None
        returned_conn = False
        try:
            for attempt in range(2):
                try:
                    conn = self._connect_pg()
                    self._pg_stats.last = {
                        "reused": False,
                        "acquire_ms": (time.perf_counter() - t0) * 1000.0,
                        "idle_s": 0.0,
                    }
                    returned_conn = True
                    return conn, False
                except Exception as exc:
                    last_exc = exc
                    if attempt == 0:
                        time.sleep(0.35)
        finally:
            if not returned_conn:
                with self._pg_pool_cond:
                    self._pg_total = max(0, self._pg_total - 1)
                    self._pg_pool_cond.notify()
        assert last_exc is not None
        raise last_exc

    def _checkin_pg_conn(self, conn: Any, discard: bool = False) -> None:
        if discard or self._closing or self._is_pg_conn_broken(conn):
            try:
                conn.close()
            except Exception:
                pass
            with self._pg_pool_cond:
                self._pg_total = max(0, self._pg_total - 1)
                self._pg_pool_cond.notify()
            return
        with self._pg_pool_cond:
            if self._closing:
                self._pg_total = max(0, self._pg_total - 1)
                self._pg_pool_cond.notify()
            else:
                self._pg_idle.append((conn, time.monotonic()))
                self._pg_pool_cond.notify()
                return
        try:
            conn.close()
        except Exception:
            pass

    def _run_pg_with_retry(self, fn, allow_retry_after_commit: bool = False):
        max_attempts = max(2, self._pg_pool_max + 1)
        for attempt in range(max_attempts):
            conn, was_reused = self._checkout_pg_conn()
            discard = False
            in_commit = False
            try:
                result = fn(conn)
                in_commit = True
                conn.commit()
                return result
            except BaseException as exc:
                try:
                    conn.rollback()
                except Exception:
                    discard = True
                if not isinstance(exc, Exception) or self._is_pg_conn_broken(conn) or self._is_pg_disconnect_error(exc):
                    discard = True
                can_retry = (
                    isinstance(exc, Exception)
                    and attempt < (max_attempts - 1)
                    and was_reused
                    and self._is_retryable_pg_error(exc)
                    and (allow_retry_after_commit or not in_commit)
                )
                if can_retry:
                    continue
                raise
            finally:
                self._checkin_pg_conn(conn, discard=discard)

    @contextmanager
    def connection(self) -> Iterator[Any]:
        if self.backend == "postgres":
            max_attempts = max(2, self._pg_pool_max + 1)
            conn = None
            for attempt in range(max_attempts):
                cand, was_reused = self._checkout_pg_conn()
                if not was_reused:
                    conn = cand
                    break
                # Probe reused connection before yielding to caller (absorbs Neon scale-to-zero sleeps)
                try:
                    pcur = cand.cursor()
                    pcur.execute("SELECT 1")
                    pcur.fetchone()
                    pcur.close()
                    cand.rollback()
                    conn = cand
                    break
                except Exception as exc:
                    self._checkin_pg_conn(cand, discard=True)
                    if attempt >= (max_attempts - 1) or not self._is_retryable_pg_error(exc):
                        raise
            assert conn is not None
            discard = False
            try:
                yield conn
                conn.commit()
            except Exception as exc:
                try:
                    conn.rollback()
                except Exception:
                    discard = True
                if self._is_pg_conn_broken(conn) or self._is_pg_disconnect_error(exc):
                    discard = True
                raise
            finally:
                self._checkin_pg_conn(conn, discard=discard)
        else:
            with self._sqlite_lock:
                conn = self._connect_sqlite()
                try:
                    yield conn
                    conn.commit()
                except Exception:
                    try:
                        conn.rollback()
                    except Exception:
                        pass
                    raise
                finally:
                    conn.close()

    def init_schema(self) -> None:
        if self._initialized:
            return
        with self._init_lock:
            if self._initialized:
                return
            blob_type = "BYTEA" if self.backend == "postgres" else "BLOB"
            bool_type = "BOOLEAN" if self.backend == "postgres" else "INTEGER"
            bool_false = "FALSE" if self.backend == "postgres" else "0"
            bool_true = "TRUE" if self.backend == "postgres" else "1"
            bigint_type = "BIGINT" if self.backend == "postgres" else "INTEGER"
            double_type = "DOUBLE PRECISION" if self.backend == "postgres" else "REAL"

            statements = [
                f"""
                CREATE TABLE IF NOT EXISTS users (
                    id TEXT PRIMARY KEY,
                    email TEXT UNIQUE NOT NULL,
                    password_hash TEXT NOT NULL,
                    password_enc {blob_type},
                    is_verified {bool_type} NOT NULL DEFAULT {bool_false},
                    verified_at {double_type},
                    two_factor_enabled {bool_type} NOT NULL DEFAULT {bool_false},
                    two_factor_enabled_at {double_type},
                    two_factor_setup_pending {bool_type} NOT NULL DEFAULT {bool_false},
                    recovery_email_enc {blob_type},
                    totp_secret_enc {blob_type},
                    last_totp_step {bigint_type},
                    pending_recovery_email_enc {blob_type},
                    created_at {double_type} NOT NULL,
                    updated_at {double_type} NOT NULL
                )
                """,
                f"""
                CREATE TABLE IF NOT EXISTS password_resets (
                    id TEXT PRIMARY KEY,
                    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                    email TEXT NOT NULL,
                    code_hash TEXT NOT NULL,
                    token_hash TEXT NOT NULL,
                    attempts INTEGER NOT NULL DEFAULT 0,
                    verified_at {double_type},
                    grant_token_hash TEXT,
                    expires_at {double_type} NOT NULL,
                    consumed_at {double_type},
                    created_at {double_type} NOT NULL
                )
                """,
                "CREATE INDEX IF NOT EXISTS idx_password_resets_email ON password_resets(email)",
                "CREATE INDEX IF NOT EXISTS idx_password_resets_token ON password_resets(token_hash)",
                "CREATE INDEX IF NOT EXISTS idx_password_resets_exp ON password_resets(expires_at)",
                f"""
                CREATE TABLE IF NOT EXISTS two_factor_challenges (
                    id TEXT PRIMARY KEY,
                    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                    purpose TEXT NOT NULL,
                    email_target_enc {blob_type} NOT NULL,
                    totp_secret_enc {blob_type},
                    email_code_hash TEXT NOT NULL,
                    attempts INTEGER NOT NULL DEFAULT 0,
                    verified_at {double_type},
                    grant_token_hash TEXT,
                    expires_at {double_type} NOT NULL,
                    consumed_at {double_type},
                    created_at {double_type} NOT NULL
                )
                """,
                "CREATE INDEX IF NOT EXISTS idx_2fa_challenges_user ON two_factor_challenges(user_id)",
                "CREATE INDEX IF NOT EXISTS idx_2fa_challenges_exp ON two_factor_challenges(expires_at)",
                "CREATE INDEX IF NOT EXISTS idx_2fa_challenges_grant ON two_factor_challenges(grant_token_hash)",
                f"""
                CREATE TABLE IF NOT EXISTS trusted_devices (
                    id TEXT PRIMARY KEY,
                    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                    token_hash TEXT UNIQUE NOT NULL,
                    label TEXT NOT NULL DEFAULT '',
                    created_at {double_type} NOT NULL,
                    last_used_at {double_type} NOT NULL,
                    expires_at {double_type} NOT NULL
                )
                """,
                "CREATE INDEX IF NOT EXISTS idx_trusted_devices_user ON trusted_devices(user_id)",
                "CREATE INDEX IF NOT EXISTS idx_trusted_devices_exp ON trusted_devices(expires_at)",
                f"""
                CREATE TABLE IF NOT EXISTS email_verifications (
                    id TEXT PRIMARY KEY,
                    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                    email TEXT NOT NULL,
                    code_hash TEXT NOT NULL,
                    token_hash TEXT NOT NULL,
                    attempts INTEGER NOT NULL DEFAULT 0,
                    expires_at {double_type} NOT NULL,
                    consumed_at {double_type},
                    created_at {double_type} NOT NULL
                )
                """,
                "CREATE INDEX IF NOT EXISTS idx_email_verifications_email ON email_verifications(email)",
                "CREATE INDEX IF NOT EXISTS idx_email_verifications_token ON email_verifications(token_hash)",
                f"""
                CREATE TABLE IF NOT EXISTS auth_sessions (
                    id TEXT PRIMARY KEY,
                    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                    token_hash TEXT UNIQUE NOT NULL,
                    created_at {double_type} NOT NULL,
                    last_seen_at {double_type} NOT NULL,
                    expires_at {double_type} NOT NULL
                )
                """,
                "CREATE INDEX IF NOT EXISTS idx_auth_sessions_user ON auth_sessions(user_id)",
                "CREATE INDEX IF NOT EXISTS idx_auth_sessions_exp ON auth_sessions(expires_at)",
                f"""
                CREATE TABLE IF NOT EXISTS task_history (
                    id TEXT PRIMARY KEY,
                    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                    job_title TEXT NOT NULL,
                    mode TEXT NOT NULL,
                    input_filenames_json TEXT NOT NULL,
                    output_filenames_json TEXT NOT NULL,
                    summary TEXT NOT NULL,
                    created_at {double_type} NOT NULL,
                    expires_at {double_type} NOT NULL
                )
                """,
                "CREATE INDEX IF NOT EXISTS idx_task_history_user_created ON task_history(user_id, created_at DESC)",
                "CREATE INDEX IF NOT EXISTS idx_task_history_exp ON task_history(expires_at)",
                f"""
                CREATE TABLE IF NOT EXISTS retained_files (
                    id TEXT PRIMARY KEY,
                    task_id TEXT NOT NULL REFERENCES task_history(id) ON DELETE CASCADE,
                    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                    output_filename TEXT NOT NULL,
                    original_filename TEXT NOT NULL,
                    original_bytes {bigint_type} NOT NULL,
                    output_bytes {bigint_type} NOT NULL,
                    note TEXT NOT NULL,
                    nonce {blob_type} NOT NULL,
                    encrypted_blob {blob_type} NOT NULL,
                    created_at {double_type} NOT NULL,
                    expires_at {double_type} NOT NULL
                )
                """,
                "CREATE INDEX IF NOT EXISTS idx_retained_files_task ON retained_files(task_id)",
                "CREATE INDEX IF NOT EXISTS idx_retained_files_user_exp ON retained_files(user_id, expires_at)",
                "CREATE INDEX IF NOT EXISTS idx_retained_files_exp ON retained_files(expires_at)",
                f"""
                CREATE TABLE IF NOT EXISTS share_links (
                    id TEXT PRIMARY KEY,
                    token_hash TEXT UNIQUE NOT NULL,
                    file_id TEXT NOT NULL REFERENCES retained_files(id) ON DELETE CASCADE,
                    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                    created_at {double_type} NOT NULL,
                    expires_at {double_type} NOT NULL,
                    revoked {bool_type} NOT NULL DEFAULT {bool_false}
                )
                """,
                "CREATE INDEX IF NOT EXISTS idx_share_links_file ON share_links(file_id)",
                "CREATE INDEX IF NOT EXISTS idx_share_links_exp ON share_links(expires_at)",
                f"""
                CREATE TABLE IF NOT EXISTS vault_folders (
                    id TEXT PRIMARY KEY,
                    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                    name TEXT NOT NULL,
                    description TEXT NOT NULL DEFAULT '',
                    color TEXT NOT NULL DEFAULT 'sage',
                    created_by_ai {bool_type} NOT NULL DEFAULT {bool_false},
                    parent_id TEXT REFERENCES vault_folders(id) ON DELETE CASCADE,
                    created_at {double_type} NOT NULL,
                    updated_at {double_type} NOT NULL
                )
                """,
                "CREATE UNIQUE INDEX IF NOT EXISTS idx_vault_folders_user_name ON vault_folders(user_id, LOWER(name))",
                "CREATE INDEX IF NOT EXISTS idx_vault_folders_user ON vault_folders(user_id)",
                f"""
                CREATE TABLE IF NOT EXISTS vault_files (
                    id TEXT PRIMARY KEY,
                    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                    folder_id TEXT REFERENCES vault_folders(id) ON DELETE SET NULL,
                    name TEXT NOT NULL,
                    mime_type TEXT NOT NULL DEFAULT 'application/octet-stream',
                    size {bigint_type} NOT NULL DEFAULT 0,
                    storage_backend TEXT NOT NULL DEFAULT 'db',
                    storage_key TEXT,
                    nonce {blob_type} NOT NULL,
                    encrypted_blob {blob_type} NOT NULL,
                    summary TEXT NOT NULL DEFAULT '',
                    key_points_json TEXT NOT NULL DEFAULT '[]',
                    tags_json TEXT NOT NULL DEFAULT '[]',
                    starred {bool_type} NOT NULL DEFAULT {bool_false},
                    trashed {bool_type} NOT NULL DEFAULT {bool_false},
                    trashed_at {double_type},
                    content_hash TEXT,
                    duplicate_of TEXT REFERENCES vault_files(id) ON DELETE SET NULL,
                    source TEXT NOT NULL DEFAULT 'upload',
                    created_at {double_type} NOT NULL,
                    updated_at {double_type} NOT NULL
                )
                """,
                "CREATE INDEX IF NOT EXISTS idx_vault_files_user_folder ON vault_files(user_id, folder_id)",
                "CREATE INDEX IF NOT EXISTS idx_vault_files_user_hash ON vault_files(user_id, content_hash)",
                "CREATE INDEX IF NOT EXISTS idx_vault_files_user_trashed ON vault_files(user_id, trashed)",
                "CREATE INDEX IF NOT EXISTS idx_vault_files_user_created ON vault_files(user_id, created_at DESC)",
                f"""
                CREATE TABLE IF NOT EXISTS vault_sort_events (
                    id TEXT PRIMARY KEY,
                    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                    file_id TEXT REFERENCES vault_files(id) ON DELETE CASCADE,
                    file_name TEXT NOT NULL,
                    folder_id TEXT REFERENCES vault_folders(id) ON DELETE SET NULL,
                    folder_name TEXT NOT NULL,
                    previous_folder_id TEXT,
                    reason TEXT NOT NULL DEFAULT '',
                    confidence {double_type},
                    created_folder {bool_type} NOT NULL DEFAULT {bool_false},
                    undone {bool_type} NOT NULL DEFAULT {bool_false},
                    created_at {double_type} NOT NULL
                )
                """,
                "CREATE INDEX IF NOT EXISTS idx_vault_sort_events_user_created ON vault_sort_events(user_id, created_at DESC)",
                f"""
                CREATE TABLE IF NOT EXISTS vault_share_links (
                    id TEXT PRIMARY KEY,
                    token_hash TEXT UNIQUE NOT NULL,
                    vault_file_id TEXT NOT NULL REFERENCES vault_files(id) ON DELETE CASCADE,
                    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                    created_at {double_type} NOT NULL,
                    expires_at {double_type} NOT NULL,
                    revoked {bool_type} NOT NULL DEFAULT {bool_false}
                )
                """,
                "CREATE INDEX IF NOT EXISTS idx_vault_share_links_file ON vault_share_links(vault_file_id)",
                "CREATE INDEX IF NOT EXISTS idx_vault_share_links_exp ON vault_share_links(expires_at)",
                f"""
                CREATE TABLE IF NOT EXISTS mcp_tokens (
                    id TEXT PRIMARY KEY,
                    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                    label TEXT NOT NULL,
                    token_prefix TEXT NOT NULL,
                    token_hash TEXT UNIQUE NOT NULL,
                    created_at {double_type} NOT NULL,
                    last_used_at {double_type},
                    expires_at {double_type},
                    revoked {bool_type} NOT NULL DEFAULT {bool_false}
                )
                """,
                "CREATE INDEX IF NOT EXISTS idx_mcp_tokens_user ON mcp_tokens(user_id)",
                f"""
                CREATE TABLE IF NOT EXISTS mcp_upload_jtis (
                    jti TEXT PRIMARY KEY,
                    expires_at {double_type} NOT NULL
                )
                """,
                "CREATE INDEX IF NOT EXISTS idx_mcp_upload_jtis_exp ON mcp_upload_jtis(expires_at)",
                f"""
                CREATE TABLE IF NOT EXISTS oauth_clients (
                    client_id TEXT PRIMARY KEY,
                    client_name TEXT NOT NULL,
                    redirect_uris_json TEXT NOT NULL,
                    auth_method TEXT NOT NULL DEFAULT 'none',
                    client_secret_hash TEXT,
                    created_at {double_type} NOT NULL
                )
                """,
                f"""
                CREATE TABLE IF NOT EXISTS oauth_codes (
                    code_hash TEXT PRIMARY KEY,
                    client_id TEXT NOT NULL REFERENCES oauth_clients(client_id) ON DELETE CASCADE,
                    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                    redirect_uri TEXT NOT NULL,
                    code_challenge TEXT NOT NULL,
                    scope TEXT NOT NULL DEFAULT 'mcp',
                    resource TEXT,
                    expires_at {double_type} NOT NULL,
                    used {bool_type} NOT NULL DEFAULT {bool_false}
                )
                """,
                "CREATE INDEX IF NOT EXISTS idx_oauth_codes_exp ON oauth_codes(expires_at)",
                f"""
                CREATE TABLE IF NOT EXISTS oauth_refresh_tokens (
                    token_hash TEXT PRIMARY KEY,
                    client_id TEXT NOT NULL REFERENCES oauth_clients(client_id) ON DELETE CASCADE,
                    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                    mcp_token_id TEXT NOT NULL REFERENCES mcp_tokens(id) ON DELETE CASCADE,
                    scope TEXT NOT NULL DEFAULT 'mcp',
                    created_at {double_type} NOT NULL,
                    expires_at {double_type} NOT NULL,
                    revoked {bool_type} NOT NULL DEFAULT {bool_false}
                )
                """,
                "CREATE INDEX IF NOT EXISTS idx_oauth_rt_exp ON oauth_refresh_tokens(expires_at)",
                f"""
                CREATE TABLE IF NOT EXISTS backup_settings (
                    user_id TEXT PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
                    enabled {bool_type} NOT NULL DEFAULT {bool_false},
                    schedule_mode TEXT NOT NULL DEFAULT 'daily',
                    schedule_time TEXT NOT NULL DEFAULT '23:45',
                    interval_hours INTEGER NOT NULL DEFAULT 24,
                    days_of_week_json TEXT NOT NULL DEFAULT '[0,1,2,3,4,5,6]',
                    use_mcp {bool_type} NOT NULL DEFAULT {bool_true},
                    mcp_sort_use_ocr {bool_type} NOT NULL DEFAULT {bool_true},
                    mcp_sort_use_ai {bool_type} NOT NULL DEFAULT {bool_false},
                    remote_root_folder TEXT NOT NULL DEFAULT 'DailyBackup',
                    folder_layout TEXT NOT NULL DEFAULT 'domain/date',
                    date_match_mode TEXT NOT NULL DEFAULT 'Both',
                    max_file_size_mb INTEGER NOT NULL DEFAULT 500,
                    source_folders_json TEXT NOT NULL DEFAULT '["AUTO_DOCUMENTS","AUTO_PICTURES","AUTO_DOWNLOADS"]',
                    mobile_categories_json TEXT NOT NULL DEFAULT '["photos","documents","downloads"]',
                    platform_overrides_json TEXT NOT NULL DEFAULT '{{}}',
                    updated_at {double_type} NOT NULL
                )
                """,
                f"""
                CREATE TABLE IF NOT EXISTS backup_drive_connections (
                    user_id TEXT PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
                    expected_email TEXT NOT NULL,
                    drive_email TEXT NOT NULL,
                    scope TEXT NOT NULL,
                    access_token_enc {blob_type} NOT NULL,
                    refresh_token_enc {blob_type},
                    token_expires_at {double_type},
                    connected_at {double_type} NOT NULL,
                    updated_at {double_type} NOT NULL
                )
                """,
                f"""
                CREATE TABLE IF NOT EXISTS backup_drive_oauth_states (
                    state_hash TEXT PRIMARY KEY,
                    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                    expected_email TEXT NOT NULL,
                    redirect_uri TEXT NOT NULL,
                    return_url TEXT NOT NULL DEFAULT '',
                    expires_at {double_type} NOT NULL,
                    used {bool_type} NOT NULL DEFAULT {bool_false},
                    created_at {double_type} NOT NULL
                )
                """,
                "CREATE INDEX IF NOT EXISTS idx_backup_oauth_states_exp ON backup_drive_oauth_states(expires_at)",
                f"""
                CREATE TABLE IF NOT EXISTS backup_runs (
                    id TEXT PRIMARY KEY,
                    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                    device_type TEXT NOT NULL,
                    platform TEXT NOT NULL,
                    status TEXT NOT NULL,
                    file_count INTEGER NOT NULL DEFAULT 0,
                    skipped_count INTEGER NOT NULL DEFAULT 0,
                    use_mcp {bool_type} NOT NULL DEFAULT {bool_true},
                    folder_layout TEXT NOT NULL DEFAULT 'domain/date',
                    remote_summary TEXT NOT NULL DEFAULT '',
                    error_message TEXT NOT NULL DEFAULT '',
                    started_at {double_type} NOT NULL,
                    finished_at {double_type},
                    created_at {double_type} NOT NULL,
                    updated_at {double_type} NOT NULL
                )
                """,
                "CREATE INDEX IF NOT EXISTS idx_backup_runs_user_created ON backup_runs(user_id, created_at DESC)",
                "CREATE INDEX IF NOT EXISTS idx_backup_runs_user_device ON backup_runs(user_id, device_type, created_at DESC)",
                f"""
                CREATE TABLE IF NOT EXISTS backup_device_tokens (
                    id TEXT PRIMARY KEY,
                    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                    label TEXT NOT NULL,
                    device_type TEXT NOT NULL,
                    token_prefix TEXT NOT NULL,
                    token_hash TEXT UNIQUE NOT NULL,
                    created_at {double_type} NOT NULL,
                    last_used_at {double_type},
                    expires_at {double_type},
                    revoked {bool_type} NOT NULL DEFAULT {bool_false}
                )
                """,
                "CREATE INDEX IF NOT EXISTS idx_backup_device_tokens_user ON backup_device_tokens(user_id)",
            ]

            with self.connection() as conn:
                cur = conn.cursor()
                if self.backend == "postgres":
                    cur.execute("SELECT pg_advisory_xact_lock(8421077)")
                for stmt in statements:
                    cur.execute(stmt)
                # Safe additive migrations
                if self.backend == "postgres":
                    cur.execute("ALTER TABLE vault_files ADD COLUMN IF NOT EXISTS cached_excerpt_enc BYTEA")
                    cur.execute("ALTER TABLE mcp_tokens ADD COLUMN IF NOT EXISTS expires_at DOUBLE PRECISION")
                    cur.execute("ALTER TABLE users ALTER COLUMN password_enc DROP NOT NULL")
                    cur.execute("UPDATE users SET password_enc = NULL WHERE password_enc IS NOT NULL")
                    cur.execute("ALTER TABLE users ADD COLUMN IF NOT EXISTS two_factor_enabled BOOLEAN NOT NULL DEFAULT FALSE")
                    cur.execute("ALTER TABLE users ADD COLUMN IF NOT EXISTS two_factor_enabled_at DOUBLE PRECISION")
                    cur.execute("ALTER TABLE users ADD COLUMN IF NOT EXISTS two_factor_setup_pending BOOLEAN NOT NULL DEFAULT FALSE")
                    cur.execute("ALTER TABLE users ADD COLUMN IF NOT EXISTS recovery_email_enc BYTEA")
                    cur.execute("ALTER TABLE users ADD COLUMN IF NOT EXISTS totp_secret_enc BYTEA")
                    cur.execute("ALTER TABLE users ADD COLUMN IF NOT EXISTS last_totp_step BIGINT")
                    cur.execute("ALTER TABLE users ADD COLUMN IF NOT EXISTS pending_recovery_email_enc BYTEA")
                    cur.execute("ALTER TABLE two_factor_challenges ADD COLUMN IF NOT EXISTS totp_secret_enc BYTEA")
                    cur.execute("ALTER TABLE password_resets ADD COLUMN IF NOT EXISTS verified_at DOUBLE PRECISION")
                    cur.execute("ALTER TABLE password_resets ADD COLUMN IF NOT EXISTS grant_token_hash TEXT")
                else:
                    cur.execute("PRAGMA table_info(vault_files)")
                    cols = {r[1] for r in cur.fetchall()}
                    if "cached_excerpt_enc" not in cols:
                        cur.execute("ALTER TABLE vault_files ADD COLUMN cached_excerpt_enc BLOB")
                    cur.execute("PRAGMA table_info(mcp_tokens)")
                    mcp_cols = {r[1] for r in cur.fetchall()}
                    if "expires_at" not in mcp_cols:
                        cur.execute("ALTER TABLE mcp_tokens ADD COLUMN expires_at REAL")
                    cur.execute("PRAGMA table_info(users)")
                    user_cols = {r[1] for r in cur.fetchall()}
                    for col_name, col_def in (
                        ("two_factor_enabled", "INTEGER NOT NULL DEFAULT 0"),
                        ("two_factor_enabled_at", "REAL"),
                        ("two_factor_setup_pending", "INTEGER NOT NULL DEFAULT 0"),
                        ("recovery_email_enc", "BLOB"),
                        ("totp_secret_enc", "BLOB"),
                        ("last_totp_step", "INTEGER"),
                        ("pending_recovery_email_enc", "BLOB"),
                    ):
                        if col_name not in user_cols:
                            cur.execute(f"ALTER TABLE users ADD COLUMN {col_name} {col_def}")
                    cur.execute("PRAGMA table_info(two_factor_challenges)")
                    ch_cols = {r[1] for r in cur.fetchall()}
                    if "totp_secret_enc" not in ch_cols:
                        cur.execute("ALTER TABLE two_factor_challenges ADD COLUMN totp_secret_enc BLOB")
                    cur.execute("PRAGMA table_info(password_resets)")
                    pr_cols = {r[1] for r in cur.fetchall()}
                    for col_name, col_def in (
                        ("verified_at", "REAL"),
                        ("grant_token_hash", "TEXT"),
                    ):
                        if col_name not in pr_cols:
                            cur.execute(f"ALTER TABLE password_resets ADD COLUMN {col_name} {col_def}")
                    cur.execute(
                        "UPDATE users SET password_enc = ? WHERE password_enc IS NOT NULL AND length(password_enc) > 0",
                        (b"",),
                    )
                # Create indexes on columns introduced by additive migrations after ALTER TABLE completes
                cur.execute("CREATE INDEX IF NOT EXISTS idx_mcp_tokens_exp ON mcp_tokens(expires_at)")
                cur.execute("CREATE INDEX IF NOT EXISTS idx_password_resets_grant ON password_resets(grant_token_hash)")
                cur.close()
            self._initialized = True

    def execute(self, sql: str, params: tuple[Any, ...] = ()) -> int:
        self.init_schema()
        q = self._adapt_sql(sql)

        def _op(conn: Any) -> int:
            cur = conn.cursor()
            cur.execute(q, params)
            rc = cur.rowcount
            cur.close()
            return rc

        if self.backend == "postgres":
            return self._run_pg_with_retry(_op, allow_retry_after_commit=False)
        with self.connection() as conn:
            return _op(conn)

    @staticmethod
    def _row_to_dict(cur: Any, row: Any) -> dict[str, Any]:
        if isinstance(row, dict):
            return dict(row)
        if hasattr(row, "keys"):
            return dict(row)
        cols = [d[0] for d in (cur.description or ())]
        return dict(zip(cols, row, strict=False))

    def fetchone(self, sql: str, params: tuple[Any, ...] = ()) -> dict[str, Any] | None:
        self.init_schema()
        q = self._adapt_sql(sql)

        def _op(conn: Any) -> dict[str, Any] | None:
            cur = conn.cursor()
            cur.execute(q, params)
            row = cur.fetchone()
            out = self._row_to_dict(cur, row) if row is not None else None
            cur.close()
            return out

        if self.backend == "postgres":
            return self._run_pg_with_retry(_op, allow_retry_after_commit=True)
        with self.connection() as conn:
            return _op(conn)

    def fetchall(self, sql: str, params: tuple[Any, ...] = ()) -> list[dict[str, Any]]:
        self.init_schema()
        q = self._adapt_sql(sql)

        def _op(conn: Any) -> list[dict[str, Any]]:
            cur = conn.cursor()
            cur.execute(q, params)
            rows = cur.fetchall()
            out = [self._row_to_dict(cur, r) for r in rows]
            cur.close()
            return out

        if self.backend == "postgres":
            return self._run_pg_with_retry(_op, allow_retry_after_commit=True)
        with self.connection() as conn:
            return _op(conn)

    @staticmethod
    def to_blob(data: bytes) -> Any:
        return bytes(data)

    @staticmethod
    def from_blob(val: Any) -> bytes:
        if isinstance(val, memoryview):
            return val.tobytes()
        if isinstance(val, (bytes, bytearray)):
            return bytes(val)
        return bytes(val)
