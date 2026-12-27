from __future__ import annotations

import json
import os
import re
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

from starlette.testclient import TestClient

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import app as app_mod  # noqa: E402
from auth_service import AuthRetentionService  # noqa: E402
from db import Database  # noqa: E402
from mailer import EmailService  # noqa: E402


class _FakeDisconnectError(Exception):
    sqlstate = None


class _FakeIntegrityError(Exception):
    sqlstate = "23505"


class _FakeCursor:
    def __init__(self, conn: _FakePgConn) -> None:
        self.conn = conn
        self.description = [("val",)]
        self.rowcount = 1
        self._row = None

    def execute(self, sql: str, params=()) -> None:
        self.conn.queries.append(sql)
        if self.conn.fail_on_execute is not None:
            exc = self.conn.fail_on_execute
            self.conn.fail_on_execute = None
            raise exc
        if self.conn.query_barrier is not None:
            self.conn.query_barrier.wait(timeout=2.0)
        self._row = {"val": self.conn.conn_id}

    def fetchone(self):
        return self._row

    def fetchall(self):
        return [self._row] if self._row is not None else []

    def close(self) -> None:
        pass


class _FakePgConn:
    def __init__(
        self,
        conn_id: int,
        fail_on_execute: Exception | None = None,
        fail_on_commit: Exception | None = None,
        query_barrier: threading.Barrier | None = None,
    ) -> None:
        self.conn_id = conn_id
        self.closed = False
        self.broken = False
        self.queries: list[str] = []
        self.fail_on_execute = fail_on_execute
        self.fail_on_commit = fail_on_commit
        self.query_barrier = query_barrier
        self.commits = 0
        self.rollbacks = 0

    def cursor(self) -> _FakeCursor:
        return _FakeCursor(self)

    def commit(self) -> None:
        if self.fail_on_commit is not None:
            exc = self.fail_on_commit
            self.fail_on_commit = None
            raise exc
        self.commits += 1

    def rollback(self) -> None:
        self.rollbacks += 1

    def close(self) -> None:
        self.closed = True


class Phase1PerfTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp_dir = Path(tempfile.mkdtemp(prefix="lfc_p1_"))
        self.sent_emails: list[dict[str, str]] = []
        self.db = Database(self.tmp_dir, database_url="", sqlite_path=self.tmp_dir / "test.db")
        self.mailer = EmailService(sink=lambda msg: self.sent_emails.append(msg))
        self.auth = AuthRetentionService(
            self.tmp_dir,
            self.db,
            self.mailer,
            master_secret="phase1-test-master-secret-key-32b!",
        )
        self._orig_db = app_mod.DB
        self._orig_mailer = app_mod.EMAIL_SERVICE
        self._orig_auth = app_mod.AUTH_SERVICE
        app_mod.DB = self.db
        app_mod.EMAIL_SERVICE = self.mailer
        app_mod.AUTH_SERVICE = self.auth
        app_mod._RATE_BUCKETS.clear()

        self.client = TestClient(app_mod.app, base_url="http://127.0.0.1:8765")
        self.client.__enter__()

    def tearDown(self) -> None:
        self.client.__exit__(None, None, None)
        app_mod.DB = self._orig_db
        app_mod.EMAIL_SERVICE = self._orig_mailer
        app_mod.AUTH_SERVICE = self._orig_auth
        for root, dirs, files in os.walk(self.tmp_dir, topdown=False):
            for f in files:
                try:
                    Path(root, f).unlink()
                except OSError:
                    pass
            for d in dirs:
                try:
                    Path(root, d).rmdir()
                except OSError:
                    pass
        try:
            self.tmp_dir.rmdir()
        except OSError:
            pass

    @staticmethod
    def _headers() -> dict[str, str]:
        return {"X-Requested-With": "LocalFileStudio"}

    def _register_and_verify(self, email: str, password: str) -> None:
        r = self.client.post("/api/auth/register", headers=self._headers(), json={"email": email, "password": password})
        self.assertEqual(r.status_code, 200, r.text)
        code = re.search(r"verification code is:\s*(\d{6})", self.sent_emails[-1]["text"]).group(1)
        r_ver = self.client.post("/api/auth/verify", headers=self._headers(), json={"email": email, "code": code})
        self.assertEqual(r_ver.status_code, 200, r_ver.text)

    def test_session_cache_hits_and_invalidations(self) -> None:
        email = "cacheuser@example.com"
        pw = "CacheUser!Pass2026#"
        old_pw2 = "CacheUser!Pass2027$"
        self._register_and_verify(email, pw)

        # Sign in and verify Server-Timing headers on login + status
        r_login = self.client.post("/api/auth/login", headers=self._headers(), json={"email": email, "password": pw})
        self.assertEqual(r_login.status_code, 200, r_login.text)
        self.assertIn("lookup;dur=", r_login.headers.get("server-timing", ""))
        self.assertIn("pbkdf2;dur=", r_login.headers.get("server-timing", ""))
        self.assertIn("session_insert;dur=", r_login.headers.get("server-timing", ""))
        self.assertIn("total;dur=", r_login.headers.get("server-timing", ""))

        tok = r_login.cookies.get(app_mod.AUTH_COOKIE_NAME)
        self.assertTrue(tok)

        # First lookup misses cache and populates it
        t1: dict[str, object] = {}
        u1 = self.auth.get_user_by_session(tok, timings=t1)
        self.assertIsNotNone(u1)
        self.assertEqual(t1.get("cache_hit"), 0)
        u1["email"] = "mutated@example.com"

        # Second lookup hits cache without touching DB and returns a fresh copy
        with mock.patch.object(self.db, "fetchone", side_effect=AssertionError("DB should not be hit")):
            t2: dict[str, object] = {}
            u2 = self.auth.get_user_by_session(tok, timings=t2)
            self.assertIsNotNone(u2)
            self.assertEqual(t2.get("cache_hit"), 1)
            self.assertEqual(u2["email"], email)

        r_status = self.client.get("/api/auth/status", headers=self._headers())
        self.assertEqual(r_status.status_code, 200)
        self.assertIn('cache;desc="hit"', r_status.headers.get("server-timing", ""))

        # Logout evicts cached entry immediately
        self.auth.logout_session(tok)
        self.assertIsNone(self.auth.get_user_by_session(tok))

        # New session is invalidated immediately by change_password
        r_login2 = self.client.post("/api/auth/login", headers=self._headers(), json={"email": email, "password": pw})
        tok2 = r_login2.cookies.get(app_mod.AUTH_COOKIE_NAME)
        self.assertIsNotNone(self.auth.get_user_by_session(tok2))  # warm cache
        _, tok3, _ = self.auth.change_password(u2["id"], pw, old_pw2)
        self.assertIsNone(self.auth.get_user_by_session(tok2))
        self.assertIsNotNone(self.auth.get_user_by_session(tok3))

    def test_list_user_history_skips_purge_and_filters_expired(self) -> None:
        email = "hist@example.com"
        pw = "HistUser!Pass2026#"
        self._register_and_verify(email, pw)
        user = self.db.fetchone("SELECT id FROM users WHERE email = ?", (email,))
        now = time.time()
        self.db.execute(
            "INSERT INTO task_history (id, user_id, job_title, mode, input_filenames_json, output_filenames_json, summary, created_at, expires_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
            ("t_live", user["id"], "Live", "convert", '["a.png"]', '["a.pdf"]', "ok", now, now + 3600),
        )
        self.db.execute(
            "INSERT INTO task_history (id, user_id, job_title, mode, input_filenames_json, output_filenames_json, summary, created_at, expires_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
            ("t_exp", user["id"], "Expired", "convert", '["b.png"]', '["b.pdf"]', "ok", now - 7200, now - 10),
        )
        with mock.patch.object(self.auth, "purge_expired", side_effect=AssertionError("purge_expired must not run here")):
            items = self.auth.list_user_history(user["id"])
        self.assertEqual([t["task_id"] for t in items], ["t_live"])

    def test_pg_pool_reuse_parallelism_and_retry(self) -> None:
        db = Database(self.tmp_dir, database_url="", sqlite_path=self.tmp_dir / "unused.db")
        db.backend = "postgres"
        db._initialized = True
        db._pg_pool_max = 2

        created: list[_FakePgConn] = []
        created_lock = threading.Lock()
        barrier = threading.Barrier(2)

        def make_conn():
            with created_lock:
                c = _FakePgConn(len(created) + 1)
                created.append(c)
                return c

        with mock.patch.object(db, "_connect_pg", side_effect=make_conn), mock.patch.object(
            Database, "_is_pg_disconnect_error", side_effect=lambda e: isinstance(e, _FakeDisconnectError)
        ):
            # 1. Reuse without SELECT 1
            r1 = db.fetchone("SELECT 1")
            s1 = db.get_last_pg_stats()
            self.assertEqual(r1["val"], 1)
            self.assertFalse(s1["reused"])

            r2 = db.fetchone("SELECT 2")
            s2 = db.get_last_pg_stats()
            self.assertEqual(r2["val"], 1)
            self.assertTrue(s2["reused"])
            self.assertEqual(created[0].queries, ["SELECT 1", "SELECT 2"])

            # 2. Parallel checkouts open 2 distinct connections concurrently
            created[0].query_barrier = barrier
            orig_make = make_conn

            def make_barrier_conn():
                c = orig_make()
                c.query_barrier = barrier
                return c

            with mock.patch.object(db, "_connect_pg", side_effect=make_barrier_conn):
                results: list[int] = []
                res_lock = threading.Lock()

                def worker():
                    out = db.fetchone("SELECT 42")
                    with res_lock:
                        results.append(out["val"])

                th1 = threading.Thread(target=worker)
                th2 = threading.Thread(target=worker)
                th1.start()
                th2.start()
                th1.join(timeout=3.0)
                th2.join(timeout=3.0)
                self.assertFalse(th1.is_alive() or th2.is_alive(), "Pool serialized concurrent queries!")
                self.assertEqual(sorted(results), [1, 2])

            # Clear barriers for retry checks
            for c in created:
                c.query_barrier = None

            # 3. Dropped reused connection is discarded and fetchone retries cleanly on another healthy conn
            failed_conn = db._pg_idle[-1][0]
            failed_conn.fail_on_execute = _FakeDisconnectError("drop")
            r3 = db.fetchone("SELECT 99")
            self.assertNotEqual(r3["val"], failed_conn.conn_id)
            self.assertTrue(failed_conn.closed)

            # 3b. When the only remaining idle connection also drops, pool opens a fresh connection
            only_conn = db._pg_idle[-1][0]
            self.assertEqual(len(db._pg_idle), 1)
            only_conn.fail_on_execute = _FakeDisconnectError("drop2")
            r3b = db.fetchone("SELECT 100")
            self.assertEqual(r3b["val"], 3)
            self.assertTrue(only_conn.closed)
            count_after_retry = len(created)

            # 4. Non-disconnect SQL error does NOT retry
            db._pg_idle[-1][0].fail_on_execute = _FakeIntegrityError("dup")
            with self.assertRaises(_FakeIntegrityError):
                db.execute("INSERT INTO x VALUES (1)")
            self.assertEqual(len(created), count_after_retry)

            # 5. Execute does NOT retry if error occurred during commit()
            db._pg_idle[-1][0].fail_on_commit = _FakeDisconnectError("commit drop")
            with self.assertRaises(_FakeDisconnectError):
                db.execute("INSERT INTO y VALUES (1)")
            self.assertEqual(len(created), count_after_retry)

            db.close_pool()

    def test_pg_pool_releases_slot_when_connect_fails(self) -> None:
        db = Database(self.tmp_dir, database_url="", sqlite_path=self.tmp_dir / "unused2.db")
        db.backend = "postgres"
        db._initialized = True
        db._pg_pool_max = 1

        with mock.patch.object(db, "_connect_pg", side_effect=RuntimeError("boom")), mock.patch("db.time.sleep"):
            with self.assertRaises(RuntimeError):
                db.fetchone("SELECT 1")
        self.assertEqual(db._pg_total, 0)

    def test_vercel_headers_split_static_and_dynamic(self) -> None:
        cfg = json.loads((ROOT / "vercel.json").read_text(encoding="utf-8"))
        headers = cfg["headers"]
        by_source = {entry["source"]: {h["key"]: h["value"] for h in entry["headers"]} for entry in headers}
        dynamic_src = r"/((?!static/|robots\.txt$|sitemap\.xml$|lock-file$|compress-pdf$|convert-pdf$).*)"
        seo_src = r"/(robots\.txt|sitemap\.xml|lock-file|compress-pdf|convert-pdf)"
        self.assertNotIn("Cache-Control", by_source["/(.*)"])
        self.assertNotIn("Pragma", by_source["/(.*)"])
        self.assertIn("no-store", by_source[dynamic_src]["Cache-Control"])
        self.assertEqual(by_source[dynamic_src]["Pragma"], "no-cache")
        self.assertIn("public, max-age=3600", by_source[seo_src]["Cache-Control"])
        self.assertIn("public, max-age=86400", by_source["/static/(.*)"]["Cache-Control"])

    def test_pg_connection_health_probe_and_s3_tls(self) -> None:
        from vault_storage import S3PathStyleClient

        db = Database(self.tmp_dir, database_url="", sqlite_path=self.tmp_dir / "unused_probe.db")
        db.backend = "postgres"
        db._initialized = True
        db._pg_pool_max = 2

        created: list[_FakePgConn] = []

        def make_conn():
            c = _FakePgConn(len(created) + 1)
            created.append(c)
            return c

        with mock.patch.object(db, "_connect_pg", side_effect=make_conn), mock.patch.object(
            Database, "_is_pg_disconnect_error", side_effect=lambda e: isinstance(e, _FakeDisconnectError)
        ):
            with db.connection() as c1:
                cur = c1.cursor()
                cur.execute("SELECT 11")
            self.assertEqual(len(created), 1)

            # Corrupt idle connection so pre-yield SELECT 1 health probe discards it and opens a fresh one
            created[0].fail_on_execute = _FakeDisconnectError("stale idle")
            with db.connection() as c2:
                self.assertEqual(c2.conn_id, 2)
                self.assertTrue(created[0].closed)
            db.close_pool()

        # Verify S3PathStyleClient uses isolated threading.local connections per worker thread
        s3 = S3PathStyleClient("https://example.invalid", "ak", "sk", "us-east-1", "bucket")
        conns_by_tid: dict[int, int] = {}
        c_lock = threading.Lock()
        barrier = threading.Barrier(2)

        def s3_worker():
            c = s3._get_conn()
            barrier.wait(timeout=2.0)
            with c_lock:
                conns_by_tid[threading.get_ident()] = id(c)

        t1 = threading.Thread(target=s3_worker)
        t2 = threading.Thread(target=s3_worker)
        t1.start()
        t2.start()
        t1.join(timeout=3.0)
        t2.join(timeout=3.0)
        self.assertEqual(len(set(conns_by_tid.values())), 2)
        for tid in (t1.ident, t2.ident):
            self.assertIsNotNone(tid)

    def test_zip_streaming_and_trashed_isolation(self) -> None:
        from vault_service import VaultError, VaultService
        from vault_storage import VaultStorageAdapter

        self.db.init_schema()
        vault = VaultService(
            self.db,
            self.auth._master_secret_bytes,
            storage=VaultStorageAdapter(s3_endpoint="", s3_access_key="", s3_secret_key="", db_backend="sqlite"),
        )
        orig_vault = app_mod.VAULT_SERVICE
        app_mod.VAULT_SERVICE = vault
        try:
            email = "zipstream@example.com"
            pw = "ZipStream!2026Strong"
            self._register_and_verify(email, pw)
            r_login = self.client.post("/api/auth/login", headers=self._headers(), json={"email": email, "password": pw})
            self.assertEqual(r_login.status_code, 200)
            uid = r_login.json()["user"]["id"]

            live_f = vault.ingest_file(uid, "live.txt", b"hello live", mime_type="text/plain", auto_sort=False)["file"]
            trash_f = vault.ingest_file(uid, "trashed.txt", b"secret trashed", mime_type="text/plain", auto_sort=False)["file"]
            vault.update_file(uid, trash_f["id"], trashed=True)

            # build_zip / api_vault_zip must exclude trashed files even if referenced by ID
            r_zip = self.client.post(
                "/api/vault/zip",
                headers=self._headers(),
                json={"file_ids": [live_f["id"]], "zip_name": "stream_out"},
            )
            self.assertEqual(r_zip.status_code, 200, r_zip.text)
            import io
            import zipfile
            with zipfile.ZipFile(io.BytesIO(r_zip.content), "r") as zf:
                self.assertEqual(zf.namelist(), ["live.txt"])

            with self.assertRaises(VaultError):
                vault.create_share_link(uid, trash_f["id"], 24)
            with self.assertRaises(VaultError):
                vault.build_zip(uid, file_ids=[trash_f["id"]])
        finally:
            app_mod.VAULT_SERVICE = orig_vault


if __name__ == "__main__":
    unittest.main(verbosity=2)
