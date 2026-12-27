from __future__ import annotations

import base64
import hashlib
import io
import json
import os
import secrets
import shutil
import tempfile
import time
import unittest
import zipfile
from pathlib import Path
from unittest import mock

import pymupdf
from PIL import Image
from starlette.testclient import TestClient

import sys

WEB_DIR = Path(__file__).resolve().parents[1]
if str(WEB_DIR) not in sys.path:
    sys.path.insert(0, str(WEB_DIR))

import app as web_app  # noqa: E402
import mcp_server  # noqa: E402
import remote_mcp  # noqa: E402
import scanner_bridge  # noqa: E402
from auth_service import AuthError, AuthRetentionService  # noqa: E402
from db import Database  # noqa: E402
from file_lock import lock_file_bytes, unlock_file_bytes  # noqa: E402
from lfc_core.jobs import convert_sync  # noqa: E402
from lfc_core.markdown import extract_docx_to_markdown, markdown_sync  # noqa: E402
from lfc_core.office import merge_docx_files  # noqa: E402
from lfc_core.security import get_client_ip  # noqa: E402
from mailer import EmailService  # noqa: E402
from vault_service import VaultError, VaultService  # noqa: E402
from vault_storage import VaultStorageAdapter  # noqa: E402


class _CaptureEmail(EmailService):
    def __init__(self) -> None:
        super().__init__()
        self.reset_urls: list[str] = []
        self.verify_codes: list[str] = []

    def is_configured(self) -> bool:
        return True

    def active_provider(self) -> str:
        return "mock"

    def send_verification_email(self, to_email: str, code: str, verify_url: str, expires_minutes: int = 30) -> None:
        self.verify_codes.append(code)

    def send_password_reset_email(self, to_email: str, code: str, reset_url: str, expires_minutes: int = 15) -> None:
        self.reset_urls.append(reset_url)

    def send_signup_confirmation_email(self, to_email: str, app_url: str) -> None:
        pass

    def send_password_changed_email(self, to_email: str, app_url: str) -> None:
        pass

    def send_file_share_email(self, to_email: str, sender_email: str, filename: str, share_url: str, expires_hours: int, note: str = "") -> None:
        pass


def _make_png() -> bytes:
    buf = io.BytesIO()
    Image.new("RGB", (64, 64), (30, 120, 90)).save(buf, format="PNG")
    return buf.getvalue()


def _make_docx(text: str, *, include_singleton_rel: bool = False) -> bytes:
    buf = io.BytesIO()
    rels_extra = ""
    if include_singleton_rel:
        rels_extra = '<Relationship Id="rId9" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles" Target="styles.xml"/>'
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr(
            "[Content_Types].xml",
            '<?xml version="1.0" encoding="UTF-8"?>'
            '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
            '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
            '<Default Extension="xml" ContentType="application/xml"/>'
            '<Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/>'
            '<Override PartName="/word/styles.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.styles+xml"/>'
            "</Types>",
        )
        zf.writestr(
            "_rels/.rels",
            '<?xml version="1.0" encoding="UTF-8"?>'
            '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
            '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/>'
            "</Relationships>",
        )
        zf.writestr(
            "word/_rels/document.xml.rels",
            '<?xml version="1.0" encoding="UTF-8"?>'
            f'<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">{rels_extra}</Relationships>',
        )
        zf.writestr("word/styles.xml", '<?xml version="1.0" encoding="UTF-8"?><w:styles xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"/>')
        zf.writestr(
            "word/document.xml",
            '<?xml version="1.0" encoding="UTF-8"?>'
            '<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">'
            "<w:body><w:p><w:r><w:rPr><w:b w:val=\"0\"/><w:i w:val=\"false\"/></w:rPr>"
            f"<w:t>{text}</w:t></w:r></w:p></w:body></w:document>",
        )
    return buf.getvalue()


class _FakeReq:
    def __init__(self, headers: dict[str, str], host: str = "10.0.0.1") -> None:
        self.headers = {k.lower(): v for k, v in headers.items()}
        self.client = type("C", (), {"host": host})()


class PostP3BugfixTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="lfc_p3fix_"))
        self.orig_db = web_app.DB
        self.orig_auth = web_app.AUTH_SERVICE
        self.orig_vault = web_app.VAULT_SERVICE
        self.orig_email = web_app.EMAIL_SERVICE
        self.orig_trust = web_app.TRUST_PROXY_IP
        self.orig_origins = set(web_app._ALLOWED_ORIGINS)
        self.email = _CaptureEmail()
        self.db = Database(self.tmp, database_url="", sqlite_path=self.tmp / "t.db")
        self.master_key = base64.urlsafe_b64encode(secrets.token_bytes(32)).decode("ascii")
        self.auth = AuthRetentionService(self.tmp, self.db, self.email, master_secret=self.master_key)
        self.vault = VaultService(
            self.db,
            self.auth._master_secret_bytes,
            storage=VaultStorageAdapter(s3_endpoint="", s3_access_key="", s3_secret_key="", db_backend="sqlite"),
        )
        web_app.DB = self.db
        web_app.AUTH_SERVICE = self.auth
        web_app.VAULT_SERVICE = self.vault
        web_app.EMAIL_SERVICE = self.email
        web_app._RATE_BUCKETS.clear()

    def tearDown(self) -> None:
        web_app.DB = self.orig_db
        web_app.AUTH_SERVICE = self.orig_auth
        web_app.VAULT_SERVICE = self.orig_vault
        web_app.EMAIL_SERVICE = self.orig_email
        web_app.TRUST_PROXY_IP = self.orig_trust
        web_app._ALLOWED_ORIGINS = self.orig_origins
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _create_verified_user(self, addr: str = "bugfix@example.com") -> tuple[dict, str]:
        pw = "SuperStrong!123456"
        self.auth.register_user(addr, pw, "https://file-lock-json.vercel.app")
        code = self.email.verify_codes[-1]
        user, sess_tok = self.auth.verify_email_code(addr, code, "https://file-lock-json.vercel.app")
        return user, sess_tok

    def test_dockerfile_copies_lfc_core_and_routes(self) -> None:
        df = (WEB_DIR / "Dockerfile").read_text(encoding="utf-8")
        self.assertIn("COPY --chown=appuser:appgrp lfc_core /app/lfc_core", df)
        self.assertIn("COPY --chown=appuser:appgrp routes /app/routes", df)

    def test_init_schema_migrates_legacy_mcp_tokens_without_expires_at(self) -> None:
        import sqlite3
        legacy_db_path = self.tmp / "legacy.db"
        conn = sqlite3.connect(str(legacy_db_path))
        conn.execute(
            """
            CREATE TABLE users (
                id TEXT PRIMARY KEY,
                email TEXT UNIQUE NOT NULL,
                password_hash TEXT NOT NULL,
                password_enc BLOB NOT NULL,
                is_verified INTEGER NOT NULL DEFAULT 0,
                verified_at REAL,
                created_at REAL NOT NULL,
                updated_at REAL NOT NULL
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE mcp_tokens (
                id TEXT PRIMARY KEY,
                user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                label TEXT NOT NULL,
                token_prefix TEXT NOT NULL,
                token_hash TEXT UNIQUE NOT NULL,
                created_at REAL NOT NULL,
                last_used_at REAL,
                revoked INTEGER NOT NULL DEFAULT 0
            )
            """
        )
        conn.commit()
        conn.close()
        migrated = Database(self.tmp, database_url="", sqlite_path=legacy_db_path)
        migrated.init_schema()
        self.assertIsNone(migrated.fetchone("SELECT id FROM mcp_tokens WHERE expires_at IS NOT NULL LIMIT 1"))
        self.assertIsNone(migrated.fetchone("SELECT id FROM password_resets LIMIT 1"))

    def test_purge_expired_preserves_active_oauth_refresh_tokens(self) -> None:
        user, _ = self._create_verified_user()
        now = time.time()
        self.db.execute(
            "INSERT INTO oauth_clients (client_id, client_name, redirect_uris_json, auth_method, client_secret_hash, created_at) "
            "VALUES (?, ?, ?, ?, ?, ?)",
            ("c1", "Test", json.dumps(["https://client.example/cb"]), "none", "", now),
        )
        # Access token expired 2h ago, refresh token still valid for 29 days
        self.db.execute(
            "INSERT INTO mcp_tokens (id, user_id, label, token_hash, token_prefix, created_at, expires_at, revoked) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            ("tok_keep", user["id"], "keep", "h_keep", "lfc_mcp_1", now - 7200, now - 3600, False),
        )
        self.db.execute(
            "INSERT INTO oauth_refresh_tokens (token_hash, client_id, user_id, mcp_token_id, scope, created_at, expires_at, revoked) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            ("rf_keep", "c1", user["id"], "tok_keep", "mcp", now - 7200, now + 86400, False),
        )
        # Revoked token should still be purged and cascade
        self.db.execute(
            "INSERT INTO mcp_tokens (id, user_id, label, token_hash, token_prefix, created_at, expires_at, revoked) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            ("tok_drop", user["id"], "drop", "h_drop", "lfc_mcp_2", now - 7200, now - 3600, True),
        )
        self.auth.purge_expired()
        self.assertIsNotNone(self.db.fetchone("SELECT id FROM mcp_tokens WHERE id = ?", ("tok_keep",)))
        self.assertIsNotNone(self.db.fetchone("SELECT token_hash FROM oauth_refresh_tokens WHERE token_hash = ?", ("rf_keep",)))
        self.assertIsNone(self.db.fetchone("SELECT id FROM mcp_tokens WHERE id = ?", ("tok_drop",)))

    def test_reset_url_uses_reset_password_path_and_atomic_attempt_cap(self) -> None:
        user, _ = self._create_verified_user("reset@example.com")
        self.auth.send_forgot_password("reset@example.com", "https://file-lock-json.vercel.app")
        self.assertTrue(self.email.reset_urls[-1].startswith("https://file-lock-json.vercel.app/reset-password?token="))
        # Exhaust 5 attempts
        for _ in range(5):
            with self.assertRaises(AuthError) as ctx:
                self.auth.reset_password(new_password="AnotherStrong!123456", raw_email="reset@example.com", raw_code="000000")
            self.assertEqual(ctx.exception.status_code, 400)
        with self.assertRaises(AuthError) as ctx:
            self.auth.reset_password(new_password="AnotherStrong!123456", raw_email="reset@example.com", raw_code="000000")
        self.assertEqual(ctx.exception.status_code, 429)
        self.assertEqual(user["email"], "reset@example.com")

    def test_update_file_dedups_trashed_column_and_empty_trash_s3_safety(self) -> None:
        user, _ = self._create_verified_user("vault@example.com")
        ing = self.vault.ingest_file(user["id"], "doc.txt", b"hello vault", auto_sort=False)
        fid = ing["file"]["id"]
        # Both restore_duplicate=True and trashed=False must not emit duplicate trashed column
        updated = self.vault.update_file(user["id"], fid, restore_duplicate=True, trashed=False)
        self.assertFalse(updated["trashed"])
        # Trashed file share/QR rejection
        self.vault.update_file(user["id"], fid, trashed=True)
        with self.assertRaises(VaultError):
            self.vault.get_file_row(user["id"], fid, include_trashed=False)
        with self.assertRaises(VaultError):
            self.vault.create_share_link(user["id"], fid, 24, verify_file=True)
        self.assertEqual(self.vault.empty_trash(user["id"]), 1)

    def test_oauth_token_requires_redirect_uri(self) -> None:
        user, _ = self._create_verified_user("oauth@example.com")
        now = time.time()
        verifier = "a" * 64
        challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
        self.db.execute(
            "INSERT INTO oauth_clients (client_id, client_name, redirect_uris_json, auth_method, client_secret_hash, created_at) "
            "VALUES (?, ?, ?, ?, ?, ?)",
            ("c_red", "Red", json.dumps(["https://client.example/cb"]), "none", "", now),
        )
        code = "lfc_code_" + "x" * 32
        self.db.execute(
            "INSERT INTO oauth_codes (code_hash, client_id, user_id, redirect_uri, code_challenge, scope, resource, expires_at, used) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (hashlib.sha256(code.encode()).hexdigest(), "c_red", user["id"], "https://client.example/cb", challenge, "mcp", "", now + 300, False),
        )
        with TestClient(web_app.app, base_url="http://127.0.0.1:8765") as client:
            resp = client.post(
                "/oauth/token",
                data={
                    "grant_type": "authorization_code",
                    "client_id": "c_red",
                    "code": code,
                    "code_verifier": verifier,
                    # redirect_uri intentionally omitted
                },
            )
            self.assertEqual(resp.status_code, 400)

    def test_vault_to_tool_and_resort_summarize_accept_upload_auth(self) -> None:
        user, sess_tok = self._create_verified_user("optb@example.com")
        up_tok, _ = self.auth.issue_upload_token(user["id"], ttl_seconds=600, session_token=sess_tok)
        ing = self.vault.ingest_file(user["id"], "card.png", _make_png(), auto_sort=False)
        fid = ing["file"]["id"]
        with TestClient(web_app.app, base_url="http://127.0.0.1:8765") as client:
            base_hdr = {"X-Requested-With": "LocalFileStudio", "X-Upload-Auth": up_tok}
            r_res = client.post(f"/api/vault/files/{fid}/resort", headers=base_hdr)
            self.assertEqual(r_res.status_code, 200, r_res.text)
            s_res = client.post(f"/api/vault/files/{fid}/summarize", headers=base_hdr)
            self.assertEqual(s_res.status_code, 200, s_res.text)
            # Option B: Vault -> Tool direct call with X-Upload-Auth (no cookie)
            sess_resp = client.post("/api/session", headers={"X-Requested-With": "LocalFileStudio"})
            sd = sess_resp.json()
            j_hdr = {
                **base_hdr,
                "X-Session-Id": sd["session_id"],
                "X-Session-Token": sd["session_token"],
            }
            conv = client.post(
                "/api/convert",
                headers=j_hdr,
                data={"target_format": "pdf", "vault_file_ids": json.dumps([fid])},
            )
            self.assertEqual(conv.status_code, 200, conv.text)

    def test_get_client_ip_defaults_to_cf_connecting_ip(self) -> None:
        web_app.TRUST_PROXY_IP = True
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("LFC_TRUSTED_IP_HEADER", None)
            req = _FakeReq({
                "true-client-ip": "9.9.9.9",
                "x-real-ip": "8.8.8.8",
                "cf-connecting-ip": "203.0.113.5",
                "x-forwarded-for": "1.1.1.1, 2.2.2.2",
            })
            self.assertEqual(get_client_ip(req), "203.0.113.5")
            req2 = _FakeReq({"true-client-ip": "9.9.9.9", "x-forwarded-for": "1.1.1.1, 2.2.2.2"})
            self.assertEqual(get_client_ip(req2), "2.2.2.2")

    def test_scanner_bridge_blocks_v4_mapped_metadata(self) -> None:
        with self.assertRaises(ValueError):
            scanner_bridge.normalize_escl_base_url("http://[::ffff:169.254.169.254]/", allow_loopback=False)
        with self.assertRaises(ValueError):
            scanner_bridge.normalize_escl_base_url("http://127.0.0.1:8765/", allow_loopback=False)

    def test_file_lock_text_mentioning_pdf_header_wraps_as_locked(self) -> None:
        payload = b"Notes about PDF files:\nExample marker %PDF-1.7 inside docs\n"
        out_name, _mime, locked, fmt = lock_file_bytes("notes.txt", payload, "StrongPass88")
        self.assertTrue(out_name.endswith(".locked"))
        self.assertEqual(fmt, "lfc_aes256_gcm")
        orig_name, _omime, pt = unlock_file_bytes(out_name, locked, "StrongPass88")
        self.assertEqual(orig_name, "notes.txt")
        self.assertEqual(pt, payload)

    def test_docx_merge_skips_singleton_rels_and_markdown_val_zero(self) -> None:
        p1 = self.tmp / "d1.docx"
        p2 = self.tmp / "d2.docx"
        out = self.tmp / "merged.docx"
        p1.write_bytes(_make_docx("First", include_singleton_rel=True))
        p2.write_bytes(_make_docx("Second", include_singleton_rel=True))
        merge_docx_files([p1, p2], out)
        with zipfile.ZipFile(out, "r") as zf:
            media_styles = [n for n in zf.namelist() if n.startswith("word/media/") and "styles.xml" in n]
            self.assertEqual(media_styles, [])
        _, md, _ = extract_docx_to_markdown(p1, "clean")
        self.assertNotIn("**First**", md)
        self.assertNotIn("*First*", md)
        self.assertIn("First", md)

    def test_batch_stem_collision_dedup_convert_and_markdown(self) -> None:
        jdir = self.tmp / "job"
        (jdir / "in").mkdir(parents=True)
        (jdir / "out").mkdir(parents=True)
        a = jdir / "in" / "photo.png"
        b = jdir / "in" / "photo.jpg"
        a.write_bytes(_make_png())
        buf = io.BytesIO()
        Image.new("RGB", (64, 64), (10, 20, 30)).save(buf, format="JPEG")
        b.write_bytes(buf.getvalue())
        res = convert_sync([a, b], "j1", jdir, "pdf", False, 150, "fit", 90)
        names = [it["output_name"] for it in res["items"]]
        self.assertEqual(len(set(names)), 2)

        d_pdf = jdir / "in" / "report.pdf"
        d_docx = jdir / "in" / "report.docx"
        doc = pymupdf.open()
        doc.new_page().insert_text((72, 72), "PDF version")
        d_pdf.write_bytes(doc.tobytes())
        doc.close()
        d_docx.write_bytes(_make_docx("DOCX version"))
        md_res = markdown_sync([d_pdf, d_docx], "j2", jdir, "clean", "o200k_base", False)
        md_names = [it["output_name"] for it in md_res["items"]]
        self.assertEqual(len(set(md_names)), 2)

    def test_mcp_server_blocks_direct_symlink_escape_non_recursive(self) -> None:
        allowed = self.tmp / "allowed"
        outside = self.tmp / "outside"
        allowed.mkdir()
        outside.mkdir()
        secret = outside / "secret.txt"
        secret.write_text("do not read", encoding="utf-8")
        link = allowed / "escape.txt"
        try:
            link.symlink_to(secret)
        except OSError:
            self.skipTest("OS does not permit creating symlinks without elevated privileges")
        with mock.patch.dict(os.environ, {"FILELOCK_MCP_ALLOWED_DIRS": str(allowed)}):
            with self.assertRaises(ValueError):
                mcp_server._check_tree_no_symlink_escape(str(allowed), recursive=False)

    def test_remote_mcp_nan_rejected_and_stateless_md_name(self) -> None:
        with self.assertRaises(ValueError):
            remote_mcp._validate_tool_args({"type": "number", "minimum": 1}, float("nan"))
        user, _ = self._create_verified_user("mcptest@example.com")
        tok_info = self.auth.create_mcp_token(user["id"], "t")
        raw_tok = tok_info["token"]
        with TestClient(web_app.app, base_url="http://127.0.0.1:8765") as client:
            hdr = {"Authorization": f"Bearer {raw_tok}", "Content-Type": "application/json"}
            bad = client.post("/mcp", headers=hdr, content='{"jsonrpc":"2.0","id":1,"method":"ping","x":NaN}')
            self.assertEqual(bad.status_code, 400)
            docx_b64 = base64.b64encode(_make_docx("Hello Markdown")).decode("ascii")
            call = client.post(
                "/mcp",
                headers=hdr,
                json={
                    "jsonrpc": "2.0",
                    "id": 2,
                    "method": "tools/call",
                    "params": {
                        "name": "vault_file_to_markdown",
                        "arguments": {
                            "content_base64": docx_b64,
                            "mime_type": "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
                            "name": "notes.md",
                            "save_to_vault": False,
                        },
                    },
                },
            )
            self.assertEqual(call.status_code, 200, call.text)
            payload = call.json()["result"]
            self.assertFalse(payload.get("isError", False), payload)


if __name__ == "__main__":
    unittest.main()
