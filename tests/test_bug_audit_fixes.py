from __future__ import annotations

import asyncio
import io
import re
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

import pymupdf
from PIL import Image
from starlette.testclient import TestClient

import app as app_mod
import scanner_bridge
from auth_service import TOTP_STEP_SECONDS, AuthRetentionService, totp_code_for_step
from db import Database
from file_lock import FileLockError, lock_file_bytes, sanitize_filename, unlock_file_bytes
from lfc_core.config import AUTH_COOKIE_NAME
from lfc_core.digilocker import evaluate_digilocker_bytes
from lfc_core.jobs import convert_sync
from lfc_core.naming import parse_size_bytes
from lfc_core.security import is_allowed_external_origin, save_uploads
from mailer import EmailService
from vault_service import VaultError, VaultService
from vault_storage import VaultStorageAdapter


def _make_pdf_bytes(text: str = "Hello") -> bytes:
    doc = pymupdf.open()
    pg = doc.new_page()
    pg.insert_text((72, 72), text)
    data = doc.tobytes()
    doc.close()
    return data


def _make_png_bytes(color: tuple[int, int, int] = (20, 120, 80)) -> bytes:
    buf = io.BytesIO()
    Image.new("RGB", (64, 64), color).save(buf, format="PNG")
    return buf.getvalue()


class _FakeUpload:
    def __init__(self, filename: str, data: bytes) -> None:
        self.filename = filename
        self._buf = io.BytesIO(data)

    async def read(self, size: int = -1) -> bytes:
        return self._buf.read(size)

    async def close(self) -> None:
        self._buf.close()


class BugAuditRegressionTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.base_dir = Path(self.tmp.name)
        self.sent_emails: list[dict[str, str]] = []
        self.orig_db = app_mod.DB
        self.orig_email = app_mod.EMAIL_SERVICE
        self.orig_auth = app_mod.AUTH_SERVICE
        self.orig_vault = app_mod.VAULT_SERVICE

        self.db = Database(self.base_dir, database_url="", sqlite_path=self.base_dir / "audit.db")
        self.db.init_schema()
        self.mailer = EmailService(sink=lambda m: self.sent_emails.append(m))
        self.auth = AuthRetentionService(
            self.base_dir,
            self.db,
            self.mailer,
            master_secret="bug-audit-regression-master-key-32b!!",
        )
        self.vault = VaultService(
            self.db,
            self.auth._master_secret_bytes,
            storage=VaultStorageAdapter(
                s3_endpoint="",
                s3_access_key="",
                s3_secret_key="",
                db_backend="sqlite",
            ),
        )
        app_mod.DB = self.db
        app_mod.EMAIL_SERVICE = self.mailer
        app_mod.AUTH_SERVICE = self.auth
        app_mod.VAULT_SERVICE = self.vault
        app_mod._RATE_BUCKETS.clear()
        self.hdr = {"X-Requested-With": "LocalFileStudio"}

    def tearDown(self) -> None:
        app_mod.DB = self.orig_db
        app_mod.EMAIL_SERVICE = self.orig_email
        app_mod.AUTH_SERVICE = self.orig_auth
        app_mod.VAULT_SERVICE = self.orig_vault
        self.tmp.cleanup()

    def _register_and_verify(self, client: TestClient, email: str, password: str) -> dict:
        r = client.post("/api/auth/register", json={"email": email, "password": password}, headers=self.hdr)
        self.assertEqual(r.status_code, 200, r.text)
        code = re.search(r"\b(\d{6})\b", self.sent_emails[-1]["text"]).group(1)
        rv = client.post("/api/auth/verify", json={"email": email, "code": code}, headers=self.hdr)
        self.assertEqual(rv.status_code, 200, rv.text)
        return rv.json()["user"]

    def test_confirm_2fa_rotates_session_and_change_pw_revokes_trusted_devices(self) -> None:
        pw1 = "StrongPass!23456789"
        pw2 = "NewStrongPass!98765"
        email = "audit-sec@example.com"
        rec_email = "audit-rec@example.com"

        with TestClient(app_mod.app, base_url="http://127.0.0.1:8765") as client_a, TestClient(
            app_mod.app, base_url="http://127.0.0.1:8765"
        ) as client_b:
            user = self._register_and_verify(client_a, email, pw1)
            old_cookie = client_a.cookies.get(AUTH_COOKIE_NAME)
            self.assertTrue(old_cookie)

            # Issue a pending password reset and verify it gets consumed when 2FA is enabled
            self.auth.send_forgot_password(email, "http://127.0.0.1:8765")
            open_resets = self.db.fetchall(
                "SELECT id FROM password_resets WHERE user_id = ? AND consumed_at IS NULL",
                (user["id"],),
            )
            self.assertEqual(len(open_resets), 1)

            rs = client_a.post("/api/auth/2fa/setup/start", headers=self.hdr, json={"recovery_email": rec_email})
            self.assertEqual(rs.status_code, 200, rs.text)
            chal_id = rs.json()["challenge_id"]
            totp_secret = rs.json()["totp_secret"]
            em_code = re.search(r"\b(\d{6})\b", self.sent_emails[-1]["text"]).group(1)
            step = int(time.time() // TOTP_STEP_SECONDS)

            rc = client_a.post(
                "/api/auth/2fa/setup/confirm",
                headers=self.hdr,
                json={"challenge_id": chal_id, "recovery_code": em_code, "totp_code": totp_code_for_step(totp_secret, step)},
            )
            self.assertEqual(rc.status_code, 200, rc.text)
            new_cookie = client_a.cookies.get(AUTH_COOKIE_NAME)
            self.assertTrue(new_cookie)
            self.assertNotEqual(old_cookie, new_cookie)

            # Old session is dead; open password resets were consumed
            self.assertIsNone(self.auth.get_user_by_session(old_cookie))
            still_open = self.db.fetchall(
                "SELECT id FROM password_resets WHERE user_id = ? AND consumed_at IS NULL",
                (user["id"],),
            )
            self.assertEqual(still_open, [])

            # Change password revokes trusted devices and notifies recovery email too
            self.sent_emails.clear()
            cp = client_a.post(
                "/api/auth/change-password",
                headers=self.hdr,
                json={"current_password": pw1, "new_password": pw2},
            )
            self.assertEqual(cp.status_code, 200, cp.text)
            self.assertEqual(self.auth.count_trusted_devices(user["id"]), 0)
            recipients = {m["to"] for m in self.sent_emails}
            self.assertIn(email, recipients)
            self.assertIn(rec_email, recipients)

            # Non-dict JSON rejected cleanly
            bad_json = client_b.post("/api/auth/login", headers=self.hdr, content='["not","an","object"]')
            self.assertEqual(bad_json.status_code, 400)

    def test_pdf_lock_max_len_40_and_reserved_names(self) -> None:
        pdf_data = _make_pdf_bytes("Secret PDF")
        with self.assertRaises(FileLockError):
            lock_file_bytes("doc.pdf", pdf_data, "A" * 41)
        lname, _mime, locked, fmt = lock_file_bytes("doc.pdf", pdf_data, "ValidPass!123")
        self.assertEqual(fmt, "pdf_aes256")
        uname, _umime, unlocked = unlock_file_bytes(lname, locked, "ValidPass!123")
        self.assertEqual(uname, "doc.pdf")
        self.assertTrue(unlocked.startswith(b"%PDF-"))

        self.assertTrue(sanitize_filename("CON.pdf").startswith("_CON"))
        self.assertTrue(sanitize_filename("nul.txt").startswith("_nul"))

    def test_convert_sync_pdf_and_image_stem_collision(self) -> None:
        jdir = self.base_dir / "job_col"
        (jdir / "in").mkdir(parents=True)
        (jdir / "out").mkdir(parents=True)
        pdf_p = jdir / "in" / "sample.pdf"
        png_p = jdir / "in" / "sample.png"
        pdf_p.write_bytes(_make_pdf_bytes("One page PDF"))
        png_p.write_bytes(_make_png_bytes())

        res = convert_sync([pdf_p, png_p], "jcol", jdir, "png", False, 100, "fit", 90)
        names = [it["output_name"] for it in res["items"]]
        self.assertEqual(len(names), 2)
        self.assertEqual(len({n.lower() for n in names}), 2)

    def test_scanner_bridge_blocks_link_local_metadata_and_origin_fullmatch(self) -> None:
        with self.assertRaises(ValueError):
            scanner_bridge.normalize_escl_base_url("http://169.254.170.2/", allow_loopback=False)
        with self.assertRaises(ValueError):
            scanner_bridge.normalize_escl_base_url("http://169.254.1.2/", allow_loopback=False)
        self.assertEqual(
            scanner_bridge.normalize_escl_base_url("http://192.168.1.50/eSCL/", allow_loopback=False),
            "http://192.168.1.50",
        )
        with mock.patch.object(app_mod.runtime, "allowed_origin_patterns", [re.compile(r"https://app\.example\.com")]):
            self.assertFalse(is_allowed_external_origin("https://app.example.com.evil.test"))

    def test_qr_unicode_overflow_and_vault_route_guards(self) -> None:
        email = "vault-audit@example.com"
        pw = "StrongVault!234567"
        with TestClient(app_mod.app, base_url="http://127.0.0.1:8765") as client:
            user = self._register_and_verify(client, email, pw)
            # Upload claiming source='protected' is coerced to 'upload'
            up = client.post(
                "/api/vault/files",
                headers=self.hdr,
                data={"source": "protected", "auto_sort": "false"},
                files=[("files", ("hello.txt", b"hello world", "text/plain"))],
            )
            self.assertEqual(up.status_code, 200, up.text)
            fobj = up.json()["results"][0]["file"]
            self.assertEqual(fobj["source"], "upload")

            # Non-bool starred/trashed rejected with 400
            bad_patch = client.patch(
                f"/api/vault/files/{fobj['id']}",
                headers=self.hdr,
                json={"starred": "false"},
            )
            self.assertEqual(bad_patch.status_code, 400)

            # Long Unicode filename (json.dumps escapes non-ASCII as \uXXXX) overflowing 2953-byte QR payload returns 413
            ing = self.vault.ingest_file(
                user["id"],
                "a.bin",
                b"X" * 1790,
                mime_type="application/octet-stream",
                auto_sort=False,
                check_duplicates=False,
            )
            self.db.execute(
                "UPDATE vault_files SET name = ? WHERE id = ?",
                (("é" * 120) + ".bin", ing["file"]["id"]),
            )
            with self.assertRaises(VaultError) as ctx:
                self.vault.build_encrypted_qr_payload(user["id"], ing["file"]["id"], "QrPass!99")
            self.assertEqual(ctx.exception.status_code, 413)

            # Non-string file_ids in /api/vault/zip rejected with 400
            bad_zip = client.post("/api/vault/zip", headers=self.hdr, json={"file_ids": [123]})
            self.assertEqual(bad_zip.status_code, 400)

    def test_save_uploads_streaming_limit_and_digilocker_and_parse_size(self) -> None:
        in_dir = self.base_dir / "up"
        in_dir.mkdir()
        with mock.patch("lfc_core.security.MAX_UPLOAD_FILE_BYTES", 10):
            with self.assertRaises(ValueError):
                asyncio.run(save_uploads([_FakeUpload("big.png", b"\x89PNG\r\n\x1a\n" + b"0" * 20)], in_dir))

        empty_rec = evaluate_digilocker_bytes("empty.pdf", b"", 0)
        self.assertFalse(empty_rec["ready"])
        self.assertEqual(empty_rec["status"], "empty")

        locked_pdf_rec = evaluate_digilocker_bytes("fake.pdf", b"LFCLCK01xxxx0123456", 19)
        self.assertFalse(locked_pdf_rec["ready"])
        self.assertEqual(locked_pdf_rec["status"], "locked")

        with self.assertRaises(ValueError):
            parse_size_bytes("9" * 400 + "GB")


if __name__ == "__main__":
    unittest.main()
