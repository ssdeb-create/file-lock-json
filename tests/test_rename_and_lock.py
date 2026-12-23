from __future__ import annotations

import io
import os
import re
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path

import pymupdf
from PIL import Image
from starlette.testclient import TestClient

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import app as app_mod  # noqa: E402
from auth_service import AuthRetentionService  # noqa: E402
from db import Database  # noqa: E402
from file_lock import (  # noqa: E402
    FileLockError,
    is_file_locked,
    is_locked_container,
    is_pdf_encrypted,
    lock_file_bytes,
    safe_rename_preserving_ext,
    split_filename_parts,
    unlock_file_bytes,
)
from mailer import EmailService  # noqa: E402
from vault_service import VaultService  # noqa: E402
from vault_storage import VaultStorageAdapter  # noqa: E402


def make_png_bytes(color=(46, 111, 94), size=(64, 64)) -> bytes:
    buf = io.BytesIO()
    Image.new("RGB", size, color).save(buf, format="PNG")
    return buf.getvalue()


def make_pdf_bytes(text: str = "Hello File Lock") -> bytes:
    doc = pymupdf.open()
    page = doc.new_page()
    page.insert_text((72, 72), text, fontsize=12)
    out = doc.tobytes()
    doc.close()
    return out


class TestFileLockUnit(unittest.TestCase):
    def test_split_and_safe_rename_preserving_ext(self) -> None:
        self.assertEqual(split_filename_parts("report.pdf"), ("report", ".pdf"))
        self.assertEqual(split_filename_parts("photo.jpg.locked"), ("photo", ".jpg.locked"))
        self.assertEqual(split_filename_parts("README"), ("README", ""))

        self.assertEqual(safe_rename_preserving_ext("report.pdf", "Q4 Report"), "Q4 Report.pdf")
        self.assertEqual(safe_rename_preserving_ext("report.pdf", "Q4 Report.PDF"), "Q4 Report.pdf")
        self.assertEqual(safe_rename_preserving_ext("photo.jpg", "vacation.exe"), "vacation.exe.jpg")
        self.assertEqual(safe_rename_preserving_ext("photo.jpg.locked", "trip"), "trip.jpg.locked")
        self.assertEqual(safe_rename_preserving_ext("photo.jpg.locked", "trip.jpg.locked"), "trip.jpg.locked")
        self.assertEqual(safe_rename_preserving_ext("photo.jpg.locked", "../evil/trip"), "trip.jpg.locked")

        with self.assertRaises(FileLockError):
            safe_rename_preserving_ext("report.pdf", "   ")
        with self.assertRaises(FileLockError):
            safe_rename_preserving_ext("report.pdf", "bad\x00name")

    def test_pdf_lock_unlock_roundtrip(self) -> None:
        raw = make_pdf_bytes("Secret PDF Content")
        self.assertFalse(is_file_locked("doc.pdf", raw))

        with self.assertRaises(FileLockError):
            lock_file_bytes("doc.pdf", raw, "abc")

        locked_name, locked_mime, locked_bytes, fmt = lock_file_bytes("doc.pdf", raw, "s3cr3t!")
        self.assertEqual(locked_name, "doc_locked.pdf")
        self.assertEqual(locked_mime, "application/pdf")
        self.assertEqual(fmt, "pdf_aes256")
        self.assertTrue(is_pdf_encrypted(locked_bytes))
        self.assertTrue(is_file_locked(locked_name, locked_bytes))

        with self.assertRaises(FileLockError):
            lock_file_bytes(locked_name, locked_bytes, "other")

        with self.assertRaises(FileLockError) as wrong_ctx:
            unlock_file_bytes(locked_name, locked_bytes, "wrong-pw")
        self.assertEqual(wrong_ctx.exception.status_code, 403)

        unlocked_name, unlocked_mime, unlocked_bytes = unlock_file_bytes(locked_name, locked_bytes, "s3cr3t!")
        self.assertEqual(unlocked_name, "doc.pdf")
        self.assertEqual(unlocked_mime, "application/pdf")
        self.assertFalse(is_pdf_encrypted(unlocked_bytes))
        doc = pymupdf.open(stream=unlocked_bytes, filetype="pdf")
        try:
            self.assertIn("Secret PDF Content", doc[0].get_text())
        finally:
            doc.close()

    def test_non_pdf_container_lock_unlock_and_tamper_check(self) -> None:
        raw = make_png_bytes((20, 80, 120))
        locked_name, locked_mime, locked_bytes, fmt = lock_file_bytes("photo.png", raw, "myPass123", "image/png")
        self.assertEqual(locked_name, "photo.png.locked")
        self.assertEqual(locked_mime, "application/octet-stream")
        self.assertEqual(fmt, "lfc_aes256_gcm")
        self.assertTrue(is_locked_container(locked_bytes))
        self.assertTrue(is_file_locked(locked_name, locked_bytes))
        self.assertNotIn(raw[:32], locked_bytes)

        with self.assertRaises(FileLockError) as wrong_ctx:
            unlock_file_bytes(locked_name, locked_bytes, "wrongPass")
        self.assertEqual(wrong_ctx.exception.status_code, 403)

        # Flip last byte to verify authenticated GCM tag fails cleanly
        tampered = bytearray(locked_bytes)
        tampered[-1] ^= 0xFF
        with self.assertRaises(FileLockError) as tamper_ctx:
            unlock_file_bytes(locked_name, bytes(tampered), "myPass123")
        self.assertEqual(tamper_ctx.exception.status_code, 403)

        unlocked_name, unlocked_mime, unlocked_bytes = unlock_file_bytes(locked_name, locked_bytes, "myPass123")
        self.assertEqual(unlocked_name, "photo.png")
        self.assertEqual(unlocked_mime, "image/png")
        self.assertEqual(unlocked_bytes, raw)


class TestRenameAndLockAPI(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.base_dir = Path(self.tmp.name)
        self.orig_db = app_mod.DB
        self.orig_email = app_mod.EMAIL_SERVICE
        self.orig_auth = app_mod.AUTH_SERVICE
        self.orig_vault = app_mod.VAULT_SERVICE

        self.sent_emails: list[dict[str, str]] = []
        self.db = Database(self.base_dir, database_url="", sqlite_path=self.base_dir / "test.db")
        self.db.init_schema()
        self.mailer = EmailService(sink=lambda msg: self.sent_emails.append(msg))
        self.auth = AuthRetentionService(
            self.base_dir,
            self.db,
            self.mailer,
            master_secret="test-master-secret-key-for-rename-lock-2026",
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

        self.hdr = {"X-Requested-With": "LocalFileStudio"}

        self.guest = TestClient(app_mod.app, base_url="http://127.0.0.1:8765")
        self.client_a = TestClient(app_mod.app, base_url="http://127.0.0.1:8765")
        self.client_b = TestClient(app_mod.app, base_url="http://127.0.0.1:8765")

        self.user_a_obj = self._register_and_verify(self.client_a, "alpha@example.com", "StrongPass!23456789")
        self.user_b_obj = self._register_and_verify(self.client_b, "beta@example.com", "StrongPass!98765432")

    def _register_and_verify(self, client: TestClient, email: str, password: str) -> dict:
        r = client.post("/api/auth/register", json={"email": email, "password": password}, headers=self.hdr)
        self.assertEqual(r.status_code, 200, r.text)
        body = self.sent_emails[-1]["text"]
        m = re.search(r"\b(\d{6})\b", body)
        self.assertIsNotNone(m, f"No 6-digit code in email: {body}")
        rv = client.post("/api/auth/verify", json={"email": email, "code": m.group(1)}, headers=self.hdr)
        self.assertEqual(rv.status_code, 200, rv.text)
        return rv.json()["user"]

    def tearDown(self) -> None:
        self.guest.close()
        self.client_a.close()
        self.client_b.close()
        app_mod.DB = self.orig_db
        app_mod.EMAIL_SERVICE = self.orig_email
        app_mod.AUTH_SERVICE = self.orig_auth
        app_mod.VAULT_SERVICE = self.orig_vault
        self.tmp.cleanup()

    def _new_session_headers(self, client: TestClient) -> dict[str, str]:
        r = client.post("/api/session", headers=self.hdr)
        self.assertEqual(r.status_code, 200, r.text)
        d = r.json()
        return {
            "X-Requested-With": "LocalFileStudio",
            "X-Session-Id": d["session_id"],
            "X-Session-Token": d["session_token"],
        }

    def test_guest_session_rename_lock_bundle_and_upload_unlock(self) -> None:
        sh = self._new_session_headers(self.guest)
        png1 = make_png_bytes((200, 40, 40))
        png2 = make_png_bytes((40, 40, 200))
        r = self.guest.post(
            "/api/convert",
            headers=sh,
            data={"target_format": "pdf", "merge": "false"},
            files=[
                ("files", ("first.png", png1, "image/png")),
                ("files", ("second.png", png2, "image/png")),
            ],
        )
        self.assertEqual(r.status_code, 200, r.text)
        res = r.json()
        self.assertEqual(len(res["items"]), 2)
        self.assertIsNotNone(res["bundle_url"])

        item0 = res["items"][0]
        item1 = res["items"][1]

        # Rename item0
        rr = self.guest.post(
            "/api/session/files/rename",
            headers=sh,
            json={"job_id": res["job_id"], "download_url": item0["download_url"], "name": "Invoice 2026"},
        )
        self.assertEqual(rr.status_code, 200, rr.text)
        self.assertEqual(rr.json()["output_name"], "Invoice 2026.pdf")

        # Download item0 verifies Content-Disposition uses renamed filename
        dl0 = self.guest.get(item0["download_url"], headers=sh)
        self.assertEqual(dl0.status_code, 200)
        self.assertIn('filename="Invoice 2026.pdf"', dl0.headers.get("content-disposition", ""))

        # Lock item1 (PDF -> native AES-256 PDF)
        lr = self.guest.post(
            "/api/session/files/lock",
            headers=sh,
            json={"job_id": res["job_id"], "download_url": item1["download_url"], "password": "pass1234"},
        )
        self.assertEqual(lr.status_code, 200, lr.text)
        l_data = lr.json()
        self.assertTrue(l_data["is_locked"])
        self.assertEqual(l_data["lock_format"], "pdf_aes256")
        self.assertTrue(l_data["output_name"].endswith("_locked.pdf"))

        dl1 = self.guest.get(item1["download_url"], headers=sh)
        self.assertEqual(dl1.status_code, 200)
        self.assertTrue(is_pdf_encrypted(dl1.content))

        # Dynamic batch zip reflects both renamed and locked siblings
        bz = self.guest.get(res["bundle_url"], headers=sh)
        self.assertEqual(bz.status_code, 200)
        with zipfile.ZipFile(io.BytesIO(bz.content), "r") as zf:
            names = zf.namelist()
            self.assertIn("Invoice 2026.pdf", names)
            self.assertIn(l_data["output_name"], names)
            self.assertTrue(is_pdf_encrypted(zf.read(l_data["output_name"])))

        # Unlock via upload endpoint: wrong password fails, right password succeeds
        bad_up = self.guest.post(
            "/api/session/unlock-upload",
            headers=sh,
            data={"password": "nope"},
            files={"file": (l_data["output_name"], dl1.content, "application/pdf")},
        )
        self.assertEqual(bad_up.status_code, 403)

        good_up = self.guest.post(
            "/api/session/unlock-upload",
            headers=sh,
            data={"password": "pass1234"},
            files={"file": (l_data["output_name"], dl1.content, "application/pdf")},
        )
        self.assertEqual(good_up.status_code, 200, good_up.text)
        self.assertFalse(is_pdf_encrypted(good_up.content))
        self.assertTrue(good_up.headers.get("x-unlocked-filename", "").endswith(".pdf"))

        # Unlock item1 in session
        ur = self.guest.post(
            "/api/session/files/unlock",
            headers=sh,
            json={"job_id": res["job_id"], "download_url": item1["download_url"], "password": "pass1234"},
        )
        self.assertEqual(ur.status_code, 200, ur.text)
        self.assertFalse(ur.json()["is_locked"])
        dl1_u = self.guest.get(item1["download_url"], headers=sh)
        self.assertFalse(is_pdf_encrypted(dl1_u.content))

    def test_signed_in_history_rename_lock_unlock_and_isolation(self) -> None:
        sh = self._new_session_headers(self.client_a)
        png = make_png_bytes((30, 150, 90))
        r = self.client_a.post(
            "/api/convert",
            headers=sh,
            data={"target_format": "jpg", "merge": "false"},
            files=[("files", ("badge.png", png, "image/png"))],
        )
        self.assertEqual(r.status_code, 200, r.text)
        rf_id = r.json()["items"][0]["retained_file_id"]
        self.assertTrue(rf_id)

        # User B cannot touch User A's retained file
        self.assertEqual(
            self.client_b.post(f"/api/history/files/{rf_id}/rename", headers=self.hdr, json={"name": "stolen"}).status_code,
            404,
        )
        self.assertEqual(
            self.client_b.post(f"/api/history/files/{rf_id}/lock", headers=self.hdr, json={"password": "1234"}).status_code,
            404,
        )

        # Rename retained JPG
        rr = self.client_a.post(
            f"/api/history/files/{rf_id}/rename",
            headers=self.hdr,
            json={"name": "My ID Card"},
        )
        self.assertEqual(rr.status_code, 200, rr.text)
        self.assertEqual(rr.json()["output_filename"], "My ID Card.jpg")

        # Verify history lists new filename & download succeeds (AAD re-encrypted)
        hist = self.client_a.get("/api/history", headers=self.hdr).json()["tasks"]
        self.assertIn("My ID Card.jpg", hist[0]["output_filenames"])
        dl = self.client_a.get(f"/api/history/files/{rf_id}", headers=self.hdr)
        self.assertEqual(dl.status_code, 200)
        self.assertIn('filename="My ID Card.jpg"', dl.headers.get("content-disposition", ""))
        orig_jpg = dl.content

        # Lock retained JPG -> .jpg.locked
        lr = self.client_a.post(
            f"/api/history/files/{rf_id}/lock",
            headers=self.hdr,
            json={"password": "secret42"},
        )
        self.assertEqual(lr.status_code, 200, lr.text)
        self.assertEqual(lr.json()["output_filename"], "My ID Card.jpg.locked")
        self.assertTrue(lr.json()["is_locked"])

        hist2 = self.client_a.get("/api/history", headers=self.hdr).json()["tasks"]
        self.assertTrue(hist2[0]["files"][0]["is_locked"])
        self.assertIn("My ID Card.jpg.locked", hist2[0]["output_filenames"])

        # Rename locked compound filename preserves `.jpg.locked`
        rr2 = self.client_a.post(
            f"/api/history/files/{rf_id}/rename",
            headers=self.hdr,
            json={"name": "Passport Scan"},
        )
        self.assertEqual(rr2.status_code, 200, rr2.text)
        self.assertEqual(rr2.json()["output_filename"], "Passport Scan.jpg.locked")

        # Unlock via retained API restores bytes & unlocked status
        ur_bad = self.client_a.post(
            f"/api/history/files/{rf_id}/unlock",
            headers=self.hdr,
            json={"password": "wrong"},
        )
        self.assertEqual(ur_bad.status_code, 403)

        ur = self.client_a.post(
            f"/api/history/files/{rf_id}/unlock",
            headers=self.hdr,
            json={"password": "secret42"},
        )
        self.assertEqual(ur.status_code, 200, ur.text)
        self.assertFalse(ur.json()["is_locked"])
        dl_after = self.client_a.get(f"/api/history/files/{rf_id}", headers=self.hdr)
        self.assertEqual(dl_after.status_code, 200)
        self.assertEqual(dl_after.content, orig_jpg)

    def test_vault_lock_and_unlock_non_pdf_and_pdf(self) -> None:
        png_bytes = make_png_bytes((90, 90, 180))
        up_png = self.client_a.post(
            "/api/vault/files",
            headers=self.hdr,
            data={"auto_sort": "false"},
            files=[("files", ("note.png", png_bytes, "image/png"))],
        )
        self.assertEqual(up_png.status_code, 200, up_png.text)
        png_id = up_png.json()["results"][0]["file"]["id"]

        # Lock non-PDF in Vault
        lk = self.client_a.post(
            f"/api/vault/files/{png_id}/lock",
            headers=self.hdr,
            json={"password": "vaultPw99", "save_to_vault": True},
        )
        self.assertEqual(lk.status_code, 200, lk.text)
        lk_file = lk.json()["vault_result"]["file"]
        self.assertEqual(lk_file["name"], "note.png.locked")
        self.assertTrue(lk_file["is_locked"])

        # User B cannot lock/unlock User A's Vault file
        self.assertEqual(
            self.client_b.post(f"/api/vault/files/{png_id}/lock", headers=self.hdr, json={"password": "1234"}).status_code,
            404,
        )

        # Unlock non-PDF in Vault
        ulk = self.client_a.post(
            f"/api/vault/files/{lk_file['id']}/unlock",
            headers=self.hdr,
            json={"password": "vaultPw99", "save_to_vault": True},
        )
        self.assertEqual(ulk.status_code, 200, ulk.text)
        ulk_file = ulk.json()["vault_result"]["file"]
        self.assertEqual(ulk_file["name"], "note.png")
        dl_ulk = self.client_a.get(f"/api/vault/files/{ulk_file['id']}", headers=self.hdr)
        self.assertEqual(dl_ulk.status_code, 200)
        self.assertEqual(dl_ulk.content, png_bytes)

        # Lock & unlock PDF in Vault
        pdf_bytes = make_pdf_bytes("Vault Secret PDF")
        up_pdf = self.client_a.post(
            "/api/vault/files",
            headers=self.hdr,
            data={"auto_sort": "false"},
            files=[("files", ("plan.pdf", pdf_bytes, "application/pdf"))],
        )
        self.assertEqual(up_pdf.status_code, 200, up_pdf.text)
        pdf_id = up_pdf.json()["results"][0]["file"]["id"]
        lk_pdf = self.client_a.post(
            f"/api/vault/files/{pdf_id}/lock",
            headers=self.hdr,
            json={"password": "pdfPw77", "save_to_vault": True},
        )
        self.assertEqual(lk_pdf.status_code, 200, lk_pdf.text)
        lk_pdf_file = lk_pdf.json()["vault_result"]["file"]
        self.assertTrue(lk_pdf_file["is_locked"])
        dl_lk_pdf = self.client_a.get(f"/api/vault/files/{lk_pdf_file['id']}", headers=self.hdr)
        self.assertTrue(is_pdf_encrypted(dl_lk_pdf.content))

        ulk_pdf = self.client_a.post(
            f"/api/vault/files/{lk_pdf_file['id']}/unlock",
            headers=self.hdr,
            json={"password": "pdfPw77", "save_to_vault": True},
        )
        self.assertEqual(ulk_pdf.status_code, 200, ulk_pdf.text)
        ulk_pdf_file = ulk_pdf.json()["vault_result"]["file"]
        dl_ulk_pdf = self.client_a.get(f"/api/vault/files/{ulk_pdf_file['id']}", headers=self.hdr)
        self.assertFalse(is_pdf_encrypted(dl_ulk_pdf.content))


if __name__ == "__main__":
    unittest.main()
