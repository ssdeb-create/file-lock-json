from __future__ import annotations

import base64
import http.server
import io
import json
import os
import re
import sys
import tempfile
import threading
import time
import unittest
import zipfile
from pathlib import Path

import pymupdf
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from PIL import Image
from starlette.testclient import TestClient

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import app as app_mod  # noqa: E402
from auth_service import AuthRetentionService  # noqa: E402
from db import Database  # noqa: E402
from mailer import EmailService  # noqa: E402
from vault_service import VaultService  # noqa: E402
from vault_storage import VaultStorageAdapter  # noqa: E402


def make_png_bytes(color=(46, 111, 94), size=(96, 96)) -> bytes:
    buf = io.BytesIO()
    Image.new("RGB", size, color).save(buf, format="PNG")
    return buf.getvalue()


def make_pdf_bytes(text: str) -> bytes:
    doc = pymupdf.open()
    page = doc.new_page()
    page.insert_text((72, 72), text, fontsize=12)
    out = doc.tobytes()
    doc.close()
    return out


class _MockS3Handler(http.server.BaseHTTPRequestHandler):
    store: dict[str, bytes] = {}
    auth_headers: list[str] = []

    def log_message(self, format, *args):  # noqa: A002
        return

    def do_PUT(self):  # noqa: N802
        length = int(self.headers.get("Content-Length", "0"))
        body = self.rfile.read(length)
        self.store[self.path] = body
        self.auth_headers.append(self.headers.get("Authorization", ""))
        self.send_response(200)
        self.end_headers()

    def do_GET(self):  # noqa: N802
        if self.path not in self.store:
            self.send_response(404)
            self.end_headers()
            return
        data = self.store[self.path]
        self.send_response(200)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_DELETE(self):  # noqa: N802
        self.store.pop(self.path, None)
        self.send_response(204)
        self.end_headers()


class VaultAndBridgeTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp_dir = Path(tempfile.mkdtemp(prefix="lfc_vault_test_"))
        self.sent_emails: list[dict[str, str]] = []
        self.db = Database(self.tmp_dir, database_url="", sqlite_path=self.tmp_dir / "test.db")
        self.mailer = EmailService(sink=lambda msg: self.sent_emails.append(msg))
        self.auth = AuthRetentionService(
            self.tmp_dir,
            self.db,
            self.mailer,
            master_secret="unit-test-vault-master-secret-32bytes!",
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

        self._orig_db = app_mod.DB
        self._orig_email = app_mod.EMAIL_SERVICE
        self._orig_auth = app_mod.AUTH_SERVICE
        self._orig_vault = app_mod.VAULT_SERVICE

        app_mod.DB = self.db
        app_mod.EMAIL_SERVICE = self.mailer
        app_mod.AUTH_SERVICE = self.auth
        app_mod.VAULT_SERVICE = self.vault

        self.hdr = {"X-Requested-With": "LocalFileStudio"}
        self.client_a = TestClient(app_mod.app, base_url="http://127.0.0.1:8765")
        self.client_b = TestClient(app_mod.app, base_url="http://127.0.0.1:8765")

    def tearDown(self) -> None:
        app_mod.DB = self._orig_db
        app_mod.EMAIL_SERVICE = self._orig_email
        app_mod.AUTH_SERVICE = self._orig_auth
        app_mod.VAULT_SERVICE = self._orig_vault

    def _register_and_verify(self, client: TestClient, email: str, password: str = "StrongVault!Pass2026") -> dict:
        r = client.post("/api/auth/register", json={"email": email, "password": password}, headers=self.hdr)
        self.assertEqual(r.status_code, 200, r.text)
        body = self.sent_emails[-1]["text"]
        m = re.search(r"\b(\d{6})\b", body)
        self.assertIsNotNone(m, f"No 6-digit code in email: {body}")
        rv = client.post("/api/auth/verify", json={"email": email, "code": m.group(1)}, headers=self.hdr)
        self.assertEqual(rv.status_code, 200, rv.text)
        return rv.json()["user"]

    def _create_tab_session(self, client: TestClient) -> dict[str, str]:
        rs = client.post("/api/session", headers=self.hdr)
        self.assertEqual(rs.status_code, 200, rs.text)
        d = rs.json()
        return {
            **self.hdr,
            "X-Session-Id": d.get("ticket_id") or d["session_id"],
            "X-Session-Token": d["session_token"],
        }

    def test_auth_gating_and_user_isolation(self) -> None:
        r = self.client_a.get("/api/vault/overview", headers=self.hdr)
        self.assertEqual(r.status_code, 401)

        self._register_and_verify(self.client_a, "alice@example.com")
        self._register_and_verify(self.client_b, "bob@example.com")

        up = self.client_a.post(
            "/api/vault/files",
            files={"files": ("secret_invoice.txt", b"Invoice #104 total amount due $500 payment payroll", "text/plain")},
            data={"auto_sort": "true"},
            headers=self.hdr,
        )
        self.assertEqual(up.status_code, 200, up.text)
        fid = up.json()["results"][0]["file"]["id"]

        # Bob must NOT see or read or delete Alice's file
        self.assertEqual(self.client_b.get(f"/api/vault/files/{fid}", headers=self.hdr).status_code, 404)
        self.assertEqual(self.client_b.patch(f"/api/vault/files/{fid}", json={"name": "hacked.txt"}, headers=self.hdr).status_code, 404)
        self.assertEqual(self.client_b.delete(f"/api/vault/files/{fid}", headers=self.hdr).status_code, 404)
        self.assertEqual(self.client_b.post(f"/api/vault/files/{fid}/resort", headers=self.hdr).status_code, 404)

    def test_auto_sort_folders_duplicates_undo_and_no_expiry(self) -> None:
        self._register_and_verify(self.client_a, "sorter@example.com")

        # 1. Invoice -> creates Tax & Finance
        r1 = self.client_a.post(
            "/api/vault/files",
            files={"files": ("april.txt", b"Invoice #882. GST tax subtotal USD 1200.00. Bank account payment due.", "text/plain")},
            data={"auto_sort": "true"},
            headers=self.hdr,
        )
        self.assertEqual(r1.status_code, 200, r1.text)
        res1 = r1.json()["results"][0]
        self.assertEqual(res1["folder_name"], "Tax & Finance")
        self.assertTrue(res1["created_folder"])

        # 2. Medical PDF -> creates Medical Records
        med_pdf = make_pdf_bytes("Patient hospital lab report. Diagnosis: cholesterol and blood glucose normal. Doctor prescription.")
        r2 = self.client_a.post(
            "/api/vault/files",
            files={"files": ("checkup.pdf", med_pdf, "application/pdf")},
            data={"auto_sort": "true"},
            headers=self.hdr,
        )
        self.assertEqual(r2.status_code, 200, r2.text)
        res2 = r2.json()["results"][0]
        self.assertEqual(res2["folder_name"], "Medical Records")

        # 3. Duplicate bytes -> routes to Duplicates folder
        dup_r = self.client_a.post(
            "/api/vault/files",
            files={"files": ("april_copy.txt", b"Invoice #882. GST tax subtotal USD 1200.00. Bank account payment due.", "text/plain")},
            data={"auto_sort": "true"},
            headers=self.hdr,
        )
        self.assertEqual(dup_r.status_code, 200, dup_r.text)
        dres = dup_r.json()["results"][0]
        self.assertTrue(dres["is_duplicate"])
        self.assertEqual(dres["folder_name"], "Duplicates")
        self.assertEqual(dres["file"]["duplicate_of"], res1["file"]["id"])

        # 4. Restore duplicate clears duplicate_of
        rest = self.client_a.patch(
            f"/api/vault/files/{dres['file']['id']}",
            json={"restore_duplicate": True},
            headers=self.hdr,
        )
        self.assertEqual(rest.status_code, 200, rest.text)
        self.assertIsNone(rest.json()["file"]["duplicate_of"])

        # 5. Re-sort & Undo
        resort = self.client_a.post(f"/api/vault/files/{dres['file']['id']}/resort", headers=self.hdr)
        self.assertEqual(resort.status_code, 200, resort.text)
        self.assertEqual(resort.json()["folder_name"], "Tax & Finance")
        ev_id = resort.json()["event"]["id"]

        undo = self.client_a.post(f"/api/vault/sort-events/{ev_id}/undo", headers=self.hdr)
        self.assertEqual(undo.status_code, 200, undo.text)
        self.assertTrue(undo.json()["undone"])

        # 6. Manual Trash + Backdate 90 days + purge_expired MUST NOT expire Vault files
        tr = self.client_a.patch(f"/api/vault/files/{res2['file']['id']}", json={"trashed": True}, headers=self.hdr)
        self.assertEqual(tr.status_code, 200)
        old_ts = time.time() - 90 * 86400
        self.db.execute("UPDATE vault_files SET created_at = ?, trashed_at = ?", (old_ts, old_ts))
        self.auth.purge_expired()
        ov = self.client_a.get("/api/vault/overview", headers=self.hdr).json()
        self.assertEqual(len(ov["files"]), 3, "Vault files and Trash must never auto-expire!")

        # 7. Inline HTML must be downgraded to text/plain (no stored XSS)
        html_up = self.client_a.post(
            "/api/vault/files",
            files={"files": ("note.html", b"<script>alert(1)</script><p>meeting notes</p>", "text/html")},
            data={"auto_sort": "false"},
            headers=self.hdr,
        )
        hid = html_up.json()["results"][0]["file"]["id"]
        prev_r = self.client_a.get(f"/api/vault/files/{hid}?inline=1", headers=self.hdr)
        self.assertTrue(prev_r.headers["content-type"].startswith("text/plain"))

        # 8. Empty trash removes ONLY trashed file
        et = self.client_a.post("/api/vault/trash/empty", headers=self.hdr)
        self.assertEqual(et.json()["removed"], 1)

    def test_summarize_protect_pdf_qr_share_and_zip(self) -> None:
        self._register_and_verify(self.client_a, "tools@example.com")

        # Small file for encrypted QR
        small = self.client_a.post(
            "/api/vault/files",
            files={"files": ("secret_note.txt", b"WiFi backup key and recovery notes for travel itinerary.", "text/plain")},
            data={"auto_sort": "true"},
            headers=self.hdr,
        ).json()["results"][0]["file"]

        # Summarize
        sm = self.client_a.post(f"/api/vault/files/{small['id']}/summarize", headers=self.hdr)
        self.assertEqual(sm.status_code, 200, sm.text)
        self.assertTrue(sm.json()["summary"])

        # Encrypted QR round-trip check
        qr_res = self.client_a.post(
            f"/api/vault/files/{small['id']}/qr",
            json={"mode": "encrypted", "password": "QrPassword123"},
            headers=self.hdr,
        )
        self.assertEqual(qr_res.status_code, 200, qr_res.text)
        self.assertIn("<svg", qr_res.json()["svg"])
        # Verify payload crypto helper directly
        raw_payload = json.loads(self.vault.build_encrypted_qr_payload(
            self.auth.db.fetchone("SELECT id FROM users WHERE email = 'tools@example.com'")["id"],
            small["id"],
            "QrPassword123",
        ))
        def unpad(s: str) -> bytes:
            return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))
        kdf = PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=unpad(raw_payload["salt"]), iterations=100_000)
        key = kdf.derive(b"QrPassword123")
        pt = AESGCM(key).decrypt(unpad(raw_payload["iv"]), unpad(raw_payload["data"]), None)
        self.assertEqual(pt, b"WiFi backup key and recovery notes for travel itinerary.")

        # Share Link QR + public download + revoke
        sqr = self.client_a.post(f"/api/vault/files/{small['id']}/qr", json={"mode": "share_link"}, headers=self.hdr)
        self.assertEqual(sqr.status_code, 200, sqr.text)
        surl = sqr.json()["share_url"]
        dl_pub = self.client_b.get(surl.replace("http://127.0.0.1:8765", ""))
        self.assertEqual(dl_pub.status_code, 200)
        self.assertEqual(dl_pub.content, b"WiFi backup key and recovery notes for travel itinerary.")
        rev = self.client_a.delete(f"/api/vault/share/link/{sqr.json()['share_id']}", headers=self.hdr)
        self.assertEqual(rev.status_code, 200)
        self.assertEqual(self.client_b.get(surl.replace("http://127.0.0.1:8765", "")).status_code, 404)

        # Protect PDF with AES-256
        pdf_bytes = make_pdf_bytes("Confidential employment offer letter and salary agreement.")
        up_pdf = self.client_a.post(
            "/api/vault/files",
            files={"files": ("offer.pdf", pdf_bytes, "application/pdf")},
            data={"auto_sort": "true"},
            headers=self.hdr,
        ).json()["results"][0]["file"]

        # Too-large file (>1800 bytes) must reject raw encrypted QR with 413 cleanly
        big_txt = self.client_a.post(
            "/api/vault/files",
            files={"files": ("big_note.txt", b"A" * 3000, "text/plain")},
            data={"auto_sort": "false"},
            headers=self.hdr,
        ).json()["results"][0]["file"]
        big_qr = self.client_a.post(
            f"/api/vault/files/{big_txt['id']}/qr",
            json={"mode": "encrypted", "password": "QrPassword123"},
            headers=self.hdr,
        )
        self.assertEqual(big_qr.status_code, 413)

        locked = self.client_a.post(
            f"/api/vault/files/{up_pdf['id']}/protect-pdf",
            json={"password": "pdfpass99", "save_to_vault": True},
            headers=self.hdr,
        )
        self.assertEqual(locked.status_code, 200, locked.text)
        locked_id = locked.json()["vault_result"]["file"]["id"]
        locked_bytes = self.client_a.get(f"/api/vault/files/{locked_id}", headers=self.hdr).content
        doc = pymupdf.open(stream=locked_bytes, filetype="pdf")
        self.assertTrue(doc.is_encrypted)
        self.assertTrue(doc.authenticate("pdfpass99"))
        doc.close()

        # ZIP export
        zp = self.client_a.post("/api/vault/zip", json={"file_ids": [small["id"], up_pdf["id"]], "zip_name": "bundle"}, headers=self.hdr)
        self.assertEqual(zp.status_code, 200)
        with zipfile.ZipFile(io.BytesIO(zp.content), "r") as zf:
            self.assertEqual(len(zf.namelist()), 2)

    def test_two_way_bridges_vault_to_tools_and_back(self) -> None:
        self._register_and_verify(self.client_a, "bridge@example.com")
        sess_hdr = self._create_tab_session(self.client_a)

        # Upload two PNGs into Vault
        p1 = self.client_a.post(
            "/api/vault/files",
            files={"files": ("page1.png", make_png_bytes((20, 90, 80)), "image/png")},
            data={"auto_sort": "true"},
            headers=self.hdr,
        ).json()["results"][0]["file"]
        p2 = self.client_a.post(
            "/api/vault/files",
            files={"files": ("page2.png", make_png_bytes((60, 120, 160)), "image/png")},
            data={"auto_sort": "true"},
            headers=self.hdr,
        ).json()["results"][0]["file"]

        # Bridge 1: Sortly Vault -> File-Lock Merge (ZERO file upload!)
        merge_r = self.client_a.post(
            "/api/merge",
            data={
                "target_format": "pdf",
                "vault_file_ids": json.dumps([p1["id"], p2["id"]]),
                "job_title": "Vault Merged Packet",
            },
            headers=sess_hdr,
        )
        self.assertEqual(merge_r.status_code, 200, merge_r.text)
        mdata = merge_r.json()
        self.assertTrue(mdata["signed_in"])
        retained_id = mdata["items"][0]["retained_file_id"]
        self.assertTrue(retained_id)

        # Bridge 2: File-Lock newly minted output -> Save back into Sortly Vault (auto-sort!)
        save_r = self.client_a.post(
            "/api/vault/files/from-retained",
            json={"retained_file_id": retained_id, "auto_sort": True, "source": "tool"},
            headers=self.hdr,
        )
        self.assertEqual(save_r.status_code, 200, save_r.text)
        self.assertEqual(save_r.json()["file"]["source"], "tool")

        # Bridge 3: Sortly Vault PDF -> Markdown tool
        doc_pdf = make_pdf_bytes("Quarterly Project Roadmap\n\nMilestone 1: Launch unified Vault and Sorter.\nMilestone 2: Review feedback.")
        vp = self.client_a.post(
            "/api/vault/files",
            files={"files": ("roadmap.pdf", doc_pdf, "application/pdf")},
            data={"auto_sort": "true"},
            headers=self.hdr,
        ).json()["results"][0]["file"]
        md_r = self.client_a.post(
            "/api/markdown",
            data={"vault_file_ids": json.dumps([vp["id"]]), "preset": "clean", "tokenizer": "o200k_base"},
            headers=sess_hdr,
        )
        self.assertEqual(md_r.status_code, 200, md_r.text)
        self.assertIn("Roadmap", md_r.json()["markdown_preview"])

        # Local PC folder sorter classify endpoint
        loc_r = self.client_a.post(
            "/api/vault/classify-local",
            json={
                "file_name": "boarding_pass_ai102.txt",
                "mime_type": "text/plain",
                "size": 120,
                "excerpt": "Flight AI102 departure terminal 3 gate 14 PNR ABC123 hotel booking",
                "folders": [],
            },
            headers=self.hdr,
        )
        self.assertEqual(loc_r.status_code, 200, loc_r.text)
        self.assertEqual(loc_r.json()["folder"], "Travel & Bookings")

    def test_s3_path_style_object_storage_adapter(self) -> None:
        _MockS3Handler.store.clear()
        _MockS3Handler.auth_headers.clear()
        srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _MockS3Handler)
        port = srv.server_address[1]
        th = threading.Thread(target=srv.serve_forever, daemon=True)
        th.start()
        try:
            adapter = VaultStorageAdapter(
                s3_endpoint=f"http://127.0.0.1:{port}",
                s3_access_key="test_access_key",
                s3_secret_key="test_secret_key",
                s3_region="ap-southeast-1",
                s3_bucket="vault",
                db_backend="postgres",
            )
            self.assertTrue(adapter.info()["object_storage_enabled"])
            s3_vault = VaultService(self.db, self.auth._master_secret_bytes, storage=adapter)
            user_id = self._register_and_verify(self.client_a, "s3user@example.com")["id"]
            res = s3_vault.ingest_file(
                user_id,
                "resume_2026.txt",
                b"Curriculum Vitae Experience Skills Employment GitHub Portfolio",
                auto_sort=True,
            )
            fid = res["file"]["id"]
            self.assertEqual(res["file"]["storage_backend"], "s3")
            self.assertEqual(res["folder_name"], "Resume & Career")
            self.assertTrue(any(k == f"/vault/vault/{user_id}/{fid}.bin" for k in _MockS3Handler.store))
            self.assertTrue(any("AWS4-HMAC-SHA256" in h for h in _MockS3Handler.auth_headers))

            # DB row must NOT hold plaintext or ciphertext blob
            raw_row = self.db.fetchone("SELECT storage_backend, storage_key, encrypted_blob FROM vault_files WHERE id = ?", (fid,))
            self.assertEqual(self.db.from_blob(raw_row["encrypted_blob"]), b"")

            # Decrypt round-trip via S3 works
            _, pt = s3_vault.read_file_bytes(user_id, fid)
            self.assertEqual(pt, b"Curriculum Vitae Experience Skills Employment GitHub Portfolio")

            # Delete removes S3 object too
            self.assertTrue(s3_vault.delete_file_forever(user_id, fid))
            self.assertNotIn(f"/vault/vault/{user_id}/{fid}.bin", _MockS3Handler.store)
        finally:
            srv.shutdown()
            srv.server_close()

    def test_fine_tuned_sorter_biotech_and_fast_image_and_direct_upload(self) -> None:
        import ai_sorter

        user = self._register_and_verify(self.client_a, "tuned@example.com")

        # 1. Regression test for Plant Molecular Pharming_merged.pdf (must NOT land in Work & Projects!)
        bio_pdf = make_pdf_bytes(
            "Plant molecular pharming refers to the use of genetically engineered plants or plant cells "
            "as biological factories for recombinant protein and vaccine production. "
            "Our strategy covers biosafety and regulatory requirements."
        )
        r = self.client_a.post(
            "/api/vault/files",
            files={"files": ("Plant Molecular Pharming_merged.pdf", bio_pdf, "application/pdf")},
            data={"auto_sort": "true"},
            headers=self.hdr,
        )
        self.assertEqual(r.status_code, 200, r.text)
        res = r.json()["results"][0]
        self.assertEqual(res["folder_name"], "Science & Biotech")
        self.assertNotIn("work", res["file"]["tags"])
        self.assertNotIn("strategy", res["file"]["tags"])
        self.assertFalse(res["file"]["summary"].endswith("biologica…"))
        self.assertTrue(res["file"]["key_points"])
        self.assertIn("timing_ms", res)

        # 2. Image extraction skips wasted base64 thumbnail when no external LLM key is set
        orig_g = os.environ.pop("GEMINI_API_KEY", None)
        orig_a = os.environ.pop("AI_API_KEY", None)
        try:
            ex = ai_sorter.extract_file_content("photo.jpg", "image/jpeg", make_png_bytes(size=(1200, 900)))
            self.assertIsNone(ex["image_data_url"])
        finally:
            if orig_g is not None:
                os.environ["GEMINI_API_KEY"] = orig_g
            if orig_a is not None:
                os.environ["AI_API_KEY"] = orig_a

        # 3. Direct Browser -> Render upload with X-Upload-Auth token (no cookie!)
        tok_r = self.client_a.get("/api/auth/upload-token", headers=self.hdr)
        self.assertEqual(tok_r.status_code, 200, tok_r.text)
        tok = tok_r.json()["upload_token"]

        anon_client = TestClient(app_mod.app, base_url="http://127.0.0.1:8765")
        app_mod._ALLOWED_ORIGINS.add("https://file-lock-json.vercel.app")
        try:
            pre = anon_client.options(
                "/api/vault/files",
                headers={
                    "Origin": "https://file-lock-json.vercel.app",
                    "Access-Control-Request-Method": "POST",
                    "Access-Control-Request-Headers": "X-Requested-With, X-Upload-Auth",
                },
            )
            self.assertEqual(pre.status_code, 204, pre.text)
            self.assertEqual(pre.headers.get("access-control-allow-origin"), "https://file-lock-json.vercel.app")

            direct_up = anon_client.post(
                "/api/vault/files",
                files={"files": ("direct_invoice.txt", b"Invoice #909 GST tax subtotal INR 25000 payment due", "text/plain")},
                data={"auto_sort": "true"},
                headers={
                    **self.hdr,
                    "Origin": "https://file-lock-json.vercel.app",
                    "X-Upload-Auth": tok,
                },
            )
            self.assertEqual(direct_up.status_code, 200, direct_up.text)
            self.assertEqual(direct_up.json()["results"][0]["folder_name"], "Tax & Finance")
            self.assertEqual(direct_up.json()["results"][0]["file"]["name"], "direct_invoice.txt")
            self.assertIsNotNone(self.vault.get_file_row(user["id"], direct_up.json()["results"][0]["file"]["id"]))
        finally:
            app_mod._ALLOWED_ORIGINS.discard("https://file-lock-json.vercel.app")

    def test_resort_and_summarize_skip_s3_download_with_cached_excerpt(self) -> None:
        class CountingStorage(VaultStorageAdapter):
            def __init__(self):
                super().__init__(s3_endpoint="", s3_access_key="", s3_secret_key="", db_backend="sqlite")
                self.get_calls = 0

            def get_encrypted(self, storage_backend, storage_key, db_blob):
                self.get_calls += 1
                return super().get_encrypted(storage_backend, storage_key, db_blob)

        cs = CountingStorage()
        cached_vault = VaultService(self.db, self.auth._master_secret_bytes, storage=cs)
        uid = self._register_and_verify(self.client_a, "cache@example.com")["id"]

        bio_pdf = make_pdf_bytes("Plant molecular pharming uses genetically engineered plants for recombinant vaccine proteins.")
        ing = cached_vault.ingest_file(uid, "Plant Molecular Pharming_merged.pdf", bio_pdf, mime_type="application/pdf", auto_sort=True)
        fid = ing["file"]["id"]
        self.assertEqual(cs.get_calls, 0)

        # Re-sort & Summarize must NOT read the encrypted file blob at all!
        rs = cached_vault.resort_file(uid, fid)
        self.assertTrue(rs["used_cache"])
        self.assertEqual(rs["folder_name"], "Science & Biotech")
        self.assertEqual(cs.get_calls, 0)

        sm = cached_vault.summarize_vault_file(uid, fid)
        self.assertTrue(sm["summary"])
        self.assertEqual(cs.get_calls, 0)

        # Simulate legacy row without cached_excerpt_enc -> backfills ONCE, then zero reads again!
        self.db.execute("UPDATE vault_files SET cached_excerpt_enc = NULL WHERE id = ?", (fid,))
        rs2 = cached_vault.resort_file(uid, fid)
        self.assertFalse(rs2["used_cache"])
        self.assertEqual(cs.get_calls, 1)

        rs3 = cached_vault.resort_file(uid, fid)
        self.assertTrue(rs3["used_cache"])
        self.assertEqual(cs.get_calls, 1)

    def test_p1_linux_docx_fallbacks_mixed_merge_markdown_and_tight_expand(self) -> None:
        from unittest import mock
        from lxml import etree

        with tempfile.TemporaryDirectory() as tmp:
            jdir = Path(tmp)
            (jdir / "out").mkdir()
            png_p = jdir / "a.png"
            png_b = make_png_bytes((25, 110, 80), size=(120, 90))
            png_p.write_bytes(png_b)
            pdf_p = jdir / "b.pdf"
            pdf_p.write_bytes(make_pdf_bytes("PDF Merge Content Line"))

            # 1. Linux fallback (HAS_WIN32_WORD=False): images_to_word + merge_files -> docx without Word COM
            with mock.patch.object(app_mod, "HAS_WIN32_WORD", False):
                docx1 = jdir / "imgs.docx"
                app_mod.images_to_word([png_p], docx1, "docx", jdir)
                self.assertTrue(docx1.is_file())
                with zipfile.ZipFile(docx1, "r") as zf:
                    self.assertIn("word/document.xml", zf.namelist())
                    self.assertTrue(any(n.startswith("word/media/") for n in zf.namelist()))

                merged_docx = jdir / "merged.docx"
                pages, _note = app_mod.merge_files([docx1, pdf_p, png_p], merged_docx, "docx", jdir)
                self.assertGreaterEqual(pages, 3)
                _, md_merged, _ = app_mod._extract_docx_to_markdown(merged_docx, "clean")
                self.assertIn("PDF Merge Content Line", md_merged)
                with zipfile.ZipFile(merged_docx, "r") as zf:
                    media = [n for n in zf.namelist() if n.startswith("word/media/")]
                    self.assertGreaterEqual(len(media), 2)

            # 2. _convert_sync merge=True supports mixed PDF + image -> single PDF
            mix_res = app_mod._convert_sync([pdf_p, png_p], "jmix", jdir, "pdf", True, 200, "letter", 90)
            mix_pdf = jdir / "out" / mix_res["items"][0]["output_name"]
            self.assertEqual(mix_pdf.name, "combined_2_files.pdf")
            with pymupdf.open(str(mix_pdf)) as md:
                self.assertEqual(len(md), 2)
                self.assertAlmostEqual(md[1].rect.width, 792.0, delta=1.0)  # 120x90 landscape Letter

            # 3. _extract_docx_to_markdown handles w:ins + w:sdt and skips w:del; 'raw' == 'preserve'
            w_ns = app_mod.W_NS
            custom_docx = jdir / "tracked.docx"
            doc_xml = (
                f'<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
                f'<w:document xmlns:w="{w_ns}"><w:body>'
                f'<w:p><w:r><w:t>Hello </w:t></w:r>'
                f'<w:ins><w:r><w:t>Inserted</w:t></w:r></w:ins>'
                f'<w:del><w:r><w:t>Deleted</w:t></w:r></w:del></w:p>'
                f'<w:sdt><w:sdtContent><w:p><w:r><w:t>Inside Control</w:t></w:r></w:p></w:sdtContent></w:sdt>'
                f'<w:sectPr/></w:body></w:document>'
            ).encode("utf-8")
            with zipfile.ZipFile(merged_docx, "r") as zin, zipfile.ZipFile(custom_docx, "w") as zout:
                for info in zin.infolist():
                    if info.filename != "word/document.xml":
                        zout.writestr(info.filename, zin.read(info.filename))
                zout.writestr("word/document.xml", doc_xml)
                etree.fromstring(doc_xml)

            _, md_raw, _ = app_mod._extract_docx_to_markdown(custom_docx, "raw")
            _, md_pres, _ = app_mod._extract_docx_to_markdown(custom_docx, "preserve")
            self.assertEqual(md_raw, md_pres)
            self.assertIn("Hello Inserted", md_raw)
            self.assertIn("Inside Control", md_raw)
            self.assertNotIn("Deleted", md_raw)

            # 4. Tight headroom exact size expansion (+3 bytes on DOCX via ZIP comment fallback)
            tight_docx = jdir / "tight_out.docx"
            # First compress to deflate-9 base so +3 bytes enters tight < 7 byte headroom
            comp_docx = jdir / "comp_base.docx"
            app_mod._compress_docx_zip(custom_docx, comp_docx, "balanced", 70, 1200)
            target_tight_docx = comp_docx.stat().st_size + 3
            new_sz_d, _ = app_mod._build_docx_exact_size(comp_docx, tight_docx, target_bytes=target_tight_docx)
            self.assertEqual(new_sz_d, target_tight_docx)
            self.assertEqual(tight_docx.stat().st_size, target_tight_docx)


if __name__ == "__main__":
    unittest.main()
