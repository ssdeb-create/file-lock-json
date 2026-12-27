from __future__ import annotations

import io
import os
import re
import sys
import tempfile
import time
import unittest
import zipfile
from pathlib import Path

from PIL import Image
from starlette.testclient import TestClient

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import app as app_mod  # noqa: E402
from auth_service import AuthRetentionService  # noqa: E402
from db import Database  # noqa: E402
from mailer import EmailService  # noqa: E402


def make_png_bytes(color=(37, 99, 235), size=(64, 64)) -> bytes:
    buf = io.BytesIO()
    im = Image.new("RGB", size, color)
    im.save(buf, format="PNG")
    return buf.getvalue()


class AuthAndRetentionTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp_dir = Path(tempfile.mkdtemp(prefix="lfc_test_"))
        self.sent_emails: list[dict[str, str]] = []
        self.db = Database(self.tmp_dir, database_url="", sqlite_path=self.tmp_dir / "test.db")
        self.mailer = EmailService(sink=lambda msg: self.sent_emails.append(msg))
        self.auth = AuthRetentionService(
            self.tmp_dir,
            self.db,
            self.mailer,
            master_secret="unit-test-master-secret-key-32bytes!",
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
    def _headers(extra: dict[str, str] | None = None) -> dict[str, str]:
        h = {"X-Requested-With": "LocalFileStudio"}
        if extra:
            h.update(extra)
        return h

    def _create_tab_session(self) -> dict[str, str]:
        r = self.client.post("/api/session", headers=self._headers())
        self.assertEqual(r.status_code, 200, r.text)
        data = r.json()
        return {
            "X-Requested-With": "LocalFileStudio",
            "X-Session-Id": data["session_id"],
            "X-Session-Token": data["session_token"],
        }

    def _register_and_verify(self, email: str, password: str) -> None:
        r = self.client.post(
            "/api/auth/register",
            headers=self._headers(),
            json={"email": email, "password": password},
        )
        self.assertEqual(r.status_code, 200, r.text)
        self.assertEqual(len(self.sent_emails), 1)
        mail_txt = self.sent_emails[-1]["text"]
        m = re.search(r"verification code is:\s*(\d{6})", mail_txt)
        self.assertIsNotNone(m, mail_txt)
        code = m.group(1)

        # Login before verification must be rejected with needs_verification
        r_pre = self.client.post(
            "/api/auth/login",
            headers=self._headers(),
            json={"email": email, "password": password},
        )
        self.assertEqual(r_pre.status_code, 403)
        self.assertTrue(r_pre.json().get("needs_verification"))

        r_ver = self.client.post(
            "/api/auth/verify",
            headers=self._headers(),
            json={"email": email, "code": code},
        )
        self.assertEqual(r_ver.status_code, 200, r_ver.text)
        self.assertTrue(r_ver.json()["authenticated"])

    def test_password_policy_enforced(self) -> None:
        bad_passwords = [
            "Short1!a",               # < 16 chars
            "alllowercase1234!@",     # no uppercase
            "ALLUPPERCASE1234!@",     # no lowercase
            "NoDigitsPassword!@#",    # no digit
            "NoSpecialChars123456",   # no special char
        ]
        for pw in bad_passwords:
            r = self.client.post(
                "/api/auth/register",
                headers=self._headers(),
                json={"email": "policy@example.com", "password": pw},
            )
            self.assertEqual(r.status_code, 400, f"Expected 400 for {pw!r}, got {r.status_code}")

    def test_verify_link_and_forgot_password(self) -> None:
        email = "Alice.User@example.com"
        password = "Strong#Password99!"  # 18 chars, upper, lower, digit, special
        r = self.client.post(
            "/api/auth/register",
            headers=self._headers(),
            json={"email": email, "password": password},
        )
        self.assertEqual(r.status_code, 200, r.text)
        mail_txt = self.sent_emails[-1]["text"]
        m = re.search(r"/verify-email\?token=([A-Za-z0-9_-]+)", mail_txt)
        self.assertIsNotNone(m, mail_txt)
        token = m.group(1)

        # GET /verify-email redirects cleanly to /?verify_token=...
        r_redir = self.client.get(f"/verify-email?token={token}", follow_redirects=False)
        self.assertEqual(r_redir.status_code, 302)
        self.assertIn(f"verify_token={token}", r_redir.headers["location"])

        # POST /api/auth/verify with token authenticates user
        r_ver = self.client.post("/api/auth/verify", headers=self._headers(), json={"token": token})
        self.assertEqual(r_ver.status_code, 200, r_ver.text)
        self.assertEqual(r_ver.json()["user"]["email"], "alice.user@example.com")

        # Forgot password sends a single-use reset code & link (NEVER plaintext password)
        r_forgot = self.client.post(
            "/api/auth/forgot-password",
            headers=self._headers(),
            json={"email": "alice.user@example.com"},
        )
        self.assertEqual(r_forgot.status_code, 200, r_forgot.text)
        self.assertEqual(len(self.sent_emails), 3)
        self.assertIn("[No-Reply]", self.sent_emails[1]["subject"])
        reset_mail = self.sent_emails[-1]["text"]
        self.assertNotIn(password, reset_mail)
        self.assertEqual(self.sent_emails[-1]["to"], "alice.user@example.com")
        m_reset_tok = re.search(r"/reset-password\?token=([A-Za-z0-9_-]+)", reset_mail)
        self.assertIsNotNone(m_reset_tok, reset_mail)

        # GET /reset-password redirects cleanly to /?reset_token=...
        r_reset_redir = self.client.get(f"/reset-password?token={m_reset_tok.group(1)}", follow_redirects=False)
        self.assertEqual(r_reset_redir.status_code, 302)
        self.assertIn(f"reset_token={m_reset_tok.group(1)}", r_reset_redir.headers["location"])

        # Complete reset via token (single-use)
        reset_pw = "Reset#StrongPass2028!"
        r_reset = self.client.post(
            "/api/auth/reset-password",
            headers=self._headers(),
            json={"token": m_reset_tok.group(1), "new_password": reset_pw},
        )
        self.assertEqual(r_reset.status_code, 200, r_reset.text)
        self.assertTrue(r_reset.json()["authenticated"])
        # Replaying same reset token fails
        self.assertEqual(
            self.client.post(
                "/api/auth/reset-password",
                headers=self._headers(),
                json={"token": m_reset_tok.group(1), "new_password": "Another#StrongPass2029!"},
            ).status_code,
            400,
        )
        # No plaintext password blob stored in DB
        urow = self.db.fetchone("SELECT password_enc FROM users WHERE email = ?", ("alice.user@example.com",))
        self.assertFalse(self.db.from_blob(urow["password_enc"]))

    def test_guest_mode_wipes_on_tab_close_and_never_stores_history(self) -> None:
        tab_hdrs = self._create_tab_session()
        png_bytes = make_png_bytes()
        r = self.client.post(
            "/api/convert",
            headers=tab_hdrs,
            files=[("files", ("guest_photo.png", png_bytes, "image/png"))],
            data={"target_format": "pdf", "job_title": "Guest Secret Job"},
        )
        self.assertEqual(r.status_code, 200, r.text)
        data = r.json()
        self.assertFalse(data["signed_in"])
        dl_url = data["items"][0]["download_url"]

        # Immediate download works while tab is alive
        r_dl = self.client.get(dl_url, headers=tab_hdrs)
        self.assertEqual(r_dl.status_code, 200)
        self.assertTrue(r_dl.content.startswith(b"%PDF-"))

        # DB must have 0 task_history and 0 retained_files
        self.assertEqual(self.db.fetchone("SELECT COUNT(*) AS c FROM task_history")["c"], 0)
        self.assertEqual(self.db.fetchone("SELECT COUNT(*) AS c FROM retained_files")["c"], 0)

        # Tab close wipe deletes ephemeral access completely
        self.client.post("/api/session/wipe", headers=tab_hdrs, json={"session_id": tab_hdrs["X-Session-Id"]})
        r_after = self.client.get(dl_url, headers=tab_hdrs)
        self.assertEqual(r_after.status_code, 401)

    def test_signed_in_retention_survives_tab_close_and_expires_after_1d_and_7d(self) -> None:
        email = "member@example.com"
        password = "MySecure!Pass2026#"
        self._register_and_verify(email, password)

        tab_hdrs = self._create_tab_session()
        png_1 = make_png_bytes((220, 38, 38), (80, 80))
        png_2 = make_png_bytes((16, 185, 129), (80, 80))

        r = self.client.post(
            "/api/convert",
            headers=tab_hdrs,
            files=[
                ("files", ("ExactInput_One.png", png_1, "image/png")),
                ("files", ("ExactInput_Two.png", png_2, "image/png")),
            ],
            data={"target_format": "pdf", "merge": "false", "job_title": "ID Scans Batch"},
        )
        self.assertEqual(r.status_code, 200, r.text)
        res = r.json()
        self.assertTrue(res["signed_in"])
        self.assertEqual(res["job_title"], "ID Scans Batch")
        self.assertEqual(len(res["items"]), 2)

        # Uploaded files must be shredded from jobs/ immediately
        self.assertEqual(list(app_mod.JOBS_DIR.iterdir()), [])

        # Encrypted retained blobs must NOT store uploaded PNGs and must not equal plaintext PDF
        rf_rows = self.db.fetchall("SELECT id, output_filename, encrypted_blob FROM retained_files")
        self.assertEqual(len(rf_rows), 2)
        for row in rf_rows:
            blob = self.db.from_blob(row["encrypted_blob"])
            self.assertFalse(blob.startswith(b"%PDF-"))
            self.assertNotIn(png_1, blob)
            self.assertNotIn(png_2, blob)
            self.assertIn(row["output_filename"], {"ExactInput_One.pdf", "ExactInput_Two.pdf"})

        # Simulate tab close! Ephemeral tab download wipes, but signed-in history & 1-day outputs survive
        self.client.post("/api/session/wipe", headers=tab_hdrs, json={"session_id": tab_hdrs["X-Session-Id"]})
        r_ephemeral = self.client.get(res["items"][0]["download_url"], headers=tab_hdrs)
        self.assertEqual(r_ephemeral.status_code, 401)

        # User comes back (or logs back in on another browser) within 1 day
        r_hist = self.client.get("/api/history", headers=self._headers())
        self.assertEqual(r_hist.status_code, 200, r_hist.text)
        tasks = r_hist.json()["tasks"]
        self.assertEqual(len(tasks), 1)
        t = tasks[0]
        self.assertEqual(t["job_title"], "ID Scans Batch")
        self.assertEqual(t["input_filenames"], ["ExactInput_One.png", "ExactInput_Two.png"])
        self.assertEqual(t["output_filenames"], ["ExactInput_One.pdf", "ExactInput_Two.pdf"])
        self.assertEqual(len(t["files"]), 2)
        self.assertIsNotNone(t["bundle_url"])

        # Download single retained file after tab close
        dl_hist_url = t["files"][0]["download_url"]
        r_dl1 = self.client.get(dl_hist_url, headers=self._headers())
        self.assertEqual(r_dl1.status_code, 200)
        self.assertTrue(r_dl1.content.startswith(b"%PDF-"))

        # Download bundle ZIP built from retained files
        r_zip = self.client.get(t["bundle_url"], headers=self._headers())
        self.assertEqual(r_zip.status_code, 200)
        with zipfile.ZipFile(io.BytesIO(r_zip.content), "r") as zf:
            self.assertEqual(sorted(zf.namelist()), ["ExactInput_One.pdf", "ExactInput_Two.pdf"])

        # Simulate > 1 day elapsed: retained_files expire, while 7-day task_history metadata stays
        past = time.time() - 10
        self.db.execute("UPDATE retained_files SET expires_at = ?", (past,))
        r_expired_dl = self.client.get(dl_hist_url, headers=self._headers())
        self.assertEqual(r_expired_dl.status_code, 410)

        r_hist_day3 = self.client.get("/api/history", headers=self._headers())
        self.assertEqual(r_hist_day3.status_code, 200)
        tasks_day3 = r_hist_day3.json()["tasks"]
        self.assertEqual(len(tasks_day3), 1)
        self.assertEqual(tasks_day3[0]["files"], [])
        self.assertEqual(tasks_day3[0]["output_filenames"], ["ExactInput_One.pdf", "ExactInput_Two.pdf"])

        # Simulate > 7 days elapsed: task_history also purges
        self.db.execute("UPDATE task_history SET expires_at = ?", (past,))
        r_hist_day8 = self.client.get("/api/history", headers=self._headers())
        self.assertEqual(r_hist_day8.status_code, 200)
        self.assertEqual(r_hist_day8.json()["tasks"], [])

    def test_compress_expand_merge_history_delete_and_logout(self) -> None:
        email = "ops@example.com"
        password = "OpsUser!Strong2026#"
        # Register + resend verification test
        r_reg = self.client.post(
            "/api/auth/register",
            headers=self._headers(),
            json={"email": email, "password": password},
        )
        self.assertEqual(r_reg.status_code, 200)
        first_mail = self.sent_emails[-1]["text"]
        first_code = re.search(r"verification code is:\s*(\d{6})", first_mail).group(1)

        r_res = self.client.post(
            "/api/auth/resend-verification",
            headers=self._headers(),
            json={"email": email},
        )
        self.assertEqual(r_res.status_code, 200)
        second_mail = self.sent_emails[-1]["text"]
        second_code = re.search(r"verification code is:\s*(\d{6})", second_mail).group(1)

        # Old code must fail once replaced
        if first_code != second_code:
            r_old = self.client.post(
                "/api/auth/verify",
                headers=self._headers(),
                json={"email": email, "code": first_code},
            )
            self.assertEqual(r_old.status_code, 400)

        r_ver = self.client.post(
            "/api/auth/verify",
            headers=self._headers(),
            json={"email": email, "code": second_code},
        )
        self.assertEqual(r_ver.status_code, 200)

        tab_hdrs = self._create_tab_session()
        png_a = make_png_bytes((20, 40, 200), (200, 200))
        png_b = make_png_bytes((200, 120, 20), (200, 200))

        # Compress
        r_comp = self.client.post(
            "/api/compress",
            headers=tab_hdrs,
            files=[("files", ("PhotoA.png", png_a, "image/png"))],
            data={"compress_mode": "preset", "preset": "balanced", "job_title": "Compress PhotoA"},
        )
        self.assertEqual(r_comp.status_code, 200, r_comp.text)

        # Expand exact size
        r_exp = self.client.post(
            "/api/expand",
            headers=tab_hdrs,
            files=[("files", ("PhotoB.png", png_b, "image/png"))],
            data={"expand_mode": "exact_size", "target_size": "30", "target_unit": "kb", "job_title": "Expand PhotoB 30KB"},
        )
        self.assertEqual(r_exp.status_code, 200, r_exp.text)

        # Merge
        r_merge = self.client.post(
            "/api/merge",
            headers=tab_hdrs,
            files=[
                ("files", ("Page1.png", png_a, "image/png")),
                ("files", ("Page2.png", png_b, "image/png")),
            ],
            data={"target_format": "pdf", "job_title": "MergedTwoPages"},
        )
        self.assertEqual(r_merge.status_code, 200, r_merge.text)

        r_hist = self.client.get("/api/history", headers=self._headers())
        self.assertEqual(r_hist.status_code, 200)
        tasks = r_hist.json()["tasks"]
        self.assertEqual(len(tasks), 3)
        titles = [t["job_title"] for t in tasks]
        self.assertEqual(titles, ["MergedTwoPages", "Expand PhotoB 30KB", "Compress PhotoA"])
        self.assertEqual(tasks[0]["input_filenames"], ["Page1.png", "Page2.png"])
        self.assertEqual(tasks[0]["output_filenames"], ["Page1_merged.pdf"])

        # Delete single retained file & verify 404 on download
        fid = tasks[0]["files"][0]["file_id"]
        r_del_f = self.client.delete(f"/api/history/files/{fid}", headers=self._headers())
        self.assertEqual(r_del_f.status_code, 200)
        self.assertEqual(self.client.get(f"/api/history/files/{fid}", headers=self._headers()).status_code, 404)

        # Delete task history entry
        tid = tasks[1]["task_id"]
        r_del_t = self.client.delete(f"/api/history/tasks/{tid}", headers=self._headers())
        self.assertEqual(r_del_t.status_code, 200)

        # Logout revokes session cookie
        r_out = self.client.post("/api/auth/logout", headers=self._headers(), json={})
        self.assertEqual(r_out.status_code, 200)
        self.assertFalse(self.client.get("/api/auth/status", headers=self._headers()).json()["authenticated"])
        self.assertEqual(self.client.get("/api/history", headers=self._headers()).status_code, 401)

    def test_change_password_and_noreply_emails(self) -> None:
        email = "changepw@example.com"
        old_pw = "OldSecure!Pass2026#"
        new_pw = "NewSecure!Pass2027$"

        # Unauthenticated change-password rejected
        r_unauth = self.client.post(
            "/api/auth/change-password",
            headers=self._headers(),
            json={"current_password": old_pw, "new_password": new_pw},
        )
        self.assertEqual(r_unauth.status_code, 401)

        self._register_and_verify(email, old_pw)
        # Registration verification + sign-up confirmed welcome emails both carry no-reply markers
        self.assertEqual(len(self.sent_emails), 2)
        self.assertIn("[No-Reply]", self.sent_emails[0]["subject"])
        self.assertIn("no-reply", self.sent_emails[0]["text"].lower())
        self.assertIn("[No-Reply]", self.sent_emails[1]["subject"])
        self.assertIn("Sign Up Confirmed", self.sent_emails[1]["html"])

        # Wrong current password rejected
        r_wrong = self.client.post(
            "/api/auth/change-password",
            headers=self._headers(),
            json={"current_password": "Wrong!Password2026#", "new_password": new_pw},
        )
        self.assertEqual(r_wrong.status_code, 401)

        # Weak new password rejected
        r_weak = self.client.post(
            "/api/auth/change-password",
            headers=self._headers(),
            json={"current_password": old_pw, "new_password": "short"},
        )
        self.assertEqual(r_weak.status_code, 400)

        # Same password rejected
        r_same = self.client.post(
            "/api/auth/change-password",
            headers=self._headers(),
            json={"current_password": old_pw, "new_password": old_pw},
        )
        self.assertEqual(r_same.status_code, 400)

        # Valid change password succeeds & sends no-reply alert without leaking plaintext password
        r_ok = self.client.post(
            "/api/auth/change-password",
            headers=self._headers(),
            json={"current_password": old_pw, "new_password": new_pw},
        )
        self.assertEqual(r_ok.status_code, 200, r_ok.text)
        self.assertTrue(r_ok.json()["email_notified"])
        self.assertEqual(len(self.sent_emails), 3)
        pw_alert = self.sent_emails[-1]
        self.assertIn("[No-Reply]", pw_alert["subject"])
        self.assertIn("password was changed", pw_alert["subject"].lower())
        self.assertNotIn(new_pw, pw_alert["text"])

        # Old password no longer signs in; new password works; forgot-password sends reset code (no plaintext pw)
        mcp_tok = self.client.post("/api/mcp/tokens", headers=self._headers(), json={"label": "TestApp"}).json()
        self.assertIsNotNone(self.auth.get_user_by_mcp_token(mcp_tok["token"]))
        up_tok = self.client.get("/api/auth/upload-token", headers=self._headers()).json()["upload_token"]
        self.assertIsNotNone(self.auth.get_user_by_upload_token(up_tok))

        self.client.post("/api/auth/logout", headers=self._headers(), json={})
        # Logout invalidates bound upload token immediately
        self.assertIsNone(self.auth.get_user_by_upload_token(up_tok))

        self.assertEqual(
            self.client.post("/api/auth/login", headers=self._headers(), json={"email": email, "password": old_pw}).status_code,
            401,
        )
        self.assertEqual(
            self.client.post("/api/auth/login", headers=self._headers(), json={"email": email, "password": new_pw}).status_code,
            200,
        )
        # Re-check change_password revokes active MCP tokens too
        r_ok2 = self.client.post(
            "/api/auth/change-password",
            headers=self._headers(),
            json={"current_password": new_pw, "new_password": "ThirdSecure!Pass2028$"},
        )
        self.assertEqual(r_ok2.status_code, 200, r_ok2.text)
        self.assertIsNone(self.auth.get_user_by_mcp_token(mcp_tok["token"]))

        self.assertEqual(
            self.client.post("/api/auth/forgot-password", headers=self._headers(), json={"email": email}).status_code,
            200,
        )
        self.assertNotIn("ThirdSecure!Pass2028$", self.sent_emails[-1]["text"])
        reset_code = re.search(r"reset code is:\s*(\d{6})", self.sent_emails[-1]["text"]).group(1)
        r_res_pw = self.client.post(
            "/api/auth/reset-password",
            headers=self._headers(),
            json={"email": email, "code": reset_code, "new_password": "FourthSecure!Pass2029$"},
        )
        self.assertEqual(r_res_pw.status_code, 200, r_res_pw.text)

    def test_security_middleware_requires_client_header(self) -> None:
        r_home = self.client.get("/")
        self.assertEqual(r_home.status_code, 200)
        self.assertIn("Sign In / Sign Up", r_home.text)
        self.assertIn("Create account", r_home.text)
        self.assertIn("Change password", r_home.text)
        self.assertIn('id="workspaceSection" class="dashboard-shell hidden"', r_home.text)
        r = self.client.get("/api/auth/status")
        self.assertEqual(r.status_code, 403)
        r_ok = self.client.get("/api/auth/status", headers=self._headers())
        self.assertEqual(r_ok.status_code, 200)

        # Malformed Host header with CSP injection attempt is rejected
        r_bad_host = self.client.get("/", headers={"Host": "127.0.0.1:8765;evil"})
        self.assertEqual(r_bad_host.status_code, 403)

    def test_ws_ticket_unauthenticated_close_does_not_arm_reaper(self) -> None:
        sh = self._create_tab_session()
        sid = sh["X-Session-Id"]
        tok = sh["X-Session-Token"]
        with self.client.websocket_connect("/api/ws/ticket", headers={"host": "127.0.0.1:8765"}) as ws:
            ws.send_json({"session_id": sid, "session_token": "wrong-token"})
            close_msg = ws.receive()
            self.assertEqual(close_msg.get("type"), "websocket.close")
            self.assertEqual(close_msg.get("code"), 1008)
        with app_mod._SESSIONS_LOCK:
            sess = app_mod._SESSIONS.get(sid)
            self.assertIsNotNone(sess)
            self.assertIsNone(sess["ws_disconnected_at"])
            self.assertFalse(sess["wiped"])

        # Authenticated WS connect/disconnect DOES arm reaper normally
        with self.client.websocket_connect("/api/ws/ticket", headers={"host": "127.0.0.1:8765"}) as ws2:
            ws2.send_json({"session_id": sid, "session_token": tok})
            live_msg = ws2.receive_json()
            self.assertEqual(live_msg.get("type"), "ticket_live")
        with app_mod._SESSIONS_LOCK:
            sess = app_mod._SESSIONS.get(sid)
            self.assertIsNotNone(sess)
            self.assertIsNotNone(sess["ws_disconnected_at"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
