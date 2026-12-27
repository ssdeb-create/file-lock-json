from __future__ import annotations

import os
import re
import sqlite3
import sys
import tempfile
import time
import unittest
from pathlib import Path

from starlette.testclient import TestClient

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import app as app_mod  # noqa: E402
from auth_service import (  # noqa: E402
    AuthRetentionService,
    build_totp_uri,
    mask_email,
    totp_code_for_step,
    verify_totp_code,
)
from db import Database  # noqa: E402
from mailer import EmailService  # noqa: E402


def _extract_6digit(text: str) -> str:
    m = re.search(r"\b(\d{6})\b", text)
    assert m is not None, f"No 6-digit code found in: {text!r}"
    return m.group(1)


class TwoFactorTotpAndResetGatingTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp_dir = Path(tempfile.mkdtemp(prefix="lfc_2fa_totp_"))
        self.sent_emails: list[dict[str, str]] = []
        self.db = Database(self.tmp_dir, database_url="", sqlite_path=self.tmp_dir / "test.db")
        self.mailer = EmailService(sink=lambda msg: self.sent_emails.append(msg))
        self.auth = AuthRetentionService(
            self.tmp_dir,
            self.db,
            self.mailer,
            master_secret="unit-test-2fa-master-secret-32b!",
        )

        self._orig_db = app_mod.DB
        self._orig_mailer = app_mod.EMAIL_SERVICE
        self._orig_auth = app_mod.AUTH_SERVICE
        app_mod.DB = self.db
        app_mod.EMAIL_SERVICE = self.mailer
        app_mod.AUTH_SERVICE = self.auth
        app_mod._RATE_BUCKETS.clear()

        self.client_a = TestClient(app_mod.app, base_url="http://127.0.0.1:8765")
        self.client_b = TestClient(app_mod.app, base_url="http://127.0.0.1:8765")
        self.client_a.__enter__()
        self.client_b.__enter__()

    def tearDown(self) -> None:
        self.client_a.__exit__(None, None, None)
        self.client_b.__exit__(None, None, None)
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

    def _register_and_verify(
        self,
        client: TestClient,
        email: str,
        password: str,
        *,
        enable_2fa: bool = False,
        recovery_email: str = "",
    ) -> dict:
        payload: dict = {"email": email, "password": password}
        if enable_2fa:
            payload["enable_2fa"] = True
            payload["recovery_email"] = recovery_email
        r = client.post("/api/auth/register", headers=self._headers(), json=payload)
        self.assertEqual(r.status_code, 200, r.text)
        ver_code = re.search(r"verification code is:\s*(\d{6})", self.sent_emails[-1]["text"]).group(1)
        r_ver = client.post("/api/auth/verify", headers=self._headers(), json={"email": email, "code": ver_code})
        self.assertEqual(r_ver.status_code, 200, r_ver.text)
        return r_ver.json()

    def test_rfc6238_totp_and_masking_helpers(self) -> None:
        # RFC 6238 SHA-1 test vector secret "12345678901234567890" -> base32 GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ
        rfc_secret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
        self.assertEqual(totp_code_for_step(rfc_secret, 59 // 30), "287082")
        self.assertEqual(verify_totp_code(rfc_secret, "287082", now=59), 1)
        # Replay protection rejects same or older step
        self.assertIsNone(verify_totp_code(rfc_secret, "287082", last_step=1, now=59))
        self.assertEqual(mask_email("backup@example.com"), "b***@example.com")
        uri = build_totp_uri(rfc_secret, "alice@example.com")
        self.assertTrue(uri.startswith("otpauth://totp/"))
        self.assertIn(f"secret={rfc_secret}", uri)

    def test_html_locks_new_password_and_uses_authenticator_ui(self) -> None:
        r = self.client_a.get("/")
        self.assertEqual(r.status_code, 200)
        html = r.text
        for elem_id in ("resetNewPwInput", "resetPwToggle", "resetConfirmPwInput", "resetSubmitBtn"):
            m = re.search(rf'<[^>]*id="{elem_id}"[^>]*>', html)
            self.assertIsNotNone(m, f"Missing #{elem_id}")
            self.assertIn("disabled", m.group(0), f"#{elem_id} must be disabled initially: {m.group(0)}")
        for expected in (
            "regEnable2faToggle",
            "login2faBox",
            "login2faTotpCodeInput",
            "resetTotpCodeInput",
            "twoFactorDialog",
            "tfaQrImg",
            "tfaManualKey",
            "tfaTotpCodeInput",
            "open2faBtn",
            "verifyResetCodeBtn",
            "verifyReset2faBtn",
        ):
            self.assertIn(f'id="{expected}"', html)
        self.assertNotIn("tfaSmsWarning", html)
        self.assertNotIn("regPhoneInput", html)

    def test_non_2fa_reset_requires_verified_code_grant(self) -> None:
        email = "single@example.com"
        pw1 = "First#StrongPass2026!"
        pw2 = "Second#StrongPass2027!"
        self._register_and_verify(self.client_a, email, pw1)
        self.client_a.post("/api/auth/logout", headers=self._headers(), json={})

        r_f = self.client_a.post("/api/auth/forgot-password", headers=self._headers(), json={"email": email})
        self.assertEqual(r_f.status_code, 200, r_f.text)
        self.assertFalse(bool(r_f.json().get("requires_2fa")))
        reset_code = re.search(r"reset code is:\s*(\d{6})", self.sent_emails[-1]["text"]).group(1)

        wrong_code = "000000" if reset_code != "000000" else "111111"
        self.assertEqual(
            self.client_a.post("/api/auth/verify-reset-code", headers=self._headers(), json={"email": email, "code": wrong_code}).status_code,
            400,
        )

        r_ok = self.client_a.post("/api/auth/verify-reset-code", headers=self._headers(), json={"email": email, "code": reset_code})
        self.assertEqual(r_ok.status_code, 200, r_ok.text)
        grant = r_ok.json()["reset_grant"]
        self.assertTrue(len(grant) >= 20)

        # Weak password fails without burning grant
        self.assertEqual(
            self.client_a.post("/api/auth/reset-password", headers=self._headers(), json={"reset_grant": grant, "new_password": "short"}).status_code,
            400,
        )

        # Strong password succeeds & consumes grant
        r_res = self.client_a.post("/api/auth/reset-password", headers=self._headers(), json={"reset_grant": grant, "new_password": pw2})
        self.assertEqual(r_res.status_code, 200, r_res.text)
        self.assertTrue(r_res.json()["authenticated"])
        self.assertEqual(
            self.client_a.post("/api/auth/reset-password", headers=self._headers(), json={"reset_grant": grant, "new_password": "Third#StrongPass2028!"}).status_code,
            400,
        )

    def test_full_totp_2fa_signup_new_device_login_recovery_replay_and_disable(self) -> None:
        email = "owner@example.com"
        rec_email = "backup@example.com"
        pw1 = "Owner#SecurePass2026!"
        pw2 = "Owner#RecoveredPass2027!"

        # Reject same recovery email on signup
        self.assertEqual(
            self.client_a.post(
                "/api/auth/register",
                headers=self._headers(),
                json={"email": email, "password": pw1, "enable_2fa": True, "recovery_email": email},
            ).status_code,
            400,
        )

        # Signup opting into optional 2FA
        ver = self._register_and_verify(
            self.client_a,
            email,
            pw1,
            enable_2fa=True,
            recovery_email=rec_email,
        )
        self.assertFalse(ver["user"]["two_factor_enabled"])
        self.assertTrue(ver["user"]["two_factor_setup_pending"])
        st = self.client_a.get("/api/auth/2fa/status", headers=self._headers()).json()
        self.assertEqual(st["pending_recovery_email"], rec_email)

        # Start 2FA enrollment -> sends recovery email code + returns TOTP secret & QR PNG data URL
        self.sent_emails.clear()
        r_start = self.client_a.post(
            "/api/auth/2fa/setup/start",
            headers=self._headers(),
            json={"recovery_email": rec_email},
        )
        self.assertEqual(r_start.status_code, 200, r_start.text)
        start_data = r_start.json()
        chal_id = start_data["challenge_id"]
        totp_secret = start_data["totp_secret"]
        self.assertTrue(start_data["qr_data_url"].startswith("data:image/png;base64,"))
        self.assertEqual(self.sent_emails[-1]["to"], rec_email)
        em_code = _extract_6digit(self.sent_emails[-1]["text"])
        base_step = int(time.time() // 30)
        totp_enroll = totp_code_for_step(totp_secret, base_step - 1)

        # Wrong authenticator code fails with specific enroll diagnostic
        wrong_totp = "000000" if totp_enroll != "000000" else "111111"
        r_wrong = self.client_a.post(
            "/api/auth/2fa/setup/confirm",
            headers=self._headers(),
            json={"challenge_id": chal_id, "recovery_code": em_code, "totp_code": wrong_totp},
        )
        self.assertEqual(r_wrong.status_code, 400)
        self.assertIn("authenticator app code", r_wrong.json()["error"].lower())

        # Expired TOTP code (~2.5 min old) is rejected with clock-skew/expired hint
        stale_totp = totp_code_for_step(totp_secret, base_step - 5)
        r_stale = self.client_a.post(
            "/api/auth/2fa/setup/confirm",
            headers=self._headers(),
            json={"challenge_id": chal_id, "recovery_code": em_code, "totp_code": stale_totp},
        )
        self.assertEqual(r_stale.status_code, 400)
        self.assertIn("expired", r_stale.json()["error"].lower())

        # Confirm with BOTH valid codes
        r_conf = self.client_a.post(
            "/api/auth/2fa/setup/confirm",
            headers=self._headers(),
            json={"challenge_id": chal_id, "recovery_code": em_code, "totp_code": totp_enroll},
        )
        self.assertEqual(r_conf.status_code, 200, r_conf.text)
        self.assertTrue(r_conf.json()["user"]["two_factor_enabled"])
        self.assertTrue(r_conf.json()["user"]["authenticator_enabled"])
        self.assertFalse(r_conf.json()["user"]["two_factor_setup_pending"])

        # Recovery email & TOTP secret are encrypted at rest
        urow = self.db.fetchone(
            "SELECT recovery_email_enc, totp_secret_enc FROM users WHERE email = ?",
            (email,),
        )
        self.assertNotIn(rec_email.encode("utf-8"), self.db.from_blob(urow["recovery_email_enc"]))
        self.assertNotIn(totp_secret.encode("utf-8"), self.db.from_blob(urow["totp_secret_enc"]))

        # Same trusted device (client_a) signs out & back in WITHOUT 2FA prompt
        self.client_a.post("/api/auth/logout", headers=self._headers(), json={})
        r_same = self.client_a.post("/api/auth/login", headers=self._headers(), json={"email": email, "password": pw1})
        self.assertEqual(r_same.status_code, 200, r_same.text)
        self.assertTrue(r_same.json()["authenticated"])
        self.assertFalse(r_same.json().get("requires_2fa"))

        # Different device (client_b) MUST pass recovery email code + fresh authenticator code
        self.sent_emails.clear()
        r_b1 = self.client_b.post("/api/auth/login", headers=self._headers(), json={"email": email, "password": pw1})
        self.assertEqual(r_b1.status_code, 200, r_b1.text)
        self.assertFalse(r_b1.json()["authenticated"])
        self.assertTrue(r_b1.json()["requires_2fa"])
        login_chal = r_b1.json()["challenge_id"]
        old_em = _extract_6digit(self.sent_emails[-1]["text"])

        # Replaying enrollment TOTP step MUST fail
        self.assertEqual(
            self.client_b.post(
                "/api/auth/login/verify-2fa",
                headers=self._headers(),
                json={"challenge_id": login_chal, "recovery_code": old_em, "totp_code": totp_enroll},
            ).status_code,
            400,
        )

        # Resend email code rotates old_em
        self.sent_emails.clear()
        r_resend = self.client_b.post("/api/auth/login/resend-2fa", headers=self._headers(), json={"challenge_id": login_chal})
        self.assertEqual(r_resend.status_code, 200, r_resend.text)
        new_em = _extract_6digit(self.sent_emails[-1]["text"])
        totp_login = totp_code_for_step(totp_secret, base_step)
        if old_em != new_em:
            self.assertEqual(
                self.client_b.post(
                    "/api/auth/login/verify-2fa",
                    headers=self._headers(),
                    json={"challenge_id": login_chal, "recovery_code": old_em, "totp_code": totp_login},
                ).status_code,
                400,
            )

        # Verify with trust_device=False
        r_b2 = self.client_b.post(
            "/api/auth/login/verify-2fa",
            headers=self._headers(),
            json={"challenge_id": login_chal, "recovery_code": new_em, "totp_code": totp_login, "trust_device": False},
        )
        self.assertEqual(r_b2.status_code, 200, r_b2.text)
        self.assertTrue(r_b2.json()["authenticated"])
        self.assertFalse(r_b2.json()["device_trusted"])

        # Already signed-in client_b skips 2FA; after logout it requires 2FA again
        self.assertTrue(self.client_b.post("/api/auth/login", headers=self._headers(), json={"email": email, "password": pw1}).json()["authenticated"])
        self.client_b.post("/api/auth/logout", headers=self._headers(), json={})
        self.assertTrue(self.client_b.post("/api/auth/login", headers=self._headers(), json={"email": email, "password": pw1}).json()["requires_2fa"])

        # Account recovery (Forgot Password) requires recovery email code + fresh authenticator code
        self.sent_emails.clear()
        r_fp = self.client_b.post("/api/auth/forgot-password", headers=self._headers(), json={"email": email})
        self.assertEqual(r_fp.status_code, 200, r_fp.text)
        self.assertTrue(r_fp.json()["requires_2fa"])
        fp_chal = r_fp.json()["challenge_id"]
        rec_mail = next(m for m in self.sent_emails if m["to"] == rec_email)
        prim_mail = next(m for m in self.sent_emails if m["to"] == email)
        self.assertNotIn("code is:", prim_mail["text"])
        fp_em = _extract_6digit(rec_mail["text"])

        # Single-factor bypass rejected with 403
        r_bypass = self.client_b.post(
            "/api/auth/reset-password",
            headers=self._headers(),
            json={"email": email, "code": fp_em, "new_password": pw2},
        )
        self.assertEqual(r_bypass.status_code, 403)
        self.assertEqual(r_bypass.json()["code"], "two_factor_required")

        # Next valid TOTP step unlocks reset_grant
        totp_reset = totp_code_for_step(totp_secret, base_step + 1)
        r_vfp = self.client_b.post(
            "/api/auth/verify-reset-code",
            headers=self._headers(),
            json={"challenge_id": fp_chal, "recovery_code": fp_em, "totp_code": totp_reset},
        )
        self.assertEqual(r_vfp.status_code, 200, r_vfp.text)
        fp_grant = r_vfp.json()["reset_grant"]

        r_do_reset = self.client_b.post(
            "/api/auth/reset-password",
            headers=self._headers(),
            json={"reset_grant": fp_grant, "new_password": pw2},
        )
        self.assertEqual(r_do_reset.status_code, 200, r_do_reset.text)
        self.assertTrue(r_do_reset.json()["authenticated"])

        # Old device A trusted cookie was revoked by password reset
        self.assertFalse(self.client_a.get("/api/auth/status", headers=self._headers()).json()["authenticated"])
        self.assertTrue(self.client_a.post("/api/auth/login", headers=self._headers(), json={"email": email, "password": pw2}).json()["requires_2fa"])

        # Disable requires current password
        self.assertEqual(
            self.client_b.post("/api/auth/2fa/disable", headers=self._headers(), json={"current_password": "Wrong#Password999!"}).status_code,
            401,
        )
        r_dis = self.client_b.post("/api/auth/2fa/disable", headers=self._headers(), json={"current_password": pw2})
        self.assertEqual(r_dis.status_code, 200, r_dis.text)
        self.assertFalse(r_dis.json()["user"]["two_factor_enabled"])

    def test_legacy_sqlite_migration_adds_totp_columns_and_tables(self) -> None:
        legacy_path = self.tmp_dir / "legacy.db"
        con = sqlite3.connect(str(legacy_path))
        con.execute(
            """
            CREATE TABLE users (
                id TEXT PRIMARY KEY,
                email TEXT UNIQUE NOT NULL,
                password_hash TEXT NOT NULL,
                password_enc BLOB,
                is_verified INTEGER NOT NULL DEFAULT 0,
                verified_at REAL,
                created_at REAL NOT NULL,
                updated_at REAL NOT NULL
            )
            """
        )
        con.execute(
            """
            CREATE TABLE password_resets (
                id TEXT PRIMARY KEY,
                user_id TEXT NOT NULL,
                email TEXT NOT NULL,
                code_hash TEXT NOT NULL,
                token_hash TEXT NOT NULL,
                attempts INTEGER NOT NULL DEFAULT 0,
                expires_at REAL NOT NULL,
                consumed_at REAL,
                created_at REAL NOT NULL
            )
            """
        )
        con.commit()
        con.close()

        legacy_db = Database(self.tmp_dir, database_url="", sqlite_path=legacy_path)
        legacy_db.init_schema()
        ucols = {r["name"] for r in legacy_db.fetchall("PRAGMA table_info(users)")}
        pcols = {r["name"] for r in legacy_db.fetchall("PRAGMA table_info(password_resets)")}
        tables = {r["name"] for r in legacy_db.fetchall("SELECT name FROM sqlite_master WHERE type='table'")}
        self.assertIn("two_factor_enabled", ucols)
        self.assertIn("two_factor_setup_pending", ucols)
        self.assertIn("recovery_email_enc", ucols)
        self.assertIn("totp_secret_enc", ucols)
        self.assertIn("last_totp_step", ucols)
        self.assertIn("grant_token_hash", pcols)
        self.assertIn("two_factor_challenges", tables)
        self.assertIn("trusted_devices", tables)


if __name__ == "__main__":
    unittest.main(verbosity=2)
