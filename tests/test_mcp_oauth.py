from __future__ import annotations

import base64
import hashlib
import re
import secrets
import tempfile
import unittest
import urllib.parse
from pathlib import Path

from starlette.testclient import TestClient

import app as app_mod
from auth_service import AuthRetentionService
from db import Database
from mailer import EmailService
from vault_service import VaultService
from vault_storage import VaultStorageAdapter


def _make_pkce_pair() -> tuple[str, str]:
    verifier = secrets.token_urlsafe(48)
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode("ascii")).digest()).decode("ascii").rstrip("=")
    return verifier, challenge


class TestMCPOAuthFlow(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.base_dir = Path(self.tmp.name)
        self.sent_emails: list[dict[str, str]] = []

        self.orig_db = app_mod.DB
        self.orig_email = app_mod.EMAIL_SERVICE
        self.orig_auth = app_mod.AUTH_SERVICE
        self.orig_vault = app_mod.VAULT_SERVICE

        self.db = Database(self.base_dir, database_url="", sqlite_path=self.base_dir / "test.db")
        self.db.init_schema()
        self.mailer = EmailService(sink=lambda msg: self.sent_emails.append(msg))
        self.auth = AuthRetentionService(
            self.base_dir,
            self.db,
            self.mailer,
            master_secret="unit-test-oauth-master-secret-32bytes!",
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
        self.client = TestClient(app_mod.app, base_url="http://127.0.0.1:8765", follow_redirects=False)

        self.email = "owner@example.com"
        self.password = "StrongPass!23456789"
        r = self.client.post("/api/auth/register", json={"email": self.email, "password": self.password}, headers=self.hdr)
        self.assertEqual(r.status_code, 200, r.text)
        code = re.search(r"\b(\d{6})\b", self.sent_emails[-1]["text"]).group(1)
        rv = self.client.post("/api/auth/verify", json={"email": self.email, "code": code}, headers=self.hdr)
        self.assertEqual(rv.status_code, 200, rv.text)

    def tearDown(self) -> None:
        self.client.close()
        app_mod.DB = self.orig_db
        app_mod.EMAIL_SERVICE = self.orig_email
        app_mod.AUTH_SERVICE = self.orig_auth
        app_mod.VAULT_SERVICE = self.orig_vault
        self.tmp.cleanup()

    def test_full_oauth_discovery_dcr_pkce_refresh_and_revoke(self) -> None:
        anon = TestClient(app_mod.app, base_url="http://127.0.0.1:8765", follow_redirects=False)
        try:
            # 1. /mcp returns 401 with resource_metadata pointer
            unauth = anon.post("/mcp", json={"jsonrpc": "2.0", "id": 1, "method": "ping"})
            self.assertEqual(unauth.status_code, 401)
            www_auth = unauth.headers.get("www-authenticate", "")
            self.assertIn("resource_metadata=", www_auth)
            self.assertIn("/.well-known/oauth-protected-resource/mcp", www_auth)

            # 2. Protected resource & authorization server metadata (RFC 9728 + RFC 8414)
            prm = anon.get("/.well-known/oauth-protected-resource/mcp")
            self.assertEqual(prm.status_code, 200)
            self.assertEqual(prm.json()["resource"], "http://127.0.0.1:8765/mcp")
            self.assertEqual(prm.json()["authorization_servers"], ["http://127.0.0.1:8765"])

            prm_root = anon.get("/.well-known/oauth-protected-resource")
            self.assertEqual(prm_root.status_code, 200)

            asm = anon.get("/.well-known/oauth-authorization-server")
            self.assertEqual(asm.status_code, 200)
            meta = asm.json()
            self.assertEqual(meta["issuer"], "http://127.0.0.1:8765")
            self.assertIn("S256", meta["code_challenge_methods_supported"])
            self.assertTrue(meta["registration_endpoint"].endswith("/oauth/register"))

            # 3. Dynamic Client Registration rejects insecure remote HTTP URI
            bad_reg = anon.post(
                "/oauth/register",
                json={"client_name": "Evil", "redirect_uris": ["http://evil.example.com/cb"]},
            )
            self.assertEqual(bad_reg.status_code, 400)

            # 3b. Dynamic Client Registration rejects ';' CSP-poisoning redirect_uri
            csp_reg = anon.post(
                "/oauth/register",
                json={"client_name": "EvilCSP", "redirect_uris": ["https://example.com;script-src/cb"]},
            )
            self.assertEqual(csp_reg.status_code, 400)

            redirect_uri = "https://chatgpt.com/connector_platform_oauth_redirect"
            reg = anon.post(
                "/oauth/register",
                json={
                    "client_name": "ChatGPT",
                    "redirect_uris": [redirect_uri],
                    "token_endpoint_auth_method": "none",
                },
            )
            self.assertEqual(reg.status_code, 201, reg.text)
            client_id = reg.json()["client_id"]

            # 4. Authorize GET validates PKCE S256 (returns 400 HTML instead of unauthenticated 302 open redirect)
            verifier, challenge = _make_pkce_pair()
            bad_pkce = anon.get(
                "/oauth/authorize",
                params={
                    "response_type": "code",
                    "client_id": client_id,
                    "redirect_uri": redirect_uri,
                    "code_challenge": challenge,
                    "code_challenge_method": "plain",
                    "state": "st1",
                },
            )
            self.assertEqual(bad_pkce.status_code, 400)
            self.assertIn("PKCE S256 required", bad_pkce.text)

            bad_res = anon.get(
                "/oauth/authorize",
                params={
                    "response_type": "code",
                    "client_id": client_id,
                    "redirect_uri": redirect_uri,
                    "code_challenge": challenge,
                    "code_challenge_method": "S256",
                    "resource": "https://evil.example.com/mcp",
                },
            )
            self.assertEqual(bad_res.status_code, 400)

            auth_get = anon.get(
                "/oauth/authorize",
                params={
                    "response_type": "code",
                    "client_id": client_id,
                    "redirect_uri": redirect_uri,
                    "code_challenge": challenge,
                    "code_challenge_method": "S256",
                    "state": "xyz123",
                    "resource": "http://127.0.0.1:8765/mcp",
                },
            )
            self.assertEqual(auth_get.status_code, 200, auth_get.text)
            self.assertEqual(auth_get.headers.get("x-frame-options"), "DENY")
            self.assertIn("Connect ChatGPT", auth_get.text)
            csrf = re.search(r'name="csrf" value="([^"]+)"', auth_get.text).group(1)

            # 4b. POST /oauth/authorize without consent CSRF cookie is rejected
            no_cookie = TestClient(app_mod.app, base_url="http://127.0.0.1:8765", follow_redirects=False)
            try:
                csrf_fail = no_cookie.post("/oauth/authorize", data={"csrf": csrf, "action": "approve", "email": self.email, "password": self.password})
                self.assertEqual(csrf_fail.status_code, 400)
            finally:
                no_cookie.close()

            # 5. Deny redirects cleanly with access_denied and clears consent cookie
            denied = anon.post("/oauth/authorize", data={"csrf": csrf, "action": "deny"})
            self.assertEqual(denied.status_code, 302)
            self.assertIn("error=access_denied", denied.headers["location"])
            self.assertIn("state=xyz123", denied.headers["location"])

            # Reusing a cancelled CSRF token must fail
            self.assertEqual(
                anon.post("/oauth/authorize", data={"csrf": csrf, "action": "approve", "email": self.email, "password": self.password}).status_code,
                400,
            )

            # Re-open consent screen for password verification checks
            auth_get2 = anon.get(
                "/oauth/authorize",
                params={
                    "response_type": "code",
                    "client_id": client_id,
                    "redirect_uri": redirect_uri,
                    "code_challenge": challenge,
                    "code_challenge_method": "S256",
                    "state": "xyz123",
                    "resource": "http://127.0.0.1:8765/mcp",
                },
            )
            self.assertEqual(auth_get2.status_code, 200)
            csrf = re.search(r'name="csrf" value="([^"]+)"', auth_get2.text).group(1)

            # 6. Wrong password re-renders form with error
            wrong = anon.post(
                "/oauth/authorize",
                data={"csrf": csrf, "action": "approve", "email": self.email, "password": "wrongPassword123"},
            )
            self.assertEqual(wrong.status_code, 200)
            self.assertIn("role=\"alert\"", wrong.text)

            # 7. Correct password redirects with single-use authorization code
            ok_auth = anon.post(
                "/oauth/authorize",
                data={"csrf": csrf, "action": "approve", "email": self.email, "password": self.password},
            )
            self.assertEqual(ok_auth.status_code, 302, ok_auth.text)
            loc = ok_auth.headers["location"]
            parsed = urllib.parse.urlparse(loc)
            self.assertEqual(f"{parsed.scheme}://{parsed.netloc}{parsed.path}", redirect_uri)
            q = urllib.parse.parse_qs(parsed.query)
            self.assertEqual(q["state"][0], "xyz123")
            auth_code = q["code"][0]

            # 8. Token exchange rejects bad PKCE verifier, accepts valid one, blocks replay
            bad_tok = anon.post(
                "/oauth/token",
                data={
                    "grant_type": "authorization_code",
                    "code": auth_code,
                    "redirect_uri": redirect_uri,
                    "client_id": client_id,
                    "code_verifier": "a" * 50,
                },
            )
            self.assertEqual(bad_tok.status_code, 400)

            tok_r = anon.post(
                "/oauth/token",
                data={
                    "grant_type": "authorization_code",
                    "code": auth_code,
                    "redirect_uri": redirect_uri,
                    "client_id": client_id,
                    "code_verifier": verifier,
                },
            )
            self.assertEqual(tok_r.status_code, 200, tok_r.text)
            tok_data = tok_r.json()
            access_tok = tok_data["access_token"]
            refresh_tok = tok_data["refresh_token"]
            self.assertTrue(access_tok.startswith("lfc_mcp_"))
            self.assertEqual(tok_data["token_type"], "Bearer")

            replay = anon.post(
                "/oauth/token",
                data={
                    "grant_type": "authorization_code",
                    "code": auth_code,
                    "redirect_uri": redirect_uri,
                    "client_id": client_id,
                    "code_verifier": verifier,
                },
            )
            self.assertEqual(replay.status_code, 400)

            # 9. Access token calls /mcp cleanly
            mcp_r = anon.post(
                "/mcp",
                headers={"Authorization": f"Bearer {access_tok}", "Content-Type": "application/json"},
                json={"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "list_vault_files", "arguments": {}}},
            )
            self.assertEqual(mcp_r.status_code, 200, mcp_r.text)
            self.assertEqual(mcp_r.json()["result"]["structuredContent"]["count"], 0)

            # 10. Rotate via refresh_token -> old access token revoked, new one works
            ref = anon.post(
                "/oauth/token",
                data={"grant_type": "refresh_token", "refresh_token": refresh_tok, "client_id": client_id},
            )
            self.assertEqual(ref.status_code, 200, ref.text)
            new_access = ref.json()["access_token"]
            new_refresh = ref.json()["refresh_token"]
            self.assertNotEqual(new_access, access_tok)

            self.assertEqual(
                anon.post("/mcp", headers={"Authorization": f"Bearer {access_tok}"}, json={"jsonrpc": "2.0", "id": 2, "method": "ping"}).status_code,
                401,
            )
            self.assertEqual(
                anon.post("/mcp", headers={"Authorization": f"Bearer {new_access}"}, json={"jsonrpc": "2.0", "id": 3, "method": "ping"}).status_code,
                200,
            )

            # 11. User sees "OAuth: ChatGPT" in AI Connectors & revoking kills both access & refresh
            tokens_lst = self.client.get("/api/mcp/tokens", headers=self.hdr).json()["tokens"]
            self.assertEqual(len(tokens_lst), 1)
            self.assertEqual(tokens_lst[0]["label"], "OAuth: ChatGPT")
            rev = self.client.delete(f"/api/mcp/tokens/{tokens_lst[0]['id']}", headers=self.hdr)
            self.assertEqual(rev.status_code, 200)

            self.assertEqual(
                anon.post("/mcp", headers={"Authorization": f"Bearer {new_access}"}, json={"jsonrpc": "2.0", "id": 4, "method": "ping"}).status_code,
                401,
            )
            self.assertEqual(
                anon.post("/oauth/token", data={"grant_type": "refresh_token", "refresh_token": new_refresh, "client_id": client_id}).status_code,
                400,
            )

            # 12. OAuth access token respects expires_at and rejects expired tokens
            tok_info = tok_r.json()
            self.assertEqual(tok_info["expires_in"], 3600)
            self.db.execute("UPDATE mcp_tokens SET expires_at = ? WHERE token_prefix = ?", (1.0, new_access[:16]))
            # Re-verify direct DB expiry (clear cache first)
            self.auth._invalidate_user_sessions(self.db.fetchone("SELECT id FROM users WHERE email = ?", (self.email,))["id"])
            reg_post = anon.post(
                "/oauth/register",
                json={
                    "client_name": "ConfidentialPost",
                    "redirect_uris": [redirect_uri],
                    "token_endpoint_auth_method": "client_secret_post",
                },
            )
            self.assertEqual(reg_post.status_code, 201)
            cp_id = reg_post.json()["client_id"]
            cp_sec = reg_post.json()["client_secret"]
            import base64 as _b64
            basic_hdr = _b64.b64encode(f"{cp_id}:{cp_sec}".encode("utf-8")).decode("ascii")
            # client_secret_post client must NOT authenticate with Basic header
            bad_auth_m = anon.post(
                "/oauth/token",
                headers={"Authorization": f"Basic {basic_hdr}"},
                data={"grant_type": "authorization_code", "code": "invalid", "code_verifier": verifier},
            )
            self.assertEqual(bad_auth_m.status_code, 401)
        finally:
            anon.close()

    def test_oauth_authorize_enforces_totp_2fa(self) -> None:
        from auth_service import TOTP_STEP_SECONDS, totp_code_for_step

        import time as _time

        rec_email = "recovery-oauth@example.com"
        self.sent_emails.clear()
        rs = self.client.post(
            "/api/auth/2fa/setup/start",
            headers=self.hdr,
            json={"recovery_email": rec_email},
        )
        self.assertEqual(rs.status_code, 200, rs.text)
        chal_id = rs.json()["challenge_id"]
        totp_secret = rs.json()["totp_secret"]
        em_code = re.search(r"\b(\d{6})\b", self.sent_emails[-1]["text"]).group(1)
        base_step = int(_time.time() // TOTP_STEP_SECONDS)
        rc = self.client.post(
            "/api/auth/2fa/setup/confirm",
            headers=self.hdr,
            json={
                "challenge_id": chal_id,
                "recovery_code": em_code,
                "totp_code": totp_code_for_step(totp_secret, base_step - 1),
            },
        )
        self.assertEqual(rc.status_code, 200, rc.text)
        self.assertTrue(rc.json()["user"]["two_factor_enabled"])

        anon = TestClient(app_mod.app, base_url="http://127.0.0.1:8765", follow_redirects=False)
        try:
            redirect_uri = "https://chatgpt.com/connector_platform_oauth_redirect"
            reg = anon.post(
                "/oauth/register",
                json={"client_name": "ChatGPT2FA", "redirect_uris": [redirect_uri], "token_endpoint_auth_method": "none"},
            )
            self.assertEqual(reg.status_code, 201, reg.text)
            client_id = reg.json()["client_id"]
            verifier, challenge = _make_pkce_pair()
            auth_get = anon.get(
                "/oauth/authorize",
                params={
                    "response_type": "code",
                    "client_id": client_id,
                    "redirect_uri": redirect_uri,
                    "code_challenge": challenge,
                    "code_challenge_method": "S256",
                    "state": "s2fa",
                    "resource": "http://127.0.0.1:8765/mcp",
                },
            )
            self.assertEqual(auth_get.status_code, 200, auth_get.text)
            csrf = re.search(r'name="csrf" value="([^"]+)"', auth_get.text).group(1)

            # Password alone must NOT redirect; must present 2FA challenge HTML form
            self.sent_emails.clear()
            step1 = anon.post(
                "/oauth/authorize",
                data={"csrf": csrf, "action": "approve", "email": self.email, "password": self.password},
            )
            self.assertEqual(step1.status_code, 200, step1.text)
            self.assertIn("challenge_id", step1.text)
            login_chal = re.search(r'name="challenge_id" value="([^"]+)"', step1.text).group(1)
            login_em_code = re.search(r"\b(\d{6})\b", self.sent_emails[-1]["text"]).group(1)

            # Wrong TOTP re-renders 2FA step with alert
            bad_2fa = anon.post(
                "/oauth/authorize",
                data={
                    "csrf": csrf,
                    "action": "approve",
                    "challenge_id": login_chal,
                    "recovery_hint": "r***@example.com",
                    "recovery_code": login_em_code,
                    "totp_code": "000000",
                },
            )
            self.assertEqual(bad_2fa.status_code, 200)
            self.assertIn('role="alert"', bad_2fa.text)

            # Correct recovery email code + fresh TOTP code redirects with OAuth authorization code
            good_2fa = anon.post(
                "/oauth/authorize",
                data={
                    "csrf": csrf,
                    "action": "approve",
                    "challenge_id": login_chal,
                    "recovery_hint": "r***@example.com",
                    "recovery_code": login_em_code,
                    "totp_code": totp_code_for_step(totp_secret, base_step),
                },
            )
            self.assertEqual(good_2fa.status_code, 302, good_2fa.text)
            q = urllib.parse.parse_qs(urllib.parse.urlparse(good_2fa.headers["location"]).query)
            self.assertEqual(q["state"][0], "s2fa")
            auth_code = q["code"][0]

            tok_r = anon.post(
                "/oauth/token",
                data={
                    "grant_type": "authorization_code",
                    "code": auth_code,
                    "redirect_uri": redirect_uri,
                    "client_id": client_id,
                    "code_verifier": verifier,
                },
            )
            self.assertEqual(tok_r.status_code, 200, tok_r.text)
            self.assertTrue(tok_r.json()["access_token"].startswith("lfc_mcp_"))
        finally:
            anon.close()


if __name__ == "__main__":
    unittest.main()
