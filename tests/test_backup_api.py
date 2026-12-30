from __future__ import annotations

import base64
import hashlib
import os
import re
import tempfile
import time
import urllib.parse
from pathlib import Path
from unittest.mock import patch

import pytest
from starlette.testclient import TestClient

import app as app_mod
from auth_service import AuthRetentionService
from backup_service import DRIVE_SCOPE_FILE, BackupService
from db import Database
from mailer import EmailService
from vault_service import VaultService
from vault_storage import VaultStorageAdapter

HDR = {"X-Requested-With": "LocalFileStudio"}


def _register_and_verify(client: TestClient, sent_emails: list[dict], email: str, password: str) -> dict:
    r = client.post("/api/auth/register", json={"email": email, "password": password}, headers=HDR)
    assert r.status_code == 200, r.text
    code = re.search(r"\b(\d{6})\b", sent_emails[-1]["text"]).group(1)
    rv = client.post("/api/auth/verify", json={"email": email, "code": code}, headers=HDR)
    assert rv.status_code == 200, rv.text
    return rv.json()["user"]


@pytest.fixture()
def env():
    with tempfile.TemporaryDirectory() as tmp:
        base_dir = Path(tmp)
        sent_emails: list[dict] = []

        orig_db = app_mod.DB
        orig_email = app_mod.EMAIL_SERVICE
        orig_auth = app_mod.AUTH_SERVICE
        orig_vault = app_mod.VAULT_SERVICE
        orig_backup = app_mod.BACKUP_SERVICE

        db = Database(base_dir, database_url="", sqlite_path=base_dir / "backup_test.db")
        db.init_schema()
        mailer = EmailService(sink=lambda msg: sent_emails.append(msg))
        auth = AuthRetentionService(
            base_dir,
            db,
            mailer,
            master_secret="unit-test-backup-master-secret-32-bytes!",
        )
        vault = VaultService(
            db,
            auth._master_secret_bytes,
            storage=VaultStorageAdapter(
                s3_endpoint="",
                s3_access_key="",
                s3_secret_key="",
                db_backend="sqlite",
            ),
        )
        backup = BackupService(app_mod.APP_DIR, db, auth._master_secret_bytes)

        app_mod.DB = db
        app_mod.EMAIL_SERVICE = mailer
        app_mod.AUTH_SERVICE = auth
        app_mod.VAULT_SERVICE = vault
        app_mod.BACKUP_SERVICE = backup
        app_mod._RATE_BUCKETS.clear()

        client_a = TestClient(app_mod.app, base_url="http://127.0.0.1:8765")
        client_b = TestClient(app_mod.app, base_url="http://127.0.0.1:8765")
        anon = TestClient(app_mod.app, base_url="http://127.0.0.1:8765")

        try:
            yield {
                "base_dir": base_dir,
                "db": db,
                "sent_emails": sent_emails,
                "backup": backup,
                "client_a": client_a,
                "client_b": client_b,
                "anon": anon,
            }
        finally:
            client_a.close()
            client_b.close()
            anon.close()
            app_mod.DB = orig_db
            app_mod.EMAIL_SERVICE = orig_email
            app_mod.AUTH_SERVICE = orig_auth
            app_mod.VAULT_SERVICE = orig_vault
            app_mod.BACKUP_SERVICE = orig_backup


def test_private_endpoints_require_auth(env):
    anon = env["anon"]
    checks = [
        ("GET", "/api/backup/settings"),
        ("PUT", "/api/backup/settings"),
        ("GET", "/api/backup/drive/status"),
        ("POST", "/api/backup/drive/connect"),
        ("POST", "/api/backup/drive/disconnect"),
        ("POST", "/api/backup/drive/token"),
        ("POST", "/api/backup/classify"),
        ("POST", "/api/backup/runs"),
        ("GET", "/api/backup/runs"),
        ("GET", "/api/backup/status"),
        ("GET", "/api/backup/pairing-tokens"),
        ("POST", "/api/backup/pairing-token"),
    ]
    for method, path in checks:
        resp = anon.request(method, path, headers=HDR, json={} if method in ("PUT", "POST") else None)
        assert resp.status_code == 401, f"{method} {path} returned {resp.status_code}: {resp.text}"


def test_settings_crud_and_mcp_toggle(env):
    client = env["client_a"]
    _register_and_verify(client, env["sent_emails"], "alice@example.com", "StrongPass!12345678")

    # Default settings
    r0 = client.get("/api/backup/settings", headers=HDR)
    assert r0.status_code == 200, r0.text
    data0 = r0.json()
    assert data0["expectedEmail"] == "alice@example.com"
    assert data0["settings"]["enabled"] is False
    assert data0["settings"]["useMcp"] is True
    assert data0["settings"]["folderLayout"] == "domain/date"
    assert data0["settings"]["remoteRootFolder"] == "DailyBackup"

    # Toggle MCP OFF + update schedule & Android overrides
    r1 = client.put(
        "/api/backup/settings",
        headers=HDR,
        json={
            "enabled": True,
            "scheduleMode": "interval",
            "scheduleTime": "02:30",
            "intervalHours": 6,
            "daysOfWeek": ["mon", "wed", "fri"],
            "useMcp": False,
            "mcpSortUseOcr": False,
            "mcpSortUseAi": False,
            "remoteRootFolder": "MyAutoBackup",
            "folderLayout": "domain/date",  # should auto-derive to "date" when useMcp=False
            "dateMatchMode": "Modified",
            "maxFileSizeMB": 250,
            "sourceFolders": ["AUTO_DOCUMENTS", "D:\\Projects"],
            "mobileCategories": ["photos", "documents"],
            "platformOverrides": {
                "pc": {"excludeDirs": ["node_modules"], "excludeFilePatterns": ["*.tmp"]},
                "android": {"wifiOnly": True, "chargingOnly": True},
            },
        },
    )
    assert r1.status_code == 200, r1.text
    s1 = r1.json()["settings"]
    assert s1["enabled"] is True
    assert s1["scheduleMode"] == "interval"
    assert s1["scheduleTime"] == "02:30"
    assert s1["intervalHours"] == 6
    assert s1["daysOfWeek"] == [1, 3, 5]
    assert s1["useMcp"] is False
    assert s1["folderLayout"] == "date"
    assert s1["remoteRootFolder"] == "MyAutoBackup"
    assert s1["dateMatchMode"] == "Modified"
    assert s1["maxFileSizeMB"] == 250
    assert s1["mobileCategories"] == ["photos", "documents"]
    assert s1["platformOverrides"]["android"] == {"wifiOnly": True, "chargingOnly": True}
    assert s1["platformOverrides"]["pc"]["excludeDirs"] == ["node_modules"]

    # Spoofing expectedEmail is strictly rejected
    r_spoof = client.put("/api/backup/settings", headers=HDR, json={"expectedEmail": "mallory@example.com"})
    assert r_spoof.status_code == 403
    assert r_spoof.json()["code"] == "email_mismatch"

    # Explicit direct/date layout allowed when useMcp=False
    r_direct = client.put("/api/backup/settings", headers=HDR, json={"folderLayout": "direct/date"})
    assert r_direct.status_code == 200
    assert r_direct.json()["settings"]["folderLayout"] == "direct/date"

    # Toggle MCP back ON -> layout returns to domain/date
    r2 = client.put("/api/backup/settings", headers=HDR, json={"useMcp": True})
    assert r2.status_code == 200
    assert r2.json()["settings"]["useMcp"] is True
    assert r2.json()["settings"]["folderLayout"] == "domain/date"

    # Validation checks
    for bad in (
        {"scheduleTime": "25:99"},
        {"intervalHours": 0},
        {"intervalHours": True},
        {"daysOfWeek": []},
        {"scheduleMode": "hourly"},
        {"dateMatchMode": "Accessed"},
        {"remoteRootFolder": "../escape"},
        {"maxFileSizeMB": -5},
        {"mobileCategories": ["sms"]},
    ):
        rb = client.put("/api/backup/settings", headers=HDR, json=bad)
        assert rb.status_code == 400, f"Expected 400 for {bad}, got {rb.status_code}: {rb.text}"


def test_drive_oauth_same_email_enforcement_and_encryption(env):
    client = env["client_a"]
    anon = env["anon"]
    backup: BackupService = env["backup"]
    db: Database = env["db"]
    _register_and_verify(client, env["sent_emails"], "alice@example.com", "StrongPass!12345678")

    # Without OAuth env vars -> connect returns 503, status reports oauthConfigured=False
    with patch.dict(os.environ, {"GOOGLE_OAUTH_CLIENT_ID": "", "GOOGLE_OAUTH_CLIENT_SECRET": ""}):
        st = client.get("/api/backup/drive/status", headers=HDR)
        assert st.status_code == 200
        assert st.json()["connected"] is False
        assert st.json()["oauthConfigured"] is False
        rc_unconf = client.post("/api/backup/drive/connect", headers=HDR)
        assert rc_unconf.status_code == 503
        assert rc_unconf.json()["code"] == "drive_oauth_not_configured"

    with patch.dict(
        os.environ,
        {"GOOGLE_OAUTH_CLIENT_ID": "test-client-id", "GOOGLE_OAUTH_CLIENT_SECRET": "test-client-secret"},
    ):
        # 1. Start connect -> includes login_hint & drive.file scope
        rc = client.post("/api/backup/drive/connect", headers=HDR, json={"redirectAfter": "/?tab=backup"})
        assert rc.status_code == 200, rc.text
        conn_data = rc.json()
        parsed_url = urllib.parse.urlparse(conn_data["authUrl"])
        qs = urllib.parse.parse_qs(parsed_url.query)
        assert qs["login_hint"] == ["alice@example.com"]
        assert DRIVE_SCOPE_FILE in qs["scope"][0]
        state_mismatch = conn_data["state"]

        # 2. Callback with MISMATCHED Google email -> rejected 403, NOTHING stored in DB!
        with (
            patch.object(
                backup,
                "_drive_exchange_code",
                return_value={
                    "access_token": "bad_access_tok",
                    "refresh_token": "bad_refresh_tok",
                    "scope": f"{DRIVE_SCOPE_FILE} openid email",
                    "expires_in": 3600,
                },
            ),
            patch.object(backup, "_drive_fetch_email", return_value=("otheruser@gmail.com", True)),
            patch.object(backup, "_drive_revoke_token") as mock_revoke,
        ):
            # Callback is exempt from X-Requested-With header (browser redirect from Google)
            cb_bad = anon.get(
                f"/api/backup/drive/callback?code=abc&state={urllib.parse.quote(state_mismatch)}",
                headers={"Accept": "application/json"},
            )
            assert cb_bad.status_code == 403, cb_bad.text
            assert cb_bad.json()["code"] == "email_mismatch"
            assert cb_bad.json()["driveEmail"] == "otheruser@gmail.com"
            assert cb_bad.json()["expectedEmail"] == "alice@example.com"
            assert mock_revoke.call_count == 2

        assert db.fetchone("SELECT * FROM backup_drive_connections") is None

        # 3. Reusing consumed state fails
        cb_reuse = anon.get(
            f"/api/backup/drive/callback?code=abc&state={urllib.parse.quote(state_mismatch)}",
            headers={"Accept": "application/json"},
        )
        assert cb_reuse.status_code == 400
        assert cb_reuse.json()["code"] == "invalid_state"

        # 4. Missing drive.file scope rejected
        rc_scope = client.post("/api/backup/drive/connect", headers=HDR)
        state_scope = rc_scope.json()["state"]
        with (
            patch.object(
                backup,
                "_drive_exchange_code",
                return_value={"access_token": "tok_no_scope", "scope": "openid email", "expires_in": 3600},
            ),
            patch.object(backup, "_drive_revoke_token"),
        ):
            cb_scope = anon.get(
                f"/api/backup/drive/callback?code=abc&state={urllib.parse.quote(state_scope)}",
                headers={"Accept": "application/json"},
            )
            assert cb_scope.status_code == 403
            assert cb_scope.json()["code"] == "missing_scope"

        # 5. Matching email (case-insensitive) succeeds & encrypts tokens at rest!
        rc_ok = client.post("/api/backup/drive/connect", headers=HDR)
        state_ok = rc_ok.json()["state"]
        with (
            patch.object(
                backup,
                "_drive_exchange_code",
                return_value={
                    "access_token": "ya29.super-secret-access",
                    "refresh_token": "1//super-secret-refresh",
                    "scope": f"{DRIVE_SCOPE_FILE} openid email",
                    "expires_in": 3600,
                },
            ),
            patch.object(backup, "_drive_fetch_email", return_value=("Alice@Example.COM", True)),
        ):
            cb_ok = anon.get(
                f"/api/backup/drive/callback?code=good&state={urllib.parse.quote(state_ok)}",
                headers={"Accept": "application/json"},
            )
            assert cb_ok.status_code == 200, cb_ok.text
            assert cb_ok.json()["connected"] is True
            assert cb_ok.json()["driveEmail"] == "alice@example.com"
            assert cb_ok.json()["emailMatches"] is True

        raw_row = db.fetchone("SELECT access_token_enc, refresh_token_enc FROM backup_drive_connections")
        assert raw_row is not None
        assert b"super-secret-access" not in bytes(raw_row["access_token_enc"])
        assert b"super-secret-refresh" not in bytes(raw_row["refresh_token_enc"])

        # 6. Token endpoint returns accessToken only (never refresh_token or client_secret)
        rt = client.post("/api/backup/drive/token", headers=HDR)
        assert rt.status_code == 200, rt.text
        tok_payload = rt.json()
        assert tok_payload["accessToken"] == "ya29.super-secret-access"
        assert tok_payload["emailMatches"] is True
        assert "refreshToken" not in tok_payload
        assert "refresh_token" not in tok_payload
        assert "client_secret" not in tok_payload

        # 7. Upload fallback works and checks path traversal
        with (
            patch.object(backup, "_drive_ensure_folder", side_effect=["f_root", "f_dom", "f_date"]) as mock_mk,
            patch.object(
                backup,
                "_drive_upload_multipart",
                return_value={"id": "drv_123", "name": "notes.txt"},
            ),
        ):
            ru = client.post(
                "/api/backup/drive/upload",
                headers=HDR,
                files={"file": ("notes.txt", b"hello backup", "text/plain")},
                data={"relativePath": "Finance/2026-12-30/notes.txt"},
            )
            assert ru.status_code == 200, ru.text
            assert ru.json()["relativePath"] == "DailyBackup/Finance/2026-12-30/notes.txt"
            assert mock_mk.call_count == 3

            ru_bad = client.post(
                "/api/backup/drive/upload",
                headers=HDR,
                files={"file": ("evil.txt", b"x", "text/plain")},
                data={"relativePath": "../secret/evil.txt"},
            )
            assert ru_bad.status_code == 400
            assert ru_bad.json()["code"] == "invalid_path"

        # 8. Refresh detects email drift -> revokes stored connection!
        db.execute("UPDATE backup_drive_connections SET token_expires_at = ?", (time.time() - 60,))
        with (
            patch.object(
                backup,
                "_drive_refresh_token",
                return_value={"access_token": "ya29.drifted", "expires_in": 3600},
            ),
            patch.object(backup, "_drive_fetch_email", return_value=("intruder@gmail.com", True)),
        ):
            r_drift = client.post("/api/backup/drive/token", headers=HDR)
            assert r_drift.status_code == 403
            assert r_drift.json()["code"] == "email_mismatch"
        assert db.fetchone("SELECT * FROM backup_drive_connections") is None

        # 9. HTML callback redirects cleanly to UI returnUrl
        rc_html = client.post("/api/backup/drive/connect", headers=HDR, json={"redirectAfter": "/?tab=backup"})
        state_html = rc_html.json()["state"]
        with (
            patch.object(
                backup,
                "_drive_exchange_code",
                return_value={
                    "access_token": "ya29.html-ok",
                    "refresh_token": "1//html-ok",
                    "scope": f"{DRIVE_SCOPE_FILE} openid email",
                    "expires_in": 3600,
                },
            ),
            patch.object(backup, "_drive_fetch_email", return_value=("alice@example.com", True)),
        ):
            cb_html = anon.get(
                f"/api/backup/drive/callback?code=ok&state={urllib.parse.quote(state_html)}",
                headers={"Accept": "text/html"},
                follow_redirects=False,
            )
            assert cb_html.status_code == 302
            assert "backup_drive=connected" in cb_html.headers["location"]

        # 10. Disconnect clears connection
        with patch.object(backup, "_drive_revoke_token"):
            rd = client.post("/api/backup/drive/disconnect", headers=HDR)
            assert rd.status_code == 200
            assert rd.json()["disconnected"] is True
        assert client.get("/api/backup/drive/status", headers=HDR).json()["connected"] is False


def test_pairing_tokens_runs_and_status(env):
    client = env["client_a"]
    anon = env["anon"]
    _register_and_verify(client, env["sent_emails"], "bob@example.com", "StrongPass!12345678")

    # Reject macOS pairing token
    r_mac = client.post("/api/backup/pairing-token", headers=HDR, json={"label": "Mac", "deviceType": "macos"})
    assert r_mac.status_code == 400
    assert r_mac.json()["code"] == "unsupported_platform"

    # Issue Win11 pairing token
    rp = client.post("/api/backup/pairing-token", headers=HDR, json={"label": "Home Win11", "deviceType": "pc-win11"})
    assert rp.status_code == 200, rp.text
    tok_info = rp.json()
    raw_tok = tok_info["token"]
    assert raw_tok.startswith("lfc_bak_")

    bearer_hdr = {**HDR, "Authorization": f"Bearer {raw_tok}"}

    # Agent authenticates via Bearer pairing token and reports start -> finish run
    r_start = anon.post(
        "/api/backup/runs",
        headers=bearer_hdr,
        json={"deviceType": "pc-win11", "status": "running", "useMcp": True, "remoteSummary": "DailyBackup/<domain>/2026-12-30"},
    )
    assert r_start.status_code == 200, r_start.text
    run_id = r_start.json()["run"]["id"]

    r_done = anon.post(
        "/api/backup/runs",
        headers=bearer_hdr,
        json={
            "id": run_id,
            "deviceType": "pc-win11",
            "status": "ok",
            "fileCount": 14,
            "skippedCount": 1,
            "useMcp": True,
            "remoteSummary": "DailyBackup/Finance/2026-12-30",
        },
    )
    assert r_done.status_code == 200
    assert r_done.json()["run"]["fileCount"] == 14
    assert r_done.json()["run"]["finishedAt"] is not None

    # Android run with MCP OFF
    r_and = anon.post(
        "/api/backup/runs",
        headers=bearer_hdr,
        json={"deviceType": "android", "status": "ok", "fileCount": 5, "useMcp": False, "remoteSummary": "DailyBackup/2026-12-30"},
    )
    assert r_and.status_code == 200
    assert r_and.json()["run"]["folderLayout"] == "date"

    # Reject macOS run telemetry
    r_bad_run = anon.post("/api/backup/runs", headers=bearer_hdr, json={"deviceType": "darwin", "status": "ok"})
    assert r_bad_run.status_code == 400
    assert r_bad_run.json()["code"] == "unsupported_platform"

    # Combined status endpoint
    r_status = client.get("/api/backup/status", headers=HDR)
    assert r_status.status_code == 200, r_status.text
    st = r_status.json()
    assert st["expectedEmail"] == "bob@example.com"
    assert st["latestRunByPlatform"]["pc-win11"]["fileCount"] == 14
    assert st["latestRunByPlatform"]["android"]["useMcp"] is False
    assert st["latestRunByPlatform"]["pc-linux"] is None
    assert st["pairingTokenCount"] == 1

    # Revoke pairing token -> bearer stops working immediately
    r_list = client.get("/api/backup/pairing-tokens", headers=HDR)
    assert len(r_list.json()["tokens"]) == 1
    r_rev = client.delete(f"/api/backup/pairing-token/{tok_info['id']}", headers=HDR)
    assert r_rev.status_code == 200
    assert anon.get("/api/backup/settings", headers=bearer_hdr).status_code == 401


def test_classify_respects_mcp_on_and_off(env):
    client = env["client_a"]
    _register_and_verify(client, env["sent_emails"], "carol@example.com", "StrongPass!12345678")

    # MCP ON by default -> classifies file into a folder
    r_on = client.post(
        "/api/backup/classify",
        headers=HDR,
        json={
            "fileName": "electricity_invoice_2026.txt",
            "mimeType": "text/plain",
            "contentBase64": base64.b64encode(b"Monthly electricity utility invoice total due $120.50").decode("ascii"),
            "useAi": False,
        },
    )
    assert r_on.status_code == 200, r_on.text
    c_on = r_on.json()
    assert c_on["useMcp"] is True
    assert c_on["folderLayout"] == "domain/date"
    assert isinstance(c_on["folder"], str) and c_on["folder"]

    # Explicit useMcp=False -> skips classification completely
    r_off = client.post(
        "/api/backup/classify",
        headers=HDR,
        json={"fileName": "random_note.txt", "useMcp": False},
    )
    assert r_off.status_code == 200
    c_off = r_off.json()
    assert c_off["useMcp"] is False
    assert c_off["folder"] is None
    assert c_off["folderLayout"] == "date"
    assert c_off["engine"] == "disabled"

    # Saved setting useMcp=False respected when omitted
    client.put("/api/backup/settings", headers=HDR, json={"useMcp": False})
    r_off2 = client.post("/api/backup/classify", headers=HDR, json={"fileName": "invoice.pdf"})
    assert r_off2.status_code == 200
    assert r_off2.json()["useMcp"] is False
    assert r_off2.json()["folder"] is None


def test_downloads_win11_linux_android_only_and_rejects_macos(env):
    anon = env["anon"]
    # Public read-only without X-Requested-With header or auth cookie
    rd = anon.get("/api/backup/downloads")
    assert rd.status_code == 200, rd.text
    data = rd.json()
    targets = [d["target"] for d in data["downloads"]]
    assert targets == ["windows-11", "linux", "android"]
    assert data["supportedPlatforms"] == ["windows-11", "linux", "android"]
    assert all("mac" not in t.lower() for t in targets)

    # Android APK already exists in repo releases/
    apk_entry = next(d for d in data["downloads"] if d["target"] == "android")
    win_entry = next(d for d in data["downloads"] if d["target"] == "windows-11")
    lin_entry = next(d for d in data["downloads"] if d["target"] == "linux")
    assert win_entry["filename"] == "filelock-backup-windows-11-x64.zip"
    assert lin_entry["filename"] == "filelock-backup-linux-x64.tar.gz"
    expected_apk = app_mod.APP_DIR / "releases" / "file-lock.apk"
    assert expected_apk.is_file()
    assert apk_entry["available"] is True
    assert apk_entry["size"] == expected_apk.stat().st_size
    assert apk_entry["sha256"] == hashlib.sha256(expected_apk.read_bytes()).hexdigest()

    # Streaming download works without auth or X-Requested-With
    dl_apk = anon.get("/api/backup/downloads/android")
    assert dl_apk.status_code == 200
    assert dl_apk.headers["x-file-sha256"] == apk_entry["sha256"]
    assert len(dl_apk.content) == apk_entry["size"]

    # macOS / Darwin targets strictly rejected with 400
    for mac in ("macos", "mac", "darwin", "osx", "apple", "ios"):
        rm = anon.get(f"/api/backup/downloads/{mac}")
        assert rm.status_code == 400, f"Expected 400 for {mac}, got {rm.status_code}"
        assert rm.json()["code"] == "unsupported_platform"

    # Unknown target returns 404
    ru = anon.get("/api/backup/downloads/freebsd")
    assert ru.status_code == 404

    # Configured release URL redirects 302 when local file absent
    with patch.dict(os.environ, {"LFC_RELEASE_URL_LINUX": "https://github.com/example/repo/releases/latest/download/file-lock-linux-x64.tar.gz"}):
        rl = anon.get("/api/backup/downloads/linux", follow_redirects=False)
        assert rl.status_code == 302
        assert "file-lock-linux-x64.tar.gz" in rl.headers["location"]


def test_cross_user_isolation(env):
    ca = env["client_a"]
    cb = env["client_b"]
    _register_and_verify(ca, env["sent_emails"], "u1@example.com", "StrongPass!12345678")
    _register_and_verify(cb, env["sent_emails"], "u2@example.com", "StrongPass!87654321")

    ca.put("/api/backup/settings", headers=HDR, json={"remoteRootFolder": "AliceOnly", "useMcp": False})
    r_run = ca.post("/api/backup/runs", headers=HDR, json={"deviceType": "pc-linux", "status": "ok", "fileCount": 7})
    run_id = r_run.json()["run"]["id"]
    tok_id = ca.post("/api/backup/pairing-token", headers=HDR, json={"label": "A", "deviceType": "pc-linux"}).json()["id"]

    # User B cannot see or mutate User A's settings, runs, or tokens
    assert cb.get("/api/backup/settings", headers=HDR).json()["settings"]["remoteRootFolder"] == "DailyBackup"
    assert cb.get("/api/backup/runs", headers=HDR).json()["runs"] == []
    assert cb.post("/api/backup/runs", headers=HDR, json={"id": run_id, "deviceType": "pc-linux", "status": "error"}).status_code == 404
    assert cb.delete(f"/api/backup/pairing-token/{tok_id}", headers=HDR).status_code == 404


def test_drive_fetch_email_defaults_unverified_when_claim_absent(env):
    backup: BackupService = env["backup"]
    with patch.object(backup, "_http_get_json", return_value={"email": "alice@example.com"}):
        email, verified = backup._drive_fetch_email("tok")
        assert email == "alice@example.com"
        assert verified is False


def test_classify_works_with_head_ai_sorter_without_include_ocr(env):
    client = env["client_a"]
    _register_and_verify(client, env["sent_emails"], "headcheck@example.com", "StrongPass!12345678")

    def _legacy_extract(file_name, mime_type, data, max_chars=6000, include_image_data_url=None):
        return {"excerpt": data.decode("utf-8", errors="ignore")[:max_chars], "image_data_url": None}

    with patch("backup_service.ai_sorter.extract_file_content", new=_legacy_extract):
        r = client.post(
            "/api/backup/classify",
            headers=HDR,
            json={
                "fileName": "tax_receipt_2026.txt",
                "mimeType": "text/plain",
                "contentBase64": base64.b64encode(b"Annual income tax receipt 2026").decode("ascii"),
                "useAi": False,
                "useOcr": True,
            },
        )
    assert r.status_code == 200, r.text
    assert r.json()["useMcp"] is True
    assert isinstance(r.json()["folder"], str) and r.json()["folder"]
