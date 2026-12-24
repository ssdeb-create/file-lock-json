from __future__ import annotations

import asyncio
import io
import json
import re
import socket
import tempfile
import threading
import time
import unittest
from pathlib import Path

import httpx
import pymupdf
import uvicorn
from PIL import Image
from mcp.client.session import ClientSession
from mcp.client.streamable_http import streamable_http_client
from starlette.testclient import TestClient

import app as app_mod
from auth_service import AuthRetentionService
from db import Database
from mailer import EmailService
from vault_service import VaultService
from vault_storage import VaultStorageAdapter


def _make_png_bytes(color=(46, 111, 94), size=(120, 120)) -> bytes:
    buf = io.BytesIO()
    Image.new("RGB", size, color).save(buf, format="PNG")
    return buf.getvalue()


def _make_pdf_bytes(text: str = "Quarterly Tax Invoice 2026\nTotal: $420") -> bytes:
    doc = pymupdf.open()
    page = doc.new_page()
    page.insert_text((72, 72), text, fontsize=12)
    out = doc.tobytes()
    doc.close()
    return out


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


class TestRemoteMCP(unittest.TestCase):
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
            master_secret="unit-test-remote-mcp-master-secret-32b!",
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
        self.client_a = TestClient(app_mod.app, base_url="http://127.0.0.1:8765")
        self.client_b = TestClient(app_mod.app, base_url="http://127.0.0.1:8765")
        self.user_a = self._register_and_verify(self.client_a, "mcp_alpha@example.com", "StrongPass!23456789")
        self.user_b = self._register_and_verify(self.client_b, "mcp_beta@example.com", "StrongPass!98765432")

    def tearDown(self) -> None:
        self.client_a.close()
        self.client_b.close()
        app_mod.DB = self.orig_db
        app_mod.EMAIL_SERVICE = self.orig_email
        app_mod.AUTH_SERVICE = self.orig_auth
        app_mod.VAULT_SERVICE = self.orig_vault
        self.tmp.cleanup()

    def _register_and_verify(self, client: TestClient, email: str, password: str) -> dict:
        r = client.post("/api/auth/register", json={"email": email, "password": password}, headers=self.hdr)
        self.assertEqual(r.status_code, 200, r.text)
        body = self.sent_emails[-1]["text"]
        m = re.search(r"\b(\d{6})\b", body)
        self.assertIsNotNone(m)
        rv = client.post("/api/auth/verify", json={"email": email, "code": m.group(1)}, headers=self.hdr)
        self.assertEqual(rv.status_code, 200, rv.text)
        return rv.json()["user"]

    def _rpc(self, client: TestClient, token: str | None, payload: dict) -> httpx.Response:
        headers = {"Content-Type": "application/json", "Accept": "application/json"}
        if token:
            headers["Authorization"] = f"Bearer {token}"
        return client.post("/mcp", headers=headers, json=payload)

    def test_token_lifecycle_auth_isolation_and_tools(self) -> None:
        anon = TestClient(app_mod.app, base_url="http://127.0.0.1:8765")
        try:
            self.assertEqual(anon.get("/api/mcp/tokens", headers=self.hdr).status_code, 401)
            self.assertEqual(anon.post("/mcp", json={"jsonrpc": "2.0", "id": 1, "method": "ping"}).status_code, 401)
            self.assertEqual(anon.get("/mcp").status_code, 405)
            self.assertEqual(anon.options("/mcp").status_code, 204)
            bad_host = anon.post("/mcp", headers={"Host": "evil.example.com"}, json={"jsonrpc": "2.0", "id": 1, "method": "ping"})
            self.assertEqual(bad_host.status_code, 403)
        finally:
            anon.close()

        # Create tokens for A and B
        ta = self.client_a.post("/api/mcp/tokens", headers=self.hdr, json={"label": "Cherry Studio"}).json()
        tb = self.client_b.post("/api/mcp/tokens", headers=self.hdr, json={"label": "Cursor"}).json()
        self.assertTrue(ta["token"].startswith("lfc_mcp_"))

        # Listing never exposes raw token
        lst = self.client_a.get("/api/mcp/tokens", headers=self.hdr).json()
        self.assertEqual(len(lst["tokens"]), 1)
        self.assertNotIn("token", lst["tokens"][0])
        self.assertNotIn(ta["token"], json.dumps(lst))

        # Initialize & list_tools — confirm password-free & non-destructive
        init_r = self._rpc(
            self.client_a,
            ta["token"],
            {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-06-18"}},
        )
        self.assertEqual(init_r.status_code, 200, init_r.text)
        self.assertEqual(init_r.headers.get("mcp-protocol-version"), "2025-06-18")

        tl = self._rpc(self.client_a, ta["token"], {"jsonrpc": "2.0", "id": 2, "method": "tools/list"}).json()
        tools = tl["result"]["tools"]
        names = {t["name"] for t in tools}
        self.assertEqual(len(names), 15)
        for t in tools:
            self.assertNotIn("lock", t["name"].replace("digilocker", ""))
            self.assertNotIn("delete", t["name"])
            self.assertNotIn("password", json.dumps(t["inputSchema"]).lower())

        # Upload sample PNG & PDF for user A
        up_png = self.client_a.post(
            "/api/vault/files",
            headers=self.hdr,
            data={"auto_sort": "false"},
            files=[("files", ("badge.png", _make_png_bytes(), "image/png"))],
        ).json()["results"][0]["file"]
        up_pdf = self.client_a.post(
            "/api/vault/files",
            headers=self.hdr,
            data={"auto_sort": "false"},
            files=[("files", ("tax_2026.pdf", _make_pdf_bytes(), "application/pdf"))],
        ).json()["results"][0]["file"]

        def call_a(tool_name: str, arguments: dict) -> dict:
            r = self._rpc(
                self.client_a,
                ta["token"],
                {"jsonrpc": "2.0", "id": 9, "method": "tools/call", "params": {"name": tool_name, "arguments": arguments}},
            )
            self.assertEqual(r.status_code, 200, r.text)
            res = r.json()["result"]
            self.assertFalse(res.get("isError"), f"{tool_name} failed: {res}")
            return res["structuredContent"]

        # Exercise core tools
        listed = call_a("list_vault_files", {})
        self.assertEqual(listed["count"], 2)

        chk = call_a("digilocker_check_vault", {})
        self.assertEqual(chk["summary"]["ready"], 2)

        ren = call_a("rename_vault_file", {"file_id": up_png["id"], "new_name": "Office Badge"})
        self.assertEqual(ren["file"]["name"], "Office Badge.png")

        conv = call_a("convert_vault_file", {"file_id": up_png["id"], "to": "pdf", "name": "Badge PDF"})
        self.assertEqual(conv["file"]["name"], "Badge PDF.pdf")

        comp = call_a("compress_vault_file", {"file_id": conv["file"]["id"], "target": "50KB"})
        self.assertTrue(comp["file"]["name"].endswith(".pdf"))

        mrg = call_a("merge_vault_files", {"file_ids": [conv["file"]["id"], up_pdf["id"]], "to": "pdf", "name": "Merged"})
        self.assertEqual(mrg["file"]["name"], "Merged.pdf")

        md = call_a("vault_file_to_markdown", {"file_id": up_pdf["id"], "save_to_vault": True})
        self.assertIn("Quarterly Tax Invoice", md["markdown"])
        self.assertTrue(md["saved_file"]["name"].endswith(".md"))

        txt = call_a("create_vault_file_from_text", {"name": "notes", "content": "# Hello Vault\nSaved via MCP."})
        self.assertEqual(txt["file"]["name"], "notes.md")

        mv = call_a("move_vault_file", {"file_id": txt["file"]["id"], "new_folder_name": "AI Notes"})
        self.assertIsNotNone(mv["file"]["folder_id"])

        sh = call_a("create_vault_share_link", {"file_id": up_pdf["id"], "ttl_hours": 12})
        self.assertIn("/api/share/v/", sh["share_url"])

        # Isolation: user B cannot see or touch user A's files
        rb_list = self._rpc(
            self.client_b,
            tb["token"],
            {"jsonrpc": "2.0", "id": 10, "method": "tools/call", "params": {"name": "list_vault_files", "arguments": {}}},
        ).json()["result"]["structuredContent"]
        self.assertEqual(rb_list["count"], 0)

        rb_ren = self._rpc(
            self.client_b,
            tb["token"],
            {"jsonrpc": "2.0", "id": 11, "method": "tools/call", "params": {"name": "rename_vault_file", "arguments": {"file_id": up_png["id"], "new_name": "hack"}}},
        ).json()["result"]
        self.assertTrue(rb_ren["isError"])

        # Revoking token immediately blocks /mcp
        rev = self.client_a.delete(f"/api/mcp/tokens/{ta['id']}", headers=self.hdr)
        self.assertEqual(rev.status_code, 200)
        self.assertEqual(self._rpc(self.client_a, ta["token"], {"jsonrpc": "2.0", "id": 12, "method": "ping"}).status_code, 401)

    def test_official_mcp_streamable_http_client_interop(self) -> None:
        tok = self.client_a.post("/api/mcp/tokens", headers=self.hdr, json={"label": "SDK Test"}).json()["token"]
        port = _free_port()
        config = uvicorn.Config(app_mod.app, host="127.0.0.1", port=port, log_level="error")
        server = uvicorn.Server(config)
        th = threading.Thread(target=server.run, daemon=True)
        th.start()
        for _ in range(50):
            if server.started:
                break
            time.sleep(0.05)
        self.assertTrue(server.started, "uvicorn test server did not start")

        try:
            async def _run() -> None:
                async with httpx.AsyncClient(headers={"Authorization": f"Bearer {tok}"}) as http_client:
                    async with streamable_http_client(
                        f"http://127.0.0.1:{port}/mcp",
                        http_client=http_client,
                    ) as (read, write):
                        async with ClientSession(read, write) as session:
                            init = await session.initialize()
                            self.assertEqual(init.server_info.name, "filelock-cloud")
                            tools = await session.list_tools()
                            self.assertEqual(len(tools.tools), 15)
                            res = await session.call_tool(
                                "create_vault_file_from_text",
                                {"name": "interop.md", "content": "Official MCP client OK"},
                            )
                            self.assertFalse(res.is_error)

            asyncio.run(_run())
        finally:
            server.should_exit = True
            th.join(timeout=5)


if __name__ == "__main__":
    unittest.main()
