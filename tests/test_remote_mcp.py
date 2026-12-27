from __future__ import annotations

import asyncio
import base64
import io
import json
import re
import socket
import tempfile
import threading
import time
import unittest
from pathlib import Path

from unittest.mock import patch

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
        app_mod._RATE_BUCKETS.clear()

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

        # server/discover returns -32601 so clients fall back cleanly to initialize
        disc_r = self._rpc(self.client_a, ta["token"], {"jsonrpc": "2.0", "id": 100, "method": "server/discover"})
        self.assertEqual(disc_r.status_code, 200, disc_r.text)
        self.assertEqual(disc_r.json()["error"]["code"], -32601)

        tl = self._rpc(self.client_a, ta["token"], {"jsonrpc": "2.0", "id": 2, "method": "tools/list"}).json()
        tools = tl["result"]["tools"]
        names = {t["name"] for t in tools}
        self.assertEqual(len(names), 29)
        for t in tools:
            self.assertNotIn("lock", t["name"].replace("digilocker", ""))
            self.assertNotIn("delete", t["name"])
            self.assertNotIn("password", json.dumps(t["inputSchema"]).lower())
            ann = t.get("annotations") or {}
            for hint in ("readOnlyHint", "destructiveHint", "openWorldHint"):
                self.assertIsInstance(ann.get(hint), bool, f"{t['name']} missing boolean annotation {hint}")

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

        # New: upload_vault_file schema advertises ChatGPT openai/fileParams
        up_tool = next(t for t in tools if t["name"] == "upload_vault_file")
        self.assertEqual(up_tool.get("_meta", {}).get("openai/fileParams"), ["file"])
        self.assertIn("file", up_tool["inputSchema"]["properties"])
        self.assertNotIn("name", up_tool["inputSchema"].get("required", []))

        # New: upload_vault_file via base64 + ChatGPT fileParams + SSRF rejection (with URL redaction)
        raw_pdf = _make_pdf_bytes("Uploaded via MCP base64!")
        up_b64 = call_a(
            "upload_vault_file",
            {"name": "chat_attached.pdf", "content_base64": base64.b64encode(raw_pdf).decode("ascii")},
        )
        self.assertEqual(up_b64["file"]["name"], "chat_attached.pdf")
        self.assertEqual(up_b64["bytes_uploaded"], len(raw_pdf))

        import remote_mcp
        with patch.object(
            remote_mcp,
            "_fetch_safe_https_bytes",
            return_value=(raw_pdf, "application/pdf", ""),
        ) as mock_fetch:
            up_fp = call_a(
                "upload_vault_file",
                {
                    "file": {
                        "download_url": "https://files.oaiusercontent.com/file-abc?sig=TOPSECRET",
                        "file_id": "file_abc123",
                        "file_name": "CGL-syllabus-1696.pdf",
                        "mime_type": "application/pdf",
                    }
                },
            )
            mock_fetch.assert_called_once()
            self.assertEqual(up_fp["file"]["name"], "CGL-syllabus-1696.pdf")
            self.assertEqual(up_fp["bytes_uploaded"], len(raw_pdf))
            self.assertNotIn("TOPSECRET", json.dumps(up_fp))

        fp_multi_err = self._rpc(
            self.client_a,
            ta["token"],
            {
                "jsonrpc": "2.0",
                "id": 14,
                "method": "tools/call",
                "params": {
                    "name": "upload_vault_file",
                    "arguments": {
                        "file": {"download_url": "https://files.oaiusercontent.com/a", "file_id": "f1"},
                        "content_base64": base64.b64encode(raw_pdf).decode("ascii"),
                    },
                },
            },
        ).json()["result"]
        self.assertTrue(fp_multi_err["isError"])

        fp_ssrf_err = self._rpc(
            self.client_a,
            ta["token"],
            {
                "jsonrpc": "2.0",
                "id": 18,
                "method": "tools/call",
                "params": {
                    "name": "upload_vault_file",
                    "arguments": {
                        "file": {"download_url": "https://127.0.0.1/secret?sig=TOPSECRET", "file_id": "f2"},
                    },
                },
            },
        ).json()["result"]
        self.assertTrue(fp_ssrf_err["isError"])
        self.assertNotIn("TOPSECRET", json.dumps(fp_ssrf_err))

        ssrf_err = self._rpc(
            self.client_a,
            ta["token"],
            {"jsonrpc": "2.0", "id": 15, "method": "tools/call", "params": {"name": "upload_vault_file", "arguments": {"name": "bad.pdf", "source_url": "https://127.0.0.1/secret.pdf"}}},
        ).json()["result"]
        self.assertTrue(ssrf_err["isError"])

        http_err = self._rpc(
            self.client_a,
            ta["token"],
            {"jsonrpc": "2.0", "id": 16, "method": "tools/call", "params": {"name": "upload_vault_file", "arguments": {"name": "bad.pdf", "source_url": "http://example.com/a.pdf"}}},
        ).json()["result"]
        self.assertTrue(http_err["isError"])

        port_err = self._rpc(
            self.client_a,
            ta["token"],
            {"jsonrpc": "2.0", "id": 161, "method": "tools/call", "params": {"name": "upload_vault_file", "arguments": {"name": "bad.pdf", "source_url": "https://example.com:8443/a.pdf"}}},
        ).json()["result"]
        self.assertTrue(port_err["isError"])

        # Disguised PDF magic bytes rejected by MCP upload validation
        fake_pdf_err = self._rpc(
            self.client_a,
            ta["token"],
            {"jsonrpc": "2.0", "id": 162, "method": "tools/call", "params": {"name": "upload_vault_file", "arguments": {"name": "evil.pdf", "content_base64": base64.b64encode(b"<html>not pdf</html>").decode("ascii")}}},
        ).json()["result"]
        self.assertTrue(fake_pdf_err["isError"])

        # New: create_vault_upload_url -> single-use PUT + multipart POST + replay rejected (409)
        ticket_info = call_a("create_vault_upload_url", {"name": "large_doc.pdf", "ttl_minutes": 10})
        self.assertIn("/mcp-upload/", ticket_info["upload_url"])
        up_path = "/" + ticket_info["upload_url"].split("://", 1)[1].split("/", 1)[1]
        put_ok = self.client_a.put(up_path, content=raw_pdf, headers={"Content-Type": "application/pdf"})
        self.assertEqual(put_ok.status_code, 201, put_ok.text)
        self.assertEqual(put_ok.json()["file"]["name"], "large_doc.pdf")
        put_replay = self.client_a.put(up_path, content=raw_pdf, headers={"Content-Type": "application/pdf"})
        self.assertEqual(put_replay.status_code, 409)

        ticket_info_post = call_a("create_vault_upload_url", {"name": "mp_doc.pdf", "ttl_minutes": 10})
        up_path_post = "/" + ticket_info_post["upload_url"].split("://", 1)[1].split("/", 1)[1]
        too_big = self.client_a.put(
            up_path_post,
            content=b"x",
            headers={"Content-Type": "application/pdf", "Content-Length": str(30 * 1024 * 1024)},
        )
        self.assertEqual(too_big.status_code, 413)
        post_ok = self.client_a.post(up_path_post, files={"file": ("mp_doc.pdf", raw_pdf, "application/pdf")})
        self.assertEqual(post_ok.status_code, 201, post_ok.text)
        self.assertEqual(post_ok.json()["file"]["name"], "mp_doc.pdf")

        # New: generate_vault_qr_code defaults to fast path (inline PNG + share_url, no Vault write)
        qr_fast_rpc = self._rpc(
            self.client_a,
            ta["token"],
            {"jsonrpc": "2.0", "id": 17, "method": "tools/call", "params": {"name": "generate_vault_qr_code", "arguments": {"file_id": up_b64["file"]["id"], "ttl_hours": 12}}},
        )
        self.assertEqual(qr_fast_rpc.status_code, 200, qr_fast_rpc.text)
        qr_fast = qr_fast_rpc.json()["result"]
        self.assertFalse(qr_fast["isError"], qr_fast)
        self.assertIn("/api/share/v/", qr_fast["structuredContent"]["share_url"])
        self.assertNotIn("qr_file", qr_fast["structuredContent"])
        fast_imgs = [b for b in qr_fast["content"] if b.get("type") == "image"]
        self.assertEqual(len(fast_imgs), 1)
        self.assertTrue(base64.b64decode(fast_imgs[0]["data"]).startswith(b"\x89PNG\r\n\x1a\n"))

        # Explicit save_to_vault=True saves QR PNG into Vault and returns qr_share_url
        qr_rpc = self._rpc(
            self.client_a,
            ta["token"],
            {"jsonrpc": "2.0", "id": 18, "method": "tools/call", "params": {"name": "generate_vault_qr_code", "arguments": {"file_id": up_b64["file"]["id"], "ttl_hours": 12, "save_to_vault": True}}},
        )
        self.assertEqual(qr_rpc.status_code, 200, qr_rpc.text)
        qr_res = qr_rpc.json()["result"]
        self.assertFalse(qr_res["isError"], qr_res)
        self.assertIn("/api/share/v/", qr_res["structuredContent"]["share_url"])
        self.assertIn("/api/share/v/", qr_res["structuredContent"]["qr_share_url"])
        img_blocks = [b for b in qr_res["content"] if b.get("type") == "image"]
        self.assertEqual(len(img_blocks), 1)
        self.assertEqual(img_blocks[0]["mimeType"], "image/png")
        qr_png = base64.b64decode(img_blocks[0]["data"])
        self.assertTrue(qr_png.startswith(b"\x89PNG\r\n\x1a\n"))

        # New: process_vault_file defaults to stateless input -> process -> export (NO Vault save!)
        before_count = call_a("list_vault_files", {})["count"]
        proc_tool = next(t for t in tools if t["name"] == "process_vault_file")
        self.assertEqual(proc_tool.get("_meta", {}).get("openai/fileParams"), ["file"])
        with patch.object(
            remote_mcp,
            "_fetch_safe_https_bytes",
            return_value=(_make_png_bytes(), "image/png", ""),
        ):
            pipe_rpc = self._rpc(
                self.client_a,
                ta["token"],
                {
                    "jsonrpc": "2.0",
                    "id": 19,
                    "method": "tools/call",
                    "params": {
                        "name": "process_vault_file",
                        "arguments": {
                            "file": {
                                "download_url": "https://files.oaiusercontent.com/pipe?sig=PIPE_SECRET",
                                "file_id": "file_pipe_1",
                                "file_name": "combo.png",
                                "mime_type": "image/png",
                            },
                            "name": "combo_final",
                            "convert_to": "pdf",
                            "compress_target": "50KB",
                            "generate_qr": True,
                            "ttl_hours": 1,
                        },
                    },
                },
            )
            self.assertEqual(pipe_rpc.status_code, 200, pipe_rpc.text)
            pipe_res = pipe_rpc.json()["result"]
            self.assertFalse(pipe_res["isError"], pipe_res)
            pipe_sc = pipe_res["structuredContent"]
            self.assertFalse(pipe_sc["saved_to_vault"])
            self.assertEqual(pipe_sc["filename"], "combo_final.pdf")
            self.assertEqual(pipe_sc["steps_executed"], ["input", "convert:pdf", "compress:50KB", "export", "qr"])
            self.assertNotIn("file", pipe_sc)
            self.assertNotIn("source_file", pipe_sc)
            self.assertNotIn("PIPE_SECRET", json.dumps(pipe_res))
            self.assertIn("/mcp-download/", pipe_sc["download_url"])

            # Verify Vault was NOT polluted!
            after_count = call_a("list_vault_files", {})["count"]
            self.assertEqual(after_count, before_count)

            # Verify resource_link + inline QR image block
            rlinks = [b for b in pipe_res["content"] if b.get("type") == "resource_link"]
            self.assertEqual(len(rlinks), 1)
            self.assertEqual(rlinks[0]["uri"], pipe_sc["download_url"])
            self.assertEqual(rlinks[0]["name"], "combo_final.pdf")
            pipe_imgs = [b for b in pipe_res["content"] if b.get("type") == "image"]
            self.assertEqual(len(pipe_imgs), 1)
            self.assertTrue(base64.b64decode(pipe_imgs[0]["data"]).startswith(b"\x89PNG\r\n\x1a\n"))

            # Verify HEAD & GET on ephemeral download URL return valid PDF attachment
            dl_path = "/" + pipe_sc["download_url"].split("://", 1)[1].split("/", 1)[1]
            dl_head = self.client_a.head(dl_path)
            self.assertEqual(dl_head.status_code, 200)
            self.assertIn("attachment", dl_head.headers.get("content-disposition", ""))
            dl_get = self.client_a.get(dl_path)
            self.assertEqual(dl_get.status_code, 200)
            self.assertTrue(dl_get.content.startswith(b"%PDF-"))
            bad_dl = self.client_a.get("/mcp-download/bad.sig/combo_final.pdf")
            self.assertEqual(bad_dl.status_code, 404)

        # Existing file_id with compress_first + explicit save_to_vault=True returns Vault file + share download_url
        existing_pipe = call_a(
            "process_vault_file",
            {
                "file_id": up_png["id"],
                "compress_preset": "light",
                "convert_to": "pdf",
                "order": "compress_first",
                "save_to_vault": True,
            },
        )
        self.assertTrue(existing_pipe["saved_to_vault"])
        self.assertEqual(existing_pipe["steps_executed"], ["compress:light", "convert:pdf"])
        self.assertTrue(existing_pipe["file"]["name"].endswith(".pdf"))
        self.assertIn("/api/share/v/", existing_pipe["download_url"])

        conflict_pipe = self._rpc(
            self.client_a,
            ta["token"],
            {
                "jsonrpc": "2.0",
                "id": 20,
                "method": "tools/call",
                "params": {
                    "name": "process_vault_file",
                    "arguments": {"file_id": up_png["id"], "content_base64": base64.b64encode(raw_pdf).decode("ascii")},
                },
            },
        ).json()["result"]
        self.assertTrue(conflict_pipe["isError"])

        # New: rename_file (stateless extension-preserving rename)
        ren_stateless = call_a(
            "rename_file",
            {"new_name": "syllabus_final", "content_base64": base64.b64encode(raw_pdf).decode("ascii")},
        )
        self.assertFalse(ren_stateless["saved_to_vault"])
        self.assertEqual(ren_stateless["filename"], "syllabus_final.pdf")
        self.assertIn("/mcp-download/", ren_stateless["download_url"])

        # New: scan_to_pdf (stateless image -> cleaned PDF)
        scan_out = call_a(
            "scan_to_pdf",
            {"name": "clean_scan", "content_base64": base64.b64encode(_make_png_bytes()).decode("ascii"), "filter_mode": "grayscale"},
        )
        self.assertFalse(scan_out["saved_to_vault"])
        self.assertEqual(scan_out["filename"], "clean_scan.pdf")
        self.assertIn("/mcp-download/", scan_out["download_url"])

        # New: process_vault_file expand + markdown (stateless)
        exp_out = call_a(
            "process_vault_file",
            {"file_id": up_png["id"], "expand_preset": "moderate", "name": "expanded_badge"},
        )
        self.assertFalse(exp_out["saved_to_vault"])
        self.assertIn("expand:moderate", exp_out["steps_executed"])

        md_out = call_a(
            "process_vault_file",
            {"file_id": up_pdf["id"], "to_markdown": True, "markdown_preset": "clean"},
        )
        self.assertFalse(md_out["saved_to_vault"])
        self.assertIn("Quarterly Tax Invoice", md_out["markdown"])
        self.assertTrue(md_out["filename"].endswith(".md"))

        # New: merge_vault_files stateless export
        mrg_exp = call_a("merge_vault_files", {"file_ids": [conv["file"]["id"], up_pdf["id"]], "to": "pdf", "save_to_vault": False, "name": "MergedExp"})
        self.assertFalse(mrg_exp["saved_to_vault"])
        self.assertEqual(mrg_exp["filename"], "MergedExp.pdf")
        self.assertIn("/mcp-download/", mrg_exp["download_url"])

        # New: export_vault_zip
        zip_out = call_a("export_vault_zip", {"file_ids": [up_png["id"], up_pdf["id"]], "zip_name": "bundle"})
        self.assertEqual(zip_out["filename"], "bundle.zip")
        z_path = "/" + zip_out["download_url"].split("://", 1)[1].split("/", 1)[1]
        self.assertEqual(self.client_a.get(z_path).status_code, 200)

        # New: manage_vault_folder (create -> update -> remove_folder preserving files)
        f_new = call_a("manage_vault_folder", {"action": "create", "name": "TempFolder"})["folder"]
        f_upd = call_a("manage_vault_folder", {"action": "update", "folder_id": f_new["id"], "name": "RenamedFolder"})["folder"]
        self.assertEqual(f_upd["name"], "RenamedFolder")
        f_rm = call_a("manage_vault_folder", {"action": "remove_folder", "folder_id": f_new["id"]})
        self.assertTrue(f_rm["files_preserved"])

        # New: update_vault_file_flags (star + soft trash + restore)
        flagged = call_a("update_vault_file_flags", {"file_id": up_png["id"], "starred": True, "trashed": True})["file"]
        self.assertTrue(flagged["starred"])
        self.assertTrue(flagged["trashed"])
        restored = call_a("update_vault_file_flags", {"file_id": up_png["id"], "trashed": False})["file"]
        self.assertFalse(restored["trashed"])

        # New: scan_vault_duplicates & revoke_vault_share_link & email_vault_share_link
        dup_res = call_a("scan_vault_duplicates", {})
        self.assertIn("checked", dup_res)
        em_res = call_a("email_vault_share_link", {"file_id": up_pdf["id"], "recipient": "colleague@example.com"})
        self.assertTrue(em_res["sent"])
        rev_sh = call_a("revoke_vault_share_link", {"share_id": em_res["share_id"]})
        self.assertTrue(rev_sh["revoked"])

        # Compressing a text PDF to an aggressive target MUST preserve selectable text (no silent rasterization!)
        text_pdf_bytes = _make_pdf_bytes("Recombinant DNA Technology\n" * 80)
        comp_txt = call_a(
            "process_vault_file",
            {
                "content_base64": base64.b64encode(text_pdf_bytes).decode("ascii"),
                "compress_target": "1KB",
                "name": "rdna_crisp",
            },
        )
        comp_txt_path = "/" + comp_txt["download_url"].split("://", 1)[1].split("/", 1)[1]
        comp_txt_dl = self.client_a.get(comp_txt_path)
        self.assertEqual(comp_txt_dl.status_code, 200)
        cdoc = pymupdf.open(stream=comp_txt_dl.content, filetype="pdf")
        try:
            extracted_txt = cdoc[0].get_text("text")
        finally:
            cdoc.close()
        self.assertIn("Recombinant DNA Technology", extracted_txt)

        # MCP token lookup cache hits on repeat call and invalidates immediately on revoke
        t_miss: dict = {}
        self.assertIsNotNone(self.auth.get_user_by_mcp_token(ta["token"], t_miss))
        t_hit: dict = {}
        self.assertIsNotNone(self.auth.get_user_by_mcp_token(ta["token"], t_hit))
        self.assertEqual(t_hit.get("cache_hit"), 1)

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
                            self.assertEqual(len(tools.tools), 29)
                            sdk_up = next(t for t in tools.tools if t.name == "upload_vault_file")
                            self.assertEqual((sdk_up.meta or {}).get("openai/fileParams"), ["file"])
                            sdk_pipe = next(t for t in tools.tools if t.name == "process_vault_file")
                            self.assertEqual((sdk_pipe.meta or {}).get("openai/fileParams"), ["file"])
                            res = await session.call_tool(
                                "create_vault_file_from_text",
                                {"name": "interop.md", "content": "Official MCP client OK"},
                            )
                            self.assertFalse(res.is_error)

            asyncio.run(_run())
        finally:
            server.should_exit = True
            th.join(timeout=5)

    def test_p1_schema_validation_batch_cap_streaming_and_stateless_parity(self) -> None:
        import zipfile
        import remote_mcp

        ta = self.client_a.post("/api/mcp/tokens", headers=self.hdr, json={"label": "P1Parity"}).json()
        tok = ta["token"]

        def call_raw(payload):
            headers = {"Content-Type": "application/json", "Accept": "application/json", "Authorization": f"Bearer {tok}"}
            return self.client_a.post("/mcp", headers=headers, json=payload)

        # 1. Invalid tool params rejected with JSON-RPC -32602
        bad_param = call_raw({
            "jsonrpc": "2.0",
            "id": 201,
            "method": "tools/call",
            "params": {"name": "convert_vault_file", "arguments": {"file_id": "x", "to": "pdf", "quality": "bad_str"}},
        })
        self.assertEqual(bad_param.status_code, 200)
        self.assertEqual(bad_param.json()["error"]["code"], -32602)

        unknown_param = call_raw({
            "jsonrpc": "2.0",
            "id": 202,
            "method": "tools/call",
            "params": {"name": "list_vault_folders", "arguments": {"unexpected": True}},
        })
        self.assertEqual(unknown_param.json()["error"]["code"], -32602)

        # 2. JSON-RPC batch > 10 returns 400
        too_many = [{"jsonrpc": "2.0", "id": i, "method": "ping"} for i in range(11)]
        self.assertEqual(call_raw(too_many).status_code, 400)

        # 3. Multi-page PDF -> JPG inside process_vault_file errors cleanly when chained, works alone
        two_pg_doc = pymupdf.open()
        for idx in range(2):
            pg = two_pg_doc.new_page()
            pg.insert_text((72, 72), f"Page {idx + 1}")
        two_pg_bytes = two_pg_doc.tobytes()
        two_pg_doc.close()

        b64_two = base64.b64encode(two_pg_bytes).decode("ascii")
        chain_err = call_raw({
            "jsonrpc": "2.0",
            "id": 203,
            "method": "tools/call",
            "params": {
                "name": "process_vault_file",
                "arguments": {"content_base64": b64_two, "name": "multi.pdf", "convert_to": "jpg", "compress_preset": "balanced"},
            },
        }).json()["result"]
        self.assertTrue(chain_err["isError"])
        self.assertIn("ZIP", chain_err["content"][0]["text"])

        solo_zip = call_raw({
            "jsonrpc": "2.0",
            "id": 204,
            "method": "tools/call",
            "params": {
                "name": "process_vault_file",
                "arguments": {"content_base64": b64_two, "name": "multi.pdf", "convert_to": "jpg"},
            },
        }).json()["result"]
        self.assertFalse(solo_zip["isError"], solo_zip)
        self.assertTrue(solo_zip["structuredContent"]["filename"].endswith(".zip"))

        # 4. expand_vault_file supports scale/quality/pdf_raster_dpi/preserve_dims/shrink_if_larger
        up_png = self.client_a.post(
            "/api/vault/files",
            headers=self.hdr,
            data={"auto_sort": "false"},
            files=[("files", ("small.png", _make_png_bytes(size=(40, 40)), "image/png"))],
        ).json()["results"][0]["file"]
        exp_res = call_raw({
            "jsonrpc": "2.0",
            "id": 205,
            "method": "tools/call",
            "params": {
                "name": "expand_vault_file",
                "arguments": {"file_id": up_png["id"], "preset": "custom", "scale": 2.0, "quality": 95, "preserve_dims": False},
            },
        }).json()["result"]
        self.assertFalse(exp_res["isError"], exp_res)

        # 5. Stateless digilocker_check_vault + merge_vault_files + vault_file_to_markdown (raw) + scan_to_pdf(files)
        b64_png = base64.b64encode(_make_png_bytes()).decode("ascii")
        b64_pdf = base64.b64encode(_make_pdf_bytes("Tax invoice payment summary")).decode("ascii")
        dl_st = call_raw({
            "jsonrpc": "2.0",
            "id": 206,
            "method": "tools/call",
            "params": {
                "name": "digilocker_check_vault",
                "arguments": {
                    "files": [
                        {"content_base64": b64_png, "name": "ok.png"},
                        {"content_base64": base64.b64encode(b"LFCLOCK1abcd1234").decode("ascii"), "name": "sec.txt.locked"},
                    ]
                },
            },
        }).json()["result"]["structuredContent"]
        self.assertEqual(dl_st["summary"]["total"], 2)
        self.assertEqual(dl_st["summary"]["ready"], 1)

        mg_st = call_raw({
            "jsonrpc": "2.0",
            "id": 207,
            "method": "tools/call",
            "params": {
                "name": "merge_vault_files",
                "arguments": {
                    "files": [{"content_base64": b64_png, "name": "a.png"}, {"content_base64": b64_pdf, "name": "b.pdf"}],
                    "to": "pdf",
                    "page_size": "letter",
                },
            },
        }).json()["result"]["structuredContent"]
        self.assertFalse(mg_st["saved_to_vault"])
        dl_m = self.client_a.get("/" + mg_st["download_url"].split("://", 1)[1].split("/", 1)[1])
        self.assertEqual(dl_m.status_code, 200)
        with pymupdf.open(stream=dl_m.content, filetype="pdf") as mdoc:
            self.assertEqual(len(mdoc), 2)
            self.assertAlmostEqual(mdoc[0].rect.width, 612.0, delta=1.0)

        md_st = call_raw({
            "jsonrpc": "2.0",
            "id": 208,
            "method": "tools/call",
            "params": {
                "name": "vault_file_to_markdown",
                "arguments": {"content_base64": b64_pdf, "name": "memo.pdf", "preset": "raw"},
            },
        }).json()["result"]["structuredContent"]
        self.assertFalse(md_st["saved_to_vault"])
        self.assertEqual(md_st["markdown_metrics"]["preset"], "preserve")
        self.assertIn("<!-- Page 1 -->", md_st["markdown"])

        sc_st = call_raw({
            "jsonrpc": "2.0",
            "id": 209,
            "method": "tools/call",
            "params": {
                "name": "scan_to_pdf",
                "arguments": {
                    "files": [{"content_base64": b64_png, "name": "p1.png"}, {"content_base64": b64_png, "name": "p2.png"}],
                    "page_size": "letter",
                    "filter_mode": "bw",
                },
            },
        }).json()["result"]["structuredContent"]
        self.assertEqual(sc_st["pages"], 2)

        # 6. export_vault_zip streams + prune_expired_exports works cleanly
        z_out = call_raw({
            "jsonrpc": "2.0",
            "id": 210,
            "method": "tools/call",
            "params": {"name": "export_vault_zip", "arguments": {"file_ids": [up_png["id"]], "zip_name": "p1_stream"}},
        }).json()["result"]["structuredContent"]
        z_dl = self.client_a.get("/" + z_out["download_url"].split("://", 1)[1].split("/", 1)[1])
        self.assertEqual(z_dl.status_code, 200)
        with zipfile.ZipFile(io.BytesIO(z_dl.content), "r") as zf:
            self.assertEqual(zf.namelist(), ["small.png"])
        self.assertEqual(remote_mcp.prune_expired_exports(app_mod), 0)


if __name__ == "__main__":
    unittest.main()
