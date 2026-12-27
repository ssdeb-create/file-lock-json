from __future__ import annotations

import io
import json
import sys
import unittest
from pathlib import Path

import pymupdf
from PIL import Image
from starlette.testclient import TestClient

LOCAL_DIR = Path(__file__).resolve().parents[1]
if str(LOCAL_DIR) not in sys.path:
    sys.path.insert(0, str(LOCAL_DIR))

import app as local_app  # noqa: E402
from file_lock import unlock_file_bytes  # noqa: E402


def _make_png(color=(40, 110, 160), size=(240, 180)) -> bytes:
    buf = io.BytesIO()
    Image.new("RGB", size, color).save(buf, format="PNG")
    return buf.getvalue()


def _make_pdf(text: str = "Local Edition Test Document") -> bytes:
    doc = pymupdf.open()
    page = doc.new_page()
    page.insert_text((72, 72), text, fontsize=14)
    try:
        return doc.tobytes()
    finally:
        doc.close()


class LocalEditionTests(unittest.TestCase):
    def setUp(self) -> None:
        local_app._RATE_BUCKETS.clear()
        with local_app._SESSIONS_LOCK:
            sids = list(local_app._SESSIONS.keys())
        for sid in sids:
            local_app.wipe_session(sid)

    def tearDown(self) -> None:
        with local_app._SESSIONS_LOCK:
            sids = list(local_app._SESSIONS.keys())
        for sid in sids:
            local_app.wipe_session(sid)

    def test_no_db_no_auth_and_security_headers(self) -> None:
        with TestClient(local_app.app, base_url="http://127.0.0.1:8765") as client:
            h = client.get("/api/health", headers={"X-Requested-With": "LocalFileStudio"}).json()
            self.assertEqual(h["mode"], "local-standalone")
            self.assertFalse(h["database"])
            self.assertFalse(h["auth_required"])
            self.assertTrue(h["zero_retention"])

            self.assertEqual(client.get("/api/auth/status", headers={"X-Requested-With": "LocalFileStudio"}).status_code, 404)
            self.assertEqual(client.get("/api/vault/overview", headers={"X-Requested-With": "LocalFileStudio"}).status_code, 404)
            self.assertEqual(client.get("/mcp").status_code, 404)

            bad_host = client.get("/api/health", headers={"Host": "evil.example.com"})
            self.assertEqual(bad_host.status_code, 403)
            missing_hdr = client.post("/api/session")
            self.assertEqual(missing_hdr.status_code, 403)

    def test_ws_convert_compress_expand_merge_scan_markdown_lock_unlock_wipe(self) -> None:
        with TestClient(local_app.app, base_url="http://127.0.0.1:8765") as client:
            s_resp = client.post("/api/session", headers={"X-Requested-With": "LocalFileStudio"})
            self.assertEqual(s_resp.status_code, 200)
            s_data = s_resp.json()
            sid = s_data["session_id"]
            tok = s_data["session_token"]
            hdr = {
                "X-Requested-With": "LocalFileStudio",
                "X-Session-Id": sid,
                "X-Session-Token": tok,
            }

            # Unauthenticated WS close does not destroy session or connect ws_connected
            with client.websocket_connect("/api/ws/ticket", headers={"host": "127.0.0.1:8765"}) as bad_ws:
                bad_ws.send_text(json.dumps({"session_id": sid, "session_token": "wrong"}))
                close_msg = bad_ws.receive()
                self.assertEqual(close_msg.get("type"), "websocket.close")
                self.assertEqual(close_msg.get("code"), 1008)
            self.assertEqual(client.post("/api/session/ping", headers=hdr).status_code, 200)

            with client.websocket_connect("/api/ws/ticket", headers={"host": "127.0.0.1:8765"}) as ws:
                ws.send_text(json.dumps({"session_id": sid, "session_token": tok}))
                hello = json.loads(ws.receive_text())
                self.assertEqual(hello["type"], "ticket_live")

            # Convert PNG -> Letter PDF
            png_bytes = _make_png()
            conv = client.post(
                "/api/convert",
                headers=hdr,
                files=[("files", ("card.png", png_bytes, "image/png"))],
                data={"target_format": "pdf", "page_size": "letter"},
            )
            self.assertEqual(conv.status_code, 200, conv.text)
            c_item = conv.json()["items"][0]
            dl_pdf = client.get(c_item["download_url"], headers=hdr)
            self.assertEqual(dl_pdf.status_code, 200)
            with pymupdf.open(stream=dl_pdf.content, filetype="pdf") as d:
                self.assertEqual(sorted([round(d[0].rect.width), round(d[0].rect.height)]), [612, 792])

            # Lock policy enforces >= 8 chars, locks PDF AES-256, unlocks via unlock-upload & session unlock
            short_pw = client.post(
                "/api/session/files/lock",
                headers=hdr,
                json={"job_id": conv.json()["job_id"], "download_url": c_item["download_url"], "password": "short7"},
            )
            self.assertEqual(short_pw.status_code, 400)

            locked = client.post(
                "/api/session/files/lock",
                headers=hdr,
                json={"job_id": conv.json()["job_id"], "download_url": c_item["download_url"], "password": "StrongPw88"},
            )
            self.assertEqual(locked.status_code, 200, locked.text)
            locked_dl = client.get(c_item["download_url"], headers=hdr).content
            up_unlock = client.post(
                "/api/session/unlock-upload",
                headers=hdr,
                files={"file": ("card_locked.pdf", locked_dl, "application/pdf")},
                data={"password": "StrongPw88"},
            )
            self.assertEqual(up_unlock.status_code, 200, up_unlock.text)
            with pymupdf.open(stream=up_unlock.content, filetype="pdf") as d2:
                self.assertFalse(d2.is_encrypted)

            # Compress with allow_rasterize, Expand exact size, Merge, Scan-to-PDF, Markdown (raw->preserve), Rename, Lock non-PDF
            dense_pdf = _make_pdf("\n".join(f"Line {i}: dense text" for i in range(45)))
            comp = client.post(
                "/api/compress",
                headers=hdr,
                files=[("files", ("dense.pdf", dense_pdf, "application/pdf"))],
                data={"compress_mode": "target_size", "target_size": "2", "target_unit": "kb", "allow_rasterize": "true"},
            )
            self.assertEqual(comp.status_code, 200, comp.text)

            exp = client.post(
                "/api/expand",
                headers=hdr,
                files=[("files", ("pic.png", png_bytes, "image/png"))],
                data={"expand_mode": "exact_size", "target_size": "40", "target_unit": "kb", "match_mode": "exact"},
            )
            self.assertEqual(exp.status_code, 200, exp.text)
            self.assertEqual(exp.json()["items"][0]["output_bytes"], 40 * 1024)

            merge = client.post(
                "/api/merge",
                headers=hdr,
                files=[
                    ("files", ("a.pdf", dense_pdf, "application/pdf")),
                    ("files", ("b.png", png_bytes, "image/png")),
                ],
                data={"target_format": "pdf", "page_size": "letter"},
            )
            self.assertEqual(merge.status_code, 200, merge.text)

            scan = client.post(
                "/api/scan-pdf",
                headers=hdr,
                files=[("files", ("p1.png", png_bytes, "image/png"))],
                data={"page_size": "letter", "filter_mode": "bw", "rotations": "[90]"},
            )
            self.assertEqual(scan.status_code, 200, scan.text)

            md = client.post(
                "/api/markdown",
                headers=hdr,
                files=[("files", ("doc.pdf", dense_pdf, "application/pdf"))],
                data={"preset": "raw"},
            )
            self.assertEqual(md.status_code, 200, md.text)
            self.assertEqual(md.json()["markdown_metrics"]["preset"], "preserve")

            ren = client.post(
                "/api/session/files/rename",
                headers=hdr,
                json={"job_id": md.json()["job_id"], "download_url": md.json()["items"][0]["download_url"], "name": "notes_clean"},
            )
            self.assertEqual(ren.status_code, 200, ren.text)
            self.assertEqual(ren.json()["output_name"], "notes_clean.md")

            lk_md = client.post(
                "/api/session/files/lock",
                headers=hdr,
                json={"job_id": md.json()["job_id"], "download_url": md.json()["items"][0]["download_url"], "password": "LocalLock88"},
            )
            self.assertEqual(lk_md.status_code, 200, lk_md.text)
            ct_locked = client.get(md.json()["items"][0]["download_url"], headers=hdr).content
            uname, _umime, pt_md = unlock_file_bytes("notes_clean.md.locked", ct_locked, "LocalLock88")
            self.assertEqual(uname, "notes_clean.md")
            self.assertIn(b"dense text", pt_md)

            unlk_md = client.post(
                "/api/session/files/unlock",
                headers=hdr,
                json={"job_id": md.json()["job_id"], "download_url": md.json()["items"][0]["download_url"], "password": "LocalLock88"},
            )
            self.assertEqual(unlk_md.status_code, 200, unlk_md.text)
            self.assertFalse(unlk_md.json()["is_locked"])

            # Origin check & sendBeacon wipe without X-Requested-With header
            bad_origin = client.post("/api/session/ping", headers={**hdr, "Origin": "https://evil.example"})
            self.assertEqual(bad_origin.status_code, 403)

            w = client.post("/api/session/wipe", json={"session_id": sid, "session_token": tok})
            self.assertEqual(w.status_code, 200)
            self.assertEqual(client.post("/api/session/ping", headers=hdr).status_code, 401)

    def test_local_scanner_escl_blocks_loopback(self) -> None:
        with TestClient(local_app.app, base_url="http://127.0.0.1:8765", client=("127.0.0.1", 50000)) as client:
            hdr = {"X-Requested-With": "LocalFileStudio"}
            probe = client.post("/api/local-scanner/escl/probe", headers=hdr, json={"url": "http://127.0.0.1:8765/"})
            self.assertEqual(probe.status_code, 400)
            scan = client.post(
                "/api/local-scanner/scan",
                headers=hdr,
                json={"backend": "escl", "device_id": "escl:http://127.0.0.1:8765/"},
            )
            self.assertEqual(scan.status_code, 400)
            mapped = client.post("/api/local-scanner/escl/probe", headers=hdr, json={"url": "http://[::ffff:169.254.169.254]/"})
            self.assertEqual(mapped.status_code, 400)


if __name__ == "__main__":
    unittest.main()
