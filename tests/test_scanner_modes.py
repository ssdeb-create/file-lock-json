from __future__ import annotations

import http.server
import io
import json
import os
import sys
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from pathlib import Path
from unittest import mock

import pymupdf
from PIL import Image
from starlette.testclient import TestClient

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import app as app_mod  # noqa: E402
import scanner_bridge  # noqa: E402
from auth_service import AuthRetentionService  # noqa: E402
from db import Database  # noqa: E402
from mailer import EmailService  # noqa: E402


def _make_img_bytes(fmt: str, color=(40, 110, 75), size=(80, 100)) -> bytes:
    buf = io.BytesIO()
    im = Image.new("RGB", size, color)
    im.save(buf, format=fmt)
    return buf.getvalue()


def _make_multipage_tiff_bytes() -> bytes:
    buf = io.BytesIO()
    p1 = Image.new("RGB", (80, 100), (240, 240, 240))
    p2 = Image.new("RGB", (80, 100), (200, 220, 240))
    p1.save(buf, format="TIFF", save_all=True, append_images=[p2])
    return buf.getvalue()


def _make_pdf_bytes(pages: int = 2) -> bytes:
    doc = pymupdf.open()
    for i in range(pages):
        pg = doc.new_page(width=200, height=280)
        pg.insert_text((24, 48), f"Scan test page {i + 1}")
    data = doc.tobytes()
    doc.close()
    return data


class ScannerModesBackendTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp_dir = Path(tempfile.mkdtemp(prefix="lfc_scan_test_"))
        self.db = Database(self.tmp_dir, database_url="", sqlite_path=self.tmp_dir / "test.db")
        self.mailer = EmailService(sink=lambda msg: None)
        self.auth = AuthRetentionService(
            self.tmp_dir,
            self.db,
            self.mailer,
            master_secret="unit-test-scan-master-secret-32bytes!",
        )
        self._orig_db = app_mod.DB
        self._orig_mailer = app_mod.EMAIL_SERVICE
        self._orig_auth = app_mod.AUTH_SERVICE
        app_mod.DB = self.db
        app_mod.EMAIL_SERVICE = self.mailer
        app_mod.AUTH_SERVICE = self.auth
        app_mod._RATE_BUCKETS.clear()

        self.client = TestClient(app_mod.app, base_url="http://127.0.0.1:8765", client=("127.0.0.1", 50000))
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

    def _create_session(self) -> dict[str, str]:
        r = self.client.post("/api/session", headers={"X-Requested-With": "LocalFileStudio"})
        self.assertEqual(r.status_code, 200, r.text)
        data = r.json()
        return {
            "X-Requested-With": "LocalFileStudio",
            "X-Session-Id": data["session_id"],
            "X-Session-Token": data["session_token"],
        }

    def test_security_headers_and_bridge_downloads(self) -> None:
        r = self.client.get("/")
        self.assertEqual(r.status_code, 200)
        pp = r.headers.get("permissions-policy", "")
        self.assertIn("usb=(self)", pp)
        self.assertIn("bluetooth=(self)", pp)
        self.assertIn("serial=(self)", pp)
        csp = r.headers.get("content-security-policy", "")
        self.assertIn("http://127.0.0.1:8766", csp)
        self.assertIn("http://localhost:8766", csp)
        self.assertIn("scanner.js", r.text)

        hdr = {"X-Requested-With": "LocalFileStudio"}
        rs = self.client.get("/api/scanner-bridge/script", headers=hdr)
        self.assertEqual(rs.status_code, 200)
        self.assertIn("file-studio-scanner-bridge", rs.text)
        rb = self.client.get("/api/scanner-bridge/launcher", headers=hdr)
        self.assertEqual(rb.status_code, 200)
        self.assertIn("scanner_bridge.py", rb.text)

    def test_scan_pdf_multiformat_and_validation(self) -> None:
        hdr = self._create_session()
        files = [
            ("files", ("p_bmp.bmp", _make_img_bytes("BMP"), "image/bmp")),
            ("files", ("p_webp.webp", _make_img_bytes("WEBP"), "image/webp")),
            ("files", ("p_multi.tiff", _make_multipage_tiff_bytes(), "image/tiff")),
            ("files", ("p_pdf.pdf", _make_pdf_bytes(2), "application/pdf")),
        ]
        r = self.client.post(
            "/api/scan-pdf",
            headers=hdr,
            files=files,
            data={
                "page_size": "a4",
                "filter_mode": "enhanced",
                "quality": "84",
                "rotations": json.dumps([0, 90, 0, 0]),
                "source_label": "Scanner, Folder",
                "job_title": "Mixed Hardware Scan",
            },
        )
        self.assertEqual(r.status_code, 200, r.text)
        body = r.json()
        # 1 BMP + 1 WebP + 2 TIFF frames + 2 PDF pages = 6 pages
        self.assertEqual(body["items"][0]["pages"], 6)
        self.assertIn("Scanner, Folder", body["items"][0]["note"])

        dl = self.client.get(body["items"][0]["download_url"], headers=hdr)
        self.assertEqual(dl.status_code, 200)
        out_pdf = pymupdf.open(stream=dl.content, filetype="pdf")
        try:
            self.assertEqual(len(out_pdf), 6)
            self.assertIn("source:Scanner, Folder", out_pdf.metadata.get("keywords", ""))
        finally:
            out_pdf.close()

        # Disguised TIFF magic bytes must be rejected
        bad = self.client.post(
            "/api/scan-pdf",
            headers=hdr,
            files=[("files", ("fake.tif", b"not-a-real-tiff-file", "image/tiff"))],
        )
        self.assertEqual(bad.status_code, 400)
        self.assertIn("not a valid TIFF", bad.json()["error"])

    def test_local_scanner_cloud_gate(self) -> None:
        hdr = {"X-Requested-With": "LocalFileStudio"}
        with mock.patch.dict(os.environ, {"RENDER": "true"}):
            r = self.client.get("/api/local-scanner/status", headers=hdr)
            self.assertEqual(r.status_code, 404)
        with mock.patch.object(app_mod, "TRUST_PROXY_IP", True):
            r = self.client.get("/api/local-scanner/status", headers=hdr)
            self.assertEqual(r.status_code, 404)
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("RENDER", None)
            os.environ.pop("FLY_APP_NAME", None)
            with mock.patch.object(app_mod, "TRUST_PROXY_IP", False):
                r = self.client.get("/api/local-scanner/status", headers=hdr)
                self.assertEqual(r.status_code, 200, r.text)
                self.assertTrue(r.json()["ok"])


class ScannerBridgeUnitTests(unittest.TestCase):
    def test_origin_host_and_url_validation(self) -> None:
        self.assertTrue(scanner_bridge.is_allowed_origin("https://file-lock-json.vercel.app", set()))
        self.assertFalse(scanner_bridge.is_allowed_origin("https://file-lock-json-abc123.vercel.app", set()))
        self.assertTrue(scanner_bridge.is_allowed_origin("http://127.0.0.1:8765", set()))
        self.assertFalse(scanner_bridge.is_allowed_origin("https://evil.example.com", set()))
        self.assertFalse(scanner_bridge.is_allowed_origin("https://file-lock-json.vercel.app.evil.com", set()))

        self.assertTrue(scanner_bridge._is_loopback_host_header("127.0.0.1:8766"))
        self.assertTrue(scanner_bridge._is_loopback_host_header("localhost:8766"))
        self.assertTrue(scanner_bridge._is_loopback_host_header("[::1]:8766"))
        self.assertFalse(scanner_bridge._is_loopback_host_header("127.0.0.1:8766;evil"))
        self.assertFalse(scanner_bridge._is_loopback_host_header("attacker.com:8766"))

        self.assertEqual(
            scanner_bridge.normalize_escl_base_url("http://192.168.1.50/eSCL/ScannerCapabilities"),
            "http://192.168.1.50",
        )
        self.assertEqual(
            scanner_bridge.normalize_escl_base_url("192.168.1.25:8080"),
            "http://192.168.1.25:8080",
        )
        with self.assertRaises(ValueError):
            scanner_bridge.normalize_escl_base_url("file:///etc/passwd")
        with self.assertRaises(ValueError):
            scanner_bridge.normalize_escl_base_url("http://user:pass@192.168.1.50")
        with self.assertRaises(ValueError):
            scanner_bridge.normalize_escl_base_url("http://169.254.169.254/latest/meta-data")
        with self.assertRaises(ValueError):
            scanner_bridge.normalize_escl_base_url("http://127.0.0.1:8765", allow_loopback=False)

    def test_escl_probe_and_scan_lifecycle(self) -> None:
        jpeg_bytes = _make_img_bytes("JPEG")
        state = {"served": False, "deleted": False}
        caps_xml = b"""<?xml version="1.0" encoding="UTF-8"?>
<scan:ScannerCapabilities xmlns:scan="http://schemas.hp.com/imaging/escl/2011/05/03"
  xmlns:pwg="http://www.pwg.org/schemas/2010/12/sm">
  <pwg:MakeAndModel>Test AirScan Pro</pwg:MakeAndModel>
  <pwg:Manufacturer>TestCorp</pwg:Manufacturer>
  <pwg:SerialNumber>SN12345</pwg:SerialNumber>
  <scan:Platen>
    <scan:PlatenInputCaps>
      <scan:SettingProfiles>
        <scan:SettingProfile>
          <scan:ColorModes>
            <scan:ColorMode>RGB24</scan:ColorMode>
            <scan:ColorMode>Grayscale8</scan:ColorMode>
          </scan:ColorModes>
          <scan:SupportedResolutions>
            <scan:DiscreteResolutions>
              <scan:DiscreteResolution><scan:XResolution>200</scan:XResolution><scan:YResolution>200</scan:YResolution></scan:DiscreteResolution>
              <scan:DiscreteResolution><scan:XResolution>300</scan:XResolution><scan:YResolution>300</scan:YResolution></scan:DiscreteResolution>
            </scan:DiscreteResolutions>
          </scan:SupportedResolutions>
        </scan:SettingProfile>
      </scan:SettingProfiles>
    </scan:PlatenInputCaps>
  </scan:Platen>
</scan:ScannerCapabilities>"""

        class MockEsclHandler(http.server.BaseHTTPRequestHandler):
            def log_message(self, format, *args):
                pass

            def do_GET(self):
                if self.path == "/eSCL/ScannerCapabilities":
                    self.send_response(200)
                    self.send_header("Content-Type", "text/xml")
                    self.end_headers()
                    self.wfile.write(caps_xml)
                elif self.path == "/eSCL/ScanJobs/job1/NextDocument":
                    if not state["served"]:
                        state["served"] = True
                        self.send_response(200)
                        self.send_header("Content-Type", "image/jpeg")
                        self.end_headers()
                        self.wfile.write(jpeg_bytes)
                    else:
                        self.send_response(404)
                        self.end_headers()
                else:
                    self.send_response(404)
                    self.end_headers()

            def do_POST(self):
                if self.path == "/eSCL/ScanJobs":
                    ln = int(self.headers.get("Content-Length", "0"))
                    _ = self.rfile.read(ln)
                    self.send_response(201)
                    self.send_header("Location", "/eSCL/ScanJobs/job1")
                    self.end_headers()
                else:
                    self.send_response(404)
                    self.end_headers()

            def do_DELETE(self):
                if self.path == "/eSCL/ScanJobs/job1":
                    state["deleted"] = True
                    self.send_response(200)
                    self.end_headers()
                else:
                    self.send_response(404)
                    self.end_headers()

        srv = http.server.HTTPServer(("127.0.0.1", 0), MockEsclHandler)
        port = srv.server_address[1]
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            url = f"http://127.0.0.1:{port}"
            info = scanner_bridge.probe_escl(url, register=False)
            self.assertEqual(info["name"], "Test AirScan Pro")
            self.assertEqual(info["sources"], ["flatbed"])
            self.assertEqual(info["resolutions"], [200, 300])
            pages = scanner_bridge.scan_escl_pages(url, dpi=200, color_mode="color", source="flatbed", max_pages=1)
            self.assertEqual(len(pages), 1)
            self.assertEqual(pages[0]["mime"], "image/jpeg")
            self.assertTrue(state["deleted"])
        finally:
            srv.shutdown()
            srv.server_close()

    def test_bridge_http_cors_and_pna(self) -> None:
        srv = scanner_bridge._ThreadedHTTPServer(("127.0.0.1", 0), scanner_bridge._make_handler(set()))
        port = srv.server_address[1]
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            # OPTIONS preflight with Private Network Access
            req = urllib.request.Request(
                f"http://127.0.0.1:{port}/status",
                method="OPTIONS",
                headers={
                    "Origin": "https://file-lock-json.vercel.app",
                    "Access-Control-Request-Private-Network": "true",
                },
            )
            with urllib.request.urlopen(req, timeout=5) as resp:
                self.assertEqual(resp.status, 204)
                self.assertEqual(resp.headers.get("Access-Control-Allow-Origin"), "https://file-lock-json.vercel.app")
                self.assertEqual(resp.headers.get("Access-Control-Allow-Private-Network"), "true")

            # Missing X-Requested-With blocked
            req_no_hdr = urllib.request.Request(
                f"http://127.0.0.1:{port}/status",
                headers={"Origin": "https://file-lock-json.vercel.app"},
            )
            with self.assertRaises(urllib.error.HTTPError) as ctx:
                urllib.request.urlopen(req_no_hdr, timeout=5)
            self.assertEqual(ctx.exception.code, 403)
            ctx.exception.close()

            # Disallowed origin blocked
            req_bad_origin = urllib.request.Request(
                f"http://127.0.0.1:{port}/status",
                headers={"Origin": "https://evil.example", "X-Requested-With": "LocalFileStudio"},
            )
            with self.assertRaises(urllib.error.HTTPError) as ctx2:
                urllib.request.urlopen(req_bad_origin, timeout=5)
            self.assertEqual(ctx2.exception.code, 403)
            ctx2.exception.close()

            # Allowed request succeeds
            req_ok = urllib.request.Request(
                f"http://127.0.0.1:{port}/status",
                headers={"Origin": "https://file-lock-json.vercel.app", "X-Requested-With": "LocalFileStudio"},
            )
            with urllib.request.urlopen(req_ok, timeout=5) as resp:
                self.assertEqual(resp.status, 200)
                data = json.loads(resp.read().decode("utf-8"))
                self.assertTrue(data["ok"])

            # Bad parameters return HTTP 400
            for bad_payload in (
                {"backend": "wia", "device_id": ""},
                {"backend": "unknown", "device_id": "x"},
                {"backend": "escl", "escl_url": "http://192.168.1.50", "dpi": "bad"},
                {"backend": "escl", "escl_url": "http://192.168.1.50", "dpi": 9999},
                {"backend": "escl", "escl_url": "http://192.168.1.50", "color_mode": "sepia"},
                {"backend": "escl", "escl_url": "http://192.168.1.50", "source": "feeder"},
                {"backend": "escl", "escl_url": "http://192.168.1.50", "max_pages": 0},
            ):
                bad_req = urllib.request.Request(
                    f"http://127.0.0.1:{port}/scan",
                    method="POST",
                    data=json.dumps(bad_payload).encode("utf-8"),
                    headers={
                        "Origin": "https://file-lock-json.vercel.app",
                        "X-Requested-With": "LocalFileStudio",
                        "Content-Type": "application/json",
                    },
                )
                with self.assertRaises(urllib.error.HTTPError) as ctx_bad:
                    urllib.request.urlopen(bad_req, timeout=5)
                self.assertEqual(ctx_bad.exception.code, 400, f"Expected 400 for {bad_payload}")
                ctx_bad.exception.close()
        finally:
            srv.shutdown()
            srv.server_close()

    def test_p1_escl_bw_png_fallback_letter_and_per_page_rotations(self) -> None:
        # 1. Verify scan_escl_pages uses image/png for bw, falling back to image/jpeg on 415
        seen_formats: list[str] = []
        png_bytes = _make_img_bytes("PNG", size=(60, 60))

        class BwFallbackHandler(http.server.BaseHTTPRequestHandler):
            served = False

            def log_message(self, format, *args):
                pass

            def do_POST(self):
                if self.path == "/eSCL/ScanJobs":
                    ln = int(self.headers.get("Content-Length", "0"))
                    body = self.rfile.read(ln).decode("utf-8", errors="replace")
                    if "image/png" in body:
                        seen_formats.append("image/png")
                        self.send_response(415)
                        self.end_headers()
                    else:
                        seen_formats.append("image/jpeg")
                        self.send_response(201)
                        self.send_header("Location", "/eSCL/ScanJobs/bw1")
                        self.end_headers()

            def do_GET(self):
                if self.path == "/eSCL/ScanJobs/bw1/NextDocument":
                    if not BwFallbackHandler.served:
                        BwFallbackHandler.served = True
                        self.send_response(200)
                        self.send_header("Content-Type", "image/jpeg")
                        self.end_headers()
                        self.wfile.write(_make_img_bytes("JPEG", size=(60, 60)))
                    else:
                        self.send_response(404)
                        self.end_headers()

            def do_DELETE(self):
                self.send_response(200)
                self.end_headers()

        srv = http.server.HTTPServer(("127.0.0.1", 0), BwFallbackHandler)
        port = srv.server_address[1]
        th = threading.Thread(target=srv.serve_forever, daemon=True)
        th.start()
        try:
            pages = scanner_bridge.scan_escl_pages(
                f"http://127.0.0.1:{port}", dpi=200, color_mode="bw", source="flatbed", max_pages=1
            )
            self.assertEqual(seen_formats, ["image/png", "image/jpeg"])
            self.assertEqual(len(pages), 1)
        finally:
            srv.shutdown()
            srv.server_close()

        # 2. _scan_pages_to_pdf_sync: letter dimensions, bw 1-bit PNG embedding, and per-page rotations
        with tempfile.TemporaryDirectory() as tmp:
            jdir = Path(tmp)
            in_pdf = jdir / "in_two.pdf"
            src_doc = pymupdf.open()
            p1 = src_doc.new_page(width=200, height=400)  # tall page 1
            p1.insert_text((24, 48), "P1")
            p2 = src_doc.new_page(width=200, height=400)  # tall page 2
            p2.insert_text((24, 48), "P2")
            src_doc.save(str(in_pdf))
            src_doc.close()

            # 2 pages from 1 PDF with 2 rotations -> per-page rotations=[0, 90]
            res = app_mod._scan_pages_to_pdf_sync(
                [in_pdf],
                "j_rot",
                jdir,
                "letter",
                "bw",
                85,
                [0, 90],
                "bw_letter_scan",
                "",
                "test",
            )
            out_pdf = jdir / "out" / res["items"][0]["output_name"]
            self.assertTrue(out_pdf.is_file())
            with pymupdf.open(str(out_pdf)) as out_doc:
                self.assertEqual(len(out_doc), 2)
                # Page 1 stays portrait Letter; Page 2 rotated 90 deg becomes landscape Letter
                self.assertAlmostEqual(out_doc[0].rect.width, 612.0, delta=1.0)
                self.assertAlmostEqual(out_doc[0].rect.height, 792.0, delta=1.0)
                self.assertAlmostEqual(out_doc[1].rect.width, 792.0, delta=1.0)
                self.assertAlmostEqual(out_doc[1].rect.height, 612.0, delta=1.0)
                imgs = out_doc[0].get_images(full=True)
                self.assertTrue(imgs)
                extracted = out_doc.extract_image(imgs[0][0])
                self.assertEqual(extracted["ext"], "png")
            self.assertGreater(len(png_bytes), 0)


if __name__ == "__main__":
    unittest.main()
