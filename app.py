from __future__ import annotations

import argparse
import asyncio
from collections import defaultdict, deque
from contextlib import asynccontextmanager
import gc
import hmac
import io
import json
import math
import os
import re
import secrets
import shutil
import socket
import stat
import struct
import subprocess
import threading
import time
import urllib.parse
import uuid
import zipfile
import zlib
from pathlib import Path
from typing import Any

import pymupdf
import uvicorn
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from lxml import etree
from PIL import Image, ImageEnhance, ImageOps, ImageSequence
from starlette.applications import Starlette
from starlette.concurrency import run_in_threadpool
from starlette.datastructures import UploadFile
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.responses import FileResponse, HTMLResponse, JSONResponse, PlainTextResponse, RedirectResponse, Response
from starlette.routing import Mount, Route, WebSocketRoute
from starlette.staticfiles import StaticFiles
from starlette.websockets import WebSocket, WebSocketDisconnect

from auth_service import (
    AUTH_SESSION_TTL_SECONDS,
    AuthError,
    AuthRetentionService,
    FILE_RETENTION_SECONDS,
    HISTORY_RETENTION_SECONDS,
    SCAN_RETENTION_SECONDS,
    normalize_email,
)
from db import Database, load_local_env_files
from file_lock import (
    FileLockError,
    lock_file_bytes,
    safe_rename_preserving_ext,
    sanitize_filename as _fl_sanitize_filename,
    unlock_file_bytes,
)
from mailer import EmailConfigError, EmailDeliveryError, EmailService
import ai_sorter
import mcp_oauth
import remote_mcp
import scanner_bridge
from vault_service import MAX_VAULT_FILE_BYTES, VaultError, VaultService

try:
    import segno
except ImportError:
    segno = None  # type: ignore[assignment]

try:
    import pythoncom
    import win32com.client
    HAS_WIN32_WORD = True
except ImportError:
    pythoncom = None  # type: ignore[assignment]
    win32com = None  # type: ignore[assignment]
    HAS_WIN32_WORD = False

APP_DIR = Path(__file__).resolve().parent
STATIC_DIR = APP_DIR / "static"
JOBS_DIR = APP_DIR / "jobs"
JOBS_DIR.mkdir(parents=True, exist_ok=True)
STATIC_DIR.mkdir(parents=True, exist_ok=True)

SUPPORTED_INPUT_EXTS = {".jpg", ".jpeg", ".png", ".doc", ".docx", ".pdf"}
SCAN_IMPORT_EXTS = {".jpg", ".jpeg", ".png", ".tif", ".tiff", ".bmp", ".webp", ".pdf"}
MAX_SCAN_PAGES = 100
MAX_SCAN_PDF_RENDER_EDGE = 3200
SUPPORTED_TARGET_FORMATS = {"jpg", "jpeg", "png", "doc", "docx", "pdf"}
IMAGE_FORMATS = {"jpg", "jpeg", "png"}
DOC_FORMATS = {"doc", "docx"}

_WORD_LOCK = threading.Lock()
_XML_CTRL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f]")
MAX_EXPAND_BYTES = 200 * 1024 * 1024
MAX_EXPAND_IMG_DIM = 8192
MAX_EXPAND_IMG_PIXELS = 48_000_000

Image.MAX_IMAGE_PIXELS = 89_478_485

MAX_UPLOAD_FILES = 25
MAX_UPLOAD_FILE_BYTES = 100 * 1024 * 1024
MAX_UPLOAD_TOTAL_BYTES = 250 * 1024 * 1024
MAX_ZIP_UNCOMPRESSED_BYTES = 500 * 1024 * 1024
MAX_RAM_VAULT_BYTES = 64 * 1024 * 1024
SESSION_HEARTBEAT_TTL_SECONDS = 90
WS_DISCONNECT_GRACE_SECONDS = 8.0
MAX_ACTIVE_SESSIONS = 128

_SESSIONS_LOCK = threading.Lock()
_SESSIONS: dict[str, dict[str, Any]] = {}
_RATE_LOCK = threading.Lock()
_RATE_BUCKETS: dict[tuple[str, str], deque[float]] = defaultdict(deque)
_ALLOWED_HOSTNAMES: set[str] = {"127.0.0.1", "localhost", "::1"}
for _env_h in os.environ.get("LFC_ALLOWED_HOSTS", "").split(","):
    _cleaned_h = _env_h.strip().lower()
    if _cleaned_h:
        _ALLOWED_HOSTNAMES.add(_cleaned_h)
_render_host = os.environ.get("RENDER_EXTERNAL_HOSTNAME", "").strip().lower()
if _render_host:
    _ALLOWED_HOSTNAMES.add(_render_host)
_fly_app = os.environ.get("FLY_APP_NAME", "").strip().lower()
if _fly_app:
    _ALLOWED_HOSTNAMES.add(f"{_fly_app}.fly.dev")
GOOGLE_SITE_VERIFICATION = re.sub(r"[^A-Za-z0-9._-]", "", os.environ.get("LFC_GOOGLE_SITE_VERIFICATION", "").strip())
TRUST_PROXY_IP = os.environ.get("LFC_TRUST_PROXY_IP", "false").strip().lower() in {"1", "true", "yes"}
STRICT_IP_BINDING = os.environ.get("LFC_STRICT_IP_BINDING", "true").strip().lower() in {"1", "true", "yes"}
PUBLIC_BASE_URL = os.environ.get("LFC_PUBLIC_BASE_URL", "").strip().rstrip("/")
_ALLOWED_ORIGINS: set[str] = set()
for _env_o in os.environ.get("LFC_ALLOWED_ORIGINS", "").split(","):
    _cleaned_o = _env_o.strip().rstrip("/").lower()
    if _cleaned_o:
        _ALLOWED_ORIGINS.add(_cleaned_o)
_ALLOWED_ORIGIN_PATTERNS: list[re.Pattern[str]] = []
for _env_pat in os.environ.get("LFC_ALLOWED_ORIGIN_PATTERNS", "").split(","):
    _cleaned_pat = _env_pat.strip()
    if _cleaned_pat:
        try:
            _ALLOWED_ORIGIN_PATTERNS.append(re.compile(_cleaned_pat, re.IGNORECASE))
        except re.error:
            pass
_DIRECT_CORS_PREFIXES = ("/api/session", "/api/convert", "/api/compress", "/api/expand", "/api/merge", "/api/scan-pdf", "/api/markdown", "/api/download/", "/api/vault/files")
_REAPER_STOP = threading.Event()

AUTH_COOKIE_NAME = "lfc_auth"
load_local_env_files(APP_DIR)
DB = Database(APP_DIR)
EMAIL_SERVICE = EmailService()
AUTH_SERVICE = AuthRetentionService(APP_DIR, DB, EMAIL_SERVICE)
VAULT_SERVICE = VaultService(DB, AUTH_SERVICE._master_secret_bytes)

W_NS = "http://schemas.openxmlformats.org/wordprocessingml/2006/main"
R_NS = "http://schemas.openxmlformats.org/officeDocument/2006/relationships"
WP_NS = "http://schemas.openxmlformats.org/drawingml/2006/wordprocessingDrawing"
A_NS = "http://schemas.openxmlformats.org/drawingml/2006/main"
PIC_NS = "http://schemas.openxmlformats.org/drawingml/2006/picture"


def sanitize_filename(name: str) -> str:
    return _fl_sanitize_filename(name)


def secure_delete_file(path: Path) -> None:
    """Permanently overwrites file bytes (random + zeros), flushes, renames, and unlinks."""
    try:
        if not path.exists() or not path.is_file():
            return
        try:
            os.chmod(path, stat.S_IWRITE | stat.S_IREAD)
        except OSError:
            pass
        sz = path.stat().st_size
        if sz > 0:
            chunk_size = 1024 * 1024
            with open(path, "r+b", buffering=0) as fh:
                for fill_mode in ("rand", "zero"):
                    fh.seek(0)
                    rem = sz
                    while rem > 0:
                        n = min(chunk_size, rem)
                        fh.write(os.urandom(n) if fill_mode == "rand" else (b"\x00" * n))
                        rem -= n
                    fh.flush()
                    os.fsync(fh.fileno())
                fh.seek(0)
                fh.truncate(0)
                fh.flush()
                os.fsync(fh.fileno())
        scrub_path = path.parent / f".w_{secrets.token_hex(8)}"
        try:
            path.rename(scrub_path)
            scrub_path.unlink(missing_ok=True)
        except OSError:
            path.unlink(missing_ok=True)
    except OSError:
        try:
            path.unlink(missing_ok=True)
        except OSError:
            pass


def secure_delete_dir(dir_path: Path) -> None:
    """Recursively shreds every file and scrubs/removes directory entries."""
    if not dir_path.exists():
        return
    try:
        for root, dirs, files in os.walk(dir_path, topdown=False):
            root_p = Path(root)
            for fname in files:
                secure_delete_file(root_p / fname)
            for dname in dirs:
                dp = root_p / dname
                try:
                    scrub_dp = root_p / f".d_{secrets.token_hex(6)}"
                    dp.rename(scrub_dp)
                    scrub_dp.rmdir()
                except OSError:
                    try:
                        dp.rmdir()
                    except OSError:
                        pass
        scrub_root = dir_path.parent / f".d_{secrets.token_hex(6)}"
        try:
            dir_path.rename(scrub_root)
            scrub_root.rmdir()
        except OSError:
            dir_path.rmdir()
    except OSError:
        shutil.rmtree(dir_path, ignore_errors=True)


def wipe_all_jobs_on_disk() -> None:
    if not JOBS_DIR.exists():
        return
    for entry in list(JOBS_DIR.iterdir()):
        if entry.is_dir():
            secure_delete_dir(entry)
        else:
            secure_delete_file(entry)


def _wipe_job_dict(job_entry: dict[str, Any]) -> None:
    files_map = job_entry.get("files", {})
    for finfo in files_map.values():
        finfo["ct"] = None
        enc_path = finfo.get("enc_path")
        if enc_path is not None:
            secure_delete_file(Path(enc_path))
            finfo["enc_path"] = None
    files_map.clear()


def _wipe_session_jobs_unlocked(sess: dict[str, Any]) -> None:
    jobs_map = sess.get("jobs", {})
    for jentry in jobs_map.values():
        _wipe_job_dict(jentry)
    jobs_map.clear()


def wipe_session(session_id: str) -> bool:
    with _SESSIONS_LOCK:
        sess = _SESSIONS.pop(session_id, None)
    if not sess:
        return False
    sess["wiped"] = True
    _wipe_session_jobs_unlocked(sess)
    key_buf = sess.get("aes_key")
    if isinstance(key_buf, bytearray):
        for i in range(len(key_buf)):
            key_buf[i] = 0
    gc.collect()
    return True


def _reap_expired_sessions_once() -> None:
    now = time.time()
    expired_ids: list[str] = []
    with _SESSIONS_LOCK:
        for sid, sess in _SESSIONS.items():
            if sess.get("active_jobs", 0) > 0:
                continue
            if sess.get("ws_connected"):
                continue
            ws_disc = sess.get("ws_disconnected_at")
            if ws_disc is not None:
                if (now - ws_disc) > WS_DISCONNECT_GRACE_SECONDS:
                    expired_ids.append(sid)
            elif (now - sess.get("last_seen", 0)) > SESSION_HEARTBEAT_TTL_SECONDS:
                expired_ids.append(sid)
    for sid in expired_ids:
        wipe_session(sid)


def _reaper_loop() -> None:
    last_purge = time.monotonic()
    while not _REAPER_STOP.wait(3.0):
        try:
            _reap_expired_sessions_once()
        except Exception:
            pass
        # Every 12 hours so a 24/7 /healthz keep-alive ping lets Neon stay scaled-to-zero (~1.25 CU-hrs/mo vs 180 at 10m).
        # All reads already filter expires_at > now, and writes (record_signed_in_task / create_share_link) also purge.
        now_m = time.monotonic()
        if (now_m - last_purge) >= (12 * 3600):
            last_purge = now_m
            try:
                AUTH_SERVICE.purge_expired()
            except Exception:
                pass


def create_job_dir() -> tuple[str, Path]:
    job_id = secrets.token_urlsafe(24)
    job_dir = JOBS_DIR / f"tmp_{secrets.token_hex(16)}"
    (job_dir / "in").mkdir(parents=True, exist_ok=True)
    (job_dir / "out").mkdir(parents=True, exist_ok=True)
    return job_id, job_dir


def strip_xml_invalid(text: str) -> str:
    return _XML_CTRL_RE.sub("", text or "")


def open_image_normalized(path: Path) -> Image.Image:
    with Image.open(path) as im:
        normalized = ImageOps.exif_transpose(im)
        normalized.load()
        return normalized


def save_image_as_format(im: Image.Image, out_path: Path, fmt: str, quality: int = 92) -> None:
    fmt_lower = fmt.lower()
    if fmt_lower in {"jpg", "jpeg"}:
        if im.mode in ("RGBA", "LA") or (im.mode == "P" and "transparency" in im.info):
            rgba = im.convert("RGBA")
            bg = Image.new("RGB", rgba.size, (255, 255, 255))
            bg.paste(rgba, mask=rgba.split()[3])
            rgb = bg
        elif im.mode != "RGB":
            rgb = im.convert("RGB")
        else:
            rgb = im
        rgb.save(out_path, format="JPEG", quality=quality, optimize=True)
    elif fmt_lower == "png":
        if im.mode == "P" and "transparency" not in im.info:
            out_im = im.convert("RGB")
        elif im.mode not in ("RGB", "RGBA", "L", "LA"):
            out_im = im.convert("RGBA" if "A" in im.getbands() else "RGB")
        else:
            out_im = im
        out_im.save(out_path, format="PNG", optimize=True)
    else:
        raise ValueError(f"Unsupported image output format: {fmt}")


def images_to_pdf(image_paths: list[Path], out_pdf: Path, page_size: str = "fit") -> None:
    doc = pymupdf.open()
    try:
        for img_path in image_paths:
            with open_image_normalized(img_path) as im:
                buf = io.BytesIO()
                # Preserve lossless PNG for crisp graphics or convert RGBA cleanly
                if im.mode in ("RGBA", "LA") or (im.mode == "P" and "transparency" in im.info):
                    rgba = im.convert("RGBA")
                    bg = Image.new("RGB", rgba.size, (255, 255, 255))
                    bg.paste(rgba, mask=rgba.split()[3])
                    bg.save(buf, format="PNG", optimize=True)
                else:
                    im.convert("RGB").save(buf, format="PNG", optimize=True)
                img_bytes = buf.getvalue()
                w_px, h_px = im.size

            if page_size == "a4":
                # Portrait or landscape A4 matching image orientation
                a4_w, a4_h = 595.0, 842.0
                if w_px > h_px:
                    pw, ph = a4_h, a4_w
                else:
                    pw, ph = a4_w, a4_h
                margin = 24.0
                avail_w = pw - 2 * margin
                avail_h = ph - 2 * margin
                scale = min(avail_w / max(w_px, 1), avail_h / max(h_px, 1))
                draw_w = w_px * scale
                draw_h = h_px * scale
                x0 = (pw - draw_w) / 2.0
                y0 = (ph - draw_h) / 2.0
                rect = pymupdf.Rect(x0, y0, x0 + draw_w, y0 + draw_h)
            else:
                # Fit page to image at 96 DPI (clamped nicely if huge)
                pw = max(72.0, w_px * 72.0 / 96.0)
                ph = max(72.0, h_px * 72.0 / 96.0)
                rect = pymupdf.Rect(0, 0, pw, ph)

            page = doc.new_page(width=pw, height=ph)
            page.insert_image(rect, stream=img_bytes)

        doc.save(out_pdf, garbage=3, deflate=True)
    finally:
        doc.close()


def pdf_to_images(pdf_path: Path, out_dir: Path, base_stem: str, fmt: str, dpi: int = 200) -> list[Path]:
    ext = fmt.lower()
    outputs: list[Path] = []
    doc = pymupdf.open(pdf_path)
    try:
        total = len(doc)
        if total == 0:
            raise ValueError("PDF contains zero pages.")
        zoom = dpi / 72.0
        matrix = pymupdf.Matrix(zoom, zoom)
        for idx, page in enumerate(doc, start=1):
            pix = page.get_pixmap(matrix=matrix, alpha=False)
            im = Image.frombytes("RGB", (pix.width, pix.height), pix.samples)
            suffix = f"_page_{idx:03d}" if total > 1 else ""
            out_path = out_dir / f"{base_stem}{suffix}.{ext}"
            save_image_as_format(im, out_path, ext, quality=92)
            outputs.append(out_path)
    finally:
        doc.close()
    return outputs


def _run_word_com(action_fn):
    if not HAS_WIN32_WORD:
        raise RuntimeError("Microsoft Word COM automation is only available on Windows hosts.")
    with _WORD_LOCK:
        pythoncom.CoInitialize()
        word = None
        try:
            word = win32com.client.DispatchEx("Word.Application")
            word.Visible = False
            word.DisplayAlerts = 0
            return action_fn(word)
        finally:
            if word is not None:
                try:
                    word.Quit(False)
                except Exception:
                    pass
            pythoncom.CoUninitialize()


def _libreoffice_convert(src_path: Path, out_path: Path, target_fmt: str) -> None:
    lo_bin = shutil.which("soffice") or shutil.which("libreoffice")
    if not lo_bin:
        raise RuntimeError(
            f"Converting .{src_path.suffix.lstrip('.')} to .{target_fmt} requires Microsoft Word (Windows) or LibreOffice (Linux/macOS)."
        )
    res = subprocess.run(
        [lo_bin, "--headless", "--norestore", "--nolockcheck", "--convert-to", target_fmt.lower(), "--outdir", str(out_path.parent), str(src_path)],
        capture_output=True,
        text=True,
        timeout=90,
        check=False,
    )
    if res.returncode != 0:
        raise RuntimeError(f"Document conversion failed ({res.returncode}).")
    produced = out_path.parent / f"{src_path.stem}.{target_fmt.lower()}"
    if not produced.is_file():
        raise RuntimeError("Document conversion produced no output file.")
    if produced.resolve() != out_path.resolve():
        shutil.move(str(produced), str(out_path))


def images_to_word(image_paths: list[Path], out_path: Path, target_fmt: str, work_dir: Path) -> None:
    fmt_code = 0 if target_fmt.lower() == "doc" else 16

    # Normalize images to PNG/JPEG on disk first (handles EXIF orientation cleanly)
    prepped: list[Path] = []
    for idx, img_path in enumerate(image_paths):
        with open_image_normalized(img_path) as im:
            tmp_img = work_dir / f"_word_img_{idx}.png"
            save_image_as_format(im, tmp_img, "png")
            prepped.append(tmp_img)

    def _job(word):
        doc = word.Documents.Add()
        try:
            doc.PageSetup.LeftMargin = 36
            doc.PageSetup.RightMargin = 36
            doc.PageSetup.TopMargin = 36
            doc.PageSetup.BottomMargin = 36
            max_w = doc.PageSetup.PageWidth - doc.PageSetup.LeftMargin - doc.PageSetup.RightMargin
            max_h = doc.PageSetup.PageHeight - doc.PageSetup.TopMargin - doc.PageSetup.BottomMargin

            sel = word.Selection
            for idx, p in enumerate(prepped):
                if idx > 0:
                    sel.InsertBreak(7)  # wdPageBreak
                shape = sel.InlineShapes.AddPicture(FileName=str(p), LinkToFile=False, SaveWithDocument=True)
                shape.LockAspectRatio = True
                if shape.Width > max_w:
                    shape.Width = max_w
                if shape.Height > max_h:
                    shape.Height = max_h
                sel.MoveRight(1, 1)

            doc.SaveAs2(str(out_path), FileFormat=fmt_code)
        finally:
            doc.Close(False)

    _run_word_com(_job)


def word_to_word_or_pdf(src_path: Path, out_path: Path, target_fmt: str) -> None:
    if not HAS_WIN32_WORD:
        _libreoffice_convert(src_path, out_path, target_fmt)
        return
    fmt_map = {"doc": 0, "docx": 16, "pdf": 17}
    fmt_code = fmt_map[target_fmt.lower()]

    def _job(word):
        doc = word.Documents.Open(str(src_path), ConfirmConversions=False, ReadOnly=True, AddToRecentFiles=False)
        try:
            doc.SaveAs2(str(out_path), FileFormat=fmt_code)
        finally:
            doc.Close(False)

    _run_word_com(_job)


def _w_tag(name: str) -> str:
    return f"{{{W_NS}}}{name}"


def _build_docx_from_pdf(pdf_path: Path, out_docx: Path) -> None:
    """Builds a valid OOXML .docx from PDF text runs and embedded/rendered images without Word dialogs."""
    media_entries: list[tuple[str, bytes, str]] = []  # (filename, bytes, content_type)
    rel_entries: list[tuple[str, str]] = []  # (rId, target)
    img_counter = 0

    w_nsmap = {"w": W_NS, "r": R_NS, "wp": WP_NS, "a": A_NS, "pic": PIC_NS}
    doc_el = etree.Element(_w_tag("document"), nsmap=w_nsmap)
    body_el = etree.SubElement(doc_el, _w_tag("body"))

    def add_image_paragraph(img_bytes: bytes, ext: str, target_width_in: float = 6.2) -> None:
        nonlocal img_counter
        img_counter += 1
        with Image.open(io.BytesIO(img_bytes)) as im:
            im_norm = ImageOps.exif_transpose(im)
            w_px, h_px = im_norm.size
            out_buf = io.BytesIO()
            if ext.lower() in ("jpg", "jpeg"):
                im_norm.convert("RGB").save(out_buf, format="JPEG", quality=90)
                file_ext, mime = "jpg", "image/jpeg"
            else:
                im_norm.convert("RGBA" if "A" in im_norm.getbands() else "RGB").save(out_buf, format="PNG")
                file_ext, mime = "png", "image/png"
            clean_bytes = out_buf.getvalue()

        fname = f"image{img_counter}.{file_ext}"
        rid = f"rIdImg{img_counter}"
        media_entries.append((fname, clean_bytes, mime))
        rel_entries.append((rid, f"media/{fname}"))

        # Convert dimensions to EMUs (914400 EMU = 1 inch)
        cx = int(min(target_width_in, max(1.0, w_px / 96.0)) * 914400)
        cy = int(cx * (h_px / max(1, w_px)))
        max_cy = int(8.8 * 914400)
        if cy > max_cy:
            scale = max_cy / cy
            cy = max_cy
            cx = int(cx * scale)

        p = etree.SubElement(body_el, _w_tag("p"))
        r = etree.SubElement(p, _w_tag("r"))
        drawing = etree.SubElement(r, _w_tag("drawing"))
        inline = etree.SubElement(drawing, f"{{{WP_NS}}}inline", distT="0", distB="0", distL="0", distR="0")
        etree.SubElement(inline, f"{{{WP_NS}}}extent", cx=str(cx), cy=str(cy))
        etree.SubElement(inline, f"{{{WP_NS}}}docPr", id=str(img_counter), name=fname)
        graphic = etree.SubElement(inline, f"{{{A_NS}}}graphic")
        gdata = etree.SubElement(graphic, f"{{{A_NS}}}graphicData", uri=PIC_NS)
        pic = etree.SubElement(gdata, f"{{{PIC_NS}}}pic")
        nv = etree.SubElement(pic, f"{{{PIC_NS}}}nvPicPr")
        etree.SubElement(nv, f"{{{PIC_NS}}}cNvPr", id=str(img_counter), name=fname)
        etree.SubElement(nv, f"{{{PIC_NS}}}cNvPicPr")
        blip_fill = etree.SubElement(pic, f"{{{PIC_NS}}}blipFill")
        blip = etree.SubElement(blip_fill, f"{{{A_NS}}}blip")
        blip.set(f"{{{R_NS}}}embed", rid)
        stretch = etree.SubElement(blip_fill, f"{{{A_NS}}}stretch")
        etree.SubElement(stretch, f"{{{A_NS}}}fillRect")
        sp_pr = etree.SubElement(pic, f"{{{PIC_NS}}}spPr")
        xfrm = etree.SubElement(sp_pr, f"{{{A_NS}}}xfrm")
        etree.SubElement(xfrm, f"{{{A_NS}}}off", x="0", y="0")
        etree.SubElement(xfrm, f"{{{A_NS}}}ext", cx=str(cx), cy=str(cy))
        prst = etree.SubElement(sp_pr, f"{{{A_NS}}}prstGeom", prst="rect")
        etree.SubElement(prst, f"{{{A_NS}}}avLst")

    pdf = pymupdf.open(pdf_path)
    try:
        total_pages = len(pdf)
        for page_idx, page in enumerate(pdf):
            if page_idx > 0:
                p_brk = etree.SubElement(body_el, _w_tag("p"))
                r_brk = etree.SubElement(p_brk, _w_tag("r"))
                etree.SubElement(r_brk, _w_tag("br"), {f"{{{W_NS}}}type": "page"})

            page_dict = page.get_text("dict", sort=True)
            blocks = page_dict.get("blocks", [])
            has_text = any(
                b.get("type") == 0
                and any(s.get("text", "").strip() for ln in b.get("lines", []) for s in ln.get("spans", []))
                for b in blocks
            )
            has_imgs = any(b.get("type") == 1 and b.get("image") for b in blocks)

            if not has_text and not has_imgs:
                # Scanned / vector page -> render crisply into image inside Word doc
                pix = page.get_pixmap(dpi=180, alpha=False)
                add_image_paragraph(pix.tobytes("png"), "png", target_width_in=6.5)
                continue

            for blk in blocks:
                btype = blk.get("type")
                if btype == 1 and blk.get("image"):
                    try:
                        add_image_paragraph(blk["image"], blk.get("ext", "png"), target_width_in=6.0)
                    except Exception:
                        pass
                elif btype == 0:
                    lines = blk.get("lines", [])
                    p_el = etree.SubElement(body_el, _w_tag("p"))
                    p_pr = etree.SubElement(p_el, _w_tag("pPr"))
                    etree.SubElement(p_pr, _w_tag("spacing"), {f"{{{W_NS}}}after": "100"})

                    added_run = False
                    for l_idx, line in enumerate(lines):
                        if l_idx > 0:
                            r_space = etree.SubElement(p_el, _w_tag("r"))
                            t_sp = etree.SubElement(r_space, _w_tag("t"))
                            t_sp.set("{http://www.w3.org/XML/1998/namespace}space", "preserve")
                            t_sp.text = " "
                        for span in line.get("spans", []):
                            txt = strip_xml_invalid(span.get("text", ""))
                            if not txt:
                                continue
                            r_el = etree.SubElement(p_el, _w_tag("r"))
                            r_pr = etree.SubElement(r_el, _w_tag("rPr"))
                            size_pt = max(7.0, min(48.0, float(span.get("size", 11.0))))
                            half_pts = str(int(round(size_pt * 2)))
                            etree.SubElement(r_pr, _w_tag("sz"), {f"{{{W_NS}}}val": half_pts})
                            etree.SubElement(r_pr, _w_tag("szCs"), {f"{{{W_NS}}}val": half_pts})

                            flags = int(span.get("flags", 0))
                            if flags & 16:
                                etree.SubElement(r_pr, _w_tag("b"))
                            if flags & 2:
                                etree.SubElement(r_pr, _w_tag("i"))

                            color_int = int(span.get("color", 0))
                            hex_color = f"{color_int & 0xFFFFFF:06X}"
                            if hex_color != "FFFFFF":
                                etree.SubElement(r_pr, _w_tag("color"), {f"{{{W_NS}}}val": hex_color})

                            t_el = etree.SubElement(r_el, _w_tag("t"))
                            t_el.set("{http://www.w3.org/XML/1998/namespace}space", "preserve")
                            t_el.text = txt
                            added_run = True

                    if not added_run:
                        body_el.remove(p_el)

        if total_pages == 0:
            etree.SubElement(body_el, _w_tag("p"))
    finally:
        pdf.close()

    sect_pr = etree.SubElement(body_el, _w_tag("sectPr"))
    etree.SubElement(sect_pr, _w_tag("pgSz"), {f"{{{W_NS}}}w": "12240", f"{{{W_NS}}}h": "15840"})
    etree.SubElement(
        sect_pr,
        _w_tag("pgMar"),
        {
            f"{{{W_NS}}}top": "1080",
            f"{{{W_NS}}}right": "1080",
            f"{{{W_NS}}}bottom": "1080",
            f"{{{W_NS}}}left": "1080",
        },
    )

    content_types = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
        '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
        '<Default Extension="xml" ContentType="application/xml"/>'
        '<Default Extension="png" ContentType="image/png"/>'
        '<Default Extension="jpg" ContentType="image/jpeg"/>'
        '<Override PartName="/word/document.xml" '
        'ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/>'
        "</Types>"
    )

    root_rels = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
        '<Relationship Id="rId1" '
        'Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" '
        'Target="word/document.xml"/>'
        "</Relationships>"
    )

    doc_rels_root = etree.Element("Relationships", xmlns="http://schemas.openxmlformats.org/package/2006/relationships")
    for rid, target in rel_entries:
        etree.SubElement(
            doc_rels_root,
            "Relationship",
            Id=rid,
            Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/image",
            Target=target,
        )

    with zipfile.ZipFile(out_docx, "w", zipfile.ZIP_DEFLATED, compresslevel=6) as zf:
        zf.writestr("[Content_Types].xml", content_types.encode("utf-8"))
        zf.writestr("_rels/.rels", root_rels.encode("utf-8"))
        zf.writestr("word/document.xml", etree.tostring(doc_el, xml_declaration=True, encoding="UTF-8", standalone="yes"))
        zf.writestr("word/_rels/document.xml.rels", etree.tostring(doc_rels_root, xml_declaration=True, encoding="UTF-8", standalone="yes"))
        for fname, img_bytes, _mime in media_entries:
            zf.writestr(f"word/media/{fname}", img_bytes)


def pdf_to_word(pdf_path: Path, out_path: Path, target_fmt: str, work_dir: Path) -> None:
    fmt_lower = target_fmt.lower()
    if fmt_lower == "docx":
        _build_docx_from_pdf(pdf_path, out_path)
    elif fmt_lower == "doc":
        tmp_docx = work_dir / f"{out_path.stem}_intermediate.docx"
        _build_docx_from_pdf(pdf_path, tmp_docx)
        word_to_word_or_pdf(tmp_docx, out_path, "doc")
    else:
        raise ValueError(f"Unsupported Word target: {target_fmt}")


def _compress_image_bytes(
    raw_bytes: bytes,
    ext: str,
    preset: str,
    quality: int,
    max_dim: int,
    png_colors: int | None = None,
    *,
    fast: bool = False,
) -> bytes:
    with Image.open(io.BytesIO(raw_bytes)) as raw_im:
        im = ImageOps.exif_transpose(raw_im)
        im.load()

    if max_dim > 0 and max(im.size) > max_dim:
        im.thumbnail((max_dim, max_dim), Image.Resampling.LANCZOS)

    buf = io.BytesIO()
    ext_l = ext.lower().lstrip(".")
    if ext_l in ("jpg", "jpeg"):
        if im.mode in ("RGBA", "LA") or (im.mode == "P" and "transparency" in im.info):
            rgba = im.convert("RGBA")
            bg = Image.new("RGB", rgba.size, (255, 255, 255))
            bg.paste(rgba, mask=rgba.split()[3])
            rgb = bg
        else:
            rgb = im.convert("RGB")
        subsampling = 0 if preset == "light" else 2
        rgb.save(buf, format="JPEG", quality=quality, optimize=not fast, progressive=not fast, subsampling=subsampling)
    elif ext_l == "png":
        cl = 3 if fast else 9
        if preset == "light" and png_colors is None:
            work = im.convert("RGBA" if "A" in im.getbands() else "RGB") if im.mode not in ("RGB", "RGBA", "L", "P") else im
            work.save(buf, format="PNG", optimize=not fast, compress_level=cl)
        else:
            colors = png_colors if png_colors is not None else (256 if preset == "balanced" else 128)
            if "A" in im.getbands() or (im.mode == "P" and "transparency" in im.info):
                q_im = im.convert("RGBA").quantize(colors=colors, method=Image.Quantize.FASTOCTREE)
            else:
                q_im = im.convert("RGB").quantize(colors=colors, method=Image.Quantize.MEDIANCUT)
            q_im.save(buf, format="PNG", optimize=not fast, compress_level=cl)
    else:
        return raw_bytes

    return buf.getvalue()


def _compress_docx_zip(
    src_docx: Path,
    out_docx: Path,
    preset: str,
    q: int,
    dim: int,
    png_colors: int | None = None,
    *,
    compress_level: int = 6,
    fast_media: bool = False,
) -> int:
    with zipfile.ZipFile(src_docx, "r") as zin, zipfile.ZipFile(out_docx, "w", zipfile.ZIP_DEFLATED, compresslevel=compress_level) as zout:
        for item in zin.infolist():
            data = zin.read(item.filename)
            if item.filename.startswith("word/media/") and item.filename.lower().endswith((".png", ".jpg", ".jpeg")):
                m_ext = Path(item.filename).suffix.lower().lstrip(".")
                try:
                    c_data = _compress_image_bytes(
                        data,
                        m_ext,
                        preset,
                        q,
                        dim,
                        png_colors=png_colors,
                        fast=fast_media,
                    )
                    if len(c_data) < len(data):
                        data = c_data
                except Exception:
                    pass
            zout.writestr(item, data)
    return out_docx.stat().st_size


def _fmt_kb(num_bytes: int) -> str:
    if num_bytes >= 1024 * 1024:
        return f"{num_bytes / (1024 * 1024):.2f} MB"
    return f"{num_bytes / 1024:.1f} KB"


def compress_to_target_size(
    src_path: Path,
    out_path: Path,
    target_bytes: int,
    work_dir: Path | None = None,
    *,
    allow_rasterize: bool = False,
) -> tuple[int, int, str]:
    ext = src_path.suffix.lower().lstrip(".")
    orig_size = src_path.stat().st_size
    target_bytes = max(1024, int(target_bytes))

    if orig_size <= target_bytes:
        shutil.copy2(src_path, out_path)
        return orig_size, orig_size, f"Already under target ({_fmt_kb(target_bytes)})"

    if ext in ("jpg", "jpeg"):
        raw = src_path.read_bytes()
        with Image.open(io.BytesIO(raw)) as raw_im:
            base_im = ImageOps.exif_transpose(raw_im)
            if base_im.mode in ("RGBA", "LA") or (base_im.mode == "P" and "transparency" in base_im.info):
                rgba = base_im.convert("RGBA")
                bg = Image.new("RGB", rgba.size, (255, 255, 255))
                bg.paste(rgba, mask=rgba.split()[3])
                base_im = bg
            elif base_im.mode != "RGB":
                base_im = base_im.convert("RGB")
            else:
                base_im.load()

        def encode_jpg(im_obj: Image.Image, q: int, *, optimize: bool = False) -> bytes:
            b = io.BytesIO()
            im_obj.save(b, format="JPEG", quality=q, optimize=optimize, progressive=optimize, subsampling=2)
            return b.getvalue()

        w, h = base_im.size
        scales = [1.0, 0.85, 0.72, 0.60, 0.48, 0.38, 0.28, 0.20, 0.14, 0.09, 0.06]
        resized_cache: dict[int, Image.Image] = {0: base_im}

        def get_scaled(idx: int) -> Image.Image:
            if idx not in resized_cache:
                sc = scales[idx]
                resized_cache[idx] = base_im.resize((max(32, int(round(w * sc))), max(32, int(round(h * sc)))), Image.Resampling.LANCZOS)
            return resized_cache[idx]

        # Binary search highest scale whose min quality meets target_bytes
        lo_s, hi_s = 0, len(scales) - 1
        fit_idx: int | None = None
        fit_low_bytes: bytes = b""
        best_overall = encode_jpg(get_scaled(hi_s), 20, optimize=False)
        if len(best_overall) <= target_bytes:
            fit_idx = hi_s
            fit_low_bytes = best_overall
            hi_s -= 1
            while lo_s <= hi_s:
                mid_s = (lo_s + hi_s) // 2
                q_min = 25 if mid_s == 0 else 20
                trial = encode_jpg(get_scaled(mid_s), q_min, optimize=False)
                if len(trial) <= target_bytes:
                    fit_idx = mid_s
                    fit_low_bytes = trial
                    hi_s = mid_s - 1
                else:
                    lo_s = mid_s + 1

        if fit_idx is not None:
            cand_im = get_scaled(fit_idx)
            lo_q, hi_q = (25 if fit_idx == 0 else 20), 95
            best_fit = fit_low_bytes
            best_q = lo_q
            while lo_q <= hi_q:
                mid_q = (lo_q + hi_q) // 2
                trial = encode_jpg(cand_im, mid_q, optimize=False)
                if len(trial) <= target_bytes:
                    best_fit = trial
                    best_q = mid_q
                    lo_q = mid_q + 1
                else:
                    hi_q = mid_q - 1
            opt_fit = encode_jpg(cand_im, best_q, optimize=True)
            if len(opt_fit) <= target_bytes and len(opt_fit) <= len(best_fit):
                best_fit = opt_fit
            out_path.write_bytes(best_fit)
            dim_note = "original size" if fit_idx == 0 else f"{cand_im.size[0]}x{cand_im.size[1]}"
            return orig_size, len(best_fit), f"Hit target <= {_fmt_kb(target_bytes)} (q={best_q}, {dim_note})"

        opt_min = encode_jpg(get_scaled(len(scales) - 1), 20, optimize=True)
        if len(opt_min) < len(best_overall):
            best_overall = opt_min
        chosen = best_overall if len(best_overall) < orig_size else raw
        out_path.write_bytes(chosen)
        return orig_size, len(chosen), f"Reached smallest possible JPEG ({_fmt_kb(len(chosen))}) for target {_fmt_kb(target_bytes)}"

    if ext == "png":
        raw = src_path.read_bytes()
        with Image.open(io.BytesIO(raw)) as raw_im:
            base_im = ImageOps.exif_transpose(raw_im)
            base_im.load()
        has_alpha = "A" in base_im.getbands() or (base_im.mode == "P" and "transparency" in base_im.info)

        def encode_png(im_obj: Image.Image, colors: int | None, *, fast: bool = True) -> bytes:
            b = io.BytesIO()
            cl = 2 if fast else 9
            if colors is None:
                work = im_obj.convert("RGBA" if has_alpha else "RGB") if im_obj.mode not in ("RGB", "RGBA", "L", "P") else im_obj
                work.save(b, format="PNG", optimize=not fast, compress_level=cl)
            else:
                if has_alpha:
                    q_im = im_obj.convert("RGBA").quantize(colors=colors, method=Image.Quantize.FASTOCTREE)
                else:
                    q_im = im_obj.convert("RGB").quantize(colors=colors, method=Image.Quantize.MEDIANCUT)
                q_im.save(b, format="PNG", optimize=not fast, compress_level=cl)
            return b.getvalue()

        lossless_fast = encode_png(base_im, None, fast=True)
        if len(lossless_fast) <= target_bytes:
            lossless_opt = encode_png(base_im, None, fast=False)
            chosen = lossless_opt if len(lossless_opt) <= target_bytes else lossless_fast
            out_path.write_bytes(chosen)
            return orig_size, len(chosen), f"Lossless hit target <= {_fmt_kb(target_bytes)}"

        w, h = base_im.size
        scales = [1.0, 0.82, 0.68, 0.54, 0.42, 0.30, 0.22, 0.15, 0.10, 0.06]
        col_tiers = [256, 128, 64, 32, 16]
        resized_cache_png: dict[int, Image.Image] = {0: base_im}

        def get_png_scaled(idx: int) -> Image.Image:
            if idx not in resized_cache_png:
                sc = scales[idx]
                resized_cache_png[idx] = base_im.resize((max(32, int(round(w * sc))), max(32, int(round(h * sc)))), Image.Resampling.LANCZOS)
            return resized_cache_png[idx]

        # Binary search largest scale whose 16-color fast PNG hits target_bytes
        smallest_fast = encode_png(get_png_scaled(len(scales) - 1), 16, fast=True)
        fit_s_idx: int | None = None
        fit_s_bytes: bytes = smallest_fast
        if len(smallest_fast) <= target_bytes:
            fit_s_idx = len(scales) - 1
            lo_s, hi_s = 0, len(scales) - 2
            while lo_s <= hi_s:
                mid_s = (lo_s + hi_s) // 2
                trial = encode_png(get_png_scaled(mid_s), 16, fast=True)
                if len(trial) <= target_bytes:
                    fit_s_idx = mid_s
                    fit_s_bytes = trial
                    hi_s = mid_s - 1
                else:
                    lo_s = mid_s + 1

        if fit_s_idx is not None:
            cand_im = get_png_scaled(fit_s_idx)
            # Binary search highest color count that still fits
            best_cols = 16
            best_fit = fit_s_bytes
            lo_c, hi_c = 0, len(col_tiers) - 2
            while lo_c <= hi_c:
                mid_c = (lo_c + hi_c) // 2
                trial = encode_png(cand_im, col_tiers[mid_c], fast=True)
                if len(trial) <= target_bytes:
                    best_cols = col_tiers[mid_c]
                    best_fit = trial
                    hi_c = mid_c - 1
                else:
                    lo_c = mid_c + 1
            opt_fit = encode_png(cand_im, best_cols, fast=False)
            if len(opt_fit) <= target_bytes and len(opt_fit) < len(best_fit):
                best_fit = opt_fit
            out_path.write_bytes(best_fit)
            dim_note = "original size" if fit_s_idx == 0 else f"{cand_im.size[0]}x{cand_im.size[1]}"
            return orig_size, len(best_fit), f"Hit target <= {_fmt_kb(target_bytes)} ({best_cols} colors, {dim_note})"

        opt_min = encode_png(get_png_scaled(len(scales) - 1), 16, fast=False)
        best_overall = opt_min if len(opt_min) < len(smallest_fast) else smallest_fast
        if len(raw) < len(best_overall):
            best_overall = raw
        out_path.write_bytes(best_overall)
        return orig_size, len(best_overall), f"Reached smallest possible PNG ({_fmt_kb(len(best_overall))}) for target {_fmt_kb(target_bytes)}"

    if ext == "pdf":
        tmp_dir = work_dir or out_path.parent
        ratio = target_bytes / float(max(1, orig_size))
        best_path: Path | None = None
        best_size = orig_size

        def _cleanup_path(p: Path | None) -> None:
            if p is not None and p != best_path and p != src_path and p != out_path:
                try:
                    p.unlink(missing_ok=True)
                except OSError:
                    pass

        # Detect whether PDF contains real selectable text so we never silently destroy fonts via rasterization
        has_selectable_text = False
        is_encrypted_pdf = False
        check_doc = pymupdf.open(src_path)
        try:
            is_encrypted_pdf = bool(check_doc.is_encrypted)
            n_pages = len(check_doc)
            if n_pages > 0 and not is_encrypted_pdf:
                step_p = max(1, n_pages // 8)
                sample_chars = 0
                for pi in range(0, n_pages, step_p):
                    sample_chars += len((check_doc[pi].get_text("text") or "").strip())
                    if sample_chars >= 80:
                        has_selectable_text = True
                        break
        finally:
            check_doc.close()
            pymupdf.TOOLS.store_shrink(100)

        if is_encrypted_pdf:
            shutil.copy2(src_path, out_path)
            return orig_size, orig_size, "Password-protected PDF cannot be recompressed; unlock first."

        def run_pdf_rewrite(thresh: int, dpi_t: int, q: int, tag: str, *, finalize: bool = False) -> tuple[int, Path]:
            nonlocal best_path, best_size
            cand = tmp_dir / f"_{src_path.stem}_{tag}.pdf"
            d = pymupdf.open(src_path)
            try:
                d.rewrite_images(dpi_threshold=thresh, dpi_target=dpi_t, quality=q)
                if finalize:
                    try:
                        d.subset_fonts()
                    except Exception:
                        pass
                    d.save(cand, garbage=4, deflate=True, clean=True)
                else:
                    d.save(cand, garbage=2, deflate=True, clean=False)
            finally:
                d.close()
                pymupdf.TOOLS.store_shrink(100)
            sz = cand.stat().st_size
            if sz < best_size:
                prev_best = best_path
                best_size = sz
                best_path = cand
                _cleanup_path(prev_best)
            return sz, cand

        # Stage 1: preserve selectable text & crisp vector fonts; binary-search tiers on disk (low RAM)
        tiers = [
            (200, 160, 84),
            (160, 130, 72),
            (135, 105, 58),
            (110, 85, 44),
            (90, 68, 32),
            (72, 48, 22),
        ]
        fit_t_idx: int | None = None
        fit_t_path: Path | None = None
        if ratio < 0.35:
            th_l, dt_l, q_l = tiers[-1]
            low_sz, low_p = run_pdf_rewrite(th_l, dt_l, q_l, "rw_low", finalize=False)
            if low_sz <= target_bytes:
                fit_t_idx = len(tiers) - 1
                fit_t_path = low_p
                lo_t, hi_t = 0, len(tiers) - 2
                while lo_t <= hi_t:
                    mid_t = (lo_t + hi_t) // 2
                    th, dt, q = tiers[mid_t]
                    trial_sz, trial_p = run_pdf_rewrite(th, dt, q, f"rw_{mid_t}", finalize=False)
                    if trial_sz <= target_bytes:
                        prev_fit = fit_t_path
                        fit_t_idx = mid_t
                        fit_t_path = trial_p
                        _cleanup_path(prev_fit)
                        hi_t = mid_t - 1
                    else:
                        _cleanup_path(trial_p)
                        lo_t = mid_t + 1
            else:
                _cleanup_path(low_p)
        else:
            lo_t, hi_t = 0, len(tiers) - 1
            while lo_t <= hi_t:
                mid_t = (lo_t + hi_t) // 2
                th, dt, q = tiers[mid_t]
                trial_sz, trial_p = run_pdf_rewrite(th, dt, q, f"rw_{mid_t}", finalize=False)
                if trial_sz <= target_bytes:
                    prev_fit = fit_t_path
                    fit_t_idx = mid_t
                    fit_t_path = trial_p
                    _cleanup_path(prev_fit)
                    hi_t = mid_t - 1
                else:
                    _cleanup_path(trial_p)
                    lo_t = mid_t + 1

        if fit_t_idx is not None and fit_t_path is not None:
            th, dt, q = tiers[fit_t_idx]
            chosen_p = fit_t_path
            chosen_sz = fit_t_path.stat().st_size
            try:
                fin_sz, fin_p = run_pdf_rewrite(th, dt, q, "rw_fin", finalize=True)
                if fin_sz <= target_bytes and fin_sz <= chosen_sz:
                    chosen_p = fin_p
                    chosen_sz = fin_sz
                else:
                    _cleanup_path(fin_p)
            except Exception:
                pass
            shutil.copy2(chosen_p, out_path)
            _cleanup_path(fit_t_path)
            _cleanup_path(best_path)
            return orig_size, chosen_sz, f"Hit target <= {_fmt_kb(target_bytes)} (q={q}, {dt} DPI, text preserved)"

        # Finalize best text-preserving candidate (subset fonts + clean streams) once
        if has_selectable_text and not allow_rasterize:
            th_l, dt_l, q_l = tiers[-1]
            try:
                run_pdf_rewrite(th_l, dt_l, q_l, "rw_fin_best", finalize=True)
            except Exception:
                pass
            if best_path is not None and best_size < orig_size:
                shutil.copy2(best_path, out_path)
                final_sz = best_size
                best_p_rm = best_path
                best_path = None
                _cleanup_path(best_p_rm)
                if final_sz <= target_bytes:
                    return orig_size, final_sz, f"Hit target <= {_fmt_kb(target_bytes)} (text preserved)"
                return (
                    orig_size,
                    final_sz,
                    f"Preserved crisp selectable text ({_fmt_kb(final_sz)} minimum without rasterizing fonts; "
                    f"target {_fmt_kb(target_bytes)} requires allow_rasterize=true)",
                )
            shutil.copy2(src_path, out_path)
            return orig_size, orig_size, f"Preserved crisp selectable text (structural minimum {_fmt_kb(orig_size)})"

        # Stage 2: only for scanned/image-only PDFs OR explicit allow_rasterize=True.
        # Keeps a readable floor (>= 84 DPI, q=42) and writes directly to disk with store_shrink(100) to avoid OOM.
        rast_tiers = [(144, 68), (120, 58), (96, 48), (84, 42)]
        src_doc = pymupdf.open(src_path)
        try:
            def run_pdf_rast(rdpi: int, rq: int, tag: str) -> tuple[int, Path]:
                nonlocal best_path, best_size
                cand = tmp_dir / f"_{src_path.stem}_{tag}.pdf"
                dst_doc = pymupdf.open()
                try:
                    zoom = rdpi / 72.0
                    mat = pymupdf.Matrix(zoom, zoom)
                    for pg in src_doc:
                        pix = pg.get_pixmap(matrix=mat, alpha=False, colorspace=pymupdf.csRGB)
                        jb = pix.tobytes("jpeg", jpg_quality=rq)
                        del pix
                        new_pg = dst_doc.new_page(width=pg.rect.width, height=pg.rect.height)
                        new_pg.insert_image(new_pg.rect, stream=jb)
                        del jb
                        pymupdf.TOOLS.store_shrink(100)
                    dst_doc.save(cand, garbage=3, deflate=True)
                finally:
                    dst_doc.close()
                    pymupdf.TOOLS.store_shrink(100)
                sz = cand.stat().st_size
                if sz < best_size:
                    prev_best = best_path
                    best_size = sz
                    best_path = cand
                    _cleanup_path(prev_best)
                return sz, cand

            fit_r_idx: int | None = None
            fit_r_path: Path | None = None
            low_r_sz, low_r_p = run_pdf_rast(*rast_tiers[-1], "rast_low")
            if low_r_sz <= target_bytes:
                fit_r_idx = len(rast_tiers) - 1
                fit_r_path = low_r_p
                lo_r, hi_r = 0, len(rast_tiers) - 2
                while lo_r <= hi_r:
                    mid_r = (lo_r + hi_r) // 2
                    trial_r_sz, trial_r_p = run_pdf_rast(*rast_tiers[mid_r], f"rast_{mid_r}")
                    if trial_r_sz <= target_bytes:
                        prev_fit = fit_r_path
                        fit_r_idx = mid_r
                        fit_r_path = trial_r_p
                        _cleanup_path(prev_fit)
                        hi_r = mid_r - 1
                    else:
                        _cleanup_path(trial_r_p)
                        lo_r = mid_r + 1
            else:
                _cleanup_path(low_r_p)
        finally:
            src_doc.close()
            pymupdf.TOOLS.store_shrink(100)

        if fit_r_idx is not None and fit_r_path is not None:
            rdpi, rq = rast_tiers[fit_r_idx]
            final_r_sz = fit_r_path.stat().st_size
            shutil.copy2(fit_r_path, out_path)
            _cleanup_path(fit_r_path)
            if best_path is not None:
                rm_p = best_path
                best_path = None
                _cleanup_path(rm_p)
            return orig_size, final_r_sz, f"Hit target <= {_fmt_kb(target_bytes)} (rasterized {rdpi} DPI, q={rq})"

        if best_path is not None and best_size < orig_size:
            shutil.copy2(best_path, out_path)
            final_sz = best_size
            rm_p = best_path
            best_path = None
            _cleanup_path(rm_p)
            return orig_size, final_sz, f"Closest readable PDF ({_fmt_kb(final_sz)}) — readable floor above {_fmt_kb(target_bytes)}"
        shutil.copy2(src_path, out_path)
        return orig_size, orig_size, f"Already at PDF structural minimum ({_fmt_kb(orig_size)})"

    if ext in ("docx", "doc"):
        tmp_dir = work_dir or out_path.parent
        if ext == "doc":
            work_docx = tmp_dir / f"_{src_path.stem}_src.docx"
            word_to_word_or_pdf(src_path, work_docx, "docx")
        else:
            work_docx = src_path

        tiers = [
            (2000, 82, 256),
            (1600, 70, 256),
            (1280, 58, 128),
            (960, 45, 64),
            (720, 35, 32),
            (520, 25, 16),
            (360, 18, 16),
            (240, 15, 8),
        ]
        docx_goal = int(target_bytes * 0.90) if ext == "doc" else target_bytes
        best_dx_size = orig_size
        best_dx_file: Path | None = None
        fit_dx_idx: int | None = None
        fit_dx_file: Path | None = None

        def probe_docx(idx: int, *, fast: bool = True) -> tuple[int, Path]:
            nonlocal best_dx_size, best_dx_file
            dim, q, cols = tiers[idx]
            cand_docx = tmp_dir / f"_{src_path.stem}_t{idx}_{'f' if fast else 'o'}.docx"
            sz = _compress_docx_zip(
                work_docx,
                cand_docx,
                "balanced",
                q,
                dim,
                png_colors=cols,
                compress_level=4 if fast else 6,
                fast_media=fast,
            )
            if sz < best_dx_size:
                best_dx_size = sz
                best_dx_file = cand_docx
            return sz, cand_docx

        low_sz, low_file = probe_docx(len(tiers) - 1, fast=True)
        if low_sz <= docx_goal:
            fit_dx_idx = len(tiers) - 1
            fit_dx_file = low_file
            lo_d, hi_d = 0, len(tiers) - 2
            while lo_d <= hi_d:
                mid_d = (lo_d + hi_d) // 2
                sz_m, file_m = probe_docx(mid_d, fast=True)
                if sz_m <= docx_goal:
                    fit_dx_idx = mid_d
                    fit_dx_file = file_m
                    hi_d = mid_d - 1
                else:
                    lo_d = mid_d + 1

        if ext == "docx":
            if fit_dx_idx is not None and fit_dx_file is not None:
                dim, q, _ = tiers[fit_dx_idx]
                shutil.copy2(fit_dx_file, out_path)
                return orig_size, fit_dx_file.stat().st_size, f"Hit target <= {_fmt_kb(target_bytes)} (max {dim}px, q={q})"
            if best_dx_file is not None and best_dx_size < orig_size:
                shutil.copy2(best_dx_file, out_path)
                return orig_size, best_dx_size, f"Closest achievable DOCX ({_fmt_kb(best_dx_size)}) for target {_fmt_kb(target_bytes)}"
            shutil.copy2(src_path, out_path)
            return orig_size, orig_size, f"Already at DOCX structural minimum ({_fmt_kb(orig_size)})"

        # For .doc: run LibreOffice ONCE on the chosen compressed DOCX (retry once tighter if needed)
        chosen_idx = fit_dx_idx if fit_dx_idx is not None else len(tiers) - 1
        chosen_docx = fit_dx_file if fit_dx_file is not None else (best_dx_file or work_docx)
        best_doc_size = orig_size
        best_doc_file: Path | None = None
        for attempt_idx in (chosen_idx, len(tiers) - 1) if chosen_idx < len(tiers) - 1 else (chosen_idx,):
            src_dx = chosen_docx if attempt_idx == chosen_idx else probe_docx(attempt_idx, fast=True)[1]
            cand_doc = tmp_dir / f"_{src_path.stem}_doc_{attempt_idx}.doc"
            word_to_word_or_pdf(src_dx, cand_doc, "doc")
            doc_sz = cand_doc.stat().st_size
            if doc_sz < best_doc_size:
                best_doc_size = doc_sz
                best_doc_file = cand_doc
            if doc_sz <= target_bytes:
                dim, q, _ = tiers[attempt_idx]
                shutil.copy2(cand_doc, out_path)
                return orig_size, doc_sz, f"Hit target <= {_fmt_kb(target_bytes)} (max {dim}px, q={q})"

        if best_doc_file is not None and best_doc_size < orig_size:
            shutil.copy2(best_doc_file, out_path)
            return orig_size, best_doc_size, f"Closest achievable DOC ({_fmt_kb(best_doc_size)}) for target {_fmt_kb(target_bytes)}"
        shutil.copy2(src_path, out_path)
        return orig_size, orig_size, f"Already at DOC structural minimum ({_fmt_kb(orig_size)})"

    raise ValueError(f"Unsupported compression format: .{ext}")


def _pad_jpeg_bytes_exact(jpg_bytes: bytes, target_bytes: int) -> bytes:
    """Inserts valid JPEG APP9 (0xFF 0xE9) segments to reach exact target_bytes."""
    if len(jpg_bytes) == target_bytes:
        return jpg_bytes
    if len(jpg_bytes) > target_bytes:
        raise ValueError("JPEG candidate exceeds target size before padding.")
    if jpg_bytes[:2] != b"\xff\xd8":
        raise ValueError("Invalid JPEG header.")
    rem = target_bytes - len(jpg_bytes)
    if rem < 4:
        raise ValueError(f"JPEG padding requires at least 4 bytes headroom, got {rem}.")

    # Keep leading APP0/APP1/APP2 segments right after SOI (0xFF 0xD8) for strict JFIF compatibility
    pos = 2
    n = len(jpg_bytes)
    while pos + 4 <= n and jpg_bytes[pos] == 0xFF:
        marker = jpg_bytes[pos + 1]
        if marker in (0xE0, 0xE1, 0xE2):
            seg_len = struct.unpack(">H", jpg_bytes[pos + 2 : pos + 4])[0]
            if seg_len < 2 or pos + 2 + seg_len > n:
                break
            pos += 2 + seg_len
        else:
            break

    chunks: list[bytes] = []
    while rem > 0:
        if rem <= 65535:
            seg_total = rem
        elif rem - 65535 < 4:
            seg_total = rem - 4
        else:
            seg_total = 65535
        payload_len = seg_total - 4
        chunks.append(b"\xff\xe9" + struct.pack(">H", payload_len + 2) + (b" " * payload_len))
        rem -= seg_total

    out = jpg_bytes[:pos] + b"".join(chunks) + jpg_bytes[pos:]
    if len(out) != target_bytes:
        raise ValueError(f"JPEG exact pad mismatch: {len(out)} != {target_bytes}")
    return out


def _pad_png_bytes_exact(png_bytes: bytes, target_bytes: int) -> bytes:
    """Inserts valid PNG ancillary tEXt chunks before IEND to reach exact target_bytes."""
    if len(png_bytes) == target_bytes:
        return png_bytes
    if len(png_bytes) > target_bytes:
        raise ValueError("PNG candidate exceeds target size before padding.")
    iend_marker = b"\x00\x00\x00\x00IEND\xaeB`\x82"
    if png_bytes[:8] != b"\x89PNG\r\n\x1a\n" or not png_bytes.endswith(iend_marker):
        raise ValueError("Invalid PNG structure for exact expansion.")
    rem = target_bytes - len(png_bytes)
    if rem < 14:
        raise ValueError(f"PNG tEXt padding requires at least 14 bytes headroom, got {rem}.")

    chunks: list[bytes] = []
    while rem > 0:
        if rem <= 524288:
            seg_total = rem
        elif rem - 524288 < 14:
            seg_total = rem - 14
        else:
            seg_total = 524288
        text_len = seg_total - 14
        payload = b"x\x00" + (b" " * text_len)
        crc = zlib.crc32(b"tEXt" + payload) & 0xFFFFFFFF
        chunks.append(struct.pack(">I", len(payload)) + b"tEXt" + payload + struct.pack(">I", crc))
        rem -= seg_total

    out = png_bytes[:-12] + b"".join(chunks) + png_bytes[-12:]
    if len(out) != target_bytes:
        raise ValueError(f"PNG exact pad mismatch: {len(out)} != {target_bytes}")
    return out


def _pad_pdf_bytes_exact(pdf_bytes: bytes, target_bytes: int) -> bytes:
    """Inserts a valid PDF comment before xref and updates startxref offset to hit exact target_bytes."""
    if len(pdf_bytes) == target_bytes:
        return pdf_bytes
    if len(pdf_bytes) > target_bytes:
        raise ValueError("PDF candidate exceeds target size before padding.")

    idx_lf = pdf_bytes.rfind(b"\nxref")
    idx_crlf = pdf_bytes.rfind(b"\r\nxref")
    if idx_crlf > idx_lf:
        xref_pos = idx_crlf + 2
    elif idx_lf != -1:
        xref_pos = idx_lf + 1
    else:
        raise ValueError("Could not locate PDF xref table.")

    s_lf = pdf_bytes.rfind(b"\nstartxref")
    s_crlf = pdf_bytes.rfind(b"\r\nstartxref")
    if s_crlf > s_lf:
        sxref_pos = s_crlf + 2
    elif s_lf != -1:
        sxref_pos = s_lf + 1
    else:
        raise ValueError("Could not locate PDF startxref.")

    if sxref_pos <= xref_pos:
        raise ValueError("Invalid PDF xref/startxref ordering.")

    after_sxref = pdf_bytes[sxref_pos:]
    m = re.match(rb"startxref(\r?\n)(\d+)(\r?\n%%EOF\s*)$", after_sxref)
    if not m:
        raise ValueError("Unsupported PDF trailer layout.")
    nl = m.group(1)
    old_off = int(m.group(2))
    if old_off != xref_pos:
        raise ValueError("PDF startxref offset mismatch.")
    eof_tail = m.group(3)

    prefix_mid = pdf_bytes[xref_pos:sxref_pos] + b"startxref" + nl
    base_no_pad = len(pdf_bytes[:xref_pos]) + len(prefix_mid) + len(eof_tail)

    pad_len = max(0, target_bytes - (base_no_pad + len(str(xref_pos))))
    for _ in range(12):
        new_off = xref_pos + pad_len
        cur_total = base_no_pad + pad_len + len(str(new_off))
        if cur_total == target_bytes:
            break
        pad_len += target_bytes - cur_total

    extra_ws = b""
    new_off = xref_pos + max(0, pad_len)
    cur_total = base_no_pad + max(0, pad_len) + len(str(new_off))
    if cur_total > target_bytes and pad_len > 0:
        # Handle 10^k digit-boundary jump where incrementing pad_len by 1 increases total by 2
        pad_len -= 1
        new_off = xref_pos + pad_len
        cur_total = base_no_pad + pad_len + len(str(new_off))
    if cur_total < target_bytes:
        extra_ws = b" " * (target_bytes - cur_total)

    if pad_len <= 0:
        pad = b""
    elif pad_len == 1:
        pad = b" "
    else:
        pad = b"%" + (b" " * (pad_len - 2)) + b"\n"

    out = pdf_bytes[:xref_pos] + pad + prefix_mid + str(new_off).encode("ascii") + extra_ws + eof_tail
    if len(out) != target_bytes:
        raise ValueError(f"PDF exact pad mismatch: {len(out)} != {target_bytes}")
    return out


def _upscale_image_obj(im: Image.Image, scale: float) -> Image.Image:
    w, h = im.size
    if scale <= 1.0 or w <= 0 or h <= 0:
        return im
    max_s_dim = MAX_EXPAND_IMG_DIM / max(w, h)
    max_s_pix = math.sqrt(MAX_EXPAND_IMG_PIXELS / max(w * h, 1))
    eff_scale = min(scale, max_s_dim, max_s_pix)
    if eff_scale <= 1.01:
        return im
    nw = max(w + 1, int(round(w * eff_scale)))
    nh = max(h + 1, int(round(h * eff_scale)))
    return im.resize((nw, nh), Image.Resampling.LANCZOS)


def _encode_jpeg_bytes(im: Image.Image, quality: int, subsampling: int = 0, optimize: bool = False) -> bytes:
    if im.mode in ("RGBA", "LA") or (im.mode == "P" and "transparency" in im.info):
        rgba = im.convert("RGBA")
        bg = Image.new("RGB", rgba.size, (255, 255, 255))
        bg.paste(rgba, mask=rgba.split()[3])
        rgb = bg
    elif im.mode != "RGB":
        rgb = im.convert("RGB")
    else:
        rgb = im
    buf = io.BytesIO()
    rgb.save(buf, format="JPEG", quality=quality, subsampling=subsampling, optimize=optimize)
    return buf.getvalue()


def _encode_png_bytes(im: Image.Image, compress_level: int = 6, optimize: bool = False) -> bytes:
    if im.mode == "P" and "transparency" not in im.info:
        work = im.convert("RGB")
    elif im.mode == "P" and "transparency" in im.info:
        work = im.convert("RGBA")
    elif im.mode not in ("RGB", "RGBA", "L", "LA"):
        work = im.convert("RGBA" if "A" in im.getbands() else "RGB")
    else:
        work = im
    buf = io.BytesIO()
    work.save(buf, format="PNG", compress_level=compress_level, optimize=optimize)
    return buf.getvalue()


def _build_docx_exact_size(
    src_docx: Path,
    out_docx: Path,
    target_bytes: int,
    upscale_media: bool = False,
    work_dir: Path | None = None,
) -> tuple[int, str]:
    entries: list[tuple[str, bytes]] = []
    with zipfile.ZipFile(src_docx, "r") as zin:
        for item in zin.infolist():
            entries.append((item.filename, zin.read(item.filename)))

    def measure_zip(
        items: list[tuple[str, bytes]],
        stored_names: set[str],
        clevel: int = 6,
    ) -> bytes:
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as zout:
            for fname, fdata in items:
                if fname in stored_names:
                    zout.writestr(fname, fdata, compress_type=zipfile.ZIP_STORED)
                else:
                    zout.writestr(fname, fdata, compress_type=zipfile.ZIP_DEFLATED, compresslevel=clevel)
        return buf.getvalue()

    working_entries = list(entries)
    upscaled_media = False
    if upscale_media:
        media_idx = [
            i for i, (fn, _) in enumerate(working_entries)
            if fn.startswith("word/media/") and fn.lower().endswith((".png", ".jpg", ".jpeg"))
        ]
        if media_idx:
            for scale in (2.0, 1.5):
                cand_entries = list(working_entries)
                for i in media_idx:
                    fn, raw_m = cand_entries[i]
                    m_ext = Path(fn).suffix.lower().lstrip(".")
                    try:
                        with Image.open(io.BytesIO(raw_m)) as m_im:
                            m_norm = ImageOps.exif_transpose(m_im)
                            m_norm.load()
                        up_im = _upscale_image_obj(m_norm, scale)
                        if m_ext in ("jpg", "jpeg"):
                            cand_entries[i] = (fn, _encode_jpeg_bytes(up_im, 98, subsampling=0))
                        else:
                            cand_entries[i] = (fn, _encode_png_bytes(up_im, compress_level=1))
                    except Exception:
                        pass
                trial_b = measure_zip(cand_entries, set(), clevel=6)
                if len(trial_b) <= target_bytes - 64:
                    working_entries = cand_entries
                    upscaled_media = True
                    break

    anchor_candidates = ["_rels/.rels", "[Content_Types].xml", "docProps/app.xml", "docProps/core.xml", "word/document.xml"]
    entry_names = {fn for fn, _ in working_entries}
    anchor_name = next((c for c in anchor_candidates if c in entry_names), working_entries[0][0])

    stored_set = {anchor_name}
    clevel = 6
    base_bytes = measure_zip(working_entries, stored_set, clevel=clevel)
    if len(base_bytes) > target_bytes - 7:
        clevel = 9
        base_bytes = measure_zip(working_entries, stored_set, clevel=clevel)
    if len(base_bytes) > target_bytes - 7:
        trimmed_entries: list[tuple[str, bytes]] = []
        for fn, fdata in working_entries:
            if fn == anchor_name:
                fdata = re.sub(rb">\s+<", b"><", fdata.strip())
            trimmed_entries.append((fn, fdata))
        base_trimmed = measure_zip(trimmed_entries, stored_set, clevel=9)
        if len(base_trimmed) <= len(base_bytes):
            working_entries = trimmed_entries
            base_bytes = base_trimmed

    if len(base_bytes) > target_bytes - 7:
        all_def = measure_zip(working_entries, set(), clevel=9)
        if len(all_def) == target_bytes:
            out_docx.write_bytes(all_def)
            return target_bytes, f"Hit exact DOCX size ({_fmt_kb(target_bytes)})"
        raise ValueError("Input DOCX is too close to target size to adjust without altering document content.")

    other_indices = [(len(fdata), fn) for fn, fdata in working_entries if fn != anchor_name]
    other_indices.sort(reverse=True)
    for _, fn in other_indices:
        trial_stored = stored_set | {fn}
        trial_b = measure_zip(working_entries, trial_stored, clevel=clevel)
        if len(trial_b) <= target_bytes - 16:
            stored_set = trial_stored
            base_bytes = trial_b

    pad_total = target_bytes - len(base_bytes)
    pad_spaces = pad_total - 7
    if pad_spaces < 0:
        raise ValueError("DOCX padding calculation underflow.")
    comment_bytes = b"<!--" + (b" " * pad_spaces) + b"-->"

    final_entries: list[tuple[str, bytes]] = []
    for fn, fdata in working_entries:
        if fn == anchor_name:
            fdata = fdata.rstrip() + comment_bytes
            diff_after = target_bytes - len(measure_zip(
                [(f, (fdata if f == anchor_name else d)) for f, d in working_entries],
                stored_set,
                clevel=clevel,
            ))
            if diff_after != 0:
                new_spaces = pad_spaces + diff_after
                if new_spaces < 0:
                    raise ValueError("DOCX XML padding adjustment failed.")
                fdata = fdata[: len(fdata) - len(comment_bytes)] + b"<!--" + (b" " * new_spaces) + b"-->"
        final_entries.append((fn, fdata))

    out_bytes = measure_zip(final_entries, stored_set, clevel=clevel)
    if len(out_bytes) != target_bytes:
        raise ValueError(f"DOCX exact size mismatch: {len(out_bytes)} != {target_bytes}")
    out_docx.write_bytes(out_bytes)
    note_extra = " + upscaled media" if upscaled_media else ""
    return target_bytes, f"Hit exact DOCX size ({_fmt_kb(target_bytes)}{note_extra})"


def _expand_doc_via_word(
    src_doc: Path,
    out_doc: Path,
    target_bytes: int,
    work_dir: Path | None = None,
) -> tuple[int, str]:
    orig_size = src_doc.stat().st_size
    if orig_size == target_bytes:
        shutil.copy2(src_doc, out_doc)
        return orig_size, f"Already exact size ({_fmt_kb(target_bytes)})"

    tmp_dir = work_dir or out_doc.parent
    uid = uuid.uuid4().hex[:6]
    max_var_chars = 65000

    def _job(word):
        doc = word.Documents.Open(str(src_doc), ConfirmConversions=False, ReadOnly=True, AddToRecentFiles=False)
        try:
            diff_bytes = target_bytes - orig_size
            total_chars = max(1, (diff_bytes // 2) + 256)
            var_objs = []

            def set_total_chars(n_chars: int) -> None:
                n_chars = max(1, n_chars)
                needed = (n_chars + max_var_chars - 1) // max_var_chars
                while len(var_objs) > needed:
                    v_last = var_objs.pop()
                    v_last.Delete()
                for idx_v in range(needed):
                    chunk_len = max_var_chars if idx_v < needed - 1 else (n_chars - idx_v * max_var_chars)
                    val = "A" * max(1, chunk_len)
                    if idx_v < len(var_objs):
                        if len(var_objs[idx_v].Value) != len(val):
                            var_objs[idx_v].Value = val
                    else:
                        v = doc.Variables.Add(f"LfcPad_{uid}_{idx_v}", val)
                        var_objs.append(v)

            best_le_path: Path | None = src_doc if orig_size <= target_bytes else None
            best_le_size = orig_size if orig_size <= target_bytes else 0

            low_chars = 0
            high_chars: int | None = None

            for step in range(10):
                set_total_chars(total_chars)
                cand_path = tmp_dir / f"_{src_doc.stem}_wexp_{uid}_{step}.doc"
                doc.SaveAs2(str(cand_path), FileFormat=0)
                sz = cand_path.stat().st_size

                if sz <= target_bytes:
                    if sz >= best_le_size:
                        best_le_size = sz
                        best_le_path = cand_path
                    if sz == target_bytes:
                        return cand_path, sz
                    low_chars = max(low_chars, total_chars)
                    if high_chars is not None and (high_chars - low_chars) <= 64:
                        break
                    if target_bytes - sz < 512 and high_chars is None:
                        total_chars += 256
                    elif high_chars is not None:
                        total_chars = (low_chars + high_chars) // 2
                    else:
                        total_chars += max(128, (target_bytes - sz) // 2)
                else:
                    high_chars = total_chars if high_chars is None else min(high_chars, total_chars)
                    if high_chars - low_chars <= 64:
                        break
                    if low_chars > 0:
                        total_chars = (low_chars + high_chars) // 2
                    else:
                        total_chars = max(1, total_chars - max(128, (sz - target_bytes) // 2))

            return best_le_path, best_le_size
        finally:
            doc.Close(False)

    best_path, _ = _run_word_com(_job)
    if best_path is None:
        raise ValueError("Failed to expand Word .doc file.")
    raw = best_path.read_bytes()
    if len(raw) < target_bytes:
        raw = raw + (b"\x00" * (target_bytes - len(raw)))
    out_doc.write_bytes(raw[:target_bytes])
    final_sz = out_doc.stat().st_size
    return final_sz, f"Hit exact DOC size ({_fmt_kb(final_sz)})"


def expand_to_exact_size(
    src_path: Path,
    out_path: Path,
    target_bytes: int,
    preserve_dims: bool = False,
    shrink_if_larger: bool = False,
    match_mode: str = "exact",
    work_dir: Path | None = None,
) -> tuple[int, int, str]:
    ext = src_path.suffix.lower().lstrip(".")
    orig_size = src_path.stat().st_size
    target_bytes = max(1024, min(MAX_EXPAND_BYTES, int(target_bytes)))
    tmp_dir = work_dir or out_path.parent

    if orig_size == target_bytes:
        shutil.copy2(src_path, out_path)
        return orig_size, orig_size, f"Already exact target size ({_fmt_kb(target_bytes)})"

    work_src = src_path
    shrunk_first = False
    if orig_size > target_bytes:
        if match_mode == "at_least":
            shutil.copy2(src_path, out_path)
            return orig_size, orig_size, f"Already >= {_fmt_kb(target_bytes)} (kept original)"
        if not shrink_if_larger:
            shutil.copy2(src_path, out_path)
            return (
                orig_size,
                orig_size,
                f"Already larger than {_fmt_kb(target_bytes)} (kept original — enable 'Fit even if larger' to shrink)",
            )
        shrunk_tmp = tmp_dir / f"_{src_path.stem}_pre_shrink{src_path.suffix.lower()}"
        _, shrunk_sz, shrink_note = compress_to_target_size(src_path, shrunk_tmp, target_bytes, work_dir=tmp_dir)
        if shrunk_sz == target_bytes:
            shutil.copy2(shrunk_tmp, out_path)
            return orig_size, shrunk_sz, f"Shrunk to exact {_fmt_kb(target_bytes)}"
        if shrunk_sz > target_bytes:
            shutil.copy2(shrunk_tmp, out_path)
            return orig_size, shrunk_sz, shrink_note
        work_src = shrunk_tmp
        preserve_dims = True
        shrunk_first = True

    prefix_note = "Shrunk & fitted to " if shrunk_first else ""

    if ext in ("jpg", "jpeg"):
        raw = work_src.read_bytes()
        with Image.open(io.BytesIO(raw)) as raw_im:
            base_im = ImageOps.exif_transpose(raw_im)
            base_im.load()

        w, h = base_im.size
        max_s_dim = MAX_EXPAND_IMG_DIM / max(w, h)
        max_s_pix = math.sqrt(MAX_EXPAND_IMG_PIXELS / max(w * h, 1))
        max_scale = max(1.0, min(8.0, max_s_dim, max_s_pix))

        best_cand: bytes | None = None
        cand_desc = "original dims"

        if not preserve_dims and max_scale > 1.02:
            lo_s, hi_s = 1.0, max_scale
            best_s = 1.0
            b_1x = _encode_jpeg_bytes(base_im, 92, subsampling=0, optimize=False)
            if len(b_1x) <= target_bytes - 4:
                best_cand = b_1x
                for _ in range(8):
                    mid_s = (lo_s + hi_s) / 2.0
                    up_im = _upscale_image_obj(base_im, mid_s)
                    trial = _encode_jpeg_bytes(up_im, 92, subsampling=0, optimize=False)
                    if len(trial) <= target_bytes - 4:
                        best_s = mid_s
                        best_cand = trial
                        cand_desc = f"{up_im.size[0]}x{up_im.size[1]}"
                        lo_s = mid_s
                    else:
                        hi_s = mid_s
                up_best = _upscale_image_obj(base_im, best_s)
                lo_q, hi_q = 92, 100
                while lo_q <= hi_q:
                    mid_q = (lo_q + hi_q) // 2
                    trial_q = _encode_jpeg_bytes(up_best, mid_q, subsampling=0, optimize=False)
                    if len(trial_q) <= target_bytes - 4 or len(trial_q) == target_bytes:
                        best_cand = trial_q
                        cand_desc = f"{up_best.size[0]}x{up_best.size[1]}, q={mid_q}"
                        lo_q = mid_q + 1
                    else:
                        hi_q = mid_q - 1

            if match_mode == "at_least" and (best_cand is None or len(best_cand) < target_bytes):
                for q_try in (96, 98, 100):
                    up_im = _upscale_image_obj(base_im, min(max_scale, best_s * 1.15 if best_cand else 1.5))
                    t_at = _encode_jpeg_bytes(up_im, q_try, subsampling=0, optimize=False)
                    if len(t_at) >= target_bytes:
                        out_path.write_bytes(t_at)
                        return orig_size, len(t_at), f"{prefix_note}Upscaled >= {_fmt_kb(target_bytes)} ({up_im.size[0]}x{up_im.size[1]}, q={q_try})"

        if best_cand is None:
            for q_try, subs, opt in (
                (100, 0, False),
                (98, 0, False),
                (95, 0, False),
                (92, 0, True),
                (88, 2, True),
                (82, 2, True),
            ):
                t_b = _encode_jpeg_bytes(base_im, q_try, subsampling=subs, optimize=opt)
                if len(t_b) == target_bytes or len(t_b) <= target_bytes - 4:
                    best_cand = t_b
                    cand_desc = f"original dims, q={q_try}"
                    break
            if best_cand is None and raw[:2] == b"\xff\xd8" and len(raw) <= target_bytes - 4:
                best_cand = raw
                cand_desc = "original quality preserved"
            if best_cand is None:
                lo_q, hi_q = 15, 80
                while lo_q <= hi_q:
                    mid_q = (lo_q + hi_q) // 2
                    t_b = _encode_jpeg_bytes(base_im, mid_q, subsampling=2, optimize=True)
                    if len(t_b) <= target_bytes - 4:
                        best_cand = t_b
                        cand_desc = f"original dims, q={mid_q}"
                        lo_q = mid_q + 1
                    else:
                        hi_q = mid_q - 1
            if best_cand is None:
                tiny_im = base_im.resize((max(16, int(round(w * 0.94))), max(16, int(round(h * 0.94)))), Image.Resampling.LANCZOS)
                best_cand = _encode_jpeg_bytes(tiny_im, 85, subsampling=2, optimize=True)
                cand_desc = f"{tiny_im.size[0]}x{tiny_im.size[1]}"

        out_bytes = _pad_jpeg_bytes_exact(best_cand, target_bytes)
        out_path.write_bytes(out_bytes)
        return orig_size, len(out_bytes), f"{prefix_note}Exact {_fmt_kb(target_bytes)} ({cand_desc})"

    if ext == "png":
        raw = work_src.read_bytes()
        with Image.open(io.BytesIO(raw)) as raw_im:
            base_im = ImageOps.exif_transpose(raw_im)
            base_im.load()

        w, h = base_im.size
        max_s_dim = MAX_EXPAND_IMG_DIM / max(w, h)
        max_s_pix = math.sqrt(MAX_EXPAND_IMG_PIXELS / max(w * h, 1))
        max_scale = max(1.0, min(8.0, max_s_dim, max_s_pix))

        best_cand: bytes | None = None
        cand_desc = "original dims"

        if not preserve_dims and max_scale > 1.02:
            b_1x_c6 = _encode_png_bytes(base_im, compress_level=6, optimize=False)
            if len(b_1x_c6) <= target_bytes - 14:
                lo_s, hi_s = 1.0, max_scale
                best_s = 1.0
                best_cand = b_1x_c6
                for _ in range(8):
                    mid_s = (lo_s + hi_s) / 2.0
                    up_im = _upscale_image_obj(base_im, mid_s)
                    trial = _encode_png_bytes(up_im, compress_level=6, optimize=False)
                    if len(trial) <= target_bytes - 14:
                        best_s = mid_s
                        best_cand = trial
                        cand_desc = f"{up_im.size[0]}x{up_im.size[1]}"
                        lo_s = mid_s
                    else:
                        hi_s = mid_s
                up_best = _upscale_image_obj(base_im, best_s)
                for cl in (0, 1, 2, 4, 6):
                    trial_c = _encode_png_bytes(up_best, compress_level=cl, optimize=False)
                    if len(trial_c) == target_bytes or len(trial_c) <= target_bytes - 14:
                        if len(trial_c) > len(best_cand):
                            best_cand = trial_c
                            cand_desc = f"{up_best.size[0]}x{up_best.size[1]}, level={cl}"
                        break

                if match_mode == "at_least" and len(best_cand) < target_bytes:
                    t_c0 = _encode_png_bytes(up_best, compress_level=0, optimize=False)
                    if len(t_c0) >= target_bytes:
                        out_path.write_bytes(t_c0)
                        return orig_size, len(t_c0), f"{prefix_note}Upscaled >= {_fmt_kb(target_bytes)} ({up_best.size[0]}x{up_best.size[1]})"

        if best_cand is None:
            for cl, opt in ((0, False), (1, False), (3, False), (6, False), (9, True)):
                t_b = _encode_png_bytes(base_im, compress_level=cl, optimize=opt)
                if len(t_b) == target_bytes or len(t_b) <= target_bytes - 14:
                    best_cand = t_b
                    cand_desc = f"original dims, level={cl}"
                    break
            if best_cand is None and raw[:8] == b"\x89PNG\r\n\x1a\n" and len(raw) <= target_bytes - 14:
                best_cand = raw
                cand_desc = "original quality preserved"
            if best_cand is None:
                q_im = base_im.convert("RGBA" if "A" in base_im.getbands() else "RGB").quantize(colors=256)
                t_q = _encode_png_bytes(q_im, compress_level=9, optimize=True)
                if len(t_q) <= target_bytes - 14:
                    best_cand = t_q
                    cand_desc = "original dims (indexed)"
                else:
                    tiny_im = base_im.resize((max(16, int(round(w * 0.94))), max(16, int(round(h * 0.94)))), Image.Resampling.LANCZOS)
                    best_cand = _encode_png_bytes(tiny_im, compress_level=9, optimize=True)
                    cand_desc = f"{tiny_im.size[0]}x{tiny_im.size[1]}"

        out_bytes = _pad_png_bytes_exact(best_cand, target_bytes)
        out_path.write_bytes(out_bytes)
        return orig_size, len(out_bytes), f"{prefix_note}Exact {_fmt_kb(target_bytes)} ({cand_desc})"

    if ext == "pdf":
        d = pymupdf.open(work_src)
        try:
            if d.is_encrypted:
                raise ValueError("Password-protected PDFs cannot be expanded; please unlock first.")

            best_pdf_bytes: bytes | None = None
            pdf_desc = "uncompressed streams"

            save_profiles = [
                (0, False, 255, True, "uncompressed streams"),
                (0, False, 255, False, "uncompressed streams"),
                (3, True, 0, False, "compressed streams"),
                (4, True, 0, False, "optimized streams"),
            ]
            for garb, defl, exp, prt, label in save_profiles:
                cand_pdf = tmp_dir / f"_{src_path.stem}_pdf_cand_{garb}_{int(defl)}_{int(prt)}.pdf"
                d.save(cand_pdf, garbage=garb, deflate=defl, expand=exp, use_objstms=0, pretty=prt, clean=bool(garb == 4))
                c_bytes = cand_pdf.read_bytes()
                if len(c_bytes) == target_bytes or len(c_bytes) <= target_bytes - 8:
                    best_pdf_bytes = c_bytes
                    pdf_desc = label
                    break
                if len(c_bytes) <= target_bytes and best_pdf_bytes is None:
                    best_pdf_bytes = c_bytes
                    pdf_desc = label

            if best_pdf_bytes is None:
                d.rewrite_images(dpi_threshold=180, dpi_target=150, quality=84)
                cand_rw = tmp_dir / f"_{src_path.stem}_pdf_rw.pdf"
                d.save(cand_rw, garbage=4, deflate=True, clean=True, use_objstms=0)
                c_bytes = cand_rw.read_bytes()
                if len(c_bytes) > target_bytes:
                    raise ValueError("PDF is structurally too close to target size to adjust.")
                best_pdf_bytes = c_bytes
                pdf_desc = "recompressed streams"
        finally:
            d.close()

        out_bytes = _pad_pdf_bytes_exact(best_pdf_bytes, target_bytes)
        out_path.write_bytes(out_bytes)
        return orig_size, len(out_bytes), f"{prefix_note}Exact {_fmt_kb(target_bytes)} ({pdf_desc}, lossless text)"

    if ext == "docx":
        new_sz, docx_note = _build_docx_exact_size(
            work_src,
            out_path,
            target_bytes=target_bytes,
            upscale_media=(not preserve_dims),
            work_dir=tmp_dir,
        )
        return orig_size, new_sz, f"{prefix_note}{docx_note}"

    if ext == "doc":
        new_sz, doc_note = _expand_doc_via_word(work_src, out_path, target_bytes=target_bytes, work_dir=tmp_dir)
        return orig_size, new_sz, f"{prefix_note}{doc_note}"

    raise ValueError(f"Unsupported expand format: .{ext}")


def merge_files(
    saved_paths: list[Path],
    out_path: Path,
    target_format: str,
    job_dir: Path,
    layout: str = "vertical",
    match_scale: str = "original",
    gap: int = 0,
    page_size: str = "fit",
    page_break: bool = True,
    dpi: int = 200,
) -> tuple[int, str]:
    """Merges multiple files (images, PDFs, DOC/DOCX) into one output without compromising quality."""
    target = target_format.lower()

    if target == "pdf":
        merged = pymupdf.open()
        try:
            for idx, src in enumerate(saved_paths):
                ext = src.suffix.lower().lstrip(".")
                if ext == "pdf":
                    with pymupdf.open(src) as sdoc:
                        merged.insert_pdf(sdoc)
                elif ext in DOC_FORMATS:
                    tmp_pdf = job_dir / f"_merge_doc_{idx}.pdf"
                    word_to_word_or_pdf(src, tmp_pdf, "pdf")
                    with pymupdf.open(tmp_pdf) as sdoc:
                        merged.insert_pdf(sdoc)
                elif ext in IMAGE_FORMATS:
                    raw_bytes = src.read_bytes()
                    with Image.open(io.BytesIO(raw_bytes)) as im_check:
                        orient = im_check.getexif().get(274, 1)
                        w_px, h_px = im_check.size
                        is_upright_jpeg = ext in ("jpg", "jpeg") and orient == 1 and im_check.mode in ("RGB", "L")
                    if is_upright_jpeg:
                        stream_bytes = raw_bytes
                    else:
                        with open_image_normalized(src) as im:
                            w_px, h_px = im.size
                            buf = io.BytesIO()
                            if im.mode in ("RGBA", "LA") or (im.mode == "P" and "transparency" in im.info):
                                rgba = im.convert("RGBA")
                                bg = Image.new("RGB", rgba.size, (255, 255, 255))
                                bg.paste(rgba, mask=rgba.split()[3])
                                bg.save(buf, format="PNG", compress_level=6)
                            else:
                                im.convert("RGB").save(buf, format="PNG", compress_level=6)
                            stream_bytes = buf.getvalue()

                    if page_size == "a4":
                        a4_w, a4_h = 595.0, 842.0
                        pw, ph = (a4_h, a4_w) if w_px > h_px else (a4_w, a4_h)
                        margin = 24.0
                        scale = min((pw - 2 * margin) / max(w_px, 1), (ph - 2 * margin) / max(h_px, 1))
                        dw, dh = w_px * scale, h_px * scale
                        rect = pymupdf.Rect((pw - dw) / 2.0, (ph - dh) / 2.0, (pw + dw) / 2.0, (ph + dh) / 2.0)
                    else:
                        pw = max(72.0, w_px * 72.0 / 96.0)
                        ph = max(72.0, h_px * 72.0 / 96.0)
                        rect = pymupdf.Rect(0, 0, pw, ph)
                    pg = merged.new_page(width=pw, height=ph)
                    pg.insert_image(rect, stream=stream_bytes)

            pages = len(merged)
            merged.save(out_path, garbage=3, deflate=True)
            return pages, f"Losslessly merged {len(saved_paths)} files ({pages} page(s)) into PDF"
        finally:
            merged.close()

    if target in DOC_FORMATS:
        fmt_code = 0 if target == "doc" else 16
        prepared: list[tuple[str, Path]] = []
        for idx, src in enumerate(saved_paths):
            ext = src.suffix.lower().lstrip(".")
            if ext in DOC_FORMATS:
                prepared.append(("word", src))
            elif ext == "pdf":
                tmp_docx = job_dir / f"_merge_pdf_{idx}.docx"
                _build_docx_from_pdf(src, tmp_docx)
                prepared.append(("word", tmp_docx))
            elif ext in IMAGE_FORMATS:
                with open_image_normalized(src) as im:
                    tmp_png = job_dir / f"_merge_img_{idx}.png"
                    save_image_as_format(im, tmp_png, "png")
                    prepared.append(("img", tmp_png))

        def _word_merge(word):
            first_kind, first_path = prepared[0]
            if first_kind == "word":
                doc = word.Documents.Open(str(first_path), ConfirmConversions=False, ReadOnly=True, AddToRecentFiles=False)
                opened_existing = True
            else:
                doc = word.Documents.Add()
                doc.PageSetup.LeftMargin = 36
                doc.PageSetup.RightMargin = 36
                doc.PageSetup.TopMargin = 36
                doc.PageSetup.BottomMargin = 36
                opened_existing = False

            try:
                max_w = doc.PageSetup.PageWidth - doc.PageSetup.LeftMargin - doc.PageSetup.RightMargin
                max_h = doc.PageSetup.PageHeight - doc.PageSetup.TopMargin - doc.PageSetup.BottomMargin
                sel = word.Selection

                def insert_pic(img_p: Path) -> None:
                    shape = sel.InlineShapes.AddPicture(FileName=str(img_p), LinkToFile=False, SaveWithDocument=True)
                    shape.LockAspectRatio = True
                    if shape.Width > max_w:
                        shape.Width = max_w
                    if shape.Height > max_h:
                        shape.Height = max_h
                    sel.MoveRight(1, 1)

                if not opened_existing:
                    insert_pic(first_path)

                for kind, item_path in prepared[1:]:
                    sel.EndKey(6)  # wdStory
                    if page_break:
                        sel.InsertBreak(7)  # wdPageBreak
                    if kind == "word":
                        sel.InsertFile(str(item_path), ConfirmConversions=False)
                    else:
                        insert_pic(item_path)

                doc.SaveAs2(str(out_path), FileFormat=fmt_code)
                return int(doc.ComputeStatistics(2))
            finally:
                doc.Close(False)

        pages = _run_word_com(_word_merge)
        return pages, f"Merged {len(saved_paths)} files ({pages} page(s)) into {target.upper()} at full quality"

    if target in IMAGE_FORMATS:
        frames: list[Image.Image] = []
        try:
            for idx, src in enumerate(saved_paths):
                ext = src.suffix.lower().lstrip(".")
                if ext in IMAGE_FORMATS:
                    frames.append(open_image_normalized(src))
                elif ext in ("pdf", "doc", "docx"):
                    if ext == "pdf":
                        pdf_src = src
                    else:
                        pdf_src = job_dir / f"_merge_doc_img_{idx}.pdf"
                        word_to_word_or_pdf(src, pdf_src, "pdf")
                    with pymupdf.open(pdf_src) as doc:
                        zoom = dpi / 72.0
                        mat = pymupdf.Matrix(zoom, zoom)
                        for pg in doc:
                            pix = pg.get_pixmap(matrix=mat, alpha=False)
                            frames.append(Image.frombytes("RGB", (pix.width, pix.height), pix.samples))

            if not frames:
                raise ValueError("No visual pages/images found to merge.")

            # Convert all frames cleanly to RGBA for transparent compositing onto white (or transparent PNG)
            norm_frames: list[Image.Image] = []
            for fr in frames:
                if fr.mode in ("RGBA", "LA") or (fr.mode == "P" and "transparency" in fr.info):
                    norm_frames.append(fr.convert("RGBA"))
                else:
                    norm_frames.append(fr.convert("RGB"))

            if match_scale == "fit_width" and len(norm_frames) > 1:
                if layout == "horizontal":
                    target_h = max(im.height for im in norm_frames)
                    resized = []
                    for im in norm_frames:
                        if im.height != target_h:
                            nw = max(1, int(round(im.width * (target_h / im.height))))
                            resized.append(im.resize((nw, target_h), Image.Resampling.LANCZOS))
                        else:
                            resized.append(im)
                    norm_frames = resized
                else:
                    target_w = max(im.width for im in norm_frames)
                    resized = []
                    for im in norm_frames:
                        if im.width != target_w:
                            nh = max(1, int(round(im.height * (target_w / im.width))))
                            resized.append(im.resize((target_w, nh), Image.Resampling.LANCZOS))
                        else:
                            resized.append(im)
                    norm_frames = resized

            g = max(0, min(100, int(gap)))
            n = len(norm_frames)
            if layout == "horizontal":
                canvas_w = sum(im.width for im in norm_frames) + g * max(0, n - 1)
                canvas_h = max(im.height for im in norm_frames)
            elif layout == "grid" and n > 1:
                cols = 2
                col_w = [max(norm_frames[i].width for i in range(c, n, cols)) for c in range(cols)]
                rows = (n + 1) // 2
                row_h = [max(norm_frames[r * 2 + c].height for c in range(cols) if r * 2 + c < n) for r in range(rows)]
                canvas_w = sum(col_w) + g * (cols - 1)
                canvas_h = sum(row_h) + g * max(0, rows - 1)
            else:
                canvas_w = max(im.width for im in norm_frames)
                canvas_h = sum(im.height for im in norm_frames) + g * max(0, n - 1)

            if target in ("jpg", "jpeg") and (canvas_w > 65500 or canvas_h > 65500):
                raise ValueError(
                    f"Combined image dimensions ({canvas_w}x{canvas_h}) exceed the JPEG 65,500px limit. "
                    "Use Grid layout, PNG output, or PDF output."
                )

            bg_color = (255, 255, 255, 0) if target == "png" else (255, 255, 255)
            canvas_mode = "RGBA" if target == "png" else "RGB"
            canvas = Image.new(canvas_mode, (canvas_w, canvas_h), bg_color)

            def paste_item(im_src: Image.Image, x: int, y: int) -> None:
                if im_src.mode == "RGBA":
                    canvas.paste(im_src, (x, y), mask=im_src.split()[3])
                else:
                    canvas.paste(im_src, (x, y))

            if layout == "horizontal":
                cur_x = 0
                for im in norm_frames:
                    y_off = (canvas_h - im.height) // 2
                    paste_item(im, cur_x, y_off)
                    cur_x += im.width + g
            elif layout == "grid" and n > 1:
                cur_y = 0
                for r in range(rows):
                    cur_x = 0
                    for c in range(cols):
                        idx_i = r * 2 + c
                        if idx_i < n:
                            im = norm_frames[idx_i]
                            x_off = cur_x + (col_w[c] - im.width) // 2
                            y_off = cur_y + (row_h[r] - im.height) // 2
                            paste_item(im, x_off, y_off)
                        cur_x += col_w[c] + g
                    cur_y += row_h[r] + g
            else:
                cur_y = 0
                for im in norm_frames:
                    x_off = (canvas_w - im.width) // 2
                    paste_item(im, x_off, cur_y)
                    cur_y += im.height + g

            if target in ("jpg", "jpeg"):
                canvas.save(out_path, format="JPEG", quality=98, subsampling=0, optimize=True)
            else:
                canvas.save(out_path, format="PNG", optimize=True, compress_level=6)

            return 1, f"Merged {n} image/page(s) into {canvas_w}x{canvas_h} {target.upper()} (full quality)"
        finally:
            for fr in frames:
                try:
                    fr.close()
                except Exception:
                    pass

    raise ValueError(f"Unsupported merge target format: {target_format}")


def compress_single_file(
    src_path: Path,
    out_path: Path,
    preset: str = "balanced",
    custom_quality: int | None = None,
    max_dim: int | None = None,
    work_dir: Path | None = None,
) -> tuple[int, int, str]:
    ext = src_path.suffix.lower().lstrip(".")
    orig_size = src_path.stat().st_size

    preset_cfg = {
        "light": {"jpg_q": 85, "pdf_thresh": 220, "pdf_dpi": 180, "pdf_q": 85, "dim": 0},
        "balanced": {"jpg_q": 68, "pdf_thresh": 150, "pdf_dpi": 120, "pdf_q": 68, "dim": 2200},
        "maximum": {"jpg_q": 45, "pdf_thresh": 110, "pdf_dpi": 96, "pdf_q": 45, "dim": 1440},
    }
    cfg = preset_cfg.get(preset, preset_cfg["balanced"])
    q = int(custom_quality) if (custom_quality is not None and preset == "custom") else cfg["jpg_q"]
    q = max(15, min(95, q))
    dim = int(max_dim) if max_dim is not None else cfg["dim"]

    if ext in ("jpg", "jpeg", "png"):
        raw = src_path.read_bytes()
        comp = _compress_image_bytes(raw, ext, preset if preset != "custom" else "balanced", q, dim)
        if len(comp) >= len(raw) and ext == "png" and preset == "light":
            # Lossless couldn't shrink an already-crushed PNG; try 256-color palette quantization
            comp_q = _compress_image_bytes(raw, ext, "balanced", q, dim)
            if len(comp_q) < len(raw):
                comp = comp_q

        if len(comp) < len(raw):
            out_path.write_bytes(comp)
            return orig_size, len(comp), "Compressed"
        shutil.copy2(src_path, out_path)
        return orig_size, orig_size, "Already at minimum size for selected settings"

    if ext == "pdf":
        doc = pymupdf.open(src_path)
        try:
            pdf_thresh = 160 if preset == "custom" else cfg["pdf_thresh"]
            pdf_dpi = (140 if q >= 70 else (110 if q >= 45 else 85)) if preset == "custom" else cfg["pdf_dpi"]
            pdf_q = q if preset == "custom" else cfg["pdf_q"]
            doc.rewrite_images(dpi_threshold=pdf_thresh, dpi_target=pdf_dpi, quality=pdf_q)
            try:
                doc.subset_fonts()
            except Exception:
                pass
            doc.save(out_path, garbage=4, deflate=True, clean=True)
        finally:
            doc.close()
            pymupdf.TOOLS.store_shrink(100)

        new_size = out_path.stat().st_size
        if new_size >= orig_size:
            shutil.copy2(src_path, out_path)
            return orig_size, orig_size, "Already optimized (no smaller PDF possible)"
        return orig_size, new_size, "Compressed images & PDF streams"

    if ext == "docx":
        new_size = _compress_docx_zip(
            src_path,
            out_path,
            preset if preset != "custom" else "balanced",
            q,
            dim if dim > 0 else 1600,
        )
        if new_size >= orig_size:
            shutil.copy2(src_path, out_path)
            return orig_size, orig_size, "Already optimized"
        return orig_size, new_size, "Compressed embedded media & XML"

    if ext == "doc":
        tmp_dir = work_dir or out_path.parent
        tmp_docx = tmp_dir / f"_{src_path.stem}_to_comp.docx"
        tmp_docx_comp = tmp_dir / f"_{src_path.stem}_comp.docx"
        word_to_word_or_pdf(src_path, tmp_docx, "docx")
        compress_single_file(tmp_docx, tmp_docx_comp, preset=preset, custom_quality=custom_quality, max_dim=max_dim, work_dir=tmp_dir)
        word_to_word_or_pdf(tmp_docx_comp, out_path, "doc")
        new_size = out_path.stat().st_size
        if new_size >= orig_size:
            shutil.copy2(src_path, out_path)
            return orig_size, orig_size, "Already optimized"
        return orig_size, new_size, "Recompressed embedded images & Word binary"

    raise ValueError(f"Unsupported compression format: .{ext}")


def expand_single_file(
    src_path: Path,
    out_path: Path,
    preset: str = "high",
    custom_scale: float | None = None,
    custom_quality: int | None = None,
    pdf_raster_dpi: int = 0,
    work_dir: Path | None = None,
) -> tuple[int, int, str]:
    ext = src_path.suffix.lower().lstrip(".")
    orig_size = src_path.stat().st_size
    tmp_dir = work_dir or out_path.parent

    preset_cfg = {
        "moderate": {"scale": 1.5, "jpg_q": 95, "png_cl": 2, "mult": 1.5},
        "high": {"scale": 2.0, "jpg_q": 98, "png_cl": 0, "mult": 2.0},
        "maximum": {"scale": 3.0, "jpg_q": 100, "png_cl": 0, "mult": 3.0},
    }
    cfg = preset_cfg.get(preset, preset_cfg["high"])
    scale = float(custom_scale) if (custom_scale is not None and preset == "custom") else cfg["scale"]
    scale = max(1.0, min(4.0, scale))
    jpg_q = int(custom_quality) if (custom_quality is not None and preset == "custom") else cfg["jpg_q"]
    jpg_q = max(80, min(100, jpg_q))
    png_cl = 0 if preset == "custom" else cfg["png_cl"]
    mult = max(1.25, scale) if preset == "custom" else cfg["mult"]

    if ext in ("jpg", "jpeg"):
        with open_image_normalized(src_path) as im:
            up_im = _upscale_image_obj(im, scale)
            out_bytes = _encode_jpeg_bytes(up_im, jpg_q, subsampling=0, optimize=False)
            if len(out_bytes) <= orig_size:
                out_bytes = _encode_jpeg_bytes(up_im, 100, subsampling=0, optimize=False)
            if len(out_bytes) <= orig_size:
                target_b = max(orig_size + 4, int(round(orig_size * mult)))
                raw = src_path.read_bytes()
                base_b = raw if (raw[:2] == b"\xff\xd8" and len(raw) <= target_b - 4) else out_bytes
                if len(base_b) <= target_b - 4:
                    out_bytes = _pad_jpeg_bytes_exact(base_b, target_b)
            out_path.write_bytes(out_bytes)
            return orig_size, len(out_bytes), f"Upscaled {up_im.size[0]}x{up_im.size[1]} (q={jpg_q}, 4:4:4)"

    if ext == "png":
        with open_image_normalized(src_path) as im:
            up_im = _upscale_image_obj(im, scale)
            out_bytes = _encode_png_bytes(up_im, compress_level=png_cl, optimize=False)
            if len(out_bytes) <= orig_size:
                out_bytes = _encode_png_bytes(up_im, compress_level=0, optimize=False)
            if len(out_bytes) <= orig_size:
                target_b = max(orig_size + 14, int(round(orig_size * mult)))
                out_bytes = _pad_png_bytes_exact(out_bytes, target_b)
            out_path.write_bytes(out_bytes)
            return orig_size, len(out_bytes), f"Upscaled {up_im.size[0]}x{up_im.size[1]} PNG"

    if ext == "pdf":
        if pdf_raster_dpi > 0:
            render_dpi = max(150, min(400, int(pdf_raster_dpi)))
            src_doc = pymupdf.open(src_path)
            dst_doc = pymupdf.open()
            try:
                if src_doc.is_encrypted:
                    raise ValueError("Password-protected PDFs cannot be expanded; please unlock first.")
                zoom = render_dpi / 72.0
                mat = pymupdf.Matrix(zoom, zoom)
                for pg in src_doc:
                    pix = pg.get_pixmap(matrix=mat, alpha=False)
                    im = Image.frombytes("RGB", (pix.width, pix.height), pix.samples)
                    jb = _encode_jpeg_bytes(im, jpg_q, subsampling=0, optimize=False)
                    new_pg = dst_doc.new_page(width=pg.rect.width, height=pg.rect.height)
                    new_pg.insert_image(new_pg.rect, stream=jb)
                dst_doc.save(out_path, garbage=0, deflate=False, use_objstms=0)
            finally:
                src_doc.close()
                dst_doc.close()
            new_sz = out_path.stat().st_size
            return orig_size, new_sz, f"Rendered PDF pages at {render_dpi} DPI"

        doc = pymupdf.open(src_path)
        try:
            if doc.is_encrypted:
                raise ValueError("Password-protected PDFs cannot be expanded; please unlock first.")
            cand_pdf = tmp_dir / f"_{src_path.stem}_exp_preset.pdf"
            doc.save(cand_pdf, garbage=0, deflate=False, expand=255, use_objstms=0, pretty=True)
        finally:
            doc.close()

        cand_bytes = cand_pdf.read_bytes()
        min_goal = int(round(orig_size * mult))
        if len(cand_bytes) < min_goal:
            cand_bytes = _pad_pdf_bytes_exact(cand_bytes, min_goal)
        out_path.write_bytes(cand_bytes)
        return orig_size, len(cand_bytes), "Expanded PDF streams (lossless text & vectors)"

    if ext == "docx":
        entries: list[tuple[str, bytes]] = []
        upscaled_imgs = 0
        with zipfile.ZipFile(src_path, "r") as zin:
            for item in zin.infolist():
                data = zin.read(item.filename)
                if item.filename.startswith("word/media/") and item.filename.lower().endswith((".png", ".jpg", ".jpeg")):
                    m_ext = Path(item.filename).suffix.lower().lstrip(".")
                    try:
                        with Image.open(io.BytesIO(data)) as m_im:
                            m_norm = ImageOps.exif_transpose(m_im)
                            m_norm.load()
                        up_im = _upscale_image_obj(m_norm, scale)
                        if m_ext in ("jpg", "jpeg"):
                            data = _encode_jpeg_bytes(up_im, jpg_q, subsampling=0)
                        else:
                            data = _encode_png_bytes(up_im, compress_level=png_cl)
                        upscaled_imgs += 1
                    except Exception:
                        pass
                entries.append((item.filename, data))

        cand_docx = tmp_dir / f"_{src_path.stem}_exp_stored.docx"
        with zipfile.ZipFile(cand_docx, "w", zipfile.ZIP_STORED) as zout:
            for fn, fdata in entries:
                zout.writestr(fn, fdata)

        cand_sz = cand_docx.stat().st_size
        min_goal = int(round(orig_size * mult))
        if cand_sz < min_goal:
            new_sz, _ = _build_docx_exact_size(cand_docx, out_path, target_bytes=min_goal, upscale_media=False, work_dir=tmp_dir)
            return orig_size, new_sz, f"Expanded DOCX ({upscaled_imgs} image(s) upscaled, uncompressed package)"
        shutil.copy2(cand_docx, out_path)
        return orig_size, cand_sz, f"Expanded DOCX ({upscaled_imgs} image(s) upscaled, uncompressed package)"

    if ext == "doc":
        tmp_docx = tmp_dir / f"_{src_path.stem}_to_exp.docx"
        word_to_word_or_pdf(src_path, tmp_docx, "docx")
        with zipfile.ZipFile(tmp_docx, "r") as zin:
            has_media = any(
                fn.startswith("word/media/") and fn.lower().endswith((".png", ".jpg", ".jpeg"))
                for fn in zin.namelist()
            )
        work_doc = src_path
        if has_media:
            tmp_docx_exp = tmp_dir / f"_{src_path.stem}_exp.docx"
            expand_single_file(tmp_docx, tmp_docx_exp, preset=preset, custom_scale=custom_scale, custom_quality=custom_quality, work_dir=tmp_dir)
            tmp_doc_conv = tmp_dir / f"_{src_path.stem}_exp_conv.doc"
            word_to_word_or_pdf(tmp_docx_exp, tmp_doc_conv, "doc")
            work_doc = tmp_doc_conv

        min_goal = int(round(orig_size * mult))
        cur_sz = work_doc.stat().st_size
        if cur_sz < min_goal:
            new_sz, _ = _expand_doc_via_word(work_doc, out_path, target_bytes=min_goal, work_dir=tmp_dir)
            return orig_size, new_sz, "Expanded Word DOC binary" + (" & upscaled media" if has_media else "")
        shutil.copy2(work_doc, out_path)
        return orig_size, cur_sz, "Expanded Word DOC binary & upscaled media"

    raise ValueError(f"Unsupported expand format: .{ext}")


def _make_zip(files: list[Path], zip_path: Path) -> Path:
    with zipfile.ZipFile(zip_path, "w", zipfile.ZIP_DEFLATED, compresslevel=6) as zf:
        used_names: set[str] = set()
        for fp in files:
            arcname = fp.name
            if arcname in used_names:
                stem, suf = fp.stem, fp.suffix
                i = 2
                while f"{stem}_{i}{suf}" in used_names:
                    i += 1
                arcname = f"{stem}_{i}{suf}"
            used_names.add(arcname)
            zf.write(fp, arcname=arcname)
    return zip_path


def _validate_upload_content(filename: str, ext: str, content: bytes) -> None:
    """Validates magic bytes and container structure so disguised payloads are rejected in RAM."""
    if ext in (".jpg", ".jpeg"):
        if not content.startswith(b"\xff\xd8\xff"):
            raise ValueError(f"File '{filename}' is not a valid JPEG image.")
    elif ext == ".png":
        if not content.startswith(b"\x89PNG\r\n\x1a\n"):
            raise ValueError(f"File '{filename}' is not a valid PNG image.")
    elif ext == ".pdf":
        if b"%PDF-" not in content[:1024]:
            raise ValueError(f"File '{filename}' is not a valid PDF document.")
    elif ext == ".doc":
        if not content.startswith(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"):
            raise ValueError(f"File '{filename}' is not a valid Word .doc file.")
    elif ext == ".docx":
        if not content.startswith(b"PK"):
            raise ValueError(f"File '{filename}' is not a valid .docx archive.")
        try:
            with zipfile.ZipFile(io.BytesIO(content), "r") as zf:
                names = set(zf.namelist())
                if "[Content_Types].xml" not in names or not any(n.startswith("word/") for n in names):
                    raise ValueError(f"File '{filename}' is missing required Word .docx structure.")
                total_uncomp = sum(info.file_size for info in zf.infolist())
                if total_uncomp > MAX_ZIP_UNCOMPRESSED_BYTES:
                    raise ValueError(f"File '{filename}' exceeds safe archive extraction limit.")
        except zipfile.BadZipFile:
            raise ValueError(f"File '{filename}' is a corrupted .docx archive.")


def _validate_scan_upload_content(filename: str, ext: str, content: bytes) -> None:
    """Validates magic bytes for Scan to PDF inputs (including TIFF, BMP, WebP, and PDF)."""
    if ext in (".jpg", ".jpeg", ".png", ".pdf"):
        _validate_upload_content(filename, ext, content)
    elif ext == ".bmp":
        if not content.startswith(b"BM"):
            raise ValueError(f"File '{filename}' is not a valid BMP image.")
    elif ext == ".webp":
        if len(content) < 12 or not content.startswith(b"RIFF") or content[8:12] != b"WEBP":
            raise ValueError(f"File '{filename}' is not a valid WebP image.")
    elif ext in (".tif", ".tiff"):
        if not content.startswith((b"II*\x00", b"MM\x00*", b"II+\x00", b"MM\x00+")):
            raise ValueError(f"File '{filename}' is not a valid TIFF image.")
    else:
        raise ValueError(
            f"Unsupported scan file type '{filename}'. Allowed: jpg, jpeg, png, tif, tiff, bmp, webp, pdf."
        )


async def _save_uploads(
    files: list[UploadFile],
    in_dir: Path,
    allowed_exts: set[str] | None = None,
    validator_fn=None,
) -> list[Path]:
    if len(files) > MAX_UPLOAD_FILES:
        raise ValueError(f"Too many files in one batch (maximum {MAX_UPLOAD_FILES}).")
    exts = allowed_exts if allowed_exts is not None else SUPPORTED_INPUT_EXTS
    validate = validator_fn if validator_fn is not None else _validate_upload_content
    saved: list[Path] = []
    seen: set[str] = set()
    total_bytes = 0
    for uf in files:
        safe = sanitize_filename(uf.filename or "upload")
        ext = Path(safe).suffix.lower()
        if ext not in exts:
            allowed_list = ", ".join(sorted(e.lstrip(".") for e in exts))
            raise ValueError(f"Unsupported file type '{safe}'. Allowed: {allowed_list}.")
        candidate = safe
        idx = 2
        while candidate in seen:
            p = Path(safe)
            candidate = f"{p.stem}_{idx}{p.suffix}"
            idx += 1
        seen.add(candidate)
        content = await uf.read()
        if not content:
            raise ValueError(f"File '{safe}' is empty.")
        if len(content) > MAX_UPLOAD_FILE_BYTES:
            raise ValueError(f"File '{safe}' exceeds 100 MB per-file safety limit.")
        total_bytes += len(content)
        if total_bytes > MAX_UPLOAD_TOTAL_BYTES:
            raise ValueError("Combined upload size exceeds 250 MB batch limit.")
        validate(safe, ext, content)
        dest = in_dir / candidate
        dest.write_bytes(content)
        saved.append(dest)
    return saved


def _convert_sync(
    saved_paths: list[Path],
    job_id: str,
    job_dir: Path,
    target_format: str,
    merge: bool,
    dpi: int,
    page_size: str,
    quality: int,
) -> dict[str, Any]:
    out_dir = job_dir / "out"
    target = target_format.lower()
    items: list[dict[str, Any]] = []
    all_out_files: list[Path] = []

    all_images = all(p.suffix.lower().lstrip(".") in IMAGE_FORMATS for p in saved_paths)
    if merge and len(saved_paths) > 1 and all_images and target in ({"pdf"} | DOC_FORMATS):
        merged_name = f"combined_{len(saved_paths)}_images.{target}"
        out_path = out_dir / merged_name
        total_orig = sum(p.stat().st_size for p in saved_paths)
        if target == "pdf":
            images_to_pdf(saved_paths, out_path, page_size=page_size)
        else:
            images_to_word(saved_paths, out_path, target, job_dir)
        all_out_files.append(out_path)
        items.append({
            "original_name": f"{len(saved_paths)} images combined",
            "output_name": merged_name,
            "original_bytes": total_orig,
            "output_bytes": out_path.stat().st_size,
            "pages": len(saved_paths),
            "download_url": f"/api/download/{job_id}/{merged_name}",
            "note": f"Merged {len(saved_paths)} images into 1 {target.upper()}",
        })
        return {"job_id": job_id, "items": items, "bundle_url": None}

    for src in saved_paths:
        src_ext = src.suffix.lower().lstrip(".")
        stem = src.stem
        orig_bytes = src.stat().st_size

        if src_ext in IMAGE_FORMATS and target in IMAGE_FORMATS:
            out_name = f"{stem}.{target}"
            out_path = out_dir / out_name
            with open_image_normalized(src) as im:
                save_image_as_format(im, out_path, target, quality=quality)
            all_out_files.append(out_path)
            items.append({
                "original_name": src.name,
                "output_name": out_name,
                "original_bytes": orig_bytes,
                "output_bytes": out_path.stat().st_size,
                "pages": 1,
                "download_url": f"/api/download/{job_id}/{out_name}",
                "note": f"{src_ext.upper()} -> {target.upper()}",
            })

        elif src_ext in IMAGE_FORMATS and target == "pdf":
            out_name = f"{stem}.pdf"
            out_path = out_dir / out_name
            images_to_pdf([src], out_path, page_size=page_size)
            all_out_files.append(out_path)
            items.append({
                "original_name": src.name,
                "output_name": out_name,
                "original_bytes": orig_bytes,
                "output_bytes": out_path.stat().st_size,
                "pages": 1,
                "download_url": f"/api/download/{job_id}/{out_name}",
                "note": f"{src_ext.upper()} -> PDF",
            })

        elif src_ext in IMAGE_FORMATS and target in DOC_FORMATS:
            out_name = f"{stem}.{target}"
            out_path = out_dir / out_name
            images_to_word([src], out_path, target, job_dir)
            all_out_files.append(out_path)
            items.append({
                "original_name": src.name,
                "output_name": out_name,
                "original_bytes": orig_bytes,
                "output_bytes": out_path.stat().st_size,
                "pages": 1,
                "download_url": f"/api/download/{job_id}/{out_name}",
                "note": f"{src_ext.upper()} -> {target.upper()}",
            })

        elif src_ext == "pdf" and target in IMAGE_FORMATS:
            page_imgs = pdf_to_images(src, out_dir, stem, target, dpi=dpi)
            all_out_files.extend(page_imgs)
            if len(page_imgs) == 1:
                out_path = page_imgs[0]
                items.append({
                    "original_name": src.name,
                    "output_name": out_path.name,
                    "original_bytes": orig_bytes,
                    "output_bytes": out_path.stat().st_size,
                    "pages": 1,
                    "download_url": f"/api/download/{job_id}/{out_path.name}",
                    "note": f"PDF (1 page) -> {target.upper()}",
                })
            else:
                zip_name = f"{stem}_{target}_pages.zip"
                zip_path = _make_zip(page_imgs, out_dir / zip_name)
                items.append({
                    "original_name": src.name,
                    "output_name": zip_name,
                    "original_bytes": orig_bytes,
                    "output_bytes": zip_path.stat().st_size,
                    "pages": len(page_imgs),
                    "download_url": f"/api/download/{job_id}/{zip_name}",
                    "note": f"PDF ({len(page_imgs)} pages) -> ZIP of {target.upper()}s",
                })

        elif src_ext == "pdf" and target in DOC_FORMATS:
            out_name = f"{stem}.{target}"
            out_path = out_dir / out_name
            pdf_to_word(src, out_path, target, job_dir)
            all_out_files.append(out_path)
            items.append({
                "original_name": src.name,
                "output_name": out_name,
                "original_bytes": orig_bytes,
                "output_bytes": out_path.stat().st_size,
                "pages": None,
                "download_url": f"/api/download/{job_id}/{out_name}",
                "note": f"PDF -> {target.upper()}",
            })

        elif src_ext == "pdf" and target == "pdf":
            out_name = f"{stem}.pdf"
            out_path = out_dir / out_name
            shutil.copy2(src, out_path)
            all_out_files.append(out_path)
            items.append({
                "original_name": src.name,
                "output_name": out_name,
                "original_bytes": orig_bytes,
                "output_bytes": out_path.stat().st_size,
                "pages": None,
                "download_url": f"/api/download/{job_id}/{out_name}",
                "note": "Copied PDF",
            })

        elif src_ext in DOC_FORMATS and target in ({"pdf"} | DOC_FORMATS):
            out_name = f"{stem}.{target}"
            out_path = out_dir / out_name
            word_to_word_or_pdf(src, out_path, target)
            all_out_files.append(out_path)
            items.append({
                "original_name": src.name,
                "output_name": out_name,
                "original_bytes": orig_bytes,
                "output_bytes": out_path.stat().st_size,
                "pages": None,
                "download_url": f"/api/download/{job_id}/{out_name}",
                "note": f"{src_ext.upper()} -> {target.upper()}",
            })

        elif src_ext in DOC_FORMATS and target in IMAGE_FORMATS:
            tmp_pdf = job_dir / f"_{stem}_render.pdf"
            word_to_word_or_pdf(src, tmp_pdf, "pdf")
            page_imgs = pdf_to_images(tmp_pdf, out_dir, stem, target, dpi=dpi)
            all_out_files.extend(page_imgs)
            if len(page_imgs) == 1:
                out_path = page_imgs[0]
                items.append({
                    "original_name": src.name,
                    "output_name": out_path.name,
                    "original_bytes": orig_bytes,
                    "output_bytes": out_path.stat().st_size,
                    "pages": 1,
                    "download_url": f"/api/download/{job_id}/{out_path.name}",
                    "note": f"{src_ext.upper()} (1 page) -> {target.upper()}",
                })
            else:
                zip_name = f"{stem}_{target}_pages.zip"
                zip_path = _make_zip(page_imgs, out_dir / zip_name)
                items.append({
                    "original_name": src.name,
                    "output_name": zip_name,
                    "original_bytes": orig_bytes,
                    "output_bytes": zip_path.stat().st_size,
                    "pages": len(page_imgs),
                    "download_url": f"/api/download/{job_id}/{zip_name}",
                    "note": f"{src_ext.upper()} ({len(page_imgs)} pages) -> ZIP of {target.upper()}s",
                })
        else:
            raise ValueError(f"Unsupported conversion: {src_ext} -> {target}")

    bundle_url = None
    if len(items) > 1:
        _make_zip(all_out_files, out_dir / "batch_converted.zip")
        bundle_url = f"/api/download/{job_id}/batch_converted.zip"

    return {"job_id": job_id, "items": items, "bundle_url": bundle_url}


def _compress_sync(
    saved_paths: list[Path],
    job_id: str,
    job_dir: Path,
    compress_mode: str,
    preset: str,
    custom_quality: int | None,
    max_dim: int | None,
    target_bytes: int | None,
    allow_rasterize: bool = False,
) -> dict[str, Any]:
    out_dir = job_dir / "out"
    items: list[dict[str, Any]] = []
    all_out_files: list[Path] = []

    for src in saved_paths:
        out_name = f"{src.stem}_compressed{src.suffix.lower()}"
        out_path = out_dir / out_name
        if compress_mode == "target_size" and target_bytes is not None:
            orig_b, new_b, note = compress_to_target_size(
                src, out_path, target_bytes=target_bytes, work_dir=job_dir, allow_rasterize=allow_rasterize
            )
        else:
            orig_b, new_b, note = compress_single_file(
                src, out_path, preset=preset, custom_quality=custom_quality, max_dim=max_dim, work_dir=job_dir
            )
        saved_pct = round(((orig_b - new_b) / orig_b) * 100, 1) if orig_b > 0 else 0.0
        all_out_files.append(out_path)
        items.append({
            "original_name": src.name,
            "output_name": out_name,
            "original_bytes": orig_b,
            "output_bytes": new_b,
            "saved_percent": saved_pct,
            "download_url": f"/api/download/{job_id}/{out_name}",
            "note": note,
        })

    bundle_url = None
    if len(items) > 1:
        _make_zip(all_out_files, out_dir / "batch_compressed.zip")
        bundle_url = f"/api/download/{job_id}/batch_compressed.zip"

    return {"job_id": job_id, "items": items, "bundle_url": bundle_url}


def _expand_sync(
    saved_paths: list[Path],
    job_id: str,
    job_dir: Path,
    expand_mode: str,
    preset: str,
    custom_scale: float | None,
    custom_quality: int | None,
    pdf_raster_dpi: int,
    target_bytes: int | None,
    preserve_dims: bool,
    shrink_if_larger: bool,
    match_mode: str,
) -> dict[str, Any]:
    out_dir = job_dir / "out"
    items: list[dict[str, Any]] = []
    all_out_files: list[Path] = []

    for src in saved_paths:
        out_name = f"{src.stem}_expanded{src.suffix.lower()}"
        out_path = out_dir / out_name
        if expand_mode == "exact_size" and target_bytes is not None:
            orig_b, new_b, note = expand_to_exact_size(
                src,
                out_path,
                target_bytes=target_bytes,
                preserve_dims=preserve_dims,
                shrink_if_larger=shrink_if_larger,
                match_mode=match_mode,
                work_dir=job_dir,
            )
            exact_match = new_b == target_bytes
        else:
            orig_b, new_b, note = expand_single_file(
                src,
                out_path,
                preset=preset,
                custom_scale=custom_scale,
                custom_quality=custom_quality,
                pdf_raster_dpi=pdf_raster_dpi,
                work_dir=job_dir,
            )
            exact_match = False

        expanded_pct = round(((new_b - orig_b) / orig_b) * 100, 1) if orig_b > 0 else 0.0
        all_out_files.append(out_path)
        items.append({
            "original_name": src.name,
            "output_name": out_name,
            "original_bytes": orig_b,
            "output_bytes": new_b,
            "expanded_percent": expanded_pct,
            "exact_match": exact_match,
            "download_url": f"/api/download/{job_id}/{out_name}",
            "note": note,
        })

    bundle_url = None
    if len(items) > 1:
        _make_zip(all_out_files, out_dir / "batch_expanded.zip")
        bundle_url = f"/api/download/{job_id}/batch_expanded.zip"

    return {"job_id": job_id, "items": items, "bundle_url": bundle_url}


def _merge_sync(
    saved_paths: list[Path],
    job_id: str,
    job_dir: Path,
    target_format: str,
    layout: str,
    match_scale: str,
    gap: int,
    page_size: str,
    page_break: bool,
    dpi: int,
) -> dict[str, Any]:
    out_dir = job_dir / "out"
    target = target_format.lower()
    out_name = f"{saved_paths[0].stem}_merged.{target}"
    out_path = out_dir / out_name
    total_orig = sum(p.stat().st_size for p in saved_paths)

    pages, note = merge_files(
        saved_paths=saved_paths,
        out_path=out_path,
        target_format=target,
        job_dir=job_dir,
        layout=layout,
        match_scale=match_scale,
        gap=gap,
        page_size=page_size,
        page_break=page_break,
        dpi=dpi,
    )

    items = [{
        "original_name": f"{len(saved_paths)} files merged",
        "output_name": out_name,
        "original_bytes": total_orig,
        "output_bytes": out_path.stat().st_size,
        "pages": pages,
        "download_url": f"/api/download/{job_id}/{out_name}",
        "note": note,
    }]
    return {"job_id": job_id, "items": items, "bundle_url": None}


def _get_client_ip(request) -> str:
    if TRUST_PROXY_IP:
        xff = request.headers.get("x-forwarded-for", "").strip()
        if xff:
            return xff.split(",")[0].strip()
        xri = request.headers.get("x-real-ip", "").strip()
        if xri:
            return xri
    return request.client.host if request.client and request.client.host else "unknown"


def _check_rate_limit(client_ip: str, bucket: str, limit: int, window_seconds: float = 60.0) -> bool:
    now = time.monotonic()
    key = (client_ip, bucket)
    with _RATE_LOCK:
        dq = _RATE_BUCKETS[key]
        while dq and (now - dq[0]) > window_seconds:
            dq.popleft()
        if len(dq) >= limit:
            return False
        dq.append(now)
    return True


def _extract_session_creds(request) -> tuple[str, str]:
    sid = request.headers.get("x-session-id", "").strip()
    tok = request.headers.get("x-session-token", "").strip()
    return sid, tok


def _authenticate_session(request) -> dict[str, Any]:
    sid, tok = _extract_session_creds(request)
    if not sid or not tok:
        raise PermissionError("Missing tab session credentials.")
    client_ip = _get_client_ip(request)
    with _SESSIONS_LOCK:
        sess = _SESSIONS.get(sid)
        if not sess or sess.get("wiped"):
            raise PermissionError("Session expired or wiped.")
        if not hmac.compare_digest(sess["token"], tok):
            raise PermissionError("Invalid session token.")
        if STRICT_IP_BINDING and sess["ip"] != client_ip:
            raise PermissionError("Session IP mismatch.")
        sess["last_seen"] = time.time()
        return sess


def _vault_job_outputs(sess: dict[str, Any], job_id: str, out_dir: Path, result: dict[str, Any]) -> None:
    """Encrypts produced outputs into AES-256-GCM under the tab's RAM-only key before plaintext wipe."""
    sid = sess["session_id"]
    aesgcm = AESGCM(bytes(sess["aes_key"]))
    expected_names: set[str] = set()
    for item in result.get("items", []):
        dl = item.get("download_url", "")
        if dl:
            expected_names.add(Path(dl).name)
    bundle = result.get("bundle_url")
    bundle_key = Path(bundle).name if bundle else None
    if bundle_key:
        expected_names.add(bundle_key)

    display_by_key: dict[str, str] = {}
    for item in result.get("items", []):
        dl = item.get("download_url", "")
        if dl:
            display_by_key[Path(dl).name] = str(item.get("output_name") or Path(dl).name)

    vault_files: dict[str, dict[str, Any]] = {}
    for fname in expected_names:
        fpath = (out_dir / fname).resolve()
        if not str(fpath).startswith(str(out_dir.resolve())) or not fpath.is_file():
            continue
        pt = fpath.read_bytes()
        nonce = os.urandom(12)
        aad = f"{sid}:{job_id}:{fname}".encode("utf-8")
        ct = aesgcm.encrypt(nonce, pt, aad)
        is_bundle = bool(bundle_key and fname == bundle_key)
        dname = display_by_key.get(fname, fname)
        if len(ct) <= MAX_RAM_VAULT_BYTES:
            vault_files[fname] = {
                "nonce": nonce,
                "ct": ct,
                "enc_path": None,
                "size": len(pt),
                "display_name": dname,
                "is_bundle": is_bundle,
                "is_locked": False,
                "lock_format": None,
            }
        else:
            enc_path = JOBS_DIR / f"enc_{secrets.token_hex(16)}.enc"
            enc_path.write_bytes(ct)
            vault_files[fname] = {
                "nonce": nonce,
                "ct": None,
                "enc_path": enc_path,
                "size": len(pt),
                "display_name": dname,
                "is_bundle": is_bundle,
                "is_locked": False,
                "lock_format": None,
            }

    with _SESSIONS_LOCK:
        if sess.get("wiped"):
            for finfo in vault_files.values():
                if finfo.get("enc_path") is not None:
                    secure_delete_file(Path(finfo["enc_path"]))
            raise PermissionError("Session wiped while processing.")
        _wipe_session_jobs_unlocked(sess)
        sess["jobs"][job_id] = {"files": vault_files, "bundle_key": bundle_key}


async def api_create_session(request):
    client_ip = _get_client_ip(request)
    if not _check_rate_limit(client_ip, "session_create", 30, 60.0):
        return JSONResponse({"error": "Too many session requests. Please wait a moment."}, status_code=429)

    with _SESSIONS_LOCK:
        if len(_SESSIONS) >= MAX_ACTIVE_SESSIONS:
            oldest = min(
                (s for s in _SESSIONS.values() if s.get("active_jobs", 0) <= 0),
                key=lambda s: s.get("last_seen", 0),
                default=None,
            )
            if oldest is not None:
                old_sid = oldest["session_id"]
                _SESSIONS.pop(old_sid, None)
                oldest["wiped"] = True
                _wipe_session_jobs_unlocked(oldest)
                kb = oldest.get("aes_key")
                if isinstance(kb, bytearray):
                    for i in range(len(kb)):
                        kb[i] = 0

        sid = secrets.token_urlsafe(24)
        token = secrets.token_urlsafe(32)
        now = time.time()
        _SESSIONS[sid] = {
            "session_id": sid,
            "token": token,
            "aes_key": bytearray(AESGCM.generate_key(bit_length=256)),
            "ip": client_ip,
            "created_at": now,
            "last_seen": now,
            "ws_connected": False,
            "ws_disconnected_at": None,
            "active_jobs": 0,
            "jobs": {},
            "wiped": False,
        }
    return JSONResponse({
        "ticket_id": sid,
        "session_id": sid,
        "session_token": token,
        "status": "LIVE",
        "ttl_seconds": SESSION_HEARTBEAT_TTL_SECONDS,
    })


async def api_session_ping(request):
    try:
        _authenticate_session(request)
        return JSONResponse({"ok": True})
    except PermissionError as exc:
        return JSONResponse({"error": str(exc)}, status_code=401)


async def api_session_wipe(request):
    sid, tok = _extract_session_creds(request)
    if not sid or not tok:
        try:
            body = await request.json()
            if isinstance(body, dict):
                sid = str(body.get("session_id", "")).strip()
                tok = str(body.get("session_token", "")).strip()
        except Exception:
            pass

    if sid and tok:
        client_ip = _get_client_ip(request)
        with _SESSIONS_LOCK:
            sess = _SESSIONS.get(sid)
            ip_ok = (not STRICT_IP_BINDING) or (sess is not None and sess["ip"] == client_ip)
            valid = bool(sess and hmac.compare_digest(sess["token"], tok) and ip_ok)
        if valid:
            wipe_session(sid)
            return JSONResponse({"wiped": True, "ticket_closed": True})
        if sess is not None:
            return JSONResponse({"error": "Invalid session credentials."}, status_code=403)
    return JSONResponse({"wiped": True, "ticket_closed": True})


async def ws_ticket(websocket: WebSocket):
    host_hdr = websocket.headers.get("host", "")
    hostname = _extract_hostname(host_hdr)
    if hostname not in _ALLOWED_HOSTNAMES:
        await websocket.close(code=1008)
        return

    origin = websocket.headers.get("origin", "").strip()
    if origin and not _is_same_or_allowed_origin(origin, host_hdr):
        await websocket.close(code=1008)
        return

    await websocket.accept()
    sid = ""
    try:
        raw_auth = await asyncio.wait_for(websocket.receive_text(), timeout=10.0)
        auth = json.loads(raw_auth)
        sid = str(auth.get("session_id", "")).strip()
        tok = str(auth.get("session_token", "")).strip()
        if not sid or not tok:
            await websocket.close(code=1008)
            return

        client_ip = _get_client_ip(websocket)
        with _SESSIONS_LOCK:
            sess = _SESSIONS.get(sid)
            ip_ok = (not STRICT_IP_BINDING) or (sess is not None and sess["ip"] == client_ip)
            if not sess or sess.get("wiped") or not hmac.compare_digest(sess["token"], tok) or not ip_ok:
                await websocket.close(code=1008)
                return
            sess["ws_connected"] = True
            sess["ws_disconnected_at"] = None
            sess["last_seen"] = time.time()

        await websocket.send_json({"type": "ticket_live", "ticket_id": sid, "status": "LIVE"})

        while True:
            try:
                msg_raw = await asyncio.wait_for(websocket.receive_text(), timeout=25.0)
                with _SESSIONS_LOCK:
                    sess_cur = _SESSIONS.get(sid)
                    if not sess_cur or sess_cur.get("wiped"):
                        await websocket.close(code=1000)
                        return
                    sess_cur["last_seen"] = time.time()
                if "ping" in msg_raw:
                    await websocket.send_json({"type": "pong", "ticket_id": sid, "status": "LIVE"})
            except asyncio.TimeoutError:
                with _SESSIONS_LOCK:
                    sess_cur = _SESSIONS.get(sid)
                    if not sess_cur or sess_cur.get("wiped"):
                        await websocket.close(code=1000)
                        return
                await websocket.send_json({"type": "ping", "ticket_id": sid, "status": "LIVE"})
    except (WebSocketDisconnect, Exception):
        pass
    finally:
        if sid:
            with _SESSIONS_LOCK:
                sess_end = _SESSIONS.get(sid)
                if sess_end and not sess_end.get("wiped"):
                    sess_end["ws_connected"] = False
                    sess_end["ws_disconnected_at"] = time.time()


async def home(request):
    if GOOGLE_SITE_VERIFICATION:
        html_txt = (STATIC_DIR / "index.html").read_text(encoding="utf-8")
        if 'name="google-site-verification"' not in html_txt:
            meta_tag = f'  <meta name="google-site-verification" content="{GOOGLE_SITE_VERIFICATION}" />\n</head>'
            html_txt = html_txt.replace("</head>", meta_tag, 1)
            return HTMLResponse(html_txt)
    return FileResponse(STATIC_DIR / "index.html")


async def verify_email_redirect(request):
    token = request.query_params.get("token", "").strip()
    if not token:
        return RedirectResponse(url="/", status_code=302)
    return RedirectResponse(url=f"/?verify_token={urllib.parse.quote(token, safe='')}", status_code=302)


async def healthz(request):
    return JSONResponse({"status": "ok"})


async def robots_txt(request):
    host_hdr = request.headers.get("host", "127.0.0.1:8765").strip()
    scheme = "https" if (TRUST_PROXY_IP and request.headers.get("x-forwarded-proto", "").lower() == "https") or request.url.scheme == "https" else "http"
    body = f"User-agent: *\nAllow: /\nDisallow: /api/\nSitemap: {scheme}://{host_hdr}/sitemap.xml\n"
    return PlainTextResponse(body)


async def sitemap_xml(request):
    host_hdr = request.headers.get("host", "127.0.0.1:8765").strip()
    scheme = "https" if (TRUST_PROXY_IP and request.headers.get("x-forwarded-proto", "").lower() == "https") or request.url.scheme == "https" else "http"
    xml = (
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n'
        f"  <url><loc>{scheme}://{host_hdr}/</loc><changefreq>weekly</changefreq><priority>1.0</priority></url>\n"
        "</urlset>\n"
    )
    return Response(content=xml, media_type="application/xml")


async def health(request):
    return JSONResponse({
        "status": "ok",
        "offline": True,
        "internet_required": False,
        "zero_retention": True,
        "signed_in_retention_hours": FILE_RETENTION_SECONDS // 3600,
        "history_days": HISTORY_RETENTION_SECONDS // 86400,
        "auth_ready": AUTH_SERVICE.is_ready(),
        "email_ready": EMAIL_SERVICE.is_configured(),
        "storage_mode": DB.backend,
        "formats": sorted(SUPPORTED_TARGET_FORMATS),
        "features": ["convert", "compress", "expand", "merge"],
        "app_dir": str(APP_DIR),
    })


def _is_https_request(request) -> bool:
    if TRUST_PROXY_IP:
        xfp = request.headers.get("x-forwarded-proto", "").split(",")[0].strip().lower()
        if xfp:
            return xfp == "https"
    return request.url.scheme == "https"


def _get_base_url(request) -> str:
    if PUBLIC_BASE_URL:
        return PUBLIC_BASE_URL
    host_hdr = request.headers.get("host", "127.0.0.1:8765").strip()
    scheme = "https" if _is_https_request(request) else "http"
    return f"{scheme}://{host_hdr}"


def _set_auth_cookie(response: Response, raw_token: str, request) -> None:
    response.set_cookie(
        key=AUTH_COOKIE_NAME,
        value=raw_token,
        max_age=AUTH_SESSION_TTL_SECONDS,
        httponly=True,
        samesite="lax",
        secure=_is_https_request(request),
        path="/",
    )


def _clear_auth_cookie(response: Response, request) -> None:
    response.delete_cookie(
        key=AUTH_COOKIE_NAME,
        path="/",
        samesite="lax",
        secure=_is_https_request(request),
    )


def _format_server_timing(timings: dict[str, Any]) -> str:
    parts: list[str] = []
    for key, val in timings.items():
        if isinstance(val, (int, float)) and key.endswith("_ms"):
            metric = key[:-3]
            parts.append(f"{metric};dur={val:.1f}")
    if "cache_hit" in timings:
        parts.append(f"cache;desc=\"{'hit' if timings['cache_hit'] else 'miss'}\"")
    if "db_reused" in timings:
        parts.append(f"pool;desc=\"{'reused' if timings['db_reused'] else 'new'}\"")
    return ", ".join(parts)


def _get_authenticated_user(request, timings: dict[str, Any] | None = None) -> dict[str, Any] | None:
    tok = request.cookies.get(AUTH_COOKIE_NAME, "").strip()
    if tok:
        try:
            user = AUTH_SERVICE.get_user_by_session(tok, timings=timings)
            if user is not None:
                return user
        except Exception:
            pass
    return None


def _get_job_authenticated_user(request) -> dict[str, Any] | None:
    user = _get_authenticated_user(request)
    if user is not None:
        return user
    upload_tok = request.headers.get("x-upload-auth", "").strip()
    if upload_tok:
        return AUTH_SERVICE.get_user_by_upload_token(upload_tok)
    return None


async def api_auth_upload_token(request):
    user = await run_in_threadpool(_get_authenticated_user, request)
    if not user:
        return JSONResponse({"error": "Sign in required."}, status_code=401)
    try:
        token, exp = AUTH_SERVICE.issue_upload_token(user["id"], ttl_seconds=600)
        return JSONResponse({"upload_token": token, "expires_at": exp})
    except AuthError as exc:
        return JSONResponse({"error": exc.message, "code": exc.code}, status_code=exc.status_code)


async def api_auth_status(request):
    t0 = time.perf_counter()
    timings: dict[str, Any] = {}
    user = await run_in_threadpool(_get_authenticated_user, request, timings)
    total_ms = (time.perf_counter() - t0) * 1000.0
    timings["total_ms"] = total_ms
    resp = JSONResponse({
        "authenticated": user is not None,
        "user": user,
        "auth_ready": AUTH_SERVICE.is_ready(),
        "vault_ready": VAULT_SERVICE.is_ready(),
        "vault_storage": VAULT_SERVICE.storage.info(),
        "ai_engine": ai_sorter.ai_engine_info(),
        "email_ready": EMAIL_SERVICE.is_configured(),
        "email_provider": EMAIL_SERVICE.active_provider(),
        "storage_mode": DB.backend,
        "retention_hours": FILE_RETENTION_SECONDS // 3600,
        "history_days": HISTORY_RETENTION_SECONDS // 86400,
    })
    st = _format_server_timing(timings)
    if st:
        resp.headers["Server-Timing"] = st
    if request.cookies.get(AUTH_COOKIE_NAME, "").strip():
        print(
            f"[TIMING] auth_status auth={user is not None} total={total_ms:.1f}ms "
            f"cache={timings.get('cache_hit', '-')} db={timings.get('db_session_ms', 0.0):.1f}ms "
            f"acq={timings.get('db_acquire_ms', 0.0):.1f}ms reused={timings.get('db_reused', '-')}",
            flush=True,
        )
    return resp


async def api_auth_register(request):
    client_ip = _get_client_ip(request)
    if not _check_rate_limit(client_ip, "auth_register", 10, 300.0):
        return JSONResponse({"error": "Too many registration attempts. Please wait a few minutes."}, status_code=429)
    try:
        body = await request.json()
        email = str(body.get("email", ""))
        password = str(body.get("password", ""))
        norm = normalize_email(email)
        if not _check_rate_limit(norm, "auth_register_email", 5, 900.0):
            return JSONResponse({"error": "Too many verification emails requested for this address. Please wait."}, status_code=429)
        res = await run_in_threadpool(AUTH_SERVICE.register_user, email, password, _get_base_url(request))
        return JSONResponse(res)
    except AuthError as exc:
        return JSONResponse({"error": exc.message, "code": exc.code}, status_code=exc.status_code)
    except (EmailConfigError, EmailDeliveryError) as exc:
        return JSONResponse({"error": str(exc)}, status_code=503)
    except Exception as exc:
        return JSONResponse({"error": f"Registration failed: {exc}"}, status_code=400)


async def api_auth_resend_verification(request):
    client_ip = _get_client_ip(request)
    if not _check_rate_limit(client_ip, "auth_resend", 8, 600.0):
        return JSONResponse({"error": "Too many verification requests. Please wait a few minutes."}, status_code=429)
    try:
        body = await request.json()
        email = str(body.get("email", ""))
        norm = normalize_email(email)
        if not _check_rate_limit(norm, "auth_resend_email", 4, 600.0):
            return JSONResponse({"error": "Please wait before requesting another verification email."}, status_code=429)
        res = await run_in_threadpool(AUTH_SERVICE.resend_verification, email, _get_base_url(request))
        return JSONResponse(res)
    except AuthError as exc:
        return JSONResponse({"error": exc.message, "code": exc.code}, status_code=exc.status_code)
    except (EmailConfigError, EmailDeliveryError) as exc:
        return JSONResponse({"error": str(exc)}, status_code=503)
    except Exception as exc:
        return JSONResponse({"error": f"Could not resend verification email: {exc}"}, status_code=400)


async def api_auth_verify(request):
    client_ip = _get_client_ip(request)
    if not _check_rate_limit(client_ip, "auth_verify", 20, 300.0):
        return JSONResponse({"error": "Too many verification attempts. Please wait."}, status_code=429)
    try:
        body = await request.json()
        token = str(body.get("token", "")).strip()
        base_url = _get_base_url(request)
        if token:
            user, raw_session = await run_in_threadpool(AUTH_SERVICE.verify_email_token, token, base_url)
        else:
            email = str(body.get("email", ""))
            code = str(body.get("code", ""))
            user, raw_session = await run_in_threadpool(AUTH_SERVICE.verify_email_code, email, code, base_url)
        resp = JSONResponse({"authenticated": True, "user": user, "message": "Email verified! You are now signed in."})
        _set_auth_cookie(resp, raw_session, request)
        return resp
    except AuthError as exc:
        return JSONResponse({"error": exc.message, "code": exc.code}, status_code=exc.status_code)
    except Exception as exc:
        return JSONResponse({"error": f"Verification failed: {exc}"}, status_code=400)


async def api_auth_login(request):
    t0 = time.perf_counter()
    timings: dict[str, Any] = {}
    client_ip = _get_client_ip(request)
    if not _check_rate_limit(client_ip, "auth_login", 15, 300.0):
        return JSONResponse({"error": "Too many sign-in attempts. Please wait a few minutes."}, status_code=429)

    def _attach_timing(resp: Response, status_code: int) -> Response:
        timings["total_ms"] = (time.perf_counter() - t0) * 1000.0
        st = _format_server_timing(timings)
        if st:
            resp.headers["Server-Timing"] = st
        print(
            f"[TIMING] auth_login status={status_code} total={timings['total_ms']:.1f}ms "
            f"lookup={timings.get('lookup_ms', 0.0):.1f}ms pbkdf2={timings.get('pbkdf2_ms', 0.0):.1f}ms "
            f"session={timings.get('session_insert_ms', 0.0):.1f}ms "
            f"acq={timings.get('db_acquire_ms', 0.0):.1f}ms reused={timings.get('db_reused', '-')}",
            flush=True,
        )
        return resp

    try:
        body = await request.json()
        email = str(body.get("email", ""))
        password = str(body.get("password", ""))
        norm = normalize_email(email)
        if not _check_rate_limit(norm, "auth_login_email", 10, 300.0):
            return JSONResponse({"error": "Too many sign-in attempts for this account. Please wait."}, status_code=429)
        user, raw_session = await run_in_threadpool(AUTH_SERVICE.authenticate_login, email, password, timings)
        resp = JSONResponse({"authenticated": True, "user": user})
        _set_auth_cookie(resp, raw_session, request)
        return _attach_timing(resp, 200)
    except AuthError as exc:
        payload: dict[str, Any] = {"error": exc.message, "code": exc.code}
        if exc.code == "needs_verification":
            payload["needs_verification"] = True
        return _attach_timing(JSONResponse(payload, status_code=exc.status_code), exc.status_code)
    except Exception as exc:
        return _attach_timing(JSONResponse({"error": f"Sign in failed: {exc}"}, status_code=400), 400)


async def api_auth_forgot_password(request):
    client_ip = _get_client_ip(request)
    if not _check_rate_limit(client_ip, "auth_forgot", 10, 3600.0):
        return JSONResponse({"error": "Too many password recovery requests. Please try again later."}, status_code=429)
    try:
        body = await request.json()
        email = str(body.get("email", ""))
        norm = normalize_email(email)
        if not _check_rate_limit(norm, "auth_forgot_email", 3, 900.0):
            return JSONResponse({"error": "Please wait 15 minutes before requesting another password email."}, status_code=429)
        res = await run_in_threadpool(AUTH_SERVICE.send_forgot_password, email, _get_base_url(request))
        return JSONResponse(res)
    except AuthError as exc:
        return JSONResponse({"error": exc.message, "code": exc.code}, status_code=exc.status_code)
    except (EmailConfigError, EmailDeliveryError) as exc:
        return JSONResponse({"error": str(exc)}, status_code=503)
    except Exception as exc:
        return JSONResponse({"error": f"Password recovery failed: {exc}"}, status_code=400)


async def api_auth_change_password(request):
    user = await run_in_threadpool(_get_authenticated_user, request)
    if not user:
        return JSONResponse({"error": "Sign in required to change password."}, status_code=401)
    client_ip = _get_client_ip(request)
    if not _check_rate_limit(client_ip, "auth_change_pw", 10, 600.0):
        return JSONResponse({"error": "Too many password change attempts. Please wait."}, status_code=429)
    try:
        body = await request.json()
        current_password = str(body.get("current_password", ""))
        new_password = str(body.get("new_password", ""))
        updated_user, raw_session, email_notified = await run_in_threadpool(
            AUTH_SERVICE.change_password,
            user["id"],
            current_password,
            new_password,
            _get_base_url(request),
        )
        msg = "Password updated successfully."
        if email_notified:
            msg += f" A no-reply confirmation email was sent to {updated_user['email']}."
        resp = JSONResponse({"ok": True, "user": updated_user, "email_notified": email_notified, "message": msg})
        _set_auth_cookie(resp, raw_session, request)
        return resp
    except AuthError as exc:
        return JSONResponse({"error": exc.message, "code": exc.code}, status_code=exc.status_code)
    except Exception as exc:
        return JSONResponse({"error": f"Password change failed: {exc}"}, status_code=400)


async def api_auth_logout(request):
    tok = request.cookies.get(AUTH_COOKIE_NAME, "").strip()
    if tok:
        try:
            await run_in_threadpool(AUTH_SERVICE.logout_session, tok)
        except Exception:
            pass
    resp = JSONResponse({"authenticated": False})
    _clear_auth_cookie(resp, request)
    return resp


async def api_history_list(request):
    user = await run_in_threadpool(_get_authenticated_user, request)
    if not user:
        return JSONResponse({"error": "Sign in required to view task history."}, status_code=401)
    try:
        items = await run_in_threadpool(AUTH_SERVICE.list_user_history, user["id"])
        return JSONResponse({
            "tasks": items,
            "retention_hours": FILE_RETENTION_SECONDS // 3600,
            "history_days": HISTORY_RETENTION_SECONDS // 86400,
        })
    except AuthError as exc:
        return JSONResponse({"error": exc.message, "code": exc.code}, status_code=exc.status_code)
    except Exception as exc:
        return JSONResponse({"error": f"Failed to load history: {exc}"}, status_code=500)


async def api_history_download_file(request):
    user = await run_in_threadpool(_get_authenticated_user, request)
    if not user:
        return JSONResponse({"error": "Sign in required to download retained files."}, status_code=401)
    file_id = request.path_params["file_id"]
    try:
        fname, pt = await run_in_threadpool(AUTH_SERVICE.decrypt_retained_file, user["id"], file_id)
        safe_dl = sanitize_filename(fname)
        return Response(
            content=pt,
            media_type="application/octet-stream",
            headers={
                "Content-Disposition": f'attachment; filename="{safe_dl}"',
                "Cache-Control": "no-store, no-cache, must-revalidate, max-age=0",
                "Pragma": "no-cache",
                "X-Content-Type-Options": "nosniff",
            },
        )
    except AuthError as exc:
        return JSONResponse({"error": exc.message, "code": exc.code}, status_code=exc.status_code)
    except Exception:
        return JSONResponse({"error": "Failed to decrypt retained file."}, status_code=500)


async def api_history_download_bundle(request):
    user = await run_in_threadpool(_get_authenticated_user, request)
    if not user:
        return JSONResponse({"error": "Sign in required to download retained files."}, status_code=401)
    task_id = request.path_params["task_id"]
    try:
        zip_name, zip_bytes = await run_in_threadpool(AUTH_SERVICE.build_task_bundle_zip, user["id"], task_id)
        safe_dl = sanitize_filename(zip_name)
        return Response(
            content=zip_bytes,
            media_type="application/zip",
            headers={
                "Content-Disposition": f'attachment; filename="{safe_dl}"',
                "Cache-Control": "no-store, no-cache, must-revalidate, max-age=0",
                "Pragma": "no-cache",
                "X-Content-Type-Options": "nosniff",
            },
        )
    except AuthError as exc:
        return JSONResponse({"error": exc.message, "code": exc.code}, status_code=exc.status_code)
    except Exception:
        return JSONResponse({"error": "Failed to build retained bundle."}, status_code=500)


async def api_history_delete_file(request):
    user = await run_in_threadpool(_get_authenticated_user, request)
    if not user:
        return JSONResponse({"error": "Sign in required."}, status_code=401)
    file_id = request.path_params["file_id"]
    deleted = await run_in_threadpool(AUTH_SERVICE.delete_retained_file, user["id"], file_id)
    if not deleted:
        return JSONResponse({"error": "Retained file not found."}, status_code=404)
    return JSONResponse({"deleted": True})


async def api_history_delete_task(request):
    user = await run_in_threadpool(_get_authenticated_user, request)
    if not user:
        return JSONResponse({"error": "Sign in required."}, status_code=401)
    task_id = request.path_params["task_id"]
    deleted = await run_in_threadpool(AUTH_SERVICE.delete_history_task, user["id"], task_id)
    if not deleted:
        return JSONResponse({"error": "Task history entry not found."}, status_code=404)
    return JSONResponse({"deleted": True})


async def api_history_rename_file(request):
    user = await run_in_threadpool(_get_authenticated_user, request)
    if not user:
        return JSONResponse({"error": "Sign in required."}, status_code=401)
    file_id = request.path_params["file_id"]
    try:
        body = await request.json()
        new_name = str(body.get("name", ""))
        res = await run_in_threadpool(AUTH_SERVICE.rename_retained_file, user["id"], file_id, new_name)
        return JSONResponse(res)
    except AuthError as exc:
        return JSONResponse({"error": exc.message, "code": exc.code}, status_code=exc.status_code)
    except Exception as exc:
        return JSONResponse({"error": f"Could not rename file: {exc}"}, status_code=400)


async def api_history_lock_file(request):
    user = await run_in_threadpool(_get_authenticated_user, request)
    if not user:
        return JSONResponse({"error": "Sign in required."}, status_code=401)
    file_id = request.path_params["file_id"]
    try:
        body = await request.json()
        password = str(body.get("password", ""))
        res = await run_in_threadpool(AUTH_SERVICE.lock_retained_file, user["id"], file_id, password)
        return JSONResponse(res)
    except AuthError as exc:
        return JSONResponse({"error": exc.message, "code": exc.code}, status_code=exc.status_code)
    except Exception as exc:
        return JSONResponse({"error": f"Could not lock file: {exc}"}, status_code=400)


async def api_history_unlock_file(request):
    user = await run_in_threadpool(_get_authenticated_user, request)
    if not user:
        return JSONResponse({"error": "Sign in required."}, status_code=401)
    file_id = request.path_params["file_id"]
    try:
        body = await request.json()
        password = str(body.get("password", ""))
        res = await run_in_threadpool(AUTH_SERVICE.unlock_retained_file, user["id"], file_id, password)
        return JSONResponse(res)
    except AuthError as exc:
        return JSONResponse({"error": exc.message, "code": exc.code}, status_code=exc.status_code)
    except Exception as exc:
        return JSONResponse({"error": f"Could not unlock file: {exc}"}, status_code=400)


async def api_share_create_link(request):
    user = await run_in_threadpool(_get_authenticated_user, request)
    if not user:
        return JSONResponse({"error": "Please sign in to create a share link."}, status_code=401)
    client_ip = _get_client_ip(request)
    if not _check_rate_limit(client_ip, "share_link", 30, 300.0):
        return JSONResponse({"error": "Too many share links created. Please wait a moment."}, status_code=429)
    try:
        body = await request.json()
        file_id = str(body.get("file_id", "")).strip()
        ttl_hours = int(body.get("ttl_hours", 24) or 24)
        if not file_id:
            return JSONResponse({"error": "Missing file_id."}, status_code=400)
        info = await run_in_threadpool(AUTH_SERVICE.create_share_link, user["id"], file_id, ttl_hours)
        base_url = _get_base_url(request)
        share_url = f"{base_url}/api/share/d/{urllib.parse.quote(info['token'], safe='')}"
        return JSONResponse({
            "share_id": info["share_id"],
            "share_url": share_url,
            "filename": info["filename"],
            "output_bytes": info["output_bytes"],
            "expires_at": info["expires_at"],
            "expires_hours": info["expires_hours"],
        })
    except AuthError as exc:
        return JSONResponse({"error": exc.message, "code": exc.code}, status_code=exc.status_code)
    except Exception as exc:
        return JSONResponse({"error": f"Could not create share link: {exc}"}, status_code=400)


async def api_share_revoke_link(request):
    user = await run_in_threadpool(_get_authenticated_user, request)
    if not user:
        return JSONResponse({"error": "Sign in required."}, status_code=401)
    share_id = request.path_params["share_id"]
    revoked = await run_in_threadpool(AUTH_SERVICE.revoke_share_link, user["id"], share_id)
    if not revoked:
        return JSONResponse({"error": "Share link not found."}, status_code=404)
    return JSONResponse({"revoked": True})


async def api_share_email(request):
    user = await run_in_threadpool(_get_authenticated_user, request)
    if not user:
        return JSONResponse({"error": "Please sign in to send files by email."}, status_code=401)
    client_ip = _get_client_ip(request)
    if not _check_rate_limit(client_ip, "share_email_ip", 10, 600.0) or not _check_rate_limit(user["id"], "share_email_user", 8, 600.0):
        return JSONResponse({"error": "Too many shared emails sent recently. Please wait a few minutes."}, status_code=429)
    try:
        body = await request.json()
        file_id = str(body.get("file_id", "")).strip()
        is_vault = bool(body.get("is_vault_file", False))
        recipient = normalize_email(str(body.get("recipient", "")))
        note = _XML_CTRL_RE.sub("", str(body.get("note", ""))).strip()[:300]
        if not file_id:
            return JSONResponse({"error": "Missing file_id."}, status_code=400)
        base_url = _get_base_url(request)
        if is_vault:
            meta = await run_in_threadpool(VAULT_SERVICE.get_file_row, user["id"], file_id)
            info = await run_in_threadpool(VAULT_SERVICE.create_share_link, user["id"], file_id, 24)
            share_url = f"{base_url}/api/share/v/{urllib.parse.quote(info['token'], safe='')}"
            share_filename = meta["name"]
            share_hours = 24
        else:
            info = await run_in_threadpool(AUTH_SERVICE.create_share_link, user["id"], file_id, 24)
            share_url = f"{base_url}/api/share/d/{urllib.parse.quote(info['token'], safe='')}"
            share_filename = info["filename"]
            share_hours = info["expires_hours"]
        await run_in_threadpool(
            EMAIL_SERVICE.send_file_share_email,
            recipient,
            user["email"],
            share_filename,
            share_url,
            share_hours,
            note,
        )
        return JSONResponse({
            "sent": True,
            "share_id": info["share_id"],
            "share_url": share_url,
            "expires_at": info["expires_at"],
            "message": f"Download link sent to {recipient}.",
        })
    except AuthError as exc:
        return JSONResponse({"error": exc.message, "code": exc.code}, status_code=exc.status_code)
    except (EmailConfigError, EmailDeliveryError) as exc:
        return JSONResponse({"error": str(exc)}, status_code=503)
    except Exception as exc:
        return JSONResponse({"error": f"Could not send email: {exc}"}, status_code=400)


async def api_share_download(request):
    client_ip = _get_client_ip(request)
    if not _check_rate_limit(client_ip, "share_download", 60, 60.0):
        return JSONResponse({"error": "Too many download requests. Please wait a moment."}, status_code=429)
    raw_token = request.path_params["token"]
    try:
        fname, pt = await run_in_threadpool(AUTH_SERVICE.resolve_and_decrypt_shared_file, raw_token)
        safe_dl = sanitize_filename(fname)
        return Response(
            content=pt,
            media_type="application/octet-stream",
            headers={
                "Content-Disposition": f'attachment; filename="{safe_dl}"',
                "Cache-Control": "no-store, no-cache, must-revalidate, max-age=0",
                "Pragma": "no-cache",
                "X-Content-Type-Options": "nosniff",
                "Referrer-Policy": "no-referrer",
            },
        )
    except AuthError as exc:
        return JSONResponse({"error": exc.message, "code": exc.code}, status_code=exc.status_code)
    except Exception:
        return JSONResponse({"error": "Could not load shared file."}, status_code=500)


def _clean_job_title(raw_title: Any) -> str:
    txt = _XML_CTRL_RE.sub("", str(raw_title or "")).strip()
    return txt[:120]


def _default_job_title(mode: str, input_names: list[str], detail: str) -> str:
    label = input_names[0] if len(input_names) == 1 else f"{len(input_names)} files"
    if mode == "convert":
        return f"Convert {label} {detail}".strip()[:120]
    if mode == "compress":
        return f"Compress {label} {detail}".strip()[:120]
    if mode == "expand":
        return f"Expand {label} {detail}".strip()[:120]
    if mode == "merge":
        return f"Merge {label} {detail}".strip()[:120]
    return f"{mode.title()} {label}"[:120]


def _parse_vault_file_ids(form) -> list[str]:
    raw = str(form.get("vault_file_ids", "") or "").strip()
    if not raw:
        return []
    try:
        parsed = json.loads(raw)
        if not isinstance(parsed, list):
            return []
        return [str(x).strip() for x in parsed if str(x).strip()][:MAX_UPLOAD_FILES]
    except Exception:
        return [p.strip() for p in raw.split(",") if p.strip()][:MAX_UPLOAD_FILES]


def _materialize_vault_files(
    user_id: str,
    vault_file_ids: list[str],
    in_dir: Path,
    existing_names: set[str],
    starting_total_bytes: int = 0,
) -> tuple[list[Path], list[str]]:
    saved: list[Path] = []
    names: list[str] = []
    total_bytes = starting_total_bytes
    for fid in vault_file_ids:
        meta, content = VAULT_SERVICE.read_file_bytes(user_id, fid)
        raw_name = meta["name"]
        safe = sanitize_filename(raw_name)
        ext = Path(safe).suffix.lower()
        if ext not in SUPPORTED_INPUT_EXTS:
            raise ValueError(
                f"Vault file '{raw_name}' ({ext or 'unknown'}) is not supported by this tool. "
                "Allowed: jpg, jpeg, png, doc, docx, pdf."
            )
        if len(content) > MAX_UPLOAD_FILE_BYTES:
            raise ValueError(f"Vault file '{raw_name}' exceeds 100 MB per-file safety limit.")
        total_bytes += len(content)
        if total_bytes > MAX_UPLOAD_TOTAL_BYTES:
            raise ValueError("Combined batch size exceeds 250 MB limit.")
        _validate_upload_content(safe, ext, content)
        candidate = safe
        idx = 2
        while candidate in existing_names:
            p = Path(safe)
            candidate = f"{p.stem}_{idx}{p.suffix}"
            idx += 1
        existing_names.add(candidate)
        dest = in_dir / candidate
        dest.write_bytes(content)
        saved.append(dest)
        names.append(re.sub(r"[\x00-\x1f\x7f]", "", Path(raw_name).name)[:255] or "file")
    return saved, names


async def _run_protected_job(
    request,
    uploads: list[UploadFile],
    worker_fn,
    mode: str,
    job_title: str,
    default_detail: str,
    file_retention_seconds: int | None = None,
    custom_summary: str | None = None,
    vault_file_ids: list[str] | None = None,
    allowed_exts: set[str] | None = None,
    validator_fn=None,
):
    sess = _authenticate_session(request)
    client_ip = _get_client_ip(request)
    if not _check_rate_limit(client_ip, "process", 40, 60.0):
        raise ValueError("Rate limit exceeded. Please wait a moment before submitting more files.")

    v_ids = vault_file_ids or []
    auth_user = await run_in_threadpool(_get_job_authenticated_user, request)
    if v_ids and auth_user is None:
        raise PermissionError("Please sign in to process files directly from your Vault.")
    if len(uploads) + len(v_ids) > MAX_UPLOAD_FILES:
        raise ValueError(f"Too many files in one batch (maximum {MAX_UPLOAD_FILES}).")

    exact_input_filenames = [
        re.sub(r"[\x00-\x1f\x7f]", "", Path(uf.filename or "file").name)[:255] or "file"
        for uf in uploads
    ]

    with _SESSIONS_LOCK:
        if sess.get("wiped"):
            raise PermissionError("Session wiped.")
        sess["active_jobs"] += 1

    job_id, job_dir = create_job_dir()
    try:
        saved = (
            await _save_uploads(uploads, job_dir / "in", allowed_exts=allowed_exts, validator_fn=validator_fn)
            if uploads
            else []
        )
        if v_ids and auth_user is not None:
            existing_names = {p.name for p in saved}
            current_bytes = sum(p.stat().st_size for p in saved)
            v_saved, v_names = await run_in_threadpool(
                _materialize_vault_files,
                auth_user["id"],
                v_ids,
                job_dir / "in",
                existing_names,
                current_bytes,
            )
            saved.extend(v_saved)
            exact_input_filenames.extend(v_names)

        resolved_title = _clean_job_title(job_title) or _default_job_title(mode, exact_input_filenames, default_detail)
        result = await run_in_threadpool(worker_fn, saved, job_id, job_dir)
        _vault_job_outputs(sess, job_id, job_dir / "out", result)
        if auth_user is not None and AUTH_SERVICE.is_ready():
            try:
                retention_info = await run_in_threadpool(
                    AUTH_SERVICE.record_signed_in_task,
                    auth_user["id"],
                    resolved_title,
                    mode,
                    exact_input_filenames,
                    job_dir / "out",
                    result,
                    file_retention_seconds,
                    custom_summary,
                )
                result["signed_in"] = True
                result["task_id"] = retention_info["task_id"]
                result["job_title"] = retention_info["job_title"]
                result["retention_seconds"] = retention_info["retention_seconds"]
                result["retention_expires_at"] = retention_info["retention_expires_at"]
                result["history_expires_at"] = retention_info["history_expires_at"]
                result["retention_warnings"] = retention_info["warnings"]
            except Exception as exc:
                result["signed_in"] = True
                result["job_title"] = resolved_title
                result["retention_warnings"] = [f"Could not save task history / retained output: {exc}"]
        else:
            result["signed_in"] = False
        return result
    finally:
        secure_delete_dir(job_dir)
        with _SESSIONS_LOCK:
            sess["active_jobs"] = max(0, sess.get("active_jobs", 1) - 1)
            sess["last_seen"] = time.time()


async def api_convert(request):
    try:
        form = await request.form()
        uploads = [v for k, v in form.multi_items() if k == "files" and isinstance(v, UploadFile)]
        vault_ids = _parse_vault_file_ids(form)
        if not uploads and not vault_ids:
            return JSONResponse({"error": "Please attach at least one file or select from Vault."}, status_code=400)

        target = str(form.get("target_format", "")).strip().lower()
        if target not in SUPPORTED_TARGET_FORMATS:
            return JSONResponse({"error": f"Invalid target format '{target}'."}, status_code=400)

        merge = str(form.get("merge", "false")).lower() == "true"
        dpi = max(72, min(400, int(form.get("dpi", 200) or 200)))
        page_size = str(form.get("page_size", "fit")).lower()
        quality = max(30, min(100, int(form.get("quality", 92) or 92)))
        job_title = str(form.get("job_title", ""))

        result = await _run_protected_job(
            request,
            uploads,
            lambda saved, job_id, job_dir: _convert_sync(saved, job_id, job_dir, target, merge, dpi, page_size, quality),
            mode="convert",
            job_title=job_title,
            default_detail=f"to {target.upper()}",
            vault_file_ids=vault_ids,
        )
        return JSONResponse(result)
    except PermissionError as exc:
        return JSONResponse({"error": str(exc)}, status_code=401)
    except Exception as exc:
        return JSONResponse({"error": str(exc)}, status_code=400)


async def api_compress(request):
    try:
        form = await request.form()
        uploads = [v for k, v in form.multi_items() if k == "files" and isinstance(v, UploadFile)]
        vault_ids = _parse_vault_file_ids(form)
        if not uploads and not vault_ids:
            return JSONResponse({"error": "Please attach at least one file or select from Vault."}, status_code=400)

        compress_mode = str(form.get("compress_mode", "preset")).strip().lower()
        if compress_mode not in {"preset", "target_size"}:
            compress_mode = "preset"

        preset = str(form.get("preset", "balanced")).strip().lower()
        if preset not in {"light", "balanced", "maximum", "custom"}:
            preset = "balanced"

        raw_q = form.get("quality")
        custom_q = int(raw_q) if raw_q not in (None, "", "null") else None
        raw_dim = form.get("max_dim")
        max_dim = int(raw_dim) if raw_dim not in (None, "", "null") else None

        target_bytes: int | None = None
        if compress_mode == "target_size":
            raw_val = form.get("target_size")
            if raw_val in (None, "", "null"):
                return JSONResponse({"error": "Please enter a numerical target size (e.g., 100 KB or 0.5 MB)."}, status_code=400)
            target_val = float(raw_val)
            if not math.isfinite(target_val) or target_val <= 0:
                return JSONResponse({"error": "Target size must be greater than 0."}, status_code=400)
            unit = str(form.get("target_unit", "kb")).strip().lower()
            mult = 1024 * 1024 if unit == "mb" else 1024
            target_bytes = max(1024, int(round(target_val * mult)))

        job_title = str(form.get("job_title", ""))
        detail = (
            f"under {form.get('target_size')} {str(form.get('target_unit', 'kb')).upper()}"
            if compress_mode == "target_size"
            else f"({preset.title()})"
        )
        result = await _run_protected_job(
            request,
            uploads,
            lambda saved, job_id, job_dir: _compress_sync(
                saved, job_id, job_dir, compress_mode, preset, custom_q, max_dim, target_bytes
            ),
            mode="compress",
            job_title=job_title,
            default_detail=detail,
            vault_file_ids=vault_ids,
        )
        return JSONResponse(result)
    except PermissionError as exc:
        return JSONResponse({"error": str(exc)}, status_code=401)
    except Exception as exc:
        return JSONResponse({"error": str(exc)}, status_code=400)


async def api_expand(request):
    try:
        form = await request.form()
        uploads = [v for k, v in form.multi_items() if k == "files" and isinstance(v, UploadFile)]
        vault_ids = _parse_vault_file_ids(form)
        if not uploads and not vault_ids:
            return JSONResponse({"error": "Please attach at least one file or select from Vault."}, status_code=400)

        expand_mode = str(form.get("expand_mode", "exact_size")).strip().lower()
        if expand_mode not in {"exact_size", "preset"}:
            expand_mode = "exact_size"

        preset = str(form.get("preset", "high")).strip().lower()
        if preset not in {"moderate", "high", "maximum", "custom"}:
            preset = "high"

        raw_scale = form.get("scale")
        custom_scale = float(raw_scale) if raw_scale not in (None, "", "null") else None
        raw_q = form.get("quality")
        custom_q = int(raw_q) if raw_q not in (None, "", "null") else None
        raw_pdf_dpi = form.get("pdf_raster_dpi")
        pdf_raster_dpi = int(raw_pdf_dpi) if raw_pdf_dpi not in (None, "", "null") else 0

        preserve_dims = str(form.get("preserve_dims", "false")).strip().lower() == "true"
        shrink_if_larger = str(form.get("shrink_if_larger", "false")).strip().lower() == "true"
        match_mode = str(form.get("match_mode", "exact")).strip().lower()
        if match_mode not in {"exact", "at_least"}:
            match_mode = "exact"

        target_bytes: int | None = None
        if expand_mode == "exact_size":
            raw_val = form.get("target_size")
            if raw_val in (None, "", "null"):
                return JSONResponse({"error": "Please enter the exact size required (e.g., 200 KB or 2 MB)."}, status_code=400)
            target_val = float(raw_val)
            if not math.isfinite(target_val) or target_val <= 0:
                return JSONResponse({"error": "Exact size required must be greater than 0."}, status_code=400)
            unit = str(form.get("target_unit", "kb")).strip().lower()
            mult = 1024 * 1024 if unit == "mb" else 1024
            computed = int(round(target_val * mult))
            if computed > MAX_EXPAND_BYTES:
                return JSONResponse({"error": "Maximum expand target size is 200 MB per file."}, status_code=400)
            target_bytes = max(1024, computed)

        job_title = str(form.get("job_title", ""))
        detail = (
            f"to {form.get('target_size')} {str(form.get('target_unit', 'kb')).upper()}"
            if expand_mode == "exact_size"
            else f"({preset.title()})"
        )
        result = await _run_protected_job(
            request,
            uploads,
            lambda saved, job_id, job_dir: _expand_sync(
                saved,
                job_id,
                job_dir,
                expand_mode,
                preset,
                custom_scale,
                custom_q,
                pdf_raster_dpi,
                target_bytes,
                preserve_dims,
                shrink_if_larger,
                match_mode,
            ),
            mode="expand",
            job_title=job_title,
            default_detail=detail,
            vault_file_ids=vault_ids,
        )
        return JSONResponse(result)
    except PermissionError as exc:
        return JSONResponse({"error": str(exc)}, status_code=401)
    except Exception as exc:
        return JSONResponse({"error": str(exc)}, status_code=400)


async def api_merge(request):
    try:
        form = await request.form()
        uploads = [v for k, v in form.multi_items() if k == "files" and isinstance(v, UploadFile)]
        vault_ids = _parse_vault_file_ids(form)
        if not uploads and not vault_ids:
            return JSONResponse({"error": "Please attach files to merge or select from Vault."}, status_code=400)

        target = str(form.get("target_format", "")).strip().lower()
        if target not in SUPPORTED_TARGET_FORMATS:
            return JSONResponse({"error": f"Invalid merge format '{target}'."}, status_code=400)

        layout = str(form.get("layout", "vertical")).strip().lower()
        if layout not in {"vertical", "horizontal", "grid"}:
            layout = "vertical"
        match_scale = str(form.get("match_scale", "original")).strip().lower()
        if match_scale not in {"original", "fit_width"}:
            match_scale = "original"
        gap = max(0, min(100, int(form.get("gap", 0) or 0)))
        page_size = str(form.get("page_size", "fit")).strip().lower()
        page_break = str(form.get("page_break", "true")).lower() == "true"
        dpi = max(72, min(400, int(form.get("dpi", 200) or 200)))
        job_title = str(form.get("job_title", ""))

        result = await _run_protected_job(
            request,
            uploads,
            lambda saved, job_id, job_dir: _merge_sync(
                saved, job_id, job_dir, target, layout, match_scale, gap, page_size, page_break, dpi
            ),
            mode="merge",
            job_title=job_title,
            default_detail=f"into 1 {target.upper()}",
            vault_file_ids=vault_ids,
        )
        return JSONResponse(result)
    except PermissionError as exc:
        return JSONResponse({"error": str(exc)}, status_code=401)
    except Exception as exc:
        return JSONResponse({"error": str(exc)}, status_code=400)


def _apply_scan_filter(im: Image.Image, filter_mode: str) -> Image.Image:
    im = ImageOps.exif_transpose(im)
    if im.mode in ("RGBA", "LA", "P"):
        bg = Image.new("RGB", im.size, (255, 255, 255))
        rgba = im.convert("RGBA")
        bg.paste(rgba, mask=rgba.split()[-1])
        im = bg
    elif im.mode != "RGB":
        im = im.convert("RGB")

    if filter_mode == "enhanced":
        im = ImageOps.autocontrast(im, cutoff=1)
        im = ImageEnhance.Brightness(im).enhance(1.06)
        im = ImageEnhance.Contrast(im).enhance(1.22)
        im = ImageEnhance.Sharpness(im).enhance(1.28)
    elif filter_mode == "grayscale":
        gray = ImageOps.grayscale(im)
        gray = ImageOps.autocontrast(gray, cutoff=1)
        im = gray.convert("RGB")
    elif filter_mode == "bw":
        gray = ImageOps.grayscale(im)
        gray = ImageOps.autocontrast(gray, cutoff=2)
        gray = ImageEnhance.Contrast(gray).enhance(2.1)
        im = gray.point(lambda px: 255 if px > 155 else 0, mode="L").convert("RGB")
    return im


def _append_scan_image_page(
    pdf: pymupdf.Document,
    raw_im: Image.Image,
    page_size: str,
    filter_mode: str,
    quality: int,
    deg: int,
    stamp_text: str,
    location_label: str,
) -> None:
    im = _apply_scan_filter(raw_im, filter_mode)
    if deg in (90, 180, 270):
        # PIL rotate is counter-clockwise; UI rotates clockwise
        im = im.rotate(-deg, expand=True)

    buf = io.BytesIO()
    im.save(buf, format="JPEG", quality=quality, optimize=True)
    img_bytes = buf.getvalue()
    w_px, h_px = im.size

    if page_size == "a4":
        pw, ph = (595.28, 841.89) if h_px >= w_px else (841.89, 595.28)
        margin = 20.0
        footer_space = 16.0 if location_label else 0.0
        avail_w = pw - margin * 2
        avail_h = ph - margin * 2 - footer_space
        scale = min(avail_w / max(1, w_px), avail_h / max(1, h_px))
        rw, rh = w_px * scale, h_px * scale
        x0 = (pw - rw) / 2.0
        y0 = margin + (avail_h - rh) / 2.0
        page = pdf.new_page(width=pw, height=ph)
        page.insert_image(pymupdf.Rect(x0, y0, x0 + rw, y0 + rh), stream=img_bytes)
    elif page_size == "letter":
        pw, ph = (612.0, 792.0) if h_px >= w_px else (792.0, 612.0)
        margin = 20.0
        footer_space = 16.0 if location_label else 0.0
        avail_w = pw - margin * 2
        avail_h = ph - margin * 2 - footer_space
        scale = min(avail_w / max(1, w_px), avail_h / max(1, h_px))
        rw, rh = w_px * scale, h_px * scale
        x0 = (pw - rw) / 2.0
        y0 = margin + (avail_h - rh) / 2.0
        page = pdf.new_page(width=pw, height=ph)
        page.insert_image(pymupdf.Rect(x0, y0, x0 + rw, y0 + rh), stream=img_bytes)
    else:
        pw, ph = float(w_px) * 72.0 / 150.0, float(h_px) * 72.0 / 150.0
        footer_space = 18.0 if location_label else 0.0
        page = pdf.new_page(width=pw, height=ph + footer_space)
        page.insert_image(pymupdf.Rect(0, 0, pw, ph), stream=img_bytes)

    if location_label:
        footer = f"Scanned {stamp_text}  ·  Location: {location_label}"
        page.insert_text(
            pymupdf.Point(16, page.rect.height - 6),
            footer[:140],
            fontsize=7.2,
            color=(0.38, 0.43, 0.40),
        )


def _scan_pages_to_pdf_sync(
    saved: list[Path],
    job_id: str,
    job_dir: Path,
    page_size: str,
    filter_mode: str,
    quality: int,
    rotations: list[int],
    output_stem: str,
    location_label: str,
    source_label: str = "",
) -> dict[str, Any]:
    out_dir = job_dir / "out"
    out_dir.mkdir(parents=True, exist_ok=True)
    safe_stem = sanitize_filename(output_stem).rsplit(".", 1)[0].strip(" ._-") or "scanned_document"
    out_name = f"{safe_stem}.pdf"
    out_path = out_dir / out_name

    pdf = pymupdf.open()
    total_orig = 0
    page_count = 0
    stamp_text = time.strftime("%Y-%m-%d %H:%M", time.localtime())

    try:
        for idx, src_path in enumerate(saved):
            orig_name = src_path.name
            ext = src_path.suffix.lower()
            if ext not in SCAN_IMPORT_EXTS:
                raise ValueError(
                    f"Unsupported scan page '{orig_name}'. Allowed: jpg, jpeg, png, tif, tiff, bmp, webp, pdf."
                )
            total_orig += src_path.stat().st_size
            deg = rotations[idx] % 360 if idx < len(rotations) else 0

            if ext == ".pdf":
                src_pdf = pymupdf.open(str(src_path))
                try:
                    for pno in range(len(src_pdf)):
                        if page_count >= MAX_SCAN_PAGES:
                            raise ValueError(f"Too many scanned pages in one PDF (maximum {MAX_SCAN_PAGES}).")
                        sp = src_pdf[pno]
                        rect = sp.rect
                        longest_pt = max(rect.width, rect.height, 1.0)
                        scale = min(200.0 / 72.0, float(MAX_SCAN_PDF_RENDER_EDGE) / longest_pt)
                        pix = sp.get_pixmap(matrix=pymupdf.Matrix(scale, scale), alpha=False)
                        raw_im = Image.frombytes("RGB", [pix.width, pix.height], pix.samples)
                        _append_scan_image_page(
                            pdf, raw_im, page_size, filter_mode, quality, deg, stamp_text, location_label
                        )
                        page_count += 1
                finally:
                    src_pdf.close()
            elif ext in (".tif", ".tiff"):
                with Image.open(src_path) as raw_im:
                    for frame in ImageSequence.Iterator(raw_im):
                        if page_count >= MAX_SCAN_PAGES:
                            raise ValueError(f"Too many scanned pages in one PDF (maximum {MAX_SCAN_PAGES}).")
                        frame_copy = frame.copy()
                        _append_scan_image_page(
                            pdf, frame_copy, page_size, filter_mode, quality, deg, stamp_text, location_label
                        )
                        page_count += 1
            else:
                if page_count >= MAX_SCAN_PAGES:
                    raise ValueError(f"Too many scanned pages in one PDF (maximum {MAX_SCAN_PAGES}).")
                with Image.open(src_path) as raw_im:
                    _append_scan_image_page(
                        pdf, raw_im, page_size, filter_mode, quality, deg, stamp_text, location_label
                    )
                    page_count += 1

        meta = {
            "title": safe_stem.replace("_", " "),
            "subject": f"Scanned PDF ({page_count} page{'s' if page_count != 1 else ''})",
            "creator": "File Studio",
        }
        kw_parts = ["scan"]
        if source_label:
            kw_parts.append(f"source:{source_label}")
        if location_label:
            kw_parts.append(f"location:{location_label}")
        meta["keywords"] = ", ".join(kw_parts)
        pdf.set_metadata(meta)
        pdf.save(str(out_path), deflate=True, garbage=3)
    finally:
        pdf.close()

    out_sz = out_path.stat().st_size
    note_parts = [f"{page_count} scanned page{'s' if page_count != 1 else ''}", filter_mode.upper() if filter_mode == "bw" else filter_mode.title()]
    if source_label:
        note_parts.append(source_label)
    if location_label:
        note_parts.append(f"Location: {location_label}")

    return {
        "job_id": job_id,
        "items": [
            {
                "original_name": f"{page_count} scanned page{'s' if page_count != 1 else ''}",
                "output_name": out_name,
                "original_bytes": total_orig,
                "output_bytes": out_sz,
                "pages": page_count,
                "download_url": f"/api/download/{job_id}/{out_name}",
                "note": " · ".join(note_parts),
                "location_label": location_label or None,
                "source_label": source_label or None,
            }
        ],
        "bundle_url": None,
        "scan_location": location_label or None,
        "retention_days": 7,
    }


async def api_scan_pdf(request):
    try:
        form = await request.form()
        uploads = [v for k, v in form.multi_items() if k == "files" and isinstance(v, UploadFile)]
        if not uploads:
            return JSONResponse({"error": "Capture, scan, or add at least one page first."}, status_code=400)

        page_size = str(form.get("page_size", "a4")).strip().lower()
        if page_size not in {"fit", "a4", "letter"}:
            page_size = "a4"

        filter_mode = str(form.get("filter_mode", "enhanced")).strip().lower()
        if filter_mode not in {"original", "enhanced", "grayscale", "bw"}:
            filter_mode = "enhanced"

        quality = max(55, min(95, int(form.get("quality", 86) or 86)))

        rotations: list[int] = []
        raw_rot = str(form.get("rotations", "")).strip()
        if raw_rot:
            try:
                parsed = json.loads(raw_rot)
                if isinstance(parsed, list):
                    rotations = [int(x) % 360 for x in parsed[:MAX_UPLOAD_FILES]]
            except Exception:
                rotations = []

        include_loc = str(form.get("include_location", "false")).strip().lower() == "true"
        location_label = ""
        if include_loc:
            raw_loc = _XML_CTRL_RE.sub("", str(form.get("location_label", ""))).strip()
            location_label = re.sub(r"[^A-Za-z0-9.,°\-+ /:]", "", raw_loc)[:100].strip()

        raw_src = _XML_CTRL_RE.sub("", str(form.get("source_label", ""))).strip()
        source_label = re.sub(r"[^A-Za-z0-9,./+\- ]", "", raw_src)[:60].strip()

        job_title = str(form.get("job_title", "")).strip()
        out_stem = _clean_job_title(job_title) or f"scan_{time.strftime('%Y%m%d_%H%M%S', time.localtime())}"
        summary_parts = [f"{len(uploads)} input item{'s' if len(uploads) != 1 else ''}"]
        if source_label:
            summary_parts.append(source_label)
        if location_label:
            summary_parts.append(f"Location: {location_label}")

        result = await _run_protected_job(
            request,
            uploads,
            lambda saved, job_id, job_dir: _scan_pages_to_pdf_sync(
                saved,
                job_id,
                job_dir,
                page_size,
                filter_mode,
                quality,
                rotations,
                out_stem,
                location_label,
                source_label,
            ),
            mode="scan",
            job_title=job_title or f"Scanned PDF ({len(uploads)} item{'s' if len(uploads) != 1 else ''})",
            default_detail="to PDF",
            file_retention_seconds=SCAN_RETENTION_SECONDS,
            custom_summary=" · ".join(summary_parts),
            allowed_exts=SCAN_IMPORT_EXTS,
            validator_fn=_validate_scan_upload_content,
        )
        return JSONResponse(result)
    except PermissionError as exc:
        return JSONResponse({"error": str(exc)}, status_code=401)
    except Exception as exc:
        return JSONResponse({"error": str(exc)}, status_code=400)


def _is_local_scanner_enabled(request) -> bool:
    """Only allow direct OS hardware scanner endpoints on local loopback runs (never cloud)."""
    if os.environ.get("RENDER") or os.environ.get("FLY_APP_NAME") or TRUST_PROXY_IP:
        return False
    client = request.client
    if client is None or not client.host:
        return False
    return client.host in {"127.0.0.1", "::1"}


async def api_scanner_bridge_script(request):
    script_path = APP_DIR / "scanner_bridge.py"
    if not script_path.exists():
        return JSONResponse({"error": "Scanner helper script is unavailable."}, status_code=404)
    return Response(
        content=script_path.read_bytes(),
        media_type="text/x-python; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="scanner_bridge.py"'},
    )


async def api_scanner_bridge_launcher(request):
    bat_path = APP_DIR / "Start-ScannerBridge.bat"
    if not bat_path.exists():
        return JSONResponse({"error": "Scanner helper launcher is unavailable."}, status_code=404)
    return Response(
        content=bat_path.read_bytes(),
        media_type="application/octet-stream",
        headers={"Content-Disposition": 'attachment; filename="Start-ScannerBridge.bat"'},
    )


async def api_local_scanner_status(request):
    if not _is_local_scanner_enabled(request):
        return JSONResponse(
            {"ok": False, "error": "Direct hardware scanner access is only available on local PC runs. Use the Scanner Helper instead."},
            status_code=404,
        )
    return JSONResponse(scanner_bridge.get_bridge_status())


async def api_local_scanner_devices(request):
    if not _is_local_scanner_enabled(request):
        return JSONResponse({"error": "Direct hardware scanner access is unavailable here."}, status_code=404)
    try:
        devices, warnings = await run_in_threadpool(scanner_bridge.list_all_devices)
        return JSONResponse({"devices": devices, "warnings": warnings})
    except Exception as exc:
        return JSONResponse({"error": str(exc)}, status_code=500)


async def api_local_scanner_escl_probe(request):
    if not _is_local_scanner_enabled(request):
        return JSONResponse({"error": "Direct hardware scanner access is unavailable here."}, status_code=404)
    try:
        payload = await request.json()
        if not isinstance(payload, dict):
            raise ValueError("JSON object expected.")
        info = await run_in_threadpool(
            scanner_bridge.probe_escl,
            str(payload.get("url", "")),
            bool(payload.get("allow_insecure_tls", False)),
            bool(payload.get("register", True)),
        )
        return JSONResponse({"device": info})
    except Exception as exc:
        return JSONResponse({"error": str(exc)}, status_code=400)


async def api_local_scanner_scan(request):
    if not _is_local_scanner_enabled(request):
        return JSONResponse({"error": "Direct hardware scanner access is unavailable here."}, status_code=404)
    try:
        payload = await request.json()
        if not isinstance(payload, dict):
            raise ValueError("JSON object expected.")
        pages = await run_in_threadpool(scanner_bridge.execute_scan, payload)
        if not pages:
            return JSONResponse(
                {"error": "No pages were returned by the scanner. Place a page on the glass or feeder and try again."},
                status_code=400,
            )
        return JSONResponse({"pages": pages})
    except Exception as exc:
        return JSONResponse({"error": str(exc)}, status_code=500)


def _count_tokens_standard(text: str, encoding_name: str = "o200k_base") -> tuple[int, str, bool]:
    enc_name = encoding_name if encoding_name in {"o200k_base", "cl100k_base"} else "o200k_base"
    if not text:
        return 0, f"tiktoken · {enc_name}", True
    try:
        import tiktoken  # type: ignore

        enc = tiktoken.get_encoding(enc_name)
        return len(enc.encode(text)), f"tiktoken · {enc_name}", True
    except Exception:
        # Calibrated fallback approximation when tiktoken wheel isn't available locally
        utf8_len = len(text.encode("utf-8"))
        words = len(text.split())
        approx = max(words, int(round(utf8_len / 4.0)))
        return approx, f"Estimated · {enc_name} (~4 chars/token)", False


def _is_boilerplate_line(line: str) -> bool:
    s = line.strip()
    if not s:
        return False
    if re.fullmatch(r"[-–—\s]*\d{1,4}[-–—\s]*", s):
        return True
    if re.fullmatch(r"(?:page|pg\.?)\s*\d{1,4}(?:\s*(?:of|/)\s*\d{1,4})?", s, flags=re.IGNORECASE):
        return True
    if re.fullmatch(r"[\-–—_=*~·•]{3,}", s):
        return True
    return False


def _escape_md_cell(text: str) -> str:
    return re.sub(r"\s+", " ", (text or "").strip()).replace("|", r"\|")


def _extract_docx_to_markdown(docx_path: Path, preset: str) -> tuple[str, str, int]:
    raw_lines: list[str] = []
    md_blocks: list[str] = []
    with zipfile.ZipFile(docx_path, "r") as zf:
        if "word/document.xml" not in zf.namelist():
            raise ValueError("DOCX file is missing word/document.xml.")
        root = etree.fromstring(zf.read("word/document.xml"))

    body = root.find(f"{{{W_NS}}}body")
    if body is None:
        return "", "", 0

    def _run_text(p_el) -> tuple[str, str]:
        raw_parts: list[str] = []
        md_parts: list[str] = []
        for node in p_el.iter():
            if node.tag == f"{{{W_NS}}}t" and node.text:
                raw_parts.append(node.text)
            elif node.tag == f"{{{W_NS}}}tab":
                raw_parts.append("\t")
            elif node.tag == f"{{{W_NS}}}br":
                raw_parts.append("\n")

        for child in p_el:
            if child.tag == f"{{{W_NS}}}r":
                rpr = child.find(f"{{{W_NS}}}rPr")
                txt = "".join(
                    (n.text or "") if n.tag == f"{{{W_NS}}}t" else ("\n" if n.tag == f"{{{W_NS}}}br" else (" " if n.tag == f"{{{W_NS}}}tab" else ""))
                    for n in child
                )
                if not txt:
                    continue
                if preset != "compact" and rpr is not None:
                    is_bold = rpr.find(f"{{{W_NS}}}b") is not None
                    is_italic = rpr.find(f"{{{W_NS}}}i") is not None
                    rfonts = rpr.find(f"{{{W_NS}}}rFonts")
                    font_name = ""
                    if rfonts is not None:
                        font_name = (rfonts.get(f"{{{W_NS}}}ascii") or rfonts.get(f"{{{W_NS}}}hAnsi") or "").lower()
                    is_mono = any(m in font_name for m in ("consolas", "courier", "mono", "menlo", "fira code"))
                    stripped = txt.strip()
                    lead = txt[: len(txt) - len(txt.lstrip())]
                    trail = txt[len(txt.rstrip()) :]
                    if stripped:
                        if is_mono:
                            txt = f"{lead}`{stripped}`{trail}"
                        elif is_bold and is_italic:
                            txt = f"{lead}***{stripped}***{trail}"
                        elif is_bold:
                            txt = f"{lead}**{stripped}**{trail}"
                        elif is_italic:
                            txt = f"{lead}*{stripped}*{trail}"
                md_parts.append(txt)
            elif child.tag == f"{{{W_NS}}}hyperlink":
                htxt = "".join(n.text or "" for n in child.iter(f"{{{W_NS}}}t"))
                if htxt:
                    md_parts.append(htxt)
        return "".join(raw_parts), "".join(md_parts)

    for child in body:
        if child.tag == f"{{{W_NS}}}p":
            raw_t, md_t = _run_text(child)
            raw_lines.append(raw_t)
            clean_md = re.sub(r"[ \t]+", " ", md_t).strip()
            if not clean_md:
                if preset == "preserve":
                    md_blocks.append("")
                continue
            if preset != "preserve" and _is_boilerplate_line(raw_t):
                continue

            ppr = child.find(f"{{{W_NS}}}pPr")
            heading_level = 0
            is_list = False
            if ppr is not None:
                pstyle = ppr.find(f"{{{W_NS}}}pStyle")
                if pstyle is not None:
                    val = (pstyle.get(f"{{{W_NS}}}val") or "").lower()
                    if val == "title":
                        heading_level = 1
                    elif val == "subtitle":
                        heading_level = 2
                    else:
                        m = re.match(r"heading(\d)", val)
                        if m:
                            heading_level = max(1, min(6, int(m.group(1))))
                if ppr.find(f"{{{W_NS}}}numPr") is not None:
                    is_list = True

            if heading_level > 0:
                plain_h = clean_md.replace("**", "").replace("*", "") if preset == "compact" else clean_md
                md_blocks.append(f"{'#' * heading_level} {plain_h}")
            elif is_list:
                md_blocks.append(f"- {clean_md}")
            else:
                md_blocks.append(clean_md)
        elif child.tag == f"{{{W_NS}}}tbl":
            rows_data: list[list[str]] = []
            for tr in child.findall(f"{{{W_NS}}}tr"):
                row_cells: list[str] = []
                for tc in tr.findall(f"{{{W_NS}}}tc"):
                    cell_txts = ["".join(n.text or "" for n in p.iter(f"{{{W_NS}}}t")) for p in tc.findall(f"{{{W_NS}}}p")]
                    joined = " ".join(x.strip() for x in cell_txts if x.strip())
                    row_cells.append(joined)
                if any(row_cells):
                    rows_data.append(row_cells)
                    raw_lines.append(" | ".join(row_cells))
            if rows_data:
                ncols = max(len(r) for r in rows_data)
                norm = [r + [""] * (ncols - len(r)) for r in rows_data]
                header = "| " + " | ".join(_escape_md_cell(c) for c in norm[0]) + " |"
                sep = "| " + " | ".join("---" for _ in range(ncols)) + " |"
                body_rows = ["| " + " | ".join(_escape_md_cell(c) for c in r) + " |" for r in norm[1:]]
                md_blocks.append("\n".join([header, sep, *body_rows]))

    joiner = "\n" if preset == "compact" else "\n\n"
    md_out = joiner.join(b for b in md_blocks if b or preset == "preserve").strip()
    md_out = re.sub(r"\n{3,}", "\n\n", md_out)
    return "\n".join(raw_lines), md_out, 0


def _extract_pdf_to_markdown(pdf_path: Path, preset: str) -> tuple[str, str, int]:
    doc = pymupdf.open(str(pdf_path))
    raw_pages: list[str] = []
    page_blocks: list[list[tuple[str, float, bool]]] = []  # (text, max_font_size, is_bold)
    font_sizes: list[float] = []
    edge_line_counts: dict[str, int] = defaultdict(int)
    image_only_pages = 0

    try:
        total_pages = len(doc)
        for pno, page in enumerate(doc, start=1):
            raw_txt = page.get_text("text") or ""
            raw_pages.append(raw_txt)
            if not raw_txt.strip():
                image_only_pages += 1
                page_blocks.append([])
                continue

            d = page.get_text("dict")
            p_lines: list[tuple[str, float, bool]] = []
            for blk in d.get("blocks", []):
                if blk.get("type") != 0:
                    continue
                for line in blk.get("lines", []):
                    spans = line.get("spans", [])
                    line_txt = "".join(sp.get("text", "") for sp in spans).strip()
                    if not line_txt:
                        continue
                    sizes = [float(sp.get("size", 11.0)) for sp in spans if sp.get("text", "").strip()]
                    max_sz = max(sizes) if sizes else 11.0
                    is_bold = any(bool(int(sp.get("flags", 0)) & 16) for sp in spans if sp.get("text", "").strip())
                    font_sizes.extend(sizes)
                    p_lines.append((line_txt, max_sz, is_bold))
            if p_lines:
                edge_line_counts[p_lines[0][0].lower()] += 1
                if len(p_lines) > 1:
                    edge_line_counts[p_lines[-1][0].lower()] += 1
            page_blocks.append(p_lines)
    finally:
        doc.close()

    body_size = sorted(font_sizes)[len(font_sizes) // 2] if font_sizes else 11.0
    repeated_edges = {
        txt
        for txt, cnt in edge_line_counts.items()
        if len(page_blocks) >= 3 and cnt >= max(2, int(len(page_blocks) * 0.5))
    }

    md_parts: list[str] = []
    for idx, p_lines in enumerate(page_blocks, start=1):
        if preset == "preserve":
            md_parts.append(f"<!-- Page {idx} -->")
        if not p_lines:
            continue
        para_buf: list[str] = []

        def _flush_para() -> None:
            if not para_buf:
                return
            joined = " ".join(para_buf)
            joined = re.sub(r"-\s+(?=[a-z])", "", joined)
            joined = re.sub(r"\s+", " ", joined).strip()
            if joined:
                md_parts.append(joined)
            para_buf.clear()

        for text, sz, is_bold in p_lines:
            if preset != "preserve" and (text.lower() in repeated_edges or _is_boilerplate_line(text)):
                continue
            if re.match(r"^[•·●▪◦\-*]\s+", text):
                _flush_para()
                md_parts.append("- " + re.sub(r"^[•·●▪◦\-*]\s+", "", text).strip())
            elif re.match(r"^\d+[.)]\s+\S", text):
                _flush_para()
                md_parts.append(text.strip())
            elif sz >= body_size * 1.45 and len(text) <= 120:
                _flush_para()
                md_parts.append(f"# {text}")
            elif sz >= body_size * 1.2 and len(text) <= 140:
                _flush_para()
                md_parts.append(f"## {text}")
            elif is_bold and sz >= body_size * 1.05 and len(text) <= 90 and not text.endswith("."):
                _flush_para()
                md_parts.append(f"### {text}")
            else:
                if preset == "compact":
                    para_buf.append(text)
                else:
                    para_buf.append(text)
                    if text.endswith((".", "!", "?", ":")):
                        _flush_para()
        _flush_para()

    if image_only_pages > 0:
        md_parts.append(
            f"> Note: {image_only_pages} scanned/image-only page{'s' if image_only_pages != 1 else ''} contained no selectable text."
        )

    joiner = "\n" if preset == "compact" else "\n\n"
    md_out = joiner.join(md_parts).strip()
    md_out = re.sub(r"\n{3,}", "\n\n", md_out)
    return "\n\n".join(raw_pages), md_out, image_only_pages


def _markdown_sync(
    saved: list[Path],
    job_id: str,
    job_dir: Path,
    preset: str,
    tokenizer_name: str,
    combine: bool,
) -> dict[str, Any]:
    out_dir = job_dir / "out"
    out_dir.mkdir(parents=True, exist_ok=True)

    per_file_raw: list[str] = []
    per_file_md: list[str] = []
    total_orig_bytes = 0
    total_image_only = 0
    items: list[dict[str, Any]] = []
    preview_md = ""
    standard_label = f"tiktoken · {tokenizer_name}"
    exact_tokenizer = True

    for src_path in saved:
        ext = src_path.suffix.lower().lstrip(".")
        if ext not in {"pdf", "docx", "doc"}:
            raise ValueError(f"Unsupported format '.{ext}' for Markdown preparation. Upload PDF, DOC, or DOCX files.")
        total_orig_bytes += src_path.stat().st_size
        if ext == "doc":
            tmp_docx = job_dir / f"_{src_path.stem}.docx"
            word_to_word_or_pdf(src_path, tmp_docx, "docx")
            raw_txt, md_txt, img_only = _extract_docx_to_markdown(tmp_docx, preset)
        elif ext == "docx":
            raw_txt, md_txt, img_only = _extract_docx_to_markdown(src_path, preset)
        else:
            raw_txt, md_txt, img_only = _extract_pdf_to_markdown(src_path, preset)

        total_image_only += img_only
        per_file_raw.append(raw_txt)
        title_header = f"# {src_path.stem.replace('_', ' ')}\n\n" if combine and len(saved) > 1 else ""
        per_file_md.append(title_header + md_txt)

        if not combine or len(saved) == 1:
            out_name = f"{sanitize_filename(src_path.stem)}.md"
            out_path = out_dir / out_name
            out_path.write_text(md_txt + "\n", encoding="utf-8")
            orig_tok, standard_label, exact_tokenizer = _count_tokens_standard(raw_txt, tokenizer_name)
            md_tok, _, _ = _count_tokens_standard(md_txt, tokenizer_name)
            saved_tok = max(0, orig_tok - md_tok)
            red_pct = round((saved_tok / orig_tok) * 100.0, 1) if orig_tok > 0 else 0.0
            items.append({
                "original_name": src_path.name,
                "output_name": out_name,
                "original_bytes": src_path.stat().st_size,
                "output_bytes": out_path.stat().st_size,
                "download_url": f"/api/download/{job_id}/{out_name}",
                "note": f"{orig_tok:,} → {md_tok:,} tokens ({red_pct}% reduced)",
            })
            if not preview_md:
                preview_md = md_txt

    combined_raw = "\n\n".join(per_file_raw)
    combined_md = ("\n\n---\n\n" if preset != "compact" else "\n\n").join(per_file_md).strip()
    if combine and len(saved) > 1:
        out_name = "combined_document.md"
        out_path = out_dir / out_name
        out_path.write_text(combined_md + "\n", encoding="utf-8")
        orig_tok, standard_label, exact_tokenizer = _count_tokens_standard(combined_raw, tokenizer_name)
        md_tok, _, _ = _count_tokens_standard(combined_md, tokenizer_name)
        saved_tok = max(0, orig_tok - md_tok)
        red_pct = round((saved_tok / orig_tok) * 100.0, 1) if orig_tok > 0 else 0.0
        items.append({
            "original_name": f"{len(saved)} documents",
            "output_name": out_name,
            "original_bytes": total_orig_bytes,
            "output_bytes": out_path.stat().st_size,
            "download_url": f"/api/download/{job_id}/{out_name}",
            "note": f"{orig_tok:,} → {md_tok:,} tokens ({red_pct}% reduced)",
        })
        preview_md = combined_md

    orig_tok_all, standard_label, exact_tokenizer = _count_tokens_standard(combined_raw, tokenizer_name)
    md_tok_all, _, _ = _count_tokens_standard(combined_md, tokenizer_name)
    tokens_saved = max(0, orig_tok_all - md_tok_all)
    reduction_pct = round((tokens_saved / orig_tok_all) * 100.0, 1) if orig_tok_all > 0 else 0.0
    total_out_bytes = sum(it["output_bytes"] for it in items)
    byte_red_pct = round(((total_orig_bytes - total_out_bytes) / total_orig_bytes) * 100.0, 1) if total_orig_bytes > 0 else 0.0

    bundle_url = None
    if len(items) > 1:
        zip_name = "markdown_bundle.zip"
        zip_path = out_dir / zip_name
        with zipfile.ZipFile(zip_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            for it in items:
                zf.write(out_dir / it["output_name"], arcname=it["output_name"])
        bundle_url = f"/api/download/{job_id}/{zip_name}"

    return {
        "job_id": job_id,
        "items": items,
        "bundle_url": bundle_url,
        "markdown_preview": preview_md[:30000],
        "markdown_metrics": {
            "tokenizer_standard": standard_label,
            "exact_tokenizer": exact_tokenizer,
            "original_tokens": orig_tok_all,
            "markdown_tokens": md_tok_all,
            "tokens_saved": tokens_saved,
            "reduction_percent": reduction_pct,
            "original_words": len(combined_raw.split()),
            "markdown_words": len(combined_md.split()),
            "original_chars": len(combined_raw),
            "markdown_chars": len(combined_md),
            "original_bytes": total_orig_bytes,
            "output_bytes": total_out_bytes,
            "file_size_reduction_percent": byte_red_pct,
            "image_only_pages": total_image_only,
            "preset": preset,
        },
    }


async def api_markdown(request):
    try:
        form = await request.form()
        uploads = [v for k, v in form.multi_items() if k == "files" and isinstance(v, UploadFile)]
        vault_ids = _parse_vault_file_ids(form)
        if not uploads and not vault_ids:
            return JSONResponse({"error": "Please attach at least one PDF, DOC, or DOCX file or select from Vault."}, status_code=400)

        preset = str(form.get("preset", "clean")).strip().lower()
        if preset not in {"clean", "compact", "preserve"}:
            preset = "clean"

        tokenizer_name = str(form.get("tokenizer", "o200k_base")).strip().lower()
        if tokenizer_name not in {"o200k_base", "cl100k_base"}:
            tokenizer_name = "o200k_base"

        combine = str(form.get("combine", "false")).strip().lower() == "true"
        job_title = str(form.get("job_title", ""))

        result = await _run_protected_job(
            request,
            uploads,
            lambda saved, job_id, job_dir: _markdown_sync(saved, job_id, job_dir, preset, tokenizer_name, combine),
            mode="markdown",
            job_title=job_title,
            default_detail="to Markdown",
            vault_file_ids=vault_ids,
        )
        return JSONResponse(result)
    except PermissionError as exc:
        return JSONResponse({"error": str(exc)}, status_code=401)
    except Exception as exc:
        return JSONResponse({"error": str(exc)}, status_code=400)


# -------------------- SORTLY VAULT API (SIGNED-IN ONLY, PERMANENT STORAGE) --------------------

_SAFE_INLINE_MIMES = {
    "image/png", "image/jpeg", "image/jpg", "image/webp", "image/gif",
    "application/pdf", "text/plain", "text/markdown", "text/csv",
    "audio/mpeg", "audio/wav", "audio/ogg", "audio/mp4",
    "video/mp4", "video/webm",
}
_TEXT_PREVIEW_EXTS = {
    ".txt", ".md", ".markdown", ".csv", ".tsv", ".json", ".yaml", ".yml",
    ".toml", ".log", ".ini", ".cfg", ".xml", ".html", ".htm", ".css",
    ".js", ".jsx", ".ts", ".tsx", ".mjs", ".py", ".rb", ".go", ".rs",
    ".java", ".c", ".h", ".cpp", ".hpp", ".cs", ".sh", ".ps1", ".sql",
}


def _vault_require_user(request) -> dict[str, Any] | None:
    return _get_authenticated_user(request)


async def api_vault_overview(request):
    user = await run_in_threadpool(_vault_require_user, request)
    if not user:
        return JSONResponse({"error": "Sign in required."}, status_code=401)
    try:
        overview = await run_in_threadpool(VAULT_SERVICE.get_overview, user["id"])
        overview["vault_ready"] = VAULT_SERVICE.is_ready()
        return JSONResponse(overview)
    except VaultError as exc:
        return JSONResponse({"error": exc.message, "code": exc.code}, status_code=exc.status_code)
    except Exception as exc:
        return JSONResponse({"error": f"Could not load Vault: {exc}"}, status_code=500)


async def api_vault_create_folder(request):
    user = await run_in_threadpool(_vault_require_user, request)
    if not user:
        return JSONResponse({"error": "Sign in required."}, status_code=401)
    try:
        body = await request.json()
        folder = await run_in_threadpool(
            VAULT_SERVICE.create_folder,
            user["id"],
            str(body.get("name", "")),
            str(body.get("description", "")),
            str(body.get("color", "")),
        )
        return JSONResponse({"folder": folder})
    except VaultError as exc:
        return JSONResponse({"error": exc.message, "code": exc.code}, status_code=exc.status_code)
    except Exception as exc:
        return JSONResponse({"error": f"Could not create folder: {exc}"}, status_code=400)


async def api_vault_update_folder(request):
    user = await run_in_threadpool(_vault_require_user, request)
    if not user:
        return JSONResponse({"error": "Sign in required."}, status_code=401)
    fid = request.path_params["folder_id"]
    try:
        body = await request.json()
        folder = await run_in_threadpool(
            lambda: VAULT_SERVICE.update_folder(
                user["id"],
                fid,
                name=body.get("name") if "name" in body else None,
                description=body.get("description") if "description" in body else None,
                color=body.get("color") if "color" in body else None,
            )
        )
        return JSONResponse({"folder": folder})
    except VaultError as exc:
        return JSONResponse({"error": exc.message, "code": exc.code}, status_code=exc.status_code)
    except Exception as exc:
        return JSONResponse({"error": f"Could not update folder: {exc}"}, status_code=400)


async def api_vault_delete_folder(request):
    user = await run_in_threadpool(_vault_require_user, request)
    if not user:
        return JSONResponse({"error": "Sign in required."}, status_code=401)
    fid = request.path_params["folder_id"]
    deleted = await run_in_threadpool(VAULT_SERVICE.delete_folder, user["id"], fid)
    if not deleted:
        return JSONResponse({"error": "Folder not found."}, status_code=404)
    return JSONResponse({"deleted": True})


async def api_vault_upload_files(request):
    user = await run_in_threadpool(_get_job_authenticated_user, request)
    if not user:
        return JSONResponse({"error": "Sign in required."}, status_code=401)
    client_ip = _get_client_ip(request)
    if not _check_rate_limit(client_ip, "vault_upload", 60, 60.0):
        return JSONResponse({"error": "Too many uploads. Please wait a moment."}, status_code=429)
    try:
        form = await request.form()
        uploads = [v for k, v in form.multi_items() if k == "files" and isinstance(v, UploadFile)]
        if not uploads:
            return JSONResponse({"error": "Please select at least one file to upload."}, status_code=400)
        if len(uploads) > MAX_UPLOAD_FILES:
            return JSONResponse({"error": f"Upload up to {MAX_UPLOAD_FILES} files at a time."}, status_code=400)
        target_folder_id = str(form.get("folder_id", "") or "").strip() or None
        new_folder_name = str(form.get("new_folder_name", "") or "").strip() or None
        auto_sort = str(form.get("auto_sort", "true")).strip().lower() != "false"
        source = str(form.get("source", "upload") or "upload").strip()[:32]

        # Fetch user's folder list ONCE for the entire upload batch (saves N-1 DB round-trips)
        folders_cache = await run_in_threadpool(VAULT_SERVICE.list_folders, user["id"])
        results: list[dict[str, Any]] = []
        errors: list[dict[str, str]] = []
        for uf in uploads:
            content = await uf.read()
            fname = uf.filename or "file"
            if len(content) > MAX_VAULT_FILE_BYTES:
                del content
                errors.append({"file": fname, "error": f"Exceeds {MAX_VAULT_FILE_BYTES // (1024 * 1024)} MB Vault limit."})
                continue
            try:
                res = await run_in_threadpool(
                    lambda fn=fname, ct=content, mt=(uf.content_type or ""): VAULT_SERVICE.ingest_file(
                        user["id"],
                        fn,
                        ct,
                        mime_type=mt,
                        source=source,
                        target_folder_id=target_folder_id,
                        new_folder_name=new_folder_name,
                        auto_sort=auto_sort,
                        existing_folders=folders_cache,
                    )
                )
                results.append(res)
            except VaultError as exc:
                errors.append({"file": fname, "error": exc.message})
            except Exception as exc:
                errors.append({"file": fname, "error": str(exc)})
            finally:
                del content

        status = 200 if results else 400
        return JSONResponse({"results": results, "errors": errors}, status_code=status)
    except Exception as exc:
        return JSONResponse({"error": f"Upload failed: {exc}"}, status_code=400)


async def api_vault_from_retained(request):
    user = await run_in_threadpool(_vault_require_user, request)
    if not user:
        return JSONResponse({"error": "Sign in required."}, status_code=401)
    try:
        body = await request.json()
        retained_id = str(body.get("retained_file_id", "")).strip()
        if not retained_id:
            return JSONResponse({"error": "Missing retained_file_id."}, status_code=400)
        folder_id = str(body.get("folder_id", "") or "").strip() or None
        new_folder_name = str(body.get("new_folder_name", "") or "").strip() or None
        auto_sort = bool(body.get("auto_sort", not folder_id and not new_folder_name))
        source = str(body.get("source", "tool") or "tool").strip()[:32]
        fname, pt = await run_in_threadpool(AUTH_SERVICE.decrypt_retained_file, user["id"], retained_id)
        res = await run_in_threadpool(
            lambda: VAULT_SERVICE.ingest_file(
                user["id"],
                fname,
                pt,
                source=source,
                target_folder_id=folder_id,
                new_folder_name=new_folder_name,
                auto_sort=auto_sort,
            )
        )
        return JSONResponse(res)
    except AuthError as exc:
        return JSONResponse({"error": exc.message, "code": exc.code}, status_code=exc.status_code)
    except VaultError as exc:
        return JSONResponse({"error": exc.message, "code": exc.code}, status_code=exc.status_code)
    except Exception as exc:
        return JSONResponse({"error": f"Could not save file to Vault: {exc}"}, status_code=400)


async def api_vault_download_file(request):
    user = await run_in_threadpool(_vault_require_user, request)
    if not user:
        return JSONResponse({"error": "Sign in required."}, status_code=401)
    file_id = request.path_params["file_id"]
    inline = request.query_params.get("inline", "") == "1"
    try:
        meta, pt = await run_in_threadpool(VAULT_SERVICE.read_file_bytes, user["id"], file_id)
        safe_dl = sanitize_filename(meta["name"])
        ext = Path(meta["name"]).suffix.lower()
        mime = (meta["mime_type"] or "application/octet-stream").lower()
        if inline:
            if ext in _TEXT_PREVIEW_EXTS or mime in {"application/json", "application/xml"}:
                resp_mime = "text/plain; charset=utf-8"
                disp = "inline"
            elif mime in _SAFE_INLINE_MIMES:
                resp_mime = mime
                disp = "inline"
            else:
                resp_mime = "application/octet-stream"
                disp = "attachment"
        else:
            resp_mime = "application/octet-stream"
            disp = "attachment"
        return Response(
            content=pt,
            media_type=resp_mime,
            headers={
                "Content-Disposition": f'{disp}; filename="{safe_dl}"',
                "Cache-Control": "no-store, no-cache, must-revalidate, max-age=0",
                "X-Content-Type-Options": "nosniff",
            },
        )
    except VaultError as exc:
        return JSONResponse({"error": exc.message, "code": exc.code}, status_code=exc.status_code)
    except Exception as exc:
        return JSONResponse({"error": f"Could not read file: {exc}"}, status_code=500)


async def api_vault_update_file(request):
    user = await run_in_threadpool(_vault_require_user, request)
    if not user:
        return JSONResponse({"error": "Sign in required."}, status_code=401)
    file_id = request.path_params["file_id"]
    try:
        body = await request.json()
        updated = await run_in_threadpool(
            lambda: VAULT_SERVICE.update_file(
                user["id"],
                file_id,
                name=body.get("name") if "name" in body else None,
                folder_id=body.get("folder_id") if "folder_id" in body else "__UNCHANGED__",
                new_folder_name=body.get("new_folder_name") if "new_folder_name" in body else None,
                starred=bool(body["starred"]) if "starred" in body else None,
                trashed=bool(body["trashed"]) if "trashed" in body else None,
                restore_duplicate=bool(body.get("restore_duplicate", False)),
            )
        )
        return JSONResponse({"file": updated})
    except VaultError as exc:
        return JSONResponse({"error": exc.message, "code": exc.code}, status_code=exc.status_code)
    except Exception as exc:
        return JSONResponse({"error": f"Could not update file: {exc}"}, status_code=400)


async def api_vault_delete_file(request):
    user = await run_in_threadpool(_vault_require_user, request)
    if not user:
        return JSONResponse({"error": "Sign in required."}, status_code=401)
    file_id = request.path_params["file_id"]
    deleted = await run_in_threadpool(VAULT_SERVICE.delete_file_forever, user["id"], file_id)
    if not deleted:
        return JSONResponse({"error": "Vault file not found."}, status_code=404)
    return JSONResponse({"deleted": True})


async def api_vault_resort_file(request):
    user = await run_in_threadpool(_get_job_authenticated_user, request)
    if not user:
        return JSONResponse({"error": "Sign in required."}, status_code=401)
    file_id = request.path_params["file_id"]
    try:
        res = await run_in_threadpool(VAULT_SERVICE.resort_file, user["id"], file_id)
        return JSONResponse(res)
    except VaultError as exc:
        return JSONResponse({"error": exc.message, "code": exc.code}, status_code=exc.status_code)
    except Exception as exc:
        return JSONResponse({"error": f"Re-sort failed: {exc}"}, status_code=500)


async def api_vault_summarize_file(request):
    user = await run_in_threadpool(_get_job_authenticated_user, request)
    if not user:
        return JSONResponse({"error": "Sign in required."}, status_code=401)
    file_id = request.path_params["file_id"]
    try:
        res = await run_in_threadpool(VAULT_SERVICE.summarize_vault_file, user["id"], file_id)
        return JSONResponse(res)
    except VaultError as exc:
        return JSONResponse({"error": exc.message, "code": exc.code}, status_code=exc.status_code)
    except Exception as exc:
        return JSONResponse({"error": f"Summary failed: {exc}"}, status_code=500)


async def api_vault_protect_pdf(request):
    user = await run_in_threadpool(_vault_require_user, request)
    if not user:
        return JSONResponse({"error": "Sign in required."}, status_code=401)
    file_id = request.path_params["file_id"]
    try:
        body = await request.json()
        password = str(body.get("password", ""))
        save_to_vault = bool(body.get("save_to_vault", True))
        res = await run_in_threadpool(
            lambda: VAULT_SERVICE.protect_pdf(user["id"], file_id, password, save_to_vault=save_to_vault)
        )
        if save_to_vault:
            return JSONResponse(res)
        return Response(
            content=res["pdf_bytes"],
            media_type="application/pdf",
            headers={
                "Content-Disposition": f'attachment; filename="{sanitize_filename(res["filename"])}"',
                "Cache-Control": "no-store",
                "X-Content-Type-Options": "nosniff",
            },
        )
    except VaultError as exc:
        return JSONResponse({"error": exc.message, "code": exc.code}, status_code=exc.status_code)
    except Exception as exc:
        return JSONResponse({"error": f"Could not lock PDF: {exc}"}, status_code=400)


async def api_vault_lock_file(request):
    user = await run_in_threadpool(_vault_require_user, request)
    if not user:
        return JSONResponse({"error": "Sign in required."}, status_code=401)
    file_id = request.path_params["file_id"]
    try:
        body = await request.json()
        password = str(body.get("password", ""))
        save_to_vault = bool(body.get("save_to_vault", True))
        res = await run_in_threadpool(
            lambda: VAULT_SERVICE.lock_file(user["id"], file_id, password, save_to_vault=save_to_vault)
        )
        if save_to_vault:
            return JSONResponse(res)
        return Response(
            content=res["file_bytes"],
            media_type="application/octet-stream",
            headers={
                "Content-Disposition": f'attachment; filename="{sanitize_filename(res["filename"])}"',
                "Cache-Control": "no-store",
                "X-Content-Type-Options": "nosniff",
            },
        )
    except VaultError as exc:
        return JSONResponse({"error": exc.message, "code": exc.code}, status_code=exc.status_code)
    except Exception as exc:
        return JSONResponse({"error": f"Could not lock file: {exc}"}, status_code=400)


async def api_vault_unlock_file(request):
    user = await run_in_threadpool(_vault_require_user, request)
    if not user:
        return JSONResponse({"error": "Sign in required."}, status_code=401)
    file_id = request.path_params["file_id"]
    try:
        body = await request.json()
        password = str(body.get("password", ""))
        save_to_vault = bool(body.get("save_to_vault", True))
        res = await run_in_threadpool(
            lambda: VAULT_SERVICE.unlock_file(user["id"], file_id, password, save_to_vault=save_to_vault)
        )
        if save_to_vault:
            return JSONResponse(res)
        return Response(
            content=res["file_bytes"],
            media_type="application/octet-stream",
            headers={
                "Content-Disposition": f'attachment; filename="{sanitize_filename(res["filename"])}"',
                "Cache-Control": "no-store",
                "X-Content-Type-Options": "nosniff",
            },
        )
    except VaultError as exc:
        return JSONResponse({"error": exc.message, "code": exc.code}, status_code=exc.status_code)
    except Exception as exc:
        return JSONResponse({"error": f"Could not unlock file: {exc}"}, status_code=400)


async def api_vault_qr_export(request):
    user = await run_in_threadpool(_vault_require_user, request)
    if not user:
        return JSONResponse({"error": "Sign in required."}, status_code=401)
    if segno is None:
        return JSONResponse({"error": "QR generator dependency (segno) is not installed."}, status_code=503)
    file_id = request.path_params["file_id"]
    try:
        body = await request.json()
        qr_mode = str(body.get("mode", "encrypted")).strip().lower()
        if qr_mode == "share_link":
            ttl_hours = int(body.get("ttl_hours", 24) or 24)
            info = await run_in_threadpool(VAULT_SERVICE.create_share_link, user["id"], file_id, ttl_hours)
            base_url = _get_base_url(request)
            share_url = f"{base_url}/api/share/v/{urllib.parse.quote(info['token'], safe='')}"
            qr = segno.make(share_url, error="m")
            buf = io.BytesIO()
            qr.save(buf, kind="svg", scale=6, border=2, dark="#1c2421", light="#ffffff")
            return JSONResponse({
                "mode": "share_link",
                "svg": buf.getvalue().decode("utf-8"),
                "share_id": info["share_id"],
                "share_url": share_url,
                "expires_at": info["expires_at"],
            })
        password = str(body.get("password", ""))
        payload = await run_in_threadpool(VAULT_SERVICE.build_encrypted_qr_payload, user["id"], file_id, password)
        qr = segno.make(payload, error="l")
        buf = io.BytesIO()
        qr.save(buf, kind="svg", scale=4, border=2, dark="#1c2421", light="#ffffff")
        return JSONResponse({
            "mode": "encrypted",
            "svg": buf.getvalue().decode("utf-8"),
            "payload_bytes": len(payload),
        })
    except VaultError as exc:
        return JSONResponse({"error": exc.message, "code": exc.code}, status_code=exc.status_code)
    except Exception as exc:
        return JSONResponse({"error": f"Could not generate QR code: {exc}"}, status_code=400)


async def api_vault_share_create(request):
    user = await run_in_threadpool(_vault_require_user, request)
    if not user:
        return JSONResponse({"error": "Sign in required."}, status_code=401)
    try:
        body = await request.json()
        file_id = str(body.get("file_id", "")).strip()
        ttl_hours = int(body.get("ttl_hours", 24) or 24)
        info = await run_in_threadpool(VAULT_SERVICE.create_share_link, user["id"], file_id, ttl_hours)
        base_url = _get_base_url(request)
        share_url = f"{base_url}/api/share/v/{urllib.parse.quote(info['token'], safe='')}"
        return JSONResponse({
            "share_id": info["share_id"],
            "share_url": share_url,
            "expires_at": info["expires_at"],
        })
    except VaultError as exc:
        return JSONResponse({"error": exc.message, "code": exc.code}, status_code=exc.status_code)
    except Exception as exc:
        return JSONResponse({"error": f"Could not create Vault share link: {exc}"}, status_code=400)


async def api_vault_share_revoke(request):
    user = await run_in_threadpool(_vault_require_user, request)
    if not user:
        return JSONResponse({"error": "Sign in required."}, status_code=401)
    share_id = request.path_params["share_id"]
    revoked = await run_in_threadpool(VAULT_SERVICE.revoke_share_link, user["id"], share_id)
    if not revoked:
        return JSONResponse({"error": "Share link not found."}, status_code=404)
    return JSONResponse({"revoked": True})


async def api_vault_share_download(request):
    client_ip = _get_client_ip(request)
    if not _check_rate_limit(client_ip, "share_download", 60, 60.0):
        return JSONResponse({"error": "Too many download requests."}, status_code=429)
    raw_token = request.path_params["token"]
    try:
        fname, _mime, pt = await run_in_threadpool(VAULT_SERVICE.resolve_and_decrypt_shared_file, raw_token)
        safe_dl = sanitize_filename(fname)
        return Response(
            content=pt,
            media_type="application/octet-stream",
            headers={
                "Content-Disposition": f'attachment; filename="{safe_dl}"',
                "Cache-Control": "no-store, no-cache, must-revalidate, max-age=0",
                "X-Content-Type-Options": "nosniff",
                "Referrer-Policy": "no-referrer",
            },
        )
    except VaultError as exc:
        return JSONResponse({"error": exc.message, "code": exc.code}, status_code=exc.status_code)
    except Exception:
        return JSONResponse({"error": "Could not load shared Vault file."}, status_code=500)


async def api_vault_empty_trash(request):
    user = await run_in_threadpool(_vault_require_user, request)
    if not user:
        return JSONResponse({"error": "Sign in required."}, status_code=401)
    removed = await run_in_threadpool(VAULT_SERVICE.empty_trash, user["id"])
    return JSONResponse({"removed": removed})


async def api_vault_scan_duplicates(request):
    user = await run_in_threadpool(_vault_require_user, request)
    if not user:
        return JSONResponse({"error": "Sign in required."}, status_code=401)
    try:
        res = await run_in_threadpool(VAULT_SERVICE.scan_duplicates, user["id"])
        return JSONResponse(res)
    except Exception as exc:
        return JSONResponse({"error": f"Duplicate scan failed: {exc}"}, status_code=500)


async def api_vault_undo_sort(request):
    user = await run_in_threadpool(_vault_require_user, request)
    if not user:
        return JSONResponse({"error": "Sign in required."}, status_code=401)
    event_id = request.path_params["event_id"]
    try:
        res = await run_in_threadpool(VAULT_SERVICE.undo_sort, user["id"], event_id)
        return JSONResponse(res)
    except VaultError as exc:
        return JSONResponse({"error": exc.message, "code": exc.code}, status_code=exc.status_code)


async def api_vault_zip(request):
    user = await run_in_threadpool(_vault_require_user, request)
    if not user:
        return JSONResponse({"error": "Sign in required."}, status_code=401)
    try:
        body = await request.json()
        file_ids = body.get("file_ids") if isinstance(body.get("file_ids"), list) else None
        folder_id = str(body.get("folder_id", "") or "").strip() or None
        zip_name = str(body.get("zip_name", "vault_files"))
        fname, zbytes = await run_in_threadpool(
            lambda: VAULT_SERVICE.build_zip(user["id"], file_ids=file_ids, folder_id=folder_id, zip_name=zip_name)
        )
        return Response(
            content=zbytes,
            media_type="application/zip",
            headers={
                "Content-Disposition": f'attachment; filename="{fname}"',
                "Cache-Control": "no-store",
                "X-Content-Type-Options": "nosniff",
            },
        )
    except VaultError as exc:
        return JSONResponse({"error": exc.message, "code": exc.code}, status_code=exc.status_code)
    except Exception as exc:
        return JSONResponse({"error": f"Could not create ZIP: {exc}"}, status_code=500)


async def api_vault_classify_local(request):
    user = await run_in_threadpool(_vault_require_user, request)
    if not user:
        return JSONResponse({"error": "Sign in required."}, status_code=401)
    try:
        body = await request.json()
        file_name = str(body.get("file_name", "file"))[:255]
        mime_type = str(body.get("mime_type", "application/octet-stream"))[:120]
        size = max(0, int(body.get("size", 0) or 0))
        excerpt = str(body.get("excerpt", ""))[:10000]
        folders = body.get("folders") if isinstance(body.get("folders"), list) else []
        clean_folders = [
            {"name": str(f.get("name", ""))[:48], "description": str(f.get("description", ""))[:200]}
            for f in folders[:100]
            if isinstance(f, dict) and str(f.get("name", "")).strip()
        ]
        decision = await run_in_threadpool(
            ai_sorter.classify_file,
            file_name,
            mime_type,
            size,
            excerpt,
            clean_folders,
        )
        return JSONResponse(decision)
    except Exception as exc:
        return JSONResponse({"error": f"Classification failed: {exc}"}, status_code=400)


def _read_and_decrypt_session_file(sess: dict[str, Any], job_id: str, storage_key: str) -> tuple[str, bytes, bool]:
    with _SESSIONS_LOCK:
        job_entry = sess.get("jobs", {}).get(job_id)
        finfo = job_entry.get("files", {}).get(storage_key) if job_entry else None
        if finfo is None:
            raise FileNotFoundError("File not found, expired, or wiped.")
        nonce = finfo["nonce"]
        ct = finfo.get("ct")
        enc_path = finfo.get("enc_path")
        aes_key = bytes(sess["aes_key"])
        sid = sess["session_id"]
        display_name = str(finfo.get("display_name") or storage_key)
        is_bundle = bool(finfo.get("is_bundle"))

    if ct is None and enc_path is not None:
        ep = Path(enc_path)
        if not ep.is_file():
            raise FileNotFoundError("File not found or wiped.")
        ct = ep.read_bytes()
    if ct is None:
        raise FileNotFoundError("File not found or wiped.")

    aad = f"{sid}:{job_id}:{storage_key}".encode("utf-8")
    pt = AESGCM(aes_key).decrypt(nonce, ct, aad)
    return display_name, pt, is_bundle


def _replace_session_file_bytes(
    sess: dict[str, Any],
    job_id: str,
    storage_key: str,
    new_bytes: bytes,
    new_display_name: str,
    *,
    is_locked: bool,
    lock_format: str | None,
) -> None:
    sid = sess["session_id"]
    with _SESSIONS_LOCK:
        if sess.get("wiped"):
            raise PermissionError("Session wiped.")
        aes_key = bytes(sess["aes_key"])
    nonce = os.urandom(12)
    aad = f"{sid}:{job_id}:{storage_key}".encode("utf-8")
    ct = AESGCM(aes_key).encrypt(nonce, new_bytes, aad)
    new_enc_path: Path | None = None
    mem_ct: bytes | None = ct
    if len(ct) > MAX_RAM_VAULT_BYTES:
        new_enc_path = JOBS_DIR / f"enc_{secrets.token_hex(16)}.enc"
        new_enc_path.write_bytes(ct)
        mem_ct = None

    old_enc_path: Path | None = None
    with _SESSIONS_LOCK:
        job_entry = sess.get("jobs", {}).get(job_id)
        finfo = job_entry.get("files", {}).get(storage_key) if job_entry else None
        if finfo is None or sess.get("wiped"):
            if new_enc_path is not None:
                secure_delete_file(new_enc_path)
            raise FileNotFoundError("File not found, expired, or wiped.")
        if finfo.get("enc_path") is not None:
            old_enc_path = Path(finfo["enc_path"])
        finfo["nonce"] = nonce
        finfo["ct"] = mem_ct
        finfo["enc_path"] = new_enc_path
        finfo["size"] = len(new_bytes)
        finfo["display_name"] = new_display_name
        finfo["is_locked"] = is_locked
        finfo["lock_format"] = lock_format
        sess["last_seen"] = time.time()

    if old_enc_path is not None:
        secure_delete_file(old_enc_path)


async def api_session_files_rename(request):
    try:
        sess = _authenticate_session(request)
    except PermissionError as exc:
        return JSONResponse({"error": str(exc)}, status_code=401)
    try:
        body = await request.json()
        job_id = str(body.get("job_id", "")).strip()
        storage_key = Path(str(body.get("download_url", ""))).name
        new_name = str(body.get("name", ""))
        if not job_id or not storage_key:
            return JSONResponse({"error": "Missing file reference."}, status_code=400)
        with _SESSIONS_LOCK:
            job_entry = sess.get("jobs", {}).get(job_id)
            finfo = job_entry.get("files", {}).get(storage_key) if job_entry else None
            if finfo is None or finfo.get("is_bundle"):
                return JSONResponse({"error": "File not found, expired, or wiped."}, status_code=404)
            current_name = str(finfo.get("display_name") or storage_key)
            resolved = safe_rename_preserving_ext(current_name, new_name)
            finfo["display_name"] = resolved
            sess["last_seen"] = time.time()
        return JSONResponse({
            "job_id": job_id,
            "download_url": f"/api/download/{job_id}/{storage_key}",
            "output_name": resolved,
            "old_name": current_name,
        })
    except FileLockError as exc:
        return JSONResponse({"error": exc.message, "code": exc.code}, status_code=exc.status_code)
    except Exception as exc:
        return JSONResponse({"error": f"Could not rename file: {exc}"}, status_code=400)


async def api_session_files_lock(request):
    try:
        sess = _authenticate_session(request)
    except PermissionError as exc:
        return JSONResponse({"error": str(exc)}, status_code=401)
    client_ip = _get_client_ip(request)
    if not _check_rate_limit(client_ip, "process", 40, 60.0):
        return JSONResponse({"error": "Rate limit exceeded. Please wait a moment."}, status_code=429)
    try:
        body = await request.json()
        job_id = str(body.get("job_id", "")).strip()
        storage_key = Path(str(body.get("download_url", ""))).name
        password = str(body.get("password", ""))
        if not job_id or not storage_key:
            return JSONResponse({"error": "Missing file reference."}, status_code=400)

        def _do_lock():
            cur_name, pt, is_bundle = _read_and_decrypt_session_file(sess, job_id, storage_key)
            if is_bundle:
                raise FileLockError("Lock individual files instead of the batch zip.", status_code=400)
            locked_name, _mime, locked_bytes, lock_fmt = lock_file_bytes(cur_name, pt, password)
            _replace_session_file_bytes(
                sess,
                job_id,
                storage_key,
                locked_bytes,
                locked_name,
                is_locked=True,
                lock_format=lock_fmt,
            )
            return {
                "job_id": job_id,
                "download_url": f"/api/download/{job_id}/{storage_key}",
                "output_name": locked_name,
                "output_bytes": len(locked_bytes),
                "is_locked": True,
                "lock_format": lock_fmt,
            }

        res = await run_in_threadpool(_do_lock)
        return JSONResponse(res)
    except FileNotFoundError as exc:
        return JSONResponse({"error": str(exc)}, status_code=404)
    except FileLockError as exc:
        return JSONResponse({"error": exc.message, "code": exc.code}, status_code=exc.status_code)
    except PermissionError as exc:
        return JSONResponse({"error": str(exc)}, status_code=401)
    except Exception as exc:
        return JSONResponse({"error": f"Could not lock file: {exc}"}, status_code=400)


async def api_session_files_unlock(request):
    try:
        sess = _authenticate_session(request)
    except PermissionError as exc:
        return JSONResponse({"error": str(exc)}, status_code=401)
    client_ip = _get_client_ip(request)
    if not _check_rate_limit(client_ip, "process", 40, 60.0):
        return JSONResponse({"error": "Rate limit exceeded. Please wait a moment."}, status_code=429)
    try:
        body = await request.json()
        job_id = str(body.get("job_id", "")).strip()
        storage_key = Path(str(body.get("download_url", ""))).name
        password = str(body.get("password", ""))
        if not job_id or not storage_key:
            return JSONResponse({"error": "Missing file reference."}, status_code=400)

        def _do_unlock():
            cur_name, pt, is_bundle = _read_and_decrypt_session_file(sess, job_id, storage_key)
            if is_bundle:
                raise FileLockError("Unlock individual files instead of the batch zip.", status_code=400)
            unlocked_name, _mime, unlocked_bytes = unlock_file_bytes(cur_name, pt, password)
            _replace_session_file_bytes(
                sess,
                job_id,
                storage_key,
                unlocked_bytes,
                unlocked_name,
                is_locked=False,
                lock_format=None,
            )
            return {
                "job_id": job_id,
                "download_url": f"/api/download/{job_id}/{storage_key}",
                "output_name": unlocked_name,
                "output_bytes": len(unlocked_bytes),
                "is_locked": False,
                "lock_format": None,
            }

        res = await run_in_threadpool(_do_unlock)
        return JSONResponse(res)
    except FileNotFoundError as exc:
        return JSONResponse({"error": str(exc)}, status_code=404)
    except FileLockError as exc:
        return JSONResponse({"error": exc.message, "code": exc.code}, status_code=exc.status_code)
    except PermissionError as exc:
        return JSONResponse({"error": str(exc)}, status_code=401)
    except Exception as exc:
        return JSONResponse({"error": f"Could not unlock file: {exc}"}, status_code=400)


async def api_session_unlock_upload(request):
    try:
        _authenticate_session(request)
    except PermissionError as exc:
        return JSONResponse({"error": str(exc)}, status_code=401)
    client_ip = _get_client_ip(request)
    if not _check_rate_limit(client_ip, "process", 40, 60.0):
        return JSONResponse({"error": "Rate limit exceeded. Please wait a moment."}, status_code=429)
    form = await request.form()
    uf = form.get("file")
    password = str(form.get("password", ""))
    if uf is None or not hasattr(uf, "read"):
        return JSONResponse({"error": "Select a locked file (.locked or password-protected PDF)."}, status_code=400)
    try:
        raw_bytes = await uf.read()
        if len(raw_bytes) > MAX_UPLOAD_FILE_BYTES:
            return JSONResponse({"error": "File exceeds 100 MB safety limit."}, status_code=413)
        orig_name = uf.filename or "file"
        unlocked_name, _mime, unlocked_bytes = await run_in_threadpool(
            unlock_file_bytes, orig_name, raw_bytes, password
        )
        safe_dl = sanitize_filename(unlocked_name)
        return Response(
            content=unlocked_bytes,
            media_type="application/octet-stream",
            headers={
                "Content-Disposition": f'attachment; filename="{safe_dl}"',
                "X-Unlocked-Filename": safe_dl,
                "Cache-Control": "no-store, no-cache, must-revalidate, max-age=0",
                "Pragma": "no-cache",
                "X-Content-Type-Options": "nosniff",
            },
        )
    except FileLockError as exc:
        return JSONResponse({"error": exc.message, "code": exc.code}, status_code=exc.status_code)
    except Exception as exc:
        return JSONResponse({"error": f"Could not unlock file: {exc}"}, status_code=400)
    finally:
        try:
            await uf.close()
        except Exception:
            pass


async def api_download(request):
    try:
        sess = _authenticate_session(request)
    except PermissionError as exc:
        return JSONResponse({"error": str(exc)}, status_code=401)

    client_ip = _get_client_ip(request)
    if not _check_rate_limit(client_ip, "download", 120, 60.0):
        return JSONResponse({"error": "Download rate limit exceeded."}, status_code=429)

    job_id = request.path_params["job_id"]
    fname = Path(request.path_params["filename"]).name

    with _SESSIONS_LOCK:
        job_entry = sess.get("jobs", {}).get(job_id)
        finfo = job_entry.get("files", {}).get(fname) if job_entry else None
        if finfo is None:
            return JSONResponse({"error": "File not found, expired, or wiped."}, status_code=404)
        is_bundle = bool(finfo.get("is_bundle"))
        display_name = str(finfo.get("display_name") or fname)
        nonce = finfo["nonce"]
        ct = finfo.get("ct")
        enc_path = finfo.get("enc_path")
        aes_key = bytes(sess["aes_key"])
        sid = sess["session_id"]
        sibling_entries: list[tuple[str, str, bytes, bytes | None, Path | None]] = []
        if is_bundle:
            for sk, sf in job_entry.get("files", {}).items():
                if sf.get("is_bundle"):
                    continue
                sibling_entries.append((
                    sk,
                    str(sf.get("display_name") or sk),
                    sf["nonce"],
                    sf.get("ct"),
                    Path(sf["enc_path"]) if sf.get("enc_path") is not None else None,
                ))

    if is_bundle and sibling_entries:
        def _build_dynamic_bundle() -> bytes:
            aesgcm = AESGCM(aes_key)
            buf = io.BytesIO()
            seen: set[str] = set()
            with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
                for sk, sname, snonce, sct, sep in sibling_entries:
                    if sct is None and sep is not None and sep.is_file():
                        sct = sep.read_bytes()
                    if sct is None:
                        continue
                    saad = f"{sid}:{job_id}:{sk}".encode("utf-8")
                    spt = aesgcm.decrypt(snonce, sct, saad)
                    cand = sanitize_filename(sname)
                    idx = 2
                    stem, ext = cand.rsplit(".", 1) if "." in cand else (cand, "")
                    if cand.lower().endswith(".locked"):
                        from file_lock import split_filename_parts
                        stem, ext_full = split_filename_parts(cand)
                        while cand in seen:
                            cand = f"{stem}_{idx}{ext_full}"
                            idx += 1
                    else:
                        while cand in seen:
                            cand = f"{stem}_{idx}.{ext}" if ext else f"{stem}_{idx}"
                            idx += 1
                    seen.add(cand)
                    zf.writestr(cand, spt)
            return buf.getvalue()

        try:
            pt = await run_in_threadpool(_build_dynamic_bundle)
        except Exception:
            return JSONResponse({"error": "Decryption verification failed."}, status_code=403)
    else:
        if ct is None and enc_path is not None:
            ep = Path(enc_path)
            if not ep.is_file():
                return JSONResponse({"error": "File not found or wiped."}, status_code=404)
            ct = ep.read_bytes()
        if ct is None:
            return JSONResponse({"error": "File not found or wiped."}, status_code=404)

        try:
            aad = f"{sid}:{job_id}:{fname}".encode("utf-8")
            pt = AESGCM(aes_key).decrypt(nonce, ct, aad)
        except Exception:
            return JSONResponse({"error": "Decryption verification failed."}, status_code=403)

    safe_dl = sanitize_filename(display_name)
    return Response(
        content=pt,
        media_type="application/octet-stream",
        headers={
            "Content-Disposition": f'attachment; filename="{safe_dl}"',
            "Cache-Control": "no-store, no-cache, must-revalidate, max-age=0",
            "Pragma": "no-cache",
            "X-Content-Type-Options": "nosniff",
        },
    )


async def api_mcp_list_tokens(request):
    user = await run_in_threadpool(_get_authenticated_user, request)
    if not user:
        return JSONResponse({"error": "Sign in required."}, status_code=401)
    try:
        tokens = await run_in_threadpool(AUTH_SERVICE.list_mcp_tokens, user["id"])
        mcp_url = f"{_get_base_url(request).rstrip('/')}/mcp"
        # Prefer direct backend URL when running behind Vercel proxy so Streamable HTTP avoids proxy timeouts
        if "vercel.app" in mcp_url.lower():
            mcp_url = "https://file-lock-json-sg.onrender.com/mcp"
        return JSONResponse({"mcp_url": mcp_url, "tokens": tokens})
    except AuthError as exc:
        return JSONResponse({"error": exc.message, "code": exc.code}, status_code=exc.status_code)


async def api_mcp_create_token(request):
    user = await run_in_threadpool(_get_authenticated_user, request)
    if not user:
        return JSONResponse({"error": "Sign in required."}, status_code=401)
    client_ip = _get_client_ip(request)
    if not _check_rate_limit(client_ip, "mcp_token_create", 20, 300.0):
        return JSONResponse({"error": "Too many token requests. Please wait a moment."}, status_code=429)
    try:
        body = await request.json()
        label = str(body.get("label", "MCP Client"))
        tok = await run_in_threadpool(AUTH_SERVICE.create_mcp_token, user["id"], label)
        return JSONResponse(tok)
    except AuthError as exc:
        return JSONResponse({"error": exc.message, "code": exc.code}, status_code=exc.status_code)
    except Exception as exc:
        return JSONResponse({"error": f"Could not create MCP token: {exc}"}, status_code=400)


async def api_mcp_revoke_token(request):
    user = await run_in_threadpool(_get_authenticated_user, request)
    if not user:
        return JSONResponse({"error": "Sign in required."}, status_code=401)
    token_id = request.path_params["token_id"]
    revoked = await run_in_threadpool(AUTH_SERVICE.revoke_mcp_token, user["id"], token_id)
    if not revoked:
        return JSONResponse({"error": "MCP token not found."}, status_code=404)
    return JSONResponse({"revoked": True})


async def api_mcp_endpoint(request):
    import sys as _sys
    return await remote_mcp.handle_mcp_request(_sys.modules[__name__], request)


async def api_mcp_ticket_upload(request):
    import sys as _sys
    return await remote_mcp.handle_mcp_ticket_upload(_sys.modules[__name__], request)


async def api_mcp_export_download(request):
    import sys as _sys
    return await remote_mcp.handle_mcp_export_download(_sys.modules[__name__], request)


async def oauth_protected_resource_metadata(request):
    import sys as _sys
    return await mcp_oauth.handle_protected_resource_metadata(_sys.modules[__name__], request)


async def oauth_authorization_server_metadata(request):
    import sys as _sys
    return await mcp_oauth.handle_authorization_server_metadata(_sys.modules[__name__], request)


async def oauth_register_endpoint(request):
    import sys as _sys
    return await mcp_oauth.handle_register(_sys.modules[__name__], request)


async def oauth_authorize_endpoint(request):
    import sys as _sys
    return await mcp_oauth.handle_authorize(_sys.modules[__name__], request)


async def oauth_token_endpoint(request):
    import sys as _sys
    return await mcp_oauth.handle_token(_sys.modules[__name__], request)


routes = [
    Route("/", home, methods=["GET"]),
    Route("/verify-email", verify_email_redirect, methods=["GET"]),
    Route("/healthz", healthz, methods=["GET"]),
    Route("/robots.txt", robots_txt, methods=["GET"]),
    Route("/sitemap.xml", sitemap_xml, methods=["GET"]),
    Route("/api/health", health, methods=["GET"]),
    Route("/api/auth/status", api_auth_status, methods=["GET"]),
    Route("/api/auth/upload-token", api_auth_upload_token, methods=["GET"]),
    Route("/api/auth/register", api_auth_register, methods=["POST"]),
    Route("/api/auth/resend-verification", api_auth_resend_verification, methods=["POST"]),
    Route("/api/auth/verify", api_auth_verify, methods=["POST"]),
    Route("/api/auth/login", api_auth_login, methods=["POST"]),
    Route("/api/auth/forgot-password", api_auth_forgot_password, methods=["POST"]),
    Route("/api/auth/change-password", api_auth_change_password, methods=["POST"]),
    Route("/api/auth/logout", api_auth_logout, methods=["POST"]),
    Route("/api/history", api_history_list, methods=["GET"]),
    Route("/api/history/files/{file_id}", api_history_download_file, methods=["GET"]),
    Route("/api/history/tasks/{task_id}/bundle", api_history_download_bundle, methods=["GET"]),
    Route("/api/history/files/{file_id}", api_history_delete_file, methods=["DELETE"]),
    Route("/api/history/files/{file_id}/rename", api_history_rename_file, methods=["POST"]),
    Route("/api/history/files/{file_id}/lock", api_history_lock_file, methods=["POST"]),
    Route("/api/history/files/{file_id}/unlock", api_history_unlock_file, methods=["POST"]),
    Route("/api/history/tasks/{task_id}", api_history_delete_task, methods=["DELETE"]),
    Route("/api/share/link", api_share_create_link, methods=["POST"]),
    Route("/api/share/link/{share_id}", api_share_revoke_link, methods=["DELETE"]),
    Route("/api/share/email", api_share_email, methods=["POST"]),
    Route("/api/share/d/{token}", api_share_download, methods=["GET"]),
    Route("/api/share/v/{token}", api_vault_share_download, methods=["GET"]),
    Route("/api/vault/overview", api_vault_overview, methods=["GET"]),
    Route("/api/vault/folders", api_vault_create_folder, methods=["POST"]),
    Route("/api/vault/folders/{folder_id}", api_vault_update_folder, methods=["PATCH"]),
    Route("/api/vault/folders/{folder_id}", api_vault_delete_folder, methods=["DELETE"]),
    Route("/api/vault/files", api_vault_upload_files, methods=["POST"]),
    Route("/api/vault/files/from-retained", api_vault_from_retained, methods=["POST"]),
    Route("/api/vault/files/{file_id}", api_vault_download_file, methods=["GET"]),
    Route("/api/vault/files/{file_id}", api_vault_update_file, methods=["PATCH"]),
    Route("/api/vault/files/{file_id}", api_vault_delete_file, methods=["DELETE"]),
    Route("/api/vault/files/{file_id}/resort", api_vault_resort_file, methods=["POST"]),
    Route("/api/vault/files/{file_id}/summarize", api_vault_summarize_file, methods=["POST"]),
    Route("/api/vault/files/{file_id}/protect-pdf", api_vault_protect_pdf, methods=["POST"]),
    Route("/api/vault/files/{file_id}/lock", api_vault_lock_file, methods=["POST"]),
    Route("/api/vault/files/{file_id}/unlock", api_vault_unlock_file, methods=["POST"]),
    Route("/api/vault/files/{file_id}/qr", api_vault_qr_export, methods=["POST"]),
    Route("/api/vault/share/link", api_vault_share_create, methods=["POST"]),
    Route("/api/vault/share/link/{share_id}", api_vault_share_revoke, methods=["DELETE"]),
    Route("/api/vault/trash/empty", api_vault_empty_trash, methods=["POST"]),
    Route("/api/vault/duplicates/scan", api_vault_scan_duplicates, methods=["POST"]),
    Route("/api/vault/sort-events/{event_id}/undo", api_vault_undo_sort, methods=["POST"]),
    Route("/api/vault/zip", api_vault_zip, methods=["POST"]),
    Route("/api/vault/classify-local", api_vault_classify_local, methods=["POST"]),
    Route("/api/session", api_create_session, methods=["POST"]),
    Route("/api/session/ping", api_session_ping, methods=["POST"]),
    Route("/api/session/wipe", api_session_wipe, methods=["POST"]),
    Route("/api/session/files/rename", api_session_files_rename, methods=["POST"]),
    Route("/api/session/files/lock", api_session_files_lock, methods=["POST"]),
    Route("/api/session/files/unlock", api_session_files_unlock, methods=["POST"]),
    Route("/api/session/unlock-upload", api_session_unlock_upload, methods=["POST"]),
    WebSocketRoute("/api/ws/ticket", ws_ticket),
    Route("/api/convert", api_convert, methods=["POST"]),
    Route("/api/compress", api_compress, methods=["POST"]),
    Route("/api/expand", api_expand, methods=["POST"]),
    Route("/api/merge", api_merge, methods=["POST"]),
    Route("/api/scan-pdf", api_scan_pdf, methods=["POST"]),
    Route("/api/scanner-bridge/script", api_scanner_bridge_script, methods=["GET"]),
    Route("/api/scanner-bridge/launcher", api_scanner_bridge_launcher, methods=["GET"]),
    Route("/api/local-scanner/status", api_local_scanner_status, methods=["GET"]),
    Route("/api/local-scanner/devices", api_local_scanner_devices, methods=["GET"]),
    Route("/api/local-scanner/escl/probe", api_local_scanner_escl_probe, methods=["POST"]),
    Route("/api/local-scanner/scan", api_local_scanner_scan, methods=["POST"]),
    Route("/api/markdown", api_markdown, methods=["POST"]),
    Route("/api/download/{job_id}/{filename}", api_download, methods=["GET"]),
    Route("/api/mcp/tokens", api_mcp_list_tokens, methods=["GET"]),
    Route("/api/mcp/tokens", api_mcp_create_token, methods=["POST"]),
    Route("/api/mcp/tokens/{token_id}", api_mcp_revoke_token, methods=["DELETE"]),
    Route("/mcp", api_mcp_endpoint, methods=["GET", "POST", "DELETE", "OPTIONS"]),
    Route("/mcp-upload/{ticket}", api_mcp_ticket_upload, methods=["PUT", "POST", "OPTIONS"]),
    Route("/mcp-download/{token}/{filename}", api_mcp_export_download, methods=["GET", "HEAD", "OPTIONS"]),
    Route("/.well-known/oauth-protected-resource", oauth_protected_resource_metadata, methods=["GET", "OPTIONS"]),
    Route("/.well-known/oauth-protected-resource/mcp", oauth_protected_resource_metadata, methods=["GET", "OPTIONS"]),
    Route("/.well-known/oauth-authorization-server", oauth_authorization_server_metadata, methods=["GET", "OPTIONS"]),
    Route("/oauth/register", oauth_register_endpoint, methods=["POST", "OPTIONS"]),
    Route("/oauth/authorize", oauth_authorize_endpoint, methods=["GET", "POST"]),
    Route("/oauth/token", oauth_token_endpoint, methods=["POST", "OPTIONS"]),
    Mount("/static", app=StaticFiles(directory=str(STATIC_DIR)), name="static"),
]


def _extract_hostname(host_header: str) -> str:
    h = (host_header or "").strip().lower()
    if not h:
        return ""
    if h.startswith("["):
        end = h.find("]")
        return h[1:end] if end != -1 else h
    return h.split(":", 1)[0]


def _normalize_origin(origin: str) -> str:
    parsed = urllib.parse.urlparse((origin or "").strip())
    if not parsed.scheme or not parsed.netloc:
        return ""
    return f"{parsed.scheme.lower()}://{parsed.netloc.lower()}"


def _is_allowed_external_origin(origin: str) -> bool:
    norm = _normalize_origin(origin)
    if not norm:
        return False
    if norm in _ALLOWED_ORIGINS:
        return True
    return any(pat.match(norm) for pat in _ALLOWED_ORIGIN_PATTERNS)


def _is_same_or_allowed_origin(origin: str, host_hdr: str) -> bool:
    parsed = urllib.parse.urlparse((origin or "").strip())
    if parsed.netloc.lower() and parsed.netloc.lower() == host_hdr.strip().lower():
        return True
    return _is_allowed_external_origin(origin)


def _is_direct_cors_path(path: str) -> bool:
    return any(path == p or path.startswith(p) for p in _DIRECT_CORS_PREFIXES)


def _apply_cors_headers(response: Response, origin: str) -> None:
    norm = _normalize_origin(origin)
    if not norm:
        return
    response.headers["Access-Control-Allow-Origin"] = norm
    response.headers["Access-Control-Allow-Methods"] = "GET, POST, OPTIONS"
    response.headers["Access-Control-Allow-Headers"] = (
        "Content-Type, X-Requested-With, X-Session-Id, X-Session-Token, X-Upload-Auth"
    )
    response.headers["Access-Control-Expose-Headers"] = "Content-Disposition, X-Unlocked-Filename"
    response.headers["Access-Control-Max-Age"] = "600"
    response.headers["Vary"] = "Origin"
    response.headers["Cross-Origin-Resource-Policy"] = "cross-origin"


class _SecurityMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request, call_next):
        path = request.url.path
        if path == "/healthz" and request.method == "GET":
            return await call_next(request)

        host_hdr = request.headers.get("host", "")
        hostname = _extract_hostname(host_hdr)
        if hostname not in _ALLOWED_HOSTNAMES:
            return JSONResponse({"error": "Blocked untrusted Host header."}, status_code=403)

        if path.startswith("/mcp-upload/") or path.startswith("/mcp-download/") or path in (
            "/mcp",
            "/.well-known/oauth-protected-resource",
            "/.well-known/oauth-protected-resource/mcp",
            "/.well-known/oauth-authorization-server",
            "/oauth/register",
            "/oauth/authorize",
            "/oauth/token",
        ):
            return await call_next(request)

        origin = request.headers.get("origin", "").strip()
        is_direct_cors = _is_direct_cors_path(path)
        allowed_ext_origin = bool(origin and _is_allowed_external_origin(origin))

        if request.method == "OPTIONS" and is_direct_cors:
            if not allowed_ext_origin:
                return JSONResponse({"error": "Cross-origin preflight blocked."}, status_code=403)
            preflight = Response(status_code=204)
            _apply_cors_headers(preflight, origin)
            return preflight

        if path.startswith("/api/") and not (
            (path.startswith("/api/share/d/") or path.startswith("/api/share/v/")) and request.method == "GET"
        ):
            sec_fetch = request.headers.get("sec-fetch-site", "").strip().lower()
            if sec_fetch and sec_fetch != "same-origin":
                if not (is_direct_cors and allowed_ext_origin):
                    return JSONResponse({"error": "Cross-site API request blocked."}, status_code=403)

            if origin:
                if not _is_same_or_allowed_origin(origin, host_hdr):
                    return JSONResponse({"error": "Cross-origin API request blocked."}, status_code=403)
            else:
                referer = request.headers.get("referer", "").strip()
                if referer and not _is_same_or_allowed_origin(referer, host_hdr):
                    return JSONResponse({"error": "Cross-site Referer blocked."}, status_code=403)

            if path != "/api/session/wipe":
                if request.headers.get("x-requested-with", "") != "LocalFileStudio":
                    return JSONResponse({"error": "Missing required client header."}, status_code=403)

        response = await call_next(request)
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Cross-Origin-Opener-Policy"] = "same-origin"
        response.headers["Cross-Origin-Resource-Policy"] = "same-origin"
        if is_direct_cors and allowed_ext_origin:
            _apply_cors_headers(response, origin)
        response.headers["Permissions-Policy"] = "camera=(self), microphone=(), geolocation=(self), web-share=(self), clipboard-write=(self), usb=(self), bluetooth=(self), serial=(self)"
        response.headers["Content-Security-Policy"] = (
            f"default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' blob: data:; "
            f"media-src 'self' blob:; frame-src 'self' blob:; "
            f"connect-src 'self' ws://{host_hdr} wss://{host_hdr} http://127.0.0.1:8766 http://localhost:8766; object-src 'none'; "
            "base-uri 'self'; form-action 'self'; frame-ancestors 'none'"
        )
        proto = request.headers.get("x-forwarded-proto", "").lower() if TRUST_PROXY_IP else request.url.scheme
        if proto == "https":
            response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
        if path == "/" or path.startswith("/static/") or path.startswith("/api/"):
            response.headers["Cache-Control"] = "no-store, no-cache, must-revalidate, max-age=0"
            response.headers["Pragma"] = "no-cache"
        return response


@asynccontextmanager
async def _lifespan(app_instance):
    wipe_all_jobs_on_disk()
    _REAPER_STOP.clear()

    def _warmup_db() -> None:
        if _REAPER_STOP.is_set():
            return
        t0 = time.perf_counter()
        try:
            DB.init_schema()
            AUTH_SERVICE.purge_expired()
            print(f"[STARTUP] Database warmup finished in {(time.perf_counter() - t0) * 1000.0:.1f}ms", flush=True)
        except Exception as exc:
            print(f"[WARN] Database startup init skipped/deferred: {exc}", flush=True)

    if DB.backend == "postgres":
        # Non-blocking warmup so /healthz and /api/health respond immediately on cold boot
        threading.Thread(target=_warmup_db, name="db-warmup", daemon=True).start()
    else:
        _warmup_db()

    reaper = threading.Thread(target=_reaper_loop, name="session-reaper", daemon=True)
    reaper.start()
    try:
        yield
    finally:
        _REAPER_STOP.set()
        with _SESSIONS_LOCK:
            sids = list(_SESSIONS.keys())
        for sid in sids:
            wipe_session(sid)
        wipe_all_jobs_on_disk()
        if DB.backend == "postgres" and hasattr(DB, "close_pool"):
            DB.close_pool()


app = Starlette(debug=False, routes=routes, lifespan=_lifespan)
app.add_middleware(_SecurityMiddleware)


def find_available_port(host: str, preferred: int = 8765) -> int:
    for port in range(preferred, preferred + 20):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            if s.connect_ex(("127.0.0.1", port)) != 0:
                return port
    return preferred


def get_lan_ipv4_addresses() -> list[str]:
    ips: list[str] = []
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect(("10.255.255.255", 1))
            primary = s.getsockname()[0]
            if primary and not primary.startswith("127."):
                ips.append(primary)
    except OSError:
        pass
    try:
        for info in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET):
            addr = info[4][0]
            if addr and not addr.startswith("127.") and addr not in ips:
                ips.append(addr)
    except OSError:
        pass
    return ips


if __name__ == "__main__":
    import sys
    import webbrowser

    if sys.stdout is None or sys.stderr is None:
        log_f = open(APP_DIR / "server.log", "a", encoding="utf-8", buffering=1)
        if sys.stdout is None:
            sys.stdout = log_f
        if sys.stderr is None:
            sys.stderr = log_f

    parser = argparse.ArgumentParser(description="Local Offline File Converter & Compressor")
    parser.add_argument("--host", default="127.0.0.1", help="Bind host (127.0.0.1 for local-only, 0.0.0.0 for LAN)")
    parser.add_argument("--port", type=int, default=0, help="Port (0 auto-selects starting from 8765)")
    parser.add_argument("--open-browser", action="store_true", help="Open the local UI automatically in default browser")
    args = parser.parse_args()

    chosen_port = args.port if args.port > 0 else find_available_port(args.host, 8765)
    url = f"http://127.0.0.1:{chosen_port}"
    print(f"LOCAL FILE CONVERTER RUNNING AT {url} (OFFLINE MODE)", flush=True)
    if args.host == "0.0.0.0":
        lan_ips = get_lan_ipv4_addresses()
        _ALLOWED_HOSTNAMES.update(ip.lower() for ip in lan_ips)
        if lan_ips:
            primary_url = f"http://{lan_ips[0]}:{chosen_port}"
            print("LAN LINKS (for phone / other devices on same Wi-Fi):", flush=True)
            for ip in lan_ips:
                print(f"  -> http://{ip}:{chosen_port}", flush=True)
            try:
                (APP_DIR / "Phone-Link.txt").write_text(primary_url + "\n", encoding="utf-8")
                (APP_DIR / "Phone-Link.url").write_text(f"[InternetShortcut]\nURL={primary_url}\n", encoding="utf-8")
            except OSError:
                pass
    if args.open_browser:
        threading.Timer(1.2, lambda: webbrowser.open(url)).start()
    uvicorn.run(
        app,
        host=args.host,
        port=chosen_port,
        log_level="warning",
        access_log=False,
        server_header=False,
        use_colors=False,
    )
