from __future__ import annotations

import io
import math
import re
import struct
import time
import zipfile
import zlib
from pathlib import Path
from typing import Any

import pymupdf
from PIL import Image, ImageEnhance, ImageOps, ImageSequence

from lfc_core.config import (
    _XML_CTRL_RE,
    MAX_EXPAND_IMG_DIM,
    MAX_EXPAND_IMG_PIXELS,
    MAX_SCAN_PAGES,
    MAX_SCAN_PDF_RENDER_EDGE,
    SCAN_IMPORT_EXTS,
)
from lfc_core.naming import sanitize_filename


_EXTRA_XML_BAD_RE = re.compile(r"[\ud800-\udfff\ufffe\uffff]")


def strip_xml_invalid(text: str) -> str:
    return _EXTRA_XML_BAD_RE.sub("", _XML_CTRL_RE.sub("", text or ""))


def _rescale_high_bit_to_l(im: Image.Image) -> Image.Image:
    if im.mode == "I;16":
        return im.point(lambda x: min(255, max(0, x >> 8))).convert("L")
    if im.mode in ("I", "F"):
        extrema = im.getextrema()
        if isinstance(extrema, tuple) and len(extrema) == 2 and extrema[1] > extrema[0]:
            lo, hi = float(extrema[0]), float(extrema[1])
            scale = 255.0 / (hi - lo)
            return im.point(lambda x: int(round((x - lo) * scale))).convert("L")
        return im.convert("L")
    return im


def open_image_normalized(path: Path) -> Image.Image:
    with Image.open(path) as im:
        normalized = ImageOps.exif_transpose(im)
        normalized.load()
        return normalized


def save_image_as_format(im: Image.Image, out_path: Path, fmt: str, quality: int = 92) -> None:
    fmt_lower = fmt.lower()
    if fmt_lower in {"jpg", "jpeg"}:
        if im.mode in ("I;16", "I", "F"):
            rgb = _rescale_high_bit_to_l(im).convert("RGB")
        elif im.mode in ("RGBA", "LA") or (im.mode == "P" and "transparency" in im.info):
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
        if im.mode in ("I;16", "I", "F"):
            out_im = _rescale_high_bit_to_l(im).convert("RGB")
        elif im.mode == "P" and "transparency" in im.info:
            out_im = im.convert("RGBA")
        elif im.mode == "P" and "transparency" not in im.info:
            out_im = im.convert("RGB")
        elif im.mode not in ("RGB", "RGBA", "L", "LA"):
            out_im = im.convert("RGBA" if "A" in im.getbands() else "RGB")
        else:
            out_im = im
        out_im.save(out_path, format="PNG", optimize=True)
    else:
        raise ValueError(f"Unsupported image output format: {fmt}")


def compute_pdf_page_rect(
    w_px: int,
    h_px: int,
    page_size: str,
    *,
    margin: float = 24.0,
    footer_space: float = 0.0,
    fit_dpi: float = 96.0,
    clamp_min: bool = True,
) -> tuple[float, float, pymupdf.Rect]:
    ps = (page_size or "fit").strip().lower()
    if ps in {"a4", "letter"}:
        base_w, base_h = (612.0, 792.0) if ps == "letter" else (595.28, 841.89)
        pw, ph = (base_h, base_w) if w_px > h_px else (base_w, base_h)
        avail_w = max(1.0, pw - margin * 2.0)
        avail_h = max(1.0, ph - margin * 2.0 - footer_space)
        scale = min(avail_w / max(1, w_px), avail_h / max(1, h_px))
        rw, rh = w_px * scale, h_px * scale
        x0 = (pw - rw) / 2.0
        y0 = (margin + (avail_h - rh) / 2.0) if footer_space > 0 else ((ph - rh) / 2.0)
        return pw, ph, pymupdf.Rect(x0, y0, x0 + rw, y0 + rh)
    pw = float(w_px) * 72.0 / fit_dpi
    ph = float(h_px) * 72.0 / fit_dpi
    if clamp_min:
        pw = max(72.0, pw)
        ph = max(72.0, ph)
    return pw, ph + footer_space, pymupdf.Rect(0, 0, pw, ph)


def images_to_pdf(image_paths: list[Path], out_pdf: Path, page_size: str = "fit") -> None:
    doc = pymupdf.open()
    try:
        for img_path in image_paths:
            with open_image_normalized(img_path) as im:
                buf = io.BytesIO()
                if im.mode in ("RGBA", "LA") or (im.mode == "P" and "transparency" in im.info):
                    rgba = im.convert("RGBA")
                    bg = Image.new("RGB", rgba.size, (255, 255, 255))
                    bg.paste(rgba, mask=rgba.split()[3])
                    bg.save(buf, format="PNG", optimize=True)
                else:
                    im.convert("RGB").save(buf, format="PNG", optimize=True)
                img_bytes = buf.getvalue()
                w_px, h_px = im.size

            pw, ph, rect = compute_pdf_page_rect(
                w_px, h_px, page_size, margin=24.0, fit_dpi=96.0, clamp_min=True
            )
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
        if doc.is_encrypted:
            raise ValueError("Password-protected PDFs cannot be converted to images; please unlock first.")
        total = len(doc)
        if total == 0:
            raise ValueError("PDF contains zero pages.")
        zoom = dpi / 72.0
        matrix = pymupdf.Matrix(zoom, zoom)
        for idx, page in enumerate(doc, start=1):
            rect = page.rect
            longest_pt = max(rect.width, rect.height, 1.0)
            zoom = min(dpi / 72.0, float(MAX_EXPAND_IMG_DIM) / longest_pt)
            matrix = pymupdf.Matrix(zoom, zoom)
            pix = page.get_pixmap(matrix=matrix, alpha=False)
            im = Image.frombytes("RGB", (pix.width, pix.height), pix.samples)
            pix = None
            try:
                suffix = f"_page_{idx:03d}" if total > 1 else ""
                out_path = out_dir / f"{base_stem}{suffix}.{ext}"
                save_image_as_format(im, out_path, ext, quality=92)
                outputs.append(out_path)
            finally:
                im.close()
    finally:
        doc.close()
    return outputs


def compress_image_bytes(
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
        if im.mode in ("I;16", "I", "F"):
            rgb = _rescale_high_bit_to_l(im).convert("RGB")
        elif im.mode in ("RGBA", "LA") or (im.mode == "P" and "transparency" in im.info):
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


def compress_docx_zip(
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
    with zipfile.ZipFile(src_docx, "r") as zin, zipfile.ZipFile(
        out_docx, "w", zipfile.ZIP_DEFLATED, compresslevel=compress_level
    ) as zout:
        for item in zin.infolist():
            data = zin.read(item.filename)
            if item.filename.startswith("word/media/") and item.filename.lower().endswith((".png", ".jpg", ".jpeg")):
                m_ext = Path(item.filename).suffix.lower().lstrip(".")
                try:
                    c_data = compress_image_bytes(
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


def pad_jpeg_bytes_exact(jpg_bytes: bytes, target_bytes: int) -> bytes:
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


def pad_png_bytes_exact(png_bytes: bytes, target_bytes: int) -> bytes:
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


def pad_pdf_bytes_exact(pdf_bytes: bytes, target_bytes: int) -> bytes:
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


def upscale_image_obj(im: Image.Image, scale: float) -> Image.Image:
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


def encode_jpeg_bytes(im: Image.Image, quality: int, subsampling: int = 0, optimize: bool = False) -> bytes:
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


def encode_png_bytes(im: Image.Image, compress_level: int = 6, optimize: bool = False) -> bytes:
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


def apply_scan_filter(im: Image.Image, filter_mode: str) -> Image.Image:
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


def append_scan_image_page(
    pdf: pymupdf.Document,
    raw_im: Image.Image,
    page_size: str,
    filter_mode: str,
    quality: int,
    deg: int,
    stamp_text: str,
    location_label: str,
) -> None:
    im = apply_scan_filter(raw_im, filter_mode)
    if deg in (90, 180, 270):
        im = im.rotate(-deg, expand=True)

    buf = io.BytesIO()
    if filter_mode == "bw":
        bw_im = im.convert("1")
        bw_im.save(buf, format="PNG", optimize=True)
        bw_im.close()
    else:
        im.save(buf, format="JPEG", quality=quality, optimize=True)
    img_bytes = buf.getvalue()
    w_px, h_px = im.size
    im.close()

    ps = (page_size or "fit").strip().lower()
    if ps not in {"fit", "a4", "letter"}:
        ps = "fit"
    footer_sp = (16.0 if ps in {"a4", "letter"} else 18.0) if location_label else 0.0
    pw, ph, rect = compute_pdf_page_rect(
        w_px, h_px, ps, margin=20.0, footer_space=footer_sp, fit_dpi=150.0, clamp_min=False
    )
    page = pdf.new_page(width=pw, height=ph)
    page.insert_image(rect, stream=img_bytes)

    if location_label:
        footer = f"Scanned {stamp_text}  ·  Location: {location_label}"
        page.insert_text(
            pymupdf.Point(16, page.rect.height - 6),
            footer[:140],
            fontsize=7.2,
            color=(0.38, 0.43, 0.40),
        )


def scan_pages_to_pdf_sync(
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
    safe_raw = sanitize_filename(output_stem)
    p_stem = Path(safe_raw)
    base_name = p_stem.stem if p_stem.suffix.lower() in (SCAN_IMPORT_EXTS | {".pdf"}) else safe_raw
    safe_stem = base_name.strip(" ._-") or "scanned_document"
    out_name = f"{safe_stem}.pdf"
    out_path = out_dir / out_name

    pdf = pymupdf.open()
    total_orig = 0
    page_count = 0
    stamp_text = time.strftime("%Y-%m-%d %H:%M", time.localtime())
    per_page_rot = len(rotations) > len(saved)

    def _rot_for(file_idx: int, cur_page_idx: int) -> int:
        if per_page_rot:
            return rotations[cur_page_idx] % 360 if cur_page_idx < len(rotations) else 0
        return rotations[file_idx] % 360 if file_idx < len(rotations) else 0

    try:
        for idx, src_path in enumerate(saved):
            orig_name = src_path.name
            ext = src_path.suffix.lower()
            if ext not in SCAN_IMPORT_EXTS:
                raise ValueError(
                    f"Unsupported scan page '{orig_name}'. Allowed: jpg, jpeg, png, tif, tiff, bmp, webp, pdf."
                )
            total_orig += src_path.stat().st_size

            if ext == ".pdf":
                src_pdf = pymupdf.open(str(src_path))
                try:
                    if src_pdf.is_encrypted:
                        raise ValueError(
                            f"Password-protected PDF '{orig_name}' cannot be imported into Scan to PDF; please unlock first."
                        )
                    for pno in range(len(src_pdf)):
                        if page_count >= MAX_SCAN_PAGES:
                            raise ValueError(f"Too many scanned pages in one PDF (maximum {MAX_SCAN_PAGES}).")
                        sp = src_pdf[pno]
                        rect = sp.rect
                        longest_pt = max(rect.width, rect.height, 1.0)
                        scale = min(200.0 / 72.0, float(MAX_SCAN_PDF_RENDER_EDGE) / longest_pt)
                        pix = sp.get_pixmap(matrix=pymupdf.Matrix(scale, scale), alpha=False)
                        raw_im = Image.frombytes("RGB", [pix.width, pix.height], pix.samples)
                        pix = None
                        try:
                            append_scan_image_page(
                                pdf, raw_im, page_size, filter_mode, quality, _rot_for(idx, page_count), stamp_text, location_label
                            )
                        finally:
                            raw_im.close()
                        page_count += 1
                finally:
                    src_pdf.close()
            elif ext in (".tif", ".tiff"):
                with Image.open(src_path) as raw_im:
                    for frame in ImageSequence.Iterator(raw_im):
                        if page_count >= MAX_SCAN_PAGES:
                            raise ValueError(f"Too many scanned pages in one PDF (maximum {MAX_SCAN_PAGES}).")
                        frame_copy = frame.copy()
                        try:
                            append_scan_image_page(
                                pdf, frame_copy, page_size, filter_mode, quality, _rot_for(idx, page_count), stamp_text, location_label
                            )
                        finally:
                            frame_copy.close()
                        page_count += 1
            else:
                if page_count >= MAX_SCAN_PAGES:
                    raise ValueError(f"Too many scanned pages in one PDF (maximum {MAX_SCAN_PAGES}).")
                with Image.open(src_path) as raw_im:
                    append_scan_image_page(
                        pdf, raw_im, page_size, filter_mode, quality, _rot_for(idx, page_count), stamp_text, location_label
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
    note_parts = [
        f"{page_count} scanned page{'s' if page_count != 1 else ''}",
        filter_mode.upper() if filter_mode == "bw" else filter_mode.title(),
    ]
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
