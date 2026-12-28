from __future__ import annotations

import io
import math
import shutil
import zipfile
from pathlib import Path
from typing import Any

import pymupdf
from PIL import Image, ImageOps

from lfc_core.config import (
    DOC_FORMATS,
    IMAGE_FORMATS,
    MAX_EXPAND_BYTES,
    MAX_EXPAND_IMG_DIM,
    MAX_EXPAND_IMG_PIXELS,
    runtime,
)
from lfc_core.imaging import (
    compress_docx_zip,
    compress_image_bytes,
    compute_pdf_page_rect,
    encode_jpeg_bytes,
    encode_png_bytes,
    images_to_pdf,
    open_image_normalized,
    pad_jpeg_bytes_exact,
    pad_pdf_bytes_exact,
    pad_png_bytes_exact,
    pdf_to_images,
    save_image_as_format,
    upscale_image_obj,
)
from lfc_core.naming import fmt_kb, make_zip
from lfc_core.office import (
    build_docx_exact_size,
    build_docx_from_images,
    build_docx_from_pdf,
    expand_doc_via_word,
    images_to_word,
    libreoffice_convert,
    merge_docx_files,
    pdf_to_word,
    run_word_com,
    word_to_word_or_pdf,
)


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
        return orig_size, orig_size, f"Already under target ({fmt_kb(target_bytes)})"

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
                if len(resized_cache) >= 3:
                    for old_k in list(resized_cache.keys()):
                        if old_k != 0:
                            old_im = resized_cache.pop(old_k)
                            old_im.close()
                            break
                sc = scales[idx]
                resized_cache[idx] = base_im.resize(
                    (max(32, int(round(w * sc))), max(32, int(round(h * sc)))), Image.Resampling.LANCZOS
                )
            return resized_cache[idx]

        try:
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
                return orig_size, len(best_fit), f"Hit target <= {fmt_kb(target_bytes)} (q={best_q}, {dim_note})"

            opt_min = encode_jpg(get_scaled(len(scales) - 1), 20, optimize=True)
            if len(opt_min) < len(best_overall):
                best_overall = opt_min
            chosen = best_overall if len(best_overall) < orig_size else raw
            out_path.write_bytes(chosen)
            return orig_size, len(chosen), f"Reached smallest possible JPEG ({fmt_kb(len(chosen))}) for target {fmt_kb(target_bytes)}"
        finally:
            for k_im, cached_im in list(resized_cache.items()):
                if k_im != 0:
                    cached_im.close()
            resized_cache.clear()
            base_im.close()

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
            return orig_size, len(chosen), f"Lossless hit target <= {fmt_kb(target_bytes)}"

        w, h = base_im.size
        scales = [1.0, 0.82, 0.68, 0.54, 0.42, 0.30, 0.22, 0.15, 0.10, 0.06]
        col_tiers = [256, 128, 64, 32, 16]
        resized_cache_png: dict[int, Image.Image] = {0: base_im}

        def get_png_scaled(idx: int) -> Image.Image:
            if idx not in resized_cache_png:
                if len(resized_cache_png) >= 3:
                    for old_k in list(resized_cache_png.keys()):
                        if old_k != 0:
                            old_im = resized_cache_png.pop(old_k)
                            old_im.close()
                            break
                sc = scales[idx]
                resized_cache_png[idx] = base_im.resize(
                    (max(32, int(round(w * sc))), max(32, int(round(h * sc)))), Image.Resampling.LANCZOS
                )
            return resized_cache_png[idx]

        try:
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
                return orig_size, len(best_fit), f"Hit target <= {fmt_kb(target_bytes)} ({best_cols} colors, {dim_note})"

            opt_min = encode_png(get_png_scaled(len(scales) - 1), 16, fast=False)
            best_overall = opt_min if len(opt_min) < len(smallest_fast) else smallest_fast
            if len(raw) < len(best_overall):
                best_overall = raw
            out_path.write_bytes(best_overall)
            return orig_size, len(best_overall), f"Reached smallest possible PNG ({fmt_kb(len(best_overall))}) for target {fmt_kb(target_bytes)}"
        finally:
            for k_im, cached_im in list(resized_cache_png.items()):
                if k_im != 0:
                    cached_im.close()
            resized_cache_png.clear()
            base_im.close()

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
            fin_p: Path | None = None
            try:
                fin_sz, fin_p = run_pdf_rewrite(th, dt, q, "rw_fin", finalize=True)
                if fin_sz <= target_bytes and fin_sz <= chosen_sz:
                    chosen_p = fin_p
                    chosen_sz = fin_sz
                else:
                    _cleanup_path(fin_p)
                    fin_p = None
            except Exception:
                fin_p = None
            shutil.copy2(chosen_p, out_path)
            if fin_p is not None and fin_p != fit_t_path:
                _cleanup_path(fin_p)
            _cleanup_path(fit_t_path)
            _cleanup_path(best_path)
            return orig_size, chosen_sz, f"Hit target <= {fmt_kb(target_bytes)} (q={q}, {dt} DPI, text preserved)"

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
                    return orig_size, final_sz, f"Hit target <= {fmt_kb(target_bytes)} (text preserved)"
                return (
                    orig_size,
                    final_sz,
                    f"Preserved crisp selectable text ({fmt_kb(final_sz)} minimum without rasterizing fonts; "
                    f"target {fmt_kb(target_bytes)} requires allow_rasterize=true)",
                )
            shutil.copy2(src_path, out_path)
            return orig_size, orig_size, f"Preserved crisp selectable text (structural minimum {fmt_kb(orig_size)})"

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
            return orig_size, final_r_sz, f"Hit target <= {fmt_kb(target_bytes)} (rasterized {rdpi} DPI, q={rq})"

        if best_path is not None and best_size < orig_size:
            shutil.copy2(best_path, out_path)
            final_sz = best_size
            rm_p = best_path
            best_path = None
            _cleanup_path(rm_p)
            return orig_size, final_sz, f"Closest readable PDF ({fmt_kb(final_sz)}) — readable floor above {fmt_kb(target_bytes)}"
        shutil.copy2(src_path, out_path)
        return orig_size, orig_size, f"Already at PDF structural minimum ({fmt_kb(orig_size)})"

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
            sz = compress_docx_zip(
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
                return orig_size, fit_dx_file.stat().st_size, f"Hit target <= {fmt_kb(target_bytes)} (max {dim}px, q={q})"
            if best_dx_file is not None and best_dx_size < orig_size:
                shutil.copy2(best_dx_file, out_path)
                return orig_size, best_dx_size, f"Closest achievable DOCX ({fmt_kb(best_dx_size)}) for target {fmt_kb(target_bytes)}"
            shutil.copy2(src_path, out_path)
            return orig_size, orig_size, f"Already at DOCX structural minimum ({fmt_kb(orig_size)})"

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
                return orig_size, doc_sz, f"Hit target <= {fmt_kb(target_bytes)} (max {dim}px, q={q})"

        if best_doc_file is not None and best_doc_size < orig_size:
            shutil.copy2(best_doc_file, out_path)
            return orig_size, best_doc_size, f"Closest achievable DOC ({fmt_kb(best_doc_size)}) for target {fmt_kb(target_bytes)}"
        shutil.copy2(src_path, out_path)
        return orig_size, orig_size, f"Already at DOC structural minimum ({fmt_kb(orig_size)})"

    raise ValueError(f"Unsupported compression format: .{ext}")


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
        return orig_size, orig_size, f"Already exact target size ({fmt_kb(target_bytes)})"

    work_src = src_path
    shrunk_first = False
    if orig_size > target_bytes:
        if match_mode == "at_least":
            shutil.copy2(src_path, out_path)
            return orig_size, orig_size, f"Already >= {fmt_kb(target_bytes)} (kept original)"
        if not shrink_if_larger:
            shutil.copy2(src_path, out_path)
            return (
                orig_size,
                orig_size,
                f"Already larger than {fmt_kb(target_bytes)} (kept original — enable 'Fit even if larger' to shrink)",
            )
        shrunk_tmp = tmp_dir / f"_{src_path.stem}_pre_shrink{src_path.suffix.lower()}"
        _, shrunk_sz, shrink_note = compress_to_target_size(src_path, shrunk_tmp, target_bytes, work_dir=tmp_dir)
        if shrunk_sz == target_bytes:
            shutil.copy2(shrunk_tmp, out_path)
            return orig_size, shrunk_sz, f"Shrunk to exact {fmt_kb(target_bytes)}"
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
            b_1x = encode_jpeg_bytes(base_im, 92, subsampling=0, optimize=False)
            if len(b_1x) <= target_bytes - 4:
                best_cand = b_1x
                for _ in range(8):
                    mid_s = (lo_s + hi_s) / 2.0
                    up_im = upscale_image_obj(base_im, mid_s)
                    trial = encode_jpeg_bytes(up_im, 92, subsampling=0, optimize=False)
                    if len(trial) <= target_bytes - 4:
                        best_s = mid_s
                        best_cand = trial
                        cand_desc = f"{up_im.size[0]}x{up_im.size[1]}"
                        lo_s = mid_s
                    else:
                        hi_s = mid_s
                up_best = upscale_image_obj(base_im, best_s)
                lo_q, hi_q = 92, 100
                while lo_q <= hi_q:
                    mid_q = (lo_q + hi_q) // 2
                    trial_q = encode_jpeg_bytes(up_best, mid_q, subsampling=0, optimize=False)
                    if len(trial_q) <= target_bytes - 4 or len(trial_q) == target_bytes:
                        best_cand = trial_q
                        cand_desc = f"{up_best.size[0]}x{up_best.size[1]}, q={mid_q}"
                        lo_q = mid_q + 1
                    else:
                        hi_q = mid_q - 1

            if match_mode == "at_least" and (best_cand is None or len(best_cand) < target_bytes):
                for mult_try in (1.15, 1.35, 1.6, 2.0):
                    cand_s = min(max_scale, (best_s if best_cand else 1.5) * mult_try)
                    up_im = upscale_image_obj(base_im, cand_s)
                    try:
                        for q_try in (96, 98, 100):
                            t_at = encode_jpeg_bytes(up_im, q_try, subsampling=0, optimize=False)
                            if len(t_at) >= target_bytes:
                                out_path.write_bytes(t_at)
                                return orig_size, len(t_at), f"{prefix_note}Upscaled >= {fmt_kb(target_bytes)} ({up_im.size[0]}x{up_im.size[1]}, q={q_try})"
                    finally:
                        up_im.close()
                    if cand_s >= max_scale:
                        break

        if best_cand is None:
            for q_try, subs, opt in (
                (100, 0, False),
                (98, 0, False),
                (95, 0, False),
                (92, 0, True),
                (88, 2, True),
                (82, 2, True),
            ):
                t_b = encode_jpeg_bytes(base_im, q_try, subsampling=subs, optimize=opt)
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
                    t_b = encode_jpeg_bytes(base_im, mid_q, subsampling=2, optimize=True)
                    if len(t_b) <= target_bytes - 4:
                        best_cand = t_b
                        cand_desc = f"original dims, q={mid_q}"
                        lo_q = mid_q + 1
                    else:
                        hi_q = mid_q - 1
            if best_cand is None:
                for sc_try in (0.94, 0.85, 0.72, 0.58, 0.44):
                    tiny_im = base_im.resize(
                        (max(16, int(round(w * sc_try))), max(16, int(round(h * sc_try)))),
                        Image.Resampling.LANCZOS,
                    )
                    for qt in (85, 60, 35, 20):
                        t_cand = encode_jpeg_bytes(tiny_im, qt, subsampling=2, optimize=True)
                        if len(t_cand) == target_bytes or len(t_cand) <= target_bytes - 4:
                            best_cand = t_cand
                            cand_desc = f"{tiny_im.size[0]}x{tiny_im.size[1]}"
                            break
                    tiny_im.close()
                    if best_cand is not None:
                        break
            if best_cand is None:
                raise ValueError("JPEG is structurally too close to target size to adjust.")

        out_bytes = pad_jpeg_bytes_exact(best_cand, target_bytes)
        out_path.write_bytes(out_bytes)
        return orig_size, len(out_bytes), f"{prefix_note}Exact {fmt_kb(target_bytes)} ({cand_desc})"

    if ext == "png":
        raw = work_src.read_bytes()
        with Image.open(io.BytesIO(raw)) as raw_im:
            base_im = ImageOps.exif_transpose(raw_im)
            base_im.load()

        w, h = base_im.size
        max_s_dim = MAX_EXPAND_IMG_DIM / max(w, h)
        max_s_pix = math.sqrt(MAX_EXPAND_IMG_PIXELS / max(w * h, 1))
        max_scale = max(1.0, min(8.0, max_s_dim, max_s_pix))

        best_cand = None
        cand_desc = "original dims"

        if not preserve_dims and max_scale > 1.02:
            b_1x_c6 = encode_png_bytes(base_im, compress_level=6, optimize=False)
            if len(b_1x_c6) <= target_bytes - 14:
                lo_s, hi_s = 1.0, max_scale
                best_s = 1.0
                best_cand = b_1x_c6
                for _ in range(8):
                    mid_s = (lo_s + hi_s) / 2.0
                    up_im = upscale_image_obj(base_im, mid_s)
                    trial = encode_png_bytes(up_im, compress_level=6, optimize=False)
                    if len(trial) <= target_bytes - 14:
                        best_s = mid_s
                        best_cand = trial
                        cand_desc = f"{up_im.size[0]}x{up_im.size[1]}"
                        lo_s = mid_s
                    else:
                        hi_s = mid_s
                up_best = upscale_image_obj(base_im, best_s)
                for cl in (0, 1, 2, 4, 6):
                    trial_c = encode_png_bytes(up_best, compress_level=cl, optimize=False)
                    if len(trial_c) == target_bytes or len(trial_c) <= target_bytes - 14:
                        if len(trial_c) > len(best_cand):
                            best_cand = trial_c
                            cand_desc = f"{up_best.size[0]}x{up_best.size[1]}, level={cl}"
                        break

                if match_mode == "at_least" and len(best_cand) < target_bytes:
                    t_c0 = encode_png_bytes(up_best, compress_level=0, optimize=False)
                    if len(t_c0) >= target_bytes:
                        out_path.write_bytes(t_c0)
                        return orig_size, len(t_c0), f"{prefix_note}Upscaled >= {fmt_kb(target_bytes)} ({up_best.size[0]}x{up_best.size[1]})"

        if best_cand is None:
            for cl, opt in ((0, False), (1, False), (3, False), (6, False), (9, True)):
                t_b = encode_png_bytes(base_im, compress_level=cl, optimize=opt)
                if len(t_b) == target_bytes or len(t_b) <= target_bytes - 14:
                    best_cand = t_b
                    cand_desc = f"original dims, level={cl}"
                    break
            if best_cand is None and raw[:8] == b"\x89PNG\r\n\x1a\n" and len(raw) <= target_bytes - 14:
                best_cand = raw
                cand_desc = "original quality preserved"
            if best_cand is None:
                q_im = base_im.convert("RGBA" if "A" in base_im.getbands() else "RGB").quantize(colors=256)
                t_q = encode_png_bytes(q_im, compress_level=9, optimize=True)
                if len(t_q) <= target_bytes - 14:
                    best_cand = t_q
                    cand_desc = "original dims (indexed)"
                else:
                    for sc_try in (0.94, 0.84, 0.72, 0.58, 0.44, 0.30):
                        tiny_im = base_im.resize(
                            (max(16, int(round(w * sc_try))), max(16, int(round(h * sc_try)))),
                            Image.Resampling.LANCZOS,
                        )
                        t_cand = encode_png_bytes(tiny_im, compress_level=9, optimize=True)
                        if len(t_cand) > target_bytes - 14 and len(t_cand) != target_bytes:
                            q_tiny = tiny_im.convert("RGBA" if "A" in tiny_im.getbands() else "RGB").quantize(colors=64)
                            t_cand = encode_png_bytes(q_tiny, compress_level=9, optimize=True)
                            q_tiny.close()
                        tiny_dims = tiny_im.size
                        tiny_im.close()
                        if len(t_cand) == target_bytes or len(t_cand) <= target_bytes - 14:
                            best_cand = t_cand
                            cand_desc = f"{tiny_dims[0]}x{tiny_dims[1]}"
                            break
                    if best_cand is None:
                        raise ValueError("PNG is structurally too close to target size to adjust.")

        out_bytes = pad_png_bytes_exact(best_cand, target_bytes)
        out_path.write_bytes(out_bytes)
        return orig_size, len(out_bytes), f"{prefix_note}Exact {fmt_kb(target_bytes)} ({cand_desc})"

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
                    cand_comp = tmp_dir / f"_{src_path.stem}_pdf_rw_comp.pdf"
                    _, comp_sz, _ = compress_to_target_size(work_src, cand_comp, target_bytes, work_dir=tmp_dir)
                    if comp_sz <= target_bytes:
                        c_bytes = cand_comp.read_bytes()
                    else:
                        raise ValueError("PDF is structurally too close to target size to adjust.")
                best_pdf_bytes = c_bytes
                pdf_desc = "recompressed streams"
        finally:
            d.close()

        out_bytes = pad_pdf_bytes_exact(best_pdf_bytes, target_bytes)
        out_path.write_bytes(out_bytes)
        return orig_size, len(out_bytes), f"{prefix_note}Exact {fmt_kb(target_bytes)} ({pdf_desc}, lossless text)"

    if ext == "docx":
        new_sz, docx_note = build_docx_exact_size(
            work_src,
            out_path,
            target_bytes=target_bytes,
            upscale_media=(not preserve_dims),
            work_dir=tmp_dir,
        )
        return orig_size, new_sz, f"{prefix_note}{docx_note}"

    if ext == "doc":
        new_sz, doc_note = expand_doc_via_word(work_src, out_path, target_bytes=target_bytes, work_dir=tmp_dir)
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
                        if sdoc.is_encrypted:
                            raise ValueError(f"Password-protected PDF '{src.name}' cannot be merged; please unlock first.")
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

                    pw, ph, rect = compute_pdf_page_rect(
                        w_px, h_px, page_size, margin=24.0, fit_dpi=96.0, clamp_min=True
                    )
                    pg = merged.new_page(width=pw, height=ph)
                    pg.insert_image(rect, stream=stream_bytes)

            pages = len(merged)
            merged.save(out_path, garbage=3, deflate=True)
            return pages, f"Losslessly merged {len(saved_paths)} files ({pages} page(s)) into PDF"
        finally:
            merged.close()

    if target in DOC_FORMATS:
        if not runtime.has_win32_word:
            docx_inputs: list[Path] = []
            for idx, src in enumerate(saved_paths):
                ext = src.suffix.lower().lstrip(".")
                if ext == "docx":
                    docx_inputs.append(src)
                elif ext == "doc":
                    tmp_d = job_dir / f"_merge_doc_src_{idx}.docx"
                    libreoffice_convert(src, tmp_d, "docx")
                    docx_inputs.append(tmp_d)
                elif ext == "pdf":
                    tmp_p = job_dir / f"_merge_pdf_{idx}.docx"
                    build_docx_from_pdf(src, tmp_p)
                    docx_inputs.append(tmp_p)
                elif ext in IMAGE_FORMATS:
                    tmp_i = job_dir / f"_merge_img_{idx}.docx"
                    build_docx_from_images([src], tmp_i)
                    docx_inputs.append(tmp_i)
            merged_docx = out_path if target == "docx" else job_dir / f"_{out_path.stem}_merged.docx"
            pages = merge_docx_files(docx_inputs, merged_docx, page_break=page_break)
            if target == "doc":
                libreoffice_convert(merged_docx, out_path, "doc")
            return pages, f"Merged {len(saved_paths)} files ({pages} page(s)) into {target.upper()} at full quality"

        fmt_code = 0 if target == "doc" else 16
        prepared: list[tuple[str, Path]] = []
        for idx, src in enumerate(saved_paths):
            ext = src.suffix.lower().lstrip(".")
            if ext in DOC_FORMATS:
                prepared.append(("word", src))
            elif ext == "pdf":
                tmp_docx = job_dir / f"_merge_pdf_{idx}.docx"
                build_docx_from_pdf(src, tmp_docx)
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
                    sel.EndKey(6)
                    if page_break:
                        sel.InsertBreak(7)
                    if kind == "word":
                        sel.InsertFile(str(item_path), ConfirmConversions=False)
                    else:
                        insert_pic(item_path)

                doc.SaveAs2(str(out_path), FileFormat=fmt_code)
                return int(doc.ComputeStatistics(2))
            finally:
                doc.Close(False)

        pages = run_word_com(_word_merge)
        return pages, f"Merged {len(saved_paths)} files ({pages} page(s)) into {target.upper()} at full quality"

    if target in IMAGE_FORMATS:
        frames: list[Image.Image] = []
        norm_frames: list[Image.Image] = []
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
                        if doc.is_encrypted:
                            raise ValueError(f"Password-protected PDF '{src.name}' cannot be merged; please unlock first.")
                        for pg in doc:
                            rect = pg.rect
                            longest_pt = max(rect.width, rect.height, 1.0)
                            zoom = min(dpi / 72.0, 4096.0 / longest_pt)
                            mat = pymupdf.Matrix(zoom, zoom)
                            pix = pg.get_pixmap(matrix=mat, alpha=False)
                            frames.append(Image.frombytes("RGB", (pix.width, pix.height), pix.samples))
                            pix = None

            if not frames:
                raise ValueError("No visual pages/images found to merge.")

            for fr in frames:
                if fr.mode in ("RGBA", "LA") or (fr.mode == "P" and "transparency" in fr.info):
                    norm_frames.append(fr.convert("RGBA"))
                else:
                    norm_frames.append(fr.convert("RGB"))
            for fr in frames:
                try:
                    fr.close()
                except Exception:
                    pass
            frames.clear()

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
            if (canvas_w * canvas_h) > 120_000_000:
                raise ValueError(
                    f"Combined image ({canvas_w}x{canvas_h}) exceeds the 120 MP safety limit. "
                    "Lower DPI, use Grid layout, or merge to PDF."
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
            for nf in norm_frames:
                try:
                    nf.close()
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
        comp = compress_image_bytes(raw, ext, preset if preset != "custom" else "balanced", q, dim)
        if len(comp) >= len(raw) and ext == "png" and preset == "light":
            comp_q = compress_image_bytes(raw, ext, "balanced", q, dim)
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
            if doc.is_encrypted:
                raise ValueError("Password-protected PDFs cannot be compressed; please unlock first.")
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
        new_size = compress_docx_zip(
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
            up_im = upscale_image_obj(im, scale)
            out_bytes = encode_jpeg_bytes(up_im, jpg_q, subsampling=0, optimize=False)
            if len(out_bytes) <= orig_size:
                out_bytes = encode_jpeg_bytes(up_im, 100, subsampling=0, optimize=False)
            if len(out_bytes) <= orig_size:
                target_b = max(orig_size + 4, int(round(orig_size * mult)))
                raw = src_path.read_bytes()
                base_b = raw if (raw[:2] == b"\xff\xd8" and len(raw) <= target_b - 4) else out_bytes
                if len(base_b) <= target_b - 4:
                    out_bytes = pad_jpeg_bytes_exact(base_b, target_b)
            out_path.write_bytes(out_bytes)
            return orig_size, len(out_bytes), f"Upscaled {up_im.size[0]}x{up_im.size[1]} (q={jpg_q}, 4:4:4)"

    if ext == "png":
        with open_image_normalized(src_path) as im:
            up_im = upscale_image_obj(im, scale)
            out_bytes = encode_png_bytes(up_im, compress_level=png_cl, optimize=False)
            if len(out_bytes) <= orig_size:
                out_bytes = encode_png_bytes(up_im, compress_level=0, optimize=False)
            if len(out_bytes) <= orig_size:
                target_b = max(orig_size + 14, int(round(orig_size * mult)))
                out_bytes = pad_png_bytes_exact(out_bytes, target_b)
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
                    pix = None
                    try:
                        jb = encode_jpeg_bytes(im, jpg_q, subsampling=0, optimize=False)
                    finally:
                        im.close()
                    new_pg = dst_doc.new_page(width=pg.rect.width, height=pg.rect.height)
                    new_pg.insert_image(new_pg.rect, stream=jb)
                    pymupdf.TOOLS.store_shrink(100)
                dst_doc.save(out_path, garbage=0, deflate=False, use_objstms=0)
            finally:
                src_doc.close()
                dst_doc.close()
                pymupdf.TOOLS.store_shrink(100)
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
            cand_bytes = pad_pdf_bytes_exact(cand_bytes, min_goal)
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
                        up_im = upscale_image_obj(m_norm, scale)
                        if m_ext in ("jpg", "jpeg"):
                            data = encode_jpeg_bytes(up_im, jpg_q, subsampling=0)
                        else:
                            data = encode_png_bytes(up_im, compress_level=png_cl)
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
            new_sz, _ = build_docx_exact_size(cand_docx, out_path, target_bytes=min_goal, upscale_media=False, work_dir=tmp_dir)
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
            new_sz, _ = expand_doc_via_word(work_doc, out_path, target_bytes=min_goal, work_dir=tmp_dir)
            return orig_size, new_sz, "Expanded Word DOC binary" + (" & upscaled media" if has_media else "")
        shutil.copy2(work_doc, out_path)
        return orig_size, cur_sz, "Expanded Word DOC binary & upscaled media"

    raise ValueError(f"Unsupported expand format: .{ext}")


def convert_sync(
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
    all_pdf_mergeable = all(p.suffix.lower().lstrip(".") in (IMAGE_FORMATS | {"pdf"} | DOC_FORMATS) for p in saved_paths)
    if merge and len(saved_paths) > 1 and ((all_images and target in ({"pdf"} | DOC_FORMATS)) or (target == "pdf" and all_pdf_mergeable)):
        merged_name = (
            f"combined_{len(saved_paths)}_images.{target}"
            if all_images
            else f"combined_{len(saved_paths)}_files.{target}"
        )
        out_path = out_dir / merged_name
        total_orig = sum(p.stat().st_size for p in saved_paths)
        if target == "pdf":
            if all_images:
                images_to_pdf(saved_paths, out_path, page_size=page_size)
                page_count = len(saved_paths)
            else:
                page_count, _ = merge_files(saved_paths, out_path, "pdf", job_dir, page_size=page_size)
        else:
            images_to_word(saved_paths, out_path, target, job_dir)
            page_count = len(saved_paths)
        all_out_files.append(out_path)
        src_kind = "images" if all_images else "files"
        items.append({
            "original_name": f"{len(saved_paths)} {src_kind} combined",
            "output_name": merged_name,
            "original_bytes": total_orig,
            "output_bytes": out_path.stat().st_size,
            "pages": page_count,
            "download_url": f"/api/download/{job_id}/{merged_name}",
            "note": f"Merged {len(saved_paths)} {src_kind} into 1 {target.upper()}",
        })
        return {"job_id": job_id, "items": items, "bundle_url": None}

    used_conv_names: set[str] = set()
    for src in saved_paths:
        src_ext = src.suffix.lower().lstrip(".")
        stem = src.stem
        orig_bytes = src.stat().st_size

        if src_ext in IMAGE_FORMATS and target in IMAGE_FORMATS:
            out_name = _dedup_batch_name(f"{stem}.{target}", used_conv_names)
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
            out_name = _dedup_batch_name(f"{stem}.pdf", used_conv_names)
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
            out_name = _dedup_batch_name(f"{stem}.{target}", used_conv_names)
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
            uniq_stem = Path(_dedup_batch_name(f"{stem}.__pages__", used_conv_names)).stem
            page_imgs = pdf_to_images(src, out_dir, uniq_stem, target, dpi=dpi)
            for p_img in page_imgs:
                used_conv_names.add(p_img.name.lower())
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
                zip_name = _dedup_batch_name(f"{stem}_{target}_pages.zip", used_conv_names)
                zip_path = make_zip(page_imgs, out_dir / zip_name)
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
            out_name = _dedup_batch_name(f"{stem}.{target}", used_conv_names)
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
            out_name = _dedup_batch_name(f"{stem}.pdf", used_conv_names)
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
            out_name = _dedup_batch_name(f"{stem}.{target}", used_conv_names)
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
            uniq_stem = Path(_dedup_batch_name(f"{stem}.__pages__", used_conv_names)).stem
            tmp_pdf = job_dir / f"_{uniq_stem}_render.pdf"
            word_to_word_or_pdf(src, tmp_pdf, "pdf")
            page_imgs = pdf_to_images(tmp_pdf, out_dir, uniq_stem, target, dpi=dpi)
            for p_img in page_imgs:
                used_conv_names.add(p_img.name.lower())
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
                zip_name = _dedup_batch_name(f"{stem}_{target}_pages.zip", used_conv_names)
                zip_path = make_zip(page_imgs, out_dir / zip_name)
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
        make_zip(all_out_files, out_dir / "batch_converted.zip")
        bundle_url = f"/api/download/{job_id}/batch_converted.zip"

    return {"job_id": job_id, "items": items, "bundle_url": bundle_url}


def _dedup_batch_name(candidate: str, used: set[str]) -> str:
    low = candidate.lower()
    if low not in used:
        used.add(low)
        return candidate
    p = Path(candidate)
    stem, suffix = p.stem, p.suffix
    idx = 2
    while True:
        alt = f"{stem}_{idx}{suffix}"
        if alt.lower() not in used:
            used.add(alt.lower())
            return alt
        idx += 1


def compress_sync(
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
    used_out_names: set[str] = set()

    for src in saved_paths:
        out_name = _dedup_batch_name(f"{src.stem}_compressed{src.suffix.lower()}", used_out_names)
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
        make_zip(all_out_files, out_dir / "batch_compressed.zip")
        bundle_url = f"/api/download/{job_id}/batch_compressed.zip"

    return {"job_id": job_id, "items": items, "bundle_url": bundle_url}


def expand_sync(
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
    used_out_names: set[str] = set()

    for src in saved_paths:
        out_name = _dedup_batch_name(f"{src.stem}_expanded{src.suffix.lower()}", used_out_names)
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
        make_zip(all_out_files, out_dir / "batch_expanded.zip")
        bundle_url = f"/api/download/{job_id}/batch_expanded.zip"

    return {"job_id": job_id, "items": items, "bundle_url": bundle_url}


def merge_sync(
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
