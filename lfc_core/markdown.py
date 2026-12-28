from __future__ import annotations

from collections import defaultdict
import re
import zipfile
from pathlib import Path
from typing import Any

import pymupdf
from lxml import etree

from lfc_core.config import W_NS
from lfc_core.naming import sanitize_filename
from lfc_core.office import word_to_word_or_pdf


def count_tokens_standard(text: str, encoding_name: str = "o200k_base") -> tuple[int, str, bool]:
    enc_name = encoding_name if encoding_name in {"o200k_base", "cl100k_base"} else "o200k_base"
    if not text:
        return 0, f"tiktoken · {enc_name}", True
    try:
        import tiktoken  # type: ignore

        enc = tiktoken.get_encoding(enc_name)
        return len(enc.encode(text)), f"tiktoken · {enc_name}", True
    except Exception:
        utf8_len = len(text.encode("utf-8", errors="replace"))
        words = len(text.split())
        approx = max(words, int(round(utf8_len / 4.0)))
        return approx, f"Estimated · {enc_name} (~4 chars/token)", False


def is_boilerplate_line(line: str) -> bool:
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


def escape_md_cell(text: str) -> str:
    return re.sub(r"\s+", " ", (text or "").strip()).replace("|", r"\|")


def extract_docx_to_markdown(docx_path: Path, preset: str) -> tuple[str, str, int]:
    if preset == "raw":
        preset = "preserve"
    raw_lines: list[str] = []
    md_blocks: list[str] = []
    safe_parser = etree.XMLParser(resolve_entities=False, no_network=True, huge_tree=False)
    with zipfile.ZipFile(docx_path, "r") as zf:
        if "word/document.xml" not in zf.namelist():
            raise ValueError("DOCX file is missing word/document.xml.")
        root = etree.fromstring(zf.read("word/document.xml"), parser=safe_parser)

    body = root.find(f"{{{W_NS}}}body")
    if body is None:
        return "", "", 0

    def _iter_inline_children(el):
        for child in el:
            if child.tag in (f"{{{W_NS}}}ins", f"{{{W_NS}}}smartTag"):
                yield from _iter_inline_children(child)
            elif child.tag == f"{{{W_NS}}}sdt":
                sdt_content = child.find(f"{{{W_NS}}}sdtContent")
                if sdt_content is not None:
                    yield from _iter_inline_children(sdt_content)
            elif child.tag == f"{{{W_NS}}}del":
                continue
            else:
                yield child

    def _is_ooxml_bool_on(rpr: Any, tag: str) -> bool:
        el = rpr.find(f"{{{W_NS}}}{tag}")
        if el is None:
            return False
        val = (el.get(f"{{{W_NS}}}val") or "1").strip().lower()
        return val not in {"0", "false", "off"}

    def _run_text(p_el) -> tuple[str, str]:
        raw_parts: list[str] = []
        md_parts: list[str] = []

        for child in _iter_inline_children(p_el):
            if child.tag == f"{{{W_NS}}}r":
                rpr = child.find(f"{{{W_NS}}}rPr")
                txt = "".join(
                    (n.text or "") if n.tag == f"{{{W_NS}}}t" else ("\n" if n.tag == f"{{{W_NS}}}br" else ("\t" if n.tag == f"{{{W_NS}}}tab" else ""))
                    for n in child
                )
                if not txt:
                    continue
                raw_parts.append(txt)
                md_seg = txt.replace("\t", " ")
                if preset != "compact" and rpr is not None:
                    is_bold = _is_ooxml_bool_on(rpr, "b")
                    is_italic = _is_ooxml_bool_on(rpr, "i")
                    rfonts = rpr.find(f"{{{W_NS}}}rFonts")
                    font_name = ""
                    if rfonts is not None:
                        font_name = (rfonts.get(f"{{{W_NS}}}ascii") or rfonts.get(f"{{{W_NS}}}hAnsi") or "").lower()
                    is_mono = any(m in font_name for m in ("consolas", "courier", "mono", "menlo", "fira code"))
                    stripped = md_seg.strip()
                    lead = md_seg[: len(md_seg) - len(md_seg.lstrip())]
                    trail = md_seg[len(md_seg.rstrip()) :]
                    if stripped:
                        if is_mono:
                            md_seg = f"{lead}`{stripped}`{trail}"
                        elif is_bold and is_italic:
                            md_seg = f"{lead}***{stripped}***{trail}"
                        elif is_bold:
                            md_seg = f"{lead}**{stripped}**{trail}"
                        elif is_italic:
                            md_seg = f"{lead}*{stripped}*{trail}"
                md_parts.append(md_seg)
            elif child.tag == f"{{{W_NS}}}hyperlink":
                htxt = "".join(n.text or "" for n in child.iter(f"{{{W_NS}}}t"))
                if htxt:
                    raw_parts.append(htxt)
                    md_parts.append(htxt)
        return "".join(raw_parts), "".join(md_parts)

    def _iter_body_blocks(container):
        for child in container:
            if child.tag == f"{{{W_NS}}}sdt":
                sdt_content = child.find(f"{{{W_NS}}}sdtContent")
                if sdt_content is not None:
                    yield from _iter_body_blocks(sdt_content)
            elif child.tag in (f"{{{W_NS}}}ins",):
                yield from _iter_body_blocks(child)
            else:
                yield child

    for child in _iter_body_blocks(body):
        if child.tag == f"{{{W_NS}}}p":
            raw_t, md_t = _run_text(child)
            raw_lines.append(raw_t)
            clean_md = re.sub(r"[ \t]+", " ", md_t).strip()
            if not clean_md:
                if preset == "preserve":
                    md_blocks.append("")
                continue
            if preset != "preserve" and is_boilerplate_line(raw_t):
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
                        m = re.match(r"heading\s*(\d)", val)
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
                    cell_txts = ["".join(n.text or "" for n in p.iter(f"{{{W_NS}}}t")) for p in tc.iter(f"{{{W_NS}}}p")]
                    joined = " ".join(x.strip() for x in cell_txts if x.strip())
                    row_cells.append(joined)
                if any(row_cells):
                    rows_data.append(row_cells)
                    raw_lines.append(" | ".join(row_cells))
            if rows_data:
                ncols = max(len(r) for r in rows_data)
                norm = [r + [""] * (ncols - len(r)) for r in rows_data]
                header = "| " + " | ".join(escape_md_cell(c) for c in norm[0]) + " |"
                sep = "| " + " | ".join("---" for _ in range(ncols)) + " |"
                body_rows = ["| " + " | ".join(escape_md_cell(c) for c in r) + " |" for r in norm[1:]]
                md_blocks.append("\n".join([header, sep, *body_rows]))

    joiner = "\n" if preset == "compact" else "\n\n"
    md_out = joiner.join(b for b in md_blocks if b or preset == "preserve").strip()
    md_out = re.sub(r"\n{3,}", "\n\n", md_out)
    return "\n".join(raw_lines), md_out, 0


def extract_pdf_to_markdown(pdf_path: Path, preset: str) -> tuple[str, str, int]:
    if preset == "raw":
        preset = "preserve"
    doc = pymupdf.open(str(pdf_path))
    raw_pages: list[str] = []
    page_blocks: list[list[tuple[str, float, bool]]] = []
    font_sizes: list[float] = []
    edge_line_counts: dict[str, int] = defaultdict(int)
    image_only_pages = 0

    try:
        if doc.is_encrypted:
            raise ValueError("Password-protected PDFs cannot be extracted to Markdown; please unlock first.")
        for page in doc:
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

    def _flush_para(buf: list[str], out: list[str]) -> None:
        if not buf:
            return
        joined = " ".join(buf)
        joined = re.sub(r"-\s+(?=[a-z])", "", joined)
        joined = re.sub(r"\s+", " ", joined).strip()
        if joined:
            out.append(joined)
        buf.clear()

    md_parts: list[str] = []
    for idx, p_lines in enumerate(page_blocks, start=1):
        if preset == "preserve":
            md_parts.append(f"<!-- Page {idx} -->")
        if not p_lines:
            continue
        para_buf: list[str] = []

        for text, sz, is_bold in p_lines:
            if preset != "preserve" and (text.lower() in repeated_edges or is_boilerplate_line(text)):
                continue
            if re.match(r"^[•·●▪◦\-*]\s+", text):
                _flush_para(para_buf, md_parts)
                md_parts.append("- " + re.sub(r"^[•·●▪◦\-*]\s+", "", text).strip())
            elif re.match(r"^\d+[.)]\s+\S", text):
                _flush_para(para_buf, md_parts)
                md_parts.append(text.strip())
            elif sz >= body_size * 1.45 and len(text) <= 120:
                _flush_para(para_buf, md_parts)
                md_parts.append(f"# {text}")
            elif sz >= body_size * 1.2 and len(text) <= 140:
                _flush_para(para_buf, md_parts)
                md_parts.append(f"## {text}")
            elif is_bold and sz >= body_size * 1.05 and len(text) <= 90 and not text.endswith("."):
                _flush_para(para_buf, md_parts)
                md_parts.append(f"### {text}")
            else:
                para_buf.append(text)
                if preset != "compact" and text.endswith((".", "!", "?", ":")):
                    _flush_para(para_buf, md_parts)
        _flush_para(para_buf, md_parts)

    if image_only_pages > 0:
        md_parts.append(
            f"> Note: {image_only_pages} scanned/image-only page{'s' if image_only_pages != 1 else ''} contained no selectable text."
        )

    joiner = "\n" if preset == "compact" else "\n\n"
    md_out = joiner.join(md_parts).strip()
    md_out = re.sub(r"\n{3,}", "\n\n", md_out)
    return "\n\n".join(raw_pages), md_out, image_only_pages


def markdown_sync(
    saved: list[Path],
    job_id: str,
    job_dir: Path,
    preset: str,
    tokenizer_name: str,
    combine: bool,
) -> dict[str, Any]:
    if preset == "raw":
        preset = "preserve"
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
            raw_txt, md_txt, img_only = extract_docx_to_markdown(tmp_docx, preset)
        elif ext == "docx":
            raw_txt, md_txt, img_only = extract_docx_to_markdown(src_path, preset)
        else:
            raw_txt, md_txt, img_only = extract_pdf_to_markdown(src_path, preset)

        total_image_only += img_only
        per_file_raw.append(raw_txt)
        title_header = f"# {src_path.stem.replace('_', ' ')}\n\n" if combine and len(saved) > 1 else ""
        per_file_md.append(title_header + md_txt)

        if not combine or len(saved) == 1:
            base_out = f"{sanitize_filename(src_path.stem)}.md"
            out_name = base_out
            if out_name.lower() in {it["output_name"].lower() for it in items}:
                stem_s = Path(base_out).stem
                n = 2
                while f"{stem_s}_{n}.md".lower() in {it["output_name"].lower() for it in items}:
                    n += 1
                out_name = f"{stem_s}_{n}.md"
            out_path = out_dir / out_name
            out_path.write_text(md_txt + "\n", encoding="utf-8", errors="replace")
            orig_tok, standard_label, exact_tokenizer = count_tokens_standard(raw_txt, tokenizer_name)
            md_tok, _, _ = count_tokens_standard(md_txt, tokenizer_name)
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
        out_path.write_text(combined_md + "\n", encoding="utf-8", errors="replace")
        orig_tok, standard_label, exact_tokenizer = count_tokens_standard(combined_raw, tokenizer_name)
        md_tok, _, _ = count_tokens_standard(combined_md, tokenizer_name)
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

    orig_tok_all, standard_label, exact_tokenizer = count_tokens_standard(combined_raw, tokenizer_name)
    md_tok_all, _, _ = count_tokens_standard(combined_md, tokenizer_name)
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
