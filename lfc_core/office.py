from __future__ import annotations

import io
import posixpath
import re
import shutil
import subprocess
import tempfile
import uuid
import zipfile
from pathlib import Path

import pymupdf
from lxml import etree
from PIL import Image, ImageOps

from lfc_core.config import A_NS, PIC_NS, R_NS, W_NS, WP_NS, pythoncom, runtime, win32com
from lfc_core.imaging import (
    encode_jpeg_bytes,
    encode_png_bytes,
    open_image_normalized,
    save_image_as_format,
    strip_xml_invalid,
    upscale_image_obj,
)
from lfc_core.naming import fmt_kb
from lfc_core.shred import secure_delete_dir


def run_word_com(action_fn):
    if not runtime.has_win32_word:
        raise RuntimeError("Microsoft Word COM automation is only available on Windows hosts.")
    with runtime.word_lock:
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


def libreoffice_convert(src_path: Path, out_path: Path, target_fmt: str) -> None:
    lo_bin = shutil.which("soffice") or shutil.which("libreoffice")
    if not lo_bin:
        raise RuntimeError(
            f"Converting .{src_path.suffix.lstrip('.')} to .{target_fmt} requires Microsoft Word (Windows) or LibreOffice (Linux/macOS)."
        )
    lo_profile = Path(tempfile.mkdtemp(prefix="lfc_lo_"))
    lo_out = lo_profile / "out"
    lo_out.mkdir(parents=True, exist_ok=True)
    try:
        res = subprocess.run(
            [
                lo_bin,
                "--headless",
                "--norestore",
                "--nolockcheck",
                f"-env:UserInstallation={lo_profile.as_uri()}",
                "--convert-to",
                target_fmt.lower(),
                "--outdir",
                str(lo_out),
                str(src_path),
            ],
            capture_output=True,
            text=True,
            timeout=90,
            check=False,
        )
        if res.returncode != 0:
            raise RuntimeError(f"Document conversion failed ({res.returncode}).")
        produced = lo_out / f"{src_path.stem}.{target_fmt.lower()}"
        if not produced.is_file():
            matches = list(lo_out.glob(f"*.{target_fmt.lower()}"))
            if len(matches) == 1:
                produced = matches[0]
            else:
                raise RuntimeError("Document conversion produced no output file.")
        out_path.parent.mkdir(parents=True, exist_ok=True)
        shutil.move(str(produced), str(out_path))
    finally:
        secure_delete_dir(lo_profile)


def w_tag(name: str) -> str:
    return f"{{{W_NS}}}{name}"


def ooxml_new_doc() -> tuple[etree._Element, etree._Element]:
    w_nsmap = {"w": W_NS, "r": R_NS, "wp": WP_NS, "a": A_NS, "pic": PIC_NS}
    doc_el = etree.Element(w_tag("document"), nsmap=w_nsmap)
    body_el = etree.SubElement(doc_el, w_tag("body"))
    return doc_el, body_el


def ooxml_add_image_paragraph(
    body_el: etree._Element,
    img_bytes: bytes,
    ext: str,
    media_entries: list[tuple[str, bytes, str]],
    rel_entries: list[tuple[str, str]],
    img_counter: int,
    *,
    target_width_in: float = 6.2,
) -> int:
    img_counter += 1
    with Image.open(io.BytesIO(img_bytes)) as im:
        im_norm = ImageOps.exif_transpose(im)
        w_px, h_px = im_norm.size
        out_buf = io.BytesIO()
        if ext.lower() in ("jpg", "jpeg"):
            im_norm.convert("RGB").save(out_buf, format="JPEG", quality=90)
            file_ext, mime = "jpg", "image/jpeg"
        else:
            rgba = im_norm.convert("RGBA") if (im_norm.mode in ("RGBA", "LA") or (im_norm.mode == "P" and "transparency" in im_norm.info)) else im_norm.convert("RGB")
            rgba.save(out_buf, format="PNG")
            file_ext, mime = "png", "image/png"
        clean_bytes = out_buf.getvalue()

    fname = f"image{img_counter}.{file_ext}"
    rid = f"rIdImg{img_counter}"
    media_entries.append((fname, clean_bytes, mime))
    rel_entries.append((rid, f"media/{fname}"))

    cx = int(min(target_width_in, max(1.0, w_px / 96.0)) * 914400)
    cy = int(cx * (h_px / max(1, w_px)))
    max_cy = int(8.8 * 914400)
    if cy > max_cy:
        scale = max_cy / cy
        cy = max_cy
        cx = int(cx * scale)

    p = etree.SubElement(body_el, w_tag("p"))
    r = etree.SubElement(p, w_tag("r"))
    drawing = etree.SubElement(r, w_tag("drawing"))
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
    return img_counter


def ooxml_write_docx(
    out_docx: Path,
    doc_el: etree._Element,
    body_el: etree._Element,
    media_entries: list[tuple[str, bytes, str]],
    rel_entries: list[tuple[str, str]],
) -> None:
    sect_pr = etree.SubElement(body_el, w_tag("sectPr"))
    etree.SubElement(sect_pr, w_tag("pgSz"), {f"{{{W_NS}}}w": "12240", f"{{{W_NS}}}h": "15840"})
    etree.SubElement(
        sect_pr,
        w_tag("pgMar"),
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


def build_docx_from_images(image_paths: list[Path], out_docx: Path) -> None:
    """Builds a valid OOXML .docx containing images fitted cleanly to page margins without Word COM."""
    media_entries: list[tuple[str, bytes, str]] = []
    rel_entries: list[tuple[str, str]] = []
    img_counter = 0
    doc_el, body_el = ooxml_new_doc()
    for idx, img_path in enumerate(image_paths):
        if idx > 0:
            p_brk = etree.SubElement(body_el, w_tag("p"))
            r_brk = etree.SubElement(p_brk, w_tag("r"))
            etree.SubElement(r_brk, w_tag("br"), {f"{{{W_NS}}}type": "page"})
        with open_image_normalized(img_path) as im:
            buf = io.BytesIO()
            ext = img_path.suffix.lower().lstrip(".")
            if ext in ("jpg", "jpeg") and im.mode in ("RGB", "L"):
                im.convert("RGB").save(buf, format="JPEG", quality=92)
                enc_ext = "jpg"
            else:
                rgba = im.convert("RGBA") if (im.mode in ("RGBA", "LA") or (im.mode == "P" and "transparency" in im.info)) else im.convert("RGB")
                rgba.save(buf, format="PNG")
                enc_ext = "png"
            img_counter = ooxml_add_image_paragraph(
                body_el,
                buf.getvalue(),
                enc_ext,
                media_entries,
                rel_entries,
                img_counter,
                target_width_in=6.5,
            )
    if not image_paths:
        etree.SubElement(body_el, w_tag("p"))
    ooxml_write_docx(out_docx, doc_el, body_el, media_entries, rel_entries)


def merge_docx_files(docx_paths: list[Path], out_docx: Path, *, page_break: bool = True) -> int:
    """Pure-Python OOXML merge preserving paragraphs, tables, styles, and embedded media across .docx inputs."""
    safe_parser = etree.XMLParser(resolve_entities=False, no_network=True, huge_tree=False)
    if len(docx_paths) == 1:
        shutil.copy2(docx_paths[0], out_docx)
        with zipfile.ZipFile(docx_paths[0], "r") as z0:
            doc0 = etree.fromstring(z0.read("word/document.xml"), parser=safe_parser)
            return 1 + len(doc0.findall(f".//{{{W_NS}}}br[@{{{W_NS}}}type='page']"))

    archive_files: dict[str, bytes] = {}
    with zipfile.ZipFile(docx_paths[0], "r") as z0:
        if "word/document.xml" not in z0.namelist():
            raise ValueError(f"DOCX file '{docx_paths[0].name}' is missing word/document.xml.")
        for info in z0.infolist():
            if not info.is_dir():
                archive_files[info.filename] = z0.read(info.filename)

    base_doc = etree.fromstring(archive_files["word/document.xml"], parser=safe_parser)
    base_body = base_doc.find(f"{{{W_NS}}}body")
    if base_body is None:
        base_body = etree.SubElement(base_doc, w_tag("body"))

    base_sect_pr = base_body.find(f"{{{W_NS}}}sectPr")
    if base_sect_pr is not None:
        base_body.remove(base_sect_pr)

    rels_name = "word/_rels/document.xml.rels"
    if rels_name in archive_files:
        base_rels = etree.fromstring(archive_files[rels_name], parser=safe_parser)
    else:
        base_rels = etree.Element("Relationships", xmlns="http://schemas.openxmlformats.org/package/2006/relationships")

    max_rid_num = 100
    for rel_el in base_rels:
        rid_val = rel_el.get("Id", "")
        m = re.match(r"rId(\d+)$", rid_val)
        if m:
            max_rid_num = max(max_rid_num, int(m.group(1)))

    ct_xml = archive_files.get("[Content_Types].xml", b"")
    ct_root = etree.fromstring(ct_xml, parser=safe_parser) if ct_xml else etree.Element(
        "Types", xmlns="http://schemas.openxmlformats.org/package/2006/content-types"
    )
    existing_exts = {
        el.get("Extension", "").lower(): el.get("ContentType", "")
        for el in ct_root
        if el.tag.endswith("Default")
    }
    ext_mimes = {
        "png": "image/png",
        "jpg": "image/jpeg",
        "jpeg": "image/jpeg",
        "gif": "image/gif",
        "webp": "image/webp",
        "bmp": "image/bmp",
        "svg": "image/svg+xml",
        "emf": "image/x-emf",
        "wmf": "image/x-wmf",
    }
    max_docpr_id = 1
    for dp in base_doc.iter():
        if dp.tag in (f"{{{WP_NS}}}docPr", f"{{{PIC_NS}}}cNvPr"):
            raw_id = dp.get("id", "")
            if raw_id.isascii() and raw_id.isdigit():
                max_docpr_id = max(max_docpr_id, int(raw_id))

    for idx, src_docx in enumerate(docx_paths[1:], start=2):
        if page_break:
            p_brk = etree.SubElement(base_body, w_tag("p"))
            r_brk = etree.SubElement(p_brk, w_tag("r"))
            etree.SubElement(r_brk, w_tag("br"), {f"{{{W_NS}}}type": "page"})

        with zipfile.ZipFile(src_docx, "r") as zn:
            if "word/document.xml" not in zn.namelist():
                raise ValueError(f"DOCX file '{src_docx.name}' is missing word/document.xml.")
            src_doc = etree.fromstring(zn.read("word/document.xml"), parser=safe_parser)
            src_body = src_doc.find(f"{{{W_NS}}}body")
            if src_body is None:
                continue

            rid_map: dict[str, str] = {}
            if rels_name in zn.namelist():
                src_rels = etree.fromstring(zn.read(rels_name), parser=safe_parser)
                for rel_el in src_rels:
                    old_rid = rel_el.get("Id", "")
                    rel_type = rel_el.get("Type", "")
                    target = rel_el.get("Target", "")
                    target_mode = rel_el.get("TargetMode", "")
                    if not old_rid:
                        continue
                    rel_type_l = rel_type.lower()
                    is_media_rel = (
                        rel_type_l.endswith("/image")
                        or target.lower().startswith(("media/", "./media/"))
                    )
                    if is_media_rel and target and target_mode.lower() != "external" and not target.startswith("/"):
                        norm_zip_member = posixpath.normpath(posixpath.join("word", target))
                        if norm_zip_member.startswith("word/") and norm_zip_member in zn.namelist():
                            max_rid_num += 1
                            new_rid = f"rId{max_rid_num}"
                            rid_map[old_rid] = new_rid
                            m_bytes = zn.read(norm_zip_member)
                            base_name = Path(norm_zip_member).name
                            m_ext = Path(base_name).suffix.lower().lstrip(".")
                            if m_ext and m_ext not in existing_exts:
                                mime = ext_mimes.get(m_ext, "application/octet-stream")
                                etree.SubElement(ct_root, "Default", Extension=m_ext, ContentType=mime)
                                existing_exts[m_ext] = mime
                            unique_member = f"word/media/m{idx}_{max_rid_num}_{base_name}"
                            archive_files[unique_member] = m_bytes
                            new_target = f"media/m{idx}_{max_rid_num}_{base_name}"
                        else:
                            continue
                    elif target_mode.lower() == "external":
                        max_rid_num += 1
                        new_rid = f"rId{max_rid_num}"
                        rid_map[old_rid] = new_rid
                        new_target = target
                    else:
                        # Skip duplicate singleton package parts (styles, settings, fontTable, theme, numbering, etc.)
                        continue
                    attribs = {"Id": new_rid, "Type": rel_type, "Target": new_target}
                    if target_mode:
                        attribs["TargetMode"] = target_mode
                    etree.SubElement(base_rels, "Relationship", **attribs)

            for child in list(src_body):
                if child.tag == w_tag("sectPr"):
                    continue
                for el in child.iter():
                    if el.tag in (f"{{{WP_NS}}}docPr", f"{{{PIC_NS}}}cNvPr"):
                        max_docpr_id += 1
                        el.set("id", str(max_docpr_id))
                    if rid_map:
                        for ak, av in list(el.attrib.items()):
                            if ak.startswith(f"{{{R_NS}}}") and av in rid_map:
                                el.set(ak, rid_map[av])
                base_body.append(child)

    if base_sect_pr is not None:
        base_body.append(base_sect_pr)

    archive_files["word/document.xml"] = etree.tostring(base_doc, xml_declaration=True, encoding="UTF-8", standalone="yes")
    archive_files[rels_name] = etree.tostring(base_rels, xml_declaration=True, encoding="UTF-8", standalone="yes")
    if "[Content_Types].xml" in archive_files or len(ct_root):
        archive_files["[Content_Types].xml"] = etree.tostring(ct_root, xml_declaration=True, encoding="UTF-8", standalone="yes")

    with zipfile.ZipFile(out_docx, "w", zipfile.ZIP_DEFLATED, compresslevel=6) as zout:
        for fn, fdata in archive_files.items():
            zout.writestr(fn, fdata)

    return 1 + len(base_doc.findall(f".//{{{W_NS}}}br[@{{{W_NS}}}type='page']"))


def images_to_word(image_paths: list[Path], out_path: Path, target_fmt: str, work_dir: Path) -> None:
    fmt_lower = target_fmt.lower()
    if not runtime.has_win32_word:
        if fmt_lower == "docx":
            build_docx_from_images(image_paths, out_path)
            return
        tmp_docx = work_dir / f"_{out_path.stem}_lo_imgs.docx"
        build_docx_from_images(image_paths, tmp_docx)
        libreoffice_convert(tmp_docx, out_path, "doc")
        return

    fmt_code = 0 if fmt_lower == "doc" else 16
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
                    sel.InsertBreak(7)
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

    run_word_com(_job)


def _is_encrypted_ole_doc(src_path: Path) -> bool:
    try:
        head = src_path.read_bytes()[:65536]
        if head.startswith(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"):
            return b"EncryptedPackage" in head or b"StrongEncryption" in head or b"EncryptionInfo" in head
    except OSError:
        pass
    return False


def word_to_word_or_pdf(src_path: Path, out_path: Path, target_fmt: str) -> None:
    if _is_encrypted_ole_doc(src_path):
        raise ValueError("Password-protected Word documents cannot be converted; please unlock first.")
    if not runtime.has_win32_word:
        libreoffice_convert(src_path, out_path, target_fmt)
        return
    fmt_map = {"doc": 0, "docx": 16, "pdf": 17}
    fmt_code = fmt_map[target_fmt.lower()]

    def _job(word):
        doc = word.Documents.Open(
            str(src_path), ConfirmConversions=False, ReadOnly=True, AddToRecentFiles=False, PasswordDocument=""
        )
        try:
            doc.SaveAs2(str(out_path), FileFormat=fmt_code)
        finally:
            doc.Close(False)

    run_word_com(_job)


def build_docx_from_pdf(pdf_path: Path, out_docx: Path) -> None:
    """Builds a valid OOXML .docx from PDF text runs and embedded/rendered images without Word dialogs."""
    media_entries: list[tuple[str, bytes, str]] = []
    rel_entries: list[tuple[str, str]] = []
    img_counter = 0

    doc_el, body_el = ooxml_new_doc()

    def add_image_paragraph(img_bytes: bytes, ext: str, target_width_in: float = 6.2) -> None:
        nonlocal img_counter
        img_counter = ooxml_add_image_paragraph(
            body_el,
            img_bytes,
            ext,
            media_entries,
            rel_entries,
            img_counter,
            target_width_in=target_width_in,
        )

    pdf = pymupdf.open(pdf_path)
    try:
        if pdf.is_encrypted:
            raise ValueError("Password-protected PDFs cannot be converted to Word; please unlock first.")
        total_pages = len(pdf)
        for page_idx, page in enumerate(pdf):
            if page_idx > 0:
                p_brk = etree.SubElement(body_el, w_tag("p"))
                r_brk = etree.SubElement(p_brk, w_tag("r"))
                etree.SubElement(r_brk, w_tag("br"), {f"{{{W_NS}}}type": "page"})

            page_dict = page.get_text("dict", sort=True)
            blocks = page_dict.get("blocks", [])
            has_text = any(
                b.get("type") == 0
                and any(s.get("text", "").strip() for ln in b.get("lines", []) for s in ln.get("spans", []))
                for b in blocks
            )
            has_imgs = any(b.get("type") == 1 and b.get("image") for b in blocks)

            if not has_text and not has_imgs:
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
                    p_el = etree.SubElement(body_el, w_tag("p"))
                    p_pr = etree.SubElement(p_el, w_tag("pPr"))
                    etree.SubElement(p_pr, w_tag("spacing"), {f"{{{W_NS}}}after": "100"})

                    added_run = False
                    for l_idx, line in enumerate(lines):
                        if l_idx > 0:
                            r_space = etree.SubElement(p_el, w_tag("r"))
                            t_sp = etree.SubElement(r_space, w_tag("t"))
                            t_sp.set("{http://www.w3.org/XML/1998/namespace}space", "preserve")
                            t_sp.text = " "
                        for span in line.get("spans", []):
                            txt = strip_xml_invalid(span.get("text", ""))
                            if not txt:
                                continue
                            r_el = etree.SubElement(p_el, w_tag("r"))
                            r_pr = etree.SubElement(r_el, w_tag("rPr"))
                            size_pt = max(7.0, min(48.0, float(span.get("size", 11.0))))
                            half_pts = str(int(round(size_pt * 2)))
                            etree.SubElement(r_pr, w_tag("sz"), {f"{{{W_NS}}}val": half_pts})
                            etree.SubElement(r_pr, w_tag("szCs"), {f"{{{W_NS}}}val": half_pts})

                            flags = int(span.get("flags", 0))
                            if flags & 16:
                                etree.SubElement(r_pr, w_tag("b"))
                            if flags & 2:
                                etree.SubElement(r_pr, w_tag("i"))

                            color_int = int(span.get("color", 0))
                            hex_color = f"{color_int & 0xFFFFFF:06X}"
                            if hex_color != "FFFFFF":
                                etree.SubElement(r_pr, w_tag("color"), {f"{{{W_NS}}}val": hex_color})

                            t_el = etree.SubElement(r_el, w_tag("t"))
                            t_el.set("{http://www.w3.org/XML/1998/namespace}space", "preserve")
                            t_el.text = txt
                            added_run = True

                    if not added_run:
                        body_el.remove(p_el)

        if total_pages == 0:
            etree.SubElement(body_el, w_tag("p"))
    finally:
        pdf.close()

    ooxml_write_docx(out_docx, doc_el, body_el, media_entries, rel_entries)


def pdf_to_word(pdf_path: Path, out_path: Path, target_fmt: str, work_dir: Path) -> None:
    fmt_lower = target_fmt.lower()
    if fmt_lower == "docx":
        build_docx_from_pdf(pdf_path, out_path)
    elif fmt_lower == "doc":
        tmp_docx = work_dir / f"{out_path.stem}_intermediate.docx"
        build_docx_from_pdf(pdf_path, tmp_docx)
        word_to_word_or_pdf(tmp_docx, out_path, "doc")
    else:
        raise ValueError(f"Unsupported Word target: {target_fmt}")


def build_docx_exact_size(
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
                        up_im = upscale_image_obj(m_norm, scale)
                        if m_ext in ("jpg", "jpeg"):
                            cand_entries[i] = (fn, encode_jpeg_bytes(up_im, 98, subsampling=0))
                        else:
                            cand_entries[i] = (fn, encode_png_bytes(up_im, compress_level=1))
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
        if len(all_def) <= target_bytes and (target_bytes - len(all_def)) <= 65535:
            diff_c = target_bytes - len(all_def)
            if diff_c == 0:
                out_docx.write_bytes(all_def)
            else:
                zbuf = io.BytesIO()
                with zipfile.ZipFile(zbuf, "w") as zout:
                    for fn, fdata in working_entries:
                        zout.writestr(fn, fdata, compress_type=zipfile.ZIP_DEFLATED, compresslevel=9)
                    zout.comment = b" " * diff_c
                out_docx.write_bytes(zbuf.getvalue())
            return target_bytes, f"Hit exact DOCX size ({fmt_kb(target_bytes)})"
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
            diff_after = target_bytes - len(
                measure_zip(
                    [(f, (fdata if f == anchor_name else d)) for f, d in working_entries],
                    stored_set,
                    clevel=clevel,
                )
            )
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
    return target_bytes, f"Hit exact DOCX size ({fmt_kb(target_bytes)}{note_extra})"


def expand_doc_via_word(
    src_doc: Path,
    out_doc: Path,
    target_bytes: int,
    work_dir: Path | None = None,
) -> tuple[int, str]:
    orig_size = src_doc.stat().st_size
    if orig_size == target_bytes:
        shutil.copy2(src_doc, out_doc)
        return orig_size, f"Already exact size ({fmt_kb(target_bytes)})"

    if not runtime.has_win32_word:
        tmp_dir = work_dir or out_doc.parent
        tmp_docx = tmp_dir / f"_{src_doc.stem}_lo_exp.docx"
        tmp_docx_exp = tmp_dir / f"_{src_doc.stem}_lo_exp_out.docx"
        libreoffice_convert(src_doc, tmp_docx, "docx")
        build_docx_exact_size(tmp_docx, tmp_docx_exp, target_bytes=max(orig_size + 64, target_bytes), upscale_media=True, work_dir=tmp_dir)
        libreoffice_convert(tmp_docx_exp, out_doc, "doc")
        raw = out_doc.read_bytes()
        if len(raw) < target_bytes:
            raw = raw + (b"\x00" * (target_bytes - len(raw)))
            out_doc.write_bytes(raw)
        elif len(raw) > target_bytes and orig_size < target_bytes:
            src_raw = src_doc.read_bytes()
            out_doc.write_bytes(src_raw + (b"\x00" * (target_bytes - len(src_raw))))
        final_sz = out_doc.stat().st_size
        return final_sz, f"Expanded DOC via LibreOffice ({fmt_kb(final_sz)})"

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

    best_path, _ = run_word_com(_job)
    if best_path is None:
        raise ValueError("Failed to expand Word .doc file.")
    raw = best_path.read_bytes()
    if len(raw) < target_bytes:
        raw = raw + (b"\x00" * (target_bytes - len(raw)))
    out_doc.write_bytes(raw[:target_bytes])
    final_sz = out_doc.stat().st_size
    return final_sz, f"Hit exact DOC size ({fmt_kb(final_sz)})"
