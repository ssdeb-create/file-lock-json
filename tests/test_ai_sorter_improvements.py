from __future__ import annotations

import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path

import openpyxl
import pymupdf
from PIL import Image, ImageDraw, ImageFont
from pptx import Presentation

WEB_DIR = Path(__file__).resolve().parents[1]
if str(WEB_DIR) not in sys.path:
    sys.path.insert(0, str(WEB_DIR))

import ai_sorter  # noqa: E402


def _make_xlsx_bytes() -> bytes:
    wb = openpyxl.Workbook()
    ws = wb.active
    ws.title = "CIRI_Counts"
    ws.append(["circRNA_ID", "DESeq2_padj", "log2FoldChange", "Sorghum_Line"])
    ws.append(["chr1:100|200", 0.001, 2.4, "Salt_Treated"])
    wb.properties.title = "Sorghum circRNA Differential Expression"
    buf = io.BytesIO()
    wb.save(buf)
    return buf.getvalue()


def _make_pptx_bytes() -> bytes:
    prs = Presentation()
    slide = prs.slides.add_slide(prs.slide_layouts[0])
    slide.shapes.title.text = "Quarterly Product Roadmap"
    slide.placeholders[1].text = "Milestones, KPIs, stakeholders, and sprint deliverables."
    buf = io.BytesIO()
    prs.save(buf)
    return buf.getvalue()


def _make_odt_bytes() -> bytes:
    content_xml = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<office:document-content xmlns:office="urn:oasis:names:tc:opendocument:xmlns:office:1.0" '
        'xmlns:text="urn:oasis:names:tc:opendocument:xmlns:text:1.0">'
        "<office:body><office:text>"
        "<text:p>Patient hospital prescription diagnosis blood cholesterol hemoglobin</text:p>"
        "</office:text></office:body></office:document-content>"
    )
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("content.xml", content_xml)
    return buf.getvalue()


def _make_ipynb_bytes() -> bytes:
    nb = {
        "cells": [
            {
                "cell_type": "markdown",
                "source": ["# Trimmomatic RNA-seq pipeline\n", "Align FASTQ reads from SRA with HISAT2 and StringTie.\n"],
                "outputs": [],
            },
            {
                "cell_type": "code",
                "source": ["import os\n", "# Run fastqc and salmon on SRR samples\n"],
                "outputs": [{"output_type": "stream", "text": ["A" * 50000]}],
            },
        ],
        "metadata": {},
        "nbformat": 4,
        "nbformat_minor": 5,
    }
    return json.dumps(nb).encode("utf-8")


def _make_meta_only_pdf_bytes() -> bytes:
    doc = pymupdf.open()
    doc.new_page()
    doc.set_metadata({
        "title": "Tax Invoice GST Billing Receipt",
        "subject": "Quarterly Payment",
        "keywords": "invoice, tax, gst, receipt",
    })
    buf = doc.tobytes()
    doc.close()
    return buf


def _make_ocr_receipt_png_bytes() -> bytes:
    im = Image.new("RGB", (1000, 360), "white")
    draw = ImageDraw.Draw(im)
    font = None
    for cand in (r"C:\Windows\Fonts\arial.ttf", r"C:\Windows\Fonts\segoeui.ttf"):
        if Path(cand).exists():
            font = ImageFont.truetype(cand, 42)
            break
    if font is None:
        font = ImageFont.load_default()
    draw.text((40, 40), "TAX INVOICE RECEIPT", fill="black", font=font)
    draw.text((40, 120), "GST TOTAL AMOUNT INR 4500", fill="black", font=font)
    draw.text((40, 200), "PAYMENT RECEIVED BILLING", fill="black", font=font)
    buf = io.BytesIO()
    im.save(buf, format="PNG")
    return buf.getvalue()


class TestAiSorterImprovements(unittest.TestCase):
    def test_xlsx_extraction_and_bioinformatics_classification(self) -> None:
        data = _make_xlsx_bytes()
        info = ai_sorter.extract_file_content(
            "table_export.xlsx",
            "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
            data,
        )
        self.assertIn("CIRI_Counts", info["excerpt"])
        self.assertIn("circRNA_ID", info["excerpt"])
        res = ai_sorter._classify_local(
            "table_export.xlsx",
            "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
            len(data),
            info["excerpt"],
            [],
        )
        self.assertEqual(res["folder"], "Bioinformatics & Genomics")

    def test_pptx_odt_ipynb_and_pdf_metadata(self) -> None:
        pptx_bytes = _make_pptx_bytes()
        pptx_info = ai_sorter.extract_file_content(
            "deck.pptx",
            "application/vnd.openxmlformats-officedocument.presentationml.presentation",
            pptx_bytes,
        )
        self.assertIn("Roadmap", pptx_info["excerpt"])
        pptx_res = ai_sorter._classify_local("deck.pptx", "application/vnd.openxmlformats-officedocument.presentationml.presentation", len(pptx_bytes), pptx_info["excerpt"], [])
        self.assertEqual(pptx_res["folder"], "Work & Projects")

        odt_bytes = _make_odt_bytes()
        odt_info = ai_sorter.extract_file_content("visit.odt", "application/vnd.oasis.opendocument.text", odt_bytes)
        odt_res = ai_sorter._classify_local("visit.odt", "application/vnd.oasis.opendocument.text", len(odt_bytes), odt_info["excerpt"], [])
        self.assertEqual(odt_res["folder"], "Medical Records")

        nb_bytes = _make_ipynb_bytes()
        nb_info = ai_sorter.extract_file_content("colab_run.ipynb", "application/json", nb_bytes)
        self.assertNotIn("A" * 1000, nb_info["excerpt"])
        nb_res = ai_sorter._classify_local("colab_run.ipynb", "application/json", len(nb_bytes), nb_info["excerpt"], [])
        self.assertEqual(nb_res["folder"], "Bioinformatics & Genomics")

        pdf_bytes = _make_meta_only_pdf_bytes()
        pdf_info = ai_sorter.extract_file_content("scan_01.pdf", "application/pdf", pdf_bytes)
        pdf_res = ai_sorter._classify_local("scan_01.pdf", "application/pdf", len(pdf_bytes), pdf_info["excerpt"], [])
        self.assertEqual(pdf_res["folder"], "Tax & Finance")

    def test_compound_bioinformatics_extension_and_run_id(self) -> None:
        self.assertEqual(ai_sorter._effective_ext("SRR17344416_1.fastq.gz"), ".fastq.gz")
        res = ai_sorter._classify_local("SRR17344416_1.fastq.gz", "application/gzip", 1024, "", [])
        self.assertEqual(res["folder"], "Bioinformatics & Genomics")

        res_txt = ai_sorter._classify_local("SRR99887766_summary.txt", "text/plain", 128, "", [])
        self.assertEqual(res_txt["folder"], "Bioinformatics & Genomics")

    def test_corrupt_office_zip_does_not_crash(self) -> None:
        info = ai_sorter.extract_file_content("broken.xlsx", "application/octet-stream", b"not a zip")
        self.assertEqual(info["excerpt"], "")
        info2 = ai_sorter.extract_file_content("broken.pptx", "application/octet-stream", b"PK\x03\x04bad")
        self.assertEqual(info2["excerpt"], "")

    @unittest.skipUnless(os.name == "nt", "Windows built-in OCR only runs on Windows")
    def test_windows_builtin_ocr_classifies_generic_receipt_image(self) -> None:
        png_bytes = _make_ocr_receipt_png_bytes()
        info = ai_sorter.extract_file_content(
            "IMG_9999.png",
            "image/png",
            png_bytes,
            include_image_data_url=False,
            include_ocr=True,
        )
        self.assertIn("INVOICE", info["excerpt"].upper())
        res = ai_sorter._classify_local("IMG_9999.png", "image/png", len(png_bytes), info["excerpt"], [])
        self.assertEqual(res["folder"], "Tax & Finance")

    def test_cli_sort_returns_additive_metadata_and_keeps_dynamic_folders(self) -> None:
        cli_path = WEB_DIR / "cli.py"
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "SRR17344416_1.fastq.gz").write_bytes(b"\x1f\x8b")
            (root / "alpha_beta_widget.bin").write_bytes(b"\x00\x01\x02")
            (root / "invoice_2026.txt").write_text("Invoice GST receipt total INR 900", encoding="utf-8")

            proc = subprocess.run(
                [sys.executable, str(cli_path), "sort", str(root), "--dry-run", "--no-ocr", "--json"],
                capture_output=True,
                text=True,
                encoding="utf-8",
                timeout=30,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            payload = json.loads(proc.stdout)
            by_name = {it["file"]: it for it in payload["items"]}
            self.assertEqual(by_name["SRR17344416_1.fastq.gz"]["folder"], "Bioinformatics & Genomics")
            self.assertEqual(by_name["invoice_2026.txt"]["folder"], "Tax & Finance")
            # Dynamic 2-word folder behavior preserved (choice #3)
            self.assertEqual(by_name["alpha_beta_widget.bin"]["folder"], "Alpha Beta")
            for it in payload["items"]:
                self.assertIn("summary", it)
                self.assertIn("tags", it)
                self.assertIn("engine", it)
                self.assertEqual(it["engine"], "local-smart")


if __name__ == "__main__":
    unittest.main()
