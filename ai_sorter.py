from __future__ import annotations

import base64
import http.client
import io
import json
import math
import os
import re
import urllib.error
import urllib.request
import zipfile
from collections import Counter
from pathlib import Path
from typing import Any

import pymupdf
from lxml import etree
from PIL import Image

TEXT_EXTENSIONS = {
    ".txt", ".md", ".markdown", ".csv", ".tsv", ".json", ".yaml", ".yml",
    ".toml", ".log", ".ini", ".cfg", ".xml", ".html", ".htm", ".css",
    ".js", ".jsx", ".ts", ".tsx", ".mjs", ".py", ".rb", ".go", ".rs",
    ".java", ".c", ".h", ".cpp", ".hpp", ".cs", ".sh", ".ps1", ".sql", ".rtf",
}

_1099_RE = re.compile(r"\b1099(?:-[a-z]+)?\b", re.IGNORECASE)
_ET_AL_RE = re.compile(r"\bet\s+al\.?\b", re.IGNORECASE)
_TOK_RE = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9_-]{1,31}")
_SUBSPLIT_RE = re.compile(r"[_-]+")
_SPACE_RE = re.compile(r"[ \t]+")
_MULTISPACE_RE = re.compile(r"\s+")
_SENT_SPLIT_RE = re.compile(r"(?<=[.!?])\s+")
_BAD_FOLDER_CHARS_RE = re.compile(r'[\x00-\x1f\x7f\\/:*?"<>|]+')
_NOISE_STEM_RE = re.compile(
    r"(?:^|[\s_-])(?:merged|compressed|expanded|locked|final|copy|draft|untitled|download|output|scanned|scan|v\d+|rev\d+|doc\d*|img\d*|pxl|dsc|\d{8}|\d{4}-\d{2}-\d{2})(?=$|[\s_-])",
    re.IGNORECASE,
)

_STOPWORDS = {
    "the", "and", "for", "with", "that", "this", "from", "are", "was", "were",
    "have", "has", "had", "not", "but", "you", "your", "our", "all", "any",
    "can", "will", "into", "about", "page", "file", "document", "copy", "new",
    "data", "pdf", "doc", "docx", "jpg", "jpeg", "png", "img", "scan", "final",
    "version", "draft", "untitled", "download", "output", "merged", "compressed",
    "expanded", "one", "two", "three", "also", "more", "some", "than", "then",
    "when", "what", "which", "who", "how", "been", "being", "its", "their",
    "there", "here", "other", "such", "only", "very", "just", "over", "under",
    "may", "might", "must", "should", "would", "could", "per", "via", "use",
    "used", "using", "http", "https", "www", "com", "org", "net", "refers",
    "these", "those", "both", "each", "between", "through", "within", "without",
    "during", "before", "after", "while", "where", "well", "many", "much",
    "most", "first", "second", "third", "based", "including", "include", "includes",
    "often", "known", "like", "make", "makes", "made", "part", "form", "type",
    "system", "systems", "method", "methods", "process", "approach", "model",
    "models", "study", "studies", "chapter", "section", "figure", "table",
    "review", "overview", "introduction", "example", "examples", "result", "results",
    "however", "therefore", "thus", "further", "high", "low", "large", "small",
    "different", "various", "specific", "general", "common", "important", "potential",
    "present", "provide", "provides", "required", "require", "requires", "number",
    "level", "levels", "state", "time", "year", "years", "work", "case", "cases",
    "information", "analysis", "development", "production", "control", "design",
    "report", "reports", "summary", "terms", "total", "amount", "account",
}

# Domain taxonomy with calibrated anchor weights (avoid weak generic English words!)
# Each rule specifies strong anchor keywords; matching requires either >=2 distinct
# keywords OR a single high-weight (>=6) keyword OR a filename/title anchor hit.
_DOMAIN_RULES: list[dict[str, Any]] = [
    {
        "folder": "Science & Biotech",
        "description": "Biology, biotechnology, molecular science, chemistry, physics, and scientific references",
        "keywords": {
            "pharming": 8, "biotech": 7, "biotechnology": 8, "molecular": 7, "genetics": 7,
            "genetic": 6, "genetically": 6, "genome": 7, "genomic": 7, "genomics": 7,
            "transgenic": 8, "bioreactor": 8, "biopharmaceutical": 8, "biopharmaceuticals": 8,
            "biological": 5, "biology": 7, "botany": 7, "botanical": 7, "plant": 5, "plants": 4,
            "cell": 4, "cells": 4, "cellular": 6, "protein": 6, "proteins": 6, "enzyme": 6,
            "enzymes": 6, "antibody": 7, "antibodies": 7, "peptide": 7, "dna": 7, "rna": 7,
            "mrna": 8, "plasmid": 8, "pcr": 7, "crispr": 8, "gene": 6, "genes": 6,
            "expression": 4, "recombinant": 8, "chloroplast": 8, "agrobacterium": 8,
            "fermentation": 6, "microbiology": 7, "microbe": 6, "microbial": 6, "organism": 6,
            "organisms": 5, "species": 5, "ecology": 7, "ecosystem": 6, "photosynthesis": 8,
            "chemistry": 7, "chemical": 5, "molecule": 6, "molecules": 6, "biochemistry": 8,
            "physics": 7, "quantum": 7, "thermodynamics": 7, "polymer": 6, "assay": 6,
            "metabolite": 7, "metabolic": 6, "tissue": 4, "culture": 3, "pharmacology": 7,
            "pharmaceutical": 6, "biosafety": 7, "crop": 5, "crops": 5, "agriculture": 6,
            "agricultural": 5, "vaccine": 5, "vaccines": 5, "antigen": 7, "pathogen": 7,
            "neuroscience": 7, "evolution": 5, "mutation": 6, "chromosome": 7,
        },
        "tags": ["science", "biotech"],
    },
    {
        "folder": "Tax & Finance",
        "description": "Taxes, invoices, receipts, payslips, and banking records",
        "keywords": {
            "invoice": 7, "receipt": 7, "tax": 6, "itr": 7, "gst": 7, "vat": 6,
            "tds": 7, "w2": 7, "1099": 7, "salary": 6, "payslip": 8, "payroll": 7,
            "bank": 5, "statement": 4, "balance": 4, "transaction": 5, "transactions": 5,
            "payment": 5, "subtotal": 6, "billing": 5, "debit": 6, "credit": 4,
            "expense": 5, "expenses": 5, "budget": 5, "audit": 5, "ledger": 6,
            "refund": 5, "remittance": 7, "finance": 6, "financial": 5, "inr": 5,
            "usd": 4, "eur": 4, "rupees": 5, "dividend": 6, "mutual": 4, "investment": 5,
            "brokerage": 7, "equity": 4, "ifsc": 7, "upi": 6, "neft": 7, "rtgs": 7,
            "iban": 7, "swift": 4, "taxable": 7, "withholding": 6, "deduction": 5,
        },
        "tags": ["finance", "billing"],
    },
    {
        "folder": "Medical Records",
        "description": "Prescriptions, lab reports, diagnoses, and health documents",
        "keywords": {
            "patient": 7, "doctor": 5, "hospital": 7, "clinic": 7, "diagnosis": 8,
            "prescription": 8, "rx": 6, "dosage": 7, "tablet": 4, "blood": 5,
            "hemoglobin": 8, "cholesterol": 8, "glucose": 7, "thyroid": 8, "xray": 7,
            "mri": 7, "ultrasound": 7, "vaccination": 7, "medical": 7, "symptom": 6,
            "symptoms": 6, "allergy": 6, "discharge": 6, "pathology": 8, "radiology": 8,
            "biopsy": 8, "dental": 6, "physician": 7, "clinical": 5, "cardiology": 8,
            "hematology": 8, "serum": 5, "creatinine": 8, "bp": 3, "ecg": 7,
        },
        "tags": ["medical", "health"],
    },
    {
        "folder": "Identity & KYC",
        "description": "Passports, IDs, licenses, certificates, and verification records",
        "keywords": {
            "passport": 8, "aadhaar": 8, "aadhar": 8, "kyc": 7, "licence": 6,
            "license": 5, "driving": 5, "voter": 7, "ssn": 7, "identity": 6,
            "identification": 6, "citizenship": 7, "visa": 7, "nationality": 7,
            "dob": 6, "epic": 5, "idcard": 8, "pancard": 8, "domicile": 7,
        },
        "tags": ["identity", "kyc"],
    },
    {
        "folder": "Legal & Contracts",
        "description": "Agreements, NDAs, terms, notices, and legal filings",
        "keywords": {
            "agreement": 6, "contract": 6, "nda": 8, "confidential": 5, "clause": 6,
            "hereby": 7, "whereas": 7, "indemnify": 8, "indemnification": 8,
            "liability": 6, "jurisdiction": 7, "arbitration": 7, "termination": 5,
            "warranty": 5, "lease": 7, "tenancy": 7, "affidavit": 8, "deed": 7,
            "attorney": 6, "legal": 6, "court": 5, "witness": 5, "litigation": 7,
            "covenant": 7, "plaintiff": 8, "defendant": 8, "statute": 6,
        },
        "tags": ["legal", "contract"],
    },
    {
        "folder": "Insurance",
        "description": "Insurance policies, claims, premiums, and coverage documents",
        "keywords": {
            "insurance": 8, "policy": 4, "premium": 6, "coverage": 6, "insured": 7,
            "nominee": 7, "deductible": 7, "underwriting": 8, "policyholder": 8,
            "insurer": 7, "beneficiary": 6, "maturity": 5, "suminsured": 8,
        },
        "tags": ["insurance", "policy"],
    },
    {
        "folder": "Travel & Bookings",
        "description": "Flights, hotels, boarding passes, itineraries, and tickets",
        "keywords": {
            "flight": 7, "boarding": 8, "itinerary": 8, "hotel": 6, "booking": 5,
            "reservation": 6, "pnr": 8, "airline": 7, "airport": 7, "departure": 6,
            "arrival": 6, "terminal": 5, "baggage": 7, "ticket": 5, "train": 5,
            "checkin": 7, "checkout": 6, "travel": 6, "irctc": 8, "airways": 7,
            "indigo": 6, "emirates": 7, "lufthansa": 7, "passport": 3,
        },
        "tags": ["travel", "booking"],
    },
    {
        "folder": "Resume & Career",
        "description": "Resumes, CVs, cover letters, offer letters, and job applications",
        "keywords": {
            "resume": 8, "curriculum": 7, "vitae": 7, "employment": 5, "linkedin": 6,
            "portfolio": 6, "recruiter": 7, "internship": 6, "achievements": 5,
            "certifications": 5, "designation": 6, "candidate": 5, "applicant": 5,
            "compensation": 6, "offerletter": 8, "ctc": 6,
        },
        "tags": ["career", "resume"],
    },
    {
        "folder": "Education & Study",
        "description": "Courses, assignments, lecture notes, syllabi, and exams",
        "keywords": {
            "syllabus": 8, "lecture": 6, "assignment": 6, "homework": 7, "exam": 6,
            "midterm": 7, "semester": 6, "university": 4, "college": 4, "course": 4,
            "student": 5, "professor": 5, "textbook": 6, "quiz": 6, "transcript": 7,
            "marksheet": 8, "diploma": 7, "thesis": 6, "dissertation": 7, "worksheet": 7,
        },
        "tags": ["education", "study"],
    },
    {
        "folder": "Research Papers",
        "description": "Academic papers, experiments, citations, and peer-reviewed studies",
        "keywords": {
            "abstract": 6, "methodology": 6, "references": 4, "arxiv": 8, "doi": 7,
            "dataset": 5, "hypothesis": 6, "neural": 6, "transformer": 6, "benchmark": 5,
            "ieee": 7, "acm": 6, "journal": 5, "conference": 4, "citation": 6,
            "citations": 6, "theorem": 7, "lemma": 7, "bibliography": 7, "peerreviewed": 8,
            "preprint": 7, "pubmed": 7, "et al": 6,
        },
        "tags": ["research", "paper"],
    },
    {
        "folder": "Engineering & Tech",
        "description": "Hardware, electronics, mechanical, aerospace, and engineering docs",
        "keywords": {
            "circuit": 7, "voltage": 7, "pcb": 7, "microcontroller": 8, "sensor": 6,
            "robotics": 7, "firmware": 7, "semiconductor": 8, "amplifier": 7,
            "aerospace": 7, "mechanical": 6, "turbine": 7, "cad": 6, "schematic": 7,
            "arduino": 8, "raspberry": 6, "antenna": 7, "battery": 5, "automotive": 6,
        },
        "tags": ["engineering", "tech"],
    },
    {
        "folder": "Utilities & Bills",
        "description": "Electricity, internet, water, gas, and mobile utility bills",
        "keywords": {
            "electricity": 8, "kwh": 8, "meter": 6, "broadband": 8, "wifi": 5,
            "telecom": 7, "airtel": 7, "jio": 7, "verizon": 7, "comcast": 7,
            "utility": 7, "postpaid": 7, "recharge": 6, "tariff": 6, "ebill": 7,
        },
        "tags": ["utilities", "bills"],
    },
    {
        "folder": "Real Estate",
        "description": "Rent agreements, property deeds, mortgages, and home records",
        "keywords": {
            "property": 6, "mortgage": 8, "rent": 6, "landlord": 8, "tenant": 8,
            "apartment": 5, "escrow": 8, "appraisal": 7, "sqft": 7, "registry": 6,
        },
        "tags": ["property", "housing"],
    },
    {
        "folder": "Software & Code",
        "description": "Source code, configs, API specs, schemas, and developer logs",
        "keywords": {
            "const": 5, "import": 4, "async": 6, "await": 6, "endpoint": 5,
            "json": 4, "yaml": 5, "sql": 6, "docker": 7, "kubernetes": 7,
            "git": 5, "readme": 7, "changelog": 7, "traceback": 7, "schema": 5,
            "database": 5, "debug": 5, "typescript": 7, "python": 5, "javascript": 6,
            "react": 5, "postgres": 7, "starlette": 8, "uvicorn": 8, "dockerfile": 8,
        },
        "tags": ["code", "software"],
    },
    {
        "folder": "Work & Projects",
        "description": "Proposals, roadmaps, meeting minutes, OKRs, and business plans",
        "keywords": {
            "roadmap": 7, "milestone": 6, "milestones": 6, "sprint": 6, "agenda": 7,
            "minutes": 5, "meeting": 5, "stakeholder": 7, "stakeholders": 7,
            "deliverable": 7, "deliverables": 7, "kpi": 7, "okr": 7, "quarterly": 5,
            "standup": 7, "retrospective": 7, "memo": 6, "pitch": 5, "proposal": 6,
        },
        "tags": ["work", "project"],
    },
    {
        "folder": "Spreadsheets & Data",
        "description": "CSV tables, exports, metrics, and tabular datasets",
        "keywords": {
            "csv": 6, "tsv": 6, "spreadsheet": 8, "excel": 7, "workbook": 7,
            "metrics": 5, "inventory": 6, "catalog": 5, "pivot": 6, "xlsx": 7,
        },
        "tags": ["data", "table"],
    },
    {
        "folder": "Guides & Manuals",
        "description": "User manuals, setup instructions, handbooks, and tutorials",
        "keywords": {
            "manual": 7, "handbook": 7, "tutorial": 6, "troubleshooting": 7,
            "installation": 5, "quickstart": 8, "faq": 6, "instructions": 5,
        },
        "tags": ["guide", "manual"],
    },
    {
        "folder": "Shopping & Orders",
        "description": "Order confirmations, shipping notices, and product receipts",
        "keywords": {
            "shipping": 6, "delivery": 5, "tracking": 6, "shipment": 7, "amazon": 7,
            "flipkart": 7, "courier": 7, "sku": 7, "dispatched": 7, "delivered": 5,
        },
        "tags": ["shopping", "orders"],
    },
    {
        "folder": "Screenshots",
        "description": "Screen captures and interface snapshots",
        "keywords": {
            "screenshot": 9, "screengrab": 9, "screencap": 9, "snip": 6,
        },
        "tags": ["screenshot", "image"],
    },
    {
        "folder": "Photos & Media",
        "description": "Photographs, portraits, graphics, audio, and video clips",
        "keywords": {
            "photo": 6, "dsc": 6, "pxl": 6, "dcim": 7, "portrait": 6,
            "selfie": 7, "wallpaper": 7, "poster": 5, "logo": 5, "illustration": 6,
            "podcast": 6, "vacation": 5, "wedding": 6, "birthday": 6,
        },
        "tags": ["media", "photo"],
    },
    {
        "folder": "Notes & Writing",
        "description": "Drafts, articles, journals, markdown notes, and essays",
        "keywords": {
            "notes": 6, "journal": 6, "diary": 7, "essay": 6, "article": 5,
            "blog": 5, "outline": 5, "todo": 6, "checklist": 6, "markdown": 6,
        },
        "tags": ["notes", "writing"],
    },
]

_EXT_FALLBACK_FOLDERS: dict[str, tuple[str, str, list[str]]] = {
    ".py": ("Software & Code", "Source code, configs, and scripts", ["code", "python"]),
    ".js": ("Software & Code", "Source code, configs, and scripts", ["code", "javascript"]),
    ".ts": ("Software & Code", "Source code, configs, and scripts", ["code", "typescript"]),
    ".tsx": ("Software & Code", "Source code, configs, and scripts", ["code", "react"]),
    ".jsx": ("Software & Code", "Source code, configs, and scripts", ["code", "react"]),
    ".json": ("Software & Code", "Source code, configs, and scripts", ["data", "json"]),
    ".yaml": ("Software & Code", "Source code, configs, and scripts", ["config", "yaml"]),
    ".yml": ("Software & Code", "Source code, configs, and scripts", ["config", "yaml"]),
    ".sql": ("Software & Code", "Database queries and schemas", ["code", "sql"]),
    ".sh": ("Software & Code", "Shell scripts and automation", ["code", "shell"]),
    ".ps1": ("Software & Code", "PowerShell scripts and automation", ["code", "powershell"]),
    ".html": ("Software & Code", "Web pages and markup", ["web", "html"]),
    ".css": ("Software & Code", "Stylesheets and UI rules", ["web", "css"]),
    ".csv": ("Spreadsheets & Data", "CSV tables, exports, and datasets", ["data", "csv"]),
    ".tsv": ("Spreadsheets & Data", "Tabular datasets and exports", ["data", "tsv"]),
    ".md": ("Notes & Writing", "Markdown notes, drafts, and docs", ["notes", "markdown"]),
    ".markdown": ("Notes & Writing", "Markdown notes, drafts, and docs", ["notes", "markdown"]),
    ".txt": ("Notes & Writing", "Plain text notes and snippets", ["notes", "text"]),
    ".log": ("Software & Code", "Logs and diagnostic output", ["logs", "diagnostics"]),
    ".mp3": ("Photos & Media", "Audio recordings and music", ["audio", "media"]),
    ".wav": ("Photos & Media", "Audio recordings and music", ["audio", "media"]),
    ".m4a": ("Photos & Media", "Audio recordings and music", ["audio", "media"]),
    ".ogg": ("Photos & Media", "Audio recordings and music", ["audio", "media"]),
    ".mp4": ("Photos & Media", "Videos and recordings", ["video", "media"]),
    ".webm": ("Photos & Media", "Videos and recordings", ["video", "media"]),
    ".mov": ("Photos & Media", "Videos and recordings", ["video", "media"]),
    ".zip": ("Archives", "Compressed bundles and backups", ["archive", "zip"]),
    ".tar": ("Archives", "Compressed bundles and backups", ["archive"]),
    ".gz": ("Archives", "Compressed bundles and backups", ["archive"]),
}


def has_external_ai() -> bool:
    return bool(os.environ.get("GEMINI_API_KEY", "").strip() or os.environ.get("AI_API_KEY", "").strip())


def _tokenize(text: str) -> list[str]:
    if not text:
        return []
    out: list[str] = []
    for tok in _TOK_RE.findall(text.lower()):
        for p in _SUBSPLIT_RE.split(tok):
            if len(p) >= 2 and p not in _STOPWORDS:
                out.append(p)
    return out


def _clean_stem_for_topic(file_name: str) -> str:
    stem = Path(file_name or "").stem
    cleaned = _NOISE_STEM_RE.sub(" ", stem)
    cleaned = _SUBSPLIT_RE.sub(" ", cleaned)
    return _MULTISPACE_RE.sub(" ", cleaned).strip()


def _clean_folder_name(name: str) -> str:
    cleaned = _BAD_FOLDER_CHARS_RE.sub(" ", str(name or "")).strip()
    cleaned = _MULTISPACE_RE.sub(" ", cleaned)
    return cleaned[:48] or "Unsorted"


def _truncate_words(text: str, max_len: int) -> str:
    s = _MULTISPACE_RE.sub(" ", (text or "").strip())
    if len(s) <= max_len:
        return s
    cut = s[: max_len - 1]
    sp = cut.rfind(" ")
    if sp > max_len // 2:
        cut = cut[:sp]
    return cut.rstrip(" ,;:-") + "…"


def _extract_docx_text(data: bytes, max_chars: int = 6000) -> str:
    parts: list[str] = []
    total = 0
    max_xml_bytes = 8 * 1024 * 1024
    try:
        with zipfile.ZipFile(io.BytesIO(data), "r") as zf:
            info = zf.getinfo("word/document.xml")
            if info.file_size > max_xml_bytes:
                return ""
            with zf.open(info, "r") as fh:
                xml_bytes = fh.read(max_xml_bytes + 1)
            if len(xml_bytes) > max_xml_bytes:
                return ""
        parser = etree.XMLParser(resolve_entities=False, no_network=True, huge_tree=False)
        root = etree.fromstring(xml_bytes, parser=parser)
        for elem in root.iter():
            if elem.tag.endswith("}p"):
                txt = "".join(t.text or "" for t in elem.iter() if t.tag.endswith("}t")).strip()
                if txt:
                    parts.append(txt)
                    total += len(txt)
                    if total >= max_chars:
                        break
    except Exception:
        return ""
    return "\n".join(parts)[:max_chars]


def _extract_pdf_text(data: bytes, max_chars: int = 6000) -> str:
    """Fast adaptive PDF text extraction: read pages 1-3 first; peek 4-5 only if sparse."""
    try:
        doc = pymupdf.open(stream=data, filetype="pdf")
    except Exception:
        return ""
    try:
        if doc.is_encrypted:
            return ""
        chunks: list[str] = []
        total = 0
        page_count = len(doc)
        first_limit = min(page_count, 3)
        for i in range(first_limit):
            t = doc[i].get_text("text", flags=0) or ""
            t = _SPACE_RE.sub(" ", t).strip()
            if t:
                chunks.append(t)
                total += len(t)
                if total >= max_chars:
                    break
        if total < 200 and page_count > 3:
            for i in range(3, min(page_count, 5)):
                t = doc[i].get_text("text", flags=0) or ""
                t = _SPACE_RE.sub(" ", t).strip()
                if t:
                    chunks.append(t)
                    total += len(t)
                    if total >= max_chars:
                        break
        return "\n".join(chunks)[:max_chars]
    finally:
        doc.close()


def _extract_image_hint(file_name: str, data: bytes, need_data_url: bool = False) -> tuple[str, str | None]:
    hint_parts: list[str] = []
    data_url: str | None = None
    try:
        with Image.open(io.BytesIO(data)) as im:
            w, h = im.size
            hint_parts.append(f"Image dimensions {w}x{h}")
            ratio = (w / h) if h else 1.0
            if ratio >= 1.55 and w >= 1000:
                hint_parts.append("wide landscape screenshot or photo")
            elif ratio <= 0.62 and h >= 1000:
                hint_parts.append("tall phone screenshot or scanned receipt")
            if need_data_url and len(data) <= 3_500_000:
                thumb = im.convert("RGB")
                thumb.thumbnail((512, 512))
                buf = io.BytesIO()
                thumb.save(buf, format="JPEG", quality=72)
                b64 = base64.b64encode(buf.getvalue()).decode("ascii")
                data_url = f"data:image/jpeg;base64,{b64}"
    except Exception:
        pass
    return "; ".join(hint_parts), data_url


def extract_file_content(
    file_name: str,
    mime_type: str,
    data: bytes,
    max_chars: int = 6000,
    include_image_data_url: bool | None = None,
) -> dict[str, Any]:
    need_img = has_external_ai() if include_image_data_url is None else include_image_data_url
    ext = Path(file_name or "").suffix.lower()
    mime = (mime_type or "").lower()
    excerpt = ""
    image_data_url: str | None = None

    if mime == "application/pdf" or ext == ".pdf":
        excerpt = _extract_pdf_text(data, max_chars=max_chars)
    elif ext == ".docx" or "wordprocessingml" in mime:
        excerpt = _extract_docx_text(data, max_chars=max_chars)
    elif ext in TEXT_EXTENSIONS or mime.startswith("text/") or mime in {"application/json", "application/xml"}:
        try:
            excerpt = data[:100_000].decode("utf-8", errors="ignore")[:max_chars]
        except Exception:
            excerpt = ""
    elif mime.startswith("image/") or ext in {".png", ".jpg", ".jpeg", ".webp", ".gif", ".bmp"}:
        excerpt, image_data_url = _extract_image_hint(file_name, data, need_data_url=need_img)

    return {"excerpt": excerpt.strip(), "image_data_url": image_data_url}


def _extractive_summary(file_name: str, mime_type: str, excerpt: str, max_summary_len: int = 210) -> tuple[str, list[str], list[str]]:
    clean_lines = [_MULTISPACE_RE.sub(" ", ln).strip() for ln in (excerpt or "").splitlines()]
    clean_lines = [ln for ln in clean_lines if len(ln) >= 14 and not ln.startswith("Image dimensions")]

    topic_stem = _clean_stem_for_topic(file_name)
    text_tokens = _tokenize(f"{topic_stem} {topic_stem} {excerpt[:5000]}")
    freq = Counter(text_tokens)
    top_tags = [tok for tok, _ in freq.most_common(12) if len(tok) >= 3 and not tok.startswith("0x")][:5]

    if not clean_lines:
        ext = Path(file_name).suffix.lower().lstrip(".") or (mime_type.split("/")[-1] if "/" in mime_type else "file")
        if excerpt.startswith("Image dimensions"):
            summary = _truncate_words(f"{ext.upper()} image — {excerpt}", max_summary_len)
            return summary, [excerpt[:90]], (top_tags or [ext, "image"])[:5]
        summary = _truncate_words(f"{ext.upper()} file named '{file_name}'.", max_summary_len)
        return summary, [], (top_tags or [ext])[:5]

    sentences: list[str] = []
    for ln in clean_lines[:30]:
        for p in _SENT_SPLIT_RE.split(ln):
            s = p.strip(" -•*\t")
            if 20 <= len(s) <= 240:
                sentences.append(s)
    if not sentences:
        sentences = clean_lines[:6]

    scored: list[tuple[float, int, str]] = []
    for idx, s in enumerate(sentences[:30]):
        stoks = _tokenize(s)
        if not stoks:
            continue
        score = sum(freq.get(t, 0) for t in set(stoks)) / (len(stoks) ** 0.5)
        if idx < 2:
            score *= 1.3
        scored.append((score, idx, s))
    scored.sort(key=lambda x: (-x[0], x[1]))

    if scored:
        summary = _truncate_words(scored[0][2], max_summary_len)
        key_points = [_truncate_words(item[2], 90) for item in scored[:4]]
    else:
        summary = _truncate_words(" ".join(clean_lines[:2]), max_summary_len)
        key_points = [_truncate_words(ln, 90) for ln in clean_lines[:3]]

    return summary, key_points[:5], top_tags[:5]


def _classify_local(
    file_name: str,
    mime_type: str,
    size: int,
    excerpt: str,
    folders: list[dict[str, Any]],
) -> dict[str, Any]:
    topic_stem = _clean_stem_for_topic(file_name)
    ext = Path(file_name or "").suffix.lower()

    name_tokens = _tokenize(topic_stem)
    name_set = set(name_tokens)
    lead_tokens = _tokenize(excerpt[:400])
    lead_set = set(lead_tokens)
    body_tokens = _tokenize(excerpt[:6000])

    # Weighted frequency: filename strongly defines topic; opening paragraph defines subject
    combined_freq: Counter[str] = Counter(body_tokens)
    for lt in lead_tokens:
        combined_freq[lt] += 2
    for nt in name_tokens:
        combined_freq[nt] += 5

    # Small bigram awareness for exact phrases (e.g. "et al")
    excerpt_low = excerpt[:3000].lower()

    summary, key_points, content_tags = _extractive_summary(file_name, mime_type, excerpt, max_summary_len=210)
    existing_by_lower = {str(f.get("name", "")).strip().lower(): f for f in folders if f.get("name")}

    # 1. Score existing user folders directly (prefer reusing relevant user folders!)
    best_existing: tuple[float, dict[str, Any], list[str]] | None = None
    for folder in folders:
        fname = str(folder.get("name", "")).strip()
        if not fname or fname.lower() in {"duplicates", "unsorted"}:
            continue
        ftoks = set(_tokenize(f"{fname} {folder.get('description') or ''}"))
        hits = [t for t in ftoks if combined_freq.get(t, 0) > 0]
        if not hits:
            continue
        name_hit_bonus = sum(4.0 for t in hits if t in name_set)
        score = sum(min(combined_freq[t], 4) * 2.5 for t in hits) + name_hit_bonus
        if best_existing is None or score > best_existing[0]:
            best_existing = (score, folder, hits)

    # 2. Score domain rules requiring solid anchor evidence (prevents weak false positives!)
    scored_rules: list[tuple[float, dict[str, Any], list[str], int]] = []
    for rule in _DOMAIN_RULES:
        hits: list[str] = []
        anchor_hits = 0
        has_title_or_lead_anchor = False
        score = 0.0
        for kw, weight in rule["keywords"].items():
            if kw == "et al":
                if _ET_AL_RE.search(excerpt_low):
                    hits.append(kw)
                    anchor_hits += 1
                    score += weight
                continue
            if kw == "1099":
                if _1099_RE.search(f"{topic_stem} {excerpt_low}"):
                    hits.append(kw)
                    anchor_hits += 1
                    score += weight
                continue
            if " " in kw:
                if re.search(rf"\b{re.escape(kw)}\b", excerpt_low):
                    hits.append(kw)
                    anchor_hits += 1
                    score += weight
                continue
            cnt = combined_freq.get(kw, 0)
            if cnt > 0:
                hits.append(kw)
                if weight >= 5:
                    anchor_hits += 1
                if kw in name_set:
                    has_title_or_lead_anchor = True
                    score += weight * 1.9
                elif kw in lead_set:
                    has_title_or_lead_anchor = True
                    score += weight * 1.35
                else:
                    score += weight * (1.0 + min(cnt - 1, 3) * 0.25)

        if not hits:
            continue
        # Gate: require strong evidence (prevents 1-2 generic words in a long PDF from hijacking it!)
        strong_enough = (
            anchor_hits >= 2
            or (has_title_or_lead_anchor and score >= 7.0)
            or score >= 14.0
        )
        if strong_enough:
            scored_rules.append((score, rule, hits, anchor_hits))

    scored_rules.sort(key=lambda x: (-x[0], -x[3]))
    best_rule = scored_rules[0] if scored_rules else None
    runner_up_score = scored_rules[1][0] if len(scored_rules) > 1 else 0.0

    # Reuse matching existing folder when score is competitive
    if best_existing and best_existing[0] >= 7.0 and (not best_rule or best_existing[0] >= best_rule[0] * 0.72):
        ef = best_existing[1]
        matched = ", ".join(sorted(best_existing[2])[:3])
        conf = round(min(0.95, 0.56 + best_existing[0] / 40.0), 2)
        merged_tags = list(dict.fromkeys([*best_existing[2][:3], *content_tags]))[:5]
        return {
            "folder": ef["name"],
            "folderDescription": ef.get("description") or "",
            "isNewFolder": False,
            "summary": summary,
            "keyPoints": key_points,
            "tags": merged_tags,
            "reason": f"Matched existing folder '{ef['name']}' via: {matched}.",
            "confidence": conf,
            "engine": "local-smart",
        }

    if best_rule:
        score, rule, hits, _ = best_rule
        folder_name = rule["folder"]
        is_new = folder_name.lower() not in existing_by_lower
        if not is_new:
            folder_name = existing_by_lower[folder_name.lower()]["name"]
        # Rank matched keywords by salience (title hits first, then lead, then frequency)
        hits_ranked = sorted(
            hits,
            key=lambda h: (-(2 if h in name_set else 1 if h in lead_set else 0), -combined_freq.get(h, 0), h),
        )
        matched = ", ".join(hits_ranked[:4])
        margin = max(0.0, score - runner_up_score)
        conf = round(min(0.96, 0.50 + min(score, 32.0) / 80.0 + min(margin, 20.0) / 140.0), 2)
        merged_tags = list(dict.fromkeys([*hits_ranked[:3], *rule["tags"], *content_tags]))[:5]
        return {
            "folder": folder_name,
            "folderDescription": rule["description"],
            "isNewFolder": is_new,
            "summary": summary,
            "keyPoints": key_points,
            "tags": merged_tags,
            "reason": f"Matched {folder_name} via: {matched}.",
            "confidence": conf,
            "engine": "local-smart",
        }

    # 3. Extension-based fallback for clear code/media/tabular formats
    if ext in _EXT_FALLBACK_FOLDERS:
        fname, desc, ftags = _EXT_FALLBACK_FOLDERS[ext]
        is_new = fname.lower() not in existing_by_lower
        if not is_new:
            fname = existing_by_lower[fname.lower()]["name"]
        merged_tags = list(dict.fromkeys([*ftags, *content_tags]))[:5]
        return {
            "folder": fname,
            "folderDescription": desc,
            "isNewFolder": is_new,
            "summary": summary,
            "keyPoints": key_points,
            "tags": merged_tags,
            "reason": f"Grouped by file format ({ext}).",
            "confidence": 0.48,
            "engine": "local-smart",
        }

    # 4. Smart dynamic topical folder from clean filename title (when >= 2 meaningful topic words)
    if len(name_tokens) >= 2:
        dyn_words = [w.title() for w in name_tokens[:2]]
        dyn_name = _clean_folder_name(" ".join(dyn_words))
        is_new = dyn_name.lower() not in existing_by_lower
        if not is_new:
            dyn_name = existing_by_lower[dyn_name.lower()]["name"]
        return {
            "folder": dyn_name,
            "folderDescription": f"Files about {' '.join(name_tokens[:3])}",
            "isNewFolder": is_new,
            "summary": summary,
            "keyPoints": key_points,
            "tags": list(dict.fromkeys([*name_tokens[:3], *content_tags]))[:5],
            "reason": f"Created topical folder from title keywords: {', '.join(name_tokens[:3])}.",
            "confidence": 0.50,
            "engine": "local-smart",
        }

    # 5. Image fallback
    if (mime_type or "").lower().startswith("image/") or ext in {".png", ".jpg", ".jpeg", ".webp", ".gif"}:
        target = "Screenshots" if "screen" in topic_stem.lower() else "Photos & Media"
        is_new = target.lower() not in existing_by_lower
        if not is_new:
            target = existing_by_lower[target.lower()]["name"]
        return {
            "folder": target,
            "folderDescription": "Images and visual files",
            "isNewFolder": is_new,
            "summary": summary,
            "keyPoints": key_points,
            "tags": list(dict.fromkeys(["image", *content_tags]))[:5],
            "reason": f"Filed image into '{target}'.",
            "confidence": 0.42,
            "engine": "local-smart",
        }

    is_new = "unsorted" not in existing_by_lower
    return {
        "folder": existing_by_lower["unsorted"]["name"] if not is_new else "Unsorted",
        "folderDescription": "Files waiting to be reviewed or categorized",
        "isNewFolder": is_new,
        "summary": summary,
        "keyPoints": key_points,
        "tags": content_tags[:5],
        "reason": "Insufficient extractable text to confidently pick a topic folder.",
        "confidence": 0.25,
        "engine": "local-smart",
    }


def _extract_json_object(raw_text: str) -> dict[str, Any]:
    txt = (raw_text or "").strip()
    if txt.startswith("```"):
        txt = re.sub(r"^```(?:json)?\s*", "", txt)
        txt = re.sub(r"\s*```$", "", txt)
    start = txt.find("{")
    end = txt.rfind("}")
    if start == -1 or end == -1 or end <= start:
        raise ValueError("No JSON object in model output")
    return json.loads(txt[start : end + 1])


def _call_optional_gemini(system: str, prompt: str, image_data_url: str | None) -> dict[str, Any] | None:
    key = os.environ.get("GEMINI_API_KEY", "").strip()
    if not key:
        return None
    model = os.environ.get("GEMINI_MODEL", "gemini-2.5-flash").strip() or "gemini-2.5-flash"
    parts: list[dict[str, Any]] = [{"text": f"{system}\n\n{prompt}\n\nRespond ONLY with a valid JSON object."}]
    if image_data_url and "," in image_data_url and image_data_url.startswith("data:"):
        hdr, b64 = image_data_url.split(",", 1)
        mime = hdr[5:].split(";", 1)[0] or "image/jpeg"
        parts.append({"inline_data": {"mime_type": mime, "data": b64}})
    body = json.dumps({
        "contents": [{"parts": parts}],
        "generationConfig": {"temperature": 0.1, "responseMimeType": "application/json"},
    }).encode("utf-8")
    url = f"https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent"
    req = urllib.request.Request(
        url,
        data=body,
        headers={"Content-Type": "application/json", "x-goog-api-key": key},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=12) as resp:
            payload = json.loads(resp.read().decode("utf-8"))
        text = payload["candidates"][0]["content"]["parts"][0]["text"]
        return _extract_json_object(text)
    except (urllib.error.URLError, TimeoutError, OSError, http.client.HTTPException, KeyError, IndexError, TypeError, AttributeError, ValueError, json.JSONDecodeError):
        return None


def _call_optional_openai_compat(system: str, prompt: str, image_data_url: str | None) -> dict[str, Any] | None:
    key = os.environ.get("AI_API_KEY", "").strip()
    if not key:
        return None
    base = (os.environ.get("AI_BASE_URL", "https://api.openai.com/v1").strip() or "https://api.openai.com/v1").rstrip("/")
    model = os.environ.get("AI_MODEL", "gpt-4o-mini").strip() or "gpt-4o-mini"
    user_content: Any = prompt
    if image_data_url:
        user_content = [
            {"type": "text", "text": prompt},
            {"type": "image_url", "image_url": {"url": image_data_url}},
        ]
    body = json.dumps({
        "model": model,
        "temperature": 0.1,
        "response_format": {"type": "json_object"},
        "messages": [
            {"role": "system", "content": system + " Respond ONLY with a valid JSON object."},
            {"role": "user", "content": user_content},
        ],
    }).encode("utf-8")
    req = urllib.request.Request(
        f"{base}/chat/completions",
        data=body,
        headers={"Content-Type": "application/json", "Authorization": f"Bearer {key}"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=12) as resp:
            payload = json.loads(resp.read().decode("utf-8"))
        text = payload["choices"][0]["message"]["content"]
        return _extract_json_object(text)
    except (urllib.error.URLError, TimeoutError, OSError, http.client.HTTPException, KeyError, IndexError, TypeError, AttributeError, ValueError, json.JSONDecodeError):
        return None


def ai_engine_info() -> dict[str, Any]:
    if os.environ.get("GEMINI_API_KEY", "").strip():
        return {"engine": "gemini", "label": f"Gemini ({os.environ.get('GEMINI_MODEL', 'gemini-2.5-flash').strip()}) + local fallback", "external_ai": True}
    if os.environ.get("AI_API_KEY", "").strip():
        return {"engine": "openai-compatible", "label": f"LLM ({os.environ.get('AI_MODEL', 'gpt-4o-mini').strip()}) + local fallback", "external_ai": True}
    return {"engine": "local-smart", "label": "Fast built-in sorter (100% free, private, no API key)", "external_ai": False}


def classify_file(
    file_name: str,
    mime_type: str,
    size: int,
    excerpt: str,
    folders: list[dict[str, Any]],
    image_data_url: str | None = None,
) -> dict[str, Any]:
    if not has_external_ai():
        return _classify_local(file_name, mime_type, size, excerpt, folders)

    existing_names = {str(f.get("name", "")).strip().lower(): str(f.get("name", "")).strip() for f in folders if f.get("name")}
    existing_txt = "\n".join(
        f"- {f['name']}{': ' + f['description'] if f.get('description') else ''}"
        for f in folders
        if f.get("name")
    ) or "(none yet)"

    system = (
        "You are a filing assistant that sorts files by their CONTENT, not extension. "
        "Pick the single best existing folder when one fits. Otherwise invent a short 1-3 word Title Case folder name "
        "(no emojis, no dates). Return JSON with keys: folder (string), folderDescription (string), isNewFolder (bool), "
        "summary (<=200 chars), tags (array of <=5 short lowercase strings), reason (string), confidence (0..1 float)."
    )
    prompt = (
        f"File name: {file_name}\nType: {mime_type}\nSize: {size} bytes\n\n"
        f"Existing folders:\n{existing_txt}\n\n"
        + (f"Content excerpt:\n\"\"\"\n{excerpt[:6000]}\n\"\"\"" if excerpt else "Content excerpt: (none extractable)")
    )

    llm_out = _call_optional_gemini(system, prompt, image_data_url)
    engine = "gemini"
    if llm_out is None:
        llm_out = _call_optional_openai_compat(system, prompt, image_data_url)
        engine = "openai-compatible"

    if isinstance(llm_out, dict) and str(llm_out.get("folder", "")).strip():
        fname = _clean_folder_name(llm_out.get("folder", "Unsorted"))
        is_new = fname.lower() not in existing_names
        if not is_new:
            fname = existing_names[fname.lower()]
        try:
            raw_conf = float(llm_out.get("confidence", 0.6))
            conf = max(0.0, min(1.0, raw_conf)) if math.isfinite(raw_conf) else 0.6
        except (TypeError, ValueError):
            conf = 0.6
        raw_tags = llm_out.get("tags")
        raw_tags_list = raw_tags if isinstance(raw_tags, list) else []
        tags = [re.sub(r"[^a-z0-9_-]", "", str(t).lower()) for t in raw_tags_list if str(t).strip()][:5]
        return {
            "folder": fname,
            "folderDescription": str(llm_out.get("folderDescription", "")).strip()[:200],
            "isNewFolder": is_new,
            "summary": _truncate_words(str(llm_out.get("summary", "")).strip(), 210),
            "keyPoints": [],
            "tags": [t for t in tags if t],
            "reason": str(llm_out.get("reason", "")).strip()[:240],
            "confidence": round(conf, 2),
            "engine": engine,
        }

    return _classify_local(file_name, mime_type, size, excerpt, folders)


def summarize_file(
    file_name: str,
    mime_type: str,
    excerpt: str,
    image_data_url: str | None = None,
) -> dict[str, Any]:
    if not has_external_ai():
        summary, kps, tags = _extractive_summary(file_name, mime_type, excerpt, max_summary_len=320)
        return {"summary": summary, "keyPoints": kps, "tags": tags, "engine": "local-smart"}

    system = (
        "Summarize this single file for a file manager preview. Return JSON with keys: "
        "summary (plain concrete string <=320 chars), keyPoints (2-5 strings <=90 chars each), "
        "tags (<=5 lowercase single-word tags)."
    )
    prompt = (
        f"File name: {file_name}\nType: {mime_type}\n\n"
        + (f"Content:\n\"\"\"\n{excerpt[:10000]}\n\"\"\"" if excerpt else "Content: (not extractable as text)")
    )
    llm_out = _call_optional_gemini(system, prompt, image_data_url)
    engine = "gemini"
    if llm_out is None:
        llm_out = _call_optional_openai_compat(system, prompt, image_data_url)
        engine = "openai-compatible"

    if isinstance(llm_out, dict) and str(llm_out.get("summary", "")).strip():
        raw_kps = llm_out.get("keyPoints")
        raw_tags = llm_out.get("tags")
        kps = [_truncate_words(str(x).strip(), 90) for x in (raw_kps if isinstance(raw_kps, list) else []) if str(x).strip()][:5]
        tags = [re.sub(r"[^a-z0-9_-]", "", str(t).lower()) for t in (raw_tags if isinstance(raw_tags, list) else []) if str(t).strip()][:5]
        return {
            "summary": _truncate_words(str(llm_out["summary"]).strip(), 320),
            "keyPoints": kps,
            "tags": [t for t in tags if t],
            "engine": engine,
        }

    summary, kps, tags = _extractive_summary(file_name, mime_type, excerpt, max_summary_len=320)
    return {"summary": summary, "keyPoints": kps, "tags": tags, "engine": "local-smart"}
