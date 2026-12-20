from __future__ import annotations

import base64
import io
import json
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
    "used", "using", "http", "https", "www", "com", "org", "net",
}

# Domain taxonomy for permanently free local content-based sorting & folder creation
_DOMAIN_RULES: list[dict[str, Any]] = [
    {
        "folder": "Tax & Finance",
        "description": "Taxes, invoices, receipts, payslips, and banking records",
        "keywords": {
            "invoice": 5, "receipt": 5, "tax": 5, "itr": 5, "gst": 5, "vat": 4,
            "tds": 5, "pan": 3, "w2": 5, "1099": 5, "salary": 4, "payslip": 5,
            "payroll": 5, "statement": 4, "bank": 4, "account": 2, "balance": 3,
            "transaction": 4, "payment": 4, "paid": 3, "subtotal": 4, "total": 2,
            "amount": 2, "due": 3, "billing": 4, "bill": 3, "credit": 3, "debit": 3,
            "expense": 4, "budget": 4, "audit": 4, "ledger": 4, "refund": 4,
            "remittance": 5, "finance": 4, "financial": 4, "inr": 3, "usd": 3,
            "eur": 3, "rupees": 3, "dividend": 4, "mutual": 3, "investment": 4,
            "brokerage": 4, "equity": 3, "ifsc": 5, "upi": 4, "neft": 4,
        },
        "tags": ["finance", "billing"],
    },
    {
        "folder": "Medical Records",
        "description": "Prescriptions, lab reports, diagnoses, and health documents",
        "keywords": {
            "patient": 5, "doctor": 4, "hospital": 5, "clinic": 5, "diagnosis": 5,
            "prescription": 5, "rx": 4, "medicine": 4, "dosage": 5, "tablet": 3,
            "mg": 2, "blood": 4, "lab": 4, "report": 2, "hemoglobin": 5,
            "cholesterol": 5, "glucose": 5, "thyroid": 5, "x-ray": 5, "xray": 5,
            "mri": 5, "scan": 1, "ct": 2, "ultrasound": 5, "vaccine": 5,
            "vaccination": 5, "health": 4, "medical": 5, "symptom": 4, "allergy": 4,
            "discharge": 5, "pathology": 5, "radiology": 5, "biopsy": 5, "dental": 4,
        },
        "tags": ["medical", "health"],
    },
    {
        "folder": "Identity & KYC",
        "description": "Passports, IDs, licenses, certificates, and verification records",
        "keywords": {
            "passport": 6, "aadhaar": 6, "aadhar": 6, "kyc": 5, "license": 4,
            "licence": 4, "driving": 4, "voter": 5, "ssn": 5, "identity": 5,
            "identification": 5, "citizenship": 5, "visa": 5, "birth": 4,
            "certificate": 3, "nationality": 5, "dob": 4, "epic": 4, "idcard": 5,
        },
        "tags": ["identity", "kyc"],
    },
    {
        "folder": "Legal & Contracts",
        "description": "Agreements, NDAs, terms, notices, and legal filings",
        "keywords": {
            "agreement": 5, "contract": 5, "nda": 6, "confidential": 4, "clause": 5,
            "hereby": 5, "whereas": 5, "party": 3, "parties": 3, "indemnify": 5,
            "liability": 4, "jurisdiction": 5, "arbitration": 5, "termination": 4,
            "warranty": 4, "lease": 5, "tenancy": 5, "affidavit": 6, "deed": 5,
            "attorney": 4, "legal": 4, "court": 4, "notice": 3, "terms": 3,
            "compliance": 3, "signature": 3, "signed": 2, "witness": 4,
        },
        "tags": ["legal", "contract"],
    },
    {
        "folder": "Insurance",
        "description": "Insurance policies, claims, premiums, and coverage documents",
        "keywords": {
            "insurance": 6, "policy": 4, "premium": 5, "claim": 4, "coverage": 5,
            "insured": 5, "nominee": 5, "deductible": 5, "underwriting": 5,
            "policyholder": 6, "insurer": 5, "beneficiary": 4, "maturity": 4,
        },
        "tags": ["insurance", "policy"],
    },
    {
        "folder": "Travel & Bookings",
        "description": "Flights, hotels, boarding passes, itineraries, and tickets",
        "keywords": {
            "flight": 5, "boarding": 6, "itinerary": 6, "hotel": 5, "booking": 4,
            "reservation": 5, "pnr": 6, "airline": 5, "airport": 5, "departure": 5,
            "arrival": 5, "terminal": 4, "gate": 3, "seat": 3, "baggage": 5,
            "ticket": 4, "train": 4, "rail": 3, "checkin": 5, "checkout": 4,
            "travel": 5, "trip": 3, "voucher": 3, "irctc": 6,
        },
        "tags": ["travel", "booking"],
    },
    {
        "folder": "Resume & Career",
        "description": "Resumes, CVs, cover letters, offer letters, and job applications",
        "keywords": {
            "resume": 6, "curriculum": 6, "vitae": 5, "experience": 4, "education": 3,
            "skills": 4, "employment": 4, "linkedin": 4, "github": 3, "portfolio": 4,
            "references": 3, "offer": 4, "appointment": 4, "cover": 2, "career": 4,
            "recruiter": 4, "internship": 4, "objective": 3, "achievements": 4,
            "certifications": 4, "designation": 4,
        },
        "tags": ["career", "resume"],
    },
    {
        "folder": "Education & Study",
        "description": "Courses, assignments, lecture notes, syllabi, and exams",
        "keywords": {
            "syllabus": 6, "lecture": 5, "assignment": 5, "homework": 5, "exam": 5,
            "midterm": 5, "semester": 5, "university": 4, "college": 4, "course": 4,
            "student": 4, "professor": 4, "chapter": 3, "textbook": 5, "quiz": 5,
            "grade": 4, "transcript": 5, "marksheet": 6, "degree": 4, "diploma": 5,
            "thesis": 5, "dissertation": 5, "curriculum": 3, "worksheet": 5,
        },
        "tags": ["education", "study"],
    },
    {
        "folder": "Research Papers",
        "description": "Academic papers, experiments, citations, and scientific studies",
        "keywords": {
            "abstract": 5, "introduction": 3, "methodology": 5, "references": 4,
            "arxiv": 6, "doi": 5, "et": 2, "al": 2, "dataset": 4, "experiment": 4,
            "hypothesis": 5, "neural": 5, "transformer": 5, "regression": 4,
            "accuracy": 3, "benchmark": 4, "conclusion": 3, "ieee": 5, "acm": 4,
            "journal": 4, "conference": 3, "citation": 4, "gradient": 3, "theorem": 5,
        },
        "tags": ["research", "paper"],
    },
    {
        "folder": "Utilities & Bills",
        "description": "Electricity, internet, water, gas, and mobile utility bills",
        "keywords": {
            "electricity": 6, "power": 3, "kwh": 6, "meter": 5, "water": 3,
            "broadband": 6, "internet": 4, "wifi": 4, "telecom": 5, "airtel": 5,
            "jio": 5, "verizon": 5, "comcast": 5, "gas": 3, "utility": 5,
            "postpaid": 5, "recharge": 4, "billing": 3, "tariff": 4, "consumer": 3,
        },
        "tags": ["utilities", "bills"],
    },
    {
        "folder": "Real Estate",
        "description": "Rent agreements, property deeds, mortgages, and home records",
        "keywords": {
            "property": 5, "mortgage": 6, "rent": 5, "landlord": 6, "tenant": 6,
            "apartment": 4, "flat": 3, "escrow": 6, "appraisal": 5, "real": 2,
            "estate": 3, "sqft": 5, "plot": 4, "registry": 5, "maintenance": 3,
        },
        "tags": ["property", "housing"],
    },
    {
        "folder": "Software & Code",
        "description": "Source code, configs, API specs, schemas, and developer logs",
        "keywords": {
            "function": 3, "const": 4, "import": 4, "return": 3, "class": 3,
            "def": 4, "async": 4, "await": 4, "endpoint": 4, "api": 4,
            "json": 3, "yaml": 4, "sql": 5, "select": 3, "docker": 5,
            "kubernetes": 5, "git": 4, "readme": 5, "changelog": 5, "exception": 4,
            "traceback": 5, "stack": 3, "schema": 4, "database": 4, "debug": 4,
        },
        "tags": ["code", "software"],
    },
    {
        "folder": "Work & Projects",
        "description": "Proposals, roadmaps, meeting notes, specs, and team plans",
        "keywords": {
            "roadmap": 5, "proposal": 5, "milestone": 5, "sprint": 5, "agenda": 5,
            "minutes": 4, "meeting": 4, "stakeholder": 5, "deliverable": 5,
            "kpi": 5, "okr": 5, "quarterly": 4, "presentation": 4, "deck": 4,
            "client": 3, "project": 3, "strategy": 4, "specification": 4,
            "requirements": 3, "memo": 5, "executive": 4, "summary": 2,
        },
        "tags": ["work", "project"],
    },
    {
        "folder": "Spreadsheets & Data",
        "description": "CSV tables, exports, metrics, and tabular datasets",
        "keywords": {
            "csv": 5, "tsv": 5, "spreadsheet": 6, "excel": 5, "workbook": 5,
            "rows": 3, "columns": 3, "dataset": 4, "metrics": 4, "inventory": 4,
            "catalog": 4, "export": 3, "summary": 1, "table": 2, "pivot": 4,
        },
        "tags": ["data", "table"],
    },
    {
        "folder": "Guides & Manuals",
        "description": "User manuals, setup instructions, handbooks, and tutorials",
        "keywords": {
            "manual": 6, "handbook": 6, "guide": 5, "tutorial": 5, "instruction": 4,
            "instructions": 5, "troubleshooting": 5, "installation": 4, "setup": 3,
            "quickstart": 6, "documentation": 4, "faq": 5, "warranty": 3, "safety": 3,
        },
        "tags": ["guide", "manual"],
    },
    {
        "folder": "Shopping & Orders",
        "description": "Order confirmations, shipping notices, and product receipts",
        "keywords": {
            "order": 4, "shipping": 5, "delivery": 4, "tracking": 5, "shipment": 5,
            "amazon": 5, "flipkart": 5, "courier": 5, "cart": 4, "sku": 5,
            "quantity": 3, "package": 3, "dispatched": 5, "delivered": 4, "invoice": 2,
        },
        "tags": ["shopping", "orders"],
    },
    {
        "folder": "Screenshots",
        "description": "Screen captures and interface snapshots",
        "keywords": {
            "screenshot": 8, "screen": 4, "capture": 4, "snip": 6, "clip": 3,
            "screengrab": 8, "screencap": 8, "desktop": 3,
        },
        "tags": ["screenshot", "image"],
    },
    {
        "folder": "Photos & Media",
        "description": "Photographs, portraits, graphics, audio, and video clips",
        "keywords": {
            "photo": 6, "img": 3, "dsc": 5, "pxl": 5, "dcim": 6, "camera": 4,
            "portrait": 5, "selfie": 6, "wallpaper": 6, "banner": 4, "poster": 4,
            "logo": 4, "illustration": 5, "audio": 5, "video": 5, "recording": 4,
            "podcast": 5, "song": 4, "vacation": 4, "wedding": 5, "birthday": 5,
        },
        "tags": ["media", "photo"],
    },
    {
        "folder": "Notes & Writing",
        "description": "Drafts, articles, journals, markdown notes, and essays",
        "keywords": {
            "notes": 5, "note": 4, "journal": 5, "diary": 6, "essay": 5,
            "article": 4, "blog": 4, "draft": 3, "outline": 4, "ideas": 4,
            "todo": 5, "checklist": 5, "thoughts": 4, "markdown": 4,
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


def _tokenize(text: str) -> list[str]:
    if not text:
        return []
    raw = re.findall(r"[a-zA-Z0-9][a-zA-Z0-9_-]{1,31}", text.lower())
    out: list[str] = []
    for tok in raw:
        parts = re.split(r"[_-]+", tok)
        for p in parts:
            if len(p) >= 2 and not p.isdigit() and p not in _STOPWORDS:
                out.append(p)
    return out


def _clean_folder_name(name: str) -> str:
    cleaned = re.sub(r"[\x00-\x1f\x7f\\/:*?\"<>|]+", " ", str(name or "")).strip()
    cleaned = re.sub(r"\s+", " ", cleaned)
    if not cleaned:
        return "Unsorted"
    return cleaned[:48]


def _extract_docx_text(data: bytes, max_chars: int = 16000) -> str:
    parts: list[str] = []
    try:
        with zipfile.ZipFile(io.BytesIO(data), "r") as zf:
            xml_bytes = zf.read("word/document.xml")
        root = etree.fromstring(xml_bytes)
        for elem in root.iter():
            if elem.tag.endswith("}p"):
                txt = "".join(t.text or "" for t in elem.iter() if t.tag.endswith("}t")).strip()
                if txt:
                    parts.append(txt)
                    if sum(len(x) for x in parts) >= max_chars:
                        break
    except Exception:
        return ""
    return "\n".join(parts)[:max_chars]


def _extract_pdf_text(data: bytes, max_chars: int = 16000) -> str:
    try:
        doc = pymupdf.open(stream=data, filetype="pdf")
    except Exception:
        return ""
    try:
        if doc.is_encrypted:
            return ""
        chunks: list[str] = []
        total = 0
        for page in doc[:10]:
            t = page.get_text("text") or ""
            t = re.sub(r"[ \t]+", " ", t).strip()
            if t:
                chunks.append(t)
                total += len(t)
                if total >= max_chars:
                    break
        return "\n".join(chunks)[:max_chars]
    finally:
        doc.close()


def _extract_image_hint(file_name: str, data: bytes) -> tuple[str, str | None]:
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
            if len(data) <= 3_500_000:
                thumb = im.convert("RGB")
                thumb.thumbnail((768, 768))
                buf = io.BytesIO()
                thumb.save(buf, format="JPEG", quality=75)
                b64 = base64.b64encode(buf.getvalue()).decode("ascii")
                data_url = f"data:image/jpeg;base64,{b64}"
    except Exception:
        pass
    return "; ".join(hint_parts), data_url


def extract_file_content(file_name: str, mime_type: str, data: bytes, max_chars: int = 16000) -> dict[str, Any]:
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
            excerpt = data[:200_000].decode("utf-8", errors="ignore")[:max_chars]
        except Exception:
            excerpt = ""
    elif mime.startswith("image/") or ext in {".png", ".jpg", ".jpeg", ".webp", ".gif", ".bmp"}:
        excerpt, image_data_url = _extract_image_hint(file_name, data)

    return {"excerpt": excerpt.strip(), "image_data_url": image_data_url}


def _extractive_summary(file_name: str, mime_type: str, excerpt: str, max_summary_len: int = 220) -> tuple[str, list[str], list[str]]:
    clean_lines = [re.sub(r"\s+", " ", ln).strip() for ln in (excerpt or "").splitlines()]
    clean_lines = [ln for ln in clean_lines if len(ln) >= 12 and not ln.startswith("Image dimensions")]

    text_tokens = _tokenize(f"{Path(file_name).stem} {excerpt[:8000]}")
    freq = Counter(text_tokens)
    top_tags = [tok for tok, _ in freq.most_common(12) if len(tok) >= 3 and not tok.startswith("0x")][:5]

    if not clean_lines:
        ext = Path(file_name).suffix.lower().lstrip(".") or (mime_type.split("/")[-1] if "/" in mime_type else "file")
        if excerpt.startswith("Image dimensions"):
            summary = f"{ext.upper()} image — {excerpt}"[:max_summary_len]
            return summary, [excerpt[:90]], (top_tags or [ext, "image"])[:5]
        summary = f"{ext.upper()} file named '{file_name}'."[:max_summary_len]
        return summary, [], (top_tags or [ext])[:5]

    # Split into sentence-like chunks and rank by term density
    sentences: list[str] = []
    for ln in clean_lines:
        parts = re.split(r"(?<=[.!?])\s+", ln)
        for p in parts:
            s = p.strip(" -•*\t")
            if 18 <= len(s) <= 220:
                sentences.append(s)
    if not sentences:
        sentences = clean_lines[:6]

    scored: list[tuple[float, int, str]] = []
    for idx, s in enumerate(sentences[:40]):
        stoks = _tokenize(s)
        if not stoks:
            continue
        score = sum(freq.get(t, 0) for t in set(stoks)) / (len(stoks) ** 0.5)
        if idx < 2:
            score *= 1.25
        scored.append((score, idx, s))
    scored.sort(key=lambda x: (-x[0], x[1]))

    if scored:
        lead = scored[0][2]
        summary = lead[: max_summary_len - 1].rstrip() + "…" if len(lead) > max_summary_len else lead
        key_points = [item[2][:90] + ("…" if len(item[2]) > 90 else "") for item in scored[:4]]
    else:
        raw = " ".join(clean_lines[:2])
        summary = raw[:max_summary_len]
        key_points = [ln[:90] for ln in clean_lines[:3]]

    return summary, key_points[:5], top_tags[:5]


def _classify_local(
    file_name: str,
    mime_type: str,
    size: int,
    excerpt: str,
    folders: list[dict[str, Any]],
) -> dict[str, Any]:
    name_stem = Path(file_name or "").stem
    ext = Path(file_name or "").suffix.lower()
    name_tokens = _tokenize(name_stem)
    body_tokens = _tokenize(excerpt[:10000])
    combined_freq = Counter(body_tokens)
    for nt in name_tokens:
        combined_freq[nt] += 3  # Filename keywords carry extra weight

    summary, _kp, tags = _extractive_summary(file_name, mime_type, excerpt, max_summary_len=195)
    existing_by_lower = {f["name"].strip().lower(): f for f in folders if f.get("name")}

    # 1. Score existing user folders directly (prefer reusing existing folders!)
    best_existing: tuple[float, dict[str, Any], list[str]] | None = None
    for folder in folders:
        fname = str(folder.get("name", "")).strip()
        if not fname or fname.lower() in {"duplicates", "unsorted"}:
            continue
        ftoks = set(_tokenize(f"{fname} {folder.get('description') or ''}"))
        hits = [t for t in ftoks if combined_freq.get(t, 0) > 0]
        score = sum(min(combined_freq[t], 4) * 2.5 for t in hits)
        if score > 0 and (best_existing is None or score > best_existing[0]):
            best_existing = (score, folder, hits)

    # 2. Score domain taxonomy rules
    best_rule: tuple[float, dict[str, Any], list[str]] | None = None
    for rule in _DOMAIN_RULES:
        hits: list[str] = []
        score = 0.0
        for kw, weight in rule["keywords"].items():
            cnt = combined_freq.get(kw, 0)
            if cnt > 0:
                hits.append(kw)
                score += weight * (1.0 + min(cnt - 1, 3) * 0.35)
        if score > 0 and (best_rule is None or score > best_rule[0]):
            best_rule = (score, rule, hits)

    if best_existing and best_existing[0] >= 5.0 and (not best_rule or best_existing[0] >= best_rule[0] * 0.65):
        ef = best_existing[1]
        matched = ", ".join(best_existing[2][:3])
        conf = round(min(0.95, 0.52 + best_existing[0] / 35.0), 2)
        merged_tags = list(dict.fromkeys([*best_existing[2][:2], *tags]))[:5]
        return {
            "folder": ef["name"],
            "folderDescription": ef.get("description") or "",
            "isNewFolder": False,
            "summary": summary,
            "tags": merged_tags,
            "reason": f"Matched existing folder '{ef['name']}' via: {matched}.",
            "confidence": conf,
            "engine": "local-smart",
        }

    if best_rule and best_rule[0] >= 3.5:
        rule = best_rule[1]
        folder_name = rule["folder"]
        is_new = folder_name.lower() not in existing_by_lower
        if not is_new:
            folder_name = existing_by_lower[folder_name.lower()]["name"]
        matched = ", ".join(best_rule[2][:3])
        conf = round(min(0.94, 0.48 + best_rule[0] / 32.0), 2)
        merged_tags = list(dict.fromkeys([*rule["tags"], *best_rule[2][:2], *tags]))[:5]
        return {
            "folder": folder_name,
            "folderDescription": rule["description"],
            "isNewFolder": is_new,
            "summary": summary,
            "tags": merged_tags,
            "reason": f"Content matched {folder_name} keywords: {matched}.",
            "confidence": conf,
            "engine": "local-smart",
        }

    # 3. Extension-based fallback (better than dumping source/media into Unsorted)
    if ext in _EXT_FALLBACK_FOLDERS:
        fname, desc, ftags = _EXT_FALLBACK_FOLDERS[ext]
        is_new = fname.lower() not in existing_by_lower
        if not is_new:
            fname = existing_by_lower[fname.lower()]["name"]
        merged_tags = list(dict.fromkeys([*ftags, *tags]))[:5]
        return {
            "folder": fname,
            "folderDescription": desc,
            "isNewFolder": is_new,
            "summary": summary,
            "tags": merged_tags,
            "reason": f"Grouped by file format ({ext}) because no stronger topic keywords appeared.",
            "confidence": 0.46,
            "engine": "local-smart",
        }

    # 4. Dynamic topic folder from recurring meaningful title/content words when strong
    if len(body_tokens) >= 20:
        common = [w for w, c in Counter(body_tokens).most_common(4) if c >= 4 and len(w) >= 4]
        if common:
            dyn_name = _clean_folder_name(common[0].title())
            is_new = dyn_name.lower() not in existing_by_lower
            if not is_new:
                dyn_name = existing_by_lower[dyn_name.lower()]["name"]
            return {
                "folder": dyn_name,
                "folderDescription": f"Files focused on {common[0]}",
                "isNewFolder": is_new,
                "summary": summary,
                "tags": list(dict.fromkeys([common[0], *tags]))[:5],
                "reason": f"Created topical folder from recurring term '{common[0]}'.",
                "confidence": 0.42,
                "engine": "local-smart",
            }

    # 5. Image fallback
    if (mime_type or "").lower().startswith("image/") or ext in {".png", ".jpg", ".jpeg", ".webp", ".gif"}:
        target = "Screenshots" if "screen" in name_stem.lower() else "Photos & Media"
        is_new = target.lower() not in existing_by_lower
        if not is_new:
            target = existing_by_lower[target.lower()]["name"]
        return {
            "folder": target,
            "folderDescription": "Images and visual files",
            "isNewFolder": is_new,
            "summary": summary,
            "tags": list(dict.fromkeys(["image", *tags]))[:5],
            "reason": f"Filed image into '{target}' (add an optional free-tier vision key for image-content sorting).",
            "confidence": 0.40,
            "engine": "local-smart",
        }

    is_new = "unsorted" not in existing_by_lower
    return {
        "folder": existing_by_lower["unsorted"]["name"] if not is_new else "Unsorted",
        "folderDescription": "Files waiting to be reviewed or categorized",
        "isNewFolder": is_new,
        "summary": summary,
        "tags": tags[:5],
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
    url = f"https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent?key={key}"
    req = urllib.request.Request(url, data=body, headers={"Content-Type": "application/json"}, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=18) as resp:
            payload = json.loads(resp.read().decode("utf-8"))
        text = payload["candidates"][0]["content"]["parts"][0]["text"]
        return _extract_json_object(text)
    except (urllib.error.URLError, TimeoutError, KeyError, IndexError, ValueError, json.JSONDecodeError):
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
        with urllib.request.urlopen(req, timeout=18) as resp:
            payload = json.loads(resp.read().decode("utf-8"))
        text = payload["choices"][0]["message"]["content"]
        return _extract_json_object(text)
    except (urllib.error.URLError, TimeoutError, KeyError, IndexError, ValueError, json.JSONDecodeError):
        return None


def ai_engine_info() -> dict[str, Any]:
    if os.environ.get("GEMINI_API_KEY", "").strip():
        return {"engine": "gemini", "label": f"Gemini ({os.environ.get('GEMINI_MODEL', 'gemini-2.5-flash').strip()}) + local fallback", "external_ai": True}
    if os.environ.get("AI_API_KEY", "").strip():
        return {"engine": "openai-compatible", "label": f"LLM ({os.environ.get('AI_MODEL', 'gpt-4o-mini').strip()}) + local fallback", "external_ai": True}
    return {"engine": "local-smart", "label": "Built-in smart sorter (100% free, private, no API key)", "external_ai": False}


def classify_file(
    file_name: str,
    mime_type: str,
    size: int,
    excerpt: str,
    folders: list[dict[str, Any]],
    image_data_url: str | None = None,
) -> dict[str, Any]:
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
        + (f"Content excerpt:\n\"\"\"\n{excerpt[:8000]}\n\"\"\"" if excerpt else "Content excerpt: (none extractable)")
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
            conf = max(0.0, min(1.0, float(llm_out.get("confidence", 0.6))))
        except (TypeError, ValueError):
            conf = 0.6
        raw_tags = llm_out.get("tags") or []
        tags = [re.sub(r"[^a-z0-9_-]", "", str(t).lower()) for t in raw_tags if str(t).strip()][:5]
        return {
            "folder": fname,
            "folderDescription": str(llm_out.get("folderDescription", "")).strip()[:200],
            "isNewFolder": is_new,
            "summary": str(llm_out.get("summary", "")).strip()[:200],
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
    system = (
        "Summarize this single file for a file manager preview. Return JSON with keys: "
        "summary (plain concrete string <=320 chars), keyPoints (2-5 strings <=90 chars each), "
        "tags (<=5 lowercase single-word tags)."
    )
    prompt = (
        f"File name: {file_name}\nType: {mime_type}\n\n"
        + (f"Content:\n\"\"\"\n{excerpt[:12000]}\n\"\"\"" if excerpt else "Content: (not extractable as text)")
    )
    llm_out = _call_optional_gemini(system, prompt, image_data_url)
    engine = "gemini"
    if llm_out is None:
        llm_out = _call_optional_openai_compat(system, prompt, image_data_url)
        engine = "openai-compatible"

    if isinstance(llm_out, dict) and str(llm_out.get("summary", "")).strip():
        kps = [str(x).strip()[:90] for x in (llm_out.get("keyPoints") or []) if str(x).strip()][:5]
        tags = [re.sub(r"[^a-z0-9_-]", "", str(t).lower()) for t in (llm_out.get("tags") or []) if str(t).strip()][:5]
        return {
            "summary": str(llm_out["summary"]).strip()[:320],
            "keyPoints": kps,
            "tags": [t for t in tags if t],
            "engine": engine,
        }

    summary, kps, tags = _extractive_summary(file_name, mime_type, excerpt, max_summary_len=320)
    return {
        "summary": summary,
        "keyPoints": kps,
        "tags": tags,
        "engine": "local-smart",
    }
