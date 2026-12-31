from __future__ import annotations

import base64
import hashlib
import http.client
import io
import json
import math
import os
import random
import re
import subprocess
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import zipfile
from collections import Counter
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable

import pymupdf
from lxml import etree
from PIL import Image

TEXT_EXTENSIONS = {
    ".txt", ".md", ".markdown", ".csv", ".tsv", ".json", ".yaml", ".yml",
    ".toml", ".log", ".ini", ".cfg", ".xml", ".html", ".htm", ".css",
    ".js", ".jsx", ".ts", ".tsx", ".mjs", ".py", ".rb", ".go", ".rs",
    ".java", ".c", ".h", ".cpp", ".hpp", ".cs", ".sh", ".ps1", ".sql", ".rtf",
}

_COMPOUND_EXTS = (
    ".fastq.gz", ".fq.gz", ".fasta.gz", ".fa.gz", ".fna.gz",
    ".vcf.gz", ".bcf.gz", ".gtf.gz", ".gff.gz", ".gff3.gz", ".bed.gz",
    ".tar.gz", ".tar.bz2", ".tar.xz",
)
_RUN_ID_RE = re.compile(r"^(?:srr|err|drr|gse|gsm)\d{4,}(?:$|[^0-9])", re.IGNORECASE)
_IMAGE_EXTS = {".png", ".jpg", ".jpeg", ".webp", ".gif", ".bmp"}
_MAX_XML_BYTES = 8 * 1024 * 1024


def _effective_ext(file_name: str) -> str:
    low = (file_name or "").lower()
    for ext in _COMPOUND_EXTS:
        if low.endswith(ext):
            return ext
    return Path(low).suffix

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
        "folder": "Bioinformatics & Genomics",
        "description": "Sequencing runs, RNA-seq, circRNA pipelines, differential expression, and genomics tables",
        "keywords": {
            "bioinformatics": 9, "bioinfo": 8, "circrna": 9, "ciri": 8, "ciri2": 9,
            "ciriquant": 9, "deseq": 9, "deseq2": 9, "rnaseq": 9, "fastq": 9,
            "fasta": 8, "sra": 8, "srr": 8, "bam": 6, "sam": 4, "vcf": 8,
            "gtf": 8, "gff": 8, "gff3": 8, "bedtools": 9, "samtools": 9,
            "bcftools": 9, "hisat2": 9, "stringtie": 9, "salmon": 7, "trimmomatic": 9,
            "fastqc": 9, "fastp": 9, "seqkit": 9, "nextflow": 8, "snakemake": 8,
            "bowtie": 8, "bwa": 7, "minimap2": 9, "sorghum": 7, "pathway": 6,
            "kegg": 8, "differential": 5, "readcount": 8, "readcounts": 8,
            "backsplice": 9, "ncbi": 8, "ensembl": 8, "galaxy": 6, "genpro": 8,
            "transcriptome": 9, "transcriptomics": 9, "alignment": 6, "exon": 7,
            "intron": 7, "foldchange": 8, "padj": 8, "fdr": 6, "genomics": 7,
            "genomic": 6, "genome": 6, "reads": 4, "readlength": 8, "readlengths": 8,
        },
        "tags": ["bioinformatics", "genomics"],
    },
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
            "gstr": 8, "form16": 8, "challan": 7, "epf": 6, "paytm": 6, "phonepe": 6,
            "razorpay": 7,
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
            "digilocker": 8, "ration": 7, "epfo": 8, "uan": 7, "pan": 5,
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
            "screen shot": 9, "snipped": 7,
        },
        "tags": ["screenshot", "image"],
    },
    {
        "folder": "Photos & Media",
        "description": "Photographs, portraits, graphics, audio, and video clips",
        "keywords": {
            "photo": 6, "dsc": 6, "pxl": 6, "dcim": 7, "portrait": 6,
            "selfie": 7, "wallpaper": 7, "poster": 5, "logo": 5, "illustration": 6,
            "podcast": 6, "vacation": 5, "wedding": 6, "birthday": 6, "whatsapp": 4,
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
    ".xlsx": ("Spreadsheets & Data", "Excel workbooks and tabular datasets", ["data", "excel"]),
    ".xls": ("Spreadsheets & Data", "Excel workbooks and tabular datasets", ["data", "excel"]),
    ".ods": ("Spreadsheets & Data", "Spreadsheet workbooks and tables", ["data", "spreadsheet"]),
    ".pptx": ("Work & Projects", "Presentations and slide decks", ["presentation", "slides"]),
    ".ppt": ("Work & Projects", "Presentations and slide decks", ["presentation", "slides"]),
    ".odp": ("Work & Projects", "Presentations and slide decks", ["presentation", "slides"]),
    ".ipynb": ("Software & Code", "Jupyter/Colab notebooks", ["code", "notebook"]),
    ".fastq": ("Bioinformatics & Genomics", "Sequencing reads and pipelines", ["bioinformatics", "fastq"]),
    ".fq": ("Bioinformatics & Genomics", "Sequencing reads and pipelines", ["bioinformatics", "fastq"]),
    ".fastq.gz": ("Bioinformatics & Genomics", "Compressed sequencing reads", ["bioinformatics", "fastq"]),
    ".fq.gz": ("Bioinformatics & Genomics", "Compressed sequencing reads", ["bioinformatics", "fastq"]),
    ".fasta": ("Bioinformatics & Genomics", "Reference sequences", ["bioinformatics", "fasta"]),
    ".fa": ("Bioinformatics & Genomics", "Reference sequences", ["bioinformatics", "fasta"]),
    ".fna": ("Bioinformatics & Genomics", "Nucleotide reference sequences", ["bioinformatics", "fasta"]),
    ".fasta.gz": ("Bioinformatics & Genomics", "Compressed reference sequences", ["bioinformatics", "fasta"]),
    ".fa.gz": ("Bioinformatics & Genomics", "Compressed reference sequences", ["bioinformatics", "fasta"]),
    ".fna.gz": ("Bioinformatics & Genomics", "Compressed reference sequences", ["bioinformatics", "fasta"]),
    ".bam": ("Bioinformatics & Genomics", "Aligned sequencing reads", ["bioinformatics", "bam"]),
    ".bai": ("Bioinformatics & Genomics", "BAM alignment index", ["bioinformatics", "bam"]),
    ".sam": ("Bioinformatics & Genomics", "Aligned sequencing reads", ["bioinformatics", "sam"]),
    ".cram": ("Bioinformatics & Genomics", "Compressed alignment files", ["bioinformatics", "cram"]),
    ".vcf": ("Bioinformatics & Genomics", "Variant call files", ["bioinformatics", "vcf"]),
    ".vcf.gz": ("Bioinformatics & Genomics", "Compressed variant call files", ["bioinformatics", "vcf"]),
    ".bcf": ("Bioinformatics & Genomics", "Binary variant call files", ["bioinformatics", "vcf"]),
    ".bcf.gz": ("Bioinformatics & Genomics", "Compressed binary variant calls", ["bioinformatics", "vcf"]),
    ".gtf": ("Bioinformatics & Genomics", "Genome annotation files", ["bioinformatics", "gtf"]),
    ".gtf.gz": ("Bioinformatics & Genomics", "Compressed genome annotations", ["bioinformatics", "gtf"]),
    ".gff": ("Bioinformatics & Genomics", "Genome feature annotations", ["bioinformatics", "gff"]),
    ".gff3": ("Bioinformatics & Genomics", "Genome feature annotations", ["bioinformatics", "gff"]),
    ".gff.gz": ("Bioinformatics & Genomics", "Compressed genome feature annotations", ["bioinformatics", "gff"]),
    ".gff3.gz": ("Bioinformatics & Genomics", "Compressed genome feature annotations", ["bioinformatics", "gff"]),
    ".bed": ("Bioinformatics & Genomics", "Genomic interval coordinates", ["bioinformatics", "bed"]),
    ".bed.gz": ("Bioinformatics & Genomics", "Compressed genomic intervals", ["bioinformatics", "bed"]),
    ".ciri": ("Bioinformatics & Genomics", "CIRI circRNA prediction output", ["bioinformatics", "circrna", "ciri"]),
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
    return bool(_build_ai_slots())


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


def _safe_parse_xml(xml_bytes: bytes) -> etree._Element | None:
    if not xml_bytes or len(xml_bytes) > _MAX_XML_BYTES:
        return None
    try:
        parser = etree.XMLParser(resolve_entities=False, no_network=True, huge_tree=False)
        return etree.fromstring(xml_bytes, parser=parser)
    except Exception:
        return None


def _read_zip_xml_bounded(zf: zipfile.ZipFile, member: str, max_bytes: int = _MAX_XML_BYTES) -> bytes:
    info = zf.getinfo(member)
    if info.file_size > max_bytes:
        return b""
    with zf.open(info, "r") as fh:
        raw = fh.read(max_bytes + 1)
    return b"" if len(raw) > max_bytes else raw


def _extract_office_core_props(zf: zipfile.ZipFile, max_chars: int = 800) -> str:
    try:
        raw = _read_zip_xml_bounded(zf, "docProps/core.xml", max_bytes=256 * 1024)
    except KeyError:
        return ""
    root = _safe_parse_xml(raw)
    if root is None:
        return ""
    wanted = {"title", "subject", "keywords", "description"}
    vals: list[str] = []
    for elem in root.iter():
        local = elem.tag.split("}", 1)[-1] if isinstance(elem.tag, str) else ""
        if local in wanted and elem.text and elem.text.strip():
            vals.append(elem.text.strip())
    return " ".join(vals)[:max_chars]


def _extract_docx_text(data: bytes, max_chars: int = 6000) -> str:
    parts: list[str] = []
    total = 0
    try:
        with zipfile.ZipFile(io.BytesIO(data), "r") as zf:
            meta = _extract_office_core_props(zf)
            if meta:
                parts.append(meta)
                total += len(meta)
            xml_bytes = _read_zip_xml_bounded(zf, "word/document.xml")
        root = _safe_parse_xml(xml_bytes)
        if root is None:
            return "\n".join(parts)[:max_chars]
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


def _extract_xlsx_text(data: bytes, max_chars: int = 6000) -> str:
    parts: list[str] = []
    total = 0
    try:
        with zipfile.ZipFile(io.BytesIO(data), "r") as zf:
            meta = _extract_office_core_props(zf)
            if meta:
                parts.append(meta)
                total += len(meta)
            names = set(zf.namelist())
            if "xl/workbook.xml" in names:
                wb_root = _safe_parse_xml(_read_zip_xml_bounded(zf, "xl/workbook.xml", max_bytes=1024 * 1024))
                if wb_root is not None:
                    sheets = [
                        str(e.attrib.get("name", "")).strip()
                        for e in wb_root.iter()
                        if isinstance(e.tag, str) and e.tag.endswith("}sheet") and e.attrib.get("name")
                    ]
                    if sheets:
                        line = "Sheets: " + ", ".join(sheets[:30])
                        parts.append(line)
                        total += len(line)
            if total < max_chars and "xl/sharedStrings.xml" in names:
                ss_root = _safe_parse_xml(_read_zip_xml_bounded(zf, "xl/sharedStrings.xml"))
                if ss_root is not None:
                    seen: set[str] = set()
                    for elem in ss_root.iter():
                        if isinstance(elem.tag, str) and elem.tag.endswith("}si"):
                            txt = "".join(t.text or "" for t in elem.iter() if isinstance(t.tag, str) and t.tag.endswith("}t")).strip()
                            if txt and txt not in seen:
                                seen.add(txt)
                                parts.append(txt)
                                total += len(txt) + 1
                                if total >= max_chars:
                                    break
            if total < 200:
                sheet_files = sorted(n for n in names if re.fullmatch(r"xl/worksheets/sheet\d+\.xml", n))
                for sf in sheet_files[:3]:
                    sh_root = _safe_parse_xml(_read_zip_xml_bounded(zf, sf))
                    if sh_root is None:
                        continue
                    for elem in sh_root.iter():
                        if isinstance(elem.tag, str) and elem.tag.endswith("}t") and elem.text and elem.text.strip():
                            txt = elem.text.strip()
                            parts.append(txt)
                            total += len(txt) + 1
                            if total >= max_chars:
                                break
                    if total >= max_chars:
                        break
    except Exception:
        return "\n".join(parts)[:max_chars]
    return "\n".join(parts)[:max_chars]


def _extract_pptx_text(data: bytes, max_chars: int = 6000) -> str:
    parts: list[str] = []
    total = 0
    try:
        with zipfile.ZipFile(io.BytesIO(data), "r") as zf:
            meta = _extract_office_core_props(zf)
            if meta:
                parts.append(meta)
                total += len(meta)
            slide_entries: list[tuple[int, str]] = []
            for n in zf.namelist():
                m = re.fullmatch(r"ppt/slides/slide(\d+)\.xml", n)
                if m:
                    slide_entries.append((int(m.group(1)), n))
            slide_entries.sort(key=lambda x: x[0])
            for _, entry in slide_entries[:10]:
                sl_root = _safe_parse_xml(_read_zip_xml_bounded(zf, entry, max_bytes=2 * 1024 * 1024))
                if sl_root is None:
                    continue
                texts = [
                    e.text.strip()
                    for e in sl_root.iter()
                    if isinstance(e.tag, str) and e.tag.endswith("}t") and e.text and e.text.strip()
                ]
                if texts:
                    chunk = " ".join(texts)
                    parts.append(chunk)
                    total += len(chunk) + 1
                    if total >= max_chars:
                        break
    except Exception:
        return "\n".join(parts)[:max_chars]
    return "\n".join(parts)[:max_chars]


def _extract_odt_text(data: bytes, max_chars: int = 6000) -> str:
    parts: list[str] = []
    total = 0
    try:
        with zipfile.ZipFile(io.BytesIO(data), "r") as zf:
            root = _safe_parse_xml(_read_zip_xml_bounded(zf, "content.xml"))
            if root is None:
                return ""
            for elem in root.iter():
                if isinstance(elem.tag, str) and elem.tag.endswith("}p"):
                    txt = "".join(t for t in elem.itertext()).strip()
                    if txt:
                        parts.append(txt)
                        total += len(txt) + 1
                        if total >= max_chars:
                            break
    except Exception:
        return ""
    return "\n".join(parts)[:max_chars]


def _extract_ipynb_text(data: bytes, max_chars: int = 6000) -> str:
    try:
        nb = json.loads(data[:2_000_000].decode("utf-8-sig", errors="ignore"))
    except Exception:
        return ""
    if not isinstance(nb, dict):
        return ""
    parts: list[str] = []
    total = 0
    for cell in nb.get("cells", [])[:40]:
        if not isinstance(cell, dict):
            continue
        if cell.get("cell_type") not in {"markdown", "code"}:
            continue
        src = cell.get("source", "")
        txt = "".join(str(x) for x in src) if isinstance(src, list) else str(src)
        txt = txt.strip()
        if txt:
            parts.append(txt[:800])
            total += len(txt[:800]) + 1
            if total >= max_chars:
                break
    return "\n".join(parts)[:max_chars]


def _extract_pdf_text(data: bytes, max_chars: int = 6000) -> str:
    """Fast adaptive PDF text extraction: metadata + pages 1-3 (peek 4-5 if sparse)."""
    try:
        doc = pymupdf.open(stream=data, filetype="pdf")
    except Exception:
        return ""
    try:
        if doc.is_encrypted:
            return ""
        chunks: list[str] = []
        total = 0
        meta = doc.metadata or {}
        meta_bits = [str(meta.get(k) or "").strip() for k in ("title", "subject", "keywords")]
        meta_text = " ".join(b for b in meta_bits if b)
        if meta_text:
            chunks.append(meta_text)
            total += len(meta_text)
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


_WIN_OCR_PS_SCRIPT = r"""
$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
Add-Type -AssemblyName System.Runtime.WindowsRuntime
$null = [Windows.Media.Ocr.OcrEngine, Windows.Foundation, ContentType = WindowsRuntime]
$null = [Windows.Graphics.Imaging.BitmapDecoder, Windows.Foundation, ContentType = WindowsRuntime]
$null = [Windows.Storage.StorageFile, Windows.Foundation, ContentType = WindowsRuntime]
$asTaskGeneric = ([System.WindowsRuntimeSystemExtensions].GetMethods() | Where-Object {
    $_.Name -eq 'AsTask' -and $_.GetParameters().Count -eq 1 -and $_.GetParameters()[0].ParameterType.Name -eq 'IAsyncOperation`1'
})[0]
function Invoke-WinRtAwait($op, $resultType) {
    $task = $asTaskGeneric.MakeGenericMethod($resultType).Invoke($null, @($op))
    $task.Wait(-1) | Out-Null
    return $task.Result
}
$engine = [Windows.Media.Ocr.OcrEngine]::TryCreateFromUserProfileLanguages()
if ($null -eq $engine) { return }
$imgPath = $env:FILELOCK_OCR_IMG
$file = Invoke-WinRtAwait ([Windows.Storage.StorageFile]::GetFileFromPathAsync($imgPath)) ([Windows.Storage.StorageFile])
$stream = $null
$bitmap = $null
try {
    $stream = Invoke-WinRtAwait ($file.OpenAsync([Windows.Storage.FileAccessMode]::Read)) ([Windows.Storage.Streams.IRandomAccessStream])
    $decoder = Invoke-WinRtAwait ([Windows.Graphics.Imaging.BitmapDecoder]::CreateAsync($stream)) ([Windows.Graphics.Imaging.BitmapDecoder])
    $bitmap = Invoke-WinRtAwait ($decoder.GetSoftwareBitmapAsync()) ([Windows.Graphics.Imaging.SoftwareBitmap])
    $ocrRes = Invoke-WinRtAwait ($engine.RecognizeAsync($bitmap)) ([Windows.Media.Ocr.OcrResult])
    if ($ocrRes -and $ocrRes.Text) {
        [Console]::Out.Write($ocrRes.Text)
    }
} finally {
    if ($null -ne $bitmap) { $bitmap.Dispose() }
    if ($null -ne $stream) { $stream.Dispose() }
}
""".strip()


def _windows_ocr_image(im: Image.Image, max_chars: int = 4000, timeout_sec: float = 12.0) -> str:
    """Offline OCR via Windows built-in Windows.Media.Ocr.OcrEngine (Windows-only)."""
    if os.name != "nt" or os.environ.get("FILELOCK_DISABLE_WIN_OCR", "").strip() == "1":
        return ""
    w, h = im.size
    if w < 40 or h < 40:
        return ""
    tmp_path: str | None = None
    try:
        work = im.convert("RGB")
        if max(work.size) > 2600:
            work.thumbnail((2600, 2600))
        fd, tmp_path = tempfile.mkstemp(prefix="filelock_ocr_", suffix=".png")
        os.close(fd)
        work.save(tmp_path, format="PNG")
        env = os.environ.copy()
        env["FILELOCK_OCR_IMG"] = tmp_path
        proc = subprocess.run(
            ["powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", _WIN_OCR_PS_SCRIPT],
            env=env,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout_sec,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
        if proc.returncode != 0:
            return ""
        return (proc.stdout or "").strip()[:max_chars]
    except Exception:
        return ""
    finally:
        if tmp_path:
            try:
                os.unlink(tmp_path)
            except OSError:
                pass


def _extract_image_hint(
    file_name: str,
    data: bytes,
    need_data_url: bool = False,
    include_ocr: bool = False,
    max_ocr_chars: int = 4000,
) -> tuple[str, str | None]:
    hint_parts: list[str] = []
    ocr_text = ""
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
            if include_ocr:
                ocr_text = _windows_ocr_image(im, max_chars=max_ocr_chars)
            if need_data_url and len(data) <= 3_500_000:
                thumb = im.convert("RGB")
                thumb.thumbnail((512, 512))
                buf = io.BytesIO()
                thumb.save(buf, format="JPEG", quality=72)
                b64 = base64.b64encode(buf.getvalue()).decode("ascii")
                data_url = f"data:image/jpeg;base64,{b64}"
    except Exception:
        pass
    header = "; ".join(hint_parts)
    if ocr_text:
        return f"{header}\n{ocr_text}" if header else ocr_text, data_url
    return header, data_url


def extract_file_content(
    file_name: str,
    mime_type: str,
    data: bytes,
    max_chars: int = 6000,
    include_image_data_url: bool | None = None,
    include_ocr: bool = False,
) -> dict[str, Any]:
    need_img = has_external_ai() if include_image_data_url is None else include_image_data_url
    ext = _effective_ext(file_name)
    mime = (mime_type or "").lower()
    excerpt = ""
    image_data_url: str | None = None

    if mime == "application/pdf" or ext == ".pdf":
        excerpt = _extract_pdf_text(data, max_chars=max_chars)
    elif ext == ".docx" or "wordprocessingml" in mime:
        excerpt = _extract_docx_text(data, max_chars=max_chars)
    elif ext == ".xlsx" or "spreadsheetml" in mime:
        excerpt = _extract_xlsx_text(data, max_chars=max_chars)
    elif ext == ".pptx" or "presentationml" in mime:
        excerpt = _extract_pptx_text(data, max_chars=max_chars)
    elif ext == ".odt" or "opendocument.text" in mime:
        excerpt = _extract_odt_text(data, max_chars=max_chars)
    elif ext == ".ipynb":
        excerpt = _extract_ipynb_text(data, max_chars=max_chars)
    elif ext in TEXT_EXTENSIONS or mime.startswith("text/") or mime in {"application/json", "application/xml"}:
        try:
            excerpt = data[:100_000].decode("utf-8-sig", errors="ignore")[:max_chars]
        except Exception:
            excerpt = ""
    elif mime.startswith("image/") or ext in _IMAGE_EXTS:
        excerpt, image_data_url = _extract_image_hint(
            file_name,
            data,
            need_data_url=need_img,
            include_ocr=include_ocr,
            max_ocr_chars=min(max_chars, 4000),
        )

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
    ext = _effective_ext(file_name)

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
    if _RUN_ID_RE.match(Path(file_name or "").stem):
        combined_freq["srr"] += 6
        name_set.add("srr")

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


_DEFAULT_GEMINI_MODELS = (
    "gemini-3.1-flash-lite",
    "gemini-3-flash-preview",
    "gemini-3.5-flash-lite",
)
_DEFAULT_OPENAI_BASE_URL = "https://api.openai.com/v1"
_DEFAULT_OPENAI_MODEL = "gpt-4o-mini"
_DEFAULT_FALLBACK_DEADLINE_SEC = 12.0
_DEFAULT_CALL_TIMEOUT_SEC = 5.0
_MIN_REMAINING_BUDGET_SEC = 1.0
_DAILY_QUOTA_COOLDOWN_SEC = 3600.0
_AUTH_ERROR_COOLDOWN_SEC = 3600.0
_MODEL_NOT_FOUND_COOLDOWN_SEC = 21600.0
_RATE_LIMIT_BASE_SEC = 30.0
_RATE_LIMIT_CAP_SEC = 600.0
_TRANSIENT_BASE_SEC = 15.0
_TRANSIENT_CAP_SEC = 60.0
_MAX_BAD_OUTPUT_ATTEMPTS = 2
_MAX_RETRY_AFTER_SEC = 3600.0


@dataclass(frozen=True)
class _AISlot:
    provider: str
    kind: str  # "gemini" | "openai"
    base_url: str
    api_key: str
    key_id: str
    model: str

    @property
    def slot_key(self) -> tuple[str, str, str]:
        return (self.provider, self.key_id, self.model)

    @property
    def auth_key(self) -> tuple[str, str, str]:
        return (self.provider, self.key_id, "*")

    @property
    def model_key(self) -> tuple[str, str, str]:
        return (self.provider, "*", self.model)

    @property
    def label(self) -> str:
        return f"{self.key_id}/{self.model}"


@dataclass
class _SlotHealth:
    consecutive_failures: int = 0
    cooldown_until: float = 0.0
    last_error: str = ""


@dataclass(frozen=True)
class _CallOutcome:
    status: str  # "ok" | "rate_limit" | "daily_quota" | "transient" | "auth_error" | "model_not_found" | "bad_request" | "bad_output"
    data: dict[str, Any] | None = None
    reason: str = ""
    retry_after: float | None = None


_FALLBACK_LOCK = threading.Lock()
_SLOT_HEALTH: dict[tuple[str, str, str], _SlotHealth] = {}
_RR_COUNTERS: dict[str, int] = {}


def reset_ai_fallback_state() -> None:
    """Clear in-memory circuit breaker cooldowns and round-robin counters."""
    with _FALLBACK_LOCK:
        _SLOT_HEALTH.clear()
        _RR_COUNTERS.clear()


def _split_csv_unique(raw: str) -> list[str]:
    out: list[str] = []
    seen: set[str] = set()
    for part in (raw or "").split(","):
        val = part.strip()
        if val and val not in seen:
            seen.add(val)
            out.append(val)
    return out


def _key_fingerprint(provider: str, api_key: str) -> str:
    digest = hashlib.sha256(api_key.encode("utf-8")).hexdigest()[:6]
    return f"{provider}#{digest}"


def _clamp_env_float(name: str, default: float, lo: float, hi: float) -> float:
    raw = os.environ.get(name, "").strip()
    if not raw:
        return default
    try:
        val = float(raw)
        if not math.isfinite(val):
            return default
        return max(lo, min(hi, val))
    except ValueError:
        return default


def _is_safe_http_url(url: str) -> bool:
    try:
        parsed = urllib.parse.urlparse(url)
        return parsed.scheme in {"http", "https"} and bool(parsed.netloc)
    except Exception:
        return False


def _build_ai_slots() -> list[_AISlot]:
    slots: list[_AISlot] = []
    seen_slots: set[tuple[str, str, str]] = set()

    def _add(provider: str, kind: str, base_url: str, api_key: str, model: str) -> None:
        key = api_key.strip()
        mdl = model.strip()
        if not key or not mdl:
            return
        if kind == "openai" and not _is_safe_http_url(base_url):
            return
        key_id = _key_fingerprint(provider, key)
        dedup_key = (provider, key_id, mdl)
        if dedup_key in seen_slots:
            return
        seen_slots.add(dedup_key)
        slots.append(
            _AISlot(
                provider=provider,
                kind=kind,
                base_url=base_url.rstrip("/"),
                api_key=key,
                key_id=key_id,
                model=mdl,
            )
        )

    # Tier 1: Gemini (supports GEMINI_API_KEYS + GEMINI_API_KEY and GEMINI_MODELS + GEMINI_MODEL).
    gemini_keys = _split_csv_unique(
        ",".join(
            [
                os.environ.get("GEMINI_API_KEYS", ""),
                os.environ.get("GEMINI_API_KEY", ""),
            ]
        )
    )
    explicit_models_raw = os.environ.get("GEMINI_MODELS", "").strip()
    if explicit_models_raw:
        gemini_models = _split_csv_unique(explicit_models_raw) or list(_DEFAULT_GEMINI_MODELS)
    else:
        primary_model = os.environ.get("GEMINI_MODEL", "").strip()
        gemini_models = _split_csv_unique(",".join([primary_model, *_DEFAULT_GEMINI_MODELS]))

    if gemini_keys and gemini_models:
        # Order model-outer / key-inner so healthy keys rotate across the fastest model first.
        with _FALLBACK_LOCK:
            rr_idx = _RR_COUNTERS.get("gemini", 0)
        offset = rr_idx % len(gemini_keys)
        rotated_keys = gemini_keys[offset:] + gemini_keys[:offset]
        for model in gemini_models:
            for key in rotated_keys:
                _add("gemini", "gemini", "", key, model)

    # Tier 2: Primary OpenAI-compatible provider (AI_API_KEYS / AI_API_KEY).
    ai_keys = _split_csv_unique(
        ",".join(
            [
                os.environ.get("AI_API_KEYS", ""),
                os.environ.get("AI_API_KEY", ""),
            ]
        )
    )
    ai_base = (os.environ.get("AI_BASE_URL", _DEFAULT_OPENAI_BASE_URL).strip() or _DEFAULT_OPENAI_BASE_URL).rstrip("/")
    ai_models_raw = os.environ.get("AI_MODELS", "").strip()
    if ai_models_raw:
        ai_models = _split_csv_unique(ai_models_raw) or [_DEFAULT_OPENAI_MODEL]
    else:
        ai_model = os.environ.get("AI_MODEL", _DEFAULT_OPENAI_MODEL).strip() or _DEFAULT_OPENAI_MODEL
        ai_models = [ai_model]

    if ai_keys and ai_models:
        with _FALLBACK_LOCK:
            rr_idx = _RR_COUNTERS.get("openai-compatible", 0)
        offset = rr_idx % len(ai_keys)
        rotated_ai_keys = ai_keys[offset:] + ai_keys[:offset]
        for model in ai_models:
            for key in rotated_ai_keys:
                _add("openai-compatible", "openai", ai_base, key, model)

    # Tier 2b: Optional extra providers JSON list (e.g. Groq, OpenRouter, Together).
    extra_raw = os.environ.get("AI_FALLBACK_PROVIDERS", "").strip()
    if extra_raw:
        try:
            parsed = json.loads(extra_raw)
        except (ValueError, json.JSONDecodeError):
            parsed = []
        if isinstance(parsed, list):
            for entry in parsed:
                if not isinstance(entry, dict):
                    continue
                pname = re.sub(r"[^a-z0-9_-]", "-", str(entry.get("name") or "custom").strip().lower()).strip("-") or "custom"
                pbase = str(entry.get("baseUrl") or entry.get("base_url") or _DEFAULT_OPENAI_BASE_URL).strip().rstrip("/")
                pkind = "gemini" if str(entry.get("kind") or "").strip().lower() == "gemini" else "openai"
                keys: list[str] = []
                env_name = str(entry.get("apiKeyEnv") or entry.get("api_key_env") or "").strip()
                if env_name:
                    keys.extend(_split_csv_unique(os.environ.get(env_name, "")))
                inline_key = str(entry.get("apiKey") or entry.get("api_key") or "").strip()
                if inline_key:
                    keys.extend(_split_csv_unique(inline_key))
                keys = _split_csv_unique(",".join(keys))
                raw_models = entry.get("models")
                if isinstance(raw_models, list) and raw_models:
                    models = _split_csv_unique(",".join(str(m) for m in raw_models))
                else:
                    models = _split_csv_unique(str(entry.get("model") or ""))
                for model in models:
                    for key in keys:
                        _add(pname, pkind, pbase, key, model)

    return slots


def _advance_rr_counter(provider: str) -> None:
    with _FALLBACK_LOCK:
        _RR_COUNTERS[provider] = _RR_COUNTERS.get(provider, 0) + 1


def _is_slot_cooling_down(slot: _AISlot, now: float) -> str | None:
    with _FALLBACK_LOCK:
        for key, tag in (
            (slot.auth_key, "auth_cooldown"),
            (slot.model_key, "model_cooldown"),
            (slot.slot_key, "slot_cooldown"),
        ):
            st = _SLOT_HEALTH.get(key)
            if st and now < st.cooldown_until:
                return f"{tag}:{st.last_error}" if st.last_error else tag
    return None


def _jitter(seconds: float) -> float:
    return seconds * random.uniform(0.8, 1.2)


def _record_slot_success(slot: _AISlot) -> None:
    with _FALLBACK_LOCK:
        for key in (slot.slot_key, slot.auth_key, slot.model_key):
            _SLOT_HEALTH.pop(key, None)


def _record_slot_failure(slot: _AISlot, outcome: _CallOutcome, now: float) -> None:
    if outcome.status in {"ok", "bad_request", "bad_output"}:
        return
    with _FALLBACK_LOCK:
        if outcome.status == "auth_error":
            st = _SLOT_HEALTH.setdefault(slot.auth_key, _SlotHealth())
            st.consecutive_failures += 1
            st.cooldown_until = now + _AUTH_ERROR_COOLDOWN_SEC
            st.last_error = outcome.reason or "http_401"
            return
        if outcome.status == "model_not_found":
            st = _SLOT_HEALTH.setdefault(slot.model_key, _SlotHealth())
            st.consecutive_failures += 1
            st.cooldown_until = now + _MODEL_NOT_FOUND_COOLDOWN_SEC
            st.last_error = outcome.reason or "http_404"
            return
        st = _SLOT_HEALTH.setdefault(slot.slot_key, _SlotHealth())
        st.consecutive_failures += 1
        st.last_error = outcome.reason or outcome.status
        exp = min(st.consecutive_failures - 1, 5)
        if outcome.status == "daily_quota":
            delay = _DAILY_QUOTA_COOLDOWN_SEC
        elif outcome.status == "rate_limit":
            if outcome.retry_after is not None and outcome.retry_after > 0:
                delay = min(_MAX_RETRY_AFTER_SEC, outcome.retry_after)
            else:
                delay = min(_RATE_LIMIT_CAP_SEC, _RATE_LIMIT_BASE_SEC * (2 ** exp))
                delay = _jitter(delay)
        else:  # transient
            delay = min(_TRANSIENT_CAP_SEC, _TRANSIENT_BASE_SEC * (2 ** exp))
            delay = _jitter(delay)
        st.cooldown_until = now + delay


def _parse_retry_after(headers: Any) -> float | None:
    if not headers:
        return None
    raw = None
    try:
        raw = headers.get("Retry-After") or headers.get("retry-after")
    except Exception:
        return None
    if not raw:
        return None
    try:
        val = float(str(raw).strip())
        if math.isfinite(val) and val > 0:
            return min(_MAX_RETRY_AFTER_SEC, val)
    except ValueError:
        return None
    return None


def _classify_http_error(exc: urllib.error.HTTPError) -> _CallOutcome:
    code = int(getattr(exc, "code", 0) or 0)
    retry_after = _parse_retry_after(getattr(exc, "headers", None))
    body_snippet = ""
    try:
        raw = exc.read(2048)
        if raw:
            body_snippet = raw.decode("utf-8", errors="ignore").lower()
    except Exception:
        body_snippet = ""
    if code == 429:
        if any(tok in body_snippet for tok in ("per day", "perday", "daily", "rpd", "exceeded your current quota")):
            return _CallOutcome("daily_quota", reason="http_429_daily", retry_after=retry_after)
        return _CallOutcome("rate_limit", reason="http_429", retry_after=retry_after)
    if code in {401, 403}:
        return _CallOutcome("auth_error", reason=f"http_{code}")
    if code == 404:
        return _CallOutcome("model_not_found", reason="http_404")
    if code in {400, 413, 422}:
        return _CallOutcome("bad_request", reason=f"http_{code}")
    if code >= 500 or code == 408:
        return _CallOutcome("transient", reason=f"http_{code}")
    return _CallOutcome("transient", reason=f"http_{code or 'err'}")


def _invoke_gemini_slot(
    slot: _AISlot,
    system: str,
    prompt: str,
    image_data_url: str | None,
    timeout: float,
) -> _CallOutcome:
    parts: list[dict[str, Any]] = [{"text": f"{system}\n\n{prompt}\n\nRespond ONLY with a valid JSON object."}]
    if image_data_url and "," in image_data_url and image_data_url.startswith("data:"):
        hdr, b64 = image_data_url.split(",", 1)
        mime = hdr[5:].split(";", 1)[0] or "image/jpeg"
        parts.append({"inline_data": {"mime_type": mime, "data": b64}})
    body = json.dumps({
        "contents": [{"parts": parts}],
        "generationConfig": {"temperature": 0.1, "responseMimeType": "application/json"},
    }).encode("utf-8")
    url = f"https://generativelanguage.googleapis.com/v1beta/models/{slot.model}:generateContent"
    req = urllib.request.Request(
        url,
        data=body,
        headers={"Content-Type": "application/json", "x-goog-api-key": slot.api_key},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            payload = json.loads(resp.read().decode("utf-8"))
        text = payload["candidates"][0]["content"]["parts"][0]["text"]
        return _CallOutcome("ok", data=_extract_json_object(text))
    except urllib.error.HTTPError as exc:
        return _classify_http_error(exc)
    except (TimeoutError, urllib.error.URLError, OSError, http.client.HTTPException) as exc:
        reason = "timeout" if isinstance(exc, TimeoutError) or "timed out" in str(exc).lower() else "network_error"
        return _CallOutcome("transient", reason=reason)
    except (KeyError, IndexError, TypeError, AttributeError, ValueError, json.JSONDecodeError):
        return _CallOutcome("bad_output", reason="invalid_json")


def _invoke_openai_slot(
    slot: _AISlot,
    system: str,
    prompt: str,
    image_data_url: str | None,
    timeout: float,
) -> _CallOutcome:
    user_content: Any = prompt
    if image_data_url:
        user_content = [
            {"type": "text", "text": prompt},
            {"type": "image_url", "image_url": {"url": image_data_url}},
        ]
    body = json.dumps({
        "model": slot.model,
        "temperature": 0.1,
        "response_format": {"type": "json_object"},
        "messages": [
            {"role": "system", "content": system + " Respond ONLY with a valid JSON object."},
            {"role": "user", "content": user_content},
        ],
    }).encode("utf-8")
    req = urllib.request.Request(
        f"{slot.base_url}/chat/completions",
        data=body,
        headers={"Content-Type": "application/json", "Authorization": f"Bearer {slot.api_key}"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            payload = json.loads(resp.read().decode("utf-8"))
        text = payload["choices"][0]["message"]["content"]
        return _CallOutcome("ok", data=_extract_json_object(text))
    except urllib.error.HTTPError as exc:
        return _classify_http_error(exc)
    except (TimeoutError, urllib.error.URLError, OSError, http.client.HTTPException) as exc:
        reason = "timeout" if isinstance(exc, TimeoutError) or "timed out" in str(exc).lower() else "network_error"
        return _CallOutcome("transient", reason=reason)
    except (KeyError, IndexError, TypeError, AttributeError, ValueError, json.JSONDecodeError):
        return _CallOutcome("bad_output", reason="invalid_json")


def _call_slot(
    slot: _AISlot,
    system: str,
    prompt: str,
    image_data_url: str | None,
    timeout: float,
) -> _CallOutcome:
    if slot.kind == "gemini":
        return _invoke_gemini_slot(slot, system, prompt, image_data_url, timeout)
    return _invoke_openai_slot(slot, system, prompt, image_data_url, timeout)


def _run_with_fallback(
    system: str,
    prompt: str,
    image_data_url: str | None,
    validator: Callable[[dict[str, Any]], bool],
) -> tuple[_AISlot | None, dict[str, Any] | None, dict[str, Any]]:
    started = time.monotonic()
    slots = _build_ai_slots()
    total_budget = _clamp_env_float("AI_FALLBACK_DEADLINE_SEC", _DEFAULT_FALLBACK_DEADLINE_SEC, 1.0, 60.0)
    per_call_cap = _clamp_env_float("AI_FALLBACK_CALL_TIMEOUT_SEC", _DEFAULT_CALL_TIMEOUT_SEC, 1.0, 30.0)
    deadline = started + total_budget

    reasons: list[str] = []
    attempts = 0
    bad_output_count = 0
    advanced_providers: set[str] = set()

    for slot in slots:
        now = time.monotonic()
        cool_reason = _is_slot_cooling_down(slot, now)
        if cool_reason:
            reasons.append(f"{slot.label}:{cool_reason}")
            continue

        remaining = deadline - now
        if remaining < _MIN_REMAINING_BUDGET_SEC:
            reasons.append("deadline_exceeded")
            break

        if slot.provider not in advanced_providers:
            advanced_providers.add(slot.provider)
            _advance_rr_counter(slot.provider)

        timeout = min(per_call_cap, remaining)
        attempts += 1
        outcome = _call_slot(slot, system, prompt, image_data_url, timeout)

        if outcome.status == "ok" and isinstance(outcome.data, dict):
            if validator(outcome.data):
                _record_slot_success(slot)
                meta = {
                    "model": slot.model,
                    "keySlot": slot.key_id,
                    "attempts": attempts,
                    "fallbackReason": "; ".join(reasons)[:240] if reasons else None,
                    "latencyMs": int((time.monotonic() - started) * 1000),
                }
                return slot, outcome.data, meta
            outcome = _CallOutcome("bad_output", reason="schema_invalid")

        if outcome.status == "bad_output":
            bad_output_count += 1
            reasons.append(f"{slot.label}:{outcome.reason}")
            if bad_output_count >= _MAX_BAD_OUTPUT_ATTEMPTS:
                break
            continue

        if outcome.status == "bad_request":
            reasons.append(f"{slot.label}:{outcome.reason}")
            break

        _record_slot_failure(slot, outcome, time.monotonic())
        reasons.append(f"{slot.label}:{outcome.reason}")

    fail_meta = {
        "attempts": attempts,
        "fallbackReason": "; ".join(reasons)[:240] if reasons else "all_slots_unavailable",
        "latencyMs": int((time.monotonic() - started) * 1000),
    }
    return None, None, fail_meta


def _call_optional_gemini(system: str, prompt: str, image_data_url: str | None) -> dict[str, Any] | None:
    keys = _split_csv_unique(",".join([os.environ.get("GEMINI_API_KEYS", ""), os.environ.get("GEMINI_API_KEY", "")]))
    if not keys:
        return None
    primary = os.environ.get("GEMINI_MODEL", "").strip()
    models = _split_csv_unique(os.environ.get("GEMINI_MODELS", "")) or _split_csv_unique(",".join([primary, *_DEFAULT_GEMINI_MODELS]))
    slot = _AISlot("gemini", "gemini", "", keys[0], _key_fingerprint("gemini", keys[0]), models[0])
    outcome = _invoke_gemini_slot(slot, system, prompt, image_data_url, _DEFAULT_CALL_TIMEOUT_SEC)
    return outcome.data if outcome.status == "ok" else None


def _call_optional_openai_compat(system: str, prompt: str, image_data_url: str | None) -> dict[str, Any] | None:
    keys = _split_csv_unique(",".join([os.environ.get("AI_API_KEYS", ""), os.environ.get("AI_API_KEY", "")]))
    if not keys:
        return None
    base = (os.environ.get("AI_BASE_URL", _DEFAULT_OPENAI_BASE_URL).strip() or _DEFAULT_OPENAI_BASE_URL).rstrip("/")
    model = os.environ.get("AI_MODEL", _DEFAULT_OPENAI_MODEL).strip() or _DEFAULT_OPENAI_MODEL
    slot = _AISlot("openai-compatible", "openai", base, keys[0], _key_fingerprint("openai-compatible", keys[0]), model)
    outcome = _invoke_openai_slot(slot, system, prompt, image_data_url, _DEFAULT_CALL_TIMEOUT_SEC)
    return outcome.data if outcome.status == "ok" else None


def ai_engine_info() -> dict[str, Any]:
    slots = _build_ai_slots()
    if not slots:
        return {
            "engine": "local-smart",
            "label": "Fast built-in sorter (100% free, private, no API key)",
            "external_ai": False,
            "slots": [],
        }
    now = time.monotonic()
    primary = slots[0]
    slot_meta = [
        {
            "provider": s.provider,
            "keySlot": s.key_id,
            "model": s.model,
            "coolingDown": bool(_is_slot_cooling_down(s, now)),
        }
        for s in slots
    ]
    fallback_count = max(0, len(slots) - 1)
    extra = f" + {fallback_count} fallback(s)" if fallback_count else ""
    prefix = "Gemini" if primary.provider == "gemini" else f"LLM ({primary.provider})"
    return {
        "engine": primary.provider,
        "label": f"{prefix} ({primary.model}){extra} + local fallback",
        "external_ai": True,
        "slots": slot_meta,
    }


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

    slot, llm_out, meta = _run_with_fallback(
        system,
        prompt,
        image_data_url,
        validator=lambda obj: bool(str(obj.get("folder", "")).strip()),
    )

    if slot is not None and isinstance(llm_out, dict):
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
            "engine": slot.provider,
            **meta,
        }

    local_res = _classify_local(file_name, mime_type, size, excerpt, folders)
    local_res.update(meta)
    return local_res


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
    slot, llm_out, meta = _run_with_fallback(
        system,
        prompt,
        image_data_url,
        validator=lambda obj: bool(str(obj.get("summary", "")).strip()),
    )

    if slot is not None and isinstance(llm_out, dict):
        raw_kps = llm_out.get("keyPoints")
        raw_tags = llm_out.get("tags")
        kps = [_truncate_words(str(x).strip(), 90) for x in (raw_kps if isinstance(raw_kps, list) else []) if str(x).strip()][:5]
        tags = [re.sub(r"[^a-z0-9_-]", "", str(t).lower()) for t in (raw_tags if isinstance(raw_tags, list) else []) if str(t).strip()][:5]
        return {
            "summary": _truncate_words(str(llm_out["summary"]).strip(), 320),
            "keyPoints": kps,
            "tags": [t for t in tags if t],
            "engine": slot.provider,
            **meta,
        }

    summary, kps, tags = _extractive_summary(file_name, mime_type, excerpt, max_summary_len=320)
    return {"summary": summary, "keyPoints": kps, "tags": tags, "engine": "local-smart", **meta}
