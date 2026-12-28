from __future__ import annotations

import io
import math
import re
import zipfile
from pathlib import Path

from file_lock import sanitize_filename as _fl_sanitize_filename

try:
    import segno
except ImportError:
    segno = None  # type: ignore[assignment]

SIZE_RE = re.compile(r"^\s*(\d+(?:\.\d+)?)\s*([kKmMgGbB]{0,2})\s*$")


def sanitize_filename(name: str) -> str:
    return _fl_sanitize_filename(name)


def fmt_bytes(num_bytes: int) -> str:
    val = float(max(0, int(num_bytes)))
    for unit in ("B", "KB", "MB", "GB"):
        if val < 1024.0 or unit == "GB":
            return f"{int(val)} B" if unit == "B" else f"{val:.2f} {unit}"
        val /= 1024.0
    return f"{int(num_bytes)} B"


def fmt_kb(num_bytes: int) -> str:
    if num_bytes >= 1024 * 1024:
        return f"{num_bytes / (1024 * 1024):.2f} MB"
    return f"{num_bytes / 1024:.1f} KB"


def parse_size_bytes(raw: str, *, min_bytes: int = 1024) -> int:
    m = SIZE_RE.match(str(raw or ""))
    if not m:
        raise ValueError(f"Invalid size '{raw}'. Examples: '250KB', '1.5MB', '9MB'.")
    num = float(m.group(1))
    unit = m.group(2).upper()
    if not math.isfinite(num) or num <= 0:
        raise ValueError("Size must be greater than 0.")
    mult_map = {
        "": 1024,
        "B": 1,
        "K": 1024,
        "KB": 1024,
        "M": 1024 * 1024,
        "MB": 1024 * 1024,
        "G": 1024 * 1024 * 1024,
        "GB": 1024 * 1024 * 1024,
    }
    if unit not in mult_map:
        raise ValueError(f"Unsupported size unit '{unit}'. Use B, KB, or MB.")
    scaled = num * mult_map[unit]
    if not math.isfinite(scaled) or scaled <= 0:
        raise ValueError("Size must be a finite value greater than 0.")
    return max(min_bytes, int(round(scaled)))


def make_zip(files: list[Path], zip_path: Path) -> Path:
    with zipfile.ZipFile(zip_path, "w", zipfile.ZIP_DEFLATED, compresslevel=6) as zf:
        used_names: set[str] = set()
        for fp in files:
            arcname = fp.name
            if arcname.lower() in used_names:
                stem, suf = fp.stem, fp.suffix
                i = 2
                while f"{stem}_{i}{suf}".lower() in used_names:
                    i += 1
                arcname = f"{stem}_{i}{suf}"
            used_names.add(arcname.lower())
            zf.write(fp, arcname=arcname)
    return zip_path


def make_qr_png_bytes(url: str, *, scale: int = 8) -> bytes:
    if segno is None:
        raise ValueError("QR generator (segno) is not installed.")
    qr = segno.make(url, error="m")
    buf = io.BytesIO()
    qr.save(buf, kind="png", scale=scale, border=3)
    return buf.getvalue()
