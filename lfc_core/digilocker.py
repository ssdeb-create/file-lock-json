from __future__ import annotations

from pathlib import Path
from typing import Any

from file_lock import is_locked_container, is_pdf_encrypted
from lfc_core.naming import fmt_bytes

DIGILOCKER_MAX_BYTES = 10 * 1024 * 1024
DIGILOCKER_ALLOWED_EXTS = {".pdf", ".jpg", ".jpeg", ".png"}


def evaluate_digilocker_metadata(
    name: str,
    size: int,
    *,
    is_locked_flag: bool = False,
) -> tuple[dict[str, Any], bool]:
    """Evaluates filename & byte size against DigiLocker Drive rules.

    Returns (record_dict, needs_deep_pdf_or_header_check).
    """
    ext = Path(name).suffix.lower()
    if ext == ".locked":
        return (
            {
                "name": name,
                "size": size,
                "ready": False,
                "status": "locked",
                "reason": "Unlock first — DigiLocker Drive rejects .locked files.",
            },
            False,
        )
    if ext not in DIGILOCKER_ALLOWED_EXTS:
        return (
            {
                "name": name,
                "size": size,
                "ready": False,
                "status": "unsupported",
                "reason": "DigiLocker Drive accepts PDF, JPG, or PNG only.",
            },
            False,
        )
    if size <= 0:
        return (
            {
                "name": name,
                "size": size,
                "ready": False,
                "status": "empty",
                "reason": "File is empty (0 bytes) and cannot be uploaded to DigiLocker Drive.",
            },
            False,
        )
    if size > DIGILOCKER_MAX_BYTES:
        return (
            {
                "name": name,
                "size": size,
                "ready": False,
                "status": "too_large",
                "reason": f"Exceeds 10 MB limit ({fmt_bytes(size)}). Compress under 10MB first.",
            },
            False,
        )
    status = "ready"
    reason = "Meets DigiLocker Drive rules (PDF/JPG/PNG <= 10 MB)."
    needs_deep = ext == ".pdf" and not is_locked_flag
    if ext == ".pdf" and is_locked_flag:
        status = "pdf_locked"
        reason = "Valid PDF format/size, but password-locked — unlock for DigiLocker preview."
    return (
        {
            "name": name,
            "size": size,
            "ready": True,
            "status": status,
            "reason": reason,
        },
        needs_deep,
    )


def evaluate_digilocker_bytes(name: str, head_or_full_bytes: bytes, total_size: int) -> dict[str, Any]:
    """Checks container headers & PDF encryption against DigiLocker Drive rules."""
    rec, _ = evaluate_digilocker_metadata(name, total_size)
    ext = Path(name).suffix.lower()
    if not rec["ready"]:
        return rec
    if is_locked_container(head_or_full_bytes[:16]):
        return {
            "name": name,
            "size": total_size,
            "ready": False,
            "status": "locked",
            "reason": "Encrypted container — unlock first.",
        }
    if ext == ".pdf" and is_pdf_encrypted(head_or_full_bytes):
        rec["status"] = "pdf_locked"
        rec["reason"] = "Valid PDF format/size, but password-locked — unlock for DigiLocker preview."
    return rec
