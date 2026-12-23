#!/usr/bin/env python3
from __future__ import annotations

import argparse
import getpass
import json
import math
import mimetypes
import os
import re
import shutil
import sys
import tempfile
from pathlib import Path
from typing import Any

# Force strictly local, zero-database, zero-network mode before importing app.py
os.environ["DATABASE_URL"] = ""
os.environ["LFC_DATABASE_URL"] = ""
os.environ["LFC_AUTH_MASTER_KEY"] = ""

APP_DIR = Path(__file__).resolve().parent
if str(APP_DIR) not in sys.path:
    sys.path.insert(0, str(APP_DIR))

from file_lock import (  # noqa: E402
    FileLockError,
    is_locked_container,
    is_pdf_encrypted,
    lock_file_bytes,
    safe_rename_preserving_ext,
    sanitize_filename,
    split_filename_parts,
    unlock_file_bytes,
)

DIGILOCKER_MAX_BYTES = 10 * 1024 * 1024
DIGILOCKER_ALLOWED_EXTS = {".pdf", ".jpg", ".jpeg", ".png"}
SIZE_RE = re.compile(r"^\s*(\d+(?:\.\d+)?)\s*([kKmMgGbB]{0,2})\s*$")


class CliError(Exception):
    pass


def _configure_stdio() -> None:
    for stream in (sys.stdout, sys.stderr):
        try:
            if hasattr(stream, "reconfigure"):
                stream.reconfigure(encoding="utf-8", errors="replace")
        except Exception:
            pass


def _fmt_bytes(n: int) -> str:
    val = float(max(0, int(n)))
    for unit in ("B", "KB", "MB", "GB"):
        if val < 1024.0 or unit == "GB":
            return f"{int(val)} B" if unit == "B" else f"{val:.2f} {unit}"
        val /= 1024.0
    return f"{int(n)} B"


def _parse_size_bytes(raw: str) -> int:
    m = SIZE_RE.match(str(raw or ""))
    if not m:
        raise CliError(f"Invalid size '{raw}'. Examples: 250KB, 1.5MB, 9MB, 512000B.")
    num = float(m.group(1))
    unit = m.group(2).upper()
    if not math.isfinite(num) or num <= 0:
        raise CliError("Size must be greater than 0.")
    mult_map = {
        "": 1024,  # default KB
        "B": 1,
        "K": 1024,
        "KB": 1024,
        "M": 1024 * 1024,
        "MB": 1024 * 1024,
        "G": 1024 * 1024 * 1024,
        "GB": 1024 * 1024 * 1024,
    }
    if unit not in mult_map:
        raise CliError(f"Unsupported size unit '{unit}'. Use B, KB, or MB.")
    return max(1024, int(round(num * mult_map[unit])))


def _resolve_input_files(raw_paths: list[str]) -> list[Path]:
    resolved: list[Path] = []
    for raw in raw_paths:
        p = Path(raw).expanduser()
        if not p.exists():
            raise CliError(f"File not found: {raw}")
        if not p.is_file():
            raise CliError(f"Not a file: {raw}")
        resolved.append(p.resolve())
    if not resolved:
        raise CliError("Provide at least one input file.")
    return resolved


def _resolve_password(args: argparse.Namespace, *, for_unlock: bool = False) -> str:
    if getattr(args, "prompt_password", False):
        pw = getpass.getpass("Password: ")
        if not for_unlock:
            confirm = getpass.getpass("Confirm password: ")
            if pw != confirm:
                raise CliError("Passwords do not match.")
        return pw

    cli_pw = getattr(args, "password", None)
    if cli_pw is not None:
        return str(cli_pw)

    env_pw = os.environ.get("FILELOCK_PASSWORD")
    if env_pw is not None and env_pw != "":
        return env_pw

    if sys.stdin.isatty():
        pw = getpass.getpass("Password: ")
        if not for_unlock:
            confirm = getpass.getpass("Confirm password: ")
            if pw != confirm:
                raise CliError("Passwords do not match.")
        return pw

    raise CliError(
        "No password provided. Use --prompt-password, --password <pw>, or set $env:FILELOCK_PASSWORD."
    )


def _unique_path(dest_dir: Path, filename: str, *, overwrite: bool) -> Path:
    dest_dir.mkdir(parents=True, exist_ok=True)
    safe = sanitize_filename(filename)
    candidate = dest_dir / safe
    if overwrite or not candidate.exists():
        return candidate
    stem, ext = split_filename_parts(safe)
    for idx in range(2, 10_000):
        cand = dest_dir / f"{stem}_{idx}{ext}"
        if not cand.exists():
            return cand
    raise CliError(f"Could not find a free filename for '{safe}' in '{dest_dir}'.")


def _stage_inputs(inputs: list[Path], in_dir: Path) -> list[Path]:
    in_dir.mkdir(parents=True, exist_ok=True)
    staged: list[Path] = []
    seen: set[str] = set()
    for src in inputs:
        safe = sanitize_filename(src.name)
        cand = safe
        idx = 2
        stem, ext = split_filename_parts(safe)
        while cand in seen:
            cand = f"{stem}_{idx}{ext}"
            idx += 1
        seen.add(cand)
        dst = in_dir / cand
        shutil.copy2(src, dst)
        staged.append(dst)
    return staged


def _load_app_engine():
    import app as app_mod  # lazy import so lock/unlock/rename/digilocker-check start instantaneously
    return app_mod


def _finalize_outputs(
    result: dict[str, Any],
    out_dir: Path,
    *,
    default_dest_dir: Path,
    args: argparse.Namespace,
    lock_password: str | None,
) -> list[dict[str, Any]]:
    items = result.get("items", [])
    total = len(items)
    explicit_out = getattr(args, "out", None)
    explicit_name = getattr(args, "name", None)
    overwrite = bool(getattr(args, "overwrite", False))

    explicit_out_path = Path(explicit_out).expanduser().resolve() if explicit_out else None
    treat_out_as_file = bool(
        explicit_out_path is not None
        and total == 1
        and explicit_out_path.suffix != ""
        and not explicit_out_path.is_dir()
    )

    dest_records: list[dict[str, Any]] = []
    for idx, item in enumerate(items, start=1):
        raw_out_name = str(item.get("output_name") or Path(str(item.get("download_url", ""))).name)
        src_out = out_dir / raw_out_name
        if not src_out.is_file():
            # Fallback to download_url basename
            alt = out_dir / Path(str(item.get("download_url", ""))).name
            if not alt.is_file():
                continue
            src_out = alt
            raw_out_name = alt.name

        data = src_out.read_bytes()
        final_name = raw_out_name
        is_locked = False
        lock_format: str | None = None

        if treat_out_as_file and explicit_out_path is not None:
            dest_dir = explicit_out_path.parent
            if not explicit_name:
                final_name = safe_rename_preserving_ext(final_name, explicit_out_path.name)
        elif explicit_out_path is not None:
            dest_dir = explicit_out_path
        else:
            dest_dir = default_dest_dir

        if explicit_name:
            if total == 1:
                final_name = safe_rename_preserving_ext(final_name, explicit_name)
            else:
                req_stem, _ = split_filename_parts(explicit_name)
                final_name = safe_rename_preserving_ext(final_name, f"{req_stem}_{idx}")

        if lock_password is not None:
            final_name, _mime, data, lock_format = lock_file_bytes(final_name, data, lock_password)
            is_locked = True

        target_path = _unique_path(dest_dir, final_name, overwrite=overwrite)
        target_path.write_bytes(data)

        rec: dict[str, Any] = {
            "source": item.get("original_name", ""),
            "output_path": str(target_path),
            "output_name": target_path.name,
            "original_bytes": int(item.get("original_bytes", 0) or 0),
            "output_bytes": len(data),
            "is_locked": is_locked,
            "lock_format": lock_format,
            "note": item.get("note", ""),
        }
        if "saved_percent" in item:
            rec["saved_percent"] = item["saved_percent"]
        if "expanded_percent" in item:
            rec["expanded_percent"] = item["expanded_percent"]
        if "exact_match" in item:
            rec["exact_match"] = item["exact_match"]
        dest_records.append(rec)

    return dest_records


def _emit(payload: dict[str, Any], *, as_json: bool) -> None:
    if as_json:
        print(json.dumps(payload, indent=2, ensure_ascii=False))
        return

    if payload.get("command") == "digilocker-check":
        for f in payload["files"]:
            tag = "[READY]" if f["ready"] else f"[{f['status'].upper()}]"
            print(f"{tag:14s} {f['name']} ({_fmt_bytes(f['size'])}) — {f['reason']}")
        s = payload["summary"]
        print(f"\nSummary: {s['ready']} ready, {s['needs_prep']} need prep ({s['total']} total).")
        return

    if payload.get("command") == "sort":
        prefix = "[DRY-RUN] " if payload.get("dry_run") else ""
        for mv in payload["items"]:
            print(f"{prefix}{mv['file']} -> {mv['folder']}/  ({mv['reason']})")
        print(f"\n{prefix}Processed {len(payload['items'])} file(s).")
        return

    for out in payload.get("outputs", []):
        lock_tag = f" [LOCKED:{out['lock_format']}]" if out.get("is_locked") else ""
        size_part = (
            f"{_fmt_bytes(out['original_bytes'])} -> {_fmt_bytes(out['output_bytes'])}"
            if out.get("original_bytes")
            else _fmt_bytes(out["output_bytes"])
        )
        print(f"OK  {out['output_path']} ({size_part}){lock_tag}")
        if out.get("note"):
            print(f"    {out['note']}")
    if payload.get("markdown_metrics"):
        m = payload["markdown_metrics"]
        print(
            f"    Tokens: {m.get('original_tokens', 0):,} -> {m.get('markdown_tokens', 0):,} "
            f"({m.get('reduction_percent', 0)}% saved, {m.get('tokenizer_standard', '')})"
        )


def _run_job(args: argparse.Namespace, inputs: list[Path], worker_cb) -> dict[str, Any]:
    lock_pw = _resolve_password(args, for_unlock=False) if getattr(args, "lock", False) else None
    default_dest = inputs[0].parent
    with tempfile.TemporaryDirectory(prefix="filelock_cli_") as tmp:
        job_dir = Path(tmp)
        (job_dir / "out").mkdir(parents=True, exist_ok=True)
        staged = _stage_inputs(inputs, job_dir / "in")
        result = worker_cb(staged, "cli", job_dir)
        outputs = _finalize_outputs(
            result,
            job_dir / "out",
            default_dest_dir=default_dest,
            args=args,
            lock_password=lock_pw,
        )
    payload: dict[str, Any] = {
        "ok": True,
        "command": args.command,
        "outputs": outputs,
    }
    if result.get("markdown_metrics"):
        payload["markdown_metrics"] = result["markdown_metrics"]
    return payload


def cmd_convert(args: argparse.Namespace) -> dict[str, Any]:
    inputs = _resolve_input_files(args.files)
    app_mod = _load_app_engine()
    return _run_job(
        args,
        inputs,
        lambda staged, jid, jdir: app_mod._convert_sync(
            staged,
            jid,
            jdir,
            args.to,
            bool(args.merge),
            int(args.dpi),
            args.page_size,
            int(args.quality),
        ),
    )


def cmd_compress(args: argparse.Namespace) -> dict[str, Any]:
    inputs = _resolve_input_files(args.files)
    target_bytes = _parse_size_bytes(args.target) if args.target else None
    cmode = "target_size" if target_bytes is not None else "preset"
    app_mod = _load_app_engine()
    return _run_job(
        args,
        inputs,
        lambda staged, jid, jdir: app_mod._compress_sync(
            staged,
            jid,
            jdir,
            cmode,
            args.preset,
            args.quality,
            args.max_dim,
            target_bytes,
        ),
    )


def cmd_expand(args: argparse.Namespace) -> dict[str, Any]:
    inputs = _resolve_input_files(args.files)
    target_bytes = _parse_size_bytes(args.target) if args.target else None
    emode = "exact_size" if target_bytes is not None else "preset"
    app_mod = _load_app_engine()
    return _run_job(
        args,
        inputs,
        lambda staged, jid, jdir: app_mod._expand_sync(
            staged,
            jid,
            jdir,
            emode,
            args.preset,
            args.scale,
            args.quality,
            int(args.pdf_raster_dpi),
            target_bytes,
            bool(args.preserve_dims),
            bool(args.shrink_if_larger),
            args.match,
        ),
    )


def cmd_merge(args: argparse.Namespace) -> dict[str, Any]:
    inputs = _resolve_input_files(args.files)
    if len(inputs) < 2:
        raise CliError("Merge requires at least 2 input files.")
    app_mod = _load_app_engine()
    return _run_job(
        args,
        inputs,
        lambda staged, jid, jdir: app_mod._merge_sync(
            staged,
            jid,
            jdir,
            args.to,
            args.layout,
            args.match_scale,
            int(args.gap),
            args.page_size,
            bool(args.page_break),
            int(args.dpi),
        ),
    )


def cmd_scan_pdf(args: argparse.Namespace) -> dict[str, Any]:
    inputs = _resolve_input_files(args.files)
    rotations = [int(x.strip()) for x in str(args.rotate or "").split(",") if x.strip()]
    stem = args.name or f"{inputs[0].stem}_scanned"
    app_mod = _load_app_engine()
    return _run_job(
        args,
        inputs,
        lambda staged, jid, jdir: app_mod._scan_pages_to_pdf_sync(
            staged,
            jid,
            jdir,
            args.page_size,
            args.filter,
            int(args.quality),
            rotations,
            stem,
            "",
            "cli",
        ),
    )


def cmd_markdown(args: argparse.Namespace) -> dict[str, Any]:
    inputs = _resolve_input_files(args.files)
    app_mod = _load_app_engine()
    return _run_job(
        args,
        inputs,
        lambda staged, jid, jdir: app_mod._markdown_sync(
            staged,
            jid,
            jdir,
            args.preset,
            args.tokenizer,
            bool(args.combine),
        ),
    )


def cmd_lock(args: argparse.Namespace) -> dict[str, Any]:
    inputs = _resolve_input_files(args.files)
    pw = _resolve_password(args, for_unlock=False)
    out_dir_opt = Path(args.out).expanduser().resolve() if args.out else None
    outputs: list[dict[str, Any]] = []
    for idx, src in enumerate(inputs, start=1):
        raw = src.read_bytes()
        mime = mimetypes.guess_type(src.name)[0] or "application/octet-stream"
        locked_name, _lmime, locked_bytes, lock_fmt = lock_file_bytes(src.name, raw, pw, mime_type=mime)
        if args.name:
            if len(inputs) == 1:
                locked_name = safe_rename_preserving_ext(locked_name, args.name)
            else:
                stem, _ = split_filename_parts(args.name)
                locked_name = safe_rename_preserving_ext(locked_name, f"{stem}_{idx}")
        dest_dir = out_dir_opt if out_dir_opt else src.parent
        dst = _unique_path(dest_dir, locked_name, overwrite=bool(args.overwrite))
        dst.write_bytes(locked_bytes)
        if args.delete_original and dst.resolve() != src.resolve():
            src.unlink(missing_ok=True)
        outputs.append({
            "source": str(src),
            "output_path": str(dst),
            "output_name": dst.name,
            "original_bytes": len(raw),
            "output_bytes": len(locked_bytes),
            "is_locked": True,
            "lock_format": lock_fmt,
            "note": "Password-locked (AES-256 PDF)" if lock_fmt == "pdf_aes256" else "Password-locked (AES-256-GCM)",
        })
    return {"ok": True, "command": "lock", "outputs": outputs}


def cmd_unlock(args: argparse.Namespace) -> dict[str, Any]:
    inputs = _resolve_input_files(args.files)
    pw = _resolve_password(args, for_unlock=True)
    out_dir_opt = Path(args.out).expanduser().resolve() if args.out else None
    outputs: list[dict[str, Any]] = []
    for idx, src in enumerate(inputs, start=1):
        raw = src.read_bytes()
        unlocked_name, _umime, unlocked_bytes = unlock_file_bytes(src.name, raw, pw)
        if args.name:
            if len(inputs) == 1:
                unlocked_name = safe_rename_preserving_ext(unlocked_name, args.name)
            else:
                stem, _ = split_filename_parts(args.name)
                unlocked_name = safe_rename_preserving_ext(unlocked_name, f"{stem}_{idx}")
        dest_dir = out_dir_opt if out_dir_opt else src.parent
        dst = _unique_path(dest_dir, unlocked_name, overwrite=bool(args.overwrite))
        dst.write_bytes(unlocked_bytes)
        if args.delete_original and dst.resolve() != src.resolve():
            src.unlink(missing_ok=True)
        outputs.append({
            "source": str(src),
            "output_path": str(dst),
            "output_name": dst.name,
            "original_bytes": len(raw),
            "output_bytes": len(unlocked_bytes),
            "is_locked": False,
            "lock_format": None,
            "note": "Unlocked",
        })
    return {"ok": True, "command": "unlock", "outputs": outputs}


def cmd_rename(args: argparse.Namespace) -> dict[str, Any]:
    src = _resolve_input_files([args.file])[0]
    new_name = safe_rename_preserving_ext(src.name, args.new_name)
    dst = src.parent / new_name
    if dst.resolve() != src.resolve():
        if dst.exists() and not args.overwrite:
            raise CliError(f"Destination already exists: '{dst}'. Use --overwrite to replace it.")
        src.replace(dst)
    return {
        "ok": True,
        "command": "rename",
        "outputs": [{
            "source": str(src),
            "output_path": str(dst),
            "output_name": dst.name,
            "original_bytes": dst.stat().st_size,
            "output_bytes": dst.stat().st_size,
            "is_locked": dst.name.lower().endswith(".locked"),
            "lock_format": None,
            "note": f"Renamed from '{src.name}'",
        }],
    }


def cmd_digilocker_check(args: argparse.Namespace) -> dict[str, Any]:
    targets: list[Path] = []
    for raw in args.paths:
        p = Path(raw).expanduser()
        if not p.exists():
            raise CliError(f"Path not found: {raw}")
        if p.is_file():
            targets.append(p.resolve())
        elif p.is_dir():
            it = p.rglob("*") if args.recursive else p.iterdir()
            targets.extend(sorted(c.resolve() for c in it if c.is_file()))
    files_report: list[dict[str, Any]] = []
    ready = 0
    for f in targets:
        sz = f.stat().st_size
        ext = f.suffix.lower()
        if ext == ".locked":
            rec = {"path": str(f), "name": f.name, "size": sz, "ready": False, "status": "locked",
                   "reason": "Unlock first — DigiLocker Drive rejects .locked files."}
        elif ext not in DIGILOCKER_ALLOWED_EXTS:
            rec = {"path": str(f), "name": f.name, "size": sz, "ready": False, "status": "unsupported",
                   "reason": "DigiLocker Drive accepts PDF, JPG, or PNG only."}
        elif sz > DIGILOCKER_MAX_BYTES:
            rec = {"path": str(f), "name": f.name, "size": sz, "ready": False, "status": "too_large",
                   "reason": f"Exceeds 10 MB limit ({_fmt_bytes(sz)}). Run 'filelock compress' under 10MB."}
        else:
            note = "Meets DigiLocker Drive rules (PDF/JPG/PNG <= 10 MB)."
            status = "ready"
            if ext == ".pdf":
                try:
                    head = f.read_bytes()
                    if is_pdf_encrypted(head):
                        note = "Valid PDF size/format, but password-locked — unlock if you want DigiLocker preview."
                        status = "pdf_locked"
                except OSError:
                    pass
            elif is_locked_container(f.read_bytes()[:32]):
                rec = {"path": str(f), "name": f.name, "size": sz, "ready": False, "status": "locked",
                       "reason": "Encrypted container — unlock first."}
                files_report.append(rec)
                continue
            rec = {"path": str(f), "name": f.name, "size": sz, "ready": True, "status": status, "reason": note}
            ready += 1
        files_report.append(rec)
    return {
        "ok": True,
        "command": "digilocker-check",
        "files": files_report,
        "summary": {"total": len(files_report), "ready": ready, "needs_prep": len(files_report) - ready},
    }


def cmd_sort(args: argparse.Namespace) -> dict[str, Any]:
    import ai_sorter  # local smart sorter — zero external API calls used

    root = Path(args.folder).expanduser().resolve()
    if not root.is_dir():
        raise CliError(f"Not a directory: {root}")
    candidates = sorted(
        p for p in (root.rglob("*") if args.recursive else root.iterdir())
        if p.is_file() and not p.name.startswith(".")
    )
    folder_hints: list[dict[str, Any]] = [
        {"name": d.name, "description": ""}
        for d in sorted(root.iterdir())
        if d.is_dir() and not d.name.startswith(".")
    ]
    results: list[dict[str, Any]] = []
    for f in candidates:
        mime = mimetypes.guess_type(f.name)[0] or "application/octet-stream"
        sz = f.stat().st_size
        excerpt = ""
        if f.suffix.lower() != ".locked" and sz <= 25 * 1024 * 1024:
            try:
                ext_info = ai_sorter.extract_file_content(f.name, mime, f.read_bytes(), max_chars=6000, include_image_data_url=False)
                excerpt = ext_info.get("excerpt", "")
            except Exception:
                excerpt = ""
        decision = ai_sorter._classify_local(f.name, mime, sz, excerpt, folder_hints)
        folder_name = re.sub(r'[\\/:*?"<>|]+', "-", str(decision.get("folder") or "Unsorted")).strip(" .") or "Unsorted"
        if not any(h["name"].lower() == folder_name.lower() for h in folder_hints):
            folder_hints.append({"name": folder_name, "description": str(decision.get("folderDescription") or "")})

        target_dir = root / folder_name
        dst_path = _unique_path(target_dir, f.name, overwrite=False) if not args.dry_run else (target_dir / f.name)
        if not args.dry_run and f.parent.resolve() != target_dir.resolve():
            f.replace(dst_path)
        results.append({
            "file": f.name,
            "source": str(f),
            "folder": folder_name,
            "destination": str(dst_path),
            "reason": str(decision.get("reason") or ""),
            "confidence": float(decision.get("confidence") or 0.0),
        })
    return {"ok": True, "command": "sort", "dry_run": bool(args.dry_run), "items": results}


def _add_common_output_args(p: argparse.ArgumentParser, *, allow_lock: bool = True) -> None:
    p.add_argument("-o", "--out", help="Output directory (or output file path when producing 1 file).")
    p.add_argument("-n", "--name", help="Rename generated output (preserves extension, including .ext.locked).")
    p.add_argument("--overwrite", action="store_true", help="Overwrite existing output file instead of suffixing _2.")
    p.add_argument("--json", action="store_true", help="Output machine-readable JSON (for PowerShell ConvertFrom-Json).")
    if allow_lock:
        p.add_argument("--lock", action="store_true", help="Password-lock generated output (AES-256 PDF or .locked).")
        p.add_argument("-p", "--password", help="Password (prefer --prompt-password or $env:FILELOCK_PASSWORD).")
        p.add_argument("--prompt-password", action="store_true", help="Prompt interactively for password (hidden).")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="filelock",
        description="Local-only CLI for File Studio / file-lock (convert, compress, expand, merge, scan, markdown, rename, lock, unlock, sort).",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_conv = sub.add_parser("convert", help="Convert JPG/PNG/PDF/DOC/DOCX to another format.")
    p_conv.add_argument("files", nargs="+", help="Input file(s).")
    p_conv.add_argument("--to", required=True, choices=["pdf", "jpg", "png", "doc", "docx"], help="Target format.")
    p_conv.add_argument("--merge", action="store_true", help="Merge multiple images into 1 PDF/DOC/DOCX.")
    p_conv.add_argument("--dpi", type=int, default=200, help="Raster DPI for PDF->image (72-400).")
    p_conv.add_argument("--page-size", choices=["fit", "a4", "letter"], default="fit")
    p_conv.add_argument("--quality", type=int, default=92, help="Image quality (30-100).")
    _add_common_output_args(p_conv)
    p_conv.set_defaults(func=cmd_convert)

    p_comp = sub.add_parser("compress", help="Compress PDF, DOCX, JPG, or PNG files.")
    p_comp.add_argument("files", nargs="+", help="Input file(s).")
    p_comp.add_argument("--preset", choices=["light", "balanced", "maximum", "custom"], default="balanced")
    p_comp.add_argument("--target", help="Target max size, e.g. 250KB or 9MB.")
    p_comp.add_argument("--quality", type=int, default=None, help="Custom JPEG quality (10-95).")
    p_comp.add_argument("--max-dim", type=int, default=None, help="Max image dimension in pixels.")
    _add_common_output_args(p_comp)
    p_comp.set_defaults(func=cmd_compress)

    p_exp = sub.add_parser("expand", help="Expand/upscale files or match a target size.")
    p_exp.add_argument("files", nargs="+", help="Input file(s).")
    p_exp.add_argument("--preset", choices=["moderate", "high", "maximum", "custom"], default="high")
    p_exp.add_argument("--target", help="Target size, e.g. 500KB or 2MB.")
    p_exp.add_argument("--match", choices=["exact", "at_least"], default="exact")
    p_exp.add_argument("--scale", type=float, default=None)
    p_exp.add_argument("--quality", type=int, default=None)
    p_exp.add_argument("--pdf-raster-dpi", type=int, default=0)
    p_exp.add_argument("--preserve-dims", action="store_true")
    p_exp.add_argument("--shrink-if-larger", action="store_true")
    _add_common_output_args(p_exp)
    p_exp.set_defaults(func=cmd_expand)

    p_merge = sub.add_parser("merge", help="Merge multiple files into one output.")
    p_merge.add_argument("files", nargs="+", help="Input files (2+).")
    p_merge.add_argument("--to", choices=["pdf", "jpg", "png", "doc", "docx"], default="pdf")
    p_merge.add_argument("--layout", choices=["vertical", "horizontal", "grid"], default="vertical")
    p_merge.add_argument("--match-scale", choices=["original", "fit_width"], default="original")
    p_merge.add_argument("--gap", type=int, default=0)
    p_merge.add_argument("--page-size", choices=["fit", "a4", "letter"], default="fit")
    p_merge.add_argument("--page-break", action=argparse.BooleanOptionalAction, default=True)
    p_merge.add_argument("--dpi", type=int, default=200)
    _add_common_output_args(p_merge)
    p_merge.set_defaults(func=cmd_merge)

    p_scan = sub.add_parser("scan-pdf", help="Turn image/PDF pages into a cleaned scanned PDF.")
    p_scan.add_argument("files", nargs="+", help="Page image(s) or PDF(s).")
    p_scan.add_argument("--page-size", choices=["fit", "a4", "letter"], default="a4")
    p_scan.add_argument("--filter", choices=["original", "enhanced", "grayscale", "bw"], default="enhanced")
    p_scan.add_argument("--quality", type=int, default=88)
    p_scan.add_argument("--rotate", default="", help="Comma-separated rotations in degrees, e.g. 0,90,180.")
    _add_common_output_args(p_scan)
    p_scan.set_defaults(func=cmd_scan_pdf)

    p_md = sub.add_parser("markdown", help="Convert PDF/DOC/DOCX to clean Markdown with token savings.")
    p_md.add_argument("files", nargs="+", help="PDF/DOC/DOCX file(s).")
    p_md.add_argument("--preset", choices=["clean", "compact", "raw"], default="clean")
    p_md.add_argument("--tokenizer", default="o200k_base")
    p_md.add_argument("--combine", action="store_true")
    _add_common_output_args(p_md)
    p_md.set_defaults(func=cmd_markdown)

    p_lock = sub.add_parser("lock", help="Password-lock files (AES-256 PDF or AES-256-GCM .locked).")
    p_lock.add_argument("files", nargs="+", help="File(s) to lock.")
    p_lock.add_argument("-p", "--password", help="Password (prefer --prompt-password or $env:FILELOCK_PASSWORD).")
    p_lock.add_argument("--prompt-password", action="store_true", help="Prompt interactively for password (hidden).")
    p_lock.add_argument("--delete-original", action="store_true", help="Delete unencrypted original after locking.")
    _add_common_output_args(p_lock, allow_lock=False)
    p_lock.set_defaults(func=cmd_lock)

    p_unlock = sub.add_parser("unlock", help="Unlock .locked or password-protected PDF files.")
    p_unlock.add_argument("files", nargs="+", help="Locked file(s).")
    p_unlock.add_argument("-p", "--password", help="Password (prefer --prompt-password or $env:FILELOCK_PASSWORD).")
    p_unlock.add_argument("--prompt-password", action="store_true", help="Prompt interactively for password (hidden).")
    p_unlock.add_argument("--delete-original", action="store_true", help="Delete locked file after unlocking.")
    _add_common_output_args(p_unlock, allow_lock=False)
    p_unlock.set_defaults(func=cmd_unlock)

    p_ren = sub.add_parser("rename", help="Rename a file while preserving its extension (incl. .ext.locked).")
    p_ren.add_argument("file", help="File to rename.")
    p_ren.add_argument("new_name", help="New filename or stem.")
    p_ren.add_argument("--overwrite", action="store_true")
    p_ren.add_argument("--json", action="store_true")
    p_ren.set_defaults(func=cmd_rename)

    p_dl = sub.add_parser("digilocker-check", help="Check if files meet DigiLocker Drive rules (PDF/JPG/PNG <= 10 MB).")
    p_dl.add_argument("paths", nargs="+", help="Files or folders to inspect.")
    p_dl.add_argument("--recursive", action="store_true")
    p_dl.add_argument("--json", action="store_true")
    p_dl.set_defaults(func=cmd_digilocker_check)

    p_sort = sub.add_parser("sort", help="Locally auto-sort a folder into topic subfolders (zero network).")
    p_sort.add_argument("folder", help="Folder to sort.")
    p_sort.add_argument("--dry-run", action="store_true", help="Preview moves without modifying files.")
    p_sort.add_argument("--recursive", action="store_true")
    p_sort.add_argument("--json", action="store_true")
    p_sort.set_defaults(func=cmd_sort)

    return parser


def main(argv: list[str] | None = None) -> int:
    _configure_stdio()
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        payload = args.func(args)
        _emit(payload, as_json=bool(getattr(args, "json", False)))
        return 0
    except (CliError, FileLockError, ValueError) as exc:
        msg = exc.message if isinstance(exc, FileLockError) else str(exc)
        if getattr(args, "json", False):
            print(json.dumps({"ok": False, "error": msg}, ensure_ascii=False))
        else:
            print(f"ERROR: {msg}", file=sys.stderr)
        return 1
    except Exception as exc:
        msg = str(exc) or exc.__class__.__name__
        if getattr(args, "json", False):
            print(json.dumps({"ok": False, "error": msg}, ensure_ascii=False))
        else:
            print(f"ERROR: {msg}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
