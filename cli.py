#!/usr/bin/env python3
from __future__ import annotations

import argparse
import getpass
import json
import mimetypes
import os
import re
import shutil
import sys
import tempfile
from pathlib import Path
from types import SimpleNamespace
from typing import Any

APP_DIR = Path(__file__).resolve().parent
if str(APP_DIR) not in sys.path:
    sys.path.insert(0, str(APP_DIR))

from file_lock import (  # noqa: E402
    FileLockError,
    lock_file_bytes,
    safe_rename_preserving_ext,
    sanitize_filename,
    split_filename_parts,
    unlock_file_bytes,
)
from lfc_core.digilocker import evaluate_digilocker_bytes  # noqa: E402
from lfc_core.naming import fmt_bytes as _fmt_bytes, parse_size_bytes as _core_parse_size_bytes  # noqa: E402


class CliError(Exception):
    pass


def _configure_stdio() -> None:
    for stream in (sys.stdout, sys.stderr):
        try:
            if hasattr(stream, "reconfigure"):
                stream.reconfigure(encoding="utf-8", errors="replace")
        except Exception:
            pass


def _parse_size_bytes(raw: str) -> int:
    try:
        return _core_parse_size_bytes(raw)
    except ValueError as exc:
        raise CliError(str(exc)) from exc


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
        while cand.lower() in seen:
            cand = f"{stem}_{idx}{ext}"
            idx += 1
        seen.add(cand.lower())
        dst = in_dir / cand
        shutil.copy2(src, dst)
        staged.append(dst)
    return staged


def _load_processing_engine():
    # Lazy import so lock/unlock/rename/digilocker-check start instantaneously without heavy image/PDF deps.
    from lfc_core.imaging import scan_pages_to_pdf_sync
    from lfc_core.jobs import compress_sync, convert_sync, expand_sync, merge_sync
    from lfc_core.markdown import markdown_sync
    from lfc_core.shred import secure_delete_dir

    return SimpleNamespace(
        convert_sync=convert_sync,
        compress_sync=compress_sync,
        expand_sync=expand_sync,
        merge_sync=merge_sync,
        scan_pages_to_pdf_sync=scan_pages_to_pdf_sync,
        markdown_sync=markdown_sync,
        secure_delete_dir=secure_delete_dir,
    )


def _resolve_dest_and_name(
    explicit_out: str | None,
    total: int,
    default_dest_dir: Path,
    raw_name: str,
    explicit_name: str | None,
    item_idx: int,
) -> tuple[Path, str]:
    final_name = raw_name
    if explicit_out:
        raw_out_str = str(explicit_out).strip()
        dir_hint = raw_out_str.endswith(("/", "\\")) or raw_out_str in (".", "..")
        explicit_out_path = Path(raw_out_str).expanduser().resolve()
        treat_as_file = (
            not dir_hint
            and total == 1
            and explicit_out_path.suffix != ""
            and not explicit_out_path.is_dir()
        )
        if treat_as_file:
            dest_dir = explicit_out_path.parent
            if not explicit_name:
                final_name = safe_rename_preserving_ext(final_name, explicit_out_path.name)
        else:
            dest_dir = explicit_out_path
    else:
        dest_dir = default_dest_dir

    if explicit_name:
        if total == 1:
            final_name = safe_rename_preserving_ext(final_name, explicit_name)
        else:
            req_stem, _ = split_filename_parts(explicit_name)
            final_name = safe_rename_preserving_ext(final_name, f"{req_stem}_{item_idx}")

    return dest_dir, final_name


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
        is_locked = False
        lock_format: str | None = None

        dest_dir, final_name = _resolve_dest_and_name(
            explicit_out,
            total,
            default_dest_dir,
            raw_out_name,
            explicit_name,
            idx,
        )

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
    engine = _load_processing_engine()
    job_dir = Path(tempfile.mkdtemp(prefix="filelock_cli_"))
    try:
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
    finally:
        engine.secure_delete_dir(job_dir)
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
    dpi = max(72, min(400, int(args.dpi)))
    quality = max(30, min(100, int(args.quality)))
    engine = _load_processing_engine()
    return _run_job(
        args,
        inputs,
        lambda staged, jid, jdir: engine.convert_sync(
            staged,
            jid,
            jdir,
            args.to,
            bool(args.merge),
            dpi,
            args.page_size,
            quality,
        ),
    )


def cmd_compress(args: argparse.Namespace) -> dict[str, Any]:
    inputs = _resolve_input_files(args.files)
    target_bytes = _parse_size_bytes(args.target) if args.target else None
    cmode = "target_size" if target_bytes is not None else "preset"
    quality = max(10, min(95, int(args.quality))) if args.quality is not None else None
    preset = "custom" if (cmode == "preset" and quality is not None) else args.preset
    engine = _load_processing_engine()
    return _run_job(
        args,
        inputs,
        lambda staged, jid, jdir: engine.compress_sync(
            staged,
            jid,
            jdir,
            cmode,
            preset,
            quality,
            args.max_dim,
            target_bytes,
            bool(getattr(args, "allow_rasterize", False)),
        ),
    )


def cmd_expand(args: argparse.Namespace) -> dict[str, Any]:
    inputs = _resolve_input_files(args.files)
    target_bytes = _parse_size_bytes(args.target) if args.target else None
    emode = "exact_size" if target_bytes is not None else "preset"
    quality = max(60, min(100, int(args.quality))) if args.quality is not None else None
    preset = "custom" if (emode == "preset" and (quality is not None or args.scale is not None)) else args.preset
    pdf_raster_dpi = max(150, min(400, int(args.pdf_raster_dpi))) if int(args.pdf_raster_dpi) > 0 else 0
    engine = _load_processing_engine()
    return _run_job(
        args,
        inputs,
        lambda staged, jid, jdir: engine.expand_sync(
            staged,
            jid,
            jdir,
            emode,
            preset,
            args.scale,
            quality,
            pdf_raster_dpi,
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
    dpi = max(72, min(400, int(args.dpi)))
    gap = max(0, min(100, int(args.gap)))
    engine = _load_processing_engine()
    return _run_job(
        args,
        inputs,
        lambda staged, jid, jdir: engine.merge_sync(
            staged,
            jid,
            jdir,
            args.to,
            args.layout,
            args.match_scale,
            gap,
            args.page_size,
            bool(args.page_break),
            dpi,
        ),
    )


def cmd_scan_pdf(args: argparse.Namespace) -> dict[str, Any]:
    inputs = _resolve_input_files(args.files)
    rotations = [int(x.strip()) for x in str(args.rotate or "").split(",") if x.strip()]
    stem = args.name or f"{inputs[0].stem}_scanned"
    quality = max(30, min(100, int(args.quality)))
    engine = _load_processing_engine()
    return _run_job(
        args,
        inputs,
        lambda staged, jid, jdir: engine.scan_pages_to_pdf_sync(
            staged,
            jid,
            jdir,
            args.page_size,
            args.filter,
            quality,
            rotations,
            stem,
            "",
            "cli",
        ),
    )


def cmd_markdown(args: argparse.Namespace) -> dict[str, Any]:
    inputs = _resolve_input_files(args.files)
    preset = "preserve" if args.preset == "raw" else args.preset
    engine = _load_processing_engine()
    return _run_job(
        args,
        inputs,
        lambda staged, jid, jdir: engine.markdown_sync(
            staged,
            jid,
            jdir,
            preset,
            args.tokenizer,
            bool(args.combine),
        ),
    )


def cmd_lock(args: argparse.Namespace) -> dict[str, Any]:
    inputs = _resolve_input_files(args.files)
    pw = _resolve_password(args, for_unlock=False)
    outputs: list[dict[str, Any]] = []
    for idx, src in enumerate(inputs, start=1):
        raw = src.read_bytes()
        mime = mimetypes.guess_type(src.name)[0] or "application/octet-stream"
        locked_name, _lmime, locked_bytes, lock_fmt = lock_file_bytes(src.name, raw, pw, mime_type=mime)
        dest_dir, locked_name = _resolve_dest_and_name(
            args.out,
            len(inputs),
            src.parent,
            locked_name,
            args.name,
            idx,
        )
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
    outputs: list[dict[str, Any]] = []
    for idx, src in enumerate(inputs, start=1):
        raw = src.read_bytes()
        unlocked_name, _umime, unlocked_bytes = unlock_file_bytes(src.name, raw, pw)
        dest_dir, unlocked_name = _resolve_dest_and_name(
            args.out,
            len(inputs),
            src.parent,
            unlocked_name,
            args.name,
            idx,
        )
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
    if dst.name != src.name:
        if dst.resolve() == src.resolve():
            # Case-only rename on Windows/case-insensitive filesystems requires a temp hop
            tmp_hop = src.parent / f".ren_{os.urandom(6).hex()}_{new_name}"
            src.replace(tmp_hop)
            tmp_hop.replace(dst)
        else:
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
        head = b""
        try:
            if ext == ".pdf" and sz <= 10 * 1024 * 1024:
                head = f.read_bytes()
            elif ext in (".jpg", ".jpeg", ".png"):
                with f.open("rb") as fh:
                    head = fh.read(16)
        except OSError:
            head = b""
        rec = evaluate_digilocker_bytes(f.name, head, sz)
        rec["path"] = str(f)
        if rec.get("status") == "too_large":
            rec["reason"] = f"Exceeds 10 MB limit ({_fmt_bytes(sz)}). Run 'filelock compress' under 10MB."
        if rec["ready"]:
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
    known_sorted_folders = {
        str(r.get("folder", "")).strip().lower()
        for r in getattr(ai_sorter, "_DOMAIN_RULES", [])
        if r.get("folder")
    } | {"images & scans", "scans & images", "unsorted", "duplicates", "documents", "archives"}

    def _is_sort_candidate(p: Path) -> bool:
        if not p.is_file():
            return False
        rel_parts = p.relative_to(root).parts
        if any(part.startswith(".") for part in rel_parts):
            return False
        if args.recursive and len(rel_parts) > 1 and rel_parts[0].lower() in known_sorted_folders:
            return False
        return True

    candidates = sorted(
        p for p in (root.rglob("*") if args.recursive else root.iterdir())
        if _is_sort_candidate(p)
    )
    folder_hints: list[dict[str, Any]] = [
        {"name": d.name, "description": ""}
        for d in sorted(root.iterdir())
        if d.is_dir() and not d.name.startswith(".")
    ]
    use_ai = bool(getattr(args, "use_ai", False))
    enable_ocr = bool(getattr(args, "ocr", True))
    ai_ready = use_ai and ai_sorter.has_external_ai()
    results: list[dict[str, Any]] = []
    for f in candidates:
        mime = mimetypes.guess_type(f.name)[0] or "application/octet-stream"
        sz = f.stat().st_size
        excerpt = ""
        image_data_url: str | None = None
        if f.suffix.lower() != ".locked" and sz <= 25 * 1024 * 1024:
            try:
                ext_info = ai_sorter.extract_file_content(
                    f.name,
                    mime,
                    f.read_bytes(),
                    max_chars=6000,
                    include_image_data_url=ai_ready,
                    include_ocr=enable_ocr,
                )
                excerpt = ext_info.get("excerpt", "")
                image_data_url = ext_info.get("image_data_url")
            except Exception:
                excerpt = ""
                image_data_url = None
        if ai_ready:
            decision = ai_sorter.classify_file(f.name, mime, sz, excerpt, folder_hints, image_data_url=image_data_url)
        else:
            decision = ai_sorter._classify_local(f.name, mime, sz, excerpt, folder_hints)
        folder_name = re.sub(r'[\\/:*?"<>|]+', "-", str(decision.get("folder") or "Unsorted")).strip(" .") or "Unsorted"
        if not any(h["name"].lower() == folder_name.lower() for h in folder_hints):
            folder_hints.append({"name": folder_name, "description": str(decision.get("folderDescription") or "")})

        target_dir = root / folder_name
        already_there = f.parent.resolve() == target_dir.resolve()
        dst_path = f if already_there else (_unique_path(target_dir, f.name, overwrite=False) if not args.dry_run else (target_dir / f.name))
        if not args.dry_run and not already_there:
            f.replace(dst_path)
        results.append({
            "file": f.name,
            "source": str(f),
            "folder": folder_name,
            "destination": str(dst_path),
            "reason": str(decision.get("reason") or ""),
            "confidence": float(decision.get("confidence") or 0.0),
            "summary": str(decision.get("summary") or ""),
            "tags": list(decision.get("tags") or []),
            "engine": str(decision.get("engine") or "local-smart"),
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
    p_comp.add_argument(
        "--allow-rasterize",
        action="store_true",
        help="Allow PDF page rasterization to meet tight --target size when stream/image recompression alone cannot.",
    )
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
    p_md.add_argument("--preset", choices=["clean", "compact", "preserve", "raw"], default="clean")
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

    p_sort = sub.add_parser("sort", help="Locally auto-sort a folder into topic subfolders (zero network by default).")
    p_sort.add_argument("folder", help="Folder to sort.")
    p_sort.add_argument("--dry-run", action="store_true", help="Preview moves without modifying files.")
    p_sort.add_argument("--recursive", action="store_true")
    p_sort.add_argument("--use-ai", action="store_true", help="Use GEMINI_API_KEY/AI_API_KEY classifier when configured.")
    p_sort.add_argument("--ocr", action=argparse.BooleanOptionalAction, default=True, help="Use offline Windows OCR on images when sorting.")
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
