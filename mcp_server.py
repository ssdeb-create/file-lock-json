#!/usr/bin/env python3
"""
Local password-free MCP server for filelock / File Studio.

Exposes safe document processing tools over MCP (stdio by default, or
streamable-http for HTTPS-tunneled / remote connector setups).

Intentionally omits password locking/unlocking tools so passwords never enter
an LLM's context window or tool-call logs. Use the `filelock` CLI
(`--prompt-password`) for `lock` and `unlock`.
"""
from __future__ import annotations

import argparse
import asyncio
import os
import sys
from pathlib import Path
from typing import Any, Literal

APP_DIR = Path(__file__).resolve().parent
if str(APP_DIR) not in sys.path:
    sys.path.insert(0, str(APP_DIR))

from mcp.server.mcpserver import MCPServer  # noqa: E402

import cli as filelock_cli  # noqa: E402


def _parse_allowed_dirs() -> list[Path]:
    raw = os.environ.get("FILELOCK_MCP_ALLOWED_DIRS", "").strip()
    if not raw:
        return [Path.cwd().resolve()]
    dirs: list[Path] = []
    for part in raw.split(os.pathsep):
        cleaned = part.strip().strip('"')
        if cleaned:
            dirs.append(Path(cleaned).expanduser().resolve())
    return dirs or [Path.cwd().resolve()]


def _check_path_allowed(raw_path: str | None) -> None:
    if not raw_path:
        return
    allowed = _parse_allowed_dirs()
    target = Path(raw_path).expanduser().resolve()
    for base in allowed:
        try:
            target.relative_to(base)
            return
        except ValueError:
            continue
    allowed_str = ", ".join(str(d) for d in allowed)
    raise ValueError(f"Path '{target}' is outside FILELOCK_MCP_ALLOWED_DIRS ({allowed_str}).")


def _check_tree_no_symlink_escape(root_dir: str, *, recursive: bool = True) -> None:
    allowed = _parse_allowed_dirs()
    root = Path(root_dir).expanduser().resolve()
    if root.is_dir():
        it = root.rglob("*") if recursive else root.iterdir()
        for item in it:
            is_link = item.is_symlink()
            is_junc = bool(getattr(item, "is_junction", lambda: False)())
            if is_link or is_junc:
                try:
                    resolved = item.resolve(strict=False)
                except OSError as exc:
                    raise ValueError(f"Blocked unresolvable link: '{item}'.") from exc
                if not any(resolved == b or b in resolved.parents for b in allowed):
                    raise ValueError(f"Blocked link pointing outside allowed directories: '{item}'.")


def _check_paths_allowed(paths: list[str] | None, out: str | None = None) -> None:
    for p in paths or []:
        _check_path_allowed(p)
    _check_path_allowed(out)


def _ns(**kwargs: Any) -> argparse.Namespace:
    defaults: dict[str, Any] = {
        "out": None,
        "name": None,
        "overwrite": False,
        "lock": False,
        "password": None,
        "prompt_password": False,
        "json": False,
    }
    defaults.update(kwargs)
    return argparse.Namespace(**defaults)


mcp = MCPServer(
    name="filelock",
    instructions=(
        "Local document workspace tools (convert with page_size='fit'|'a4'|'letter', compress with "
        "optional allow_rasterize=True for tight PDF targets, expand, merge, scan-to-PDF, "
        "PDF/DOCX-to-Markdown with 'clean'|'compact'|'preserve'|'raw', safe extension-preserving rename, "
        "DigiLocker Drive readiness check, and local topic sorting). Password locking/unlocking "
        "(8-char minimum on Web/CLI) is intentionally excluded from MCP for security — tell the user to run "
        "`filelock lock` / `filelock unlock --prompt-password` directly in PowerShell for password operations. "
        "For `sort_folder`, always preview with `dry_run=True` before calling with `dry_run=False`."
    ),
)


@mcp.tool()
def convert_files(
    files: list[str],
    to: Literal["pdf", "jpg", "png", "doc", "docx"],
    merge: bool = False,
    dpi: int = 200,
    page_size: Literal["fit", "a4", "letter"] = "fit",
    quality: int = 92,
    out: str | None = None,
    name: str | None = None,
    overwrite: bool = False,
) -> dict[str, Any]:
    """Convert JPG, PNG, PDF, DOC, or DOCX files to another format (pdf, jpg, png, doc, docx)."""
    _check_paths_allowed(files, out)
    args = _ns(
        command="convert",
        files=files,
        to=to,
        merge=merge,
        dpi=dpi,
        page_size=page_size,
        quality=quality,
        out=out,
        name=name,
        overwrite=overwrite,
    )
    return filelock_cli.cmd_convert(args)


@mcp.tool()
def compress_files(
    files: list[str],
    preset: Literal["light", "balanced", "maximum", "custom"] = "balanced",
    target: str | None = None,
    quality: int | None = None,
    max_dim: int | None = None,
    allow_rasterize: bool = False,
    out: str | None = None,
    name: str | None = None,
    overwrite: bool = False,
) -> dict[str, Any]:
    """Compress PDF, DOCX, JPG, or PNG files by preset or target max size (e.g. '9MB', '250KB')."""
    _check_paths_allowed(files, out)
    args = _ns(
        command="compress",
        files=files,
        preset=preset,
        target=target,
        quality=quality,
        max_dim=max_dim,
        allow_rasterize=allow_rasterize,
        out=out,
        name=name,
        overwrite=overwrite,
    )
    return filelock_cli.cmd_compress(args)


@mcp.tool()
def expand_files(
    files: list[str],
    preset: Literal["moderate", "high", "maximum", "custom"] = "high",
    target: str | None = None,
    match: Literal["exact", "at_least"] = "exact",
    scale: float | None = None,
    quality: int | None = None,
    pdf_raster_dpi: int = 0,
    preserve_dims: bool = False,
    shrink_if_larger: bool = False,
    out: str | None = None,
    name: str | None = None,
    overwrite: bool = False,
) -> dict[str, Any]:
    """Expand/upscale files or match a target size (e.g. '500KB', '2MB')."""
    _check_paths_allowed(files, out)
    args = _ns(
        command="expand",
        files=files,
        preset=preset,
        target=target,
        match=match,
        scale=scale,
        quality=quality,
        pdf_raster_dpi=pdf_raster_dpi,
        preserve_dims=preserve_dims,
        shrink_if_larger=shrink_if_larger,
        out=out,
        name=name,
        overwrite=overwrite,
    )
    return filelock_cli.cmd_expand(args)


@mcp.tool()
def merge_files(
    files: list[str],
    to: Literal["pdf", "jpg", "png", "doc", "docx"] = "pdf",
    layout: Literal["vertical", "horizontal", "grid"] = "vertical",
    match_scale: Literal["original", "fit_width"] = "original",
    gap: int = 0,
    page_size: Literal["fit", "a4", "letter"] = "fit",
    page_break: bool = True,
    dpi: int = 200,
    out: str | None = None,
    name: str | None = None,
    overwrite: bool = False,
) -> dict[str, Any]:
    """Merge 2 or more images, PDFs, or Word documents into a single output file."""
    _check_paths_allowed(files, out)
    args = _ns(
        command="merge",
        files=files,
        to=to,
        layout=layout,
        match_scale=match_scale,
        gap=gap,
        page_size=page_size,
        page_break=page_break,
        dpi=dpi,
        out=out,
        name=name,
        overwrite=overwrite,
    )
    return filelock_cli.cmd_merge(args)


@mcp.tool()
def scan_to_pdf(
    files: list[str],
    page_size: Literal["fit", "a4", "letter"] = "a4",
    filter_mode: Literal["original", "enhanced", "grayscale", "bw"] = "enhanced",
    quality: int = 88,
    rotate: str = "",
    out: str | None = None,
    name: str | None = None,
    overwrite: bool = False,
) -> dict[str, Any]:
    """Convert image or PDF pages into a cleaned scanned PDF."""
    _check_paths_allowed(files, out)
    args = _ns(
        command="scan-pdf",
        files=files,
        page_size=page_size,
        filter=filter_mode,
        quality=quality,
        rotate=rotate,
        out=out,
        name=name,
        overwrite=overwrite,
    )
    return filelock_cli.cmd_scan_pdf(args)


@mcp.tool()
def prepare_markdown(
    files: list[str],
    preset: Literal["clean", "compact", "preserve", "raw"] = "clean",
    tokenizer: str = "o200k_base",
    combine: bool = False,
    out: str | None = None,
    name: str | None = None,
    overwrite: bool = False,
) -> dict[str, Any]:
    """Convert PDF, DOC, or DOCX documents to clean Markdown and return token-savings metrics."""
    _check_paths_allowed(files, out)
    args = _ns(
        command="markdown",
        files=files,
        preset=preset,
        tokenizer=tokenizer,
        combine=combine,
        out=out,
        name=name,
        overwrite=overwrite,
    )
    return filelock_cli.cmd_markdown(args)


@mcp.tool()
def rename_file(
    file: str,
    new_name: str,
    overwrite: bool = False,
) -> dict[str, Any]:
    """Rename a file while preserving its real extension (including compound .ext.locked)."""
    _check_path_allowed(file)
    args = _ns(command="rename", file=file, new_name=new_name, overwrite=overwrite)
    return filelock_cli.cmd_rename(args)


@mcp.tool()
def digilocker_check(
    paths: list[str],
    recursive: bool = False,
) -> dict[str, Any]:
    """Check whether files/folders meet DigiLocker Drive rules (PDF, JPG, or PNG <= 10 MB; no .locked/.zip)."""
    _check_paths_allowed(paths)
    for p in paths:
        _check_tree_no_symlink_escape(p, recursive=recursive)
    args = _ns(command="digilocker-check", paths=paths, recursive=recursive)
    return filelock_cli.cmd_digilocker_check(args)


@mcp.tool()
def sort_folder(
    folder: str,
    dry_run: bool = True,
    recursive: bool = False,
    use_ai: bool = False,
    ocr: bool = True,
) -> dict[str, Any]:
    """Locally auto-sort a folder into topic subfolders (uses offline Windows OCR by default). Defaults to dry_run=True."""
    _check_path_allowed(folder)
    _check_tree_no_symlink_escape(folder, recursive=recursive)
    args = _ns(command="sort", folder=folder, dry_run=dry_run, recursive=recursive, use_ai=use_ai, ocr=ocr)
    return filelock_cli.cmd_sort(args)


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(description="Password-free MCP server for filelock / File Studio.")
    parser.add_argument(
        "--transport",
        choices=["stdio", "streamable-http"],
        default="stdio",
        help="MCP transport ('stdio' for local clients; 'streamable-http' for remote/tunneled HTTPS connectors).",
    )
    parser.add_argument("--host", default="127.0.0.1", help="Bind host for streamable-http (default: 127.0.0.1).")
    parser.add_argument("--port", type=int, default=8770, help="Bind port for streamable-http (default: 8770).")
    parser.add_argument("--path", default="/mcp", help="Endpoint path for streamable-http (default: /mcp).")
    args = parser.parse_args(argv)

    if args.transport == "stdio":
        mcp.run(transport="stdio")
    else:
        if args.host not in ("127.0.0.1", "localhost", "::1"):
            if os.environ.get("FILELOCK_MCP_ALLOW_UNAUTH_REMOTE", "").strip() != "1":
                raise SystemExit(
                    "Refusing to bind unauthenticated local MCP HTTP server beyond localhost. "
                    "Use --host 127.0.0.1 or set FILELOCK_MCP_ALLOW_UNAUTH_REMOTE=1 behind an authenticated reverse proxy."
                )
            print(
                "[WARN] Binding streamable-http beyond localhost — put it behind HTTPS and authentication!",
                file=sys.stderr,
                flush=True,
            )
        asyncio.run(
            mcp.run_streamable_http_async(
                host=args.host,
                port=args.port,
                streamable_http_path=args.path,
            )
        )


if __name__ == "__main__":
    main()
