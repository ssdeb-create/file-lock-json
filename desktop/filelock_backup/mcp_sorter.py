"""File Lock MCP sort orchestration (useMcp=True vs useMcp=False) and layout inversion."""

from __future__ import annotations

import asyncio
import json
import mimetypes
import os
import re
import shutil
import sys
from pathlib import Path
from typing import Any, Callable

from .collector import get_unique_staging_path, organize_direct_date_layout

_BAD_FOLDER_CHARS_RE = re.compile(r'[\\/:*?"<>|\x00-\x1f\x7f]+')


def sanitize_domain_folder(raw: str, fallback: str = "Unsorted") -> str:
    """Keep a single safe top-level domain folder name."""
    cleaned = (raw or "").strip().strip("/\\")
    if not cleaned:
        return fallback
    top = cleaned.replace("\\", "/").split("/", 1)[0].strip()
    top = _BAD_FOLDER_CHARS_RE.sub("-", top).strip(" .")
    if not top or top in (".", ".."):
        return fallback
    return top


def resolve_mcp_server_script(explicit_path: str = "") -> Path | None:
    """Locate the bundled or repo mcp_server.py."""
    candidates: list[Path] = []
    if explicit_path:
        candidates.append(Path(explicit_path).expanduser())
    if getattr(sys, "frozen", False):
        meipass = getattr(sys, "_MEIPASS", None)
        if meipass:
            candidates.append(Path(meipass) / "mcp_server.py")
        candidates.append(Path(sys.executable).resolve().parent / "mcp_server.py")
    # Source checkout: desktop/filelock_backup/mcp_sorter.py -> repo root mcp_server.py
    candidates.append(Path(__file__).resolve().parents[2] / "mcp_server.py")
    for cand in candidates:
        if cand.is_file():
            return cand.resolve()
    return None


def _extract_tool_payload(result: Any) -> dict[str, Any]:
    if getattr(result, "is_error", False):
        parts = [str(getattr(i, "text", "")) for i in (getattr(result, "content", None) or []) if getattr(i, "text", None)]
        raise RuntimeError("; ".join(parts) or "MCP tool returned is_error=True")
    sc = getattr(result, "structured_content", None)
    if isinstance(sc, dict):
        if "ok" in sc or "items" in sc:
            return sc
        inner = sc.get("result")
        if isinstance(inner, dict):
            return inner
        return sc
    for item in getattr(result, "content", None) or []:
        txt = getattr(item, "text", None)
        if txt:
            try:
                parsed = json.loads(txt)
                if isinstance(parsed, dict):
                    return parsed
            except json.JSONDecodeError:
                pass
    raise RuntimeError("MCP tool returned no parseable JSON payload.")


def select_mcp_server_command(
    *,
    server_script: Path | None,
    python_exe: str,
    explicit_script: bool = False,
) -> tuple[str, list[str]]:
    """Choose the stdio MCP server command for frozen vs source execution."""
    if getattr(sys, "frozen", False) and not explicit_script:
        return sys.executable, ["--run-mcp-server"]
    if server_script is None or not server_script.is_file():
        if getattr(sys, "frozen", False):
            return sys.executable, ["--run-mcp-server"]
        raise FileNotFoundError("Local filelock mcp_server.py not found.")
    return python_exe, [str(server_script.resolve()), "--transport", "stdio"]


async def _run_local_mcp_sort_async(
    staging_dir: Path,
    *,
    server_script: Path | None,
    python_exe: str,
    explicit_script: bool,
    dry_run: bool,
    use_ai: bool,
    ocr: bool,
) -> dict[str, Any]:
    from mcp.client.session import ClientSession  # type: ignore[import-not-found]
    from mcp.client.stdio import StdioServerParameters, stdio_client  # type: ignore[import-not-found]

    resolved_folder = staging_dir.resolve()
    env = os.environ.copy()
    # Strictly pin MCP access to the staging directory only.
    env["FILELOCK_MCP_ALLOWED_DIRS"] = str(resolved_folder)
    env["PYTHONUTF8"] = "1"
    env["PYTHONIOENCODING"] = "utf-8"

    command, args = select_mcp_server_command(
        server_script=server_script,
        python_exe=python_exe,
        explicit_script=explicit_script,
    )

    server_params = StdioServerParameters(
        command=command,
        args=args,
        env=env,
        cwd=str(resolved_folder),
    )

    async with stdio_client(server_params) as (read_stream, write_stream):
        async with ClientSession(read_stream, write_stream) as session:
            await session.initialize()
            tools_result = await session.list_tools()
            tool_names = [t.name for t in tools_result.tools]
            if "sort_folder" not in tool_names:
                raise RuntimeError(f"Tool 'sort_folder' missing from local MCP server. Found: {tool_names}")

            sort_tool = next(t for t in tools_result.tools if t.name == "sort_folder")
            props = getattr(sort_tool, "input_schema", {}) or {}
            prop_keys = set((props.get("properties") or {}).keys()) if isinstance(props, dict) else set()

            tool_args: dict[str, Any] = {
                "folder": str(resolved_folder),
                "dry_run": True,
                "recursive": False,
            }
            if "use_ai" in prop_keys:
                tool_args["use_ai"] = use_ai
            if "ocr" in prop_keys:
                tool_args["ocr"] = ocr

            preview_payload = _extract_tool_payload(await session.call_tool("sort_folder", tool_args))
            if dry_run:
                return preview_payload

            apply_args = dict(tool_args)
            apply_args["dry_run"] = False
            return _extract_tool_payload(await session.call_tool("sort_folder", apply_args))


def run_local_mcp_sort(
    staging_dir: Path,
    *,
    mcp_server_script: str = "",
    python_exe: str = "",
    dry_run: bool = False,
    use_ai: bool = False,
    ocr: bool = True,
) -> dict[str, Any]:
    """Invoke the local bundled File Lock MCP server's sort_folder tool over stdio."""
    script_path = resolve_mcp_server_script(mcp_server_script)
    exe = python_exe or sys.executable
    return asyncio.run(
        _run_local_mcp_sort_async(
            staging_dir,
            server_script=script_path,
            python_exe=exe,
            explicit_script=bool((mcp_server_script or "").strip()),
            dry_run=dry_run,
            use_ai=use_ai,
            ocr=ocr,
        )
    )


def convert_to_domain_date_layout(
    staging_dir: Path,
    date_str: str,
    *,
    fallback_folder: str = "Unsorted",
) -> list[str]:
    """Invert <staging>/<Domain>/<file> into <staging>/<Domain>/<YYYY-MM-DD>/<file>."""
    domains: set[str] = set()

    for entry in list(staging_dir.iterdir()):
        if not entry.is_dir():
            continue
        children = list(entry.iterdir())
        if not children:
            try:
                entry.rmdir()
            except OSError:
                pass
            continue
        date_dir = entry / date_str
        date_dir.mkdir(parents=True, exist_ok=True)
        for child in children:
            if child.resolve() == date_dir.resolve():
                continue
            dest = get_unique_staging_path(date_dir, child.name)
            shutil.move(str(child), str(dest))
        domains.add(entry.name)

    # Safety net for any loose files left at staging root.
    loose_files = [p for p in staging_dir.iterdir() if p.is_file()]
    if loose_files:
        fb_dir = staging_dir / fallback_folder / date_str
        fb_dir.mkdir(parents=True, exist_ok=True)
        for lf in loose_files:
            dest = get_unique_staging_path(fb_dir, lf.name)
            shutil.move(str(lf), str(dest))
        domains.add(fallback_folder)

    return sorted(domains)


def _apply_backend_classify_fallback(
    staging_dir: Path,
    date_str: str,
    *,
    classify_fn: Callable[[dict[str, Any]], dict[str, Any]],
    use_ai: bool,
    ocr: bool,
    dry_run: bool,
) -> tuple[list[dict[str, Any]], list[str]]:
    """Classify staged root files via backend POST /api/backup/classify when local MCP is unavailable."""
    files = sorted([p for p in staging_dir.iterdir() if p.is_file()], key=lambda p: p.name.lower())
    if not files:
        return [], []

    items: list[dict[str, Any]] = []
    domains: set[str] = set()
    folder_hints: list[dict[str, str]] = []
    for p in files:
        mime = mimetypes.guess_type(p.name)[0] or "application/octet-stream"
        size = p.stat().st_size
        excerpt = ""
        if mime.startswith("text/") and size <= 65536:
            try:
                excerpt = p.read_text(encoding="utf-8", errors="ignore")[:2000]
            except OSError:
                excerpt = ""
        dec = classify_fn(
            {
                "fileName": p.name,
                "mimeType": mime,
                "size": size,
                "excerpt": excerpt,
                "folders": folder_hints,
                "useMcp": True,
                "useAi": use_ai,
                "useOcr": ocr,
            }
        )
        domain = sanitize_domain_folder(str(dec.get("folder") or "Unsorted"))
        if not any(h["name"].lower() == domain.lower() for h in folder_hints):
            folder_hints.append({"name": domain, "description": str(dec.get("folderDescription") or "")})
        domains.add(domain)
        dest_dir = staging_dir / domain / date_str
        if not dry_run:
            dest_dir.mkdir(parents=True, exist_ok=True)
            dest = get_unique_staging_path(dest_dir, p.name)
            shutil.move(str(p), str(dest))
        else:
            dest = dest_dir / p.name
        items.append(
            {
                "file": p.name,
                "folder": domain,
                "destination": str(dest),
                "reason": str(dec.get("reason") or "classified via backend API"),
                "confidence": float(dec.get("confidence") or 0.0),
                "engine": str(dec.get("engine") or "backend-classify"),
            }
        )
    return items, sorted(domains)


def organize_staging(
    staging_dir: Path,
    date_str: str,
    *,
    use_mcp: bool,
    mcp_server_script: str = "",
    use_ai: bool = False,
    ocr: bool = True,
    dry_run: bool = False,
    mcp_sort_fn: Callable[..., dict[str, Any]] | None = None,
    backend_classify_fn: Callable[[dict[str, Any]], dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Organize staged files respecting the user's useMcp ON/OFF toggle.

    - When use_mcp=True:
      Calls local bundled File Lock MCP `sort_folder` over stdio (pinned to staging_dir).
      Falls back to backend `/api/backup/classify` if local MCP fails/is unavailable.
      Reorganizes into `<Domain>/<YYYY-MM-DD>/` (`folderLayout = "domain/date"`).
    - When use_mcp=False:
      Skips MCP and backend classify COMPLETELY!
      Places files directly under `<YYYY-MM-DD>/` (`folderLayout = "date"`).
    """
    if not use_mcp:
        folders = [date_str] if dry_run else organize_direct_date_layout(staging_dir, date_str)
        items = [
            {
                "file": p.name,
                "folder": date_str,
                "destination": str(staging_dir / date_str / p.name),
                "reason": "MCP sorting disabled by user",
                "engine": "direct",
            }
            for p in sorted(
                (staging_dir / date_str).iterdir() if (not dry_run and (staging_dir / date_str).is_dir()) else staging_dir.iterdir(),
                key=lambda x: x.name.lower(),
            )
            if p.is_file()
        ]
        return {
            "folderLayout": "date",
            "engine": "direct",
            "relativeFolders": folders,
            "items": items,
            "fallbackUsed": False,
        }

    runner = mcp_sort_fn or run_local_mcp_sort
    mcp_error: str | None = None
    try:
        payload = runner(
            staging_dir,
            mcp_server_script=mcp_server_script,
            dry_run=dry_run,
            use_ai=use_ai,
            ocr=ocr,
        )
        raw_items = list(payload.get("items") or [])
        if dry_run:
            domains = sorted(
                {sanitize_domain_folder(str(i.get("folder") or "Unsorted")) for i in raw_items}
            )
        else:
            domains = convert_to_domain_date_layout(staging_dir, date_str)
        return {
            "folderLayout": "domain/date",
            "engine": "local-mcp",
            "relativeFolders": [f"{d}/{date_str}" for d in domains],
            "items": raw_items,
            "fallbackUsed": False,
        }
    except Exception as exc:
        mcp_error = f"{type(exc).__name__}: {exc}"

    if backend_classify_fn is not None:
        items, domains = _apply_backend_classify_fallback(
            staging_dir,
            date_str,
            classify_fn=backend_classify_fn,
            use_ai=use_ai,
            ocr=ocr,
            dry_run=dry_run,
        )
        return {
            "folderLayout": "domain/date",
            "engine": "backend-classify",
            "relativeFolders": [f"{d}/{date_str}" for d in domains],
            "items": items,
            "fallbackUsed": True,
            "mcpError": mcp_error,
        }

    raise RuntimeError(f"Local MCP sort failed and no backend classify fallback available: {mcp_error}")
