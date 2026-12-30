#!/usr/bin/env python3
"""Cross-platform smoke test for the PyInstaller-frozen desktop binary and bundled MCP server."""

from __future__ import annotations

import asyncio
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

from mcp.client.session import ClientSession
from mcp.client.stdio import StdioServerParameters, stdio_client


async def _verify_bundled_mcp(exe: Path) -> None:
    with tempfile.TemporaryDirectory() as td:
        env = os.environ.copy()
        env["FILELOCK_MCP_ALLOWED_DIRS"] = td
        env["PYTHONUTF8"] = "1"
        env["PYTHONIOENCODING"] = "utf-8"
        params = StdioServerParameters(
            command=str(exe.resolve()),
            args=["--run-mcp-server"],
            env=env,
            cwd=td,
        )
        async with stdio_client(params) as (read_stream, write_stream):
            async with ClientSession(read_stream, write_stream) as session:
                init = await session.initialize()
                tools = await session.list_tools()
                names = sorted(t.name for t in tools.tools)
                server_name = getattr(getattr(init, "server_info", None), "name", "")
                print(f"MCP SERVER: {server_name} | TOOLS: {names}")
                assert "sort_folder" in names, f"Missing sort_folder in bundled MCP server tools: {names}"


def main() -> int:
    desktop_dir = Path(__file__).resolve().parent
    bin_name = "filelock-backup.exe" if sys.platform == "win32" else "filelock-backup"
    exe = desktop_dir / "dist" / "filelock-backup" / bin_name
    assert exe.is_file(), f"Missing frozen binary: {exe}"

    r_ver = subprocess.run([str(exe), "--version"], capture_output=True, text=True, check=True, timeout=30)
    print(f"VERSION: {r_ver.stdout.strip()}")

    r_help = subprocess.run([str(exe), "--help"], capture_output=True, text=True, check=True, timeout=30)
    assert "check-platform" in r_help.stdout and "install-schedule" in r_help.stdout

    r_plat = subprocess.run([str(exe), "check-platform"], capture_output=True, text=True, check=True, timeout=30)
    plat = json.loads(r_plat.stdout)
    print(f"PLATFORM: {plat}")
    assert plat.get("ok") is True

    asyncio.run(_verify_bundled_mcp(exe))
    print("FROZEN SMOKE TEST PASSED")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
