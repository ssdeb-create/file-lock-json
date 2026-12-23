from __future__ import annotations

import asyncio
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path

from PIL import Image
from mcp.client.session import ClientSession
from mcp.client.stdio import StdioServerParameters, stdio_client

SERVER_PATH = Path(__file__).resolve().parents[1] / "mcp_server.py"


def _make_png(path: Path, color=(40, 120, 90), size=(120, 120)) -> Path:
    Image.new("RGB", size, color).save(path, format="PNG")
    return path


class TestFileLockMCPServer(unittest.TestCase):
    def test_stdio_tools_no_passwords_and_allowlist(self) -> None:
        async def _run() -> None:
            with tempfile.TemporaryDirectory() as tmp_allowed, tempfile.TemporaryDirectory() as tmp_outside:
                allowed = Path(tmp_allowed).resolve()
                outside = Path(tmp_outside).resolve()
                png = _make_png(allowed / "sample.png")
                out_png = _make_png(outside / "blocked.png")

                env = os.environ.copy()
                env["FILELOCK_MCP_ALLOWED_DIRS"] = str(allowed)

                params = StdioServerParameters(
                    command=sys.executable,
                    args=[str(SERVER_PATH), "--transport", "stdio"],
                    env=env,
                )
                async with stdio_client(params) as (read, write):
                    async with ClientSession(read, write) as session:
                        await session.initialize()
                        tools_resp = await session.list_tools()
                        names = {t.name for t in tools_resp.tools}
                        expected = {
                            "convert_files",
                            "compress_files",
                            "expand_files",
                            "merge_files",
                            "scan_to_pdf",
                            "prepare_markdown",
                            "rename_file",
                            "digilocker_check",
                            "sort_folder",
                        }
                        self.assertEqual(names, expected)
                        # Confirm zero password/lock tools or password arguments exist
                        for t in tools_resp.tools:
                            self.assertNotIn("lock", t.name.replace("digilocker", ""))
                            schema_str = json.dumps(t.input_schema).lower()
                            self.assertNotIn('"password"', schema_str)

                        # Call convert_files inside allowed dir
                        conv_res = await session.call_tool(
                            "convert_files",
                            {"files": [str(png)], "to": "pdf", "name": "Card"},
                        )
                        self.assertFalse(conv_res.is_error, f"convert_files error: {conv_res}")
                        pdf_path = allowed / "Card.pdf"
                        self.assertTrue(pdf_path.is_file())

                        # Call digilocker_check inside allowed dir
                        dl_res = await session.call_tool(
                            "digilocker_check",
                            {"paths": [str(allowed)]},
                        )
                        self.assertFalse(dl_res.is_error, f"digilocker_check error: {dl_res}")

                        # Verify rename_file works and preserves extension
                        ren_res = await session.call_tool(
                            "rename_file",
                            {"file": str(pdf_path), "new_name": "My ID Card"},
                        )
                        self.assertFalse(ren_res.is_error, f"rename_file error: {ren_res}")
                        self.assertTrue((allowed / "My ID Card.pdf").is_file())

                        # Verify allowlist blocks paths outside FILELOCK_MCP_ALLOWED_DIRS
                        blk_res = await session.call_tool(
                            "convert_files",
                            {"files": [str(out_png)], "to": "pdf"},
                        )
                        self.assertTrue(blk_res.is_error)

        asyncio.run(_run())


if __name__ == "__main__":
    unittest.main()
