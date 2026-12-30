# -*- mode: python ; coding: utf-8 -*-
"""PyInstaller spec bundling File Lock Auto Backup agent + local File Lock MCP server.

Supported targets ONLY: Windows 11 (x64) and Linux (x64).
"""

import os
import sys

if sys.platform == "darwin":
    raise SystemExit("macOS / Darwin builds are intentionally disabled. Supported targets: Windows 11 and Linux only.")

SPEC_DIR = os.path.abspath(SPECPATH)
REPO_ROOT = os.path.abspath(os.path.join(SPEC_DIR, ".."))

datas = [
    (os.path.join(REPO_ROOT, "mcp_server.py"), "."),
    (os.path.join(REPO_ROOT, "cli.py"), "."),
    (os.path.join(REPO_ROOT, "ai_sorter.py"), "."),
    (os.path.join(REPO_ROOT, "file_lock.py"), "."),
    (os.path.join(REPO_ROOT, "lfc_core"), "lfc_core"),
    (os.path.join(SPEC_DIR, "README.md"), "."),
]

hiddenimports = [
    "filelock_backup",
    "filelock_backup.__main__",
    "filelock_backup.platform_guard",
    "filelock_backup.config",
    "filelock_backup.api_client",
    "filelock_backup.collector",
    "filelock_backup.mcp_sorter",
    "filelock_backup.gdrive",
    "filelock_backup.scheduler",
    "filelock_backup.launcher",
    "filelock_backup.bridge",
    "filelock_backup.runner",
    "filelock_backup.cli",
    "mcp_server",
    "cli",
    "ai_sorter",
    "file_lock",
    "lfc_core",
    "lfc_core.config",
    "lfc_core.digilocker",
    "lfc_core.imaging",
    "lfc_core.jobs",
    "lfc_core.markdown",
    "lfc_core.naming",
    "lfc_core.office",
    "lfc_core.security",
    "lfc_core.shred",
    "mcp",
    "mcp.client.session",
    "mcp.client.stdio",
    "mcp.server.mcpserver",
    "pymupdf",
    "lxml",
    "PIL",
]

a = Analysis(
    [os.path.join(SPEC_DIR, "entrypoint.py")],
    pathex=[SPEC_DIR, REPO_ROOT],
    binaries=[],
    datas=datas,
    hiddenimports=hiddenimports,
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=["tkinter", "matplotlib", "scipy", "pandas", "numpy", "IPython"],
    noarchive=False,
)

pyz = PYZ(a.pure)

exe = EXE(
    pyz,
    a.scripts,
    [],
    exclude_binaries=True,
    name="filelock-backup",
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=False,
    console=True,
    disable_windowed_traceback=False,
)

coll = COLLECT(
    exe,
    a.binaries,
    a.datas,
    strip=False,
    upx=False,
    name="filelock-backup",
)
