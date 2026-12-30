#!/usr/bin/env python3
"""Cross-platform build script for File Lock Auto Backup desktop bundles (Windows 11 & Linux ONLY)."""

from __future__ import annotations

import hashlib
import shutil
import subprocess
import sys
import tarfile
import zipfile
from pathlib import Path

DESKTOP_DIR = Path(__file__).resolve().parent
if str(DESKTOP_DIR) not in sys.path:
    sys.path.insert(0, str(DESKTOP_DIR))

from filelock_backup import __version__  # noqa: E402
from filelock_backup.platform_guard import require_supported_platform  # noqa: E402


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def build_release() -> Path:
    info = require_supported_platform()
    spec_path = DESKTOP_DIR / "filelock-backup.spec"
    dist_dir = DESKTOP_DIR / "dist"
    build_dir = DESKTOP_DIR / "build"
    out_dir = DESKTOP_DIR / "artifacts"

    if out_dir.exists():
        shutil.rmtree(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    cmd = [
        sys.executable,
        "-m",
        "PyInstaller",
        "--noconfirm",
        "--clean",
        "--distpath",
        str(dist_dir),
        "--workpath",
        str(build_dir),
        str(spec_path),
    ]
    print(f"Building File Lock Auto Backup v{__version__} for {info.description}...")
    proc = subprocess.run(cmd, cwd=str(DESKTOP_DIR), check=False)
    if proc.returncode != 0:
        raise SystemExit(
            f"PyInstaller failed (exit {proc.returncode}). Install build deps with: pip install pyinstaller mcp"
        )

    bundle_dir = dist_dir / "filelock-backup"
    if not bundle_dir.is_dir():
        raise SystemExit(f"Expected PyInstaller output directory missing: {bundle_dir}")

    # Include the matching platform installer and README directly in the release archive.
    if info.os_name == "windows":
        shutil.copy2(DESKTOP_DIR / "installers" / "install-windows11.ps1", bundle_dir / "install-windows11.ps1")
        archive_path = out_dir / "filelock-backup-windows-11-x64.zip"
        with zipfile.ZipFile(archive_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            for item in sorted(bundle_dir.rglob("*")):
                if item.is_file():
                    arcname = Path("filelock-backup") / item.relative_to(bundle_dir)
                    zf.write(item, arcname.as_posix())
    else:
        installer_dst = bundle_dir / "install-linux.sh"
        shutil.copy2(DESKTOP_DIR / "installers" / "install-linux.sh", installer_dst)
        installer_dst.chmod(0o755)
        main_bin = bundle_dir / "filelock-backup"
        if main_bin.is_file():
            main_bin.chmod(0o755)
        archive_path = out_dir / "filelock-backup-linux-x64.tar.gz"
        with tarfile.open(archive_path, "w:gz") as tf:
            tf.add(bundle_dir, arcname="filelock-backup")

    digest = _sha256_file(archive_path)
    checksum_file = out_dir / f"SHA256SUMS-{info.download_target}.txt"
    checksum_file.write_text(f"{digest}  {archive_path.name}\n", encoding="utf-8")
    print(f"Built: {archive_path} ({archive_path.stat().st_size} bytes)")
    print(f"SHA-256: {digest}")
    return archive_path


if __name__ == "__main__":
    build_release()
