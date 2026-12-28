from __future__ import annotations

import os
import secrets
import shutil
import stat
from pathlib import Path

from lfc_core.config import runtime


def secure_delete_file(path: Path) -> None:
    """Permanently overwrites file bytes (random + zeros), flushes, renames, and unlinks."""
    try:
        if path.is_symlink():
            path.unlink(missing_ok=True)
            return
        if not path.exists() or not path.is_file():
            return
        try:
            os.chmod(path, stat.S_IWRITE | stat.S_IREAD)
        except OSError:
            pass
        sz = path.stat().st_size
        if sz > 0:
            chunk_size = 1024 * 1024
            with open(path, "r+b", buffering=0) as fh:
                for fill_mode in ("rand", "zero"):
                    fh.seek(0)
                    rem = sz
                    while rem > 0:
                        n = min(chunk_size, rem)
                        fh.write(os.urandom(n) if fill_mode == "rand" else (b"\x00" * n))
                        rem -= n
                    fh.flush()
                    os.fsync(fh.fileno())
                fh.seek(0)
                fh.truncate(0)
                fh.flush()
                os.fsync(fh.fileno())
        scrub_path = path.parent / f".w_{secrets.token_hex(8)}"
        try:
            path.rename(scrub_path)
            scrub_path.unlink(missing_ok=True)
        except OSError:
            path.unlink(missing_ok=True)
    except OSError:
        try:
            path.unlink(missing_ok=True)
        except OSError:
            pass


def secure_delete_dir(dir_path: Path) -> None:
    """Recursively shreds every file and scrubs/removes directory entries."""
    if not dir_path.exists():
        return
    try:
        for root, dirs, files in os.walk(dir_path, topdown=False):
            root_p = Path(root)
            for fname in files:
                secure_delete_file(root_p / fname)
            for dname in dirs:
                dp = root_p / dname
                try:
                    scrub_dp = root_p / f".d_{secrets.token_hex(6)}"
                    dp.rename(scrub_dp)
                    scrub_dp.rmdir()
                except OSError:
                    try:
                        dp.rmdir()
                    except OSError:
                        pass
        scrub_root = dir_path.parent / f".d_{secrets.token_hex(6)}"
        try:
            dir_path.rename(scrub_root)
            scrub_root.rmdir()
        except OSError:
            if scrub_root.exists():
                shutil.rmtree(scrub_root, ignore_errors=True)
            elif dir_path.exists():
                shutil.rmtree(dir_path, ignore_errors=True)
    except OSError:
        shutil.rmtree(dir_path, ignore_errors=True)


def wipe_all_jobs_on_disk(jobs_dir: Path | None = None) -> None:
    target = jobs_dir or runtime.jobs_dir
    if not target.exists():
        return
    for entry in list(target.iterdir()):
        if entry.is_dir():
            secure_delete_dir(entry)
        else:
            secure_delete_file(entry)


def create_job_dir(jobs_dir: Path | None = None) -> tuple[str, Path]:
    target = jobs_dir or runtime.jobs_dir
    job_id = secrets.token_urlsafe(24)
    job_dir = target / f"tmp_{secrets.token_hex(16)}"
    (job_dir / "in").mkdir(parents=True, exist_ok=True)
    (job_dir / "out").mkdir(parents=True, exist_ok=True)
    return job_id, job_dir
