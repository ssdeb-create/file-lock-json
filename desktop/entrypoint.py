"""Top-level launcher script for PyInstaller and direct execution.

PyInstaller executes its entry script as ``__main__`` with no parent package, so
keeping this outside ``filelock_backup/`` guarantees absolute package imports work
identically on Windows 11 and Linux frozen builds.
"""

from __future__ import annotations

import multiprocessing
import sys
from pathlib import Path


def _bootstrap_paths() -> None:
    if getattr(sys, "frozen", False):
        meipass = getattr(sys, "_MEIPASS", None)
        if meipass and meipass not in sys.path:
            sys.path.insert(0, meipass)
        exe_dir = str(Path(sys.executable).resolve().parent)
        if exe_dir not in sys.path:
            sys.path.insert(0, exe_dir)
    else:
        desktop_dir = str(Path(__file__).resolve().parent)
        if desktop_dir not in sys.path:
            sys.path.insert(0, desktop_dir)


if __name__ == "__main__":
    multiprocessing.freeze_support()
    _bootstrap_paths()
    from filelock_backup.cli import main

    raise SystemExit(main())
