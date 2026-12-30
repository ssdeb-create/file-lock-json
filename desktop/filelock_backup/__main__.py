"""Allow running via `python -m filelock_backup` or directly as a script."""

from __future__ import annotations

import sys
from pathlib import Path

if __package__:
    from .cli import main
else:
    _desktop_dir = str(Path(__file__).resolve().parents[1])
    if _desktop_dir not in sys.path:
        sys.path.insert(0, _desktop_dir)
    from filelock_backup.cli import main

if __name__ == "__main__":
    raise SystemExit(main())
