"""Allow running via `python -m filelock_backup`."""

from .cli import main

if __name__ == "__main__":
    raise SystemExit(main())
