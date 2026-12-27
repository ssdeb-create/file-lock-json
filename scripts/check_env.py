"""Environment check for Local File Studio (database-less local PC edition)."""

from __future__ import annotations

import importlib.util
import shutil
import socket
import sys
from pathlib import Path

APP_DIR = Path(__file__).resolve().parent.parent
REQUIRED_MODULES = [
    ("starlette", "starlette"),
    ("uvicorn", "uvicorn"),
    ("multipart", "python-multipart"),
    ("websockets", "websockets"),
    ("cryptography", "cryptography"),
    ("PIL", "pillow"),
    ("fitz", "pymupdf"),
    ("lxml", "lxml"),
]


def find_word_windows() -> str | None:
    candidates = [
        Path(r"C:\Program Files\Microsoft Office\root\Office16\WINWORD.EXE"),
        Path(r"C:\Program Files (x86)\Microsoft Office\root\Office16\WINWORD.EXE"),
        Path(r"C:\Program Files\Microsoft Office\Office16\WINWORD.EXE"),
        Path(r"C:\Program Files (x86)\Microsoft Office\Office16\WINWORD.EXE"),
    ]
    for path in candidates:
        if path.exists():
            return str(path)
    return shutil.which("WINWORD.EXE")


def check_port(port: int = 8765) -> bool:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        return s.connect_ex(("127.0.0.1", port)) != 0


def main() -> int:
    print(f"Folder : {APP_DIR}")
    print(f"Python : {sys.executable} ({sys.version.split()[0]})")
    print("Mode   : Database-less, No Sign-In, 100% Local Zero-Retention")
    print("")

    missing: list[str] = []
    print("Dependencies:")
    for mod, pkg in REQUIRED_MODULES:
        ok = importlib.util.find_spec(mod) is not None
        status = "OK" if ok else "MISSING"
        print(f"  [{status:7s}] {pkg}")
        if not ok:
            missing.append(pkg)

    print("")
    word_path = find_word_windows()
    lo_path = shutil.which("soffice") or shutil.which("libreoffice")
    print("Office Conversion Engines:")
    if word_path:
        has_pywin32 = (
            importlib.util.find_spec("win32com") is not None
            and importlib.util.find_spec("pythoncom") is not None
        )
        if has_pywin32:
            print(f"  [OK     ] Microsoft Word + pywin32: {word_path}")
        elif lo_path:
            print(f"  [WARN   ] Microsoft Word found ({word_path}) but pywin32 is missing; using LibreOffice: {lo_path}")
        else:
            print(f"  [WARN   ] Microsoft Word found ({word_path}) but pywin32 is missing (.doc conversion requires `pip install pywin32` or LibreOffice)")
    elif lo_path:
        print(f"  [OK     ] LibreOffice: {lo_path}")
    else:
        print("  [WARN   ] Neither Microsoft Word nor LibreOffice found (images/PDF/DOCX still work; .doc requires Word/LibreOffice)")

    jobs_dir = APP_DIR / "jobs"
    probe = jobs_dir / ".write_probe"
    try:
        jobs_dir.mkdir(parents=True, exist_ok=True)
        probe.write_text("ok", encoding="utf-8")
        probe.unlink()
        print("  [OK     ] Workspace folder writable: jobs\\")
    except OSError as exc:
        print(f"  [ERROR  ] Workspace folder not writable ({jobs_dir}): {exc}")
        return 1

    port_free = check_port(8765)
    print(f"  [{'OK     ' if port_free else 'INFO   '}] Port 8765 {'is available' if port_free else 'is currently in use (launcher will pick the next free port)'}")

    print("")
    if missing:
        print(f"Missing packages: {', '.join(missing)}")
        print("Run Setup-Local.bat to install them.")
        return 1

    print("Ready! Run Start-LocalFileConverter.bat or Start-AppWindow.bat.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
