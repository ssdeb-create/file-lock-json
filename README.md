# Local File Studio — Local Standalone Edition (No DB, No Sign-In)

A **100% offline, database-less, zero-retention** local file converter, compressor, exact-size expander, and lossless merger for **JPG, JPEG, PNG, DOC, DOCX, and PDF**, packaged to run directly on your PC as `http://127.0.0.1:8765`.

- **No database** (no Neon Postgres, no SQLite, no user tables).
- **No sign-up / sign-in / email verification / password flows** — opens straight into the converter workstation.
- **Zero retention** — uploaded files are shredded immediately after processing; outputs stay AES-256-GCM encrypted in volatile per-tab RAM and wipe instantly when the browser tab closes.

## Local File System Layout

```text
C:\LocalFileConverter\local\
├── app.py                        # Starlette/Uvicorn offline backend (no DB, no auth)
├── requirements.txt              # Minimal local-only Python dependencies
├── static\
│   ├── index.html                # Workstation UI (no auth gate)
│   ├── app.js                    # Client logic & live WebSocket wipe ticket
│   └── styles.css                # Styling
├── scripts\
│   ├── check_env.py              # Verifies Python deps, Word/LibreOffice, jobs\ permissions, port
│   └── launch_app.py             # Starts localhost server & opens Edge/Chrome app window
├── Start-LocalFileConverter.bat  # One-click localhost launcher (default browser)
├── Start-AppWindow.bat           # One-click standalone Edge/Chrome app-window launcher
├── Start-LAN.bat                 # Optional offline Home Wi-Fi / LAN mode
├── Setup-Local.bat               # Install/verify dependencies (pass --venv for isolated venv)
├── Stop-LocalFileConverter.bat   # Safely stops any instance running from this folder
└── jobs\                         # Temporary encrypted workspace (auto-created, wiped on exit)
```

## Quick Start

1. Double-click **`Start-LocalFileConverter.bat`** (opens `http://127.0.0.1:8765` in your default browser), **or** double-click **`Start-AppWindow.bat`** for a dedicated tabless app window.
2. Close the console window (or run **`Stop-LocalFileConverter.bat`**) when done so it uses 0 RAM.
3. Optional: run **`Setup-Local.bat`** once on a fresh PC (or `Setup-Local.bat --venv` to isolate packages in `.venv\`) to install dependencies and run environment diagnostics.
4. Optional LAN sharing (still offline): double-click **`Start-LAN.bat`** and open the printed `http://<LAN-IP>:8765` link on a phone/tablet connected to the same Wi-Fi.

### Manual Launch

```powershell
C:\Python315\python.exe C:\LocalFileConverter\local\app.py --host 127.0.0.1 --open-browser
```

### Environment Check

```powershell
C:\Python315\python.exe C:\LocalFileConverter\local\scripts\check_env.py
```

## Git Version Control (All Versions Kept in One Repo)

Both editions are version-controlled in the private GitHub repository `https://github.com/ssdeb-create/file-lock-json.git`:

| Branch / Tag | Purpose | Folder on This PC |
| --- | --- | --- |
| `main` (`v2.0-web-auth-db`) | **Live Web Edition** (Render + Neon Postgres + Email Sign-In/Sign-Up + Retention) | `C:\LocalFileConverter\web` |
| `local-offline` (`v1.1-local-standalone`) | **Local Standalone PC Edition** (No DB, No Auth, Local Launchers) | `C:\LocalFileConverter\local` |
| Tag `v1.0-zero-retention` | Original zero-retention baseline before DB/auth changes (`0f3a69c`) | — |

Keeping `main` and `local-offline` in separate folders ensures local changes never accidentally affect the live web deployment on `main`.

### Common Git Commands

```powershell
# View all branches and version tags
git branch -a
git tag -l -n1
git log --all --oneline --decorate

# Pull updates for the local edition
git -C C:\LocalFileConverter\local pull origin local-offline

# Check out any historical version safely into a separate folder
git clone --branch v1.0-zero-retention https://github.com/ssdeb-create/file-lock-json.git C:\LFC-v1
```

## Privacy & Security

- **No Persistent User Data:** Uploaded inputs and temp files are overwritten (random + zeros), `fsync`ed, renamed, and unlinked immediately after processing finishes.
- **Per-Tab Live Ticket & AES-256-GCM Encryption:** Each tab holds an isolated RAM-only key bound to its session token and IP; outputs awaiting download are encrypted in memory and wiped on tab close (`pagehide`/`beforeunload` + WebSocket disconnect 8s reaper + 90s heartbeat backup).
- **Local Hardening:** Enforces Host allowlist (anti-DNS-rebinding), same-origin `Origin` / `Sec-Fetch-Site` / custom client header checks, strict CSP (`frame-ancestors 'none'`), magic-byte content checks, and rate limiting.
- **Office Support:** Images, PDF, and DOCX work natively in Python; `.doc` conversion uses locally installed Microsoft Word (`Office16`) on Windows (or LibreOffice on Linux/macOS).
