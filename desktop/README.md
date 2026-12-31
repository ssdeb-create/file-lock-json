# File Lock Auto Backup — Desktop Agent & Installers

Supported operating systems **only**:
- **Windows 11** (Windows NT build `>= 22000`, x64)
- **Linux** (x64, `systemd --user` timer with `crontab` fallback)

Windows 10 (and older) and macOS / Darwin / FreeBSD are explicitly unsupported and refused at both installer and runtime level.

## How It Works

The desktop agent integrates directly with the **File Lock** web application (`https://file-lock-json.vercel.app`) and backend (`https://file-lock-json-sg.onrender.com`) — there is no separate standalone UI.

- **Signed-in users & same-email Google Drive**: Pair this PC with a token (`lfc_bak_...`) generated inside File Lock → Auto Backup. Before creating folders or uploading, the agent fetches a short-lived `drive.file` access token from `POST /api/backup/drive/token` and verifies via Google Drive's `/about` endpoint that the Drive email matches your signed-in File Lock email.
- **Safe copy-never-move collection**: Mirrors `DailyDriveSync.ps1` semantics — resolves `AUTO_DOCUMENTS`, `AUTO_PICTURES`, `AUTO_DOWNLOADS` (plus custom folders), skips hidden/system/symlinks/excluded directories & file globs, enforces `maxFileSizeMB`, filters by `Both` / `Created` / `Modified`, and deduplicates identical files by size + SHA-256.
- **MCP ON / OFF toggle**: Syncs `useMcp` from `GET /api/backup/settings` before each run (or toggle locally via `filelock-backup toggle-mcp on|off`).
  - **ON (`useMcp=true`)**: Runs the bundled local File Lock MCP server (`mcp_server.py` `sort_folder` over stdio, pinned strictly to the staging dir via `FILELOCK_MCP_ALLOWED_DIRS`; falls back to backend `POST /api/backup/classify` if local MCP is unavailable) and organizes into `DailyBackup/<Domain>/<YYYY-MM-DD>/` + `_manifests/_manifest_<YYYY-MM-DD>.json`.
  - **OFF (`useMcp=false`)**: Skips MCP completely and uploads directly into `DailyBackup/<YYYY-MM-DD>/` + `_manifests/_manifest_<YYYY-MM-DD>.json`.
- **Native scheduling**:
  - Windows 11: Task Scheduler (`Register-ScheduledTask` supporting daily time, weekly days, or interval hours).
  - Linux: `systemd --user` `.service` + `.timer` (automatic fallback to user `crontab` when systemd user session is unavailable).

## Installation

### Windows 11
Extract `filelock-backup-windows-11-x64.zip`, open PowerShell inside the extracted `filelock-backup` folder (where `install-windows11.ps1` sits), and run:
```powershell
powershell -ExecutionPolicy Bypass -File .\install-windows11.ps1
```
Pass `-CreateDesktopShortcut` and/or `-RegisterSchedule` as needed, or `-Uninstall` to remove.

### Linux
Extract `filelock-backup-linux-x64.tar.gz`, enter the extracted `filelock-backup` directory, and run:
```bash
chmod +x ./install-linux.sh
./install-linux.sh --register-schedule
```
Pass `--uninstall` to remove.

## AI Sorter Automatic Fallback (`v2.1.2`)

The bundled sorter (`ai_sorter.py`) forwards your User/shell environment variables into the local MCP server subprocess and falls back automatically when `mcpSortUseAi` is enabled:

- **Gemini keys & models:** `GEMINI_API_KEYS` (comma-separated) / `GEMINI_API_KEY`, `GEMINI_MODELS` / `GEMINI_MODEL` (default chain: `gemini-3.1-flash-lite` → `gemini-3-flash-preview` → `gemini-3.5-flash-lite`).
- **OpenAI-compatible fallback:** `AI_API_KEYS` / `AI_API_KEY`, `AI_BASE_URL`, `AI_MODELS` / `AI_MODEL`, plus optional `AI_FALLBACK_PROVIDERS` JSON list.
- **Budgets & resilience:** `AI_FALLBACK_DEADLINE_SEC` (`12.0s`), `AI_FALLBACK_CALL_TIMEOUT_SEC` (`5.0s`), per-slot circuit breaker (`429`/`404`/`401`/`5xx` cooldowns + half-open recovery + round-robin rotation), and guaranteed offline fallback to `local-smart`.

## Packaging & CI Notes

- **Frozen entrypoint (`v2.1.1+`):** PyInstaller builds enter through `desktop/entrypoint.py` (avoiding the relative-import crash on `__main__.py`), and `mcp_sorter.select_mcp_server_command()` launches the bundled binary with `--run-mcp-server` when frozen.
- **CI smoke tests:** `.github/workflows/build-desktop.yml` runs `python desktop/smoke_test_frozen.py` (`--version`, `--help`, `check-platform`, and an MCP stdio handshake confirming `sort_folder`) on both `windows-latest` and `ubuntu-latest` before publishing release archives.

## Common CLI Commands

```bash
filelock-backup check-platform
filelock-backup login --api-url https://file-lock-json-sg.onrender.com --web-url https://file-lock-json.vercel.app
filelock-backup status
filelock-backup sync-settings
filelock-backup toggle-mcp on     # or off / toggle
filelock-backup run --dry-run
filelock-backup run --auto-catch-up
filelock-backup install-schedule
filelock-backup uninstall-schedule
filelock-backup open-ui
filelock-backup serve-bridge --port 8767
```

## Building Locally

Requires `pyinstaller` and `mcp` (plus File Lock sorter deps `pymupdf`, `lxml`, `pillow`):
```bash
python desktop/build_desktop.py
```
Note: macOS builds are disabled in both `filelock-backup.spec` and `.github/workflows/build-desktop.yml`.
