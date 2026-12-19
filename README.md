# Local File Studio (`C:\LocalFileConverter`)

100% offline local file converter, compressor, expander (with exact required size), and merger for **JPG, JPEG, PNG, DOC, DOCX, and PDF**.

## Launch
Double-click `C:\LocalFileConverter\Start-LocalFileConverter.bat`, or run:
```powershell
C:\Python315\python.exe C:\LocalFileConverter\app.py
```
Then open `http://127.0.0.1:8765` in your browser.

## Internet Required?
**No.** Everything runs locally using Pillow, PyMuPDF, Starlette/Uvicorn, and your locally installed Microsoft Word (`Office16`).

## Security & Zero-Retention Privacy
- **No Persistent User Data:** Uploaded input files and temporary working files are permanently shredded (random + zero overwrite, fsync, rename, unlink) immediately after processing finishes.
- **Per-Tab Live Ticket & AES-256-GCM Encryption:** Each browser tab opens an isolated Ticket ID kept `LIVE` via WebSocket (with HTTP heartbeat fallback). Outputs awaiting download are encrypted with a volatile RAM-only per-tab key and bound to your ticket token.
- **Instant Tab-Close Wipe:** Closing or refreshing the browser tab automatically triggers immediate permanent wipe of keys, ticket data, and outputs (`pagehide` / `beforeunload` + WebSocket disconnect 8s crash-grace reaper + startup/shutdown disk scrub).
- **Anti-Bot / Anti-Phishing Defenses:** Enforces Host header checks (anti-DNS-rebinding), strict same-origin `Origin` / `Sec-Fetch-Site` / custom header validation, strict CSP (`frame-ancestors 'none'`), magic-byte content checks, and per-IP rate limiting.

## Live Web Deployment Notes
If deploying to a public server / VPS:
1. **Always terminate HTTPS (TLS) in front of Uvicorn** (e.g., Nginx, Caddy, or Cloudflare) with WebSocket proxy support (`Upgrade` / `Connection` headers).
2. **Run a single worker process (`--workers 1`)** because all Ticket IDs, AES-256-GCM keys, and encrypted outputs stay in volatile RAM (no shared database).
3. **Configure environment variables:**
   - `LFC_ALLOWED_HOSTS=yourdomain.com,www.yourdomain.com`
   - `LFC_TRUST_PROXY_IP=true` (when behind Nginx/Caddy/Cloudflare)
   - `LFC_STRICT_IP_BINDING=false` (optional, if mobile visitors switch 5G/Wi-Fi while keeping a tab open)
4. **Word `.doc` on Linux:** `JPG, JPEG, PNG, PDF, DOCX` work natively in Python on Linux; `.doc` conversion requires LibreOffice (`soffice`) on Linux or Microsoft Word on Windows.

## Local Backend Hosting Options
1. **On-Demand (Default):** Run `Start-LocalFileConverter.bat` when needed; close its window when done so it uses 0 RAM in the background.
2. **App-Window Mode (No Browser Tabs):**
   ```powershell
   msedge --app=http://127.0.0.1:8765
   ```
3. **Silent Background Startup (`pythonw.exe`):** Schedule `C:\Python315\pythonw.exe C:\LocalFileConverter\app.py` at logon via Task Scheduler.
4. **Home Wi-Fi / LAN Sharing (Still Offline):**
   ```powershell
   C:\Python315\python.exe C:\LocalFileConverter\app.py --host 0.0.0.0 --port 8765
   ```
