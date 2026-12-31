# Local File Studio (`C:\LocalFileConverter`)

Local and cloud-ready file converter, compressor, expander (with exact required size), and merger for **JPG, JPEG, PNG, DOC, DOCX, and PDF**, featuring both **Zero-Retention Guest Mode** and **Verified Account Sign-In** (7-day task history + 1-day encrypted output file retention).

## Launch Locally
Double-click `C:\LocalFileConverter\Start-LocalFileConverter.bat`, or run:
```powershell
C:\Python315\python.exe C:\LocalFileConverter\app.py
```
Then open `http://127.0.0.1:8765` in your browser.

## Privacy & Retention Modes
1. **Continue as Guest (Zero-Retention):**
   - Uploaded inputs and temporary working files are permanently shredded (`random + zero overwrite, fsync, rename, unlink`) immediately after processing finishes.
   - Outputs awaiting download stay encrypted in volatile per-tab RAM (`AES-256-GCM`) and are wiped immediately on tab close (`pagehide` / `beforeunload` + WebSocket disconnect 8s reaper).
2. **Signed-In Mode (Verified Email ID):**
   - **Uploaded files are NEVER stored** under any circumstances — they are shredded immediately after processing just like Guest mode.
   - **1-Day Output File Retention:** Only newly created or modified output files are encrypted at rest (`AES-256-GCM`) and kept for **24 hours** so you can close your tab and come back to download them within 1 day.
   - **7-Day Task History:** Stores your Job Title, exact uploaded filenames (names only, zero file bytes), and created filenames for up to **7 days**, then automatically purges expired records.
   - **Account Security:** Email ID verification (6-digit code + clickable email link), password policy (`>= 16` chars with upper, lower, digit, and special characters), and Forgot Password email recovery.
3. **Website Analytics (Aggregate Only):**
   - Uses cookieless **Vercel Web Analytics** (`static/analytics-init.js` + `/_vercel/insights/script.js`) to count aggregate page views, approximate visitors, referrers, country, and device/browser type. Query strings and URL hashes are stripped via `beforeSend`, and no tracking cookies, raw IPs, files, or account emails are sent.

## Live Cloud Deployment (Render Free + Neon Free PostgreSQL)
1. **Free Permanent PostgreSQL Database (Neon):**
   - Create a free project at [neon.tech](https://neon.tech) (1 GB free, no credit card, no 30-day expiry).
   - Copy your Neon connection string (`postgresql://...?sslmode=require`) and set it as `DATABASE_URL` in Render Dashboard -> **Environment**.
   - Without `DATABASE_URL`, the app automatically uses local SQLite (`local_studio.db`) for local PC runs.
2. **Master Encryption Key (`LFC_AUTH_MASTER_KEY`):**
   - Set `LFC_AUTH_MASTER_KEY` in Render Environment (e.g., any 32+ random characters or base64 key) so encrypted passwords and 1-day retained files persist across container restarts.
3. **Email Delivery for Verification & Forgot Password:**
   - Render's Free web tier blocks outbound SMTP ports (`25`, `465`, `587`), so use an HTTPS Email API:
   - **Option A — Free Gmail Webhook via Google Apps Script (no custom domain required):**
     1. Open [script.google.com](https://script.google.com) -> New Project -> paste `scripts/gmail_webhook.gs` and replace `SECRET_TOKEN`.
     2. Deploy -> **Web app** -> Execute as **Me**, Who has access **Anyone**.
     3. Set `LFC_GMAIL_WEBHOOK_URL` (the `/exec` URL) and `LFC_GMAIL_WEBHOOK_TOKEN` in Render Environment.
   - **Option B — Brevo or Resend HTTPS API (with verified domain):**
     - Set `LFC_RESEND_API_KEY` + `LFC_EMAIL_FROM`, or `LFC_BREVO_API_KEY` + `LFC_EMAIL_FROM`.
   - **Option C — Local SMTP (Windows / VPS):**
     - Set `LFC_SMTP_HOST`, `LFC_SMTP_PORT` (`587`), `LFC_SMTP_USER`, `LFC_SMTP_PASS`, and `LFC_EMAIL_FROM`.
4. **Render Service Settings:**
   - Run single worker (`--workers 1`) and keep `LFC_TRUST_PROXY_IP=true`, `LFC_STRICT_IP_BINDING=false`, `LFC_ALLOWED_HOSTS=file-lock-json-sg.onrender.com`.

## Auto Backup & Downloadable Apps (`v2.1.2`)
File Lock includes integrated **Auto Backup** for signed-in users across **Windows 11 (x64, build >= 22000)**, **Linux (x64)**, and **Android (APK)** — macOS and Windows 10/older are intentionally unsupported.

- **Web Control Panel & PWA (`https://file-lock-json.vercel.app/?tab=backup`):**
  - Connect Google Drive using the **exact same email ID** as your signed-in File Lock account (`drive.file` scope only; mismatched accounts are rejected and tokens are AES-256-GCM encrypted at rest).
  - Configure periodic schedules (`daily` / `interval` / `manual`, time, days of week, max file size, date mode, source folders / mobile categories, Android Wi-Fi & charging rules).
  - **MCP Sorting Toggle (ON / OFF anytime):**
    - **ON:** sorts via File Lock MCP (`sort_folder` locally on PC, `/api/backup/classify` on Android/cloud) into `DailyBackup/<Domain>/<YYYY-MM-DD>/` with manifests in `DailyBackup/_manifests/_manifest_<YYYY-MM-DD>.json`.
    - **OFF:** skips MCP completely and uploads directly into `DailyBackup/<YYYY-MM-DD>/` + `DailyBackup/_manifests/`.
  - Generate device pairing tokens (`lfc_bak_...`, hashed at rest) and inspect run history per platform.
- **Downloads (`https://file-lock-json.vercel.app/?tab=downloads`):**
  - Public read-only endpoints `/api/backup/downloads` and `/api/backup/downloads/{windows-11|linux|android}` (rejects macOS/iOS with `400 unsupported_platform`).
  - Release assets & checksums: [Releases (`v2.1.2`)](https://github.com/ssdeb-create/file-lock-json/releases/tag/v2.1.2) — `filelock-backup-windows-11-x64.zip`, `filelock-backup-linux-x64.tar.gz`, `file-lock.apk`, and `SHA256SUMS.txt`.
  - See [desktop/README.md](desktop/README.md) for Windows 11 & Linux installer and CLI commands.
  - **Android APK (`com.ssdeb.filelock`):** built via `.github/workflows/build-android.yml` with native `WorkManager` scheduling, Scoped Storage / SAF folder selection, and in-app Auto Backup settings (`Link Device`, `Refresh`, `Permissions`, `Add folder`, `Save & Sync`, `Back up now`).

### Additional Environment Variables (Render / Local)
- **Google Drive OAuth (Web application client):**
  - `GOOGLE_OAUTH_CLIENT_ID`
  - `GOOGLE_OAUTH_CLIENT_SECRET`
  - `GOOGLE_OAUTH_REDIRECT_URI` (e.g. `https://file-lock-json-sg.onrender.com/api/backup/drive/callback`)
- **Release Downloads:**
  - `LFC_GITHUB_RELEASE_BASE_URL` (e.g. `https://github.com/ssdeb-create/file-lock-json/releases/download/v2.1.2`)
  - `LFC_RELEASE_VERSION` (e.g. `2.1.2`)
  - Optional per-target overrides: `LFC_RELEASE_URL_WIN11`, `LFC_RELEASE_URL_LINUX`, `LFC_RELEASE_URL_ANDROID`
- **AI Sorter & Automatic Multi-Key / Multi-Model Fallback (`ai_sorter.py`):**
  - **Gemini tier (default chain `gemini-3.1-flash-lite` → `gemini-3-flash-preview` → `gemini-3.5-flash-lite`):**
    - `GEMINI_API_KEYS` (comma-separated) and/or `GEMINI_API_KEY`
    - `GEMINI_MODELS` (comma-separated) and/or `GEMINI_MODEL` (setting `GEMINI_MODEL` keeps the remaining defaults appended as fallbacks)
  - **OpenAI-compatible fallback tier:**
    - `AI_API_KEYS` (comma-separated) and/or `AI_API_KEY`
    - `AI_BASE_URL` (default `https://api.openai.com/v1`, e.g. Groq / OpenRouter)
    - `AI_MODELS` (comma-separated) and/or `AI_MODEL` (default `gpt-4o-mini`)
  - **Optional extra providers:** `AI_FALLBACK_PROVIDERS` (JSON list of `{name, baseUrl, apiKeyEnv|apiKey, model|models}`; `http`/`https` only)
  - **Budgets:** `AI_FALLBACK_DEADLINE_SEC` (default `12.0`, range `1–60`) and `AI_FALLBACK_CALL_TIMEOUT_SEC` (default `5.0`, range `1–30`)
  - **Circuit breaker:** cools down `429` (`Retry-After` / exponential backoff), daily quota (`1h`), `401`/`403` key (`1h`), `404` model (`6h`), and `5xx`/timeouts (`15–60s`), short-circuits `400`/`413`/`422`, caps invalid JSON retries, rotates healthy keys round-robin, and always falls back cleanly to offline `local-smart`. No raw keys are exposed in logs or metadata (`keySlot` uses a short SHA-256 fingerprint).

> **Note:** Remember to replace `v2.1.1` with `v2.1.2` in `LFC_GITHUB_RELEASE_BASE_URL` / `LFC_RELEASE_VERSION` on Render if you want website Download cards to serve the `v2.1.2` desktop bundles. For persistent Android APK updates without uninstalling between releases, configure `ANDROID_KEYSTORE_BASE64`, `ANDROID_KEYSTORE_PASSWORD`, `ANDROID_KEY_ALIAS`, and `ANDROID_KEY_PASSWORD` as GitHub Secrets.
