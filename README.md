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
   - Run single worker (`--workers 1`) and keep `LFC_TRUST_PROXY_IP=true`, `LFC_STRICT_IP_BINDING=false`, `LFC_ALLOWED_HOSTS=file-lock-json.onrender.com`.
