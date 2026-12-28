from __future__ import annotations

import html
import json
import os
import re
import smtplib
import ssl
import urllib.error
import urllib.request
from email.message import EmailMessage
from email.utils import parseaddr
from typing import Callable


class EmailConfigError(RuntimeError):
    """Raised when no email delivery provider is configured."""


class EmailDeliveryError(RuntimeError):
    """Raised when sending an email fails."""


class EmailService:
    """Sends verification and password recovery emails over HTTPS APIs or SMTP."""

    def __init__(self, sink: Callable[[dict[str, str]], None] | None = None) -> None:
        self._sink = sink

    def active_provider(self) -> str:
        if self._sink is not None:
            return "test_sink"
        explicit = os.environ.get("LFC_EMAIL_PROVIDER", "auto").strip().lower()
        if explicit and explicit != "auto":
            return explicit
        if os.environ.get("LFC_GMAIL_WEBHOOK_URL", "").strip():
            return "gmail_webhook"
        if os.environ.get("LFC_RESEND_API_KEY", "").strip():
            return "resend"
        if os.environ.get("LFC_BREVO_API_KEY", "").strip():
            return "brevo"
        if os.environ.get("LFC_SMTP_HOST", "").strip():
            return "smtp"
        return "none"

    def is_configured(self) -> bool:
        provider = self.active_provider()
        if provider == "test_sink":
            return True
        if provider == "gmail_webhook":
            return bool(os.environ.get("LFC_GMAIL_WEBHOOK_URL", "").strip())
        if provider == "resend":
            return bool(os.environ.get("LFC_RESEND_API_KEY", "").strip() and os.environ.get("LFC_EMAIL_FROM", "").strip())
        if provider == "brevo":
            return bool(os.environ.get("LFC_BREVO_API_KEY", "").strip() and os.environ.get("LFC_EMAIL_FROM", "").strip())
        if provider == "smtp":
            return bool(os.environ.get("LFC_SMTP_HOST", "").strip() and os.environ.get("LFC_EMAIL_FROM", "").strip())
        return False

    def send_email(self, to_email: str, subject: str, text_body: str, html_body: str) -> None:
        if self._sink is not None:
            self._sink({
                "to": to_email,
                "subject": subject,
                "text": text_body,
                "html": html_body,
            })
            return

        provider = self.active_provider()
        if provider == "none" or not self.is_configured():
            raise EmailConfigError(
                "Email delivery is not configured. Set LFC_GMAIL_WEBHOOK_URL (recommended for Render Free), "
                "LFC_RESEND_API_KEY + LFC_EMAIL_FROM, LFC_BREVO_API_KEY + LFC_EMAIL_FROM, or SMTP settings."
            )

        if provider == "gmail_webhook":
            self._send_via_gmail_webhook(to_email, subject, text_body, html_body)
        elif provider == "resend":
            self._send_via_resend(to_email, subject, text_body, html_body)
        elif provider == "brevo":
            self._send_via_brevo(to_email, subject, text_body, html_body)
        elif provider == "smtp":
            self._send_via_smtp(to_email, subject, text_body, html_body)
        else:
            raise EmailConfigError(f"Unsupported LFC_EMAIL_PROVIDER: '{provider}'.")

    def _no_reply_address(self) -> str:
        custom = os.environ.get("LFC_NO_REPLY_EMAIL", "").strip()
        if custom:
            return custom
        sender = os.environ.get("LFC_EMAIL_FROM", "").strip()
        if sender and ("no-reply" in sender.lower() or "noreply" in sender.lower()):
            return sender
        return "no-reply@file-lock-json-sg.onrender.com"

    @staticmethod
    def _no_reply_footer_text() -> str:
        return "\n\n---\nThis is an automated no-reply email from Local File Studio. Please do not reply to this address."

    @staticmethod
    def _no_reply_footer_html() -> str:
        return (
            "<hr style=\"border:none;border-top:1px solid #e2e8f0;margin:18px 0 12px;\"/>"
            "<p style=\"margin:0;font-size:12px;color:#64748b;\">"
            "<strong>No-Reply Automated Message:</strong> Please do not reply directly to this email.</p>"
        )

    def send_verification_email(self, to_email: str, code: str, verify_url: str) -> None:
        subject = "[No-Reply] Verify your Local File Studio sign-up email"
        text_body = (
            "Welcome to Local File Studio!\n\n"
            f"Your 6-digit sign-up email verification code is: {code}\n"
            "This code expires in 15 minutes.\n\n"
            "Or click the link below to complete your sign-up:\n"
            f"{verify_url}\n\n"
            "If you did not sign up for this account, you can safely ignore this email."
            + self._no_reply_footer_text()
        )
        safe_email = html.escape(to_email)
        safe_code = html.escape(code)
        safe_url = html.escape(verify_url, quote=True)
        html_body = (
            "<div style=\"font-family:Segoe UI,Arial,sans-serif;max-width:520px;margin:0 auto;padding:24px;"
            "border:1px solid #e2e8f0;border-radius:12px;color:#0f172a;\">"
            "<h2 style=\"margin:0 0 12px;\">Verify your Email to Complete Sign Up</h2>"
            f"<p style=\"margin:0 0 14px;color:#334155;\">Confirm ownership of <strong>{safe_email}</strong> "
            "to unlock 7-day task history and 1-day output downloads.</p>"
            "<div style=\"background:#eff6ff;border:1px solid #bfdbfe;border-radius:10px;padding:16px;"
            "text-align:center;margin:16px 0;\">"
            "<div style=\"font-size:12px;color:#1e40af;text-transform:uppercase;letter-spacing:0.06em;\">"
            "Verification Code</div>"
            f"<div style=\"font-size:30px;font-weight:700;letter-spacing:6px;color:#1d4ed8;margin-top:4px;\">{safe_code}</div>"
            "</div>"
            "<p style=\"margin:0 0 16px;\">"
            f"<a href=\"{safe_url}\" style=\"display:inline-block;background:#2563eb;color:#ffffff;"
            "text-decoration:none;padding:10px 18px;border-radius:8px;font-weight:600;\">Verify Email Address</a></p>"
            "<p style=\"margin:0;font-size:12px;color:#64748b;\">Expires in 15 minutes. If you did not request this, ignore this email.</p>"
            + self._no_reply_footer_html()
            + "</div>"
        )
        self.send_email(to_email, subject, text_body, html_body)

    def send_signup_confirmation_email(self, to_email: str, app_url: str) -> None:
        subject = "[No-Reply] Welcome to Local File Studio — Sign Up Confirmed"
        text_body = (
            f"Hello {to_email},\n\n"
            "Your Local File Studio account sign-up is verified and active.\n"
            "As a signed-in user:\n"
            "- Your uploaded files are NEVER stored and are shredded immediately.\n"
            "- Created/modified output files are retained securely for 1 day (24 hours).\n"
            "- Your task history (job title & filenames) is kept for 7 days.\n\n"
            f"Open Local File Studio: {app_url}"
            + self._no_reply_footer_text()
        )
        safe_email = html.escape(to_email)
        safe_url = html.escape(app_url, quote=True)
        html_body = (
            "<div style=\"font-family:Segoe UI,Arial,sans-serif;max-width:520px;margin:0 auto;padding:24px;"
            "border:1px solid #e2e8f0;border-radius:12px;color:#0f172a;\">"
            "<h2 style=\"margin:0 0 12px;\">Sign Up Confirmed</h2>"
            f"<p style=\"margin:0 0 12px;color:#334155;\">Welcome <strong>{safe_email}</strong>! Your account is now verified and active.</p>"
            "<ul style=\"margin:0 0 16px;padding-left:18px;color:#334155;\">"
            "<li>Uploaded files are <strong>never</strong> stored and are shredded immediately.</li>"
            "<li>Created or modified outputs are encrypted and retained for <strong>1 day (24 hours)</strong>.</li>"
            "<li>Task history (job title &amp; filenames) is kept for <strong>7 days</strong>.</li>"
            "</ul>"
            "<p style=\"margin:0 0 16px;\">"
            f"<a href=\"{safe_url}\" style=\"display:inline-block;background:#2563eb;color:#ffffff;"
            "text-decoration:none;padding:10px 18px;border-radius:8px;font-weight:600;\">Open Local File Studio</a></p>"
            + self._no_reply_footer_html()
            + "</div>"
        )
        self.send_email(to_email, subject, text_body, html_body)

    def send_password_changed_email(self, to_email: str, login_url: str) -> None:
        subject = "[No-Reply] Your Local File Studio password was changed"
        text_body = (
            f"Hello {to_email},\n\n"
            "This is a confirmation that the password for your Local File Studio account was just changed.\n\n"
            "If you made this change, no further action is needed.\n"
            f"If you did not authorize this change, use Forgot Password at {login_url} to recover access immediately."
            + self._no_reply_footer_text()
        )
        safe_email = html.escape(to_email)
        safe_url = html.escape(login_url, quote=True)
        html_body = (
            "<div style=\"font-family:Segoe UI,Arial,sans-serif;max-width:520px;margin:0 auto;padding:24px;"
            "border:1px solid #e2e8f0;border-radius:12px;color:#0f172a;\">"
            "<h2 style=\"margin:0 0 12px;\">Password Changed Successfully</h2>"
            f"<p style=\"margin:0 0 12px;color:#334155;\">The password for <strong>{safe_email}</strong> was just updated.</p>"
            "<p style=\"margin:0 0 16px;color:#334155;\">If you made this change, no further action is required. "
            "If this was not you, recover your account right away from the Sign In screen.</p>"
            "<p style=\"margin:0 0 16px;\">"
            f"<a href=\"{safe_url}\" style=\"display:inline-block;background:#2563eb;color:#ffffff;"
            "text-decoration:none;padding:10px 18px;border-radius:8px;font-weight:600;\">Open Local File Studio</a></p>"
            + self._no_reply_footer_html()
            + "</div>"
        )
        self.send_email(to_email, subject, text_body, html_body)

    def send_password_reset_email(
        self,
        to_email: str,
        code: str,
        reset_url: str,
        expires_minutes: int = 15,
    ) -> None:
        subject = "[No-Reply] Reset your Local File Studio password"
        text_body = (
            f"Hello {to_email},\n\n"
            "You requested a password reset for your Local File Studio account.\n\n"
            f"Your 6-digit password reset code is: {code}\n"
            f"This code expires in {expires_minutes} minutes.\n\n"
            "Or click the one-time link below to choose a new password:\n"
            f"{reset_url}\n\n"
            "If you did not request a password reset, you can safely ignore this email — your password has not changed."
            + self._no_reply_footer_text()
        )
        safe_email = html.escape(to_email)
        safe_code = html.escape(code)
        safe_url = html.escape(reset_url, quote=True)
        html_body = (
            "<div style=\"font-family:Segoe UI,Arial,sans-serif;max-width:520px;margin:0 auto;padding:24px;"
            "border:1px solid #e2e8f0;border-radius:12px;color:#0f172a;\">"
            "<h2 style=\"margin:0 0 12px;\">Reset your Password</h2>"
            f"<p style=\"margin:0 0 14px;color:#334155;\">Use the one-time code or link below to set a new password for <strong>{safe_email}</strong>.</p>"
            "<div style=\"background:#eff6ff;border:1px solid #bfdbfe;border-radius:10px;padding:16px;"
            "text-align:center;margin:16px 0;\">"
            "<div style=\"font-size:12px;color:#1e40af;text-transform:uppercase;letter-spacing:0.06em;\">"
            "Password Reset Code</div>"
            f"<div style=\"font-size:30px;font-weight:700;letter-spacing:6px;color:#1d4ed8;margin-top:4px;\">{safe_code}</div>"
            "</div>"
            "<p style=\"margin:0 0 16px;\">"
            f"<a href=\"{safe_url}\" style=\"display:inline-block;background:#2563eb;color:#ffffff;"
            "text-decoration:none;padding:10px 18px;border-radius:8px;font-weight:600;\">Reset Password</a></p>"
            f"<p style=\"margin:0;font-size:12px;color:#64748b;\">Expires in {expires_minutes} minutes and works only once. If you did not request this, ignore this email.</p>"
            + self._no_reply_footer_html()
            + "</div>"
        )
        self.send_email(to_email, subject, text_body, html_body)

    def send_2fa_code_email(
        self,
        to_email: str,
        code: str,
        purpose_label: str,
        account_email: str = "",
        expires_minutes: int = 15,
    ) -> None:
        clean_purpose = re.sub(r"[\x00-\x1f\x7f]+", " ", str(purpose_label or "verification")).strip()[:80]
        clean_acct = re.sub(r"[\x00-\x1f\x7f]+", " ", str(account_email or "")).strip()[:254]
        subject = f"[No-Reply] Local File Studio 2FA code ({clean_purpose})"
        acct_text = f" for {clean_acct}" if clean_acct else ""
        acct_html = f" for <strong>{html.escape(clean_acct)}</strong>" if clean_acct else ""
        text_body = (
            f"Hello,\n\n"
            f"Your 6-digit two-factor verification code for {clean_purpose}{acct_text} is: {code}\n"
            f"This code expires in {expires_minutes} minutes.\n\n"
            "Enter BOTH this recovery email code and the 6-digit code from your authenticator app to continue.\n\n"
            "If you did not request this, change your password immediately."
            + self._no_reply_footer_text()
        )
        safe_purpose = html.escape(clean_purpose)
        safe_code = html.escape(code)
        html_body = (
            "<div style=\"font-family:Segoe UI,Arial,sans-serif;max-width:520px;margin:0 auto;padding:24px;"
            "border:1px solid #e2e8f0;border-radius:12px;color:#0f172a;\">"
            f"<h2 style=\"margin:0 0 12px;\">Two-Factor Verification Code</h2>"
            f"<p style=\"margin:0 0 14px;color:#334155;\">Use the code below for <strong>{safe_purpose}</strong>{acct_html}.</p>"
            "<div style=\"background:#eff6ff;border:1px solid #bfdbfe;border-radius:10px;padding:16px;"
            "text-align:center;margin:16px 0;\">"
            "<div style=\"font-size:12px;color:#1e40af;text-transform:uppercase;letter-spacing:0.06em;\">"
            "Recovery Email Code</div>"
            f"<div style=\"font-size:30px;font-weight:700;letter-spacing:6px;color:#1d4ed8;margin-top:4px;\">{safe_code}</div>"
            "</div>"
            "<p style=\"margin:0 0 10px;color:#334155;font-size:13px;\">"
            "Enter <strong>both</strong> this recovery email code and the 6-digit code from your authenticator app.</p>"
            f"<p style=\"margin:0;font-size:12px;color:#64748b;\">Expires in {expires_minutes} minutes. "
            "If you did not request this, secure your account right away.</p>"
            + self._no_reply_footer_html()
            + "</div>"
        )
        self.send_email(to_email, subject, text_body, html_body)

    def send_security_alert_email(
        self,
        to_email: str,
        subject_line: str,
        heading: str,
        body_text: str,
        app_url: str = "/",
    ) -> None:
        clean_subj = re.sub(r"[\x00-\x1f\x7f]+", " ", str(subject_line or "Security notification")).strip()[:140]
        subject = f"[No-Reply] {clean_subj}"
        text_body = (
            f"Hello {to_email},\n\n"
            f"{body_text}\n\n"
            f"Open Local File Studio: {app_url}"
            + self._no_reply_footer_text()
        )
        safe_heading = html.escape(heading)
        safe_body = html.escape(body_text).replace("\n", "<br/>")
        safe_url = html.escape(app_url, quote=True)
        html_body = (
            "<div style=\"font-family:Segoe UI,Arial,sans-serif;max-width:520px;margin:0 auto;padding:24px;"
            "border:1px solid #e2e8f0;border-radius:12px;color:#0f172a;\">"
            f"<h2 style=\"margin:0 0 12px;\">{safe_heading}</h2>"
            f"<p style=\"margin:0 0 16px;color:#334155;line-height:1.5;\">{safe_body}</p>"
            "<p style=\"margin:0 0 16px;\">"
            f"<a href=\"{safe_url}\" style=\"display:inline-block;background:#2e6f5e;color:#ffffff;"
            "text-decoration:none;padding:10px 18px;border-radius:8px;font-weight:600;\">Open Local File Studio</a></p>"
            + self._no_reply_footer_html()
            + "</div>"
        )
        self.send_email(to_email, subject, text_body, html_body)

    def send_file_share_email(
        self,
        to_email: str,
        sender_email: str,
        filename: str,
        share_url: str,
        expires_hours: int,
        note: str = "",
    ) -> None:
        clean_fn = re.sub(r"[\x00-\x1f\x7f]+", " ", str(filename or "file")).strip()[:200] or "file"
        clean_sender = re.sub(r"[\x00-\x1f\x7f]+", " ", str(sender_email or "")).strip()[:254]
        safe_fn = html.escape(clean_fn)
        safe_sender = html.escape(clean_sender)
        safe_url = html.escape(share_url, quote=True)
        safe_note = html.escape(note.strip()) if note.strip() else ""
        note_text = f"\nMessage: {note.strip()}\n" if note.strip() else ""
        note_html = (
            f"<p style=\"margin:0 0 14px;padding:10px 12px;background:#f2f4f0;border-radius:8px;color:#1c2421;\">{safe_note}</p>"
            if safe_note
            else ""
        )
        subject = f"[File Studio] {clean_sender} shared '{clean_fn}' with you"
        text_body = (
            f"{clean_sender} shared a file with you using File Studio.\n\n"
            f"File: {clean_fn}\n"
            f"Expires in: about {expires_hours} hour{'s' if expires_hours != 1 else ''}\n"
            f"{note_text}\n"
            f"Download link:\n{share_url}\n"
            + self._no_reply_footer_text()
        )
        html_body = (
            "<div style=\"font-family:Segoe UI,Arial,sans-serif;max-width:520px;margin:0 auto;padding:24px;"
            "border:1px solid #e3e6e1;border-radius:14px;color:#1c2421;background:#ffffff;\">"
            "<h2 style=\"margin:0 0 10px;font-size:18px;\">A file was shared with you</h2>"
            f"<p style=\"margin:0 0 14px;color:#5a6660;\"><strong>{safe_sender}</strong> shared <strong>{safe_fn}</strong> via File Studio.</p>"
            f"{note_html}"
            "<p style=\"margin:0 0 14px;\">"
            f"<a href=\"{safe_url}\" style=\"display:inline-block;background:#2e6f5e;color:#ffffff;"
            "text-decoration:none;padding:11px 18px;border-radius:8px;font-weight:600;\">Download file</a></p>"
            f"<p style=\"margin:0;font-size:12px;color:#7c8781;\">This private download link expires in about {expires_hours} hour{'s' if expires_hours != 1 else ''}.</p>"
            + self._no_reply_footer_html()
            + "</div>"
        )
        self.send_email(to_email, subject, text_body, html_body)

    def _post_json(self, url: str, payload: dict[str, object], headers: dict[str, str] | None = None) -> dict[str, object]:
        req_headers = {
            "Content-Type": "application/json",
            "Accept": "application/json",
            "User-Agent": "LocalFileStudio/1.0",
        }
        if headers:
            req_headers.update(headers)
        data = json.dumps(payload).encode("utf-8")
        req = urllib.request.Request(url, data=data, headers=req_headers, method="POST")
        try:
            with urllib.request.urlopen(req, timeout=20) as resp:
                raw = resp.read().decode("utf-8", errors="replace")
                if not raw.strip():
                    return {"status": "success"}
                try:
                    parsed = json.loads(raw)
                    return parsed if isinstance(parsed, dict) else {"raw": raw}
                except json.JSONDecodeError:
                    return {"raw": raw}
        except urllib.error.HTTPError as exc:
            try:
                detail = exc.read().decode("utf-8", errors="replace")
            finally:
                exc.close()
            print(f"[MAILER_ERR] HTTP {exc.code}: {detail[:240]}", flush=True)
            raise EmailDeliveryError(f"Email delivery failed (HTTP {exc.code}).") from exc
        except Exception as exc:
            print(f"[MAILER_ERR] Request failed: {exc}", flush=True)
            raise EmailDeliveryError("Email delivery request failed.") from exc

    def _send_via_gmail_webhook(self, to_email: str, subject: str, text_body: str, html_body: str) -> None:
        url = os.environ.get("LFC_GMAIL_WEBHOOK_URL", "").strip()
        token = os.environ.get("LFC_GMAIL_WEBHOOK_TOKEN", "").strip()
        payload: dict[str, object] = {
            "to": to_email,
            "subject": subject,
            "body": text_body,
            "html": html_body,
            "from_name": "Local File Studio (No-Reply)",
            "reply_to": self._no_reply_address(),
            "no_reply": True,
        }
        if token:
            payload["token"] = token
        res = self._post_json(url, payload)
        status = str(res.get("status", "")).strip().lower()
        if status not in ("ok", "success"):
            raise EmailDeliveryError(
                str(res.get("message") or "Gmail webhook returned an unexpected response; email was not confirmed sent.")
            )

    def _send_via_resend(self, to_email: str, subject: str, text_body: str, html_body: str) -> None:
        api_key = os.environ.get("LFC_RESEND_API_KEY", "").strip()
        sender = os.environ.get("LFC_EMAIL_FROM", "").strip()
        self._post_json(
            "https://api.resend.com/emails",
            {
                "from": sender,
                "to": [to_email],
                "reply_to": self._no_reply_address(),
                "subject": subject,
                "text": text_body,
                "html": html_body,
                "headers": {"Auto-Submitted": "auto-generated"},
            },
            headers={"Authorization": f"Bearer {api_key}"},
        )

    def _send_via_brevo(self, to_email: str, subject: str, text_body: str, html_body: str) -> None:
        api_key = os.environ.get("LFC_BREVO_API_KEY", "").strip()
        raw_sender = os.environ.get("LFC_EMAIL_FROM", "").strip()
        parsed_name, parsed_addr = parseaddr(raw_sender)
        sender_email = parsed_addr or raw_sender
        sender_name = os.environ.get("LFC_EMAIL_FROM_NAME", "").strip() or parsed_name or "Local File Studio (No-Reply)"
        _rn, reply_addr = parseaddr(self._no_reply_address())
        self._post_json(
            "https://api.brevo.com/v3/smtp/email",
            {
                "sender": {"name": sender_name, "email": sender_email},
                "replyTo": {"name": "No-Reply", "email": reply_addr or self._no_reply_address()},
                "to": [{"email": to_email}],
                "subject": subject,
                "textContent": text_body,
                "htmlContent": html_body,
                "headers": {"Auto-Submitted": "auto-generated"},
            },
            headers={"api-key": api_key},
        )

    def _send_via_smtp(self, to_email: str, subject: str, text_body: str, html_body: str) -> None:
        host = os.environ.get("LFC_SMTP_HOST", "").strip()
        try:
            port = int(os.environ.get("LFC_SMTP_PORT", "587").strip() or "587")
        except ValueError as exc:
            raise EmailConfigError("LFC_SMTP_PORT must be a valid integer port.") from exc
        user = os.environ.get("LFC_SMTP_USER", "").strip()
        password = os.environ.get("LFC_SMTP_PASS", "").strip()
        tls_mode = os.environ.get("LFC_SMTP_TLS", "starttls").strip().lower()
        sender = os.environ.get("LFC_EMAIL_FROM", "").strip() or user

        msg = EmailMessage()
        msg["Subject"] = subject
        msg["From"] = f"Local File Studio (No-Reply) <{sender}>" if "<" not in sender else sender
        msg["To"] = to_email
        msg["Reply-To"] = self._no_reply_address()
        msg["Auto-Submitted"] = "auto-generated"
        msg.set_content(text_body)
        msg.add_alternative(html_body, subtype="html")

        try:
            ctx = ssl.create_default_context()
            if tls_mode == "ssl":
                with smtplib.SMTP_SSL(host, port, timeout=20, context=ctx) as server:
                    if user and password:
                        server.login(user, password)
                    server.send_message(msg)
            else:
                with smtplib.SMTP(host, port, timeout=20) as server:
                    server.ehlo()
                    if tls_mode != "none":
                        server.starttls(context=ctx)
                        server.ehlo()
                    if user and password:
                        server.login(user, password)
                    server.send_message(msg)
        except Exception as exc:
            print(f"[MAILER_ERR] SMTP delivery failed: {exc}", flush=True)
            raise EmailDeliveryError("SMTP email delivery failed.") from exc
