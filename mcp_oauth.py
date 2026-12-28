"""
Zero-dependency OAuth 2.1 Authorization Server for file-lock's remote `/mcp` endpoint.

Implements:
- RFC 9728 Protected Resource Metadata (`/.well-known/oauth-protected-resource` and `.../mcp`)
- RFC 8414 Authorization Server Metadata (`/.well-known/oauth-authorization-server`)
- RFC 7591 Dynamic Client Registration (`POST /oauth/register`)
- OAuth 2.1 Authorization Code + PKCE (S256 required) consent screen (`GET/POST /oauth/authorize`)
- Token exchange & rotating refresh tokens (`POST /oauth/token`)

Issued access tokens are stored as SHA-256 hashes in `mcp_tokens`, so users can view
and revoke connected AI apps (ChatGPT, Claude, Cherry Studio, etc.) right inside
file-lock -> AI Connectors.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import html
import json
import re
import secrets
import time
import urllib.parse
from typing import Any

from starlette.concurrency import run_in_threadpool
from starlette.responses import HTMLResponse, JSONResponse, RedirectResponse, Response

from auth_service import AuthError
from lfc_core.config import runtime
from lfc_core.security import (
    check_rate_limit,
    extract_hostname,
    get_client_ip,
    is_https_request,
    sign_json_token,
    verify_json_token,
)

OAUTH_CODE_TTL_SECONDS = 300
OAUTH_ACCESS_TTL_SECONDS = 3600
OAUTH_REFRESH_TTL_SECONDS = 30 * 86400
CSRF_TTL_SECONDS = 900
CSRF_COOKIE_NAME = "lfc_oauth_csrf"
MAX_OAUTH_CLIENTS_KEEP = 5000

OAUTH_CORS_HEADERS = {
    "Access-Control-Allow-Origin": "*",
    "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
    "Access-Control-Allow-Headers": "Authorization, Content-Type, Accept",
    "Access-Control-Max-Age": "600",
    "Cache-Control": "no-store, no-cache, must-revalidate, max-age=0",
    "Pragma": "no-cache",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
}


def _unwrap_request(req_or_app: Any, request: Any = None) -> Any:
    return request if request is not None else req_or_app


def oauth_base_url(req_or_app: Any, request: Any = None) -> str:
    """Computes the exact origin hosting `/mcp` and `/oauth/*` (ignoring Vercel PUBLIC_BASE_URL)."""
    req = _unwrap_request(req_or_app, request)
    proto = (
        req.headers.get("x-forwarded-proto", "").split(",")[0].strip().lower()
        if runtime.trust_proxy_ip
        else req.url.scheme.lower()
    )
    if proto not in ("http", "https"):
        proto = "https"
    host = req.headers.get("host", "").strip()
    if not host or not extract_hostname(host):
        host = req.url.netloc
    return f"{proto}://{host}".rstrip("/")


def _sha256_hex(val: str) -> str:
    return hashlib.sha256(val.encode("utf-8")).hexdigest()


def _pkce_s256_challenge(verifier: str) -> str:
    digest = hashlib.sha256(verifier.encode("ascii")).digest()
    return base64.urlsafe_b64encode(digest).decode("ascii").rstrip("=")


def _is_valid_redirect_uri(uri: str) -> bool:
    raw = str(uri or "").strip()
    if not raw or len(raw) > 512 or any(ch.isspace() or ord(ch) < 32 for ch in raw):
        return False
    parsed = urllib.parse.urlparse(raw)
    if not parsed.scheme or not parsed.netloc or parsed.fragment or parsed.username or parsed.password:
        return False
    if ";" in parsed.netloc or "@" in parsed.netloc:
        return False
    try:
        port = parsed.port
    except ValueError:
        return False
    if port is not None and (port < 1 or port > 65535):
        return False
    scheme = parsed.scheme.lower()
    host = (parsed.hostname or "").lower()
    if not host or any(ch in host for ch in (";", "'", '"', "\\", "<", ">")):
        return False
    if scheme == "https":
        return True
    if scheme == "http" and host in ("127.0.0.1", "localhost", "::1"):
        return True
    return False


def _parse_redirect_uris(raw_json: str) -> list[str]:
    try:
        val = json.loads(raw_json or "[]")
        return [str(x) for x in val] if isinstance(val, list) else []
    except Exception:
        return []


def _append_query_params(url: str, params: dict[str, str]) -> str:
    parsed = urllib.parse.urlparse(url)
    existing = urllib.parse.parse_qsl(parsed.query, keep_blank_values=True)
    for k, v in params.items():
        if v is not None:
            existing.append((k, v))
    return urllib.parse.urlunparse(parsed._replace(query=urllib.parse.urlencode(existing)))


def _oauth_error_response(err: str, desc: str, status_code: int = 400) -> JSONResponse:
    return JSONResponse(
        {"error": err, "error_description": desc},
        status_code=status_code,
        headers=OAUTH_CORS_HEADERS,
    )


def _render_authorize_html(
    *,
    client_name: str,
    redirect_host: str,
    csrf_token: str,
    error_msg: str = "",
    prefill_email: str = "",
    redirect_origin: str = "",
) -> HTMLResponse:
    safe_client = html.escape(client_name or "AI Client")
    safe_host = html.escape(redirect_host or "")
    safe_email = html.escape(prefill_email or "")
    safe_csrf = html.escape(csrf_token)
    err_html = (
        f'<div class="err" role="alert">{html.escape(error_msg)}</div>'
        if error_msg
        else ""
    )
    form_action_csp = f"'self' {redirect_origin}" if redirect_origin else "'self' https: http://127.0.0.1:* http://localhost:*"
    body = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8" />
<meta name="viewport" content="width=device-width, initial-scale=1.0" />
<title>Authorize {safe_client} — file-lock</title>
<style>
  body {{ margin:0; font-family: system-ui, -apple-system, Segoe UI, Roboto, sans-serif; background:#f4f5f2; color:#1f2924; display:grid; min-height:100vh; place-items:center; padding:16px; }}
  .card {{ width:100%; max-width:440px; background:#fff; border:1px solid #d9dfd9; border-radius:14px; padding:26px; box-shadow:0 8px 30px rgba(17,24,20,0.06); }}
  .eyebrow {{ font-size:12px; font-weight:600; color:#2e6f5e; text-transform:uppercase; letter-spacing:0.06em; }}
  h1 {{ margin:6px 0 8px; font-size:21px; line-height:1.25; }}
  .sub {{ margin:0 0 16px; font-size:14px; color:#526058; line-height:1.45; }}
  .scope {{ background:#f6f8f6; border:1px solid #e1e6e1; border-radius:10px; padding:12px 14px; margin-bottom:16px; font-size:13px; color:#334039; }}
  .scope ul {{ margin:6px 0 0; padding-left:18px; }}
  .scope li {{ margin:3px 0; }}
  .err {{ background:#fee2e2; border:1px solid #fca5a5; color:#991b1b; padding:10px 12px; border-radius:8px; font-size:13px; margin-bottom:14px; }}
  label {{ display:block; font-size:13px; font-weight:600; margin:10px 0 4px; }}
  input[type=email], input[type=password] {{ width:100%; box-sizing:border-box; padding:10px 11px; border:1px solid #cbd3cd; border-radius:8px; font-size:14px; }}
  .btns {{ display:flex; gap:10px; margin-top:18px; }}
  button {{ flex:1; padding:10px 14px; border-radius:8px; font-size:14px; font-weight:600; cursor:pointer; border:none; }}
  .primary {{ background:#2e6f5e; color:#fff; }}
  .primary:hover {{ background:#255b4d; }}
  .ghost {{ background:#eef1ee; color:#1f2924; flex:0.6; }}
  .foot {{ margin-top:14px; font-size:12px; color:#6b7770; line-height:1.4; }}
</style>
</head>
<body>
  <div class="card">
    <div class="eyebrow">file-lock · OAuth 2.1</div>
    <h1>Connect {safe_client}</h1>
    <p class="sub"><strong>{safe_client}</strong> (redirecting to <code>{safe_host}</code>) wants access to your encrypted Vault via remote MCP.</p>
    <div class="scope">
      <strong>Allowed (your account only):</strong>
      <ul>
        <li>List, search, rename, move, summarize &amp; re-sort Vault files</li>
        <li>Convert, compress, expand, merge, Markdown &amp; DigiLocker checks</li>
        <li>Upload files, create temporary share links/QR codes &amp; save notes</li>
      </ul>
      <strong style="display:block;margin-top:8px;">Never allowed:</strong>
      <ul>
        <li>No password lock/unlock tools &amp; no permanent deletion</li>
      </ul>
    </div>
    {err_html}
    <form method="POST" action="/oauth/authorize" autocomplete="on">
      <input type="hidden" name="csrf" value="{safe_csrf}" />
      <label for="email">file-lock email</label>
      <input id="email" name="email" type="email" value="{safe_email}" autocomplete="email" placeholder="you@example.com" required />
      <label for="password">file-lock password</label>
      <input id="password" name="password" type="password" autocomplete="current-password" placeholder="Enter your password" />
      <div class="btns">
        <button class="ghost" type="submit" name="action" value="deny" formnovalidate>Cancel</button>
        <button class="primary" type="submit" name="action" value="approve">Sign in &amp; Authorize</button>
      </div>
    </form>
    <p class="foot">Your password is checked only by file-lock to issue a revocable token — it is never shared with {safe_client}. You can revoke access anytime under <strong>AI Connectors</strong>.</p>
  </div>
</body>
</html>"""
    return HTMLResponse(
        body,
        headers={
            "Cache-Control": "no-store, no-cache, must-revalidate, max-age=0",
            "Pragma": "no-cache",
            "X-Frame-Options": "DENY",
            "X-Content-Type-Options": "nosniff",
            "Referrer-Policy": "no-referrer",
            "Content-Security-Policy": (
                f"default-src 'none'; style-src 'unsafe-inline'; "
                f"form-action {form_action_csp}; frame-ancestors 'none'; base-uri 'none'"
            ),
        },
    )


def _auth_secret() -> bytes:
    return hashlib.sha256(runtime.auth_service._master_secret_bytes + b":oauth_csrf").digest()


async def handle_protected_resource_metadata(req_or_app: Any, request: Any = None) -> Response:
    req = _unwrap_request(req_or_app, request)
    if req.method == "OPTIONS":
        return Response(status_code=204, headers=OAUTH_CORS_HEADERS)
    base = oauth_base_url(req)
    return JSONResponse(
        {
            "resource": f"{base}/mcp",
            "authorization_servers": [base],
            "bearer_methods_supported": ["header"],
            "scopes_supported": ["mcp"],
        },
        headers=OAUTH_CORS_HEADERS,
    )


async def handle_authorization_server_metadata(req_or_app: Any, request: Any = None) -> Response:
    req = _unwrap_request(req_or_app, request)
    if req.method == "OPTIONS":
        return Response(status_code=204, headers=OAUTH_CORS_HEADERS)
    base = oauth_base_url(req)
    return JSONResponse(
        {
            "issuer": base,
            "authorization_endpoint": f"{base}/oauth/authorize",
            "token_endpoint": f"{base}/oauth/token",
            "registration_endpoint": f"{base}/oauth/register",
            "response_types_supported": ["code"],
            "grant_types_supported": ["authorization_code", "refresh_token"],
            "code_challenge_methods_supported": ["S256"],
            "token_endpoint_auth_methods_supported": ["none", "client_secret_post", "client_secret_basic"],
            "scopes_supported": ["mcp"],
            "resource_indicators_supported": True,
        },
        headers=OAUTH_CORS_HEADERS,
    )


async def handle_register(req_or_app: Any, request: Any = None) -> Response:
    req = _unwrap_request(req_or_app, request)
    if req.method == "OPTIONS":
        return Response(status_code=204, headers=OAUTH_CORS_HEADERS)
    client_ip = get_client_ip(req)
    if not check_rate_limit(client_ip, "oauth_register", 30, 300.0):
        return _oauth_error_response("slow_down", "Too many client registrations. Try again shortly.", 429)
    if not runtime.auth_service.is_ready():
        return _oauth_error_response("server_error", "Auth service not configured.", 503)

    try:
        body = await req.json()
    except Exception:
        return _oauth_error_response("invalid_client_metadata", "Expected JSON body.", 400)
    if not isinstance(body, dict):
        return _oauth_error_response("invalid_client_metadata", "Expected JSON object.", 400)

    raw_uris = body.get("redirect_uris")
    if not isinstance(raw_uris, list) or not raw_uris or len(raw_uris) > 16:
        return _oauth_error_response("invalid_redirect_uri", "Provide 1 to 16 valid redirect_uris.", 400)
    clean_uris = [str(u).strip() for u in raw_uris if _is_valid_redirect_uri(str(u))]
    if len(clean_uris) != len(raw_uris):
        return _oauth_error_response(
            "invalid_redirect_uri",
            "All redirect_uris must be HTTPS URLs (or http://localhost / http://127.0.0.1).",
            400,
        )

    auth_method = str(body.get("token_endpoint_auth_method") or "none").strip()
    if auth_method not in ("none", "client_secret_post", "client_secret_basic"):
        auth_method = "none"

    client_name = re.sub(r"[\x00-\x1f\x7f]", "", str(body.get("client_name") or "AI Client")).strip()[:80] or "AI Client"
    client_id = f"lfc_cid_{secrets.token_urlsafe(18)}"
    client_secret: str | None = None
    secret_hash: str | None = None
    if auth_method != "none":
        client_secret = f"lfc_csec_{secrets.token_urlsafe(32)}"
        secret_hash = _sha256_hex(client_secret)

    now = time.time()

    def _insert() -> None:
        runtime.db.init_schema()
        with runtime.db.connection() as conn:
            cur = conn.cursor()
            cur.execute("SELECT COUNT(*) AS cnt FROM oauth_clients")
            cnt_raw = cur.fetchone()
            cnt = int(runtime.db._row_to_dict(cur, cnt_raw)["cnt"]) if cnt_raw else 0
            surplus = cnt - MAX_OAUTH_CLIENTS_KEEP + 1
            if surplus > 0:
                cur.execute(
                    runtime.db._adapt_sql(
                        """
                        DELETE FROM oauth_clients
                        WHERE client_id IN (
                            SELECT c.client_id FROM oauth_clients c
                            WHERE NOT EXISTS (
                                SELECT 1 FROM oauth_refresh_tokens r
                                WHERE r.client_id = c.client_id AND r.revoked = ? AND r.expires_at > ?
                            )
                            AND NOT EXISTS (
                                SELECT 1 FROM oauth_codes oc
                                WHERE oc.client_id = c.client_id AND oc.used = ? AND oc.expires_at > ?
                            )
                            ORDER BY c.created_at ASC
                            LIMIT ?
                        )
                        """
                    ),
                    (False, now, False, now, surplus),
                )
            cur.execute(
                runtime.db._adapt_sql(
                    """
                    INSERT INTO oauth_clients (client_id, client_name, redirect_uris_json, auth_method, client_secret_hash, created_at)
                    VALUES (?, ?, ?, ?, ?, ?)
                    """
                ),
                (client_id, client_name, json.dumps(clean_uris), auth_method, secret_hash, now),
            )
            cur.close()

    await run_in_threadpool(_insert)
    resp: dict[str, Any] = {
        "client_id": client_id,
        "client_id_issued_at": int(now),
        "client_name": client_name,
        "redirect_uris": clean_uris,
        "grant_types": ["authorization_code", "refresh_token"],
        "response_types": ["code"],
        "token_endpoint_auth_method": auth_method,
        "scope": "mcp",
    }
    if client_secret is not None:
        resp["client_secret"] = client_secret
        resp["client_secret_expires_at"] = 0
    return JSONResponse(resp, status_code=201, headers=OAUTH_CORS_HEADERS)


def _lookup_client(client_id: str) -> dict[str, Any] | None:
    if not client_id:
        return None
    return runtime.db.fetchone(
        "SELECT client_id, client_name, redirect_uris_json, auth_method, client_secret_hash FROM oauth_clients WHERE client_id = ?",
        (client_id,),
    )


def _verify_client_secret(client_row: dict[str, Any], request: Any, form_data: dict[str, Any]) -> bool:
    auth_method = client_row.get("auth_method") or "none"
    if auth_method == "none":
        return True
    stored_hash = str(client_row.get("client_secret_hash") or "")
    provided = ""
    auth_hdr = request.headers.get("authorization", "").strip()
    if auth_method == "client_secret_basic":
        if not auth_hdr.lower().startswith("basic "):
            return False
        try:
            decoded = base64.b64decode(auth_hdr[6:].strip()).decode("utf-8")
            basic_id, provided = decoded.split(":", 1)
            basic_id = urllib.parse.unquote_plus(basic_id)
            provided = urllib.parse.unquote_plus(provided)
            if basic_id != str(client_row.get("client_id") or ""):
                return False
        except Exception:
            return False
    elif auth_method == "client_secret_post":
        if auth_hdr.lower().startswith("basic "):
            return False
        provided = str(form_data.get("client_secret") or "")
    else:
        return False
    if not provided or not stored_hash:
        return False
    return hmac.compare_digest(_sha256_hex(provided), stored_hash)


def _is_valid_resource(request: Any, resource: str) -> bool:
    if not resource:
        return True
    expected = f"{oauth_base_url(request)}/mcp".rstrip("/").lower()
    cand = resource.strip().rstrip("/").lower()
    return cand == expected or cand == "https://file-lock-json-sg.onrender.com/mcp"


def _authorize_error_html(msg: str, status_code: int = 400) -> HTMLResponse:
    return HTMLResponse(
        f"<!DOCTYPE html><html><body style='font-family:system-ui;padding:32px;'><h2>Authorization error</h2><p>{html.escape(msg)}</p></body></html>",
        status_code=status_code,
        headers={
            "Cache-Control": "no-store, no-cache, must-revalidate, max-age=0",
            "Pragma": "no-cache",
            "X-Frame-Options": "DENY",
            "X-Content-Type-Options": "nosniff",
            "Referrer-Policy": "no-referrer",
            "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'",
        },
    )


async def handle_authorize(req_or_app: Any, request: Any = None) -> Response:
    req = _unwrap_request(req_or_app, request)
    if not runtime.auth_service.is_ready():
        return _authorize_error_html("Auth service not configured.", status_code=503)

    if req.method == "GET":
        q = req.query_params
        response_type = str(q.get("response_type") or "")
        client_id = str(q.get("client_id") or "").strip()
        redirect_uri = str(q.get("redirect_uri") or "").strip()
        code_challenge = str(q.get("code_challenge") or "").strip()
        code_challenge_method = str(q.get("code_challenge_method") or "").strip()
        state = str(q.get("state") or "")
        scope_raw = str(q.get("scope") or "mcp").strip() or "mcp"
        resource = str(q.get("resource") or "").strip()

        client_row = await run_in_threadpool(_lookup_client, client_id)
        if not client_row:
            return _authorize_error_html("Unknown OAuth client_id.", status_code=400)
        allowed_uris = _parse_redirect_uris(client_row["redirect_uris_json"])
        if not redirect_uri or redirect_uri not in allowed_uris or not _is_valid_redirect_uri(redirect_uri):
            return _authorize_error_html("Invalid or unregistered redirect_uri.", status_code=400)
        # Do not silently open-redirect unauthenticated requests to arbitrary DCR redirect_uris
        if response_type != "code":
            return _authorize_error_html("Unsupported response_type (code required).", status_code=400)
        if not code_challenge or code_challenge_method != "S256" or not re.match(r"^[A-Za-z0-9\-_]{43,128}$", code_challenge):
            return _authorize_error_html("PKCE S256 required.", status_code=400)
        scopes = [s for s in scope_raw.split() if s]
        if any(s != "mcp" for s in scopes):
            return _authorize_error_html("Unsupported scope (only 'mcp' is supported).", status_code=400)
        if not _is_valid_resource(req, resource):
            return _authorize_error_html("Invalid OAuth resource indicator.", status_code=400)

        parsed_ru = urllib.parse.urlparse(redirect_uri)
        redirect_origin = f"{parsed_ru.scheme.lower()}://{parsed_ru.netloc.lower()}"
        csrf_nonce = secrets.token_urlsafe(24)
        csrf = sign_json_token(
            _auth_secret(),
            {
                "nonce": csrf_nonce,
                "client_id": client_id,
                "client_name": client_row["client_name"],
                "redirect_uri": redirect_uri,
                "code_challenge": code_challenge,
                "state": state,
                "scope": "mcp",
                "resource": resource,
                "exp": time.time() + CSRF_TTL_SECONDS,
            },
        )
        resp = _render_authorize_html(
            client_name=client_row["client_name"],
            redirect_host=parsed_ru.netloc,
            csrf_token=csrf,
            redirect_origin=redirect_origin,
        )
        resp.set_cookie(
            key=CSRF_COOKIE_NAME,
            value=csrf_nonce,
            max_age=CSRF_TTL_SECONDS,
            httponly=True,
            samesite="lax",
            secure=is_https_request(req),
            path="/oauth/authorize",
        )
        return resp

    # POST consent submission
    client_ip = get_client_ip(req)
    if not check_rate_limit(client_ip, "oauth_authorize", 20, 300.0):
        return _authorize_error_html("Too many authorization attempts. Please wait a few minutes.", status_code=429)

    form = await req.form()
    csrf_tok = str(form.get("csrf") or "")
    ctx = verify_json_token(_auth_secret(), csrf_tok)
    cookie_nonce = str(req.cookies.get(CSRF_COOKIE_NAME) or "")
    if not ctx or not cookie_nonce or not hmac.compare_digest(cookie_nonce, str(ctx.get("nonce") or "")):
        return _authorize_error_html("Authorization session expired or invalid. Close this window and retry from the AI app.", status_code=400)

    redirect_uri = str(ctx["redirect_uri"])
    state = str(ctx.get("state") or "")
    parsed_ru = urllib.parse.urlparse(redirect_uri)
    redirect_origin = f"{parsed_ru.scheme.lower()}://{parsed_ru.netloc.lower()}"
    action = str(form.get("action") or "approve")
    if action == "deny":
        deny_params = {"error": "access_denied"}
        if state:
            deny_params["state"] = state
        resp = RedirectResponse(_append_query_params(redirect_uri, deny_params), status_code=302)
        resp.delete_cookie(CSRF_COOKIE_NAME, path="/oauth/authorize", samesite="lax", secure=is_https_request(req))
        return resp

    challenge_id = str(form.get("challenge_id") or "").strip()
    recovery_code = str(form.get("recovery_code") or "").strip()
    totp_code = str(form.get("totp_code") or "").strip()

    def _render_2fa_html(chal_id: str, rec_hint: str, err_msg: str = "") -> HTMLResponse:
        safe_client = html.escape(str(ctx["client_name"]))
        safe_host = html.escape(parsed_ru.netloc)
        safe_csrf = html.escape(csrf_tok, quote=True)
        safe_chal = html.escape(chal_id, quote=True)
        safe_hint = html.escape(rec_hint, quote=True)
        err_block = (
            f'<div class="err" role="alert">{html.escape(err_msg)}</div>' if err_msg else ""
        )
        form_action_csp = f"'self' {redirect_origin}"
        page = f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Verify 2FA — File Studio</title>
<style>
  body{{font-family:system-ui,-apple-system,Segoe UI,sans-serif;background:#f6f7f5;color:#1c2421;margin:0;padding:24px;display:flex;justify-content:center;align-items:center;min-height:100vh;box-sizing:border-box;}}
  .card{{background:#fff;border:1px solid #e3e6e1;border-radius:16px;padding:28px;max-width:440px;width:100%;box-shadow:0 8px 28px rgba(28,36,33,.06);}}
  h1{{font-size:1.2rem;margin:0 0 8px;}} p{{font-size:.9rem;color:#5a6660;line-height:1.45;margin:0 0 14px;}}
  label{{display:block;font-size:.82rem;font-weight:600;margin:12px 0 5px;}}
  input[type=text]{{width:100%;padding:10px 12px;border:1px solid #d2d8d3;border-radius:9px;font-size:1rem;letter-spacing:.2em;box-sizing:border-box;}}
  .err{{background:#fef2f2;color:#b91c1c;border:1px solid #fecaca;padding:10px 12px;border-radius:9px;font-size:.84rem;margin:12px 0;}}
  .btns{{display:flex;gap:10px;margin-top:18px;}}
  button{{flex:1;padding:11px 14px;border-radius:9px;font-weight:600;cursor:pointer;border:1px solid transparent;font-size:.9rem;}}
  .primary{{background:#2e6f5e;color:#fff;}} .ghost{{background:#fff;border-color:#d2d8d3;color:#1c2421;}}
</style></head><body><div class="card">
  <h1>Two-factor verification</h1>
  <p>Authorizing <strong>{safe_client}</strong> ({safe_host}). Enter both the 6-digit code sent to <strong>{safe_hint}</strong> and the live code from your authenticator app.</p>
  {err_block}
  <form method="POST" action="/oauth/authorize" autocomplete="off">
    <input type="hidden" name="csrf" value="{safe_csrf}" />
    <input type="hidden" name="challenge_id" value="{safe_chal}" />
    <input type="hidden" name="recovery_hint" value="{safe_hint}" />
    <label for="recovery_code">Recovery email code</label>
    <input id="recovery_code" name="recovery_code" type="text" inputmode="numeric" maxlength="6" placeholder="123456" required />
    <label for="totp_code">Authenticator app code</label>
    <input id="totp_code" name="totp_code" type="text" inputmode="numeric" maxlength="6" placeholder="123456" required />
    <div class="btns">
      <button class="ghost" type="submit" name="action" value="deny" formnovalidate>Cancel</button>
      <button class="primary" type="submit" name="action" value="approve">Verify &amp; Authorize</button>
    </div>
  </form>
</div></body></html>"""
        return HTMLResponse(
            page,
            headers={
                "Cache-Control": "no-store, no-cache, must-revalidate, max-age=0",
                "Pragma": "no-cache",
                "X-Frame-Options": "DENY",
                "X-Content-Type-Options": "nosniff",
                "Referrer-Policy": "no-referrer",
                "Content-Security-Policy": (
                    f"default-src 'none'; style-src 'unsafe-inline'; "
                    f"form-action {form_action_csp}; frame-ancestors 'none'; base-uri 'none'"
                ),
            },
        )

    if challenge_id:
        rec_hint = str(form.get("recovery_hint") or "your recovery email").strip()
        if not check_rate_limit(challenge_id, "oauth_authorize_2fa_chal", 10, 300.0):
            return _render_2fa_html(challenge_id, rec_hint, "Too many attempts for this verification session.")
        try:
            user_obj, _sess_tok, _dev_tok = await run_in_threadpool(
                lambda: runtime.auth_service.complete_login_2fa(
                    challenge_id,
                    recovery_code,
                    totp_code,
                    trust_device=False,
                )
            )
        except AuthError as exc:
            return _render_2fa_html(challenge_id, rec_hint, exc.message)
    else:
        email = str(form.get("email") or "").strip()
        password = str(form.get("password") or "")
        if not email or not password:
            return _render_authorize_html(
                client_name=ctx["client_name"],
                redirect_host=parsed_ru.netloc,
                csrf_token=csrf_tok,
                error_msg="Enter both your file-lock email and password.",
                prefill_email=email,
                redirect_origin=redirect_origin,
            )

        norm_email = email.lower()
        if not check_rate_limit(norm_email, "oauth_authorize_email", 10, 300.0):
            return _render_authorize_html(
                client_name=ctx["client_name"],
                redirect_host=parsed_ru.netloc,
                csrf_token=csrf_tok,
                error_msg="Too many sign-in attempts for this account. Please wait a few minutes.",
                prefill_email=email,
                redirect_origin=redirect_origin,
            )

        try:
            step1 = await run_in_threadpool(
                lambda: runtime.auth_service.login_step1(
                    email,
                    password,
                    trusted_device_token="",
                    active_session_token="",
                )
            )
        except AuthError as exc:
            return _render_authorize_html(
                client_name=ctx["client_name"],
                redirect_host=parsed_ru.netloc,
                csrf_token=csrf_tok,
                error_msg=exc.message,
                prefill_email=email,
                redirect_origin=redirect_origin,
            )
        except Exception:
            return _render_authorize_html(
                client_name=ctx["client_name"],
                redirect_host=parsed_ru.netloc,
                csrf_token=csrf_tok,
                error_msg="Could not complete sign-in verification. Please try again.",
                prefill_email=email,
                redirect_origin=redirect_origin,
            )

        if step1.get("requires_2fa"):
            return _render_2fa_html(
                str(step1.get("challenge_id") or ""),
                str(step1.get("recovery_email_hint") or "your recovery email"),
            )
        user_obj = step1["user"]

    raw_code = f"lfc_code_{secrets.token_urlsafe(32)}"
    code_hash = _sha256_hex(raw_code)
    now = time.time()

    def _save_code() -> None:
        runtime.db.execute("DELETE FROM oauth_codes WHERE expires_at <= ?", (now,))
        runtime.db.execute(
            """
            INSERT INTO oauth_codes (code_hash, client_id, user_id, redirect_uri, code_challenge, scope, resource, expires_at, used)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                code_hash,
                ctx["client_id"],
                user_obj["id"],
                redirect_uri,
                ctx["code_challenge"],
                "mcp",
                ctx.get("resource") or "",
                now + OAUTH_CODE_TTL_SECONDS,
                False,
            ),
        )

    await run_in_threadpool(_save_code)
    ok_params = {"code": raw_code}
    if state:
        ok_params["state"] = state
    resp = RedirectResponse(
        _append_query_params(redirect_uri, ok_params),
        status_code=302,
    )
    resp.delete_cookie(CSRF_COOKIE_NAME, path="/oauth/authorize", samesite="lax", secure=is_https_request(req))
    return resp


async def handle_token(req_or_app: Any, request: Any = None) -> Response:
    req = _unwrap_request(req_or_app, request)
    if req.method == "OPTIONS":
        return Response(status_code=204, headers=OAUTH_CORS_HEADERS)
    client_ip = get_client_ip(req)
    if not check_rate_limit(client_ip, "oauth_token", 60, 300.0):
        return _oauth_error_response("slow_down", "Too many token requests.", 429)
    if not runtime.auth_service.is_ready():
        return _oauth_error_response("server_error", "Auth service not configured.", 503)

    ctype = req.headers.get("content-type", "").lower()
    if "application/json" in ctype:
        try:
            body = await req.json()
            params = {str(k): ("" if v is None else str(v)) for k, v in body.items()} if isinstance(body, dict) else {}
        except Exception:
            return _oauth_error_response("invalid_request", "Invalid JSON body.", 400)
    else:
        form = await req.form()
        params = {str(k): ("" if v is None else str(v)) for k, v in form.items()}

    grant_type = params.get("grant_type", "").strip()
    client_id = params.get("client_id", "").strip()
    auth_hdr = req.headers.get("authorization", "").strip()
    if auth_hdr.lower().startswith("basic "):
        try:
            decoded = base64.b64decode(auth_hdr[6:].strip()).decode("utf-8")
            basic_cid = urllib.parse.unquote_plus(decoded.split(":", 1)[0])
            if client_id and client_id != basic_cid:
                return _oauth_error_response("invalid_client", "Conflicting client_id in request.", 401)
            client_id = basic_cid
        except Exception:
            return _oauth_error_response("invalid_client", "Invalid Basic authorization header.", 401)

    client_row = await run_in_threadpool(_lookup_client, client_id)
    if not client_row or not _verify_client_secret(client_row, req, params):
        return _oauth_error_response("invalid_client", "Client authentication failed.", 401)

    now = time.time()

    if grant_type == "authorization_code":
        raw_code = params.get("code", "").strip()
        redirect_uri = params.get("redirect_uri", "").strip()
        code_verifier = params.get("code_verifier", "").strip()
        if not raw_code or not code_verifier:
            return _oauth_error_response("invalid_request", "code and code_verifier are required.", 400)

        code_hash = _sha256_hex(raw_code)

        def _exchange() -> tuple[dict[str, Any] | None, str]:
            runtime.db.init_schema()
            with runtime.db.connection() as conn:
                cur = conn.cursor()
                cur.execute(
                    runtime.db._adapt_sql(
                        """
                        SELECT code_hash, client_id, user_id, redirect_uri, code_challenge, scope, resource, expires_at, used
                        FROM oauth_codes WHERE code_hash = ? LIMIT 1
                        """
                    ),
                    (code_hash,),
                )
                row_raw = cur.fetchone()
                row = runtime.db._row_to_dict(cur, row_raw) if row_raw else None
                if not row:
                    cur.close()
                    return None, "Invalid authorization code."
                if bool(row.get("used")) or float(row["expires_at"]) <= now:
                    cur.close()
                    return None, "Authorization code expired or already used."
                if row["client_id"] != client_id:
                    cur.close()
                    return None, "Authorization code client mismatch."
                if row["redirect_uri"] != redirect_uri:
                    cur.close()
                    return None, "redirect_uri mismatch."
                if not re.match(r"^[A-Za-z0-9\-._~]{43,128}$", code_verifier):
                    cur.close()
                    return None, "Invalid PKCE code_verifier."
                if not hmac.compare_digest(_pkce_s256_challenge(code_verifier), str(row["code_challenge"])):
                    cur.close()
                    return None, "PKCE verification failed."
                if not _is_valid_resource(req, str(row.get("resource") or "")):
                    cur.close()
                    return None, "Invalid authorization resource indicator."
                req_resource = params.get("resource", "").strip()
                stored_resource = str(row.get("resource") or "").strip()
                if req_resource and stored_resource and req_resource.rstrip("/").lower() != stored_resource.rstrip("/").lower():
                    cur.close()
                    return None, "resource indicator mismatch."

                # Check active token cap BEFORE consuming code
                cur.execute(
                    runtime.db._adapt_sql(
                        "SELECT COUNT(*) AS cnt FROM mcp_tokens WHERE user_id = ? AND revoked = ? AND (expires_at IS NULL OR expires_at > ?)"
                    ),
                    (row["user_id"], False, now),
                )
                cnt_raw = cur.fetchone()
                cnt_val = int(runtime.db._row_to_dict(cur, cnt_raw)["cnt"]) if cnt_raw else 0
                if cnt_val >= 10:
                    cur.close()
                    raise AuthError("Maximum of 10 active MCP tokens reached. Revoke an unused token first.", status_code=400)

                cur.execute(
                    runtime.db._adapt_sql(
                        "UPDATE oauth_codes SET used = ? WHERE code_hash = ? AND used = ? AND expires_at > ?"
                    ),
                    (True, code_hash, False, now),
                )
                if cur.rowcount != 1:
                    cur.close()
                    return None, "Authorization code expired or already used."

                label = f"OAuth: {client_row['client_name']}"[:64]
                clean_label = re.sub(r"[\x00-\x1f\x7f]", "", label).strip()[:64] or "MCP Client"
                raw_access = f"lfc_mcp_{secrets.token_urlsafe(32)}"
                access_id = secrets.token_urlsafe(12)
                access_exp = now + OAUTH_ACCESS_TTL_SECONDS
                cur.execute(
                    runtime.db._adapt_sql(
                        """
                        INSERT INTO mcp_tokens (id, user_id, label, token_prefix, token_hash, created_at, last_used_at, expires_at, revoked)
                        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """
                    ),
                    (
                        access_id,
                        row["user_id"],
                        clean_label,
                        raw_access[:16],
                        runtime.auth_service._hash_token(raw_access),
                        now,
                        None,
                        access_exp,
                        False,
                    ),
                )
                raw_rt = f"lfc_rt_{secrets.token_urlsafe(32)}"
                cur.execute(
                    runtime.db._adapt_sql(
                        """
                        INSERT INTO oauth_refresh_tokens (token_hash, client_id, user_id, mcp_token_id, scope, created_at, expires_at, revoked)
                        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                        """
                    ),
                    (_sha256_hex(raw_rt), client_id, row["user_id"], access_id, "mcp", now, now + OAUTH_REFRESH_TTL_SECONDS, False),
                )
                cur.close()
                return {
                    "access_token": raw_access,
                    "token_type": "Bearer",
                    "expires_in": OAUTH_ACCESS_TTL_SECONDS,
                    "refresh_token": raw_rt,
                    "scope": "mcp",
                }, ""

        try:
            tok_resp, err = await run_in_threadpool(_exchange)
        except AuthError as exc:
            return _oauth_error_response("invalid_grant", exc.message, 400)
        if not tok_resp:
            return _oauth_error_response("invalid_grant", err, 400)
        return JSONResponse(tok_resp, headers=OAUTH_CORS_HEADERS)

    if grant_type == "refresh_token":
        raw_rt = params.get("refresh_token", "").strip()
        if not raw_rt:
            return _oauth_error_response("invalid_request", "refresh_token is required.", 400)
        rt_hash = _sha256_hex(raw_rt)

        def _refresh() -> tuple[dict[str, Any] | None, str]:
            revoked_user_id = ""
            revoked_mcp_id = ""
            runtime.db.init_schema()
            with runtime.db.connection() as conn:
                cur = conn.cursor()
                cur.execute(
                    runtime.db._adapt_sql(
                        """
                        SELECT r.token_hash, r.client_id, r.user_id, r.mcp_token_id, r.expires_at, r.revoked,
                               m.revoked AS mcp_revoked
                        FROM oauth_refresh_tokens r
                        JOIN mcp_tokens m ON m.id = r.mcp_token_id
                        WHERE r.token_hash = ?
                        LIMIT 1
                        """
                    ),
                    (rt_hash,),
                )
                row_raw = cur.fetchone()
                row = runtime.db._row_to_dict(cur, row_raw) if row_raw else None
                if not row or bool(row.get("revoked")) or bool(row.get("mcp_revoked")) or float(row["expires_at"]) <= now:
                    cur.close()
                    return None, "Refresh token invalid, expired, or revoked."
                if row["client_id"] != client_id:
                    cur.close()
                    return None, "Refresh token client mismatch."

                cur.execute(
                    runtime.db._adapt_sql(
                        "UPDATE oauth_refresh_tokens SET revoked = ? WHERE token_hash = ? AND revoked = ? AND expires_at > ?"
                    ),
                    (True, rt_hash, False, now),
                )
                if cur.rowcount != 1:
                    cur.close()
                    return None, "Refresh token invalid, expired, or revoked."

                revoked_user_id = str(row["user_id"])
                revoked_mcp_id = str(row["mcp_token_id"])
                cur.execute(
                    runtime.db._adapt_sql(
                        "UPDATE mcp_tokens SET revoked = ? WHERE id = ? AND user_id = ?"
                    ),
                    (True, revoked_mcp_id, revoked_user_id),
                )

                label = f"OAuth: {client_row['client_name']}"[:64]
                clean_label = re.sub(r"[\x00-\x1f\x7f]", "", label).strip()[:64] or "MCP Client"
                raw_access = f"lfc_mcp_{secrets.token_urlsafe(32)}"
                access_id = secrets.token_urlsafe(12)
                access_exp = now + OAUTH_ACCESS_TTL_SECONDS
                cur.execute(
                    runtime.db._adapt_sql(
                        """
                        INSERT INTO mcp_tokens (id, user_id, label, token_prefix, token_hash, created_at, last_used_at, expires_at, revoked)
                        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """
                    ),
                    (
                        access_id,
                        revoked_user_id,
                        clean_label,
                        raw_access[:16],
                        runtime.auth_service._hash_token(raw_access),
                        now,
                        None,
                        access_exp,
                        False,
                    ),
                )
                new_rt = f"lfc_rt_{secrets.token_urlsafe(32)}"
                cur.execute(
                    runtime.db._adapt_sql(
                        """
                        INSERT INTO oauth_refresh_tokens (token_hash, client_id, user_id, mcp_token_id, scope, created_at, expires_at, revoked)
                        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                        """
                    ),
                    (_sha256_hex(new_rt), client_id, revoked_user_id, access_id, "mcp", now, now + OAUTH_REFRESH_TTL_SECONDS, False),
                )
                cur.close()

            with runtime.auth_service._session_cache_lock:
                runtime.auth_service._user_invalidated_mono[revoked_user_id] = max(
                    runtime.auth_service._user_invalidated_mono.get(revoked_user_id, 0.0),
                    time.monotonic(),
                )
            with runtime.auth_service._mcp_token_cache_lock:
                stale = [k for k, v in runtime.auth_service._mcp_token_cache.items() if v[1] == revoked_mcp_id]
                for k in stale:
                    runtime.auth_service._mcp_token_cache.pop(k, None)

            return {
                "access_token": raw_access,
                "token_type": "Bearer",
                "expires_in": OAUTH_ACCESS_TTL_SECONDS,
                "refresh_token": new_rt,
                "scope": "mcp",
            }, ""

        try:
            tok_resp, err = await run_in_threadpool(_refresh)
        except AuthError as exc:
            return _oauth_error_response("invalid_grant", exc.message, 400)
        if not tok_resp:
            return _oauth_error_response("invalid_grant", err, 400)
        return JSONResponse(tok_resp, headers=OAUTH_CORS_HEADERS)

    return _oauth_error_response("unsupported_grant_type", f"Unsupported grant_type: {grant_type}", 400)
