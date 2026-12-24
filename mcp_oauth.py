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

OAUTH_CODE_TTL_SECONDS = 300
OAUTH_ACCESS_TTL_SECONDS = 3600
OAUTH_REFRESH_TTL_SECONDS = 30 * 86400
CSRF_TTL_SECONDS = 900
MAX_OAUTH_CLIENTS_KEEP = 5000

OAUTH_CORS_HEADERS = {
    "Access-Control-Allow-Origin": "*",
    "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
    "Access-Control-Allow-Headers": "Authorization, Content-Type, Accept",
    "Access-Control-Max-Age": "600",
    "Cache-Control": "no-store, no-cache, must-revalidate, max-age=0",
    "Pragma": "no-cache",
    "X-Content-Type-Options": "nosniff",
}


def oauth_base_url(app_mod: Any, request: Any) -> str:
    """Computes the exact origin hosting `/mcp` and `/oauth/*` (ignoring Vercel PUBLIC_BASE_URL)."""
    proto = (
        request.headers.get("x-forwarded-proto", "").split(",")[0].strip().lower()
        if getattr(app_mod, "TRUST_PROXY_IP", False)
        else request.url.scheme.lower()
    )
    if proto not in ("http", "https"):
        proto = "https"
    host = request.headers.get("host", "").strip()
    if not host:
        host = request.url.netloc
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
    if not parsed.scheme or not parsed.netloc or parsed.fragment:
        return False
    scheme = parsed.scheme.lower()
    host = (parsed.hostname or "").lower()
    if scheme == "https":
        return bool(host)
    if scheme == "http" and host in ("127.0.0.1", "localhost", "::1"):
        return True
    return False


def _sign_csrf(secret: bytes, payload: dict[str, Any]) -> str:
    raw = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
    p_b64 = base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")
    sig = hmac.new(secret, p_b64.encode("ascii"), hashlib.sha256).digest()
    s_b64 = base64.urlsafe_b64encode(sig).decode("ascii").rstrip("=")
    return f"{p_b64}.{s_b64}"


def _verify_csrf(secret: bytes, token: str) -> dict[str, Any] | None:
    try:
        p_b64, s_b64 = str(token or "").split(".", 1)
        expected = hmac.new(secret, p_b64.encode("ascii"), hashlib.sha256).digest()
        expected_b64 = base64.urlsafe_b64encode(expected).decode("ascii").rstrip("=")
        if not hmac.compare_digest(s_b64, expected_b64):
            return None
        padded = p_b64 + "=" * (-len(p_b64) % 4)
        data = json.loads(base64.urlsafe_b64decode(padded).decode("utf-8"))
        if not isinstance(data, dict) or time.time() >= float(data.get("exp", 0)):
            return None
        return data
    except Exception:
        return None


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


def _auth_secret(app_mod: Any) -> bytes:
    return hashlib.sha256(app_mod.AUTH_SERVICE._master_secret_bytes + b":oauth_csrf").digest()


async def handle_protected_resource_metadata(app_mod: Any, request: Any) -> Response:
    if request.method == "OPTIONS":
        return Response(status_code=204, headers=OAUTH_CORS_HEADERS)
    base = oauth_base_url(app_mod, request)
    return JSONResponse(
        {
            "resource": f"{base}/mcp",
            "authorization_servers": [base],
            "bearer_methods_supported": ["header"],
            "scopes_supported": ["mcp"],
        },
        headers=OAUTH_CORS_HEADERS,
    )


async def handle_authorization_server_metadata(app_mod: Any, request: Any) -> Response:
    if request.method == "OPTIONS":
        return Response(status_code=204, headers=OAUTH_CORS_HEADERS)
    base = oauth_base_url(app_mod, request)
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


async def handle_register(app_mod: Any, request: Any) -> Response:
    if request.method == "OPTIONS":
        return Response(status_code=204, headers=OAUTH_CORS_HEADERS)
    client_ip = app_mod._get_client_ip(request)
    if not app_mod._check_rate_limit(client_ip, "oauth_register", 30, 300.0):
        return _oauth_error_response("slow_down", "Too many client registrations. Try again shortly.", 429)
    if not app_mod.AUTH_SERVICE.is_ready():
        return _oauth_error_response("server_error", "Auth service not configured.", 503)

    try:
        body = await request.json()
    except Exception:
        return _oauth_error_response("invalid_client_metadata", "Expected JSON body.", 400)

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
        app_mod.DB.execute(
            """
            INSERT INTO oauth_clients (client_id, client_name, redirect_uris_json, auth_method, client_secret_hash, created_at)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (client_id, client_name, json.dumps(clean_uris), auth_method, secret_hash, now),
        )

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


def _lookup_client(app_mod: Any, client_id: str) -> dict[str, Any] | None:
    if not client_id:
        return None
    return app_mod.DB.fetchone(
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
    if auth_hdr.lower().startswith("basic "):
        try:
            decoded = base64.b64decode(auth_hdr[6:].strip()).decode("utf-8")
            _, provided = decoded.split(":", 1)
        except Exception:
            return False
    else:
        provided = str(form_data.get("client_secret") or "")
    if not provided or not stored_hash:
        return False
    return hmac.compare_digest(_sha256_hex(provided), stored_hash)


async def handle_authorize(app_mod: Any, request: Any) -> Response:
    if not app_mod.AUTH_SERVICE.is_ready():
        return HTMLResponse("Auth service not configured.", status_code=503)

    if request.method == "GET":
        q = request.query_params
        response_type = str(q.get("response_type") or "")
        client_id = str(q.get("client_id") or "").strip()
        redirect_uri = str(q.get("redirect_uri") or "").strip()
        code_challenge = str(q.get("code_challenge") or "").strip()
        code_challenge_method = str(q.get("code_challenge_method") or "").strip()
        state = str(q.get("state") or "")
        scope = str(q.get("scope") or "mcp").strip() or "mcp"
        resource = str(q.get("resource") or "").strip()

        client_row = await run_in_threadpool(_lookup_client, app_mod, client_id)
        if not client_row:
            return HTMLResponse("Unknown OAuth client_id.", status_code=400)
        allowed_uris = _parse_redirect_uris(client_row["redirect_uris_json"])
        if not redirect_uri or redirect_uri not in allowed_uris:
            return HTMLResponse("Invalid or unregistered redirect_uri.", status_code=400)
        if response_type != "code":
            return RedirectResponse(_append_query_params(redirect_uri, {"error": "unsupported_response_type", "state": state}), status_code=302)
        if not code_challenge or code_challenge_method != "S256":
            return RedirectResponse(_append_query_params(redirect_uri, {"error": "invalid_request", "error_description": "PKCE S256 required", "state": state}), status_code=302)

        parsed_ru = urllib.parse.urlparse(redirect_uri)
        redirect_origin = f"{parsed_ru.scheme}://{parsed_ru.netloc}"
        csrf = _sign_csrf(
            _auth_secret(app_mod),
            {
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
        return _render_authorize_html(
            client_name=client_row["client_name"],
            redirect_host=parsed_ru.netloc,
            csrf_token=csrf,
            redirect_origin=redirect_origin,
        )

    # POST consent submission
    client_ip = app_mod._get_client_ip(request)
    if not app_mod._check_rate_limit(client_ip, "oauth_authorize", 20, 300.0):
        return HTMLResponse("Too many authorization attempts. Please wait a few minutes.", status_code=429)

    form = await request.form()
    csrf_tok = str(form.get("csrf") or "")
    ctx = _verify_csrf(_auth_secret(app_mod), csrf_tok)
    if not ctx:
        return HTMLResponse("Authorization session expired. Close this window and retry from the AI app.", status_code=400)

    redirect_uri = str(ctx["redirect_uri"])
    state = str(ctx.get("state") or "")
    parsed_ru = urllib.parse.urlparse(redirect_uri)
    redirect_origin = f"{parsed_ru.scheme}://{parsed_ru.netloc}"
    action = str(form.get("action") or "approve")
    if action == "deny":
        return RedirectResponse(_append_query_params(redirect_uri, {"error": "access_denied", "state": state}), status_code=302)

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

    try:
        user_obj, _session_tok = await run_in_threadpool(app_mod.AUTH_SERVICE.authenticate_login, email, password)
    except AuthError as exc:
        return _render_authorize_html(
            client_name=ctx["client_name"],
            redirect_host=parsed_ru.netloc,
            csrf_token=csrf_tok,
            error_msg=exc.message,
            prefill_email=email,
            redirect_origin=redirect_origin,
        )

    raw_code = f"lfc_code_{secrets.token_urlsafe(32)}"
    code_hash = _sha256_hex(raw_code)
    now = time.time()

    def _save_code() -> None:
        app_mod.DB.execute("DELETE FROM oauth_codes WHERE expires_at <= ?", (now,))
        app_mod.DB.execute(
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
    return RedirectResponse(
        _append_query_params(redirect_uri, {"code": raw_code, "state": state}),
        status_code=302,
    )


async def handle_token(app_mod: Any, request: Any) -> Response:
    if request.method == "OPTIONS":
        return Response(status_code=204, headers=OAUTH_CORS_HEADERS)
    client_ip = app_mod._get_client_ip(request)
    if not app_mod._check_rate_limit(client_ip, "oauth_token", 60, 300.0):
        return _oauth_error_response("slow_down", "Too many token requests.", 429)
    if not app_mod.AUTH_SERVICE.is_ready():
        return _oauth_error_response("server_error", "Auth service not configured.", 503)

    ctype = request.headers.get("content-type", "").lower()
    if "application/json" in ctype:
        try:
            body = await request.json()
            params = {str(k): str(v) for k, v in body.items()} if isinstance(body, dict) else {}
        except Exception:
            return _oauth_error_response("invalid_request", "Invalid JSON body.", 400)
    else:
        form = await request.form()
        params = {str(k): str(v) for k, v in form.items()}

    grant_type = params.get("grant_type", "").strip()
    client_id = params.get("client_id", "").strip()
    auth_hdr = request.headers.get("authorization", "").strip()
    if not client_id and auth_hdr.lower().startswith("basic "):
        try:
            decoded = base64.b64decode(auth_hdr[6:].strip()).decode("utf-8")
            client_id = decoded.split(":", 1)[0]
        except Exception:
            return _oauth_error_response("invalid_client", "Invalid Basic authorization header.", 401)

    client_row = await run_in_threadpool(_lookup_client, app_mod, client_id)
    if not client_row or not _verify_client_secret(client_row, request, params):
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
            row = app_mod.DB.fetchone(
                """
                SELECT code_hash, client_id, user_id, redirect_uri, code_challenge, scope, expires_at, used
                FROM oauth_codes WHERE code_hash = ? LIMIT 1
                """,
                (code_hash,),
            )
            if not row:
                return None, "Invalid authorization code."
            if bool(row.get("used")) or float(row["expires_at"]) <= now:
                return None, "Authorization code expired or already used."
            if row["client_id"] != client_id:
                return None, "Authorization code client mismatch."
            if redirect_uri and row["redirect_uri"] != redirect_uri:
                return None, "redirect_uri mismatch."
            if not re.match(r"^[A-Za-z0-9\-._~]{43,128}$", code_verifier):
                return None, "Invalid PKCE code_verifier."
            if not hmac.compare_digest(_pkce_s256_challenge(code_verifier), str(row["code_challenge"])):
                return None, "PKCE verification failed."
            app_mod.DB.execute("UPDATE oauth_codes SET used = ? WHERE code_hash = ?", (True, code_hash))

            label = f"OAuth: {client_row['client_name']}"[:64]
            mcp_tok = app_mod.AUTH_SERVICE.create_mcp_token(row["user_id"], label=label)
            raw_rt = f"lfc_rt_{secrets.token_urlsafe(32)}"
            app_mod.DB.execute(
                """
                INSERT INTO oauth_refresh_tokens (token_hash, client_id, user_id, mcp_token_id, scope, created_at, expires_at, revoked)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (_sha256_hex(raw_rt), client_id, row["user_id"], mcp_tok["id"], "mcp", now, now + OAUTH_REFRESH_TTL_SECONDS, False),
            )
            return {
                "access_token": mcp_tok["token"],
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
            row = app_mod.DB.fetchone(
                """
                SELECT r.token_hash, r.client_id, r.user_id, r.mcp_token_id, r.expires_at, r.revoked,
                       m.revoked AS mcp_revoked
                FROM oauth_refresh_tokens r
                JOIN mcp_tokens m ON m.id = r.mcp_token_id
                WHERE r.token_hash = ?
                LIMIT 1
                """,
                (rt_hash,),
            )
            if not row or bool(row.get("revoked")) or bool(row.get("mcp_revoked")) or float(row["expires_at"]) <= now:
                return None, "Refresh token invalid, expired, or revoked."
            if row["client_id"] != client_id:
                return None, "Refresh token client mismatch."

            app_mod.DB.execute("UPDATE oauth_refresh_tokens SET revoked = ? WHERE token_hash = ?", (True, rt_hash))
            app_mod.AUTH_SERVICE.revoke_mcp_token(row["user_id"], row["mcp_token_id"])
            label = f"OAuth: {client_row['client_name']}"[:64]
            new_tok = app_mod.AUTH_SERVICE.create_mcp_token(row["user_id"], label=label)
            new_rt = f"lfc_rt_{secrets.token_urlsafe(32)}"
            app_mod.DB.execute(
                """
                INSERT INTO oauth_refresh_tokens (token_hash, client_id, user_id, mcp_token_id, scope, created_at, expires_at, revoked)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (_sha256_hex(new_rt), client_id, row["user_id"], new_tok["id"], "mcp", now, now + OAUTH_REFRESH_TTL_SECONDS, False),
            )
            return {
                "access_token": new_tok["token"],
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
