from __future__ import annotations

import asyncio
import hmac
import json
import time
import urllib.parse
from pathlib import Path

from starlette.concurrency import run_in_threadpool
from starlette.responses import JSONResponse, PlainTextResponse, RedirectResponse, Response
from starlette.websockets import WebSocket, WebSocketDisconnect

import ai_sorter
from lfc_core.config import runtime
from lfc_core.security import (
    extract_hostname,
    get_client_ip,
    is_https_request,
    is_same_or_allowed_origin,
)

_STATIC_HTML_CACHE: dict[tuple[str, int, str], bytes] = {}
_STATIC_FILE_CACHE: dict[Path, tuple[int, bytes]] = {}


def get_home_html_bytes() -> bytes:
    index_path = runtime.static_dir / "index.html"
    mtime_ns = index_path.stat().st_mtime_ns
    gsv = runtime.google_site_verification
    cache_key = ("index.html", mtime_ns, gsv)
    cached = _STATIC_HTML_CACHE.get(cache_key)
    if cached is not None:
        return cached
    raw_txt = index_path.read_text(encoding="utf-8")
    if gsv and 'name="google-site-verification"' not in raw_txt:
        meta_tag = f'  <meta name="google-site-verification" content="{gsv}" />\n</head>'
        raw_txt = raw_txt.replace("</head>", meta_tag, 1)
    data = raw_txt.encode("utf-8")
    _STATIC_HTML_CACHE.clear()
    _STATIC_HTML_CACHE[cache_key] = data
    return data


def get_cached_app_file_bytes(rel_name: str) -> bytes | None:
    fpath = runtime.app_dir / rel_name
    if not fpath.is_file():
        return None
    mtime_ns = fpath.stat().st_mtime_ns
    cached = _STATIC_FILE_CACHE.get(fpath)
    if cached is not None and cached[0] == mtime_ns:
        return cached[1]
    data = fpath.read_bytes()
    _STATIC_FILE_CACHE[fpath] = (mtime_ns, data)
    return data


async def ws_ticket(websocket: WebSocket):
    host_hdr = websocket.headers.get("host", "")
    hostname = extract_hostname(host_hdr)
    if hostname not in runtime.allowed_hostnames:
        await websocket.close(code=1008)
        return

    origin = websocket.headers.get("origin", "").strip()
    if origin and not is_same_or_allowed_origin(origin, host_hdr):
        await websocket.close(code=1008)
        return

    await websocket.accept()
    sid = ""
    ws_authed = False
    try:
        raw_auth = await asyncio.wait_for(websocket.receive_text(), timeout=10.0)
        auth = json.loads(raw_auth)
        if not isinstance(auth, dict):
            await websocket.close(code=1008)
            return
        sid = str(auth.get("session_id", "")).strip()
        tok = str(auth.get("session_token", "")).strip()
        if not sid or not tok:
            await websocket.close(code=1008)
            return

        client_ip = get_client_ip(websocket)
        should_close_unauth = False
        with runtime.sessions_lock:
            sess = runtime.sessions.get(sid)
            ip_ok = (not runtime.strict_ip_binding) or (sess is not None and sess["ip"] == client_ip)
            if not sess or sess.get("wiped") or not hmac.compare_digest(sess["token"], tok) or not ip_ok:
                should_close_unauth = True
            else:
                sess["ws_count"] = int(sess.get("ws_count", 0)) + 1
                sess["ws_connected"] = True
                sess["ws_disconnected_at"] = None
                sess["last_seen"] = time.time()
                ws_authed = True
        if should_close_unauth:
            await websocket.close(code=1008)
            return

        await websocket.send_json({"type": "ticket_live", "ticket_id": sid, "status": "LIVE"})

        while True:
            try:
                msg_raw = await asyncio.wait_for(websocket.receive_text(), timeout=25.0)
                should_close_wiped = False
                with runtime.sessions_lock:
                    sess_cur = runtime.sessions.get(sid)
                    if not sess_cur or sess_cur.get("wiped"):
                        should_close_wiped = True
                    else:
                        sess_cur["last_seen"] = time.time()
                if should_close_wiped:
                    await websocket.close(code=1000)
                    return
                is_ping = msg_raw.strip().lower() == "ping"
                if not is_ping and msg_raw.lstrip().startswith("{"):
                    try:
                        parsed_msg = json.loads(msg_raw)
                        is_ping = isinstance(parsed_msg, dict) and str(parsed_msg.get("type", "")).lower() == "ping"
                    except Exception:
                        is_ping = False
                if is_ping:
                    await websocket.send_json({"type": "pong", "ticket_id": sid, "status": "LIVE"})
            except asyncio.TimeoutError:
                should_close_wiped = False
                with runtime.sessions_lock:
                    sess_cur = runtime.sessions.get(sid)
                    if not sess_cur or sess_cur.get("wiped"):
                        should_close_wiped = True
                if should_close_wiped:
                    await websocket.close(code=1000)
                    return
                await websocket.send_json({"type": "ping", "ticket_id": sid, "status": "LIVE"})
    except (WebSocketDisconnect, Exception):
        pass
    finally:
        if ws_authed and sid:
            with runtime.sessions_lock:
                sess_end = runtime.sessions.get(sid)
                if sess_end and not sess_end.get("wiped"):
                    new_cnt = max(0, int(sess_end.get("ws_count", 1)) - 1)
                    sess_end["ws_count"] = new_cnt
                    if new_cnt == 0:
                        sess_end["ws_connected"] = False
                        sess_end["ws_disconnected_at"] = time.time()


async def home(request):
    html_bytes = await run_in_threadpool(get_home_html_bytes)
    return Response(content=html_bytes, media_type="text/html; charset=utf-8")


async def verify_email_redirect(request):
    token = request.query_params.get("token", "").strip()
    if not token:
        return RedirectResponse(url="/", status_code=302)
    return RedirectResponse(url=f"/?verify_token={urllib.parse.quote(token, safe='')}", status_code=302)


async def reset_password_redirect(request):
    token = request.query_params.get("token", "").strip()
    if not token:
        return RedirectResponse(url="/", status_code=302)
    return RedirectResponse(url=f"/?reset_token={urllib.parse.quote(token, safe='')}", status_code=302)


async def healthz(request):
    return JSONResponse({"status": "ok"})


async def robots_txt(request):
    host_hdr = request.headers.get("host", "127.0.0.1:8765").strip()
    scheme = "https" if is_https_request(request) else "http"
    body = f"User-agent: *\nAllow: /\nDisallow: /api/\nSitemap: {scheme}://{host_hdr}/sitemap.xml\n"
    return PlainTextResponse(body)


async def sitemap_xml(request):
    host_hdr = request.headers.get("host", "127.0.0.1:8765").strip()
    scheme = "https" if is_https_request(request) else "http"
    xml = (
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n'
        f"  <url><loc>{scheme}://{host_hdr}/</loc><changefreq>weekly</changefreq><priority>1.0</priority></url>\n"
        "</urlset>\n"
    )
    return Response(content=xml, media_type="application/xml")


async def health(request):
    return JSONResponse({
        "status": "ok",
        "offline": True,
        "internet_required": False,
        "privacy": "RAM-only ephemeral AES-256-GCM vaults; auto-wiped when tab closes",
        "word_com_available": runtime.has_win32_word,
        "auth_ready": runtime.auth_service.is_ready(),
        "vault_ready": runtime.vault_service.is_ready(),
        "vault_storage": runtime.vault_service.storage.info(),
        "ai_engine": runtime.auth_service and ai_sorter.ai_engine_info(),
        "email_ready": runtime.email_service.is_configured(),
        "email_provider": runtime.email_service.active_provider(),
        "storage_mode": runtime.db.backend,
    })
