from __future__ import annotations

from starlette.concurrency import run_in_threadpool
from starlette.responses import JSONResponse

import mcp_oauth
import remote_mcp
from auth_service import AuthError
from lfc_core.config import runtime
from lfc_core.security import check_rate_limit, get_authenticated_user, get_base_url, get_client_ip


async def api_mcp_list_tokens(request):
    user = await run_in_threadpool(get_authenticated_user, request)
    if not user:
        return JSONResponse({"error": "Sign in required."}, status_code=401)
    try:
        tokens = await run_in_threadpool(runtime.auth_service.list_mcp_tokens, user["id"])
        mcp_url = f"{get_base_url(request).rstrip('/')}/mcp"
        if "vercel.app" in mcp_url.lower():
            mcp_url = "https://file-lock-json-sg.onrender.com/mcp"
        return JSONResponse({"mcp_url": mcp_url, "tokens": tokens})
    except AuthError as exc:
        return JSONResponse({"error": exc.message, "code": exc.code}, status_code=exc.status_code)


async def api_mcp_create_token(request):
    user = await run_in_threadpool(get_authenticated_user, request)
    if not user:
        return JSONResponse({"error": "Sign in required."}, status_code=401)
    client_ip = get_client_ip(request)
    if not check_rate_limit(client_ip, "mcp_token_create", 20, 300.0):
        return JSONResponse({"error": "Too many token requests. Please wait a moment."}, status_code=429)
    try:
        body = await request.json()
        if not isinstance(body, dict):
            return JSONResponse({"error": "JSON object expected."}, status_code=400)
        raw_label = body.get("label")
        label = "MCP Client" if raw_label is None else str(raw_label)
        tok = await run_in_threadpool(runtime.auth_service.create_mcp_token, user["id"], label)
        return JSONResponse(tok)
    except AuthError as exc:
        return JSONResponse({"error": exc.message, "code": exc.code}, status_code=exc.status_code)
    except Exception as exc:
        return JSONResponse({"error": f"Could not create MCP token: {exc}"}, status_code=400)


async def api_mcp_revoke_token(request):
    user = await run_in_threadpool(get_authenticated_user, request)
    if not user:
        return JSONResponse({"error": "Sign in required."}, status_code=401)
    token_id = request.path_params["token_id"]
    revoked = await run_in_threadpool(runtime.auth_service.revoke_mcp_token, user["id"], token_id)
    if not revoked:
        return JSONResponse({"error": "MCP token not found."}, status_code=404)
    return JSONResponse({"revoked": True})


async def api_mcp_endpoint(request):
    return await remote_mcp.handle_mcp_request(request)


async def api_mcp_ticket_upload(request):
    return await remote_mcp.handle_mcp_ticket_upload(request)


async def api_mcp_export_download(request):
    return await remote_mcp.handle_mcp_export_download(request)


async def oauth_protected_resource_metadata(request):
    return await mcp_oauth.handle_protected_resource_metadata(request)


async def oauth_authorization_server_metadata(request):
    return await mcp_oauth.handle_authorization_server_metadata(request)


async def oauth_register_endpoint(request):
    return await mcp_oauth.handle_register(request)


async def oauth_authorize_endpoint(request):
    return await mcp_oauth.handle_authorize(request)


async def oauth_token_endpoint(request):
    return await mcp_oauth.handle_token(request)
