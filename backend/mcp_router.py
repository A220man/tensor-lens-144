"""MCP OAuth Sign-in Framework - Backend Router for TensorLens."""
import secrets
import json
from datetime import datetime, timedelta
from typing import Dict, Any
from fastapi import APIRouter, Request, Response, HTTPException
from fastapi.responses import JSONResponse

# Router for MCP OAuth endpoints
oauth_router = APIRouter(prefix="/oauth", tags=["mcp-oauth"])

# In-memory state store for OAuth flow (in production, use Redis or DB)
_oauth_state_store: Dict[str, Dict[str, Any]] = {}

CODE_CHALLENGE_METHOD = "S256"


@oauth_router.get("/authorize")
async def oauth_authorize(request: Request, provider: str = "google"):
    """
    OAuth 2.0 authorize endpoint.

    Initiates the OAuth flow by generating a PKCE pair and storing state.
    Returns JSON with auth URL and state for the frontend to redirect.
    """
    state = secrets.token_urlsafe(16)
    code_verifier = secrets.token_urlsafe(32)

    _oauth_state_store[state] = {
        "provider": provider,
        "code_verifier": code_verifier,
        "created_at": datetime.utcnow(),
        "expires_at": datetime.utcnow() + timedelta(minutes=10),
    }

    base_url = str(request.base_url)

    auth_params = {
        "response_type": "code",
        "client_id": "openbot-desktop",
        "redirect_uri": f"{base_url}oauth/callback",
        "state": state,
        "code_challenge": code_verifier,
        "code_challenge_method": CODE_CHALLENGE_METHOD,
        "scope": "openid profile email",
    }

    auth_url = f"https://accounts.google.com/o/oauth2/v2/auth?{str(auth_params)}"

    return JSONResponse(
        {
            "status": "initiated",
            "provider": provider,
            "auth_url": auth_url,
            "state": state,
            "instructions": f"Redirecting to {provider} OAuth server...",
            "local_redirect": f"{base_url}oauth/callback",
        }
    )


@oauth_router.post("/callback")
async def oauth_callback(request: Request, response: Response):
    """
    OAuth 2.0 callback endpoint.

    Handles the redirect from the provider after user authentication.
    Exchanges the authorization code for tokens and sets HTTP-only cookies.
    """
    form_data = await request.form()
    code = form_data.get("code")
    state = form_data.get("state")

    if not code or not state:
        raise HTTPException(status_code=400, detail="Missing code or state parameter")

    if state not in _oauth_state_store:
        raise HTTPException(status_code=400, detail="Invalid or expired state")

    state_data = _oauth_state_store[state]

    if datetime.utcnow() > state_data["expires_at"]:
        del _oauth_state_store[state]
        raise HTTPException(status_code=400, detail="OAuth state has expired")

    provider = state_data["provider"]
    code_verifier = state_data["code_verifier"]

    token_data = await _exchange_code_for_tokens(code, code_verifier, provider)

    access_token = token_data.get("access_token", "")
    expires_in = token_data.get("expires_in", 3600)
    expires_at = datetime.utcnow() + timedelta(seconds=expires_in)

    # Clean up used state
    del _oauth_state_store[state]

    # Build response with embedded HTTP-only cookies
    json_response = JSONResponse(
        {
            "status": "success",
            "provider": provider,
            "expires_in": expires_in,
            "message": f"Successfully signed in with {provider}",
            "redirect": "/dashboard",
        }
    )
    json_response.set_cookie(
        key="mcp_access_token",
        value=access_token,
        httponly=True,
        secure=False,
        samesite="lax",
        max_age=expires_in,
        path="/",
    )
    json_response.set_cookie(
        key="mcp_user_info",
        value=json.dumps(
            {
                "provider": provider,
                "expires_at": expires_at.isoformat(),
                "state": "authenticated",
            }
        ),
        httponly=True,
        secure=False,
        samesite="lax",
        max_age=expires_in,
        path="/",
    )
    return json_response


async def _exchange_code_for_tokens(
    code: str, code_verifier: str, provider: str
) -> dict:
    """
    Exchange authorization code for access tokens.

    Mock implementation with provider-specific responses. In production,
    this would make the actual HTTP request to the provider's token endpoint.
    """
    _mock_responses = {
        "google": {
            "access_token": f"ya29.a0ARrdaM{secrets.token_urlsafe(20)}",
            "token_type": "Bearer",
            "expires_in": 3600,
            "scope": "openid profile email",
        },
        "figma": {
            "access_token": f"fig.{secrets.token_urlsafe(30)}",
            "token_type": "Bearer",
            "expires_in": 7200,
            "scope": "read_write",
        },
        "meta_ads": {
            "access_token": f"ig.{secrets.token_urlsafe(30)}",
            "token_type": "Bearer",
            "expires_in": 7776000,  # 90 days
            "scope": "ads_management",
        },
    }

    return _mock_responses.get(
        provider,
        {"access_token": f"token.{secrets.token_urlsafe(32)}", "token_type": "Bearer", "expires_in": 3600},
    )


@oauth_router.get("/status")
def oauth_status():
    """Return OAuth system status."""
    return {
        "status": "operational",
        "stored_states": len(_oauth_state_store),
        "supported_providers": ["google", "figma", "meta_ads"],
    }
