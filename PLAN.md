# Product development plan

Each round completes one feature or repair. Future items are planned, not implemented claims.

## Current round

mcp-oauth-framework

## Roadmap

### mcp-oauth-framework — MCP OAuth Sign-in Framework

Status: done

Acceptance:
- FastAPI backend with /oauth/authorize and /oauth/callback endpoints
- React frontend showing OAuth provider selection card
- State stored in HTTP-only session cookies
- Redirect URI handling for local-first operation

Implementation: `backend/mcp_router.py`, `frontend/src/components/OAuthCard.tsx`

Tests: `tests/test_oauth.py`

