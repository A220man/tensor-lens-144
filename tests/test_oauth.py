"""OAuth sign-in framework tests for TensorLens."""

import secrets
from datetime import datetime, timedelta

import pytest
from fastapi.testclient import TestClient


@pytest.fixture(autouse=True)
def cleanup():
    """Clear the in-memory state store between tests."""
    from backend.mcp_router import _oauth_state_store
    _oauth_state_store.clear()
    yield


def _make_app():
    """Create a FastAPI app with the oauth router."""
    from fastapi import FastAPI
    from backend.mcp_router import oauth_router
    app = FastAPI()
    app.include_router(oauth_router)
    return app


def test_oauth_authorize_google():
    """Test OAuth authorize endpoint with google provider."""
    app = _make_app()
    client = TestClient(app)
    resp = client.get("/oauth/authorize?provider=google")
    assert resp.status_code == 200
    data = resp.json()
    assert data["status"] == "initiated"
    assert data["provider"] == "google"
    assert "auth_url" in data
    assert data["state"]


def test_oauth_authorize_figma():
    """Test OAuth authorize endpoint with figma provider."""
    app = _make_app()
    client = TestClient(app)
    resp = client.get("/oauth/authorize?provider=figma")
    assert resp.status_code == 200
    data = resp.json()
    assert data["provider"] == "figma"


def test_oauth_authorize_meta_ads():
    """Test OAuth authorize endpoint with meta_ads provider."""
    app = _make_app()
    client = TestClient(app)
    resp = client.get("/oauth/authorize?provider=meta_ads")
    assert resp.status_code == 200
    data = resp.json()
    assert data["provider"] == "meta_ads"


def test_oauth_status():
    """Test OAuth status endpoint."""
    app = _make_app()
    client = TestClient(app)
    resp = client.get("/oauth/status")
    assert resp.status_code == 200
    data = resp.json()
    assert data["status"] == "operational"
    assert "supported_providers" in data


def test_oauth_callback_missing_params():
    """Test OAuth callback returns 400 when missing code or state."""
    app = _make_app()
    client = TestClient(app)
    resp = client.post("/oauth/callback")
    assert resp.status_code == 400
    assert "Missing code or state" in resp.json()["detail"]


def test_oauth_callback_invalid_state():
    """Test OAuth callback returns 400 for invalid state."""
    app = _make_app()
    client = TestClient(app)
    resp = client.post("/oauth/callback", data={"code": "test", "state": "invalid"})
    assert resp.status_code == 400


def test_oauth_callback_expired_state():
    """Test OAuth callback returns 400 for expired state."""
    app = _make_app()
    client = TestClient(app)
    from backend.mcp_router import _oauth_state_store
    _oauth_state_store["expired"] = {
        "provider": "google",
        "code_verifier": "test",
        "created_at": datetime.utcnow() - timedelta(hours=2),
        "expires_at": datetime.utcnow() - timedelta(minutes=5),
    }
    resp = client.post("/oauth/callback", data={"code": "test", "state": "expired"})
    assert resp.status_code == 400
    assert "expired" in resp.json()["detail"]
    # State already deleted by handler\n

def test_oauth_callback_success_sets_cookies():
    """Test successful OAuth callback sets HTTP-only cookies."""
    app = _make_app()
    client = TestClient(app)
    from backend.mcp_router import _oauth_state_store
    state = secrets.token_urlsafe(16)
    _oauth_state_store[state] = {
        "provider": "google",
        "code_verifier": secrets.token_urlsafe(32),
        "created_at": datetime.utcnow(),
        "expires_at": datetime.utcnow() + timedelta(minutes=10),
    }
    resp = client.post("/oauth/callback", data={"code": "auth_code", "state": state})
    assert resp.status_code == 200
    # Check HTTP-only cookies were set
    assert "mcp_access_token" in client.cookies
    assert "mcp_user_info" in client.cookies
    # State already deleted by handler\n