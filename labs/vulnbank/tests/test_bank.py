import pytest
from fastapi.testclient import TestClient

from app import auth
from app.main import create_app

BASE = "http://127.0.0.1:8001"
ACTION = {"X-VulnBank-Action": "session"}


@pytest.fixture
def app():
    return create_app()


@pytest.fixture
def client(app):
    with TestClient(app, base_url=BASE) as browser:
        yield browser


def login(client, user, password=None):
    return client.post(
        "/api/session",
        headers=ACTION,
        json={"username": user, "password": password or f"vulnbank-{user}-demo"},
    )


def test_public_page_and_private_routes(client):
    assert '<html lang="ko">' in client.get("/login").text
    redirect = client.get("/", follow_redirects=False)
    assert redirect.status_code == 307
    assert redirect.headers["location"] == "/login"
    for path in ("/api/profile", "/api/accounts", "/api/accounts/a1", "/api/transactions",
                 "/api/admin/users", "/api/admin/stats"):
        result = client.get(path)
        assert result.status_code == 401
        assert result.json()["error"]["message"]


def test_login_failure_and_request_policy(client):
    assert login(client, "alice", "incorrect").status_code == 401
    assert not client.cookies
    assert client.post("/api/session", json={"username": "alice", "password": "invalid"}).status_code == 403
    assert client.delete("/api/session", headers={**ACTION, "Origin": "http://example.invalid"}).status_code == 403
    assert client.post("/api/session", headers=ACTION, json={}).status_code == 422
    assert client.get("/login", headers={"Host": "example.invalid"}).status_code == 400


def test_isolated_sessions_and_account_permissions(app, client):
    alice = login(client, "alice")
    assert alice.status_code == 200
    assert "HttpOnly" in alice.headers["set-cookie"]
    assert "SameSite=strict" in alice.headers["set-cookie"]
    with TestClient(app, base_url=BASE) as bob:
        assert login(bob, "bob").status_code == 200
        assert client.get("/api/profile").json()["data"]["name"] == "주보안"
        assert bob.get("/api/profile").json()["data"]["name"] == "김철수"
        assert {a["id"] for a in client.get("/api/accounts").json()["data"]} == {"a1", "a2"}
        assert {a["id"] for a in bob.get("/api/accounts").json()["data"]} == {"b1"}
        assert client.get("/api/accounts/a1").json()["data"]["owner_name"] == "주보안"
        assert bob.get("/api/accounts/b1").status_code == 200
        assert client.get("/api/accounts/b1").status_code == 404
        assert bob.get("/api/transactions", params={"account_id": "a1"}).status_code == 404
        assert {row["account_id"] for row in bob.get("/api/transactions").json()["data"]} == {"b1"}
        assert len(client.get("/api/transactions", params={"account_id": "a1"}).json()["data"]) == 2
        previous_token = client.cookies.get(auth.COOKIE_NAME)
        assert client.delete("/api/session", headers=ACTION).json() == {"data": None}
        assert not client.cookies
        with TestClient(app, base_url=BASE) as stale:
            stale.cookies.set(auth.COOKIE_NAME, previous_token)
            assert stale.get("/api/profile").status_code == 401
        assert bob.get("/api/profile").status_code == 200


def test_admin_boundaries(client):
    assert login(client, "alice").status_code == 200
    assert client.get("/admin").status_code == 403
    for path in ("/api/admin/users", "/api/admin/stats"):
        assert client.get(path).status_code == 403
    assert login(client, "admin").status_code == 200
    assert client.get("/admin").status_code == 200
    users = client.get("/api/admin/users").json()["data"]
    assert {row["id"]: row["account_count"] for row in users} == {"alice": 2, "bob": 1, "admin": 0}
    assert client.get("/api/admin/stats").json()["data"]["account_count"] == 3
    assert client.get("/api/accounts").json() == {"data": []}
    assert client.get("/api/accounts/a1").status_code == 404


def test_expired_session(client, monkeypatch):
    monkeypatch.setattr(auth, "monotonic", lambda: 100)
    assert login(client, "alice").status_code == 200
    cookie = client.cookies.get(auth.COOKIE_NAME)
    monkeypatch.setattr(auth, "monotonic", lambda: 100 + auth.SESSION_SECONDS)
    response = client.get("/api/profile")
    assert response.status_code == 401
    assert "만료" in response.json()["error"]["message"]
    assert auth.session_key(cookie) not in client.app.state.sessions.entries
    assert client.get("/", follow_redirects=False).headers["location"] == "/login"
