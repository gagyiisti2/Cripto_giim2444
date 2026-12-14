import pytest

import common.httpio as httpio
from common.envelope import make_envelope, encode_hello
from common.algorithms import AES128_CBC_SF


@pytest.fixture
def app_client(monkeypatch):
    monkeypatch.setenv("CLIENT_ID", "giim2444-1")
    monkeypatch.setenv("PUBLIC_URL", "http://localhost:8001")
    monkeypatch.setenv("KEYSERVER_URL", "http://ks")
    monkeypatch.setenv("CONTROL_TOKEN", "secret")
    monkeypatch.delenv("ALGORITHMS", raising=False)
    # halozat kikapcsolva
    monkeypatch.setattr(httpio, "register", lambda *a, **k: None)
    monkeypatch.setattr(httpio, "lookup", lambda *a, **k: None)
    monkeypatch.setattr(httpio, "post_inbox", lambda *a, **k: None)
    from client.app import create_app
    app = create_app()
    app.config.update(TESTING=True)
    return app.test_client()


def test_inbox_returns_202(app_client):
    env = make_envelope("hello", "xyam0321-2", "giim2444-1", "00" * 8,
                        encode_hello([AES128_CBC_SF]))
    r = app_client.post("/inbox", json=env)
    assert r.status_code == 202 and r.get_json()["status"] == "accepted"


def test_inbox_ignores_unknown_field(app_client):
    env = make_envelope("bye", "xyam0321-2", "giim2444-1", "00" * 8, b"")
    env["junk"] = 1
    assert app_client.post("/inbox", json=env).status_code == 202


def test_inbox_bad_envelope_400(app_client):
    assert app_client.post("/inbox", json={"type": "hello"}).status_code == 400


def test_control_requires_token(app_client):
    assert app_client.post("/control/start", json={"peer": "xyam0321-2"}).status_code == 401


def test_control_start_with_token(app_client):
    r = app_client.post("/control/start", json={"peer": "xyam0321-2"},
                        headers={"X-Control-Token": "secret"})
    assert r.status_code == 200


def test_control_start_missing_peer_400(app_client):
    r = app_client.post("/control/start", json={}, headers={"X-Control-Token": "secret"})
    assert r.status_code == 400


def test_log_requires_token(app_client):
    assert app_client.get("/log").status_code == 401
    r = app_client.get("/log", headers={"X-Control-Token": "secret"})
    assert r.status_code == 200 and r.mimetype == "text/plain"


def test_configure_with_token(app_client):
    r = app_client.post("/control/configure", json={"keyserver": "http://ks2"},
                        headers={"X-Control-Token": "secret"})
    assert r.status_code == 200
