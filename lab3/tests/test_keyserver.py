import pytest

from keyserver.app import create_app

REC = {"client_id": "giim2444-1", "url": "https://x", "pubkey": {"n": "AQAB", "e": "AQAB"}}


@pytest.fixture
def client():
    app = create_app()
    app.config.update(TESTING=True)
    return app.test_client()


def test_register_ok_and_lookup(client):
    assert client.post("/register", json=REC).status_code == 200
    assert client.post("/register", json=REC).get_json() == {"status": "ok"}
    r = client.get("/lookup/giim2444-1")
    assert r.status_code == 200
    body = r.get_json()
    assert body["url"] == "https://x" and body["pubkey"]["n"] == "AQAB"


def test_overwrite(client):
    client.post("/register", json=REC)
    client.post("/register", json={**REC, "url": "https://y"})
    assert client.get("/lookup/giim2444-1").get_json()["url"] == "https://y"


def test_lookup_unknown_404(client):
    r = client.get("/lookup/zzam9999-9")
    assert r.status_code == 404 and r.get_json()["error"] == "not found"


def test_register_bad_client_id_400(client):
    assert client.post("/register", json={**REC, "client_id": "BAD!!"}).status_code == 400


def test_register_missing_field_400(client):
    assert client.post("/register", json={"client_id": "giim2444-1"}).status_code == 400


def test_register_not_json_400(client):
    r = client.post("/register", data="notjson", content_type="application/json")
    assert r.status_code == 400


def test_log_endpoint(client):
    client.post("/register", json=REC)
    r = client.get("/log")
    assert r.status_code == 200 and r.mimetype == "text/plain"
    assert "giim2444-1" in r.get_data(as_text=True)
