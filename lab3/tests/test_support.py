from common.logbook import LogBook
import common.httpio as h


def test_logbook_records_and_formats():
    lb = LogBook("giim2444-1")
    lb.event("sess123", "hello sent")
    lb.event(None, "startup")
    lines = lb.text().splitlines()
    assert len(lines) == 2
    assert "giim2444-1" in lines[0] and "sess123" in lines[0] and "hello sent" in lines[0]
    assert "startup" in lines[1]


def test_httpio_lookup_200_and_404(monkeypatch):
    class Resp:
        def __init__(self, code, data=None):
            self.status_code = code
            self._d = data

        def json(self):
            return self._d

    def fake_get(url, timeout=None):
        if url.endswith("/lookup/a-1"):
            return Resp(200, {"client_id": "a-1", "url": "http://a"})
        return Resp(404, {"error": "not found"})

    monkeypatch.setattr(h.requests, "get", fake_get)
    assert h.lookup("http://ks", "a-1")["url"] == "http://a"
    assert h.lookup("http://ks", "zzz-9") is None


def test_httpio_register_and_inbox(monkeypatch):
    calls = []

    class Resp:
        status_code = 200

    def fake_post(url, json=None, timeout=None):
        calls.append((url, json))
        return Resp()

    monkeypatch.setattr(h.requests, "post", fake_post)
    h.register("http://ks/", "a-1", "http://a", {"n": "..", "e": "AQAB"})
    h.post_inbox("http://b", {"type": "bye"})
    assert calls[0][0] == "http://ks/register"
    assert calls[0][1]["pubkey"] == {"n": "..", "e": "AQAB"}
    assert calls[1][0] == "http://b/inbox" and calls[1][1]["type"] == "bye"


def test_normalize_base():
    from common.httpio import normalize_base
    assert normalize_base("ks.onrender.com") == "https://ks.onrender.com"
    assert normalize_base("https://ks.onrender.com/") == "https://ks.onrender.com"
    assert normalize_base("http://127.0.0.1:8000") == "http://127.0.0.1:8000"
    assert normalize_base("") == ""
