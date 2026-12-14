"""Aktiv CBC bitflip (5.2): a proxy nem ismeri K-t, megis atirja az osszeget."""
import logging
import os
import socket
import threading
import time

import requests
from werkzeug.serving import make_server

logging.getLogger("werkzeug").setLevel(logging.ERROR)
TOKEN = "bf-secret"
ORIG = "000000100"
TARGET = "000900100"
TTOKEN = "3f9a1c0b7d2e4a65"


def free_port():
    s = socket.socket(); s.bind(("127.0.0.1", 0)); p = s.getsockname()[1]; s.close(); return p


class Server:
    def __init__(self, app, port):
        self.srv = make_server("127.0.0.1", port, app, threaded=True)
        self.t = threading.Thread(target=self.srv.serve_forever, daemon=True)

    def start(self): self.t.start()
    def stop(self): self.srv.shutdown()


def make_client(cid, port, ks_url):
    os.environ.update(CLIENT_ID=cid, PUBLIC_URL=f"http://127.0.0.1:{port}",
                      KEYSERVER_URL=ks_url, CONTROL_TOKEN=TOKEN)
    os.environ.pop("ALGORITHMS", None)
    import importlib, client.app as m; importlib.reload(m); return m.create_app()


def make_proxy(port):
    os.environ.update(PUBLIC_URL=f"http://127.0.0.1:{port}", CONTROL_TOKEN=TOKEN)
    import importlib, attacker.app as m; importlib.reload(m); return m.create_app()


def hdr(): return {"X-Control-Token": TOKEN}


def get_log(port):
    return requests.get(f"http://127.0.0.1:{port}/log", headers=hdr(), timeout=5).text


def wait_for(port, needle, timeout=30):
    end = time.time() + timeout; text = ""
    while time.time() < end:
        text = get_log(port)
        if needle in text: return text
        time.sleep(0.2)
    return text


def test_bitflip_changes_amount_keeps_token():
    ks_p, a_p, b_p, px_p = free_port(), free_port(), free_port(), free_port()
    ks_url = f"http://127.0.0.1:{ks_p}"
    from keyserver.app import create_app as ks_create
    ks = Server(ks_create(), ks_p); ks.start(); time.sleep(0.3)
    a = Server(make_client("giim2444-1", a_p, ks_url), a_p)
    b = Server(make_client("giim2444-2", b_p, ks_url), b_p)
    px = Server(make_proxy(px_p), px_p)
    a.start(); b.start(); px.start(); time.sleep(0.3)
    try:
        r = requests.post(f"http://127.0.0.1:{px_p}/control/attack", headers=hdr(),
                          json={"keyserver": ks_url, "victims": ["giim2444-1", "giim2444-2"],
                                "mode": "bitflip", "original_amount": ORIG,
                                "target_amount": TARGET}, timeout=5)
        assert r.status_code == 200
        r = requests.post(f"http://127.0.0.1:{a_p}/control/start", headers=hdr(),
                          json={"peer": "giim2444-2",
                                "transfer": {"amount": ORIG, "token": TTOKEN, "note": "x"}},
                          timeout=5)
        assert r.status_code == 200
        b_log = wait_for(b_p, f"UTALAS osszeg={TARGET} token={TTOKEN}")
        # B a MODOSITOTT osszeget, de az EREDETI tokent naplozza
        assert f"UTALAS osszeg={TARGET} token={TTOKEN}" in b_log
        # az eredeti osszeg sikeres utalaskent nem jelenik meg
        assert f"UTALAS osszeg={ORIG}" not in b_log
        # a beszelgetes lefutott: a proxy nem ismeri K-t (nincs 'shared key' a proxy naplojaban)
        assert "shared key" not in get_log(px_p)
    finally:
        a.stop(); b.stop(); px.stop(); ks.stop()
