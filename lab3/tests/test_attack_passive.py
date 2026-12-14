"""Passziv MITM (5.1): a proxy visszafejt mindent, az aldozatok mit sem sejtenek."""
import logging
import os
import socket
import threading
import time

import requests
from werkzeug.serving import make_server

logging.getLogger("werkzeug").setLevel(logging.ERROR)
TOKEN = "atk-secret"


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


class Server:
    def __init__(self, app, port):
        self.srv = make_server("127.0.0.1", port, app, threaded=True)
        self.t = threading.Thread(target=self.srv.serve_forever, daemon=True)

    def start(self):
        self.t.start()

    def stop(self):
        self.srv.shutdown()


def make_client(cid, port, ks_url):
    os.environ.update(CLIENT_ID=cid, PUBLIC_URL=f"http://127.0.0.1:{port}",
                      KEYSERVER_URL=ks_url, CONTROL_TOKEN=TOKEN)
    os.environ.pop("ALGORITHMS", None)
    import importlib, client.app as m
    importlib.reload(m)
    return m.create_app()


def make_proxy(port):
    os.environ.update(PUBLIC_URL=f"http://127.0.0.1:{port}", CONTROL_TOKEN=TOKEN)
    import importlib, attacker.app as m
    importlib.reload(m)
    return m.create_app()


def hdr():
    return {"X-Control-Token": TOKEN}


def get_log(port):
    return requests.get(f"http://127.0.0.1:{port}/log", headers=hdr(), timeout=5).text


def wait_for(port, needle, timeout=30):
    end = time.time() + timeout
    text = ""
    while time.time() < end:
        text = get_log(port)
        if needle in text:
            return text
        time.sleep(0.2)
    return text


def test_passive_mitm_recovers_everything():
    ks_p, a_p, b_p, px_p = free_port(), free_port(), free_port(), free_port()
    ks_url = f"http://127.0.0.1:{ks_p}"

    from keyserver.app import create_app as ks_create
    ks = Server(ks_create(), ks_p)
    ks.start(); time.sleep(0.3)

    a = Server(make_client("giim2444-1", a_p, ks_url), a_p)
    b = Server(make_client("giim2444-2", b_p, ks_url), b_p)
    px = Server(make_proxy(px_p), px_p)
    a.start(); b.start(); px.start(); time.sleep(0.3)

    try:
        # tamadas inditasa: a proxy atveszi A es B nevet
        r = requests.post(f"http://127.0.0.1:{px_p}/control/attack", headers=hdr(),
                          json={"keyserver": ks_url, "victims": ["giim2444-1", "giim2444-2"],
                                "mode": "passive"}, timeout=5)
        assert r.status_code == 200

        # a beszelgetes most a proxyn megy keresztul
        r = requests.post(f"http://127.0.0.1:{a_p}/control/start", headers=hdr(),
                          json={"peer": "giim2444-2",
                                "transfer": {"amount": "000000100",
                                             "token": "3f9a1c0b7d2e4a65", "note": "x"}},
                          timeout=5)
        assert r.status_code == 200

        px_log = wait_for(px_p, "UTALAS osszeg=000000100 token=3f9a1c0b7d2e4a65")
        b_log = get_log(b_p)
        a_log = get_log(a_p)

        # a proxy mindent megismert
        assert "key_A=" in px_log and "key_B=" in px_log and "shared key" in px_log
        assert "UTALAS osszeg=000000100 token=3f9a1c0b7d2e4a65" in px_log
        assert "[A] " in px_log and "[B reply] " in px_log   # mindket irany nyilt szovege
        # az aldozatok vegigbeszeltek, gyanutlanul
        assert "UTALAS osszeg=000000100 token=3f9a1c0b7d2e4a65" in b_log
        assert "shared key" in a_log and "shared key" in b_log
    finally:
        a.stop(); b.stop(); px.stop(); ks.stop()
