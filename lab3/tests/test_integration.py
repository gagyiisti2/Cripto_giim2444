"""Integracios teszt (7.2): helyi KeyServer + 2 kliens, valodi HTTP-n a
teljes beszelgetes vegig, az utalassal.
"""
import logging
import os
import socket
import threading
import time

import requests
from werkzeug.serving import make_server

logging.getLogger("werkzeug").setLevel(logging.ERROR)

TOKEN = "it-secret"


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


class Server:
    def __init__(self, app, port):
        self.srv = make_server("127.0.0.1", port, app, threaded=True)
        self.t = threading.Thread(target=self.srv.serve_forever, daemon=True)

    def start(self):
        self.t.start()

    def stop(self):
        self.srv.shutdown()


def make_keyserver():
    from keyserver.app import create_app
    return create_app()


def make_client(client_id, port, keyserver_url):
    os.environ["CLIENT_ID"] = client_id
    os.environ["PUBLIC_URL"] = f"http://127.0.0.1:{port}"
    os.environ["KEYSERVER_URL"] = keyserver_url
    os.environ["CONTROL_TOKEN"] = TOKEN
    os.environ.pop("ALGORITHMS", None)
    import importlib
    import client.app as capp
    importlib.reload(capp)
    return capp.create_app()


def wait_for(url, needle, timeout=25):
    end = time.time() + timeout
    text = ""
    while time.time() < end:
        text = requests.get(url, headers={"X-Control-Token": TOKEN}, timeout=5).text
        if needle in text:
            return text
        time.sleep(0.2)
    return text


def test_two_clients_full_conversation():
    ks_port, a_port, b_port = free_port(), free_port(), free_port()
    ks_url = f"http://127.0.0.1:{ks_port}"

    ks = Server(make_keyserver(), ks_port)
    ks.start()
    time.sleep(0.3)  # keyserver alljon fel, mielott a kliensek regisztralnak

    app_a = make_client("giim2444-1", a_port, ks_url)
    app_b = make_client("giim2444-2", b_port, ks_url)
    sa, sb = Server(app_a, a_port), Server(app_b, b_port)
    sa.start(); sb.start()
    time.sleep(0.3)

    try:
        r = requests.post(
            f"http://127.0.0.1:{a_port}/control/start",
            headers={"X-Control-Token": TOKEN},
            json={"peer": "giim2444-2",
                  "transfer": {"amount": "000000100", "token": "3f9a1c0b7d2e4a65",
                               "note": "integ"}},
            timeout=5,
        )
        assert r.status_code == 200

        b_log = wait_for(f"http://127.0.0.1:{b_port}/log",
                         "UTALAS osszeg=000000100 token=3f9a1c0b7d2e4a65")
        a_log = requests.get(f"http://127.0.0.1:{a_port}/log",
                             headers={"X-Control-Token": TOKEN}, timeout=5).text

        assert "UTALAS osszeg=000000100 token=3f9a1c0b7d2e4a65" in b_log
        assert "shared key" in a_log and "shared key" in b_log
        assert "algorithm agreed" in a_log
    finally:
        sa.stop(); sb.stop(); ks.stop()
