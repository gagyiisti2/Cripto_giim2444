"""A tamado proxy Flask-appja (2.1 vegpontok + /control/attack, 5.)."""
from __future__ import annotations

import os
import threading
from functools import wraps

from flask import Flask, Response, jsonify, request

from common import httpio
from common.envelope import parse_envelope
from common.logbook import LogBook
from common.rsa_oaep import generate_keypair, pub_to_wire
from attacker.proxy import ProxyCore


def create_app() -> Flask:
    app = Flask(__name__)
    state = {
        "public_url": httpio.normalize_base(
            os.environ.get("PUBLIC_URL") or os.environ.get("RENDER_EXTERNAL_URL", "http://localhost:8003")),
        "token": os.environ.get("CONTROL_TOKEN", ""),
    }
    log = LogBook("attacker")
    priv = generate_keypair()
    state["priv"] = priv
    core = ProxyCore(priv, log, httpio.post_inbox)
    state["core"] = core

    def require_token(fn):
        @wraps(fn)
        def wrapper(*a, **k):
            if request.headers.get("X-Control-Token") != state["token"]:
                return jsonify({"error": "unauthorized"}), 401
            return fn(*a, **k)
        return wrapper

    @app.post("/inbox")
    def inbox():
        try:
            env = parse_envelope(request.get_json(silent=True))
        except ValueError:
            return jsonify({"error": "bad request"}), 400
        # szinkron feldolgozas: a kezdemenyezo blokkol minden kuldesnel, igy a
        # transfer determinisztikusan az elso msg (a tovabbitas gyors 202-t kap)
        core.handle(env)
        return jsonify({"status": "accepted"}), 202

    @app.post("/control/attack")
    @require_token
    def control_attack():
        body = request.get_json(silent=True) or {}
        keyserver = httpio.normalize_base(body["keyserver"])
        victims = body["victims"]
        mode = body.get("mode", "passive")
        # 1) elkapjuk az aldozatok valodi rekordjat, mielott felulirnank
        real = {v: httpio.lookup(keyserver, v) for v in victims}
        if mode == "passive":
            proxy_pub = pub_to_wire(priv.publickey())
            for v in victims:
                httpio.register(keyserver, v, state["public_url"], proxy_pub)
            core.configure_passive(real)
        elif mode == "bitflip":
            for v in victims:   # VALODI pubkulcs vissza: a kulcscseret nem latjuk
                httpio.register(keyserver, v, state["public_url"], real[v]["pubkey"])
            core.configure_bitflip(real, body["original_amount"], body["target_amount"])
        log.event(None, f"attack mode={mode} victims={victims}")
        return jsonify({"status": "attacking"}), 200

    @app.get("/log")
    @require_token
    def getlog():
        return Response(log.text(), mimetype="text/plain")

    return app


if __name__ == "__main__":
    create_app().run(host="0.0.0.0", port=int(os.environ.get("PORT", 8003)), threaded=True)
