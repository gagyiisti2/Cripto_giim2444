"""A kliens Flask-appja (2.2, 2.4, 2.5).

- POST /inbox: azonnal 202, a feldolgozas hatterszaon (holtpont-elkerules).
- POST /control/start: session inditasa (token).
- POST /control/configure: uj keyserver/algoritmuslista + uj kulcspar + ujraregisztracio (token).
- GET /log: a naplo (token).
Konfiguracio kornyezeti valtozokbol, cim nincs beegetve (4.).
"""
from __future__ import annotations

import os
import threading
from functools import wraps

from flask import Flask, Response, jsonify, request

from common import httpio
from common.algorithms import default_list
from common.envelope import parse_envelope
from common.logbook import LogBook
from common.rsa_oaep import generate_keypair, pub_to_wire
from client.session import ClientCore


def create_app() -> Flask:
    app = Flask(__name__)
    state = {
        "client_id": os.environ.get("CLIENT_ID", "giim2444-1"),
        "public_url": httpio.normalize_base(
            os.environ.get("PUBLIC_URL") or os.environ.get("RENDER_EXTERNAL_URL", "http://localhost:8001")),
        "keyserver": httpio.normalize_base(os.environ.get("KEYSERVER_URL", "http://localhost:8000")),
        "token": os.environ.get("CONTROL_TOKEN", ""),
        "algorithms": default_list(),
    }
    log = LogBook(state["client_id"])

    def build_core():
        priv = generate_keypair()
        log.event(None, "RSA keypair generated")
        core = ClientCore(
            state["client_id"], state["public_url"], priv, state["algorithms"],
            lambda cid: httpio.lookup(state["keyserver"], cid), httpio.post_inbox, log,
        )
        state["priv"] = priv
        state["core"] = core

    def register_self():
        httpio.register(state["keyserver"], state["client_id"],
                        state["public_url"], pub_to_wire(state["priv"].publickey()))
        log.event(None, f"registered at {state['keyserver']}")

    build_core()
    try:
        register_self()
    except Exception as e:   # a KeyServer meg nem all? nem fatalis, kesobb ujraregisztralhato
        log.event(None, f"initial registration failed: {e}")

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
        # 202 azonnal, a valasz kulon POST-kent megy -> hatterszal (holtpont ellen)
        threading.Thread(target=state["core"].handle, args=(env,), daemon=True).start()
        return jsonify({"status": "accepted"}), 202

    @app.post("/control/start")
    @require_token
    def control_start():
        body = request.get_json(silent=True) or {}
        peer = body.get("peer")
        if not peer:
            return jsonify({"error": "bad request"}), 400
        transfer = body.get("transfer")
        threading.Thread(target=state["core"].start, args=(peer,),
                         kwargs={"transfer": transfer}, daemon=True).start()
        return jsonify({"status": "started"}), 200

    @app.post("/control/configure")
    @require_token
    def control_configure():
        body = request.get_json(silent=True) or {}
        if "keyserver" in body:
            state["keyserver"] = httpio.normalize_base(body["keyserver"])
        if "algorithms" in body:
            state["algorithms"] = body["algorithms"]
        build_core()        # uj kulcspar
        register_self()     # regisztracio az (uj) keyserveren
        return jsonify({"status": "configured"}), 200

    @app.get("/log")
    @require_token
    def getlog():
        return Response(log.text(), mimetype="text/plain")

    return app


if __name__ == "__main__":
    create_app().run(host="0.0.0.0", port=int(os.environ.get("PORT", 8001)), threaded=True)
