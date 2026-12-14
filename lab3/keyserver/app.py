"""KeyServer: nyilvanos "telefonkonyv" (2.1).

client_id -> (url, RSA nyilvanos kulcs). Nem titkosit, nem hitelesit.
A regisztraciot barki felulirhatja (szandekos gyengeseg, nem javitjuk).
Allapot memoriaban (4.): ujrainduláskor elveszik.
"""
from __future__ import annotations

import os
import re

from flask import Flask, Response, jsonify, request

from common.logbook import LogBook

_CLIENT_ID = re.compile(r"^[a-z]{2}(i|a|k)m[0-9]{4}-[0-9]+$")


def create_app() -> Flask:
    app = Flask(__name__)
    store: dict[str, dict] = {}
    log = LogBook("keyserver")

    @app.post("/register")
    def register():
        data = request.get_json(silent=True)
        if not isinstance(data, dict):
            return jsonify({"error": "bad request"}), 400
        cid, url, pub = data.get("client_id"), data.get("url"), data.get("pubkey")
        if (not isinstance(cid, str) or not _CLIENT_ID.match(cid)
                or not isinstance(url, str)
                or not isinstance(pub, dict) or "n" not in pub or "e" not in pub):
            return jsonify({"error": "bad request"}), 400
        # felulirás feltetel nelkul (szandekos gyengeseg)
        store[cid] = {"client_id": cid, "url": url, "pubkey": {"n": pub["n"], "e": pub["e"]}}
        log.event(None, f"register {cid} url={url}")
        return jsonify({"status": "ok"}), 200

    @app.get("/lookup/<cid>")
    def lookup(cid):
        rec = store.get(cid)
        if rec is None:
            log.event(None, f"lookup {cid} -> not found")
            return jsonify({"error": "not found"}), 404
        log.event(None, f"lookup {cid} -> ok")
        return jsonify(rec), 200

    @app.get("/log")
    def getlog():
        return Response(log.text(), mimetype="text/plain")

    return app


if __name__ == "__main__":
    create_app().run(host="0.0.0.0", port=int(os.environ.get("PORT", 8000)), threaded=True)
