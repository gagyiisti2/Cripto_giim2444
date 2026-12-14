"""A kliens session-allapotgepe (2.4), halozat es Flask nelkul.

A ClientCore ket callbacket kap kivulrol: lookup(cid)->rekord es
send(url, envelope_dict)->None. Igy tisztan tesztelheto, es ugyanezt
hasznalja majd a Flask app valodi HTTP-vel.

Szerepek: A = kezdemenyezo (start), B = fogado (hello-ra ebred).
Folyam: hello -> ack -> halfsecret(A) -> halfsecret(B) -> K -> msg-ek -> bye.
"""
from __future__ import annotations

import secrets

from common.algorithms import choose, verify_choice
from common.envelope import (
    Envelope, make_envelope, encode_hello, decode_hello, encode_ack, decode_ack,
)
from common.keyderive import derive_key
from common.rsa_oaep import wire_to_pub, oaep_encrypt, oaep_decrypt
from common.symmetric import encrypt_msg, decrypt_msg, KEY_LEN
from common.transfer import build_transfer, parse_transfer, received_log

_LONG = 300  # a >=256 karakteres uzenetek toltelek-hossza


class Session:
    def __init__(self, role, session_id, peer_id, peer_url, peer_pub, transfer=None):
        self.role = role
        self.session_id = session_id
        self.peer_id = peer_id
        self.peer_url = peer_url
        self.peer_pub = peer_pub
        self.transfer = transfer
        self.chosen = None
        self.key_a = None          # kezdemenyezo kulcsa
        self.key_b = None          # fogado kulcsa
        self.K = None
        self.expected_replies = 0
        self.replies_received = 0
        self.done = False


class ClientCore:
    def __init__(self, client_id, url, priv, algorithms, lookup, send, log):
        self.client_id = client_id
        self.url = url
        self.priv = priv               # RsaKey (OAEP visszafejteshez)
        self.algorithms = algorithms   # sajat algoritmuslista
        self.lookup = lookup           # cid -> rekord | None
        self.send = send               # (url, envelope_dict) -> None
        self.log = log
        self.sessions: dict[str, Session] = {}

    # ---- kuldes ----
    def _send(self, s: Session, typ: str, payload: bytes) -> None:
        env = make_envelope(typ, self.client_id, s.peer_id, s.session_id, payload)
        self.log.event(s.session_id, f"send {typ} -> {s.peer_id}")
        self.send(s.peer_url, env)

    def _encrypt_payload(self, chosen, K, text: str) -> bytes:
        data = text.encode("utf-8")
        if chosen["mode"] == "ECB":
            return encrypt_msg(chosen, K, None, data)
        iv = secrets.token_bytes(chosen["blocksize"])
        return iv + encrypt_msg(chosen, K, iv, data)

    def _decrypt_payload(self, chosen, K, payload: bytes) -> str:
        if chosen["mode"] == "ECB":
            return decrypt_msg(chosen, K, None, payload).decode("utf-8")
        bs = chosen["blocksize"]
        iv, ct = payload[:bs], payload[bs:]
        return decrypt_msg(chosen, K, iv, ct).decode("utf-8")

    def _send_msg(self, s: Session, text: str) -> None:
        self.log.event(s.session_id, f"plaintext out: {text[:60]}")
        self._send(s, "msg", self._encrypt_payload(s.chosen, s.K, text))

    # ---- kezdemenyezo (A) ----
    def start(self, peer: str, transfer=None) -> None:
        rec = self.lookup(peer)
        if rec is None:
            self.log.event(None, f"start failed: {peer} not found")
            return
        sid = secrets.token_hex(8)
        s = Session("A", sid, peer, rec["url"], wire_to_pub(rec["pubkey"]), transfer)
        self.sessions[sid] = s
        self.log.event(sid, f"start session with {peer}")
        self._send(s, "hello", encode_hello(self.algorithms))

    def _compute_key(self, s: Session) -> None:
        L = KEY_LEN.get(s.chosen["cipher"], s.chosen["blocksize"])
        s.K = derive_key(s.key_a, s.key_b, L)
        self.log.event(s.session_id, f"shared key K={s.K.hex()} ({s.chosen['cipher']})")

    def _a_send_messages(self, s: Session) -> None:
        texts = []
        if s.transfer:
            t = s.transfer
            texts.append(build_transfer(t["amount"], t["token"], t.get("note", "")))
        texts.append("[A] " + "x" * _LONG)
        texts.append("[A] " + "y" * _LONG)
        s.expected_replies = len(texts)
        for text in texts:
            self._send_msg(s, text)

    # ---- bejovo borite'kok ----
    def handle(self, env: Envelope) -> None:
        if env.type == "hello":
            self._on_hello(env)
            return
        s = self.sessions.get(env.session_id)
        if s is None:
            self.log.event(env.session_id, f"unknown session for {env.type}, ignored")
            return
        self.log.event(s.session_id, f"recv {env.type} <- {env.frm}")
        {
            "ack": self._on_ack,
            "halfsecret": self._on_halfsecret,
            "msg": self._on_msg,
            "bye": self._on_bye,
        }.get(env.type, self._on_unknown)(s, env)

    def _on_unknown(self, s, env):
        self.log.event(s.session_id, f"unknown type {env.type}, ignored")

    def _on_hello(self, env: Envelope) -> None:  # fogado (B)
        rec = self.lookup(env.frm)
        if rec is None:
            self.log.event(env.session_id, f"hello from unknown {env.frm}, ignored")
            return
        their_list = decode_hello(env.payload)
        chosen = choose(their_list, self.algorithms)
        s = Session("B", env.session_id, env.frm, rec["url"], wire_to_pub(rec["pubkey"]))
        s.chosen = chosen
        self.sessions[env.session_id] = s
        self.log.event(s.session_id, f"recv hello <- {env.frm}, chosen={chosen}")
        self._send(s, "ack", encode_ack(self.algorithms, chosen))
        if chosen is None:
            self.log.event(s.session_id, "no common algorithm -> bye")
            self._send(s, "bye", b"")

    def _on_ack(self, s: Session, env: Envelope) -> None:  # kezdemenyezo (A)
        their_list, chosen = decode_ack(env.payload)
        if not verify_choice(self.algorithms, their_list, chosen) or chosen is None:
            self.log.event(s.session_id, "ack invalid or no common algorithm -> bye")
            self._send(s, "bye", b"")
            return
        s.chosen = chosen
        self.log.event(s.session_id, f"algorithm agreed: {chosen}")
        s.key_a = secrets.token_bytes(32)
        self.log.event(s.session_id, f"key_A={s.key_a.hex()}")
        self._send(s, "halfsecret", oaep_encrypt(s.peer_pub, s.key_a))

    def _on_halfsecret(self, s: Session, env: Envelope) -> None:
        peer_key = oaep_decrypt(self.priv, env.payload)
        if s.role == "A":
            s.key_b = peer_key
            self._compute_key(s)                 # A-nak mar megvolt key_A
            self._a_send_messages(s)
        else:  # B: megkapja key_A-t, kiszamolja K-t, majd kuldi a sajat key_B-jet
            s.key_a = peer_key
            s.key_b = secrets.token_bytes(32)
            self.log.event(s.session_id, f"key_B={s.key_b.hex()}")
            # K-t a halfsecret kuldese ELOTT szamoljuk, hogy a (szinkron) bejovo
            # msg-ekre keszen alljunk
            self._compute_key(s)
            self._send(s, "halfsecret", oaep_encrypt(s.peer_pub, s.key_b))

    def _on_msg(self, s: Session, env: Envelope) -> None:
        text = self._decrypt_payload(s.chosen, s.K, env.payload)
        self.log.event(s.session_id, f"plaintext in: {text[:60]}")
        tr = parse_transfer(text)
        if tr:
            self.log.event(s.session_id, received_log(tr["amount"], tr["token"]))
        if s.role == "B":
            self._send_msg(s, "[B reply] " + "z" * _LONG)
        else:  # A: valasz megerkezett
            s.replies_received += 1
            if s.replies_received >= s.expected_replies:
                self._send(s, "bye", b"")
                s.done = True

    def _on_bye(self, s: Session, env: Envelope) -> None:
        self.log.event(s.session_id, "session closed by bye")
        s.done = True
