"""Tamado proxy: passziv MITM (5.1) es aktiv CBC bitflip (5.2).

passive: a proxy a SAJAT pubkulcsat regisztralja az aldozatok neve ala, igy
  visszafejti a halfsecret-eket (sajat priv), a valodi kulcs-feleket a cimzett
  valodi pubkulcsaval ujratitkositva tovabbitja -> a ket aldozat ugyanazt a K-t
  szamolja, amit a proxy is. Minden msg-et visszafejt es naploz.

bitflip: a proxy az aldozatok VALODI pubkulcsat regisztralja vissza (csak az
  URL-t csereli), igy a kulcscseret NEM tudja visszafejteni, K-t nem ismeri.
  Mindent valtozatlanul tovabbit, kiveve a transfer uzenetet: annak IV-jet
  billenti at, hogy az osszeg az eredetirol a celra valtozzon (a token es a
  tobbi blokk erintetlen).
"""
from __future__ import annotations

import threading

from common.envelope import Envelope, make_envelope, decode_ack
from common.keyderive import derive_key
from common.rsa_oaep import wire_to_pub, oaep_encrypt, oaep_decrypt
from common.symmetric import decrypt_msg, KEY_LEN
from common.transfer import parse_transfer, received_log

_OSSZEG_PREFIX = len("OSSZEG=")   # 7 -> a 9 szamjegyu osszeg a 0. blokk 7..15 bajtjan


class Bridge:
    def __init__(self, session_id: str):
        self.session_id = session_id
        self.initiator = None
        self.chosen = None
        self.key_a = None
        self.key_b = None
        self.K = None
        self.transfer_flipped = False


class ProxyCore:
    def __init__(self, priv, log, send):
        self.priv = priv
        self.log = log
        self.send = send
        self.victims: dict[str, dict] = {}
        self.mode = None
        self.original_amount = None
        self.target_amount = None
        self.bridges: dict[str, Bridge] = {}
        self._lock = threading.Lock()

    def configure_passive(self, victims_real: dict) -> None:
        self.victims = victims_real
        self.mode = "passive"

    def configure_bitflip(self, victims_real: dict, original_amount: str, target_amount: str) -> None:
        self.victims = victims_real
        self.mode = "bitflip"
        self.original_amount = original_amount
        self.target_amount = target_amount

    # ---- kozos ----
    def handle(self, env: Envelope) -> None:
        with self._lock:
            br = self.bridges.setdefault(env.session_id, Bridge(env.session_id))
            if self.mode == "bitflip":
                self._handle_bitflip(env, br)
            else:
                self._handle_passive(env, br)

    def _forward(self, env: Envelope, payload: bytes) -> None:
        target = self.victims.get(env.to)
        if target is None:
            self.log.event(env.session_id, f"no victim {env.to}, dropping")
            return
        self.send(target["url"], make_envelope(env.type, env.frm, env.to, env.session_id, payload))

    def _decrypt_msg(self, chosen, K, payload: bytes) -> str:
        if chosen["mode"] == "ECB":
            return decrypt_msg(chosen, K, None, payload).decode("utf-8", "replace")
        bs = chosen["blocksize"]
        return decrypt_msg(chosen, K, payload[:bs], payload[bs:]).decode("utf-8", "replace")

    # ---- passziv MITM ----
    def _handle_passive(self, env: Envelope, br: Bridge) -> None:
        typ = env.type
        if typ == "hello":
            br.initiator = env.frm
            self._forward(env, env.payload)
        elif typ == "ack":
            _, br.chosen = decode_ack(env.payload)
            self.log.event(env.session_id, f"ack chosen={br.chosen}")
            self._forward(env, env.payload)
        elif typ == "halfsecret":
            key_half = oaep_decrypt(self.priv, env.payload)
            if env.frm == br.initiator:
                br.key_a = key_half
                self.log.event(env.session_id, f"key_A={key_half.hex()}")
            else:
                br.key_b = key_half
                self.log.event(env.session_id, f"key_B={key_half.hex()}")
            target = self.victims.get(env.to)
            if target is not None:
                self._forward(env, oaep_encrypt(wire_to_pub(target["pubkey"]), key_half))
            if br.key_a and br.key_b and br.K is None and br.chosen:
                L = KEY_LEN.get(br.chosen["cipher"], br.chosen["blocksize"])
                br.K = derive_key(br.key_a, br.key_b, L)
                self.log.event(env.session_id, f"shared key K={br.K.hex()}")
        elif typ == "msg":
            if br.K and br.chosen:
                text = self._decrypt_msg(br.chosen, br.K, env.payload)
                self.log.event(env.session_id, f"plaintext {env.frm}->{env.to}: {text[:80]}")
                tr = parse_transfer(text)
                if tr:
                    self.log.event(env.session_id, received_log(tr["amount"], tr["token"]))
            self._forward(env, env.payload)
        elif typ == "bye":
            self._forward(env, env.payload)

    # ---- aktiv bitflip ----
    def _flip_iv(self, payload: bytes) -> bytes:
        iv = bytearray(payload[:16])
        for i in range(9):
            o, t = ord(self.original_amount[i]), ord(self.target_amount[i])
            if o != t:
                iv[_OSSZEG_PREFIX + i] ^= o ^ t
        return bytes(iv) + payload[16:]

    def _handle_bitflip(self, env: Envelope, br: Bridge) -> None:
        if env.type == "hello":
            br.initiator = env.frm
        # a transfer a kezdemenyezo ELSO msg-je; csak azt modositjuk
        if env.type == "msg" and env.frm == br.initiator and not br.transfer_flipped:
            br.transfer_flipped = True
            self.log.event(env.session_id,
                           f"bitflip transfer IV: osszeg {self.original_amount} -> {self.target_amount}")
            self._forward(env, self._flip_iv(env.payload))
        else:
            self._forward(env, env.payload)   # minden mas valtozatlanul
