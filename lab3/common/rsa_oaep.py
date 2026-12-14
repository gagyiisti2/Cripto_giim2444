"""RSA-2048 + OAEP a kliens-kulcscseréhez (3.1).

OAEP: SHA-256 hash, MGF1-SHA-256 maszk, ures label -- ez a pycryptodome
PKCS1_OAEP alapertelmezese SHA256 hash-sel. A titkositott halfsecret igy
pontosan 256 bajt (RSA-2048 modulus merete).
"""
from __future__ import annotations

import base64

from Crypto.PublicKey import RSA
from Crypto.PublicKey.RSA import RsaKey
from Crypto.Cipher import PKCS1_OAEP
from Crypto.Hash import SHA256


def generate_keypair() -> RsaKey:
    return RSA.generate(2048, e=65537)


def _int_to_b64(x: int) -> str:
    # elojel nelkuli, big-endian, vezeto nullak nelkul
    raw = x.to_bytes((x.bit_length() + 7) // 8, "big")
    return base64.b64encode(raw).decode()


def _b64_to_int(s: str) -> int:
    return int.from_bytes(base64.b64decode(s), "big")


def pub_to_wire(key: RsaKey) -> dict:
    """{"n": "<base64>", "e": "AQAB"} -- csak a nyilvanos adat."""
    return {"n": _int_to_b64(key.n), "e": _int_to_b64(key.e)}


def wire_to_pub(d: dict) -> RsaKey:
    return RSA.construct((_b64_to_int(d["n"]), _b64_to_int(d["e"])))


def oaep_encrypt(pub: RsaKey, data: bytes) -> bytes:
    return PKCS1_OAEP.new(pub, hashAlgo=SHA256).encrypt(data)


def oaep_decrypt(priv: RsaKey, data: bytes) -> bytes:
    return PKCS1_OAEP.new(priv, hashAlgo=SHA256).decrypt(data)
