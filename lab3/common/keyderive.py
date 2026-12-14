"""Kozos kulcs szamitasa a ket felbol (3.3).

K = SHA-256(key_A || key_B)[0:L], ahol L a valasztott algoritmus
kulcshossza bajtban. A sorrend kotott: eloszor a kezdemenyezo kulcsa
(key_A), utana a fogado kulcsa (key_B).
"""
from __future__ import annotations

import hashlib


def derive_key(key_a: bytes, key_b: bytes, key_len: int) -> bytes:
    return hashlib.sha256(key_a + key_b).digest()[:key_len]
