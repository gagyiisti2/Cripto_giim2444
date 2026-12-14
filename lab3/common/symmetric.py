"""Adapter a lab2 blokktitkosító modulhoz (importáljuk, nem másoljuk).

Egyetlen helyen tesszük a repo gyökerében lévő blockcipher/ mappát a
sys.path-ra, és a lab3 többi része csak ezen az adapteren át hívja a lab2-t.
"""
from __future__ import annotations

import os
import sys

# repo-gyökér/blockcipher a sys.path-ra
_REPO_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
_BLOCKCIPHER = os.path.join(_REPO_ROOT, "blockcipher")
if _BLOCKCIPHER not in sys.path:
    sys.path.insert(0, _BLOCKCIPHER)

import blockcipher as bc  # noqa: E402  (a sys.path-beállítás után)

# A választott algoritmus kulcshossza bájtban
KEY_LEN = {"AES-128": 16, "AES-192": 24, "AES-256": 32, "DES": 8, "3DES": 24}


def block_size(desc: dict) -> int:
    return desc["blocksize"]


def _config(desc: dict, key: bytes, iv) -> "bc.CipherConfig":
    return bc.CipherConfig(
        blocksize=desc["blocksize"],
        cipher=desc["cipher"],
        key=key,
        mode=desc["mode"],
        padding=desc["padding"],
        iv=iv,
    )


def encrypt_msg(desc: dict, key: bytes, iv, plaintext: bytes) -> bytes:
    """A nyílt szöveget a lab2 modullal titkosítja (padding + mód). ECB: iv=None."""
    return bc.encrypt_bytes(_config(desc, key, iv), plaintext)


def decrypt_msg(desc: dict, key: bytes, iv, ciphertext: bytes) -> bytes:
    return bc.decrypt_bytes(_config(desc, key, iv), ciphertext)
