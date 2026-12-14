"""Algoritmus-leiras es egyeztetes (3.2).

Egy leiras a lab2 config objektuma key/iv nelkul: cipher, blocksize, mode,
padding. Ket leiras akkor egyezik, ha mind a negy mezo megegyezik (dict ==).
"""
from __future__ import annotations

import json
import os

# Kotelezo, minden kliens listajaban ott kell legyen (interop).
AES128_CBC_SF = {"cipher": "AES-128", "blocksize": 16, "mode": "CBC", "padding": "SF"}


def default_list() -> list[dict]:
    """ALGORITHMS kornyezeti valtozobol (JSON tomb), kulonben csak a kotelezo.

    A sorrendet megtartjuk, de a kotelezo AES-128/CBC/SF leirast mindig
    biztositjuk (a vegere fuzzuk, ha hianyozna).
    """
    raw = os.environ.get("ALGORITHMS")
    lst = json.loads(raw) if raw else [dict(AES128_CBC_SF)]
    if AES128_CBC_SF not in lst:
        lst = lst + [dict(AES128_CBC_SF)]
    return lst


def choose(initiator: list[dict], receiver: list[dict]) -> dict | None:
    """A fogado a kezdemenyezo listajanak elso, nala is meglevo elemet valasztja."""
    for desc in initiator:
        if desc in receiver:
            return desc
    return None


def verify_choice(initiator: list[dict], receiver: list[dict], chosen: dict | None) -> bool:
    """A kezdemenyezo ellenorzi, hogy a chosen megfelel-e a valasztasi szabalynak."""
    return chosen == choose(initiator, receiver)
