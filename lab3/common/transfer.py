"""Utalasuzenet (3.5).

Formatum: OSSZEG=<9 szamjegy>;TOKEN=<16 hexa>;MEGJEGYZES=<tetszoleges szoveg>
A fogado igy naplozza: UTALAS osszeg=<...> token=<...>
"""
from __future__ import annotations

import re

_PATTERN = re.compile(
    r"^OSSZEG=(?P<amount>[0-9]{9});TOKEN=(?P<token>[0-9a-fA-F]{16});MEGJEGYZES=(?P<note>.*)$",
    re.DOTALL,
)


def build_transfer(amount: str, token: str, note: str = "") -> str:
    return f"OSSZEG={amount};TOKEN={token};MEGJEGYZES={note}"


def parse_transfer(text: str) -> dict | None:
    m = _PATTERN.match(text)
    if not m:
        return None
    return {"amount": m["amount"], "token": m["token"], "note": m["note"]}


def received_log(amount: str, token: str) -> str:
    return f"UTALAS osszeg={amount} token={token}"
