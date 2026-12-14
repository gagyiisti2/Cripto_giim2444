"""Kis HTTP-kliens a szereplok kozott.

A KeyServer fele register/lookup, a partner fele /inbox POST.
"""
from __future__ import annotations

import requests

_TIMEOUT = 30


def register(keyserver: str, client_id: str, url: str, pubkey: dict) -> None:
    body = {"client_id": client_id, "url": url, "pubkey": pubkey}
    requests.post(f"{keyserver.rstrip('/')}/register", json=body, timeout=_TIMEOUT)


def lookup(keyserver: str, client_id: str) -> dict | None:
    r = requests.get(f"{keyserver.rstrip('/')}/lookup/{client_id}", timeout=_TIMEOUT)
    if r.status_code == 200:
        return r.json()
    return None


def post_inbox(url: str, envelope: dict) -> None:
    requests.post(f"{url.rstrip('/')}/inbox", json=envelope, timeout=_TIMEOUT)


def normalize_base(url: str) -> str:
    """https:// ele, ha nincs sema (Render fromService host), es zaro / levagasa."""
    if url and "://" not in url:
        url = "https://" + url
    return url.rstrip("/") if url else url
