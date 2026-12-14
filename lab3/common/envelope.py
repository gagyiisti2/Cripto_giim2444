"""A /inbox boritek (2.2) es a hello/ack payload kodolasa (2.3).

Minden binaris mezo standard base64. A borite'k payload mezoje a nyers
payload-bajtok base64-e

a hello/ack payload maga base64(JSON), igy a
nyers payload-bajtok a JSON utf-8 bajtjai.
"""
from __future__ import annotations

import base64
import binascii
import json
from dataclasses import dataclass

_REQUIRED = ("type", "from", "to", "session_id", "payload")


@dataclass(frozen=True)
class Envelope:
    type: str
    frm: str          # a dronton "from" (Python kulcsszo, ezert frm)
    to: str
    session_id: str
    payload: bytes


def make_envelope(type: str, frm: str, to: str, session_id: str, payload: bytes) -> dict:
    return {
        "type": type,
        "from": frm,
        "to": to,
        "session_id": session_id,
        "payload": base64.b64encode(payload).decode(),
    }


def parse_envelope(d: dict) -> Envelope:
    if not isinstance(d, dict):
        raise ValueError("envelope must be a JSON object")
    missing = [k for k in _REQUIRED if k not in d]
    if missing:
        raise ValueError(f"missing envelope field(s): {missing}")
    try:
        payload = base64.b64decode(d["payload"], validate=True)
    except (binascii.Error, ValueError) as e:
        raise ValueError("payload is not valid base64") from e
    # ismeretlen mezoket figyelmen kivul hagyjuk
    return Envelope(d["type"], d["from"], d["to"], d["session_id"], payload)


def encode_hello(algorithms: list) -> bytes:
    return json.dumps({"algorithms": algorithms}).encode("utf-8")


def decode_hello(payload: bytes) -> list:
    return json.loads(payload.decode("utf-8"))["algorithms"]


def encode_ack(algorithms: list, chosen: dict | None) -> bytes:
    return json.dumps({"algorithms": algorithms, "chosen": chosen}).encode("utf-8")


def decode_ack(payload: bytes) -> tuple[list, dict | None]:
    obj = json.loads(payload.decode("utf-8"))
    return obj["algorithms"], obj["chosen"]
