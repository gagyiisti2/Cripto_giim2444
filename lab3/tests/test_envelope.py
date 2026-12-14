import base64

import pytest

from common.envelope import (
    Envelope, make_envelope, parse_envelope,
    encode_hello, decode_hello, encode_ack, decode_ack,
)

ALGOS = [{"cipher": "AES-128", "blocksize": 16, "mode": "CBC", "padding": "SF"}]


def test_envelope_roundtrip():
    d = make_envelope("hello", "giim2444-1", "xyam0321-2", "9f86d081884c7d65", b"\x00\x01\x02")
    assert d["from"] == "giim2444-1" and d["to"] == "xyam0321-2"
    assert base64.b64decode(d["payload"]) == b"\x00\x01\x02"
    e = parse_envelope(d)
    assert isinstance(e, Envelope)
    assert (e.type, e.frm, e.to, e.session_id, e.payload) == \
        ("hello", "giim2444-1", "xyam0321-2", "9f86d081884c7d65", b"\x00\x01\x02")


def test_parse_ignores_unknown_field():
    d = make_envelope("bye", "a-1", "b-2", "00" * 8, b"")
    d["junk"] = 123
    e = parse_envelope(d)
    assert e.type == "bye" and e.payload == b""


def test_parse_missing_field_raises():
    with pytest.raises(ValueError):
        parse_envelope({"type": "hello", "from": "a-1", "to": "b-2", "session_id": "x"})


def test_hello_codec():
    assert decode_hello(encode_hello(ALGOS)) == ALGOS


def test_ack_codec_choice_and_null():
    assert decode_ack(encode_ack(ALGOS, ALGOS[0])) == (ALGOS, ALGOS[0])
    assert decode_ack(encode_ack(ALGOS, None)) == (ALGOS, None)
