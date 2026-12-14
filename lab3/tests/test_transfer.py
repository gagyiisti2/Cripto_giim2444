from common.transfer import build_transfer, parse_transfer, received_log


def test_build_and_parse_roundtrip():
    s = build_transfer("000900100", "3f9a1c0b7d2e4a65", "szia")
    assert s == "OSSZEG=000900100;TOKEN=3f9a1c0b7d2e4a65;MEGJEGYZES=szia"
    assert parse_transfer(s) == {
        "amount": "000900100", "token": "3f9a1c0b7d2e4a65", "note": "szia",
    }


def test_received_log_format():
    assert received_log("000900100", "3f9a1c0b7d2e4a65") == \
        "UTALAS osszeg=000900100 token=3f9a1c0b7d2e4a65"


def test_note_may_contain_semicolons():
    s = build_transfer("000000100", "0123456789abcdef", "a;b;c")
    assert parse_transfer(s)["note"] == "a;b;c"


def test_non_transfer_is_none():
    assert parse_transfer("hello world") is None
    assert parse_transfer("OSSZEG=12;TOKEN=x;MEGJEGYZES=y") is None  # rossz hosszak
