import json

from common.algorithms import AES128_CBC_SF, default_list, choose, verify_choice

A = {"cipher": "AES-128", "blocksize": 16, "mode": "CBC", "padding": "SF"}
B = {"cipher": "AES-256", "blocksize": 16, "mode": "CBC", "padding": "SF"}


def test_mandatory_constant():
    assert AES128_CBC_SF == A


def test_choose_first_of_initiator_present_in_receiver():
    # a fogado a kezdemenyezo listajanak elso, nala is meglevo elemet valasztja
    assert choose([B, A], [A, B]) == B
    assert choose([A, B], [A, B]) == A


def test_choose_none_when_disjoint():
    assert choose([B], [A]) is None


def test_verify_choice():
    assert verify_choice([B, A], [A, B], B) is True
    assert verify_choice([B, A], [A, B], A) is False   # nem az elso kozos
    assert verify_choice([B], [A], None) is True        # nincs kozos -> chosen=null helyes


def test_default_list_fallback_contains_mandatory(monkeypatch):
    monkeypatch.delenv("ALGORITHMS", raising=False)
    assert AES128_CBC_SF in default_list()


def test_default_list_from_env_appends_mandatory(monkeypatch):
    monkeypatch.setenv("ALGORITHMS", json.dumps([B]))
    lst = default_list()
    assert lst[0] == B and AES128_CBC_SF in lst


def test_default_list_env_order_preserved(monkeypatch):
    monkeypatch.setenv("ALGORITHMS", json.dumps([B, A]))
    assert default_list() == [B, A]
