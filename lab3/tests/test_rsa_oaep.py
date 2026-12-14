import base64

from Crypto.Cipher import PKCS1_OAEP
from Crypto.Hash import SHA256

from common.rsa_oaep import (
    generate_keypair, pub_to_wire, wire_to_pub, oaep_encrypt, oaep_decrypt,
)

SECRET = bytes(range(32))  # 32 bajt, mint a halfsecret


def test_keypair_is_rsa2048_e65537():
    k = generate_keypair()
    assert k.e == 65537
    assert k.n.bit_length() == 2048


def test_pubkey_wire_roundtrip_and_e_aqab():
    k = generate_keypair()
    w = pub_to_wire(k)
    assert w["e"] == "AQAB"
    assert base64.b64decode(w["n"])[0] != 0        # nincs vezeto nulla bajt
    assert wire_to_pub(w).n == k.n                   # n kerekites nelkul visszaall
    assert wire_to_pub(w).e == 65537


def test_oaep_roundtrip_and_256_bytes():
    k = generate_keypair()
    ct = oaep_encrypt(k.publickey(), SECRET)
    assert len(ct) == 256                            # 3.1: halfsecret pontosan 256 bajt
    assert oaep_decrypt(k, ct) == SECRET


def test_oaep_params_match_library_both_ways():
    k = generate_keypair()
    lib = PKCS1_OAEP.new(k, hashAlgo=SHA256)         # alapertelmezett MGF1-SHA256, ures label
    assert lib.decrypt(oaep_encrypt(k.publickey(), SECRET)) == SECRET
    assert oaep_decrypt(k, lib.encrypt(SECRET)) == SECRET
