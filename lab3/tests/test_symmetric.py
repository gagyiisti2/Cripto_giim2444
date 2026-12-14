from common.symmetric import encrypt_msg, decrypt_msg, KEY_LEN, block_size


def test_aes128_cbc_sf_roundtrip():
    desc = {"cipher": "AES-128", "mode": "CBC", "padding": "SF", "blocksize": 16}
    key, iv = bytes(range(16)), bytes(range(16, 32))
    for pt in (b"hi", bytes(16), b"x" * 300):
        ct = encrypt_msg(desc, key, iv, pt)
        assert decrypt_msg(desc, key, iv, ct) == pt


def test_key_len_table():
    assert KEY_LEN["AES-128"] == 16 and KEY_LEN["DES"] == 8 and KEY_LEN["3DES"] == 24


def test_block_size():
    desc = {"cipher": "AES-128", "mode": "CBC", "padding": "SF", "blocksize": 16}
    assert block_size(desc) == 16
