from common.keyderive import derive_key


def test_spec_vector():
    ka = bytes(range(0x00, 0x20))   # 00 01 ... 1f
    kb = bytes(range(0x20, 0x40))   # 20 21 ... 3f
    assert derive_key(ka, kb, 32).hex() == \
        "fdeab9acf3710362bd2658cdc9a29e8f9c757fcf9811603a8c447cd1d9151108"
    assert derive_key(ka, kb, 16).hex() == "fdeab9acf3710362bd2658cdc9a29e8f"


def test_order_matters():
    ka, kb = b"A" * 32, b"B" * 32
    assert derive_key(ka, kb, 16) != derive_key(kb, ka, 16)
