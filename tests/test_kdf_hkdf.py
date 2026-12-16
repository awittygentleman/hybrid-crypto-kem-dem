
from src.hybrid_crypto.kdf_hkdf import derive_key


def test_derived_key_length():
    secret = b"example_shared_secret"
    key = derive_key(secret)

    assert len(key) == 32


def test_same_inputs_produce_same_key():
    secret = b"example_shared_secret"

    key1 = derive_key(secret)
    key2 = derive_key(secret)

    assert key1 == key2


def test_different_info_produces_different_keys():
    secret = b"example_shared_secret"

    key1 = derive_key(secret, info=b"encryption")
    key2 = derive_key(secret, info=b"authentication")

    assert key1 != key2
