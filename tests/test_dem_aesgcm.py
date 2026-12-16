
import pytest

from cryptography.exceptions import InvalidTag

from src.hybrid_crypto.dem_aesgcm import encrypt, decrypt


def test_encryption_decryption():
    key = b"\x01" * 32
    plaintext = b"Hello, hybrid cryptography!"

    nonce, ciphertext = encrypt(plaintext, key)
    recovered = decrypt(nonce, ciphertext, key)

    assert recovered == plaintext


def test_tampering_detection():
    key = b"\x01" * 32
    plaintext = b"Confidential message"

    nonce, ciphertext = encrypt(plaintext, key)

    modified = bytearray(ciphertext)
    modified[0] ^= 1

    with pytest.raises(InvalidTag):
        decrypt(nonce, bytes(modified), key)


def test_aad_authentication():
    key = b"\x01" * 32
    plaintext = b"Secret message"

    nonce, ciphertext = encrypt(
        plaintext, key, aad=b"metadata"
    )

    with pytest.raises(InvalidTag):
        decrypt(
            nonce, ciphertext, key, aad=b"modified metadata"
        )
