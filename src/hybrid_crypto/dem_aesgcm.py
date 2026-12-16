
import os

from cryptography.hazmat.primitives.ciphers.aead import AESGCM


def encrypt(
    plaintext: bytes,
    key: bytes,
    aad: bytes | None = None,
) -> tuple[bytes, bytes]:
    """Encrypt plaintext using AES-256-GCM."""

    nonce = os.urandom(12)

    aesgcm = AESGCM(key)
    ciphertext = aesgcm.encrypt(nonce, plaintext, aad)

    return nonce, ciphertext


def decrypt(
    nonce: bytes,
    ciphertext: bytes,
    key: bytes,
    aad: bytes | None = None,
) -> bytes:
    """Decrypt and authenticate AES-256-GCM ciphertext."""

    aesgcm = AESGCM(key)

    return aesgcm.decrypt(nonce, ciphertext, aad)
