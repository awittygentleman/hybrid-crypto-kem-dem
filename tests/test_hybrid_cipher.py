
import pytest
from cryptography.exceptions import InvalidTag

from src.hybrid_crypto.kem_x25519 import generate_keypair
from src.hybrid_crypto.hybrid_cipher import (
    encrypt_for_recipient,
    decrypt_from_sender,
)


def test_hybrid_encryption_decryption():
    bob_private, bob_public = generate_keypair()
    plaintext = b"Hybrid cryptography is working!"

    ephemeral_public, salt, nonce, ciphertext = (
        encrypt_for_recipient(plaintext, bob_public)
    )

    recovered = decrypt_from_sender(
        bob_private,
        ephemeral_public,
        salt,
        nonce,
        ciphertext,
    )

    assert recovered == plaintext


def test_modified_ciphertext_rejected():
    bob_private, bob_public = generate_keypair()
    plaintext = b"Confidential message"

    ephemeral_public, salt, nonce, ciphertext = (
        encrypt_for_recipient(plaintext, bob_public)
    )

    modified = bytearray(ciphertext)
    modified[0] ^= 1

    with pytest.raises(InvalidTag):
        decrypt_from_sender(
            bob_private,
            ephemeral_public,
            salt,
            nonce,
            bytes(modified),
        )


def test_modified_salt_rejected():
    bob_private, bob_public = generate_keypair()
    plaintext = b"Confidential message"

    ephemeral_public, salt, nonce, ciphertext = (
        encrypt_for_recipient(plaintext, bob_public)
    )

    modified_salt = bytes([salt[0] ^ 1]) + salt[1:]

    with pytest.raises(InvalidTag):
        decrypt_from_sender(
            bob_private,
            ephemeral_public,
            modified_salt,
            nonce,
            ciphertext,
        )


def test_wrong_recipient_key_rejected():
    bob_private, bob_public = generate_keypair()
    attacker_private, _ = generate_keypair()

    plaintext = b"Confidential message"

    ephemeral_public, salt, nonce, ciphertext = (
        encrypt_for_recipient(plaintext, bob_public)
    )

    with pytest.raises(InvalidTag):
        decrypt_from_sender(
            attacker_private,
            ephemeral_public,
            salt,
            nonce,
            ciphertext,
        )
