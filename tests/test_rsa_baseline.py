
import pytest
from cryptography.exceptions import InvalidTag

from src.hybrid_crypto.rsa_baseline import (
    generate_keypair,
    encrypt_for_recipient,
    decrypt_from_sender,
)


def test_rsa_hybrid_encryption_decryption():
    private_key, public_key = generate_keypair()
    plaintext = b"RSA hybrid encryption is working!"

    encrypted_key, nonce, ciphertext = encrypt_for_recipient(
        plaintext,
        public_key,
    )

    recovered = decrypt_from_sender(
        private_key,
        encrypted_key,
        nonce,
        ciphertext,
    )

    assert recovered == plaintext


def test_modified_ciphertext_rejected():
    private_key, public_key = generate_keypair()

    encrypted_key, nonce, ciphertext = encrypt_for_recipient(
        b"Confidential message",
        public_key,
    )

    modified = bytearray(ciphertext)
    modified[0] ^= 1

    with pytest.raises(InvalidTag):
        decrypt_from_sender(
            private_key,
            encrypted_key,
            nonce,
            bytes(modified),
        )


def test_wrong_private_key_rejected():
    private_key, public_key = generate_keypair()
    attacker_private, _ = generate_keypair()

    encrypted_key, nonce, ciphertext = encrypt_for_recipient(
        b"Confidential message",
        public_key,
    )

    with pytest.raises(ValueError):
        decrypt_from_sender(
            attacker_private,
            encrypted_key,
            nonce,
            ciphertext,
        )


def test_modified_aad_rejected():
    private_key, public_key = generate_keypair()

    encrypted_key, nonce, ciphertext = encrypt_for_recipient(
        b"Confidential message",
        public_key,
        aad=b"metadata",
    )

    with pytest.raises(InvalidTag):
        decrypt_from_sender(
            private_key,
            encrypted_key,
            nonce,
            ciphertext,
            aad=b"modified metadata",
        )
