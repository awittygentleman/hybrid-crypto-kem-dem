
from src.hybrid_crypto.kem_x25519 import generate_keypair
from src.hybrid_crypto.hybrid_cipher import (
    encrypt_for_recipient,
    decrypt_from_sender,
)


def test_hybrid_encryption_decryption():
    # Bob generates his long-term key pair
    bob_private, bob_public = generate_keypair()

    plaintext = b"Hybrid cryptography is working!"

    # Alice encrypts for Bob
    ephemeral_public, salt, nonce, ciphertext = (
        encrypt_for_recipient(plaintext, bob_public)
    )

    # Bob decrypts Alice's message
    recovered = decrypt_from_sender(
        bob_private,
        ephemeral_public,
        salt,
        nonce,
        ciphertext,
    )

    assert recovered == plaintext
