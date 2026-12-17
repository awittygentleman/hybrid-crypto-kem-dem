
import os

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.asymmetric.rsa import (
    RSAPrivateKey,
    RSAPublicKey,
)

from .dem_aesgcm import encrypt, decrypt


def generate_keypair() -> tuple[RSAPrivateKey, RSAPublicKey]:
    private_key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=3072,
    )

    return private_key, private_key.public_key()


def encrypt_for_recipient(
    plaintext: bytes,
    recipient_public_key: RSAPublicKey,
    aad: bytes | None = None,
) -> tuple[bytes, bytes, bytes]:

    aes_key = os.urandom(32)

    encrypted_key = recipient_public_key.encrypt(
        aes_key,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None,
        ),
    )

    nonce, ciphertext = encrypt(plaintext, aes_key, aad)

    return encrypted_key, nonce, ciphertext


def decrypt_from_sender(
    recipient_private_key: RSAPrivateKey,
    encrypted_key: bytes,
    nonce: bytes,
    ciphertext: bytes,
    aad: bytes | None = None,
) -> bytes:

    aes_key = recipient_private_key.decrypt(
        encrypted_key,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None,
        ),
    )

    return decrypt(nonce, ciphertext, aes_key, aad)
