
import os

from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey,
)

from .kem_x25519 import generate_keypair, derive_shared_secret
from .kdf_hkdf import derive_key
from .dem_aesgcm import encrypt, decrypt


HKDF_INFO = b"hybrid-crypto-kem-dem-v1"


def encrypt_for_recipient(
    plaintext: bytes,
    recipient_public_key: bytes,
    aad: bytes | None = None,
) -> tuple[bytes, bytes, bytes, bytes]:
    """Encrypt a message for an X25519 recipient."""

    # Generate an ephemeral key pair
    ephemeral_private, ephemeral_public = generate_keypair()

    # Establish the shared secret
    shared_secret = derive_shared_secret(
        ephemeral_private,
        recipient_public_key,
    )

    # Generate salt and derive the AES key
    salt = os.urandom(16)

    session_key = derive_key(
        shared_secret,
        salt=salt,
        info=HKDF_INFO,
    )

    # Encrypt the message
    nonce, ciphertext = encrypt(
        plaintext,
        session_key,
        aad,
    )

    return ephemeral_public, salt, nonce, ciphertext


def decrypt_from_sender(
    recipient_private_key: X25519PrivateKey,
    ephemeral_public_key: bytes,
    salt: bytes,
    nonce: bytes,
    ciphertext: bytes,
    aad: bytes | None = None,
) -> bytes:
    """Authenticate and decrypt a message from an ephemeral sender."""

    # Reconstruct the shared secret
    shared_secret = derive_shared_secret(
        recipient_private_key,
        ephemeral_public_key,
    )

    # Reconstruct the AES session key
    session_key = derive_key(
        shared_secret,
        salt=salt,
        info=HKDF_INFO,
    )

    # Authenticate and decrypt
    return decrypt(
        nonce,
        ciphertext,
        session_key,
        aad,
    )
