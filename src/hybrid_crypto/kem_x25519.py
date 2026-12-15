
from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey,
    X25519PublicKey,
)
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    PublicFormat,
)


def generate_keypair() -> tuple[X25519PrivateKey, bytes]:
    """Generate an ephemeral X25519 key pair."""

    private_key = X25519PrivateKey.generate()

    public_key = private_key.public_key().public_bytes(
        encoding=Encoding.Raw,
        format=PublicFormat.Raw,
    )

    return private_key, public_key


def derive_shared_secret(
    private_key: X25519PrivateKey,
    peer_public_key_bytes: bytes,
) -> bytes:
    """Derive a shared secret using the peer's public key."""

    peer_public_key = X25519PublicKey.from_public_bytes(
        peer_public_key_bytes
    )

    return private_key.exchange(peer_public_key)
