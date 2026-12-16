
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF


def derive_key(
    shared_secret: bytes,
    salt: bytes | None = None,
    info: bytes = b"hybrid-crypto-kem-dem",
) -> bytes:
    """Derive a 256-bit AES key from a shared secret using HKDF-SHA256."""

    hkdf = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        info=info,
    )

    return hkdf.derive(shared_secret)
