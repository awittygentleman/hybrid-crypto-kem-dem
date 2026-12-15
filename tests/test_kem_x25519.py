from src.hybrid_crypto.kem_x25519 import (
    generate_keypair,
    derive_shared_secret,
)


def test_shared_secret_agreement():
    alice_private, alice_public = generate_keypair()
    bob_private, bob_public = generate_keypair()

    alice_secret = derive_shared_secret(alice_private, bob_public)
    bob_secret = derive_shared_secret(bob_private, alice_public)

    assert alice_secret == bob_secret