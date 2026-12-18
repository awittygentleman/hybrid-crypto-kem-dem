
from src.hybrid_crypto.kem_x25519 import generate_keypair
from src.hybrid_crypto.hybrid_cipher import (
    encrypt_for_recipient,
    decrypt_from_sender,
)


def main():
    print("=== Hybrid Cryptography Demo ===\n")

    # 1. Bob generates his key pair
    bob_private, bob_public = generate_keypair()
    print("[1] Bob generated his X25519 key pair.")

    # 2. Alice prepares her message
    plaintext = b"Hello Bob! This message is protected."

    # 3. Alice encrypts the message for Bob
    ephemeral_public, salt, nonce, ciphertext = (
        encrypt_for_recipient(plaintext, bob_public)
    )
    print("[2] Alice encrypted the message using AES-256-GCM.")

    # 4. Alice sends the public parameters and ciphertext
    print("[3] Alice sends the encrypted package to Bob.")
    print(f"    Ephemeral public key: {len(ephemeral_public)} bytes")
    print(f"    HKDF salt:           {len(salt)} bytes")
    print(f"    AES-GCM nonce:       {len(nonce)} bytes")
    print(f"    Ciphertext + tag:    {len(ciphertext)} bytes")

    # 5. Bob decrypts the message
    recovered = decrypt_from_sender(
        bob_private,
        ephemeral_public,
        salt,
        nonce,
        ciphertext,
    )

    print("\n[4] Bob successfully decrypted the message.")
    print(f"    Recovered message: {recovered.decode()}")

    assert recovered == plaintext
    print("\nSUCCESS: Message integrity verified.")


if __name__ == "__main__":
    main()
