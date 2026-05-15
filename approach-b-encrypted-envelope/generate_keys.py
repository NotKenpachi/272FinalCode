"""
Generate Ed25519 signing key pairs for sender and receiver (Approach B).

Output (written to ./keys/):
  sender.priv     — sender private signing key (PEM)
  sender.pub      — sender public signing key (PEM)
  receiver.priv   — receiver private signing key (PEM)
  receiver.pub    — receiver public signing key (PEM)

Both sides ship the *other* side's public key out-of-band (i.e. you copy
receiver.pub to the sender's keys/ directory and vice versa).  For this
assessment both key files live in the same directory since we run on loopback.
"""

import os

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

KEYS_DIR = os.path.join(os.path.dirname(__file__), "keys")


def _save_private(key: Ed25519PrivateKey, path: str) -> None:
    with open(path, "wb") as f:
        f.write(key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        ))


def _save_public(key: Ed25519PrivateKey, path: str) -> None:
    with open(path, "wb") as f:
        f.write(key.public_key().public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        ))


def generate_pair(name: str) -> None:
    priv = Ed25519PrivateKey.generate()
    _save_private(priv, os.path.join(KEYS_DIR, f"{name}.priv"))
    _save_public(priv, os.path.join(KEYS_DIR, f"{name}.pub"))
    print(f"  {name}.priv / {name}.pub  written.")


def main() -> None:
    os.makedirs(KEYS_DIR, exist_ok=True)
    print("Generating Ed25519 signing key pairs ...")
    generate_pair("sender")
    generate_pair("receiver")
    print(f"Done. Keys written to '{KEYS_DIR}'.")


if __name__ == "__main__":
    main()
