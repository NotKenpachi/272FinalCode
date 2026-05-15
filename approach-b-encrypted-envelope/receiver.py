"""
Approach B — Application-Layer Encrypted Envelope Receiver

Protocol (over plain TCP):
  1. Handshake
     a. Receiver sends its ephemeral X25519 public key + Ed25519 signature over
        (session_id || receiver_ecdh_pub).
     b. Sender sends its ephemeral X25519 public key + Ed25519 signature over
        (session_id || sender_ecdh_pub).
     c. Both sides derive the same AES-256-GCM key via ECDH + HKDF-SHA256.
        The session_id (random 32 bytes chosen by receiver) binds all keys to
        this session and prevents replay of a prior handshake.
  2. Data transfer
     Each chunk is framed as:
       [4-byte chunk index (big-endian uint32)]
       [4-byte ciphertext length (big-endian uint32)]
       [12-byte AES-GCM nonce]
       [ciphertext + 16-byte GCM tag]
     A chunk index of 0xFFFFFFFF signals EOF; that frame carries no ciphertext
     but is followed by a 32-byte SHA-256 digest of the full plaintext.
  3. Integrity check
     Receiver decrypts each chunk, hashes the plaintext, and after EOF compares
     the running hash against the sender's digest.  Mismatch → abort + delete.

Usage:
  python receiver.py [--host HOST] [--port PORT] [--output OUTPUT]
"""

import argparse
import hashlib
import os
import socket
import struct
import sys
import tempfile

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

KEYS_DIR      = os.path.join(os.path.dirname(__file__), "keys")
DEFAULT_HOST  = "127.0.0.1"
DEFAULT_PORT  = 9001
DEFAULT_OUT   = "received_b.bin"

AES_KEY_LEN   = 32   # AES-256
NONCE_LEN     = 12   # GCM standard nonce
SESSION_ID_LEN = 32
DIGEST_SIZE   = 32

# Framing constants
EOF_SENTINEL  = 0xFFFFFFFF
HDR_INDEX_FMT = "!I"   # chunk index
HDR_LEN_FMT   = "!I"   # ciphertext length (max 65535; actual payload ≤ 1 MB+tag)
HDR_INDEX_SZ  = struct.calcsize(HDR_INDEX_FMT)
HDR_LEN_SZ    = struct.calcsize(HDR_LEN_FMT)

HKDF_INFO     = b"cmpe272-approach-b-v1"


def recv_exact(sock: socket.socket, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        data = sock.recv(n - len(buf))
        if not data:
            raise ConnectionError(f"Connection closed after {len(buf)}/{n} bytes.")
        buf.extend(data)
    return bytes(buf)


def load_public_key(path: str) -> Ed25519PublicKey:
    with open(path, "rb") as f:
        return serialization.load_pem_public_key(f.read())


def load_private_key(path: str):
    with open(path, "rb") as f:
        return serialization.load_pem_private_key(f.read(), password=None)


def receive(host: str, port: int, output_path: str) -> None:
    # Load our signing key and the sender's verification key
    receiver_sign_key = load_private_key(os.path.join(KEYS_DIR, "receiver.priv"))
    sender_verify_key = load_public_key(os.path.join(KEYS_DIR, "sender.pub"))

    raw_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    raw_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    raw_sock.bind((host, port))
    raw_sock.listen(1)
    print(f"[receiver-b] Listening on {host}:{port} (plain TCP + app-layer crypto) ...")

    conn, addr = raw_sock.accept()
    raw_sock.close()
    print(f"[receiver-b] Connection from {addr}")

    tmp_path = None
    try:
        with conn:
            # ── Step 1a: Generate ephemeral ECDH key pair ──────────────────
            session_id = os.urandom(SESSION_ID_LEN)
            ecdh_priv = X25519PrivateKey.generate()
            ecdh_pub_bytes = ecdh_priv.public_key().public_bytes(
                serialization.Encoding.Raw, serialization.PublicFormat.Raw
            )

            # Sign (session_id || our_ecdh_pub) with our Ed25519 key
            signed_material = session_id + ecdh_pub_bytes
            signature = receiver_sign_key.sign(signed_material)

            # Send: session_id (32) | ecdh_pub (32) | sig_len (2) | sig
            sig_len = struct.pack("!H", len(signature))
            conn.sendall(session_id + ecdh_pub_bytes + sig_len + signature)

            # ── Step 1b: Receive sender's ephemeral ECDH key + signature ───
            sender_ecdh_pub_bytes = recv_exact(conn, 32)
            (sender_sig_len,) = struct.unpack("!H", recv_exact(conn, 2))
            sender_signature = recv_exact(conn, sender_sig_len)

            # Verify sender's signature over (session_id || sender_ecdh_pub)
            try:
                sender_verify_key.verify(sender_signature, session_id + sender_ecdh_pub_bytes)
            except Exception:
                raise ValueError("Sender ECDH signature verification FAILED — aborting.")

            print("[receiver-b] Handshake verified. Deriving session key ...")

            # ── Step 1c: ECDH + HKDF → AES-256-GCM key ────────────────────
            from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PublicKey
            sender_ecdh_pub = X25519PublicKey.from_public_bytes(sender_ecdh_pub_bytes)
            shared_secret = ecdh_priv.exchange(sender_ecdh_pub)

            aes_key = HKDF(
                algorithm=hashes.SHA256(),
                length=AES_KEY_LEN,
                salt=session_id,
                info=HKDF_INFO,
            ).derive(shared_secret)
            aesgcm = AESGCM(aes_key)
            print("[receiver-b] Session key established. Receiving file ...")

            # ── Step 2: Receive encrypted chunks ───────────────────────────
            fd, tmp_path = tempfile.mkstemp(
                dir=os.path.dirname(os.path.abspath(output_path)) or "."
            )
            h = hashlib.sha256()
            bytes_received = 0
            expected_index = 0

            with os.fdopen(fd, "wb") as tmp_f:
                while True:
                    (chunk_index,) = struct.unpack(HDR_INDEX_FMT, recv_exact(conn, HDR_INDEX_SZ))

                    if chunk_index == EOF_SENTINEL:
                        sender_digest = recv_exact(conn, DIGEST_SIZE).hex()
                        break

                    if chunk_index != expected_index:
                        raise ValueError(
                            f"Chunk index out of order: got {chunk_index}, expected {expected_index}."
                        )

                    (ct_len,) = struct.unpack(HDR_LEN_FMT, recv_exact(conn, HDR_LEN_SZ))
                    nonce = recv_exact(conn, NONCE_LEN)
                    ciphertext = recv_exact(conn, ct_len)  # includes 16-byte GCM tag

                    # Associated data binds chunk index to this ciphertext
                    aad = struct.pack(HDR_INDEX_FMT, chunk_index)
                    plaintext = aesgcm.decrypt(nonce, ciphertext, aad)

                    h.update(plaintext)
                    tmp_f.write(plaintext)
                    bytes_received += len(plaintext)
                    expected_index += 1
                    print(f"\r[receiver-b] Received {bytes_received / (1024*1024):,.1f} MB", end="", flush=True)

            print()

            # ── Step 3: Verify end-to-end plaintext hash ───────────────────
            local_digest = h.hexdigest()
            if local_digest != sender_digest:
                raise ValueError(
                    f"Hash MISMATCH — file corrupted.\n"
                    f"  sender:   {sender_digest}\n"
                    f"  receiver: {local_digest}"
                )

            os.replace(tmp_path, output_path)
            tmp_path = None
            print(f"[receiver-b] Hash verified: {local_digest}")
            print(f"[receiver-b] File saved to '{output_path}' ({bytes_received:,} bytes).")

    except Exception as exc:
        print(f"\n[receiver-b] ERROR: {exc}", file=sys.stderr)
        if tmp_path and os.path.exists(tmp_path):
            os.remove(tmp_path)
            print("[receiver-b] Partial temp file deleted.", file=sys.stderr)
        sys.exit(1)


def main():
    parser = argparse.ArgumentParser(description="Approach B application-layer receiver")
    parser.add_argument("--host",   default=DEFAULT_HOST)
    parser.add_argument("--port",   default=DEFAULT_PORT, type=int)
    parser.add_argument("--output", default=DEFAULT_OUT)
    args = parser.parse_args()
    receive(args.host, args.port, args.output)


if __name__ == "__main__":
    main()
