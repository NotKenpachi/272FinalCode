"""
Approach B — Application-Layer Encrypted Envelope Sender

See receiver.py for the full protocol description.

Usage:
  python sender.py --file FILE [--host HOST] [--port PORT]
"""

import argparse
import hashlib
import os
import socket
import struct
import sys

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

KEYS_DIR      = os.path.join(os.path.dirname(__file__), "keys")
DEFAULT_HOST  = "127.0.0.1"
DEFAULT_PORT  = 9001

CHUNK_SIZE    = 1 * 1024 * 1024   # 1 MB plaintext per chunk
AES_KEY_LEN   = 32
NONCE_LEN     = 12
SESSION_ID_LEN = 32
DIGEST_SIZE   = 32

EOF_SENTINEL  = 0xFFFFFFFF
HDR_INDEX_FMT = "!I"
HDR_LEN_FMT   = "!I"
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


def load_private_key(path: str):
    with open(path, "rb") as f:
        return serialization.load_pem_private_key(f.read(), password=None)


def load_public_key(path: str):
    with open(path, "rb") as f:
        return serialization.load_pem_public_key(f.read())


def send(file_path: str, host: str, port: int) -> None:
    if not os.path.isfile(file_path):
        print(f"[sender-b] File not found: {file_path}", file=sys.stderr)
        sys.exit(1)

    file_size = os.path.getsize(file_path)

    sender_sign_key   = load_private_key(os.path.join(KEYS_DIR, "sender.priv"))
    receiver_verify_key = load_public_key(os.path.join(KEYS_DIR, "receiver.pub"))

    conn = socket.create_connection((host, port))
    print(f"[sender-b] Connected to {host}:{port}")

    try:
        with conn:
            # ── Step 1a: Receive receiver's ephemeral ECDH key + session_id ─
            session_id          = recv_exact(conn, SESSION_ID_LEN)
            recv_ecdh_pub_bytes = recv_exact(conn, 32)
            (recv_sig_len,)     = struct.unpack("!H", recv_exact(conn, 2))
            recv_signature      = recv_exact(conn, recv_sig_len)

            # Verify receiver's signature over (session_id || receiver_ecdh_pub)
            try:
                receiver_verify_key.verify(recv_signature, session_id + recv_ecdh_pub_bytes)
            except Exception:
                raise ValueError("Receiver ECDH signature verification FAILED — aborting.")

            print("[sender-b] Receiver identity verified.")

            # ── Step 1b: Generate our ephemeral ECDH key, sign, and send ───
            ecdh_priv = X25519PrivateKey.generate()
            ecdh_pub_bytes = ecdh_priv.public_key().public_bytes(
                serialization.Encoding.Raw, serialization.PublicFormat.Raw
            )

            signed_material = session_id + ecdh_pub_bytes
            signature = sender_sign_key.sign(signed_material)
            sig_len = struct.pack("!H", len(signature))
            conn.sendall(ecdh_pub_bytes + sig_len + signature)

            # ── Step 1c: ECDH + HKDF → AES-256-GCM key ────────────────────
            recv_ecdh_pub = X25519PublicKey.from_public_bytes(recv_ecdh_pub_bytes)
            shared_secret = ecdh_priv.exchange(recv_ecdh_pub)

            aes_key = HKDF(
                algorithm=hashes.SHA256(),
                length=AES_KEY_LEN,
                salt=session_id,
                info=HKDF_INFO,
            ).derive(shared_secret)
            aesgcm = AESGCM(aes_key)
            print(f"[sender-b] Session key established. Sending '{file_path}' ({file_size:,} bytes) ...")

            # ── Step 2: Encrypt and send chunks ────────────────────────────
            h = hashlib.sha256()
            bytes_sent    = 0
            chunk_index   = 0

            with open(file_path, "rb") as f:
                while True:
                    plaintext = f.read(CHUNK_SIZE)
                    if not plaintext:
                        break

                    h.update(plaintext)

                    # Nonce: 12 bytes, first 4 = chunk_index (big-endian), rest zeros.
                    # This guarantees uniqueness within a session as long as chunk
                    # count stays below 2^32, which a 4 GB / 1 MB file never reaches.
                    nonce = struct.pack("!I", chunk_index) + b"\x00" * 8

                    aad = struct.pack(HDR_INDEX_FMT, chunk_index)
                    ciphertext = aesgcm.encrypt(nonce, plaintext, aad)  # includes 16-byte tag

                    frame = (
                        struct.pack(HDR_INDEX_FMT, chunk_index) +
                        struct.pack(HDR_LEN_FMT, len(ciphertext)) +
                        nonce +
                        ciphertext
                    )
                    conn.sendall(frame)

                    bytes_sent += len(plaintext)
                    chunk_index += 1
                    pct = bytes_sent * 100 // file_size
                    print(f"\r[sender-b] Sent {bytes_sent / (1024*1024):,.1f} MB  ({pct}%)", end="", flush=True)

            # ── Step 3: Send EOF sentinel + plaintext digest ────────────────
            digest = h.digest()
            conn.sendall(struct.pack(HDR_INDEX_FMT, EOF_SENTINEL) + digest)
            print(f"\n[sender-b] EOF sent. SHA-256: {digest.hex()}")

    except Exception as exc:
        print(f"\n[sender-b] ERROR: {exc}", file=sys.stderr)
        sys.exit(1)


def main():
    parser = argparse.ArgumentParser(description="Approach B application-layer sender")
    parser.add_argument("--file", required=True, help="Path to the file to send")
    parser.add_argument("--host", default=DEFAULT_HOST)
    parser.add_argument("--port", default=DEFAULT_PORT, type=int)
    args = parser.parse_args()
    send(args.file, args.host, args.port)


if __name__ == "__main__":
    main()
