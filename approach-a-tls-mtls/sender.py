"""
Approach A — mTLS Streaming Sender

Opens a mutually-authenticated TLS connection to the receiver, streams a file
in fixed-size chunks (each prefixed with a 4-byte length header), then sends
an EOF sentinel followed by the SHA-256 digest of the plaintext.

TLS handles confidentiality and integrity on the wire; mutual certificate
verification handles authenticity. The end-of-file hash gives an additional
end-to-end plaintext integrity check independent of the TLS record layer.

Usage:
  python sender.py --file FILE [--host HOST] [--port PORT]
"""

import argparse
import hashlib
import os
import socket
import ssl
import struct
import sys

CHUNK_SIZE    = 1 * 1024 * 1024   # 1 MB send buffer
CERTS_DIR     = os.path.join(os.path.dirname(__file__), "certs")
DEFAULT_HOST  = "127.0.0.1"
DEFAULT_PORT  = 9000

HEADER_FMT  = "!I"
HEADER_SIZE = struct.calcsize(HEADER_FMT)


def send(file_path: str, host: str, port: int) -> None:
    if not os.path.isfile(file_path):
        print(f"[sender] File not found: {file_path}", file=sys.stderr)
        sys.exit(1)

    file_size = os.path.getsize(file_path)

    # Build mTLS client context — present our client cert, verify server cert
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.load_cert_chain(
        certfile=os.path.join(CERTS_DIR, "client.crt"),
        keyfile=os.path.join(CERTS_DIR, "client.key"),
    )
    ctx.load_verify_locations(cafile=os.path.join(CERTS_DIR, "ca.crt"))
    ctx.verify_mode = ssl.CERT_REQUIRED
    ctx.check_hostname = False  # loopback — hostname doesn't match "server" CN

    raw_sock = socket.create_connection((host, port))
    try:
        with ctx.wrap_socket(raw_sock, server_hostname=host) as tls:
            print(f"[sender] mTLS handshake complete. Connected to {host}:{port}")
            print(f"[sender] Sending '{file_path}' ({file_size:,} bytes) ...")

            h = hashlib.sha256()
            bytes_sent = 0

            with open(file_path, "rb") as f:
                while True:
                    chunk = f.read(CHUNK_SIZE)
                    if not chunk:
                        break
                    h.update(chunk)
                    header = struct.pack(HEADER_FMT, len(chunk))
                    tls.sendall(header + chunk)
                    bytes_sent += len(chunk)
                    pct = bytes_sent * 100 // file_size
                    print(f"\r[sender] Sent {bytes_sent / (1024*1024):,.1f} MB  ({pct}%)", end="", flush=True)

            # EOF sentinel (length = 0) + 32-byte digest
            digest = h.digest()
            tls.sendall(struct.pack(HEADER_FMT, 0) + digest)
            print(f"\n[sender] EOF sent. SHA-256: {digest.hex()}")
            # Wait for receiver ACK before closing — prevents Windows from
            # dropping buffered TLS data when the socket closes prematurely.
            tls.recv(1)

    except Exception as exc:
        print(f"\n[sender] ERROR: {exc}", file=sys.stderr)
        sys.exit(1)


def main():
    parser = argparse.ArgumentParser(description="Approach A mTLS sender")
    parser.add_argument("--file", required=True, help="Path to file to send")
    parser.add_argument("--host", default=DEFAULT_HOST)
    parser.add_argument("--port", default=DEFAULT_PORT, type=int)
    args = parser.parse_args()
    send(args.file, args.host, args.port)


if __name__ == "__main__":
    main()
