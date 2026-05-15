"""
Approach A — mTLS Streaming Receiver

Listens for an incoming mTLS connection, receives a 4 GB file in fixed chunks,
verifies the SHA-256 hash sent by the sender, and only renames the temp file to
the final output name on success. Partial files are deleted on any failure.

Usage:
  python receiver.py [--host HOST] [--port PORT] [--output OUTPUT]
"""

import argparse
import hashlib
import os
import socket
import ssl
import struct
import sys
import tempfile

CHUNK_SIZE    = 1 * 1024 * 1024   # 1 MB receive buffer
CERTS_DIR     = os.path.join(os.path.dirname(__file__), "certs")
DEFAULT_HOST  = "127.0.0.1"
DEFAULT_PORT  = 9000
DEFAULT_OUT   = "received_a.bin"

# Wire framing: each chunk is preceded by a 4-byte big-endian length field.
# A length of 0 signals end-of-file followed by a 32-byte SHA-256 digest.
HEADER_FMT  = "!I"
HEADER_SIZE = struct.calcsize(HEADER_FMT)
DIGEST_SIZE = 32


def recv_exact(sock: ssl.SSLSocket, n: int) -> bytes:
    """Read exactly n bytes from sock, raising on short read."""
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError(f"Connection closed after {len(buf)}/{n} bytes.")
        buf.extend(chunk)
    return bytes(buf)


def receive(host: str, port: int, output_path: str) -> None:
    # Build mTLS server context — require client certificate
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(
        certfile=os.path.join(CERTS_DIR, "server.crt"),
        keyfile=os.path.join(CERTS_DIR, "server.key"),
    )
    ctx.load_verify_locations(cafile=os.path.join(CERTS_DIR, "ca.crt"))
    ctx.verify_mode = ssl.CERT_REQUIRED   # mutual authentication
    ctx.check_hostname = False

    raw_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    raw_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    raw_sock.bind((host, port))
    raw_sock.listen(1)
    print(f"[receiver] Listening on {host}:{port} (mTLS) ...")

    conn_sock, addr = raw_sock.accept()
    raw_sock.close()  # stop accepting new connections immediately

    tmp_path = None
    try:
        with ctx.wrap_socket(conn_sock, server_side=True) as tls:
            peer_cert = tls.getpeercert()
            if not peer_cert:
                raise ssl.SSLError("Client certificate missing — aborting.")
            print(f"[receiver] mTLS handshake complete. Peer: {addr}")

            # Write to a temp file; only rename on successful hash verification.
            fd, tmp_path = tempfile.mkstemp(dir=os.path.dirname(os.path.abspath(output_path)) or ".")
            h = hashlib.sha256()
            bytes_received = 0

            with os.fdopen(fd, "wb") as tmp_f:
                while True:
                    header = recv_exact(tls, HEADER_SIZE)
                    (length,) = struct.unpack(HEADER_FMT, header)

                    if length == 0:
                        # EOF sentinel — next 32 bytes are the sender's digest
                        sender_digest = recv_exact(tls, DIGEST_SIZE).hex()
                        break

                    chunk = recv_exact(tls, length)
                    h.update(chunk)
                    tmp_f.write(chunk)
                    bytes_received += length
                    mb = bytes_received / (1024 * 1024)
                    print(f"\r[receiver] Received {mb:,.1f} MB", end="", flush=True)

            print()
            local_digest = h.hexdigest()

            if local_digest != sender_digest:
                raise ValueError(
                    f"Hash MISMATCH — transfer corrupted.\n"
                    f"  sender:   {sender_digest}\n"
                    f"  receiver: {local_digest}"
                )

            os.replace(tmp_path, output_path)
            tmp_path = None  # disarm cleanup
            print(f"[receiver] Hash verified: {local_digest}")
            print(f"[receiver] File saved to '{output_path}' ({bytes_received:,} bytes).")
            tls.sendall(b"\x06")  # ACK — tells sender it is safe to close

    except Exception as exc:
        print(f"\n[receiver] ERROR: {exc}", file=sys.stderr)
        if tmp_path and os.path.exists(tmp_path):
            os.remove(tmp_path)
            print("[receiver] Partial temp file deleted.", file=sys.stderr)
        sys.exit(1)


def main():
    parser = argparse.ArgumentParser(description="Approach A mTLS receiver")
    parser.add_argument("--host",   default=DEFAULT_HOST)
    parser.add_argument("--port",   default=DEFAULT_PORT, type=int)
    parser.add_argument("--output", default=DEFAULT_OUT)
    args = parser.parse_args()
    receive(args.host, args.port, args.output)


if __name__ == "__main__":
    main()
