"""SHA-256 file hash utility — shared by both approaches."""

import hashlib
import sys

CHUNK_SIZE = 1 * 1024 * 1024  # 1 MB read buffer


def sha256_file(path: str) -> str:
    """Return the lowercase hex SHA-256 digest of a file, streaming it in chunks."""
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while True:
            block = f.read(CHUNK_SIZE)
            if not block:
                break
            h.update(block)
    return h.hexdigest()


def sha256_stream(stream_iter) -> str:
    """Return the lowercase hex SHA-256 digest of an iterable of bytes chunks."""
    h = hashlib.sha256()
    for chunk in stream_iter:
        h.update(chunk)
    return h.hexdigest()


if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("Usage: python verify_hash.py <file1> [file2 ...]")
        sys.exit(1)
    for path in sys.argv[1:]:
        digest = sha256_file(path)
        print(f"{digest}  {path}")
