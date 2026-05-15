"""Generate a 4 GB test file of zero bytes for transfer testing."""

import os
import sys

FILE_PATH = "test_4gb.bin"
FILE_SIZE = 4 * 1024 * 1024 * 1024  # 4 GB
CHUNK_SIZE = 4 * 1024 * 1024         # write 4 MB at a time

def generate(path: str = FILE_PATH, size: int = FILE_SIZE) -> None:
    written = 0
    chunk = b"\x00" * CHUNK_SIZE
    with open(path, "wb") as f:
        while written < size:
            remaining = size - written
            to_write = min(CHUNK_SIZE, remaining)
            f.write(chunk[:to_write])
            written += to_write
            pct = written * 100 // size
            print(f"\r  {pct:3d}%  {written // (1024*1024):5d} MB / {size // (1024*1024)} MB", end="", flush=True)
    print(f"\nDone. Written {written} bytes to '{path}'.")

if __name__ == "__main__":
    path = sys.argv[1] if len(sys.argv) > 1 else FILE_PATH
    if os.path.exists(path):
        print(f"'{path}' already exists — delete it first if you want to regenerate.")
        sys.exit(0)
    generate(path)
