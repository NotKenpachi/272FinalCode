# CMPE-272 — Secure 4 GB File Transfer (Question 10)

Two architecturally distinct implementations of secure file transfer over an untrusted network, both satisfying CIAA (Confidentiality, Integrity, Authenticity, Availability).

| | Approach A | Approach B |
|---|---|---|
| **Security layer** | Transport (TLS 1.3) | Application (hand-rolled envelope) |
| **Key exchange** | Embedded in TLS handshake (ECDHE) | Explicit X25519 ECDHE, signed with Ed25519 |
| **Auth mechanism** | Mutual X.509 certificates | Pre-distributed Ed25519 signing keys |
| **Encryption** | TLS record layer (AES-GCM or ChaCha20) | AES-256-GCM, per-chunk counter nonce |
| **Directory** | `approach-a-tls-mtls/` | `approach-b-encrypted-envelope/` |

---

## Prerequisites

```bash
pip install cryptography
```

Python 3.10+ required. No other third-party packages needed.

---

## Step 0 — Generate the 4 GB test file

```bash
python generate_test_file.py
# produces test_4gb.bin (~4 GB of zero bytes)
```

Or with dd (Linux/macOS):
```bash
dd if=/dev/urandom of=test_4gb.bin bs=1M count=4096
```

---

## Approach A — Mutual TLS Streaming

### 1. Generate certificates (one time)

```bash
cd approach-a-tls-mtls
python generate_certs.py
cd ..
```

This writes `certs/ca.crt`, `certs/server.{crt,key}`, and `certs/client.{crt,key}`.

### 2. Start the receiver (Terminal 1)

```bash
python approach-a-tls-mtls/receiver.py
```

Default: listens on `127.0.0.1:9000`.

### 3. Start the sender (Terminal 2)

```bash
python approach-a-tls-mtls/sender.py --file test_4gb.bin
```

### 4. Verify the received file

```bash
python verify_hash.py test_4gb.bin received_a.bin
# Both lines must show the same SHA-256 digest.
```

### Failure tests

```bash
# Wrong client cert — authenticity check fails closed:
# (temporarily swap client.crt for server.crt in sender.py CERTS_DIR and re-run)

# Tamper test — flip a byte after receiving and re-verify:
python verify_hash.py received_a.bin test_4gb.bin
```

---

## Approach B — Application-Layer Encrypted Envelope

### 1. Generate signing keys (one time)

```bash
cd approach-b-encrypted-envelope
python generate_keys.py
cd ..
```

This writes `keys/sender.{priv,pub}` and `keys/receiver.{priv,pub}`.

### 2. Start the receiver (Terminal 1)

```bash
python approach-b-encrypted-envelope/receiver.py
```

Default: listens on `127.0.0.1:9001`.

### 3. Start the sender (Terminal 2)

```bash
python approach-b-encrypted-envelope/sender.py --file test_4gb.bin
```

### 4. Verify the received file

```bash
python verify_hash.py test_4gb.bin received_b.bin
# Both lines must show the same SHA-256 digest.
```

---

## Command-line options (all scripts)

| Flag | Default | Description |
|---|---|---|
| `--host` | `127.0.0.1` | IP to bind/connect to |
| `--port` | `9000` (A) / `9001` (B) | TCP port |
| `--output` | `received_a.bin` / `received_b.bin` | Output filename (receiver only) |
| `--file` | *(required)* | File to send (sender only) |

---

## Security notes

- No secrets are stored in source code. Keys and certificates are read from files at runtime.
- Received bytes are always written to a temp file first; the final name is only assigned after hash verification passes.
- A verification failure exits with a non-zero code and deletes the temp file.
