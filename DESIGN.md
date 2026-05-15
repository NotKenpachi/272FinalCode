# DESIGN.md — Secure 4 GB File Transfer

## Approach A — Mutual TLS Streaming

### Architecture

```
Sender                                      Receiver
  |                                              |
  |--- TCP connect ─────────────────────────────>|
  |<── TLS ClientHello / ServerHello ───────────>|
  |    (ECDHE key exchange embedded in TLS)      |
  |<── mutual cert exchange + verification ─────>|
  |                                              |
  |  [TLS record layer: AES-GCM or ChaCha20]    |
  |--- [4B len] [1 MB chunk] ──────────────────>|  (repeated)
  |--- [4B len=0] [32B SHA-256 digest] ────────>|
  |                                              |
  |           (receiver verifies hash,           |
  |            renames tmp → final file)         |
```

### Key Exchange & Key Management

- A local CA is generated once with `generate_certs.py`.  
- The CA signs a server certificate (SAN: `localhost`, `127.0.0.1`) and a client certificate.  
- `ssl.SSLContext` with `CERT_REQUIRED` on both sides enforces mutual authentication.  
- The TLS 1.3 handshake performs ECDHE internally; the session key is never visible to application code.  
- Keys and certs live in `certs/` (gitignored). Only the CA cert is a shared trust anchor.

### Chunking & Framing

- Chunk size: **1 MB** (`CHUNK_SIZE = 1 * 1024 * 1024`).  
  Rationale: large enough to amortize syscall overhead; small enough to fit in memory many times over; keeps chunk-count well within a 32-bit counter for a 4 GB file (4096 chunks).  
- Each chunk is prefixed with a 4-byte big-endian length (`!I`).  
- An EOF sentinel (length = 0) is followed by the 32-byte raw SHA-256 digest of the full plaintext.  
- Receiver writes to a temp file, computes a running SHA-256, compares against the sender's digest, and only calls `os.replace()` on success.

### Exact Algorithms & Parameters

| Layer | Algorithm | Parameters |
|---|---|---|
| Transport encryption | TLS 1.3 (negotiated) | AES-256-GCM or ChaCha20-Poly1305 (Python ssl / OpenSSL choice) |
| Key exchange | ECDHE (inside TLS) | P-256 or X25519 (negotiated) |
| Certificate signature | RSA | 2048-bit, SHA-256 |
| End-to-end integrity | SHA-256 | Full plaintext digest |
| Cert validity | 365 days | Self-signed CA |

### Threat Model — Approach A

| Threat | CIAA | Mitigation |
|---|---|---|
| Passive eavesdropper records TCP stream | Confidentiality | All bytes travel inside TLS records; key material never appears in plaintext on the wire. |
| Active MITM modifies bytes mid-flight | Integrity | TLS AEAD tag covers every record; any modification causes the TLS layer to abort. Additionally, the end-of-file SHA-256 digest catches any truncation or reordering. |
| Attacker spoofs sender or receiver | Authenticity | `ssl.CERT_REQUIRED` on both sides; the handshake fails closed if the presented certificate is not signed by the shared CA. No self-signed-cert bypass. |
| Replay of an earlier valid transfer | Integrity / Authenticity | TLS 1.3 performs a fresh ECDHE handshake per session with a new random; replaying an old session record is rejected by TLS sequence numbers and the fresh session key. |
| Connection drops at 80% | Availability | Receiver writes to a temp file only. On any exception the temp file is deleted and the receiver exits non-zero. The partial file is never renamed to the final output path. |
| Untrusted intermediary | N/A | Approach A is direct sender → receiver; no broker is involved. |

---

## Approach B — Application-Layer Encrypted Envelope

### Architecture

```
Sender                                      Receiver
  |                                              |
  |--- TCP connect ─────────────────────────────>|
  |                                              |
  |  ── Handshake ────────────────────────────── |
  |<── session_id(32) | recv_ecdh_pub(32)        |
  |    | sig_len(2) | Ed25519_sig ──────────────<|
  |--- sender_ecdh_pub(32) | sig_len(2)          |
  |    | Ed25519_sig ──────────────────────────>|
  |                                              |
  |  Both sides: ECDH(X25519) → HKDF-SHA256 → AES-256-GCM key
  |                                              |
  |  ── Data ─────────────────────────────────── |
  |--- [4B idx][2B ct_len][12B nonce]            |
  |    [ciphertext + 16B GCM tag] ─────────────>|  (repeated)
  |--- [4B 0xFFFFFFFF][32B SHA-256] ───────────>|
  |                                              |
  |           (receiver decrypts each chunk,     |
  |            verifies hash, renames file)      |
```

### Key Exchange & Key Management

- **Long-term identity:** Ed25519 key pairs generated once with `generate_keys.py`. Each side holds its own private key and the other side's public key. These are the only out-of-band distributed materials.  
- **Ephemeral session key:** Both sides generate a fresh X25519 key pair per connection. They exchange the raw 32-byte public keys over the wire, each signed with their Ed25519 identity key over `(session_id || ecdh_pub)`.  
- **Session binding:** The receiver generates a 32-byte random `session_id` and sends it first. It is used as the HKDF salt, binding the derived key to this specific session. This prevents replay of a prior handshake.  
- **Key derivation:** `HKDF(SHA-256, ikm=ECDH_shared_secret, salt=session_id, info=b"cmpe272-approach-b-v1")` → 32-byte AES-256-GCM key.  
- Forward secrecy: The X25519 ephemeral keys are discarded after derivation. Compromise of the Ed25519 signing keys at a later date does not reveal past session keys.

### Chunking & Framing

- Chunk size: **1 MB** plaintext per chunk. Same rationale as Approach A.  
- Per-chunk nonce: 12 bytes. First 4 bytes = chunk index (big-endian), remaining 8 bytes = zero. This guarantees nonce uniqueness within a session: for a 4 GB / 1 MB file there are 4096 chunks, far below the 2^32 counter limit.  
- Per-chunk AAD (associated data): the 4-byte chunk index. This binds the ciphertext to its position in the stream; reordering or duplicating a chunk causes the AESGCM.decrypt call to fail.  
- Frame layout: `[4B index][2B ct_len][12B nonce][ciphertext + 16B GCM tag]`.  
- EOF sentinel: chunk index `0xFFFFFFFF` followed by the 32-byte raw SHA-256 digest.

### Exact Algorithms & Parameters

| Layer | Algorithm | Parameters |
|---|---|---|
| Identity / mutual auth | Ed25519 | 256-bit, PyCA `cryptography` |
| Ephemeral key exchange | X25519 ECDHE | 256-bit, PyCA `cryptography` |
| Key derivation | HKDF-SHA256 | salt = session_id, info = "cmpe272-approach-b-v1", length = 32 bytes |
| Symmetric encryption | AES-256-GCM | 256-bit key, 12-byte nonce, 16-byte tag |
| End-to-end integrity | SHA-256 | Full plaintext digest |
| Chunk size | 1 MB | 4096 chunks for a 4 GB file |

### Threat Model — Approach B

| Threat | CIAA | Mitigation |
|---|---|---|
| Passive eavesdropper records TCP stream | Confidentiality | Every chunk is AES-256-GCM encrypted. The ECDH shared secret and derived key never appear on the wire. Only ephemeral ECDH public keys are transmitted in plaintext. |
| Active MITM modifies bytes mid-flight | Integrity | Each chunk's GCM tag covers the ciphertext and the chunk index (AAD). Any byte flip causes `AESGCM.decrypt` to raise `InvalidTag` and abort. The final SHA-256 digest provides an independent plaintext-level check. |
| Attacker spoofs sender or receiver | Authenticity | Both ECDH public keys are signed with Ed25519 identity keys. A MITM cannot produce a valid signature without the private key; verification failure aborts the handshake before any data flows. |
| Replay of an earlier valid transfer | Integrity / Authenticity | The receiver generates a fresh `session_id` (32 bytes of `os.urandom`) per connection. It is used as the HKDF salt, making the derived key session-unique. Replaying a prior handshake produces a different key and decryption fails. |
| Connection drops at 80% | Availability | Same temp-file strategy as Approach A: partial file is deleted on any exception; the final filename is only assigned after hash verification. |
| Untrusted intermediary | N/A | Approach B is also direct sender → receiver with no broker. |

---

## CIAA Summary

| Property | Approach A mechanism | Approach B mechanism |
|---|---|---|
| Confidentiality | TLS 1.3 record encryption (AES-GCM / ChaCha20-Poly1305) | AES-256-GCM per chunk, key from X25519 ECDHE + HKDF |
| Integrity | TLS AEAD tag per record + SHA-256 end-to-end plaintext hash | GCM tag per chunk (with AAD chunk index) + SHA-256 end-to-end plaintext hash |
| Authenticity | Mutual X.509 certificates signed by shared CA; `ssl.CERT_REQUIRED` | Ed25519 signatures over ephemeral ECDH keys; fresh handshake per session |
| Availability | TCP retransmission + fail-safe temp file; partial file deleted on drop | TCP retransmission + fail-safe temp file; partial file deleted on drop |

## Forward Secrecy

Both approaches achieve forward secrecy:

- **Approach A:** TLS 1.3 mandates ephemeral key exchange (ECDHE); static RSA key exchange was removed in TLS 1.3. Compromise of the certificate's private key after the session completes cannot decrypt recorded traffic.  
- **Approach B:** X25519 ephemeral keys are generated per-session and discarded after HKDF derivation. Compromise of the long-term Ed25519 signing keys does not expose any session key.

Forward secrecy matters here because the 4 GB file may be sensitive, the network path is fully untrusted (an adversary can record the entire session), and the long-term keys may be compromised later (e.g. key theft, legal process). If the session key is not derivable from static material, past sessions remain confidential.
