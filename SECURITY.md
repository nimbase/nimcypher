# Security Policy

## Status

NimCypher is an experimental community port (Monocypher 4.0.3 plus
extensions). Per the README, security-critical uses deserve independent
review. There has been no formal third-party audit. Do not assume
production-grade hardening beyond what is stated below.

## Scope

In scope: the pure-Nim primitives in `src/nimcypher` (ciphers, hashes,
KDFs, key exchange, signatures, RSA, TLS record/handshake code) as built
from this repository.

Out of scope: the C Monocypher FFI bindings under `tests/`
(test-only interop), the OpenSSL CLI used for test provisioning,
benchmark harnesses, and downstream deployments (key management,
protocol composition, server configuration).

## Hardening present

- Constant-time comparison (`constantTimeEqual`) for MACs/tags and
  password-hash checks; AES is a constant-time bitsliced core.
- Key wiping via `wipe` / `Secret[T]` with scope-exit scrubbing.
- X25519/Ed25519 use constant-time field arithmetic (relevant for
  legacy interop paths). Per the transition table below they are no
  longer the recommended choice for new designs.
- ECDSA uses a blinded Montgomery ladder, and RSA uses CRT plus
  blinding, to remove operation patterns.

## Algorithm transition status

Statuses follow the NIST Cryptographic Algorithm Transitions page
(https://csrc.nist.gov/projects/crypto-transitions/timelines), updated
2026-12-30, which supersedes SP 800-131A and NIST IR 8547. This library
is not FIPS-validated; the statuses below guide which algorithms new
designs should prefer. Nothing was removed: deprecated entry points in
the high-level API (`nimcypher/hash`, `nimcypher/sign`,
`nimcypher/ecdsa`, `nimcypher/aes`, `nimcypher/rsa`) carry compile-time
deprecation warnings, and low-level `nimcypher/algos/...` primitives
stay available for interop and legacy verification, documented per
module.

| Algorithm | NIST status | Guidance here |
|---|---|---|
| ECDSA/ECDH P-224/P-256, Ed25519 | Deprecated now; disallowed for signing/new keys after 2027-12-31 (legacy verify only) | Prefer P-384, RSA-PSS, or ML-DSA for new signatures/keys |
| secp256k1 | Non-approved curve, P-256-class strength | Treat like P-256 above |
| RSA (≥2048), ECDSA/ECDH P-384/P-521 | Acceptable through 2028; deprecated from 2029; planned disallowed after 2032 | Current bridge algorithms; smaller RSA keys are rejected unless explicitly allowed for tests |
| RSA PKCS#1 v1.5 key transport, AES-ECB encryption | Disallowed for new protection | Prefer RSA-OAEP/ML-KEM and AES-GCM |
| SHA-1 | Signing disallowed; other protection deprecated through 2030, disallowed from 2031 | Interop only (e.g. RSA-OAEP-SHA1) |
| SHA-224, SHA-512/224, SHA3-224 | Deprecated through 2030, disallowed from 2031 | Use SHA-256 or above |
| HMAC with the hashes above; HMAC keys under 128 bits | Deprecated/acceptable only through 2030 | Use HMAC-SHA-256+ with keys of at least 128 bits |
| AES-128/192/256, SHA-256/384/512/512-256, SHA3-256+ | Acceptable | Unaffected |
| ML-KEM (FIPS 203), ML-DSA (FIPS 204) | Acceptable; recommended defaults ML-KEM-768 and ML-DSA-65 | Migration targets, see `algos/mlkem.nim` and `algos/mldsa.nim` |

Algorithms that NIST does not list (X25519, ChaCha20-Poly1305, BLAKE2b,
Argon2) are neither NIST-approved nor NIST-deprecated by that page;
they remain for protocol interop (TLS 1.3, Monocypher compatibility).

## Known limitations

- ECDSA (non-P-256 paths) and RSA run on `pkg/bigints` limb arithmetic,
  which is data-dependent. Blinding/CRT mitigate the operation pattern,
  not all timing signal.
- `Secret[T]` reliably scrubs array-backed keys. BigInt-backed keys
  (`RsaPrivateKey`, `EcPrivateKey`) can only be best-effort wiped:
  wiping drops the limb references (see `wipeRsaKey`, `wipeEcKey`)
  rather than scrubbing every limb buffer. Call the explicit `wipe`
  procs when done with a private key.
- `MD5` / `HMAC-MD5` and `SHA-1` exist for interop only. Do not use
  them for new integrity or signature designs.
- Side-channel resistance beyond the above (power, EM, microarchitectural
  oracles) is not claimed.

## Supported versions

Security fixes target the latest `0.5.x` release on Nim `>= 2.2.10`.
Older tags receive no backports.

## Reporting a vulnerability

GitHub Private vulnerability reporting is enabled for this project.
Please report security issues via the repository Security tab
(Report a vulnerability) with the affected version, a minimal
reproducer, and the impact, but without weaponized exploit detail.
Do not open a public issue for the vulnerability itself until a fix
or mitigation is available. Expect acknowledgement as time permits;
this is a volunteer project with no SLA.
