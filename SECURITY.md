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
- X25519/Ed25519 use constant-time field arithmetic; prefer them where
  strict timing resistance matters.
- ECDSA uses a blinded Montgomery ladder, and RSA uses CRT plus
  blinding, to remove operation patterns.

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
