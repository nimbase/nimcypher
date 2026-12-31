# High-level signing API: EdDSA signing key pairs, sign and verify.
#
# Ed25519 is deprecated by NIST as of 2026-12-30 (elliptic curves under
# 384 bits): signing is disallowed after 2027-12-31, verification stays
# as legacy use for signatures produced while it was acceptable or
# deprecated. Entry points carry compile-time deprecation warnings; the
# algorithms stay available for interop and legacy verification, and
# ML-DSA is the migration target (see algos/mldsa.nim once landed).
#
# (c) 2025 George Lemon | MIT License
#          Made by Humans from OpenPeeps

import std/sysrand

import nimcypher/algos/eddsa as eddsaAlgo

import ./utils
import ./secret

{.push warning[Deprecated]: off.}

type
  SigningKeyPair* = object
    publicKey*: PublicKey
      ## The 32-byte public key, derived from the secret key. Share this
      ## to let others verify your signatures.
    secretKey*: Secret[SecretKey]
      ## The 64-byte secret key: the 32-byte seed followed by the 32-byte
      ## public key. Never share this. Wiped automatically when the key
      ## pair goes out of scope.

proc generateSigningKeyPair*(seed: Seed32): SigningKeyPair {.deprecated: "Ed25519 is deprecated by NIST (curves under 384 bits): disallowed for signing after 2027-12-31; prefer ECDSA P-384, RSA-PSS, or ML-DSA".} =
  ## Generate an EdDSA signing key pair from a 32-byte seed.
  let (secretKey, publicKey) = eddsaAlgo.eddsaKeyPair(seed)
  result.secretKey = secret(secretKey)
  result.publicKey = publicKey

proc generateSigningKeyPair*(): SigningKeyPair {.deprecated: "Ed25519 is deprecated by NIST (curves under 384 bits): disallowed for signing after 2027-12-31; prefer ECDSA P-384, RSA-PSS, or ML-DSA".} =
  ## Generate an EdDSA signing key pair with a random seed.
  generateSigningKeyPair(randomBytes[32]())

proc sign*(secretKey: Secret[SecretKey], message: openArray[byte]): Signature {.deprecated: "Ed25519 signing is deprecated by NIST (curves under 384 bits): disallowed after 2027-12-31; prefer ECDSA P-384, RSA-PSS, or ML-DSA".} =
  ## Sign a message with the secret key.
  eddsaAlgo.eddsaSign(message, secretKey.data)

proc sign*(secretKey: Secret[SecretKey], message: string): Signature {.deprecated: "Ed25519 signing is deprecated by NIST (curves under 384 bits): disallowed after 2027-12-31; prefer ECDSA P-384, RSA-PSS, or ML-DSA".} =
  sign(secretKey, toBytes(message))

proc sign*(secretKey: SecretKey, message: openArray[byte]): Signature {.deprecated: "Ed25519 signing is deprecated by NIST (curves under 384 bits): disallowed after 2027-12-31; prefer ECDSA P-384, RSA-PSS, or ML-DSA".} =
  ## Sign a message with a raw secret key.
  eddsaAlgo.eddsaSign(message, secretKey)

proc sign*(secretKey: SecretKey, message: string): Signature {.deprecated: "Ed25519 signing is deprecated by NIST (curves under 384 bits): disallowed after 2027-12-31; prefer ECDSA P-384, RSA-PSS, or ML-DSA".} =
  sign(secretKey, toBytes(message))

proc verify*(publicKey: PublicKey, message: openArray[byte],
             signature: Signature): bool {.deprecated: "Ed25519 verification is NIST legacy use after 2027-12-31: only for signatures produced while Ed25519 was acceptable or deprecated".} =
  ## Verify a signature against the message and public key.
  eddsaAlgo.eddsaCheck(signature, publicKey, message)

proc verify*(publicKey: PublicKey, message: string,
             signature: Signature): bool {.deprecated: "Ed25519 verification is NIST legacy use after 2027-12-31: only for signatures produced while Ed25519 was acceptable or deprecated".} =
  verify(publicKey, toBytes(message), signature)

# Hex encoding helpers
proc publicKeyToHex*(k: PublicKey): string = toHex(k)
proc secretKeyToHex*(k: SecretKey): string = toHex(k)
proc secretKeyToHex*(k: Secret[SecretKey]): string = toHex(k.data)
proc signatureToHex*(s: Signature): string = toHex(s)

proc publicKeyFromHex*(s: string): PublicKey =
  if s.len != 64:
    raise newException(ValueError, "Public key must be 64 hex chars")
  fromHex[32, uint8](s)

proc secretKeyFromHex*(s: string): SecretKey =
  if s.len != 128:
    raise newException(ValueError, "Secret key must be 128 hex chars")
  fromHex[64, uint8](s)

proc signatureFromHex*(s: string): Signature =
  if s.len != 128:
    raise newException(ValueError, "Signature must be 128 hex chars")
  fromHex[64, uint8](s)

{.pop.}
