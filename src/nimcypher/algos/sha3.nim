# Keccak sponge: SHA3 (FIPS 202) and SHAKE128/256 (FIPS 202).
#
# Foundation for the post-quantum primitives (ML-KEM uses SHA3-512,
# SHAKE128 and SHAKE256; ML-DSA uses SHAKE128 and SHAKE256). The sponge
# exposes absorb/squeeze so callers can stream rejection sampling in
# small pieces without buffering whole outputs.
#
# Note: SHA3-224 has only 112-bit collision strength and follows the
# NIST deprecation track for 112-bit hashes (deprecated through 2030,
# disallowed from 2031). Prefer SHA3-256 and above for new designs.
#
# This file is dual-licensed under BSD-2-Clause OR CC0-1.0.

import ./common

{.push checks: off.}

const
  KeccakRate128* = 168    # SHAKE128 rate in bytes
  KeccakRate256* = 136    # SHAKE256 rate in bytes

type
  KeccakContext* = object
    state*: array[25, uint64]
    rate*: int
    pos*: int
    suffix*: byte
    squeezing*: bool

const
  keccakRc: array[24, uint64] = [
    0x0000000000000001'u64, 0x0000000000008082'u64,
    0x800000000000808a'u64, 0x8000000080008000'u64,
    0x000000000000808b'u64, 0x0000000080000001'u64,
    0x8000000080008081'u64, 0x8000000000008009'u64,
    0x000000000000008a'u64, 0x0000000000000088'u64,
    0x0000000080008009'u64, 0x000000008000000a'u64,
    0x000000008000808b'u64, 0x800000000000008b'u64,
    0x8000000000008089'u64, 0x8000000000008003'u64,
    0x8000000000008002'u64, 0x8000000000000080'u64,
    0x000000000000800a'u64, 0x800000008000000a'u64,
    0x8000000080008081'u64, 0x8000000000008080'u64,
    0x0000000080000001'u64, 0x8000000080008008'u64,
  ]
  # Rotation offsets indexed by x + 5*y.
  keccakRot: array[25, uint64] = [
    0'u64, 1, 62, 28, 27,
    36, 44, 6, 55, 20,
    3, 10, 43, 25, 39,
    41, 45, 15, 21, 8,
    18, 2, 61, 56, 14,
  ]

proc rotl64Keccak(x: uint64, n: uint64): uint64 {.inline.} =
  if n == 0:
    return x
  (x shl n) or (x shr (64 - n))

proc keccakF1600(a: var array[25, uint64]) {.inline.} =
  for round in 0 ..< 24:
    # theta
    var c: array[5, uint64]
    for x in 0 ..< 5:
      c[x] = a[x] xor a[x + 5] xor a[x + 10] xor a[x + 15] xor a[x + 20]
    var d: array[5, uint64]
    for x in 0 ..< 5:
      d[x] = c[(x + 4) mod 5] xor rotl64Keccak(c[(x + 1) mod 5], 1)
    for y in 0 ..< 5:
      for x in 0 ..< 5:
        a[x + 5 * y] = a[x + 5 * y] xor d[x]
    # rho and pi
    var b: array[25, uint64]
    for y in 0 ..< 5:
      for x in 0 ..< 5:
        b[y + 5 * ((2 * x + 3 * y) mod 5)] =
          rotl64Keccak(a[x + 5 * y], keccakRot[x + 5 * y])
    # chi
    for y in 0 ..< 5:
      for x in 0 ..< 5:
        a[x + 5 * y] = b[x + 5 * y] xor
          ((not b[(x + 1) mod 5 + 5 * y]) and b[(x + 2) mod 5 + 5 * y])
    # iota
    a[0] = a[0] xor keccakRc[round]

proc keccakInit*(ctx: var KeccakContext, rate: int, suffix: byte) =
  ## Initialize a sponge with the given rate (bytes) and delimited suffix
  ## (0x06 for SHA3, 0x1F for SHAKE).
  ctx.state = default(array[25, uint64])
  ctx.rate = rate
  ctx.pos = 0
  ctx.suffix = suffix
  ctx.squeezing = false

proc initSha3_224*(ctx: var KeccakContext) {.inline.} =
  keccakInit(ctx, 144, 0x06'u8)

proc initSha3_256*(ctx: var KeccakContext) {.inline.} =
  keccakInit(ctx, 136, 0x06'u8)

proc initSha3_384*(ctx: var KeccakContext) {.inline.} =
  keccakInit(ctx, 104, 0x06'u8)

proc initSha3_512*(ctx: var KeccakContext) {.inline.} =
  keccakInit(ctx, 72, 0x06'u8)

proc initShake128*(ctx: var KeccakContext) {.inline.} =
  keccakInit(ctx, 168, 0x1F'u8)

proc initShake256*(ctx: var KeccakContext) {.inline.} =
  keccakInit(ctx, 136, 0x1F'u8)

proc keccakAbsorb*(ctx: var KeccakContext, data: openArray[byte]) {.inline.} =
  ## Absorb message bytes (before `keccakFinalize`).
  for i in 0 ..< data.len:
    ctx.state[ctx.pos div 8] = ctx.state[ctx.pos div 8] xor
      (uint64(data[i]) shl (8 * (ctx.pos mod 8)))
    inc ctx.pos
    if ctx.pos == ctx.rate:
      keccakF1600(ctx.state)
      ctx.pos = 0

proc keccakFinalize*(ctx: var KeccakContext) =
  ## Apply pad10*1 with the delimited suffix and switch to squeezing.
  ctx.state[ctx.pos div 8] = ctx.state[ctx.pos div 8] xor
    (uint64(ctx.suffix) shl (8 * (ctx.pos mod 8)))
  let last = ctx.rate - 1
  ctx.state[last div 8] = ctx.state[last div 8] xor
    (0x80'u64 shl (8 * (last mod 8)))
  keccakF1600(ctx.state)
  ctx.pos = 0
  ctx.squeezing = true

proc keccakSqueeze*(ctx: var KeccakContext, outp: var openArray[byte]) =
  ## Squeeze output bytes after `keccakFinalize`. Safe to call in
  ## pieces of any size, including one byte at a time.
  for i in 0 ..< outp.len:
    if ctx.pos == ctx.rate:
      keccakF1600(ctx.state)
      ctx.pos = 0
    outp[i] = byte(ctx.state[ctx.pos div 8] shr (8 * (ctx.pos mod 8)))
    inc ctx.pos

proc keccakDigest(ctx: var KeccakContext, outLen: int): seq[byte] =
  keccakFinalize(ctx)
  result = newSeq[byte](outLen)
  if outLen > 0:
    keccakSqueeze(ctx, result.toOpenArray(0, outLen - 1))

# One-shot SHA3 digests. SHA3-224 is on the NIST 112-bit deprecation
# track; the others are acceptable without restriction.

proc sha3_224*(message: openArray[byte]):
    array[28, byte] {.deprecated: "SHA3-224 is deprecated by NIST (112-bit collision strength, disallowed from 2031); use SHA3-256 or above".} =
  var ctx: KeccakContext
  initSha3_224(ctx)
  keccakAbsorb(ctx, message)
  let d = keccakDigest(ctx, 28)
  for i in 0 ..< 28:
    result[i] = d[i]

proc sha3_256*(message: openArray[byte]): array[32, byte] =
  var ctx: KeccakContext
  initSha3_256(ctx)
  keccakAbsorb(ctx, message)
  let d = keccakDigest(ctx, 32)
  for i in 0 ..< 32:
    result[i] = d[i]

proc sha3_384*(message: openArray[byte]): array[48, byte] =
  var ctx: KeccakContext
  initSha3_384(ctx)
  keccakAbsorb(ctx, message)
  let d = keccakDigest(ctx, 48)
  for i in 0 ..< 48:
    result[i] = d[i]

proc sha3_512*(message: openArray[byte]): array[64, byte] =
  var ctx: KeccakContext
  initSha3_512(ctx)
  keccakAbsorb(ctx, message)
  let d = keccakDigest(ctx, 64)
  for i in 0 ..< 64:
    result[i] = d[i]

proc shake128*(message: openArray[byte], outLen: int): seq[byte] =
  ## SHAKE128 XOF output of `outLen` bytes (FIPS 202).
  var ctx: KeccakContext
  initShake128(ctx)
  keccakAbsorb(ctx, message)
  result = keccakDigest(ctx, outLen)

proc shake256*(message: openArray[byte], outLen: int): seq[byte] =
  ## SHAKE256 XOF output of `outLen` bytes (FIPS 202).
  var ctx: KeccakContext
  initShake256(ctx)
  keccakAbsorb(ctx, message)
  result = keccakDigest(ctx, outLen)

{.pop.}
