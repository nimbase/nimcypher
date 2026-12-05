# SHA-512 SIMD compression (AVX schedule, AVX2 2-block).
#
# nimsimd backend (amd64 only): single-block AVX (m128i, 2x uint64 schedule)
# and 2-block AVX2 (m256i, 4x uint64 = 2 words x 2 blocks schedule).
# Rounds stay scalar (serial dependency); only the message schedule
# (litSigma0/1 + adds) and the BE load are vectorized, mirroring
# nimcrypto's Gueron-Krasnov parallel-schedule approach (Drucker-Gueron
# AWS code, J Cryptogr Eng 2012). Gives ~1.2x (1-block) / ~1.4x (2-block)
# over scalar on full-rate silicon; Zen 3 double-pumped YMM still wins via
# VEX 3-operand (fewer moves than legacy SSE).
#
# Compiled only when `features.nimcypher.nimsimd` and amd64 (see
# nimcypher.nimble); the whole binary is already built with -mavx2 there.
# No runtime gate: SIMD builds require AVX2 CPUs (same as blake2b/chacha).
# arm64 stays scalar (ARM SHA512 JIT covers it via nimdynasm).
#
# This file is dual-licensed under BSD-2-Clause OR CC0-1.0.

import ../common

when defined(amd64):
  {.passC: "-mavx2".}
  import nimsimd/sse2
  import nimsimd/ssse3
  import nimsimd/avx
  import nimsimd/avx2

  const sha512SimdBlockSize* = 128

  # litSigma vector helpers (m128i, 2x uint64).
  template rotr64x2(x: M128i, n: int32): M128i =
    mm_or_si128(mm_srli_epi64(x, n), mm_slli_epi64(x, 64 - n))

  template litSigma0x2(x: M128i): M128i =
    mm_xor_si128(
      mm_xor_si128(rotr64x2(x, 1), rotr64x2(x, 8)),
      mm_srli_epi64(x, 7))

  template litSigma1x2(x: M128i): M128i =
    mm_xor_si128(
      mm_xor_si128(rotr64x2(x, 19), rotr64x2(x, 61)),
      mm_srli_epi64(x, 6))

  # litSigma vector helpers (m256i, 4x uint64).
  template rotr64x4(x: M256i, n: int32): M256i =
    mm256_or_si256(mm256_srli_epi64(x, n), mm256_slli_epi64(x, 64 - n))

  template litSigma0x4(x: M256i): M256i =
    mm256_xor_si256(
      mm256_xor_si256(rotr64x4(x, 1), rotr64x4(x, 8)),
      mm256_srli_epi64(x, 7))

  template litSigma1x4(x: M256i): M256i =
    mm256_xor_si256(
      mm256_xor_si256(rotr64x4(x, 19), rotr64x4(x, 61)),
      mm256_srli_epi64(x, 6))

  proc sha512CompressSimd*(state: var array[8, uint64],
                           blk: BytePtr, k: ptr UncheckedArray[uint64]) {.inline.} =
    ## Single-block SHA-512 with vectorized schedule (m128i, 2x uint64).
    ## `state` in/out, `blk` 128 wire bytes BE, `k` 80 round constants.
    ## Byte-identical to scalar `sha512Compress`.
    var w: array[80, uint64]
    # First 16: scalar BE load (no shuffle risk; load is ~10% of compress).
    for i in 0 ..< 16:
      w[i] = (uint64(blk[i * 8]) shl 56) or (uint64(blk[i * 8 + 1]) shl 48) or
             (uint64(blk[i * 8 + 2]) shl 40) or (uint64(blk[i * 8 + 3]) shl 32) or
             (uint64(blk[i * 8 + 4]) shl 24) or (uint64(blk[i * 8 + 5]) shl 16) or
             (uint64(blk[i * 8 + 6]) shl 8) or uint64(blk[i * 8 + 7])
    # Next 64: vector schedule, 2 words per iteration (32 iters).
    for i in countup(16, 78, 2):
      let a = mm_loadu_si128(cast[pointer](addr w[i - 2]))
      let s1 = litSigma1x2(a)
      let b = mm_loadu_si128(cast[pointer](addr w[i - 15]))
      let s0 = litSigma0x2(b)
      let c = mm_loadu_si128(cast[pointer](addr w[i - 7]))
      let d = mm_loadu_si128(cast[pointer](addr w[i - 16]))
      var nw = mm_add_epi64(d, s0)
      nw = mm_add_epi64(nw, c)
      nw = mm_add_epi64(nw, s1)
      mm_storeu_si128(cast[pointer](addr w[i]), nw)
    # Rounds scalar (serial dependency, same as B3 tuned scalar).
    var a = state[0]; var b = state[1]
    var c = state[2]; var d = state[3]
    var e = state[4]; var f = state[5]
    var g = state[6]; var h = state[7]
    for j in 0 ..< 80:
      let t1 = ((((e shr 14) or (e shl 50)) xor ((e shr 18) or (e shl 46)) xor
                 ((e shr 41) or (e shl 23))) + ((e and f) xor ((not e) and g)) +
               h + k[j] + w[j])
      let t2 = ((((a shr 28) or (a shl 36)) xor ((a shr 34) or (a shl 30)) xor
                 ((a shr 39) or (a shl 25))) +
                ((a and b) xor (a and c) xor (b and c)))
      h = g; g = f; f = e; e = d + t1
      d = c; c = b; b = a; a = t1 + t2
    state[0] += a; state[1] += b
    state[2] += c; state[3] += d
    state[4] += e; state[5] += f
    state[6] += g; state[7] += h

  proc sha512Compress2xSimd*(state: var array[8, uint64],
                             blk: BytePtr, k: ptr UncheckedArray[uint64]) {.inline.} =
    ## Two consecutive blocks (256 wire bytes at `blk`) with vectorized
    ## schedules across blocks (m256i, 2 words x 2 blocks). Hash chaining:
    ## block0 -> intermediate -> block1 -> out. Byte-identical to two
    ## scalar compresses. Call only when 2+ blocks remain.
    var w0: array[80, uint64]
    var w1: array[80, uint64]
    # First 16 each: scalar BE loads (32 loads total, no shuffle risk).
    for i in 0 ..< 16:
      w0[i] = (uint64(blk[i * 8]) shl 56) or (uint64(blk[i * 8 + 1]) shl 48) or
              (uint64(blk[i * 8 + 2]) shl 40) or (uint64(blk[i * 8 + 3]) shl 32) or
              (uint64(blk[i * 8 + 4]) shl 24) or (uint64(blk[i * 8 + 5]) shl 16) or
              (uint64(blk[i * 8 + 6]) shl 8) or uint64(blk[i * 8 + 7])
      w1[i] = (uint64(blk[128 + i * 8]) shl 56) or
              (uint64(blk[128 + i * 8 + 1]) shl 48) or
              (uint64(blk[128 + i * 8 + 2]) shl 40) or
              (uint64(blk[128 + i * 8 + 3]) shl 32) or
              (uint64(blk[128 + i * 8 + 4]) shl 24) or
              (uint64(blk[128 + i * 8 + 5]) shl 16) or
              (uint64(blk[128 + i * 8 + 6]) shl 8) or
              uint64(blk[128 + i * 8 + 7])
    # Next 64 each: vector schedules across blocks (32 iters, 4 words each).
    for i in countup(16, 78, 2):
      # Gather 2+2 words per input into m256i (low128=block0, high128=block1).
      let a0 = mm_loadu_si128(cast[pointer](addr w0[i - 2]))
      let a1 = mm_loadu_si128(cast[pointer](addr w1[i - 2]))
      let a = mm256_set_m128i(a1, a0)
      let s1 = litSigma1x4(a)
      let b0 = mm_loadu_si128(cast[pointer](addr w0[i - 15]))
      let b1 = mm_loadu_si128(cast[pointer](addr w1[i - 15]))
      let b = mm256_set_m128i(b1, b0)
      let s0 = litSigma0x4(b)
      let c0 = mm_loadu_si128(cast[pointer](addr w0[i - 7]))
      let c1 = mm_loadu_si128(cast[pointer](addr w1[i - 7]))
      let c = mm256_set_m128i(c1, c0)
      let d0 = mm_loadu_si128(cast[pointer](addr w0[i - 16]))
      let d1 = mm_loadu_si128(cast[pointer](addr w1[i - 16]))
      let d = mm256_set_m128i(d1, d0)
      var nw = mm256_add_epi64(d, s0)
      nw = mm256_add_epi64(nw, c)
      nw = mm256_add_epi64(nw, s1)
      # Split back: low128 -> w0[i], high128 -> w1[i].
      let lo = mm256_castsi256_si128(nw)
      let hi = mm256_extractf128_si256(nw, 1)
      mm_storeu_si128(cast[pointer](addr w0[i]), lo)
      mm_storeu_si128(cast[pointer](addr w1[i]), hi)
    # Rounds block0 scalar.
    var a = state[0]; var bb = state[1]
    var c = state[2]; var d = state[3]
    var e = state[4]; var f = state[5]
    var g = state[6]; var h = state[7]
    for j in 0 ..< 80:
      let t1 = ((((e shr 14) or (e shl 50)) xor ((e shr 18) or (e shl 46)) xor
                 ((e shr 41) or (e shl 23))) + ((e and f) xor ((not e) and g)) +
               h + k[j] + w0[j])
      let t2 = ((((a shr 28) or (a shl 36)) xor ((a shr 34) or (a shl 30)) xor
                 ((a shr 39) or (a shl 25))) +
                ((a and bb) xor (a and c) xor (bb and c)))
      h = g; g = f; f = e; e = d + t1
      d = c; c = bb; bb = a; a = t1 + t2
    a += state[0]; bb += state[1]
    c += state[2]; d += state[3]
    e += state[4]; f += state[5]
    g += state[6]; h += state[7]
    # Rounds block1 scalar (chained hash).
    var a1 = a; var b1 = bb
    var c1 = c; var d1 = d
    var e1 = e; var f1 = f
    var g1 = g; var h1 = h
    for j in 0 ..< 80:
      let t1 = ((((e1 shr 14) or (e1 shl 50)) xor ((e1 shr 18) or (e1 shl 46)) xor
                 ((e1 shr 41) or (e1 shl 23))) + ((e1 and f1) xor ((not e1) and g1)) +
               h1 + k[j] + w1[j])
      let t2 = ((((a1 shr 28) or (a1 shl 36)) xor ((a1 shr 34) or (a1 shl 30)) xor
                 ((a1 shr 39) or (a1 shl 25))) +
                ((a1 and b1) xor (a1 and c1) xor (b1 and c1)))
      h1 = g1; g1 = f1; f1 = e1; e1 = d1 + t1
      d1 = c1; c1 = b1; b1 = a1; a1 = t1 + t2
    # Feedforward block1: new = intermediate (a..h) + transformed (a1..h1).
    state[0] = a + a1; state[1] = bb + b1
    state[2] = c + c1; state[3] = d + d1
    state[4] = e + e1; state[5] = f + f1
    state[6] = g + g1; state[7] = h + h1

else:
  {.error: "sha512_simd requires amd64.".}
