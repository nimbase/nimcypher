# SHA-512 JIT (ARMv8 SHA512 on arm64) differential + FIPS vectors.
#
# Runs with -d:features.nimcypher.nimdynasm (kernel backend is arm64
# only; x86 stays scalar by design — single-stream compression offers
# no SIMD parallelism there). The scalar path is always exercised
# (FIPS vectors through the public API with the env kill-switch); the
# JIT-vs-scalar differential runs only when the CPU actually has the
# extension. NIMCYPHER_NO_SHA_NI=1 forces the fallback, which makes the
# no-acceleration criterion provable on any host.

import std/os
import std/random
import std/strutils
import std/unittest

import nimcypher/utils
import nimcypher/algos/sha512 as sha512Algo

when defined(features.nimcypher.nimdynasm) and
    (defined(amd64) or defined(arm64)):
  import nimcypher/algos/internal/cpu_jit
  import nimcypher/algos/internal/sha512_jit

  proc jitAvailableHost(): bool =
    ## Gate with the shared env kill-switch (same variable as the
    ## SHA-NI/SHA2 gates: one switch for the whole SHA family).
    if getEnv("NIMCYPHER_NO_SHA_NI") == "1":
      return false
    when defined(arm64):
      cpuHasArmSha512()
    else:
      false

# ---------------------------------------------------------------------------
# Independent scalar reference (FIPS 180-4 section 6.4.2), written out
# here so a bug in the module's own compressor cannot mask a JIT bug.
# ---------------------------------------------------------------------------

const KRef: array[80, uint64] = [
  0x428a2f98d728ae22'u64, 0x7137449123ef65cd'u64,
  0xb5c0fbcfec4d3b2f'u64, 0xe9b5dba58189dbbc'u64,
  0x3956c25bf348b538'u64, 0x59f111f1b605d019'u64,
  0x923f82a4af194f9b'u64, 0xab1c5ed5da6d8118'u64,
  0xd807aa98a3030242'u64, 0x12835b0145706fbe'u64,
  0x243185be4ee4b28c'u64, 0x550c7dc3d5ffb4e2'u64,
  0x72be5d74f27b896f'u64, 0x80deb1fe3b1696b1'u64,
  0x9bdc06a725c71235'u64, 0xc19bf174cf692694'u64,
  0xe49b69c19ef14ad2'u64, 0xefbe4786384f25e3'u64,
  0x0fc19dc68b8cd5b5'u64, 0x240ca1cc77ac9c65'u64,
  0x2de92c6f592b0275'u64, 0x4a7484aa6ea6e483'u64,
  0x5cb0a9dcbd41fbd4'u64, 0x76f988da831153b5'u64,
  0x983e5152ee66dfab'u64, 0xa831c66d2db43210'u64,
  0xb00327c898fb213f'u64, 0xbf597fc7beef0ee4'u64,
  0xc6e00bf33da88fc2'u64, 0xd5a79147930aa725'u64,
  0x06ca6351e003826f'u64, 0x142929670a0e6e70'u64,
  0x27b70a8546d22ffc'u64, 0x2e1b21385c26c926'u64,
  0x4d2c6dfc5ac42aed'u64, 0x53380d139d95b3df'u64,
  0x650a73548baf63de'u64, 0x766a0abb3c77b2a8'u64,
  0x81c2c92e47edaee6'u64, 0x92722c851482353b'u64,
  0xa2bfe8a14cf10364'u64, 0xa81a664bbc423001'u64,
  0xc24b8b70d0f89791'u64, 0xc76c51a30654be30'u64,
  0xd192e819d6ef5218'u64, 0xd69906245565a910'u64,
  0xf40e35855771202a'u64, 0x106aa07032bbd1b8'u64,
  0x19a4c116b8d2d0c8'u64, 0x1e376c085141ab53'u64,
  0x2748774cdf8eeb99'u64, 0x34b0bcb5e19b48a8'u64,
  0x391c0cb3c5c95a63'u64, 0x4ed8aa4ae3418acb'u64,
  0x5b9cca4f7763e373'u64, 0x682e6ff3d6b2b8a3'u64,
  0x748f82ee5defb2fc'u64, 0x78a5636f43172f60'u64,
  0x84c87814a1f0ab72'u64, 0x8cc702081a6439ec'u64,
  0x90befffa23631e28'u64, 0xa4506cebde82bde9'u64,
  0xbef9a3f7b2c67915'u64, 0xc67178f2e372532b'u64,
  0xca273eceea26619c'u64, 0xd186b8c721c0c207'u64,
  0xeada7dd6cde0eb1e'u64, 0xf57d4f7fee6ed178'u64,
  0x06f067aa72176fba'u64, 0x0a637dc5a2c898a6'u64,
  0x113f9804bef90dae'u64, 0x1b710b35131c471b'u64,
  0x28db77f523047d84'u64, 0x32caab7b40c72493'u64,
  0x3c9ebe0a15c9bebc'u64, 0x431d67c49c100d4c'u64,
  0x4cc5d4becb3e42b6'u64, 0x597f299cfc657e2a'u64,
  0x5fcb6fab3ad6faec'u64, 0x6c44198c4a475817'u64]

func rotrRef(x: uint64, n: int): uint64 {.inline.} =
  (x shr n) or (x shl (64 - n))

proc compressRef(h: var array[8, uint64], blk: openArray[byte], off: int) =
  var w: array[80, uint64]
  for i in 0 ..< 16:
    w[i] = (uint64(blk[off + i*8]) shl 56) or
      (uint64(blk[off + i*8 + 1]) shl 48) or
      (uint64(blk[off + i*8 + 2]) shl 40) or
      (uint64(blk[off + i*8 + 3]) shl 32) or
      (uint64(blk[off + i*8 + 4]) shl 24) or
      (uint64(blk[off + i*8 + 5]) shl 16) or
      (uint64(blk[off + i*8 + 6]) shl 8) or uint64(blk[off + i*8 + 7])
  for i in 16 ..< 80:
    let s0 = rotrRef(w[i-15], 1) xor rotrRef(w[i-15], 8) xor (w[i-15] shr 7)
    let s1 = rotrRef(w[i-2], 19) xor rotrRef(w[i-2], 61) xor (w[i-2] shr 6)
    w[i] = w[i-16] + s0 + w[i-7] + s1
  var a = h[0]; var b = h[1]; var c = h[2]; var d = h[3]
  var e = h[4]; var f = h[5]; var g = h[6]; var hh = h[7]
  for i in 0 ..< 80:
    let s1 = rotrRef(e, 14) xor rotrRef(e, 18) xor rotrRef(e, 41)
    let ch = (e and f) xor ((not e) and g)
    let t1 = hh + s1 + ch + KRef[i] + w[i]
    let s0 = rotrRef(a, 28) xor rotrRef(a, 34) xor rotrRef(a, 39)
    let maj = (a and b) xor (a and c) xor (b and c)
    let t2 = s0 + maj
    hh = g; g = f; f = e; e = d + t1
    d = c; c = b; b = a; a = t1 + t2
  h[0] += a; h[1] += b; h[2] += c; h[3] += d
  h[4] += e; h[5] += f; h[6] += g; h[7] += hh

proc sha512Ref(msg: openArray[byte]): array[64, byte] =
  var h: array[8, uint64] = [0x6a09e667f3bcc908'u64, 0xbb67ae8584caa73b'u64,
    0x3c6ef372fe94f82b'u64, 0xa54ff53a5f1d36f1'u64, 0x510e527fade682d1'u64,
    0x9b05688c2b3e6c1f'u64, 0x1f83d9abfb41bd6b'u64, 0x5be0cd19137e2179'u64]
  let full = msg.len div 128
  for b in 0 ..< full:
    compressRef(h, msg, b * 128)
  var tail = newSeq[byte](if msg.len - full * 128 < 112: 128 else: 256)
  let rem = msg.len - full * 128
  for i in 0 ..< rem:
    tail[i] = msg[full * 128 + i]
  tail[rem] = 0x80
  let bits = uint64(msg.len) * 8
  for i in 0 ..< 8:
    tail[tail.len - 8 + i] = byte(bits shr (56 - 8 * i))
  compressRef(h, tail, 0)
  if tail.len == 256:
    compressRef(h, tail, 128)
  for i in 0 ..< 8:
    for j in 0 ..< 8:
      result[i * 8 + j] = byte(h[i] shr (56 - 8 * j))

proc hexDigest(d: array[64, byte]): string =
  for b in d:
    result.add toHex(b, 2).toLowerAscii

suite "sha512 jit":
  test "FIPS 180-4 vectors (active path)":
    # Whatever path the build selects (JIT when available, scalar else).
    check sha512Algo.sha512(@[]).hexDigest ==
      "cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e"
    check sha512Algo.sha512(toBytes("abc")).hexDigest ==
      "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"

  test "reference oracle agrees with the module (all lengths 0..256)":
    # Not arch-gated: proves the local oracle itself is correct, so the
    # JIT differential below is meaningful.
    randomize(0x0512FF)
    for n in 0 .. 256:
      var msg = newSeq[byte](n)
      for i in 0 ..< n: msg[i] = byte(rand(255))
      check sha512Ref(msg) == sha512Algo.sha512(msg)

  when defined(features.nimcypher.nimdynasm) and
      (defined(amd64) or defined(arm64)):
    test "arm64 sha512 word goldens":
      ## Every word the arm64 backend emits, pinned against
      ## `llvm-mc -triple=aarch64 -mattr=+sha3` disassembly.
      ## Pure encoding checks: run on any host, no execution.
      check armShaWord3(armSha512HBase, 0, 1, 2) == 0xCE628020'u32
      check armShaWord3(armSha512H2Base, 3, 4, 5) == 0xCE658483'u32
      check armShaWord2(armSha512Su0Base, 6, 7) == 0xCEC080E6'u32
      check armShaWord3(armSha512Su1Base, 8, 9, 10) == 0xCE6A8928'u32
      check armShaWord3(armAddV2dBase, 11, 12, 13) == 0x4EED858B'u32
      check armShaWord2(armRev64B16Base, 0, 1) == 0x4E200820'u32
      check armShaWord3(armOrrV16Base512, 4, 5, 5) == 0x4EA51CA4'u32
      check armExtWord(6, 4, 5) == 0x6E054086'u32
      check armMemQWord(armLdrQBase512, 5, 2, 624) == 0x3DC09C45'u32
      check armMemQWord(armStrQBase512, 4, 0, 48) == 0x3D800C04'u32

    test "jit digest matches independent scalar (0..256 + streaming)":
      when defined(arm64):
        if not jitAvailableHost():
          skip()
        else:
          for n in 0 .. 256:
            var msg = newSeq[byte](n)
            for i in 0 ..< n: msg[i] = byte(i * 31 + 7)
            let want = sha512Ref(msg)
            check sha512Algo.sha512(msg) == want
            # streaming split points exercise buffered + direct paths.
            for split in [0, n div 3, n div 2, n]:
              var ctx: sha512Algo.Sha512Context
              sha512Algo.init(ctx)
              if split > 0:
                sha512Algo.update(ctx, msg.toOpenArray(0, split - 1))
              if split < n:
                sha512Algo.update(ctx, msg.toOpenArray(split, n - 1))
              check sha512Algo.final(ctx) == want
      else:
        skip()
