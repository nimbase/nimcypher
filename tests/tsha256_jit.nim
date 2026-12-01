# SHA-256 JIT (SHA-NI on amd64, ARMv8 SHA2 on arm64) differential +
# NIST vectors.
#
# Runs with -d:features.nimcypher.nimdynasm on amd64 or arm64. The
# scalar path is always exercised (NIST vectors through the public API
# with the env kill-switch); the JIT-vs-scalar differential runs only
# when the CPU actually has the extension. NIMCYPHER_NO_SHA_NI=1 forces
# the fallback, which makes the no-acceleration criterion provable on
# any host.

import std/os
import std/random
import std/strutils
import std/unittest

import nimcypher/utils
import nimcypher/algos/sha256 as sha256Algo

when defined(features.nimcypher.nimdynasm) and
    (defined(amd64) or defined(arm64)):
  import nimcypher/algos/internal/cpu_jit
  import nimcypher/algos/internal/sha256_jit

  proc jitAvailableHost(): bool =
    ## Per-arch gate with the shared env kill-switch.
    if getEnv("NIMCYPHER_NO_SHA_NI") == "1":
      return false
    when defined(arm64):
      cpuHasArmSha2()
    else:
      cpuHasShaNi()

# ---------------------------------------------------------------------------
# Independent scalar reference (FIPS 180-4 section 6.2.2), written out
# here so a bug in the module's own compressor cannot mask a JIT bug.
# ---------------------------------------------------------------------------

const KRef: array[64, uint32] = [
  0x428a2f98'u32, 0x71374491'u32, 0xb5c0fbcf'u32, 0xe9b5dba5'u32,
  0x3956c25b'u32, 0x59f111f1'u32, 0x923f82a4'u32, 0xab1c5ed5'u32,
  0xd807aa98'u32, 0x12835b01'u32, 0x243185be'u32, 0x550c7dc3'u32,
  0x72be5d74'u32, 0x80deb1fe'u32, 0x9bdc06a7'u32, 0xc19bf174'u32,
  0xe49b69c1'u32, 0xefbe4786'u32, 0x0fc19dc6'u32, 0x240ca1cc'u32,
  0x2de92c6f'u32, 0x4a7484aa'u32, 0x5cb0a9dc'u32, 0x76f988da'u32,
  0x983e5152'u32, 0xa831c66d'u32, 0xb00327c8'u32, 0xbf597fc7'u32,
  0xc6e00bf3'u32, 0xd5a79147'u32, 0x06ca6351'u32, 0x14292967'u32,
  0x27b70a85'u32, 0x2e1b2138'u32, 0x4d2c6dfc'u32, 0x53380d13'u32,
  0x650a7354'u32, 0x766a0abb'u32, 0x81c2c92e'u32, 0x92722c85'u32,
  0xa2bfe8a1'u32, 0xa81a664b'u32, 0xc24b8b70'u32, 0xc76c51a3'u32,
  0xd192e819'u32, 0xd6990624'u32, 0xf40e3585'u32, 0x106aa070'u32,
  0x19a4c116'u32, 0x1e376c08'u32, 0x2748774c'u32, 0x34b0bcb5'u32,
  0x391c0cb3'u32, 0x4ed8aa4a'u32, 0x5b9cca4f'u32, 0x682e6ff3'u32,
  0x748f82ee'u32, 0x78a5636f'u32, 0x84c87814'u32, 0x8cc70208'u32,
  0x90befffa'u32, 0xa4506ceb'u32, 0xbef9a3f7'u32, 0xc67178f2'u32]

func rotrRef(x: uint32, n: int): uint32 {.inline.} =
  (x shr n) or (x shl (32 - n))

proc compressRef(h: var array[8, uint32], blk: openArray[byte], off: int) =
  var w: array[64, uint32]
  for i in 0 ..< 16:
    w[i] = (uint32(blk[off + i*4]) shl 24) or
      (uint32(blk[off + i*4 + 1]) shl 16) or
      (uint32(blk[off + i*4 + 2]) shl 8) or uint32(blk[off + i*4 + 3])
  for i in 16 ..< 64:
    let s0 = rotrRef(w[i-15], 7) xor rotrRef(w[i-15], 18) xor (w[i-15] shr 3)
    let s1 = rotrRef(w[i-2], 17) xor rotrRef(w[i-2], 19) xor (w[i-2] shr 10)
    w[i] = w[i-16] + s0 + w[i-7] + s1
  var a = h[0]; var b = h[1]; var c = h[2]; var d = h[3]
  var e = h[4]; var f = h[5]; var g = h[6]; var hh = h[7]
  for i in 0 ..< 64:
    let s1 = rotrRef(e, 6) xor rotrRef(e, 11) xor rotrRef(e, 25)
    let ch = (e and f) xor ((not e) and g)
    let t1 = hh + s1 + ch + KRef[i] + w[i]
    let s0 = rotrRef(a, 2) xor rotrRef(a, 13) xor rotrRef(a, 22)
    let maj = (a and b) xor (a and c) xor (b and c)
    let t2 = s0 + maj
    hh = g; g = f; f = e; e = d + t1
    d = c; c = b; b = a; a = t1 + t2
  h[0] += a; h[1] += b; h[2] += c; h[3] += d
  h[4] += e; h[5] += f; h[6] += g; h[7] += hh

proc sha256Ref(msg: openArray[byte]): array[32, byte] =
  var h: array[8, uint32] = [0x6a09e667'u32, 0xbb67ae85'u32,
    0x3c6ef372'u32, 0xa54ff53a'u32, 0x510e527f'u32, 0x9b05688c'u32,
    0x1f83d9ab'u32, 0x5be0cd19'u32]
  let full = msg.len div 64
  for b in 0 ..< full:
    compressRef(h, msg, b * 64)
  var tail: array[128, byte]
  let rem = msg.len - full * 64
  for i in 0 ..< rem:
    tail[i] = msg[full * 64 + i]
  tail[rem] = 0x80
  let padEnd = if rem < 56: 64 else: 128
  let bits = uint64(msg.len) * 8
  for i in 0 ..< 8:
    tail[padEnd - 8 + i] = byte(bits shr (56 - 8 * i))
  compressRef(h, tail, 0)
  if padEnd == 128:
    compressRef(h, tail, 64)
  for i in 0 ..< 8:
    result[i*4] = byte(h[i] shr 24)
    result[i*4+1] = byte(h[i] shr 16)
    result[i*4+2] = byte(h[i] shr 8)
    result[i*4+3] = byte(h[i])

proc hexDigest(d: array[32, byte]): string =
  for b in d:
    result.add toHex(b, 2).toLowerAscii

suite "sha256 jit":
  test "NIST FIPS 180-4 vectors (active path)":
    # Whatever path the build selects (JIT when available, scalar else).
    check sha256Algo.sha256(@[]).hexDigest ==
      "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    check sha256Algo.sha256(toBytes("abc")).hexDigest ==
      "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    check sha256Algo.sha256(toBytes(
      "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq")).hexDigest ==
      "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"

  test "reference oracle agrees with the module (all lengths 0..256)":
    # Not arch-gated: proves the local oracle itself is correct, so the
    # JIT differential below is meaningful.
    randomize(0x0FF1CE)
    for n in 0 .. 256:
      var msg = newSeq[byte](n)
      for i in 0 ..< n: msg[i] = byte(rand(255))
      check sha256Ref(msg) == sha256Algo.sha256(msg)

  when defined(features.nimcypher.nimdynasm) and
      (defined(amd64) or defined(arm64)):
    test "arm64 sha2 word goldens":
      ## Every word the arm64 backend emits, pinned against
      ## `clang -target arm64 -march=armv8-a+crypto` disassembly.
      ## Pure encoding checks: run on any host, no execution.
      check armSha3Word(armSha256HBase, 0, 1, 2) == 0x5E024020'u32
      check armSha3Word(armSha256H2Base, 1, 2, 3) == 0x5E035041'u32
      check armSha2Word(armSha256Su0Base, 4, 5) == 0x5E2828A4'u32
      check armSha3Word(armSha256Su1Base, 6, 7, 8) == 0x5E0860E6'u32
      check armSha2Word(armRev32B16Base, 0, 0) == 0x6E200800'u32
      check armSha3Word(armAddV4sBase, 1, 2, 3) == 0x4EA38441'u32
      check armSha3Word(armOrrV16Base, 4, 5, 5) == 0x4EA51CA4'u32

    test "jit digest matches independent scalar (0..256 + streaming)":
      if not jitAvailableHost():
        skip()
      else:
        for n in 0 .. 256:
          var msg = newSeq[byte](n)
          for i in 0 ..< n: msg[i] = byte(i * 31 + 7)
          let want = sha256Ref(msg)
          check sha256Algo.sha256(msg) == want
          # streaming split points exercise buffered + direct block paths.
          for split in [0, n div 3, n div 2, n]:
            var ctx: sha256Algo.Sha256Context
            sha256Algo.init(ctx)
            if split > 0:
              sha256Algo.update(ctx, msg.toOpenArray(0, split - 1))
            if split < n:
              sha256Algo.update(ctx, msg.toOpenArray(split, n - 1))
            check sha256Algo.final(ctx) == want

    test "HMAC-SHA-256 rides on the compressor":
      if not jitAvailableHost():
        skip()
      else:
        # RFC 4231 test case 2
        check sha256Algo.sha256Hmac(
          toBytes("Jefe"), toBytes("what do ya want for nothing?")).hexDigest ==
          "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
