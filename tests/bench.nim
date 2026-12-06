# Benchmark suite: pure-Nim nimcypher port vs C Monocypher vs nimcrypto.
#
# Every primitive is timed on identical inputs, once through the FFI bindings
# (C, when available), once through the pure-Nim implementation, and once
# through nimcrypto (requires nimcrypto installed). When the library is built
# with SIMD acceleration (see `nimble bench`, which passes
# -d:features.nimcypher.nimsimd), the "NimCypher+SIMD" column reflects the
# accelerated kernels while "NimCypher" shows the scalar reference. The
# reported ratios are C-time / Nim-time and nimcrypto-time / Nim-time:
# < 1 means the baseline is faster, > 1 means NimCypher is faster.
#
# Run with: nimble bench   (SIMD + nimcrypto comparison, installs deps)
#           nim c -r -d:danger --opt:speed tests/tbench.nim   (scalar only, needs nimcrypto)

import std/monotimes
import std/times
import std/strformat
import std/strutils
import std/options

import nimcypher/algos/common
import nimcypher/algos/aes
import nimcypher/algos/gcm
import nimcypher/algos/blake2b
import nimcypher/algos/sha256 as sha256Algo
import nimcypher/algos/sha512
import nimcypher/algos/chacha20
import nimcypher/algos/poly1305
import nimcypher/algos/aead
import nimcypher/algos/argon2
import nimcypher/algos/x25519
import nimcypher/algos/eddsa
import nimcypher/algos/ed25519
import nimcypher/algos/elligator
import nimcypher/algos/rsa as rsaAlgo
from bench_rsa import fixedKey1024, fixedKey2048

import monocypher_ffi

import nimcrypto/blake2
import nimcrypto/sha2
import nimcrypto/rijndael
import nimcrypto/bcmode
import nimcrypto/hash as nc_hash

# Sink prevents the optimizer from eliminating benchmarked computations.
var sink: byte

proc timeIt(iterations: int, f: proc() {.closure.}): float =
  f() # warmup
  let start = getMonoTime()
  for _ in 0 ..< iterations:
    f()
  result = (getMonoTime() - start).inNanoseconds.float / 1e9

# Scalar-reference AEAD (XChaCha20-Poly1305), using the always-available
# scalar ChaCha20 one-shots, so it can be timed side by side with the SIMD
# library build.
proc lockAuthScalar(key: array[32, byte], ad, cipherText: openArray[byte]):
    array[16, byte] =
  var sizes: array[16, byte]
  store64Le(cast[BytePtr](unsafeAddr sizes[0]), uint64(ad.len))
  store64Le(cast[BytePtr](unsafeAddr sizes[8]), uint64(cipherText.len))
  var polyCtx: Poly1305Context
  initPoly1305(polyCtx, key)
  updateScalar(polyCtx, ad)
  let adGap = gap(ad.len, 16)
  if adGap > 0:
    updateScalar(polyCtx, newSeq[byte](adGap))
  updateScalar(polyCtx, cipherText)
  let ctGap = gap(cipherText.len, 16)
  if ctGap > 0:
    updateScalar(polyCtx, newSeq[byte](ctGap))
  updateScalar(polyCtx, sizes)
  result = finalScalar(polyCtx)

proc aeadLockScalar(key: array[32, byte], nonce: array[24, byte],
                    plaintext: openArray[byte]):
    (seq[byte], array[16, byte]) =
  var nonce16: array[16, byte]
  for i in 0 ..< 16:
    nonce16[i] = nonce[i]
  let skey = chacha20HScalar(key, nonce16)
  var nonce8: array[8, byte]
  for i in 0 ..< 8:
    nonce8[i] = nonce[16 + i]
  var authKey: array[64, byte]
  discard chacha20DjbScalar(cast[BytePtr](unsafeAddr authKey[0]), nil, 64,
                            skey, nonce8, 0)
  result[0] = newSeqUninit[byte](plaintext.len)
  var dp = if plaintext.len > 0: cast[BytePtr](unsafeAddr plaintext[0]) else: nil
  var rp = if result[0].len > 0: cast[BytePtr](unsafeAddr result[0][0]) else: nil
  discard chacha20DjbScalar(rp, dp, plaintext.len, skey, nonce8, 1)
  var auth32: array[32, byte]
  for i in 0 ..< 32:
    auth32[i] = authKey[i]
  result[1] = lockAuthScalar(auth32, [], result[0])

proc aeadUnlockScalar(key: array[32, byte], nonce: array[24, byte],
                      ciphertext: openArray[byte],
                      mac: array[16, byte]): Option[seq[byte]] =
  var nonce16: array[16, byte]
  for i in 0 ..< 16:
    nonce16[i] = nonce[i]
  let skey = chacha20HScalar(key, nonce16)
  var nonce8: array[8, byte]
  for i in 0 ..< 8:
    nonce8[i] = nonce[16 + i]
  var authKey: array[64, byte]
  discard chacha20DjbScalar(cast[BytePtr](unsafeAddr authKey[0]), nil, 64,
                            skey, nonce8, 0)
  var auth32: array[32, byte]
  for i in 0 ..< 32:
    auth32[i] = authKey[i]
  let realMac = lockAuthScalar(auth32, [], ciphertext)
  if constantTimeEqual(mac, realMac):
    var plain = newSeqUninit[byte](ciphertext.len)
    var cp = if ciphertext.len > 0: cast[BytePtr](unsafeAddr ciphertext[0]) else: nil
    var rp = if plain.len > 0: cast[BytePtr](unsafeAddr plain[0]) else: nil
    discard chacha20DjbScalar(rp, cp, ciphertext.len, skey, nonce8, 1)
    result = some(plain)

proc bench(label: string, iterations: int, c, n: proc() {.closure.},
           ns: proc() {.closure.} = nil,
           nj: proc() {.closure.} = nil,
           nc: proc() {.closure.} = nil) =
  # `c` may be nil for primitives the C Monocypher library does not have.
  # `n` is the scalar reference (always scalar-only, never accelerated).
  # `ns` is the nimsimd kernel (nil unless built with nimsimd and without
  # nimdynasm, or an explicit SIMD entry point), `nj` the dynasm JIT kernel
  # (nil unless built with nimdynasm). `nc` is the nimcrypto baseline.
  # In a combined-flags build both `ns` and `nj` can be populated when
  # explicit SIMD entry points exist; otherwise `ns` stays nil there and the
  # README merge takes `+SIMD` from the nimsimd-only run.
  let nt = timeIt(iterations, n)
  var ct = 0.0
  var haveC = false
  if not c.isNil:
    ct = timeIt(iterations, c)
    haveC = true
  var st = 0.0
  var haveS = false
  if not ns.isNil:
    st = timeIt(iterations, ns)
    haveS = true
  var jt = 0.0
  var haveJ = false
  if not nj.isNil:
    jt = timeIt(iterations, nj)
    haveJ = true
  var nct = 0.0
  var haveNc = false
  if not nc.isNil:
    nct = timeIt(iterations, nc)
    haveNc = true
  let cs = if haveC: fmt"{ct:.4f}s" else: "-"
  let ss = if haveS: fmt"{st:.4f}s" else: "-"
  let js = if haveJ: fmt"{jt:.4f}s" else: "-"
  let ncs = if haveNc: fmt"{nct:.4f}s" else: "-"
  let cr = if haveC: fmt"{ct / nt:.2f}x" else: "-"
  let sr = if haveC and haveS: fmt"{ct / st:.2f}x"
           elif haveS: fmt"{nt / st:.2f}x"
           else: "-"
  let jr = if haveC and haveJ: fmt"{ct / jt:.2f}x"
           elif haveJ: fmt"{nt / jt:.2f}x"
           else: "-"
  let ncr = if haveNc: fmt"{nct / nt:.2f}x" else: "-"
  let ncsr = if haveNc and haveS: fmt"{nct / st:.2f}x" else: "-"
  let ncjr = if haveNc and haveJ: fmt"{nct / jt:.2f}x" else: "-"
  # ASCII plain, space-aligned, no markdown pipes. Fixed widths keep the
  # README tables aligned when pasted into a code block.
  let nts = fmt"{nt:.4f}s"
  echo fmt"  {label:<34}{iterations:>8}{cs:>11}{nts:>11}{ss:>11}{js:>11}{ncs:>11}{cr:>7}{sr:>8}{jr:>8}{ncr:>8}{ncsr:>8}{ncjr:>8}"

proc makeMsg(n: int): seq[byte] =
  result = newSeq[byte](n)
  for i in 0 ..< n:
    result[i] = byte(i * 31 + 7)

proc benchBlake2b() =
  for sz in [64, 1024, 65536]:
    let size = sz
    let iters = if size == 64: 100_000
                elif size == 1024: 20_000
                else: 2_000
    let msg = makeMsg(size)
    var hashC: array[64, uint8]
    var ncProc: proc() {.closure.} =
      proc() =
        let d = nc_hash.digest(blake2.blake2_512, msg)
        sink = sink xor d.data[0]
    bench("blake2b " & $size & "B", iters,
      proc() =
        crypto_blake2b(addr hashC[0], 64, toPtr(msg), csize_t(msg.len))
        sink = sink xor hashC[0],
      proc() =
        let h = blake2b(msg)
        sink = sink xor h[0],
      nil, nil, ncProc)

when defined(features.nimcypher.nimsimd) or defined(features.nimcypher.nimdynasm):
  proc benchBlake2bParallel() =
    # `blake2bParallel` hashes four messages at once; the C and scalar-Nim
    # columns run four independent one-shot hashes for the same total work.
    for sz in [1024, 65536]:
      let size = sz
      let iters = if size == 1024: 5_000 else: 200
      var msgs: array[4, seq[byte]]
      for k in 0 ..< 4:
        msgs[k] = makeMsg(size + k)
      var hashC: array[64, uint8]
      # In a combined-flags build dispatch prefers JIT, so `ns` stays nil
      # there (README merges `+SIMD` from the nimsimd-only run); `nj`
      # carries the JIT time. In nimsimd-only, `ns` is SIMD.
      when defined(features.nimcypher.nimsimd) and not defined(features.nimcypher.nimdynasm):
        bench("blake2b 4x " & $size & "B", iters,
          proc() =
            for k in 0 ..< 4:
              crypto_blake2b(addr hashC[0], 64, toPtr(msgs[k]),
                             csize_t(msgs[k].len))
            sink = sink xor hashC[0],
          proc() =
            for k in 0 ..< 4:
              let h = blake2b(msgs[k])
              sink = sink xor h[0],
          proc() =
            let out4 = blake2bParallel(msgs)
            sink = sink xor out4[0][0])
      elif defined(features.nimcypher.nimdynasm):
        bench("blake2b 4x " & $size & "B", iters,
          proc() =
            for k in 0 ..< 4:
              crypto_blake2b(addr hashC[0], 64, toPtr(msgs[k]),
                             csize_t(msgs[k].len))
            sink = sink xor hashC[0],
          proc() =
            for k in 0 ..< 4:
              let h = blake2b(msgs[k])
              sink = sink xor h[0],
          nil,
          proc() =
            let out4 = blake2bParallel(msgs)
            sink = sink xor out4[0][0])

proc benchSha512() =
  for sz in [64, 1024, 65536]:
    let size = sz
    let iters = if size == 64: 50_000
                elif size == 1024: 20_000
                else: 1_000
    let msg = makeMsg(size)
    var hashC: array[64, uint8]
    var ncProc: proc() {.closure.} =
      proc() =
        let d = nc_hash.digest(sha2.sha512, msg)
        sink = sink xor d.data[0]
    # `n` is scalar-only; `ns` is the x86 AVX/AVX2 SIMD (nimsimd+amd64),
    # `nj` the ARM SHA512 JIT (nil on amd64: x86 has SIMD, not JIT).
    when defined(features.nimcypher.nimsimd) and defined(amd64):
      bench("sha512 " & $size & "B", iters,
        proc() =
          crypto_sha512(addr hashC[0], toPtr(msg), csize_t(msg.len))
          sink = sink xor hashC[0],
        proc() =
          let h = sha512Scalar(msg)
          sink = sink xor h[0],
        proc() =
          let h = sha512(msg)
          sink = sink xor h[0],
        nil, ncProc)
    elif defined(features.nimcypher.nimdynasm) and not defined(amd64):
      bench("sha512 " & $size & "B", iters,
        proc() =
          crypto_sha512(addr hashC[0], toPtr(msg), csize_t(msg.len))
          sink = sink xor hashC[0],
        proc() =
          let h = sha512Scalar(msg)
          sink = sink xor h[0],
        nil,
        proc() =
          let h = sha512(msg)
          sink = sink xor h[0],
        ncProc)
    else:
      bench("sha512 " & $size & "B", iters,
        proc() =
          crypto_sha512(addr hashC[0], toPtr(msg), csize_t(msg.len))
          sink = sink xor hashC[0],
        proc() =
          let h = sha512Scalar(msg)
          sink = sink xor h[0],
        nil, nil, ncProc)

proc benchSha256() =
  ## SHA-256: scalar-only `n`, SHA-NI JIT `nj`, nimcrypto HW baseline.
  for sz in [64, 1024, 65536]:
    let size = sz
    let iters = if size == 64: 50_000
                elif size == 1024: 20_000
                else: 1_000
    let msg = makeMsg(size)
    var ncProc: proc() {.closure.} =
      proc() =
        let d = nc_hash.digest(sha2.sha256, msg)
        sink = sink xor d.data[0]
    when defined(features.nimcypher.nimdynasm):
      bench("sha256 " & $size & "B", iters,
        nil,
        proc() =
          let h = sha256Algo.sha256Scalar(msg)
          sink = sink xor h[0],
        nil,
        proc() =
          let h = sha256Algo.sha256(msg)
          sink = sink xor h[0],
        ncProc)
    else:
      bench("sha256 " & $size & "B", iters,
        nil,
        proc() =
          let h = sha256Algo.sha256Scalar(msg)
          sink = sink xor h[0],
        nil, nil, ncProc)

proc benchChacha20() =
  for sz in [64, 1024, 16384, 65536]:
    let size = sz
    let iters = if size == 64: 50_000
                elif size == 1024: 20_000
                elif size == 16384: 2_000
                else: 1_000
    let msg = makeMsg(size)
    let nbytes = size
    var key: array[32, uint8]
    var nonce: array[8, uint8]
    for i in 0 ..< 32: key[i] = byte(i)
    var ctC = newSeq[uint8](size)
    var ctS = newSeq[uint8](size)
    # `n` is explicit scalar; `ns`/`nj` split by build flags. In combined
    # builds dispatch prefers JIT, so `ns` stays nil there.
    when defined(features.nimcypher.nimsimd) and not defined(features.nimcypher.nimdynasm):
      bench("chacha20 " & $size & "B", iters,
        proc() =
          discard crypto_chacha20_djb(addr ctC[0], toPtr(msg), csize_t(msg.len),
                                      addr key[0], addr nonce[0], 0)
          sink = sink xor ctC[0],
        proc() =
          discard chacha20DjbScalar(cast[BytePtr](unsafeAddr ctS[0]),
                                    cast[BytePtr](toPtr(msg)), nbytes, key, nonce, 0)
          sink = sink xor ctS[0],
        proc() =
          let c = chacha20(msg, key, nonce)
          sink = sink xor c[0])
    elif defined(features.nimcypher.nimdynasm):
      bench("chacha20 " & $size & "B", iters,
        proc() =
          discard crypto_chacha20_djb(addr ctC[0], toPtr(msg), csize_t(msg.len),
                                      addr key[0], addr nonce[0], 0)
          sink = sink xor ctC[0],
        proc() =
          discard chacha20DjbScalar(cast[BytePtr](unsafeAddr ctS[0]),
                                    cast[BytePtr](toPtr(msg)), nbytes, key, nonce, 0)
          sink = sink xor ctS[0],
        nil,
        proc() =
          let c = chacha20(msg, key, nonce)
          sink = sink xor c[0])
    else:
      bench("chacha20 " & $size & "B", iters,
        proc() =
          discard crypto_chacha20_djb(addr ctC[0], toPtr(msg), csize_t(msg.len),
                                      addr key[0], addr nonce[0], 0)
          sink = sink xor ctC[0],
        proc() =
          discard chacha20DjbScalar(cast[BytePtr](unsafeAddr ctS[0]),
                                    cast[BytePtr](toPtr(msg)), nbytes, key, nonce, 0)
          sink = sink xor ctS[0])

proc benchPoly1305() =
  for sz in [1024, 65536]:
    let size = sz
    let iters = if size == 1024: 50_000 else: 2_000
    let msg = makeMsg(size)
    var key: array[32, uint8]
    for i in 0 ..< 32: key[i] = byte(i)
    var macC: array[16, uint8]
    # `n` is the explicit scalar reference; `nj` the JIT bulk kernel
    # (nil without nimdynasm). No `+SIMD` column: Poly has no nimsimd
    # kernel, scalar and dispatched coincide there.
    when defined(features.nimcypher.nimdynasm):
      bench("poly1305 " & $size & "B", iters,
        proc() =
          crypto_poly1305(macC, toPtr(msg), csize_t(msg.len), key)
          sink = sink xor macC[0],
        proc() =
          let m = poly1305Scalar(msg, key)
          sink = sink xor m[0],
        nil,
        proc() =
          let m = poly1305(msg, key)
          sink = sink xor m[0])
    else:
      bench("poly1305 " & $size & "B", iters,
        proc() =
          crypto_poly1305(macC, toPtr(msg), csize_t(msg.len), key)
          sink = sink xor macC[0],
        proc() =
          let m = poly1305(msg, key)
          sink = sink xor m[0])

proc benchAead() =
  for sz in [1024, 65536]:
    let size = sz
    let iters = if size == 1024: 10_000 else: 500
    let msg = makeMsg(size)
    var key: array[32, uint8]
    var nonce: array[24, uint8]
    for i in 0 ..< 32: key[i] = byte(i)
    for i in 0 ..< 24: nonce[i] = byte(100 + i)
    var ctC = newSeq[uint8](size)
    var ptC = newSeq[uint8](size)
    var macC: array[16, uint8]
    when defined(features.nimcypher.nimsimd) and not defined(features.nimcypher.nimdynasm):
      bench("aead lock+unlock " & $size & "B", iters,
        proc() =
          crypto_aead_lock(addr ctC[0], addr macC[0], addr key[0], addr nonce[0],
                           nil, 0, toPtr(msg), csize_t(msg.len))
          discard crypto_aead_unlock(addr ptC[0], addr macC[0], addr key[0],
                                     addr nonce[0], nil, 0,
                                     addr ctC[0], csize_t(msg.len))
          sink = sink xor ctC[0],
        proc() =
          let (c, t) = aeadLockScalar(key, nonce, msg)
          discard aeadUnlockScalar(key, nonce, c, t)
          sink = sink xor c[0],
        proc() =
          let (c, t) = aeadLock(key, nonce, msg)
          discard aeadUnlock(key, nonce, c, t)
          sink = sink xor c[0])
    elif defined(features.nimcypher.nimdynasm) or defined(features.nimcypher.nimsimd):
      bench("aead lock+unlock " & $size & "B", iters,
        proc() =
          crypto_aead_lock(addr ctC[0], addr macC[0], addr key[0], addr nonce[0],
                           nil, 0, toPtr(msg), csize_t(msg.len))
          discard crypto_aead_unlock(addr ptC[0], addr macC[0], addr key[0],
                                     addr nonce[0], nil, 0,
                                     addr ctC[0], csize_t(msg.len))
          sink = sink xor ctC[0],
        proc() =
          let (c, t) = aeadLockScalar(key, nonce, msg)
          discard aeadUnlockScalar(key, nonce, c, t)
          sink = sink xor c[0],
        nil,
        proc() =
          let (c, t) = aeadLock(key, nonce, msg)
          discard aeadUnlock(key, nonce, c, t)
          sink = sink xor c[0])
    else:
      bench("aead lock+unlock " & $size & "B", iters,
        proc() =
          crypto_aead_lock(addr ctC[0], addr macC[0], addr key[0], addr nonce[0],
                           nil, 0, toPtr(msg), csize_t(msg.len))
          discard crypto_aead_unlock(addr ptC[0], addr macC[0], addr key[0],
                                     addr nonce[0], nil, 0,
                                     addr ctC[0], csize_t(msg.len))
          sink = sink xor ctC[0],
        proc() =
          let (c, t) = aeadLockScalar(key, nonce, msg)
          discard aeadUnlockScalar(key, nonce, c, t)
          sink = sink xor c[0])

proc benchX25519() =
  var skA: array[32, uint8]
  var pkA: array[32, uint8]
  for i in 0 ..< 32: skA[i] = byte(i)
  crypto_x25519_public_key(addr pkA[0], addr skA[0])
  var outC: array[32, uint8]
  bench("x25519", 2_000,
    proc() =
      crypto_x25519(addr outC[0], addr skA[0], addr pkA[0])
      sink = sink xor outC[0],
    proc() =
      let s = x25519(skA, pkA)
      sink = sink xor s[0])

proc benchSignatures() =
  var seed: array[32, uint8]
  for i in 0 ..< 32: seed[i] = byte(i)
  # C key pairs (they wipe the seed)
  var skE: array[64, uint8]
  var pkE: array[32, uint8]
  var seedC = seed
  crypto_eddsa_key_pair(addr skE[0], addr pkE[0], addr seedC[0])
  var sk25519: array[64, uint8]
  var pk25519: array[32, uint8]
  var seedC2 = seed
  crypto_ed25519_key_pair(addr sk25519[0], addr pk25519[0], addr seedC2[0])
  # Nim key pairs from the untouched seed
  let (skEN, pkEN) = eddsaKeyPair(seed)
  let (sk25519N, pk25519N) = ed25519KeyPair(seed)

  let msg = makeMsg(1024)

  # EdDSA (BLAKE2b)
  var sigC: array[64, uint8]
  bench("eddsa sign 1KB", 1_000,
    proc() =
      crypto_eddsa_sign(addr sigC[0], addr skE[0], toPtr(msg), csize_t(msg.len))
      sink = sink xor sigC[0],
    proc() =
      let s = eddsaSign(msg, skEN)
      sink = sink xor s[0])
  crypto_eddsa_sign(addr sigC[0], addr skE[0], toPtr(msg), csize_t(msg.len))
  let sigEN = eddsaSign(msg, skEN)
  bench("eddsa check 1KB", 1_000,
    proc() =
      discard crypto_eddsa_check(addr sigC[0], addr pkE[0], toPtr(msg),
                                 csize_t(msg.len))
      sink = sink xor sigC[0],
    proc() =
      discard eddsaCheck(sigEN, pkEN, msg)
      sink = sink xor sigEN[0])

  # Ed25519 (SHA-512)
  var sig25519C: array[64, uint8]
  bench("ed25519 sign 1KB", 1_000,
    proc() =
      crypto_ed25519_sign(addr sig25519C[0], addr sk25519[0], toPtr(msg),
                          csize_t(msg.len))
      sink = sink xor sig25519C[0],
    proc() =
      let s = ed25519Sign(msg, sk25519N)
      sink = sink xor s[0])
  crypto_ed25519_sign(addr sig25519C[0], addr sk25519[0], toPtr(msg),
                      csize_t(msg.len))
  let sig25519N = ed25519Sign(msg, sk25519N)
  bench("ed25519 check 1KB", 1_000,
    proc() =
      discard crypto_ed25519_check(addr sig25519C[0], addr pk25519[0],
                                   toPtr(msg), csize_t(msg.len))
      sink = sink xor sig25519C[0],
    proc() =
      discard ed25519Check(sig25519N, pk25519N, msg)
      sink = sink xor sig25519N[0])

proc benchElligator() =
  var hidden: array[32, uint8]
  for i in 0 ..< 32: hidden[i] = byte(i * 11 + 1)
  var curveC: array[32, uint8]
  bench("elligator map", 3_000,
    proc() =
      crypto_elligator_map(curveC, hidden)
      sink = sink xor curveC[0],
    proc() =
      let c = elligatorMap(hidden)
      sink = sink xor c[0])
  crypto_elligator_map(curveC, hidden)
  var repC: array[32, uint8]
  bench("elligator rev", 3_000,
    proc() =
      discard crypto_elligator_rev(repC, curveC, 0x42'u8)
      sink = sink xor repC[0],
    proc() =
      let r = elligatorRev(curveC, 0x42'u8)
      if r.isSome:
        sink = sink xor r.get[0])

proc benchArgon2() =
  var pass = @[byte(0x70), byte(0x61), byte(0x73), byte(0x73)]
  var salt: seq[byte]
  for i in 0 ..< 16: salt.add(byte(i))
  var config = crypto_argon2_config(algorithm: uint32(CRYPTO_ARGON2_I),
                                    nb_blocks: 8, nb_passes: 1, nb_lanes: 1)
  var inputs = crypto_argon2_inputs(pass: toPtr(pass), salt: toPtr(salt),
                                    pass_size: uint32(pass.len),
                                    salt_size: uint32(salt.len))
  var work = newSeq[uint8](8 * 1024)
  var hashC: array[32, uint8]
  var cfgN = Argon2Config(algorithm: Argon2Algorithm.i,
                          nbBlocks: 8, nbPasses: 1, nbLanes: 1)
  bench("argon2i 8blk 1pass", 20,
    proc() =
      crypto_argon2(addr hashC[0], 32, cast[pointer](addr work[0]),
                    config, inputs, crypto_argon2_no_extras)
      sink = sink xor hashC[0],
    proc() =
      let h = argon2(cfgN, 32, pass, salt)
      sink = sink xor h[0])

proc benchAesCtr() =
  # scalar column drives the explicit scalar kernel; simd column goes
  # through the public API (hardware kernels when built with the feature).
  for sz in [1024, 65536]:
    let size = sz
    let iters = if size == 1024: 20_000 else: 1_000
    let msg = makeMsg(size)
    var key: array[32, byte]
    for i in 0 ..< 32: key[i] = byte(i)
    var counter: array[16, byte]
    for i in 0 ..< 16: counter[i] = byte(200 + i)
    let ctx = initAes(key)
    var ctS = newSeqUninit[byte](size)
    let nbytes = size

    proc ctrScalar() =
      var ctr = counter
      var cp = cast[BytePtr](unsafeAddr msg[0])
      var dp = cast[BytePtr](unsafeAddr ctS[0])
      var remaining = nbytes
      while remaining > 0:
        var ks: array[512, byte]
        var cbs: array[512, byte]
        let nbBlocks = min(remaining + 15, 512) shr 4
        for b in 0 ..< nbBlocks:
          copyMem(addr cbs[b * 16], addr ctr[0], 16)
          ctrIncrement(ctr)
        encryptBlocksScalar(ctx, cast[BytePtr](addr ks[0]),
                            cast[BytePtr](addr cbs[0]), nbBlocks)
        let take = min(remaining, nbBlocks shl 4)
        for i in 0 ..< take:
          dp[i] = cp[i] xor ks[i]
        dp = dp + take
        cp = cp + take
        remaining -= take

    var outS: seq[byte]
    var ncProc: proc() {.closure.} =
      proc() =
        var cctx: bcmode.CTR[rijndael.aes256]
        cctx.init(key, counter)
        var outp = newSeq[byte](nbytes)
        cctx.encrypt(msg, outp)
        cctx.clear()
        sink = sink xor outp[0]
    # scalar `n`, SIMD `ns`, JIT `nj`; combined builds carry JIT only
    # (`ns` nil, merged from the nimsimd run).
    when defined(features.nimcypher.nimsimd) and not defined(features.nimcypher.nimdynasm):
      bench("aes-ctr " & $size & "B", iters,
        nil,
        ctrScalar,
        proc() =
          outS = ctrCryptOne(ctx, counter, msg)
          sink = sink xor outS[0],
        nil, ncProc)
    elif defined(features.nimcypher.nimdynasm) or defined(features.nimcypher.nimsimd):
      bench("aes-ctr " & $size & "B", iters,
        nil,
        ctrScalar,
        nil,
        proc() =
          outS = ctrCryptOne(ctx, counter, msg)
          sink = sink xor outS[0],
        ncProc)
    else:
      bench("aes-ctr " & $size & "B", iters,
        nil,
        ctrScalar,
        nil, nil, ncProc)

proc benchAesGcm() =
  for sz in [1024, 65536]:
    let size = sz
    let iters = if size == 1024: 5_000 else: 300
    let msg = makeMsg(size)
    var key: array[32, byte]
    for i in 0 ..< 32: key[i] = byte(i)
    var nonce: array[12, byte]
    for i in 0 ..< 12: nonce[i] = byte(90 + i)
    var tagS: array[16, byte]
    var ctS: seq[byte]
    var ncProc: proc() {.closure.} =
      proc() =
        var ectx: bcmode.GCM[rijndael.aes256]
        ectx.init(key, nonce, [])
        var ct = newSeq[byte](size)
        ectx.encrypt(msg, ct)
        var tag: array[16, byte]
        ectx.getTag(tag)
        ectx.clear()
        var dctx: bcmode.GCM[rijndael.aes256]
        dctx.init(key, nonce, [])
        var pt = newSeq[byte](size)
        dctx.decrypt(ct, pt)
        var tag2: array[16, byte]
        dctx.getTag(tag2)
        dctx.clear()
        sink = sink xor ct[0]
    when defined(features.nimcypher.nimsimd) and not defined(features.nimcypher.nimdynasm):
      bench("aes-gcm lock+unlock " & $size & "B", iters,
        nil,
        proc() =
          (ctS, tagS) = gcmLockScalar(key, nonce, msg)
          discard gcmUnlockScalar(key, nonce, ctS, tagS)
          sink = sink xor ctS[0],
        proc() =
          let (c, t) = gcmLock(key, nonce, msg)
          discard gcmUnlock(key, nonce, c, t)
          sink = sink xor c[0],
        nil, ncProc)
    elif defined(features.nimcypher.nimdynasm) or defined(features.nimcypher.nimsimd):
      bench("aes-gcm lock+unlock " & $size & "B", iters,
        nil,
        proc() =
          (ctS, tagS) = gcmLockScalar(key, nonce, msg)
          discard gcmUnlockScalar(key, nonce, ctS, tagS)
          sink = sink xor ctS[0],
        nil,
        proc() =
          let (c, t) = gcmLock(key, nonce, msg)
          discard gcmUnlock(key, nonce, c, t)
          sink = sink xor c[0],
        ncProc)
    else:
      bench("aes-gcm lock+unlock " & $size & "B", iters,
        nil,
        proc() =
          (ctS, tagS) = gcmLockScalar(key, nonce, msg)
          discard gcmUnlockScalar(key, nonce, ctS, tagS)
          sink = sink xor ctS[0],
        nil, nil, ncProc)
    # Phase-0 methodology split: seal vs open separately, so a fused
    # kernel covering only one direction cannot hide behind lock+unlock.
    # Precompute valid ct/tag pairs outside the timed closures.
    let (ctSc, tagSc) = gcmLockScalar(key, nonce, msg)
    let (ctAc, tagAc) = gcmLock(key, nonce, msg)
    when defined(features.nimcypher.nimsimd) and not defined(features.nimcypher.nimdynasm):
      bench("aes-gcm seal " & $size & "B", iters,
        nil,
        proc() =
          let (c, t) = gcmLockScalar(key, nonce, msg)
          sink = sink xor c[0] xor t[0],
        proc() =
          let (c, t) = gcmLock(key, nonce, msg)
          sink = sink xor c[0] xor t[0])
      bench("aes-gcm open " & $size & "B", iters,
        nil,
        proc() =
          discard gcmUnlockScalar(key, nonce, ctSc, tagSc)
          sink = sink xor ctSc[0],
        proc() =
          discard gcmUnlock(key, nonce, ctAc, tagAc)
          sink = sink xor ctAc[0])
    elif defined(features.nimcypher.nimdynasm) or defined(features.nimcypher.nimsimd):
      bench("aes-gcm seal " & $size & "B", iters,
        nil,
        proc() =
          let (c, t) = gcmLockScalar(key, nonce, msg)
          sink = sink xor c[0] xor t[0],
        nil,
        proc() =
          let (c, t) = gcmLock(key, nonce, msg)
          sink = sink xor c[0] xor t[0])
      bench("aes-gcm open " & $size & "B", iters,
        nil,
        proc() =
          discard gcmUnlockScalar(key, nonce, ctSc, tagSc)
          sink = sink xor ctSc[0],
        nil,
        proc() =
          discard gcmUnlock(key, nonce, ctAc, tagAc)
          sink = sink xor ctAc[0])
    else:
      bench("aes-gcm seal " & $size & "B", iters,
        nil,
        proc() =
          let (c, t) = gcmLockScalar(key, nonce, msg)
          sink = sink xor c[0] xor t[0])
      bench("aes-gcm open " & $size & "B", iters,
        nil,
        proc() =
          discard gcmUnlockScalar(key, nonce, ctSc, tagSc)
          sink = sink xor ctSc[0])
    # Session-reuse row: key schedule + H^1..H^8 hoisted (cached
    # GcmSession, same mechanism the TLS record layer uses). Isolates
    # per-record cost from per-key setup;
    let sess = initGcmSession(key)
    when defined(features.nimcypher.nimsimd) and not defined(features.nimcypher.nimdynasm):
      bench("aes-gcm session lock+unlock " & $size & "B", iters,
        nil,
        proc() =
          (ctS, tagS) = gcmLockScalar(key, nonce, msg)
          discard gcmUnlockScalar(key, nonce, ctS, tagS)
          sink = sink xor ctS[0],
        proc() =
          let (c, t) = gcmLockWithSession(sess, nonce, msg)
          discard gcmUnlockWithSession(sess, nonce, c, t)
          sink = sink xor c[0])
    elif defined(features.nimcypher.nimdynasm) or defined(features.nimcypher.nimsimd):
      bench("aes-gcm session lock+unlock " & $size & "B", iters,
        nil,
        proc() =
          (ctS, tagS) = gcmLockScalar(key, nonce, msg)
          discard gcmUnlockScalar(key, nonce, ctS, tagS)
          sink = sink xor ctS[0],
        nil,
        proc() =
          let (c, t) = gcmLockWithSession(sess, nonce, msg)
          discard gcmUnlockWithSession(sess, nonce, c, t)
          sink = sink xor c[0])
    else:
      bench("aes-gcm session lock+unlock " & $size & "B", iters,
        nil,
        proc() =
          (ctS, tagS) = gcmLockScalar(key, nonce, msg)
          discard gcmUnlockScalar(key, nonce, ctS, tagS)
          sink = sink xor ctS[0])

proc benchRsa() =
  # RSA has no C Monocypher counterpart (nil C column). The public API auto-dispatches (MULX-64 limbs under
  # nimsimd), so these rows reflect the accelerated path when built
  # with the feature flags. Fixed keys from bench_rsa: keygen is far
  # too slow to run inside the benchmark.
  let msg = makeMsg(32)
  for (name, kp) in [("1024", fixedKey1024()), ("2048", fixedKey2048())]:
    var key = kp
    let pub = rsaAlgo.publicKey(key)
    let privIters = if name == "1024": 10 else: 3
    let pubIters = if name == "1024": 200 else: 100
    var sig = rsaAlgo.pkcs1v15Sign(key, rsaAlgo.rhSha256, msg)
    bench("rsa-" & name & " pkcs1v15 sign", privIters, nil,
      proc() =
        let s = rsaAlgo.pkcs1v15Sign(key, rsaAlgo.rhSha256, msg)
        sink = sink xor s[0])
    bench("rsa-" & name & " pkcs1v15 verify", pubIters, nil,
      proc() =
        let ok = rsaAlgo.pkcs1v15Verify(pub, rsaAlgo.rhSha256, msg, sig)
        sink = sink xor byte(ord(ok)))
    bench("rsa-" & name & " pss sign", privIters, nil,
      proc() =
        let s = rsaAlgo.pssSign(key, rsaAlgo.rhSha256, msg)
        sink = sink xor s[0])
    var psig = rsaAlgo.pssSign(key, rsaAlgo.rhSha256, msg)
    bench("rsa-" & name & " pss verify", pubIters, nil,
      proc() =
        let ok = rsaAlgo.pssVerify(pub, rsaAlgo.rhSha256, msg, psig)
        sink = sink xor byte(ord(ok)))
    var ct = rsaAlgo.oaepEncrypt(pub, rsaAlgo.rhSha256, msg)
    bench("rsa-" & name & " oaep encrypt", pubIters, nil,
      proc() =
        let c = rsaAlgo.oaepEncrypt(pub, rsaAlgo.rhSha256, msg)
        sink = sink xor c[0])
    bench("rsa-" & name & " oaep decrypt", privIters, nil,
      proc() =
        let m = rsaAlgo.oaepDecrypt(key, rsaAlgo.rhSha256, ct)
        sink = sink xor m[0])

when isMainModule:
  echo "Benchmark: pure-Nim NimCypher vs C Monocypher vs nimcrypto"
  echo "nimcrypto column requires nimcrypto installed (nimble install nimcrypto)"
  echo "Ratio = Monocypher time / NimCypher time (< 1 means NimCypher slower, > 1 means NimCypher faster)"
  echo "NimCypher+SIMD uses the SIMD-accelerated kernels ('-' = no SIMD kernel for this primitive)"
  echo "NimCypher+JIT uses the dynasm JIT kernels ('-' = no JIT kernel for this primitive)"
  echo "nimcrypto uses HW acceleration where available (AES-NI, SHA-NI, AVX)"
  echo ""
  echo "  " & alignLeft("operation", 34) & align("iters", 8) &
    align("Monocypher", 11) & align("NimCypher", 11) & align("+SIMD", 11) &
    align("+JIT", 11) & align("nimcrypto", 11) & align("M/Nim", 7) &
    align("M/SIMD", 8) & align("M/JIT", 8) & align("Nc/Nim", 8) &
    align("Nc/SIMD", 8) & align("Nc/JIT", 8)
  benchBlake2b()
  when defined(features.nimcypher.nimsimd) or defined(features.nimcypher.nimdynasm):
    benchBlake2bParallel()
  benchSha256()
  benchSha512()
  benchChacha20()
  benchPoly1305()
  benchAead()
  benchX25519()
  benchSignatures()
  benchElligator()
  benchArgon2()
  benchAesCtr()
  benchAesGcm()
  benchRsa()
  echo "checksum (prevents dead-code elimination): ", sink
