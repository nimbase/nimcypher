# ML-KEM key encapsulation mechanism (FIPS 203).
#
# Deterministic low-level API: caller supplies all randomness (a 64-byte
# seed for key generation, a 32-byte message for encapsulation), matching
# the repository convention. Hashes: H is SHA3-256, G is SHA3-512, and
# J is SHAKE256 with 32-byte output.
#
# This file is dual-licensed under BSD-2-Clause OR CC0-1.0.

import ./common
import ./sha3

{.push checks: off.}

const
  q = 3329'i32
  halfQ = 1664'i32

  # zeta^BitRev7(i) mod q for i in 0..127, zeta = 17 (FIPS 203 App. A).
  nttZetas: array[128, int32] = block:
    var a: array[128, int32]
    for i in 0 ..< 128:
      var rev = 0
      for b in 0 ..< 7:
        if ((i shr b) and 1) != 0:
          rev = rev or (1 shl (6 - b))
      var res = 1
      var base = 17
      var ex = rev
      while ex > 0:
        if (ex and 1) != 0:
          res = (res * base) mod 3329
        base = (base * base) mod 3329
        ex = ex shr 1
      a[i] = int32(res)
    a

  # zeta^(2*BitRev7(i)+1) mod q for i in 0..127 (FIPS 203 App. A).
  nttGammas: array[128, int32] = block:
    var a: array[128, int32]
    for i in 0 ..< 128:
      var rev = 0
      for b in 0 ..< 7:
        if ((i shr b) and 1) != 0:
          rev = rev or (1 shl (6 - b))
      var res = 1
      var base = 17
      var ex = 2 * rev + 1
      while ex > 0:
        if (ex and 1) != 0:
          res = (res * base) mod 3329
        base = (base * base) mod 3329
        ex = ex shr 1
      a[i] = int32(res)
    a

type
  MlKemParam* = enum
    mk512, mk768, mk1024

  Poly = array[256, int32]

proc params(param: MlKemParam): tuple[k, eta1, eta2, du, dv: int] {.inline.} =
  case param
  of mk512:
    (2, 3, 2, 10, 4)
  of mk768:
    (3, 2, 2, 10, 4)
  of mk1024:
    (4, 2, 2, 11, 5)

proc mlkemEkSize*(param: MlKemParam): int {.inline.} =
  ## Encapsulation key size in bytes.
  384 * params(param).k + 32

proc mlkemDkSize*(param: MlKemParam): int {.inline.} =
  ## Decapsulation key size in bytes.
  768 * params(param).k + 96

proc mlkemCtSize*(param: MlKemParam): int {.inline.} =
  ## Ciphertext size in bytes.
  let (k, _, _, du, dv) = params(param)
  32 * (du * k + dv)

proc mlkemSsSize*(param: MlKemParam): int {.inline.} =
  ## Shared secret size in bytes (always 32).
  discard param
  32

proc modQ(x: int32): int32 {.inline.} =
  result = x mod q
  if result < 0:
    result += q

proc mulModQ(a, b: int32): int32 {.inline.} =
  result = int32((int64(a) * int64(b)) mod 3329)
  if result < 0:
    result += q

proc addPolyTo(acc: var Poly, x: Poly) {.inline.} =
  for i in 0 ..< 256:
    acc[i] = modQ(acc[i] + x[i])

proc byteEncode(f: Poly, d: int, dst: var openArray[byte], off: int) {.inline.} =
  var acc: uint32 = 0
  var bits = 0
  var pos = off
  let mask = uint32((1 shl d) - 1)
  for i in 0 ..< 256:
    acc = acc or ((uint32(f[i]) and mask) shl bits)
    bits += d
    while bits >= 8:
      dst[pos] = byte(acc)
      acc = acc shr 8
      bits -= 8
      inc pos
  if bits > 0:
    dst[pos] = byte(acc)

proc byteDecode(d: int, src: openArray[byte], off: int, f: var Poly) {.inline.} =
  var acc: uint32 = 0
  var bits = 0
  var pos = off
  let mask = uint32((1 shl d) - 1)
  for i in 0 ..< 256:
    while bits < d:
      acc = acc or (uint32(src[pos]) shl bits)
      inc pos
      bits += 8
    let v = acc and mask
    acc = acc shr d
    bits -= d
    if d == 12:
      f[i] = modQ(int32(v))
    else:
      f[i] = int32(v)

proc compressPoly(f: var Poly, d: int) {.inline.} =
  let mask = int64((1 shl d) - 1)
  for i in 0 ..< 256:
    f[i] = int32((((int64(f[i]) shl d) + int64(halfQ)) div 3329) and mask)

proc decompressPoly(f: var Poly, d: int) {.inline.} =
  let half = int64(1 shl (d - 1))
  for i in 0 ..< 256:
    f[i] = int32(((int64(q) * int64(f[i]) + half) shr d))

proc ntt(f: var Poly) {.inline.} =
  ## FIPS 203 Algorithm 9.
  var idx = 1
  var length = 128
  while length >= 2:
    var start = 0
    while start < 256:
      let zeta = nttZetas[idx]
      inc idx
      for j in start ..< start + length:
        let t = mulModQ(zeta, f[j + length])
        f[j + length] = modQ(f[j] - t)
        f[j] = modQ(f[j] + t)
      start += 2 * length
    length = length div 2

proc invNtt(f: var Poly) {.inline.} =
  ## FIPS 203 Algorithm 10.
  var idx = 127
  var length = 2
  while length <= 128:
    var start = 0
    while start < 256:
      let zeta = nttZetas[idx]
      dec idx
      for j in start ..< start + length:
        let t = f[j]
        let u = f[j + length]
        f[j] = modQ(t + u)
        f[j + length] = mulModQ(zeta, modQ(u - t))
      start += 2 * length
    length = length * 2
  for i in 0 ..< 256:
    f[i] = mulModQ(f[i], 3303)

proc mulNttAdd(acc: var Poly, f, g: Poly) {.inline.} =
  ## acc += f *_{Tq} g, coordinatewise base-case multiplication.
  for i in 0 ..< 128:
    let gamma = nttGammas[i]
    let a0 = f[2 * i]
    let a1 = f[2 * i + 1]
    let b0 = g[2 * i]
    let b1 = g[2 * i + 1]
    let h0 = modQ(mulModQ(a0, b0) + mulModQ(mulModQ(a1, b1), gamma))
    let h1 = modQ(mulModQ(a0, b1) + mulModQ(a1, b0))
    acc[2 * i] = modQ(acc[2 * i] + h0)
    acc[2 * i + 1] = modQ(acc[2 * i + 1] + h1)

proc sampleNtt(seed34: array[34, byte]): Poly {.inline.} =
  ## FIPS 203 Algorithm 7: SHAKE128 rejection sampling.
  var ctx: KeccakContext
  initShake128(ctx)
  keccakAbsorb(ctx, seed34)
  keccakFinalize(ctx)
  var j = 0
  while j < 256:
    var c: array[3, byte]
    keccakSqueeze(ctx, c)
    let d1 = int32(c[0]) + 256 * int32(c[1] mod 16)
    let d2 = int32(c[1] div 16) + 16 * int32(c[2])
    if d1 < q:
      result[j] = d1
      inc j
    if d2 < q and j < 256:
      result[j] = d2
      inc j
  wipe(ctx.state)

proc samplePolyCbd(data: openArray[byte], eta: int): Poly {.inline.} =
  ## FIPS 203 Algorithm 8.
  for i in 0 ..< 256:
    var x: int32 = 0
    var y: int32 = 0
    for jj in 0 ..< eta:
      let bx = 2 * i * eta + jj
      x += int32((data[bx div 8] shr (bx mod 8)) and 1)
      let by = bx + eta
      y += int32((data[by div 8] shr (by mod 8)) and 1)
    result[i] = modQ(x - y)

proc prf(eta: int, s: openArray[byte], b: byte): seq[byte] {.inline.} =
  ## FIPS 203 (4.3): SHAKE256(s || b, 64*eta bytes).
  result = newSeq[byte](64 * eta)
  var ctx: KeccakContext
  initShake256(ctx)
  keccakAbsorb(ctx, s)
  var bb: array[1, byte] = [b]
  keccakAbsorb(ctx, bb)
  keccakFinalize(ctx)
  keccakSqueeze(ctx, result)
  wipe(ctx.state)
  wipe(bb)

proc sampleCbd(sigma: openArray[byte], eta: int, nonce: var int): Poly {.inline.} =
  var bytes = prf(eta, sigma, byte(nonce))
  inc nonce
  result = samplePolyCbd(bytes, eta)
  wipe(bytes)

proc genMatrix(rho: openArray[byte], k: int): array[4, array[4, Poly]] {.inline.} =
  ## A[i][j] = SampleNTT(rho || j || i).
  for i in 0 ..< k:
    for j in 0 ..< k:
      var seed34: array[34, byte]
      for t in 0 ..< 32:
        seed34[t] = rho[t]
      seed34[32] = byte(j)
      seed34[33] = byte(i)
      result[i][j] = sampleNtt(seed34)

proc kpkeKeyGen(param: MlKemParam, d: array[32, byte]):
    tuple[ek, dkPke: seq[byte]] {.inline.} =
  ## FIPS 203 Algorithm 13.
  let (k, eta1, _, _, _) = params(param)
  var dLocal: array[32, byte]
  for i in 0 ..< 32:
    dLocal[i] = d[i]
  var gin: array[33, byte]
  for i in 0 ..< 32:
    gin[i] = dLocal[i]
  gin[32] = byte(k)
  var g = sha3_512(gin)
  wipe(gin)
  wipe(dLocal)
  var rho: array[32, byte]
  var sigma: array[32, byte]
  for i in 0 ..< 32:
    rho[i] = g[i]
    sigma[i] = g[32 + i]
  wipe(g)
  var amat = genMatrix(rho, k)
  var s: array[4, Poly]
  var e: array[4, Poly]
  var nonce = 0
  for i in 0 ..< k:
    s[i] = sampleCbd(sigma, eta1, nonce)
  for i in 0 ..< k:
    e[i] = sampleCbd(sigma, eta1, nonce)
  wipe(sigma)
  for i in 0 ..< k:
    ntt(s[i])
    ntt(e[i])
  result.ek = newSeq[byte](mlkemEkSize(param))
  result.dkPke = newSeq[byte](384 * k)
  for i in 0 ..< k:
    var t = e[i]
    for j in 0 ..< k:
      mulNttAdd(t, amat[i][j], s[j])
    byteEncode(t, 12, result.ek, i * 384)
    byteEncode(s[i], 12, result.dkPke, i * 384)
  for i in 0 ..< 32:
    result.ek[384 * k + i] = rho[i]
  wipe(s)
  wipe(e)
  wipe(amat)
  wipe(rho)

proc kpkeEncrypt(param: MlKemParam, ek: openArray[byte],
                 m: array[32, byte], r: array[32, byte]): seq[byte] {.inline.} =
  ## FIPS 203 Algorithm 14.
  let (k, eta1, eta2, du, dv) = params(param)
  var mLocal: array[32, byte]
  var rLocal: array[32, byte]
  for i in 0 ..< 32:
    mLocal[i] = m[i]
    rLocal[i] = r[i]
  var tHat: array[4, Poly]
  for i in 0 ..< k:
    byteDecode(12, ek, i * 384, tHat[i])
  var rho: array[32, byte]
  for i in 0 ..< 32:
    rho[i] = ek[384 * k + i]
  var amat = genMatrix(rho, k)
  var nonce = 0
  var y: array[4, Poly]
  var e1: array[4, Poly]
  for i in 0 ..< k:
    y[i] = sampleCbd(rLocal, eta1, nonce)
  for i in 0 ..< k:
    e1[i] = sampleCbd(rLocal, eta2, nonce)
  var e2 = sampleCbd(rLocal, eta2, nonce)
  wipe(rLocal)
  for i in 0 ..< k:
    ntt(y[i])
  var u: array[4, Poly]
  for i in 0 ..< k:
    for j in 0 ..< k:
      mulNttAdd(u[i], amat[j][i], y[j])
    invNtt(u[i])
    addPolyTo(u[i], e1[i])
  var mu: Poly
  byteDecode(1, mLocal, 0, mu)
  decompressPoly(mu, 1)
  var v: Poly
  for j in 0 ..< k:
    mulNttAdd(v, tHat[j], y[j])
  invNtt(v)
  addPolyTo(v, e2)
  addPolyTo(v, mu)
  result = newSeq[byte](mlkemCtSize(param))
  for i in 0 ..< k:
    compressPoly(u[i], du)
    byteEncode(u[i], du, result, i * 32 * du)
  compressPoly(v, dv)
  byteEncode(v, dv, result, k * 32 * du)
  wipe(y)
  wipe(e1)
  wipe(e2)
  wipe(mu)
  wipe(mLocal)
  wipe(tHat)
  wipe(amat)
  wipe(rho)

proc kpkeDecrypt(param: MlKemParam, dkPke: openArray[byte],
                 ct: openArray[byte]): array[32, byte] {.inline.} =
  ## FIPS 203 Algorithm 15.
  let (k, _, _, du, dv) = params(param)
  var u: array[4, Poly]
  for i in 0 ..< k:
    byteDecode(du, ct, i * 32 * du, u[i])
    decompressPoly(u[i], du)
  var v: Poly
  byteDecode(dv, ct, k * 32 * du, v)
  decompressPoly(v, dv)
  var shat: array[4, Poly]
  for i in 0 ..< k:
    byteDecode(12, dkPke, i * 384, shat[i])
    ntt(u[i])
  var acc: Poly
  for j in 0 ..< k:
    mulNttAdd(acc, shat[j], u[j])
  invNtt(acc)
  var w: Poly
  for i in 0 ..< 256:
    w[i] = modQ(v[i] - acc[i])
  compressPoly(w, 1)
  byteEncode(w, 1, result, 0)
  wipe(u)
  wipe(v)
  wipe(shat)
  wipe(acc)
  wipe(w)

proc mlkemKeyPair*(param: MlKemParam, seed: array[64, byte]):
    (seq[byte], seq[byte]) =
  ## FIPS 203 Algorithm 16 with seed d || z. Returns (ek, dk).
  let k = params(param).k
  var d: array[32, byte]
  var z: array[32, byte]
  for i in 0 ..< 32:
    d[i] = seed[i]
    z[i] = seed[32 + i]
  var (ek, dkPke) = kpkeKeyGen(param, d)
  wipe(d)
  var h = sha3_256(ek)
  var dk = newSeq[byte](mlkemDkSize(param))
  var pos = 0
  for i in 0 ..< dkPke.len:
    dk[pos] = dkPke[i]
    inc pos
  for i in 0 ..< ek.len:
    dk[pos] = ek[i]
    inc pos
  for i in 0 ..< 32:
    dk[pos] = h[i]
    inc pos
  for i in 0 ..< 32:
    dk[pos] = z[i]
    inc pos
  doAssert pos == 384 * k + mlkemEkSize(param) + 64
  wipe(dkPke)
  wipe(h)
  wipe(z)
  result = (ek, dk)

proc mlkemEncaps*(param: MlKemParam, ek: openArray[byte],
                  m: array[32, byte]): (seq[byte], array[32, byte]) =
  ## FIPS 203 Algorithm 17. Returns (ct, ss). Raises ValueError on a
  ## malformed encapsulation key.
  if ek.len != mlkemEkSize(param):
    raise newException(ValueError,
      "ML-KEM encapsulation key size mismatch for parameter set")
  var mLocal: array[32, byte]
  for i in 0 ..< 32:
    mLocal[i] = m[i]
  var h = sha3_256(ek)
  var gin: array[64, byte]
  for i in 0 ..< 32:
    gin[i] = mLocal[i]
    gin[32 + i] = h[i]
  var g = sha3_512(gin)
  wipe(gin)
  wipe(h)
  var ss: array[32, byte]
  var r: array[32, byte]
  for i in 0 ..< 32:
    ss[i] = g[i]
    r[i] = g[32 + i]
  wipe(g)
  let ct = kpkeEncrypt(param, ek, mLocal, r)
  wipe(r)
  wipe(mLocal)
  result = (ct, ss)

proc mlkemDecaps*(param: MlKemParam, dk: openArray[byte],
                  ct: openArray[byte]): array[32, byte] =
  ## FIPS 203 Algorithm 18 with implicit rejection. Raises ValueError
  ## only on length mismatch; bad ciphertext content never raises.
  if dk.len != mlkemDkSize(param):
    raise newException(ValueError,
      "ML-KEM decapsulation key size mismatch for parameter set")
  if ct.len != mlkemCtSize(param):
    raise newException(ValueError,
      "ML-KEM ciphertext size mismatch for parameter set")
  let k = params(param).k
  let dkPkeLen = 384 * k
  let ekLen = mlkemEkSize(param)
  let hOff = dkPkeLen + ekLen
  let zOff = hOff + 32
  var mPrime = kpkeDecrypt(param, dk.toOpenArray(0, dkPkeLen - 1), ct)
  var gin: array[64, byte]
  for i in 0 ..< 32:
    gin[i] = mPrime[i]
    gin[32 + i] = dk[hOff + i]
  var g = sha3_512(gin)
  wipe(gin)
  var kPrime: array[32, byte]
  var rPrime: array[32, byte]
  for i in 0 ..< 32:
    kPrime[i] = g[i]
    rPrime[i] = g[32 + i]
  wipe(g)
  # Kbar = J(z || ct): SHAKE256 with 32-byte output.
  var kBar: array[32, byte]
  var ctx: KeccakContext
  initShake256(ctx)
  keccakAbsorb(ctx, dk.toOpenArray(zOff, zOff + 31))
  keccakAbsorb(ctx, ct)
  keccakFinalize(ctx)
  keccakSqueeze(ctx, kBar)
  wipe(ctx.state)
  var cPrime = kpkeEncrypt(param, dk.toOpenArray(dkPkeLen, hOff - 1),
                           mPrime, rPrime)
  var diff: byte = 0
  for i in 0 ..< ct.len:
    diff = diff or (ct[i] xor cPrime[i])
  # mask is all ones on mismatch, zero on match: constant-time select.
  let mask = uint32(neq0(uint64(diff)))
  for i in 0 ..< 32:
    let keep = uint32(kPrime[i]) and (not mask)
    let rej = uint32(kBar[i]) and mask
    result[i] = byte(keep or rej)
  wipe(mPrime)
  wipe(rPrime)
  wipe(kPrime)
  wipe(kBar)
  wipe(cPrime)

{.pop.}
