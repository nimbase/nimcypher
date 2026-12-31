# ML-DSA (FIPS 204): ML-DSA-44, ML-DSA-65, ML-DSA-87.
#
# Pure Nim, scalar arithmetic modulo q = 8380417, polynomials in
# R_q = Z_q[X]/(X^256 + 1). Keys and signatures use the expanded
# FIPS 204 encodings. Signing uses the empty context string, so the
# formatted message is 0x00 || 0x00 || msg. Randomness is supplied by
# the caller: key generation takes a 32-byte seed (KeyGen_internal)
# and signing takes a 32-byte rnd (hedged, Sign_internal).
#
# This file is dual-licensed under BSD-2-Clause OR CC0-1.0.

import ./common
import ./sha3 as sha3Algo

{.push checks: off.}

type
  MlDsaParam* = enum
    md44, md65, md87

  Params = object
    k: int
    l: int
    eta: int
    tau: int
    beta: int
    gamma1: int
    gamma2: int
    omega: int
    lambda: int

  Poly = array[256, int32]

const
  Q = 8380417
  Q64 = int64(Q)
  HalfQ = 4190208            # floor((Q - 1) / 2), for centered reps
  DropBits = 13              # d in FIPS 204 Table 1
  Inv256 = 8347681           # 256^-1 mod Q

proc params(p: MlDsaParam): Params =
  ## FIPS 204 Table 1 (q and zeta are common to all sets).
  case p
  of md44:
    Params(k: 4, l: 4, eta: 2, tau: 39, beta: 78, gamma1: 1 shl 17,
           gamma2: (Q - 1) div 88, omega: 80, lambda: 128)
  of md65:
    Params(k: 6, l: 5, eta: 4, tau: 49, beta: 196, gamma1: 1 shl 19,
           gamma2: (Q - 1) div 32, omega: 55, lambda: 192)
  of md87:
    Params(k: 8, l: 7, eta: 2, tau: 60, beta: 120, gamma1: 1 shl 19,
           gamma2: (Q - 1) div 32, omega: 75, lambda: 256)

proc bitLen(x: int): int {.inline.} =
  var v = x
  while v > 0:
    inc result
    v = v shr 1

proc mlDsaPkSize*(p: MlDsaParam): int =
  ## Public key size: rho (32) || t1 (k polys of (bitlen(q-1)-d) bits).
  let pr = params(p)
  32 + 32 * pr.k * (bitLen(Q - 1) - DropBits)

proc mlDsaSkSize*(p: MlDsaParam): int =
  ## Secret key size: rho || K || tr || s1 || s2 || t0.
  let pr = params(p)
  128 + 32 * ((pr.l + pr.k) * bitLen(2 * pr.eta) + DropBits * pr.k)

proc mlDsaSigSize*(p: MlDsaParam): int =
  ## Signature size: c_tilde || z || h.
  let pr = params(p)
  pr.lambda div 4 + pr.l * 32 * (1 + bitLen(pr.gamma1 - 1)) + pr.omega + pr.k

# ---------------------------------------------------------------------------
# Small modular helpers
# ---------------------------------------------------------------------------

proc modQ(x: int64): int32 {.inline.} =
  ## Canonical representative in [0, Q).
  result = int32(((x mod Q64) + Q64) mod Q64)

proc centeredQ(x: int32): int32 {.inline.} =
  ## Centered representative mod Q: (-HalfQ-1, HalfQ] folded to signed.
  ## Inputs are canonical [0, Q) values (small signed values pass through).
  if x > HalfQ: x - Q else: x

proc modPm(alpha: int32, m: int32): int32 {.inline.} =
  ## m mod+- alpha: unique rep in (-ceil(alpha/2), floor(alpha/2]].
  var r = ((m mod alpha) + alpha) mod alpha
  if r > alpha div 2:
    r -= alpha
  r

proc abs32(x: int32): int32 {.inline.} =
  if x < 0: -x else: x

const zetas: array[256, int32] = block:
  ## zetas[m] = zeta^BitRev8(m) mod Q for zeta = 1753, m in 1..255.
  var z: array[256, int32]
  for m in 1 .. 255:
    var rev = 0
    var mm = m
    for b in 0 ..< 8:
      rev = (rev shl 1) or (mm and 1)
      mm = mm shr 1
    var acc: int64 = 1
    var base: int64 = 1753
    var e = rev
    while e > 0:
      if (e and 1) == 1:
        acc = (acc * base) mod Q64
      base = (base * base) mod Q64
      e = e shr 1
    z[m] = int32(acc)
  z

proc ntt(p: var Poly) =
  ## FIPS 204 Algorithm 41. Input coeffs are taken mod Q.
  for i in 0 ..< 256:
    p[i] = modQ(int64(p[i]))
  var m = 0
  var len = 128
  while len >= 1:
    var start = 0
    while start < 256:
      inc m
      let z = int64(zetas[m])
      for j in start ..< start + len:
        let t = int32((z * int64(p[j + len])) mod Q64)
        p[j + len] = modQ(int64(p[j]) - int64(t))
        p[j] = modQ(int64(p[j]) + int64(t))
      start += 2 * len
    len = len div 2

proc nttInv(p: var Poly) =
  ## FIPS 204 Algorithm 42. Output coeffs are canonical mod Q.
  for i in 0 ..< 256:
    p[i] = modQ(int64(p[i]))
  var m = 256
  var len = 1
  while len < 256:
    var start = 0
    while start < 256:
      dec m
      let z = int64(Q - zetas[m])
      for j in start ..< start + len:
        let t = int64(p[j])
        p[j] = modQ(t + int64(p[j + len]))
        let diff = modQ(t - int64(p[j + len]))
        p[j + len] = modQ(z * int64(diff))
      start += 2 * len
    len = len * 2
  for i in 0 ..< 256:
    p[i] = modQ(int64(Inv256) * int64(p[i]))

proc polyMulHat(a, b: Poly): Poly =
  ## Componentwise product in NTT domain (no inverse transform).
  for i in 0 ..< 256:
    result[i] = modQ(int64(a[i]) * int64(b[i]))

proc polyToCentered(p: var Poly) =
  ## Fold canonical NTT-inverse output to signed small coefficients.
  for i in 0 ..< 256:
    p[i] = centeredQ(p[i])

proc matVecInv(aHat: seq[Poly], k: int, l: int, vHat: seq[Poly]): seq[Poly] =
  ## NTT^-1(Ahat o vhat): canonical coefficient-domain product A*v.
  result = newSeq[Poly](k)
  for r in 0 ..< k:
    var acc: Poly
    for s in 0 ..< l:
      let a = aHat[r * l + s]
      let b = vHat[s]
      for i in 0 ..< 256:
        acc[i] = modQ(int64(acc[i]) + int64(a[i]) * int64(b[i]))
    result[r] = acc
    nttInv(result[r])

# ---------------------------------------------------------------------------
# Bit packing (FIPS 204 Algorithms 16 to 19)
# ---------------------------------------------------------------------------

proc getBits(src: openArray[byte], off: int, idx: int, c: int): uint32 {.inline.} =
  var v: uint32 = 0
  for j in 0 ..< c:
    let pos = idx * c + j
    let bit = (src[off + pos div 8] shr (pos mod 8)) and 1'u8
    v = v or (uint32(bit) shl uint32(j))
  v

proc setBits(dst: var seq[byte], idx: int, c: int, val: uint32) {.inline.} =
  for j in 0 ..< c:
    if ((val shr uint32(j)) and 1'u32) == 1'u32:
      let pos = idx * c + j
      dst[pos div 8] = dst[pos div 8] or byte(1'u32 shl uint32(pos mod 8))

proc simpleBitPack(poly: Poly, bval: int): seq[byte] =
  let c = bitLen(bval)
  result = newSeq[byte](32 * c)
  for i in 0 ..< 256:
    setBits(result, i, c, uint32(poly[i]))

proc bitPack(poly: Poly, a: int, b: int): seq[byte] =
  let c = bitLen(a + b)
  result = newSeq[byte](32 * c)
  for i in 0 ..< 256:
    setBits(result, i, c, uint32(b - int(poly[i])))

proc simpleBitUnpack(src: openArray[byte], off: int, bval: int, dest: var Poly) =
  let c = bitLen(bval)
  for i in 0 ..< 256:
    dest[i] = int32(getBits(src, off, i, c))

proc bitUnpack(src: openArray[byte], off: int, a: int, b: int, dest: var Poly) =
  let c = bitLen(a + b)
  for i in 0 ..< 256:
    dest[i] = int32(b) - int32(getBits(src, off, i, c))

proc appendBytes(dst: var seq[byte], src: openArray[byte]) {.inline.} =
  for i in 0 ..< src.len:
    dst.add src[i]

# ---------------------------------------------------------------------------
# Hint packing (FIPS 204 Algorithms 20 and 21)
# ---------------------------------------------------------------------------

proc hintBitPack(h: seq[Poly], k: int, omega: int): seq[byte] =
  result = newSeq[byte](omega + k)
  var index = 0
  for i in 0 ..< k:
    for j in 0 ..< 256:
      if h[i][j] != 0:
        if index < omega:
          result[index] = byte(j)
        inc index
    result[omega + i] = byte(index)

proc hintBitUnpack(y: openArray[byte], off: int, k: int, omega: int,
                     dest: var seq[Poly]): bool =
  dest = newSeq[Poly](k)
  var index = 0
  for i in 0 ..< k:
    let cnt = int(y[off + omega + i])
    if cnt < index or cnt > omega:
      return false
    let first = index
    while index < cnt:
      if index > first and y[off + index - 1] >= y[off + index]:
        return false
      dest[i][int(y[off + index])] = 1
      inc index
  for i in index ..< omega:
    if y[off + i] != 0:
      return false
  true

# ---------------------------------------------------------------------------
# Decompose family (FIPS 204 Algorithms 35 to 40)
# ---------------------------------------------------------------------------

proc decompose(r: int64, gamma2: int, r1: var int32, r0: var int32) {.inline.} =
  ## Decompose a value in Z_Q (taken mod Q) w.r.t. alpha = 2*gamma2.
  let rc = modQ(r)
  let alpha = int32(2 * gamma2)
  var lo = modPm(alpha, rc)
  if rc - lo == Q - 1:
    r1 = 0
    r0 = lo - 1
  else:
    r1 = (rc - lo) div alpha
    r0 = lo

proc highBits(r: int64, gamma2: int): int32 {.inline.} =
  var r1: int32
  var r0: int32
  decompose(r, gamma2, r1, r0)
  r1

proc lowBits(r: int64, gamma2: int): int32 {.inline.} =
  var r1: int32
  var r0: int32
  decompose(r, gamma2, r1, r0)
  r0

proc power2Round(r: int32, t1: var int32, t0: var int32) {.inline.} =
  ## Algorithm 35 with the canonical representative of r in [0, Q).
  let rc = modQ(int64(r))
  let lo = modPm(int32(1 shl DropBits), rc)
  t0 = lo
  t1 = (rc - lo) div int32(1 shl DropBits)

proc makeHint(z: int64, r: int64, gamma2: int): int32 {.inline.} =
  if highBits(r, gamma2) != highBits(r + z, gamma2): 1 else: 0

proc useHint(h: int32, r: int64, gamma2: int): int32 {.inline.} =
  let m = int32((Q - 1) div (2 * gamma2))
  var r1: int32
  var r0: int32
  decompose(r, gamma2, r1, r0)
  if h == 1 and r0 > 0:
    result = r1 + 1
    if result == m:
      result = 0
  elif h == 1 and r0 <= 0:
    result = r1 - 1
    if result < 0:
      result = m - 1
  else:
    result = r1

# ---------------------------------------------------------------------------
# Pseudorandom sampling (FIPS 204 Algorithms 14, 15, 29 to 34)
# ---------------------------------------------------------------------------

proc expandA(rho: openArray[byte], k: int, l: int): seq[Poly] =
  ## Ahat[r,s] from SHAKE128(rho || s || r), 3-byte LE rejection vs Q.
  result = newSeq[Poly](k * l)
  var seed: array[34, byte]
  for i in 0 ..< 32:
    seed[i] = rho[i]
  for r in 0 ..< k:
    for s in 0 ..< l:
      seed[32] = byte(s)
      seed[33] = byte(r)
      var ctx: sha3Algo.KeccakContext
      sha3Algo.initShake128(ctx)
      sha3Algo.keccakAbsorb(ctx, seed)
      sha3Algo.keccakFinalize(ctx)
      var j = 0
      while j < 256:
        var buf: array[3, byte]
        sha3Algo.keccakSqueeze(ctx, buf)
        let z = int(buf[0]) or (int(buf[1]) shl 8) or
                (int(buf[2] and 0x7f'u8) shl 16)
        if z < Q:
          result[r * l + s][j] = int32(z)
          inc j

proc coeffFromHalf(b: int, eta: int): tuple[ok: bool, val: int32] {.inline.} =
  ## Algorithm 15. Returns ok=false for the rejection symbol.
  if eta == 2:
    if b < 15:
      (true, int32(2 - (b mod 5)))
    else:
      (false, 0)
  else:
    if b < 9:
      (true, int32(4 - b))
    else:
      (false, 0)

proc rejBoundedPoly(seed66: openArray[byte], eta: int, dest: var Poly) =
  ## Algorithm 31: SHAKE256 stream, low nibble then high nibble.
  var ctx: sha3Algo.KeccakContext
  sha3Algo.initShake256(ctx)
  sha3Algo.keccakAbsorb(ctx, seed66)
  sha3Algo.keccakFinalize(ctx)
  var j = 0
  while j < 256:
    var one: array[1, byte]
    sha3Algo.keccakSqueeze(ctx, one)
    let lo = coeffFromHalf(int(one[0] and 0x0f'u8), eta)
    if lo.ok:
      dest[j] = lo.val
      inc j
    if j < 256:
      let hi = coeffFromHalf(int(one[0] shr 4), eta)
      if hi.ok:
        dest[j] = hi.val
        inc j

proc expandS(rhoPrime: openArray[byte], pr: Params,
               s1: var seq[Poly], s2: var seq[Poly]) =
  ## Algorithm 33: nonces 0..l-1 for s1, l..l+k-1 for s2 (2-byte LE).
  s1 = newSeq[Poly](pr.l)
  s2 = newSeq[Poly](pr.k)
  var seed: array[66, byte]
  for i in 0 ..< 64:
    seed[i] = rhoPrime[i]
  var idx = 0
  for i in 0 ..< pr.l:
    seed[64] = byte(idx and 0xff)
    seed[65] = byte((idx shr 8) and 0xff)
    rejBoundedPoly(seed, pr.eta, s1[i])
    inc idx
  for i in 0 ..< pr.k:
    seed[64] = byte(idx and 0xff)
    seed[65] = byte((idx shr 8) and 0xff)
    rejBoundedPoly(seed, pr.eta, s2[i])
    inc idx
  wipe(seed)

proc sampleInBall(ctilde: openArray[byte], tau: int): Poly =
  ## Algorithm 29: Fisher-Yates shuffle driven by SHAKE256(ctilde).
  var ctx: sha3Algo.KeccakContext
  sha3Algo.initShake256(ctx)
  sha3Algo.keccakAbsorb(ctx, ctilde)
  sha3Algo.keccakFinalize(ctx)
  var signs: array[8, byte]
  sha3Algo.keccakSqueeze(ctx, signs)
  result = default(Poly)
  for i in (256 - tau) .. 255:
    var j = 0
    while true:
      var one: array[1, byte]
      sha3Algo.keccakSqueeze(ctx, one)
      j = int(one[0])
      if j <= i:
        break
    result[i] = result[j]
    let p = i + tau - 256
    let bit = (signs[p div 8] shr (p mod 8)) and 1'u8
    result[j] = if bit == 1'u8: -1 else: 1

proc expandMask(rhoPP: openArray[byte], kappa: int, pr: Params): seq[Poly] =
  ## Algorithm 34: BitUnpack(SHAKE256(rhoPP || LE16(kappa+r)), gamma1-1, gamma1).
  result = newSeq[Poly](pr.l)
  let cBits = 1 + bitLen(pr.gamma1 - 1)
  var seed: array[66, byte]
  for i in 0 ..< 64:
    seed[i] = rhoPP[i]
  for r in 0 ..< pr.l:
    let nonce = kappa + r
    seed[64] = byte(nonce and 0xff)
    seed[65] = byte((nonce shr 8) and 0xff)
    let v = sha3Algo.shake256(seed, 32 * cBits)
    bitUnpack(v, 0, pr.gamma1 - 1, pr.gamma1, result[r])

proc w1Encode(w1: seq[Poly], pr: Params): seq[byte] =
  ## Algorithm 28: SimpleBitPack with b = (q-1)/(2*gamma2) - 1.
  let m = (Q - 1) div (2 * pr.gamma2)
  for i in 0 ..< w1.len:
    appendBytes(result, simpleBitPack(w1[i], m - 1))

proc computeMu(tr: openArray[byte], msg: openArray[byte],
                 mu: var array[64, byte]) =
  ## SHAKE256(tr || 0x00 || 0x00 || msg, 64): empty context string.
  var ctx: sha3Algo.KeccakContext
  sha3Algo.initShake256(ctx)
  sha3Algo.keccakAbsorb(ctx, tr)
  var prefix: array[2, byte] = [0.byte, 0.byte]
  sha3Algo.keccakAbsorb(ctx, prefix)
  sha3Algo.keccakAbsorb(ctx, msg)
  sha3Algo.keccakFinalize(ctx)
  sha3Algo.keccakSqueeze(ctx, mu)

# ---------------------------------------------------------------------------
# Key generation (FIPS 204 Algorithm 6)
# ---------------------------------------------------------------------------

proc mlDsaKeyPair*(param: MlDsaParam, seed: array[32, byte]):
    (seq[byte], seq[byte]) =
  ## KeyGen_internal with xi = seed. Returns (pk, sk) in expanded form.
  let pr = params(param)
  var ctx: sha3Algo.KeccakContext
  sha3Algo.initShake256(ctx)
  sha3Algo.keccakAbsorb(ctx, seed)
  var dom: array[2, byte] = [byte(pr.k), byte(pr.l)]
  sha3Algo.keccakAbsorb(ctx, dom)
  sha3Algo.keccakFinalize(ctx)
  var expanded: array[128, byte]
  sha3Algo.keccakSqueeze(ctx, expanded)
  wipe(ctx)

  let rho = expanded[0 ..< 32]
  var rhoPrime = expanded[32 ..< 96]
  var capK = expanded[96 ..< 128]

  var aHat = expandA(rho, pr.k, pr.l)
  var s1: seq[Poly]
  var s2: seq[Poly]
  expandS(rhoPrime, pr, s1, s2)

  var s1Hat = s1
  for i in 0 ..< s1Hat.len:
    ntt(s1Hat[i])
  var tVec = matVecInv(aHat, pr.k, pr.l, s1Hat)
  # t = A*s1 + s2 (canonical), then Power2Round componentwise.
  var t1 = newSeq[Poly](pr.k)
  var t0 = newSeq[Poly](pr.k)
  for i in 0 ..< pr.k:
    for j in 0 ..< 256:
      let tc = modQ(int64(tVec[i][j]) + int64(s2[i][j]))
      power2Round(tc, t1[i][j], t0[i][j])

  var pk = newSeq[byte]()
  appendBytes(pk, rho)
  for i in 0 ..< pr.k:
    appendBytes(pk, simpleBitPack(t1[i], (1 shl (bitLen(Q - 1) - DropBits)) - 1))

  let trSeq = sha3Algo.shake256(pk, 64)

  var sk = newSeq[byte]()
  appendBytes(sk, rho)
  appendBytes(sk, capK)
  appendBytes(sk, trSeq)
  for i in 0 ..< pr.l:
    appendBytes(sk, bitPack(s1[i], pr.eta, pr.eta))
  for i in 0 ..< pr.k:
    appendBytes(sk, bitPack(s2[i], pr.eta, pr.eta))
  for i in 0 ..< pr.k:
    appendBytes(sk, bitPack(t0[i], (1 shl (DropBits - 1)) - 1, 1 shl (DropBits - 1)))

  wipe(expanded)
  wipe(rhoPrime)
  wipe(capK)
  wipe(s1)
  wipe(s2)
  wipe(t0)
  wipe(tVec)
  wipe(s1Hat)
  wipe(aHat)
  (pk, sk)

# ---------------------------------------------------------------------------
# Signing (FIPS 204 Algorithm 7, hedged with caller-supplied rnd)
# ---------------------------------------------------------------------------

proc mlDsaSign*(param: MlDsaParam, sk: openArray[byte],
                 msg: openArray[byte], rnd: array[32, byte]): seq[byte] =
  ## Sign_internal with the empty context string. rnd is 32 bytes per
  ## FIPS 204 Algorithm 2 line 5 and Algorithm 7 input B^32.
  let pr = params(param)
  if sk.len != mlDsaSkSize(param):
    raise newException(ValueError, "invalid ML-DSA secret key length")

  let rho = sk[0 ..< 32]
  var capK = sk[32 ..< 64]
  let tr = sk[64 ..< 128]
  let sBytes = 32 * bitLen(2 * pr.eta)
  var s1 = newSeq[Poly](pr.l)
  var s2 = newSeq[Poly](pr.k)
  var t0 = newSeq[Poly](pr.k)
  var off = 128
  for i in 0 ..< pr.l:
    bitUnpack(sk, off, pr.eta, pr.eta, s1[i])
    off += sBytes
  for i in 0 ..< pr.k:
    bitUnpack(sk, off, pr.eta, pr.eta, s2[i])
    off += sBytes
  for i in 0 ..< pr.k:
    bitUnpack(sk, off, (1 shl (DropBits - 1)) - 1, 1 shl (DropBits - 1), t0[i])
    off += 32 * DropBits

  var s2Hat = s2
  for i in 0 ..< s2Hat.len:
    ntt(s2Hat[i])
  var s1Hat = s1
  for i in 0 ..< s1Hat.len:
    ntt(s1Hat[i])
  var t0Hat = t0
  for i in 0 ..< t0Hat.len:
    ntt(t0Hat[i])
  wipe(s1)
  wipe(s2)
  wipe(t0)
  let aHat = expandA(rho, pr.k, pr.l)

  var mu: array[64, byte]
  computeMu(tr, msg, mu)
  var rhoPP: array[64, byte]
  block:
    var hctx: sha3Algo.KeccakContext
    sha3Algo.initShake256(hctx)
    sha3Algo.keccakAbsorb(hctx, capK)
    sha3Algo.keccakAbsorb(hctx, rnd)
    sha3Algo.keccakAbsorb(hctx, mu)
    sha3Algo.keccakFinalize(hctx)
    sha3Algo.keccakSqueeze(hctx, rhoPP)
  wipe(capK)

  var kappa = 0
  var ctilde: seq[byte]
  var zRes: seq[Poly]
  var hRes: seq[Poly]
  while true:
    let y = expandMask(rhoPP, kappa, pr)
    var yHat = y
    for i in 0 ..< yHat.len:
      ntt(yHat[i])
    let w = matVecInv(aHat, pr.k, pr.l, yHat)
    var w1 = newSeq[Poly](pr.k)
    for i in 0 ..< pr.k:
      for j in 0 ..< 256:
        w1[i][j] = highBits(int64(w[i][j]), pr.gamma2)
    let w1Enc = w1Encode(w1, pr)
    block:
      var hctx: sha3Algo.KeccakContext
      sha3Algo.initShake256(hctx)
      sha3Algo.keccakAbsorb(hctx, mu)
      sha3Algo.keccakAbsorb(hctx, w1Enc)
      sha3Algo.keccakFinalize(hctx)
      ctilde = newSeq[byte](pr.lambda div 4)
      sha3Algo.keccakSqueeze(hctx, ctilde)
    let c = sampleInBall(ctilde, pr.tau)
    var cHat = c
    ntt(cHat)
    # cs1, cs2 via NTT products, centered coefficient representatives.
    var cs1v = newSeq[Poly](pr.l)
    for s in 0 ..< pr.l:
      var cp = polyMulHat(cHat, s1Hat[s])
      nttInv(cp)
      polyToCentered(cp)
      cs1v[s] = cp
    var cs2v = newSeq[Poly](pr.k)
    for s in 0 ..< pr.k:
      var cp = polyMulHat(cHat, s2Hat[s])
      nttInv(cp)
      polyToCentered(cp)
      cs2v[s] = cp

    var z = newSeq[Poly](pr.l)
    var r0Norm: int32 = 0
    var zNorm: int32 = 0
    for i in 0 ..< pr.l:
      for j in 0 ..< 256:
        z[i][j] = y[i][j] + cs1v[i][j]
        let av = abs32(centeredQ(modQ(int64(z[i][j]))))
        if av > zNorm:
          zNorm = av
    for i in 0 ..< pr.k:
      for j in 0 ..< 256:
        let lo = lowBits(int64(w[i][j]) - int64(cs2v[i][j]), pr.gamma2)
        let av = abs32(lo)
        if av > r0Norm:
          r0Norm = av
    if zNorm >= int32(pr.gamma1 - pr.beta) or
        r0Norm >= int32(pr.gamma2 - pr.beta):
      kappa += pr.l
      continue

    var ct0v = newSeq[Poly](pr.k)
    var ct0Norm: int32 = 0
    for s in 0 ..< pr.k:
      var cp = polyMulHat(cHat, t0Hat[s])
      nttInv(cp)
      polyToCentered(cp)
      ct0v[s] = cp
      for j in 0 ..< 256:
        let av = abs32(cp[j])
        if av > ct0Norm:
          ct0Norm = av
    var h = newSeq[Poly](pr.k)
    var hintCount = 0
    for i in 0 ..< pr.k:
      for j in 0 ..< 256:
        let rArg = int64(w[i][j]) - int64(cs2v[i][j]) + int64(ct0v[i][j])
        let hv = makeHint(-int64(ct0v[i][j]), rArg, pr.gamma2)
        h[i][j] = hv
        hintCount += int(hv)
    if ct0Norm >= int32(pr.gamma2) or hintCount > pr.omega:
      kappa += pr.l
      continue

    zRes = z
    hRes = h
    break

  result = newSeq[byte]()
  appendBytes(result, ctilde)
  for i in 0 ..< pr.l:
    for j in 0 ..< 256:
      zRes[i][j] = centeredQ(modQ(int64(zRes[i][j])))
    appendBytes(result, bitPack(zRes[i], pr.gamma1 - 1, pr.gamma1))
  appendBytes(result, hintBitPack(hRes, pr.k, pr.omega))

  wipe(rhoPP)
  wipe(mu)
  wipe(s1Hat)
  wipe(s2Hat)
  wipe(t0Hat)
  wipe(zRes)
  wipe(hRes)

# ---------------------------------------------------------------------------
# Verification (FIPS 204 Algorithm 8, empty context string)
# ---------------------------------------------------------------------------

proc mlDsaVerify*(param: MlDsaParam, pk: openArray[byte],
                   msg: openArray[byte], sig: openArray[byte]): bool =
  let pr = params(param)
  if pk.len != mlDsaPkSize(param) or sig.len != mlDsaSigSize(param):
    return false

  let rho = pk[0 ..< 32]
  let t1Bytes = 32 * (bitLen(Q - 1) - DropBits)
  var t1 = newSeq[Poly](pr.k)
  for i in 0 ..< pr.k:
    simpleBitUnpack(pk, 32 + i * t1Bytes,
                    (1 shl (bitLen(Q - 1) - DropBits)) - 1, t1[i])

  let ctLen = pr.lambda div 4
  let ctilde = sig[0 ..< ctLen]
  let zBytes = 32 * (1 + bitLen(pr.gamma1 - 1))
  var z = newSeq[Poly](pr.l)
  var zNorm: int32 = 0
  for i in 0 ..< pr.l:
    bitUnpack(sig, ctLen + i * zBytes, pr.gamma1 - 1, pr.gamma1, z[i])
    for j in 0 ..< 256:
      let av = abs32(z[i][j])
      if av > zNorm:
        zNorm = av
  if zNorm >= int32(pr.gamma1 - pr.beta):
    return false

  let hintOff = ctLen + pr.l * zBytes
  var h: seq[Poly]
  if not hintBitUnpack(sig, hintOff, pr.k, pr.omega, h):
    return false

  let trSeq = sha3Algo.shake256(pk, 64)
  var mu: array[64, byte]
  computeMu(trSeq, msg, mu)

  let c = sampleInBall(ctilde, pr.tau)
  var cHat = c
  ntt(cHat)
  var zHat = z
  for i in 0 ..< zHat.len:
    ntt(zHat[i])
  var t1ScaledHat = newSeq[Poly](pr.k)
  for i in 0 ..< pr.k:
    var tp: Poly
    for j in 0 ..< 256:
      tp[j] = modQ(int64(t1[i][j]) * int64(1 shl DropBits))
    ntt(tp)
    t1ScaledHat[i] = tp

  let aHat = expandA(rho, pr.k, pr.l)
  # wApprox = NTT^-1(Ahat o zhat - chat o t1hat_scaled), per row.
  var wApprox = newSeq[Poly](pr.k)
  for r in 0 ..< pr.k:
    var acc: Poly
    for s in 0 ..< pr.l:
      let a = aHat[r * pr.l + s]
      let b = zHat[s]
      for i in 0 ..< 256:
        acc[i] = modQ(int64(acc[i]) + int64(a[i]) * int64(b[i]))
    for i in 0 ..< 256:
      acc[i] = modQ(int64(acc[i]) - int64(cHat[i]) * int64(t1ScaledHat[r][i]))
    wApprox[r] = acc
    nttInv(wApprox[r])

  var w1p = newSeq[Poly](pr.k)
  for i in 0 ..< pr.k:
    for j in 0 ..< 256:
      w1p[i][j] = useHint(h[i][j], int64(wApprox[i][j]), pr.gamma2)
  let w1Enc = w1Encode(w1p, pr)

  var ct2 = newSeq[byte](ctLen)
  block:
    var hctx: sha3Algo.KeccakContext
    sha3Algo.initShake256(hctx)
    sha3Algo.keccakAbsorb(hctx, mu)
    sha3Algo.keccakAbsorb(hctx, w1Enc)
    sha3Algo.keccakFinalize(hctx)
    sha3Algo.keccakSqueeze(hctx, ct2)

  result = constantTimeEqual(ctilde, ct2)
  wipe(mu)
  wipe(wApprox)
  wipe(ct2)

{.pop.}
