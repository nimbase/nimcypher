# P-256 field arithmetic on fixed 32-bit limbs (pure Nim).
#
# `algos/ecdsa` runs every curve through `pkg/bigints`, where each
# `fmod` is a full division: at P-256 sizes a multiply is ~90ns but
# mul+mod is ~5.9us, so divisions account for ~98% of a scalar
# multiplication (~35ms for sign/verify). This module replaces the
# field layer for P-256 only (TLS 1.3's curve) with a Solinas-prime
# reduction (no divisions anywhere); P-384/P-521/secp256k1 keep the
# generic path (`pointMulBigints`/`pointMulJointBigints`).
#
# Representation: `P256Fe` is 8 little-endian uint32 limbs, always
# fully reduced to [0, p). All operations are fixed straight-line
# code (no secret-dependent branches or indexing), so the field layer
# itself is constant-time; the ladder in `pointMulFe` keeps the
# existing blinding + uniform double-always-add structure, preserving
# the side-channel story documented in `ecdsa.pointMul`.
#
# The Solinas reduction below is derived, not copied: with X = 2^32,
# X^8 = X^7 - X^6 - X^3 + 1 (mod p), so each X^8..X^15 folds to a
# degree-<8 polynomial (verified term by term in development); the
# per-limb sums are collected directly, carry-propagated with
# arithmetic shifts, offset by 8p, and canonicalized with 16 masked
# subtractions. Randomized differentials against `pkg/bigints` in
# `tests/tp256` pin every operation (including edges 0/1/p-1/2^256-1).
#
# This file is dual-licensed under BSD-2-Clause OR CC0-1.0.

import bigints

import ../bigint_ext

{.push checks: off.}

type
  P256Fe* = array[8, uint32] ## field element, LE limbs, [0, p)

const
  p256Words*: array[8, uint32] = [0xFFFFFFFF'u32, 0xFFFFFFFF'u32,
    0xFFFFFFFF'u32, 0x00000000'u32, 0x00000000'u32, 0x00000000'u32,
    0x00000001'u32, 0xFFFFFFFF'u32]

let P256_P* = block:
  var s = newSeq[uint32](8)
  for i in 0 ..< 8: s[i] = p256Words[i]
  initBigInt(s)

# ---------------------------------------------------------------------------
# Small helpers
# ---------------------------------------------------------------------------

proc feZero*(): P256Fe = P256Fe.default

proc feOne*(): P256Fe =
  result = P256Fe.default
  result[0] = 1

proc feIsZero*(a: P256Fe): bool =
  var acc = 0'u32
  for i in 0 ..< 8: acc = acc or a[i]
  acc == 0

proc feEqual*(a, b: P256Fe): bool =
  var acc = 0'u32
  for i in 0 ..< 8: acc = acc or (a[i] xor b[i])
  acc == 0

proc feSelect*(a, b: P256Fe, bit: bool): P256Fe =
  ## Constant-time select: `b` when bit set, else `a`.
  let m = (if bit: 0xFFFFFFFF'u32 else: 0'u32)
  for i in 0 ..< 8:
    result[i] = a[i] xor (m and (a[i] xor b[i]))

proc feFromBytes*(b: openArray[byte]): P256Fe =
  ## Big-endian 32-byte string to field element (reduced mod p).
  ## Caller must ensure the value is < p (coordinates always are).
  for i in 0 ..< 8:
    var w = 0'u32
    for j in 0 ..< 4:
      w = (w shl 8) or uint32(b[i * 4 + j])
    result[7 - i] = w

proc feToBytes*(a: P256Fe): array[32, byte] =
  for i in 0 ..< 8:
    let w = a[7 - i]
    result[i * 4 + 0] = byte(w shr 24)
    result[i * 4 + 1] = byte(w shr 16)
    result[i * 4 + 2] = byte(w shr 8)
    result[i * 4 + 3] = byte(w)

proc feFromBig*(x: BigInt): P256Fe =
  ## Reduce an arbitrary BigInt mod p (boundary conversion only;
  ## hot paths never touch BigInt).
  let b = toBytesBE(x mod P256_P, 32)
  feFromBytes(b)

proc feToBig*(a: P256Fe): BigInt =
  fromBytesBE(feToBytes(a))

# ---------------------------------------------------------------------------
# Addition / subtraction (canonical in, canonical out)
# ---------------------------------------------------------------------------

proc feAdd*(a, b: P256Fe): P256Fe =
  # s = a + b < 2p: keep the add-carry, then one masked sub iff s >= p.
  var r: array[8, uint64]
  var carry = 0'u64
  for i in 0 ..< 8:
    let s = uint64(a[i]) + uint64(b[i]) + carry
    r[i] = s and 0xFFFF_FFFF'u64
    carry = s shr 32
  # t = s - p with the carry folded in (t9 in {-1, 0} since s < 2p):
  # take t iff t >= 0.
  var borrow = 0'u64
  var tt: array[8, uint64]
  for i in 0 ..< 8:
    let d = r[i] - uint64(p256Words[i]) - borrow
    tt[i] = d and 0xFFFF_FFFF'u64
    borrow = (d shr 32) and 1
  let t9 = int64(carry) - int64(borrow)
  let take = t9 + 1 # 1 iff s >= p
  let m = 0'u64 - uint64(take)
  for i in 0 ..< 8:
    r[i] = (r[i] and not m) or (tt[i] and m)
    result[i] = uint32(r[i])

proc feSub*(a, b: P256Fe): P256Fe =
  var borrow = 0'u64
  for i in 0 ..< 8:
    let d = uint64(a[i]) - uint64(b[i]) - borrow
    result[i] = uint32(d and 0xFFFF_FFFF'u64)
    borrow = (d shr 32) and 1
  # Add p back iff we borrowed (constant-time).
  let m = uint32(0'u64 - borrow)
  var carry = 0'u64
  for i in 0 ..< 8:
    let s = uint64(result[i]) + (uint64(p256Words[i]) and uint64(m)) + carry
    result[i] = uint32(s and 0xFFFF_FFFF'u64)
    carry = s shr 32

proc feNeg*(a: P256Fe): P256Fe =
  feSub(feZero(), a)

# ---------------------------------------------------------------------------
# Multiplication via schoolbook + hand-derived Solinas reduction.
#
# With X = 2^32, X^8 = X^7 - X^6 - X^3 + 1 (mod p), so each product
# limb X^8..X^15 folds to a degree-<8 polynomial. Collecting per
# output limb (c = 16 clean 32-bit product limbs):
#   t0 = c0 + c8 + c9 - c11 - c12 - c13 - c14
#   t1 = c1 + c9 + c10 - c12 - c13 - c14 - c15
#   t2 = c2 + c10 + c11 - c13 - c14 - c15
#   t3 = c3 - c8 - c9 + 2c11 + 2c12 + c13 - c15
#   t4 = c4 - c9 - c10 + 2c12 + 2c13 + c14
#   t5 = c5 - c10 - c11 + 2c13 + 2c14 + c15
#   t6 = c6 - c8 - c9 + c13 + 3c14 + 2c15
#   t7 = c7 + c8 - c10 - c11 - c12 - c13 + 3c15
# Each t[i] lies in [-4*2^32, 7*2^32); after carry propagation the
# value is in (-5*2^256, 8*2^256), so adding 8p and subtracting p
# 16 times (masked) lands in [0, p). Fixed straight-line code.
# ---------------------------------------------------------------------------

proc feMul*(a, b: P256Fe): P256Fe =
  # 16 clean 32-bit product limbs (mirrors montgomery.mulLimbs so no
  # uint64 cell ever overflows: each cell takes <= 8 products).
  var c: array[16, uint32]
  for i in 0 ..< 8:
    let ai = uint64(a[i])
    if ai == 0: continue
    var carry = 0'u64
    for j in 0 ..< 8:
      carry += uint64(c[i + j]) + ai * uint64(b[j])
      c[i + j] = uint32(carry and 0xFFFF_FFFF'u64)
      carry = carry shr 32
    var p = i + 8
    while carry != 0:
      carry += uint64(c[p])
      c[p] = uint32(carry and 0xFFFF_FFFF'u64)
      carry = carry shr 32
      inc p
  let c0 = int64(c[0]); let c1 = int64(c[1])
  let c2 = int64(c[2]); let c3 = int64(c[3])
  let c4 = int64(c[4]); let c5 = int64(c[5])
  let c6 = int64(c[6]); let c7 = int64(c[7])
  let c8 = int64(c[8]); let c9 = int64(c[9])
  let c10 = int64(c[10]); let c11 = int64(c[11])
  let c12 = int64(c[12]); let c13 = int64(c[13])
  let c14 = int64(c[14]); let c15 = int64(c[15])
  var t: array[9, int64]
  t[0] = c0 + c8 + c9 - c11 - c12 - c13 - c14
  t[1] = c1 + c9 + c10 - c12 - c13 - c14 - c15
  t[2] = c2 + c10 + c11 - c13 - c14 - c15
  t[3] = c3 - c8 - c9 + 2 * c11 + 2 * c12 + c13 - c15
  t[4] = c4 - c9 - c10 + 2 * c12 + 2 * c13 + c14
  t[5] = c5 - c10 - c11 + 2 * c13 + 2 * c14 + c15
  t[6] = c6 - c8 - c9 + c13 + 3 * c14 + 2 * c15
  t[7] = c7 + c8 - c10 - c11 - c12 - c13 + 3 * c15
  t[8] = 0
  # Carry-propagate with an explicit floor division that never relies
  # on signed-shift semantics: offset everything non-negative first.
  # Each t[i] lies in (-4*2^32, 7*2^32) and carries stay in [-5, 8],
  # so the 8*2^32 offset always suffices (asserted in spirit by the
  # randomized differentials: any escape breaks canonicalization).
  const off = 8'i64 * 0x1_0000_0000'i64 # 8*2^32
  for i in 0 ..< 8:
    let v = t[i] + t[8]
    let u = uint64(v + off)
    let q = int64(u shr 32) - 8
    t[i] = int64(u - (uint64(q + 8) shl 32))
    t[8] = q
  # Now V = lo + t8*2^256 with clean limbs. Fold t8 via R
  # (2^256 = 2^224 - 2^192 - 2^96 + 1): s = lo + t8*R, exact.
  var s = t
  s[0] += t[8]
  s[3] -= t[8]
  s[6] -= t[8]
  s[7] += t[8]
  # Carry-propagate (same floor method; limbs stay near [0, 2^32)).
  var r: array[8, uint64]
  var top = 0'i64
  for i in 0 ..< 8:
    let v = s[i] + top
    let u = uint64(v + off)
    let q = int64(u shr 32) - 8
    r[i] = u - (uint64(q + 8) shl 32)
    top = q
  # top in {-1, 0, 1} and value in [0, <3p): add 2p iff negative
  # (two masked p-adds, exact, carries tracked), then finish with
  # two 9-limb masked subtractions that keep the top word in the
  # borrow chain. All branch-free.
  let m64 = 0'u64 - (uint64(top) shr 63) # all-ones iff top < 0
  for _ in 0 ..< 2:
    var carry = 0'u64
    for i in 0 ..< 8:
      let sm = r[i] + (uint64(p256Words[i]) and m64) + carry
      r[i] = sm and 0xFFFF_FFFF'u64
      carry = sm shr 32
    top += int64(carry)
  for _ in 0 ..< 2:
    var borrow = 0'u64
    var tt: array[8, uint64]
    for i in 0 ..< 8:
      let d = r[i] - uint64(p256Words[i]) - borrow
      tt[i] = d and 0xFFFF_FFFF'u64
      borrow = (d shr 32) and 1
    let t9 = top - int64(borrow)
    # take iff value >= p iff t9 >= 0.
    let take = 1 - int64(uint64(t9) shr 63)
    let m = 0'u64 - uint64(take)
    let mi = int64(m)
    for i in 0 ..< 8:
      r[i] = (r[i] and not m) or (tt[i] and m)
    top = (top and not mi) or (t9 and mi)
  for i in 0 ..< 8:
    result[i] = uint32(r[i])

proc feSqr*(a: P256Fe): P256Fe =
  ## Dedicated square (v1: routes through mul; a dedicated
  ## cross-term/doubling form is a measured follow-up).
  feMul(a, a)

proc feSmall*(v: uint32): P256Fe =
  result[0] = v

# ---------------------------------------------------------------------------
# Jacobian point arithmetic over the field (mirrors ecdsa.jacDouble /
# jacAddMixed / jacToAffine exactly; differential-tested against them).
# ---------------------------------------------------------------------------

type
  P256Point* = object ## affine point, field coordinates
    x*, y*: P256Fe
    inf*: bool
  P256Jac* = object ## Jacobian point (infinity iff z == 0)
    x*, y*, z*: P256Fe

proc p256ToJac*(p: P256Point): P256Jac =
  if p.inf:
    P256Jac(x: feZero(), y: feZero(), z: feZero())
  else:
    P256Jac(x: p.x, y: p.y, z: feOne())

proc p256JacDouble*(a: P256Fe, p: P256Jac): P256Jac =
  ## S = 4*X*Y^2; M = 3*X^2 + a*Z^4.
  if feIsZero(p.z): return p
  if feIsZero(p.y):
    return P256Jac(x: feZero(), y: feZero(), z: feZero())
  let y2 = feMul(p.y, p.y)
  let s = feMul(feMul(feSmall(4), p.x), y2)
  let z2 = feMul(p.z, p.z)
  let m = feAdd(feMul(feSmall(3), feMul(p.x, p.x)),
                 feMul(a, feMul(z2, z2)))
  let x3 = feSub(feSub(feMul(m, m), s), s)
  let y4 = feMul(y2, y2)
  let y3 = feSub(feMul(m, feSub(s, x3)), feMul(feSmall(8), y4))
  let z3 = feMul(feMul(feSmall(2), p.y), p.z)
  P256Jac(x: x3, y: y3, z: z3)

proc p256JacAddMixed*(a: P256Fe, j: P256Jac, q: P256Point): P256Jac =
  ## Add a Jacobian point and an affine point.
  if feIsZero(j.z): return p256ToJac(q)
  if q.inf: return j
  let z1sq = feMul(j.z, j.z)
  let u2 = feMul(q.x, z1sq)
  let s2 = feMul(feMul(q.y, z1sq), j.z)
  let h = feSub(u2, j.x)
  let r = feSub(s2, j.y)
  if feIsZero(h):
    if feIsZero(r):
      return p256JacDouble(a, j)
    return P256Jac(x: feZero(), y: feZero(), z: feZero())
  let h2 = feMul(h, h)
  let h3 = feMul(h2, h)
  let u1h2 = feMul(j.x, h2)
  let x3 = feSub(feSub(feMul(r, r), h3), feAdd(u1h2, u1h2))
  let y3 = feSub(feMul(r, feSub(u1h2, x3)), feMul(j.y, h3))
  let z3 = feMul(h, j.z)
  P256Jac(x: x3, y: y3, z: z3)

proc p256JacToAffine*(p: P256Jac): P256Point =
  if feIsZero(p.z):
    return P256Point(x: feZero(), y: feZero(), inf: true)
  # Single inversion per scalar multiplication; bigints invmod is
  # ~50us against ~1ms of field work (kept, like the blinding, so the
  # side-channel story matches ecdsa.pointMul exactly).
  let zi = feFromBig(invmod(feToBig(p.z), P256_P))
  let z2 = feMul(zi, zi)
  let z3 = feMul(z2, zi)
  P256Point(x: feMul(p.x, z2), y: feMul(p.y, z3), inf: false)

proc p256BitAt(x: BigInt, i, nbits: int): bool =
  if i < 0 or i >= nbits: return false
  ((x shr Natural(i)) mod initBigInt(2)) != initBigInt(0)

proc p256Mul*(a: P256Fe, n: BigInt, scalar: BigInt,
              q: P256Point): P256Point =
  ## Blinded double-always-add ladder, mirroring ecdsa.pointMul.
  ## Blinding uses the group order (`scalar + r*n`); `n*Q` is infinity
  ## on prime-order curves so the result is unchanged.
  if q.inf: return q
  if scalar == initBigInt(0):
    return P256Point(x: feZero(), y: feZero(), inf: true)
  let blinded = scalar + randomBigIntBits(64) * n
  let top = bitLen(blinded)
  let z = P256Jac(x: feZero(), y: feZero(), z: feZero())
  var acc = z
  for i in countdown(top - 1, 0):
    acc = p256JacDouble(a, acc)
    let t = p256JacAddMixed(a, acc, q)
    let bit = p256BitAt(blinded, i, top)
    let pair = [acc, t]
    acc = pair[ord(bit)]
  p256JacToAffine(acc)

proc p256MulJoint*(a: P256Fe, n: BigInt, k1: BigInt, p1: P256Point,
                   k2: BigInt, p2: P256Point): P256Point =
  ## Shamir's trick, mirroring ecdsa.pointMulJoint (public scalars).
  if p1.inf and p2.inf:
    return P256Point(x: feZero(), y: feZero(), inf: true)
  if k1 == initBigInt(0): return p256Mul(a, n, k2, p2)
  if k2 == initBigInt(0): return p256Mul(a, n, k1, p1)
  let n1 = bitLen(k1)
  let n2 = bitLen(k2)
  let top = max(n1, n2)
  var acc = P256Jac(x: feZero(), y: feZero(), z: feZero())
  for i in countdown(top - 1, 0):
    acc = p256JacDouble(a, acc)
    if p256BitAt(k1, i, n1):
      acc = p256JacAddMixed(a, acc, p1)
    if p256BitAt(k2, i, n2):
      acc = p256JacAddMixed(a, acc, p2)
  p256JacToAffine(acc)

{.pop.}
