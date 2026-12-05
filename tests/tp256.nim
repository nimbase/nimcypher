import std/unittest
import std/random
import bigints
import nimcypher/algos/internal/p256
import nimcypher/algos/bigint_ext
import nimcypher/algos/ecdsa as E
proc bi(a: P256Fe): BigInt = feToBig(a)
proc fe(x: BigInt): P256Fe = feFromBig(x)
suite "p256 field vs bigints":
  test "add/sub/mul agree, random":
    randomize(0x256)
    for _ in 0 ..< 3000:
      var ab, bb: array[32, byte]
      for i in 0 ..< 32:
        ab[i] = byte(rand(255)); bb[i] = byte(rand(255))
      let x = fromBytesBE(ab) mod P256_P
      let y = fromBytesBE(bb) mod P256_P
      let fx = fe(x); let fy = fe(y)
      check bi(feAdd(fx, fy)) == (x + y) mod P256_P
      check bi(feSub(fx, fy)) == (x - y) mod P256_P
      check bi(feMul(fx, fy)) == (x * y) mod P256_P
      check bi(feSqr(fx)) == (x * x) mod P256_P
  test "edges":
    let vals = [initBigInt(0), initBigInt(1), initBigInt(2),
                P256_P - initBigInt(1), P256_P - initBigInt(2),
                initBigInt(0xFFFFFFFFFFFFFFFF'u64)]
    for x in vals:
      for y in vals:
        let fx = fe(x); let fy = fe(y)
        check bi(feAdd(fx, fy)) == (x + y) mod P256_P
        check bi(feSub(fx, fy)) == (x - y) mod P256_P
        check bi(feMul(fx, fy)) == (x * y) mod P256_P
suite "p256 ladder vs generic ladder":
  test "pointMul agrees, random scalars and points":
    let cp = E.curveParams(E.P256)
    let g = E.generator(cp)
    randomize(0x9E33)
    for _ in 0 ..< 30:
      var sb: array[32, byte]
      for i in 0 ..< 32: sb[i] = byte(rand(255))
      let s = fromBytesBE(sb) mod cp.n
      # random point: k*G for random k
      var kb: array[32, byte]
      for i in 0 ..< 32: kb[i] = byte(rand(255))
      let k = fromBytesBE(kb) mod cp.n
      let pt = E.pointMulGeneric(cp, k, g)
      let r1 = E.pointMul(cp, s, pt)
      let r2 = E.pointMulGeneric(cp, s, pt)
      check r1.inf == r2.inf
      if not r1.inf:
        check r1.x == r2.x
        check r1.y == r2.y
  test "pointMulJoint agrees, random":
    let cp = E.curveParams(E.P256)
    let g = E.generator(cp)
    randomize(0x1017)
    for _ in 0 ..< 20:
      var b1, b2, b3: array[32, byte]
      for i in 0 ..< 32:
        b1[i] = byte(rand(255)); b2[i] = byte(rand(255)); b3[i] = byte(rand(255))
      let k1 = fromBytesBE(b1) mod cp.n
      let k2 = fromBytesBE(b2) mod cp.n
      let k3 = fromBytesBE(b3) mod cp.n
      let p1 = E.pointMulGeneric(cp, k3, g)
      let r1 = E.pointMulJoint(cp, k1, g, k2, p1)
      let r2 = E.pointMulJointGeneric(cp, k1, g, k2, p1)
      check r1.inf == r2.inf
      if not r1.inf:
        check r1.x == r2.x
        check r1.y == r2.y
