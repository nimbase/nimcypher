import std/unittest

import nimcypher/algos/mldsa as mldsaAlgo

proc seed32(base: int): array[32, byte] =
  for i in 0 ..< 32:
    result[i] = byte(base + i)

proc msgBytes(s: string): seq[byte] =
  result = newSeq[byte](s.len)
  for i in 0 ..< s.len:
    result[i] = byte(s[i])

test "sizes match FIPS 204 Table 2":
  check mldsaAlgo.mlDsaPkSize(mldsaAlgo.md44) == 1312
  check mldsaAlgo.mlDsaSkSize(mldsaAlgo.md44) == 2560
  check mldsaAlgo.mlDsaSigSize(mldsaAlgo.md44) == 2420
  check mldsaAlgo.mlDsaPkSize(mldsaAlgo.md65) == 1952
  check mldsaAlgo.mlDsaSkSize(mldsaAlgo.md65) == 4032
  check mldsaAlgo.mlDsaSigSize(mldsaAlgo.md65) == 3309
  check mldsaAlgo.mlDsaPkSize(mldsaAlgo.md87) == 2592
  check mldsaAlgo.mlDsaSkSize(mldsaAlgo.md87) == 4896
  check mldsaAlgo.mlDsaSigSize(mldsaAlgo.md87) == 4627

test "keygen, sign, verify roundtrip for all parameter sets":
  let msg = msgBytes("ML-DSA test message")
  for param in [mldsaAlgo.md44, mldsaAlgo.md65, mldsaAlgo.md87]:
    let (pk, sk) = mldsaAlgo.mlDsaKeyPair(param, seed32(1))
    check pk.len == mldsaAlgo.mlDsaPkSize(param)
    check sk.len == mldsaAlgo.mlDsaSkSize(param)
    let sig = mldsaAlgo.mlDsaSign(param, sk, msg, seed32(0xa0))
    check sig.len == mldsaAlgo.mlDsaSigSize(param)
    check mldsaAlgo.mlDsaVerify(param, pk, msg, sig)
    # Signing is deterministic given (sk, msg, rnd).
    let sig2 = mldsaAlgo.mlDsaSign(param, sk, msg, seed32(0xa0))
    check sig == sig2

test "tampered message, signature, and wrong key fail verification":
  let msg = msgBytes("hello ML-DSA")
  let (pk, sk) = mldsaAlgo.mlDsaKeyPair(mldsaAlgo.md44, seed32(7))
  let sig = mldsaAlgo.mlDsaSign(mldsaAlgo.md44, sk, msg, seed32(0x40))
  check mldsaAlgo.mlDsaVerify(mldsaAlgo.md44, pk, msg, sig)

  var badMsg = msg
  badMsg[0] = byte(int(badMsg[0]) xor 1)
  check not mldsaAlgo.mlDsaVerify(mldsaAlgo.md44, pk, badMsg, sig)

  var badSig = sig
  badSig[badSig.len div 2] = byte(int(badSig[badSig.len div 2]) xor 1)
  check not mldsaAlgo.mlDsaVerify(mldsaAlgo.md44, pk, msg, badSig)

  var badSigTag = sig
  badSigTag[0] = byte(int(badSigTag[0]) xor 1)
  check not mldsaAlgo.mlDsaVerify(mldsaAlgo.md44, pk, msg, badSigTag)

  let (pk2, _) = mldsaAlgo.mlDsaKeyPair(mldsaAlgo.md44, seed32(99))
  check not mldsaAlgo.mlDsaVerify(mldsaAlgo.md44, pk2, msg, sig)

  var truncSig = sig[0 ..< sig.len - 1]
  check not mldsaAlgo.mlDsaVerify(mldsaAlgo.md44, pk, msg, truncSig)

test "empty message roundtrip":
  let (pk, sk) = mldsaAlgo.mlDsaKeyPair(mldsaAlgo.md65, seed32(3))
  let sig = mldsaAlgo.mlDsaSign(mldsaAlgo.md65, sk, newSeq[byte](0), seed32(5))
  check mldsaAlgo.mlDsaVerify(mldsaAlgo.md65, pk, newSeq[byte](0), sig)
