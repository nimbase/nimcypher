import std/unittest

import nimcypher/pqc
import nimcypher/utils

test "ml-kem high-level roundtrip and implicit rejection":
  let (ek, dk) = generateMlKemKeyPair(mk768)
  check ek.len == 1184
  let (ct, ss) = encapsulateMlKem(mk768, ek)
  check ct.len == 1088
  check decapsulateMlKem(mk768, dk, ct) == ss
  var bad = ct
  bad[0] = bad[0] xor 1
  check decapsulateMlKem(mk768, dk, bad) != ss

test "ml-kem high-level bad ek size raises":
  expect(ValueError):
    discard encapsulateMlKem(mk768, @[byte 1, 2, 3])

test "ml-dsa high-level roundtrip and tamper rejection":
  let (pk, sk) = generateMlDsaKeyPair(md65)
  check pk.len == 1952
  let msg = toBytes("post-quantum hello")
  let sig = signMlDsa(md65, sk, msg)
  check sig.len == 3309
  check verifyMlDsa(md65, pk, msg, sig)
  check not verifyMlDsa(md65, pk, toBytes("other"), sig)
  var bad = sig
  bad[^1] = bad[^1] xor 1
  check not verifyMlDsa(md65, pk, msg, bad)

test "ml-dsa high-level wrong key fails":
  let (pk1, sk1) = generateMlDsaKeyPair(md44)
  let (pk2, _) = generateMlDsaKeyPair(md44)
  let sig = signMlDsa(md44, sk1, toBytes("m"))
  check verifyMlDsa(md44, pk1, toBytes("m"), sig)
  check not verifyMlDsa(md44, pk2, toBytes("m"), sig)
