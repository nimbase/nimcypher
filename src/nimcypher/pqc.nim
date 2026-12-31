# High-level post-quantum API: ML-KEM (FIPS 203) and ML-DSA (FIPS 204).
#
# Thin wrappers over `nimcypher/algos/mlkem` and
# `nimcypher/algos/mldsa` that supply OS randomness for key generation
# seeds, encapsulation messages, and ML-DSA signing hedges. NIST
# recommends ML-KEM-768 as the default parameter set and ML-DSA-65 as
# the default signature parameter set.
#
# (c) 2025 George Lemon | MIT License
#          Made by Humans from OpenPeeps

import nimcypher/algos/common as commonAlgo
import nimcypher/algos/mlkem as mlkemAlgo
import nimcypher/algos/mldsa as mldsaAlgo

import ./utils

export mlkemAlgo.MlKemParam
export mldsaAlgo.MlDsaParam

# --- ML-KEM (FIPS 203) ---

proc generateMlKemKeyPair*(param: mlkemAlgo.MlKemParam):
    (seq[byte], seq[byte]) =
  ## Generate an ML-KEM key pair with a random 64-byte seed. Returns
  ## (encapsulation key, decapsulation key); treat the second as secret.
  var seed = randomBytes[64]()
  result = mlkemAlgo.mlkemKeyPair(param, seed)
  commonAlgo.wipe(seed)

proc encapsulateMlKem*(param: mlkemAlgo.MlKemParam,
                       ek: openArray[byte]): (seq[byte], array[32, byte]) =
  ## Encapsulate against `ek` with a random message. Returns
  ## (ciphertext, shared secret). Raises ValueError on a bad `ek` size.
  let m = randomBytes[32]()
  mlkemAlgo.mlkemEncaps(param, ek, m)

proc decapsulateMlKem*(param: mlkemAlgo.MlKemParam,
                       dk, ct: openArray[byte]): array[32, byte] =
  ## Decapsulate `ct`. Implicit rejection: a tampered ciphertext yields
  ## a (wrong) shared secret instead of an error.
  mlkemAlgo.mlkemDecaps(param, dk, ct)

# --- ML-DSA (FIPS 204) ---

proc generateMlDsaKeyPair*(param: mldsaAlgo.MlDsaParam):
    (seq[byte], seq[byte]) =
  ## Generate an ML-DSA key pair from a random 32-byte seed.
  ## Returns (public key, secret key); treat the secret key as secret.
  var seed = randomBytes[32]()
  result = mldsaAlgo.mlDsaKeyPair(param, seed)
  commonAlgo.wipe(seed)

proc signMlDsa*(param: mldsaAlgo.MlDsaParam, sk, msg: openArray[byte]): seq[byte] =
  ## ML-DSA sign with a fresh random hedge. Raises ValueError on a bad
  ## secret-key size.
  let rnd = randomBytes[32]()
  mldsaAlgo.mlDsaSign(param, sk, msg, rnd)

proc verifyMlDsa*(param: mldsaAlgo.MlDsaParam, pk, msg, sig: openArray[byte]): bool =
  ## Verify an ML-DSA signature. False on any mismatch or bad length.
  mldsaAlgo.mlDsaVerify(param, pk, msg, sig)
