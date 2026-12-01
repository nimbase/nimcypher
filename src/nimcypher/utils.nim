# High-level utilities: byte types, hex encoding, random bytes.
#
# (c) 2025 George Lemon | MIT License
#          Made by Humans from OpenPeeps

import std/[strutils, sysrand]

import nimcypher/algos/common as commonAlgo

proc constantTimeEqual*(a, b: openArray[byte]): bool =
  ## Compare two buffers in constant time. Returns true if equal.
  commonAlgo.constantTimeEqual(a, b)

proc wipe*(secret: var openArray[byte]) =
  ## Erase the contents of a buffer (constant time, not optimized away).
  commonAlgo.wipe(secret)

type
  Key32* = array[32, uint8]
  Nonce24* = array[24, uint8]
  Mac16* = array[16, uint8]
  RandomBytes* = array[16, uint8]
  Seed32* = array[32, uint8]
  PublicKey* = array[32, uint8]
  SecretKey* = array[64, uint8]
  Signature* = array[64, uint8]

proc toHex*(data: openArray[byte]): string =
  ## Convert binary data to an UPPERCASE hex string. Single alloc;
  ## the old per-byte `strutils.toHex` built one string per byte.
  const hexd = "0123456789ABCDEF"
  result = newString(data.len * 2)
  for i, b in data:
    result[2 * i] = hexd[b shr 4]
    result[2 * i + 1] = hexd[b and 0xF]

proc fromHex*[N: static int, T](s: string): array[N, T] =
  ## Convert a hex string back to an array of bytes of type T.
  if s.len != N * 2:
    raise newException(ValueError, "invalid hex length")
  for i in 0 ..< N:
    let a = i * 2
    let b = a + 1
    result[i] = T(parseHexInt(s[a .. b]))

proc randomBytes*[N: static int]: array[N, uint8] =
  ## Generate N random bytes using urandom.
  let bytes = urandom(N)
  if bytes.len != N:
    raise newException(ValueError, "Could not read enough bytes from urandom")
  for i in 0 ..< N:
    result[i] = uint8(bytes[i])

proc generateSalt*(len: static int): array[len, uint8] =
  ## Generate a random salt of `len` bytes.
  randomBytes[len]()

proc generateSalt*(): RandomBytes =
  ## Generate a random 16-byte salt.
  randomBytes[16]()

proc toBytes*(s: string): seq[byte] =
  ## Convert a string to bytes.
  for c in s:
    result.add(byte(c))

proc toArray*[N: static int](b: openArray[byte]): array[N, uint8] =
  ## Convert a byte buffer to a fixed-size array.
  ## Raises `ValueError` if the buffer length does not match `N`.
  if b.len != N:
    raise newException(ValueError,
      "expected " & $N & " bytes, got " & $b.len & " bytes")
  for i in 0 ..< N:
    result[i] = b[i]

proc toString*(data: openArray[byte]): string =
  ## Convert bytes to a string.
  result = newStringOfCap(data.len)
  for b in data:
    result.add(char(b))
