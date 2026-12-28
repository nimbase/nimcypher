# Stateless resumption tickets (RFC 8446 S4.6.1 issuance, S8 ticket keys).
#
# The server seals the resumption PSK, its derivation nonce, the hash it
# was derived under, and the issue time into an opaque AEAD blob keyed by
# a per-context random ticket key. Accepting a ticket later needs no
# server-side session storage: decrypt, check age, verify the binder.
# Consequences: tickets cannot be revoked before expiry, and they die
# when the ticket key rotates (same trade-off as OpenSSL's auto ticket
# keys). Early data is not issued (no early_data extension), so no
# anti-replay machinery is needed beyond expiry.
#
# SPDX-License-Identifier: BSD-2-Clause

import std/options

import nimcypher/utils
import nimcypher/algos/common as commonAlgo

import ./aead
import ./codec
import ./key_schedule

const
  ticketVersion = 1'u8
  ticketKeyLen = 32
  maxFutureSkewSecs = 300'i64

proc sealTicket*(ticketKey: openArray[byte], hash: TlsHash,
                 psk, nonce: openArray[byte], issuedAt: int64): seq[byte] =
  ## Seal one ticket identity. `ticketKey` must be 32 random bytes.
  ## Wire form: nonce12 || ciphertext || tag16 (ChaCha20-Poly1305).
  if ticketKey.len != ticketKeyLen:
    raise newException(ValueError, "ticket key must be 32 bytes")
  var plain: seq[byte]
  plain.add(ticketVersion)
  plain.add(byte(ord(hash)))
  let ts = cast[uint64](issuedAt)
  for i in 0 ..< 8:
    plain.add(byte((ts shr (8 * (7 - i))) and 0xFF))
  plain.writeOpaque16(nonce)
  plain.writeOpaque16(psk)
  var key: array[32, byte]
  for i in 0 ..< 32: key[i] = ticketKey[i]
  let n24 = randomBytes[12]()
  var nonceArr: array[12, byte]
  for i in 0 ..< 12: nonceArr[i] = n24[i]
  let (ct, tag) = chacha20Poly1305Seal(key, nonceArr, plain, toBytes(
    "nimcypher stateless ticket v1"))
  commonAlgo.wipe(key)
  result = newSeq[byte](12 + ct.len + 16)
  for i in 0 ..< 12: result[i] = n24[i]
  for i in 0 ..< ct.len: result[12 + i] = ct[i]
  for i in 0 ..< 16: result[12 + ct.len + i] = tag[i]

proc openTicket*(ticketKey, ticket: openArray[byte], now: int64,
                 maxAgeSecs: int64): tuple[ok: bool, hash: TlsHash,
                   psk: seq[byte], nonce: seq[byte]] =
  ## Open + validate a ticket presented by a client. Returns ok=false on
  ## any failure (bad AEAD, malformed plaintext, expired, issued in the
  ## future beyond skew); callers fall back to a full handshake.
  if ticketKey.len != ticketKeyLen:
    return (false, thSha256, @[], @[])
  if ticket.len < 12 + 16 + 14:
    return (false, thSha256, @[], @[])
  var key: array[32, byte]
  for i in 0 ..< 32: key[i] = ticketKey[i]
  var nonceArr: array[12, byte]
  for i in 0 ..< 12: nonceArr[i] = ticket[i]
  let ctLen = ticket.len - 12 - 16
  let opened = chacha20Poly1305Open(key, nonceArr,
    ticket.toOpenArray(12, 12 + ctLen - 1),
    ticket.toOpenArray(12 + ctLen, ticket.len - 1),
    toBytes("nimcypher stateless ticket v1"))
  commonAlgo.wipe(key)
  if opened.isNone:
    return (false, thSha256, @[], @[])
  let plain = opened.get
  try:
    var r = initReader(plain)
    if r.readByte() != ticketVersion:
      return (false, thSha256, @[], @[])
    let hashId = r.readByte()
    var hash: TlsHash
    case hashId
    of 0'u8: hash = thSha256
    of 1'u8: hash = thSha384
    else: return (false, thSha256, @[], @[])
    var ts: uint64 = 0
    for _ in 0 ..< 8:
      ts = (ts shl 8) or uint64(r.readByte())
    let issuedAt = cast[int64](ts)
    let age = now - issuedAt
    if age < -maxFutureSkewSecs or age > maxAgeSecs:
      return (false, thSha256, @[], @[])
    let nonce = r.readOpaque16()
    let psk = r.readOpaque16()
    r.expectEmpty()
    if psk.len != hash.hashLen:
      return (false, thSha256, @[], @[])
    result = (true, hash, psk, nonce)
  except ValueError:
    result = (false, thSha256, @[], @[])
