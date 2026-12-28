# Stateless ticket seal/open round-trip, tamper, expiry, key checks.
import std/[unittest, sequtils]

import nimcypher/tls/key_schedule
import nimcypher/tls/ticket

suite "stateless tickets":
  let key = newSeqWith(32, byte 0x42)
  let otherKey = newSeqWith(32, byte 0x43)
  let psk = newSeqWith(32, byte 0x11)
  let nonce = @[byte 0xAB, 0xCD]
  let issuedAt = 1_700_000_000'i64

  test "seal/open round trip":
    let t = sealTicket(key, thSha256, psk, nonce, issuedAt)
    let opened = openTicket(key, t, issuedAt + 10, 300)
    check opened.ok
    check opened.hash == thSha256
    check opened.psk == psk
    check opened.nonce == nonce

  test "sha384 round trip":
    let psk48 = newSeqWith(48, byte 0x22)
    let t = sealTicket(key, thSha384, psk48, nonce, issuedAt)
    let opened = openTicket(key, t, issuedAt, 300)
    check opened.ok
    check opened.hash == thSha384
    check opened.psk == psk48

  test "tampered ticket rejected":
    var t = sealTicket(key, thSha256, psk, nonce, issuedAt)
    t[20] = byte(int(t[20]) xor 1)
    check not openTicket(key, t, issuedAt, 300).ok

  test "wrong key rejected":
    let t = sealTicket(key, thSha256, psk, nonce, issuedAt)
    check not openTicket(otherKey, t, issuedAt, 300).ok

  test "expired and future tickets rejected":
    let t = sealTicket(key, thSha256, psk, nonce, issuedAt)
    check not openTicket(key, t, issuedAt + 301, 300).ok
    check openTicket(key, t, issuedAt + 300, 300).ok
    check not openTicket(key, t, issuedAt - 3600, 300).ok
    check openTicket(key, t, issuedAt - 60, 300).ok # within future skew

  test "truncated and garbage rejected, bad key length raises on seal":
    check not openTicket(key, @[byte 1, 2, 3], issuedAt, 300).ok
    check not openTicket(key, newSeqWith(64, byte 0), issuedAt, 300).ok
    check not openTicket(@[byte 1], @[byte 1], issuedAt, 300).ok
    expect(ValueError):
      discard sealTicket(@[byte 1], thSha256, psk, nonce, issuedAt)
