# Handshake codec round-trip tests.
import std/[unittest, sequtils, strutils]
import nimcypher/tls/enums
import nimcypher/tls/codec
import nimcypher/tls/key_schedule
import nimcypher/tls/handshake

suite "tls handshake codec":
  test "clienthello round trip":
    var rnd: array[32, byte]
    for i in 0 ..< 32: rnd[i] = byte i
    var kex = newSeq[byte](32)
    for i in 0 ..< 32: kex[i] = byte (0xA0 + i)
    let ch = ClientHello(
      random: rnd,
      sessionId: @[byte 1, 2, 3],
      cipherSuites: @[TlsAes128GcmSha256, TlsChacha20Poly1305Sha256],
      extensions: @[
        extServerName("example.com"),
        extAlpn(["h2", "http/1.1"]),
        extSupportedGroups([ngX25519, ngSecp256r1]),
        extSignatureAlgorithms([ssEcdsaSecp256r1Sha256, ssEd25519,
                                ssRsaPssRsaeSha256]),
        extSupportedVersionsClient([uint16(ord(Tls13))]),
        extKeyShareClient([KeyShareEntry(group: ngX25519, keyExchange: kex)])])
    let wire = encodeClientHello(ch)
    let back = decodeClientHello(wire)
    check back.random == rnd
    check back.sessionId == @[byte 1, 2, 3]
    check back.cipherSuites == @[TlsAes128GcmSha256, TlsChacha20Poly1305Sha256]
    check back.serverName == "example.com"
    check back.alpn == @["h2", "http/1.1"]
    check back.groups == @[ngX25519, ngSecp256r1]
    check back.versions == @[uint16(ord(Tls13))]
    check back.keyShares.len == 1
    check back.keyShares[0].group == ngX25519
    check back.keyShares[0].keyExchange == kex

  test "clienthello skips TLS 1.2 suites (mixed offer)":
    var body: seq[byte]
    body.writeUint16(uint16(ord(Tls12)))
    for i in 0 ..< 32: body.add(byte i)
    body.writeOpaque8(newSeq[byte](0))
    body.writeOpaque16([byte 0x13, 0x01, 0xC0, 0x2C, 0x13, 0x03, 0x00, 0x2F])
    body.writeOpaque8([byte 0])
    body.writeOpaque16(newSeq[byte](0))
    let ch = decodeClientHello(wrapHandshake(htClientHello, body))
    check ch.cipherSuites == @[TlsAes128GcmSha256, TlsChacha20Poly1305Sha256]

  test "serverhello round trip + hrr":
    var rnd: array[32, byte]
    for i in 0 ..< 32: rnd[i] = byte (0xF0 + i)
    var kex = @[byte 9, 9, 9]
    let sh = ServerHello(
      random: rnd,
      sessionIdEcho: @[byte 7],
      cipherSuite: TlsAes128GcmSha256,
      extensions: @[extSupportedVersionsServer(uint16(ord(Tls13))),
                    extKeyShareServer(KeyShareEntry(group: ngX25519,
                                                    keyExchange: kex))])
    let wire = encodeServerHello(sh)
    let back = decodeServerHello(wire)
    check back.cipherSuite == TlsAes128GcmSha256
    check back.serverVersion == uint16(ord(Tls13))
    check back.hasKeyShare
    check back.keyShare.keyExchange == kex
    check not back.isRetryRequest
    # HRR marker
    var hrr = sh
    hrr.random = HrrRandom
    check decodeServerHello(encodeServerHello(hrr)).isRetryRequest
    # Unknown suite on the wire raises ValueError (never a range crash).
    var bad = wire
    bad[40] = 0xC0
    bad[41] = 0x2C
    expect(ValueError):
      discard decodeServerHello(bad)

  test "certificate + verify + finished round trip":
    let cert = CertificateMsg(requestContext: @[],
      entries: @[CertificateEntry(certData: @[byte 1,2,3,4],
                                  extensions: @[])])
    let back = decodeCertificate(encodeCertificate(cert))
    check back.entries.len == 1
    check back.entries[0].certData == @[byte 1,2,3,4]
    let cv = CertificateVerifyMsg(algorithm: ssEd25519,
                                  signature: @[byte 5, 6, 7])
    check decodeCertificateVerify(encodeCertificateVerify(cv)).signature ==
      @[byte 5, 6, 7]
    var vd = newSeq[byte](32)
    for i in 0 ..< 32: vd[i] = byte i
    check decodeFinished(encodeFinished(vd), 32) == vd
    expect(ValueError):
      discard decodeFinished(encodeFinished(vd), 48)

  test "truncated hello raises":
    expect(ValueError):
      discard decodeClientHello(@[byte 1, 0, 0, 1, 0])

  test "newsessionticket round trip":
    let t = NewSessionTicket(lifetime: 300'u32, ageAdd: 0xDEADBEEF'u32,
      nonce: @[byte 1, 2, 3], ticket: @[byte 9, 9, 9, 9], extensions: @[])
    let back = decodeNewSessionTicket(encodeNewSessionTicket(t))
    check back.lifetime == 300'u32
    check back.ageAdd == 0xDEADBEEF'u32
    check back.nonce == t.nonce
    check back.ticket == t.ticket
    check back.extensions.len == 0

  test "certificaterequest round trip":
    let cr = CertificateRequest(
      sigSchemes: @[ssRsaPssRsaeSha256, ssEd25519],
      authorities: @[@[byte 0x30, 0x03, 0x02, 0x01, 0x05]])
    let back = decodeCertificateRequest(encodeCertificateRequest(cr))
    check back.sigSchemes == cr.sigSchemes
    check back.authorities == cr.authorities
    let bare = decodeCertificateRequest(encodeCertificateRequest(
      CertificateRequest(sigSchemes: @[ssEd25519], authorities: @[])))
    check bare.authorities.len == 0
    check bare.sigSchemes == @[ssEd25519]

  test "certificaterequest decodes openssl wire format":
    # Captured from OpenSSL s_server -Verify (RFC 8446 extensions form):
    # ctx empty, extensions length 83 = sig_algs(13) + compress(27) +
    # certificate_authorities(47) with one DN (CN=localhost).
    proc hb(s: string): seq[byte] =
      result = newSeq[byte](s.len div 2)
      for i in 0 ..< result.len:
        result[i] = byte(parseHexInt(s[2*i .. 2*i+1]))
    let body = hb("000053000D002A002809050906090404030503060308070808081A081B08" &
      "1C0809080A080B080408050806040105010601001B0003020001002F001A00180016" &
      "30143112301006035504030C096C6F63616C686F7374")
    let cr = decodeCertificateRequest(wrapHandshake(htCertificateRequest, body))
    check ssEcdsaSecp256r1Sha256 in cr.sigSchemes
    check ssRsaPssRsaeSha256 in cr.sigSchemes
    check ssEd25519 in cr.sigSchemes
    check cr.authorities.len == 1
    check cr.authorities[0].len == 22

  test "psk identity decode + binder verify":
    let h = thSha256
    let psk = newSeqWith(32, byte 0x77)
    var rnd: array[32, byte]
    for i in 0 ..< 32: rnd[i] = byte i
    let ident = PskIdentity(identity: @[byte 9, 8, 7],
                            obfuscatedAge: 12345'u32)
    let zeroBinder = newSeq[byte](32)
    let ch = ClientHello(random: rnd, sessionId: @[byte 1],
      cipherSuites: @[TlsAes128GcmSha256],
      extensions: @[extPreSharedKeyClient([ident], [zeroBinder])])
    let wire0 = encodeClientHello(ch)
    let back0 = decodeClientHello(wire0)
    check back0.pskIdentities.len == 1
    check back0.pskIdentities[0].identity == ident.identity
    check back0.pskIdentities[0].obfuscatedAge == 12345'u32
    check back0.binders == @[zeroBinder]
    let spans = binderOffsets(wire0)
    check spans.len == 1
    check spans[0].len == 32
    # Binder is over the truncated ClientHello (binders list removed,
    # outer lengths untouched), per RFC 8446 S4.2.11.2.
    let bk = binderKey(h, earlySecretWithPsk(h, psk))
    let bv = binderValue(h, bk,
      hashData(h, truncatedClientHelloForBinder(wire0)))
    var wire = wire0
    for i in 0 ..< 32: wire[spans[0].pos + i] = bv[i]
    check verifyPskBinder(h, psk, wire)
    var tampered = wire
    tampered[spans[0].pos] = byte(int(tampered[spans[0].pos]) xor 1)
    check not verifyPskBinder(h, psk, tampered)
    check not verifyPskBinder(h, newSeqWith(32, byte 0x78), wire)
