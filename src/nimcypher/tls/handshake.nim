# TLS 1.3 handshake message codec (RFC 8446 S4).
#
# Fresh implementation from the RFC wire format. Covers the messages a
# TLS 1.3 client + server exchange: ClientHello, ServerHello (incl.
# HelloRetryRequest detection), EncryptedExtensions, Certificate,
# CertificateRequest, CertificateVerify, Finished, NewSessionTicket.
# PSK resumption (psk_dhe_ke) and handshake client authentication are
# supported; early data (0-RTT) and post-handshake auth are not.
#
# SPDX-License-Identifier: BSD-2-Clause

import ./enums
import ./codec
import ./key_schedule
import nimcypher/algos/common as commonAlgo

const
  # RFC 8446 S4.1.3: fixed HRR random marker.
  HrrRandom*: array[32, byte] = [
    0xCF'u8, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11,
    0xBE, 0x1D, 0x8C, 0x02, 0x1E, 0x65, 0xB8, 0x91,
    0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB, 0x8C, 0x5E,
    0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, 0x9C]

type
  KeyShareEntry* = object
    group*: NamedGroup
    keyExchange*: seq[byte]

  ClientHello* = object
    random*: array[32, byte]
    sessionId*: seq[byte]
    cipherSuites*: seq[CipherSuiteId]
    extensions*: seq[Extension]
    # Parsed views of the key extensions we send/accept in v1:
    serverName*: string
    alpn*: seq[string]
    groups*: seq[NamedGroup]
    sigSchemes*: seq[SignatureScheme]
    versions*: seq[uint16]
    keyShares*: seq[KeyShareEntry]
    pskIdentities*: seq[PskIdentity]
    binders*: seq[seq[byte]]

  Extension* = object
    extType*: uint16
    data*: seq[byte]

  ServerHello* = object
    random*: array[32, byte]
    sessionIdEcho*: seq[byte]
    cipherSuite*: CipherSuiteId
    extensions*: seq[Extension]
    isRetryRequest*: bool
    serverVersion*: uint16
    keyShare*: KeyShareEntry
    hasKeyShare*: bool
    hrrSelectedGroup*: NamedGroup
    hasHrrGroup*: bool
    pskSelectedIdentity*: uint16
    hasPskSelected*: bool

  PskIdentity* = object
    identity*: seq[byte]
    obfuscatedAge*: uint32

  SessionTicket* = object
    ## Client-side resumption state harvested from a NewSessionTicket
    ## message (see ticket.nim for the server-side stateless form).
    identity*: seq[byte]
      ## Opaque ticket identity as issued by the server.
    psk*: seq[byte]
      ## Resumption PSK (HashLen bytes under `hash`).
    hash*: TlsHash
      ## Hash the PSK was derived under; only offer when it matches the
      ## negotiated suite's hash.
    ageAdd*: uint32
    lifetime*: int
      ## Seconds the server granted (ticket_lifetime).
    obtainedAt*: int64
      ## Unix seconds when this ticket was received locally.

  NewSessionTicket* = object
    lifetime*: uint32
      ## ticket_lifetime in seconds (RFC 8446 S4.6.1).
    ageAdd*: uint32
    nonce*: seq[byte]
    ticket*: seq[byte]
    extensions*: seq[Extension]

  CertificateRequest* = object
    ## Handshake client-auth request (empty context in TLS 1.3).
    sigSchemes*: seq[SignatureScheme]
    authorities*: seq[seq[byte]]
      ## Acceptable CA subject DNs (DER), empty = any chain.

  CertificateEntry* = object
    certData*: seq[byte]
    extensions*: seq[byte]

  CertificateMsg* = object
    requestContext*: seq[byte]
    entries*: seq[CertificateEntry]

  CertificateVerifyMsg* = object
    algorithm*: SignatureScheme
    signature*: seq[byte]

func bytesToString(b: openArray[byte]): string =
  result = newString(b.len)
  for i, x in b: result[i] = char(x)

func stringToBytes(s: string): seq[byte] =
  result = newSeq[byte](s.len)
  for i, c in s: result[i] = byte(c)

# --- extension builders (client) ---

proc extServerName*(hostname: string): Extension =
  var inner: seq[byte]
  let hb = stringToBytes(hostname)
  var entry: seq[byte]
  entry.writeByte(byte(0)) # host_name
  entry.writeOpaque16(hb)
  inner.writeOpaque16(entry)
  result.extType = uint16(ord(extServerName))
  result.data = inner

proc extSupportedGroups*(groups: openArray[NamedGroup]): Extension =
  var inner: seq[byte]
  var list: seq[byte]
  for g in groups: list.writeUint16(uint16(ord(g)))
  inner.writeOpaque16(list)
  result.extType = uint16(ord(extSupportedGroups))
  result.data = inner

proc extSignatureAlgorithms*(schemes: openArray[SignatureScheme]): Extension =
  var inner: seq[byte]
  var list: seq[byte]
  for s in schemes: list.writeUint16(uint16(ord(s)))
  inner.writeOpaque16(list)
  result.extType = uint16(ord(extSignatureAlgorithms))
  result.data = inner

proc extAlpn*(protocols: openArray[string]): Extension =
  var inner: seq[byte]
  var list: seq[byte]
  for p in protocols:
    list.writeOpaque8(stringToBytes(p))
  inner.writeOpaque16(list)
  result.extType = uint16(ord(extAlpn))
  result.data = inner

proc extSupportedVersionsClient*(versions: openArray[uint16]): Extension =
  var inner: seq[byte]
  var list: seq[byte]
  for v in versions: list.writeUint16(v)
  inner.writeByte(byte(list.len))
  for b in list: inner.add(b)
  result.extType = uint16(ord(extSupportedVersions))
  result.data = inner

proc extKeyShareClient*(shares: openArray[KeyShareEntry]): Extension =
  var inner: seq[byte]
  var list: seq[byte]
  for s in shares:
    list.writeUint16(uint16(ord(s.group)))
    list.writeOpaque16(s.keyExchange)
  inner.writeOpaque16(list)
  result.extType = uint16(ord(extKeyShare))
  result.data = inner

proc extSupportedVersionsServer*(selected: uint16): Extension =
  var inner: seq[byte]
  inner.writeUint16(selected)
  result.extType = uint16(ord(extSupportedVersions))
  result.data = inner

proc extKeyShareServer*(share: KeyShareEntry): Extension =
  var inner: seq[byte]
  inner.writeUint16(uint16(ord(share.group)))
  inner.writeOpaque16(share.keyExchange)
  result.extType = uint16(ord(extKeyShare))
  result.data = inner

proc extPreSharedKeyClient*(identities: openArray[PskIdentity],
                            binders: openArray[seq[byte]]): Extension =
  ## pre_shared_key extension (client): identities + binders lists.
  ## MUST be the last extension in the ClientHello (RFC 8446 S4.2.11).
  var idList: seq[byte]
  for id in identities:
    idList.writeOpaque16(id.identity)
    idList.writeUint32(id.obfuscatedAge)
  var inner: seq[byte]
  inner.writeOpaque16(idList)
  var binderList: seq[byte]
  for b in binders:
    binderList.writeOpaque8(b) # Binder is opaque<33..255>: 1-byte length
  inner.writeOpaque16(binderList)
  result.extType = uint16(ord(extPreSharedKey))
  result.data = inner

proc extPskKexModes*(): Extension =
  ## psk_key_exchange_modes offering psk_dhe_ke (1) only. Required by
  ## OpenSSL (and expected by RFC 8446 S4.2.9) whenever a PSK is offered.
  var inner: seq[byte]
  inner.writeByte(byte(1)) # list length
  inner.writeByte(byte(1)) # psk_dhe_ke
  result.extType = uint16(ord(extPskKeyExchangeModes))
  result.data = inner

proc extPreSharedKeyServer*(selectedIdentity: uint16): Extension =
  var inner: seq[byte]
  inner.writeUint16(selectedIdentity)
  result.extType = uint16(ord(extPreSharedKey))
  result.data = inner

# --- message framing ---

proc wrapHandshake*(msgType: HandshakeType, body: openArray[byte]): seq[byte] =
  result = @[byte(ord(msgType))]
  result.writeUint24(body.len)
  for b in body: result.add(b)

proc encodeClientHello*(ch: ClientHello): seq[byte] =
  var body: seq[byte]
  body.writeUint16(uint16(ord(Tls12))) # legacy_version
  for b in ch.random: body.add(b)
  body.writeOpaque8(ch.sessionId)
  var cs: seq[byte]
  for s in ch.cipherSuites: cs.writeUint16(uint16(ord(s)))
  body.writeOpaque16(cs)
  body.writeOpaque8([byte 0]) # null compression only
  var exts: seq[byte]
  for e in ch.extensions:
    exts.writeUint16(e.extType)
    exts.writeOpaque16(e.data)
  body.writeOpaque16(exts)
  wrapHandshake(htClientHello, body)

proc toNamedGroup(v: uint16): tuple[ok: bool, g: NamedGroup] =
  ## Wire value -> NamedGroup without a range-checked enum conversion
  ## (unknown groups like ML-KEM are common in real ClientHellos).
  case v
  of uint16(ord(ngSecp256r1)): (true, ngSecp256r1)
  of uint16(ord(ngSecp384r1)): (true, ngSecp384r1)
  of uint16(ord(ngSecp521r1)): (true, ngSecp521r1)
  of uint16(ord(ngX25519)): (true, ngX25519)
  of uint16(ord(ngMlKem512)): (true, ngMlKem512)
  of uint16(ord(ngMlKem768)): (true, ngMlKem768)
  of uint16(ord(ngMlKem1024)): (true, ngMlKem1024)
  of uint16(ord(ngSecp256r1MlKem768)): (true, ngSecp256r1MlKem768)
  of uint16(ord(ngX25519MlKem768)): (true, ngX25519MlKem768)
  of uint16(ord(ngSecp384r1MlKem1024)): (true, ngSecp384r1MlKem1024)
  else: (false, ngX25519)

proc toSignatureScheme(v: uint16): tuple[ok: bool, s: SignatureScheme] =
  case v
  of uint16(ord(ssEcdsaSecp256r1Sha256)): (true, ssEcdsaSecp256r1Sha256)
  of uint16(ord(ssEcdsaSecp384r1Sha384)): (true, ssEcdsaSecp384r1Sha384)
  of uint16(ord(ssEcdsaSecp521r1Sha512)): (true, ssEcdsaSecp521r1Sha512)
  of uint16(ord(ssRsaPssRsaeSha256)): (true, ssRsaPssRsaeSha256)
  of uint16(ord(ssRsaPssRsaeSha384)): (true, ssRsaPssRsaeSha384)
  of uint16(ord(ssRsaPssRsaeSha512)): (true, ssRsaPssRsaeSha512)
  of uint16(ord(ssEd25519)): (true, ssEd25519)
  of uint16(ord(ssMlDsa44)): (true, ssMlDsa44)
  of uint16(ord(ssMlDsa65)): (true, ssMlDsa65)
  of uint16(ord(ssMlDsa87)): (true, ssMlDsa87)
  else: (false, ssEd25519)

proc decodeClientHello*(msg: openArray[byte]): ClientHello =
  var r = initReader(msg)
  if r.readByte() != byte(ord(htClientHello)):
    raise newException(ValueError, "not a ClientHello")
  let bodyLen = r.readUint24()
  let body = r.readBytes(bodyLen)
  r.expectEmpty()
  var b = initReader(body)
  if b.readUint16() != uint16(ord(Tls12)):
    raise newException(ValueError, "ClientHello legacy_version must be 0x0303")
  for i in 0 ..< 32: result.random[i] = b.readByte()
  result.sessionId = b.readOpaque8()
  let csBytes = b.readOpaque16()
  var c = initReader(csBytes)
  while c.remaining > 0:
    # Real clients offer TLS 1.2 suites alongside 1.3 ones. Skip anything
    # this TLS 1.3-only stack cannot negotiate (also avoids a range-checked
    # enum conversion crash: CipherSuiteId's values are contiguous).
    case c.readUint16()
    of uint16(ord(TlsAes128GcmSha256)):
      result.cipherSuites.add(TlsAes128GcmSha256)
    of uint16(ord(TlsAes256GcmSha384)):
      result.cipherSuites.add(TlsAes256GcmSha384)
    of uint16(ord(TlsChacha20Poly1305Sha256)):
      result.cipherSuites.add(TlsChacha20Poly1305Sha256)
    else: discard
  let comp = b.readOpaque8()
  if comp.len != 1 or comp[0] != 0:
    raise newException(ValueError, "ClientHello must offer null compression")
  let extBytes = b.readOpaque16()
  b.expectEmpty()
  var e = initReader(extBytes)
  while e.remaining > 0:
    let t = e.readUint16()
    let d = e.readOpaque16()
    result.extensions.add(Extension(extType: t, data: d))
    case t
    of uint16(ord(extServerName)):
      var er = initReader(d)
      let lst = er.readOpaque16()
      var lr = initReader(lst)
      if lr.remaining > 0 and lr.readByte() == 0:
        result.serverName = bytesToString(lr.readOpaque16())
    of uint16(ord(extAlpn)):
      var er = initReader(d)
      let lst = er.readOpaque16()
      var lr = initReader(lst)
      while lr.remaining > 0:
        result.alpn.add(bytesToString(lr.readOpaque8()))
    of uint16(ord(extSupportedGroups)):
      var er = initReader(d)
      let lst = er.readOpaque16()
      var lr = initReader(lst)
      while lr.remaining > 0:
        let (ok, g) = toNamedGroup(lr.readUint16())
        if ok:
          result.groups.add(g) # unknown groups (ffdhe, ML-KEM...) skipped
    of uint16(ord(extSignatureAlgorithms)):
      var er = initReader(d)
      let lst = er.readOpaque16()
      var lr = initReader(lst)
      while lr.remaining > 0:
        let (ok, s) = toSignatureScheme(lr.readUint16())
        if ok:
          result.sigSchemes.add(s)
    of uint16(ord(extSupportedVersions)):
      var er = initReader(d)
      let n = int(er.readByte())
      let vb = er.readBytes(n)
      var vr = initReader(vb)
      while vr.remaining > 0:
        result.versions.add(vr.readUint16())
    of uint16(ord(extKeyShare)):
      var er = initReader(d)
      let lst = er.readOpaque16()
      var lr = initReader(lst)
      while lr.remaining > 0:
        let (ok, g) = toNamedGroup(lr.readUint16())
        let ke = lr.readOpaque16()
        if ok:
          result.keyShares.add(KeyShareEntry(group: g, keyExchange: ke))
    of uint16(ord(extPreSharedKey)):
      var er = initReader(d)
      var ir = initReader(er.readOpaque16())
      while ir.remaining > 0:
        let ident = ir.readOpaque16()
        let age = ir.readUint32()
        result.pskIdentities.add(PskIdentity(identity: ident,
                                             obfuscatedAge: age))
      var br = initReader(er.readOpaque16())
      while br.remaining > 0:
        result.binders.add(br.readOpaque8())
      er.expectEmpty()
    else: discard

proc encodeServerHello*(sh: ServerHello): seq[byte] =
  var body: seq[byte]
  body.writeUint16(uint16(ord(Tls12)))
  for b in sh.random: body.add(b)
  body.writeOpaque8(sh.sessionIdEcho)
  body.writeUint16(uint16(ord(sh.cipherSuite)))
  body.writeByte(byte(0))
  var exts: seq[byte]
  for e in sh.extensions:
    exts.writeUint16(e.extType)
    exts.writeOpaque16(e.data)
  body.writeOpaque16(exts)
  wrapHandshake(htServerHello, body)

proc decodeServerHello*(msg: openArray[byte]): ServerHello =
  var r = initReader(msg)
  if r.readByte() != byte(ord(htServerHello)):
    raise newException(ValueError, "not a ServerHello")
  let bodyLen = r.readUint24()
  let body = r.readBytes(bodyLen)
  r.expectEmpty()
  var b = initReader(body)
  if b.readUint16() != uint16(ord(Tls12)):
    raise newException(ValueError, "ServerHello legacy_version must be 0x0303")
  for i in 0 ..< 32: result.random[i] = b.readByte()
  result.isRetryRequest = result.random == HrrRandom
  result.sessionIdEcho = b.readOpaque8()
  case b.readUint16()
  of uint16(ord(TlsAes128GcmSha256)): result.cipherSuite = TlsAes128GcmSha256
  of uint16(ord(TlsAes256GcmSha384)): result.cipherSuite = TlsAes256GcmSha384
  of uint16(ord(TlsChacha20Poly1305Sha256)):
    result.cipherSuite = TlsChacha20Poly1305Sha256
  else:
    raise newException(ValueError, "unknown cipher suite in ServerHello")
  if b.readByte() != 0:
    raise newException(ValueError, "ServerHello compression must be 0")
  let extBytes = b.readOpaque16()
  b.expectEmpty()
  var e = initReader(extBytes)
  while e.remaining > 0:
    let t = e.readUint16()
    let d = e.readOpaque16()
    result.extensions.add(Extension(extType: t, data: d))
    if t == uint16(ord(extSupportedVersions)) and d.len == 2:
      result.serverVersion = (uint16(d[0]) shl 8) or uint16(d[1])
    if t == uint16(ord(extKeyShare)):
      if d.len == 2:
        # HelloRetryRequest form: bare selected_group (RFC 8446 S4.1.4).
        let (okHrr, hrrGroup) =
          toNamedGroup((uint16(d[0]) shl 8) or uint16(d[1]))
        if not okHrr:
          raise newException(ValueError, "unknown HRR selected group")
        result.hrrSelectedGroup = hrrGroup
        result.hasHrrGroup = true
      else:
        var kr = initReader(d)
        let (okShare, shareGroup) = toNamedGroup(kr.readUint16())
        if not okShare:
          raise newException(ValueError, "unknown ServerHello key share group")
        result.keyShare = KeyShareEntry(group: shareGroup,
                                        keyExchange: kr.readOpaque16())
        kr.expectEmpty()
        result.hasKeyShare = true
    if t == uint16(ord(extPreSharedKey)):
      if d.len != 2:
        raise newException(ValueError, "bad pre_shared_key extension")
      result.pskSelectedIdentity = (uint16(d[0]) shl 8) or uint16(d[1])
      result.hasPskSelected = true

# --- post-ServerHello messages (all handshake-wrapped) ---

proc encodeEncryptedExtensions*(exts: openArray[Extension]): seq[byte] =
  var body: seq[byte]
  var list: seq[byte]
  for e in exts:
    list.writeUint16(e.extType)
    list.writeOpaque16(e.data)
  body.writeOpaque16(list)
  wrapHandshake(htEncryptedExtensions, body)

proc decodeEncryptedExtensions*(msg: openArray[byte]): seq[Extension] =
  var r = initReader(msg)
  if r.readByte() != byte(ord(htEncryptedExtensions)):
    raise newException(ValueError, "not EncryptedExtensions")
  let body = r.readBytes(r.readUint24())
  r.expectEmpty()
  var b = initReader(body)
  let list = b.readOpaque16()
  b.expectEmpty()
  var lr = initReader(list)
  while lr.remaining > 0:
    result.add(Extension(extType: lr.readUint16(), data: lr.readOpaque16()))

proc encodeCertificate*(cert: CertificateMsg): seq[byte] =
  var body: seq[byte]
  body.writeOpaque8(cert.requestContext)
  var list: seq[byte]
  for e in cert.entries:
    var entry: seq[byte]
    entry.writeOpaque24(e.certData)
    entry.writeOpaque16(e.extensions)
    for b in entry: list.add(b)
  body.writeOpaque24(list)
  wrapHandshake(htCertificate, body)

proc decodeCertificate*(msg: openArray[byte]): CertificateMsg =
  var r = initReader(msg)
  if r.readByte() != byte(ord(htCertificate)):
    raise newException(ValueError, "not a Certificate")
  let body = r.readBytes(r.readUint24())
  r.expectEmpty()
  var b = initReader(body)
  result.requestContext = b.readOpaque8()
  let list = b.readOpaque24()
  b.expectEmpty()
  var lr = initReader(list)
  while lr.remaining > 0:
    let certData = lr.readOpaque24()
    let exts = lr.readOpaque16()
    result.entries.add(CertificateEntry(certData: certData, extensions: exts))

proc encodeCertificateVerify*(cv: CertificateVerifyMsg): seq[byte] =
  var body: seq[byte]
  body.writeUint16(uint16(ord(cv.algorithm)))
  body.writeOpaque16(cv.signature)
  wrapHandshake(htCertificateVerify, body)

proc decodeCertificateVerify*(msg: openArray[byte]): CertificateVerifyMsg =
  var r = initReader(msg)
  if r.readByte() != byte(ord(htCertificateVerify)):
    raise newException(ValueError, "not a CertificateVerify")
  let body = r.readBytes(r.readUint24())
  r.expectEmpty()
  var b = initReader(body)
  let (okAlg, alg) = toSignatureScheme(b.readUint16())
  if not okAlg:
    raise newException(ValueError, "unknown CertificateVerify algorithm")
  result.algorithm = alg
  result.signature = b.readOpaque16()
  b.expectEmpty()

proc encodeFinished*(verifyData: openArray[byte]): seq[byte] =
  var body: seq[byte]
  for b in verifyData: body.add(b)
  wrapHandshake(htFinished, body)

proc decodeFinished*(msg: openArray[byte], hashLen: int): seq[byte] =
  var r = initReader(msg)
  if r.readByte() != byte(ord(htFinished)):
    raise newException(ValueError, "not a Finished")
  let body = r.readBytes(r.readUint24())
  r.expectEmpty()
  if body.len != hashLen:
    raise newException(ValueError, "Finished length mismatch")
  body

# --- PSK binder helpers (RFC 8446 S4.2.11.2) ---

proc binderParse(msg: openArray[byte]):
    tuple[spans: seq[tuple[pos: int, len: int]], identitiesEnd: int] =
  ## Walk a ClientHello wire message; collect binder value spans and the
  ## offset just past the pre_shared_key identities field. Raises
  ## ValueError on malformed input.
  let buf = @(msg.toOpenArray(0, msg.high))
  var p = 0
  template need(n: int) =
    if n < 0 or p + n > buf.len:
      raise newException(ValueError, "truncated ClientHello")
  template u16v(): int =
    need(2)
    let vv = (int(buf[p]) shl 8) or int(buf[p + 1])
    p += 2
    vv
  template skipN(n: int) =
    need(n)
    p += n
  template skipOpaque8() =
    need(1)
    let n = int(buf[p])
    inc p
    skipN(n)
  template skipOpaque16(): int =
    let n = u16v()
    let startPos = p
    skipN(n)
    startPos
  if buf.len < 4 or buf[0] != byte(ord(htClientHello)):
    raise newException(ValueError, "not a ClientHello")
  p = 4 # skip type + length24
  skipN(2 + 32) # legacy_version + random
  skipOpaque8() # session_id
  discard skipOpaque16() # cipher_suites
  skipOpaque8() # legacy_compression_methods
  let extStart = skipOpaque16()
  let extEnd = p
  p = extStart
  while p < extEnd:
    let etype = u16v()
    let elen = u16v()
    if p + elen > extEnd:
      raise newException(ValueError, "extension overruns ClientHello")
    if etype == int(ord(extPreSharedKey)):
      discard skipOpaque16() # identities
      result.identitiesEnd = p
      let bindStart = skipOpaque16()
      let bindEnd = p
      p = bindStart
      while p < bindEnd:
        need(1)
        let blen = int(buf[p])
        inc p
        need(blen)
        result.spans.add((p, blen))
        p += blen
      break
    p += elen

proc binderOffsets*(msg: openArray[byte]): seq[tuple[pos: int, len: int]] =
  ## Byte spans of every binder value inside a ClientHello handshake
  ## message (framing header included). Raises ValueError on malformed
  ## input. Empty when no pre_shared_key extension is present.
  result = binderParse(msg).spans

proc truncatedClientHelloForBinder*(msg: openArray[byte]): seq[byte] =
  ## Transcript prefix for binder computation (RFC 8446 S4.2.11.2):
  ## the ClientHello up to and including the identities field, with the
  ## binders list removed but outer length fields untouched (they keep
  ## the values they would have with binders present). Raises
  ## ValueError on malformed input or when no PSK extension exists.
  let parsed = binderParse(msg)
  if parsed.identitiesEnd == 0:
    raise newException(ValueError, "no pre_shared_key extension")
  result = @(msg.toOpenArray(0, parsed.identitiesEnd - 1))

proc verifyPskBinder*(h: TlsHash, psk: openArray[byte],
                      rawCh: openArray[byte]): bool =
  ## Verify binder[0] of a ClientHello against the resumption PSK:
  ## HMAC(binder_key, Hash(truncated ClientHello)). False on any parse
  ## failure or mismatch.
  try:
    let spans = binderOffsets(rawCh)
    if spans.len == 0:
      return false
    let trunc = truncatedClientHelloForBinder(rawCh)
    let early = earlySecretWithPsk(h, psk)
    let bk = binderKey(h, early)
    let expect = binderValue(h, bk, hashData(h, trunc))
    var got = @(rawCh.toOpenArray(spans[0].pos,
                                  spans[0].pos + spans[0].len - 1))
    result = commonAlgo.constantTimeEqual(expect, got)
  except ValueError:
    result = false

# --- NewSessionTicket (RFC 8446 S4.6.1) ---

proc encodeNewSessionTicket*(t: NewSessionTicket): seq[byte] =
  var body: seq[byte]
  body.writeUint32(t.lifetime)
  body.writeUint32(t.ageAdd)
  body.writeOpaque8(t.nonce)
  body.writeOpaque16(t.ticket)
  var exts: seq[byte]
  for e in t.extensions:
    exts.writeUint16(e.extType)
    exts.writeOpaque16(e.data)
  body.writeOpaque16(exts)
  wrapHandshake(htNewSessionTicket, body)

proc decodeNewSessionTicket*(msg: openArray[byte]): NewSessionTicket =
  var r = initReader(msg)
  if r.readByte() != byte(ord(htNewSessionTicket)):
    raise newException(ValueError, "not a NewSessionTicket")
  let body = r.readBytes(r.readUint24())
  r.expectEmpty()
  var b = initReader(body)
  result.lifetime = b.readUint32()
  result.ageAdd = b.readUint32()
  result.nonce = b.readOpaque8()
  result.ticket = b.readOpaque16()
  var e = initReader(b.readOpaque16())
  while e.remaining > 0:
    let t = e.readUint16()
    let d = e.readOpaque16()
    result.extensions.add(Extension(extType: t, data: d))
  b.expectEmpty()

proc encodeCertificateRequest*(cr: CertificateRequest): seq[byte] =
  ## RFC 8446 S4.3.2: empty context + extensions (signature_algorithms
  ## (13), certificate_authorities (47) when authorities are present).
  var exts: seq[byte]
  var schemes: seq[byte]
  for s in cr.sigSchemes:
    schemes.writeUint16(uint16(ord(s)))
  var saData: seq[byte]
  saData.writeOpaque16(schemes)
  exts.writeUint16(uint16(ord(extSignatureAlgorithms)))
  exts.writeOpaque16(saData)
  if cr.authorities.len > 0:
    var authList: seq[byte]
    for dn in cr.authorities:
      authList.writeOpaque16(dn)
    var caData: seq[byte]
    caData.writeOpaque16(authList)
    exts.writeUint16(uint16(ord(extCertificateAuthorities)))
    exts.writeOpaque16(caData)
  var body: seq[byte]
  body.writeByte(byte(0)) # certificate_request_context: empty
  body.writeOpaque16(exts)
  wrapHandshake(htCertificateRequest, body)

proc decodeCertificateRequest*(msg: openArray[byte]): CertificateRequest =
  var r = initReader(msg)
  if r.readByte() != byte(ord(htCertificateRequest)):
    raise newException(ValueError, "not a CertificateRequest")
  let body = r.readBytes(r.readUint24())
  r.expectEmpty()
  var b = initReader(body)
  discard b.readOpaque8() # request_context (empty for handshake auth)
  var e = initReader(b.readOpaque16())
  while e.remaining > 0:
    let t = e.readUint16()
    let d = e.readOpaque16()
    case t
    of uint16(ord(extSignatureAlgorithms)):
      var sr = initReader(d)
      var inner = initReader(sr.readOpaque16())
      while inner.remaining > 0:
        let (ok, s) = toSignatureScheme(inner.readUint16())
        if ok:
          result.sigSchemes.add(s)
    of uint16(ord(extCertificateAuthorities)):
      var ar = initReader(d)
      var list = initReader(ar.readOpaque16())
      while list.remaining > 0:
        result.authorities.add(list.readOpaque16())
    else: discard
  b.expectEmpty()

# --- transcript helpers ---

type
  HandshakeBuffer* = object
    data*: seq[byte]

proc feed*(b: var HandshakeBuffer, chunk: openArray[byte]) =
  for x in chunk: b.data.add(x)

proc pending*(b: HandshakeBuffer): int {.inline.} =
  b.data.len

proc popMessage*(b: var HandshakeBuffer): tuple[found: bool,
    msgType: HandshakeType, raw: seq[byte]] =
  ## Remove and return one complete handshake message (header + body).
  if b.data.len < 4:
    return (false, htClientHello, @[])
  let bodyLen = (int(b.data[1]) shl 16) or (int(b.data[2]) shl 8) or
    int(b.data[3])
  if b.data.len < 4 + bodyLen:
    return (false, htClientHello, @[])
  let raw = b.data[0 ..< 4 + bodyLen]
  b.data = b.data[4 + bodyLen .. ^1]
  if raw[0] > byte(ord(htMessageHash)):
    raise newException(ValueError, "unknown handshake message type")
  (true, HandshakeType(raw[0]), raw)

proc wrapMessageHash*(helloHash: openArray[byte]): seq[byte] =
  ## Synthetic message_hash replacing ClientHello1 in the transcript
  ## after HelloRetryRequest (RFC 8446 S4.4.1).
  result = @[byte(ord(htMessageHash))]
  result.writeUint24(helloHash.len)
  for b in helloHash: result.add(b)

proc certVerifyContent*(forServer: bool,
                        transcriptHash: openArray[byte]): seq[byte] =
  ## 64 spaces + context string + 0x00 + transcript hash (RFC 8446 S4.4.3).
  ## `forServer` selects the "server CertificateVerify" context (server
  ## sending CV, or anyone verifying one); false selects the client one.
  result = newSeq[byte](64)
  for i in 0 ..< 64: result[i] = 0x20
  let ctxStr = if forServer: "TLS 1.3, server CertificateVerify"
               else: "TLS 1.3, client CertificateVerify"
  for c in ctxStr: result.add(byte(c))
  result.add(byte(0))
  for b in transcriptHash: result.add(b)
