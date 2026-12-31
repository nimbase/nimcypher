# In-process client<->server loopback: full handshakes over a virtual
# wire, then application data both ways. Uses openssl-generated
# cert+key (same skip convention as the other live tests).
import std/os
import std/osproc
import std/unittest
import std/times

import nimcypher/tls/pem
import nimcypher/tls/config
import nimcypher/tls/keys
import nimcypher/tls/client
import nimcypher/tls/server
import nimcypher/tls/verify
import nimcypher/tls/enums
import nimcypher/utils

let requireOssl = getEnv("NIMCYPHER_REQUIRE_OPENSSL") == "1"
let osslBin = findExe("openssl")

proc run(dir, cmd: string) =
  let (outp, code) = execCmdEx(cmd, workingDir = dir)
  if code != 0:
    raise newException(OSError, "openssl failed: " & cmd & "\n" & outp)

proc pump(c: var TlsClientConn, s: var TlsServerConn, maxRounds = 50) =
  var i = 0
  while i < maxRounds and not ((c.established and s.established) or
      c.failed or s.failed):
    let cf = c.takeOutbox()
    if cf.len > 0: s.feed(cf)
    let sf = s.takeOutbox()
    if sf.len > 0: c.feed(sf)
    inc i

suite "tls loopback":
  if osslBin == "":
    if requireOssl:
      raise newException(OSError, "openssl missing but required")
    echo "SKIP ttls_loopback: openssl not on PATH"
  else:
    let dir = getTempDir() / "nimcypher_ttls_loopback"
    createDir(dir)
    run(dir, osslBin & " ecparam -name prime256v1 -genkey -noout -out ca.key")
    run(dir, osslBin & " req -x509 -new -key ca.key -sha256 -days 2 " &
      "-subj \"/CN=Loop Root\" -out ca.pem")
    run(dir, osslBin & " ecparam -name prime256v1 -genkey -noout -out srv.key")
    run(dir, osslBin & " req -new -key srv.key -subj \"/CN=localhost\" -out srv.csr")
    writeFile(dir / "srv.ext",
      "subjectAltName=DNS:localhost\nbasicConstraints=CA:false\n")
    run(dir, osslBin & " x509 -req -in srv.csr -CA ca.pem -CAkey ca.key " &
      "-CAcreateserial -days 2 -sha256 -extfile srv.ext -out srv.pem")
    run(dir, osslBin & " genrsa -out rsa_srv.key 2048")
    run(dir, osslBin & " req -new -key rsa_srv.key -subj \"/CN=localhost\" -out rsa_srv.csr")
    writeFile(dir / "rsa_srv.ext",
      "subjectAltName=DNS:localhost\nbasicConstraints=CA:false\n")
    run(dir, osslBin & " x509 -req -in rsa_srv.csr -CA ca.pem -CAkey ca.key " &
      "-CAcreateserial -days 2 -sha256 -extfile rsa_srv.ext -out rsa_srv.pem")
    let (_, mldsaProbeCode) = execCmdEx(osslBin &
      " genpkey -algorithm ML-DSA-65 -out mldsa_srv.key", workingDir = dir)
    # See ttls_keys: require the key file, not just a zero exit code.
    let haveMlDsa = mldsaProbeCode == 0 and
      fileExists(dir / "mldsa_srv.key") and
      getFileSize(dir / "mldsa_srv.key") > 0
    if haveMlDsa:
      run(dir, osslBin & " req -new -key mldsa_srv.key " &
        "-subj \"/CN=localhost\" -out mldsa_srv.csr")
      run(dir, osslBin & " x509 -req -in mldsa_srv.csr -CA ca.pem " &
        "-CAkey ca.key -CAcreateserial -days 2 -sha256 -extfile srv.ext " &
        "-out mldsa_srv.pem")

    var store = TrustStore()
    store.addDer(pemBlocks(readFile(dir / "ca.pem"))[0])

    test "ecdsa loopback + app data both ways":
      let chainPem = readFile(dir / "srv.pem")
      let key = loadPrivateKeyPem(readFile(dir / "srv.key"))
      var s = newServerConn(defaultServerConfig(), chainPem, key)
      var c = newClientConn(defaultClientConfigWithRoots(store), "localhost")
      pump(c, s)
      check not c.failed
      check not s.failed
      if c.failed: echo "client: ", c.failReason
      if s.failed: echo "server: ", s.failReason
      check c.established and s.established
      check c.alpnSelected == "h2" # both default to h2 first
      c.encryptApp("ping")
      s.feed(c.takeOutbox())
      check s.readApp() == toBytes("ping")
      s.encryptApp("pong")
      c.feed(s.takeOutbox())
      check c.readApp() == toBytes("pong")
      c.sendCloseNotify()
      s.feed(c.takeOutbox())
      check s.state == ssClosed

    test "rsa loopback (pss CertificateVerify)":
      let chainPem = readFile(dir / "rsa_srv.pem")
      let key = loadPrivateKeyPem(readFile(dir / "rsa_srv.key"))
      var s = newServerConn(defaultServerConfig(), chainPem, key)
      var c = newClientConn(defaultClientConfigWithRoots(store), "localhost")
      pump(c, s)
      if c.failed: echo "rsa client: ", c.failReason
      if s.failed: echo "rsa server: ", s.failReason
      check not c.failed
      check not s.failed
      check c.established and s.established
      s.encryptApp("secure")
      c.feed(s.takeOutbox())
      check c.readApp() == toBytes("secure")

    test "ml-dsa loopback (ML-DSA CertificateVerify)":
      # NB: unittest.skip() does not stop execution; see ttls_keys.
      if haveMlDsa:
        let chainPem = readFile(dir / "mldsa_srv.pem")
        let key = loadPrivateKeyPem(readFile(dir / "mldsa_srv.key"))
        var s = newServerConn(defaultServerConfig(), chainPem, key)
        var c = newClientConn(defaultClientConfigWithRoots(store), "localhost")
        pump(c, s)
        if c.failed: echo "ml-dsa client: ", c.failReason
        if s.failed: echo "ml-dsa server: ", s.failReason
        check not c.failed
        check not s.failed
        check c.established and s.established
        s.encryptApp("post-quantum")
        c.feed(s.takeOutbox())
        check c.readApp() == toBytes("post-quantum")
      else:
        skip()

    test "hybrid X25519MLKEM768 only loopback":
      let chainPem = readFile(dir / "srv.pem")
      let key = loadPrivateKeyPem(readFile(dir / "srv.key"))
      var scfg = defaultServerConfig()
      scfg.groups = @[ngX25519MlKem768]
      var s = newServerConn(scfg, chainPem, key)
      var ccfg = defaultClientConfigWithRoots(store)
      ccfg.groups = @[ngX25519MlKem768]
      var c = newClientConn(ccfg, "localhost")
      pump(c, s)
      if c.failed: echo "hybrid client: ", c.failReason
      if s.failed: echo "hybrid server: ", s.failReason
      check not c.failed
      check not s.failed
      check c.established and s.established
      check c.group == ngX25519MlKem768 and s.group == ngX25519MlKem768
      c.encryptApp("hybrid")
      s.feed(c.takeOutbox())
      check s.readApp() == toBytes("hybrid")

    test "hybrid Secp256r1MLKEM768 and pure MLKEM768 loopbacks":
      let chainPem = readFile(dir / "srv.pem")
      let key = loadPrivateKeyPem(readFile(dir / "srv.key"))
      for grp in [ngSecp256r1MlKem768, ngMlKem768, ngMlKem512, ngMlKem1024]:
        var scfg = defaultServerConfig()
        scfg.groups = @[grp]
        var s = newServerConn(scfg, chainPem, key)
        var ccfg = defaultClientConfigWithRoots(store)
        ccfg.groups = @[grp]
        var c = newClientConn(ccfg, "localhost")
        pump(c, s)
        if c.failed: echo "kem client: ", c.failReason
        if s.failed: echo "kem server: ", s.failReason
        check not c.failed
        check not s.failed
        check c.established and s.established
        check c.group == grp and s.group == grp

    test "hrr group switch loopback":
      # Client shares x25519 only; server only speaks P-256.
      let chainPem = readFile(dir / "srv.pem")
      let key = loadPrivateKeyPem(readFile(dir / "srv.key"))
      var scfg = defaultServerConfig()
      scfg.groups = @[ngSecp256r1]
      var s = newServerConn(scfg, chainPem, key)
      var ccfg = defaultClientConfigWithRoots(store)
      ccfg.groups = @[ngX25519, ngSecp256r1]
      var c = newClientConn(ccfg, "localhost")
      pump(c, s)
      if c.failed: echo "hrr client: ", c.failReason
      if s.failed: echo "hrr server: ", s.failReason
      check not c.failed
      check not s.failed
      check c.established and s.established

    test "key mismatch rejected at construction":
      let chainPem = readFile(dir / "srv.pem") # ec leaf
      let wrongKey = loadPrivateKeyPem(readFile(dir / "rsa_srv.key"))
      expect(ValueError):
        discard newServerConn(defaultServerConfig(), chainPem, wrongKey)

    test "skipVerify accepts chain outside roots":
      let chainPem = readFile(dir / "srv.pem")
      let key = loadPrivateKeyPem(readFile(dir / "srv.key"))
      var s = newServerConn(defaultServerConfig(), chainPem, key)
      var ccfg = defaultClientConfigWithRoots(TrustStore())
      ccfg.skipVerify = true
      var c = newClientConn(ccfg, "localhost")
      pump(c, s)
      if c.failed: echo "skipVerify client: ", c.failReason
      if s.failed: echo "skipVerify server: ", s.failReason
      check not c.failed
      check not s.failed
      check c.established and s.established
      c.encryptApp("ping")
      s.feed(c.takeOutbox())
      check s.readApp() == toBytes("ping")

    test "verification on rejects chain outside roots (control)":
      let chainPem = readFile(dir / "srv.pem")
      let key = loadPrivateKeyPem(readFile(dir / "srv.key"))
      var s = newServerConn(defaultServerConfig(), chainPem, key)
      var c = newClientConn(
        defaultClientConfigWithRoots(TrustStore()), "localhost")
      pump(c, s)
      check c.failed

    test "empty hostname + skipVerify handshakes, no SNI received":
      let chainPem = readFile(dir / "srv.pem")
      let key = loadPrivateKeyPem(readFile(dir / "srv.key"))
      var s = newServerConn(defaultServerConfig(), chainPem, key)
      var ccfg = defaultClientConfigWithRoots(TrustStore())
      ccfg.skipVerify = true
      var c = newClientConn(ccfg, "")
      pump(c, s)
      if c.failed: echo "empty-host client: ", c.failReason
      if s.failed: echo "empty-host server: ", s.failReason
      check not c.failed
      check not s.failed
      check c.established and s.established
      check s.sni == ""

    test "resumption: second conn resumes PSK":
      let chainPem = readFile(dir / "srv.pem")
      let key = loadPrivateKeyPem(readFile(dir / "srv.key"))
      let scfg = defaultServerConfig()
      var s1 = newServerConn(scfg, chainPem, key)
      var c1 = newClientConn(defaultClientConfigWithRoots(store), "localhost")
      pump(c1, s1)
      if c1.failed: echo "resumption c1: ", c1.failReason
      if s1.failed: echo "resumption s1: ", s1.failReason
      check c1.established and s1.established
      check not c1.resumed
      check c1.lastTicket.identity.len > 0
      check c1.lastTicket.psk.len == 32
      check s1.ticketsIssued == 1

      var ccfg2 = defaultClientConfigWithRoots(store)
      ccfg2.ticket = c1.lastTicket
      var s2 = newServerConn(scfg, chainPem, key)
      var c2 = newClientConn(ccfg2, "localhost")
      pump(c2, s2)
      if c2.failed: echo "resumption c2: ", c2.failReason
      if s2.failed: echo "resumption s2: ", s2.failReason
      check c2.established and s2.established
      check c2.resumed
      check s2.resumed
      c2.encryptApp("again")
      s2.feed(c2.takeOutbox())
      check s2.readApp() == toBytes("again")

    test "resumption: tampered ticket falls back to full handshake":
      let chainPem = readFile(dir / "srv.pem")
      let key = loadPrivateKeyPem(readFile(dir / "srv.key"))
      let scfg = defaultServerConfig()
      var s1 = newServerConn(scfg, chainPem, key)
      var c1 = newClientConn(defaultClientConfigWithRoots(store), "localhost")
      pump(c1, s1)
      check c1.established
      var bad = c1.lastTicket
      bad.identity[0] = byte(int(bad.identity[0]) xor 1)
      var ccfg2 = defaultClientConfigWithRoots(store)
      ccfg2.ticket = bad
      var s2 = newServerConn(scfg, chainPem, key)
      var c2 = newClientConn(ccfg2, "localhost")
      pump(c2, s2)
      if c2.failed: echo "tampered c2: ", c2.failReason
      check c2.established and s2.established
      check not c2.resumed
      check not s2.resumed

    test "resumption: expired ticket is not offered":
      let chainPem = readFile(dir / "srv.pem")
      let key = loadPrivateKeyPem(readFile(dir / "srv.key"))
      let scfg = defaultServerConfig()
      var s1 = newServerConn(scfg, chainPem, key)
      var c1 = newClientConn(defaultClientConfigWithRoots(store), "localhost")
      pump(c1, s1)
      check c1.established
      var ccfg2 = defaultClientConfigWithRoots(store)
      ccfg2.ticket = c1.lastTicket
      ccfg2.ticket.obtainedAt -= 86400 # way past the 300s lifetime
      var s2 = newServerConn(scfg, chainPem, key)
      var c2 = newClientConn(ccfg2, "localhost")
      pump(c2, s2)
      check c2.established and s2.established
      check not c2.resumed

    test "resumption combined with HRR group switch":
      let chainPem = readFile(dir / "srv.pem")
      let key = loadPrivateKeyPem(readFile(dir / "srv.key"))
      var scfg = defaultServerConfig()
      scfg.groups = @[ngSecp256r1] # force HRR for x25519-first clients
      var s1 = newServerConn(scfg, chainPem, key)
      var ccfg1 = defaultClientConfigWithRoots(store)
      ccfg1.groups = @[ngX25519, ngSecp256r1]
      var c1 = newClientConn(ccfg1, "localhost")
      pump(c1, s1)
      if c1.failed: echo "hrr-resume c1: ", c1.failReason
      check c1.established and s1.established
      check c1.lastTicket.identity.len > 0
      var ccfg2 = defaultClientConfigWithRoots(store)
      ccfg2.groups = @[ngX25519, ngSecp256r1]
      ccfg2.ticket = c1.lastTicket
      var s2 = newServerConn(scfg, chainPem, key)
      var c2 = newClientConn(ccfg2, "localhost")
      pump(c2, s2)
      if c2.failed: echo "hrr-resume c2: ", c2.failReason
      if s2.failed: echo "hrr-resume s2: ", s2.failReason
      check c2.established and s2.established
      check c2.resumed
      check s2.resumed

    test "mtls: required + client cert succeeds":
      let chainPem = readFile(dir / "srv.pem")
      let key = loadPrivateKeyPem(readFile(dir / "srv.key"))
      var scfg = defaultServerConfig()
      scfg.clientAuth = caRequired
      scfg.clientRoots = store
      var s = newServerConn(scfg, chainPem, key)
      var ccfg = defaultClientConfigWithRoots(store)
      ccfg.hasClientCert = true
      ccfg.clientChainPem = chainPem
      ccfg.clientKey = key
      var c = newClientConn(ccfg, "localhost")
      pump(c, s)
      if c.failed: echo "mtls c: ", c.failReason
      if s.failed: echo "mtls s: ", s.failReason
      check not c.failed
      check not s.failed
      check c.established and s.established
      c.encryptApp("secret")
      s.feed(c.takeOutbox())
      check s.readApp() == toBytes("secret")

    test "mtls: required + bare client rejected":
      let chainPem = readFile(dir / "srv.pem")
      let key = loadPrivateKeyPem(readFile(dir / "srv.key"))
      var scfg = defaultServerConfig()
      scfg.clientAuth = caRequired
      scfg.clientRoots = store
      var s = newServerConn(scfg, chainPem, key)
      var c = newClientConn(defaultClientConfigWithRoots(store), "localhost")
      pump(c, s)
      check s.failed
      check not (c.established and s.established)

    test "mtls: optional + bare client proceeds":
      let chainPem = readFile(dir / "srv.pem")
      let key = loadPrivateKeyPem(readFile(dir / "srv.key"))
      var scfg = defaultServerConfig()
      scfg.clientAuth = caOptional
      scfg.clientRoots = store
      var s = newServerConn(scfg, chainPem, key)
      var c = newClientConn(defaultClientConfigWithRoots(store), "localhost")
      pump(c, s)
      if c.failed: echo "mtls-opt c: ", c.failReason
      if s.failed: echo "mtls-opt s: ", s.failReason
      check c.established and s.established

    test "mtls: required + untrusted client chain rejected":
      let chainPem = readFile(dir / "srv.pem")
      let key = loadPrivateKeyPem(readFile(dir / "srv.key"))
      var scfg = defaultServerConfig()
      scfg.clientAuth = caRequired
      scfg.clientRoots = TrustStore() # trusts nobody
      var s = newServerConn(scfg, chainPem, key)
      var ccfg = defaultClientConfigWithRoots(store)
      ccfg.hasClientCert = true
      ccfg.clientChainPem = chainPem
      ccfg.clientKey = key
      var c = newClientConn(ccfg, "localhost")
      pump(c, s)
      check s.failed
      check not (c.established and s.established)
