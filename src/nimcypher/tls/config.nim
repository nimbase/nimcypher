# TLS client/server configuration.
#
# SPDX-License-Identifier: BSD-2-Clause

import nimcypher/utils

import ./enums
import ./keys
import ./verify
import ./handshake

type
  ClientConfig* = object
    suites*: seq[CipherSuiteId]
    groups*: seq[NamedGroup]
    sigSchemes*: seq[SignatureScheme]
    alpn*: seq[string]
    roots*: TrustStore
    skipVerify*: bool
      ## When true, skip certificate chain + hostname validation entirely.
      ## Insecure: self-signed/dev servers only. Default false (verify),
      ## so a struct-literal config is secure by construction.
    ticket*: SessionTicket
      ## Resumption ticket to offer in the next ClientHello (zero value =
      ## full handshake). Typically harvested from a previous connection's
      ## `lastTicket` on the same config/ctx.
    clientChainPem*: string
      ## PEM chain (leaf first) sent when the server requests a client
      ## certificate. Empty = send an empty Certificate (no_cert).
    clientKey*: PrivateKey
      ## Signing key matching clientChainPem's leaf.
    hasClientCert*: bool
      ## True when clientChainPem/clientKey hold a usable client cert.

proc defaultClientConfig*(): ClientConfig =
  result.suites = @[TlsAes128GcmSha256, TlsAes256GcmSha384,
                    TlsChacha20Poly1305Sha256]
  result.groups = @[ngX25519MlKem768, ngMlKem768, ngX25519, ngSecp256r1]
  result.sigSchemes = @[ssEcdsaSecp256r1Sha256, ssEcdsaSecp384r1Sha384,
                        ssEcdsaSecp521r1Sha512, ssRsaPssRsaeSha256,
                        ssRsaPssRsaeSha384, ssRsaPssRsaeSha512, ssMlDsa65,
                        ssMlDsa44, ssMlDsa87, ssEd25519]
  result.alpn = @["h2", "http/1.1"]
  result.roots = loadSystemRoots()

proc defaultClientConfigWithRoots*(roots: TrustStore): ClientConfig =
  result = defaultClientConfig()
  result.roots = roots

type
  ClientAuthMode* = enum
    caNone
      ## Do not send CertificateRequest.
    caOptional
      ## Ask for a client certificate; proceed when none is sent, fail
      ## when a presented certificate is invalid.
    caRequired
      ## Ask; fail when no valid client certificate is presented.

  ServerConfig* = object
    suites*: seq[CipherSuiteId]
    groups*: seq[NamedGroup]
    sigSchemes*: seq[SignatureScheme]
    alpn*: seq[string]
    ticketKey*: seq[byte]
      ## 32-byte stateless ticket sealing key (see ticket.nim). Empty in
      ## a hand-built config disables ticket acceptance/issuance; the
      ## default config generates a random key.
    ticketLifetime*: int
      ## Seconds issued tickets stay valid; 0 = issue none. Default config
      ## uses 300; issuance clamps to the RFC 7-day maximum.
    clientAuth*: ClientAuthMode
      ## Client-certificate policy (default caNone).
    clientRoots*: TrustStore
      ## Trust anchors for client certificates (caOptional/caRequired).

proc defaultServerConfig*(): ServerConfig =
  result.suites = @[TlsAes128GcmSha256, TlsAes256GcmSha384,
                    TlsChacha20Poly1305Sha256]
  result.groups = @[ngX25519MlKem768, ngMlKem768, ngX25519, ngSecp256r1]
  result.sigSchemes = @[ssRsaPssRsaeSha256, ssRsaPssRsaeSha384,
                        ssRsaPssRsaeSha512, ssMlDsa65, ssMlDsa44, ssMlDsa87,
                        ssEcdsaSecp256r1Sha256,
                        ssEcdsaSecp384r1Sha384, ssEcdsaSecp521r1Sha512,
                        ssEd25519]
  result.alpn = @["h2", "http/1.1"]
  let tk = randomBytes[32]()
  result.ticketKey = newSeq[byte](32)
  for i in 0 ..< 32: result.ticketKey[i] = tk[i]
  result.ticketLifetime = 300
