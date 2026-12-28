# TLS 1.3 support (RFC 8446), client + server.
#
# Codec, key schedule, record layer, handshake messages, X.509 path
# validation, key import, and the client + server state machines.
# I/O-decoupled in the rustls style: push ciphertext into `feed`, drain
# `takeOutbox` / `readApp`, queue plaintext with `encryptApp`.
#
# Deliberately out of scope: TLS 1.2 and below, PSK / session resumption
# / tickets, client authentication, early data (0-RTT), CRL / OCSP,
# name constraints, IDNA. `ClientConfig.skipVerify` disables chain +
# hostname validation (insecure, dev servers only); default is verify.
#
# SPDX-License-Identifier: BSD-2-Clause

import nimcypher/tls/enums as tlsEnums
import nimcypher/tls/codec as tlsCodec
import nimcypher/tls/key_schedule as tlsKeySchedule
import nimcypher/tls/aead as tlsAead
import nimcypher/tls/record as tlsRecord
import nimcypher/tls/handshake as tlsHandshake
import nimcypher/tls/asn1 as tlsAsn1
import nimcypher/tls/pem as tlsPem
import nimcypher/tls/x509 as tlsX509
import nimcypher/tls/verify as tlsVerify
import nimcypher/tls/config as tlsConfig
import nimcypher/tls/keys as tlsKeys
import nimcypher/tls/client as tlsClient
import nimcypher/tls/server as tlsServer
import nimcypher/tls/ticket as tlsTicket

export tlsEnums, tlsCodec, tlsKeySchedule, tlsAead, tlsRecord, tlsHandshake,
    tlsAsn1, tlsPem, tlsX509, tlsVerify, tlsConfig, tlsKeys, tlsClient,
    tlsServer, tlsTicket
