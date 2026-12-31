import std/unittest

import nimcypher/algos/sha3 as sha3Algo
import nimcypher/hash as hashApi
import vectorutils

proc hex(s: string): seq[byte] = hexToBytes(s)

proc repA(n: int): seq[byte] =
  result = newSeq[byte](n)
  for i in 0 ..< n:
    result[i] = byte('a')

test "sha3-256 vectors":
  check sha3Algo.sha3_256(@[]) ==
    hex("a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a")
  check sha3Algo.sha3_256(hex("616263")) ==
    hex("3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532")
  check sha3Algo.sha3_256(repA(200)) ==
    hex("cce34485baf2bf2aca99b94833892a4f52896d3d153f7b840cc4f9fe695f1387")

test "sha3-384 and sha3-512 vectors":
  check sha3Algo.sha3_384(@[]) ==
    hex("0c63a75b845e4f7d01107d852e4c2485c51a50aaaa94fc61995e71bbee983a2ac3713831264adb47fb6bd1e058d5f004")
  check sha3Algo.sha3_384(repA(200)) ==
    hex("f97756776c1874724c94a8008f7f155553b4bf00fbf8fbeac246624ad59c258a3c0977d9f2543d7cbd75b9ac8fdc0d40")
  check sha3Algo.sha3_512(@[]) ==
    hex("a69f73cca23a9ac5c8b567dc185a756e97c982164fe25859e0d1dcc1475c80a615b2123af1f5f94c11e3e9402c3ac558f500199d95b6d3e301758586281dcd26")
  check sha3Algo.sha3_512(hex("616263")) ==
    hex("b751850b1a57168a5693cd924b6b096e08f621827444f70d884f5d0240d2712e10e116e9192af3c91a7ec57647e3934057340b4cf408d5a56592f8274eec53f0")

test "shake128 and shake256 vectors":
  check sha3Algo.shake128(@[], 32) ==
    hex("7f9c2ba4e88f827d616045507605853ed73b8093f6efbc88eb1a6eacfa66ef26")
  check sha3Algo.shake128(hex("616263"), 64) ==
    hex("5881092dd818bf5cf8a3ddb793fbcba74097d5c526a6d35f97b83351940f2cc844c50af32acd3f2cdd066568706f509bc1bdde58295dae3f891a9a0fca578378")
  check sha3Algo.shake256(@[], 32) ==
    hex("46b9dd2b0ba88d13233b3feb743eeb243fcd52ea62b81b82b50c27646ed5762f")
  check sha3Algo.shake256(hex("616263"), 64) ==
    hex("483366601360a8771c6863080cc4114d8db44530f8f1e1ee4f94ea37e78b5739d5a15bef186a5386c75744c0527e1faa9f8726e462a12a4feb06bd8801e751e4")
  # multi-block squeeze (300 bytes crosses several rate blocks)
  check sha3Algo.shake128(repA(200), 300)[0 ..< 16] ==
    hex("70ac9b97e891be583e08929ce4cce50d")
  let long = sha3Algo.shake256(repA(200), 300)
  check long.len == 300
  check long[0 ..< 32] ==
    hex("e49647491c9d12d125a2f75826c96f6307d2fabebcbb9fb1616d76b09499380e")

test "sponge absorb in pieces and squeeze in pieces == one-shot":
  let msg = repA(500)
  var ctx: sha3Algo.KeccakContext
  sha3Algo.initShake128(ctx)
  var off = 0
  while off < msg.len:
    let take = min(37, msg.len - off)
    sha3Algo.keccakAbsorb(ctx, msg[off ..< off + take])
    off += take
  sha3Algo.keccakFinalize(ctx)
  var outp: seq[byte] = @[]
  for i in 0 ..< 200:
    var one: array[1, byte]
    sha3Algo.keccakSqueeze(ctx, one)
    outp.add one[0]
  check outp == sha3Algo.shake128(msg, 200)

test "sha3 high-level api":
  check hashApi.sha3_256Hex("abc") ==
    "3A985DA74FE225B2045C172D6BD390BD855F086E3E9D525B46BFE24511431532"
  check hashApi.sha3_384("abc") == sha3Algo.sha3_384(hex("616263"))
  check hashApi.sha3_512("abc") == sha3Algo.sha3_512(hex("616263"))
  var st = hashApi.initSha3_256()
  st.update("a")
  st.update("bc")
  check st.finish() == sha3Algo.sha3_256(hex("616263"))
  check hashApi.shake128("abc", 32) == sha3Algo.shake128(hex("616263"), 32)
  check hashApi.shake256("abc", 32) == sha3Algo.shake256(hex("616263"), 32)

test "sha3-224 vector (deprecated size, still functional)":
  # sha3_224 carries a compile-time deprecation warning by design.
  {.push warning[Deprecated]: off.}
  check sha3Algo.sha3_224(@[]) ==
    hex("6b4e03423667dbb73b6e15454f0eb1abd4597f9a1b078e3f5b5a6bc7")
  {.pop.}
