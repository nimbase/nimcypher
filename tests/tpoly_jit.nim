import std/unittest
import std/random

import nimcypher/algos/poly1305

# Differential: JIT bulk path vs scalar reference. Runs in every build;
# without `-d:features.nimcypher.nimdynasm` on amd64 the dispatched path
# is scalar anyway, so the comparison is trivially true there and proves
# the JIT gate on accelerated hosts (AVX2, no env switches).

suite "poly jit vs scalar":
  test "bulk agrees across the JIT threshold":
    randomize(0xB017)
    for nb in [1, 2, 15, 16, 17, 31, 32, 33, 63, 64, 65, 99, 100, 101,
               127, 128, 129, 255, 256, 257, 511, 512, 513, 1023, 1024,
               1025, 2048, 4096]:
      var key: array[32, byte]
      for i in 0 ..< 32: key[i] = byte(rand(255))
      var msg = newSeq[byte](nb * 16)
      for i in 0 ..< msg.len: msg[i] = byte(rand(255))
      check poly1305(msg, key) == poly1305Scalar(msg, key)

  test "bulk incremental == one-shot through the JIT path":
    randomize(0x9A17)
    for trial in 0 ..< 10:
      let nb = [40, 64, 100, 256, 1024][trial mod 5]
      var key: array[32, byte]
      for i in 0 ..< 32: key[i] = byte(rand(255))
      var msg = newSeq[byte](nb * 16 + 7)
      for i in 0 ..< msg.len: msg[i] = byte(rand(255))
      let whole = poly1305(msg, key)
      var ctx: Poly1305Context
      initPoly1305(ctx, key)
      # odd chunk boundaries crossing block edges and the bulk region
      var off = 0
      for step in [3, 17, 64, 1000, 5000]:
        if off >= msg.len: break
        let take = min(step, msg.len - off)
        update(ctx, msg.toOpenArray(off, off + take - 1))
        off += take
      while off < msg.len:
        let take = min(5000, msg.len - off)
        update(ctx, msg.toOpenArray(off, off + take - 1))
        off += take
      check final(ctx) == whole

  test "h4 fold path agrees (partial-reduction top limb)":
    # The vector kernel leaves h4 <= 4; chunks with h4 == 4 fold 2^130
    # before the 26-bit combine. Random bulk hits this data-dependently
    # (caught nb=104 once pre-fix); hammer it directly.
    randomize(0xF014)
    for _ in 0 ..< 40:
      let nb = 64 + rand(1024)
      var key: array[32, byte]
      for i in 0 ..< 32: key[i] = byte(rand(255))
      var msg = newSeq[byte](nb * 16)
      for i in 0 ..< msg.len: msg[i] = byte(rand(255))
      check poly1305(msg, key) == poly1305Scalar(msg, key)

  test "scalar streaming matches scalar one-shot":
    # updateScalar/finalScalar (bench scalar baseline) mirror update/final
    # with the scalar core; check chunked streaming equals one-shot.
    randomize(0x5CA1)
    for trial in 0 ..< 10:
      let nb = [17, 64, 100, 1024][trial mod 4]
      var key: array[32, byte]
      for i in 0 ..< 32: key[i] = byte(rand(255))
      var msg = newSeq[byte](nb * 16 + 5)
      for i in 0 ..< msg.len: msg[i] = byte(rand(255))
      let expect = poly1305Scalar(msg, key)
      var ctx: Poly1305Context
      initPoly1305(ctx, key)
      var off = 0
      for step in [1, 15, 16, 17, 100, 4096]:
        if off >= msg.len: break
        let take = min(step, msg.len - off)
        updateScalar(ctx, msg.toOpenArray(off, off + take - 1))
        off += take
      while off < msg.len:
        let take = min(4096, msg.len - off)
        updateScalar(ctx, msg.toOpenArray(off, off + take - 1))
        off += take
      check finalScalar(ctx) == expect
