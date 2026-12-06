import std/unittest
import std/random

import nimcypher/algos/chacha20
import nimcypher/algos/common

# Differential: JIT rounds vs scalar. Runs with
# -d:features.nimcypher.nimdynasm on amd64 (SSE2/AVX2) or arm64 (NEON;
# the 2-/4-block AVX2 tests stay amd64-gated).


when defined(features.nimcypher.nimdynasm) and
    (defined(amd64) or defined(arm64)):
  import nimcypher/algos/internal/chacha_jit

  suite "chacha jit vs scalar":
    test "random blocks agree":
      randomize(0xC4A0)
      for _ in 0 ..< 200:
        var inp: array[16, uint32]
        for i in 0 ..< 16:
          inp[i] = uint32(rand(int(high(uint32))))
        var o1, o2: array[16, uint32]
        chacha20RoundsScalar(o1, inp)
        chacha20RoundsJit(o2, inp)
        check o1 == o2

    test "edge blocks agree":
      for v in [0'u32, 1, 0xFFFFFFFF'u32, 0x80000000'u32]:
        var inp: array[16, uint32]
        for i in 0 ..< 16:
          inp[i] = v xor uint32(i * 0x9E3779B9)
        var o1, o2: array[16, uint32]
        chacha20RoundsScalar(o1, inp)
        chacha20RoundsJit(o2, inp)
        check o1 == o2

    when defined(amd64):
      test "crypt2 equals scalar djb":
        if cpuHasAvx2():
          randomize(0xC2C4)
          for msgLen in [0, 1, 63, 64, 65, 127, 128, 129, 191, 192, 255,
                         256, 257, 319, 320, 321, 383, 384, 385, 511, 512,
                         1024, 1031]:
            var key: array[32, byte]
            var nonce: array[8, byte]
            for i in 0 ..< 32: key[i] = byte(rand(255))
            for i in 0 ..< 8: nonce[i] = byte(rand(255))
            var pt = newSeq[byte](max(msgLen, 1))
            for i in 0 ..< msgLen: pt[i] = byte(rand(255))
            let ctr = uint64(rand(high(int)))
            var ctJ = newSeq[byte](max(msgLen, 1))
            var ctS = newSeq[byte](max(msgLen, 1))
            let rJ = chacha20Djb(cast[BytePtr](addr ctJ[0]),
                                 cast[BytePtr](addr pt[0]), msgLen, key, nonce, ctr)
            let rS = chacha20DjbScalar(cast[BytePtr](addr ctS[0]),
                                       cast[BytePtr](addr pt[0]), msgLen, key,
                                       nonce, ctr)
            check rJ == rS
            check ctJ[0 ..< msgLen] == ctS[0 ..< msgLen]
            # keystream (nil plaintext) path
            var ksJ = newSeq[byte](max(msgLen, 1))
            var ksS = newSeq[byte](max(msgLen, 1))
            discard chacha20Djb(cast[BytePtr](addr ksJ[0]), nil, msgLen, key,
                                nonce, ctr)
            discard chacha20DjbScalar(cast[BytePtr](addr ksS[0]), nil, msgLen,
                                      key, nonce, ctr)
            check ksJ[0 ..< msgLen] == ksS[0 ..< msgLen]
        else:
          skip()

    when defined(amd64):
      test "two-block avx2 agrees":
        if cpuHasAvx2():
          randomize(0x2B1C)
          for _ in 0 ..< 60:
            var b0, b1: array[16, uint32]
            for i in 0 ..< 16:
              b0[i] = uint32(rand(high(int)))
              b1[i] = uint32(rand(high(int)))
            # interleave to din layout: word w of block k at
            # (w shr 2) shl 3 + (w and 3) + 4*k
            var din, poolJit: array[32, uint32]
            for w in 0 ..< 16:
              let aIdx = (w shr 2) shl 3 + (w and 3)
              din[aIdx] = b0[w]
              din[aIdx + 4] = b1[w]
            chacha20Rounds2Jit(poolJit, din)
            var e0, e1: array[16, uint32]
            chacha20RoundsScalar(e0, b0)
            chacha20RoundsScalar(e1, b1)
            for w in 0 ..< 16:
              let aIdx = (w shr 2) shl 3 + (w and 3)
              check poolJit[aIdx] == e0[w]
              check poolJit[aIdx + 4] == e1[w]
        else:
          skip()

      test "four-block avx2 agrees":
        if cpuHasAvx2():
          randomize(0x4B1C)
          for _ in 0 ..< 60:
            var b: array[4, array[16, uint32]]
            for k in 0 ..< 4:
              for i in 0 ..< 16:
                b[k][i] = uint32(rand(high(int)))
            # two-pair layout: word w of block k at
            # (w shr 2) shl 3 + (w and 3) + 32*(k shr 1) + 4*(k and 1)
            var din, poolJit: array[64, uint32]
            for k in 0 ..< 4:
              for w in 0 ..< 16:
                let aIdx = (w shr 2) shl 3 + (w and 3) + 32 * (k shr 1) +
                  4 * (k and 1)
                din[aIdx] = b[k][w]
            chacha20Rounds4Jit(poolJit, din)
            var e: array[4, array[16, uint32]]
            for k in 0 ..< 4:
              chacha20RoundsScalar(e[k], b[k])
            for k in 0 ..< 4:
              for w in 0 ..< 16:
                let aIdx = (w shr 2) shl 3 + (w and 3) + 32 * (k shr 1) +
                  4 * (k and 1)
                check poolJit[aIdx] == e[k][w]
        else:
          skip()

      test "eight-block oct path equals scalar djb":
        ## End-to-end: bulk encryption routes full 8-block octs through the
        ## vertical kernel; sizes straddle the oct boundary and the 4/2/1
        ## remainder kernels.
        if cpuHasAvx2():
          randomize(0x8B10)
          for nb in [0, 1, 63, 64, 65, 127, 128, 129, 511, 512, 513, 576,
                     1023, 1024, 1025, 1536, 4096, 16384, 16391]:
            var key: array[32, byte]
            var nonce: array[8, byte]
            for i in 0 ..< 32: key[i] = byte(rand(255))
            for i in 0 ..< 8: nonce[i] = byte(rand(255))
            var pt = newSeq[byte](max(nb, 1))
            for i in 0 ..< nb: pt[i] = byte(rand(255))
            let ctr = uint64(rand(high(int)))
            var a = newSeq[byte](max(nb, 1))
            var b = newSeq[byte](max(nb, 1))
            discard chacha20Djb(cast[BytePtr](addr a[0]),
                                cast[BytePtr](addr pt[0]), nb, key, nonce, ctr)
            discard chacha20DjbScalar(cast[BytePtr](addr b[0]),
                                      cast[BytePtr](addr pt[0]), nb, key,
                                      nonce, ctr)
            check a[0 ..< nb] == b[0 ..< nb]
        else:
          skip()
else:
  suite "chacha jit vs scalar (requires nimdynasm)":
    test "skipped (no JIT)":
      skip()
