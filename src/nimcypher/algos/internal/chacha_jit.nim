# ChaCha20 rounds via runtime-assembled dynasm JIT (amd64 only).
#
# Same contract as `simdRounds` (one block, four 128-bit lanes holding
# the four column groups): 10 iterations of double-round
# (vector quarter-round, diagonal lane shuffle, vector quarter-round,
# shuffle back). Uses only SSE2 integer ops (paddd/pxor/pshufd with
# dword shifts), so every amd64 target runs it — no AVX2 gate needed.
# This is the kernel behind `chacha20Rounds`, hence behind IETF bulk,
# HChaCha20 and the DJB odd/partial blocks. The AVX2 two-block DJB
# kernel (`simdRounds2` shape) is a separate follow-up.
#
# Assemble-once, process-lifetime cache behind the usual global
# lock + atomic publish. No constant pool (shuffles/rotations are
# immediates); kernel starts at offset 0 and ends with ret.
#
# This file is dual-licensed under BSD-2-Clause OR CC0-1.0.

when not defined(amd64) and not defined(arm64):
  {.error: "chacha_jit requires amd64 or arm64.".}

import dynasm
import std/locks
import std/atomics
when defined(amd64):
  import ../common
  import ./cpu_jit
  export cpu_jit.cpuHasAvx2

var gChachaLock: Lock
initLock(gChachaLock) # module init runs single-threaded at startup
var gChachaBuf: ExecutableBuffer
var gChachaReady: Atomic[bool]
when defined(amd64):
  var gChachaBuf2: ExecutableBuffer
  var gChachaReady2: Atomic[bool]

when defined(amd64):
  proc assembleChachaRounds(): ExecutableBuffer =
    ## 4-lane SSE2 kernel (see module header). Legacy in-place shifts cost
    ## one movdqu per rotate; bulk 64-bit multiples should use the 8-lane
    ## AVX2 kernel below instead.
    var a = newAssembler(akX64)
    # Load state columns: a=xmm0, b=xmm1, c=xmm2, d=xmm3.
    dynasm a:
      arch x64
      alias inp, rsi, rdx
      movdqu xmm0, [inp]
      movdqu xmm1, [inp + 16]
      movdqu xmm2, [inp + 32]
      movdqu xmm3, [inp + 48]
    # One double-round: QR, diagonal shuffle, QR, shuffle back. The two
    # QR bodies are identical; shuffles pick column vs diagonal groups.
    for _ in 0 ..< 10:
      dynasm a:
        arch x64
        # a += b; d = rotl(d xor a, 16)
        paddd xmm0, xmm1
        pxor xmm3, xmm0
        movdqu xmm4, xmm3
        pslld xmm4, 16
        psrld xmm3, 16
        por xmm3, xmm4
        # c += d; b = rotl(b xor c, 12)
        paddd xmm2, xmm3
        pxor xmm1, xmm2
        movdqu xmm4, xmm1
        pslld xmm4, 12
        psrld xmm1, 20
        por xmm1, xmm4
        # a += b; d = rotl(d xor a, 8)
        paddd xmm0, xmm1
        pxor xmm3, xmm0
        movdqu xmm4, xmm3
        pslld xmm4, 8
        psrld xmm3, 24
        por xmm3, xmm4
        # c += d; b = rotl(b xor c, 7)
        paddd xmm2, xmm3
        pxor xmm1, xmm2
        movdqu xmm4, xmm1
        pslld xmm4, 7
        psrld xmm1, 25
        por xmm1, xmm4
        # diagonal shuffle: b rot1, c rot2, d rot3
        pshufd xmm1, xmm1, 0x39
        pshufd xmm2, xmm2, 0x4E
        pshufd xmm3, xmm3, 0x93
        # a += b; d = rotl(d xor a, 16)
        paddd xmm0, xmm1
        pxor xmm3, xmm0
        movdqu xmm4, xmm3
        pslld xmm4, 16
        psrld xmm3, 16
        por xmm3, xmm4
        # c += d; b = rotl(b xor c, 12)
        paddd xmm2, xmm3
        pxor xmm1, xmm2
        movdqu xmm4, xmm1
        pslld xmm4, 12
        psrld xmm1, 20
        por xmm1, xmm4
        # a += b; d = rotl(d xor a, 8)
        paddd xmm0, xmm1
        pxor xmm3, xmm0
        movdqu xmm4, xmm3
        pslld xmm4, 8
        psrld xmm3, 24
        por xmm3, xmm4
        # c += d; b = rotl(b xor c, 7)
        paddd xmm2, xmm3
        pxor xmm1, xmm2
        movdqu xmm4, xmm1
        pslld xmm4, 7
        psrld xmm1, 25
        por xmm1, xmm4
        # shuffle back: b rot3, c rot2, d rot1
        pshufd xmm1, xmm1, 0x93
        pshufd xmm2, xmm2, 0x4E
        pshufd xmm3, xmm3, 0x39
    dynasm a:
      arch x64
      alias outp, rdi, rcx
      movdqu [outp], xmm0
      movdqu [outp + 16], xmm1
      movdqu [outp + 32], xmm2
      movdqu [outp + 48], xmm3
      ret()
    result = a.finalize()

when defined(arm64):
  proc emitNeonQR(a: var Assembler) =
    ## One vector quarter-round over columns a=v0, b=v1, c=v2, d=v3
    ## (temp v4). Rotates are shl+ushr+orr; the in-place ushr clobbers
    ## its input, hence the temp. All regs static (no template-reg
    ## miscompile hazard); called twice per double-round.
    dynasm a:
      arch aarch64
      add v0.s4, v0.s4, v1.s4
      eor v3.b16, v3.b16, v0.b16
      `shl` v4.s4, v3.s4, 16
      ushr v3.s4, v3.s4, 16
      orr v3.b16, v3.b16, v4.b16
      add v2.s4, v2.s4, v3.s4
      eor v1.b16, v1.b16, v2.b16
      `shl` v4.s4, v1.s4, 12
      ushr v1.s4, v1.s4, 20
      orr v1.b16, v1.b16, v4.b16
      add v0.s4, v0.s4, v1.s4
      eor v3.b16, v3.b16, v0.b16
      `shl` v4.s4, v3.s4, 8
      ushr v3.s4, v3.s4, 24
      orr v3.b16, v3.b16, v4.b16
      add v2.s4, v2.s4, v3.s4
      eor v1.b16, v1.b16, v2.b16
      `shl` v4.s4, v1.s4, 7
      ushr v1.s4, v1.s4, 25
      orr v1.b16, v1.b16, v4.b16

  proc assembleChachaRounds(): ExecutableBuffer =
    ## 4-lane NEON kernel (same contract as the SSE kernel above and
    ## `simdRounds`): state columns a=v0, b=v1, c=v2, d=v3, temp v4
    ## (all caller-saved on AAPCS64). Diagonal shuffles are ext
    ## byte-extracts (rot1=#4, rot2=#8, rot3=#12). AAPCS64: x0=outp,
    ## x1=inp, no aliasing needed.
    var a = newAssembler(akAarch64)
    dynasm a:
      arch aarch64
      ldr q0, [x1]
      ldr q1, [x1, 16]
      ldr q2, [x1, 32]
      ldr q3, [x1, 48]
    for _ in 0 ..< 10:
      emitNeonQR(a)
      dynasm a:
        arch aarch64
        ext v1.b16, v1.b16, v1.b16, 4
        ext v2.b16, v2.b16, v2.b16, 8
        ext v3.b16, v3.b16, v3.b16, 12
      emitNeonQR(a)
      dynasm a:
        arch aarch64
        ext v1.b16, v1.b16, v1.b16, 12
        ext v2.b16, v2.b16, v2.b16, 8
        ext v3.b16, v3.b16, v3.b16, 4
    dynasm a:
      arch aarch64
      str q0, [x0]
      str q1, [x0, 16]
      str q2, [x0, 32]
      str q3, [x0, 48]
      ret()
    result = a.finalize()

type ChachaJitFn* = proc(outp, inp: pointer) {.cdecl, gcsafe.}

when defined(amd64):
  proc emitChachaRounds2(a: var Assembler) =
    ## Ten double-rounds over the 8-lane state in ymm0..3 (shuffle tables
    ## in ymm5..7; rot16/rot8 byte-shuffle masks in ymm8/ymm9). Shared by
    ## the rounds-only and the fused crypt kernel. rot16 and rot8 are byte
    ## rotations, so vpshufb does each in one uop (1-cycle) instead of the
    ## shift+shift+or trio; rot12/rot7 stay shift-based (no AVX2 rotate).
    for _ in 0 ..< 10:
      dynasm a:
        arch x64
        # column round
        vpaddd ymm0, ymm0, ymm1
        vpxor ymm3, ymm3, ymm0
        vpshufb ymm3, ymm3, ymm8
        vpaddd ymm2, ymm2, ymm3
        vpxor ymm1, ymm1, ymm2
        vpslld ymm4, ymm1, 12
        vpsrld ymm1, ymm1, 20
        vpor ymm1, ymm1, ymm4
        vpaddd ymm0, ymm0, ymm1
        vpxor ymm3, ymm3, ymm0
        vpshufb ymm3, ymm3, ymm9
        vpaddd ymm2, ymm2, ymm3
        vpxor ymm1, ymm1, ymm2
        vpslld ymm4, ymm1, 7
        vpsrld ymm1, ymm1, 25
        vpor ymm1, ymm1, ymm4
        vpshufb ymm1, ymm1, ymm5
        vpshufb ymm2, ymm2, ymm6
        vpshufb ymm3, ymm3, ymm7
        # diagonal round
        vpaddd ymm0, ymm0, ymm1
        vpxor ymm3, ymm3, ymm0
        vpshufb ymm3, ymm3, ymm8
        vpaddd ymm2, ymm2, ymm3
        vpxor ymm1, ymm1, ymm2
        vpslld ymm4, ymm1, 12
        vpsrld ymm1, ymm1, 20
        vpor ymm1, ymm1, ymm4
        vpaddd ymm0, ymm0, ymm1
        vpxor ymm3, ymm3, ymm0
        vpshufb ymm3, ymm3, ymm9
        vpaddd ymm2, ymm2, ymm3
        vpxor ymm1, ymm1, ymm2
        vpslld ymm4, ymm1, 7
        vpsrld ymm1, ymm1, 25
        vpor ymm1, ymm1, ymm4
        vpshufb ymm1, ymm1, ymm7
        vpshufb ymm2, ymm2, ymm6
        vpshufb ymm3, ymm3, ymm5

  proc assembleChachaRounds2(): ExecutableBuffer =
    ## 8-lane AVX2 kernel: two blocks in parallel, one per 128-bit lane.
    ## Same vector quarter-round structure as the 4-lane kernel, but VEX
    ## 3-operand shifts make rotates copy-free. Diagonal lane shuffles go
    ## through VEX vpshufb with index vectors (ymm5..7, loaded once from
    ## the pool — VEX vpshufd and vpshufb-mem both misexecute on at least
    ## one host class, while the reg form is fine). Input/output layout
    ## matches `simdRounds2`: word w of block 0 at
    ## [(w shr 2) shl 3 + (w and 3)], word w of block 1 four words later.
    ## Uses the OSXSAVE+XCR0 gate (`chachaAvx2Available`), not just CPUID.
    var a = newAssembler(akX64)
    dynasm a:
      arch x64
      alias inp, rsi, rdx
      vmovdqu ymm0, [inp]
      vmovdqu ymm1, [inp + 32]
      vmovdqu ymm2, [inp + 64]
      vmovdqu ymm3, [inp + 96]
      vmovdqu ymm5, [glob("shuf39")]
      vmovdqu ymm6, [glob("shuf4e")]
      vmovdqu ymm7, [glob("shuf93")]
      vmovdqu ymm8, [glob("rot16")]
      vmovdqu ymm9, [glob("rot8")]
    emitChachaRounds2(a)
    dynasm a:
      arch x64
      alias outp, rdi, rcx
      vmovdqu [outp], ymm0
      vmovdqu [outp + 32], ymm1
      vmovdqu [outp + 64], ymm2
      vmovdqu [outp + 96], ymm3
      vzeroupper()
      ret()
      # Byte shuffle indices implementing vpshufd 0x39/0x4E/0x93 per
      # 128-bit lane (both lanes identical).
      global shuf39
      u8 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 0, 1, 2, 3,
        4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 0, 1, 2, 3
      global shuf4e
      u8 8, 9, 10, 11, 12, 13, 14, 15, 0, 1, 2, 3, 4, 5, 6, 7,
        8, 9, 10, 11, 12, 13, 14, 15, 0, 1, 2, 3, 4, 5, 6, 7
      global shuf93
      u8 12, 13, 14, 15, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11,
        12, 13, 14, 15, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11
      global rot16
      u8 2, 3, 0, 1, 6, 7, 4, 5, 10, 11, 8, 9, 14, 15, 12, 13,
        2, 3, 0, 1, 6, 7, 4, 5, 10, 11, 8, 9, 14, 15, 12, 13
      global rot8
      u8 3, 0, 1, 2, 7, 4, 5, 6, 11, 8, 9, 10, 15, 12, 13, 14,
        3, 0, 1, 2, 7, 4, 5, 6, 11, 8, 9, 10, 15, 12, 13, 14
    result = a.finalize()

  proc assembleChachaCrypt2(): ExecutableBuffer =
    ## Fused 8-lane crypt: rounds over the interleaved input at [inp],
    ## pool stored to [poolp], then (pool + input) xor plaintext stored to
    ## [dstp], all in one call. The row-group epilogue uses only legacy
    ## SSE 16-byte forms after vzeroupper (no VEX on any host class): row g of block k lives contiguously at pool/din
    ## byte offset 32*g + 16*k and maps to ct/pt bytes 16*g (+ 64 for
    ## block 1), so each half is load/add/load/xor/store with no gathers.
    var a = newAssembler(akX64)
    dynasm a:
      arch x64
      alias inp, rsi, rdx
      vmovdqu ymm0, [inp]
      vmovdqu ymm1, [inp + 32]
      vmovdqu ymm2, [inp + 64]
      vmovdqu ymm3, [inp + 96]
      vmovdqu ymm5, [glob("shuf39")]
      vmovdqu ymm6, [glob("shuf4e")]
      vmovdqu ymm7, [glob("shuf93")]
      vmovdqu ymm8, [glob("rot16")]
      vmovdqu ymm9, [glob("rot8")]
    emitChachaRounds2(a)
    dynasm a:
      arch x64
      alias poolp, rdi, rcx
      vmovdqu [poolp], ymm0
      vmovdqu [poolp + 32], ymm1
      vmovdqu [poolp + 64], ymm2
      vmovdqu [poolp + 96], ymm3
      vzeroupper()
    for g in 0 ..< 4:
      let o = g * 32
      let o16 = o + 16
      let p = g * 16
      let p64 = 64 + p
      dynasm a:
        arch x64
        alias inp, rsi, rdx
        alias poolp, rdi, rcx
        alias dstp, rdx, r8
        alias srcp, rcx, r9
        movdqu xmm0, [poolp + o]
        movdqu xmm1, [inp + o]
        paddd xmm0, xmm1
        movdqu xmm1, [srcp + p]
        pxor xmm0, xmm1
        movdqu [dstp + p], xmm0
        movdqu xmm0, [poolp + o16]
        movdqu xmm1, [inp + o16]
        paddd xmm0, xmm1
        movdqu xmm1, [srcp + p64]
        pxor xmm0, xmm1
        movdqu [dstp + p64], xmm0
    dynasm a:
      arch x64
      ret()
      global shuf39
      u8 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 0, 1, 2, 3,
        4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 0, 1, 2, 3
      global shuf4e
      u8 8, 9, 10, 11, 12, 13, 14, 15, 0, 1, 2, 3, 4, 5, 6, 7,
        8, 9, 10, 11, 12, 13, 14, 15, 0, 1, 2, 3, 4, 5, 6, 7
      global shuf93
      u8 12, 13, 14, 15, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11,
        12, 13, 14, 15, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11
      global rot16
      u8 2, 3, 0, 1, 6, 7, 4, 5, 10, 11, 8, 9, 14, 15, 12, 13,
        2, 3, 0, 1, 6, 7, 4, 5, 10, 11, 8, 9, 14, 15, 12, 13
      global rot8
      u8 3, 0, 1, 2, 7, 4, 5, 6, 11, 8, 9, 10, 15, 12, 13, 14,
        3, 0, 1, 2, 7, 4, 5, 6, 11, 8, 9, 10, 15, 12, 13, 14
    result = a.finalize()

  proc ensureChachaJit2() =
    if gChachaReady2.load(moAcquire):
      return
    withLock(gChachaLock):
      if gChachaReady2.load(moRelaxed):
        return
      gChachaBuf2 = assembleChachaRounds2()
      gChachaReady2.store(true, moRelease)

  proc chacha20Rounds2Jit*(outp: var array[32, uint32],
                           inp: array[32, uint32]) =
    ## Apply 20 rounds to two blocks at once (same contract as
    ## `simdRounds2`). Requires AVX2 + OS YMM support; check
    ## cpuHasAvx2() first.
    ensureChachaJit2()
    let f = cast[ChachaJitFn](gChachaBuf2.ptrAt(AssemblyOffset(0)))
    f(addr outp[0], unsafeAddr inp[0])

  var gChachaCryptBuf: ExecutableBuffer
  var gChachaCryptReady: Atomic[bool]

  proc ensureChachaCryptJit() =
    if gChachaCryptReady.load(moAcquire):
      return
    withLock(gChachaLock):
      if gChachaCryptReady.load(moRelaxed):
        return
      gChachaCryptBuf = assembleChachaCrypt2()
      gChachaCryptReady.store(true, moRelease)

  type ChachaCryptFn* = proc(poolp, inp, dstp, srcp: pointer) {.cdecl, gcsafe.}

  proc chacha20Crypt2Jit*(dst, src: BytePtr, pool: var array[32, uint32],
                          din: array[32, uint32]) =
    ## Rounds + add + xor + store for a block pair (same layout contract
    ## as `chacha20Rounds2Jit`; plaintext at `src`, ciphertext at `dst`).
    ## Requires AVX2 + OS YMM support; check cpuHasAvx2() first.
    ensureChachaCryptJit()
    let f = cast[ChachaCryptFn](gChachaCryptBuf.ptrAt(AssemblyOffset(0)))
    f(addr pool[0], unsafeAddr din[0], cast[pointer](dst),
      cast[pointer](src))

  proc emitChachaRounds4(a: var Assembler) =
    ## Ten double-rounds over two 2-block groups: A in ymm0..3 (temp ymm4),
    ## B in ymm8..11 (temp ymm12), shuffle tables shared in ymm5..7,
    ## rot16/rot8 byte-shuffle masks in ymm13/ymm14.
    ## Groups run back-to-back per double-round; the chains are independent
    ## so the out-of-order window overlaps them (~2x rounds ILP vs the
    ## 2-block kernel). Body is a mechanical rename of `emitChachaRounds2`
    ## (same verified VEX forms, no extracts/inserts).
    for _ in 0 ..< 10:
      dynasm a:
        arch x64
        # group A column round
        vpaddd ymm0, ymm0, ymm1
        vpxor ymm3, ymm3, ymm0
        vpshufb ymm3, ymm3, ymm13
        vpaddd ymm2, ymm2, ymm3
        vpxor ymm1, ymm1, ymm2
        vpslld ymm4, ymm1, 12
        vpsrld ymm1, ymm1, 20
        vpor ymm1, ymm1, ymm4
        vpaddd ymm0, ymm0, ymm1
        vpxor ymm3, ymm3, ymm0
        vpshufb ymm3, ymm3, ymm14
        vpaddd ymm2, ymm2, ymm3
        vpxor ymm1, ymm1, ymm2
        vpslld ymm4, ymm1, 7
        vpsrld ymm1, ymm1, 25
        vpor ymm1, ymm1, ymm4
        vpshufb ymm1, ymm1, ymm5
        vpshufb ymm2, ymm2, ymm6
        vpshufb ymm3, ymm3, ymm7
        # group B column round
        vpaddd ymm8, ymm8, ymm9
        vpxor ymm11, ymm11, ymm8
        vpshufb ymm11, ymm11, ymm13
        vpaddd ymm10, ymm10, ymm11
        vpxor ymm9, ymm9, ymm10
        vpslld ymm12, ymm9, 12
        vpsrld ymm9, ymm9, 20
        vpor ymm9, ymm9, ymm12
        vpaddd ymm8, ymm8, ymm9
        vpxor ymm11, ymm11, ymm8
        vpshufb ymm11, ymm11, ymm14
        vpaddd ymm10, ymm10, ymm11
        vpxor ymm9, ymm9, ymm10
        vpslld ymm12, ymm9, 7
        vpsrld ymm9, ymm9, 25
        vpor ymm9, ymm9, ymm12
        vpshufb ymm9, ymm9, ymm5
        vpshufb ymm10, ymm10, ymm6
        vpshufb ymm11, ymm11, ymm7
        # group A diagonal round
        vpaddd ymm0, ymm0, ymm1
        vpxor ymm3, ymm3, ymm0
        vpshufb ymm3, ymm3, ymm13
        vpaddd ymm2, ymm2, ymm3
        vpxor ymm1, ymm1, ymm2
        vpslld ymm4, ymm1, 12
        vpsrld ymm1, ymm1, 20
        vpor ymm1, ymm1, ymm4
        vpaddd ymm0, ymm0, ymm1
        vpxor ymm3, ymm3, ymm0
        vpshufb ymm3, ymm3, ymm14
        vpaddd ymm2, ymm2, ymm3
        vpxor ymm1, ymm1, ymm2
        vpslld ymm4, ymm1, 7
        vpsrld ymm1, ymm1, 25
        vpor ymm1, ymm1, ymm4
        vpshufb ymm1, ymm1, ymm7
        vpshufb ymm2, ymm2, ymm6
        vpshufb ymm3, ymm3, ymm5
        # group B diagonal round
        vpaddd ymm8, ymm8, ymm9
        vpxor ymm11, ymm11, ymm8
        vpshufb ymm11, ymm11, ymm13
        vpaddd ymm10, ymm10, ymm11
        vpxor ymm9, ymm9, ymm10
        vpslld ymm12, ymm9, 12
        vpsrld ymm9, ymm9, 20
        vpor ymm9, ymm9, ymm12
        vpaddd ymm8, ymm8, ymm9
        vpxor ymm11, ymm11, ymm8
        vpshufb ymm11, ymm11, ymm14
        vpaddd ymm10, ymm10, ymm11
        vpxor ymm9, ymm9, ymm10
        vpslld ymm12, ymm9, 7
        vpsrld ymm9, ymm9, 25
        vpor ymm9, ymm9, ymm12
        vpshufb ymm9, ymm9, ymm7
        vpshufb ymm10, ymm10, ymm6
        vpshufb ymm11, ymm11, ymm5

  proc assembleChachaRounds4(): ExecutableBuffer =
    ## 4-block AVX2 rounds: two pairs in parallel (group A blocks 0,1 in
    ## ymm0..3; group B blocks 2,3 in ymm8..11). Layout per pair matches
    ## `simdRounds2`: word w of pair-block k at
    ## [(w shr 2) shl 3 + (w and 3) + 4*(k and 1)], pair 1 32 words later.
    var a = newAssembler(akX64)
    dynasm a:
      arch x64
      alias inp, rsi, rdx
      vmovdqu ymm0, [inp]
      vmovdqu ymm1, [inp + 32]
      vmovdqu ymm2, [inp + 64]
      vmovdqu ymm3, [inp + 96]
      vmovdqu ymm8, [inp + 128]
      vmovdqu ymm9, [inp + 160]
      vmovdqu ymm10, [inp + 192]
      vmovdqu ymm11, [inp + 224]
      vmovdqu ymm5, [glob("shuf39")]
      vmovdqu ymm6, [glob("shuf4e")]
      vmovdqu ymm7, [glob("shuf93")]
      vmovdqu ymm13, [glob("rot16")]
      vmovdqu ymm14, [glob("rot8")]
    emitChachaRounds4(a)
    dynasm a:
      arch x64
      alias outp, rdi, rcx
      vmovdqu [outp], ymm0
      vmovdqu [outp + 32], ymm1
      vmovdqu [outp + 64], ymm2
      vmovdqu [outp + 96], ymm3
      vmovdqu [outp + 128], ymm8
      vmovdqu [outp + 160], ymm9
      vmovdqu [outp + 192], ymm10
      vmovdqu [outp + 224], ymm11
      vzeroupper()
      ret()
      global shuf39
      u8 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 0, 1, 2, 3,
        4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 0, 1, 2, 3
      global shuf4e
      u8 8, 9, 10, 11, 12, 13, 14, 15, 0, 1, 2, 3, 4, 5, 6, 7,
        8, 9, 10, 11, 12, 13, 14, 15, 0, 1, 2, 3, 4, 5, 6, 7
      global shuf93
      u8 12, 13, 14, 15, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11,
        12, 13, 14, 15, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11
      global rot16
      u8 2, 3, 0, 1, 6, 7, 4, 5, 10, 11, 8, 9, 14, 15, 12, 13,
        2, 3, 0, 1, 6, 7, 4, 5, 10, 11, 8, 9, 14, 15, 12, 13
      global rot8
      u8 3, 0, 1, 2, 7, 4, 5, 6, 11, 8, 9, 10, 15, 12, 13, 14,
        3, 0, 1, 2, 7, 4, 5, 6, 11, 8, 9, 10, 15, 12, 13, 14
    result = a.finalize()

  proc assembleChachaCrypt4(): ExecutableBuffer =
    ## Fused 4-block crypt: rounds over the interleaved input at [inp],
    ## pool stored to [poolp], then (pool + input) xor plaintext stored to
    ## [dstp], all in one call. Same row-group SSE epilogue shape as the
    ## 2-block kernel (uniform regs via the pool round-trip), extended to
    ## both pairs. `din` is passed by pointer (256 B by-value copies would
    ## cost an extra full pass over the input per quad).
    var a = newAssembler(akX64)
    dynasm a:
      arch x64
      alias inp, rcx, r9
      vmovdqu ymm0, [inp]
      vmovdqu ymm1, [inp + 32]
      vmovdqu ymm2, [inp + 64]
      vmovdqu ymm3, [inp + 96]
      vmovdqu ymm8, [inp + 128]
      vmovdqu ymm9, [inp + 160]
      vmovdqu ymm10, [inp + 192]
      vmovdqu ymm11, [inp + 224]
      vmovdqu ymm5, [glob("shuf39")]
      vmovdqu ymm6, [glob("shuf4e")]
      vmovdqu ymm7, [glob("shuf93")]
      vmovdqu ymm13, [glob("rot16")]
      vmovdqu ymm14, [glob("rot8")]
    emitChachaRounds4(a)
    dynasm a:
      arch x64
      alias poolp, rdx, r8
      vmovdqu [poolp], ymm0
      vmovdqu [poolp + 32], ymm1
      vmovdqu [poolp + 64], ymm2
      vmovdqu [poolp + 96], ymm3
      vmovdqu [poolp + 128], ymm8
      vmovdqu [poolp + 160], ymm9
      vmovdqu [poolp + 192], ymm10
      vmovdqu [poolp + 224], ymm11
    # Keystream add pass (uniform regs via the pool round-trip), then one
    # vzeroupper before the SSE xor/store pass.
    for p in 0 ..< 2:
      let b = p * 128
      for g in 0 ..< 4:
        let o = b + g * 32
        dynasm a:
          arch x64
          alias poolp, rdx, r8
          alias inp, rcx, r9
          vmovdqu ymm0, [poolp + o]
          vmovdqu ymm1, [inp + o]
          vpaddd ymm0, ymm0, ymm1
          vmovdqu [poolp + o], ymm0
    dynasm a:
      arch x64
      vzeroupper()
    for p in 0 ..< 2:
      let b = p * 128
      for g in 0 ..< 4:
        let o = b + g * 32
        let o16 = o + 16
        let q = b + g * 16
        let q64 = 64 + q
        dynasm a:
          arch x64
          alias dstp, rdi, rcx
          alias srcp, rsi, rdx
          alias poolp, rdx, r8
          movdqu xmm0, [poolp + o]
          movdqu xmm1, [srcp + q]
          pxor xmm0, xmm1
          movdqu [dstp + q], xmm0
          movdqu xmm0, [poolp + o16]
          movdqu xmm1, [srcp + q64]
          pxor xmm0, xmm1
          movdqu [dstp + q64], xmm0
    dynasm a:
      arch x64
      ret()
      global shuf39
      u8 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 0, 1, 2, 3,
        4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 0, 1, 2, 3
      global shuf4e
      u8 8, 9, 10, 11, 12, 13, 14, 15, 0, 1, 2, 3, 4, 5, 6, 7,
        8, 9, 10, 11, 12, 13, 14, 15, 0, 1, 2, 3, 4, 5, 6, 7
      global shuf93
      u8 12, 13, 14, 15, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11,
        12, 13, 14, 15, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11
      global rot16
      u8 2, 3, 0, 1, 6, 7, 4, 5, 10, 11, 8, 9, 14, 15, 12, 13,
        2, 3, 0, 1, 6, 7, 4, 5, 10, 11, 8, 9, 14, 15, 12, 13
      global rot8
      u8 3, 0, 1, 2, 7, 4, 5, 6, 11, 8, 9, 10, 15, 12, 13, 14,
        3, 0, 1, 2, 7, 4, 5, 6, 11, 8, 9, 10, 15, 12, 13, 14
    result = a.finalize()

  var gChachaBuf4: ExecutableBuffer
  var gChachaReady4: Atomic[bool]
  var gChachaCrypt4Buf: ExecutableBuffer
  var gChachaCrypt4Ready: Atomic[bool]

  proc ensureChachaJit4() =
    if gChachaReady4.load(moAcquire):
      return
    withLock(gChachaLock):
      if gChachaReady4.load(moRelaxed):
        return
      gChachaBuf4 = assembleChachaRounds4()
      gChachaReady4.store(true, moRelease)

  proc ensureChachaCrypt4Jit() =
    if gChachaCrypt4Ready.load(moAcquire):
      return
    withLock(gChachaLock):
      if gChachaCrypt4Ready.load(moRelaxed):
        return
      gChachaCrypt4Buf = assembleChachaCrypt4()
      gChachaCrypt4Ready.store(true, moRelease)

  proc chacha20Rounds4Jit*(pool: var array[64, uint32],
                           din: array[64, uint32]) =
    ## Apply 20 rounds to four blocks at once (two-pair layout, pair 1
    ## 32 words after pair 0). Requires AVX2 + OS YMM support; check
    ## cpuHasAvx2() first.
    ensureChachaJit4()
    let f = cast[ChachaJitFn](gChachaBuf4.ptrAt(AssemblyOffset(0)))
    f(addr pool[0], unsafeAddr din[0])

  type ChachaCrypt4Fn* = proc(dstp, srcp, poolp, inp: pointer) {.cdecl, gcsafe.}

  proc chacha20Crypt4Jit*(dst, src: BytePtr, pool: var array[64, uint32],
                          din: BytePtr) =
    ## Rounds + add + xor + store for a block quad (two-pair layout, pair 1
    ## 128 bytes after pair 0; blocks land contiguously, 64 bytes each).
    ## `din` is a pointer to avoid a 256 B by-value copy per quad.
    ## Requires AVX2 + OS YMM support; check cpuHasAvx2() first.
    ensureChachaCrypt4Jit()
    let f = cast[ChachaCrypt4Fn](gChachaCrypt4Buf.ptrAt(AssemblyOffset(0)))
    f(cast[pointer](dst), cast[pointer](src), addr pool[0],
      cast[pointer](din))

  # -------------------------------------------------------------------------
  # Vertical 8-block kernel: one 32-bit word of 8 consecutive blocks per ymm
  # lane (8 independent streams), so the QR has no lane shuffles at all. The
  # 16 state words live in ymm0-13; words 14/15 are spilled to the stack and
  # ymm14/ymm15 are the spilled-word holder and rotate temp. rot16/rot8 are
  # single vpshufb byte shuffles (masks on the stack), rot12/rot7 shift+or.
  # Best on Zen 3+ (full-rate 128-bit lanes) and the route to OpenSSL-class
  # throughput (~3.5 GB/s vs ~2.3 for the horizontal kernels).
  # -------------------------------------------------------------------------

  proc chachaMaskMem(off: int): Operand =
    memOp(MemOp(hasBase: true, base: rsp, hasIndex: false, scale: 1,
                disp: int64(off), hasDisp: true))

  proc chachaVertQR(a: var Assembler, ra, rb, rc, rd, tmp: Register,
                     m16, m8: Operand) =
    dynasmVexArith(a, "vpaddd", regOp(ra), regOp(ra), regOp(rb), true)
    dynasmVexArith(a, "vpxor", regOp(rd), regOp(rd), regOp(ra), true)
    dynasmVexShufb(a, regOp(rd), regOp(rd), m16, true)
    dynasmVexArith(a, "vpaddd", regOp(rc), regOp(rc), regOp(rd), true)
    dynasmVexArith(a, "vpxor", regOp(rb), regOp(rb), regOp(rc), true)
    dynasmVexShift(a, "vpslld", regOp(tmp), regOp(rb), 12)
    dynasmVexShift(a, "vpsrld", regOp(rb), regOp(rb), 20)
    dynasmVexArith(a, "vpor", regOp(rb), regOp(rb), regOp(tmp), true)
    dynasmVexArith(a, "vpaddd", regOp(ra), regOp(ra), regOp(rb), true)
    dynasmVexArith(a, "vpxor", regOp(rd), regOp(rd), regOp(ra), true)
    dynasmVexShufb(a, regOp(rd), regOp(rd), m8, true)
    dynasmVexArith(a, "vpaddd", regOp(rc), regOp(rc), regOp(rd), true)
    dynasmVexArith(a, "vpxor", regOp(rb), regOp(rb), regOp(rc), true)
    dynasmVexShift(a, "vpslld", regOp(tmp), regOp(rb), 7)
    dynasmVexShift(a, "vpsrld", regOp(rb), regOp(rb), 25)
    dynasmVexArith(a, "vpor", regOp(rb), regOp(rb), regOp(tmp), true)

  proc chachaTranspose8(a: var Assembler) =
    ## 8x8 dword transpose: inputs ymm0..7 (8 streams) -> columns in ymm8..15
    ## (column j = stream j's 8 words).
    dynasm a:
      arch x64
      vpunpckldq ymm8, ymm0, ymm1
      vpunpckhdq ymm9, ymm0, ymm1
      vpunpckldq ymm10, ymm2, ymm3
      vpunpckhdq ymm11, ymm2, ymm3
      vpunpckldq ymm12, ymm4, ymm5
      vpunpckhdq ymm13, ymm4, ymm5
      vpunpckldq ymm14, ymm6, ymm7
      vpunpckhdq ymm15, ymm6, ymm7
      vpunpcklqdq ymm0, ymm8, ymm10
      vpunpckhqdq ymm1, ymm8, ymm10
      vpunpcklqdq ymm2, ymm9, ymm11
      vpunpckhqdq ymm3, ymm9, ymm11
      vpunpcklqdq ymm4, ymm12, ymm14
      vpunpckhqdq ymm5, ymm12, ymm14
      vpunpcklqdq ymm6, ymm13, ymm15
      vpunpckhqdq ymm7, ymm13, ymm15
      vperm2i128 ymm8, ymm0, ymm4, 0x20
      vperm2i128 ymm9, ymm1, ymm5, 0x20
      vperm2i128 ymm10, ymm2, ymm6, 0x20
      vperm2i128 ymm11, ymm3, ymm7, 0x20
      vperm2i128 ymm12, ymm0, ymm4, 0x31
      vperm2i128 ymm13, ymm1, ymm5, 0x31
      vperm2i128 ymm14, ymm2, ymm6, 0x31
      vperm2i128 ymm15, ymm3, ymm7, 0x31

  proc assembleChachaCrypt8(): ExecutableBuffer =
    ## Vertical 8-block crypt. state = 16 words x 8 dwords (512 B): word w of
    ## block b at state[(w*8 + b)*4]; built by the caller (broadcast key/const/
    ## nonce, per-lane counters in words 12/13). XORs plaintext at src and
    ## stores 8 contiguous 64 B blocks at dst.
    var a = newAssembler(akX64)
    dynasm a:
      arch x64
      push rbx
      push r12
      push r13
      push r14
      sub rsp, 384
      alias dstp, rdi, rcx
      alias srcp, rsi, rdx
      alias statep, rdx, r8
      mov r12, statep
      mov r13, dstp
      mov r14, srcp
      # rot16/rot8 masks to the stack
      vmovdqu ymm0, [glob("rot16")]
      vmovdqu [rsp + 64], ymm0
      vmovdqu ymm0, [glob("rot8")]
      vmovdqu [rsp + 96], ymm0
      # state words 0-13 -> ymm0-13
      vmovdqu ymm0, [r12]
      vmovdqu ymm1, [r12 + 32]
      vmovdqu ymm2, [r12 + 64]
      vmovdqu ymm3, [r12 + 96]
      vmovdqu ymm4, [r12 + 128]
      vmovdqu ymm5, [r12 + 160]
      vmovdqu ymm6, [r12 + 192]
      vmovdqu ymm7, [r12 + 224]
      vmovdqu ymm8, [r12 + 256]
      vmovdqu ymm9, [r12 + 288]
      vmovdqu ymm10, [r12 + 320]
      vmovdqu ymm11, [r12 + 352]
      vmovdqu ymm12, [r12 + 384]
      vmovdqu ymm13, [r12 + 416]
      # words 14,15 -> spill slots
      vmovdqu ymm14, [r12 + 448]
      vmovdqu [rsp + 0], ymm14
      vmovdqu ymm14, [r12 + 480]
      vmovdqu [rsp + 32], ymm14
    let m16 = chachaMaskMem(64)
    let m8 = chachaMaskMem(96)
    for _ in 0 ..< 10:
      chachaVertQR(a, ymm0, ymm4, ymm8, ymm12, ymm15, m16, m8)
      chachaVertQR(a, ymm1, ymm5, ymm9, ymm13, ymm15, m16, m8)
      dynasm a:
        arch x64
        vmovdqu ymm14, [rsp + 0]
      chachaVertQR(a, ymm2, ymm6, ymm10, ymm14, ymm15, m16, m8)
      dynasm a:
        arch x64
        vmovdqu [rsp + 0], ymm14
        vmovdqu ymm14, [rsp + 32]
      chachaVertQR(a, ymm3, ymm7, ymm11, ymm14, ymm15, m16, m8)
      dynasm a:
        arch x64
        vmovdqu [rsp + 32], ymm14
        vmovdqu ymm14, [rsp + 32]
      chachaVertQR(a, ymm0, ymm5, ymm10, ymm14, ymm15, m16, m8)
      dynasm a:
        arch x64
        vmovdqu [rsp + 32], ymm14
      chachaVertQR(a, ymm1, ymm6, ymm11, ymm12, ymm15, m16, m8)
      chachaVertQR(a, ymm2, ymm7, ymm8, ymm13, ymm15, m16, m8)
      dynasm a:
        arch x64
        vmovdqu ymm14, [rsp + 0]
      chachaVertQR(a, ymm3, ymm4, ymm9, ymm14, ymm15, m16, m8)
      dynasm a:
        arch x64
        vmovdqu [rsp + 0], ymm14
    dynasm a:
      arch x64
      # feed-forward: add the original state words
      vpaddd ymm0, ymm0, [r12]
      vpaddd ymm1, ymm1, [r12 + 32]
      vpaddd ymm2, ymm2, [r12 + 64]
      vpaddd ymm3, ymm3, [r12 + 96]
      vpaddd ymm4, ymm4, [r12 + 128]
      vpaddd ymm5, ymm5, [r12 + 160]
      vpaddd ymm6, ymm6, [r12 + 192]
      vpaddd ymm7, ymm7, [r12 + 224]
      vpaddd ymm8, ymm8, [r12 + 256]
      vpaddd ymm9, ymm9, [r12 + 288]
      vpaddd ymm10, ymm10, [r12 + 320]
      vpaddd ymm11, ymm11, [r12 + 352]
      vpaddd ymm12, ymm12, [r12 + 384]
      vpaddd ymm13, ymm13, [r12 + 416]
      vmovdqu ymm14, [rsp + 0]
      vpaddd ymm14, ymm14, [r12 + 448]
      vmovdqu ymm15, [rsp + 32]
      vpaddd ymm15, ymm15, [r12 + 480]
      # park words 8-15 so ymm8-15 are free as transpose temps/scatter
      vmovdqu [rsp + 128], ymm8
      vmovdqu [rsp + 160], ymm9
      vmovdqu [rsp + 192], ymm10
      vmovdqu [rsp + 224], ymm11
      vmovdqu [rsp + 256], ymm12
      vmovdqu [rsp + 288], ymm13
      vmovdqu [rsp + 320], ymm14
      vmovdqu [rsp + 352], ymm15
    chachaTranspose8(a)          # words 0-7 -> block halves (ymm8-15)
    dynasm a:
      arch x64
      vpxor ymm8, ymm8, [r14 + 0]
      vmovdqu [r13 + 0], ymm8
      vpxor ymm9, ymm9, [r14 + 64]
      vmovdqu [r13 + 64], ymm9
      vpxor ymm10, ymm10, [r14 + 128]
      vmovdqu [r13 + 128], ymm10
      vpxor ymm11, ymm11, [r14 + 192]
      vmovdqu [r13 + 192], ymm11
      vpxor ymm12, ymm12, [r14 + 256]
      vmovdqu [r13 + 256], ymm12
      vpxor ymm13, ymm13, [r14 + 320]
      vmovdqu [r13 + 320], ymm13
      vpxor ymm14, ymm14, [r14 + 384]
      vmovdqu [r13 + 384], ymm14
      vpxor ymm15, ymm15, [r14 + 448]
      vmovdqu [r13 + 448], ymm15
      # reload words 8-15, transpose, xor+store the second half
      vmovdqu ymm0, [rsp + 128]
      vmovdqu ymm1, [rsp + 160]
      vmovdqu ymm2, [rsp + 192]
      vmovdqu ymm3, [rsp + 224]
      vmovdqu ymm4, [rsp + 256]
      vmovdqu ymm5, [rsp + 288]
      vmovdqu ymm6, [rsp + 320]
      vmovdqu ymm7, [rsp + 352]
    chachaTranspose8(a)
    dynasm a:
      arch x64
      vpxor ymm8, ymm8, [r14 + 32]
      vmovdqu [r13 + 32], ymm8
      vpxor ymm9, ymm9, [r14 + 96]
      vmovdqu [r13 + 96], ymm9
      vpxor ymm10, ymm10, [r14 + 160]
      vmovdqu [r13 + 160], ymm10
      vpxor ymm11, ymm11, [r14 + 224]
      vmovdqu [r13 + 224], ymm11
      vpxor ymm12, ymm12, [r14 + 288]
      vmovdqu [r13 + 288], ymm12
      vpxor ymm13, ymm13, [r14 + 352]
      vmovdqu [r13 + 352], ymm13
      vpxor ymm14, ymm14, [r14 + 416]
      vmovdqu [r13 + 416], ymm14
      vpxor ymm15, ymm15, [r14 + 480]
      vmovdqu [r13 + 480], ymm15
      vzeroupper()
      add rsp, 384
      pop r14
      pop r13
      pop r12
      pop rbx
      ret()
      global rot16
      u8 2, 3, 0, 1, 6, 7, 4, 5, 10, 11, 8, 9, 14, 15, 12, 13,
        2, 3, 0, 1, 6, 7, 4, 5, 10, 11, 8, 9, 14, 15, 12, 13
      global rot8
      u8 3, 0, 1, 2, 7, 4, 5, 6, 11, 8, 9, 10, 15, 12, 13, 14,
        3, 0, 1, 2, 7, 4, 5, 6, 11, 8, 9, 10, 15, 12, 13, 14
    result = a.finalize()

  var gChachaCrypt8Buf: ExecutableBuffer
  var gChachaCrypt8Ready: Atomic[bool]

  proc ensureChachaCrypt8Jit() =
    if gChachaCrypt8Ready.load(moAcquire):
      return
    withLock(gChachaLock):
      if gChachaCrypt8Ready.load(moRelaxed):
        return
      gChachaCrypt8Buf = assembleChachaCrypt8()
      gChachaCrypt8Ready.store(true, moRelease)

  type ChachaCrypt8Fn* = proc(dstp, srcp, statep: pointer) {.cdecl, gcsafe.}

  proc chacha20Crypt8Jit*(dst, src: BytePtr, state: pointer) =
    ## Vertical 8-block crypt: rounds + feed-forward + transpose + plaintext
    ## xor + store for 8 consecutive blocks (state built by the caller).
    ## Requires AVX2 + OS YMM support; check cpuHasAvx2() first.
    ensureChachaCrypt8Jit()
    let f = cast[ChachaCrypt8Fn](gChachaCrypt8Buf.ptrAt(AssemblyOffset(0)))
    f(cast[pointer](dst), cast[pointer](src), state)

proc ensureChachaJit() =
  if gChachaReady.load(moAcquire):
    return
  withLock(gChachaLock):
    if gChachaReady.load(moRelaxed):
      return
    gChachaBuf = assembleChachaRounds()
    gChachaReady.store(true, moRelease)

proc chachaJitAvailable*(): bool =
  try:
    ensureChachaJit()
  except CatchableError:
    return false
  true

proc chacha20RoundsJit*(outp: var array[16, uint32],
                        inp: array[16, uint32]) =
  ## Apply 20 rounds of ChaCha20 to one block (same contract as
  ## `simdRounds` / `chacha20RoundsScalar`).
  ensureChachaJit()
  let f = cast[ChachaJitFn](gChachaBuf.ptrAt(AssemblyOffset(0)))
  f(addr outp[0], unsafeAddr inp[0])
