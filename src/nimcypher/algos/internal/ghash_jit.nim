# PCLMULQDQ-accelerated GHASH via runtime-assembled dynasm JIT
# (amd64; arm64 via PMULL/PMULL2, gated on cpuHasArmPmull).
#
# Same single-block BearSSL `ghash_pclmul` fold as `ghash_simd.nim`, but
# the machine code is generated at startup/first-use by dynasm instead
# of C-compiler intrinsics: no `nimsimd`, no whole-binary `-mpclmul`
# / `-mssse3` passC flags. The scalar `ghashFoldScalar` in `../gcm`
# stays the reference; differential coverage lives in the test suite.
#
# Buffer lifetime: assemble-once, process-lifetime (never destroyed),
# published with release/acquire so worker threads see it. Lazy so
# non-GCM users pay nothing.
#
# This file is dual-licensed under BSD-2-Clause OR CC0-1.0.

when not defined(amd64) and not defined(arm64):
  {.error: "ghash_jit requires amd64 or arm64.".}

import ../common
import dynasm
import std/locks
import std/atomics
when defined(arm64):
  # PMULL gate for the ARM backend (x86 has no CPU gate, only the
  # assembly check; ARM follows the hwcap-first house policy).
  import ./cpu_jit
when defined(amd64):
  # VAES bulk gate for the YMM 16-block kernel.
  import ./cpu_jit

const
  ghashPowSlots* = 16        ## powers array: 8 byte-swapped + 8 folded
  ghashPowFoldBase* = 8 * 16 ## byte offset of the folded forms

type GhashFoldFn* = proc(acc, h, src: pointer) {.cdecl, gcsafe.}

proc buildGhashPowers*(pow: var array[ghashPowSlots, array[16, byte]],
                       raw: array[8, array[16, byte]]) =
  ## Fill the aggregated kernel's power table from the raw powers
  ## H^1..H^8 (computed by the caller with the reference fold): slots
  ## 0..7 hold the byte-swapped powers, slots 8..15 their Karatsuba
  ## folds (`X xor pshufd(X, 0x0E)`). Both were recomputed per pair per
  ## call before; that shuffle/xor chain sat on the critical path of
  ## every PCLMUL and dominated the fused AES+GHASH kernel.
  for i in 0 ..< 8:
    for j in 0 ..< 16:
      pow[i][j] = raw[i][15 - j]
    for j in 0 ..< 8:
      pow[8 + i][j] = pow[i][j] xor pow[i][j + 8]
      pow[8 + i][j + 8] = pow[i][j + 8] xor pow[i][j]

# Register plan (all low XMM, no REX needed):
#   xmm7 bswapIdx (pool, live throughout)   xmm0 yw / scratch
#   xmm1 hw -> t3                            xmm2 hx
#   xmm3 aw                                  xmm4 ax -> t2
#   xmm5 t0                                  xmm6 t1
when defined(amd64):
  proc assembleGhashFold(): ExecutableBuffer =
    var a = newAssembler(akX64)
    dynasm a:
      arch x64
      alias accp, rdi, rcx
      alias hp, rsi, rdx
      alias srcp, rdx, r8
      movdqu xmm7, [glob("bswapidx")]
      # yw = bswap(acc)
      movdqu xmm0, [accp]
      pshufb xmm0, xmm7
      # hw = bswap(h); hx = hw xor shufd(hw, 0x0E)
      movdqu xmm1, [hp]
      pshufb xmm1, xmm7
      movdqu xmm2, xmm1
      pshufd xmm3, xmm1, 0x0E
      pxor xmm2, xmm3
      # aw = bswap(src) xor yw; ax = aw xor shufd(aw, 0x0E)
      movdqu xmm3, [srcp]
      pshufb xmm3, xmm7
      pxor xmm3, xmm0
      movdqu xmm4, xmm3
      pshufd xmm0, xmm3, 0x0E
      pxor xmm4, xmm0
      # Karatsuba: t1 = aw*I*hw (0x11), t3 = aw*I*hw (0x00),
      # t2 = ax*hx (0x00) xor t1 xor t3, t0 = shufd(t1)
      movdqu xmm6, xmm3
      pclmulqdq xmm6, xmm1, 0x11
      pclmulqdq xmm1, xmm3, 0x00
      pclmulqdq xmm4, xmm2, 0x00
      pxor xmm4, xmm6
      pxor xmm4, xmm1
      pshufd xmm5, xmm6, 0x0E
      pshufd xmm0, xmm4, 0x0E
      pxor xmm6, xmm0
      pshufd xmm0, xmm1, 0x0E
      pxor xmm4, xmm0
      # sl256 by 1 (t0..t3 = xmm5, xmm6, xmm4, xmm1)
      psllq xmm5, 1
      movdqu xmm0, xmm6
      psrlq xmm0, 63
      por xmm5, xmm0
      psllq xmm6, 1
      movdqu xmm0, xmm4
      psrlq xmm0, 63
      por xmm6, xmm0
      psllq xmm4, 1
      movdqu xmm0, xmm1
      psrlq xmm0, 63
      por xmm4, xmm0
      psllq xmm1, 1
      # reduce; result in xmm5..xmm6 (x0..x1)
      movdqu xmm0, xmm1
      psrlq xmm0, 1
      pxor xmm6, xmm0
      movdqu xmm0, xmm1
      psrlq xmm0, 2
      pxor xmm6, xmm0
      movdqu xmm0, xmm1
      psrlq xmm0, 7
      pxor xmm6, xmm0
      pxor xmm6, xmm1
      movdqu xmm0, xmm1
      psllq xmm0, 63
      pxor xmm4, xmm0
      movdqu xmm0, xmm1
      psllq xmm0, 62
      pxor xmm4, xmm0
      movdqu xmm0, xmm1
      psllq xmm0, 57
      pxor xmm4, xmm0
      pxor xmm5, xmm4
      movdqu xmm0, xmm4
      psrlq xmm0, 1
      pxor xmm5, xmm0
      movdqu xmm0, xmm4
      psrlq xmm0, 2
      pxor xmm5, xmm0
      movdqu xmm0, xmm4
      psrlq xmm0, 7
      pxor xmm5, xmm0
      movdqu xmm0, xmm4
      psllq xmm0, 63
      pxor xmm6, xmm0
      movdqu xmm0, xmm4
      psllq xmm0, 62
      pxor xmm6, xmm0
      movdqu xmm0, xmm4
      psllq xmm0, 57
      pxor xmm6, xmm0
      # yw = bswap(unpacklo(t1, t0)); store
      punpcklqdq xmm6, xmm5
      pshufb xmm6, xmm7
      movdqu [accp], xmm6
      ret()
      global bswapidx
      u8 15, 14, 13, 12, 11, 10, 9, 8, 7, 6, 5, 4, 3, 2, 1, 0
    result = a.finalize()

  # Register plan for the 8-block aggregated kernel (needs REX for
  # xmm8..xmm15, all supported by the emitter):
  #   xmm15 bswapIdx (pool)          xmm0 aw / scratch
  #   xmm1 ax -> t2                   xmm2 bw
  #   xmm3 bx                         xmm8 shufd tmp
  #   xmm4 t_hi -> t1                 xmm5 t_lo -> t3
  #   xmm7 t0                         xmm11..14 ACC0..3 (unreduced sum)
  proc emitGhashAgg8*(a: var Assembler) =
    ## Fold 8 blocks at [srcp] into [accp] with one reduction (see
    ## `assembleGhashAgg8`). Caller declares the `accp`/`powp`/`srcp`
    ## aliases; loads the bswap table from `[glob("bswapidx")]` (caller
    ## emits that pool before finalizing). Uses xmm0-8, xmm11-15.
    ##
    ## `powp` points at 16 slots (`ghashPowSlots`): [0..7] are the
    ## byte-swapped powers P1..P8, [8..15] their Karatsuba folds. Both
    ## are precomputed by `buildGhashPowers`; recomputing them per pair
    ## (bswap + shuffle + xor on the critical path of each PCLMUL) was
    ## what serialised the fused AES+GHASH kernel.
    dynasm a:
      arch x64
      alias accp, rdi, rcx
      alias powp, rsi, rdx
      alias srcp, rdx, r8
      movdqu xmm15, [glob("bswapidx")]
      pxor xmm11, xmm11
      pxor xmm12, xmm12
      pxor xmm13, xmm13
      pxor xmm14, xmm14
    # 9 pairs: acc*P8, X1*P8, X2*P7, .., X8*P1. P_i lives at
    # powp + (i-1)*16. Products accumulate unreduced; shift+reduce run
    # once below (both are XOR-linear, so this equals 8 serial folds).
    for k in 0 ..< 9:
      let powIdx = if k == 0: 7 else: 8 - k
      let powOff = powIdx * 16
      let powFoldOff = ghashPowFoldBase + powIdx * 16
      if k == 0:
        dynasm a:
          arch x64
          alias accp, rdi, rcx
          movdqu xmm0, [accp]
      else:
        let srcOff = (k - 1) * 16
        dynasm a:
          arch x64
          alias srcp, rdx, r8
          movdqu xmm0, [srcp + srcOff]
      dynasm a:
        arch x64
        alias powp, rsi, rdx
        pshufb xmm0, xmm15
        movdqu xmm2, [powp + powOff]         # already byte-swapped
        movdqu xmm1, xmm0
        pshufd xmm8, xmm0, 0x0E
        pxor xmm1, xmm8
        movdqu xmm3, [powp + powFoldOff]     # already folded
        movdqu xmm4, xmm0
        pclmulqdq xmm4, xmm2, 0x11
        movdqu xmm5, xmm0
        pclmulqdq xmm5, xmm2, 0x00
        pclmulqdq xmm1, xmm3, 0x00
        pxor xmm1, xmm4
        pxor xmm1, xmm5
        pshufd xmm7, xmm4, 0x0E
        pshufd xmm8, xmm1, 0x0E
        pxor xmm4, xmm8
        pshufd xmm8, xmm5, 0x0E
        pxor xmm1, xmm8
        pxor xmm11, xmm7
        pxor xmm12, xmm4
        pxor xmm13, xmm1
        pxor xmm14, xmm5
    dynasm a:
      arch x64
      alias accp, rdi, rcx
      # sl256 by 1 over (t0..t3 = xmm11..xmm14)
      psllq xmm11, 1
      movdqu xmm0, xmm12
      psrlq xmm0, 63
      por xmm11, xmm0
      psllq xmm12, 1
      movdqu xmm0, xmm13
      psrlq xmm0, 63
      por xmm12, xmm0
      psllq xmm13, 1
      movdqu xmm0, xmm14
      psrlq xmm0, 63
      por xmm13, xmm0
      psllq xmm14, 1
      # reduce; result in xmm11..xmm12
      movdqu xmm0, xmm14
      psrlq xmm0, 1
      pxor xmm12, xmm0
      movdqu xmm0, xmm14
      psrlq xmm0, 2
      pxor xmm12, xmm0
      movdqu xmm0, xmm14
      psrlq xmm0, 7
      pxor xmm12, xmm0
      pxor xmm12, xmm14
      movdqu xmm0, xmm14
      psllq xmm0, 63
      pxor xmm13, xmm0
      movdqu xmm0, xmm14
      psllq xmm0, 62
      pxor xmm13, xmm0
      movdqu xmm0, xmm14
      psllq xmm0, 57
      pxor xmm13, xmm0
      pxor xmm11, xmm13
      movdqu xmm0, xmm13
      psrlq xmm0, 1
      pxor xmm11, xmm0
      movdqu xmm0, xmm13
      psrlq xmm0, 2
      pxor xmm11, xmm0
      movdqu xmm0, xmm13
      psrlq xmm0, 7
      pxor xmm11, xmm0
      movdqu xmm0, xmm13
      psllq xmm0, 63
      pxor xmm12, xmm0
      movdqu xmm0, xmm13
      psllq xmm0, 62
      pxor xmm12, xmm0
      movdqu xmm0, xmm13
      psllq xmm0, 57
      pxor xmm12, xmm0
      punpcklqdq xmm12, xmm11
      pshufb xmm12, xmm15
      movdqu [accp], xmm12

  proc assembleGhashAgg8(): ExecutableBuffer =
    var a = newAssembler(akX64)
    emitGhashAgg8(a)
    dynasm a:
      arch x64
      ret()
      global bswapidx
      u8 15, 14, 13, 12, 11, 10, 9, 8, 7, 6, 5, 4, 3, 2, 1, 0
    result = a.finalize()

  const
    ghashPowSlotsYmm* = 32 ## YMM powers: [0..15] bswapped P1..P16,
      ## [16..31] Karatsuba folds
    ghashPowYFoldBase* = 16 * 16 ## byte offset of the YMM folds

  proc buildGhashPowers16*(pow: var array[ghashPowSlotsYmm, array[16, byte]],
      raw: array[16, array[16, byte]]) =
    ## Fill the YMM aggregated kernel's power table from the raw powers
    ## H^1..H^16 (computed by the caller with the reference fold).
    ## Pair k (0..7) of the emitter loads slots (2k, 2k+1) as one
    ## 32-byte lane pair, so slot 2k holds P_{16-2k} (descending):
    ## slots 0..15 are the byte-swapped powers, 16..31 their Karatsuba
    ## folds. (The XMM table is ascending with descending indexing;
    ## here the order is baked in so the emitter stays a flat loop.)
    for i in 0 ..< 16:
      for j in 0 ..< 16:
        pow[i][j] = raw[15 - i][15 - j]
      for j in 0 ..< 8:
        pow[16 + i][j] = pow[i][j] xor pow[i][j + 8]
        pow[16 + i][j + 8] = pow[i][j + 8] xor pow[i][j]

  # Register plan for the YMM 16-block kernel (mirrors the XMM agg8
  # plan, one lane per odd/even chain):
  #   ymm15 bswapIdx (pool, 32 B)      ymm0 data pair / scratch
  #   ymm1 ax -> t2                     ymm2 bw (power pair)
  #   ymm3 bx (fold pair)               ymm8 shufd tmp
  #   ymm4 t_hi -> t1                   ymm5 t_lo -> t3
  #   ymm7 t0                           ymm11..14 ACC0..3 (unreduced)
  proc emitGhashAgg16Ymm*(a: var Assembler) =
    ## Fold 16 blocks at [srcp] into [accp] with one reduction (see
    ## `assembleGhashAgg16Ymm`). Caller declares the `accp`/`powp`/
    ## `srcp` aliases and loads the 32-byte bswap table from
    ## `[glob("bswapidx32")]` (caller emits that pool before
    ## finalizing). Uses ymm0-5, ymm7-8, ymm11-15 plus a balanced
    ## 64 B sub-frame (T1 slot, then final lane stores).
    ##
    ## Pair k (0..7) covers blocks (k==0 ? T1 : X_{2k+1}, X_{2k+2})
    ## with powers (H^{16-2k}, H^{15-2k}); T1 = acc xor X1 is
    ## materialized in the sub-frame (both sides pre-swapped).
    dynasm a:
      arch x64
      alias accp, rdi, rcx
      alias powp, rsi, rdx
      alias srcp, rdx, r8
      sub rsp, 64
      vmovdqu ymm15, [glob("bswapidx32")]
      vpxor ymm11, ymm11, ymm11
      vpxor ymm12, ymm12, ymm12
      vpxor ymm13, ymm13, ymm13
      vpxor ymm14, ymm14, ymm14
      # T1 slot: [rsp] = bswap(acc) xor bswap(X1),
      # [rsp+16] = bswap(X2).
      vmovdqu xmm0, [accp]
      vmovdqu xmm1, [srcp]
      vpshufb xmm0, xmm0, xmm15
      vpshufb xmm1, xmm1, xmm15
      vpxor xmm0, xmm0, xmm1
      vmovdqu [rsp], xmm0
      vmovdqu xmm0, [srcp + 16]
      vpshufb xmm0, xmm0, xmm15
      vmovdqu [rsp + 16], xmm0
    for k in 0 ..< 8:
      let powOff = k * 32
      let powFoldOff = ghashPowYFoldBase + k * 32
      if k == 0:
        dynasm a:
          arch x64
          vmovdqu ymm0, [rsp]
      else:
        let srcOff = k * 32
        dynasm a:
          arch x64
          alias srcp, rdx, r8
          vmovdqu ymm0, [srcp + srcOff]
          vpshufb ymm0, ymm0, ymm15
      dynasm a:
        arch x64
        alias powp, rsi, rdx
        vmovdqu ymm2, [powp + powOff]         # pre-swapped pair
        vmovdqu ymm1, ymm0
        vpshufd ymm8, ymm0, 0x0E
        vpxor ymm1, ymm1, ymm8
        vmovdqu ymm3, [powp + powFoldOff]     # fold pair
        vmovdqu ymm4, ymm0
        vpclmulqdq ymm4, ymm4, ymm2, 0x11
        vmovdqu ymm5, ymm0
        vpclmulqdq ymm5, ymm5, ymm2, 0x00
        vpclmulqdq ymm1, ymm1, ymm3, 0x00
        vpxor ymm1, ymm1, ymm4
        vpxor ymm1, ymm1, ymm5
        vpshufd ymm7, ymm4, 0x0E
        vpshufd ymm8, ymm1, 0x0E
        vpxor ymm4, ymm4, ymm8
        vpshufd ymm8, ymm5, 0x0E
        vpxor ymm1, ymm1, ymm8
        vpxor ymm11, ymm11, ymm7
        vpxor ymm12, ymm12, ymm4
        vpxor ymm13, ymm13, ymm1
        vpxor ymm14, ymm14, ymm5
    dynasm a:
      arch x64
      alias accp, rdi, rcx
      # sl256 by 1 over (t0..t3 = ymm11..ymm14); the per-64-bit
      # shifts apply to both lanes at once (XOR-linearity: reducing
      # the lane pair equals reducing each lane).
      vpsllq ymm11, ymm11, 1
      vmovdqu ymm0, ymm12
      vpsrlq ymm0, ymm0, 63
      vpor ymm11, ymm11, ymm0
      vpsllq ymm12, ymm12, 1
      vmovdqu ymm0, ymm13
      vpsrlq ymm0, ymm0, 63
      vpor ymm12, ymm12, ymm0
      vpsllq ymm13, ymm13, 1
      vmovdqu ymm0, ymm14
      vpsrlq ymm0, ymm0, 63
      vpor ymm13, ymm13, ymm0
      vpsllq ymm14, ymm14, 1
      # reduce; result lanes in (ymm11, ymm12) = (x0, x1) each.
      vmovdqu ymm0, ymm14
      vpsrlq ymm0, ymm0, 1
      vpxor ymm12, ymm12, ymm0
      vmovdqu ymm0, ymm14
      vpsrlq ymm0, ymm0, 2
      vpxor ymm12, ymm12, ymm0
      vmovdqu ymm0, ymm14
      vpsrlq ymm0, ymm0, 7
      vpxor ymm12, ymm12, ymm0
      vpxor ymm12, ymm12, ymm14
      vmovdqu ymm0, ymm14
      vpsllq ymm0, ymm0, 63
      vpxor ymm13, ymm13, ymm0
      vmovdqu ymm0, ymm14
      vpsllq ymm0, ymm0, 62
      vpxor ymm13, ymm13, ymm0
      vmovdqu ymm0, ymm14
      vpsllq ymm0, ymm0, 57
      vpxor ymm13, ymm13, ymm0
      vpxor ymm11, ymm11, ymm13
      vmovdqu ymm0, ymm13
      vpsrlq ymm0, ymm0, 1
      vpxor ymm11, ymm11, ymm0
      vmovdqu ymm0, ymm13
      vpsrlq ymm0, ymm0, 2
      vpxor ymm11, ymm11, ymm0
      vmovdqu ymm0, ymm13
      vpsrlq ymm0, ymm0, 7
      vpxor ymm11, ymm11, ymm0
      vmovdqu ymm0, ymm13
      vpsllq ymm0, ymm0, 63
      vpxor ymm12, ymm12, ymm0
      vmovdqu ymm0, ymm13
      vpsllq ymm0, ymm0, 62
      vpxor ymm12, ymm12, ymm0
      vmovdqu ymm0, ymm13
      vpsllq ymm0, ymm0, 57
      vpxor ymm12, ymm12, ymm0
      # lanes hold (odd, even) partial sums; xor them, then the same
      # unpacklo+bswap+store as the XMM kernel (all VEX: no SSE-AVX
      # transition penalty inside the bulk loop).
      vmovdqu [rsp], ymm11
      vmovdqu [rsp + 32], ymm12
      vmovdqu xmm0, [rsp]
      vmovdqu xmm1, [rsp + 16]
      vpxor xmm0, xmm0, xmm1
      vmovdqu xmm1, [rsp + 32]
      vmovdqu xmm2, [rsp + 48]
      vpxor xmm1, xmm1, xmm2
      vpunpcklqdq xmm1, xmm1, xmm0
      vpshufb xmm1, xmm1, xmm15
      vmovdqu [accp], xmm1
      add rsp, 64

  proc assembleGhashAgg16Ymm(): ExecutableBuffer =
    var a = newAssembler(akX64)
    emitGhashAgg16Ymm(a)
    dynasm a:
      arch x64
      ret()
      global bswapidx32
      u8 15, 14, 13, 12, 11, 10, 9, 8, 7, 6, 5, 4, 3, 2, 1, 0
      u8 15, 14, 13, 12, 11, 10, 9, 8, 7, 6, 5, 4, 3, 2, 1, 0
    result = a.finalize()

when defined(arm64):
  proc emitGhashAgg8A64*(a: var Assembler) =
    ## Fold 8 blocks at [x2] into [x0] with one reduction, powers at
    ## [x1] (same contract as the x64 `emitGhashAgg8`: caller declares
    ## no aliases, the three pointers are the fixed x0/x1/x2).
    ## v11..v14 hold the unreduced ACC sums and are callee-saved,
    ## so they are homed in a 64 B sub-frame (16-aligned); the caller
    ## may hold live data higher on the stack, it is preserved.
    ## Working set v0..v7 is caller-saved. No constant pool (the
    ## bswap is rev64+ext, like the fold).
    dynasm a:
      arch aarch64
      sub sp, sp, 64
      str q11, [sp]
      str q12, [sp, 16]
      str q13, [sp, 32]
      str q14, [sp, 48]
      eor v11.b16, v11.b16, v11.b16
      eor v12.b16, v12.b16, v12.b16
      eor v13.b16, v13.b16, v13.b16
      eor v14.b16, v14.b16, v14.b16
    # 9 pairs: acc*P8, X1*P8, X2*P7, .., X8*P1. Products accumulate
    # unreduced (XOR-linear), one shift+reduce at the end.
    for k in 0 ..< 9:
      let powIdx = if k == 0: 7 else: 8 - k
      let powOff = powIdx * 16
      let powFoldOff = ghashPowFoldBase + powIdx * 16
      if k == 0:
        dynasm a:
          arch aarch64
          ldr q0, [x0]
      else:
        let srcOff = (k - 1) * 16
        dynasm a:
          arch aarch64
          ldr q0, [x2, srcOff]
      dynasm a:
        arch aarch64
        rev64 v0.b16, v0.b16
        ext v0.b16, v0.b16, v0.b16, 8
        ldr q2, [x1, powOff]
        orr v1.b16, v0.b16, v0.b16
        ext v6.b16, v0.b16, v0.b16, 8
        eor v1.b16, v1.b16, v6.b16
        ldr q3, [x1, powFoldOff]
        # t_hi = aw_hi*bw_hi (x86 0x11); t_lo = aw_lo*bw_lo (0x00).
        # pmull reads low halves, pmull2 high halves — see fold note.
        pmull2 v4.q1, v0.d2, v2.d2
        pmull v5.q1, v0.d1, v2.d1
        pmull v1.q1, v1.d1, v3.d1
        eor v1.b16, v1.b16, v4.b16
        eor v1.b16, v1.b16, v5.b16
        ext v7.b16, v4.b16, v4.b16, 8
        ext v6.b16, v1.b16, v1.b16, 8
        eor v4.b16, v4.b16, v6.b16
        ext v6.b16, v5.b16, v5.b16, 8
        eor v1.b16, v1.b16, v6.b16
        eor v11.b16, v11.b16, v7.b16
        eor v12.b16, v12.b16, v4.b16
        eor v13.b16, v13.b16, v1.b16
        eor v14.b16, v14.b16, v5.b16
    dynasm a:
      arch aarch64
      # sl256 by 1 over (t0..t3 = v11..v14), scratch v0
      `shl` v11.d2, v11.d2, 1
      ushr v0.d2, v12.d2, 63
      orr v11.b16, v11.b16, v0.b16
      `shl` v12.d2, v12.d2, 1
      ushr v0.d2, v13.d2, 63
      orr v12.b16, v12.b16, v0.b16
      `shl` v13.d2, v13.d2, 1
      ushr v0.d2, v14.d2, 63
      orr v13.b16, v13.b16, v0.b16
      `shl` v14.d2, v14.d2, 1
      # reduce; result in (v11, v12) = (x0, x1)
      ushr v0.d2, v14.d2, 1
      eor v12.b16, v12.b16, v0.b16
      ushr v0.d2, v14.d2, 2
      eor v12.b16, v12.b16, v0.b16
      ushr v0.d2, v14.d2, 7
      eor v12.b16, v12.b16, v0.b16
      eor v12.b16, v12.b16, v14.b16
      `shl` v0.d2, v14.d2, 63
      eor v13.b16, v13.b16, v0.b16
      `shl` v0.d2, v14.d2, 62
      eor v13.b16, v13.b16, v0.b16
      `shl` v0.d2, v14.d2, 57
      eor v13.b16, v13.b16, v0.b16
      eor v11.b16, v11.b16, v13.b16
      ushr v0.d2, v13.d2, 1
      eor v11.b16, v11.b16, v0.b16
      ushr v0.d2, v13.d2, 2
      eor v11.b16, v11.b16, v0.b16
      ushr v0.d2, v13.d2, 7
      eor v11.b16, v11.b16, v0.b16
      `shl` v0.d2, v13.d2, 63
      eor v12.b16, v12.b16, v0.b16
      `shl` v0.d2, v13.d2, 62
      eor v12.b16, v12.b16, v0.b16
      `shl` v0.d2, v13.d2, 57
      eor v12.b16, v12.b16, v0.b16
      trn1 v12.d2, v12.d2, v11.d2
      rev64 v12.b16, v12.b16
      ext v12.b16, v12.b16, v12.b16, 8
      str q12, [x0]
      ldr q11, [sp]
      ldr q12, [sp, 16]
      ldr q13, [sp, 32]
      ldr q14, [sp, 48]
      add sp, sp, 64

  proc assembleGhashAgg8(): ExecutableBuffer =
    ## 8-block aggregated fold (same contract as the x64 kernel:
    ## acc = acc*H^8 xor X1*H^8 .. xor X8*H, one reduction).
    ## AAPCS64 x0=acc, x1=pow, x2=src. `pow` points at ghashPowSlots
    ## slots (byte-swapped powers, then folds) built by buildGhashPowers.
    var a = newAssembler(akAarch64)
    emitGhashAgg8A64(a)
    dynasm a:
      arch aarch64
      ret()
    result = a.finalize()

var gGhashLock: Lock
initLock(gGhashLock) # module init runs single-threaded before main
var gGhashBuf: ExecutableBuffer
var gGhashReady: Atomic[bool]

when defined(arm64):
  proc assembleGhashFold(): ExecutableBuffer =
    ## Single-block BearSSL fold, PMULL edition. Same representation
    ## as the x64 kernel: everything byte-swapped (rev64 + ext #8),
    ## Karatsuba over the folded halves (ext #8), products via
    ## pmull/pmull2, 1-bit shift + reduction with .2d shifts.
    ## Register mapping mirrors x86 (v0=yw, v1=hw->t3, v2=hx,
    ## v3=aw, v4=ax->t2, v5=t0, v6=t1; all caller-saved).
    ## AAPCS64: x0=acc, x1=h, x2=src.
    var a = newAssembler(akAarch64)
    dynasm a:
      arch aarch64
      # yw = bswap(acc)
      ldr q0, [x0]
      rev64 v0.b16, v0.b16
      ext v0.b16, v0.b16, v0.b16, 8
      # hw = bswap(h); hx = hw xor halveswap(hw)
      ldr q1, [x1]
      rev64 v1.b16, v1.b16
      ext v1.b16, v1.b16, v1.b16, 8
      ext v2.b16, v1.b16, v1.b16, 8
      eor v2.b16, v2.b16, v1.b16
      # aw = bswap(src) xor yw; ax = aw xor halveswap(aw)
      ldr q3, [x2]
      rev64 v3.b16, v3.b16
      ext v3.b16, v3.b16, v3.b16, 8
      eor v3.b16, v3.b16, v0.b16
      ext v4.b16, v3.b16, v3.b16, 8
      eor v4.b16, v4.b16, v3.b16
      # t1 = aw_hi*hw_hi (x86 0x11); t3 = aw_lo*hw_lo (x86 0x00);
      # t2 = ax*hx (0x00) ^ t1 ^ t3; t0 = halveswap(t1).
      # NOTE: pclmulqdq imm selects halves (0x11 = high, 0x00 = low);
      # pmull reads low halves, pmull2 high halves — do not "simplify".
      pmull2 v6.q1, v3.d2, v1.d2
      pmull v1.q1, v3.d1, v1.d1
      pmull v4.q1, v4.d1, v2.d1
      eor v4.b16, v4.b16, v6.b16
      eor v4.b16, v4.b16, v1.b16
      ext v5.b16, v6.b16, v6.b16, 8
      # t1 ^= halveswap(t2); t2 ^= halveswap(t3)
      ext v0.b16, v4.b16, v4.b16, 8
      eor v6.b16, v6.b16, v0.b16
      ext v0.b16, v1.b16, v1.b16, 8
      eor v4.b16, v4.b16, v0.b16
      # sl256 by 1 over (t0..t3 = v5,v6,v4,v1)
      `shl` v5.d2, v5.d2, 1
      ushr v0.d2, v6.d2, 63
      orr v5.b16, v5.b16, v0.b16
      `shl` v6.d2, v6.d2, 1
      ushr v0.d2, v4.d2, 63
      orr v6.b16, v6.b16, v0.b16
      `shl` v4.d2, v4.d2, 1
      ushr v0.d2, v1.d2, 63
      orr v4.b16, v4.b16, v0.b16
      `shl` v1.d2, v1.d2, 1
      # reduce; result in (v5, v6) = (x0, x1)
      # t1 ^= f(t3); t2 ^= g(t3) with f = >>1^>>2^>>7, g = <<63^<<62^<<57
      ushr v0.d2, v1.d2, 1
      eor v6.b16, v6.b16, v0.b16
      ushr v0.d2, v1.d2, 2
      eor v6.b16, v6.b16, v0.b16
      ushr v0.d2, v1.d2, 7
      eor v6.b16, v6.b16, v0.b16
      eor v6.b16, v6.b16, v1.b16
      `shl` v0.d2, v1.d2, 63
      eor v4.b16, v4.b16, v0.b16
      `shl` v0.d2, v1.d2, 62
      eor v4.b16, v4.b16, v0.b16
      `shl` v0.d2, v1.d2, 57
      eor v4.b16, v4.b16, v0.b16
      # t0 ^= t2; t0 ^= f(t2); t1 ^= g(t2)
      eor v5.b16, v5.b16, v4.b16
      ushr v0.d2, v4.d2, 1
      eor v5.b16, v5.b16, v0.b16
      ushr v0.d2, v4.d2, 2
      eor v5.b16, v5.b16, v0.b16
      ushr v0.d2, v4.d2, 7
      eor v5.b16, v5.b16, v0.b16
      `shl` v0.d2, v4.d2, 63
      eor v6.b16, v6.b16, v0.b16
      `shl` v0.d2, v4.d2, 62
      eor v6.b16, v6.b16, v0.b16
      `shl` v0.d2, v4.d2, 57
      eor v6.b16, v6.b16, v0.b16
      # yw = bswap(unpacklo(t1, t0)); store
      trn1 v6.d2, v6.d2, v5.d2
      rev64 v6.b16, v6.b16
      ext v6.b16, v6.b16, v6.b16, 8
      str q6, [x0]
      ret()
    result = a.finalize()

proc ensureGhashJit() =
  ## Double-checked assemble-once. Fast path is one relaxed atomic
  ## load; the buffer write is sequenced before the release store.
  if gGhashReady.load(moAcquire):
    return
  withLock(gGhashLock):
    if gGhashReady.load(moRelaxed):
      return
    gGhashBuf = assembleGhashFold()
    gGhashReady.store(true, moRelease)

proc ghashFoldJitAvailable*(): bool =
  ## True once the kernel assembled (false only if exec memory is
  ## unavailable, e.g. W^X-hardened targets — caller falls back).
  ## On arm64 also requires the PMULL gate (hwcap-first policy; x86
  ## keeps its historical assembly-only check).
  when defined(arm64):
    if not cpuHasArmPmull():
      return false
  try:
    ensureGhashJit()
  except CatchableError:
    return false
  true

proc ghashFoldJit*(acc: var array[16, byte], h: array[16, byte],
                   src: BytePtr) =
  ## acc = (acc xor block) * H mod(x^128 + x^7 + x^2 + x + 1).
  ## Raises on assembly failure; check ghashFoldJitAvailable first or
  ## let the gcm dispatch wrapper fall back.
  ensureGhashJit()
  let f = cast[GhashFoldFn](gGhashBuf.ptrAt(AssemblyOffset(0)))
  f(addr acc[0], unsafeAddr h[0], cast[pointer](src))

type GhashAgg8Fn* = proc(acc, pow, src: pointer) {.cdecl, gcsafe.}

var gGhashAggBuf: ExecutableBuffer
var gGhashAggReady: Atomic[bool]

proc ensureGhashAggJit() =
  if gGhashAggReady.load(moAcquire):
    return
  withLock(gGhashLock):
    if gGhashAggReady.load(moRelaxed):
      return
    gGhashAggBuf = assembleGhashAgg8()
    gGhashAggReady.store(true, moRelease)

proc ghashAgg8JitAvailable*(): bool =
  ## True once the 8-block kernel assembled (false only if exec memory
  ## is unavailable — caller falls back to serial folds). On arm64 also
  ## requires the PMULL gate (hwcap-first policy, like the fold).
  when defined(arm64):
    if not cpuHasArmPmull():
      return false
  try:
    ensureGhashAggJit()
  except CatchableError:
    return false
  true

proc ghashAgg8Jit*(acc: var array[16, byte], hpow: BytePtr, src: BytePtr) =
  ## Fold 8 blocks at `src` (128 bytes) into `acc` in one shot:
  ## acc = acc*H^8 xor X1*H^8 xor X2*H^7 .. xor X8*H, with a single
  ## reduction. `hpow` points at `ghashPowSlots` consecutive slots:
  ## byte-swapped P1..P8 then their folds (see `buildGhashPowers`).
  ## Raises on assembly failure; check ghashAgg8JitAvailable first.
  ensureGhashAggJit()
  let f = cast[GhashAgg8Fn](gGhashAggBuf.ptrAt(AssemblyOffset(0)))
  f(addr acc[0], cast[pointer](hpow), cast[pointer](src))

when defined(amd64):
  type GhashAgg16YmmFn* = proc(acc, pow, src: pointer) {.cdecl, gcsafe.}

  var gGhashAggYmmBuf: ExecutableBuffer
  var gGhashAggYmmReady: Atomic[bool]

  proc ensureGhashAggYmmJit() =
    if gGhashAggYmmReady.load(moAcquire):
      return
    withLock(gGhashLock):
      if gGhashAggYmmReady.load(moRelaxed):
        return
      gGhashAggYmmBuf = assembleGhashAgg16Ymm()
      gGhashAggYmmReady.store(true, moRelease)

  proc ghashAgg16YmmJitAvailable*(): bool =
    ## True once the YMM 16-block kernel assembled and the VAES bulk
    ## gate passes. False on hosts without VAES/VPCLMULQDQ, without
    ## exec memory, or with NIMCYPHER_NO_VAES=1 — caller falls back to
    ## the XMM agg8 path.
    if not cpuHasVaesBulk():
      return false
    try:
      ensureGhashAggYmmJit()
    except CatchableError:
      return false
    true

  proc ghashAgg16YmmJit*(acc: var array[16, byte], hpow: BytePtr,
      src: BytePtr) =
    ## Fold 16 blocks at `src` (256 bytes) into `acc` in one shot,
    ## with a single reduction. `hpow` points at `ghashPowSlotsYmm`
    ## consecutive slots (see `buildGhashPowers16`).
    ensureGhashAggYmmJit()
    let f = cast[GhashAgg16YmmFn](gGhashAggYmmBuf.ptrAt(AssemblyOffset(0)))
    f(addr acc[0], cast[pointer](hpow), cast[pointer](src))
