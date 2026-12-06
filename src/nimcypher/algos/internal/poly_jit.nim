# Poly1305 2-way XMM bulk kernel via runtime-assembled dynasm JIT.
#
# Processes 2 independent Poly1305 streams in parallel (one per 64-bit
# lane, even dwords for vpmuludq). For TLS 16 KiB bulk (1024 blocks) the
# dispatcher splits it into 2x512 blocks, runs 512 pairs, then combines
# with r^512 (scalar 26-bit math in poly1305.nim; ~0.2 us).
#
# 128-bit XMM is full-rate on every AVX2 part, including Zen 3 (256-bit
# VEX is double-pumped there), so this is the shipped kernel. Packing is
# in-kernel: per pair it loads one 16 B block from each chunk and builds
# the four c vectors with punpckldq/hdq, no prepack buffer and no extra
# pass over the message.
#
# Execution gated on cpuHasAvx2() (same gate as the ChaCha AVX2 kernels).
# All products fit in 64-bit lanes (r masked to 28-bit like scalar, s to
# 33-bit after the 32-bit carry fix-up, sums to 63-bit), so there are no
# 128-bit intermediates in the hot loop.
#
# rtab layout (16 B each): r0..r3, rr0..rr4 (32-bit broadcast to all 4
# dwords; pmuludq uses the even ones), maskF (64-bit 0xFFFFFFFF per
# lane), mask3 (64-bit 3 per lane), const1 (64-bit 1 per lane).
#
# This file is dual-licensed under BSD-2-Clause OR CC0-1.0.

when not defined(amd64):
  {.error: "poly_jit requires amd64.".}

import dynasm
import std/locks
import std/atomics
import ./cpu_jit
export cpu_jit.cpuHasAvx2

var gPolyLock: Lock
initLock(gPolyLock)

# ---------------------------------------------------------------------------
# 2-way XMM kernel: two chunks in parallel (one per 64-bit lane, even
# dwords for vpmuludq), full-rate 128-bit on all AVX2 silicon (no
# double-pump penalty like 256-bit on Zen 3). Packing happens in-kernel:
# per pair it loads one 16 B block from each chunk and builds the four
# c vectors with punpckldq/hdq (no Nim prepack buffer, no extra pass).
# rtab layout (16 B each): r0..r3, rr0..rr4 (32-bit broadcast to all 4
# dwords; pmuludq uses the even ones), maskF (64-bit 0xFFFFFFFF per
# lane), mask3 (64-bit 3 per lane), const1 (64-bit 1 per lane).
# ---------------------------------------------------------------------------

var gPoly2Buf: ExecutableBuffer
var gPoly2Ready: Atomic[bool]

proc assemblePoly2way(): ExecutableBuffer =
  var a = newAssembler(akX64)
  dynasm a:
    arch x64
    # args: rdi=base0, rsi=base1, rdx=h_io (5x16B), rcx=rtab, r8=npairs
    # caller-saved only (rax offsets/counter temps); no pushes.
    # load h0..h4 (even dwords = 2 lanes, odd zero)
    vmovdqu xmm0, [rdx]
    vmovdqu xmm1, [rdx + 16]
    vmovdqu xmm2, [rdx + 32]
    vmovdqu xmm3, [rdx + 48]
    vmovdqu xmm4, [rdx + 64]
    # zeros for packing (preserved whole loop; xmm15 untouched elsewhere)
    vpxor xmm15, xmm15, xmm15
    # offset = 0 (rax), counter = r8
    mov rax, 0
    label pairloop
    # load one block per chunk
    vmovdqu xmm11, [rdi + rax*1]
    vmovdqu xmm12, [rsi + rax*1]
    # transpose to c vectors (even dwords = lanes, odd zero)
    vpunpckldq xmm13, xmm11, xmm12
    vpunpckhdq xmm14, xmm11, xmm12
    vpunpckldq xmm5, xmm13, xmm15
    vpunpckhdq xmm6, xmm13, xmm15
    vpunpckldq xmm7, xmm14, xmm15
    vpunpckhdq xmm8, xmm14, xmm15
    # s = h + c (64-bit lanes; low 32 = sum mod 2^32, high 32 = carry)
    vpaddq xmm5, xmm5, xmm0
    vpaddq xmm6, xmm6, xmm1
    vpaddq xmm7, xmm7, xmm2
    vpaddq xmm8, xmm8, xmm3
    vpaddq xmm9, xmm4, [rcx + 176]
    # carry s0..s3 to 32 bits (s4 < 8 needs no mask)
    vpsrlq xmm10, xmm5, 32
    vpand xmm5, xmm5, [rcx + 144]
    vpaddq xmm6, xmm6, xmm10
    vpsrlq xmm10, xmm6, 32
    vpand xmm6, xmm6, [rcx + 144]
    vpaddq xmm7, xmm7, xmm10
    vpsrlq xmm10, xmm7, 32
    vpand xmm7, xmm7, [rcx + 144]
    vpaddq xmm8, xmm8, xmm10
    vpsrlq xmm10, xmm8, 32
    vpand xmm8, xmm8, [rcx + 144]
    vpaddq xmm9, xmm9, xmm10
    # zero x0..x4 (reuse h regs, old h now in s)
    vpxor xmm0, xmm0, xmm0
    vpxor xmm1, xmm1, xmm1
    vpxor xmm2, xmm2, xmm2
    vpxor xmm3, xmm3, xmm3
    vpxor xmm4, xmm4, xmm4
    # x0 = s0*r0 + s1*rr3 + s2*rr2 + s3*rr1 + s4*rr0
    vpmuludq xmm10, xmm5, [rcx]
    vpaddq xmm0, xmm0, xmm10
    vpmuludq xmm10, xmm6, [rcx + 112]
    vpaddq xmm0, xmm0, xmm10
    vpmuludq xmm10, xmm7, [rcx + 96]
    vpaddq xmm0, xmm0, xmm10
    vpmuludq xmm10, xmm8, [rcx + 80]
    vpaddq xmm0, xmm0, xmm10
    vpmuludq xmm10, xmm9, [rcx + 64]
    vpaddq xmm0, xmm0, xmm10
    # x1 = s0*r1 + s1*r0 + s2*rr3 + s3*rr2 + s4*rr1
    vpmuludq xmm10, xmm5, [rcx + 16]
    vpaddq xmm1, xmm1, xmm10
    vpmuludq xmm10, xmm6, [rcx]
    vpaddq xmm1, xmm1, xmm10
    vpmuludq xmm10, xmm7, [rcx + 112]
    vpaddq xmm1, xmm1, xmm10
    vpmuludq xmm10, xmm8, [rcx + 96]
    vpaddq xmm1, xmm1, xmm10
    vpmuludq xmm10, xmm9, [rcx + 80]
    vpaddq xmm1, xmm1, xmm10
    # x2 = s0*r2 + s1*r1 + s2*r0 + s3*rr3 + s4*rr2
    vpmuludq xmm10, xmm5, [rcx + 32]
    vpaddq xmm2, xmm2, xmm10
    vpmuludq xmm10, xmm6, [rcx + 16]
    vpaddq xmm2, xmm2, xmm10
    vpmuludq xmm10, xmm7, [rcx]
    vpaddq xmm2, xmm2, xmm10
    vpmuludq xmm10, xmm8, [rcx + 112]
    vpaddq xmm2, xmm2, xmm10
    vpmuludq xmm10, xmm9, [rcx + 96]
    vpaddq xmm2, xmm2, xmm10
    # x3 = s0*r3 + s1*r2 + s2*r1 + s3*r0 + s4*rr3
    vpmuludq xmm10, xmm5, [rcx + 48]
    vpaddq xmm3, xmm3, xmm10
    vpmuludq xmm10, xmm6, [rcx + 32]
    vpaddq xmm3, xmm3, xmm10
    vpmuludq xmm10, xmm7, [rcx + 16]
    vpaddq xmm3, xmm3, xmm10
    vpmuludq xmm10, xmm8, [rcx]
    vpaddq xmm3, xmm3, xmm10
    vpmuludq xmm10, xmm9, [rcx + 112]
    vpaddq xmm3, xmm3, xmm10
    # x4 = s4*rr4 (single term)
    vpmuludq xmm4, xmm9, [rcx + 128]
    # reduction, vectorized across both lanes (same math as scalar)
    # u5 = (x3>>32) + x4
    vpsrlq xmm5, xmm3, 32
    vpaddq xmm5, xmm5, xmm4
    # u0 = ((u5>>2)*5) + (x0 & maskF)
    vpsrlq xmm6, xmm5, 2
    vpsllq xmm7, xmm6, 2
    vpaddq xmm7, xmm7, xmm6
    vpand xmm8, xmm0, [rcx + 144]
    vpaddq xmm6, xmm7, xmm8
    # u1 = (u0>>32) + (x1 & maskF) + (x0>>32)
    vpsrlq xmm7, xmm6, 32
    vpand xmm8, xmm1, [rcx + 144]
    vpaddq xmm7, xmm7, xmm8
    vpsrlq xmm8, xmm0, 32
    vpaddq xmm7, xmm7, xmm8
    # u2 = (u1>>32) + (x2 & maskF) + (x1>>32)
    vpsrlq xmm8, xmm7, 32
    vpand xmm9, xmm2, [rcx + 144]
    vpaddq xmm8, xmm8, xmm9
    vpsrlq xmm9, xmm1, 32
    vpaddq xmm8, xmm8, xmm9
    # u3 = (u2>>32) + (x3 & maskF) + (x2>>32)
    vpsrlq xmm9, xmm8, 32
    vpand xmm10, xmm3, [rcx + 144]
    vpaddq xmm9, xmm9, xmm10
    vpsrlq xmm10, xmm2, 32
    vpaddq xmm9, xmm9, xmm10
    # u4 = (u3>>32) + (u5 & 3)
    vpsrlq xmm10, xmm9, 32
    vpand xmm11, xmm5, [rcx + 160]
    vpaddq xmm10, xmm10, xmm11
    # new h: h0..h3 = u0..u3 & maskF, h4 = u4 (small)
    vpand xmm0, xmm6, [rcx + 144]
    vpand xmm1, xmm7, [rcx + 144]
    vpand xmm2, xmm8, [rcx + 144]
    vpand xmm3, xmm9, [rcx + 144]
    vmovdqu xmm4, xmm10
    # next pair
    add rax, 16
    sub r8, 1
    jnz bwd("pairloop")
    # store h0..h4
    vmovdqu [rdx], xmm0
    vmovdqu [rdx + 16], xmm1
    vmovdqu [rdx + 32], xmm2
    vmovdqu [rdx + 48], xmm3
    vmovdqu [rdx + 64], xmm4
    vzeroupper()
    ret()
  result = a.finalize()

proc ensurePoly2Jit() =
  if gPoly2Ready.load(moAcquire):
    return
  withLock(gPolyLock):
    if gPoly2Ready.load(moRelaxed):
      return
    gPoly2Buf = assemblePoly2way()
    gPoly2Ready.store(true, moRelease)

proc poly2wayJitAvailable*(): bool =
  ## 2-way XMM kernel usable: AVX2 with OS YMM support (same gate as the
  ## ChaCha AVX2 kernels; XMM forms are full-rate on Zen 3, unlike
  ## 256-bit). No env switches.
  if not cpuHasAvx2():
    return false
  try:
    ensurePoly2Jit()
  except CatchableError:
    return false
  true

type Poly2wayFn* = proc(base0, base1, h, rtab: pointer, n: int) {.cdecl, gcsafe.}

proc polyBlocks2wayJit*(base0, base1: pointer,
                         h: var array[5, array[4, uint32]], rtab: pointer,
                         n: int) =
  ## Run n pairs (one block per chunk per pair, 16 B each). h holds 5
  ## XMM vectors (even dwords = 2 lanes) in/out; rtab holds broadcast
  ## r/rr/masks (16 B each, see header). Requires cpuHasAvx2().
  ensurePoly2Jit()
  let f = cast[Poly2wayFn](gPoly2Buf.ptrAt(AssemblyOffset(0)))
  f(base0, base1, addr h[0][0], rtab, n)
