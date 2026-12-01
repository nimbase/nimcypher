# SHA-256 compression via SHA-NI (sha256rnds2/msg1/msg2), dynasm-assembled.
#
# One kernel compresses exactly one 64-byte block
# `sha256CompressJit(state, blk, k)`, where `state` is 8 native-endian
# uint32 (A..H in/out), `blk` is the 64-byte block, and `k` is the 64
# round-constant dwords (native uint32, i.e. `sha256.K256`).
#
# Layout notes (all verified against the Intel SDM pseudocode):
# - SHA256RNDS2 takes (A,B,E,F) in the r/m operand and (C,D,G,H) in the
#   ModRM.reg operand, and reads the two W+K sums from the low two dwords
#   of the implicit XMM0. After a pair the reg operand holds the new
#   (A,B,E,F) and the r/m operand holds the new (C,D,G,H) — which is
#   exactly the old (A,B,E,F), so the registers simply swap roles. Two
#   RNDS2 calls therefore cover four rounds and restore the roles.
# - In-register state is kept as ABEF = [F,E,B,A] and CDGH = [H,G,D,C]
#   (lane 0 = lowest address); entry/exit pshufb+por transpose to and
#   from the public [A..H] memory order.
# - SHA256MSG1(DST, SRC) computes DEST[i] = DST[i] + sigma0(DST[i+1]) for
#   i < 3 and DEST[3] = DST[3] + sigma0(SRC[0]); SHA256MSG2(DST, SRC)
#   takes sigma1 inputs from SRC lanes 2/3 for lanes 0/1 and chains its
#   own results for lanes 2/3. One message group of four words is
#   T = MSG1(V[k-4], V[k-3]); P = palignr(V[k-1], V[k-2], 4) emulated as
#   two pshufb + por; V[k] = MSG2(T + P, V[k-1]).
#   This formula reproduces FIPS 180-4 W exactly (checked against a
#   scalar model over random blocks before the kernel was written, and
#   again against hardware execution).
#
# Interleaved schedule (round 2): the schedule is produced on the fly
# and consumed immediately, so the 256-byte stack window is gone — no
# stack traffic at all. Four window registers rotate (tracked in Nim at
# assembly time; no runtime moves): for group k the window holds
# V[k-4..k-1], the new V[k] lands in the oldest slot, and its rounds
# run right away. Register budget: xmm2/xmm3 state, xmm0 WK slot,
# xmm4-7 window, xmm8/9 schedule temps, xmm10/11 saved h.
#
# This file is dual-licensed under BSD-2-Clause OR CC0-1.0.

when not defined(amd64):
  {.error: "sha256_jit requires amd64.".}

import dynasm
import std/locks
import std/atomics
import ./cpu_jit

const sha256JitBlockSize* = 64

type
  Sha256CompressFn* = proc(state, blk, k: pointer) {.cdecl, gcsafe.}

var
  gSha256Lock: Lock
  gSha256Buf: ExecutableBuffer
  gSha256Ready: Atomic[bool]

proc assembleCompress(): ExecutableBuffer =  ## Args (AAPCS-agnostic aliases): x0/state, x1/blk, x2/k as pointers.
  var a = newAssembler(akX64)
  # Constant pool is emitted after the code (forward glob() references
  # are supported) so execution starts at offset 0, not in data.
  # Entry: save the original h for feed-forward, transpose to ABEF/CDGH.
  # xmm10/11 hold the saved state (xmm4-7 are the schedule window).
  dynasm a:
    arch x64
    alias statep, rdi, rcx
    alias blkp, rsi, rdx
    alias kp, rdx, r8
    movdqu xmm0, [statep]
    movdqu xmm1, [statep + 16]
    movdqa xmm10, xmm0
    movdqa xmm11, xmm1
    movdqa xmm2, xmm0
    pshufb xmm2, [glob("gAb")]
    movdqa xmm4, xmm1
    pshufb xmm4, [glob("gAe")]
    por xmm2, xmm4 # ABEF = [F,E,B,A]
    movdqa xmm3, xmm0
    pshufb xmm3, [glob("gCb")]
    movdqa xmm4, xmm1
    pshufb xmm4, [glob("gCe")]
    por xmm3, xmm4 # CDGH = [H,G,D,C]
  # W[0..3] byte-swapped into the window (xmm4..7).
  for i in 0 ..< 4:
    let d = i * 16
    dynasm a:
      arch x64
      alias blkp, rsi, rdx
      movdqu Rx(4 + i), [blkp + d]
      pshufb Rx(4 + i), [glob("gBswap")]
  # Groups 0..3: rounds only (schedule starts at W[16]).
  for g in 0 ..< 4:
    let o = g * 16
    dynasm a:
      arch x64
      alias kp, rdx, r8
      movdqa xmm0, Rx(4 + g)
      paddd xmm0, [kp + o]
      sha256rnds2 xmm3, xmm2
      pshufd xmm0, xmm0, 0x0E
      sha256rnds2 xmm2, xmm3
  # Groups 4..15: produce V[k] from the window, then its rounds.
  # Window w holds V[k-4..k-1]; V[k] lands in the oldest slot (dead
  # after MSG1), so the window rotates with no moves, tracked here.
  var w = [4, 5, 6, 7]
  for k in 4 .. 15:
    let ra = w[0]
    let rb = w[1]
    let rc = w[2]
    let rd = w[3]
    let o = k * 16
    dynasm a:
      arch x64
      alias kp, rdx, r8
      sha256msg1 Rx(ra), Rx(rb) # T in oldest slot
      movdqa xmm8, Rx(rc)
      pshufb xmm8, [glob("gP1")]
      movdqa xmm0, Rx(rd)
      pshufb xmm0, [glob("gP2")]
      por xmm8, xmm0 # P
      paddd Rx(ra), xmm8 # U
      sha256msg2 Rx(ra), Rx(rd) # V[k] in oldest slot
      movdqa xmm0, Rx(ra)
      paddd xmm0, [kp + o]
      sha256rnds2 xmm3, xmm2
      pshufd xmm0, xmm0, 0x0E
      sha256rnds2 xmm2, xmm3
    # Rotate the window: V[k-3..k] become the next V[k-4..k-1].
    # NOTE: must go through a temp; `w = [w[1], ...]` assigns
    # element-wise in place and reads back overwritten slots.
    let wn = [w[1], w[2], w[3], w[0]]
    w = wn
  # Exit: transpose back, feed-forward, store.
  dynasm a:
    arch x64
    alias statep, rdi, rcx
    movdqa xmm4, xmm2
    pshufb xmm4, [glob("gR1")]
    movdqa xmm5, xmm3
    pshufb xmm5, [glob("gR2")]
    por xmm4, xmm5 # ABCD
    movdqa xmm5, xmm2
    pshufb xmm5, [glob("gR3")]
    movdqa xmm8, xmm3
    pshufb xmm8, [glob("gR4")]
    por xmm5, xmm8 # EFGH
    paddd xmm4, xmm10
    paddd xmm5, xmm11
    movdqu [statep], xmm4
    movdqu [statep + 16], xmm5
    ret()
  # Constant pool (not reachable: preceded by ret()).
  dynasm a:
    arch x64
    global gBswap
    u8 3, 2, 1, 0, 7, 6, 5, 4, 11, 10, 9, 8, 15, 14, 13, 12
    global gAb
    u8 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 4, 5, 6, 7, 0, 1, 2, 3
    global gAe
    u8 4, 5, 6, 7, 0, 1, 2, 3, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80
    global gCb
    u8 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 12, 13, 14, 15, 8, 9, 10, 11
    global gCe
    u8 12, 13, 14, 15, 8, 9, 10, 11, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80
    global gR1
    u8 12, 13, 14, 15, 8, 9, 10, 11, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80
    global gR2
    u8 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 12, 13, 14, 15, 8, 9, 10, 11
    global gR3
    u8 4, 5, 6, 7, 0, 1, 2, 3, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80
    global gR4
    u8 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 4, 5, 6, 7, 0, 1, 2, 3
    global gP1
    u8 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 0x80, 0x80, 0x80, 0x80
    global gP2
    u8 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0, 1, 2, 3
  a.finalize()

proc ensureSha256Jit() =
  if gSha256Ready.load(moAcquire):
    return
  withLock(gSha256Lock):
    if gSha256Ready.load(moRelaxed):
      return
    gSha256Buf = assembleCompress()
    gSha256Ready.store(true, moRelease)

proc sha256JitAvailable*(): bool =
  ## True when the SHA-NI kernel is assembled and the CPU supports it.
  ## Callers fall back to the scalar compressor otherwise.
  if not cpuHasShaNi():
    return false
  try:
    ensureSha256Jit()
  except CatchableError:
    return false
  true

proc sha256CompressJit*(state, blk, k: pointer) =
  ## `state` = 8 native-endian uint32 (A..H, in/out), `blk` = 64 input
  ## bytes, `k` = 64 round-constant dwords.
  ensureSha256Jit()
  let f = cast[Sha256CompressFn](
    gSha256Buf.ptrAt(AssemblyOffset(0)))
  f(state, blk, k)


proc dumpSha256Kernel*(path: string) =
  var buf = assembleCompress()
  var bytes = newString(buf.len)
  copyMem(addr bytes[0], buf.ptrAt(AssemblyOffset(0)), buf.len)
  writeFile(path, bytes)
  buf.destroy()
