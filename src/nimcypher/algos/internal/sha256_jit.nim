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

when not defined(amd64) and not defined(arm64):
  {.error: "sha256_jit requires amd64 or arm64.".}

import dynasm
import std/locks
import std/atomics
import ./cpu_jit

const sha256JitBlockSize* = 64

type
  Sha256CompressFn* = proc(state, blk, k: pointer) {.cdecl, gcsafe.}

# ARMv8 SHA2 word encoders. Pure bit manipulation, compiled on every
# host so the clang-pinned goldens in tests/tsha256_jit run everywhere
# (same split as the AES crypto words in internal/aes_jit).
# Bases are clang's exact bytes with the register fields zeroed
# (`clang -target arm64 -march=armv8-a+crypto -c`, disassembled):
# sha256h.4s q0,q1,v2 = 0x5E024020, sha256h2 = 0x5E035041,
# sha256su0.4s = 0x5E2828A4, sha256su1 = 0x5E0860E6,
# rev32.16b = 0x6E200800, add.4s = 0x4EA38441, orr.16b = 0x4EA51CA4.
const
  armSha256HBase* = 0x5E004000'u32
  armSha256H2Base* = 0x5E005000'u32
  armSha256Su0Base* = 0x5E282800'u32
  armSha256Su1Base* = 0x5E006000'u32
  armRev32B16Base* = 0x6E200800'u32
  armAddV4sBase* = 0x4EA08400'u32
  armOrrV16Base* = 0x4EA01C00'u32 # orr = mov alias for the copies

func armSha2Word*(base: uint32, rd, rn: int): uint32 {.inline.} =
  ## 2-operand crypto/SIMD form: Rd[4:0] Rn[9:5].
  base or uint32(rd and 31) or (uint32(rn and 31) shl 5)

func armSha3Word*(base: uint32, rd, rn, rm: int): uint32 {.inline.} =
  ## 3-operand form: Rd[4:0] Rn[9:5] Rm[20:16].
  base or uint32(rd and 31) or (uint32(rn and 31) shl 5) or
    (uint32(rm and 31) shl 16)

var
  gSha256Lock: Lock
  gSha256Buf: ExecutableBuffer
  gSha256Ready: Atomic[bool]

when defined(amd64):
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

when defined(arm64):
  # ARMv8 SHA2 kernel. Same contract as x86 (state/8xu32 in/out, 64-byte
  # block, 64 K dwords), different internals, all validated against a
  # scalar FIPS model before writing:
  # - state halves load straight into vectors (memory order IS lane
  #   order, no transpose); feed-forward is two vector adds.
  # - msg schedule needs no shuffles: V[k] = SU1(SU0(V[k-4], V[k-3]),
  #   V[k-2], V[k-1]) — the extra su1 input carries the w[i-7] term.
  # - rounds: ABCD = h(ABCD, EFGH, W+K); EFGH = h2(EFGH, abcd, W+K)
  #   with K pre-added (no implicit XMM0 on ARM; W+K in a temp).
  # - 4-reg rotating window tracked in Nim; no stack use (leaf, no calls).
  # Only v0..v7 are touched (all caller-saved on AAPCS64). Vector ALU
  # goes through raw words (the aarch64 DSL only covers scalar/GP forms);
  # ldr/str/ret use the DSL with literal regs.
  proc assembleCompress(): ExecutableBuffer =
    ## AAPCS64 args: x0 = state, x1 = blk, x2 = k.
    ## v0 = ABCD, v1 = EFGH; v2..v5 = schedule window (rotating);
    ## v6 = abcd copy, v7 = WK temp.
    var a = newAssembler(akAarch64)
    template sha3(base: uint32, rd, rn, rm: int) =
      a.pushU32(armSha3Word(base, rd, rn, rm))
    template sha2(base: uint32, rd, rn: int) =
      a.pushU32(armSha2Word(base, rd, rn))
    # Entry: state halves straight in (A..H lane order).
    dynasm a:
      arch aarch64
      ldr q0, [x0]
      ldr q1, [x0, 16]
    # W[0..3]: load + byte-swap (rev32 = bswap per 32-bit lane).
    dynasm a:
      arch aarch64
      ldr q2, [x1]
      ldr q3, [x1, 16]
      ldr q4, [x1, 32]
      ldr q5, [x1, 48]
    sha2(armRev32B16Base, 2, 2)
    sha2(armRev32B16Base, 3, 3)
    sha2(armRev32B16Base, 4, 4)
    sha2(armRev32B16Base, 5, 5)
    # Round groups 0..3 consume the loaded schedule directly.
    for g in 0 ..< 4:
      let o = g * 16
      let w = 2 + g
      dynasm a:
        arch aarch64
        ldr q7, [x2, o]
      sha3(armOrrV16Base, 6, 0, 0) # abcd = ABCD
      sha3(armAddV4sBase, 7, w, 7) # WK = W + K
      sha3(armSha256HBase, 0, 1, 7)
      sha3(armSha256H2Base, 1, 6, 7)
    # Groups 4..15: schedule V[k], then its rounds. Window holds
    # V[k-4..k-1]; V[k] lands in the oldest slot (dead after su0),
    # so the window rotates with no moves.
    var w = [2, 3, 4, 5]
    for k in 4 .. 15:
      let ra = w[0]
      let rb = w[1]
      let rc = w[2]
      let rd = w[3]
      let o = k * 16
      sha2(armSha256Su0Base, ra, rb) # T in oldest slot
      sha3(armSha256Su1Base, ra, rc, rd) # V[k] in oldest slot
      dynasm a:
        arch aarch64
        ldr q7, [x2, o]
      sha3(armOrrV16Base, 6, 0, 0) # abcd = ABCD
      sha3(armAddV4sBase, 7, ra, 7) # WK = V[k] + K
      sha3(armSha256HBase, 0, 1, 7)
      sha3(armSha256H2Base, 1, 6, 7)
      let wn = [w[1], w[2], w[3], w[0]]
      w = wn
    # Exit: feed-forward add, store back.
    dynasm a:
      arch aarch64
      ldr q6, [x0]
      ldr q7, [x0, 16]
    sha3(armAddV4sBase, 0, 0, 6)
    sha3(armAddV4sBase, 1, 1, 7)
    dynasm a:
      arch aarch64
      str q0, [x0]
      str q1, [x0, 16]
      ret()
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
  ## True when the SHA kernel is assembled and the CPU supports the
  ## required extensions (SHA-NI on amd64, ARMv8 SHA2 on arm64).
  ## Callers fall back to the scalar compressor otherwise.
  when defined(arm64):
    if not cpuHasArmSha2():
      return false
  else:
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
