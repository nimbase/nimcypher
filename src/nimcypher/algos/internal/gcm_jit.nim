# Fused AES-CTR + GHASH kernel for GCM bulk paths (amd64; arm64 via
# AESE + PMULL, gated on cpuHasArmCrypto + cpuHasArmPmull).
#
# One call crypts 8 blocks: in-kernel counter build, AES rounds, xor
# with plaintext, store ciphertext, then the aggregated GHASH fold over
# the just-stored blocks with a single reduction. Halves the indirect
# calls per message vs CTR+AGG separately, keeps the 128 B chunk hot,
# and lets the CPU overlap the next AES batch with the previous GHASH
# chain (independent registers, acc carried in memory).
#
# Built from the shared emitters (`emitAesCtrHead8`,
# `emitAesEncRounds8`, `emitGhashAgg8` on x64; `emitAesCtrHeadA64`,
# `emitAesEncRoundsA64/FinalA64`, `emitGhashAgg8A64` on AArch64) so the
# roots stay in one place; register/alias contracts are documented on
# each emitter. x64 instructions are legacy-encoded host-verified forms
# (AESENC, PCLMULQDQ, SSE shuffles/shifts) — no VEX anywhere, so no
# vzeroupper or transition penalties. AArch64 uses the proven AESE/AESMC
# + PMULL/rev64/ext/trn1 forms from the standalone kernels.
#
# Calling convention: (nrk, src, dst, blk) for seal, (nrk, dst, src,
# blk) for open, with blk pointing at {ctr[16], acc[16], pow[16][16],
# powY[32][16]} — those GcmContext fields are laid out contiguously
# for exactly this reason (the XMM kernels use pow at blk+32, the YMM
# kernels the 32-slot table at blk+288). The order is deliberate: with the fold input in the 3rd slot
# in both cases, the shared GHASH emitter's `srcp` (rdx on SysV, r8 on
# Windows) reads the ciphertext in both cases (stored dst for seal,
# source src for open), so no extra moves are needed between the AES
# and GHASH halves. AAPCS64 (arm64): x0=nrk, x1=a, x2=b (ciphertext),
# x3=blk. The kernel advances [blk] ctr by 8 (GCM inc32) and folds into
# [blk+16] acc. Rounds variants (10/12/14, seal+open) are assembled once
# and cached process-wide.
#
# This file is dual-licensed under BSD-2-Clause OR CC0-1.0.

when not defined(amd64) and not defined(arm64):
  {.error: "gcm_jit currently requires amd64 or arm64.".}

import ../common
import ./aes_jit
import ./ghash_jit
import dynasm
import std/locks
import std/atomics
when defined(arm64):
  import ./cpu_jit

when defined(amd64):
  proc assembleGcmCrypt8(R: int, forDecrypt: bool): ExecutableBuffer =
    ## forDecrypt=false (seal): args (nrk, src, dst, blk); the GHASH half
    ## folds the ciphertext just stored to dst.
    ## forDecrypt=true (open): args (nrk, dst, src, blk); identical code
    ## except dst/src slots swap, so the GHASH half folds the ciphertext
    ## read from src while the plaintext goes to dst.
    var a = newAssembler(akX64)
    # Frame: 128 B of counter slots. The GHASH half needs acc/pow/srcp
    # in the shared emitter's registers (rdi/rsi/rdx on SysV,
    # rcx/rdx/r8 on Windows); all three become free after the AES final
    # (nrk/src dead, dst already in srcp's slot by arg order), so plain
    # moves rebind them — no extra saved regs needed.
    dynasm a:
      arch x64
      sub rsp, 128
    emitAesCtrHead8(a)
    for i in 0 ..< aesJitBatch:
      let s = i
      let d = i * 16
      dynasm a:
        arch x64
        movdqu Rx(s), [rsp + d]
    emitAesEncRounds8(a, R)
    let kd = R * 16
    dynasm a:
      arch x64
      alias nrkp, rdi, rcx
      movdqu xmm8, [nrkp + kd]
    for i in 0 ..< aesJitBatch:
      let s = i
      let d = i * 16
      if forDecrypt:
        dynasm a:
          arch x64
          alias dstp, rsi, rdx
          alias srcp, rdx, r8
          aesenclast Rx(s), xmm8
          movdqu xmm9, [srcp + d]
          pxor Rx(s), xmm9
          movdqu [dstp + d], Rx(s)
      else:
        dynasm a:
          arch x64
          alias dstp, rdx, r8
          alias srcp, rsi, rdx
          aesenclast Rx(s), xmm8
          movdqu xmm9, [srcp + d]
          pxor Rx(s), xmm9
          movdqu [dstp + d], Rx(s)
    # GHASH over the just-stored ciphertext: by arg order (nrk, src, dst,
    # blk) the shared emitter's srcp (rdx/r8) already reads dst. Rebind
    # accp/powp from the (now dead) nrk/src slots; blk itself is still
    # intact in rcx/r9 (the AES half uses no GP regs besides rax/r10/r11).
    when defined(windows):
      dynasm a:
        arch x64
        alias blkp, rcx, r9
        mov rcx, blkp
        add rcx, 16
        mov rdx, blkp
        add rdx, 32
    else:
      dynasm a:
        arch x64
        alias blkp, rcx, r9
        mov rdi, blkp
        add rdi, 16
        mov rsi, blkp
        add rsi, 32
    emitGhashAgg8(a)
    dynasm a:
      arch x64
      add rsp, 128
      ret()
      global bswapidx
      u8 15, 14, 13, 12, 11, 10, 9, 8, 7, 6, 5, 4, 3, 2, 1, 0
    result = a.finalize()

type GcmCryptFn* = proc(nrk, a, b, blk: pointer) {.cdecl, gcsafe.}
  ## Positional: (nrk, src, dst, blk) for seal, (nrk, dst, src, blk) for
  ## open — the kernel folds its 3rd argument in both cases.

const gcmWideStages* = 4 # 8-block stages per wide-kernel call (32 blocks)

when defined(amd64):
  proc assembleGcmCrypt32(R: int, forDecrypt: bool): ExecutableBuffer =
    ## Wide fused kernel: 32 blocks per call (4 inlined 8-block stages),
    ## one Nim->kernel transition and one prologue for four stages. Cuts
    ## the per-call overhead that dominated the 8-block kernel and lets
    ## the CPU overlap stage k+1's AES with stage k's GHASH chain
    ## (independent register sets). Pointer parking uses rbx/r12-r14
    ## (callee-saved on both ABIs) because the GHASH emitter needs
    ## rdi/rsi/rdx while the next stage's AES needs them back.
    var a = newAssembler(akX64)
    dynasm a:
      arch x64
      alias nrkp, rdi, rcx
      alias arg2p, rsi, rdx
      alias arg3p, rdx, r8
      alias blkp, rcx, r9
      push rbx
      push r12
      push r13
      push r14
      mov rbx, nrkp               # key schedule
      mov r12, arg2p              # seal: plaintext in, open: plaintext out
      mov r13, arg3p              # ciphertext (GHASH folds this) in both
      mov r14, blkp               # {ctr, acc, pow}
      sub rsp, 128                # counter scratch for the ctr head
    for k in 0 ..< gcmWideStages:
      let off = k * 128
      # --- counter build + AES for this stage ---
      when defined(windows):
        dynasm a:
          arch x64
          mov r9, r14
      else:
        dynasm a:
          arch x64
          mov rcx, r14
      emitAesCtrHead8(a)
      for i in 0 ..< aesJitBatch:
        let s = i
        let d = i * 16
        dynasm a:
          arch x64
          movdqu Rx(s), [rsp + d]
      when defined(windows):
        dynasm a:
          arch x64
          mov rcx, rbx
      else:
        dynasm a:
          arch x64
          mov rdi, rbx
      emitAesEncRounds8(a, R)
      let kd = R * 16
      when defined(windows):
        dynasm a:
          arch x64
          movdqu xmm8, [rcx + kd]
      else:
        dynasm a:
          arch x64
          movdqu xmm8, [rdi + kd]
      for i in 0 ..< aesJitBatch:
        let s = i
        let d = i * 16
        if forDecrypt:
          dynasm a:
            arch x64
            aesenclast Rx(s), xmm8
            movdqu xmm9, [r13 + off + d]
            pxor Rx(s), xmm9
            movdqu [r12 + off + d], Rx(s)
        else:
          dynasm a:
            arch x64
            aesenclast Rx(s), xmm8
            movdqu xmm9, [r12 + off + d]
            pxor Rx(s), xmm9
            movdqu [r13 + off + d], Rx(s)
      # --- GHASH this stage's ciphertext (always arg3) ---
      when defined(windows):
        dynasm a:
          arch x64
          mov rcx, r14
          add rcx, 16
          mov rdx, r14
          add rdx, 32
          mov r8, r13
          add r8, off
      else:
        dynasm a:
          arch x64
          mov rdi, r14
          add rdi, 16
          mov rsi, r14
          add rsi, 32
          mov rdx, r13
          add rdx, off
      emitGhashAgg8(a)
    dynasm a:
      arch x64
      add rsp, 128
      pop r14
      pop r13
      pop r12
      pop rbx
      ret()
      global bswapidx
      u8 15, 14, 13, 12, 11, 10, 9, 8, 7, 6, 5, 4, 3, 2, 1, 0
    result = a.finalize()

when defined(arm64):
  proc assembleGcmCrypt8A64(R: int, forDecrypt: bool): ExecutableBuffer =
    ## 8-block fused crypt (AAPCS64: x0=nrk, x1=a, x2=b/ciphertext,
    ## x3=blk={ctr,acc,pow}). Seal (forDecrypt=false): a=src/plain,
    ## b=dst/cipher; open: a=dst/plain-out, b=src/cipher-in. The GHASH
    ## half always folds x2. Counter scratch is a 128 B frame that is
    ## released before the GHASH emitter takes its own 64 B sub-frame.
    var a = newAssembler(akAarch64)
    dynasm a:
      arch aarch64
      sub sp, sp, 128
    # x3 = blk (ctr). Build counters at [sp], advance [x3] by 8.
    emitAesCtrHeadA64(a)
    ldStates8(a, 31, 0)
    emitAesEncRoundsA64(a, R)
    emitAesEncFinalA64(a, R)
    # xor with the plaintext/ciphertext pair, store the other side.
    for i in 0 ..< aesJitBatch:
      let d = i * 16
      if forDecrypt:
        dynasm a:
          arch aarch64
          ldr q30, [x2, d]
        a.pushU32(armEorVWord(i, i, 30))
        a.pushU32(armStrQWord(i, 1, d))
      else:
        dynasm a:
          arch aarch64
          ldr q30, [x1, d]
        a.pushU32(armEorVWord(i, i, 30))
        a.pushU32(armStrQWord(i, 2, d))
    dynasm a:
      arch aarch64
      add sp, sp, 128
      # GHASH over the ciphertext (always x2): acc=blk+16, pow=blk+32.
      add x0, x3, 16
      add x1, x3, 32
    emitGhashAgg8A64(a)
    dynasm a:
      arch aarch64
      ret()
    result = a.finalize()

  proc assembleGcmCrypt32A64(R: int, forDecrypt: bool): ExecutableBuffer =
    ## Wide fused kernel: 32 blocks per call (4 inlined 8-block stages).
    ## Pointer parking uses x19-x22 (callee-saved on AAPCS64) because the
    ## GHASH emitter needs x0-x2 while the next stage's AES needs them
    ## back. Counter scratch is [sp..sp+127]; saved regs live at
    ## [sp+128..sp+159] (frame is 160 B, 16-aligned). The GHASH emitter
    ## nests its own 64 B sub-frame per stage; the outer frame is
    ## preserved across the nest.
    var a = newAssembler(akAarch64)
    dynasm a:
      arch aarch64
      sub sp, sp, 160
      str x19, [sp, 128]
      str x20, [sp, 136]
      str x21, [sp, 144]
      str x22, [sp, 152]
      mov x19, x0
      mov x20, x1
      mov x21, x2
      mov x22, x3
    for k in 0 ..< gcmWideStages:
      let off = k * 128
      # --- counter build + AES for this stage ---
      dynasm a:
        arch aarch64
        mov x0, x19
        add x1, x20, off
        add x2, x21, off
        mov x3, x22
      emitAesCtrHeadA64(a)
      ldStates8(a, 31, 0)
      emitAesEncRoundsA64(a, R)
      emitAesEncFinalA64(a, R)
      for i in 0 ..< aesJitBatch:
        let d = i * 16
        if forDecrypt:
          dynasm a:
            arch aarch64
            ldr q30, [x2, d]
          a.pushU32(armEorVWord(i, i, 30))
          a.pushU32(armStrQWord(i, 1, d))
        else:
          dynasm a:
            arch aarch64
            ldr q30, [x1, d]
          a.pushU32(armEorVWord(i, i, 30))
          a.pushU32(armStrQWord(i, 2, d))
      # --- GHASH this stage's ciphertext (always b = x21+off) ---
      dynasm a:
        arch aarch64
        add x0, x22, 16
        add x1, x22, 32
        add x2, x21, off
      emitGhashAgg8A64(a)
    dynasm a:
      arch aarch64
      ldr x19, [sp, 128]
      ldr x20, [sp, 136]
      ldr x21, [sp, 144]
      ldr x22, [sp, 152]
      add sp, sp, 160
      ret()
    result = a.finalize()

when defined(amd64):
  import ./cpu_jit

  const gcmWideStagesYmm* = 4 ## 16-block stages per YMM wide call (64 blocks)

  proc assembleGcmCrypt16Ymm(R: int, forDecrypt: bool): ExecutableBuffer =
    ## 16-block fused crypt (VAES + VPCLMULQDQ): counter build, AES
    ## rounds over ymm0..7, xor, store, then the YMM agg16 GHASH fold
    ## with a single reduction. Same arg contract as the XMM narrow
    ## kernel: (nrk, src, dst, blk) seal, (nrk, dst, src, blk) open,
    ## with blk = {ctr, acc, pow, powY} and the YMM table at blk+288.
    var a = newAssembler(akX64)
    dynasm a:
      arch x64
      sub rsp, 256
    emitAesCtrHead16Ymm(a)
    for i in 0 ..< aesJitBatch:
      let s = i
      let d = i * 32
      dynasm a:
        arch x64
        vmovdqu Ry(s), [rsp + d]
    emitAesEncRoundsYmm(a, R)
    let kd = R * 16
    dynasm a:
      arch x64
      alias nrkp, rdi, rcx
      vmovdqu xmm8, [nrkp + kd]
      vperm2i128 ymm8, ymm8, ymm8, 0x00
    for i in 0 ..< aesJitBatch:
      let s = i
      let d = i * 32
      if forDecrypt:
        dynasm a:
          arch x64
          alias dstp, rsi, rdx
          alias srcp, rdx, r8
          vaesenclast Ry(s), Ry(s), ymm8
          vmovdqu ymm9, [srcp + d]
          vpxor Ry(s), Ry(s), ymm9
          vmovdqu [dstp + d], Ry(s)
      else:
        dynasm a:
          arch x64
          alias dstp, rdx, r8
          alias srcp, rsi, rdx
          vaesenclast Ry(s), Ry(s), ymm8
          vmovdqu ymm9, [srcp + d]
          vpxor Ry(s), Ry(s), ymm9
          vmovdqu [dstp + d], Ry(s)
    # GHASH over the just-stored ciphertext: by arg order the shared
    # emitter's srcp already reads dst. Rebind accp/powp from the dead
    # nrk/src slots (AES used no GP regs besides rax/r10/r11); the YMM
    # power table sits at blk+288.
    when defined(windows):
      dynasm a:
        arch x64
        alias blkp, rcx, r9
        mov rcx, blkp
        add rcx, 16
        mov rdx, blkp
        add rdx, 288
    else:
      dynasm a:
        arch x64
        alias blkp, rcx, r9
        mov rdi, blkp
        add rdi, 16
        mov rsi, blkp
        add rsi, 288
    emitGhashAgg16Ymm(a)
    dynasm a:
      arch x64
      add rsp, 256
      vzeroupper()
      ret()
      global bswapidx32
      u8 15, 14, 13, 12, 11, 10, 9, 8, 7, 6, 5, 4, 3, 2, 1, 0
      u8 15, 14, 13, 12, 11, 10, 9, 8, 7, 6, 5, 4, 3, 2, 1, 0
    result = a.finalize()

  proc assembleGcmCrypt64Ymm(R: int, forDecrypt: bool): ExecutableBuffer =
    ## Wide fused kernel: 64 blocks per call (4 inlined 16-block YMM
    ## stages). Same pointer parking as the XMM wide kernel (rbx/r12-r14
    ## callee-saved on both ABIs).
    var a = newAssembler(akX64)
    dynasm a:
      arch x64
      alias nrkp, rdi, rcx
      alias arg2p, rsi, rdx
      alias arg3p, rdx, r8
      alias blkp, rcx, r9
      push rbx
      push r12
      push r13
      push r14
      mov rbx, nrkp               # key schedule
      mov r12, arg2p              # seal: plaintext in, open: plaintext out
      mov r13, arg3p              # ciphertext (GHASH folds this) in both
      mov r14, blkp               # {ctr, acc, pow, powY}
      sub rsp, 256                # counter scratch for the ctr head
    for k in 0 ..< gcmWideStagesYmm:
      let off = k * 256
      # --- counter build + AES for this stage ---
      when defined(windows):
        dynasm a:
          arch x64
          mov r9, r14
      else:
        dynasm a:
          arch x64
          mov rcx, r14
      emitAesCtrHead16Ymm(a)
      for i in 0 ..< aesJitBatch:
        let s = i
        let d = i * 32
        dynasm a:
          arch x64
          vmovdqu Ry(s), [rsp + d]
      when defined(windows):
        dynasm a:
          arch x64
          mov rcx, rbx
      else:
        dynasm a:
          arch x64
          mov rdi, rbx
      emitAesEncRoundsYmm(a, R)
      let kd = R * 16
      when defined(windows):
        dynasm a:
          arch x64
          vmovdqu xmm8, [rcx + kd]
          vperm2i128 ymm8, ymm8, ymm8, 0x00
      else:
        dynasm a:
          arch x64
          vmovdqu xmm8, [rdi + kd]
          vperm2i128 ymm8, ymm8, ymm8, 0x00
      for i in 0 ..< aesJitBatch:
        let s = i
        let d = i * 32
        if forDecrypt:
          dynasm a:
            arch x64
            vaesenclast Ry(s), Ry(s), ymm8
            vmovdqu ymm9, [r13 + off + d]
            vpxor Ry(s), Ry(s), ymm9
            vmovdqu [r12 + off + d], Ry(s)
        else:
          dynasm a:
            arch x64
            vaesenclast Ry(s), Ry(s), ymm8
            vmovdqu ymm9, [r12 + off + d]
            vpxor Ry(s), Ry(s), ymm9
            vmovdqu [r13 + off + d], Ry(s)
      # --- GHASH this stage's ciphertext (always arg3) ---
      when defined(windows):
        dynasm a:
          arch x64
          mov rcx, r14
          add rcx, 16
          mov rdx, r14
          add rdx, 288
          mov r8, r13
          add r8, off
      else:
        dynasm a:
          arch x64
          mov rdi, r14
          add rdi, 16
          mov rsi, r14
          add rsi, 288
          mov rdx, r13
          add rdx, off
      emitGhashAgg16Ymm(a)
    dynasm a:
      arch x64
      add rsp, 256
      pop r14
      pop r13
      pop r12
      pop rbx
      vzeroupper()
      ret()
      global bswapidx32
      u8 15, 14, 13, 12, 11, 10, 9, 8, 7, 6, 5, 4, 3, 2, 1, 0
      u8 15, 14, 13, 12, 11, 10, 9, 8, 7, 6, 5, 4, 3, 2, 1, 0
    result = a.finalize()

var gGcmLock: Lock
initLock(gGcmLock)
var gGcmEnc: array[3, ExecutableBuffer]
var gGcmDec: array[3, ExecutableBuffer]
var gGcmWideEnc: array[3, ExecutableBuffer]
var gGcmWideDec: array[3, ExecutableBuffer]
when defined(amd64):
  var gGcmYmmEnc: array[3, ExecutableBuffer]
  var gGcmYmmDec: array[3, ExecutableBuffer]
  var gGcmYmmWideEnc: array[3, ExecutableBuffer]
  var gGcmYmmWideDec: array[3, ExecutableBuffer]
var gGcmReady: Atomic[bool]

proc gcmRoundsIndex(rounds: int): int =
  if rounds < 10 or rounds > 14 or (rounds and 1) == 1:
    raise newException(ValueError, "gcm_jit needs 10/12/14 rounds")
  (rounds div 2) - 5

proc ensureGcmJit() =
  if gGcmReady.load(moAcquire):
    return
  withLock(gGcmLock):
    if gGcmReady.load(moRelaxed):
      return
    const jitRounds = [10, 12, 14]
    for idx in 0 ..< 3:
      when defined(amd64):
        gGcmEnc[idx] = assembleGcmCrypt8(jitRounds[idx], false)
        gGcmDec[idx] = assembleGcmCrypt8(jitRounds[idx], true)
        gGcmWideEnc[idx] = assembleGcmCrypt32(jitRounds[idx], false)
        gGcmWideDec[idx] = assembleGcmCrypt32(jitRounds[idx], true)
        gGcmYmmEnc[idx] = assembleGcmCrypt16Ymm(jitRounds[idx], false)
        gGcmYmmDec[idx] = assembleGcmCrypt16Ymm(jitRounds[idx], true)
        gGcmYmmWideEnc[idx] = assembleGcmCrypt64Ymm(jitRounds[idx], false)
        gGcmYmmWideDec[idx] = assembleGcmCrypt64Ymm(jitRounds[idx], true)
      elif defined(arm64):
        gGcmEnc[idx] = assembleGcmCrypt8A64(jitRounds[idx], false)
        gGcmDec[idx] = assembleGcmCrypt8A64(jitRounds[idx], true)
        gGcmWideEnc[idx] = assembleGcmCrypt32A64(jitRounds[idx], false)
        gGcmWideDec[idx] = assembleGcmCrypt32A64(jitRounds[idx], true)
    gGcmReady.store(true, moRelease)

proc gcmCrypt8JitAvailable*(): bool =
  when defined(arm64):
    if not cpuHasArmCrypto():
      return false
    if not cpuHasArmPmull():
      return false
  try:
    ensureGcmJit()
  except CatchableError:
    return false
  true

proc gcmCrypt8Jit*(rounds: int, nrk: pointer, dst, src, blk: BytePtr,
                    decrypt: bool = false) =
  ## Crypt exactly 8 blocks through (nrk/rounds) with GCM counter state
  ## at `blk` ({ctr, acc, pow} block, see module header). Advances ctr
  ## by 8, folds into acc. Seal folds the ciphertext written to dst;
  ## open (`decrypt=true`) folds the ciphertext read from src.
  ensureGcmJit()
  let idx = gcmRoundsIndex(rounds)
  if decrypt:
    let f = cast[GcmCryptFn](gGcmDec[idx].ptrAt(AssemblyOffset(0)))
    f(nrk, cast[pointer](dst), cast[pointer](src), cast[pointer](blk))
  else:
    let f = cast[GcmCryptFn](gGcmEnc[idx].ptrAt(AssemblyOffset(0)))
    f(nrk, cast[pointer](src), cast[pointer](dst), cast[pointer](blk))

proc gcmCrypt32Jit*(rounds: int, nrk: pointer, dst, src, blk: BytePtr,
                     decrypt: bool = false) =
  ## Crypt exactly 32 blocks per call (4 inlined 8-block stages) with
  ## the same contract as `gcmCrypt8Jit`: advances ctr by 32, folds all
  ## 32 ciphertext blocks into acc. Requires AVX-free SSE/AESNI/PCLMUL
  ## like the 8-block kernel.
  ensureGcmJit()
  let idx = gcmRoundsIndex(rounds)
  if decrypt:
    let f = cast[GcmCryptFn](gGcmWideDec[idx].ptrAt(AssemblyOffset(0)))
    f(nrk, cast[pointer](dst), cast[pointer](src), cast[pointer](blk))
  else:
    let f = cast[GcmCryptFn](gGcmWideEnc[idx].ptrAt(AssemblyOffset(0)))
    f(nrk, cast[pointer](src), cast[pointer](dst), cast[pointer](blk))

proc gcmCrypt32Fn*(rounds: int, decrypt: bool): GcmCryptFn =
  ## Resolved wide-kernel entry point, for bulk loops that call it many
  ## times per message: hoists `ensureGcmJit` + round dispatch out of
  ## the per-chunk path (~20 cycles × 32 calls per 16 KiB record).
  ## Caller must have checked `gcmCrypt8JitAvailable`.
  ensureGcmJit()
  let idx = gcmRoundsIndex(rounds)
  if decrypt:
    cast[GcmCryptFn](gGcmWideDec[idx].ptrAt(AssemblyOffset(0)))
  else:
    cast[GcmCryptFn](gGcmWideEnc[idx].ptrAt(AssemblyOffset(0)))

when defined(amd64):
  proc gcmCrypt16YmmJitAvailable*(): bool =
    ## VAES bulk path usable (gate + assembly). False without
    ## VAES/VPCLMULQDQ, without exec memory, or with
    ## NIMCYPHER_NO_VAES=1 — caller falls back to the XMM kernels.
    if not cpuHasVaesBulk():
      return false
    try:
      ensureGcmJit()
    except CatchableError:
      return false
    true

  proc gcmCrypt16YmmJit*(rounds: int, nrk: pointer, dst, src: BytePtr,
      blk: BytePtr, decrypt: bool = false) =
    ## Crypt exactly 16 blocks with the YMM fused kernel: advances ctr
    ## by 16, folds into acc. Same positional contract as the XMM
    ## narrow kernel; `blk` is {ctr, acc, pow, powY}.
    ensureGcmJit()
    let idx = gcmRoundsIndex(rounds)
    if decrypt:
      let f = cast[GcmCryptFn](gGcmYmmDec[idx].ptrAt(AssemblyOffset(0)))
      f(nrk, cast[pointer](dst), cast[pointer](src), cast[pointer](blk))
    else:
      let f = cast[GcmCryptFn](gGcmYmmEnc[idx].ptrAt(AssemblyOffset(0)))
      f(nrk, cast[pointer](src), cast[pointer](dst), cast[pointer](blk))

  proc gcmCrypt64YmmJit*(rounds: int, nrk: pointer, dst, src: BytePtr,
      blk: BytePtr, decrypt: bool = false) =
    ## Crypt exactly 64 blocks per call (4 inlined 16-block stages).
    ensureGcmJit()
    let idx = gcmRoundsIndex(rounds)
    if decrypt:
      let f = cast[GcmCryptFn](gGcmYmmWideDec[idx].ptrAt(AssemblyOffset(0)))
      f(nrk, cast[pointer](dst), cast[pointer](src), cast[pointer](blk))
    else:
      let f = cast[GcmCryptFn](gGcmYmmWideEnc[idx].ptrAt(AssemblyOffset(0)))
      f(nrk, cast[pointer](src), cast[pointer](dst), cast[pointer](blk))

  proc gcmCrypt64YmmFn*(rounds: int, decrypt: bool): GcmCryptFn =
    ## Resolved YMM wide-kernel entry point (hoists ensure + dispatch).
    ## Caller must have checked `gcmCrypt16YmmJitAvailable`.
    ensureGcmJit()
    let idx = gcmRoundsIndex(rounds)
    if decrypt:
      cast[GcmCryptFn](gGcmYmmWideDec[idx].ptrAt(AssemblyOffset(0)))
    else:
      cast[GcmCryptFn](gGcmYmmWideEnc[idx].ptrAt(AssemblyOffset(0)))
