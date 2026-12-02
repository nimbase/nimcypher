# SHA-512 compression via ARMv8 SHA512 instructions, dynasm-assembled.
#
# (arm64 only. amd64 has no SHA-512 instructions, and single-stream
# compression offers no SIMD parallelism, so x86 stays scalar.)
#
# One call compresses exactly one 128-byte block:
# `sha512CompressJit(state, blk, k)`, where `state` is 8 native-endian
# uint64 (A..H in/out), `blk` is the 128 wire bytes, and `k` is the 80
# round-constant uint64 (native order, i.e. `sha512.K`).
#
# The round structure follows OpenSSL's `sha512_block_armv8`
# (dot-asm, `crypto/sha/asm/sha512-armv8.pl`), which is the reference
# sequence for these instructions: state pairs in H[0..3] (AB/CD/EF/GH,
# lane order IS memory order, no transpose), message in MSG[0..7] (loaded
# big-endian wire bytes + rev64 per 64-bit lane), K pairs in W0/W1, and a
# 5-register rotating H window plus an 8-register rotating MSG window
# (both tracked in Nim at assembly time; no runtime moves). Per 2-round
# group:
#   W0 += MSG[0] (W+K); halve-swap W0; fg/de = halves of (H[2..3],H[1..2])
#   H[3] += W0 ("T1 + H + K"); su0(MSG[0], MSG[1]); m = halves(MSG[4..5])
#   H[3] = sha512h(H[3], fg, de)   (two rounds' T1 chain)
#   MSG[0] = sha512su1(MSG[0], MSG[7], m); H[4] = H[1] + H[3] ("D + T1")
#   H[3] = sha512h2(H[3], H[1], H[0])     (two rounds' T2 chain)
# then rotate. Feed-forward adds the saved input pairs at the end.
#
# Instruction semantics were taken from QEMU's crypto_helper.c
# (bit-exact, little-endian lane order) and the whole sequence was
# proven against the scalar FIPS model over random messages by an
# instruction-level emulator before the kernel was written.
#
# Only v0..v7, v16..v23 and v26..v31 are touched (all caller-saved on
# AAPCS64; v8..v15 are never used). Vector ALU goes through raw words
# (the aarch64 DSL only covers scalar/GP forms); ldr/str/ret use raw
# words too, because every vector register rotates (the DSL cannot take
# dynamic indices). AAPCS64 args: x0 = state, x1 = blk, x2 = k.
#
# This file is dual-licensed under BSD-2-Clause OR CC0-1.0.

when not defined(amd64) and not defined(arm64):
  {.error: "sha512_jit requires amd64 or arm64.".}

import dynasm
import std/locks
import std/atomics

when defined(arm64):
  import ./cpu_jit

const sha512JitBlockSize* = 128

type
  Sha512CompressFn* = proc(state, blk, k: pointer) {.cdecl, gcsafe.}

# ARMv8 SHA512 word encoders. Pure bit manipulation, compiled on every
# host so the clang-pinned goldens in tests/tsha512_jit run everywhere
# (same split as the SHA-256 words in internal/sha256_jit).
# Bases are exact bytes from `llvm-mc -triple=aarch64 -mattr=+sha3`
# (cross-checked against OpenSSL's unsha512 opcode table):
# sha512h = 0xCE608000, sha512h2 = 0xCE608400,
# sha512su0 = 0xCEC08000, sha512su1 = 0xCE608800,
# add.2d = 0x4EE08400, rev64.16b = 0x4E200800,
# orr.16b (move) = 0x4EA01C00, ext.16b = 0x6E000000 (imm #8 = 8 shl 11),
# ldr Q = 0x3DC00000, str Q = 0x3D800000 (offsets 16-scaled, as in
# internal/aes_jit's armLdrQWord/armStrQWord).
const
  armSha512HBase* = 0xCE608000'u32
  armSha512H2Base* = 0xCE608400'u32
  armSha512Su0Base* = 0xCEC08000'u32
  armSha512Su1Base* = 0xCE608800'u32
  armAddV2dBase* = 0x4EE08400'u32
  armRev64B16Base* = 0x4E200800'u32
  armOrrV16Base512* = 0x4EA01C00'u32
  armExtB16Base* = 0x6E000000'u32
  armLdrQBase512* = 0x3DC00000'u32
  armStrQBase512* = 0x3D800000'u32

func armShaWord2*(base: uint32, rd, rn: int): uint32 {.inline.} =
  ## 2-operand crypto/SIMD form: Rd[4:0] Rn[9:5].
  base or uint32(rd and 31) or (uint32(rn and 31) shl 5)

func armShaWord3*(base: uint32, rd, rn, rm: int): uint32 {.inline.} =
  ## 3-operand form: Rd[4:0] Rn[9:5] Rm[20:16].
  base or uint32(rd and 31) or (uint32(rn and 31) shl 5) or
    (uint32(rm and 31) shl 16)

func armExtWord*(rd, rn, rm: int): uint32 {.inline.} =
  ## ext Vd.16b,Vn.16b,Vm.16b,#8 (fixed shift for the halveswaps).
  armExtB16Base or uint32(rd and 31) or (uint32(rn and 31) shl 5) or
    (uint32(rm and 31) shl 16) or (8'u32 shl 11)

func armMemQWord*(base: uint32, rt, rn: int, off: int): uint32 {.inline.} =
  ## ldr/str Qt,[Xn,#off] (unsigned 16-scaled offset, like aes_jit's).
  base or uint32(rt and 31) or (uint32(rn and 31) shl 5) or
    (uint32(off shr 4 and 0xFFF) shl 10)

var
  gSha512Lock: Lock
  gSha512Buf: ExecutableBuffer
  gSha512Ready: Atomic[bool]

when defined(arm64):
  proc assembleCompress(): ExecutableBuffer =
    ## AAPCS64 args: x0 = state, x1 = blk, x2 = k.
    ## v0..v3 = H pairs, v4 = H temp; v5/v6 = W0/W1;
    ## v7/v30/v31 = fg/de/m9_10 temps; v16..v23 = MSG window;
    ## v26..v29 = saved input pairs. All caller-saved.
    var a = newAssembler(akAarch64)
    template raw(w: uint32) =
      a.pushU32(w)
    template alu3(base: uint32, rd, rn, rm: int) =
      raw(armShaWord3(base, rd, rn, rm))
    template alu2(base: uint32, rd, rn: int) =
      raw(armShaWord2(base, rd, rn))
    # Entry: state pairs straight in (lane order IS memory order,
    # no transpose); offload a copy for feed-forward.
    var H = [0, 1, 2, 3, 4]
    var MSG = [16, 17, 18, 19, 20, 21, 22, 23]
    var W0 = 5
    var W1 = 6
    const FG = 7
    const DE = 30
    const M910 = 31
    const SV = [26, 27, 28, 29]
    for i in 0 ..< 4:
      raw(armMemQWord(armLdrQBase512, H[i], 0, i * 16))
      raw(armShaWord3(armOrrV16Base512, SV[i], H[i], H[i]))
    # Message words + byte-swap (rev64 = bswap per 64-bit lane).
    for i in 0 ..< 8:
      raw(armMemQWord(armLdrQBase512, MSG[i], 1, i * 16))
      raw(armShaWord2(armRev64B16Base, MSG[i], MSG[i]))
    # First K pair.
    raw(armMemQWord(armLdrQBase512, W0, 2, 0))
    # 40 x 2-round groups. Window contents rotate in Nim; the H
    # permutation has order 5 and MSG 8, so after 40 iterations every
    # name is back where it started (40 mod 5 == 0).
    for rnd in 0 ..< 40:
      if rnd < 39:
        raw(armMemQWord(armLdrQBase512, W1, 2, (rnd + 1) * 16))
      alu3(armAddV2dBase, W0, W0, MSG[0]) # W0 += MSG[0] (W+K)
      raw(armExtWord(W0, W0, W0)) # halve-swap
      raw(armExtWord(FG, H[2], H[3]))
      raw(armExtWord(DE, H[1], H[2]))
      alu3(armAddV2dBase, H[3], H[3], W0) # H[3] += W0
      alu2(armSha512Su0Base, MSG[0], MSG[1])
      raw(armExtWord(M910, MSG[4], MSG[5]))
      alu3(armSha512HBase, H[3], FG, DE)
      alu3(armSha512Su1Base, MSG[0], MSG[7], M910)
      alu3(armAddV2dBase, H[4], H[1], H[3]) # H[4] = D + T1
      alu3(armSha512H2Base, H[3], H[1], H[0])
      # Rotate: W0<->W1, MSG left, H = [H3,H0,H4,H2,H1].
      # NOTE: rotations must go through a temp; `H = [H[3], ...]`
      # assigns element-wise in place and reads back overwritten
      # slots (same caveat as the SHA-256 window in sha256_jit).
      let wn = W1
      W1 = W0
      W0 = wn
      let Mn = [MSG[1], MSG[2], MSG[3], MSG[4], MSG[5], MSG[6], MSG[7],
                MSG[0]]
      MSG = Mn
      let Hn = [H[3], H[0], H[4], H[2], H[1]]
      H = Hn
    # Feed-forward + store (H names are back at v0..v3 by the rotation
    # order, but the tracked names are authoritative regardless).
    for i in 0 ..< 4:
      alu3(armAddV2dBase, H[i], H[i], SV[i])
      raw(armMemQWord(armStrQBase512, H[i], 0, i * 16))
    dynasm a:
      arch aarch64
      ret()
    result = a.finalize()

  proc ensureSha512Jit() =
    if gSha512Ready.load(moAcquire):
      return
    withLock(gSha512Lock):
      if gSha512Ready.load(moRelaxed):
        return
      gSha512Buf = assembleCompress()
      gSha512Ready.store(true, moRelease)

  proc sha512JitAvailable*(): bool =
    ## True when the SHA kernel is assembled and the CPU supports the
    ## ARMv8 SHA512 block. Callers fall back to the scalar compressor
    ## otherwise.
    if not cpuHasArmSha512():
      return false
    try:
      ensureSha512Jit()
    except CatchableError:
      return false
    true

  proc sha512CompressJit*(state, blk, k: pointer) =
    ## `state` = 8 native-endian uint64 (A..H, in/out), `blk` = 128
    ## input bytes, `k` = 80 round-constant uint64.
    ensureSha512Jit()
    let f = cast[Sha512CompressFn](
      gSha512Buf.ptrAt(AssemblyOffset(0)))
    f(state, blk, k)

  proc dumpSha512Kernel*(path: string) =
    var buf = assembleCompress()
    var bytes = newString(buf.len)
    copyMem(addr bytes[0], buf.ptrAt(AssemblyOffset(0)), buf.len)
    writeFile(path, bytes)
    buf.destroy()
