# Runtime CPU feature gates for dynasm JIT kernels.
#
# amd64: AVX2 with OS YMM support (CPUID.07:EBX[5] + CPUID.01:ECX[27]
#   OSXSAVE + XCR0 via XGETBV), plus a functional vpaddd smoke test, since
#   at least one host class misexecutes certain VEX forms even with the
#   right CPUID bits (cf. mulx). Also SHA-NI (CPUID.07:EBX[29]) for the
#   SHA-256 compression kernel — CPUID only, plus the
#   NIMCYPHER_NO_SHA_NI env escape; no execution probe (see below).
#   VAES + VPCLMULQDQ (CPUID.07:ECX[9,10]) for the bulk AES/GCM path —
#   CPUID plus a fork-isolated functional probe (legacy-vs-VEX
#   equivalence + YMM lane check), like the SHA-NI gate, with the
#   NIMCYPHER_NO_VAES escape. A throughput rule keeps 256-bit VEX to
#   full-rate silicon (GenuineIntel or AVX512F, i.e. Zen 4+ on AMD);
#   NIMCYPHER_FORCE_VAES=1 bypasses only that rule for measurement.
# arm64: ARMv8 Crypto Extensions (AESE/AESD + AESMC/AESIMC) for the AES JIT
#   kernels in `internal/aes_jit` — the only JIT backend on arm64. Two
#   layers: the OS-sanctioned feature query first, then a functional AESE
#   smoke test assembled with dynasm itself (backstop for misexecuting
#   hosts and heterogeneous SoCs, mirroring the x64 style).
#   - Linux: getauxval(AT_HWCAP) & HWCAP_AES. HWCAP_AES is defined as
#     ID_AA64ISAR0_EL1.AES == 0b0001 (kernel Documentation/arch/arm64/
#     elf_hwcaps.rst); the same doc warns that executing a missing
#     extension is unpredictable — not guaranteed SIGILL — so the query
#     gates any execution. (HWCAP_AES = 1 shl 3, AT_HWCAP = 16: stable
#     UAPI in arch/arm64/include/uapi/asm/hwcap.h.)
#   - macOS: always true. macOS arm64 only runs on Apple Silicon, which
#     always has FEAT_AES; no query needed.
#   - Other OSes: false (scalar fallback). Safe direction: a wrong true
#     would SIGILL inside JITted AES.
# Results are cached process-wide.
#
# This file is dual-licensed under BSD-2-Clause OR CC0-1.0.

when not defined(amd64) and not defined(arm64):
  {.error: "cpu_jit currently requires amd64 or arm64.".}

import dynasm
import std/locks
import std/atomics
import std/os

var gCpuLock: Lock
initLock(gCpuLock) # module init runs single-threaded at startup

when defined(amd64):
  var gAvx2State: Atomic[int] # -1 unknown, 0 no, 1 yes
  gAvx2State.store(-1, moRelaxed)

  proc detectAvx2(): bool =
    ## One-shot detector; may raise on assembly/exec failure.
    # CPUID.07:EBX[5] + CPUID.01:ECX[27] (OSXSAVE) + XCR0[2:1].
    var a = newAssembler(akX64)
    dynasm a:
      arch x64
      push rbx
      mov eax, 7
      `xor` ecx, ecx
      cpuid()
      mov edx, 32 # 1 shl 5
      test ebx, edx
      setnz al # avx2 bit
      movzx esi, al # park (2nd cpuid destroys eax)
      mov eax, 1
      cpuid()
      mov edx, 0x08000000 # 1 shl 27
      test ecx, edx
      setnz cl # osxsave bit
      movzx edi, cl # park (xgetbv needs ecx = 0)
      `xor` ecx, ecx
      xgetbv() # xcr0 -> edx:eax
      `and` eax, 6
      cmp eax, 6
      setz dl # SSE+AVX state bits
      movzx edx, dl # park
      `and` esi, edi
      `and` esi, edx
      mov eax, esi
      pop rbx
      ret()
    var buf = a.finalize()
    type CpuidFn = proc(): int32 {.cdecl.}
    let f = cast[CpuidFn](buf.ptrAt(AssemblyOffset(0)))
    let r = f()
    buf.destroy()
    if r == 0:
      return false
    # Functional smoke test: vpaddd ymm (the workhorse op).
    var b = newAssembler(akX64)
    var x = [1'u8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
             0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]
    var y = [2'u8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
             3'u8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]
    var o: array[32, uint8]
    dynasm b:
      arch x64
      alias aptr, rdi, rcx
      alias bptr, rsi, rdx
      alias outptr, rdx, r8
      vmovdqu ymm0, [aptr]
      vmovdqu ymm1, [bptr]
      vpaddd ymm0, ymm0, ymm1
      vmovdqu [outptr], ymm0
      vzeroupper()
      ret()
    var buf2 = b.finalize()
    type ArithFn = proc(a, b, c: pointer) {.cdecl.}
    cast[ArithFn](buf2.ptrAt(AssemblyOffset(0)))(addr x, addr y, addr o)
    buf2.destroy()
    o[0] == 3 and o[16] == 3

  proc cpuHasAvx2*(): bool =
    ## AVX2 with OS YMM support, verified functionally.
    if gAvx2State.load(moAcquire) >= 0:
      return gAvx2State.load(moRelaxed) == 1
    var ok = false
    try:
      acquire(gCpuLock)
      try:
        if gAvx2State.load(moRelaxed) < 0:
          ok = detectAvx2()
          gAvx2State.store(if ok: 1 else: 0, moRelease)
        else:
          ok = gAvx2State.load(moRelaxed) == 1
      finally:
        release(gCpuLock)
    except CatchableError:
      ok = false
    ok

  # SHA-NI (sha256rnds2/msg1/msg2), vendor-neutral: CPUID.07H:EBX[29] is
  # documented identically by Intel and AMD. CPUID alone is NOT enough:
  # some VM fleets (incl. the GitHub ubuntu-latest pool, which also shows
  # broken MULX) advertise the bit but fault on the instruction. So the
  # gate is a *functional* probe — executed in a forked child, because a
  # faulting probe in-process would SIGILL the whole program. POSIX only;
  # elsewhere CPUID + the env escape, and a wrong-true costs a fault, so
  # platforms without fork keep the conservative CPUID answer.
  # NIMCYPHER_NO_SHA_NI=1 forces the scalar path and doubles as the
  # deterministic fallback-test hook.
  var gShaNiState: Atomic[int] # -1 unknown, 0 no, 1 yes
  gShaNiState.store(-1, moRelaxed)

  func rotrSha(x: uint32, n: int): uint32 {.inline.} =
    (x shr n) or (x shl (32 - n))

  func sig0Sha(x: uint32): uint32 {.inline.} =
    rotrSha(x, 7) xor rotrSha(x, 18) xor (x shr 3)

  proc shaNiProbe(): bool =
    ## Executes one `sha256msg1` and checks the result against the
    ## scalar sigma0 formula. MUST run in an isolated process: it faults
    ## on hosts that advertise SHA-NI but cannot execute it.
    var aa: array[4, uint32] = [1'u32, 2'u32, 3'u32, 4'u32]
    var bb: array[4, uint32] = [0'u32, 0'u32, 0'u32, 5'u32]
    var oo: array[4, uint32]
    var a = newAssembler(akX64)
    dynasm a:
      arch x64
      alias aptr, rdi, rcx
      alias bptr, rsi, rdx
      alias outptr, rdx, r8
      movdqu xmm0, [aptr]
      movdqu xmm1, [bptr]
      sha256msg1 xmm0, xmm1
      movdqu [outptr], xmm0
      ret()
    var buf = a.finalize()
    type Fn = proc(a, b, o: pointer) {.cdecl.}
    cast[Fn](buf.ptrAt(AssemblyOffset(0)))(
      addr aa[0], addr bb[0], addr oo[0])
    buf.destroy()
    # MSG1: DEST[i] = A[i] + sigma0(A[i+1]) (i<3), DEST[3] = A[3]+sigma0(B[0])
    oo[0] == aa[0] + sig0Sha(aa[1]) and
      oo[1] == aa[1] + sig0Sha(aa[2]) and
      oo[2] == aa[2] + sig0Sha(aa[3]) and
      oo[3] == aa[3] + sig0Sha(bb[0])

  when defined(posix):
    import std/posix

    proc posixExit(code: cint) {.importc: "_exit", header: "<unistd.h>".}

    proc shaNiProbeIsolated(): bool =
      ## Run `shaNiProbe` in a child; a SIGILL/SIGSEGV there means the
      ## instruction is unusable here. The child reports one byte.
      var fds: array[2, cint]
      if pipe(fds) != 0:
        return false
      let pid = fork()
      if pid < 0:
        discard close(fds[0])
        discard close(fds[1])
        return false
      if pid == 0:
        discard close(fds[0])
        # Default disposition: if the instruction faults, the child must
        # die silently instead of running the Nim signal reporter.
        discard signal(SIGILL, SIG_DFL)
        discard signal(SIGSEGV, SIG_DFL)
        let ok = shaNiProbe()
        var b = if ok: '1' else: '0'
        discard write(fds[1], addr b, 1)
        posixExit(0)
      discard close(fds[1])
      var b = '0'
      let n = read(fds[0], addr b, 1)
      discard close(fds[0])
      var status: cint
      discard waitpid(pid, status, 0)
      n == 1 and b == '1'

  elif defined(windows):
    # No fork: catch the fault with a vectored exception handler and
    # longjmp back to the probe site. Reached only for the one-time
    # probe; the handler is removed immediately after.
    type
      CJmpBuf {.importc: "jmp_buf", header: "<setjmp.h>", bycopy.} = object
      ExcRecord {.importc: "EXCEPTION_RECORD", header: "<windows.h>",
                   bycopy.} = object
        code {.importc: "ExceptionCode".}: uint32
      ExcPointers {.importc: "EXCEPTION_POINTERS", header: "<windows.h>",
                     bycopy.} = object
        rec {.importc: "ExceptionRecord".}: ptr ExcRecord

    const
      EXCEPTION_ACCESS_VIOLATION = 0xC0000005'u32
      EXCEPTION_ILLEGAL_INSTRUCTION = 0xC000001D'u32

    proc cSetjmp(env: var CJmpBuf): cint
        {.importc: "setjmp", header: "<setjmp.h>".}
    proc cLongjmp(env: var CJmpBuf, val: cint)
        {.importc: "longjmp", header: "<setjmp.h>".}
    proc addVeh(first: uint32, h: pointer): pointer
        {.importc: "AddVectoredExceptionHandler", stdcall,
          dynlib: "kernel32.dll".}
    proc removeVeh(h: pointer): uint32
        {.importc: "RemoveVectoredExceptionHandler", stdcall,
          dynlib: "kernel32.dll".}

    var
      gProbeEnv: CJmpBuf
      gProbeArmed: bool

    proc probeHandler(info: ptr ExcPointers): cint {.stdcall.} =
      if gProbeArmed and info != nil and info.rec != nil and
          info.rec.code in [EXCEPTION_ILLEGAL_INSTRUCTION,
                            EXCEPTION_ACCESS_VIOLATION]:
        gProbeArmed = false
        cLongjmp(gProbeEnv, 1)
      0

    proc shaNiProbeIsolated(): bool =
      let h = addVeh(1, cast[pointer](probeHandler))
      if h == nil:
        return false
      gProbeArmed = true
      if cSetjmp(gProbeEnv) == 0:
        result = shaNiProbe()
      else:
        result = false
      gProbeArmed = false
      discard removeVeh(h)

  proc detectShaNi(): bool =
    if getEnv("NIMCYPHER_NO_SHA_NI") == "1":
      return false
    # CPUID first: cheap and avoids forking on hosts without the feature.
    var a = newAssembler(akX64)
    dynasm a:
      arch x64
      push rbx
      mov eax, 7
      `xor` ecx, ecx
      cpuid()
      mov edx, 536870912 # 1 shl 29
      test ebx, edx
      setnz al
      movzx eax, al
      pop rbx
      ret()
    var buf = a.finalize()
    type Fn = proc(): int32 {.cdecl.}
    let r = cast[Fn](buf.ptrAt(AssemblyOffset(0)))()
    buf.destroy()
    if r == 0:
      return false
    when defined(posix) or defined(windows):
      if not shaNiProbeIsolated():
        echo "nimcypher: CPUID advertises SHA-NI but it faults on this " &
          "host (broken VM CPUID passthrough?); using the scalar SHA-256 path"
        return false
      true
    else:
      true # no fault isolation available: trust CPUID (documented)

  proc cpuHasShaNi*(): bool =
    ## SHA-NI usable here: CPUID says yes, a functional probe (in a child
    ## process where fork is available) confirms it, and the operator did
    ## not set NIMCYPHER_NO_SHA_NI=1.
    if gShaNiState.load(moAcquire) >= 0:
      return gShaNiState.load(moRelaxed) == 1
    var ok = false
    try:
      acquire(gCpuLock)
      try:
        if gShaNiState.load(moRelaxed) < 0:
          ok = detectShaNi()
          gShaNiState.store(if ok: 1 else: 0, moRelease)
        else:
          ok = gShaNiState.load(moRelaxed) == 1
      finally:
        release(gCpuLock)
    except CatchableError:
      ok = false
    ok

  # Eager probe: fork() is only safe while the process is still
  # single-threaded, and module init runs before any user thread starts.
  # Everything below is a cached read.
  gShaNiState.store(if detectShaNi(): 1 else: 0, moRelease)

  # x86 SHA512 (VSHA512MSG1/MSG2/RNDS2, VEX.256.F2.0F38.CC/CD/CB).
  # CPUID.(EAX=7,ECX=1):EAX[0] per Intel SDM, plus a fork-isolated
  # functional vsha512msg1 probe (like SHA-NI: CPUID alone is not
  # trusted on broken VM passthrough), with NIMCYPHER_NO_SHA_NI=1 as
  # the deterministic fallback-test escape (same env as SHA-NI/ARM
  # SHA512: one switch for all SHA HW). No throughput rule (unlike
  # VAES): VEX.256 integer ALU is full-rate even where double-pumped
  # (same uops as 2x XMM, plus VEX saves moves), so any HW is a win.
  # Zen 3 lacks the bit entirely (very new HW: Zen 5+/Arrow Lake+),
  # so this stays scalar/SIMD there; goldens in dynasm prove encoders.
  var gSha512x86State: Atomic[int] # -1 unknown, 0 no, 1 yes
  gSha512x86State.store(-1, moRelaxed)

  func rotrSha64(x: uint64, n: int): uint64 {.inline.} =
    (x shr n) or (x shl (64 - n))

  func s0Sha512(x: uint64): uint64 {.inline.} =
    rotrSha64(x, 1) xor rotrSha64(x, 8) xor (x shr 7)

  proc sha512x86Probe(): bool =
    ## Executes one `vsha512msg1` and checks dst[3] against scalar s0.
    ## MUST run isolated: faults where CPUID advertises SHA512 but the
    ## CPU cannot execute it. VEX.256: dst ymm, src1 ymm, src2 xmm/m128.
    ## Layout (Intel pseudocode): W[0..3]=A[0..3], W[4]=B[0];
    ## dst[3]=W[3]+s0(W[4]), so with A=[0,0,0,7], B=[5,0] (=W[4]=5),
    ## dst[3]=7+s0(5). Check low lane? Actually dst is ymm (4 words):
    ## dst[0]=W[0]+s0(W[1]), dst[1]=W[1]+s0(W[2]), dst[2]=W[2]+s0(W[3]),
    ## dst[3]=W[3]+s0(W[4]). With A=[1,2,3,4] (W0..3), B=[5,0] (W4=5):
    ## dst[0]=1+s0(2), dst[1]=2+s0(3), dst[2]=3+s0(4), dst[3]=4+s0(5).
    var aa: array[4, uint64] = [1'u64, 2'u64, 3'u64, 4'u64]
    var bb: array[2, uint64] = [5'u64, 0'u64]
    var oo: array[4, uint64]
    var a = newAssembler(akX64)
    dynasm a:
      arch x64
      alias aptr, rdi, rcx
      alias bptr, rsi, rdx
      alias outptr, rdx, r8
      vmovdqu ymm0, [aptr]
      vmovdqu xmm1, [bptr]
      vsha512msg1 ymm0, ymm0, xmm1
      vmovdqu [outptr], ymm0
      ret()
    var buf = a.finalize()
    type Fn = proc(a, b, o: pointer) {.cdecl.}
    cast[Fn](buf.ptrAt(AssemblyOffset(0)))(
      addr aa[0], addr bb[0], addr oo[0])
    buf.destroy()
    oo[0] == aa[0] + s0Sha512(aa[1]) and
      oo[1] == aa[1] + s0Sha512(aa[2]) and
      oo[2] == aa[2] + s0Sha512(aa[3]) and
      oo[3] == aa[3] + s0Sha512(bb[0])

  when defined(posix):
    # Reuse posix fork helpers from SHA-NI above? They are already
    # defined (posixExit, etc.). Define isolated probe here (same pattern).
    proc sha512x86ProbeIsolated(): bool =
      var fds: array[2, cint]
      if pipe(fds) != 0:
        return false
      let pid = fork()
      if pid < 0:
        discard close(fds[0])
        discard close(fds[1])
        return false
      if pid == 0:
        discard close(fds[0])
        discard signal(SIGILL, SIG_DFL)
        discard signal(SIGSEGV, SIG_DFL)
        let ok = sha512x86Probe()
        var b = if ok: '1' else: '0'
        discard write(fds[1], addr b, 1)
        posixExit(0)
      discard close(fds[1])
      var b = '0'
      let n = read(fds[0], addr b, 1)
      discard close(fds[0])
      var status: cint
      discard waitpid(pid, status, 0)
      n == 1 and b == '1'

  elif defined(windows):
    proc sha512x86ProbeIsolated(): bool =
      let h = addVeh(1, cast[pointer](probeHandler))
      if h == nil:
        return false
      gProbeArmed = true
      if cSetjmp(gProbeEnv) == 0:
        result = sha512x86Probe()
      else:
        result = false
      gProbeArmed = false
      discard removeVeh(h)

  proc detectSha512x86(): bool =
    if getEnv("NIMCYPHER_NO_SHA_NI") == "1":
      return false
    var a = newAssembler(akX64)
    dynasm a:
      arch x64
      push rbx
      mov eax, 7
      mov ecx, 1
      cpuid()
      mov edx, 1 # EAX[0] = SHA512
      test eax, edx
      setnz al
      movzx eax, al
      pop rbx
      ret()
    var buf = a.finalize()
    type Fn = proc(): int32 {.cdecl.}
    let r = cast[Fn](buf.ptrAt(AssemblyOffset(0)))()
    buf.destroy()
    if r == 0:
      return false
    when defined(posix) or defined(windows):
      if not sha512x86ProbeIsolated():
        echo "nimcypher: CPUID advertises x86 SHA512 but it faults on this " &
          "host (broken VM passthrough?); using SIMD/scalar SHA-512 path"
        return false
      true
    else:
      true

  proc cpuHasSha512x86*(): bool =
    ## x86 SHA512 HW usable (VSHA512MSG1/MSG2/RNDS2): CPUID 7.1 EAX[0],
    ## functional probe, no NIMCYPHER_NO_SHA_NI=1. False everywhere today
    ## (Zen 5+/Arrow Lake+ only); SIMD/scalar fallback otherwise.
    if gSha512x86State.load(moAcquire) >= 0:
      return gSha512x86State.load(moRelaxed) == 1
    var ok = false
    try:
      acquire(gCpuLock)
      try:
        if gSha512x86State.load(moRelaxed) < 0:
          ok = detectSha512x86()
          gSha512x86State.store(if ok: 1 else: 0, moRelease)
        else:
          ok = gSha512x86State.load(moRelaxed) == 1
      finally:
        release(gCpuLock)
    except CatchableError:
      ok = false
    ok

  gSha512x86State.store(if detectSha512x86(): 1 else: 0, moRelease)

  # VAES + VPCLMULQDQ (VEX bulk AES/GCM path, one combined gate: the
  # fused kernel needs both). CPUID.07H:ECX[9] (VAES) and ECX[10]
  # (VPCLMULQDQ) per the Intel SDM, plus AVX with OS YMM support
  # (CPUID.01H:ECX[27,28] + XCR0[2:1] via XGETBV) since the kernels
  # use VEX.256. CPUID alone is not trusted (same broken-passthrough
  # class as SHA-NI/MULX): a functional probe — legacy-vs-VEX
  # equivalence plus a YMM lane check — runs in a forked child, with
  # NIMCYPHER_NO_VAES=1 as the escape and deterministic fallback-test
  # hook.
  var gVaesBulkState: Atomic[int] # -1 unknown, 0 no, 1 yes
  gVaesBulkState.store(-1, moRelaxed)

  proc vaesBulkCpuidOk(): bool =
    ## Leaf-7 VAES/VPCLMULQDQ bits with AVX OS support, plus a
    ## throughput rule for 256-bit VEX: AMD executes VEX.256
    ## double-pumped up to Zen 3 (same back-end as 2x128-bit, so the
    ## YMM bulk path loses to XMM there — measured ~15% on Zen 3),
    ## while Zen 4+ runs it full-rate. Intel parts with VAES all have
    ## full-rate 256-bit VEX. Rule: GenuineIntel, or AVX512F present
    ## (leaf 7 EBX[16] — implies >=256-bit datapaths, covering Zen 4+
    ## without model tables). Anything else falls back to the XMM
    ## kernels (safe direction; also covers hybrid-client E-core
    ## drift, bounded at ~15%). NIMCYPHER_FORCE_VAES=1 bypasses only
    ## this throughput rule (bits, OS support and the functional
    ## probe below still apply) as a measurement hook.
    ## Pure CPUID pre-check (no VAES execution); the functional probe
    ## below is authoritative for executability.
    var a = newAssembler(akX64)
    dynasm a:
      arch x64
      push rbx
      push r12
      push r13
      mov eax, 0
      cpuid() # vendor in ebx, edx, ecx
      mov r12d, ebx
      mov r13d, edx
      mov edi, ecx
      mov esi, ebx
      `xor` esi, 0x756e6547
      mov eax, edx
      `xor` eax, 0x49656e69
      `or` esi, eax
      mov eax, edi
      `xor` eax, 0x6c65746e
      `or` esi, eax # esi = 0 iff GenuineIntel
      mov eax, 7
      `xor` ecx, ecx
      cpuid() # ebx: AVX512F@[16], ecx: VAES@[9]+VPCLMUL@[10]
      mov r10d, ecx
      mov r11d, ebx
      mov eax, 1
      cpuid()
      mov edx, 0x18000000 # bits 27+28 (OSXSAVE+AVX)
      `and` ecx, edx
      cmp ecx, edx
      setz cl
      movzx edi, cl # avxOs
      `xor` ecx, ecx
      xgetbv() # xcr0 -> edx:eax
      `and` eax, 6
      cmp eax, 6
      setz al
      movzx edx, al # xcr0 has SSE+AVX state
      mov ecx, r10d
      `and` ecx, 1536 # bits 9+10 (VAES + VPCLMULQDQ)
      cmp ecx, 1536
      setz cl
      movzx r10d, cl # vaesBits
      mov ecx, r11d
      `and` ecx, 65536 # bit 16 (AVX512F)
      cmp ecx, 65536
      setz cl
      movzx r11d, cl # avx512f
      test esi, esi
      setz cl
      movzx esi, cl # isIntel
      `or` r11d, esi # avx512f | isIntel
      `and` r10d, edi
      `and` r10d, edx
      `and` r10d, r11d
      mov eax, r10d
      pop r13
      pop r12
      pop rbx
      ret()
    var buf = a.finalize()
    type Fn = proc(): int32 {.cdecl.}
    let r = cast[Fn](buf.ptrAt(AssemblyOffset(0)))()
    buf.destroy()
    if r != 0:
      return true
    # Measurement hook: bypass only the throughput rule above.
    if getEnv("NIMCYPHER_FORCE_VAES") == "1":
      var b = newAssembler(akX64)
      dynasm b:
        arch x64
        push rbx
        mov eax, 7
        `xor` ecx, ecx
        cpuid()
        mov edx, 1536
        `and` ecx, edx
        cmp ecx, edx
        setz al
        movzx r10d, al
        mov eax, 1
        cpuid()
        mov edx, 0x18000000
        `and` ecx, edx
        cmp ecx, edx
        setz cl
        movzx r11d, cl
        `xor` ecx, ecx
        xgetbv()
        `and` eax, 6
        cmp eax, 6
        setz dl
        movzx edx, dl
        `and` r10d, r11d
        `and` r10d, edx
        mov eax, r10d
        pop rbx
        ret()
      var buf2 = b.finalize()
      let r2 = cast[Fn](buf2.ptrAt(AssemblyOffset(0)))()
      buf2.destroy()
      return r2 != 0
    false

  type VaesProbeIn = object
    s, k, a, b: array[16, byte]
    s32, k32, a32, b32: array[32, byte]

  proc vaesBulkProbe(): bool =
    ## Legacy-vs-VEX equivalence (aesenc vs vaesenc, pclmulqdq vs
    ## vpclmulqdq) plus a YMM lane check for each. MUST run isolated:
    ## it faults on hosts that advertise VAES but cannot execute it.
    var input: VaesProbeIn
    for i in 0 ..< 16:
      input.s[i] = uint8(i * 17 + 3)
      input.k[i] = uint8(i * 11 + 7)
      input.a[i] = uint8(i * 13 + 1)
      input.b[i] = uint8(i * 7 + 5)
    for i in 0 ..< 32:
      input.s32[i] = uint8(i * 17 + 3)
      input.k32[i] = uint8(i * 11 + 7)
      input.a32[i] = uint8(i * 13 + 1)
      input.b32[i] = uint8(i * 7 + 5)
    var a = newAssembler(akX64)
    dynasm a:
      arch x64
      alias pp, rdi, rcx
      sub rsp, 48
      # VAES XMM: aesenc vs vaesenc on (S,K) must agree.
      movdqu xmm0, [pp]
      aesenc xmm0, [pp + 16]
      vmovdqu xmm1, [pp]
      vaesenc xmm2, xmm1, [pp + 16]
      pxor xmm0, xmm2
      movdqu [rsp], xmm0
      mov rax, [rsp]
      `or` rax, [rsp + 8]
      # VAES YMM: each lane must match its own XMM oracle.
      vmovdqu ymm0, [pp + 64]
      vaesenc ymm1, ymm0, [pp + 96]
      vmovdqu [rsp + 16], ymm1
      vmovdqu xmm3, [pp + 64]
      vaesenc xmm3, xmm3, [pp + 96]
      movdqu xmm4, [rsp + 16]
      pxor xmm4, xmm3
      vmovdqu xmm3, [pp + 80]
      vaesenc xmm3, xmm3, [pp + 112]
      movdqu xmm5, [rsp + 32]
      pxor xmm5, xmm3
      por xmm4, xmm5
      movdqu [rsp], xmm4
      mov rcx, [rsp]
      `or` rcx, [rsp + 8]
      `or` rax, rcx
      # VPCLMULQDQ XMM: legacy vs VEX, imm 0x00.
      movdqu xmm0, [pp + 32]
      movdqu xmm1, [pp + 48]
      pclmulqdq xmm0, xmm1, 0x00
      vmovdqu xmm4, [pp + 32]
      vmovdqu xmm5, [pp + 48]
      vpclmulqdq xmm6, xmm4, xmm5, 0x00
      pxor xmm0, xmm6
      movdqu [rsp], xmm0
      mov rcx, [rsp]
      `or` rcx, [rsp + 8]
      `or` rax, rcx
      # VPCLMULQDQ YMM: each lane must match its XMM oracle.
      vmovdqu ymm0, [pp + 128]
      vmovdqu ymm1, [pp + 160]
      vpclmulqdq ymm2, ymm0, ymm1, 0x00
      vmovdqu [rsp + 16], ymm2
      vmovdqu xmm0, [pp + 128]
      vmovdqu xmm1, [pp + 160]
      vpclmulqdq xmm4, xmm0, xmm1, 0x00
      movdqu xmm5, [rsp + 16]
      pxor xmm4, xmm5
      vmovdqu xmm0, [pp + 144]
      vmovdqu xmm1, [pp + 176]
      vpclmulqdq xmm6, xmm0, xmm1, 0x00
      movdqu xmm5, [rsp + 32]
      pxor xmm6, xmm5
      por xmm4, xmm6
      movdqu [rsp], xmm4
      mov rcx, [rsp]
      `or` rcx, [rsp + 8]
      `or` rax, rcx
      vzeroupper()
      test rax, rax
      setz al
      movzx eax, al
      add rsp, 48
      ret()
    var buf = a.finalize()
    type Fn = proc(p: pointer): int32 {.cdecl.}
    let r = cast[Fn](buf.ptrAt(AssemblyOffset(0)))(addr input)
    buf.destroy()
    r != 0

  when defined(posix):
    proc vaesBulkProbeIsolated(): bool =
      ## Run `vaesBulkProbe` in a child; a SIGILL/SIGSEGV there means
      ## the VEX bulk path is unusable here. The child reports one byte.
      var fds: array[2, cint]
      if pipe(fds) != 0:
        return false
      let pid = fork()
      if pid < 0:
        discard close(fds[0])
        discard close(fds[1])
        return false
      if pid == 0:
        discard close(fds[0])
        discard signal(SIGILL, SIG_DFL)
        discard signal(SIGSEGV, SIG_DFL)
        let ok = vaesBulkProbe()
        var b = if ok: '1' else: '0'
        discard write(fds[1], addr b, 1)
        posixExit(0)
      discard close(fds[1])
      var b = '0'
      let n = read(fds[0], addr b, 1)
      discard close(fds[0])
      var status: cint
      discard waitpid(pid, status, 0)
      n == 1 and b == '1'

  elif defined(windows):
    proc vaesBulkProbeIsolated(): bool =
      let h = addVeh(1, cast[pointer](probeHandler))
      if h == nil:
        return false
      gProbeArmed = true
      if cSetjmp(gProbeEnv) == 0:
        result = vaesBulkProbe()
      else:
        result = false
      gProbeArmed = false
      discard removeVeh(h)

  proc detectVaesBulk(): bool =
    if getEnv("NIMCYPHER_NO_VAES") == "1":
      return false
    if not vaesBulkCpuidOk():
      return false
    when defined(posix) or defined(windows):
      if not vaesBulkProbeIsolated():
        echo "nimcypher: CPUID advertises VAES/VPCLMULQDQ but it faults " &
          "on this host (broken VM CPUID passthrough?); using the " &
          "legacy AES-NI path"
        return false
      true
    else:
      true # no fault isolation available: trust CPUID (documented)

  proc cpuHasVaesBulk*(): bool =
    ## VAES + VPCLMULQDQ bulk path usable: CPUID says yes, a functional
    ## probe (in a child process where fork is available) confirms it,
    ## the operator did not set NIMCYPHER_NO_VAES=1, and the CPU runs
    ## 256-bit VEX full-rate (or NIMCYPHER_FORCE_VAES=1 bypassed the
    ## throughput rule for measurement).
    if gVaesBulkState.load(moAcquire) >= 0:
      return gVaesBulkState.load(moRelaxed) == 1
    var ok = false
    try:
      acquire(gCpuLock)
      try:
        if gVaesBulkState.load(moRelaxed) < 0:
          ok = detectVaesBulk()
          gVaesBulkState.store(if ok: 1 else: 0, moRelease)
        else:
          ok = gVaesBulkState.load(moRelaxed) == 1
      finally:
        release(gCpuLock)
    except CatchableError:
      ok = false
    ok

  # Eager probe (same single-threaded fork-safe window as SHA-NI).
  gVaesBulkState.store(if detectVaesBulk(): 1 else: 0, moRelease)

elif defined(arm64):
  var gArmCryptoState: Atomic[int] # -1 unknown, 0 no, 1 yes
  gArmCryptoState.store(-1, moRelaxed)

  when defined(linux):
    proc linuxGetauxval(t: culong): culong
        {.importc: "getauxval", header: "<sys/auxv.h>".}
    const
      AT_HWCAP = 16.culong
      HWCAP_AES = 8.culong # 1 shl 3: AESE/AESD + AESMC/AESIMC
      HWCAP_PMULL = 16.culong # 1 shl 4: PMULL/PMULL2
      HWCAP_SHA2 = 64.culong # 1 shl 6: ID_AA64ISAR0_EL1.SHA2 == 0b0001
      HWCAP_SHA512 = 2097152.culong # 1 shl 21: SHA512 block (Phase-0
        # probed 1 on ubuntu-24.04-arm; kernel arch/arm64 hwcap.h)
    proc osHasArmCrypto(): bool =
      (linuxGetauxval(AT_HWCAP) and HWCAP_AES) != 0
    proc osHasArmPmull(): bool =
      (linuxGetauxval(AT_HWCAP) and HWCAP_PMULL) != 0
    proc osHasArmSha2(): bool =
      (linuxGetauxval(AT_HWCAP) and HWCAP_SHA2) != 0
    proc osHasArmSha512(): bool =
      (linuxGetauxval(AT_HWCAP) and HWCAP_SHA512) != 0
  elif defined(macosx):
    # macOS arm64 only runs on Apple Silicon, which always has FEAT_AES.
    proc osHasArmCrypto(): bool = true
    # Same for PMULL/PMULL2 (always present with the crypto extensions).
    proc osHasArmPmull(): bool = true
    # Same for the SHA2 extensions (sha256h/su0/su1): always present.
    proc osHasArmSha2(): bool = true
    # Same for the SHA512 block (sha512h/h2/su0/su1): always present.
    proc osHasArmSha512(): bool = true
  else:
    # No sanctioned query on this OS: refuse, take the scalar path.
    proc osHasArmCrypto(): bool = false
    proc osHasArmPmull(): bool = false
    proc osHasArmSha2(): bool = false
    proc osHasArmSha512(): bool = false

  # AESE v0.16b, v1.16b. Same word `aes_jit` emits for that pair
  # (duplicated, not imported, to keep the aes_jit -> cpu_jit edge
  # one-directional); pinned against clang by the "arm64 crypto word
  # goldens" test in tests/taes_jit.
  const armAeseV0V1 = 0x4E284820'u32

  proc detectArmCrypto(): bool =
    ## One-shot detector; may raise on assembly/exec failure. The hwcap
    ## query runs first: on a core without the extension, executing AESE
    ## is architecturally unpredictable (kernel elf_hwcaps.rst), so it
    ## must never be the probe.
    if not osHasArmCrypto():
      return false
    var a = newAssembler(akAarch64)
    var input: array[16, byte] # zeros
    var key: array[16, byte] # zeros
    var output: array[16, byte]
    dynasm a:
      arch aarch64
      ldr q0, [x0]
      ldr q1, [x2]
    a.pushU32(armAeseV0V1)
    dynasm a:
      arch aarch64
      str q0, [x1]
      ret()
    var buf = a.finalize()
    type AeseFn = proc(a, b, k: pointer) {.cdecl.}
    cast[AeseFn](buf.ptrAt(AssemblyOffset(0)))(
      addr input[0], addr output[0], addr key[0])
    buf.destroy()
    # AESE(0, 0): SubBytes(0x00) = 0x63, ShiftRows is a no-op on a
    # uniform state, AddRoundKey(0) is identity.
    for b in output:
      if b != 0x63:
        return false
    true

  proc cpuHasArmCrypto*(): bool =
    ## ARMv8 Crypto Extensions present and functionally verified.
    if gArmCryptoState.load(moAcquire) >= 0:
      return gArmCryptoState.load(moRelaxed) == 1
    var ok = false
    try:
      acquire(gCpuLock)
      try:
        if gArmCryptoState.load(moRelaxed) < 0:
          ok = detectArmCrypto()
          gArmCryptoState.store(if ok: 1 else: 0, moRelease)
        else:
          ok = gArmCryptoState.load(moRelaxed) == 1
      finally:
        release(gCpuLock)
    except CatchableError:
      ok = false
    ok

  var gArmPmullState: Atomic[int] # -1 unknown, 0 no, 1 yes
  gArmPmullState.store(-1, moRelaxed)

  # PMULL v2.1q, v0.1d, v1.1d. Same raw-word approach as the AESE
  # gate above (keeps the ghash_jit -> cpu_jit edge one-directional);
  # pinned against llvm-mc by the pmull goldens in dynasm's own suite.
  const armPmullV2V0V1 = 0x0EE1E002'u32

  proc detectArmPmull(): bool =
    ## One-shot detector; may raise on assembly/exec failure. The hwcap
    ## query runs first: on a core without PMULL, executing it is
    ## architecturally unpredictable, so it must never be the probe.
    ## Self-test: GF(2) x * (x+1) = x^2+x, i.e. pmull(2, 3) == 6.
    if getEnv("NIMCYPHER_NO_PMULL") == "1":
      return false
    if not osHasArmPmull():
      return false
    var aa: array[16, byte] # a = 2 (low u64 LE)
    var bb: array[16, byte] # b = 3
    var oo: array[16, byte]
    aa[0] = 2
    bb[0] = 3
    var a = newAssembler(akAarch64)
    dynasm a:
      arch aarch64
      ldr q0, [x0]
      ldr q1, [x1]
    a.pushU32(armPmullV2V0V1)
    dynasm a:
      arch aarch64
      str q2, [x2]
      ret()
    var buf = a.finalize()
    type PmullFn = proc(a, b, o: pointer) {.cdecl.}
    cast[PmullFn](buf.ptrAt(AssemblyOffset(0)))(
      addr aa[0], addr bb[0], addr oo[0])
    buf.destroy()
    oo[0] == 6 and oo[1] == 0 and oo[2] == 0 and oo[3] == 0 and
      oo[4] == 0 and oo[5] == 0 and oo[6] == 0 and oo[7] == 0 and
      oo[8] == 0 and oo[9] == 0 and oo[10] == 0 and oo[11] == 0 and
      oo[12] == 0 and oo[13] == 0 and oo[14] == 0 and oo[15] == 0

  proc cpuHasArmPmull*(): bool =
    ## PMULL/PMULL2 present and functionally verified. Unknown OSes
    ## and NIMCYPHER_NO_PMULL=1 fall back to scalar.
    if gArmPmullState.load(moAcquire) >= 0:
      return gArmPmullState.load(moRelaxed) == 1
    var ok = false
    try:
      acquire(gCpuLock)
      try:
        if gArmPmullState.load(moRelaxed) < 0:
          ok = detectArmPmull()
          gArmPmullState.store(if ok: 1 else: 0, moRelease)
        else:
          ok = gArmPmullState.load(moRelaxed) == 1
      finally:
        release(gCpuLock)
    except CatchableError:
      ok = false
    ok

  var gArmSha2State: Atomic[int] # -1 unknown, 0 no, 1 yes
  gArmSha2State.store(-1, moRelaxed)
  proc cpuHasArmSha2*(): bool =
    ## ARMv8 SHA2 extensions (sha256h/h2/su0/su1) usable. hwcap query
    ## only, no execution probe (unlike the AES gate, there is no ARM
    ## hardware here to validate a probe against; the nimdynasm
    ## differentials on ARM CI are the functional proof). Unknown OSes
    ## and NIMCYPHER_NO_SHA_NI=1 fall back to scalar.
    if gArmSha2State.load(moAcquire) >= 0:
      return gArmSha2State.load(moRelaxed) == 1
    var ok = false
    try:
      acquire(gCpuLock)
      try:
        if gArmSha2State.load(moRelaxed) < 0:
          ok = getEnv("NIMCYPHER_NO_SHA_NI") != "1" and osHasArmSha2()
          gArmSha2State.store(if ok: 1 else: 0, moRelease)
        else:
          ok = gArmSha2State.load(moRelaxed) == 1
      finally:
        release(gCpuLock)
    except CatchableError:
      ok = false
    ok

  var gArmSha512State: Atomic[int] # -1 unknown, 0 no, 1 yes
  gArmSha512State.store(-1, moRelaxed)

  proc cpuHasArmSha512*(): bool =
    ## ARMv8 SHA512 block (sha512h/h2/su0/su1) usable. hwcap query
    ## only, no execution probe (same policy as the SHA2 gate; the
    ## nimdynasm differentials on ARM CI are the functional proof).
    ## Unknown OSes and NIMCYPHER_NO_SHA_NI=1 fall back to scalar.
    if gArmSha512State.load(moAcquire) >= 0:
      return gArmSha512State.load(moRelaxed) == 1
    var ok = false
    try:
      acquire(gCpuLock)
      try:
        if gArmSha512State.load(moRelaxed) < 0:
          ok = getEnv("NIMCYPHER_NO_SHA_NI") != "1" and osHasArmSha512()
          gArmSha512State.store(if ok: 1 else: 0, moRelease)
        else:
          ok = gArmSha512State.load(moRelaxed) == 1
      finally:
        release(gCpuLock)
    except CatchableError:
      ok = false
    ok
