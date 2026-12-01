# SHA-256 throughput harness (JIT tuning, NOT a unit test).
#
# Mirrors the carne bench/runtimes crypto bench: 80k iterations of
# SHA-256 hex over the same 3446-byte input (here regenerated verbatim;
# expected digest 893314e5...), so numbers are directly comparable:
#   carne e2e (JIT on) 0.82s | pure-Nim 0.56s | node 0.24s | bun 0.22s
# (hyperfine means, 282 MB workload, Dec 2026).
#
# Requires the nimdynasm build AND an active SHA-NI gate: measuring
# scalar here by accident would be worse than useless, so it fails
# loudly instead. Run before/after every tuning change:
#   clue build tests/bench_sha256.nim -d:features.nimcypher.nimdynasm \
#     -d:danger --opt:speed --mm:arc --threads:on -o:/tmp/bench_sha256 \
#     && /tmp/bench_sha256
# Machine baseline (this dev box, Ryzen 5500): openssl speed -evp sha256
# ~2.0 GB/s (8 KB blocks), nimcypher scalar ~0.30 GB/s.

import std/monotimes
import std/strformat
import std/strutils
import std/times

import nimcypher/hash as hashApi
import nimcypher/utils

when defined(features.nimcypher.nimdynasm) and defined(amd64):
  import nimcypher/algos/internal/cpu_jit
else:
  {.error: "bench_sha256 needs -d:features.nimcypher.nimdynasm on amd64.".}

const
  Iters = 80_000
  ExpectedHex = "893314e572e6e019ae7a522507a1203189b313339b49d9370578b2d646159c05"

proc buildInput(): seq[byte] =
  result = @[]
  for n in 0 .. 63:
    let line = "The quick brown fox jumps over the lazy dog. Pack " &
      $n & ".\n"
    for c in line:
      result.add byte(ord(c))

proc hexOf(d: array[32, byte]): string =
  for b in d:
    result.add toHex(b, 2).toLowerAscii
when defined(macosx):
  {.emit: "#include <sys/sysctl.h>".}

proc cpuFreqHz(): float =
  ## Best-effort CPU frequency for the cpb estimate; 0 = unknown.
  when defined(macosx):
    try:
      var mib: array[2, int32]
      mib[0] = 6 # CTL_HW
      mib[1] = 15 # HW_CPU_FREQ
      var freq: uint64 = 0
      var len = csize_t(sizeof(freq))
      var r: cint
      {.emit: """`r` = sysctl(`mib`, 2, &`freq`, &`len`, NULL, 0);""".}
      if r == 0 and freq > 0:
        return freq.float
    except CatchableError:
      discard
  0.0

when isMainModule:
  doAssert cpuHasShaNi(),
    "SHA-NI gate is closed; refusing to benchmark the scalar path by " &
    "accident (set NIMCYPHER_NO_SHA_NI=1 only when you mean fallback)"
  let msg = buildInput()
  doAssert msg.len == 3446, "fixture size changed: " & $msg.len
  doAssert hashApi.sha256Hex(msg).toLowerAscii == ExpectedHex,
    "input mismatch"

  let totalBytes = Iters * msg.len
  var sink: byte

  template timed(label: string, body: untyped) =
    let t0 = cpuTime()
    body
    let dt = cpuTime() - t0
    let mbs = totalBytes.float / dt / 1e6
    let hz = cpuFreqHz()
    var extra = ""
    if hz > 0:
      extra = ", " & formatFloat(hz * dt / totalBytes.float, ffDecimal, 1) & " cpb"
    echo label, ": ", formatFloat(dt, ffDecimal, 3), "s ",
      formatFloat(mbs, ffDecimal, 0), " MB/s", extra

  # warmup (also assembles the JIT kernel outside the timed region)
  var w = hashApi.sha256(msg)
  sink = sink xor w[0]

  timed "sha256 digest":
    for _ in 0 ..< Iters:
      let d = hashApi.sha256(msg)
      sink = sink xor d[0]

  timed "sha256 hex   ":
    for _ in 0 ..< Iters:
      let s = hashApi.sha256Hex(msg)
      sink = sink xor byte(ord(s[0]))

  echo "sink: ", sink
  echo "workload: ", Iters, " x ", msg.len, "B = ",
    fmt"{totalBytes.float / 1e6:.1f} MB"
