# Poly1305 one-time authenticator.
#
# Ported from `monocypher.c` (Monocypher 4.0.3).
#
# This file is dual-licensed under BSD-2-Clause OR CC0-1.0.

import ./common

when defined(features.nimcypher.nimdynasm) and defined(amd64):
  import ./internal/poly_jit

{.push checks: off.}

type
  Poly1305Context* = object
    c*: array[16, byte]   # chunk of the message
    cIdx*: int            # how many bytes are there in the chunk
    r*: array[4, uint32]  # constant multiplier (from the secret key)
    pad*: array[4, uint32]
    h*: array[5, uint32]  # accumulated hash

# h = (h + c) * r
proc to26*(a: array[5, uint32]): array[5, uint32] =
  ## Base 2^32 (a[4] < 4, value < 2^130) to base 2^26 (5 limbs, exact for 130 bits).
  ## Bit-buffer conversion, all intermediates < 2^32.
  let b0 = uint64(a[0])
  let b1 = uint64(a[1])
  let b2 = uint64(a[2])
  let b3 = uint64(a[3])
  let b4 = uint64(a[4])
  result[0] = uint32(b0 and 0x3FFFFFF'u64)
  result[1] = uint32(((b0 shr 26) or (b1 shl 6)) and 0x3FFFFFF'u64)
  result[2] = uint32(((b1 shr 20) or (b2 shl 12)) and 0x3FFFFFF'u64)
  result[3] = uint32(((b2 shr 14) or (b3 shl 18)) and 0x3FFFFFF'u64)
  result[4] = uint32(((b3 shr 8) or (b4 shl 24)) and 0x3FFFFFF'u64)

proc from26*(a: array[5, uint32]): array[5, uint32] =
  ## Base 2^26 (each < 2^26, value < 2^130) to base 2^32 (top limb < 4).
  let b0 = uint64(a[0])
  let b1 = uint64(a[1])
  let b2 = uint64(a[2])
  let b3 = uint64(a[3])
  let b4 = uint64(a[4])
  result[0] = uint32(b0 or (b1 shl 26))
  result[1] = uint32((b1 shr 6) or (b2 shl 20))
  result[2] = uint32((b2 shr 12) or (b3 shl 14))
  result[3] = uint32((b3 shr 18) or (b4 shl 8))
  result[4] = uint32(b4 shr 24)

proc mul26*(a, b: array[5, uint32]): array[5, uint32] =
  ## 5x26-bit multiply mod 2^130-5. Products < 2^52, 5-term sums < 2^55,
  ## all fit in uint64. Two folds (130 = 5*26 exact, so limb5 == 2^130).
  var t: array[10, uint64]
  for i in 0 ..< 5:
    for j in 0 ..< 5:
      t[i + j] += uint64(a[i]) * uint64(b[j])
  # fold high limbs 5..9 with *5 (2^130 == 5)
  for i in 5 ..< 10:
    t[i - 5] += t[i] * 5'u64
  # carry propagate 26-bit limbs 0..4 (values < ~2^58, fits)
  var c: uint64 = 0
  for i in 0 ..< 5:
    let cur = t[i] + c
    result[i] = uint32(cur and 0x3FFFFFF'u64)
    c = cur shr 26
  # second fold: c is hi (value * 2^130), c < 2^32 ish, add c*5 to limb0 with carry
  var carry = c * 5'u64
  var i = 0
  while carry != 0:
    let cur = uint64(result[i]) + (carry and 0x3FFFFFF'u64)
    # carry can exceed 26 bits; split correctly with full carry propagation
    let full = uint64(result[i]) + carry
    result[i] = uint32(full and 0x3FFFFFF'u64)
    carry = full shr 26
    inc i
    if i >= 5:
      # wrapped past top: fold again (tiny, at most a few)
      # value is carry * 2^130, add carry*5 to limb0
      carry = carry * 5'u64
      i = 0
      # prevent infinite loop: carry shrinks fast (carry < 2^32, *5 < 2^35, folds in <= 2 rounds)
      # but guard anyway
      if carry == 0: break

proc polyPow26*(r26: array[5, uint32], exp: int): array[5, uint32] =
  ## r^exp mod 2^130-5 in base 2^26. Square-and-multiply, ~log2(exp) mul26.
  var base = r26
  result = [1'u32, 0, 0, 0, 0]
  var e = exp
  while e > 0:
    if (e and 1) != 0:
      result = mul26(result, base)
    base = mul26(base, base)
    e = e shr 1

proc add26*(a, b: array[5, uint32]): array[5, uint32] =
  ## (a + b) mod 2^130-5 in base 2^26. Inputs < p, sum < 2p, one
  ## conditional subtract. Used for chunked combine (once per bulk).
  const p26: array[5, uint32] = [0x3FFFFFB'u32, 0x3FFFFFF'u32, 0x3FFFFFF'u32,
    0x3FFFFFF'u32, 0x3FFFFFF'u32]
  var c = 0'u32
  for i in 0 ..< 5:
    let s = a[i] + b[i] + c
    # a[i],b[i] < 2^26, c < 2 (carry), sum < 2^27+2, fits in 32 bits
    result[i] = s and 0x3FFFFFF'u32
    c = s shr 26
  # if carry out (c != 0), value = 2^130 + c - 1? Actually sum < 2^131,
  # subtract 2^130 (i.e., add 5, since 2^130 == 5) with carry? Simpler:
  # if c != 0, result -= 2^130 (i.e., result = result - 2^130 + ...). Since
  # result currently holds sum mod 2^130 (low 130 bits) with carry c (0 or 1),
  # true sum = result + c*2^130. Mod p: if c==1, add 5 (since 2^130 == 5).
  if c != 0:
    var carry = 5'u32
    for i in 0 ..< 5:
      let s = result[i] + carry
      result[i] = s and 0x3FFFFFF'u32
      carry = s shr 26
      if carry == 0: break
  # conditional subtract p if result >= p
  var ge = true
  # compare from top: result >= p?
  var gt = false
  var lt = false
  for i in countdown(4, 0):
    if result[i] > p26[i]:
      gt = true
      break
    elif result[i] < p26[i]:
      lt = true
      break
  ge = gt or (not lt) # equal or greater
  if ge and not (result == p26 and false): # result == p -> subtract to 0
    # subtract p if >= p (including equal, giving 0)
    var borrow = 0'i64
    for i in 0 ..< 5:
      let d = int64(result[i]) - int64(p26[i]) - borrow
      if d < 0:
        result[i] = uint32(d + (1'i64 shl 26))
        borrow = 1
      else:
        result[i] = uint32(d)
        borrow = 0
  # if result was < p, unchanged; if >= p, now result - p. Good.

proc polyBlocksScalar(ctx: var Poly1305Context, inp: BytePtr, nbBlocks: int,
                      endFlag: uint32) {.inline.} =
  ## Scalar reference Poly1305 blocks (never JIT-accelerated). The
  ## dispatcher `polyBlocks` below selects the JIT kernel when the CPU
  ## runs it faster; differentials and benches compare against this.
  let r0 = ctx.r[0]
  let r1 = ctx.r[1]
  let r2 = ctx.r[2]
  let r3 = ctx.r[3]
  let rr0 = (r0 shr 2) * 5          # lose 2 bits...
  let rr1 = (r1 shr 2) + r1         # rr1 == (r1 >> 2) * 5
  let rr2 = (r2 shr 2) + r2         # rr2 == (r2 >> 2) * 5
  let rr3 = (r3 shr 2) + r3         # rr3 == (r3 >> 2) * 5
  let rr4 = r0 and 3                # ...recover 2 bits
  var h0 = ctx.h[0]
  var h1 = ctx.h[1]
  var h2 = ctx.h[2]
  var h3 = ctx.h[3]
  var h4 = ctx.h[4]

  var inptr = inp
  for i in 0 ..< nbBlocks:
    # h + c, without carry propagation
    let s0 = uint64(h0) + uint64(load32Le(inptr)); inptr = inptr + 4
    let s1 = uint64(h1) + uint64(load32Le(inptr)); inptr = inptr + 4
    let s2 = uint64(h2) + uint64(load32Le(inptr)); inptr = inptr + 4
    let s3 = uint64(h3) + uint64(load32Le(inptr)); inptr = inptr + 4
    let s4 = h4 + endFlag

    # (h + c) * r, without carry propagation
    let x0 = s0 * uint64(r0) + s1 * uint64(rr3) + s2 * uint64(rr2) +
             s3 * uint64(rr1) + uint64(s4) * uint64(rr0)
    let x1 = s0 * uint64(r1) + s1 * uint64(r0) + s2 * uint64(rr3) +
             s3 * uint64(rr2) + uint64(s4) * uint64(rr1)
    let x2 = s0 * uint64(r2) + s1 * uint64(r1) + s2 * uint64(r0) +
             s3 * uint64(rr3) + uint64(s4) * uint64(rr2)
    let x3 = s0 * uint64(r3) + s1 * uint64(r2) + s2 * uint64(r1) +
             s3 * uint64(r0) + uint64(s4) * uint64(rr3)
    let x4 = s4 * rr4

    # partial reduction modulo 2^130 - 5
    let u5 = uint32(x3 shr 32) + x4                        # u5 <= 7ffffff5
    let u0 = uint64(uint32(u5 shr 2) * 5) + (x0 and 0xffffffff'u64)
    let u1 = uint64(uint32(u0 shr 32)) + (x1 and 0xffffffff'u64) + (x0 shr 32)
    let u2 = uint64(uint32(u1 shr 32)) + (x2 and 0xffffffff'u64) + (x1 shr 32)
    let u3 = uint64(uint32(u2 shr 32)) + (x3 and 0xffffffff'u64) + (x2 shr 32)
    let u4 = uint32(u3 shr 32) + (u5 and 3)                # u4 <= 4

    # Update the hash
    h0 = uint32(u0)
    h1 = uint32(u1)
    h2 = uint32(u2)
    h3 = uint32(u3)
    h4 = u4
  ctx.h[0] = h0
  ctx.h[1] = h1
  ctx.h[2] = h2
  ctx.h[3] = h3
  ctx.h[4] = h4

when defined(features.nimcypher.nimdynasm) and defined(amd64):
  proc polyBlocks2way(ctx: var Poly1305Context, inp: BytePtr,
                      nbBlocks: int): bool

proc polyBlocks(ctx: var Poly1305Context, inp: BytePtr, nbBlocks: int,
                endFlag: uint32) {.inline.} =
  ## Bulk entry: 2-way XMM JIT for large even runs (AVX2 gate only, no
  ## env switches), scalar otherwise. Scalar stays the reference for
  ## differentials and the bench scalar column.
  when defined(features.nimcypher.nimdynasm) and defined(amd64):
    if endFlag == 1 and nbBlocks >= 32 and poly2wayJitAvailable():
      let bulk = nbBlocks and (not 1)
      if bulk >= 32 and polyBlocks2way(ctx, inp, bulk):
        if bulk < nbBlocks:
          polyBlocksScalar(ctx, inp + bulk * 16, nbBlocks - bulk, endFlag)
        return
  polyBlocksScalar(ctx, inp, nbBlocks, endFlag)

when defined(features.nimcypher.nimdynasm) and defined(amd64):
  proc polyBlocks2way(ctx: var Poly1305Context, inp: BytePtr,
                      nbBlocks: int): bool =
    ## 2-way AVX2 bulk: split nbBlocks (even, >= 32) into 2 equal chunks,
    ## run n = nbBlocks div 2 pairs via JIT (in-kernel packing, no prepack
    ## buffer), combine with r^n (scalar 26-bit math, ~0.2 us). Returns
    ## true if handled (ctx.h updated), false to fall back to scalar.
    let n = nbBlocks shr 1
    if n <= 0:
      return false
    var harr: array[5, array[4, uint32]]
    for j in 0 ..< 5:
      let v = ctx.h[j]
      harr[j][0] = v
      harr[j][1] = 0'u32
      harr[j][2] = 0'u32
      harr[j][3] = 0'u32
    var rtab: array[48, uint32]
    let r0 = ctx.r[0]
    let r1 = ctx.r[1]
    let r2 = ctx.r[2]
    let r3 = ctx.r[3]
    let rr0 = (r0 shr 2) * 5'u32
    let rr1 = (r1 shr 2) + r1
    let rr2 = (r2 shr 2) + r2
    let rr3 = (r3 shr 2) + r3
    let rr4 = r0 and 3'u32
    let rvals: array[9, uint32] = [r0, r1, r2, r3, rr0, rr1, rr2, rr3, rr4]
    for i in 0 ..< 9:
      for k in 0 ..< 4:
        rtab[i * 4 + k] = rvals[i]
    rtab[36] = 0xFFFFFFFF'u32; rtab[37] = 0'u32
    rtab[38] = 0xFFFFFFFF'u32; rtab[39] = 0'u32
    rtab[40] = 3'u32; rtab[41] = 0'u32
    rtab[42] = 3'u32; rtab[43] = 0'u32
    rtab[44] = 1'u32; rtab[45] = 0'u32
    rtab[46] = 1'u32; rtab[47] = 0'u32
    polyBlocks2wayJit(cast[pointer](inp),
                       cast[pointer](inp + n * 16),
                       harr, cast[pointer](addr rtab[0]), n)
    var h32: array[2, array[5, uint32]]
    for k in 0 ..< 2:
      for j in 0 ..< 5:
        h32[k][j] = harr[j][k * 2]
    # fold h >= 2^130 (h4 == 4 possible from partial reduction)
    for k in 0 ..< 2:
      if h32[k][4] >= 4'u32:
        h32[k][4] -= 4'u32
        var carry = 5'u32
        var i = 0
        while carry != 0 and i < 5:
          let s = uint64(h32[k][i]) + uint64(carry)
          h32[k][i] = uint32(s and 0xFFFFFFFF'u64)
          carry = uint32(s shr 32)
          inc i
    let r5: array[5, uint32] = [r0, r1, r2, r3, 0'u32]
    let p1 = polyPow26(to26(r5), n)
    let hc = add26(mul26(to26(h32[0]), p1), to26(h32[1]))
    let hf = from26(hc)
    ctx.h[0] = hf[0]
    ctx.h[1] = hf[1]
    ctx.h[2] = hf[2]
    ctx.h[3] = hf[3]
    ctx.h[4] = hf[4]
    return true

proc initPoly1305*(ctx: var Poly1305Context, key: array[32, byte]) =
  ## Initialize a Poly1305 context with the given key.
  ctx.h = default(array[5, uint32]) # initial hash is zero
  ctx.cIdx = 0
  # load r and pad (r has some of its bits cleared)
  load32LeBuf(ctx.r.toOpenArray(0, 3), cast[BytePtr](unsafeAddr key[0]), 4)
  load32LeBuf(ctx.pad.toOpenArray(0, 3), cast[BytePtr](unsafeAddr key[16]), 4)
  for i in 0 ..< 1:
    ctx.r[i] = ctx.r[i] and 0x0fffffff'u32
  for i in 1 ..< 4:
    ctx.r[i] = ctx.r[i] and 0x0ffffffc'u32

proc update*(ctx: var Poly1305Context, message: openArray[byte]) =
  ## Feed a message chunk into the authenticator.
  if message.len == 0:
    return
  var msg = cast[BytePtr](unsafeAddr message[0])
  var msgSize = message.len

  # align ourselves with block boundaries
  let aligned = min(gap(ctx.cIdx, 16), msgSize)
  for i in 0 ..< aligned:
    ctx.c[ctx.cIdx] = msg[i]
    ctx.cIdx += 1
  msg = msg + aligned
  msgSize -= aligned

  # if block is complete, process it
  if ctx.cIdx == 16:
    polyBlocks(ctx, cast[BytePtr](unsafeAddr ctx.c[0]), 1, 1)
    ctx.cIdx = 0

  # process the message block by block
  let nbBlocks = msgSize shr 4
  polyBlocks(ctx, msg, nbBlocks, 1)
  msg = msg + (nbBlocks shl 4)
  msgSize = msgSize and 15

  # remaining bytes (we never complete a block here)
  for i in 0 ..< msgSize:
    ctx.c[ctx.cIdx] = msg[i]
    ctx.cIdx += 1

proc final*(ctx: var Poly1305Context): array[16, byte] =
  ## Compute the 16-byte MAC.
  # process the last block (if any)
  if ctx.cIdx != 0:
    for i in ctx.cIdx ..< 16:
      ctx.c[i] = 0
    ctx.c[ctx.cIdx] = 1
    polyBlocks(ctx, cast[BytePtr](unsafeAddr ctx.c[0]), 1, 0)

  # check if we should subtract 2^130-5 by performing the
  # corresponding carry propagation.
  var c: uint64 = 5
  for i in 0 ..< 4:
    c += uint64(ctx.h[i])
    c = c shr 32
  c += uint64(ctx.h[4])
  c = (c shr 2) * 5 # shift the carry back to the beginning
  # c now indicates how many times we should subtract 2^130-5 (0 or 1)
  for i in 0 ..< 4:
    c += uint64(ctx.h[i]) + uint64(ctx.pad[i])
    store32Le(cast[BytePtr](unsafeAddr result[i * 4]), uint32(c))
    c = c shr 32
  wipe(ctx)

proc updateScalar*(ctx: var Poly1305Context, message: openArray[byte]) =
  ## Scalar reference feed (never JIT-accelerated). Bench scalar columns
  ## (e.g. `lockAuthScalar`) use this so the `NimCypher` column stays a
  ## true scalar baseline once `update` dispatches bulk to JIT.
  if message.len == 0:
    return
  var msg = cast[BytePtr](unsafeAddr message[0])
  var msgSize = message.len
  let aligned = min(gap(ctx.cIdx, 16), msgSize)
  for i in 0 ..< aligned:
    ctx.c[ctx.cIdx] = msg[i]
    ctx.cIdx += 1
  msg = msg + aligned
  msgSize -= aligned
  if ctx.cIdx == 16:
    polyBlocksScalar(ctx, cast[BytePtr](unsafeAddr ctx.c[0]), 1, 1)
    ctx.cIdx = 0
  let nbBlocks = msgSize shr 4
  polyBlocksScalar(ctx, msg, nbBlocks, 1)
  msg = msg + (nbBlocks shl 4)
  msgSize = msgSize and 15
  for i in 0 ..< msgSize:
    ctx.c[ctx.cIdx] = msg[i]
    ctx.cIdx += 1

proc finalScalar*(ctx: var Poly1305Context): array[16, byte] =
  ## Scalar reference finalize (never JIT-accelerated). See `updateScalar`.
  if ctx.cIdx != 0:
    for i in ctx.cIdx ..< 16:
      ctx.c[i] = 0
    ctx.c[ctx.cIdx] = 1
    polyBlocksScalar(ctx, cast[BytePtr](unsafeAddr ctx.c[0]), 1, 0)
  var c: uint64 = 5
  for i in 0 ..< 4:
    c += uint64(ctx.h[i])
    c = c shr 32
  c += uint64(ctx.h[4])
  c = (c shr 2) * 5
  for i in 0 ..< 4:
    c += uint64(ctx.h[i]) + uint64(ctx.pad[i])
    store32Le(cast[BytePtr](unsafeAddr result[i * 4]), uint32(c))
    c = c shr 32
  wipe(ctx)

proc poly1305*(message: openArray[byte], key: array[32, byte]): array[16, byte] =
  ## Compute a one-time Poly1305 authenticator of `message`.
  var ctx: Poly1305Context
  initPoly1305(ctx, key)
  update(ctx, message)
  result = final(ctx)

proc poly1305Scalar*(message: openArray[byte],
                     key: array[32, byte]): array[16, byte] =
  ## Scalar reference authenticator (never JIT-accelerated). Differentials
  ## and the `+SIMD`/`+JIT` bench columns compare against this; the
  ## streaming `update`/`final` above dispatch per bulk size and CPU.
  var ctx: Poly1305Context
  initPoly1305(ctx, key)
  if message.len != 0:
    var msg = cast[BytePtr](unsafeAddr message[0])
    var msgSize = message.len
    let aligned = min(gap(ctx.cIdx, 16), msgSize)
    for i in 0 ..< aligned:
      ctx.c[ctx.cIdx] = msg[i]
      ctx.cIdx += 1
    msg = msg + aligned
    msgSize -= aligned
    if ctx.cIdx == 16:
      polyBlocksScalar(ctx, cast[BytePtr](unsafeAddr ctx.c[0]), 1, 1)
      ctx.cIdx = 0
    let nbBlocks = msgSize shr 4
    polyBlocksScalar(ctx, msg, nbBlocks, 1)
    msg = msg + (nbBlocks shl 4)
    msgSize = msgSize and 15
    for i in 0 ..< msgSize:
      ctx.c[ctx.cIdx] = msg[i]
      ctx.cIdx += 1
  if ctx.cIdx != 0:
    for i in ctx.cIdx ..< 16:
      ctx.c[i] = 0
    ctx.c[ctx.cIdx] = 1
    polyBlocksScalar(ctx, cast[BytePtr](unsafeAddr ctx.c[0]), 1, 0)
  var c: uint64 = 5
  for i in 0 ..< 4:
    c += uint64(ctx.h[i])
    c = c shr 32
  c += uint64(ctx.h[4])
  c = (c shr 2) * 5
  for i in 0 ..< 4:
    c += uint64(ctx.h[i]) + uint64(ctx.pad[i])
    store32Le(cast[BytePtr](unsafeAddr result[i * 4]), uint32(c))
    c = c shr 32
  wipe(ctx)

{.pop.}
