"""crt_fmod_reduction_helper — CRT fmod remainder-reduction helper
(Pansym98.exe @ 0x473aa6, called by crt_fmod (0x473cac); VS 1998+).

Native address range: 0x473aa6 .. 0x473cac (exclusive end), 518 addresses,
24 basic blocks (Ghidra 12.2).
Native signature:  undefined FUN_00473aa6()  [unknown]; Ghidra's recovered
                  body signature mentions register params
                  (undefined4 param_1, uint param_2, ushort param_3) — a
                  decompiler artifact of the PUSH EAX/EBX/ECX entry saves;
                  the body actually reads both 80-bit operands from the
                  stack (see below).
Callers:          0x473cac (crt_fmod, two call sites)
Callees:          -

Globals touched:
  0x0048ad6c reduce_class_table  (16-byte table; bytes verified:
                   00 01 00 00 04 00 00 07 00 00 0a 00 00 0d 00 00 — the
                   entries at indices 1,4,7,10,13 hold 1,4,7,10,13)
  0x0048ad84 scale_up_2_pow_64  (double 2^64  = 1.8446744073709552e+19,
                   000000000000f043; used by the caller's scaling)
  0x0048ad8c scale_down_2_pow_neg64  (double 2^-64 =
                   5.421010862427522e-20, 000000000000f03b)
  0x0048ad9c half  (double 0.5, 000000000000e03f)
  0x0048ada4 f80_boundary_constant  (80-bit extended boundary constant,
                   bytes 00 00 00 00 00 00 ff ff fe 7f = mantissa
                   0xffff000000000000, sign/exp 0x7ffe ≈ 1.999969482421875
                   * 2^16383 — overflows the binary64 model to inf)

Stack layout (callee frame after `PUSH EAX/EBX/ECX`; capstone-verified):
  [ESP+0x10]  x, the DIVISOR, 80-bit   (spilled by crt_fmod at [ESP],
              i.e. its ST1 at entry)
  [ESP+0x28]  y, the DIVIDEND, 80-bit  (spilled at [ESP+0x18], its ST0)
  [ESP+0x1c]  saved copy of x (written by caller crt_fmod at its
              [ESP+0xc], or by this function's own preamble)
  [ESP+0x18]  scratch dword = x's sign/exp word in bits 0..15 plus a
              scratch/uninitialised word in bits 16..31 (only bits 0..14
              and bit 15 are ever consumed by the arithmetic, which masks
              with &7 / &0x7fff / &0x8000 — modelled with the high word 0)
  [ESP+0x34]  saved x87 control word (FNSTCW)
  [ESP+0x38]  control word | mask (FLDCW source)
  [ESP+0x3c]  saved x87 status word (FNSTSW)

What it does (literal):
  Entry guards (all failures jump to the 0x473c40 FPREM tail):
    a) ([ESP+0x16] ^ 0x700) & 0x700 == 0   — bits 8..10 of x's bytes-6..9
       dword (x mantissa bits 56..58) must all be set;
    b) table[([ESP+0x16] >> 0xb) & 0xf] != 0 — index = bits 11..14 of the
       same dword (x mantissa bits 59..62);
    c) x exponent != 0x7fff; y exponent != 0 and != 0x7fff;
    d) ([ESP+0x2c] doubled) == 0 and ([ESP+0x14] doubled) == 0 — the
       high dwords of BOTH mantissas must be in {0, 0x80000000}.
  NOTE: (a)+(b) require x-mantissa bits 56..62 to be set while (d) requires
  them to be zero, so the guarded body is UNREACHABLE for every input; the
  function always reduces to the 0x473c40 tail at runtime.  The body is
  still translated literally:
    - y_exp > x_exp + 0x3f -> "subtraction loop" (0x473b8e): with the CW
      masked by |0x33f, iterate ((y_exp - x_exp) & 0x3f) | 0x20 + 1 times:
      build x' = (x mantissa, exponent y_slot_exp, sign x), subtract |x'|
      from |y| while |y| >= |x'| (FCOM C0 test), halve x' each pass (FMUL
      0.5), store the remainder into y's slot, restore the CW, apply y's
      ORIGINAL sign (FCHS when negative); also computes
      FPREM(0x48ada4, saved_x) and discards the result (kept literal).
    - x_exp + 0xa <= y_exp <= x_exp + 0x3f -> "FPREM loop" (0x473b4e):
      while y_slot_exp >= x_exp + 0xa: build x' = (x mantissa, exponent
      y_slot_exp - (((y_slot_exp - x_exp) & 7) | 4), sign x), compute
      FPREM(y_slot, x'), store the remainder into y's slot.
    - y_exp < x_exp + 0xa -> straight to the 0x473c40 tail.
  Tail (0x473c40): FPREM(y_slot, x) -> ST0; if (EDX & 3) == 0 -> RET.
  Otherwise save the status word (FNSTSW); when (EDX & 1) rescale ST0 by
  2^-64 (FMUL scale_down_2_pow_neg64) with the CW precision bits forced
  (|0x300); then merge status bits (saved & 0x4300) into the FPU
  environment via FNSTENV / AND 0xbcff / OR / FLDENV, drop the on-stack
  copy of x and re-push the saved x underneath the result (FXCH ; FSTP ST0
  ; FLD [ESP+0x1c] ; FXCH), and RET.  EDX bit 0 = "operands were scaled by
  2^64" (set by crt_fmod); bit 1 = "caller already saved x at
  [ESP+0x1c]".

Translation notes:
- x87 FPREM model: dividend in ST0, divisor in ST1, result in ST0
  (ST0 <- ST0 prem ST1), e.g. the idiom FLD m; FXCH; FPREM gives
  ST1-mod-m.  All FPREM sites follow from the stack order in the listing.
- Ghidra's pseudocode disagrees with the ASM on the bit positions of the
  first two guards (it renders them as exponent-field tests via its
  register-param model) and substitutes formulas for FPREM; the ASM
  (capstone-verified against the body bytes) is authoritative.  Both
  divergences are flagged UNRESOLVED.
- The final FNSTENV/FLDENV status-merge has no Python-visible effect;
  modelled as a documented no-op.  The discarded FPREM(0x48ada4, saved_x)
  is kept for literalness (its only native effect is FPU status flags).
- _F80 models the 80-bit operands as (sign/exp word, 64-bit mantissa) so
  the exponent/sign surgery is exact; FPU arithmetic converts through
  binary64 (UNRESOLVED float10 rounding at each conversion).
- POLISH NOTE: globals renamed reduce_class_table / scale_up_2_pow_64 /
  scale_down_2_pow_neg64 / half / f80_boundary_constant (native addresses
  kept in comments); function renamed crt_fmod_reduction_helper; no
  behavioural change.


Moved from the flat ``port_sync/FUN_00473aa6.py`` to
``pansym/native/crt_fmod_reduction_helper.py`` (deep-refactor step 29i,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_00473aa6.py``
is now a module-alias transition shim resolving to this
module object."""

import math
import struct


U32 = 0xFFFFFFFF

# Globals at their native addresses (byte-verified values).
reduce_class_table = (0x00, 0x01, 0x00, 0x00, 0x04, 0x00, 0x00, 0x07,   # 0x48ad6c
                      0x00, 0x00, 0x0A, 0x00, 0x00, 0x0D, 0x00, 0x00)
scale_down_2_pow_neg64 = 5.421010862427522e-20     # @ 0x48ad8c, double 2^-64
half = 0.5                                         # @ 0x48ad9c, double 0.5


class _F80:
    """80-bit extended value: sign/exp word (16 bits) + 64-bit mantissa.

    Memory layout matches FSTP extended: mantissa (LE 8 bytes) first,
    then the sign/exp word (LE 2 bytes).  Arithmetic goes through
    binary64 (UNRESOLVED float10 rounding).
    """

    __slots__ = ("se", "man")

    def __init__(self, se: int = 0, man: int = 0):
        self.se = se & 0xFFFF
        self.man = man & 0xFFFFFFFFFFFFFFFF

    @classmethod
    def from_float(cls, f: float) -> "_F80":
        """binary64 -> ext80 (the hardware FLD double conversion)."""
        bits = struct.unpack('<Q', struct.pack('<d', f))[0]
        sign = (bits >> 63) & 1
        exp = (bits >> 52) & 0x7FF
        mant = bits & 0xFFFFFFFFFFFFF
        if exp == 0x7FF:
            # inf/NaN: ext80 exponent 0x7fff, integer bit set.
            return cls((sign << 15) | 0x7FFF, (mant << 11) | (1 << 63))
        if exp == 0:
            if mant == 0:
                return cls(sign << 15, 0)
            # binary64 subnormal: normalise into the ext80 range.
            v = math.ldexp(mant, -1074)
            m, e = math.frexp(v)          # v = m * 2^e, 0.5 <= |m| < 1
            man = int(abs(m) * (1 << 64))
            return cls(((sign << 15) | (e - 1 + 16383)) & 0xFFFF, man)
        return cls((sign << 15) | (exp - 1023 + 16383), (mant << 11) | (1 << 63))

    def to_float(self) -> float:
        """ext80 -> binary64 (the hardware FST double conversion)."""
        sign = -1.0 if (self.se & 0x8000) else 1.0
        exp = self.se & 0x7FFF
        if exp == 0x7FFF:
            # inf when the mantissa is just the integer bit (payload zero).
            if (self.man & ~(1 << 63)) == 0:
                return math.copysign(float('inf'), sign)
            return float('nan')           # UNRESOLVED: NaN payload lost
        if exp == 0:
            if self.man == 0:
                return math.copysign(0.0, sign)
            try:
                return sign * math.ldexp(self.man, -16382 - 63)
            except OverflowError:
                return math.copysign(float('inf'), sign)
        try:
            return sign * math.ldexp(self.man, exp - 16383 - 63)
        except OverflowError:
            # UNRESOLVED: finite float10 beyond binary64 range (e.g. the
            # 0x48ada4 boundary constant) saturates to inf in the model.
            return math.copysign(float('inf'), sign)

    def with_se(self, se: int) -> "_F80":
        return _F80(se, self.man)


# 0x48ada4: ext80(0x7ffe, 0xffff000000000000) — overflows binary64.
f80_boundary_constant = _F80(0x7FFE, 0xFFFF000000000000)


def _fprem(st0: float, st1: float) -> float:
    """x87 FPREM model: ST0 <- ST0 prem ST1 (dividend ST0, divisor ST1).

    The constructed divisors keep the exponent gap < 64, so each native
    FPREM completes in one step and equals the truncated remainder
    (math.fmod).  UNRESOLVED: binary64 rounding, C2 partial-reduction
    semantics, and NaN/invalid edge cases.
    """
    try:
        return math.fmod(st0, st1)
    except ValueError:
        return float('nan')


def _fstsw() -> int:
    """UNRESOLVED: live x87 status word (FNSTSW source); modelled 0."""
    return 0


def crt_fmod_reduction_helper(edx: int = 0, x: "_F80 | None" = None,
                              y: "_F80 | None" = None,
                              saved_x: "_F80 | None" = None,
                              cw: int = 0x027F) -> float:
    """Mirror of 0x473aa6..0x473cab.

    edx:    flag word from crt_fmod (bit 0 = operands scaled by 2^64,
            result must be rescaled; bit 1 = caller saved x at the
            [ESP+0x1c] slot).
    x:      _F80 DIVISOR  (native [ESP+0x10] after the pushes).
    y:      _F80 DIVIDEND (native [ESP+0x28] after the pushes).
    saved_x: _F80 copy of x saved by the caller at [ESP+0x1c] (its
            [ESP+0xc]); None when not saved (EDX bit 1 clear).
    cw:     current x87 control word model (FNSTCW source).
    Returns the resulting ST0 value (binary64 model).
    """
    if x is None:
        x = _F80()
    if y is None:
        y = _F80()
    if saved_x is None:
        saved_x = x
    # 0x473aa6-0x473aa8: PUSH EAX ; PUSH EBX ; PUSH ECX
    # 0x473aa9-0x473ab7: MOV EAX,[ESP+0x16] ; XOR EAX,0x700 ; TEST EAX,0x700
    #                    ; JNZ 0x473c40
    # ([ESP+0x16] = x bytes 6..9: low word = mantissa bits 48..63, high
    #  word = x sign/exp word.  bits 8..10 of the dword = mantissa bits
    #  56..58; bits 11..14 = mantissa bits 59..62.)
    x_d6 = ((x.man >> 48) & 0xFFFF) | ((x.se & 0xFFFF) << 16)
    if ((x_d6 ^ 0x700) & 0x700) != 0:
        return _tail_0x473c40(edx, x, y, saved_x, cw)
    # 0x473abd-0x473aca: SHR EAX,0xb ; AND EAX,0xf ; CMP byte [EAX+0x48ad6c],0
    #                    ; JE 0x473c40
    if reduce_class_table[(x_d6 >> 0xB) & 0xF] == 0:
        return _tail_0x473c40(edx, x, y, saved_x, cw)
    # 0x473ad0-0x473ade: MOV EAX,[ESP+0x16] ; AND EAX,0x7fff0000 ;
    #                    CMP EAX,0x7fff0000 ; JE 0x473c40
    if (x_d6 & 0x7FFF0000) == 0x7FFF0000:
        return _tail_0x473c40(edx, x, y, saved_x, cw)
    # 0x473ae4-0x473af8: MOV EAX,[ESP+0x2e] ; AND EAX,0x7fff0000 ;
    #                    JE/CMP EAX,0x7fff0000 ; JE 0x473c40
    y_d6 = ((y.man >> 48) & 0xFFFF) | ((y.se & 0xFFFF) << 16)
    if (y_d6 & 0x7FFF0000) == 0 or (y_d6 & 0x7FFF0000) == 0x7FFF0000:
        return _tail_0x473c40(edx, x, y, saved_x, cw)
    # 0x473afe-0x473b04: MOV EAX,[ESP+0x2c] ; ADD EAX,EAX ; JNE 0x473c40
    if (((y.man >> 32) << 1) & U32) != 0:
        return _tail_0x473c40(edx, x, y, saved_x, cw)
    # 0x473b0a-0x473b10: MOV EAX,[ESP+0x14] ; ADD EAX,EAX ; JNE 0x473c40
    if (((x.man >> 32) << 1) & U32) != 0:
        return _tail_0x473c40(edx, x, y, saved_x, cw)
    # 0x473b16-0x473b2e: x_exp + 0x3f vs y_exp (unsigned JA to 0x473b8e)
    x_se_dword = x.se & 0xFFFF            # bits 16..31: scratch word,
    #                                     # modelled 0 (see module notes)
    x_exp = x_se_dword & 0x7FFF
    y_exp = y.se & 0x7FFF
    if y_exp > x_exp + 0x3F:
        return _subtraction_loop(edx, x, y, x_se_dword, saved_x, cw)
    # FPREM loop: head at 0x473b30, body at 0x473b4e.
    y_slot = y
    while True:
        # 0x473b30-0x473b48: EAX = x_exp + 0xa ; EBX = y_slot_exp - EAX ;
        #                    JS 0x473c40
        if ((y_slot.se & 0x7FFF) - (x_exp + 0xA)) < 0:
            return _tail_0x473c40(edx, x, y_slot, saved_x, cw)
        # 0x473b4e-0x473b7e: build x' exponent:
        #   EBX = (y_slot_exp - x_se_dword) & 7 | 4
        #   ECX = y_slot_exp - EBX | (x_se_dword & 0x8000)
        ebx = (((y_slot.se & 0x7FFF) - x_se_dword) & 7) | 4
        ecx = ((y_slot.se & 0x7FFF) - ebx) | (x_se_dword & 0x8000)
        #   [ESP+0x18] = ECX ; FLD x' ; [ESP+0x18] = EAX (restore)
        x_prime = x.with_se(ecx)
        # 0x473b82-0x473b8c: FXCH ; FPREM ; FSTP [ESP+0x28] ; FSTP ST0 ;
        #                    JMP 0x473b30
        rem = _fprem(y_slot.to_float(), x_prime.to_float())
        y_slot = _F80.from_float(rem)


def _subtraction_loop(edx: int, x: _F80, y: _F80, x_se_dword: int,
                      saved_x: _F80, cw: int) -> float:
    """0x473b8e..0x473c49: bit-chunked remainder for y_exp > x_exp + 0x3f."""
    # 0x473b8e-0x473b9a: TEST EDX,2 ; JNZ 0x473b9e ; FLD x ; FSTP [ESP+0x1c]
    if (edx & 2) == 0:
        saved_x = x                       # this function's own save at
        #                                 # [ESP+0x1c]
    # 0x473b9e-0x473baf: FNSTCW [ESP+0x34] ; EAX = CW | 0x33f ;
    #                    [ESP+0x38] = EAX ; FLDCW [ESP+0x38]
    cw_saved = cw & 0xFFFF
    _ = cw_saved | 0x33F                  # FLDCW source (no Python effect)
    # 0x473bb3-0x473bd1: ECX = ((y_exp - x_exp) & 0x3f) | 0x20 ; +1
    x_exp = x_se_dword & 0x7FFF
    y_exp = y.se & 0x7FFF
    ecx = (((y_exp - x_exp) & 0x3F) | 0x20) + 1
    # 0x473bd3-0x473c12: loop head: x' = (x mantissa, y_exp, x sign);
    #   |y| -= |x'| while |y| >= |x'| (FCOM C0 test); x' *= 0.5 ; --ECX
    a = abs(x.with_se(y_exp | (x_se_dword & 0x8000)).to_float())
    b = abs(y.to_float())
    while True:
        # 0x473bf8-0x473c01: FCOM ST1 ; FNSTSW AX ; AND EAX,0x100 ;
        #                    JNE 0x473c05  (C0 set -> |y| < |x'| -> no sub)
        if not (b < a):
            # 0x473c03: FSUB ST0,ST1   (|y| -= |x'|)
            b = b - a
        # 0x473c05-0x473c0d: FXCH ; FMUL [0x48ad9c](0.5) ; FXCH
        a = a * half
        # 0x473c0f-0x473c12: SUB ECX,1 ; JNE 0x473bf8
        ecx -= 1
        if ecx == 0:
            break
    # 0x473c14-0x473c1c: EBX = [ESP+0x30] (ORIGINAL y sign/exp dword) ;
    #                    FSTP [ESP+0x28] ; FSTP ST0
    y_sign = y.se & 0x8000                # read before the slot store
    y_slot = _F80.from_float(b)
    # 0x473c1e-0x473c2a: FLD saved_x ; FLD [0x48ada4] ; FPREM ; FSTP ST0
    #   (result discarded — kept literal; native effect: FPU status flags)
    _ = _fprem(f80_boundary_constant.to_float(), saved_x.to_float())
    # 0x473c2c-0x473c30: FLD y_slot
    f = y_slot.to_float()
    # 0x473c30-0x473c34: FLDCW [ESP+0x34]  (restore CW — no Python effect)
    # 0x473c34-0x473c3e: AND EBX,0x8000 ; JE 0x473c4a ; FCHS ; JMP 0x473c4a
    if y_sign != 0:
        f = -f
    return _tail_0x473c40(edx, x, _F80.from_float(f), saved_x, cw_saved)


def _tail_0x473c40(edx: int, x: _F80, y_slot: _F80, saved_x: _F80,
                   cw: int) -> float:
    """0x473c40..0x473cab: FPREM tail, EDX-flag rescale and env merge."""
    # 0x473c40-0x473c48: FLD x ; FLD y_slot ; FPREM   (ST0 = y_slot prem x)
    st0 = _fprem(y_slot.to_float(), x.to_float())
    # 0x473c4a-0x473c50: TEST EDX,3 ; JE 0x473ca8 (RET)
    if (edx & 3) == 0:
        return st0
    # 0x473c52-0x473c5c: FNSTSW [ESP+0x3c] ; TEST EDX,1 ; JE 0x473c7d
    status = _fstsw()                     # UNRESOLVED runtime value
    if edx & 1:
        # 0x473c5e-0x473c79: FNSTCW [ESP+0x34] ; EAX = CW | 0x300 ;
        #                    [ESP+0x38] = EAX ; FLDCW ; FMUL [0x48ad8c] ;
        #                    FLDCW [ESP+0x34]
        st0 = st0 * scale_down_2_pow_neg64   # unscale 2^-64
    # 0x473c7d-0x473c93: EAX = [ESP+0x3c] ; FXCH ; FSTP ST0 ; FLD [ESP+0x1c]
    #                    ; FXCH ; AND EAX,0x4300 ; SUB ESP,0x1c ; FNSTENV
    eax = status & 0x4300
    # The FXCH/FSTP/FLD/FXCH sequence drops the on-stack copy of x and
    # re-pushes saved_x underneath the result — net stack: [result, x].
    x_stack = saved_x                     # FLD [ESP+0x1c]
    # 0x473c96-0x473ca5: AND dword [ESP+4],0xbcff ; OR dword [ESP+4],EAX ;
    #                    FLDENV ; ADD ESP,0x1c  (status-word merge into the
    #                    FPU environment — no Python-visible effect)
    _ = eax, cw, x_stack                  # kept for literalness
    # 0x473ca8-0x473cab: POP ECX ; POP EBX ; POP EAX ; RET
    return st0                            # ST0 = result (x_stack below it)


# Import-contract aliases: callers importing the Ghidra stem keep working.
FUN_00473aa6 = crt_fmod_reduction_helper
