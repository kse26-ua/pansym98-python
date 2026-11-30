"""panel_induction_kernel (FUN_00408b00) — literal Python translation of Pansym98.exe code at 0x408b00.

Native address range: 0x408b00 .. 0x40b432 (exclusive end), 10547 bytes,
98 basic blocks (Ghidra 12.2, body range 0x408b00-0x40b432).
Native signature:  void FUN_00408b00(void)   [cdecl, plain RET at 0x40b2f9,
                   no stack-arg cleanup; zero parameters]
Frame:             PUSH EBP; MOV EBP,ESP; SUB ESP,0x2f4; PUSH EBX,ESI,EDI;
                   epilogue: POP EDI,ESI,EBX; MOV ESP,EBP; POP EBP; RET
Globals touched:   int32: DAT_01dc3ae0 (one-time init flag), DAT_01dc3ae4,
                   DAT_01dc3ae8/DAT_01dc3aec (compared for bVar64),
                   DAT_01dc3af0 (pass counter), DAT_024ea9dc (first-hit flag),
                   DAT_026c5dc0/DAT_026c5dc4 (mirror-pass selectors);
                   dword halves DAT_01dc3b68/6c/70/74 (two float64 inputs);
                   float64 geometry 0x1dc3b00..0x1dc3b60; float64 outputs
                   0x1dc3b78..0x1dc3c00 (18 slots) plus 0x1dc3bd8/be0/be8;
                   float64 _DAT_02653818, _DAT_02673538;
                   float64 scratch _DAT_0048f028..0x48f1b8 (~50 slots);
                   float64 outputs _DAT_024ea600..0x24ea640 (9 slots).
Calls:             FUN_0044c058 (0x44c058, sqrt-like), FUN_0044c076
                   (0x44c076, atan-like); both take one float10 arg (ST0)
                   and return float10 in ST0.
Callers:           FUN_0040d299 (0x40d299), FUN_0040d657 (0x40d657),
                   FUN_00416e41 (0x416e41).

Translation notes:
- int32 arithmetic via _i32. All FP is x87 float10 (80-bit); Python floats
  are binary64, so last-bit differences are possible in the long accumulation
  chains (local_234..local_274 over up to 30 panels) — noted where it matters.
  Where the listing's FADD/FMUL/FDIV chain order was verified, the Python
  expression preserves that exact order (parenthesization), because binary64
  reassociation can change rounded results.
- CONCAT44 locals (local_c @ EBP-0x8, local_14 @ EBP-0x10): native code moves
  raw dword halves (0x408b0c-0x408b34) and later FLDs the pair as one double.
  Modelled as one Python float per pair, (re)built from two _I32 halves with
  _f64_from_halves; per-pass sign flips mirror FCHS / FSUB (0x40b109-0x40b122,
  0x40b155-0x40b19f, 0x40b1ce-0x40b1f5).
- ffree(...) calls in the pseudocode are x87 stack bookkeeping — omitted.
- Branch polarity checks against the listing (all confirmed this pass):
  (a) iVar61 doubling loop 0x408f7b-0x408fa9: FCOMP+FNSTSW+AND AH,0x41+JNP
      breaks when q < dVar5 STRICTLY (R=0x01); equality (R=0x40) continues
      doubling; exit also at iVar61 >= 0x20 (JL 0x408f7b fails).
  (b) _DAT_0048f0c8 = max(f110,f118) * 1.1 * dVar13: pseudocode and listing
      AGREE (SETZ after AND 0x5 at 0x408e29 = ordered f110 >= f118 -> use
      f110 at 0x408fd5; SETNP at 0x408e3c = ordered f110 < f118 -> use f118
      at 0x408ff3; NaN leaves f0c8 unchanged).
  (c) attenuation block 0x4096f1..0x40b42e reduces (verified against the
      0x40b2fa..0x40b42e tail blocks) to two independent ordered halves:
      dVar3 <= f0f8 scales {local_124,local_14c,local_134,local_13c} by
      f0c0=dVar3/f0f8; dVar4 <= f0f8 scales {local_12c,local_16c,local_184,
      local_114,local_11c} by f0b8=dVar4/f0f8. SETNP at 0x409734 / 0x40b350
      makes the test ordered <= (equality scales, ratio 1.0). Native treats
      NaN as "outer gate entered, inner half skipped"; Python comparisons
      skip instead (no-ops in practice; noted in code).
  (d) 1e-08 guard 0x40977b-0x409ab9: body runs iff |dVar40| >= 1e-8 OR
      |dVar28| >= 1e-8 OR |dVar38| >= 1e-8; equality included on all three
      (SETNP/JP polarity decode), matching Ghidra's rendering exactly.
- bVar65 = (DAT_01dc3ae4 == 1): native SETNZ at 0x408e68 stores (ae4 != 1)
  at [EBP-0x10c] and JNZ at 0x40b008/0x40b052 skips the FCHS — net: negate
  when ae4 == 1 (as pseudocode renders).
- 0x4097c2-0x4097ce: the native loop body also updates [EBP-0x100] += 2*dVar13
  every iteration, but that slot is never read afterwards (dead induction
  variable); kept as an explicit dead update below for literalness.
- Stack-slot naming: the compiler addresses 8-byte locals at Ghidra's named
  offset + 4 (e.g. [EBP-0x1f8] for local_1fc @ -0x1fc); every slot mapping
  used below was resolved against the initial stores (0x4093c4-0x4094a8) and
  the loop updates (0x40979e-0x40990e), so the pseudocode's variable identity
  is confirmed for the loop-body sqrt arguments.
- Dense x87 register dances (0x4094ae-0x4095b2, 0x409b6f-0x40a29e,
  0x40ae64-0x40b0ea) are translated with Ghidra's collapsed expressions,
  spot-checked against the operand stream (cross-product pairings at
  0x40af88-0x40afe2 individually verified: FSUBRP ST(i),ST0 = ST0-ST(i)).


Moved from the flat ``port_sync/FUN_00408b00.py`` to
``pansym/influence/panel_induction_kernel.py`` (deep-refactor step 25,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_00408b00.py``
is now a module-alias transition shim resolving to this
module object."""

import struct

from pansym.native.crtmath import FUN_0044c058 as x87_sqrt  # native 0x44c058 (exported separately)
from pansym.native.crtmath import FUN_0044c076 as x87_atan  # native 0x44c076 (exported separately)
from pansym.native.cells import SharedI32 as _SI32, SharedF64 as _SF64, SharedI32Arr as _SI32Arr, SharedF64Arr as _SF64Arr, SharedF32Arr as _SF32Arr  # VERIFY-stage shared native-cell store


def _i32(x):
    """Wrap to signed 32-bit, modelling x86 32-bit register arithmetic."""
    x &= 0xFFFFFFFF
    return x - 0x100000000 if x & 0x80000000 else x


def _f64_from_halves(lo, hi):
    """CONCAT44(hi, lo) as a float: little-endian double from two dwords."""
    return struct.unpack("<d", struct.pack("<II", lo & 0xFFFFFFFF, hi & 0xFFFFFFFF))[0]


class _I32:
    """One int32 global slot.

    When `addr` (a native address) is given the slot is arena-backed:
    the dword lives at `addr` in the image arena, so all modules holding
    this native cell observe the same value (same pattern as
    FUN_004018c8._I32 / FUN_00427070._I32)."""
    __slots__ = ("_value", "_addr")

    def __init__(self, value=0, addr=None):
        self._value = _i32(value)
        self._addr = addr

    @staticmethod
    def _arena():
        from pansym.native.arena import image_arena
        return image_arena()

    @property
    def value(self):
        if self._addr is not None:
            a = self._arena()
            off = self._addr & 0xFFFFFFFF
            v = 0
            for k in range(4):
                v |= (a.get((off + k) & 0xFFFFFFFF, 0) & 0xFF) << (8 * k)
            return _i32(v)
        return self._value

    @value.setter
    def value(self, v):
        v = _i32(v)
        if self._addr is not None:
            a = self._arena()
            off = self._addr & 0xFFFFFFFF
            v &= 0xFFFFFFFF
            for k in range(4):
                a[(off + k) & 0xFFFFFFFF] = (v >> (8 * k)) & 0xFF
            return
        self._value = v

    def __getitem__(self, idx):
        return self.value

    def __setitem__(self, idx, v):
        self.value = v


class _F64:
    """One float64 slot; models a `double` global."""
    __slots__ = ("value",)

    def __init__(self, value=0.0):
        self.value = float(value)

    # pointer-deref interop: callees modelled with the [0] cell
    # convention read/write *param through subscript.
    def __getitem__(self, idx):
        return self.value

    def __setitem__(self, idx, v):
        self.value = v
class _Ptr:
    """Pointer to a slot; models LEA of a global or stack local.

    Exposes .value as a dereference of the wrapped slot (native *p),
    so callees modelling `int *param` can read/write through it."""
    __slots__ = ("slot",)

    def __init__(self, slot):
        self.slot = slot

    @property
    def value(self):
        return self.slot.value

    @value.setter
    def value(self, v):
        self.slot.value = v


# ---------------------------------------------------------------------------
# Globals at their native addresses.
# int32
DAT_01dc3ae0 = _I32(addr=0x1DC3AE0)    # @ 0x1dc3ae0  one-time init flag (set to 2) (arena-backed: shared native cell)
DAT_01dc3ae4 = _I32(addr=0x1DC3AE4)    # @ 0x1dc3ae4  rotation-correction sign selector (arena-backed: shared native cell)
DAT_01dc3ae8 = _I32(addr=0x1DC3AE8)    # @ 0x1dc3ae8  \ (arena-backed: shared native cell)
DAT_01dc3aec = _I32(addr=0x1DC3AEC)    # @ 0x1dc3aec  / compared for bVar64 (arena-backed: shared native cell)
DAT_01dc3af0 = _I32(addr=0x1DC3AF0)    # @ 0x1dc3af0  pass counter (incremented per pass) (arena-backed: shared native cell)
DAT_024ea9dc = _I32(addr=0x24EA9DC)    # @ 0x24ea9dc  first-intersection flag (arena-backed: shared native cell)
mirror_pass_selector_a = _I32(addr=0x26C5DC0)    # @ 0x26c5dc0  mirror-pass selector (arena-backed: shared native cell)
mirror_pass_selector_b = _I32(addr=0x26C5DC4)    # @ 0x26c5dc4  mirror-pass selector (arena-backed: shared native cell)
# dword halves of two float64 inputs
DAT_01dc3b68 = _I32(addr=0x1DC3B68)    # @ 0x1dc3b68  local_14 low (arena-backed: shared native cell)
DAT_01dc3b6c = _I32(addr=0x1DC3B6C)    # @ 0x1dc3b6c  local_14 high (arena-backed: shared native cell)
DAT_01dc3b70 = _I32(addr=0x1DC3B70)    # @ 0x1dc3b70  local_c low (arena-backed: shared native cell)
DAT_01dc3b74 = _I32(addr=0x1DC3B74)    # @ 0x1dc3b74  local_c high (arena-backed: shared native cell)
# float64 geometry inputs
_DAT_01dc3b00 = _SF64(0x1DC3B00)   # @ 0x1dc3b00 (arena-backed: shared native cell)
_DAT_01dc3b08 = _SF64(0x1DC3B08)   # @ 0x1dc3b08 (arena-backed: shared native cell)
_DAT_01dc3b10 = _SF64(0x1DC3B10)   # @ 0x1dc3b10 (arena-backed: shared native cell)
_DAT_01dc3b18 = _SF64(0x1DC3B18)   # @ 0x1dc3b18 (arena-backed: shared native cell)
_DAT_01dc3b20 = _SF64(0x1DC3B20)   # @ 0x1dc3b20 (arena-backed: shared native cell)
_DAT_01dc3b28 = _SF64(0x1DC3B28)   # @ 0x1dc3b28 (arena-backed: shared native cell)
_DAT_01dc3b30 = _SF64(0x1DC3B30)   # @ 0x1dc3b30 (arena-backed: shared native cell)
_DAT_01dc3b38 = _SF64(0x1DC3B38)   # @ 0x1dc3b38 (arena-backed: shared native cell)
_DAT_01dc3b40 = _SF64(0x1DC3B40)   # @ 0x1dc3b40 (arena-backed: shared native cell)
_DAT_01dc3b48 = _SF64(0x1DC3B48)   # @ 0x1dc3b48 (arena-backed: shared native cell)
_DAT_01dc3b50 = _SF64(0x1DC3B50)   # @ 0x1dc3b50 (arena-backed: shared native cell)
_DAT_01dc3b58 = _SF64(0x1DC3B58)   # @ 0x1dc3b58 (arena-backed: shared native cell)
_DAT_01dc3b60 = _SF64(0x1DC3B60)   # @ 0x1dc3b60 (arena-backed: shared native cell)
# float64 outputs / accumulators
_DAT_01dc3b78 = _SF64(0x1DC3B78)   # @ 0x1dc3b78 (arena-backed: shared native cell)
_DAT_01dc3b80 = _SF64(0x1DC3B80)   # @ 0x1dc3b80 (arena-backed: shared native cell)
_DAT_01dc3b88 = _SF64(0x1DC3B88)   # @ 0x1dc3b88 (arena-backed: shared native cell)
_DAT_01dc3b90 = _SF64(0x1DC3B90)   # @ 0x1dc3b90 (arena-backed: shared native cell)
_DAT_01dc3b98 = _SF64(0x1DC3B98)   # @ 0x1dc3b98 (arena-backed: shared native cell)
_DAT_01dc3ba0 = _SF64(0x1DC3BA0)   # @ 0x1dc3ba0 (arena-backed: shared native cell)
_DAT_01dc3ba8 = _SF64(0x1DC3BA8)   # @ 0x1dc3ba8  (spans ..0x1dc3bac) (arena-backed: shared native cell)
_DAT_01dc3bb0 = _SF64(0x1DC3BB0)   # @ 0x1dc3bb0  (..0x1dc3bb4) (arena-backed: shared native cell)
_DAT_01dc3bb8 = _SF64(0x1DC3BB8)   # @ 0x1dc3bb8  (..0x1dc3bbc) (arena-backed: shared native cell)
_DAT_01dc3bc0 = _SF64(0x1DC3BC0)   # @ 0x1dc3bc0  (..0x1dc3bc4) (arena-backed: shared native cell)
_DAT_01dc3bc8 = _SF64(0x1DC3BC8)   # @ 0x1dc3bc8  (..0x1dc3bcc) (arena-backed: shared native cell)
_DAT_01dc3bd0 = _SF64(0x1DC3BD0)   # @ 0x1dc3bd0  (..0x1dc3bd4) (arena-backed: shared native cell)
_DAT_01dc3bd8 = _SF64(0x1DC3BD8)   # @ 0x1dc3bd8 (arena-backed: shared native cell)
_DAT_01dc3be0 = _SF64(0x1DC3BE0)   # @ 0x1dc3be0 (arena-backed: shared native cell)
_DAT_01dc3be8 = _SF64(0x1DC3BE8)   # @ 0x1dc3be8 (arena-backed: shared native cell)
_DAT_01dc3bf0 = _SF64(0x1DC3BF0)   # @ 0x1dc3bf0 (arena-backed: shared native cell)
_DAT_01dc3bf8 = _SF64(0x1DC3BF8)   # @ 0x1dc3bf8 (arena-backed: shared native cell)
_DAT_01dc3c00 = _SF64(0x1DC3C00)   # @ 0x1dc3c00 (arena-backed: shared native cell)
# float64 misc inputs
_DAT_02653818 = _SF64(0x2653818)   # @ 0x2653818 (arena-backed: shared native cell)
_DAT_02673538 = _SF64(0x2673538)   # @ 0x2673538 (arena-backed: shared native cell)

# float64 scratch block 0x48f028..0x48f1b8 (written and re-read within
# this function; consumed by callers via the 0x1dc3bxx outputs)
_DAT_0048f028 = _F64()   # @ 0x48f028
_DAT_0048f030 = _F64()   # @ 0x48f030
_DAT_0048f038 = _F64()   # @ 0x48f038
_DAT_0048f040 = _F64()   # @ 0x48f040
_DAT_0048f048 = _F64()   # @ 0x48f048
_DAT_0048f050 = _F64()   # @ 0x48f050
_DAT_0048f058 = _F64()   # @ 0x48f058
_DAT_0048f060 = _F64()   # @ 0x48f060
_DAT_0048f068 = _F64()   # @ 0x48f068
_DAT_0048f070 = _F64()   # @ 0x48f070
_DAT_0048f078 = _F64()   # @ 0x48f078
_DAT_0048f080 = _F64()   # @ 0x48f080
_DAT_0048f088 = _F64()   # @ 0x48f088
_DAT_0048f090 = _F64()   # @ 0x48f090
_DAT_0048f098 = _F64()   # @ 0x48f098
_DAT_0048f0a0 = _F64()   # @ 0x48f0a0
_DAT_0048f0a8 = _F64()   # @ 0x48f0a8
_DAT_0048f0b0 = _F64()   # @ 0x48f0b0
_DAT_0048f0b8 = _F64()   # @ 0x48f0b8
_DAT_0048f0c0 = _F64()   # @ 0x48f0c0
_DAT_0048f0c8 = _F64()   # @ 0x48f0c8
_DAT_0048f0d0 = _F64()   # @ 0x48f0d0
_DAT_0048f0d8 = _F64()   # @ 0x48f0d8
_DAT_0048f0e0 = _F64()   # @ 0x48f0e0
_DAT_0048f0e8 = _F64()   # @ 0x48f0e8
_DAT_0048f0f0 = _F64()   # @ 0x48f0f0
_DAT_0048f0f8 = _F64()   # @ 0x48f0f8
_DAT_0048f110 = _F64()   # @ 0x48f110
_DAT_0048f118 = _F64()   # @ 0x48f118
_DAT_0048f120 = _F64()   # @ 0x48f120
_DAT_0048f128 = _F64()   # @ 0x48f128
_DAT_0048f130 = _F64()   # @ 0x48f130
_DAT_0048f138 = _F64()   # @ 0x48f138
_DAT_0048f140 = _F64()   # @ 0x48f140
_DAT_0048f148 = _F64()   # @ 0x48f148
_DAT_0048f150 = _F64()   # @ 0x48f150
_DAT_0048f158 = _F64()   # @ 0x48f158
_DAT_0048f178 = _F64()   # @ 0x48f178
_DAT_0048f180 = _F64()   # @ 0x48f180
_DAT_0048f188 = _F64()   # @ 0x48f188
_DAT_0048f190 = _F64()   # @ 0x48f190
_DAT_0048f198 = _F64()   # @ 0x48f198
_DAT_0048f1a0 = _F64()   # @ 0x48f1a0
_DAT_0048f1a8 = _F64()   # @ 0x48f1a8
_DAT_0048f1b0 = _F64()   # @ 0x48f1b0
_DAT_0048f1b8 = _F64()   # @ 0x48f1b8
# float64 outputs (intersection-induced velocity basis, 9 slots)
_DAT_024ea600 = _SF64(0x24EA600)   # @ 0x24ea600 (arena-backed: shared native cell)
_DAT_024ea608 = _SF64(0x24EA608)   # @ 0x24ea608 (arena-backed: shared native cell)
_DAT_024ea610 = _SF64(0x24EA610)   # @ 0x24ea610 (arena-backed: shared native cell)
_DAT_024ea618 = _SF64(0x24EA618)   # @ 0x24ea618 (arena-backed: shared native cell)
_DAT_024ea620 = _SF64(0x24EA620)   # @ 0x24ea620 (arena-backed: shared native cell)
_DAT_024ea628 = _SF64(0x24EA628)   # @ 0x24ea628 (arena-backed: shared native cell)
_DAT_024ea630 = _SF64(0x24EA630)   # @ 0x24ea630 (arena-backed: shared native cell)
_DAT_024ea638 = _SF64(0x24EA638)   # @ 0x24ea638 (arena-backed: shared native cell)
_DAT_024ea640 = _SF64(0x24EA640)   # @ 0x24ea640 (arena-backed: shared native cell)

# Read-only double constants (addresses per listing references)
_C0 = 0.0                # @ 0x47a730  (also 0x47a734)
_C1 = 1.0                # @ 0x47a6a8
_C2 = 2.0                # @ 0x47a6b0
_C05 = 0.5               # @ 0x47a758
_C025 = 0.25             # @ 0x47a7c8
_C159 = 0.1591549        # @ 0x47a7c0
_C039 = 0.0397887        # @ 0x47a7b0
_C11 = 1.100000023841858  # @ 0x47a7e8
_C079 = 0.0795774        # @ 0x47a7d8
_C1E8 = 1e-08            # @ 0x47a7d0
_CM1 = -1.0              # @ 0x47a7e0


def panel_induction_kernel() -> None:
    """Mirror of 0x408b00..0x40b432. Induction kernel: up to 4 mirror
    passes (bVar57 first, then sign/mirror combinations selected by
    bVar54/bVar55/bVar56 via mirror_pass_selector_a/mirror_pass_selector_b), each pass running
    a panel loop iVar63=1..iVar61 with x87_sqrt (sqrt) / x87_atan
    (atan) calls, accumulating into local_234..local_274, combining into
    the _DAT_01dc3b78.. globals, an optional rotational correction
    (bVar57 & bVar64), and a final scaling by _DAT_0048f0e8.
    """
    # 0x408b0c-0x408b34: copy dword halves of the two input doubles.
    local_c = _f64_from_halves(DAT_01dc3b70.value, DAT_01dc3b74.value)   # EBP-0x8
    local_14 = _f64_from_halves(DAT_01dc3b68.value, DAT_01dc3b6c.value)  # EBP-0x10

    # 0x408b2d-0x408b37: CMP dword ptr [0x01dc3ae0], 0x1; JG 0x408d7b
    if DAT_01dc3ae0.value < 2:
        # 0x408b3d-0x408bd9: edge vectors of the reference box.
        _DAT_0048f1b8.value = _DAT_01dc3b18.value - _DAT_01dc3b10.value
        _DAT_0048f1b0.value = _DAT_01dc3b58.value - _DAT_01dc3b50.value
        _DAT_0048f1a8.value = _DAT_01dc3b38.value - _DAT_01dc3b30.value
        _DAT_0048f1a0.value = _DAT_01dc3b00.value - _DAT_01dc3b10.value
        _DAT_0048f198.value = _DAT_01dc3b40.value - _DAT_01dc3b50.value
        _DAT_0048f190.value = _DAT_01dc3b20.value - _DAT_01dc3b30.value
        _DAT_0048f188.value = _DAT_01dc3b18.value - _DAT_01dc3b08.value
        _DAT_0048f180.value = _DAT_01dc3b58.value - _DAT_01dc3b48.value
        _DAT_0048f178.value = _DAT_01dc3b38.value - _DAT_01dc3b28.value
        # 0x408bdf-0x408c0f: paired sums.
        _DAT_0048f158.value = _DAT_0048f1a0.value + _DAT_0048f188.value
        _DAT_0048f150.value = _DAT_0048f198.value + _DAT_0048f180.value
        _DAT_0048f148.value = _DAT_0048f190.value + _DAT_0048f178.value
        # 0x408c15-0x408c7b: centroids * 0.25 (FMUL [0x47a7c8]).
        _DAT_0048f140.value = (_DAT_01dc3b00.value + _DAT_01dc3b08.value
                               + _DAT_01dc3b10.value + _DAT_01dc3b18.value) * _C025
        _DAT_0048f138.value = (_DAT_01dc3b40.value + _DAT_01dc3b48.value
                               + _DAT_01dc3b50.value + _DAT_01dc3b58.value) * _C025
        _DAT_0048f130.value = (_DAT_01dc3b20.value + _DAT_01dc3b28.value
                               + _DAT_01dc3b30.value + _DAT_01dc3b38.value) * _C025
        # 0x408c81-0x408cdb: squared diagonal lengths.
        _DAT_0048f128.value = (_DAT_0048f178.value * _DAT_0048f178.value
                               + _DAT_0048f188.value * _DAT_0048f188.value
                               + _DAT_0048f180.value * _DAT_0048f180.value)
        _DAT_0048f120.value = (_DAT_0048f190.value * _DAT_0048f190.value
                               + _DAT_0048f1a0.value * _DAT_0048f1a0.value
                               + _DAT_0048f198.value * _DAT_0048f198.value)
        # 0x408ce1-0x408cff: side lengths via x87_sqrt (sqrt).
        _DAT_0048f118.value = x87_sqrt(_DAT_0048f128.value)
        _DAT_0048f110.value = x87_sqrt(_DAT_0048f120.value)
        # 0x408d05-0x408d75: derived constants.
        DAT_01dc3ae0.value = 2
        _DAT_0048f0f8.value = _DAT_02653818.value
        _DAT_0048f0f0.value = (_DAT_0048f110.value + _DAT_0048f118.value) * _C05
        _DAT_0048f0e8.value = _DAT_0048f110.value / _DAT_0048f0f0.value
        _DAT_0048f0e0.value = _DAT_0048f0f0.value * _DAT_0048f0f0.value
        _DAT_0048f0d8.value = _DAT_0048f0f0.value * _C159
        _DAT_0048f0d0.value = _DAT_0048f0f0.value * _C039

    # 0x408d7b-0x408ec5: per-call invariants (loop-independent differences
    # and scaled edge projections).
    dVar26 = _DAT_01dc3b60.value - _DAT_01dc3b10.value      # [EBP-0x38]
    dVar27 = _DAT_01dc3b60.value - _DAT_01dc3b18.value      # [EBP-0x40]
    dVar28 = _DAT_01dc3b60.value - _DAT_0048f140.value      # [EBP-0x48]
    dVar29 = _DAT_0048f178.value * dVar27                   # [EBP-0x50]
    dVar30 = _DAT_0048f190.value * dVar26                   # [EBP-0x58]
    # flags (0x408e07-0x408e6e):
    # [EBP-0x30] = ordered (_DAT_0048f110 >= _DAT_0048f118)  (SETZ, AND 0x5)
    # [EBP-0x64] = ordered (_DAT_0048f110 <  _DAT_0048f118)  (SETNP parity)
    # [EBP-0x68] = (DAT_01dc3aec == DAT_01dc3ae8)            (SETZ)
    # [EBP-0x10c] = (DAT_01dc3ae4 != 1) used inverted -> bVar65 = (ae4 == 1)
    bVar64 = 1 if DAT_01dc3aec.value == DAT_01dc3ae8.value else 0
    bVar65 = 1 if DAT_01dc3ae4.value == 1 else 0
    dVar31 = _DAT_0048f188.value * dVar27                   # [EBP-0x78]
    dVar32 = _DAT_0048f1a0.value * dVar26                   # [ffffff78]
    dVar33 = _DAT_0048f180.value * dVar27                   # [ffffff70]
    dVar34 = _DAT_0048f198.value * dVar26                   # [ffffff68]
    dVar35 = _C039 / _DAT_0048f110.value                    # [ffffff60]
    dVar36 = _C039 / _DAT_0048f118.value                    # [ffffff58]

    # mirror-pass state (0x408d94-0x408dcd): bVar57 first, rest false.
    bVar57 = 1     # [EBP-0x14]
    bVar54 = 0     # [EBP-0x18]
    bVar55 = 0     # [EBP-0x1c]
    bVar56 = 0     # [EBP-0x20]
    bVar58 = 0     # [EBP-0x24]
    bVar59 = 0     # [EBP-0x28]
    bVar60 = 0     # [EBP-0x2c]

    while True:  # outer do-while(true); exits via the final-scaling block
        # 0x408ecb-0x408f54: per-pass differences and cross products.
        iVar61 = 2
        dVar37 = local_c - _DAT_01dc3b50.value              # [ffffff48]
        local_c4 = local_c - _DAT_01dc3b58.value            # [ffffff40]
        dVar38 = local_c - _DAT_0048f138.value              # [ffffff38]
        dVar39 = local_14 - _DAT_01dc3b30.value             # [ffffff30]
        local_dc = local_14 - _DAT_01dc3b38.value           # [ffffff28]
        dVar40 = local_14 - _DAT_0048f130.value             # [ffffff20]
        dVar41 = dVar29 - _DAT_0048f188.value * local_dc    # [ffffff18]
        dVar42 = dVar30 - _DAT_0048f1a0.value * dVar39      # [ffffff10]
        # 0x408f54-0x408f79: dVar5 = ((dVar38^2 + dVar28^2) + dVar40^2)/f0e0
        # (asm order verified 0x408f54-0x408f73).
        dVar5 = ((dVar38 * dVar38 + dVar28 * dVar28) + dVar40 * dVar40) \
            / _DAT_0048f0e0.value
        # 0x408f7b-0x408fa9: double iVar61 while 0x100/(iVar61*iVar61) >= dVar5
        # (ordered; FCOMP FNSTSW AND AH,0x41 JNP at 0x408f9b-0x408fa2 exits
        # when q < dVar5 STRICTLY; equality continues; also exits when
        # iVar61 >= 0x20 after doubling — JL 0x408f7b fails).
        while True:
            q = _i32(_i32(0x100) // _i32(iVar61 * iVar61))  # IDIV ECX, truncation
            dVar13 = float(q)                                # FILD
            if dVar13 < dVar5:                               # ordered compare
                break
            iVar61 = _i32(iVar61 * 2)                        # ADD EBX,EBX
            if iVar61 < 0x20:                                # CMP EBX,0x20; JL
                continue
            break
        # 0x408fab-0x408fb7: dVar5 = (double)iVar61; dVar13 = 0.5/dVar5.
        dVar5 = float(iVar61)
        dVar13 = _C05 / dVar5
        # 0x408fb7-0x409005: _DAT_0048f0c8 = max(f110,f118) * 1.1 * dVar13
        # ([EBP-0x30] = ordered f110 >= f118 -> f110 at 0x408fd5;
        #  [EBP-0x64] = ordered f110 <  f118 -> f118 at 0x408ff3;
        #  NaN: neither store, f0c8 left unchanged. Pseudocode agrees.)
        if _DAT_0048f110.value >= _DAT_0048f118.value:
            _DAT_0048f0c8.value = _DAT_0048f110.value * _C11 * dVar13
        elif _DAT_0048f110.value < _DAT_0048f118.value:
            _DAT_0048f0c8.value = _DAT_0048f118.value * _C11 * dVar13
        # 0x40900b-0x409017: dVar43 = f0d8 * dVar13 (pre-doubling value).
        dVar43 = _DAT_0048f0d8.value * dVar13                 # [fef8]

        # 0x40901d-0x4090ee: two sqrt() calls and projected distances.
        # arg order per asm: (local_c4^2 + dVar27^2) + local_dc^2   [fef0]
        local_S1 = (local_c4 * local_c4 + dVar27 * dVar27) + local_dc * local_dc
        dVar1 = x87_sqrt(local_S1)
        # numerator of the dVar19 quotient, kept at [fee0] (FST, no pop);
        # dVar19 itself is the FCHS-negated quotient at [fed8].
        dVar19n = _DAT_0048f180.value * local_c4 + dVar31 \
            + _DAT_0048f178.value * local_dc                  # [fee0]
        dVar19 = -(dVar19n / dVar1)                           # [fed8] FCHS
        # arg order per asm: (dVar37^2 + dVar26^2) + dVar39^2   [fed0]
        local_S2 = (dVar37 * dVar37 + dVar26 * dVar26) + dVar39 * dVar39
        dVar2 = x87_sqrt(local_S2)
        # dVar20 numerator at [fec0] (FST 0x4090e2); quotient at [feb8].
        dVar20n = _DAT_0048f190.value * dVar39 \
            + _DAT_0048f198.value * dVar37 + dVar32           # [fec0]
        dVar20 = dVar20n / dVar2                              # [feb8] 0x4090e8
        # 0x4090f4-0x4091a4: cross-product terms.
        dVar44 = _DAT_0048f180.value * local_dc - _DAT_0048f178.value * local_c4
        dVar45 = _DAT_0048f188.value * local_c4 - dVar33
        dVar46 = _DAT_0048f198.value * dVar39 - _DAT_0048f190.value * dVar37
        dVar47 = _DAT_0048f1a0.value * dVar37 - dVar34
        # 0x40912e-0x4091fc: A = (dVar41^2+dVar44^2)+dVar45^2 -> sqrt (dVar4);
        # B = (dVar42^2+dVar46^2)+dVar47^2 -> 1/B kept, sqrt(1/B) (dVar3).
        # (asm sum orders 0x40912e-0x409158 / 0x4091aa-0x4091dc verified.)
        fVarA = (dVar41 * dVar41 + dVar44 * dVar44) + dVar45 * dVar45   # A
        fVarB = (dVar42 * dVar42 + dVar46 * dVar46) + dVar47 * dVar47   # B
        dVar3 = x87_sqrt(_C1 / fVarB)                     # [fe78]
        dVar4 = x87_sqrt(fVarA)                           # [fea0]
        dVar13 = dVar13 + dVar13        # 0x409202-0x40924a: dVar13 *= 2

        # 0x409202-0x4094ba: per-pass constants and half-shifted corners.
        local_1ec = _CM1                                 # [fe18]  (0x409214)
        local_234 = _C0
        local_23c = _C0
        local_244 = _C0
        dVar48 = _DAT_0048f0d0.value * dVar13 * dVar13   # [fe68]
        local_24c = _C0
        local_254 = _C0
        local_25c = _C0
        dVar49 = -(dVar13 * _DAT_0048f1a0.value)         # [fe60]
        local_264 = _C0
        local_26c = _C0
        local_274 = _C0
        dVar50 = -(dVar13 * _DAT_0048f198.value)         # [fe58]
        dVar51 = -(dVar13 * _DAT_0048f190.value)         # [fe50]
        dVar52 = dVar13 * _DAT_0048f188.value            # [fe48]
        dVar53 = dVar13 * _DAT_0048f180.value            # [fe40]
        dVar13 = dVar13 * _DAT_0048f178.value            # [fe38]
        dVar14 = dVar49 - dVar52                         # [fe30]
        dVar15 = dVar50 - dVar53                         # [fe28]
        dVar16 = dVar51 - dVar13                         # [fe20]
        local_1f4 = dVar5 + dVar5 + _C1                  # [fe10] (0x4093c4)
        local_1fc = dVar26 - dVar49 * _C05               # [fe08] FSUBR forms
        local_204 = dVar37 - dVar50 * _C05               # [fe00]
        local_20c = dVar39 - dVar51 * _C05               # [fdf8]
        local_214 = dVar27 - dVar52 * _C05               # [fdf0]
        local_c4 = local_c4 - dVar53 * _C05              # [ffffff40]
        local_dc = local_dc - dVar13 * _C05              # [ffffff28]
        local_21c = _DAT_0048f1b8.value - dVar14 * _C05  # [fde8]
        local_224 = _DAT_0048f1b0.value - dVar15 * _C05  # [fde0]
        local_22c = _DAT_0048f1a8.value - dVar16 * _C05  # [fdd8]

        # 0x4094ae-0x409556: local_144 / fVar70 factors.
        dVar5 = dVar20n - _DAT_0048f120.value            # [fd88]
        # fVar68 = sqrt( local_S2 - dVar5 - dVar20n )  (0x4094c0-0x4094d7;
        # [fed0] still holds local_S2 from 0x4090ad).
        fVar68 = x87_sqrt(local_S2 - dVar5 - dVar20n)
        # 0x4094dd-0x4094ff: [fe80]=(1/B), [fe98]=(1/A), each * 0.0795774.
        # local_144 pairs with B, fVar70 pairs with A (verified FMUL chain).
        fVar69 = (_C1 / fVarB) * _C079                   # (1/B)*0.0795774
        local_144 = (dVar20 - dVar5 / fVar68) * fVar69   # [fec0]
        dVar5 = dVar19n + _DAT_0048f128.value            # [feb8] (0x409505)
        # 0x409517-0x409530: sqrt( S1 + dVar5 + dVar19n ) where
        # S1 = local_S1 (still in [fef0]) and dVar19n is the [fee0]
        # numerator — the native adds the numerator twice.
        fVar69 = x87_sqrt((local_S1 + dVar5) + dVar19n)
        fVar70 = ((dVar5 / fVar69 + dVar19)
                  * (_C1 / (dVar45 * dVar45 + dVar44 * dVar44 + dVar41 * dVar41))
                  * _C079)
        # 0x409558-0x4095b2: split into the six edge-coupling products.
        local_124 = local_144 * dVar46                   # [fee0]
        local_12c = fVar70 * dVar44                      # [fed8]
        local_14c = local_144 * dVar42                   # [feb8]
        local_16c = fVar70 * dVar41                      # [fe98]
        local_144 = local_144 * dVar47                   # [fec0]
        local_184 = fVar70 * dVar45                      # [fe80]

        # === 0x4095b4-0x4096f1: two x87_atan (atan) edge factors ===
        # first pair (dVar35 = 0.0397887/f110):
        dVar5 = dVar2 + fVar68                           # [fed0]
        dVar19 = dVar5 + _DAT_0048f110.value             # [fd88]
        dVar20 = dVar5 - _DAT_0048f110.value             # [fd80]
        fVar68 = x87_atan(dVar19 / dVar20)           # CALL 0x4095f6
        fVar70 = _C2 / (dVar19 * dVar20)
        fVar71 = fVar68 / _DAT_0048f110.value - dVar5 * fVar70
        fVar68 = (_DAT_0048f120.value * fVar70) / dVar2
        local_134 = (fVar71 + fVar68) * dVar35           # [fed0]
        local_13c = (fVar68 - fVar71) * dVar35           # [fec8]
        # second pair (dVar36 = 0.0397887/f118):
        dVar5 = fVar69 + dVar1                           # [fef0]
        dVar2 = dVar5 + _DAT_0048f118.value              # [fd88]
        dVar19 = dVar5 - _DAT_0048f118.value             # [fd80]
        fVar68 = x87_atan(dVar2 / dVar19)            # CALL 0x409691
        fVar69 = _C2 / (dVar2 * dVar19)
        fVar68 = fVar68 / _DAT_0048f118.value - dVar5 * fVar69
        in_ST1 = (_DAT_0048f128.value * fVar69) / dVar1
        local_114 = (fVar68 + in_ST1) * dVar36           # [fef0]
        local_11c = (in_ST1 - fVar68) * dVar36           # [fee8]

        # === 0x4096f1-0x40976c: attenuation vs _DAT_0048f0f8 ===
        # Listing-reduced form (see module notes, item (c)); the native
        # SETNP halves are ordered <=. NaN would enter the outer gate but
        # skip both halves; Python comparisons skip instead (no-op).
        if dVar3 <= _DAT_0048f0f8.value:
            _DAT_0048f0c0.value = dVar3 / _DAT_0048f0f8.value
            local_124 = local_124 * _DAT_0048f0c0.value   # [fee0]
            local_14c = local_14c * _DAT_0048f0c0.value   # [feb8]
            local_134 = local_134 * _DAT_0048f0c0.value   # [fec0]
            local_13c = local_13c * _DAT_0048f0c0.value   # [fec8]
        if dVar4 <= _DAT_0048f0f8.value:
            _DAT_0048f0b8.value = dVar4 / _DAT_0048f0f8.value
            local_12c = local_12c * _DAT_0048f0b8.value   # [fed0]
            local_16c = local_16c * _DAT_0048f0b8.value   # [fe98]
            local_184 = local_184 * _DAT_0048f0b8.value   # [fe80]
            local_114 = local_114 * _DAT_0048f0b8.value   # [fef0]
            local_11c = local_11c * _DAT_0048f0b8.value   # [fee8]

        # === 0x40976c-0x40a456: panel loop, iVar63=1..iVar61 ===
        iVar63 = 1                                       # EDI
        iVar62 = iVar61                                  # ESI
        if iVar61 > 0:                                   # TEST EBX,EBX; JLE
            while True:  # do-while; back-edge JG 0x40979e at 0x40a450
                # 0x40979e-0x409804: advance panel coordinates.
                local_1ec = local_1ec + _C2              # [fe18]
                local_1f4 = local_1f4 - _C2              # [fe10]
                local_1fc = local_1fc + dVar49           # [fe08]
                local_204 = local_204 + dVar50           # [fe00]
                local_20c = local_20c + dVar51           # [fdf8]
                # 0x4097c2-0x4097ce: DEAD STORE — native keeps a loop
                # induction value at [EBP-0x100] ([ffffff00] += 2*dVar13
                # via [fe70]) that is never read afterwards. Kept verbatim.
                local_dead_ind = dVar13 + (dVar13 + dVar13)  # [ffffff00]
                # 0x40980a-0x409859: dVar2 = 1/sqrt(local_204^2 +
                #   local_1fc^2 + local_20c^2)   (asm order [fe00]^2,
                #   [fe08]^2, [fdf8]^2; slot identities per initial stores).
                fVar68 = x87_sqrt(local_204 * local_204
                                      + local_1fc * local_1fc
                                      + local_20c * local_20c)
                dVar2 = _C1 / fVar68                     # [fea0]
                # 0x40985f-0x4098d8: advance the second triple, then
                # dVar3 = 1/sqrt(local_c4^2 + local_214^2 + local_dc^2)
                # (asm order [ffffff40]^2, [fdf0]^2, [ffffff28]^2).
                local_214 = local_214 + dVar52           # [fdf0]
                local_c4 = local_c4 + dVar53             # [ffffff40]
                local_dc = local_dc + dVar13             # [ffffff28]
                fVar69 = x87_sqrt(local_c4 * local_c4
                                      + local_214 * local_214
                                      + local_dc * local_dc)
                dVar3 = _C1 / fVar69                     # [fd88]
                # 0x4098de-0x409961: advance the edge triple, then
                # dVar5 = sqrt(local_21c^2 + local_224^2 + local_22c^2)
                # (asm order [fde8]^2, [fde0]^2, [fdd8]^2).
                local_21c = local_21c + dVar14           # [fde8]
                local_224 = local_224 + dVar15           # [fde0]
                local_22c = local_22c + dVar16           # [fdd8]
                fVar70 = x87_sqrt(local_21c * local_21c
                                      + local_224 * local_224
                                      + local_22c * local_22c)
                dVar5 = fVar70                           # [fd68]
                # 0x409967-0x4099dc: cross products of the two triples.
                local_2a4 = local_224 * local_20c - local_22c * local_204
                local_2b4 = local_22c * local_1fc - local_21c * local_20c
                local_2c4 = local_21c * local_204 - local_224 * local_1fc
                dVar4 = local_2b4 * local_2b4            # [fd50]^2 term
                dVar20 = local_2a4 * local_2a4           # [fd60]^2 term
                dVar19 = local_2c4 * local_2c4           # [fd40]^2 term
                dVar6 = local_224 * local_204            # [fd30] partial
                dVar22 = local_22c * local_20c           # [fd28]
                dVar21 = local_21c * local_1fc + dVar6 + dVar22   # [fd20]
                dVar1 = (local_224 * local_c4 + local_21c * local_214
                         + local_22c * local_dc)         # [fd18]
                # 0x40977b-0x409ab9: run the near-field body only if the
                # evaluation point is off the panel plane (|dVar40| >= 1e-8
                # OR |dVar28| >= 1e-8 OR |dVar38| >= 1e-8; equality counts).
                if abs(dVar40) >= _C1E8 or abs(dVar28) >= _C1E8 \
                        or abs(dVar38) >= _C1E8:
                    fVar70 = x87_sqrt(dVar19 + dVar20 + dVar4)  # [fd38]
                    # 0x409ad3-0x409b5c: gating vs _DAT_0048f0c8.
                    # Native FCOMP/FNSTSW polarity (ordered compares):
                    #   body runs iff (fVar70/dVar5) <= f0c8
                    #     AND (dVar21 >= 0.0  OR  fVar68 <= f0c8)
                    #     AND (dVar1   <= 0.0  OR  fVar69 <= f0c8)
                    # (fVar68/fVar69 here are the sqrt results above.)
                    if ((fVar70 / dVar5) <= _DAT_0048f0c8.value
                            and (dVar21 >= _C0 or fVar68 <= _DAT_0048f0c8.value)
                            and (dVar1 <= _C0 or fVar69 <= _DAT_0048f0c8.value)):
                        # 0x409b62-0x40a29e: first-intersection branch.
                        if DAT_024ea9dc.value == 0:
                            # 0x409b75-0x409b87: native INC (value was 0).
                            DAT_024ea9dc.value = _i32(DAT_024ea9dc.value + 1)
                            bVar66 = 1 if iVar63 != 0x20 else 0  # CMP EDI,0x20; SETNZ
                            # 0x409b6f-0x409c34: corner-basis numerators.
                            dVar23 = (((local_224 * local_224
                                        + local_22c * local_22c) * local_1fc
                                       - local_21c * dVar6)
                                      - local_21c * dVar22) / dVar5
                            dVar22 = (((local_21c * local_21c
                                        + local_22c * local_22c) * local_204
                                       - local_21c * local_224 * local_1fc)
                                      - local_224 * dVar22) / dVar5
                            fVar68 = ((local_224 * local_224
                                       + local_21c * local_21c) * local_20c
                                      - local_22c * dVar6)
                            dVar6 = (fVar68 - local_21c * (local_22c * local_1fc)) / dVar5
                            # 0x409c3a-0x409cb8: corner offset (next corner
                            # unless this is the last panel, iVar63 == 0x20).
                            if bVar66:
                                local_28c = local_21c + dVar14          # [fd78]
                                _DAT_0048f0b0.value = local_224 + dVar15
                                _DAT_0048f0a8.value = local_22c + dVar16
                            else:
                                local_28c = _DAT_01dc3b08.value - _DAT_01dc3b00.value
                                _DAT_0048f0b0.value = _DAT_01dc3b48.value - _DAT_01dc3b40.value
                                _DAT_0048f0a8.value = _DAT_01dc3b28.value - _DAT_01dc3b20.value
                            dVar9 = _DAT_0048f0b0.value * _DAT_0048f0b0.value
                            dVar8 = _DAT_0048f0a8.value * _DAT_0048f0a8.value
                            # 0x409cee-0x409d0e: sqrt(local_28c^2 +
                            #   f0b0^2 + f0a8^2)   (asm order [fd78]^2,
                            #   [fd58]=f0b0^2, [fd48]=f0a8^2).
                            fVar68 = x87_sqrt(local_28c * local_28c
                                                  + dVar9 + dVar8)
                            # 0x409d15-0x409d93: trailing-edge vector.
                            if bVar66:
                                _DAT_0048f0a0.value = local_1fc + dVar49
                                _DAT_0048f098.value = local_204 + dVar50
                                _DAT_0048f090.value = local_20c + dVar51
                            else:
                                _DAT_0048f0a0.value = _DAT_01dc3b60.value - _DAT_01dc3b00.value
                                _DAT_0048f098.value = local_c - _DAT_01dc3b40.value
                                _DAT_0048f090.value = local_14 - _DAT_01dc3b20.value
                            # 0x409d93-0x409e43: project the three numerators
                            # onto the corner basis (Ghldra-collapsed x87
                            # chains; operand stream checked).
                            dVar7 = (dVar23 - ((((dVar9 + dVar8) * _DAT_0048f0a0.value
                                                 - local_28c * _DAT_0048f098.value * _DAT_0048f0b0.value)
                                                - local_28c * _DAT_0048f090.value * _DAT_0048f0a8.value)
                                               / fVar68))
                            dVar8 = (dVar22 - ((((local_28c * local_28c + dVar8) * _DAT_0048f098.value
                                                 - _DAT_0048f0a0.value * _DAT_0048f0b0.value * local_28c)
                                                - _DAT_0048f0b0.value * _DAT_0048f090.value * _DAT_0048f0a8.value)
                                               / fVar68))
                            dVar9 = (dVar6 - ((((dVar9 + local_28c * local_28c) * _DAT_0048f090.value
                                                - _DAT_0048f0a8.value * _DAT_0048f098.value * _DAT_0048f0b0.value)
                                               - _DAT_0048f0a0.value * _DAT_0048f0a8.value * local_28c)
                                              / fVar68))
                            # 0x409e43-0x409e97: intersection parameter.
                            dVar24 = ((dVar6 * dVar9 + dVar23 * dVar7 + dVar22 * dVar8)
                                      / (dVar9 * dVar9 + dVar7 * dVar7 + dVar8 * dVar8))
                            fVar68 = _C1 - dVar24
                            _DAT_0048f088.value = fVar68 * local_21c + dVar24 * local_28c
                            _DAT_0048f080.value = fVar68 * local_224 + dVar24 * _DAT_0048f0b0.value
                            _DAT_0048f078.value = fVar68 * local_22c + dVar24 * _DAT_0048f0a8.value
                            _DAT_0048f070.value = (_DAT_0048f078.value * _DAT_0048f078.value
                                                   + _DAT_0048f088.value * _DAT_0048f088.value
                                                   + _DAT_0048f080.value * _DAT_0048f080.value)
                            # 0x409e97-0x40a078: bind/circulation split.
                            fVar69 = _DAT_0048f1b8.value - fVar68 * _DAT_0048f158.value
                            fVar71 = _DAT_0048f1b0.value - fVar68 * _DAT_0048f150.value
                            fVar67 = _DAT_0048f1a8.value - fVar68 * _DAT_0048f148.value
                            fVar72 = fVar67 * fVar67 + fVar69 * fVar69 + fVar71 * fVar71
                            in_ST5 = dVar26 - fVar68 * _DAT_0048f1a0.value
                            in_ST6 = dVar37 - fVar68 * _DAT_0048f198.value
                            fVar68 = (fVar67 * (dVar39 - fVar68 * _DAT_0048f190.value)
                                      + fVar69 * in_ST5 + in_ST6 * fVar71) / fVar72
                            fVar69 = _C1 - fVar68
                            _DAT_0048f068.value = fVar68 * _DAT_0048f188.value - fVar69 * _DAT_0048f1a0.value
                            _DAT_0048f060.value = fVar68 * _DAT_0048f180.value - fVar69 * _DAT_0048f198.value
                            _DAT_0048f058.value = fVar68 * _DAT_0048f178.value - _DAT_0048f190.value * fVar69
                            fVar68 = (_DAT_0048f060.value * _DAT_0048f060.value
                                      + _DAT_0048f068.value * _DAT_0048f068.value)
                            _DAT_0048f050.value = fVar68 + _DAT_0048f058.value * _DAT_0048f058.value
                            # 0x40a078: CALL sqrt; native arg is ST0, the
                            # value just FST (no pop) to _DAT_0048f050.
                            fVar68 = x87_sqrt(_DAT_0048f050.value)
                            _DAT_0048f048.value = (_DAT_0048f060.value * _DAT_0048f078.value
                                                   - _DAT_0048f058.value * _DAT_0048f080.value)
                            _DAT_0048f040.value = (_DAT_0048f058.value * _DAT_0048f088.value
                                                   - _DAT_0048f068.value * _DAT_0048f078.value)
                            _DAT_0048f038.value = (_DAT_0048f068.value * _DAT_0048f080.value
                                                   - _DAT_0048f060.value * _DAT_0048f088.value)
                            fVar69 = (_DAT_0048f040.value * _DAT_0048f040.value
                                      + _DAT_0048f048.value * _DAT_0048f048.value)
                            _DAT_0048f030.value = fVar69 + _DAT_0048f038.value * _DAT_0048f038.value
                            # 0x40a11b: CALL sqrt; native arg is ST0, the
                            # value just FST (no pop) to _DAT_0048f030.
                            fVar69 = x87_sqrt(_DAT_0048f030.value)
                            dVar6 = (_DAT_0048f038.value * (dVar6 - dVar24 * dVar9)
                                     + _DAT_0048f048.value * (dVar23 - dVar24 * dVar7)
                                     + _DAT_0048f040.value * (dVar22 - dVar24 * dVar8))
                            if dVar6 > _C0:
                                _DAT_0048f028.value = _C1
                            if dVar6 < _C0:
                                _DAT_0048f028.value = -_C1
                            if dVar6 == _C0:
                                _DAT_0048f028.value = _C0
                            fVar71 = ((float(iVar63) - _C05) + dVar24) / float(iVar61)
                            in_ST3 = _DAT_0048f028.value * _C05
                            in_ST4 = in_ST3 / fVar68
                            fVar68 = in_ST4 * (_C1 - fVar71)
                            fVar71 = in_ST4 * fVar71
                            fVar69 = in_ST3 / fVar69
                            _DAT_024ea600.value = fVar68 * _DAT_0048f068.value
                            _DAT_024ea610.value = fVar68 * _DAT_0048f060.value
                            _DAT_024ea608.value = fVar68 * _DAT_0048f058.value
                            _DAT_024ea618.value = fVar71 * _DAT_0048f068.value
                            _DAT_024ea628.value = fVar71 * _DAT_0048f060.value
                            _DAT_024ea620.value = fVar71 * _DAT_0048f058.value
                            _DAT_024ea630.value = fVar69 * _DAT_0048f048.value
                            _DAT_024ea640.value = fVar69 * _DAT_0048f040.value
                            _DAT_024ea638.value = fVar69 * _DAT_0048f038.value
                        # 0x40a2a4-0x40a2e2: scale the cross-product vector
                        # (runs whenever the gating passed, regardless of
                        # DAT_024ea9dc — JNZ 0x40a2a4 at 0x409b69).
                        dVar6 = ((fVar70 / dVar5) / _DAT_0048f0c8.value) * _C11
                        local_2a4 = local_2a4 * dVar6
                        local_2b4 = local_2b4 * dVar6
                        local_2c4 = local_2c4 * dVar6
                # 0x40a2e2-0x40a450: loop counters and accumulation tail.
                iVar63 = _i32(iVar63 + 1)                          # INC EDI
                iVar62 = _i32(iVar62 + -1)                         # DEC ESI
                fVar69 = ((dVar21 * dVar2 - dVar1 * dVar3)
                          / (dVar19 + dVar20 + dVar4))
                fVar68 = fVar69 * local_1f4
                local_234 = local_2a4 * fVar68 + local_234
                local_23c = local_2b4 * fVar68 + local_23c
                local_244 = local_2c4 * fVar68 + local_244
                fVar68 = fVar69 * local_1ec
                local_24c = local_2a4 * fVar68 + local_24c
                local_254 = local_2b4 * fVar68 + local_254
                local_25c = local_2c4 * fVar68 + local_25c
                in_ST1 = (dVar3 - dVar2) / dVar5
                fVar69 = fVar69 / dVar5
                local_264 = (local_21c * in_ST1
                             + ((local_2b4 * local_22c - local_2c4 * local_224) * fVar69
                                + local_264))
                local_26c = (local_224 * in_ST1
                             + ((local_2c4 * local_21c - local_2a4 * local_22c) * fVar69
                                + local_26c))
                in_ST2 = local_2b4 * local_21c
                local_274 = (local_22c * in_ST1
                             + ((local_2a4 * local_224 - in_ST2) * fVar69
                                + local_274))
                if iVar62 > 0:                                     # JG 0x40979e
                    continue
                break

        # === 0x40a456-0x40a677: rotate accumulators into the corner basis
        # when an intersection was found this pass ===
        if DAT_024ea9dc.value != 0:
            fVar68 = ((local_244 * _DAT_0048f038.value
                       + local_234 * _DAT_0048f048.value
                       + local_23c * _DAT_0048f040.value) / _DAT_0048f030.value)
            in_ST1 = ((local_25c * _DAT_0048f038.value
                       + local_24c * _DAT_0048f048.value
                       + local_254 * _DAT_0048f040.value) / _DAT_0048f030.value)
            fVar69 = ((local_244 * _DAT_0048f078.value
                       + local_234 * _DAT_0048f088.value
                       + local_23c * _DAT_0048f080.value) / _DAT_0048f070.value)
            in_ST3 = ((local_25c * _DAT_0048f078.value
                       + local_24c * _DAT_0048f088.value
                       + local_254 * _DAT_0048f080.value) / _DAT_0048f070.value)
            in_ST4 = ((local_274 * _DAT_0048f078.value
                       + local_264 * _DAT_0048f088.value
                       + local_26c * _DAT_0048f080.value) / _DAT_0048f070.value)
            in_ST5 = ((local_274 * _DAT_0048f058.value
                       + local_264 * _DAT_0048f068.value
                       + local_26c * _DAT_0048f060.value) / _DAT_0048f050.value)
            local_234 = fVar68 * _DAT_0048f048.value + fVar69 * _DAT_0048f088.value
            in_ST6 = fVar69 * _DAT_0048f080.value
            local_23c = fVar68 * _DAT_0048f040.value + in_ST6
            in_ST2 = _DAT_0048f078.value * fVar69
            local_244 = fVar68 * _DAT_0048f038.value + in_ST2
            local_24c = in_ST1 * _DAT_0048f048.value + in_ST3 * _DAT_0048f088.value
            local_254 = in_ST1 * _DAT_0048f040.value + in_ST3 * _DAT_0048f080.value
            local_25c = in_ST1 * _DAT_0048f038.value + in_ST3 * _DAT_0048f078.value
            local_264 = in_ST4 * _DAT_0048f088.value + in_ST5 * _DAT_0048f068.value
            local_26c = in_ST4 * _DAT_0048f080.value + in_ST5 * _DAT_0048f060.value
            local_274 = in_ST4 * _DAT_0048f078.value + in_ST5 * _DAT_0048f058.value

        # === 0x40a677-0x40ae52: fold the six products and the accumulators
        # into the output globals (per-pass mode selected by bVar54/55/56) ===
        if bVar57:
            # 0x40a681-0x40a866: plain store pass.
            _DAT_01dc3ba8.value = local_124
            _DAT_01dc3bb8.value = local_14c
            _DAT_01dc3bb0.value = local_144
            _DAT_01dc3bc0.value = local_12c
            _DAT_01dc3bd0.value = local_16c
            _DAT_01dc3bc8.value = local_184
            _DAT_01dc3b78.value = (local_114 * dVar44 + dVar48 * local_234
                                   + local_134 * dVar46)
            _DAT_01dc3b88.value = (local_114 * dVar41 + dVar48 * local_23c
                                   + local_134 * dVar42)
            _DAT_01dc3b80.value = (local_114 * dVar45 + dVar48 * local_244
                                   + local_134 * dVar47)
            _DAT_01dc3b90.value = (local_11c * dVar44 + dVar48 * local_24c
                                   + local_13c * dVar46)
            _DAT_01dc3ba0.value = (local_11c * dVar41 + dVar48 * local_254
                                   + local_13c * dVar42)
            _DAT_01dc3b98.value = (local_11c * dVar45 + dVar48 * local_25c
                                   + local_13c * dVar47)
            _DAT_01dc3bf0.value = local_264 * dVar43
            _DAT_01dc3c00.value = local_26c * dVar43
            _DAT_01dc3bf8.value = local_274 * dVar43
        else:
            if bVar54:
                # 0x40a866-0x40aa67: mirror pass 2 (local_c negated).
                _DAT_01dc3b78.value = (local_114 * dVar44 + dVar48 * local_234
                                       + _DAT_01dc3b78.value + local_134 * dVar46)
                _DAT_01dc3b88.value = ((_DAT_01dc3b88.value - dVar48 * local_23c)
                                       - local_134 * dVar42) - local_114 * dVar41
                _DAT_01dc3b80.value = (local_114 * dVar45 + dVar48 * local_244
                                       + _DAT_01dc3b80.value + local_134 * dVar47)
                _DAT_01dc3b90.value = (local_11c * dVar44 + dVar48 * local_24c
                                       + _DAT_01dc3b90.value + local_13c * dVar46)
                _DAT_01dc3ba0.value = ((_DAT_01dc3ba0.value - dVar48 * local_254)
                                       - local_13c * dVar42) - local_11c * dVar41
                _DAT_01dc3b98.value = (local_11c * dVar45 + dVar48 * local_25c
                                       + _DAT_01dc3b98.value + local_13c * dVar47)
                _DAT_01dc3ba8.value = local_124 + _DAT_01dc3ba8.value
                _DAT_01dc3bb8.value = _DAT_01dc3bb8.value - local_14c
                _DAT_01dc3bb0.value = local_144 + _DAT_01dc3bb0.value
                _DAT_01dc3bc0.value = local_12c + _DAT_01dc3bc0.value
                _DAT_01dc3bd0.value = _DAT_01dc3bd0.value - local_16c
                _DAT_01dc3bc8.value = local_184 + _DAT_01dc3bc8.value
                _DAT_01dc3bf0.value = local_264 * dVar43 + _DAT_01dc3bf0.value
                _DAT_01dc3c00.value = _DAT_01dc3c00.value - local_26c * dVar43
                _DAT_01dc3bf8.value = local_274 * dVar43 + _DAT_01dc3bf8.value
            else:
                if bVar55:
                    # 0x40aa67-0x40ac62: mirror pass 3 (local_14 mirrored
                    # about 2*_DAT_02673538).
                    _DAT_01dc3b78.value = (local_114 * dVar44 + dVar48 * local_234
                                           + _DAT_01dc3b78.value + local_134 * dVar46)
                    _DAT_01dc3b88.value = (local_114 * dVar41 + dVar48 * local_23c
                                           + _DAT_01dc3b88.value + local_134 * dVar42)
                    _DAT_01dc3b80.value = ((_DAT_01dc3b80.value - dVar48 * local_244)
                                           - local_134 * dVar47) - local_114 * dVar45
                    _DAT_01dc3b90.value = (local_11c * dVar44 + dVar48 * local_24c
                                           + _DAT_01dc3b90.value + local_13c * dVar46)
                    _DAT_01dc3ba0.value = (local_11c * dVar41 + dVar48 * local_254
                                           + _DAT_01dc3ba0.value + local_13c * dVar42)
                    _DAT_01dc3b98.value = ((_DAT_01dc3b98.value - dVar48 * local_25c)
                                           - local_13c * dVar47) - local_11c * dVar45
                    _DAT_01dc3bb8.value = local_14c + _DAT_01dc3bb8.value
                    _DAT_01dc3bd0.value = local_16c + _DAT_01dc3bd0.value
                    _DAT_01dc3c00.value = local_26c * dVar43 + _DAT_01dc3c00.value
                else:
                    # 0x40ac62-0x40add4: mirror pass 4 (both mirrored);
                    # skipped entirely when bVar56 == 0 (goto LAB_0040ae52).
                    if bVar56:
                        _DAT_01dc3b78.value = (local_114 * dVar44 + dVar48 * local_234
                                               + _DAT_01dc3b78.value + local_134 * dVar46)
                        _DAT_01dc3b88.value = ((_DAT_01dc3b88.value - dVar48 * local_23c)
                                               - local_134 * dVar42) - local_114 * dVar41
                        _DAT_01dc3b80.value = ((_DAT_01dc3b80.value - dVar48 * local_244)
                                               - local_134 * dVar47) - local_114 * dVar45
                        _DAT_01dc3b90.value = (local_11c * dVar44 + dVar48 * local_24c
                                               + _DAT_01dc3b90.value + local_13c * dVar46)
                        _DAT_01dc3ba0.value = ((_DAT_01dc3ba0.value - dVar48 * local_254)
                                               - local_13c * dVar42) - local_11c * dVar41
                        _DAT_01dc3b98.value = ((_DAT_01dc3b98.value - dVar48 * local_25c)
                                               - local_13c * dVar47) - local_11c * dVar45
                        _DAT_01dc3bb8.value = _DAT_01dc3bb8.value - local_14c
                        _DAT_01dc3bd0.value = _DAT_01dc3bd0.value - local_16c
                        _DAT_01dc3c00.value = _DAT_01dc3c00.value - local_26c * dVar43
                # common tail of the bVar55 / bVar56 modes (0x40add4+).
                _DAT_01dc3bf0.value = local_264 * dVar43 + _DAT_01dc3bf0.value
                _DAT_01dc3bc8.value = _DAT_01dc3bc8.value - local_184
                _DAT_01dc3bc0.value = local_12c + _DAT_01dc3bc0.value
                _DAT_01dc3bb0.value = _DAT_01dc3bb0.value - local_144
                _DAT_01dc3ba8.value = local_124 + _DAT_01dc3ba8.value
                _DAT_01dc3bf8.value = _DAT_01dc3bf8.value - local_274 * dVar43

        # === LAB_0040ae52: rotational correction on the first pass ===
        # 0x40ae54-0x40ae5e: EBX = (bVar57 == 1) & bVar64; JZ 0x40b0f0.
        if bVar57 and bVar64:
            # 0x40ae64-0x40af43: half-diagonal differences of the box.
            DAT_01dc3af0.value = _i32(DAT_01dc3af0.value + 1)   # INC ESI
            dVar37 = (((_DAT_01dc3b10.value + _DAT_01dc3b18.value)
                       - _DAT_01dc3b00.value) - _DAT_01dc3b08.value) * _C05
            dVar38 = (((_DAT_01dc3b08.value + _DAT_01dc3b18.value)
                       - _DAT_01dc3b00.value) - _DAT_01dc3b10.value) * _C05
            dVar39 = (((_DAT_01dc3b50.value + _DAT_01dc3b58.value)
                       - _DAT_01dc3b40.value) - _DAT_01dc3b48.value) * _C05
            dVar40 = (((_DAT_01dc3b48.value + _DAT_01dc3b58.value)
                       - _DAT_01dc3b40.value) - _DAT_01dc3b50.value) * _C05
            dVar41 = (((_DAT_01dc3b30.value + _DAT_01dc3b38.value)
                       - _DAT_01dc3b20.value) - _DAT_01dc3b28.value) * _C05
            dVar42 = (((_DAT_01dc3b28.value + _DAT_01dc3b38.value)
                       - _DAT_01dc3b20.value) - _DAT_01dc3b30.value) * _C05
            # 0x40af49-0x40af81: normal norm (asm order dVar40^2 +
            #   dVar38^2 + dVar42^2 per [ff30]/[ff40]/[ff20]).
            fVar68 = x87_sqrt(dVar40 * dVar40 + dVar38 * dVar38
                                  + dVar42 * dVar42)
            # 0x40af88-0x40afe2: face cross products (pairings verified
            # against the listing; FSUBRP ST(i),ST0 computes ST0-ST(i)).
            fVar70 = dVar39 * dVar42 - dVar41 * dVar40
            in_ST2 = dVar41 * dVar38 - dVar37 * dVar42
            fVar71 = dVar37 * dVar40 - dVar39 * dVar38
            fVar69 = fVar71 * fVar71 + fVar70 * fVar70 + in_ST2 * in_ST2
            fVar68 = (_DAT_0048f0f0.value * _C05 * fVar68) / fVar69
            if bVar65:
                fVar68 = -fVar68
            _DAT_01dc3bf0.value = fVar70 * fVar68 + _DAT_01dc3bf0.value
            _DAT_01dc3c00.value = in_ST2 * fVar68 + _DAT_01dc3c00.value
            _DAT_01dc3bf8.value = fVar71 * fVar68 + _DAT_01dc3bf8.value
            fVar69 = (_DAT_0048f0f0.value * _C025) / fVar69
            if bVar65:
                fVar69 = -fVar69
            in_ST4 = (dVar40 * fVar71 - dVar42 * in_ST2) * fVar69
            in_ST3 = (dVar42 * fVar70 - dVar38 * fVar71) * fVar69
            in_ST1 = dVar40 * fVar70
            fVar69 = (dVar38 * in_ST2 - in_ST1) * fVar69
            _DAT_01dc3b78.value = in_ST4 + _DAT_01dc3b78.value
            _DAT_01dc3b88.value = in_ST3 + _DAT_01dc3b88.value
            _DAT_01dc3b80.value = fVar69 + _DAT_01dc3b80.value
            _DAT_01dc3b90.value = in_ST4 + _DAT_01dc3b90.value
            _DAT_01dc3ba0.value = in_ST3 + _DAT_01dc3ba0.value
            _DAT_01dc3b98.value = fVar69 + _DAT_01dc3b98.value

        # === 0x40b0f0-0x40b200: mirror-pass state machine ===
        # (decoded straight from the listing; equivalent to Ghidra's
        # nested rendering — see module notes.)
        if bVar58 == 0 and mirror_pass_selector_a.value > 0:
            # 0x40b109-0x40b137: pass 2 — negate local_c, add-mode bVar54.
            bVar57 = 0
            local_c = -_f64_from_halves(DAT_01dc3b70.value, DAT_01dc3b74.value)
            bVar54 = 1
            bVar55 = 0
            bVar56 = 0
            bVar58 = 1
            continue  # JMP 0x408ecb
        elif bVar59 == 0 and mirror_pass_selector_b.value != 0:
            # 0x40b155-0x40b19f: pass 3 — restore local_c, mirror local_14
            # about 2*_DAT_02673538, add-mode bVar55.
            bVar57 = 0
            local_c = _f64_from_halves(DAT_01dc3b70.value, DAT_01dc3b74.value)
            bVar54 = 0
            local_14 = (_DAT_02673538.value * _C2
                        - _f64_from_halves(DAT_01dc3b68.value, DAT_01dc3b6c.value))
            bVar55 = 1
            bVar59 = 1
            bVar56 = 0
            continue  # JMP 0x408ecb
        elif mirror_pass_selector_b.value != 0 and bVar60 == 0 and mirror_pass_selector_a.value > 0:
            # 0x40b1ce-0x40b1fc: pass 4 — negate local_c, add-mode bVar56.
            bVar57 = 0
            local_c = -_f64_from_halves(DAT_01dc3b70.value, DAT_01dc3b74.value)
            bVar54 = 0
            bVar55 = 0
            bVar56 = 1
            bVar60 = 1
            continue  # JMP 0x408ecb

        # === 0x40b201-0x40b2f9: final combine, scale and return ===
        _DAT_01dc3bd8.value = _DAT_01dc3ba8.value + _DAT_01dc3bc0.value
        _DAT_01dc3be8.value = _DAT_01dc3bb8.value + _DAT_01dc3bd0.value
        _DAT_01dc3be0.value = _DAT_01dc3bb0.value + _DAT_01dc3bc8.value
        _DAT_01dc3b78.value = _DAT_0048f0e8.value * _DAT_01dc3b78.value
        _DAT_01dc3b90.value = _DAT_0048f0e8.value * _DAT_01dc3b90.value
        _DAT_01dc3bf0.value = _DAT_0048f0e8.value * _DAT_01dc3bf0.value
        _DAT_01dc3b88.value = _DAT_0048f0e8.value * _DAT_01dc3b88.value
        _DAT_01dc3ba0.value = _DAT_0048f0e8.value * _DAT_01dc3ba0.value
        _DAT_01dc3c00.value = _DAT_0048f0e8.value * _DAT_01dc3c00.value
        _DAT_01dc3b80.value = _DAT_0048f0e8.value * _DAT_01dc3b80.value
        _DAT_01dc3b98.value = _DAT_0048f0e8.value * _DAT_01dc3b98.value
        _DAT_01dc3bf8.value = _DAT_0048f0e8.value * _DAT_01dc3bf8.value
        # 0x40b2e5-0x40b2f9: POP EDI,ESI,EBX; MOV ESP,EBP; POP EBP; RET.
        return


# Native-name alias (registry keeps FUN_00408b00 canonical for address lookups).
FUN_00408b00 = panel_induction_kernel
