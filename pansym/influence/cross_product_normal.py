"""cross_product_normal (FUN_0040d1eb) — literal Python translation of Pansym98.exe code at 0x40d1eb.

Native address range: 0x40d1eb .. 0x40d299 (exclusive end), 174 addresses,
2 basic blocks (Ghidra 12.2, body range 0x40d1eb-0x40d299).
Native signature:  void FUN_0040d1eb(void)   [cdecl, plain RET: no
                   arguments, caller does not clean any stack]
Frame:             PUSH EBP; MOV EBP,ESP; ... POP EBP; RET
                   (no locals, no saved EBX/ESI/EDI)
Globals touched:   _DAT_00d88e20 .. _DAT_00d88e70 — all float64 scalars
                   (every access is `double ptr`):
                   inputs  @ 0xd88e20, 0xd88e28, 0xd88e30, 0xd88e38,
                            0xd88e40, 0xd88e48
                   outputs @ 0xd88e50 (=fVar1), 0xd88e58 (=fVar2),
                            0xd88e60 (=fVar3), 0xd88e68 (FUN_0044c058
                            result), 0xd88e70 (sum of squares)
                   The leading underscore (Ghidra `_DAT_*`) warns that the
                   symbol overlaps smaller symbols at the same address.
Calls:             FUN_0044c058 (0x44c058) — no-arg, returns double in x87
                   ST0 (called once at 0x40d27b)
Callers:           0x4157a7, 0x41a2c5 (per export header)

Translation notes:
- All six inputs are loaded with FLD double ptr, so the native products
  and differences are formed in the x87 80-bit extended format and only
  rounded to binary64 on the FSTP stores. Python floats are binary64, so
  each arithmetic step here rounds one ulp earlier than the binary does;
  flagged per-operation below as ROUNDING: comments.
- fVar1/fVar2/fVar3 are the three 2x2 cross products (determinant-style):
    fVar1 = e28*e48 - e30*e40
    fVar2 = e30*e38 - e20*e48
    fVar3 = e20*e40 - e28*e38
  The store order (verified against the assembly, including the x87
  physical-register aliasing of the FST ST4/FST ST5 copies) is:
    _DAT_00d88e58 = fVar2, _DAT_00d88e50 = fVar1, _DAT_00d88e60 = fVar3.
- The sum of squares is accumulated in the order (fVar1^2 + fVar2^2) + fVar3^2
  per the FADD chain (asm 0x40d234-0x40d25e), not fVar3^2 + fVar1^2 + fVar2^2
  as the source-level pseudocode text orders it; the pseudocode's variable
  naming was kept, the addition order follows the FADD chain.


Moved from the flat ``port_sync/FUN_0040d1eb.py`` to
``pansym/influence/cross_product_normal.py`` (deep-refactor step 25,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_0040d1eb.py``
is now a module-alias transition shim resolving to this
module object."""

import struct

from pansym.native.crtmath import FUN_0044c058 as x87_sqrt  # native 0x44c058 (exported separately)
from pansym.native.cells import SharedI32 as _SI32, SharedF64 as _SF64, SharedI32Arr as _SI32Arr, SharedF64Arr as _SF64Arr, SharedF32Arr as _SF32Arr  # VERIFY-stage shared native-cell store


def _u32(x):
    """Wrap to unsigned 32-bit, modelling x86 32-bit register bits."""
    return x & 0xFFFFFFFF


class _F64:
    """One double global slot (qword / double ptr)."""
    __slots__ = ("value",)

    def __init__(self, value=0.0):
        self.value = float(value)

    # pointer-deref interop: callees modelled with the [0] cell
    # convention read/write *param through subscript.
    def __getitem__(self, idx):
        return self.value

    def __setitem__(self, idx, v):
        self.value = v
# Globals at their native addresses (all double ptr accesses).
# Inputs:
vec_a_x = _SF64(0xD88E20)  # @ 0xd88e20  double input (FLD @ 0x40d1f9) (arena-backed: shared native cell)
vec_a_y = _SF64(0xD88E28)  # @ 0xd88e28  double input (FLD @ 0x40d203) (arena-backed: shared native cell)
vec_a_z = _SF64(0xD88E30)  # @ 0xd88e30  double input (FLD @ 0x40d1f1) (arena-backed: shared native cell)
vec_b_x = _SF64(0xD88E38)  # @ 0xd88e38  double input (FLD @ 0x40d209) (arena-backed: shared native cell)
vec_b_y = _SF64(0xD88E40)  # @ 0xd88e40  double input (FLD @ 0x40d217) (arena-backed: shared native cell)
vec_b_z = _SF64(0xD88E48)  # @ 0xd88e48  double input (FLD @ 0x40d20d) (arena-backed: shared native cell)
# Outputs:
cross_x = _SF64(0xD88E50)  # @ 0xd88e50  = fVar1 (FST @ 0x40d24a) (arena-backed: shared native cell)
cross_y = _SF64(0xD88E58)  # @ 0xd88e58  = fVar2 (FSTP @ 0x40d22a) (arena-backed: shared native cell)
cross_z = _SF64(0xD88E60)  # @ 0xd88e60  = fVar3 (FSTP @ 0x40d25e) (arena-backed: shared native cell)
cross_norm = _SF64(0xD88E68)  # @ 0xd88e68  x87_sqrt result (FSTP @ 0x40d290) (arena-backed: shared native cell)
cross_ssq = _SF64(0xD88E70)  # @ 0xd88e70  sum of squares (FST @ 0x40d279) (arena-backed: shared native cell)

# Ghidra's underscore-prefixed names overlap smaller symbols at the same
# addresses; the export uses the plain DAT_* aliases above for the slots.


def cross_product_normal() -> None:
    """Mirror of 0x40d1eb..0x40d298 (void, no arguments)."""

    # ROUNDING: native FLD double -> FMUL/FSUBRP in 80-bit extended;
    # Python rounds each product/difference to binary64.
    # fVar1 = e28*e48 - e30*e40   (asm 0x40d1f1-0x40d207: FLD e30*e40;
    #                              FLD e28*e48; FSUBRP)
    fVar1 = vec_a_y.value * vec_b_z.value \
        - vec_a_z.value * vec_b_y.value
    # fVar2 = e30*e38 - e20*e48   (asm 0x40d1f9-0x40d221)
    fVar2 = vec_a_z.value * vec_b_x.value \
        - vec_a_x.value * vec_b_z.value
    # fVar3 = e20*e40 - e28*e38   (asm 0x40d203-0x40d22f)
    fVar3 = vec_a_x.value * vec_b_y.value \
        - vec_a_y.value * vec_b_x.value

    # Store order per the assembly: e58 <- fVar2, e50 <- fVar1, e60 <- fVar3.
    cross_y.value = float(fVar2)  # FSTP double @ 0x40d22a
    cross_x.value = float(fVar1)  # FST double  @ 0x40d24a
    cross_z.value = float(fVar3)  # FSTP double @ 0x40d25e

    # Sum of squares, FADD chain order: (fVar1^2 + fVar2^2) + fVar3^2
    # (asm 0x40d232-0x40d279: FMUL ST4 fVar1*fVar1; FADD ST2 (+= fVar2^2
    # already on ST2); later FLD ST3 (fVar3); FMUL ST2 (fVar3^2); FADDP).
    # ROUNDING: same 80-bit vs binary64 note as above.
    cross_ssq.value = float(fVar1 * fVar1 + fVar2 * fVar2 + fVar3 * fVar3)

    # fVar1 = x87_sqrt() — VERIFY iteration-21 FIX: the FST (not FSTP) at
    # 0x40d279 leaves the freshly accumulated cross_ssq in x87 ST0, so the
    # 0x40d27b CALL 0x44c058 computes sqrt(cross_ssq) (same discarded-ST0
    # class as the iteration-18 FUN_00406af4 fixes).
    fVar1 = x87_sqrt(cross_ssq.value)
    cross_norm.value = float(fVar1)  # FSTP double @ 0x40d290

    return


# Native-name alias (registry keeps FUN_0040d1eb canonical for address lookups).
FUN_0040d1eb = cross_product_normal
