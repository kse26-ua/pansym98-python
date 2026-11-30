"""outer_iteration_driver (FUN_00406104) — literal Python translation of Pansym98.exe code at 0x406104.

Native address range: 0x406104 .. 0x406af3 (exclusive end), 2544 bytes,
23 basic blocks (Ghidra 12.2, body range 0x406104-0x406af3).
Native signature:  void FUN_00406104(void)   [cdecl, plain RET — caller cleans]
Frame:             PUSH EBP; MOV EBP,ESP; SUB ESP,0x5c; PUSH EBX,ESI,EDI;
                   ... POP EDI,ESI,EBX; MOV ESP,EBP; POP EBP; RET
Globals touched:   _DAT_02673510/_DAT_02673518 (float64 relaxation-factor pair
                   0x2673510/0x2673514 and 0x2673518/0x267351c — written as
                   doubles at 0x4061a8/0x40619a);
                   _DAT_026735b0/_DAT_02673520/_DAT_02673528/_DAT_02673530
                   (float64); DAT_026c5dc8/DAT_026c5dac/DAT_026c5da0 (int32);
                   DAT_02653800/04/08/0c/10 (int32); DAT_026735e0/e4/e8/ec/f0
                   (int32); DAT_0265382c (int32 array); DAT_02658e60 (float64
                   slice base, rows advance 0x960 bytes = 300 doubles);
                   DAT_0265d958 (float64 print-matrix base, phase 2);
                   format/label globals DAT_0047a854/0x47a84c/0x47a720/0x47a8a8/
                   0x47a5b0/0x47a868/0x47a88c/0x47a698/0x47a878/0x47a800 and
                   tail globals DAT_0047e894/0x47e7f8/0x47e7d8/0x47e854/0x47e78c/
                   0x47e8d8/0x47e8e4/0x47e8f0/0x47e90c/0x47e934/0x47e95c
Calls:             FUN_0040f664, FUN_004127d8, FUN_004152ea, FUN_004157a7,
                   FUN_00416c05, FUN_004223f8, FUN_00424732, FUN_00444f80,
                   FUN_004455e0, FUN_0044bd90, FUN_0044ebd0 (all 0x40f664..)
Caller:            FUN_004018c8 (0x4018c8)

Translation notes:
- I/O-style callees FUN_00444f80/FUN_004455e0/FUN_0044bd90/FUN_0044ebd0 are
  treated as opaque: the control block is local_44 (int32[8], first dword
  reset to 0 before every call, listing-verified), the unit/mode constants
  are 0x42 (phase 1) and 0x23 (phase 2), the recurring magic constant is
  0x784ff00. Arguments are given in C declaration order (pseudocode order),
  verified against the listing's right-to-left PUSHes. The SUB ESP,0x4 /
  ADD ESP,0x10 padding around the 3-arg FUN_004455e0 and FUN_0044bd90 calls
  is stack alignment only and is not modeled.
- x87 relaxation-factor math (0x40614f-0x4061a8) runs in 80-bit float10;
  Python floats are binary64, so last-bit differences are possible. The
  native order is preserved: local_24 is incremented and STORED first
  (FST [EBP-0x20] at 0x406162, 80-bit -> 64-bit rounding on the store),
  then both factors divide by the stored new local_24.
- FCOMP/FNSTSW polarity at 0x406204-0x40620f: TEST AH,0x44 tests C3|C2;
  JP (jump if parity even) is taken for both-clear and both-set, i.e. on
  <, >, or an ordered unequal result, so FUN_004152ea is called iff
  _DAT_026735b0 == 0.0 exactly (an unordered/NaN operand would also call).
- The "eleven FUN_00444f80 calls" of the inner element loop are TWELVE in
  the listing (0x40634a, 0x406398, 0x4063e6, 0x406434, 0x406482, 0x4064d0,
  0x40651e, 0x40656c, 0x4065ba, 0x406608, 0x406656, 0x4066a4) at byte
  offsets 0, 0x1c20, 0x3840, 0x5460, 0x7080, 0x8ca0, 0xa8c0, 0xc4e0, 0xe100,
  0xfd20, 0x11940, 0x13560 from EBX; the listing count (12) is used.
  They are written as one loop over _SLICE_BYTE_OFFSETS with the exact
  per-call descriptor contents (1, ptr, 1, iVar1, tag=8) rebuilt each time.
- Phase-2 "format-string constants" local_4c = 2.6321...e-307 etc. in the
  pseudocode are Ghidra mis-renderings of (length, pointer) dword pairs
  (listing 0x40683f-0x406846: lo=0xd, hi=&0x47a898; 0x40687c-0x406883:
  lo=1, hi=&0x47a894; 0x4068d7-0x4068de: lo=9, hi=&0x47a880). They are
  modeled as opaque _FmtToken objects, never as doubles.
- IDIV at 0x40690f is signed division truncating toward zero (_idiv).
- CONCAT44(hi, lo) pairs that are really (pointer,int) or (int,int) are
  modeled with explicit lo/hi dword writes onto the 8-byte _Local8 slot;
  EBP offsets are noted at each use.
- FFREE instructions and the Ghidra float10 leftovers Var6/Var7 are
  register-stack bookkeeping with no data effect; not modeled.


Moved from the flat ``port_sync/FUN_00406104.py`` to
``pansym/solver/outer_iteration_driver.py`` (deep-refactor step 27,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_00406104.py``
is now a module-alias transition shim resolving to this
module object."""

import struct

from pansym.solver.coupled import FUN_0040f664 as combine_unit_flow_solutions    # native 0x40f664
from pansym.solver.freestream_flow_setup import FUN_004127d8    # native 0x4127d8
from pansym.solver.zero_mach_correction_pass import FUN_004152ea    # native 0x4152ea
from pansym.solver.panel_surface_update_pass import FUN_004157a7    # native 0x4157a7
from pansym.solver.block_influence_accumulate import FUN_00416c05    # native 0x416c05
from pansym.report.pressure_force_moment_integrate import FUN_004223f8 as pressure_coefficient    # native 0x4223f8
from pansym.report.induction import FUN_00424732    # native 0x424732
from pansym.runtime.forrtl.formatted_write import FUN_00444f80 as formatted_write    # native 0x444f80 (Fortran I/O)
from pansym.runtime.forrtl.write_record_value import FUN_004455e0 as write_record_value    # native 0x4455e0 (Fortran I/O)
from pansym.runtime.forrtl.io_rewind_unit import FUN_0044bd90 as io_rewind_unit    # native 0x44bd90 (Fortran I/O)
from pansym.runtime.forrtl.namelist_write_entry import FUN_0044ebd0 as io_close_unit    # native 0x44ebd0 (Fortran I/O)
from pansym.native.cells import SharedI32 as _SI32, SharedF64 as _SF64, SharedI32Arr as _SI32Arr, SharedF64Arr as _SF64Arr, SharedF32Arr as _SF32Arr  # VERIFY-stage shared native-cell store


def _i32(x):
    """Wrap to signed 32-bit, modelling x86 32-bit register arithmetic."""
    x &= 0xFFFFFFFF
    return x - 0x100000000 if x & 0x80000000 else x


def _idiv(a, b):
    """x86 IDIV: signed 32-bit division truncated toward zero."""
    q = abs(a) // abs(b)
    if (a < 0) != (b < 0):
        q = -q
    return _i32(q)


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
class _I32:
    """One int32 global slot."""
    __slots__ = ("value",)

    def __init__(self, value=0):
        self.value = _i32(value)

    # pointer-deref interop: callees modelled with the [0] cell
    # convention read/write *param through subscript.
    def __getitem__(self, idx):
        return self.value

    def __setitem__(self, idx, v):
        self.value = v
class _Ptr:
    """Pointer to a slot/object; models LEA of a global or stack local."""
    __slots__ = ("slot",)

    def __init__(self, slot):
        self.slot = slot


class _I32Arr:
    """Flat int32 array; index 0 is the native base address."""
    def __init__(self, n=0):
        self.a = [0] * n


class _F64Arr:
    """Flat float64 array; index 0 is the native base address."""
    def __init__(self, n=0):
        self.a = [0.0] * n


class _Local8:
    """One 8-byte stack slot viewed both as a double and as two dwords.

    The native code freely stores dwords into the low/high halves (e.g. the
    (length, pointer) format-token pairs of phase 2, or an int32 value with
    the high dword preserved)."""
    __slots__ = ("value", "lo", "hi")

    def __init__(self, value=0.0):
        self.value = float(value)
        self.lo, self.hi = struct.unpack("<II", struct.pack("<d", self.value))

    def set_double(self, v):
        self.value = float(v)
        self.lo, self.hi = struct.unpack("<II", struct.pack("<d", self.value))

    def set_lo(self, lo):
        """Write the low dword only; the high dword is preserved (the
        CONCAT44(x._4_4_, y) pattern)."""
        self.lo = _i32(lo)

    def set_hi(self, hi):
        self.hi = _i32(hi)


class _FmtToken:
    """Opaque (length, pointer) dword pair; Ghidra mis-renders these as
    tiny doubles (e.g. 2.6321e-307) in the pseudocode — see the listing
    dword stores. Never interpreted as a double here."""
    __slots__ = ("lo", "hi")

    def __init__(self, lo, hi):
        self.lo = _i32(lo)
        self.hi = _i32(hi)


class _IoBlock:
    """The 5-dword I/O descriptor built at EBP-0x58..EBP-0x48 for the
    element-slice formatted_write calls: {f_58=1, ptr, f_50=1, f_4c=iVar1,
    tag=8}. Passed as &_Local5c (pointer to the first dword)."""
    __slots__ = ("f_58", "ptr", "f_50", "f_4c", "tag")

    def __init__(self):
        self.f_58 = 1
        self.ptr = 0
        self.f_50 = 1
        self.f_4c = 0
        self.tag = 8


# Globals at their native addresses.
relaxation_factor_1 = _SF64(0x2673510)          # @ 0x2673510  relaxation factor 1 (pair with 0x2673514) (arena-backed: shared native cell)
relaxation_factor_2 = _SF64(0x2673518)          # @ 0x2673518  relaxation factor 2 (pair with 0x267351c) (arena-backed: shared native cell)
mach_number = _SF64(0x26735B0)          # @ 0x26735b0  == 0.0 gate for the FUN_004152ea call (arena-backed: shared native cell)
_DAT_02673520 = _SF64(0x2673520)          # @ 0x2673520 (arena-backed: shared native cell)
_DAT_02673528 = _SF64(0x2673528)          # @ 0x2673528 (arena-backed: shared native cell)
_DAT_02673530 = _SF64(0x2673530)          # @ 0x2673530 (arena-backed: shared native cell)
iteration_complete_flag = _SI32(0x26C5DC8)           # @ 0x26c5dc8  outer-iteration flag (SETZ store) (arena-backed: shared 0x26c5d block)
wake_coupling_flag = _SI32(0x26C5DAC)           # @ 0x26c5dac  outer loop bound (arena-backed: shared 0x26c5d block)
group_count = _SI32(0x26C5DA0)           # @ 0x26c5da0  element count (both phases) (arena-backed: shared 0x26c5d block)
DAT_02653800 = _SI32(0x2653800)           # @ 0x2653800 (arena-backed: shared native cell)
DAT_02653804 = _SI32(0x2653804)           # @ 0x2653804 (arena-backed: shared native cell)
DAT_02653808 = _SI32(0x2653808)           # @ 0x2653808 (arena-backed: shared native cell)
DAT_0265380c = _SI32(0x265380C)           # @ 0x265380c (arena-backed: shared native cell)
DAT_02653810 = _SI32(0x2653810)           # @ 0x2653810 (arena-backed: shared native cell)
DAT_026735e0 = _SI32(0x26735E0)           # @ 0x26735e0 (arena-backed: shared native cell)
DAT_026735e4 = _SI32(0x26735E4)           # @ 0x26735e4 (arena-backed: shared native cell)
DAT_026735e8 = _SI32(0x26735E8)           # @ 0x26735e8 (arena-backed: shared native cell)
DAT_026735ec = _SI32(0x26735EC)           # @ 0x26735ec (arena-backed: shared native cell)
DAT_026735f0 = _SI32(0x26735F0)           # @ 0x26735f0 (arena-backed: shared native cell)
element_records = _SI32Arr(0x265382C)  # @ 0x265382c  per-element record array ([0]*[3]) (arena-backed: shared native array)
element_slice_data = _SF64Arr(0x2658E60)  # @ 0x2658e60  element slice base (rows +300 doubles) (arena-backed: shared native array)
element_print_matrix = _SF64Arr(0x265D958)  # @ 0x265d958  phase-2 print matrix base (arena-backed: shared native array)
# Opaque format/label/tail globals (passed by address only).
DAT_0047a854 = object()         # @ 0x47a854
DAT_0047a84c = object()         # @ 0x47a84c
DAT_0047a720 = object()         # @ 0x47a720
DAT_0047a8a8 = object()         # @ 0x47a8a8
DAT_0047a5b0 = object()         # @ 0x47a5b0
DAT_0047a868 = object()         # @ 0x47a868
DAT_0047a88c = object()         # @ 0x47a88c
DAT_0047a698 = object()         # @ 0x47a698
DAT_0047a878 = object()         # @ 0x47a878
DAT_0047a800 = object()         # @ 0x47a800
DAT_0047e894 = object()         # @ 0x47e894
DAT_0047e7f8 = object()         # @ 0x47e7f8
DAT_0047e7d8 = object()         # @ 0x47e7d8
DAT_0047e854 = object()         # @ 0x47e854
DAT_0047e78c = object()         # @ 0x47e78c
DAT_0047e8d8 = object()         # @ 0x47e8d8
DAT_0047e8e4 = object()         # @ 0x47e8e4
DAT_0047e8f0 = object()         # @ 0x47e8f0
DAT_0047e90c = object()         # @ 0x47e90c
DAT_0047e934 = object()         # @ 0x47e934
DAT_0047e95c = object()         # @ 0x47e95c

_C1 = 1.0    # the double constant at 0x0047a6a8 (FADD/FSUB)
_C0 = 0.0    # the double constant at 0x0047a730 (init of local_24; FCOMP operand)

# Byte offsets of the 12 element-slice formatted_write calls inside one element
# record (0x406352-0x406669: LEA EAX,[EBX+off] before each call), in native
# execution order. EBX itself advances 0x960 bytes (300 doubles) per element.
_SLICE_BYTE_OFFSETS = (
    0x0, 0x1C20, 0x3840, 0x5460, 0x7080, 0x8CA0,
    0xA8C0, 0xC4E0, 0xE100, 0xFD20, 0x11940, 0x13560,
)


def outer_iteration_driver() -> None:
    """Mirror of 0x406104..0x406af3."""
    # 0x40610d-0x40612e: save the entry-time relaxation-factor doubles into
    #   frame slots:  EBP-0x8/-0x4  = dword pair of relaxation_factor_1
    #                  EBP-0x10/-0xc = dword pair of relaxation_factor_2
    factor1_entry = relaxation_factor_1.value    # double at [EBP-0x8]  (lo=0x2673510, hi=0x2673514)
    factor2_entry = relaxation_factor_2.value    # double at [EBP-0x10] (lo=0x2673518, hi=0x267351c)

    # 0x406131: CALL 0x4127d8
    FUN_004127d8()

    # 0x406136-0x40614c: local_24 (@EBP-0x20) = 0.0; local_18 (@EBP-0x14) = 0
    local_24 = _C0
    local_18 = 0

    while True:  # do { ... } while (local_18 < wake_coupling_flag); test at 0x406793
        # 0x40614f-0x4061a8: relaxation-factor update.
        # local_24 = local_24 + 1.0 (stored first, 0x406162 FST, 80->64 rounding);
        # fVar5      = ((old local_24 + 1.0) - 1.0) * factor1 / new local_24
        # factor2    = (new local_24 - 1.0) * factor2 / new local_24
        old_local_24 = local_24
        local_24 = old_local_24 + _C1            # 0x406155 FADD / 0x406162 FST
        local_18 = _i32(local_18 + 1)            # 0x40615b INC EBX / 0x40615c store
        fVar5 = ((old_local_24 + _C1) - _C1) * factor1_entry / local_24   # 0x406165-0x40616e
        factor2 = (local_24 - _C1) * factor2_entry / local_24             # 0x406173-0x40617f
        # 0x40615f CMP EBX,3 / 0x406184 JL 0x406190: if (local_18 >= 3) override
        if local_18 >= 3:
            fVar5 = factor1_entry                # 0x406186-0x406189 FLD/FSTP ST1
            factor2 = factor2_entry              # 0x40618b-0x40618e FLD/FSTP ST2
        # 0x40619a: FSTP double [0x02673518]; 0x4061a8: FST double [0x02673510]
        relaxation_factor_2.value = factor2
        relaxation_factor_1.value = fVar5

        # 0x4061ae-0x4061ce: local_44[0] = 0; local_4c = fVar5;
        #   formatted_write(local_44, 0x42, 0x784ff00, &DAT_0047a854, &local_4c, &DAT_0047e894)
        local_44 = _I32Arr(8)                    # @ EBP-0x40, control block
        local_4c = _Local8()                     # @ EBP-0x48, value slot
        local_44.a[0] = 0
        local_4c.set_double(fVar5)
        formatted_write(_Ptr(local_44), 0x42, 0x784FF00, _Ptr(DAT_0047a854),
                     _Ptr(local_4c), _Ptr(DAT_0047e894))

        # 0x4061d3-0x4061f1: local_4c = relaxation_factor_2;
        #   write_record_value(local_44, &DAT_0047a84c, &local_4c)
        local_4c.set_double(relaxation_factor_2.value)
        write_record_value(_Ptr(local_44), _Ptr(DAT_0047a84c), _Ptr(local_4c))

        # 0x4061f6-0x406211: FCOMP mach_number vs 0.0; FNSTSW; TEST AH,0x44; JP.
        # JP is taken on <, > (and would be on NaN-ordered operands the parity
        # path skips); FUN_004152ea is called iff mach_number == 0.0 exactly.
        if mach_number.value == _C0:
            FUN_004152ea()

        # 0x406216 / 0x40621b
        FUN_004157a7()
        FUN_00416c05()

        # 0x406220-0x40624b: local_44[0] = 0; local_4c low dword = local_18
        #   (high dword preserved);
        #   formatted_write(local_44, 0x42, 0x784ff00, &DAT_0047a720, &local_4c, &DAT_0047e854)
        local_44.a[0] = 0
        local_4c.set_lo(local_18)
        formatted_write(_Ptr(local_44), 0x42, 0x784FF00, _Ptr(DAT_0047a720),
                     _Ptr(local_4c), _Ptr(DAT_0047e854))

        # 0x406250-0x406281: local_4c = _DAT_02673520; local_44[0] = 0;
        #   formatted_write(local_44, 0x42, 0x784ff00, &DAT_0047a854, &local_4c, &DAT_0047e7f8)
        local_4c.set_double(_DAT_02673520.value)
        local_44.a[0] = 0
        formatted_write(_Ptr(local_44), 0x42, 0x784FF00, _Ptr(DAT_0047a854),
                     _Ptr(local_4c), _Ptr(DAT_0047e7f8))

        # 0x406286-0x4062a4: local_4c = _DAT_02673528;
        #   write_record_value(local_44, &DAT_0047a854, &local_4c)
        local_4c.set_double(_DAT_02673528.value)
        write_record_value(_Ptr(local_44), _Ptr(DAT_0047a854), _Ptr(local_4c))

        # 0x4062a9-0x4062c7: local_4c = _DAT_02673530;
        #   write_record_value(local_44, &DAT_0047a84c, &local_4c)
        local_4c.set_double(_DAT_02673530.value)
        write_record_value(_Ptr(local_44), _Ptr(DAT_0047a84c), _Ptr(local_4c))

        # 0x4062cf-0x4062e4: if (iteration_complete_flag < 2 || group_count <= 0) skip
        if iteration_complete_flag.value >= 2 and group_count.value > 0:
            # 0x4062ea-0x4062f6: local_1c = &element_records; puVar2 = &element_slice_data
            iVar3 = _i32(group_count.value)       # ESI, element loop counter
            e = 0                                  # element record index; EDI = 0x265382c + 4*e
            k = 0                                  # slice row index; EBX = 0x2658e60 + 0x960*k
            while True:  # do-while (ESI > 0); test at 0x4066bc
                # 0x4062fc-0x406306: iVar1 = local_1c[3] * local_1c[0], clamped >= 0
                rec = element_records.a
                iVar1 = _i32(rec[e + 3] * rec[e])
                if iVar1 < 0:
                    iVar1 = 0
                # 0x406308-0x4066a4: twelve formatted_write calls, one per slice
                #   offset; the 5-dword descriptor (EBP-0x58..EBP-0x48) is
                #   rebuilt identically before each call.
                for off in _SLICE_BYTE_OFFSETS:
                    block = _IoBlock()             # @ EBP-0x58
                    block.ptr = _i32(0x2658E60 + k * 0x960 + off)   # EBP-0x54 = EBX + off
                    block.f_4c = iVar1                                     # EBP-0x4c
                    local_44.a[0] = 0                                      # EBP-0x40
                    formatted_write(_Ptr(local_44), 0x42, 0x784FF00,
                                 _Ptr(DAT_0047a8a8), _Ptr(block),
                                 _Ptr(DAT_0047e7d8))
                # 0x4066ac-0x4066be: local_1c += 1 (int); puVar2 += 0x960;
                #   --iVar3; while (iVar3 > 0)
                e = _i32(e + 1)
                k = _i32(k + 300)              # 0x960 bytes = 300 doubles
                iVar3 = _i32(iVar3 - 1)
                if iVar3 <= 0:
                    break

        # 0x4066c8-0x4066e2: iteration_complete_flag = (local_18 == wake_coupling_flag) ? 1 : 0;
        #   DAT_026735f0 = DAT_02653810; clear the five dword globals.
        DAT_026735f0.value = DAT_02653810.value
        iteration_complete_flag.value = 1 if local_18 == wake_coupling_flag.value else 0
        DAT_026735e0.value = 0
        DAT_026735e4.value = 0
        DAT_026735e8.value = 0
        DAT_026735ec.value = 0

        # 0x406708: CALL 0x40f664
        combine_unit_flow_solutions()

        # 0x40670d-0x406757: reload the five dword globals from DAT_026538xx
        DAT_026735e4.value = DAT_02653804.value
        DAT_026735e0.value = DAT_02653800.value
        DAT_026735e8.value = DAT_02653808.value
        DAT_026735ec.value = DAT_0265380c.value
        DAT_026735f0.value = DAT_02653810.value

        # 0x40675d-0x406774: local_44[0] = 0; local_4c low dword = local_18;
        #   formatted_write(local_44, 0x42, 0x784ff00, &DAT_0047a720, &local_4c, &DAT_0047e78c)
        local_44.a[0] = 0
        local_4c.set_lo(local_18)
        formatted_write(_Ptr(local_44), 0x42, 0x784FF00, _Ptr(DAT_0047a720),
                     _Ptr(local_4c), _Ptr(DAT_0047e78c))

        # 0x40677c-0x40678e
        pressure_coefficient(_Ptr(DAT_0047a800))
        FUN_00424732()

        # 0x406793-0x40679c: while (local_18 < wake_coupling_flag)
        if local_18 >= wake_coupling_flag.value:
            break

    # ---- phase 2: per-element printout (0x4067a2..0x406aea) ----

    # 0x4067a2-0x4067b8: local_44[0] = 0; io_rewind_unit(local_44, 0x23, 0x784ff00)
    local_44.a[0] = 0
    io_rewind_unit(_Ptr(local_44), 0x23, 0x784FF00)

    # 0x4067bd-0x4067cb: local_c = group_count; if (local_c <= 0) skip all
    local_c = _i32(group_count.value)         # @ EBP-0x8  (loop counter)
    if local_c > 0:
        # 0x4067d1-0x4067da: piStack_10 = &element_records; local_14 = 0x960 (byte offset)
        pi_e = 0                                   # @ EBP-0xc  record index (int steps)
        local_14 = 0x960                           # @ EBP-0x10 byte offset into element_print_matrix
        while True:  # outer do-while; test at 0x406ab7 (local_c > 0)
            rec = element_records.a
            # 0x4067e1-0x4067f9: ctr_hi ([EBP-0x1c], local_24._4_4_) = 1;
            #   local_18 = piStack_10[3] * piStack_10[0]; iVar3 = piStack_10[3]
            ctr_hi = 1                             # @ EBP-0x1c
            local_18 = _i32(rec[pi_e + 3] * rec[pi_e])   # @ EBP-0x14
            iVar3 = _i32(rec[pi_e + 3])                  # @ EBP-0x18, inner loop counter
            if iVar3 > 0:
                while True:  # inner do-while; test at 0x406a93 (iVar3 > 0)
                    # 0x406802-0x40682c: local_44[0] = 0;
                    #   formatted_write(local_44, 0x23, 0x784ff00, &DAT_0047a698, 0, &DAT_0047e8d8)
                    local_44.a[0] = 0
                    formatted_write(_Ptr(local_44), 0x23, 0x784FF00,
                                 _Ptr(DAT_0047a698), 0, _Ptr(DAT_0047e8d8))

                    # 0x406834-0x406869: local_4c = (len=0xd, ptr=&0x47a898)
                    #   [Ghidra mis-render: 2.6321...e-307]; local_44[0] = 0;
                    #   formatted_write(local_44, 0x23, 0x784ff00, &DAT_0047a868, &local_4c, &DAT_0047e8e4)
                    tok = _FmtToken(0xD, 0x47A898)
                    local_4c.set_lo(tok.lo)
                    local_4c.set_hi(tok.hi)
                    local_44.a[0] = 0
                    formatted_write(_Ptr(local_44), 0x23, 0x784FF00,
                                 _Ptr(DAT_0047a868), _Ptr(local_4c),
                                 _Ptr(DAT_0047e8e4))

                    # 0x406871-0x4068a6: local_4c = (len=1, ptr=&0x47a894)
                    #   [Ghidra mis-render: 2.6320...e-307]; local_44[0] = 0;
                    #   formatted_write(local_44, 0x23, 0x784ff00, &DAT_0047a88c, &local_4c, &DAT_0047e8f0)
                    tok = _FmtToken(1, 0x47A894)
                    local_4c.set_lo(tok.lo)
                    local_4c.set_hi(tok.hi)
                    local_44.a[0] = 0
                    formatted_write(_Ptr(local_44), 0x23, 0x784FF00,
                                 _Ptr(DAT_0047a88c), _Ptr(local_4c),
                                 _Ptr(DAT_0047e8f0))

                    # 0x4068ae-0x4068c9: local_4c low dword = piStack_10[0] + 1;
                    #   write_record_value(local_44, &DAT_0047a5b0, &local_4c)
                    local_4c.set_lo(_i32(rec[pi_e] + 1))
                    write_record_value(_Ptr(local_44), _Ptr(DAT_0047a5b0), _Ptr(local_4c))

                    # 0x4068d1-0x4068f3: local_4c = (len=9, ptr=&0x47a880);
                    #   write_record_value(local_44, &DAT_0047a868, &local_4c)
                    tok = _FmtToken(9, 0x47A880)
                    local_4c.set_lo(tok.lo)
                    local_4c.set_hi(tok.hi)
                    write_record_value(_Ptr(local_44), _Ptr(DAT_0047a868), _Ptr(local_4c))

                    # 0x4068fb-0x406915: ctr_lo ([EBP-0x20], local_24._0_4_) = 1;
                    #   iVar1 = (local_18 + iVar3 - 1) / iVar3   (CDQ/IDIV, toward zero)
                    ctr_lo = 1                             # @ EBP-0x20
                    iVar1 = _idiv(_i32(local_18 + iVar3 - 1), iVar3)
                    if iVar1 > 0:
                        # 0x40691b-0x40692c: pdVar4 = &element_print_matrix
                        #   + ctr_hi*8 + local_14   (byte offsets; row stride iVar3*8)
                        row_stride = _i32(iVar3 << 3)      # @ EBP-0x4
                        M = element_print_matrix.a
                        idx = _i32(ctr_hi + local_14 // 8)  # element index of pdVar4
                        rows = iVar1                       # EDI
                        while True:  # row do-while; test at 0x406a4b (rows > 0)
                            # 0x406932-0x406960: print [ESI], [ESI+0x1c20], [ESI+0x3840]
                            local_4c.set_double(M[idx])
                            local_44.a[0] = 0
                            formatted_write(_Ptr(local_44), 0x23, 0x784FF00,
                                         _Ptr(DAT_0047a854), _Ptr(local_4c),
                                         _Ptr(DAT_0047e90c))
                            local_4c.set_double(M[idx + 900])   # +0x1c20 bytes
                            write_record_value(_Ptr(local_44), _Ptr(DAT_0047a854),
                                         _Ptr(local_4c))
                            local_4c.set_double(M[idx + 0x708])  # +0x3840 bytes
                            write_record_value(_Ptr(local_44), _Ptr(DAT_0047a84c),
                                         _Ptr(local_4c))
                            # 0x4069ae-0x4069bd: if (ctr_lo == local_18 - iVar3 + 1)
                            #   (last row) also print [ESI-0x5460], [ESI-0x3840],
                            #   [ESI-0x1c20]
                            if ctr_lo == _i32(local_18 - iVar3 + 1):
                                local_4c.set_double(M[idx - 0xA8C])  # -0x5460 bytes
                                local_44.a[0] = 0
                                formatted_write(_Ptr(local_44), 0x23, 0x784FF00,
                                             _Ptr(DAT_0047a854), _Ptr(local_4c),
                                             _Ptr(DAT_0047e934))
                                local_4c.set_double(M[idx - 0x708])  # -0x3840 bytes
                                write_record_value(_Ptr(local_44), _Ptr(DAT_0047a854),
                                             _Ptr(local_4c))
                                local_4c.set_double(M[idx - 900])    # -0x1c20 bytes
                                write_record_value(_Ptr(local_44), _Ptr(DAT_0047a84c),
                                             _Ptr(local_4c))
                            # 0x406a3f-0x406a4d: ctr_lo += iVar3; ESI += row_stride;
                            #   --rows; while (rows > 0)
                            ctr_lo = _i32(ctr_lo + iVar3)
                            idx = _i32(idx + row_stride // 8)
                            rows = _i32(rows - 1)
                            if rows <= 0:
                                break

                    # 0x406a53-0x406a7d: local_44[0] = 0;
                    #   formatted_write(local_44, 0x23, 0x784ff00, &DAT_0047a698, 0, &DAT_0047e95c)
                    local_44.a[0] = 0
                    formatted_write(_Ptr(local_44), 0x23, 0x784FF00,
                                 _Ptr(DAT_0047a698), 0, _Ptr(DAT_0047e95c))
                    # 0x406a85-0x406a95: ctr_hi += 1; --iVar3; while (iVar3 > 0)
                    ctr_hi = _i32(ctr_hi + 1)
                    iVar3 = _i32(iVar3 - 1)
                    if iVar3 <= 0:
                        break

            # 0x406a9b-0x406ab9: piStack_10 += 1 (int); local_14 += 0x960;
            #   --local_c; while (local_c > 0)
            pi_e = _i32(pi_e + 1)
            local_14 = _i32(local_14 + 0x960)
            local_c = _i32(local_c - 1)
            if local_c <= 0:
                break

    # 0x406abf-0x406ae5: local_44[0] = 0;
    #   io_close_unit(local_44, 0x23, 0x784ff00, &DAT_0047a878, 0)
    local_44.a[0] = 0
    io_close_unit(_Ptr(local_44), 0x23, 0x784FF00, _Ptr(DAT_0047a878), 0)

    # 0x406aed-0x406af3: epilogue; RET
    return


# Native-name alias (registry keeps FUN_00406104 canonical for address lookups).
FUN_00406104 = outer_iteration_driver
