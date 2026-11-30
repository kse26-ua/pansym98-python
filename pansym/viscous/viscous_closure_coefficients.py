"""viscous_closure_coefficients (FUN_0040b433) — literal Python translation of Pansym98.exe code at 0x40b433.

Native address range: 0x40b433 .. 0x40b8dc (exclusive end), 1194 bytes,
15 basic blocks (Ghidra 12.2, body range 0x40b433-0x40b8dc).
Native signature:  void FUN_0040b433(undefined4 param_1)   [stdcall, RET 0x4:
                   callee cleans the single 4-byte argument]
Frame:             PUSH EBP; MOV EBP,ESP; SUB ESP,0x30; ... MOV ESP,EBP;
                   POP EBP; RET 0x4
Globals touched:   DAT_026c5d80 (int32 flag @ 0x26c5d80),
                   DAT_026c5d84 (int32 flag @ 0x26c5d84),
                   DAT_01dc3ac8 (int32 @ 0x1dc3ac8 — zeroed then +1),
                   _DAT_01dc3aa8 (float32 @ 0x1dc3aa8),
                   _DAT_01dc3ab8 (float32 @ 0x1dc3ab8),
                   _DAT_01dc3a70 (float32 @ 0x1dc3a70),
                   DAT_01dc3a2c (int32 @ 0x1dc3a2c — saved/restored around
                   the FUN_0040be11 call),
                   DAT_01dc39cc (int32 @ 0x1dc39cc),
                   DAT_0048ef3c (float32 @ 0x48ef3c), DAT_0048ef40
                   (float32 @ 0x48ef40 — |delta| of the above),
                   plus read-only float32 globals DAT_01dc3abc, _DAT_01dc39e8,
                   DAT_01dc3994, DAT_01dc396c/0x1dc3980/0x1dc3968/0x1dc3944/
                   0x01dc3a4c/0x01dc3900/0x01dc3940/0x01dc3948/0x01dc394c/
                   0x01dc3990/0x01dc3964, DAT_01dc3a08.
Calls:             FUN_0040be11 (0x40be11, cdecl), FUN_00444f80 (0x444f80),
                   FUN_004455e0 (0x4455e0) — Fortran-I/O style routines
Caller:            FUN_00419a85 (0x419a85)

Translation notes:
- The three float32 globals _DAT_01dc3aa8/_DAT_01dc3ab8/_DAT_01dc3a70 are
  computed on the x87 in 80-bit from float32 loads, then STORED as float32
  (FSTP float ptr): _f32() models the binary32 rounding on store.
  _DAT_01dc3ab8 uses FDIVR (0x40b4df): ST0 = mem/ST0 = abc/(abc-1).
  _DAT_01dc3a70 uses FSUBR (0x40b4fd): ST0 = mem - ST0 = 1.0 - 2.0/x.
- The FISTP at 0x40b567 runs with the x87 control word temporarily set to
  RC=11 (truncate, OR 0xC00 at 0x40b540) — Ghidra renders this as ROUND.
  Modelled as truncation toward zero via int(). The control word is
  restored at 0x40b570.
- DAT_01dc3a2c is saved to local_28 ([EBP-0x24]) before FUN_0040be11 and
  restored afterwards (0x40b8ce-0x40b8d1) because the callee clobbers the
  global.
- local_34 ([EBP-0x30]) is a float32 pass-by-address slot reused for every
  FUN_004455e0 argument; the control block local_24[8] has [0]=0.
- Two values are raw DWORD copies into local_34, not float conversions:
  DAT_01dc39cc (0x40b681) and the FISTP result local_2c (0x40b6d8).  They are
  modelled bit-exactly via _f32_bits_of_i32; UNRESOLVED: whether the Fortran
  I/O record specs (&DAT_0047a5b0 / &DAT_0047a568) read them as int32 or
  float32 depends on those specs, which are not analyzed here.
- local_2c ([EBP-0x28]) holds int32 bits (FISTP); Ghidra renders the later
  reload as float — kept as the int32 and bit-copied.
- DAT_01dc39cc is compared SIGNED (JL 0x40b52d skips the block when < 0),
  i.e. the guarded body runs iff DAT_01dc39cc >= 0 (matches pseudocode's
  -1 < (int)DAT_01dc39cc).


Moved from the flat ``port_sync/FUN_0040b433.py`` to
``pansym/viscous/viscous_closure_coefficients.py`` (deep-refactor step 28,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_0040b433.py``
is now a module-alias transition shim resolving to this
module object."""

import struct

from pansym.viscous.viscous_closure_integration import FUN_0040be11 as viscous_closure_integration  # native 0x40be11 (exported separately, leaf-first)
from pansym.runtime.forrtl.formatted_write import FUN_00444f80 as formatted_write  # native 0x444f80
from pansym.runtime.forrtl.write_record_value import FUN_004455e0 as write_record_value  # native 0x4455e0
from pansym.native.cells import SharedI32 as _SI32, SharedF64 as _SF64, SharedI32Arr as _SI32Arr, SharedF64Arr as _SF64Arr, SharedF32Arr as _SF32Arr  # VERIFY-stage shared native-cell store


def _i32(x):
    """Wrap to signed 32-bit, modelling x86 32-bit register arithmetic."""
    x &= 0xFFFFFFFF
    return x - 0x100000000 if x & 0x80000000 else x


def _f32(x):
    """Round a Python float to binary32, modelling an x87 FSTP float store."""
    return struct.unpack("<f", struct.pack("<f", x))[0]


def _f32_bits_of_i32(x):
    """Reinterpret a signed int32 as binary32 bit-for-bit (raw dword copy)."""
    return struct.unpack("<f", struct.pack("<i", _i32(x)))[0]


class _F32:
    """One float32 global or local slot."""
    __slots__ = ("value",)

    def __init__(self, value=0.0):
        self.value = _f32(value)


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
    """Pointer to a slot; models LEA of a global or stack local."""
    __slots__ = ("slot",)

    def __init__(self, slot):
        self.slot = slot


# Globals at their native addresses.
trace_write_flag = _SI32(0x26C5D80)     # @ 0x26c5d80  trace/print flag (arena-backed: shared 0x26c5d block)
last_iteration_flag = _SI32(0x26C5D84)     # @ 0x26c5d84  trace/print flag (arena-backed: shared 0x26c5d block)
DAT_01dc3ac8 = _SI32(0x1DC3AC8)     # @ 0x1dc3ac8 (arena-backed: shared native cell)
_DAT_01dc3aa8 = _F32()    # @ 0x1dc3aa8
_DAT_01dc3ab8 = _F32()    # @ 0x1dc3ab8
_DAT_01dc3a70 = _F32()    # @ 0x1dc3a70
DAT_01dc3a2c = _SI32(0x1DC3A2C)     # @ 0x1dc3a2c (arena-backed: shared native cell)
DAT_01dc39cc = _SI32(0x1DC39CC)     # @ 0x1dc39cc (arena-backed: shared native cell)
DAT_0048ef3c = _F32()     # @ 0x48ef3c
DAT_0048ef40 = _F32()     # @ 0x48ef40
# Read-only inputs (float32 unless noted).
DAT_01dc3abc = _F32()     # @ 0x1dc3abc
_DAT_01dc39e8 = _F32()    # @ 0x1dc39e8
DAT_01dc3994 = _F32()     # @ 0x1dc3994
DAT_01dc396c = _F32()     # @ 0x1dc396c
DAT_01dc3980 = _F32()     # @ 0x1dc3980
DAT_01dc3968 = _F32()     # @ 0x1dc3968
DAT_01dc3944 = _F32()     # @ 0x1dc3944
DAT_01dc3a4c = _F32()     # @ 0x1dc3a4c
DAT_01dc3900 = _F32()     # @ 0x1dc3900
DAT_01dc3940 = _F32()     # @ 0x1dc3940
DAT_01dc3948 = _F32()     # @ 0x1dc3948
DAT_01dc394c = _F32()     # @ 0x1dc394c
DAT_01dc3990 = _F32()     # @ 0x1dc3990
DAT_01dc3964 = _F32()     # @ 0x1dc3964
closure_element_count = _SI32(0x1DC3A08)     # @ 0x1dc3a08 (arena-backed: shared native cell)
# Constants referenced by address in the listing.
C_1_0 = 1.0    # 0x0047a6a8 (double 1.0), 0x0047a530 (float 1.0)
C_0_5 = 0.5    # 0x0047a758 (double 0.5)
C_2_0 = 2.0    # 0x0047a4b8 (float 2.0)
# Format/control globals passed by address to the I/O routines.
DAT_0047a698 = object()   # @ 0x47a698
DAT_0047ea80 = object()   # @ 0x47ea80
DAT_0047a568 = object()   # @ 0x47a568
DAT_0047ec8c = object()   # @ 0x47ec8c
DAT_0047a560 = object()   # @ 0x47a560
DAT_0047a5b0 = object()   # @ 0x47a5b0
DAT_0047eaa4 = object()   # @ 0x47eaa4


def viscous_closure_coefficients(param_1) -> None:
    """Mirror of 0x40b433..0x40b8da.

    param_1: int32 — native `undefined4 param_1`, forwarded to viscous_closure_integration.
    """
    # 0x40b439-0x40b468: if (trace_write_flag == 1) trace write
    if trace_write_flag.value == 1:
        local_24 = [0] * 8          # @ EBP-0x20  control block
        formatted_write(local_24, 0x12, 0x784FF00, _Ptr(DAT_0047a698), 0,
                     _Ptr(DAT_0047ea80))

    # 0x40b470-0x40b479: DAT_01dc3ac8 = 0
    DAT_01dc3ac8.value = 0

    # 0x40b472-0x40b4a7: second identical trace write
    if trace_write_flag.value == 1:
        local_24 = [0] * 8
        formatted_write(local_24, 0x12, 0x784FF00, _Ptr(DAT_0047a698), 0,
                     _Ptr(DAT_0047ea80))

    # 0x40b4af-0x40b4cd: _DAT_01dc3aa8 = (float32)((abc - 1.0) * 0.5)
    _DAT_01dc3aa8.value = _f32((DAT_01dc3abc.value - C_1_0) * C_0_5)

    # 0x40b4c7-0x40b4f1: _DAT_01dc3ab8 = (float32)(abc / (abc - 1.0))
    _DAT_01dc3ab8.value = _f32(DAT_01dc3abc.value / (DAT_01dc3abc.value - C_1_0))

    # 0x40b4eb-0x40b515: _DAT_01dc3a70 = (float32)(1.0 - 2.0 / _DAT_01dc39e8)
    _DAT_01dc3a70.value = _f32(C_1_0 - C_2_0 / _DAT_01dc39e8.value)

    # 0x40b4d3-0x40b50f: save DAT_01dc3a2c / local_28 around the call
    DAT_01dc3a2c.value = closure_element_count.value
    # 0x40b509: the native reloads from the global just stored
    #   (MOV EDX,[0x01dc3a2c]), not from closure_element_count — no intervening write
    #   in this function, so the values coincide.
    local_28 = _i32(DAT_01dc3a2c.value)   # @ EBP-0x24

    # 0x40b51b-0x40b523: viscous_closure_integration(param_1)  (cdecl)
    viscous_closure_integration(param_1)

    # 0x40b526-0x40b52d: if ((int)DAT_01dc39cc < 0) skip
    if _i32(DAT_01dc39cc.value) >= 0:
        # 0x40b533-0x40b56d: local_2c = trunc(DAT_01dc3994)
        #   (x87 CW set to truncate via OR 0xC00, FISTP to a dword slot, then
        #   CW restored).  Native slot holds int32 BITS; Ghidra renders the
        #   reload as float.  Kept as the int32; bit-copied where used below.
        local_2c = _i32(int(DAT_01dc3994.value))  # @ EBP-0x28

        # 0x40b54f-0x40b574: if (last_iteration_flag == 1 || trace_write_flag == 1)
        if last_iteration_flag.value == 1 or trace_write_flag.value == 1:
            # 0x40b57a-0x40b65c: first record write (6 values)
            local_24 = [0] * 8
            local_34 = _F32(DAT_01dc396c.value)     # @ EBP-0x30
            formatted_write(local_24, 0x12, 0x784FF00, _Ptr(DAT_0047a568),
                         _Ptr(local_34), _Ptr(DAT_0047ec8c))
            for g in (DAT_01dc3980, DAT_01dc3968, DAT_0048ef40, DAT_0048ef3c):
                local_34.value = g.value
                write_record_value(local_24, _Ptr(DAT_0047a568), _Ptr(local_34))
            local_34.value = DAT_01dc3944.value
            write_record_value(local_24, _Ptr(DAT_0047a560), _Ptr(local_34))

        # 0x40b65f-0x40b679: same condition, second record write (12 values)
        if last_iteration_flag.value == 1 or trace_write_flag.value == 1:
            local_24 = [0] * 8
            # 0x40b681-0x40b68d: raw dword copy of DAT_01dc39cc into local_34.
            # UNRESOLVED: the I/O record spec &DAT_0047a5b0 decides whether the
            # dword is read as int32 or float32; modelled as a bit-exact copy.
            local_34 = _F32(_f32_bits_of_i32(DAT_01dc39cc.value))
            formatted_write(local_24, 0x12, 0x784FF00, _Ptr(DAT_0047a5b0),
                         _Ptr(local_34), _Ptr(DAT_0047eaa4))
            local_34.value = DAT_01dc3a4c.value
            write_record_value(local_24, _Ptr(DAT_0047a568), _Ptr(local_34))
            # 0x40b6d8-0x40b6db: raw dword copy of the FISTP result (local_2c).
            local_34.value = _f32_bits_of_i32(local_2c)
            write_record_value(local_24, _Ptr(DAT_0047a5b0), _Ptr(local_34))
            for g in (DAT_01dc3900, DAT_01dc3980, DAT_01dc3968, DAT_01dc3940,
                      DAT_01dc3944, DAT_01dc3948, DAT_01dc394c, DAT_01dc3990):
                local_34.value = g.value
                write_record_value(local_24, _Ptr(DAT_0047a568), _Ptr(local_34))
            local_34.value = DAT_01dc3964.value
            write_record_value(local_24, _Ptr(DAT_0047a560), _Ptr(local_34))

        # 0x40b833-0x40b84d: DAT_0048ef40 = |DAT_01dc3980 - DAT_0048ef3c|;
        #                   DAT_0048ef3c = DAT_01dc3980   (float32 ops)
        fVar1 = _f32(DAT_01dc3980.value - DAT_0048ef3c.value)
        DAT_0048ef3c.value = DAT_01dc3980.value
        DAT_0048ef40.value = _f32(abs(fVar1))

    # 0x40b853-0x40b882: trace write
    if trace_write_flag.value == 1:
        local_24 = [0] * 8
        formatted_write(local_24, 0x12, 0x784FF00, _Ptr(DAT_0047a698), 0,
                     _Ptr(DAT_0047ea80))

    # 0x40b88a-0x40b898: DAT_01dc3ac8 = DAT_01dc3ac8 + 1
    DAT_01dc3ac8.value = _i32(DAT_01dc3ac8.value + 1)

    # 0x40b891-0x40b8c6: trace write
    if trace_write_flag.value == 1:
        local_24 = [0] * 8
        formatted_write(local_24, 0x12, 0x784FF00, _Ptr(DAT_0047a698), 0,
                     _Ptr(DAT_0047ea80))

    # 0x40b8ce-0x40b8d1: restore DAT_01dc3a2c from the saved copy
    DAT_01dc3a2c.value = local_28

    # 0x40b8d7-0x40b8da: epilogue; RET 0x4
    return


# Native-name alias (registry keeps FUN_0040b433 canonical for address lookups).
FUN_0040b433 = viscous_closure_coefficients
