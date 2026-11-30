"""stage_boundary_reset (unit_reset_dispatch, FUN_00408ab2) — literal Python translation of Pansym98.exe code at 0x408ab2.

Native address range: 0x408ab2 .. 0x408aff (exclusive end), 78 bytes,
7 basic blocks (Ghidra 12.2, body range 0x408ab2-0x408aff).
Native signature:  void FUN_00408ab2(int *param_1)   [stdcall, RET 0x4:
                   callee cleans the single 4-byte argument]
Frame:             PUSH EBP; MOV EBP,ESP; SUB ESP,0x24; PUSH EBX; ... POP EBX;
                   MOV ESP,EBP; POP EBP; RET 0x4
                   (0x24-byte frame; only EBP-0x20 used, as one 4-byte local
                   passed by address to FUN_0044bd90; Ghidra types it as
                   undefined4 local_24[8], only element 0 referenced)
Globals touched:   DAT_024e47f0 (int32) — written 0 when *param_1 == 3;
                   DAT_024e47f4 (int32) — written 0 when *param_1 == 4
Calls:             FUN_0044bd90 (0x44bd90) — caller-cleaned (ADD ESP,0x10 =
                   0x4 SUB ESP pad + 3 pushed args), args (&local, 2, 0x784ff00)
                   only when *param_1 == 2
Callers:           FUN_004018c8 (0x4018c8), FUN_0040f664 (0x40f664),
                   FUN_004223f8 (0x4223f8)

Translation notes:
- All comparisons are 32-bit dword compares (x86 register semantics); _i32 wraps.
- Each test re-reads *param_1 from memory (CMP dword ptr [EBX],0x2 / 0x3 / 0x4),
  so the three if-bodies are independent and all can run; preserved as three
  separate ifs in the exact native order.
- The SUB ESP,0x4 pad before the three PUSHes has no semantic effect and is
  not modelled; the stack balance is restored by ADD ESP,0x10 after the call.


Moved from the flat ``port_sync/FUN_00408ab2.py`` to
``pansym/report/stage_boundary_reset.py`` (deep-refactor step 29,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_00408ab2.py``
is now a module-alias transition shim resolving to this
module object."""

from pansym.runtime.forrtl.io_rewind_unit import FUN_0044bd90 as io_rewind_unit  # native 0x44bd90 (exported separately, leaf-first)
from pansym.native.cells import SharedI32 as _SI32, SharedF64 as _SF64, SharedI32Arr as _SI32Arr, SharedF64Arr as _SF64Arr, SharedF32Arr as _SF32Arr  # VERIFY-stage shared native-cell store


def _i32(x):
    """Wrap to signed 32-bit, modelling x86 32-bit register arithmetic."""
    x &= 0xFFFFFFFF
    return x - 0x100000000 if x & 0x80000000 else x


class _I32:
    """One signed 32-bit global slot; models a dword-ptr global."""
    __slots__ = ("value",)

    def __init__(self, value=0):
        self.value = _i32(value)

    # pointer-deref interop: callees modelled with the [0] cell
    # convention read/write *param through subscript.
    def __getitem__(self, idx):
        return self.value

    def __setitem__(self, idx, v):
        self.value = v
class _Ptr32:
    """Pointer to one int32 slot; models the native `int *param_1`."""
    __slots__ = ("value",)

    def __init__(self, value=0):
        self.value = _i32(value)


class _Ptr:
    """Pointer to one slot; models LEA EAX,[EBP + -0x20] (&local_24[0])."""
    __slots__ = ("slot",)

    def __init__(self, slot):
        self.slot = slot


# Globals at their native addresses.
element_counter_3 = _SI32(0x24E47F0)   # @ 0x24e47f0  (cleared when *param_1 == 3) (arena-backed: shared native cell)
element_counter_4 = _SI32(0x24E47F4)   # @ 0x24e47f4  (cleared when *param_1 == 4) (arena-backed: shared native cell)


def unit_reset_dispatch(param_1) -> None:
    """Mirror of 0x408ab2..0x408afd.

    param_1: _Ptr32 — native `int *param_1` (selector value).
    """
    # 0x408ab9: MOV EBX, dword ptr [EBP + 0x8]   (param_1 kept in EBX;
    #            every CMP below reads through it)

    # 0x408abc: CMP dword ptr [EBX], 0x2 ; 0x408abf: JNZ 0x408adf
    if _i32(param_1.value) == 2:
        # 0x408ac1: XOR EAX, EAX
        eax = 0
        # 0x408ac3: MOV dword ptr [EBP + -0x20], EAX   (local_24[0])
        local_24_0 = _I32(_i32(eax))
        # 0x408ac6: SUB ESP, 0x4   (stack pad, cleaned with the args below)
        # 0x408ac9: LEA EAX, [EBP + -0x20]
        # 0x408acc: PUSH 0x784ff00 ; 0x408ad1: PUSH 0x2 ; 0x408ad6: PUSH EAX
        # 0x408ad7: CALL 0x44bd90
        io_rewind_unit(_Ptr(local_24_0), _i32(2), _i32(0x784ff00))
        # 0x408adc: ADD ESP, 0x10   (callee is caller-cleaned)

    # 0x408adf: CMP dword ptr [EBX], 0x3 ; 0x408ae2: JNZ 0x408aec
    if _i32(param_1.value) == 3:
        # 0x408ae4: XOR EAX, EAX
        eax = 0
        # 0x408ae6: MOV dword ptr [0x024e47f0], EAX
        element_counter_3.value = _i32(eax)

    # 0x408aec: CMP dword ptr [EBX], 0x4 ; 0x408aef: JNZ 0x408af9
    if _i32(param_1.value) == 4:
        # 0x408af1: XOR EDX, EDX
        edx = 0
        # 0x408af3: MOV dword ptr [0x024e47f4], EDX
        element_counter_4.value = _i32(edx)

    # 0x408af9-0x408afd: POP EBX; MOV ESP,EBP; POP EBP; RET 0x4
    return


# Native-name alias (registry keeps FUN_00408ab2 canonical for address lookups).
FUN_00408ab2 = unit_reset_dispatch
