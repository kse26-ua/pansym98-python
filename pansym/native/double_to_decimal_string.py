"""double_to_decimal_string — CRT _gcvt-family driver: double -> decimal
string record (Pansym98.exe @ 0x47681e).

Native address range: 0x47681e .. 0x476882 (exclusive end), 100 addresses,
3 basic blocks (Ghidra 12.2).
Native signature:  undefined FUN_0047681e(undefined1 param_1)
                   [__cdecl: CALL, then ADD ESP,0x18 after the second call]
Frame:             PUSH EBP; MOV EBP,ESP; SUB ESP,0xc; PUSH ESI; PUSH EDI;
                   ... POP EDI; POP ESI; LEAVE; RET
Globals touched:   DAT_00607940 (dword, written from EAX);
                   DAT_00607938 (dword, written); DAT_0060793c (dword, written);
                   DAT_00607944 (dword, written with address 0x60791c);
                   DAT_00607918 (word, read after callee fills it);
                   DAT_0060791a (byte, read after callee fills it);
                   DAT_0060791c (address only, stored into DAT_00607944)
Calls:            double_to_x87ext_bits (0x476882) — double -> 80-bit ext
                  FUN_00477ac8 (0x477ac8) — CRT __xcvt long-double -> decimal;
                  receives (long-double by value, 0x11, 0, &DAT_00607918)
                  and returns a dword stored to DAT_00607940
Callers:          0x471c3d, 0x471e1f, 0x471d41 (same _gcvt driver trio as
                  gcvt_digit_string_build)

What it does (literal):
  Converts the 8-byte double that the caller pushed at [EBP+8] into an
  80-bit extended value in a 12-byte stack buffer (double_to_x87ext_bits),
  copies 10 bytes of that buffer onto the stack (by-value extended
  argument: MOVSD/MOVSD/MOVSW), and calls
  FUN_00477ac8(ext80, 0x11, 0, &DAT_00607918).  It then publishes three
  globals from the 4 bytes at &DAT_00607918 that the callee wrote
  (sign-extended word at +0 -> DAT_0060793c, byte at +2 -> DAT_00607938),
  stores 0x60791c into DAT_00607944, and returns &DAT_00607938.

Translation notes:
- Ghidra types the incoming stack argument as `undefined1 param_1`, but
  double_to_x87ext_bits reads a full 8-byte double through &param_1
  ([EBP+8..+0x10]).  The Python parameter therefore models the whole
  8-byte stack slot as a _DblSlot (lo/hi u32 halves); its byte 0 is the
  declared `undefined1`.
- The 10-byte by-value copy is modelled by handing the 12-byte buffer
  object itself to FUN_00477ac8; the native MOVSD/MOVSD/MOVSW copy is
  described in a comment at the call site.
- The MOVSX loads sign-extend the callee-written 16-bit/8-bit fields.
- FUN_00477ac8 (files.txt index 564) is not polished yet; it is imported
  lazily so this module stays importable out of order.


Moved from the flat ``port_sync/FUN_0047681e.py`` to
``pansym/native/double_to_decimal_string.py`` (deep-refactor step 29j,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_0047681e.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations

from pansym.native.double_to_x87ext_bits import _DblSlot, _Ext80Out, double_to_x87ext_bits  # native 0x476882
from pansym.native.cells import SharedI32 as _SI32, SharedF64 as _SF64, SharedI32Arr as _SI32Arr, SharedF64Arr as _SF64Arr, SharedF32Arr as _SF32Arr  # VERIFY-stage shared native-cell store


def _i32(x: int) -> int:
    """Wrap to signed 32-bit, modelling x86 32-bit register arithmetic."""
    x &= 0xFFFFFFFF
    return x - 0x100000000 if x & 0x80000000 else x


def _i16(x: int) -> int:
    """Wrap to signed 16-bit, modelling MOVSX word-ptr loads/stores."""
    x &= 0xFFFF
    return x - 0x10000 if x & 0x8000 else x


def _i8(x: int) -> int:
    """Wrap to signed 8-bit, modelling MOVSX byte-ptr loads/stores."""
    x &= 0xFF
    return x - 0x100 if x & 0x80 else x


class _I32:
    """One signed 32-bit global slot; models a dword-ptr global."""
    __slots__ = ("value",)

    def __init__(self, value: int = 0):
        self.value = _i32(value)

    # pointer-deref interop: callees modelled with the [0] cell
    # convention read/write *param through subscript.
    def __getitem__(self, idx):
        return self.value

    def __setitem__(self, idx, v):
        self.value = v
class _I16:
    """One signed 16-bit global slot; models a word-ptr global."""
    __slots__ = ("value",)

    def __init__(self, value: int = 0):
        self.value = _i16(value)


class _I8:
    """One signed 8-bit global slot; models a byte-ptr global."""
    __slots__ = ("value",)

    def __init__(self, value: int = 0):
        self.value = _i8(value)


# Globals at their native addresses.  DAT_00607918/1a/1c form a 4-byte
# record at 0x607918 whose first word and byte are read after FUN_00477ac8
# fills them (same pattern as FUN_00401862's time record).
DAT_00607940 = _SI32(0x607940)   # @ 0x607940  result of FUN_00477ac8 (arena-backed: shared native cell)
DAT_00607938 = _SI32(0x607938)   # @ 0x607938  (int)DAT_0060791a after the call (arena-backed: shared native cell)
DAT_0060793c = _SI32(0x60793C)   # @ 0x60793c  (int)DAT_00607918 after the call (arena-backed: shared native cell)
DAT_00607944 = _SI32(0x607944)   # @ 0x607944  holds &DAT_0060791c (0x60791c) (arena-backed: shared native cell)
DAT_00607918 = _I16()   # @ 0x607918  word written by FUN_00477ac8
DAT_0060791a = _I8()    # @ 0x60791a  byte written by FUN_00477ac8
# DAT_0060791c @ 0x60791c — no slot object needed; only its address is taken.


class _Ext80Buf(_Ext80Out):
    """12-byte stack buffer at [EBP-0xc]: local_10/uStack_c/uStack_8."""
    pass


def double_to_decimal_string(param_1: _DblSlot) -> int:
    """Mirror of 0x47681e..0x476882.

    param_1: _DblSlot — the caller's 8-byte double stack argument at
             [EBP+8]; its byte 0 is the Ghidra-typed `undefined1`.
    Returns: int 0x607938 (native &DAT_00607938).
    """
    # 0x47681e-0x47682a: frame setup; LEA EAX,[EBP+8]; LEA EAX,[EBP-0xc]
    # 0x476830: CALL 0x476882  (double_to_x87ext_bits(&local_buf, &param_1))
    local_buf = _Ext80Buf()
    double_to_x87ext_bits(local_buf, param_1)

    # 0x476835-0x47683d: PUSH 0x607918; PUSH 0; PUSH 0x11
    # 0x476842-0x47684c: SUB ESP,0xc; EDI=ESP; MOVSD;MOVSD;MOVSW —
    #   copies the 10 extended bytes (local_buf.d0, local_buf.d1, local_buf.w2)
    #   to the stack as the by-value 80-bit argument.
    # 0x47684c: CALL 0x477ac8  (FUN_00477ac8(ext80, 0x11, 0, &DAT_00607918))
    _ext80_arg = local_buf  # models the 10-byte MOVSD/MOVSD/MOVSW stack copy
    # UNRESOLVED: FUN_00477ac8 (0x477ac8, CRT __xcvt) is polished later in
    # this slice (files.txt index 564); lazy import keeps this module
    # importable out of order.
    from pansym.native.ld12_to_decstr import FUN_00477ac8 as xcvt_longdouble_to_decimal  # native 0x477ac8
    _result = xcvt_longdouble_to_decimal(_ext80_arg, 0x11, 0, DAT_00607918)
    # 0x476851: MOV [0x607940],EAX
    DAT_00607940.value = _i32(_result)

    # 0x476856-0x47685d: MOVSX EAX,byte [0x60791a]; MOV [0x607938],EAX
    DAT_00607938.value = _i32(_i8(DAT_0060791a.value))
    # 0x476862-0x476869: MOVSX EAX,word [0x607918]; MOV [0x60793c],EAX
    DAT_0060793c.value = _i32(_i16(DAT_00607918.value))
    # 0x476870: MOV dword [0x607944],0x60791c
    DAT_00607944.value = _i32(0x60791C)

    # 0x47687a: MOV EAX,0x607938; epilogue
    return 0x607938


# Import-contract alias: callers importing the Ghidra stem keep working.
FUN_0047681e = double_to_decimal_string
