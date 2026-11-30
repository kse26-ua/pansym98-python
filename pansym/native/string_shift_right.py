"""string_shift_right — readable form of Pansym98.exe code at 0x471f55
(native FUN_00471f55; right-shift string by N bytes, overlap-safe).

Native address range: 0x471f55 .. 0x471f7a (exclusive end), 37 addresses,
5 basic blocks (Ghidra 12.2).
Native signature:  undefined FUN_00471f55()  [unknown]; body signature:
                   void FUN_00471f55(char *param_1,int param_2)
Frame:             PUSH EDI/ESI
Globals touched:   none
Calls:            _strlen (0x4716a0, clean helper),
                  FUN_00475d40 (0x475d40, memmove, pending raw)
Callers:          crt_fp_exp_notation_emitter (0x471c3d),
                  crt_fp_fixed_notation_emitter (0x471d41)

What it does (literal):
  When param_2 != 0: sVar1 = _strlen(param_1), then
  FUN_00475d40(param_1 + param_2, param_1, sVar1 + 1) — moves the string
  (with its NUL) right by param_2 bytes using the overlap-safe mover.

Translation notes:
- param_1 is modelled as a mutable bytearray; FUN_00475d40's native
  overlap-safe semantics are modelled with a right-to-left byte copy when
  the destination overlaps the source (the deferred import may override).
- The caller convention observed elsewhere in this slice passes a cursor
  offset as param_1 (the FP formatters track positions as ints); this
  module accepts either a bytearray or an (int_offset, bytearray) pair
  via the `buf` keyword for those call sites.
- FUN_00475d40 (overlap-safe mover) is pending in this slice; the import
  stays deferred — no behavioural substitution.


Moved from the flat ``port_sync/FUN_00471f55.py`` to
``pansym/native/string_shift_right.py`` (deep-refactor step 29h,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_00471f55.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations

U32 = 0xFFFFFFFF


def string_shift_right(param_1, param_2: int, buf: bytearray = None) -> None:
    """Mirror of 0x471f55..0x471f79.

    param_1: bytearray (or int offset with `buf=`) — native char *.
    param_2: int — shift count (native EDI).
    buf:     bytearray backing store when param_1 is an int offset.
    """
    if buf is None:
        buf = param_1
        off = 0
    else:
        off = param_1
    # 0x471f55-0x471f59: PUSH EDI ; MOV EDI,[ESP+0xc] (param_2)
    # 0x471f5c: TEST EDI,EDI ; JZ done
    if param_2 == 0:
        return
    # 0x471f60-0x471f66: MOV ESI,[ESP+0xc] (param_1) ; PUSH ESI ;
    #                    CALL 0x4716a0 (_strlen)
    from pansym.native.strlen import _strlen                  # native 0x4716a0 (clean helper)
    sVar1 = _strlen(memoryview(buf)[off:])
    # 0x471f6b-0x471f72: INC EAX ; PUSH EAX ; PUSH ESI ; ADD ESI,EDI ;
    #                    PUSH ESI ; CALL 0x475d40
    from pansym.native.crt_memmove_twin import FUN_00475d40        # native 0x475d40 (pending raw)
    FUN_00475d40(buf, off + param_2, off, sVar1 + 1)
    return


# Backward-compat alias for importers using the raw module/name
FUN_00471f55 = string_shift_right
