"""type_in_10_16 — polished from FUN_0047930d (Pansym98.exe @ 0x47930d).

Native address range: 0x47930d .. 0x479322 (exclusive end), 21 bytes,
4 basic blocks (Ghidra 12.2).
Native signature:  undefined4 FUN_0047930d(int param_1)   [__cdecl-style
                   stack arg at [ESP+0x4]; caller cleans]
Frame:             none (no EBP frame; arg read directly off the stack)
Globals touched:   none
Calls:             none
Caller:            fpieee_flt_filter (0x478a80)

Translation notes:
- Both compares are SIGNED (JL/JG): the function returns 1 iff
  10 <= param_1 <= 16 inclusive, else 0.  Selector range for the
  10-byte (float80) operand types of the fpieee record family.
- PUSH 0x1 / POP EAX is the compiler's way of loading EAX=1 without
  touching flags; modelled as a plain assignment.


Moved from the flat ``port_sync/FUN_0047930d.py`` to
``pansym/native/type_in_10_16.py`` (deep-refactor step 29k,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_0047930d.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations


def _i32(x: int) -> int:
    """Wrap to signed 32-bit, modelling x86 32-bit register arithmetic."""
    x &= 0xFFFFFFFF
    return x - 0x100000000 if x & 0x80000000 else x


def type_in_10_16(param_1: int) -> int:
    """Mirror of 0x47930d..0x479321.

    param_1: int32 (native `int param_1`, read from [ESP+0x4]).
    Returns: 1 if 10 <= param_1 <= 16, else 0 (EAX result).
    """
    # 0x47930d: CMP dword ptr [ESP + 0x4], 0xa ; JL 0x47931f
    if _i32(param_1) < 10:
        # 0x47931f: XOR EAX, EAX ; RET
        return 0

    # 0x479313: CMP dword ptr [ESP + 0x4], 0x10 ; JG 0x47931f
    if _i32(param_1) > 16:
        # 0x47931f: XOR EAX, EAX ; RET
        return 0

    # 0x479319-0x47931d: PUSH 0x1 ; POP EAX ; RET
    return 1
