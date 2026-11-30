"""string_to_logical_value (FUN_0045be20) — FORRTL boolean string predicate,
in Pansym98.exe.

Native address range: 0x45be20 .. 0x45be76 (exclusive end), 86 addresses,
11 basic blocks (Ghidra 12.2).
Native signature:  undefined4 FUN_0045be20(char *param_1)   [cdecl]
Frame:             PUSH EBP; MOV EBP,ESP; PUSH ESI
Globals touched:   none
Calls:             FUN_0046fee2 (0x46fee2, crt_tolower),
                   FUN_0045be80 (0x45be80, scan_unsigned_digit_run)
Callers:           0x45bde0

Translation notes:
- Boolean string predicate over a NUL-terminated string at the native
  address param_1 (caller-provided raw-memory mapping `mem`).  Empty
  string -> 0.  Otherwise crt_tolower((int)*param_1) classifies the
  first character: 't' or 'y' -> 1.  Otherwise scan_unsigned_digit_run is
  asked to scan an all-digit run, passing &param_1 — i.e. the address of
  the incoming pointer slot, which scan_unsigned_digit_run uses only as a
  dword cell (its *param_2 is that slot itself; per the listing the
  slot's final non-zero value is what this function tests, so the cell is
  bridged through mem at the synthetic slot address below).
- The native code passes LEA ECX,[EBP+8] — the address of its own
  incoming param_1 stack slot — as the dword cell.  The slot is
  modelled at a synthetic address (UNRESOLVED rendering: no native
  stack addresses exist at runtime; layout mirrors the EBP offset).
- Callee crt_tolower (0x46fee2) is polished clean; scan_unsigned_digit_run
  (0x45be80) is this slice.  Both are imported lazily so this module
  stays importable out of order.


Moved from the flat ``port_sync/FUN_0045be20.py`` to
``pansym/runtime/forrtl/string_to_logical_value.py`` (deep-refactor step 29e,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_0045be20.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations


# Synthetic stack frame (see docstring): the reused incoming param_1
# stack slot [EBP+8].
_STK = 0xE0000000
_P1SLOT = _STK          # incoming param_1 slot [EBP+8]


def string_to_logical_value(param_1: int, mem) -> int:
    """Mirror of 0x45be20..0x45be75 (see docstring).

    param_1: native address of a NUL-terminated string; mem: raw memory
    mapping (address -> byte).  Returns 0 or 1.
    """
    from pansym.runtime.forrtl.scan_unsigned_digit_run import scan_unsigned_digit_run  # native 0x45be80
    from pansym.native.crt_tolower import crt_tolower              # native 0x46fee2

    def _w32(addr: int, val: int) -> None:
        val &= 0xFFFFFFFF
        mem[addr] = val & 0xFF
        mem[addr + 1] = (val >> 8) & 0xFF
        mem[addr + 2] = (val >> 16) & 0xFF
        mem[addr + 3] = (val >> 24) & 0xFF

    def _r32(addr: int) -> int:
        return (mem[addr] | (mem[addr + 1] << 8) | (mem[addr + 2] << 16)
                | (mem[addr + 3] << 24)) & 0xFFFFFFFF

    cursor = param_1
    if mem[param_1] & 0xFF != 0:              # *param_1 != '\0'
        b = mem[param_1] & 0xFF
        c = b - 0x100 if b & 0x80 else b      # native MOVSX
        cVar2 = crt_tolower(c)
        if cVar2 == ord('t'):
            return 1
        if cVar2 == ord('y'):
            return 1
        _w32(_P1SLOT, param_1)                # slot still holds param_1
        scanned = scan_unsigned_digit_run(cursor, _P1SLOT, mem)
        if scanned != 0 and _r32(_P1SLOT) != 0:
            return 1
    return 0


# Backward-compatible native alias.
FUN_0045be20 = string_to_logical_value
