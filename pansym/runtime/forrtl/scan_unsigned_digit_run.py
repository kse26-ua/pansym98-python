"""scan_unsigned_digit_run (FUN_0045be80) — FORRTL all-digit run scanner and
"%u" parser, in Pansym98.exe.

Native address range: 0x45be80 .. 0x45beed (exclusive end), 109 addresses,
11 basic blocks (Ghidra 12.2).
Native signature:  undefined4 FUN_0045be80(char *param_1,
                    undefined4 *param_2)   [cdecl]
Frame:             PUSH EBP; MOV EBP,ESP; PUSH EBX/ESI/EDI
Globals touched:   DAT_0048a630 (0x48a630, dword runtime flag compared
                   against 1, JLE), PTR_DAT_0048a424 (0x48a424, dword
                   cell holding the address of a per-character ushort
                   flags table; the native code reads the LOW byte at
                   table + ch*2 and tests bit 4), DAT_00489b84 (0x489b84,
                   "%u" format string, read verbatim from the PE image)
Calls:             FUN_0046ffad (0x46ffad, scanf-family helper),
                   FUN_0046e78e (0x46e78e, ctype helper)
Callers:           0x45be20

Translation notes:
- Digit-run scanner: *param_2 is zeroed; while *cursor is a digit-class
  character (bit 4 of the flags-table byte, or FUN_0046e78e(ch, 4) when
  DAT_0048a630 > 1) the cursor advances; reaching the terminating NUL
  calls FUN_0046ffad(param_1, "%u"@0x489b84, param_2) and returns 1.
  Any other character (or empty string) returns 0 with *param_2 == 0.
- Both parameters are native addresses into the caller-provided
  raw-memory mapping `mem` (address -> byte); param_1 addresses a NUL-
  terminated string, param_2 a dword cell receiving the parsed value.
- Callees are owned by another slice and are imported lazily so this
  module stays importable out of order.


Moved from the flat ``port_sync/FUN_0045be80.py`` to
``pansym/runtime/forrtl/scan_unsigned_digit_run.py`` (deep-refactor step 29e,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_0045be80.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations


class _Ref:
    """Opaque native address marker (string literal in .rdata)."""

    __slots__ = ("addr", "note")

    def __init__(self, addr: int, note: str = ""):
        self.addr = addr
        self.note = note

    def __repr__(self) -> str:
        return f"_Ref(0x{self.addr:08x})"


def _r32(mem, addr: int) -> int:
    """Dword load (little-endian)."""
    return (mem[addr] | (mem[addr + 1] << 8) | (mem[addr + 2] << 16)
            | (mem[addr + 3] << 24)) & 0xFFFFFFFF


def _w32(mem, addr: int, val: int) -> None:
    """Dword store (little-endian)."""
    val &= 0xFFFFFFFF
    mem[addr] = val & 0xFF
    mem[addr + 1] = (val >> 8) & 0xFF
    mem[addr + 2] = (val >> 16) & 0xFF
    mem[addr + 3] = (val >> 24) & 0xFF


# "%u" format literal at 0x489b84 (read verbatim from the PE image).
S_FMT_U_00489B84 = _Ref(0x489B84, "%u")


def scan_unsigned_digit_run(param_1: int, param_2: int, mem) -> int:
    """Mirror of 0x45be80..0x45beec (see docstring).

    param_1: native address of a NUL-terminated string; param_2: native
    address of a dword cell; mem: raw memory mapping (address -> byte).
    Returns 0 or 1.
    """
    from pansym.native.locale_ctype_probe import FUN_0046e78e  # native 0x46e78e
    from pansym.native.crt_string_case_wrapper import FUN_0046ffad  # native 0x46ffad

    _w32(mem, param_2, 0)                     # *param_2 = 0
    if mem[param_1] & 0xFF != 0:              # *param_1 != '\0'
        cursor = param_1
        while True:
            # native CMP dword[0x48a630],1; JLE -> table path
            if _r32(mem, 0x48A630) <= 1:
                ch = mem[cursor] & 0xFF       # native MOVSX for indexing
                if ch & 0x80:
                    ch -= 0x100
                tbl = _r32(mem, 0x48A424)     # PTR_DAT_0048a424 (pointer)
                is_digit = mem[(tbl + ch * 2) & 0xFFFFFFFF] & 4
            else:
                ch = mem[cursor] & 0xFF
                if ch & 0x80:
                    ch -= 0x100
                is_digit = FUN_0046e78e(ch, 4)
            if is_digit == 0:
                break
            pcVar1 = cursor + 1
            cursor = cursor + 1
            if mem[pcVar1] & 0xFF == 0:       # *pcVar1 == '\0'
                FUN_0046ffad(param_1, S_FMT_U_00489B84, param_2)
                return 1
    return 0


# Backward-compatible native alias.
FUN_0045be80 = scan_unsigned_digit_run
