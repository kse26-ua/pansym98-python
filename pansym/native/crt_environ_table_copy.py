"""crt_environ_table_copy — readable translation of Pansym98.exe code at
0x471a5f (environ pointer-table deep copy).

Native address range: 0x471a5f .. 0x471ac6 (exclusive end), 103 addresses,
13 basic blocks (Ghidra 12.2).
Native signature:  undefined4 *FUN_00471a5f(int *param_1)   [cdecl]
Frame:            PUSH EDI (+PUSH EBX/EBP/ESI in the copy loop)
Calls:            _malloc (0x46e1b3; clean helper), __amsg_exit (0x46e06f;
                  clean helper) on allocation failure, FUN_00476390
                  (0x476390, per-entry copier; pending raw slice)
Caller:           0x471880 (crt_putenv)

Semantics (literal, preserved from the raw translation):
  Environ table copy: counts the null-terminated pointer array, copies it
  (each entry through FUN_00476390, which allocates a private copy) into
  a fresh _malloc'd array with a null terminator.  param_1 == 0 yields 0;
  _malloc failure is fatal via __amsg_exit(9).
  Table cells native in `mem` (optional trailing argument).


Moved from the flat ``port_sync/FUN_00471a5f.py`` to
``pansym/native/crt_environ_table_copy.py`` (deep-refactor step 29h,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_00471a5f.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations

from pansym.native.heap import _malloc                  # native 0x46e1b3 (clean helper)
from pansym.native.crt_amsg_exit import __amsg_exit          # native 0x46e06f (clean helper)

U32 = 0xFFFFFFFF


def _r32(mem, a: int) -> int:
    a &= U32
    return (mem[a] | (mem[a + 1] << 8) | (mem[a + 2] << 16)
            | (mem[a + 3] << 24)) & U32


def _w32(mem, a: int, v: int) -> None:
    a &= U32
    v &= U32
    mem[a] = v & 0xFF
    mem[a + 1] = (v >> 8) & 0xFF
    mem[a + 2] = (v >> 16) & 0xFF
    mem[a + 3] = (v >> 24) & 0xFF


def crt_environ_table_copy(param_1: int, mem=None) -> int:
    """Mirror of 0x471a5f..0x471ac5 (see docstring).

    param_1: int — native int * pointer array base (0 yields 0).
    Returns the new table base address.
    """
    import pansym.native.crt_strdup as _m1                 # native 0x476390 (pending raw)
    FUN_00476390 = getattr(_m1, "FUN_00476390",
                           getattr(_m1, "FUN_00476390".upper(), None))

    if mem is None:
        raise ValueError("UNRESOLVED: crt_environ_table_copy needs `mem` "
                         "for the table at 0x%x" % (param_1,))
    if param_1 == 0:
        return 0
    entry_count = 0
    cursor = param_1 & U32
    entry = _r32(mem, cursor)
    while entry != 0:
        cursor = (cursor + 4) & U32
        entry_count = (entry_count + 1) & U32
        entry = _r32(mem, cursor)
    new_table = _malloc((entry_count * 4 + 4) & U32)
    if new_table == 0:
        __amsg_exit(9)
    entry = _r32(mem, param_1)
    out = new_table & U32
    cursor = param_1 & U32
    while entry != 0:
        cursor = (cursor + 4) & U32
        entry_copy = FUN_00476390(entry, mem)
        _w32(mem, out, entry_copy)
        out = (out + 4) & U32
        entry = _r32(mem, cursor)
    _w32(mem, out, 0)
    return new_table


# Backward-compat alias for importers using the raw module/name
# ('from FUN_00471a5f import FUN_00471a5f').
FUN_00471a5f = crt_environ_table_copy
