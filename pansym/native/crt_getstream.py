"""crt_getstream — free FILE-slot search
(Pansym98.exe @ 0x474e53; MSVCRT _getstream shape).

Native address range: 0x474e53 .. 0x474ecb (exclusive end), 120 addresses,
13 basic blocks (Ghidra 12.2).
Native signature:  undefined4 *FUN_00474e53(void)   [cdecl]
Frame:            PUSH EBX/EBP/ESI/EDI
Globals touched:  DAT_026c95a0 (0x26c95a0, the FILE-slot count; image
                  0), DAT_026c8584 (0x26c8584, the FILE-slot pointer
                  array; image 0)
Calls:            _malloc (0x46e1b3; clean helper)
Caller:           0x46fd8f

What it does (literal):
  Free-FILE-slot search: scans the DAT_026c8584 array up to
  DAT_026c95a0 entries; an empty cell (or one whose FILE _flag byte at
  +0xc has no 0x83 bits) is initialized — allocating a 0x20-byte block
  for empty cells first — with fd -1 and zeroed fields, returning the
  block; 0 when none/free-list exhausted.
- Array cells native in `mem` (optional trailing arg).
- _malloc returns a native arena address (per the 0x46e1f1 heap-arena
  contract), so the result is stored into mem-based structures verbatim.


Moved from the flat ``port_sync/FUN_00474e53.py`` to
``pansym/native/crt_getstream.py`` (deep-refactor step 29i,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_00474e53.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations

from typing import MutableMapping, Optional

from pansym.native.heap import _malloc                       # native 0x46e1b3 (clean helper)

_stream_slot_count = 0     # @ 0x26c95a0, DAT_026c95a0 (image-initial value)
_stream_slot_array = 0     # @ 0x26c8584, DAT_026c8584 (image-initial value)


def _r32(mem: MutableMapping[int, int], a: int) -> int:
    a &= 0xFFFFFFFF
    return (mem[a] | (mem[a + 1] << 8) | (mem[a + 2] << 16)
            | (mem[a + 3] << 24)) & 0xFFFFFFFF


def _w32(mem: MutableMapping[int, int], a: int, v: int) -> None:
    a &= 0xFFFFFFFF
    v &= 0xFFFFFFFF
    mem[a] = v & 0xFF
    mem[a + 1] = (v >> 8) & 0xFF
    mem[a + 2] = (v >> 16) & 0xFF
    mem[a + 3] = (v >> 24) & 0xFF


def _i32(x: int) -> int:
    x &= 0xFFFFFFFF
    return x - 0x100000000 if x & 0x80000000 else x


def crt_getstream(mem: Optional[MutableMapping[int, int]] = None) -> int:
    """Mirror of 0x474e53..0x474eca (see docstring).

    Returns: int (u32) — the FILE-slot address, or 0 when none is free.
    """
    if mem is None:
        raise ValueError("UNRESOLVED: crt_getstream needs `mem` for the "
                         "FILE-slot array")
    if _i32(_stream_slot_count) <= 0:
        return 0
    index = 0
    cell_ptr = _stream_slot_array & 0xFFFFFFFF
    while True:
        cell = _r32(mem, cell_ptr)
        if cell == 0:
            # empty cell: allocate the 0x20-byte FILE block for it
            slot = _malloc(0x20)
            _w32(mem, (_stream_slot_array + index * 4) & 0xFFFFFFFF, slot)
            if slot == 0:
                return 0
            return _init_stream_slot(mem, slot)
        if (mem[(cell + 0xC) & 0xFFFFFFFF] & 0x83) == 0:
            # unused slot (no FOPEN/FPIPE/FDEV bits): reuse it in place
            slot = _r32(mem, (_stream_slot_array + index * 4) & 0xFFFFFFFF)
            return _init_stream_slot(mem, slot)
        index = (index + 1) & 0xFFFFFFFF
        cell_ptr = (cell_ptr + 4) & 0xFFFFFFFF
        if not (index < _stream_slot_count):
            break
    return 0


def _init_stream_slot(mem: MutableMapping[int, int], slot: int) -> int:
    """LAB_00474eae: the FILE-slot initialization (fd -1, zeroed fields)."""
    slot = slot & 0xFFFFFFFF
    if slot == 0:
        return 0
    _w32(mem, slot + 0x10, 0xFFFFFFFF)      # slot[4]  = -1 (fd)
    _w32(mem, slot + 4, 0)                  # slot[1]
    _w32(mem, slot + 0xC, 0)                # slot[3]  (_flag)
    _w32(mem, slot + 8, 0)                  # slot[2]
    _w32(mem, slot, 0)                      # slot[0]
    _w32(mem, slot + 0x1C, 0)               # slot[7]
    return slot


# Import-contract alias: callers importing the Ghidra stem keep working.
FUN_00474e53 = crt_getstream
