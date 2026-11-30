"""crt_fd_is_device — CRT fd-table device-flag probe
(Pansym98.exe @ 0x474867; MSVCRT isatty-family flag probe).

Native address range: 0x474867 .. 0x47488d (exclusive end), 38 addresses,
3 basic blocks (Ghidra 12.2).
Native signature:  byte FUN_00474867(uint param_1)   [__cdecl]
Frame:            register-only; RET
Globals touched:   DAT_026c8580 (uint handle count @ 0x26c8580),
                   DAT_026c8480 (dword handle-block pointer table
                   @ 0x26c8480) — both image bss (UNRESOLVED runtime
                   values; table cells live in `mem`).
Calls:            -
Callers:          0x46f886, 0x4741c0

What it does (literal):
  if param_1 < DAT_026c8580:
      block = dword table cell (&DAT_026c8480)[param_1 >> 5]  (in `mem`)
      return byte at block + 4 + (param_1 & 0x1f) * 8, AND 0x40
  return 0

Translation notes:
- The handle-block table cells are read through `mem` (the fd-table
  base 0x26c8480 is itself storage inside the image); DAT_026c8580 is a
  plain counter global.
- JC (unsigned below) matches Python's < on u32 values.
- The 0x40 mask is the MSVCRT _osfile FDEV flag; the native returns the
  masked byte (0x40 or 0), NOT a normalised boolean.
- POLISH NOTE: function renamed crt_fd_is_device; no behavioural change.


Moved from the flat ``port_sync/FUN_00474867.py`` to
``pansym/native/crt_fd_is_device.py`` (deep-refactor step 29i,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_00474867.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations

from typing import MutableMapping, Optional

# Global at its native address (image-initial value).
# UNRESOLVED: runtime-initialised CRT state, modelled zero-filled.
fd_table_count = 0           # @ 0x26c8580, DAT_026c8580, total handle count
_FD_TABLE = 0x26C8480        # (&DAT_026c8480)[fd >> 5] dword cells, in `mem`


def _u32(x: int) -> int:
    """Wrap to unsigned 32-bit, modelling x86 32-bit register arithmetic."""
    return x & 0xFFFFFFFF


def _r32(mem: MutableMapping[int, int], a: int) -> int:
    a &= 0xFFFFFFFF
    return (mem[a] | (mem[a + 1] << 8) | (mem[a + 2] << 16)
            | (mem[a + 3] << 24)) & 0xFFFFFFFF


def crt_fd_is_device(param_1: int,
                     mem: Optional[MutableMapping[int, int]] = None
                     ) -> int:
    """Mirror of 0x474867..0x47488c.

    param_1: uint — the handle/descriptor index.
    Returns: int — the probed flag byte masked with 0x40 (0x40 or 0), or 0.
    """
    if mem is None:
        raise ValueError("UNRESOLVED: crt_fd_is_device needs `mem` for the "
                         "handle-block table")
    param_1 = _u32(param_1)

    # 0x474867-0x47486e: MOV EAX,[ESP+4]; CMP EAX,[0x26c8580]; JC 0x474876
    if param_1 < _u32(fd_table_count):
        # 0x474876-0x47487f: MOV ECX,EAX; AND EAX,0x1f; SAR ECX,0x5;
        #                   MOV ECX,[ECX*4 + 0x26c8480]
        block_index = _u32(param_1) >> 5       # native SAR ECX,0x5 (u32 arg)
        block = _r32(mem, _FD_TABLE + block_index * 4)
        # 0x474882-0x474887: MOV AL,[ECX + EAX*8 + 0x4]; AND EAX,0x40
        return mem[(block + (param_1 & 0x1F) * 8 + 0x4) & 0xFFFFFFFF] & 0x40
    # 0x474870-0x474872: XOR EAX,EAX; RET
    return 0


# Import-contract aliases: callers importing the Ghidra stem keep working.
FUN_00474867 = crt_fd_is_device
