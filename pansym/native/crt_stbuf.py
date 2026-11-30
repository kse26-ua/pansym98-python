"""crt_stbuf — CRT sprintf-lock stream buffering initializer
(Pansym98.exe @ 0x4741c0; MSVCRT _stbuf shape; caller crt_stream_locked_sprintf
(0x46f6ff)).

Native address range: 0x4741c0 .. 0x47424d (exclusive end), 141 addresses,
14 basic blocks (Ghidra 12.2).
Native signature:  undefined4 FUN_004741c0(undefined4 *param_1)
                   [cdecl]
Frame:            PUSH ESI (+PUSH EBX/EDI)
Globals touched:  stbuf_lock_counter (0x6077a0, lock counter; image 0),
                  stbuf_buffer_slots[0/1] (0x6078fc/0x607900, the stdin/
                  stdout 0x1000-byte buffers; image 0), stdin_FILE_addr /
                  stdout_FILE_addr (0x48a7e0/0x48a800, the stdin/stdout FILE
                  addresses)
Calls:            FUN_00474867 (0x474867, stream-kind probe; other slice —
                  still raw, lazy import kept),
                  _malloc (0x46e1b3; pansym/native/heap.py)
Caller:           0x46f6ff (crt_stream_locked_sprintf)

Translation notes:
- Stdin/stdout buffering initializer (the sprintf lock helper):
  iVar2 = FUN_00474867(param_1[4]); 0 -> return 0.  The FILE address
  picks the slot (0x48a7e0 -> 0, 0x48a800 -> 1, anything else -> 0).
  stbuf_lock_counter increments; when the low word of param_1[3] has no
  0x10c bits and the slot buffer stbuf_buffer_slots[iVar2] is null, a
  0x1000-byte _malloc backs it (allocation failure wires the 2-byte
  internal buffer at param_1+0x14 with size 2).  Otherwise the buffer
  is installed (size 0x1000).  Either way the low word of param_1[3]
  gains 0x1102 and 1 is returned.
- param_1 is the FILE native address in `mem` (optional trailing arg).
- POLISH NOTE: function renamed crt_stbuf (MSVCRT _stbuf); globals
  renamed stbuf_lock_counter / stbuf_buffer_slots / stdin_FILE_addr /
  stdout_FILE_addr (native addresses kept in comments); clean _malloc
  wired at import time — PRE-EXISTING issue inherited from _malloc's
  chain: clean __nh_malloc.py does 'from FUN_004715e2 import
  FUN_004715e2' while clean FUN_004715e2.py defines only
  crt_call_new_handler (batch-10 note), so any _malloc call path that
  reaches the new-handler gate raises ImportError; not retro-edited.
  No behavioural change to this module's own logic.


Moved from the flat ``port_sync/FUN_004741c0.py`` to
``pansym/native/crt_stbuf.py`` (deep-refactor step 29i,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_004741c0.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations

from typing import MutableMapping, Optional

from pansym.native.heap import _malloc                  # native 0x46e1b3 (clean)

stbuf_lock_counter: int = 0        # @ 0x6077a0
stbuf_buffer_slots = [0, 0]        # @ 0x6078fc/0x607900, (&DAT_006078fc)[0/1]
stdin_FILE_addr = 0x48A7E0         # @ 0x48a7e0
stdout_FILE_addr = 0x48A800        # @ 0x48a800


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


def crt_stbuf(param_1: int, mem: Optional[MutableMapping[int, int]] = None) -> int:
    """Mirror of 0x4741c0..0x47424c (see docstring).

    param_1: FILE native address inside `mem`.
    Returns: 0 (no buffer installed) or 1 (buffer installed / already
             flagged).
    """
    global stbuf_lock_counter
    import pansym.native.crt_fd_is_device as _m1                 # native 0x474867 (other slice,
    FUN_00474867 = getattr(_m1, "FUN_00474867",           # still raw)
                           getattr(_m1, "FUN_00474867".upper(), None))

    if mem is None:
        raise ValueError("UNRESOLVED: crt_stbuf needs `mem` for the "
                         "FILE struct at 0x%x" % (param_1,))
    param_1 = param_1 & 0xFFFFFFFF
    iVar2 = FUN_00474867(_r32(mem, param_1 + 0x10), mem)
    if iVar2 == 0:
        return 0
    if param_1 == stdin_FILE_addr:
        iVar2 = 0
    else:
        if param_1 != stdout_FILE_addr:
            return 0
        iVar2 = 1
    stbuf_lock_counter = (stbuf_lock_counter + 1) & 0xFFFFFFFF
    if (_r32(mem, param_1 + 0xC) & 0x10C) != 0:
        return 0
    if stbuf_buffer_slots[iVar2] == 0:
        pvVar3 = _malloc(0x1000)
        stbuf_buffer_slots[iVar2] = pvVar3
        if pvVar3 == 0:
            _w32(mem, param_1 + 8, (param_1 + 0x14) & 0xFFFFFFFF)
            _w32(mem, param_1, (param_1 + 0x14) & 0xFFFFFFFF)
            _w32(mem, param_1 + 0x18, 2)
            _w32(mem, param_1 + 4, 2)
            # goto LAB_0047423c
            _or_flag(mem, param_1)
            return 1
    uVar1 = stbuf_buffer_slots[iVar2]
    _w32(mem, param_1 + 0x18, 0x1000)
    _w32(mem, param_1 + 8, uVar1)
    _w32(mem, param_1, uVar1)
    _w32(mem, param_1 + 4, 0x1000)
    # LAB_0047423c
    _or_flag(mem, param_1)
    return 1


def _or_flag(mem: MutableMapping[int, int], param_1: int) -> None:
    """The shared epilogue: low word of param_1[3] |= 0x1102."""
    _w32(mem, param_1 + 0xC,
         _r32(mem, param_1 + 0xC) | 0x1102)


# Import-contract aliases: callers importing the Ghidra stem keep working.
FUN_004741c0 = crt_stbuf
