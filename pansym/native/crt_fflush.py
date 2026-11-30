"""crt_fflush — CRT fflush stream-flush dispatcher (Pansym98.exe @
0x47435f; MSVCRT fflush shape; reciprocal caller/callee with flsall
(0x4743ff)).

Native address range: 0x47435f .. 0x47439a (exclusive end), 59 addresses,
10 basic blocks (Ghidra 12.2).
Native signature:  int FUN_0047435f(int param_1)   [__cdecl]
Frame:            PUSH ESI; ... POP ESI; RET
Calls:            flsall (0x4743ff; pansym/native/flsall.py),
                  crt_flush_stream_buffer (0x47439a; clean, this batch),
                  FUN_00476d28 (0x476d28; other slice — still raw, lazy
                  import kept)
Caller:           flsall (0x4743ff)

What it does (literal):
  FILE*-ish flush helper on the CRT `mem` image:
    param_1 == 0                          -> return flsall(0)
    crt_flush_stream_buffer(param_1) != 0 -> return -1
    (byte at param_1+0xd) & 0x40 == 0     -> return 0
    else  -> r = FUN_00476d28(dword at param_1+0x10);
             NEG EAX; SBB EAX,EAX  (=> 0 or -1)

Translation notes:
- The final NEG/SBB idiom is modelled literally: SBB EAX,EAX yields -1
  when NEG produced a carry (callee returned nonzero), else 0.
- crt_flush_stream_buffer's pseudocode named flsall for the 0x4743ff
  target; the index confirms 0x4743ff == flsall.
- POLISH NOTE: function renamed crt_fflush; clean flsall wired at import
  time (it imports this module lazily by raw stem — no load cycle);
  FUN_00476d28 stays a deferred raw import; no behavioural change.


Moved from the flat ``port_sync/FUN_0047435f.py`` to
``pansym/native/crt_fflush.py`` (deep-refactor step 29i,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_0047435f.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations

from typing import MutableMapping, Optional

from pansym.native.flsall import flsall                       # native 0x4743ff (clean)


def _u32(x: int) -> int:
    """Wrap to unsigned 32-bit, modelling x86 32-bit register arithmetic."""
    return x & 0xFFFFFFFF


def _i32(x: int) -> int:
    """Wrap to signed 32-bit, modelling x86 32-bit register arithmetic."""
    x &= 0xFFFFFFFF
    return x - 0x100000000 if x & 0x80000000 else x


def _r32(mem: MutableMapping[int, int], a: int) -> int:
    a &= 0xFFFFFFFF
    return (mem[a] | (mem[a + 1] << 8) | (mem[a + 2] << 16)
            | (mem[a + 3] << 24)) & 0xFFFFFFFF


def crt_fflush(param_1: int,
               mem: Optional[MutableMapping[int, int]] = None) -> int:
    """Mirror of 0x47435f..0x474399.

    param_1: FILE native address inside `mem` (0 selects the global
             flush-all path).
    Returns: int — see docstring.
    """
    from pansym.native.crt_flush_stream_buffer import crt_flush_stream_buffer as FUN_0047439a  # 0x47439a
    import pansym.native.crt_commit as _m2                 # native 0x476d28 (other slice,
    FUN_00476d28 = getattr(_m2, "FUN_00476d28",           # still raw)
                           getattr(_m2, "FUN_00476d28".upper(), None))

    if mem is None:
        raise ValueError("UNRESOLVED: crt_fflush needs `mem` for the "
                         "FILE struct at 0x%x" % (param_1,))
    param_1 = _u32(param_1)

    # 0x47435f-0x474364: MOV ESI,[ESP+8]; TEST ESI,ESI; JNZ 0x474371
    if param_1 == 0:
        # 0x474366-0x47436d: PUSH ESI; CALL 0x4743ff (flsall); POP ECX;
        #                   POP ESI; RET
        return flsall(0, mem)
    # 0x474371-0x474377: PUSH ESI; CALL 0x47439a; TEST EAX,EAX; JZ 0x474381
    iVar1 = FUN_0047439a(param_1, mem)
    if iVar1 != 0:
        # 0x47437b-0x47437e: OR EAX,0xffffffff; POP ESI; RET
        return -1
    # 0x474381-0x474385: TEST byte [ESI+0xd],0x40; JZ 0x474396
    if (mem[(param_1 + 0xD) & 0xFFFFFFFF] & 0x40) == 0:
        # 0x474396: XOR EAX,EAX; POP ESI; RET
        return 0
    # 0x474387-0x47438d: PUSH dword [ESI+0x10]; CALL 0x476d28
    iVar1 = FUN_00476d28(_r32(mem, param_1 + 0x10))
    # 0x47438e-0x474399: NEG EAX; POP ECX; POP ESI; SBB EAX,EAX; RET
    _neg = _i32(-iVar1)                       # NEG EAX (CF = old EAX != 0)
    _cf = 1 if iVar1 != 0 else 0
    iVar1 = _i32(_neg - _neg - _cf)           # SBB EAX,EAX  ==  -CF
    return iVar1


# Import-contract aliases: callers importing the Ghidra stem keep working.
FUN_0047435f = crt_fflush
flush_single_stream = crt_fflush
