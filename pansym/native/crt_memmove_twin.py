"""crt_memmove_twin — overlap-aware block copy, twin of crt_memmove
(Pansym98.exe @ 0x475d40).

Native address range: 0x475d40 .. 0x476075 (exclusive end), 664 addresses,
63 basic blocks (Ghidra 12.2).
Native signature:  undefined FUN_00475d40()  [unknown]; Ghidra body
                   signature: undefined4 *FUN_00475d40(undefined4 *param_1,
                   undefined4 *param_2,uint param_3)  [__cdecl]
Frame:            PUSH EBP; MOV EBP,ESP; PUSH EDI; PUSH ESI; ... POP ESI;
                  POP EDI; LEAVE; RET
Globals touched:  none (operates purely on the passed buffers)
Calls:            - (all control flow via switch jump tables:
                  forward tables 0x475e88/0x475da0/0x475e98/0x475e1c,
                  backward tables 0x476020/0x475f28/0x475fd0)
Callers:          0x4767a7, 0x470b0c (sbh_free_block), 0x471f55
                  (string_shift_right)

What it does (literal):
  Overlap-aware block copy (CRT memmove shape) — BYTE-IDENTICAL TWIN of
  crt_memmove (0x474ed0): the native bodies differ only by the uniform
  relocation offset 0xE70 (jump tables at 0x475e88/0x475da0/0x475e98/
  0x475e1c fwd and 0x476020/0x475f28/0x475fd0 bwd vs 0x475018/0x474f30/
  0x475028/0x474fac fwd and 0x4751b0/0x4750b8/0x475160 bwd).  The twin
  relationship was verified against decompiled/FUN_00475d40.{pseudo,
  asm}.txt in the raw translation, and crt_memmove was exhaustively
  smoke-verified (counts 0..63 x aligned/unaligned x both directions,
  including overlap).

Translation notes:
- The copy semantics are identical to the clean crt_memmove, so this
  module delegates to it (single source of truth); the observable memory
  effects and the returned destination are identical on every path.
- dest/src are native addresses (u32); `mem` is the flat image.


Moved from the flat ``port_sync/FUN_00475d40.py`` to
``pansym/native/crt_memmove_twin.py`` (deep-refactor step 29i,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_00475d40.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations

from typing import MutableMapping, Optional

from pansym.native.crt_memmove import crt_memmove          # native 0x474ed0 (clean twin)


def crt_memmove_twin(dest: int, src: int, count: int,
                     mem: Optional[MutableMapping[int, int]] = None) -> int:
    """Mirror of 0x475d40..0x476074 (see docstring; delegates to the
    byte-identical twin crt_memmove at 0x474ed0).

    dest:  int (u32) — native `undefined4 *param_1` (destination).
    src:   int (u32) — native `undefined4 *param_2` (source).
    count: int (u32) — native `uint param_3` (byte count).
    Returns: int (u32) — dest.
    """
    return crt_memmove(dest, src, count, mem)


# Import-contract alias: callers importing the Ghidra stem keep working.
FUN_00475d40 = crt_memmove_twin
