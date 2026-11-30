"""crt_itoa_forwarder — readable translation of Pansym98.exe code at
0x46fd0f.

Native address range: 0x46fd0f .. 0x46fd39 (exclusive end), 42 addresses,
5 basic blocks (Ghidra 12.2).
Native signature:  undefined4 FUN_0046fd0f(int param_1, undefined4
                   param_2, int param_3)   [cdecl]
Frame:            PUSH EBP; plain
Calls:            FUN_0046fcb3 (0x46fcb3, crt_ultoa_core; polished this
                  batch)
Caller:           0x458630

Semantics:
- itoa forwarder: uVar1 = 1 when (param_3 == 10 && (int)param_1 < 0)
  (signed JGE in the asm), else 0; crt_ultoa_core(param_1, param_2,
  param_3, uVar1); returns param_2.


Moved from the flat ``port_sync/FUN_0046fd0f.py`` to
``pansym/native/crt_itoa_forwarder.py`` (deep-refactor step 29g,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_0046fd0f.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations

U32 = 0xFFFFFFFF


def _i32(x: int) -> int:
    x &= U32
    return x - 0x100000000 if x & 0x80000000 else x


def crt_itoa_forwarder(param_1: int, param_2: bytearray, param_3: int):
    """Mirror of 0x46fd0f..0x46fd38 (see docstring). Returns param_2."""
    from pansym.native.crt_ultoa_core import crt_ultoa_core    # native 0x46fcb3

    uVar1 = 0
    # 0x46fd15-0x46fd21: CMP param_3,0xa; JNZ skip; CMP param_1,0; JGE skip
    if param_3 == 10 and _i32(param_1) < 0:
        uVar1 = 1
    crt_ultoa_core(param_1, param_2, param_3, uVar1)
    return param_2
