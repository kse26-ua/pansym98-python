"""crt_mbc_one_shot_init — one-shot MBCS code-page initialiser
(Pansym98.exe @ 0x474c51).

Native address range: 0x474c51 .. 0x474c6d (exclusive end), 28 addresses,
4 basic blocks (Ghidra 12.2).
Native signature:  void FUN_00474c51(void)
Frame:            none (PUSH imm / CALL / POP ECX; RET)
Globals touched:  DAT_026c95a8 @ 0x26c95a8 (one-shot init flag, image bss —
                  modelled as 0 per bss zero-fill)
Calls:            crt_setmbcp (0x47488d)
Callers:          0x4700d4, 0x47018d

What it does (literal):
  One-shot initialiser: if the flag at 0x26c95a8 is still 0, call
  crt_setmbcp(0xfffffffd) (code-page -3 == "initialise to the OS code
  page" magic, resolved inside crt_get_system_codepage) and set the flag
  to 1.  Subsequent calls do nothing.

Translation notes:
- CMP dword [0x26c95a8],0 / JNZ done; PUSH -3; CALL 0x47488d; POP ECX;
  MOV dword [0x26c95a8],1 — reproduced in order.
- DAT_026c95a8 is image bss; its pre-init value is 0 (bss zero-fill).


Moved from the flat ``port_sync/FUN_00474c51.py`` to
``pansym/native/crt_mbc_one_shot_init.py`` (deep-refactor step 29i,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_00474c51.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations

from typing import MutableMapping, Optional

import pansym.native.crt_setmbcp as _m_setmbcp

# Clean-callee wiring: 0x47488d polishes to crt_setmbcp (registry).
crt_setmbcp = getattr(_m_setmbcp, "crt_setmbcp",
                      getattr(_m_setmbcp, "FUN_0047488d", None))

# Globals at their native addresses (image-initial values).
_mbc_init_done = 0           # @ 0x26c95a8, DAT_026c95a8: one-shot init flag


def crt_mbc_one_shot_init(mem: Optional[MutableMapping[int, int]] = None
                          ) -> None:
    """Mirror of 0x474c51..0x474c6c.

    Returns: None (native returns void/undefined EAX).
    """
    global _mbc_init_done
    if mem is None:
        raise ValueError("UNRESOLVED: crt_mbc_one_shot_init needs `mem` for "
                         "the crt_setmbcp call chain")
    # 0x474c51-0x474c57: CMP dword ptr [0x26c95a8],0x0; JNZ 0x474c6c
    if _mbc_init_done == 0:
        # 0x474c59-0x474c5e: PUSH -0x3; CALL 0x47488d; POP ECX
        crt_setmbcp(0xFFFFFFFD, mem)
        # 0x474c63-0x474c69: MOV dword ptr [0x26c95a8],0x1
        _mbc_init_done = 1
    # 0x474c6c: RET
    return None


# Import-contract alias: callers importing the Ghidra stem keep working.
FUN_00474c51 = crt_mbc_one_shot_init
