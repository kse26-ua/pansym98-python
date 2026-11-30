"""crt_adjust_location (__AdjustLocation) — CRT locale-position clamp helper. Native 0x4792f1.

Matched to the Visual Studio 2003/2005 Release CRT helper of the same name.

Native address range: 0x4792f1 .. 0x47930d (exclusive end), 28 addresses,
6 basic blocks (Ghidra 12.2).
Native signature:  int __cdecl __AdjustLocation(int pos, int offset)
                   [cdecl; leaf — no frame, no stack locals]
Frame:             none (register-only body; RET with caller-cleaned args).
Globals touched:   none.  Callees: none.
Caller:            FUN_00478a80 (0x478a80).

Semantics (literal):
  The pseudocode's comma expression is the asm fall-through chain:
    TEST EAX,EAX; JL ret / CMP EAX,7; JG ret / SUB EAX,[ESP+8];
    JS set_0x1f / CMP EAX,7; JLE ret / set_0x1f.
  When pos is outside [0,7] initially, it is returned unchanged (the
  subtraction is never performed).  The result 0x1f is loaded via
  PUSH 0x1f; POP EAX.


Moved from the flat ``port_sync/__AdjustLocation.py`` to
``pansym/native/crt_adjust_location.py`` (deep-refactor step 23b,
docs/refactor/ARCHITECTURE.md); the flat module ``__AdjustLocation.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations


def __AdjustLocation(pos: int, offset: int) -> int:
    """Mirror of 0x4792f1..0x47930c."""
    # 0x4792f1-0x4792f9: MOV EAX,[ESP+4] (pos); TEST EAX,EAX; JL ret;
    #                    CMP EAX,7; JG ret
    if pos < 0 or pos > 7:
        return pos
    # 0x4792fb-0x479303: SUB EAX,[ESP+8] (pos -= offset); JS set_0x1f;
    #                    CMP EAX,7; JLE ret
    pos = pos - offset
    if pos < 0 or pos > 7:
        # 0x479309-0x47930b: PUSH 0x1f; POP EAX
        return 0x1F
    return pos
