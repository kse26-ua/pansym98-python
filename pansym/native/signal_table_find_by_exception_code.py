"""signal_table_find_by_exception_code — signal-table scan at 0x46ebfa (Pansym98.exe).

Native address range: 0x46ebfa .. 0x46ec3d (exclusive end), 67 addresses,
8 basic blocks (Ghidra 12.2).
Native signature:  int * FUN_0046ebfa(int param_1)  [unknown]
Callers:          crt_exception_filter (0x46eab9)
Callees:          -

Globals touched:
  0x0048a640 DAT_0048a640 (signal table base / entry 0 slot 0 — the value
              this routine matches against param_1)
  0x0048a6c0 DAT_0048a6c0 (dword, read; signal-table entry count)

Translation notes (facts preserved from the literal translation):
- Same scan shape as signal_table_find_by_number (0x46ea74) but matches
  on slot 0 (*entry, i.e. [0x0048a640] and following entries' first
  dword — the exception code) instead of slot 1 (the signal number).
  ASM fast-path: CMP [0x0048a640],EDX ; JZ tail before the advance loop
  (0x46ec1c-0x46ec24); exit tail at 0x46ec27-0x46ec3c re-checks bound and
  slot 0.  Equivalent to "first entry in [0, count) with slot0 == param_1,
  else 0".
- Return value is a raw pointer natively.  Modelled as the matched
  entry's native address (callers index it as [ptr], [ptr+4], [ptr+8])
  or the int 0 on failure, matching the CALLER-side TEST EAX,EAX zero
  test.
- UNRESOLVED: runtime table contents are not present in the artifacts;
  modelled zero-filled, so the scan finds nothing in the model.


Moved from the flat ``port_sync/FUN_0046ebfa.py`` to
``pansym/native/signal_table_find_by_exception_code.py`` (deep-refactor step 29g,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_0046ebfa.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations

U32 = 0xFFFFFFFF

_SIGNAL_TABLE_BASE = 0x48A640

# Signal table @ 0x48a640: SIGNAL_TABLE_ENTRY_COUNT entries of 3 dwords.
# UNRESOLVED: runtime-initialised state, modelled zero-filled.
SIGNAL_TABLE_ENTRY_COUNT = 0
_SIG_TABLE = [[0, 0, 0] for _ in range(0x100)]


def signal_table_find_by_exception_code(exception_code: int) -> int:
    """Mirror of 0x46ebfa..0x46ec3d (find signal-table entry by slot 0).

    Returns the native address of the matched 3-dword entry (pointer
    model) or 0 if none.
    """
    exception_code &= U32
    # 0x46ebfd-0x46ec0b: MOV EDX,[ESP+4] ; MOV ECX,[0x0048a6c0] ;
    #                    CMP [0x0048a640],EDX ; MOV EAX,0x48a640 ; JZ tail
    count = SIGNAL_TABLE_ENTRY_COUNT
    # 0x46ec0d-0x46ec12: LEA ESI,[ECX+ECX*2] ; LEA ESI,[ESI*4+0x48a640]
    #                    (bound = base + count*0xc)
    bound = _SIGNAL_TABLE_BASE + count * 0xC
    # Fast path: entry 0 slot 0 matches.
    if _SIG_TABLE[0][0] == exception_code:
        return _SIGNAL_TABLE_BASE
    # 0x46ec18-0x46ec24: advance loop (EAX += 0xc; bound check; slot0 cmp)
    idx = 1
    while idx < count:
        if _SIG_TABLE[idx][0] == exception_code:
            # 0x46ec27-0x46ec3c tail: within bound and slot0 matches ->
            # return pointer (model: the entry's native address)
            return _SIGNAL_TABLE_BASE + idx * 0xC
        idx += 1
    # 0x46ec3a: XOR EAX,EAX ; RET
    return 0
