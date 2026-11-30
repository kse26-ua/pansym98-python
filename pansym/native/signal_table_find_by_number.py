"""signal_table_find_by_number — signal-table scan at 0x46ea74 (Pansym98.exe).

Native address range: 0x46ea74 .. 0x46eab9 (exclusive end), 69 addresses,
8 basic blocks (Ghidra 12.2).
Native signature:  undefined4 * FUN_0046ea74(int param_1)  [unknown]
Callers:          0x0046e947 (crt_signal_dispatch), FUN_0046e803 (0x46e803)
Callees:          -

Globals touched:
  0x0048a640 DAT_0048a640 (signal table base; 3-dword entries {?, sig, ?})
  0x0048a644 DAT_0048a644 (table[0].slot1 — the signal number of entry 0)
  0x0048a6c0 DAT_0048a6c0 (dword, read; signal-table entry count)

Translation notes (facts preserved from the literal translation):
- Linear scan for the first entry whose slot 1 equals the signal number.
  ASM fast-path checks entry 0's slot1 ([0x0048a644]) before entering the
  advance loop (0x46ea93-0x46ea9b); the exit tail at 0x46eaa2-0x46eab8
  re-runs the bound check and the slot1 compare once more.  All paths are
  equivalent to "first match in [0, count), else 0".
- Return value is a raw pointer natively.  Modelled as the matched
  entry's native address (so callers can do pointer arithmetic such as
  [EAX+8]) or the int 0 on failure, matching the CALLER-side TEST EAX,EAX
  zero test.  (The literal translation's list-return model broke that
  caller-side pointer arithmetic; the address model is the same pointer
  semantics made executable.)
- UNRESOLVED: runtime table contents are not present in the artifacts;
  modelled zero-filled, so the scan finds nothing in the model.


Moved from the flat ``port_sync/FUN_0046ea74.py`` to
``pansym/native/signal_table_find_by_number.py`` (deep-refactor step 29g,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_0046ea74.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations

U32 = 0xFFFFFFFF

_SIGNAL_TABLE_BASE = 0x48A640

# Signal table @ 0x48a640: SIGNAL_TABLE_ENTRY_COUNT entries of 3 dwords.
# UNRESOLVED: runtime-initialised state, modelled zero-filled.
SIGNAL_TABLE_ENTRY_COUNT = 0
_SIG_TABLE = [[0, 0, 0] for _ in range(0x100)]


def signal_table_find_by_number(signal_number: int) -> int:
    """Mirror of 0x46ea74..0x46eab9 (find signal-table entry by number).

    Returns the native address of the matched 3-dword entry (pointer
    model) or 0 if none.
    """
    signal_number &= U32
    # 0x46ea77-0x46ea85: MOV EDX,[ESP+4] ; MOV ECX,[0x0048a6c0] ;
    #                    CMP [0x0048a644],EDX ; MOV EAX,0x48a640 ; JZ tail
    count = SIGNAL_TABLE_ENTRY_COUNT
    # 0x46ea87-0x46ea8c: LEA ESI,[ECX+ECX*2] ; LEA ESI,[ESI*4+0x48a640]
    #                    (bound = base + count*0xc)
    bound = _SIGNAL_TABLE_BASE + count * 0xC
    # Fast path: entry 0 slot1 matches.
    if _SIG_TABLE[0][1] == signal_number:
        return _SIGNAL_TABLE_BASE
    # 0x46ea93-0x46ea9b: advance loop (EAX += 0xc; bound check; slot1 cmp)
    idx = 1
    while idx < count:
        if _SIG_TABLE[idx][1] == signal_number:
            # 0x46eaa2-0x46eab8 tail: within bound and slot1 matches ->
            # return pointer (model: the entry's native address)
            return _SIGNAL_TABLE_BASE + idx * 0xC
        idx += 1
    # 0x46eab6: XOR EAX,EAX ; RET
    return 0
