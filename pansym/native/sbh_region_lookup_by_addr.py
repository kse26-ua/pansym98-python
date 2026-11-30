"""sbh_region_lookup_by_addr — readable translation of Pansym98.exe code
at 0x470ae1 (heap-block record lookup by address range).

Native address range: 0x470ae1 .. 0x470b0c (exclusive end), 43 addresses,
6 basic blocks (Ghidra 12.2).
Native signature:  undefined FUN_00470ae1()  [unknown]; body signature
                   uint FUN_00470ae1(int param_1)
Frame:             none (leaf)
Globals touched:   reads 0x026c845c (used-record count), 0x026c8460
                   (block base)
Calls:            -
Callers:          0x46e184 (free), 0x46fdc2 (HeapReAlloc)

Semantics:
  Scans the 0x14-byte records from 0x26c8460 for count = 0x26c845c
  records; returns the record pointer whose dword at +0xc satisfies
  (uint)(param_1 - [record+0xc]) < 0x100000 (i.e. param_1 lies in the
  [base, base+0x100000) range the record tracks), or 0 when no record
  matches / the table is exhausted.

Translation notes:
- Records are 0x14 bytes; the native returns a raw pointer — modelled as
  the record index (0-based) within the block, or None for the native
  NULL return (index 0 would be ambiguous with NULL, so records are
  1-based in the model: return value = index + 1, None = not found).
- The (uint)(param_1 - [rec+0xc]) < 0x100000 test is a 32-bit unsigned
  range check; kept literal.

Moved from the flat ``port_sync/FUN_00470ae1.py`` to
``pansym/native/sbh_region_lookup_by_addr.py`` (deep-refactor step 6,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_00470ae1.py`` is
now a module-alias transition shim resolving to this module
object.  NOTE: this module deliberately keeps its OWN copies
of the SBH cell mirrors (0x26c8450..0x26c8464 family) — the
polished sbh modules each carry per-module mirrors, and
unifying those bindings is a semantic change deferred to a
later evidence-backed pass (see docs/refactor/PROGRESS.md
step 6 note).
"""

from __future__ import annotations

U32 = 0xFFFFFFFF

SBH_REGION_BLOCK_BASE = 0  # @ 0x26c8460, block base
SBH_REGION_USED_COUNT = 0  # @ 0x26c845c, used-record count

# Model of the record block: list of records; each record is a list whose
# index 0xc//4 = 3 element is the tracked base dword (UNRESOLVED raw
# memory; callers/readers populate via module state).
_records = []              # [[u0,u1,u2,base_c,u4], ...] per 0x14-byte rec


def sbh_region_lookup_by_addr(param_1: int):
    """Mirror of 0x470ae1..0x470b0b.

    param_1: int (u32) — address to look up (native [ESP+0x4]).
    Returns index+1 of the matching record, or None (native 0).
    """
    param_1 &= U32

    # 0x470ae1-0x470af0: end = base + count*0x14 ; CMP EAX,ECX ; JNC done
    uVar1 = 0                                # record cursor (index)
    while True:
        if (len(_records) == 0 or uVar1 >= SBH_REGION_USED_COUNT
                or uVar1 >= len(_records)):
            # CMP EAX,ECX ; JNC 0x470b09 (XOR EAX,EAX ; RET)
            return None
        # 0x470af6-0x470afb: MOV EDX,[ESP+4] ; SUB EDX,[EAX+0xc] ;
        #                    CMP EDX,0x100000 ; JC found
        if (_u32(param_1 - (_records[uVar1][3] & U32))) < 0x100000:
            break
        # 0x470b03-0x470b06: ADD EAX,0x14 ; JMP loop
        uVar1 += 1
    # 0x470b0b: RET (record pointer in EAX) — modelled as index+1
    return uVar1 + 1


def _u32(x: int) -> int:
    """Wrap to unsigned 32-bit, modelling x86 32-bit register arithmetic."""
    return x & 0xFFFFFFFF


# Backward-compat alias for importers using the raw module/name
# ('from FUN_00470ae1 import FUN_00470ae1').
FUN_00470ae1 = sbh_region_lookup_by_addr
