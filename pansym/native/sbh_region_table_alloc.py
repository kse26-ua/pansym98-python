"""sbh_region_table_alloc — readable translation of Pansym98.exe code at
0x470aa3 (heap-block header table allocator).

Native address range: 0x470aa3 .. 0x470ae1 (exclusive end), 62 addresses,
4 basic blocks (Ghidra 12.2).
Native signature:  undefined FUN_00470aa3()  [unknown]; body signature
                   undefined4 FUN_00470aa3(void)
Frame:             none (leaf)
Globals touched:   0x026c8460 (block base, written), 0x026c8458 /
                   0x026c845c (counters, zeroed), 0x026c8454 (cursor,
                   set to base), 0x026c844c (capacity 0x10, written);
                   reads 0x026c8464 (heap HANDLE)
Calls:            HeapAlloc (IAT 0x47a0b4)
Caller:           FUN_004706b7 (0x4706b7, crt_init; polished)

Semantics:
  HeapAlloc(0x26c8464, 0, 0x140) — a 0x140-byte block (0x10 records of
  0x14 bytes).  On success: zeroes the two counters, sets the allocation
  cursor to the block base and the record capacity to 0x10; returns 1.
  On failure returns 0.

Translation notes:
- HeapAlloc is an IAT import (CALL dword ptr [0x47a0b4]); modelled as a
  deferred import overridable via parameter.
- The records tracked here are the region descriptors searched by
  sbh_region_lookup_by_addr (0x470ae1, polished in this batch): 0x14-byte
  records whose +0xc dword is the base of a 0x100000-range.

Moved from the flat ``port_sync/FUN_00470aa3.py`` to
``pansym/native/sbh_region_table_alloc.py`` (deep-refactor step 6,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_00470aa3.py`` is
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

CRT_HEAP_HANDLE = 0        # @ 0x26c8464, heap HANDLE (from crt_init 0x4706b7)
SBH_REGION_BLOCK_BASE = 0  # @ 0x26c8460, block base
SBH_REGION_COUNTER_A = 0   # @ 0x26c8458
SBH_REGION_USED_COUNT = 0  # @ 0x26c845c, used-record count
SBH_REGION_CURSOR = 0      # @ 0x26c8454, allocation cursor
SBH_REGION_CAPACITY = 0    # @ 0x26c844c, capacity in records


def sbh_region_table_alloc(heapalloc=None) -> int:
    """Mirror of 0x470aa3..0x470ae0.

    heapalloc: callable(handle, flags, size) -> int/None overriding the
               deferred HeapAlloc import.
    Returns 1 on success, 0 on failure (native EAX).
    """
    global SBH_REGION_BLOCK_BASE, SBH_REGION_COUNTER_A
    global SBH_REGION_USED_COUNT, SBH_REGION_CURSOR, SBH_REGION_CAPACITY

    # 0x470aa3-0x470aac: PUSH 0x140 ; PUSH 0x0 ; PUSH [0x26c8464] ;
    #                    CALL dword [0x47a0b4] (HeapAlloc)
    if heapalloc is None:
        from pansym.native.k32.HeapAlloc import HeapAlloc          # KERNEL32 import (deferred)
        heapalloc = HeapAlloc
    eax = heapalloc(CRT_HEAP_HANDLE, 0, 0x140)
    # 0x470aae-0x470ab5: TEST EAX,EAX ; MOV [0x26c8460],EAX ; JNZ ok ; RET
    SBH_REGION_BLOCK_BASE = eax
    if eax is None or eax == 0:
        return 0
    # 0x470ab8-0x470ac8: AND [0x26c8458],0 ; AND [0x26c845c],0 ;
    #                    PUSH 0x1 ; MOV [0x26c8454],EAX ;
    #                    MOV [0x26c844c],0x10 ; POP EAX ; RET
    SBH_REGION_COUNTER_A = 0
    SBH_REGION_USED_COUNT = 0
    SBH_REGION_CURSOR = eax
    SBH_REGION_CAPACITY = 0x10
    return 1


# Backward-compat alias for importers using the raw module/name
# ('from FUN_00470aa3 import FUN_00470aa3').
FUN_00470aa3 = sbh_region_table_alloc
