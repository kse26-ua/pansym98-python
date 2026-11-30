"""crt_init — readable translation of Pansym98.exe code at 0x4706b7
(CRT heap-init helper; registry name kept).

Native address range: 0x4706b7 .. 0x4706f3 (exclusive end), 60 addresses,
7 basic blocks (Ghidra 12.2).
Native signature:  undefined FUN_004706b7()  [unknown]; body signature
                   undefined4 FUN_004706b7(int param_1)
Frame:             none (leaf)
Globals touched:   0x026c8464 (HANDLE, read+write)
Calls:            HeapCreate (IAT 0x47a0ec), FUN_00470aa3 (0x470aa3,
                   sbh_region_table_alloc in this batch), HeapDestroy
                   (IAT 0x47a0e8)
Caller:           entry (0x46df90)

Semantics:
  HeapCreate(fHeapCompact = (param_1 == 0), 0x1000, 0) via the IAT slot
  0x47a0ec; result stored to 0x26c8464.  On success calls
  sbh_region_table_alloc(); if that returns nonzero, returns 1.
  Otherwise HeapDestroy's the heap and returns 0.  HeapCreate failure
  returns 0 directly.

Translation notes:
- SETZ AL (after CMP [ESP+8],0) realises the (param_1 == 0) boolean as
  the HeapCreate first argument; kept literal.
- HeapCreate/HeapDestroy are IAT imports (CALL dword ptr); modelled as
  deferred imports, overridable via parameters for testing.
- NAME NOTE: registry name 'crt_init' kept (entry.py already aliases the
  raw import to crt_init).  Internally this function is the
  _heap_init-shaped step of startup: HeapCreate + region-table init.
- Wiring: FUN_00470aa3 is polished in this batch as sbh_region_table_alloc
  (native 0x470aa3).


Moved from the flat ``port_sync/FUN_004706b7.py`` to
``pansym/native/crt_init.py`` (deep-refactor step 10,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_004706b7.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations

U32 = 0xFFFFFFFF

CRT_HEAP_HANDLE = 0        # @ 0x26c8464, HANDLE


def crt_init(param_1: int, heapcreate=None, heapdestroy=None) -> int:
    """Mirror of 0x4706b7..0x4706f2.

    param_1: int — native [ESP+0x8].
    heapcreate/heapdestroy: callables overriding the deferred imports.
    Returns 1 on success, 0 on failure (native EAX).
    """
    global CRT_HEAP_HANDLE
    param_1 &= U32

    # 0x4706b7-0x4706c0: XOR EAX,EAX ; PUSH 0x0 ; CMP [ESP+0x8],EAX ;
    #                    PUSH 0x1000 ; SETZ AL ; PUSH EAX
    setz = 1 if param_1 == 0 else 0          # SETZ AL
    # 0x4706c1-0x4706c1: CALL dword ptr [0x47a0ec]  (HeapCreate)
    if heapcreate is None:
        from pansym.native.k32.HeapCreate import HeapCreate      # KERNEL32 import (deferred)
        heapcreate = HeapCreate
    eax = heapcreate(setz, 0x1000, 0)
    # 0x4706c7-0x4706cb: TEST EAX,EAX ; MOV [0x26c8464],EAX ; JZ fail
    CRT_HEAP_HANDLE = eax
    if eax != 0:
        # 0x4706ce-0x4706d0: CALL 0x470aa3 ; TEST EAX,EAX ; JNZ success
        from pansym.native.sbh_region_table_alloc import sbh_region_table_alloc  # native 0x470aa3
        iVar1 = sbh_region_table_alloc()
        if iVar1 != 0:
            # 0x4706ef-0x4706f0: PUSH 0x1 ; POP EAX ; RET
            return 1
        # 0x4706d6-0x4706dc: PUSH [0x26c8464] ; CALL [0x47a0e8]
        #                   (HeapDestroy)
        if heapdestroy is None:
            from pansym.native.k32.HeapDestroy import HeapDestroy  # KERNEL32 import (deferred)
            heapdestroy = HeapDestroy
        heapdestroy(CRT_HEAP_HANDLE)
    # 0x4706e4-0x4706e8: XOR EAX,EAX ; RET
    return 0


# Backward-compat alias: entry.py imports the raw module/name
# ('from FUN_004706b7 import FUN_004706b7 as crt_init').
FUN_004706b7 = crt_init
