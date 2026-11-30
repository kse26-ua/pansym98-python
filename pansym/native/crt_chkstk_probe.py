"""crt_chkstk_probe — stack-probe / alloca probe (_chkstk-style,
Pansym98.exe @ 0x471630).

Native address range: 0x471630 .. 0x47165f (exclusive end), 47 addresses,
3 basic blocks (Ghidra 12.2).
Native signature:  undefined FUN_00471630()  [unknown]; body signature
                   void FUN_00471630(undefined1 param_1)
                   (native contract: EAX = bytes to allocate; probes the
                   stack page-wise, switches ESP, and returns to the
                   caller's caller via the saved frame)
Frame:             none (operates directly on ESP)
Globals touched:   none
Calls:            -
Callers:          0x476075, 0x47087f, 0x471f7a, 0x47830d

What it does (literal, preserved from the raw translation):
  Classic _chkstk: while EAX >= 0x1000, step the stack pointer down by
  0x1000 and touch the page (TEST dword [ECX],EAX — the probe); then
  subtract the remaining EAX, touch again, set ESP = ECX, and return via
  the saved return address pair (MOV ECX,[EAX] ; MOV EAX,[EAX+4] ;
  PUSH EAX ; RET).

Translation notes:
- Python has no ESP to switch; the probe touches (page faults prevented
  natively) are modelled as no-ops, and the function returns the final
  allocation size (native ESP adjustment = original EAX).  Callers using
  this as an alloca probe consume that value — UNRESOLVED stack model.
- The pseudocode's `(puVar1 + (-4 - in_EAX)) = unaff_retaddr` store is the
  native stack-frame write; not modelled (no stack).


Moved from the flat ``port_sync/FUN_00471630.py`` to
``pansym/native/crt_chkstk_probe.py`` (deep-refactor step 29h,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_00471630.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations

U32 = 0xFFFFFFFF


def crt_chkstk_probe(in_eax: int) -> int:
    """Mirror of 0x471630..0x47165e.

    in_eax: int (u32) — allocation size in EAX at entry.
    Returns the allocation size (native ESP adjustment).
    """
    eax = in_eax & U32
    # 0x471630-0x471639: PUSH ECX ; CMP EAX,0x1000 ; LEA ECX,[ESP+8] ;
    #                    JC tail
    while eax >= 0x1000:
        # 0x47163c-0x47163e: SUB ECX,0x1000 ; SUB EAX,0x1000
        # 0x471641-0x471641: TEST dword [ECX],EAX — the page probe
        # (no Python-visible effect)
        eax = (eax - 0x1000) & U32
        # 0x471645-0x471647: CMP EAX,0x1000 ; JNC loop
    # 0x471650 region: SUB ECX,EAX ; TEST dword [ECX],EAX (tail probe)
    # 0x471656-0x47165e: MOV ESP,ECX ; frame restore ; PUSH EAX ; RET
    return (in_eax & U32)
