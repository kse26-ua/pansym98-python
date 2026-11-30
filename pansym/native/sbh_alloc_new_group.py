"""sbh_alloc_new_group — small-block-heap page commit (VS CRT
__sbh_alloc_new_group-style, Pansym98.exe @ 0x4711f1).

Native address range: 0x4711f1 .. 0x4712ec (exclusive end), 251 addresses,
15 basic blocks (Ghidra 12.2).
Native signature:  int FUN_004711f1(int param_1)   [cdecl]
Frame:            PUSH EBP; PUSH ECX (iVar4 @ [EBP-4]); PUSH EBX/ESI/EDI
Globals touched:  none beyond the descriptor/param_1 fields
Calls:            VirtualAlloc via [0x47a078]
Caller:           0x470e37 (crt slice, raw-pending)

Translation notes (preserved from the raw literal translation):
- Small-block page commit: iVar9 counts the leading zeros of
  param_1[2] (the page cursor mask), iVar4 = page_table + iVar9*0x204
  + 0x144 is the group header; its 0x3f 8-byte class-list entries are
  self-linked.  The 0x8000-byte page at param_1[3] + iVar9*0x8000 is
  VirtualAlloc'd (0x1000/4); on success the PSEUDOCODE/DISASSEMBLY
  DISCREPANCY at the segment loop bound is resolved FOR THE ASM (raw
  bytes at 0x471254: LEA EDX,[EDI+0x7000]): the 8 pages of 0x1000 bytes
  are initialized (size tag -1 at page+8 and page+0x1004, block size
  0xff0 at page+0xc and page+0x1000, next/prev links at page+0x10 /
  page+0x14), looping while the NEXT page <= lpAddress + 0x7000 (the
  pseudo's 0x1c00 is a decompiler misrender).  The group sentinel links
  land at iVar4+0x1fc/+0x200, the region masks/counters are updated
  (page-class masks cleared/set, byte +0x43 bumped, param_1[1] bit 0,
  param_1[2] bit cleared).  Returns iVar9, or -1 on VirtualAlloc
  failure.
- All access raw-dword through `mem` (optional trailing argument).

Moved from the flat ``port_sync/FUN_004711f1.py`` to
``pansym/native/sbh_alloc_new_group.py`` (deep-refactor step 6,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_004711f1.py`` is
now a module-alias transition shim resolving to this module
object.  NOTE: this module deliberately keeps its OWN copies
of the SBH cell mirrors (0x26c8450..0x26c8464 family) — the
polished sbh modules each carry per-module mirrors, and
unifying those bindings is a semantic change deferred to a
later evidence-backed pass (see docs/refactor/PROGRESS.md
step 6 note).
"""

from __future__ import annotations


def VirtualAlloc(addr: int, size: int, allocType: int, protect: int) -> int:
    """UNRESOLVED EXTERNAL: KERNEL32!VirtualAlloc ([0x47a078] IAT)."""
    return 0


def _r32(mem, a: int) -> int:
    a &= 0xFFFFFFFF
    return (mem[a] | (mem[a + 1] << 8) | (mem[a + 2] << 16)
            | (mem[a + 3] << 24)) & 0xFFFFFFFF


def _w32(mem, a: int, v: int) -> None:
    a &= 0xFFFFFFFF
    v &= 0xFFFFFFFF
    mem[a] = v & 0xFF
    mem[a + 1] = (v >> 8) & 0xFF
    mem[a + 2] = (v >> 16) & 0xFF
    mem[a + 3] = (v >> 24) & 0xFF


def _i32(x: int) -> int:
    x &= 0xFFFFFFFF
    return x - 0x100000000 if x & 0x80000000 else x


def sbh_alloc_new_group(param_1: int, mem=None) -> int:
    """Mirror of 0x4711f1..0x4712eb (see docstring). Returns the group
    index iVar9, or 0xffffffff on VirtualAlloc failure."""
    if mem is None:
        raise ValueError("UNRESOLVED: sbh_alloc_new_group needs `mem` for "
                         "the page table at 0x%x" % (param_1,))
    iVar3 = _r32(mem, (param_1 + 0x10) & 0xFFFFFFFF)
    # 0x471206-0x47120c: leading-zero count of param_1[2]
    iVar9 = 0
    iVar4 = _i32(_r32(mem, (param_1 + 8) & 0xFFFFFFFF))
    while -1 < iVar4:
        iVar9 = (iVar9 + 1) & 0xFFFFFFFF
        iVar4 = _i32((iVar4 & 0xFFFFFFFF) << 1 & 0xFFFFFFFF)
    iVar8 = 0x3F
    iVar4 = (iVar9 * 0x204 + 0x144 + iVar3) & 0xFFFFFFFF
    iVar5 = iVar4
    # 0x471221-0x471233: self-link the 0x3f class entries
    while True:
        _w32(mem, (iVar5 + 8) & 0xFFFFFFFF, iVar5)
        _w32(mem, (iVar5 + 4) & 0xFFFFFFFF, iVar5)
        iVar5 = (iVar5 + 8) & 0xFFFFFFFF
        iVar8 = (iVar8 - 1) & 0xFFFFFFFF
        if iVar8 == 0:
            break
    lpAddress = (iVar9 * 0x8000 + _r32(mem, (param_1 + 0xC) & 0xFFFFFFFF)) \
        & 0xFFFFFFFF
    pvVar6 = VirtualAlloc(lpAddress, 0x8000, 0x1000, 4)
    if pvVar6 == 0:
        iVar9 = 0xFFFFFFFF
    else:
        # 0x471254-0x47129a: the 8-page segment init (raw-byte verified
        # bound lpAddress + 0x7000)
        if lpAddress <= (lpAddress + 0x7000) & 0xFFFFFFFF:
            piVar7 = (lpAddress + 0x10) & 0xFFFFFFFF
            while True:
                _w32(mem, (piVar7 - 8) & 0xFFFFFFFF, 0xFFFFFFFF)
                _w32(mem, (piVar7 + 0xFEC) & 0xFFFFFFFF, 0xFFFFFFFF)
                _w32(mem, (piVar7 - 4) & 0xFFFFFFFF, 0xFF0)
                _w32(mem, piVar7, (piVar7 + 0xFFC) & 0xFFFFFFFF)
                _w32(mem, (piVar7 + 4) & 0xFFFFFFFF,
                     (piVar7 - 0x1004) & 0xFFFFFFFF)
                _w32(mem, (piVar7 + 0xFE8) & 0xFFFFFFFF, 0xFF0)
                piVar1 = (piVar7 + 0xFF0) & 0xFFFFFFFF
                piVar7 = (piVar7 + 0x1000) & 0xFFFFFFFF
                if not (piVar1 <= (lpAddress + 0x7000) & 0xFFFFFFFF):
                    break
        # 0x47129a-0x4712d7: group sentinel links + masks/counters
        _w32(mem, (iVar4 + 0x1FC) & 0xFFFFFFFF, (lpAddress + 0xC) & 0xFFFFFFFF)
        _w32(mem, (lpAddress + 0x14) & 0xFFFFFFFF, (iVar4 + 0x1F8) & 0xFFFFFFFF)
        _w32(mem, (iVar4 + 0x200) & 0xFFFFFFFF,
             (lpAddress + 0x700C) & 0xFFFFFFFF)
        _w32(mem, (lpAddress + 0x7010) & 0xFFFFFFFF,
             (iVar4 + 0x1F8) & 0xFFFFFFFF)
        _w32(mem, (iVar3 + 0x44 + iVar9 * 4) & 0xFFFFFFFF, 0)
        _w32(mem, (iVar3 + 0xC4 + iVar9 * 4) & 0xFFFFFFFF, 1)
        cVar2 = mem[(iVar3 + 0x43) & 0xFFFFFFFF] & 0xFF
        _w32(mem, (iVar3 + 0x43) & 0xFFFFFFFF, (cVar2 + 1) & 0xFF)
        if cVar2 == 0:
            _w32(mem, (param_1 + 4) & 0xFFFFFFFF,
                 _r32(mem, (param_1 + 4) & 0xFFFFFFFF) | 1)
        _w32(mem, (param_1 + 8) & 0xFFFFFFFF,
             _r32(mem, (param_1 + 8) & 0xFFFFFFFF)
             & (~(0x80000000 >> (iVar9 & 0x1F))) & 0xFFFFFFFF)
    return iVar9 & 0xFFFFFFFF
