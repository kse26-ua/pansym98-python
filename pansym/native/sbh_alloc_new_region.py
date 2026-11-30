"""sbh_alloc_new_region — small-block-heap region grow (VS CRT
__sbh_alloc_new_region-style, Pansym98.exe @ 0x471140).

Native address range: 0x471140 .. 0x4711f1 (exclusive end), 177 addresses,
12 basic blocks (Ghidra 12.2).
Native signature:  undefined4 *FUN_00471140(void)   [cdecl]
Frame:            PUSH ESI/EDI
Globals touched:  the small-block heap globals: DAT_026c844c (0x26c844c,
                  descriptor capacity; image 0), DAT_026c845c (count,
                  image 0), DAT_026c8460 (descriptor array base; image 0),
                  DAT_026c8464 (process heap; image 0)
Calls:            HeapReAlloc via [0x47a0c8], HeapAlloc via [0x47a0b4],
                  VirtualAlloc via [0x47a078], HeapFree via [0x47a0b0]
Caller:           0x470e37 (crt slice, raw-pending)

Translation notes (preserved from the raw literal translation):
- Small-block region grow: when the descriptor ring is full
  (DAT_026c845c == DAT_026c844c), the ring is HeapReAlloc'd to
  (capacity * 5 + 0x50) * 4 bytes and the capacity grows by 0x10.  A
  new descriptor is carved at DAT_026c8460 + count*0x14; its page table
  (0x41c4 bytes, HeapAlloc flags 8) and region reservation (VirtualAlloc
  0x100000 bytes, MEM_RESERVE|MEM_COMMIT=0x2000, PAGE_READWRITE=4) are
  allocated, the descriptor words are initialized (commit mask -1, class
  masks 0, count bumped, first page-table dword -1) and the descriptor
  pointer is returned; any failure unwinds (HeapFree) and returns 0.
- HeapAlloc/HeapReAlloc route to the FUN_0046e1f1 arena stubs where
  modelled (HeapReAlloc returns 0 per its stub: the grow path is
  UNRESOLVED against the bump arena); VirtualAlloc is a module-local
  stub.  All descriptor access is raw-dword through `mem` (optional
  trailing argument).
- Callees FUN_0046e1f1 / FUN_0046fdc2 are still raw-pending (outside this
  batch): deferred raw-name imports kept, wire to clean names when they
  are polished.

Moved from the flat ``port_sync/FUN_00471140.py`` to
``pansym/native/sbh_alloc_new_region.py`` (deep-refactor step 6,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_00471140.py`` is
now a module-alias transition shim resolving to this module
object.  NOTE: this module deliberately keeps its OWN copies
of the SBH cell mirrors (0x26c8450..0x26c8464 family) — the
polished sbh modules each carry per-module mirrors, and
unifying those bindings is a semantic change deferred to a
later evidence-backed pass (see docs/refactor/PROGRESS.md
step 6 note).
"""

from __future__ import annotations

from pansym.native.crt_malloc_core import HeapAlloc as _HeapAlloc        # native 0x46e1f1 (raw-pending)
from pansym.native.crt_realloc import HeapReAlloc                    # native 0x46fdc2 (raw-pending)

# Small-block-heap globals (PE image-initial values; all 0 in the image).
sbh_region_capacity: int = 0      # DAT_026c844c @ 0x26c844c — descriptor ring capacity
sbh_region_count: int = 0         # DAT_026c845c @ 0x26c845c — descriptors in use
sbh_region_ring_base: int = 0     # DAT_026c8460 @ 0x26c8460 — descriptor array base
sbh_process_heap: int = 0         # DAT_026c8464 @ 0x26c8464 — process heap handle


def VirtualAlloc(addr: int, size: int, allocType: int, protect: int) -> int:
    """UNRESOLVED EXTERNAL: KERNEL32!VirtualAlloc ([0x47a078] IAT)."""
    return 0


def HeapFree(heap: int, flags: int, ptr: int) -> int:
    """UNRESOLVED EXTERNAL: KERNEL32!HeapFree ([0x47a0b0] IAT)."""
    return 1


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


def sbh_alloc_new_region(mem=None) -> int:
    """Mirror of 0x471140..0x4711f0 (see docstring). Returns the new
    region descriptor address, or 0 on allocation failure."""
    global sbh_region_capacity, sbh_region_count, sbh_region_ring_base
    if mem is None:
        raise ValueError("UNRESOLVED: sbh_alloc_new_region needs `mem` for "
                         "the descriptor ring")
    # 0x471148-0x471173: ring grow when full
    if sbh_region_count == sbh_region_capacity:
        pvVar2 = HeapReAlloc(sbh_process_heap, 0, sbh_region_ring_base,
                             (sbh_region_capacity * 5 + 0x50) * 4)
        if pvVar2 == 0:
            return 0
        sbh_region_capacity = (sbh_region_capacity + 0x10) & 0xFFFFFFFF
        sbh_region_ring_base = pvVar2
    # 0x471175-0x4711cd: the descriptor setup
    puVar1 = (sbh_region_ring_base + sbh_region_count * 0x14) & 0xFFFFFFFF
    pvVar2 = _HeapAlloc(sbh_process_heap, 8, 0x41C4)
    _w32(mem, puVar1 + 0x10, pvVar2)
    if pvVar2 != 0:
        pvVar2 = VirtualAlloc(0, 0x100000, 0x2000, 4)
        _w32(mem, puVar1 + 0xC, pvVar2)
        if pvVar2 != 0:
            _w32(mem, puVar1 + 8, 0xFFFFFFFF)
            _w32(mem, puVar1, 0)
            _w32(mem, puVar1 + 4, 0)
            sbh_region_count = (sbh_region_count + 1) & 0xFFFFFFFF
            _w32(mem, _r32(mem, puVar1 + 0x10) & 0xFFFFFFFF, 0xFFFFFFFF)
            return puVar1
        HeapFree(sbh_process_heap, 0, _r32(mem, puVar1 + 0x10) & 0xFFFFFFFF)
    return 0
