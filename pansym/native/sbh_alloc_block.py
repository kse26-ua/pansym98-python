"""sbh_alloc_block — readable translation of Pansym98.exe code at 0x470e37
(MSVCRT small-block-heap allocation carve, VS _sbh_alloc_block-style).

Native address range: 0x470e37 .. 0x471140 (exclusive end), 777 addresses,
67 basic blocks (Ghidra 12.2).
Native signature:  int *FUN_00470e37(uint *param_1)   [cdecl]
Frame:            PUSH EBP; PUSH EBX/ESI/EDI; locals local_10/local_c/
                  local_8 @ [EBP-0x10..-8]
Globals touched:  the small-block heap globals 0x26c8450..0x26c8460
                  (sbh_last_release_region_index @ 0x26c8450,
                  sbh_region_cursor @ 0x26c8454, last-released descriptor
                  @ 0x26c8458, descriptor count @ 0x26c845c, descriptor
                  array base @ 0x26c8460; image-initialized 0)
Calls:            FUN_00471140 (0x471140, sbh_alloc_new_region; clean),
                  FUN_004711f1 (0x4711f1, sbh_alloc_new_group; clean)
Callers:          0x46e1f1 (HeapAlloc), 0x46fdc2 (HeapReAlloc)

Semantics (literal, preserved from the raw translation):
  MSVCRT small-block-heap carve for a param_1-byte request.  All structure
  access is raw-dword through the caller's `mem` (optional trailing
  argument).  The requested size rounds to
  request_rounded = (param_1 + 0x17) & 0xfffffff0 with size class
  size_class = ((param_1 + 0x17) >> 4) and masks free_mask_lo/free_mask_hi
  over the two 32-bit class bitmaps.  The region-descriptor ring
  (descriptor array base, 5 dwords per descriptor, descriptor count
  entries) is scanned for a descriptor with free classes; when none has
  room the second pass looks for an uncommitted page (descriptor[2] == 0),
  growing the region list via sbh_alloc_new_region and committing via
  sbh_alloc_new_group (descriptor[4] receives the new page base; -1
  fails).  The page bit scan finds the free class entry, the largest block
  of that class is unlinked (splitting off the tail when larger than
  requested), the remainder is reinserted into its class, the taken block
  gets the size header (request_rounded + 1 with the low bit set) at both
  ends, and the page counters / cursor globals are updated.  Returns the
  user pointer (block + 1 dword) or 0.

Translation notes:
- Global cells are per-module (UNRESOLVED global-address model; runtime
  state is shared through `mem` and caller coordination).  Names match
  the other polished sbh modules (FUN_00471140.py etc.).

Moved from the flat ``port_sync/FUN_00470e37.py`` to
``pansym/native/sbh_alloc_block.py`` (deep-refactor step 6,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_00470e37.py`` is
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

sbh_last_release_region_index: int = 0  # 0x26c8450
sbh_region_cursor: int = 0              # 0x26c8454
sbh_last_release_descriptor: int = 0    # 0x26c8458
sbh_region_count: int = 0               # 0x26c845c
sbh_region_ring_base: int = 0           # 0x26c8460


def _u32(x: int) -> int:
    return x & U32


def _s32(x: int) -> int:
    x &= U32
    return x - 0x100000000 if x >= 0x80000000 else x


def _r32(mem, a: int) -> int:
    a &= U32
    return (mem[a] | (mem[a + 1] << 8) | (mem[a + 2] << 16)
            | (mem[a + 3] << 24)) & U32


def _w32(mem, a: int, v: int) -> None:
    a &= U32
    v &= U32
    mem[a] = v & 0xFF
    mem[a + 1] = (v >> 8) & 0xFF
    mem[a + 2] = (v >> 16) & 0xFF
    mem[a + 3] = (v >> 24) & 0xFF


def sbh_alloc_block(param_1: int, mem=None) -> int:
    """Mirror of 0x470e37..0x47113f (see docstring).

    param_1: u32 — requested byte size (native uint).
    mem:     flat byte model holding the small-block heap structures.
    Returns the user block address (block + 1 dword) or 0.
    """
    from pansym.native.sbh_alloc_new_region import sbh_alloc_new_region   # native 0x471140 (clean)
    from pansym.native.sbh_alloc_new_group import sbh_alloc_new_group    # native 0x4711f1 (clean)

    if mem is None:
        raise ValueError("UNRESOLVED: sbh_alloc_block needs `mem` for the "
                         "small-block heap structures")
    global sbh_region_cursor

    ring_end = (sbh_region_ring_base + sbh_region_count * 0x14) & U32
    request_rounded = (param_1 + 0x17) & 0xFFFFFFF0
    size_class = (param_1 + 0x17) >> 4
    class_bit = size_class - 1
    if _s32(class_bit) < 0x20:
        free_mask_lo = (0xFFFFFFFF >> (class_bit & 0x1F)) & U32
        free_mask_hi = 0xFFFFFFFF
    else:
        free_mask_hi = (0xFFFFFFFF >> ((size_class - 0x21) & 0x1F)) & U32
        free_mask_lo = 0
    # 0x470ea6-0x470ef7: the descriptor ring scans
    descriptor = sbh_region_cursor
    while descriptor < ring_end and \
            ((_r32(mem, descriptor + 4) & free_mask_hi) == 0
             and (_r32(mem, descriptor) & free_mask_lo) == 0):
        descriptor = (descriptor + 0x14) & U32
    if descriptor == ring_end:
        descriptor = sbh_region_ring_base
        while descriptor < sbh_region_cursor and \
                ((_r32(mem, descriptor + 4) & free_mask_hi) == 0
                 and (_r32(mem, descriptor) & free_mask_lo) == 0):
            descriptor = (descriptor + 0x14) & U32
        if descriptor == sbh_region_cursor:
            while descriptor < ring_end and \
                    _r32(mem, descriptor + 8) == 0:
                descriptor = (descriptor + 0x14) & U32
            if descriptor == ring_end:
                descriptor = sbh_region_ring_base
                while descriptor < sbh_region_cursor and \
                        _r32(mem, descriptor + 8) == 0:
                    descriptor = (descriptor + 0x14) & U32
                if descriptor == sbh_region_cursor:
                    descriptor = sbh_alloc_new_region(mem)
                    if descriptor == 0:
                        return 0
            new_page = sbh_alloc_new_group(descriptor, mem)
            _w32(mem, _r32(mem, descriptor + 0x10) & U32, new_page)
            if _s32(_r32(mem, _r32(mem, descriptor + 0x10) & U32)) == -1:
                return 0
    # 0x470f00-0x470f55: the page bit scan
    region_base = _r32(mem, descriptor + 0x10)      # descriptor[4]
    page_index = _r32(mem, region_base)
    if page_index == 0xFFFFFFFF or \
       ((_r32(mem, (region_base + (page_index + 0x31) * 4) & U32)
          & free_mask_hi) == 0
        and (_r32(mem, (region_base + (page_index + 0x11) * 4) & U32)
             & free_mask_lo) == 0):
        page_index = 0
        scan = (region_base + 0x11 * 4) & U32
        if (_r32(mem, region_base + 0x31 * 4) & free_mask_hi) == 0 and \
           (_r32(mem, region_base + 0x11 * 4) & free_mask_lo) == 0:
            while True:
                probe_hi = (scan + 0x21 * 4) & U32
                page_index = (page_index + 1) & U32
                scan = (scan + 4) & U32
                if not ((_r32(mem, probe_hi) & free_mask_hi) == 0
                        and (free_mask_lo & _r32(mem, scan)) == 0):
                    break
    # 0x470f64-0x470fc5: class entry + head-of-list block
    class_index = 0
    class_list_head = (region_base + page_index * 0x204 + 0x51 * 4) & U32
    avail_bits = _r32(mem, (region_base + (page_index + 0x11) * 4) & U32) \
        & free_mask_lo
    if avail_bits == 0:
        avail_bits = _r32(mem, (region_base + (page_index + 0x31) * 4)
                          & U32) & free_mask_hi
        class_index = 0x20
    while -1 < _s32(avail_bits):
        class_index = (class_index + 1) & U32
        avail_bits = (avail_bits << 1) & U32
    block = _r32(mem, (class_list_head + class_index * 8 + 4) & U32)
    remainder_size = (_r32(mem, block) - request_rounded) & U32
    remainder_class = ((remainder_size >> 4) + (-1)) & U32
    if 0x3F < remainder_class:
        remainder_class = 0x3F
    sbh_region_cursor = descriptor
    # 0x470fe0-0x4710f5: split + reinsert the remainder
    if remainder_class != class_index:
        if _r32(mem, block + 4) == _r32(mem, block + 8):
            if class_index < 0x20:
                count_addr = (region_base + class_index + 4) & U32
                clear_mask = (~(0x80000000 >> (class_index & 0x1F))) & U32
                _w32(mem, (region_base + (page_index + 0x11) * 4) & U32,
                     _r32(mem, (region_base + (page_index + 0x11) * 4)
                          & U32) & clear_mask)
                _w32(mem, count_addr, (_r32(mem, count_addr) - 1) & 0xFF)
                if (mem[count_addr] & 0xFF) == 0:
                    _w32(mem, descriptor, _r32(mem, descriptor) & clear_mask)
            else:
                count_addr = (region_base + class_index + 4) & U32
                clear_mask = (~(0x80000000 >> ((class_index - 0x20) & 0x1F)))
                clear_mask &= U32
                _w32(mem, (region_base + (page_index + 0x31) * 4) & U32,
                     _r32(mem, (region_base + (page_index + 0x31) * 4)
                          & U32) & clear_mask)
                _w32(mem, count_addr, (_r32(mem, count_addr) - 1) & 0xFF)
                if (mem[count_addr] & 0xFF) == 0:
                    _w32(mem, descriptor + 4,
                         _r32(mem, descriptor + 4) & clear_mask)
        _w32(mem, (_r32(mem, block + 8) + 4) & U32,
             _r32(mem, block + 4))
        _w32(mem, (_r32(mem, block + 4) + 8) & U32,
             _r32(mem, block + 8))
        if _s32(remainder_size) == 0:
            pass                                     # goto LAB_004710fd
        else:
            _w32(mem, block + 4,
                 _r32(mem, (class_list_head + remainder_class * 8 + 4)
                      & U32))
            _w32(mem, block + 8,
                 (class_list_head + remainder_class * 8) & U32)
            _w32(mem, (class_list_head + remainder_class * 8 + 4) & U32,
                 block)
            _w32(mem, (_r32(mem, block + 4) + 8) & U32, block)
            if _r32(mem, block + 4) == _r32(mem, block + 8):
                old_count = mem[(remainder_class + 4 + region_base)
                                & U32] & 0xFF
                class_byte = remainder_class & 0xFF
                if remainder_class < 0x20:
                    _w32(mem, (remainder_class + 4 + region_base) & U32,
                         (old_count + 1) & 0xFF)
                    if old_count == 0:
                        _w32(mem, descriptor,
                             _r32(mem, descriptor)
                             | (0x80000000 >> (class_byte & 0x1F)))
                    _w32(mem, (region_base + (page_index + 0x11) * 4)
                         & U32,
                         _r32(mem, (region_base + (page_index + 0x11) * 4)
                              & U32)
                         | (0x80000000 >> (class_byte & 0x1F)))
                else:
                    _w32(mem, (remainder_class + 4 + region_base) & U32,
                         (old_count + 1) & 0xFF)
                    if old_count == 0:
                        _w32(mem, descriptor + 4,
                             _r32(mem, descriptor + 4)
                             | (0x80000000 >> ((class_byte - 0x20) & 0x1F)))
                    _w32(mem, (region_base + (page_index + 0x31) * 4)
                         & U32,
                         _r32(mem, (region_base + (page_index + 0x31) * 4)
                              & U32)
                         | (0x80000000 >> ((class_byte - 0x20) & 0x1F)))
    if _s32(remainder_size) != 0:
        _w32(mem, block, remainder_size)
        _w32(mem, (remainder_size - 4 + block) & U32, remainder_size)
    # LAB_004710fd: take the block
    block = (block + remainder_size) & U32
    _w32(mem, block, (request_rounded + 1) & U32)
    _w32(mem, (block + (request_rounded - 4)) & U32,
         (request_rounded + 1) & U32)
    group_count = _r32(mem, class_list_head)
    _w32(mem, class_list_head, (group_count + 1) & U32)
    if group_count == 0 and descriptor == sbh_last_release_descriptor \
            and page_index == sbh_last_release_region_index:
        sbh_last_release_descriptor = 0
    _w32(mem, region_base, page_index)
    return (block + 4) & U32


# Backward-compat alias for importers using the raw module/name
# ('from FUN_00470e37 import FUN_00470e37').
FUN_00470e37 = sbh_alloc_block
