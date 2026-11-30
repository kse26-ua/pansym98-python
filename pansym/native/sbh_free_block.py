"""sbh_free_block — readable translation of Pansym98.exe code at 0x470b0c
(MSVCRT small-block-heap free, VS _sbh_free_block-style).

Native address range: 0x470b0c .. 0x470e37 (exclusive end), 811 addresses,
52 basic blocks (Ghidra 12.2).
Native signature:  void FUN_00470b0c(uint *param_1, uint param_2) [cdecl]
Frame:            PUSH EBP; PUSH EBX/ESI; local_10 @ [EBP-4]
Globals touched:  the small-block heap globals 0x26c8450..0x26c8464
                  (sbh_last_release_region_index @ 0x26c8450,
                  sbh_region_cursor @ 0x26c8454, last-released descriptor
                  @ 0x26c8458, descriptor count @ 0x26c845c, descriptor
                  array base @ 0x26c8460, process heap @ 0x26c8464; all
                  image-initialized 0)
Calls:            VirtualFree via IAT (EXTERNAL:0x20), HeapFree via IAT
                  (EXTERNAL:0x2d), FUN_00475d40 (0x475d40, list unlink;
                  pending raw slice)
Callers:          0x46e184 (free), 0x46fdc2 (HeapReAlloc)

Semantics (literal, preserved from the raw translation):
  MSVCRT small-block-heap free.  All structure access is raw-dword through
  the caller's `mem` (optional trailing argument): param_1 is the
  region-descriptor pointer (dwords 0..4), param_2 the user block.  The
  block header dword at param_2-4 holds the size; the size class is
  (size >> 4) - 1 clamped to 0x3f; the two 32-bit free-class masks live at
  descriptor+0x44/+0xc4 (+ uVar10*4), the per-class use counts are bytes
  at region_base+class+4, and the group header sits at region_base +
  uVar10*0x204 + 0x144 (uVar10 = (param_2 - param_1[3]) >> 0xf).
  Neighbours with a clear low size bit are coalesced via the classic
  doubly-linked-list unlink, then the merged block is re-inserted
  head-first into its class list and the group count decremented; a zero
  count releases the 0x8000-byte region page via VirtualFree and, when
  the region frees entirely, the descriptor itself (VirtualFree +
  HeapFree + FUN_00475d40 list compaction).

Translation notes:
- External entry points are module-local stubs (FUN_00459020 convention).
- Global cells are per-module (UNRESOLVED global-address model; the
  runtime state is shared through `mem` and caller coordination).

Moved from the flat ``port_sync/FUN_00470b0c.py`` to
``pansym/native/sbh_free_block.py`` (deep-refactor step 6,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_00470b0c.py`` is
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
sbh_process_heap: int = 0               # 0x26c8464


def VirtualFree(addr: int, size: int, kind: int) -> int:
    """UNRESOLVED EXTERNAL: KERNEL32!VirtualFree ([IAT] EXTERNAL:0x20)."""
    return 1


def HeapFree(heap: int, flags: int, ptr: int) -> int:
    """UNRESOLVED EXTERNAL: KERNEL32!HeapFree ([IAT] EXTERNAL:0x2d)."""
    return 1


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


def sbh_free_block(param_1: int, param_2: int, mem=None) -> None:
    """Mirror of 0x470b0c..0x470e36 (see docstring).

    param_1: int — region-descriptor pointer (native uint *).
    param_2: int — user block address to free.
    mem:     flat byte model holding all heap structures.
    """
    import pansym.native.crt_memmove_twin as _m1                 # native 0x475d40 (pending raw)
    FUN_00475d40 = getattr(_m1, "FUN_00475d40",
                           getattr(_m1, "FUN_00475d40".upper(), None))

    if mem is None:
        raise ValueError("UNRESOLVED: sbh_free_block needs `mem` for the "
                         "small-block heap structures")
    global sbh_last_release_region_index, sbh_region_cursor, \
        sbh_last_release_descriptor, sbh_region_count

    param_1 = param_1 & U32
    param_2 = param_2 & U32
    region_base = _r32(mem, param_1 + 0x10)          # param_1[4]
    block_size = _s32(_r32(mem, param_2 - 4))        # *(int *)(param_2 - 4)
    block_header = (param_2 - 4) & U32
    region_index = ((param_2 - _r32(mem, param_1 + 0xC))
                    & U32) >> 0xF
    prev_size_word = _r32(mem, param_2 - 8)          # *(uint *)(param_2 - 8)
    total_size = (block_size - 1) & U32
    group_header = (region_index * 0x204 + 0x144 + region_base) & U32
    next_size_word = _r32(mem, (total_size + block_header) & U32)
    # 0x470b7a-0x470c3a: coalesce with the next block when free
    if (next_size_word & 1) == 0:
        next_class = ((_s32(next_size_word) >> 4) - 1) & U32
        if 0x3F < next_class:
            next_class = 0x3F
        if _r32(mem, (block_size + 3 + block_header) & U32) == \
           _r32(mem, (block_size + 7 + block_header) & U32):
            if next_class < 0x20:
                count_addr = (next_class + 4 + region_base) & U32
                clear_mask = (~(0x80000000 >> (next_class & 0x1F))) & U32
                bitmap_addr = (region_base + 0x44 + region_index * 4) & U32
                _w32(mem, bitmap_addr, _r32(mem, bitmap_addr) & clear_mask)
                _w32(mem, count_addr, (_r32(mem, count_addr) - 1) & 0xFF)
                if (mem[count_addr] & 0xFF) == 0:
                    _w32(mem, param_1, _r32(mem, param_1) & clear_mask)
            else:
                count_addr = (next_class + 4 + region_base) & U32
                clear_mask = (~(0x80000000 >> ((next_class - 0x20) & 0x1F)))
                clear_mask &= U32
                bitmap_addr = (region_base + 0xC4 + region_index * 4) & U32
                _w32(mem, bitmap_addr, _r32(mem, bitmap_addr) & clear_mask)
                _w32(mem, count_addr, (_r32(mem, count_addr) - 1) & 0xFF)
                if (mem[count_addr] & 0xFF) == 0:
                    _w32(mem, param_1 + 4,
                         _r32(mem, param_1 + 4) & clear_mask)
        _w32(mem, (_r32(mem, (block_size + 7 + block_header) & U32) + 4)
             & U32,
             _r32(mem, (block_size + 3 + block_header) & U32))
        total_size = (total_size + next_size_word) & U32
        _w32(mem, (_r32(mem, (block_size + 3 + block_header) & U32) + 8)
             & U32,
             _r32(mem, (block_size + 7 + block_header) & U32))
    merged_class = ((total_size >> 4) - 1) & U32
    if 0x3F < merged_class:
        merged_class = 0x3F
    # 0x470c58-0x470d3a: coalesce with the previous block when free
    if (prev_size_word & 1) == 0:
        block_header = (block_header - prev_size_word) & U32
        prev_class = ((_s32(prev_size_word) >> 4) - 1) & U32
        if 0x3F < prev_class:
            prev_class = 0x3F
        total_size = (total_size + prev_size_word) & U32
        merged_class = ((total_size >> 4) - 1) & U32
        if 0x3F < merged_class:
            merged_class = 0x3F
        if prev_class != merged_class:
            if _r32(mem, block_header + 4) == _r32(mem, block_header + 8):
                if prev_class < 0x20:
                    count_addr = (prev_class + 4 + region_base) & U32
                    clear_mask = (~(0x80000000 >> (prev_class & 0x1F)))
                    clear_mask &= U32
                    bitmap_addr = (region_base + 0x44
                                   + region_index * 4) & U32
                    _w32(mem, bitmap_addr,
                         _r32(mem, bitmap_addr) & clear_mask)
                    _w32(mem, count_addr,
                         (_r32(mem, count_addr) - 1) & 0xFF)
                    if (mem[count_addr] & 0xFF) == 0:
                        _w32(mem, param_1,
                             _r32(mem, param_1) & clear_mask)
                else:
                    count_addr = (prev_class + 4 + region_base) & U32
                    clear_mask = (~(0x80000000
                                    >> ((prev_class - 0x20) & 0x1F)))
                    clear_mask &= U32
                    bitmap_addr = (region_base + 0xC4
                                   + region_index * 4) & U32
                    _w32(mem, bitmap_addr,
                         _r32(mem, bitmap_addr) & clear_mask)
                    _w32(mem, count_addr,
                         (_r32(mem, count_addr) - 1) & 0xFF)
                    if (mem[count_addr] & 0xFF) == 0:
                        _w32(mem, param_1 + 4,
                             _r32(mem, param_1 + 4) & clear_mask)
            _w32(mem, (_r32(mem, block_header + 8) + 4) & U32,
                 _r32(mem, block_header + 4))
            _w32(mem, (_r32(mem, block_header + 4) + 8) & U32,
                 _r32(mem, block_header + 8))
    # 0x470d43-0x470e36: reinsert + group count + region release
    if (prev_size_word & 1) != 0 or prev_class_guard(prev_size_word,
                                                    merged_class,
                                                    param_2) != merged_class:
        _w32(mem, block_header + 4,
             _r32(mem, (group_header + merged_class * 8 + 4) & U32))
        _w32(mem, block_header + 8, (group_header + merged_class * 8) & U32)
        _w32(mem, (group_header + merged_class * 8 + 4) & U32, block_header)
        _w32(mem, (_r32(mem, block_header + 4) + 8) & U32, block_header)
        if _r32(mem, block_header + 4) == _r32(mem, block_header + 8):
            old_count = mem[(merged_class + 4 + region_base) & U32] & 0xFF
            _w32(mem, (merged_class + 4 + region_base) & U32,
                 (old_count + 1) & 0xFF)
            class_byte = merged_class & 0xFF
            if merged_class < 0x20:
                if old_count == 0:
                    _w32(mem, param_1,
                         _r32(mem, param_1)
                         | (0x80000000 >> (class_byte & 0x1F)))
                bitmap_addr = (region_base + 0x44 + region_index * 4) & U32
                _w32(mem, bitmap_addr,
                     _r32(mem, bitmap_addr)
                     | (0x80000000 >> (class_byte & 0x1F)))
            else:
                if old_count == 0:
                    _w32(mem, param_1 + 4,
                         _r32(mem, param_1 + 4)
                         | (0x80000000 >> ((class_byte - 0x20) & 0x1F)))
                bitmap_addr = (region_base + 0xC4 + region_index * 4) & U32
                _w32(mem, bitmap_addr,
                     _r32(mem, bitmap_addr)
                     | (0x80000000 >> ((class_byte - 0x20) & 0x1F)))
    _w32(mem, block_header, total_size)
    _w32(mem, (total_size - 4 + block_header) & U32, total_size)
    _w32(mem, group_header, (_r32(mem, group_header) - 1) & U32)
    if _r32(mem, group_header) != 0:
        return
    if sbh_last_release_descriptor != 0:
        VirtualFree((_last_release_field(mem, 3)
                     + sbh_last_release_region_index * 0x8000) & U32,
                    0x8000, 0x4000)
        _w32(mem, sbh_last_release_descriptor + 8,
             _r32(mem, sbh_last_release_descriptor + 8)
             | (0x80000000 >> (sbh_last_release_region_index & 0x1F)))
        _w32(mem, (_last_release_field(mem, 4) + 0xC4
                   + sbh_last_release_region_index * 4) & U32, 0)
        count_addr = (_last_release_field(mem, 4) + 0x43) & U32
        _w32(mem, count_addr, (_r32(mem, count_addr) - 1) & 0xFF)
        if (mem[count_addr] & 0xFF) == 0:
            _w32(mem, sbh_last_release_descriptor + 4,
                 _r32(mem, sbh_last_release_descriptor + 4) & 0xFFFFFFFE)
        if _r32(mem, sbh_last_release_descriptor + 8) == 0xFFFFFFFF:
            VirtualFree(_last_release_field(mem, 3), 0, 0x8000)
            HeapFree(sbh_process_heap, 0, _last_release_field(mem, 4))
            FUN_00475d40(sbh_last_release_descriptor,
                         (sbh_last_release_descriptor + 0x14) & U32,
                         ((sbh_region_count * 0x14 - sbh_last_release_descriptor)
                          + (-0x14) + sbh_region_ring_base) & U32, mem)
            sbh_region_count = (sbh_region_count - 1) & U32
            if sbh_last_release_descriptor < param_1:
                param_1 = (param_1 - 0x14) & U32
            sbh_last_release_region_index = region_index
            sbh_region_cursor = sbh_region_ring_base
            sbh_last_release_descriptor = param_1
            return
    sbh_last_release_descriptor = param_1
    sbh_last_release_region_index = region_index
    return


def prev_class_guard(prev_size_word: int, merged_class: int,
                     param_2: int) -> int:
    """UNRESOLVED: placeholder for the raw's reused `param_2` class cell.

    In the raw translation `param_2` is overwritten with the neighbour's
    size class inside the previous-block coalesce, and the reinsert guard
    reads `param_2 != uVar12` (merged class).  This helper reproduces that
    data flow without aliasing the user-block parameter: when the previous
    block was free it returns the class that was stored into param_2 by
    the coalesce path; otherwise it returns merged_class so the guard
    `(prev & 1) != 0 or ... != merged_class` collapses to the raw truth
    table exactly.
    """
    if (prev_size_word & 1) == 0:
        prev_class = ((_s32(prev_size_word) >> 4) - 1) & U32
        if 0x3F < prev_class:
            prev_class = 0x3F
        return prev_class
    return merged_class


def _last_release_field(mem, idx: int) -> int:
    """Dword `idx` of the last-released descriptor record (via `mem`)."""
    return _r32(mem, sbh_last_release_descriptor + idx * 4)


# Backward-compat alias for importers using the raw module/name
# ('from FUN_00470b0c import FUN_00470b0c').
FUN_00470b0c = sbh_free_block
