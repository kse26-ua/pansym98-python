"""Regression test: crt_mem.heap_realloc_addr in-place tail extension.

Cycle-31 evidence (validation/debug/wseq_grow_20261127/, native cdb
capture native/grow31.log + grow31_parsed.json): native's CRT realloc
(0x46fdc2 via 0x4599d0) extends the heap-tail block IN PLACE — the
unit-2 record buffer base cb+0x28 = 0x03072060 is invariant across all
15 FUN_0045b710 grows / 6 capacity step-ups of the first unit-2 write,
and the record-1 flush reads src=0x03072060 count 0x3498 with a full
nonzero payload tail.

The pre-fix port always MOVED the block on realloc, so the end-of-
transfer flush read the record through the unit-open-cached
("PTR", _ArenaView, 0) tuple anchored at the pre-realloc base; the
committed SCRATCH rec0 was head 7376 B + zeros to 8192 + head-repeat.

These tests pin the native-mirroring semantics (tail block: base kept;
non-tail block: move with content copy) and guard the committed-record
defect end-to-end.  All assertions are relative (the bump heap is
global state); nothing is reset globally, so the tests are
order-independent.
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import pansym.native.heap as crt_mem
from pansym.native.heap import heap_alloc_addr, heap_bump_block_size, heap_realloc_addr
from pansym.runtime.forrtl.open_parameter_record_dispatch import _ArenaView
from pansym.runtime.forrtl.unit_control_block_acquire import _UCB


def _align16(n: int) -> int:
    return (n + 0xF) & ~0xF


def test_tail_block_realloc_extends_in_place():
    cell = [0]
    assert heap_alloc_addr(2048, 0, cell) == 0
    base = cell[0]
    assert base != 0

    arena = {}
    head = bytes((i * 7 + 3) & 0xFF for i in range(100))
    for i, b in enumerate(head):
        arena[base + i] = b

    assert heap_realloc_addr(6144, cell, arena) == 0
    # BASE KEPT: native extends the heap-tail block in place.
    assert cell[0] == base
    assert heap_bump_block_size(base) == 6144
    assert len(crt_mem._HEAP_LIVE[base]) == 6144
    # Bump pointer advanced by the aligned new size from the same base.
    assert crt_mem._HEAP_NEXT[0] == base + _align16(6144)
    # Previously written arena bytes are untouched.
    for i, b in enumerate(head):
        assert arena[base + i] == b


def test_non_tail_block_realloc_moves_with_content_copy():
    cell_a = [0]
    cell_b = [0]
    assert heap_alloc_addr(1024, 0, cell_a) == 0
    a = cell_a[0]
    assert heap_alloc_addr(512, 0, cell_b) == 0  # A is no longer the tail

    arena = {}
    pattern = bytes((i * 5 + 1) & 0xFF for i in range(1024))
    for i, b in enumerate(pattern):
        arena[a + i] = b

    assert heap_realloc_addr(4096, cell_a, arena) == 0
    new_a = cell_a[0]
    assert new_a != a
    assert crt_mem._HEAP_SIZES[new_a] == 4096
    # First min(old, new) bytes preserved at the new base.
    for i, b in enumerate(pattern):
        assert arena[new_a + i] == b


def test_unit2_record_flush_reads_full_payload_after_grows():
    """Committed-record defect pin (FAILS on the pre-fix tree).

    Mirrors the unit-2 first-write flow: record buffer opened at
    cb+0x28/+0x2C, head payload written, buffer grown past the initial
    2048-byte capacity, write cursor re-anchored via
    refresh_buffer_cursors, tail payload written, then the whole record
    region read back through the unit-open-cached cb+0x28 cursor.
    """
    arena = {}
    cb = _UCB()
    cb.ptrs["__arena__"] = arena

    cell = [0]
    assert heap_alloc_addr(2048, 0, cell) == 0
    base = cell[0]

    cb.ptrs[0x28] = ("PTR", _ArenaView(arena, base), 0)
    cb.ptrs[0x2C] = ("PTR", _ArenaView(arena, base), 4)
    cb.set32(0x28, base)
    cb.set32(0x2C, base + 4)

    head = bytes((i * 11 + 5) & 0xFF for i in range(1500))
    cb.ptrs[0x2C][1][cb.ptrs[0x2C][2]:cb.ptrs[0x2C][2] + len(head)] = head

    assert heap_realloc_addr(6144, cell, arena) == 0
    new_base = cell[0]
    cb.set32(0x28, new_base)
    cb.set32(0x2C, new_base + 1504)
    cb.refresh_buffer_cursors()

    tail = bytes((i * 13 + 9) & 0xFF for i in range(2000))
    cur = cb.ptrs[0x2C]
    cur[1][cur[2]:cur[2] + len(tail)] = tail

    # Read the whole 3504-byte record region through the unit-open-cached
    # cb+0x28 cursor: head AND tail must be intact.
    rec = cb.ptrs[0x28]
    data = rec[1][rec[2]:rec[2] + 3504]
    assert data[4:1504] == head
    assert data[1504:3504] == tail
