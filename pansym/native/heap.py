"""heap — native heap layer (deep-refactor step 6 merge,
docs/refactor/ARCHITECTURE.md section 4).

Moved from the flat modules ``crt_mem.py``, ``__nh_malloc.py``,
``_malloc.py``, ``FUN_00459990.py`` and ``FUN_004599d0.py``; each flat
module is now a module-alias transition shim resolving to this module
object.  Section order preserves the original import-time semantics
(__nh_malloc before _malloc: the latter's top-level forwarder import
resolves against this module mid-initialisation); each original module
docstring is kept verbatim as a bare string literal at the head of its
section.  No statement was edited, reordered within a section, or
removed except the duplicated ``from __future__ import annotations``
lines (only one may head a module).

Contract (ARCHITECTURE.md section 4, native/heap.py): 16-byte alignment
idiom; IN-PLACE extension of heap-tail blocks on realloc (native CRT
realloc semantics, cycle-31 cdb evidence); move-with-copy only for
non-tail blocks; live-range backing zero-extension.  Known limitation
carried verbatim: the unit-open-cached cb.ptrs[0x28] PTR tuple goes
stale on a non-tail move (unreachable in the battery — cycle 40).
"""

from __future__ import annotations

# =====================================================================
# Section: crt_mem.py (moved verbatim; original docstring below)
# =====================================================================

"""crt_mem — process-wide flat byte-addressed memory model (integration
contract for the RUNNABLE stage).

The polished small-block-heap modules (FUN_00470e37 / FUN_00471140 /
FUN_004711f1) access their structures through a flat `mem` object
indexed by absolute native address (mem[addr] -> byte).  This module
provides the shared instance every malloc caller passes down, so the
SBH descriptor rings, group pages and block headers live in one
address space.  Unwritten addresses read as 0 (BSS-like), matching the
raw translation's modelling convention.
"""


class FlatMem:
    """Sparse flat byte store keyed by absolute address."""

    __slots__ = ("_b",)

    def __init__(self):
        self._b = {}

    def __getitem__(self, addr: int) -> int:
        return self._b.get(addr, 0)

    def __setitem__(self, addr: int, value: int) -> None:
        self._b[addr] = value & 0xFF

    def read_u32(self, addr: int) -> int:
        return (self[addr] | (self[addr + 1] << 8)
                | (self[addr + 2] << 16) | (self[addr + 3] << 24)) & 0xFFFFFFFF

    def write_u32(self, addr: int, value: int) -> None:
        value &= 0xFFFFFFFF
        self[addr] = value & 0xFF
        self[addr + 1] = (value >> 8) & 0xFF
        self[addr + 2] = (value >> 16) & 0xFF
        self[addr + 3] = (value >> 24) & 0xFF


process_mem = FlatMem()


# ---------------------------------------------------------------------------
# heap_block_allocate bridge: the polished allocator (FUN_00459990) writes
# a ("PTR", bytearray, 0) cursor into its out-cell, while the raw-mem
# driver modules (unit_open_driver slice) need an integer address usable
# as a mem key.  heap_alloc_addr materialises the allocation at a
# synthetic bump address and stores that address in the out-cell.
# ---------------------------------------------------------------------------
_HEAP_BUFS: dict[int, bytes] = {}
_HEAP_SIZES: dict[int, int] = {}
_HEAP_LIVE: dict[int, bytearray] = {}
_HEAP_NEXT = [0x20000000]


def heap_alloc_addr(size: int, flags: int, cell: list) -> int:
    """heap_block_allocate with an integer-address out-cell.

    Returns the allocator status (native EAX); cell[0] receives the
    synthetic block address (or the allocator's raw result when it is
    already an int).  Huge sizes are handed a synthetic address without
    a backing bytearray — the native heap overcommits (lazy commit), so
    malloc(4GB) succeeds and only the touched pages exist; the raw-mem
    models read untouched space as zero, matching that behaviour.
    """
    size &= 0xFFFFFFFF
    if size > 0x1000000:
        addr = _HEAP_NEXT[0]
        _HEAP_NEXT[0] += (int(size) + 0xF) & ~0xF
        _HEAP_SIZES[addr] = size
        cell[0] = addr
        return 0
    from pansym.native.heap import heap_block_allocate
    tmp = [0]
    status = heap_block_allocate(size, flags, tmp)
    v = tmp[0]
    if (isinstance(v, tuple) and len(v) >= 2
            and isinstance(v[1], (bytearray, bytes))):
        addr = _HEAP_NEXT[0]
        _HEAP_NEXT[0] += (int(size) + 0xF) & ~0xF
        _HEAP_BUFS[addr] = bytes(v[1])
        _HEAP_SIZES[addr] = size
        if isinstance(v[1], bytearray):
            # Register the live backing so runtime raw writes (kernel32
            # _mem_write into the synthetic address) can mirror into it;
            # object-model readers of ("PTR", bytearray, off) cursors
            # then see the same bytes as arena-view readers.
            _HEAP_LIVE[addr] = v[1]
        cell[0] = addr
    else:
        cell[0] = v if isinstance(v, int) else 0
    return status


def heap_is_bump_block(addr: int) -> bool:
    """True when addr was handed out by the synthetic bump heap above."""
    return 0x20000000 <= (addr & 0xFFFFFFFF) < _HEAP_NEXT[0]


def heap_bump_block_size(addr: int) -> int:
    return _HEAP_SIZES.get(addr & 0xFFFFFFFF, 0)


def heap_realloc_addr(size: int, cell: list, mem=None):
    """realloc over the synthetic bump heap (native realloc semantics:
    a heap-tail block is extended IN PLACE (base kept); only non-tail
    blocks move to a NEW block cursor with the first min(old, new)
    bytes preserved).

    Returns 0 on success (cell[0] = new cursor), None when the old
    cursor does not belong to the bump heap (caller falls back to the
    header-tracking CRT realloc).
    """
    old = cell[0] & 0xFFFFFFFF
    if not heap_is_bump_block(old):
        return None
    size &= 0xFFFFFFFF
    old_size = _HEAP_SIZES.get(old, 0)
    # Native CRT realloc extends a heap-tail block IN PLACE (cycle-31 cdb
    # evidence: the unit-2 record buffer base 0x03072060 is invariant
    # across all 15 FUN_0045b710 grows / 6 capacity step-ups of the first
    # unit-2 write).  Mirror that: when the block abuts the bump pointer,
    # grow the bookkeeping and keep the base; only non-tail blocks move.
    if old + ((old_size + 0xF) & ~0xF) == _HEAP_NEXT[0]:
        _HEAP_NEXT[0] = old + ((int(size) + 0xF) & ~0xF)
        _HEAP_SIZES[old] = size
        _live = _HEAP_LIVE.get(old)
        if isinstance(_live, bytearray) and len(_live) < size:
            _live.extend(b"\x00" * (size - len(_live)))
        cell[0] = old
        return 0
    new_addr = _HEAP_NEXT[0]
    _HEAP_NEXT[0] += (int(size) + 0xF) & ~0xF
    _HEAP_SIZES[new_addr] = size
    _live = _HEAP_LIVE.pop(old, None)
    if isinstance(_live, bytearray):
        if len(_live) < size:
            _live.extend(b"\x00" * (size - len(_live)))
        _HEAP_LIVE[new_addr] = _live
    if mem is not None:
        n = min(size, old_size)
        for i in range(n):
            mem[(new_addr + i) & 0xFFFFFFFF] = mem.get((old + i) & 0xFFFFFFFF, 0) & 0xFF
    cell[0] = new_addr
    return 0


# =====================================================================
# Section: __nh_malloc.py (moved verbatim; original docstring below)
# =====================================================================

"""__nh_malloc — CRT new-handler-aware allocation wrapper
(Pansym98.exe @ 0x46e1c5).

Native range: 0x46e1c5 .. 0x46e1f1 (exclusive end) — 44 addresses,
8 basic blocks (Ghidra 12.2).
Native signature: void *__cdecl __nh_malloc(size_t _Size, int _NhFlag).
Frame: none (register-free body; plain RET paths).
Globals touched: none.
Calls: 0x46e1f1 (heap allocation primitive; other slice),
0x4715e2 (new-handler call; other slice).
Caller: 0x46e1b3 (_malloc).

Literal behaviour (CRT __nh_malloc): while _Size < 0xffffffe1 (unsigned
guard, CMP -0x20 / JA in the asm), try heap_alloc(_Size); on success
return the block; when _NhFlag == 0 give up with 0; otherwise call the
new handler (_Size) and retry while it returns nonzero.  Sizes >=
0xffffffe1 fail immediately with 0.

Translation notes:
- Both callees live in other slices and are imported lazily under
  meaningful local aliases (stems not yet polished).
"""


def __nh_malloc(_Size: int, _NhFlag: int) -> int:
    """Mirror of 0x46e1c5..0x46e1f0 (see docstring).

    _Size: u32 size; _NhFlag: nonzero enables the new-handler retry loop.
    Returns the native arena block address or 0.
    """
    from pansym.native.crt_malloc_core import FUN_0046e1f1 as heap_alloc        # 0x46e1f1
    from pansym.native.crt_call_new_handler import FUN_004715e2 as call_new_handler  # 0x4715e2
    from pansym.native.heap import process_mem                            # shared SBH flat-memory model

    _Size &= 0xFFFFFFFF
    # 0x46e1c5-0x46e1cb: CMP [ESP+4],-0x20; JA -> return 0
    if _Size < 0xFFFFFFE1:
        while True:
            # 0x46e1cc-0x46e1d6: pvVar1 = heap_alloc(_Size)
            pvVar1 = heap_alloc(_Size, process_mem)
            if pvVar1 != 0:
                return pvVar1
            # 0x46e1d8-0x46e1dd: CMP [ESP+8],EAX(0); JZ -> return 0
            if _NhFlag == 0:
                return 0
            # 0x46e1df-0x46e1e9: iVar2 = call_new_handler(_Size)
            iVar2 = call_new_handler(_Size)
            # 0x46e1ea-0x46e1ed: TEST EAX,EAX; JNZ -> retry loop head
            if iVar2 == 0:
                break
    return 0


# =====================================================================
# Section: _malloc.py (moved verbatim; original docstring below)
# =====================================================================

"""_malloc — CRT malloc forwarder (Pansym98.exe @ 0x46e1b3).

Native range: 0x46e1b3 .. 0x46e1c5 (exclusive end) — 18 addresses,
2 basic blocks (Ghidra 12.2).
Native signature: void *__cdecl _malloc(size_t _Size).
Frame: none (plain PUSH/POP around the inner call).
Globals touched: 0x6078d4 (nh_malloc_new_handler_flag; the __nh_malloc
_NhFlag global, PE image value 0, runtime-updated by the CRT).
Calls: __nh_malloc (0x46e1c5; this slice).
Callers: 0x471880, 0x459990, 0x462270, 0x476390, 0x474e53, 0x4703da,
0x47171b, 0x474823, 0x477038, 0x4741c0, 0x4700d4, 0x471a5f, 0x46fdc2,
0x47018d, 0x462f40, 0x47050c.

Literal behaviour: plain CRT _malloc forwarder:
__nh_malloc(_Size, nh_malloc_new_handler_flag).  Per the 0x46e1f1
heap-arena contract, the result is a NATIVE ARENA ADDRESS (an integer
valid in the shared address space), so callers may store it into
mem-based structures verbatim.
"""

from pansym.native.heap import __nh_malloc        # native 0x46e1c5 (this slice)

# 0x6078d4 — the __nh_malloc _NhFlag global (PE image initial value 0,
# runtime-updated CRT global); kept as an assignable module cell.
nh_malloc_new_handler_flag: int = 0


def _malloc(_Size: int) -> int:
    """Mirror of 0x46e1b3..0x46e1c4 (see docstring).

    _Size: u32 size.  Returns the native arena block address or 0.
    """
    # 0x46e1b3-0x46e1bd: PUSH [0x6078d4]; PUSH [ESP+8]; CALL 0x46e1c5
    return __nh_malloc(_Size & 0xFFFFFFFF, nh_malloc_new_handler_flag)


# =====================================================================
# Section: FUN_00459990.py (moved verbatim; original docstring below)
# =====================================================================

"""heap_block_allocate (FUN_00459990) — CRT heap-allocation wrapper
(Pansym98.exe): param_1 is the byte count; param_2 is pushed by callers
but never read by the native (the listing only loads [EBP+0x8] and
[EBP+0x10]); param_3 is a one-element out-cell receiving the new block
cursor ("PTR", bytearray(size), 0) per the allocator convention of
unit_control_block_create (0x458f20), or 0.  Size 0 short-circuits to
*param_3 = 0, return 0 (no call).  Otherwise _malloc(param_1) (CRT
malloc, native 0x46e1b3) supplies the block; the status is the native
NEG/SBB/AND idiom: 0 on success (non-null), 0xc0000029 on failure
(null), with the addition performed in 32 bits (0x3fffffd7 + 0xc0000029
wraps to 0).

Native address range: 0x459990 .. 0x4599c5 (exclusive end), 53 addresses,
4 basic blocks (Ghidra 12.2).
Native signature:  int FUN_00459990(size_t param_1,undefined4 param_2,
                    undefined4 *param_3)   [cdecl]
Frame:             PUSH EBP; MOV EBP,ESP
Globals touched:   none
Calls:             _malloc (0x46e1b3, CRT malloc)
Callers:           0x44b660, 0x45cf00, 0x452960, 0x446c90, 0x456d50,
                   0x447ba0, 0x44ae80, 0x45dc00, 0x4466a0, 0x44a400,
                   0x44cde0, 0x458f20, 0x447d50, 0x456be0, 0x4609c0,
                   0x4467f0, 0x4495b0, 0x455780, 0x4455e0

Translation notes (facts preserved from the literal translation):
- Heap-allocation wrapper.  param_1 is the byte count; param_2 is pushed
  by callers but never read by the native; param_3 is a one-element
  out-cell receiving the new block (or 0).  Size 0 short-circuits to
  *param_3 = 0, return 0 (no call).  Otherwise _malloc(param_1) supplies
  the block; the status is the native NEG/SBB/AND idiom: 0 on success
  (non-null), 0xc0000029 on failure (null), with the addition performed
  in 32 bits (0x3fffffd7 + 0xc0000029 wraps to 0).
- The allocation result follows the ("PTR", bytearray(size), 0) cursor
  convention used by the already-translated callers
  (unit_control_block_create): the CRT int arena address returned by
  _malloc serves as the success/failure oracle (its bump-arena side
  effect is preserved), and the out-cell receives a fresh
  ("PTR", bytearray(size), 0) cursor.  UNRESOLVED: the native block
  address itself is not projected into the cursor; cross-module
  address-identity consumers must reconcile via the FUN_0046e1f1 heap
  arena contract.
- _malloc lives in the range-shared helper _malloc.py (native 0x46e1b3,
  CRT malloc forwarder) and is imported lazily so this module stays
  importable out of order.
"""


def _i32(x: int) -> int:
    """Wrap to signed 32-bit, modelling x86 32-bit register arithmetic."""
    x &= 0xFFFFFFFF
    return x - 0x100000000 if x & 0x80000000 else x


def heap_block_allocate(size: int, param_2: int, out_cell: list) -> int:
    """Mirror of 0x459990..0x4599c4 (see docstring).

    out_cell: one-element out list.  Returns 0 or 0xc0000029.
    """
    from pansym.native.heap import _malloc  # native 0x46e1b3 (CRT malloc; range-shared helper)

    if size == 0:
        out_cell[0] = 0
        return 0
    block_addr = _malloc(size)  # native arena address; success oracle
    if block_addr != 0:
        out_cell[0] = ("PTR", bytearray(size), 0)  # allocator cursor convention
    else:
        out_cell[0] = 0
    # native NEG EAX; SBB EAX,EAX; AND EAX,0x3fffffd7; ADD EAX,0xc0000029
    return _i32((-(1 if block_addr != 0 else 0) & 0x3FFFFFD7) + 0xC0000029)


# Backward-compatible native aliases.
FUN_00459990 = heap_block_allocate


# =====================================================================
# Section: FUN_004599d0.py (moved verbatim; original docstring below)
# =====================================================================

"""heap_block_reallocate (FUN_004599d0) — CRT heap-reallocation wrapper
(Pansym98.exe): iVar1 = crt_realloc(*param_2, param_1) (CRT realloc
semantics: old block cursor, new byte count).  Null result -> return
0xc0000029 leaving *param_2 untouched; otherwise *param_2 receives the
new block cursor and the status is 0.

Native address range: 0x4599d0 .. 0x4599f9 (exclusive end), 41 addresses,
4 basic blocks (Ghidra 12.2).
Native signature:  undefined4 FUN_004599d0(undefined4 param_1,int *param_2)
                    [cdecl]
Frame:             PUSH EBP; MOV EBP,ESP; PUSH ESI
Globals touched:   none
Calls:             crt_realloc (0x46fdc2, CRT realloc)
Callers:           0x447d50, 0x4565c0, 0x45b710, 0x45d200

Translation notes (facts preserved from the literal translation):
- Heap-reallocation wrapper: crt_realloc(*param_2, param_1).  Null result
  -> return 0xc0000029 leaving *param_2 untouched; otherwise *param_2
  receives the new block cursor and the status is 0.
- UNRESOLVED: the raw FUN_0046fdc2 translation models CRT realloc over
  integer arena addresses (block-header read at ptr-4), while this
  wrapper passes/stores ("PTR", bytearray, off) cursors per the
  heap_block_allocate convention; the pointer representation must be
  reconciled when FUN_0046fdc2's slice is polished.
- crt_realloc is owned by another slice and is imported lazily so this
  module stays importable out of order.
"""


def heap_block_reallocate(size: int, cursor_cell: list, mem=None) -> int:
    """Mirror of 0x4599d0..0x4599f8 (see docstring).

    cursor_cell: one-element cell holding the old block cursor.  Returns
    0 or 0xc0000029.  mem: optional raw-memory arena for the bump-heap
    realloc path (block contents copy).
    """
    from pansym.native.heap import heap_realloc_addr
    bumped = heap_realloc_addr(size, cursor_cell, mem)
    if bumped is not None:
        return bumped
    from pansym.native.crt_realloc import FUN_0046fdc2 as crt_realloc  # native 0x46fdc2 (CRT realloc; other slice)

    new_cursor = crt_realloc(cursor_cell[0], size)
    if new_cursor == 0:
        return 0xC0000029
    cursor_cell[0] = new_cursor
    return 0


# Backward-compatible native aliases.
FUN_004599d0 = heap_block_reallocate


