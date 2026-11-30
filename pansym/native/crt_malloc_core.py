"""crt_malloc_core — readable translation of Pansym98.exe code at
0x46e1f1 (CRT allocation primitive: small-block heap, else HeapAlloc).

Native address range: 0x46e1f1 .. 0x46e227 (exclusive end), 54 addresses,
7 basic blocks (Ghidra 12.2).
Native signature:  void *FUN_0046e1f1(uint param_1)   [cdecl]
Frame:            PUSH ESI; POP ESI; RET
Globals touched:  DAT_0048abb0 (0x48abb0, small-block-heap size
                  threshold; PE image value 0x3f8), DAT_026c8464
                  (0x26c8464, process heap handle global; image value 0),
                  IAT cell 0x47a0b4 (KERNEL32!HeapAlloc, EXTERNAL:0x2e)
Calls:            sbh_alloc_block (FUN_00470e37, 0x470e37, clean),
                  HeapAlloc via [0x47a0b4] (EXTERNAL:0x2e)
Caller:           0x46e1c5 (__nh_malloc; clean helper)

Semantics:
- CRT allocation primitive: sizes <= the small-block threshold (0x3f8 per
  the PE image) first go through the small-block heap sbh_alloc_block; on
  success (nonzero) that block is returned.  Otherwise (size > threshold,
  or small-block carve returned 0) the size is normalized (0 -> 1, then
  (size + 0xf) & 0xfffffff0) and passed to
  HeapAlloc(process_heap, 0, n).

Translation notes:
- HEAP ARENA CONTRACT (kept verbatim from the raw slice): HeapAlloc is an
  EXTERNAL and is modelled here as a module-local bump allocator whose
  returned values are NATIVE ARENA ADDRESSES, so every mem-based block
  pointer project-wide stays a valid integer address.  The arena occupies
  [0x28000000, 0x2C000000) as a module-level bytearray singleton (16-byte
  carve granularity, mirroring the native rounding; the arena is
  zero-initialized like fresh pages).  The integration layer either maps
  the same range inside its `mem` or syncs via heap_arena_bytes() /
  heap_arena_base().  UNRESOLVED: native HeapAlloc failure semantics (our
  stub returns 0 when exhausted).
- The arena module state (heap_arena_block_size / heap_arena_base /
  heap_arena_bytes / HeapAlloc) is imported by clean crt_realloc
  (FUN_0046fdc2) — the names are part of the cross-module contract and
  are kept verbatim.
- sbh_alloc_block takes an optional trailing `mem` (flat byte model of
  the small-block heap structures); it is forwarded from our own optional
  trailing `mem`, left None by callers without a memory model (the sbh
  path then raises its UNRESOLVED error, matching the clean callee).


Moved from the flat ``port_sync/FUN_0046e1f1.py`` to
``pansym/native/crt_malloc_core.py`` (deep-refactor step 29g,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_0046e1f1.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations

_SMALL_BLOCK_THRESHOLD = 0x3F8   # 0x48abb0, PE image value
_CRT_HEAP_HANDLE = 0             # 0x26c8464, image-initial value (runtime heap)

# Heap arena (see docstring): [0x28000000, 0x2C000000), 64 MiB.
_HEAP_ARENA_BASE = 0x28000000
_HEAP_ARENA_SIZE = 0x04000000
_HEAP_MEM = bytearray(_HEAP_ARENA_SIZE)
_heap_bump = 0
# Carve-size registry (serves the CRT block-header read at ptr-4 used by
# realloc/realloc-style callers).
_HEAP_BLOCK_SIZES = {}


def heap_arena_block_size(addr: int):
    """The recorded carve size of an arena block, or None if unknown."""
    return _HEAP_BLOCK_SIZES.get(addr)


def heap_arena_base() -> int:
    """Native base address of the heap arena (integration contract)."""
    return _HEAP_ARENA_BASE


def heap_arena_bytes() -> bytearray:
    """The arena storage (index 0 == native _HEAP_ARENA_BASE)."""
    return _HEAP_MEM


def HeapAlloc(heap: int, flags: int, size: int) -> int:
    """UNRESOLVED EXTERNAL: KERNEL32!HeapAlloc ([0x47a0b4] IAT).

    Bump-arena stub: carves `size` bytes (already 16-rounded by the
    caller) at the arena cursor and returns the native arena address,
    or 0 when the arena is exhausted.
    """
    global _heap_bump
    size &= 0xFFFFFFFF
    if _heap_bump + size > _HEAP_ARENA_SIZE:
        return 0
    addr = _HEAP_ARENA_BASE + _heap_bump
    _heap_bump += size
    _HEAP_BLOCK_SIZES[addr] = size
    return addr


def crt_malloc_core(param_1: int, mem=None) -> int:
    """Mirror of 0x46e1f1..0x46e226 (see docstring).

    param_1: requested size (u32).  Returns the native block address
    (small-block heap or arena) or 0.  mem: optional flat byte model for
    the small-block heap structures (forwarded to sbh_alloc_block).
    """
    from pansym.native.sbh_alloc_block import sbh_alloc_block            # native 0x470e37 (clean)

    # 0x46e1f5-0x46e1fd: CMP ESI,DAT_0048abb0; JA -> skip small-block try
    if (param_1 & 0xFFFFFFFF) <= _SMALL_BLOCK_THRESHOLD:
        small_block = sbh_alloc_block(param_1, mem)
        # 0x46e203-0x46e207: TEST EAX,EAX; JNZ -> return the small block
        if small_block != 0:
            return small_block
    # 0x46e209-0x46e20c: TEST ESI,ESI; JNZ -> keep size; else size = 1
    if param_1 == 0:
        param_1 = 1                          # native PUSH 1 / POP ESI
    # 0x46e210-0x46e212: ADD ESI,0xf; AND ESI,0xfffffff0 (16-round up)
    param_1 = (param_1 + 0xF) & 0xFFFFFFF0
    # 0x46e218-0x46e222: HeapAlloc(DAT_026c8464, 0, param_1) via IAT
    return HeapAlloc(_CRT_HEAP_HANDLE, 0, param_1)


# Backward-compat alias for importers using the raw module/name
# ('from FUN_0046e1f1 import FUN_0046e1f1').
FUN_0046e1f1 = crt_malloc_core
