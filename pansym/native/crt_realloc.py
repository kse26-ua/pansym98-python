"""crt_realloc — readable translation of Pansym98.exe code at 0x46fdc2
(MSVCRT _realloc-style heap reallocator).

Native address range: 0x46fdc2 .. 0x46fee2 (exclusive end), 288 addresses,
42 basic blocks (Ghidra 12.2).
Native signature:  void *FUN_0046fdc2(LPVOID param_1, uint param_2)
                   [cdecl]
Frame:            PUSH EBX/EBP/ESI/EDI
Globals touched:  DAT_026c8464 (0x26c8464, process heap; image 0),
                  DAT_0048abb0 (0x48abb0, small-block threshold; PE
                  image 0x3f8), DAT_006078d4 (0x6078d4, new-handler
                  flag; image 0), IAT cells 0x47a0c8 (HeapReAlloc,
                  EXTERNAL:0x33) and 0x47a0b4 (HeapAlloc,
                  EXTERNAL:0x2e)
Calls:            _malloc (0x46e1b3; clean), FUN_0046e184 (0x46e184,
                  block free; pending raw), FUN_00470ae1 (0x470ae1,
                  small-block descriptor lookup; clean
                  sbh_region_lookup_by_addr), FUN_004712ec (0x4712ec,
                  in-place grow; clean sbh_resize_block),
                  FUN_00470e37 (0x470e37, small-block carve; clean
                  sbh_alloc_block), FUN_00470b0c (0x470b0c, small-block
                  free; clean sbh_free_block), FUN_00474ed0 (0x474ed0,
                  memcpy-like; pending raw), FUN_004715e2 (0x4715e2,
                  new handler; clean crt_call_new_handler)
Callers:          0x471880 (crt_putenv), 0x4599d0

Semantics (literal):
- CRT realloc: NULL block -> _malloc(param_2); zero size ->
  FUN_0046e184 and NULL.  Otherwise the do-while: for sizes < 0xffffffe1
  (unsigned), non-small blocks go through HeapReAlloc(process heap, 0,
  block, n); small blocks (descriptor from sbh_region_lookup_by_addr)
  try the in-place grow sbh_resize_block first, then a fresh small
  block + copy of min(param_2, *(param_1 - 4) - 1) bytes +
  sbh_free_block, and finally the HeapAlloc fallback with the same
  copy.  Failure drops to the new-handler loop crt_call_new_handler
  while DAT_006078d4 is set.
- The *(param_1 - 4) read is the CRT block-header size field:
  UNRESOLVED against the heap-arena stub (no header is materialized);
  _block_header_minus_1() is the integration hook (the FUN_0046e1f1
  arena records carve sizes and can serve it).
- HeapReAlloc/HeapAlloc are EXTERNAL stubs: HeapAlloc routes to the
  FUN_0046e1f1 arena (native addresses); HeapReAlloc is UNRESOLVED
  (arena blocks are bump-carved; a full relocate is an integration
  concern) and returns 0 (failure -> the new-handler path).

Wiring notes (this polish):
- Clean callees wired by canonical name: _malloc, sbh_region_lookup_by_addr,
  sbh_resize_block, sbh_alloc_block, sbh_free_block, crt_call_new_handler.
  sbh_* functions take the arena bytearray as a leading/trailing `mem`
  argument; this module gains an optional trailing `mem=None` that is
  passed straight through (the raw model had no mem — the small-block
  paths are the integration boundary and require the arena to be
  supplied by the caller).
- Pending raws stay deferred imports: FUN_0046e184, FUN_00474ed0,
  FUN_0046e1f1 (arena).
- HeapReAlloc is exported at module top level because clean consumer
  FUN_00471140 (sbh_alloc_new_region) imports it by that name.


Moved from the flat ``port_sync/FUN_0046fdc2.py`` to
``pansym/native/crt_realloc.py`` (deep-refactor step 29g,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_0046fdc2.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations

from pansym.native.heap import _malloc                  # native 0x46e1b3 (clean)

_CRT_HEAP_HANDLE = 0        # 0x26c8464, image-initial value
_SMALL_BLOCK_THRESHOLD = 0x3F8   # 0x48abb0, PE image value
_NEW_HANDLER_FLAG = 0       # 0x6078d4, image-initial value


def HeapReAlloc(heap, flags, ptr, size):
    """UNRESOLVED EXTERNAL: KERNEL32!HeapReAlloc ([0x47a0c8] IAT).

    The bump arena cannot relocate in place; returns 0 (failure) so
    the native fallback paths run.  Integration may upgrade this.
    Imported by clean FUN_00471140 (sbh_alloc_new_region) under this
    exact name.
    """
    return 0


def _heap_alloc(heap, flags, size):
    """HeapAlloc route into the FUN_0046e1f1 arena (deferred raw)."""
    from pansym.native.crt_malloc_core import HeapAlloc as _arena_HeapAlloc  # deferred raw
    return _arena_HeapAlloc(heap, flags, size)


def _block_header_minus_1(ptr):
    """UNRESOLVED: the CRT block-header dword at ptr-4, minus 1.

    Native small/arena blocks carry a size field just before the user
    pointer; the FUN_0046e1f1 arena records carve sizes in
    _heap_block_sizes and serves this read.
    """
    import pansym.native.crt_malloc_core as H                  # deferred raw arena module
    size = H.heap_arena_block_size(ptr)
    if size is None:
        raise AssertionError(
            "UNRESOLVED: no block header recorded for native address "
            "0x%x" % ptr)
    return (size - 1) & 0xFFFFFFFF


def crt_realloc(param_1: int, param_2: int, mem=None):
    """Mirror of 0x46fdc2..0x46fee1 (see docstring)."""
    from pansym.native.sbh_region_lookup_by_addr import sbh_region_lookup_by_addr  # 0x470ae1 (clean)
    from pansym.native.sbh_free_block import sbh_free_block             # 0x470b0c (clean)
    from pansym.native.sbh_alloc_block import sbh_alloc_block            # 0x470e37 (clean)
    from pansym.native.sbh_resize_block import sbh_resize_block           # 0x4712ec (clean)
    from pansym.native.crt_call_new_handler import crt_call_new_handler       # 0x4715e2 (clean)
    from pansym.native.crt_memmove import FUN_00474ed0   # native 0x474ed0 (pending raw)

    param_1 = param_1 & 0xFFFFFFFF
    param_2 = param_2 & 0xFFFFFFFF
    # 0x46fdc8-0x46fdd6: NULL block -> plain _malloc
    if param_1 == 0:
        return _malloc(param_2)
    # 0x46fddd-0x46fde6: zero size -> free, NULL
    if param_2 == 0:
        from pansym.native.crt_free import FUN_0046e184   # native 0x46e184 (pending raw)
        FUN_0046e184(param_1)
        return 0

    # 0x46fdec-0x46fed6: the realloc do-while
    while True:
        if param_2 < 0xFFFFFFE1:
            descriptor = sbh_region_lookup_by_addr(param_1)
            if descriptor == 0:
                # not a small block: HeapReAlloc
                if param_2 == 0:
                    param_2 = 1
                param_2 = (param_2 + 0xF) & 0xFFFFFFF0
                new_block = HeapReAlloc(_CRT_HEAP_HANDLE, 0, param_1,
                                        param_2)
            else:
                if param_2 <= _SMALL_BLOCK_THRESHOLD:
                    resized = sbh_resize_block(mem, descriptor, param_1,
                                               param_2)
                    if resized == 0:
                        new_block = sbh_alloc_block(param_2, mem)
                        if new_block != 0:
                            copy_len = _block_header_minus_1(param_1)
                            if param_2 <= copy_len:
                                copy_len = param_2
                            FUN_00474ed0(new_block, param_1, copy_len)
                            sbh_free_block(descriptor, param_1, mem)
                    else:
                        new_block = param_1
                    if new_block != 0:
                        return new_block
                # LAB_0046fe5b: the HeapAlloc fallback
                if param_2 == 0:
                    param_2 = 1
                param_2 = (param_2 + 0xF) & 0xFFFFFFF0
                new_block = _heap_alloc(_CRT_HEAP_HANDLE, 0, param_2)
                if new_block != 0:
                    copy_len = _block_header_minus_1(param_1)
                    if param_2 <= copy_len:
                        copy_len = param_2
                    FUN_00474ed0(new_block, param_1, copy_len)
                    sbh_free_block(descriptor, param_1, mem)
            if new_block != 0:
                return new_block
        # LAB_0046febe: new-handler retry
        if _NEW_HANDLER_FLAG == 0:
            return 0
        retry = crt_call_new_handler(param_2)
        if retry != 0:
            continue
        break
    return 0


# Backward-compat alias for importers using the raw module/name
# ('from FUN_0046fdc2 import FUN_0046fdc2' — clean consumer FUN_00471880).
FUN_0046fdc2 = crt_realloc
