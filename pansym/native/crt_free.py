"""crt_free — readable translation of Pansym98.exe code at 0x46e184
(CRT free dispatch: small-block-heap lookup, sbh free, else HeapFree).

Native address range: 0x46e184 .. 0x46e1b3 (exclusive end), 47 addresses,
7 basic blocks (Ghidra 12.2).
Native signature:  void FUN_0046e184(LPVOID param_1)   [cdecl]
Frame:            PUSH ESI; POP ESI; RET
Globals touched:  DAT_026c8464 (0x26c8464, process heap handle global;
                  image value 0), IAT cell 0x47a0b0 (image value =
                  KERNEL32!HeapFree, EXTERNAL:0x2d)
Calls:            sbh_region_lookup_by_addr (FUN_00470ae1, 0x470ae1,
                  clean), sbh_free_block (FUN_00470b0c, 0x470b0c, clean),
                  HeapFree via [0x47a0b0] (EXTERNAL:0x2d)
Callers:          0x471880, 0x459a00, 0x462270, 0x4700d4, 0x474e28,
                  0x46fdc2 (crt_realloc), 0x4703da, 0x462f40, 0x46fd39

Semantics:
- CRT free dispatch: if sbh_region_lookup_by_addr(param_1) returns nonzero
  (the block lies in a small-block-heap region), hand the block to
  sbh_free_block(region_descriptor, param_1); otherwise
  HeapFree(process_heap, 0, param_1).  param_1 == 0 is a no-op.

Translation notes:
- ARGUMENT COUNT (asm-evidenced): the sbh_free_block call site pushes TWO
  dwords (PUSH ESI = param_1 first, PUSH EAX = descriptor second) and
  cleans both with two POP ECX after the CALL — i.e.
  sbh_free_block(descriptor, param_1), cdecl.  The Ghidra pseudocode
  renders it as a one-argument call; the disassembly is authoritative.
  The clean callee (sbh_free_block) takes an optional trailing `mem`
  (flat byte model of the heap structures); it is left None here, exactly
  as the raw slice wired it — without `mem` the sbh path raises its
  UNRESOLVED error, matching the raw model.
- HeapFree is an EXTERNAL: modelled as a module-local stub
  (_KERNEL32_RESULT convention).  _CRT_HEAP_HANDLE is a runtime global
  (process heap handle); the module value below is the PE image initial.
- sbh_region_lookup_by_addr / sbh_free_block are clean: imported by their
  canonical names.


Moved from the flat ``port_sync/FUN_0046e184.py`` to
``pansym/native/crt_free.py`` (deep-refactor step 29g,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_0046e184.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations

_CRT_HEAP_HANDLE = 0         # 0x26c8464, image-initial value (runtime heap)

_KERNEL32_RESULT = {
    "HeapFree": 1,
}


def HeapFree(heap: int, flags: int, ptr: int) -> int:
    """UNRESOLVED EXTERNAL: KERNEL32!HeapFree ([0x47a0b0] IAT).  Stub."""
    return _KERNEL32_RESULT["HeapFree"]


def crt_free(param_1) -> None:
    """Mirror of 0x46e184..0x46e1b2 (see docstring).

    param_1: native block address (0 is a no-op).  ("PTR", backing, off)
    cursors and unknown synthetic addresses are no-ops: the integration
    arena owns that storage, not the small-block heap.
    """
    from pansym.native.sbh_region_lookup_by_addr import sbh_region_lookup_by_addr  # 0x470ae1 (clean)
    from pansym.native.sbh_free_block import sbh_free_block            # 0x470b0c (clean)

    if isinstance(param_1, tuple):
        return None
    if not isinstance(param_1, int):
        return None
    # 0x46e184-0x46e18b: TEST ESI,ESI; JZ -> return
    if param_1 != 0:
        # synthetic integration-arena allocations are not sbh blocks
        if 0x20000000 <= (param_1 & 0xFFFFFFFF) < 0x30000000:
            return None
        # 0x46e18c-0x46e193: CALL 0x470ae1 (cdecl, 1 arg)
        descriptor = sbh_region_lookup_by_addr(param_1)
        # 0x46e195-0x46e19f: TEST EAX,EAX; JZ -> HeapFree path
        # (clean lookup returns index+1, or None for the native NULL —
        #  None is falsy, so the truth test mirrors TEST EAX,EAX)
        if descriptor:
            # 0x46e197-0x46e19f: PUSH ESI; PUSH EAX; CALL 0x470b0c;
            #                   POP ECX; POP ECX (two cdecl args)
            sbh_free_block(descriptor, param_1)
            return
        # 0x46e1a3-0x46e1ae: HeapFree(DAT_026c8464, 0, param_1) via IAT
        HeapFree(_CRT_HEAP_HANDLE, 0, param_1)
    # 0x46e1b1: POP ESI; RET
    return


# Backward-compat alias for importers using the raw module/name
# ('from FUN_0046e184 import FUN_0046e184').
FUN_0046e184 = crt_free
