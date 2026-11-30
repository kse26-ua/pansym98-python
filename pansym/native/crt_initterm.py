"""crt_initterm — readable translation of Pansym98.exe code at 0x46e30f
(CRT function-pointer table runner, __initterm-style).

Native address range: 0x46e30f .. 0x46e329 (exclusive end), 26 addresses,
6 basic blocks (Ghidra 12.2).
Native signature:  void FUN_0046e30f(undefined4 *param_1, undefined4 *param_2)
                   [cdecl, plain RET]
Callers:          crt_thread_init (FUN_0046e227, 0x46e227, this slice),
                  crt_exit_common (FUN_0046e276, 0x46e276, this slice)
Callees:          none directly — indirect calls through the *param_1 dwords

Semantics:
- Runs a native dword function-pointer table from `start` (inclusive) up
  to `end` (exclusive), calling every non-NULL pointer.  The loop
  condition is an UNSIGNED pointer compare (asm JNC 0x46e327 at
  0x46e318: exit when start >= end); the cursor advances by 4 per
  iteration.

Translation notes:
- Table CONTENTS are UNRESOLVED (data not part of the code export).
  Dereferencing is modelled through the byte-addressable mapping `mem`
  (address -> byte) and an injectable code-pointer registry _CODE_PTRS
  (address -> callable); a pointer with no registry entry raises (no
  semantics are inferred).
- mem is an optional trailing argument (the native callee takes exactly
  two); callers without a memory model pass None, in which case even the
  first table read raises the UNRESOLVED error below.  An empty range
  (start >= end) is a plain no-op, exactly as in the asm (JNC exit
  before any dereference).


Moved from the flat ``port_sync/FUN_0046e30f.py`` to
``pansym/native/crt_initterm.py`` (deep-refactor step 29g,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_0046e30f.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations

U32 = 0xFFFFFFFF

# Code-pointer registry for the data-section tables this routine walks
# (e.g. 0x47e000..0x47e018).  Filled by harnesses; contents UNRESOLVED.
_CODE_PTRS = {}


def _r32(mem, addr: int) -> int:
    """Read a little-endian dword from the byte-addressable mapping `mem`,
    modelling `MOV EAX, [addr]`."""
    if mem is None:
        raise ValueError(
            "UNRESOLVED: crt_initterm needs `mem` to read the code-pointer "
            "table at 0x%x (data section not part of the code export)"
            % (addr & U32,))
    addr &= U32
    return ((mem[addr] | (mem[addr + 1] << 8) |
             (mem[addr + 2] << 16) | (mem[addr + 3] << 24)) & U32)


def _call_code_ptr(fnaddr: int) -> None:
    """Indirect CALL EAX through a data-section code pointer."""
    fn = _CODE_PTRS.get(fnaddr)
    if fn is None:
        raise NotImplementedError(
            "UNRESOLVED: indirect call through data code pointer 0x%08x "
            "(no registry entry)" % fnaddr)
    fn()


def crt_initterm(start: int, end: int, mem=None) -> None:
    """Mirror of 0x46e30f..0x46e328 (function-pointer table runner).

    start: start address (inclusive) of a dword code-pointer table.
    end:   end address (exclusive).
    mem:   byte-addressable mapping (address -> int 0..255).
    """
    # 0x46e30f-0x46e31a: PUSH ESI; MOV ESI,[ESP+0x8] (param_1);
    #                    CMP ESI,[ESP+0xc] (param_2); JNC 0x46e327
    while (start & U32) < (end & U32):      # unsigned compare (JNC exit)
        # 0x46e31d-0x46e31f: MOV EAX,[ESI]; TEST EAX,EAX; JZ 0x46e322
        fnaddr = _r32(mem, start)
        if fnaddr != 0:
            # 0x46e321: CALL EAX
            _call_code_ptr(fnaddr)
        # 0x46e322-0x46e326: ADD ESI,0x4; JMP 0x46e314
        start = (start + 4) & U32

    # 0x46e327-0x46e329: POP ESI; RET
    return


# Backward-compat alias for importers using the raw module/name
# ('from FUN_0046e30f import FUN_0046e30f').
FUN_0046e30f = crt_initterm
