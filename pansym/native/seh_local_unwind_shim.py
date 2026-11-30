"""seh_local_unwind_shim — readable translation of Pansym98.exe code at
0x46fb51.

Native address range: 0x46fb51 .. 0x46fb6c (exclusive end), 27 addresses,
2 basic blocks (Ghidra 12.2).
Native signature:  undefined FUN_0046fb51()  [unknown]; Ghidra body
                   signature: void FUN_0046fb51(int param_1)
                   (MSVC SEH unwind shim: tail-calls __local_unwind2 with
                   the registration record's state)
Frame:             EBP reloaded from the registration record
Globals touched:   none
Calls:            __local_unwind2 (0x46f9de)
Callers:          - (none exported; target of unwind records)

What it does (literal):
  ECX = [ESP+8] (param_1, a registration-record pointer) ;
  EBP = [ECX] (restore the record's saved frame pointer) ;
  PUSH [ECX+0x1c] ; PUSH [ECX+0x18] ; CALL 0x46f9de (__local_unwind2) ;
  ADD ESP,8 ; POP EBP ; RET 0x4.
  Pseudocode renders it as
  __local_unwind2(*(undefined4 *)(param_1 + 0x18),
                  *(undefined4 *)(param_1 + 0x1c));
  — argument order per the cdecl pushes: param_2 (=[ECX+0x1c]) pushed
  first, param_1 (=[ECX+0x18]) second, matching
  __local_unwind2(reg, level) in index.json order.

Translation notes:
- mem: callable(address, size=4) -> int — flat memory reader for the
  [ECX] / [ECX+0x18] / [ECX+0x1c] dereferences (UNRESOLVED global-address
  model; caller supplies).
- The EBP reload has no Python-visible effect; noted inline.
- __local_unwind2 itself needs (param_1, param_2, mem, call_handler);
  the same mem is forwarded.


Moved from the flat ``port_sync/FUN_0046fb51.py`` to
``pansym/native/seh_local_unwind_shim.py`` (deep-refactor step 29g,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_0046fb51.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations

U32 = 0xFFFFFFFF


def seh_local_unwind_shim(param_1: int, mem, call_handler=None) -> None:
    """Mirror of 0x46fb51..0x46fb6b.

    param_1: registration-record pointer (native [ESP+0x8]).
    mem:     callable(address, size=4) -> int — memory reader.
    call_handler: forwarded to __local_unwind2 (see its module).
    """
    # 0x46fb51-0x46fb56: PUSH EBP ; MOV ECX,[ESP+0x8]
    ecx = param_1 & U32
    # 0x46fb59-0x46fb59: MOV EBP,[ECX]
    ebp = mem(ecx)                           # EBP reload: no Python effect
    # 0x46fb5c-0x46fb63: MOV EAX,[ECX+0x1c] ; PUSH EAX ; MOV EAX,[ECX+0x18]
    #                    ; PUSH EAX ; CALL 0x46f9de
    arg_level = mem((ecx + 0x1C) & U32)
    arg_reg = mem((ecx + 0x18) & U32)
    from pansym.native.crt_local_unwind2 import __local_unwind2   # native 0x46f9de
    if call_handler is None:
        __local_unwind2(arg_reg, arg_level, mem)
    else:
        __local_unwind2(arg_reg, arg_level, mem, call_handler)
    # 0x46fb68-0x46fb6b: ADD ESP,0x8 ; POP EBP ; RET 0x4
    return
