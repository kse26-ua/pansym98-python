"""crt_call_new_handler — indirect new-handler callback gate
(Pansym98.exe @ 0x4715e2).

Native address range: 0x4715e2 .. 0x4715fd (exclusive end), 27 addresses,
5 basic blocks (Ghidra 12.2).
Native signature:  undefined FUN_004715e2()  [unknown]; body signature
                   undefined4 FUN_004715e2(undefined4 param_1)
Frame:             none (leaf)
Globals touched:   0x006078d8 (code pointer, read)
Calls:            indirect (*DAT_006078d8)(param_1)
Callers:          0x46fdc2 (HeapReAlloc slice), 0x46e1c5 (__nh_malloc
                   slice)

What it does (literal, preserved from the raw translation):
  If DAT_006078d8 != 0, calls it with param_1; returns 1 when the callee
  returns nonzero, else 0.  Returns 0 when the pointer is NULL.  This is
  the CRT "call the installed _PNH new handler" gate used on the
  allocation-failure path of __nh_malloc / HeapReAlloc.

Translation notes:
- The native code pointer is modelled as a module-level global holding a
  Python callable (or None); the indirect CALL EAX is the direct call of
  that callable — same convention as _call_handler placeholders elsewhere.
- Naming: VS-CRT structural identification (_callnewh shape: test global
  handler pointer, call with the request size, boolean-ize the result).
  No REA session this batch.


Moved from the flat ``port_sync/FUN_004715e2.py`` to
``pansym/native/crt_call_new_handler.py`` (deep-refactor step 29h,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_004715e2.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations

U32 = 0xFFFFFFFF

# @ 0x6078d8 — installed new-handler code pointer (model: callable/None).
new_handler_pointer = None


def crt_call_new_handler(param_1: int) -> int:
    """Mirror of 0x4715e2..0x4715fc.

    param_1: native [ESP+0x4] (the allocation request size on the
             __nh_malloc failure path).  Returns 1 or 0 per the callee
             result.
    """
    # 0x4715e2-0x4715e6: MOV EAX,[0x6078d8] ; TEST EAX,EAX ; JZ fail
    if new_handler_pointer is not None:
        # 0x4715e8-0x4715ee: PUSH [ESP+4] ; CALL EAX ; TEST EAX,EAX ; POP ECX
        iVar1 = new_handler_pointer(param_1)
        if iVar1 != 0:
            # 0x4715f2-0x4715f3: PUSH 0x1 ; POP EAX ; RET
            return 1
    # 0x4715fa-0x4715fb: XOR EAX,EAX ; RET
    return 0


# Backward-compat alias: clean importers use the raw module/name
# ('from FUN_004715e2 import FUN_004715e2' — see __nh_malloc.py).
FUN_004715e2 = crt_call_new_handler
