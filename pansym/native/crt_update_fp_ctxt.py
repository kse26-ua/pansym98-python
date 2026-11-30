"""crt_update_fp_ctxt (__UpdateFpCtxt) — CRT FP-context update helper
(Pansym98.exe @ 0x47912d; matched to the Visual Studio 2003/2005/2008
Release CRT helper of the same name).

Native range: 0x47912d .. 0x479166 (exclusive end) — 57 addresses,
8 basic blocks (Ghidra 12.2).
Native signature: void __UpdateFpCtxt(undefined4 param_1,
undefined4 param_2, undefined4 param_3, int param_4)
[cdecl PUSH EBP frame; PUSH ESI].
Frame: PUSH EBP; MOV EBP,ESP; PUSH ESI; ...; POP ESI; POP EBP; RET.
Globals touched: none.
Calls: 0x479275 (other slice), 0x479166 (other slice).
Caller: 0x478a80.

Literal behaviour:
- FUN_00479275(param_1, param_4) runs BEFORE FUN_00479166 when
  param_4 < 0, and AFTER when param_4 > 0.  When param_4 == 0 only
  FUN_00479166 runs (both tests fail).
- All four parameters are passed through to the callees unchanged
  (FUN_00479166 receives param_1, param_2, param_3).


Moved from the flat ``port_sync/__UpdateFpCtxt.py`` to
``pansym/native/crt_update_fp_ctxt.py`` (deep-refactor step 23b,
docs/refactor/ARCHITECTURE.md); the flat module ``__UpdateFpCtxt.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations


def __UpdateFpCtxt(param_1: int, param_2: int, param_3: int,
                   param_4: int) -> None:
    """Mirror of 0x47912d..0x479165."""
    # 0x479135: MOV ESI,[EBP+0x14] (param_4); TEST ESI,ESI; JGE 0x479143
    if param_4 < 0:
        # 0x47913b-0x479140: PUSH ESI; PUSH [EBP+8]; CALL 0x479275
        from pansym.native.fpctxt_adjust_tag_field import FUN_00479275   # native 0x479275
        FUN_00479275(param_1, param_4)
    # 0x479143-0x47914c: PUSH [EBP+0x10]; PUSH [EBP+0xc]; PUSH [EBP+8];
    #                    CALL 0x479166; ADD ESP,0xc
    from pansym.native.fpctxt_store_operand import FUN_00479166       # native 0x479166
    FUN_00479166(param_1, param_2, param_3)
    # 0x47914f: TEST ESI,ESI; JLE 0x479163
    if param_4 > 0:
        # 0x479155-0x47915a: PUSH ESI; PUSH [EBP+8]; CALL 0x479275
        from pansym.native.fpctxt_adjust_tag_field import FUN_00479275
        FUN_00479275(param_1, param_4)
    # 0x479163-0x479165: POP ESI; POP EBP; RET
    return
