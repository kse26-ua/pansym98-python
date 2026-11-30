"""start_one_arg_error_handling_ext — literal Python translation of
Pansym98.exe code at 0x472c30 (the "two extra stack arg pair" variant of
__startOneArgErrorHandling).

Native address range: 0x472c30 .. 0x472c47 (exclusive end), 23 addresses,
1 basic block (Ghidra 12.2) — the block ends with JMP 0x472c50 into the
middle of __startOneArgErrorHandling's body (the shared error tail).
Native signature:  undefined FUN_00472c30()  [unknown]; Ghidra body
                   signature float10 __fastcall FUN_00472c30(
                       undefined4 param_1, undefined4 param_2,
                       undefined2 param_3 .. undefined4 param_8)
                   [__fastcall: param_1=ECX, param_2=EDX; param_3..param_8
                   are the stack dwords at EBP+8..EBP+0x1c]
Frame:            PUSH EBP; MOV EBP,ESP; ADD ESP,-0x20; then JMP 0x472c50
Globals touched:  none
Calls:            - (JMP 0x472c50 into __startOneArgErrorHandling's tail;
                   Ghidra counts no CALL)
Callers:          0x46f4b2 (crt_fpow), 0x472b89 (fp_result_rescale_dispatch;
                  the `EDX == 0x1d` branch of the error dispatch)

What it does (literal):
  [EBP-0x20] = EAX
  [EBP-0x10] = [EBP+0x18]     (param_7)
  [EBP-0xc]  = [EBP+0x1c]     (param_8)
  JMP 0x472c50                (shared tail: FSTP local_c, store ECX and
                               param_5/param_6, FUN_00476a70(EDX,
                               &local_24, &param_3), FLD local_c,
                               optional FLDCW [EBP+8])

Translation notes:
- The shared tail is factored out as _tail_0x472c50() in
  __startOneArgErrorHandling.py (owner of the 0x472c50..0x472c82 range);
  this module's EBP-frame locals are passed through the `frame` dict.
- The deferred caller models invoke FUN_00472c30(edx, ecx) with native
  EDX first; stack params param_3..param_8 arrive via `stack8`.
- Naming: CRT-internal variant of __startOneArgErrorHandling taking two
  extra stack dwords (param_7/param_8 copied into the frame before the
  shared tail); "_ext" distinguishes it from the clean 0x472c47 helper.


Moved from the flat ``port_sync/FUN_00472c30.py`` to
``pansym/native/start_one_arg_error_handling_ext.py`` (deep-refactor step 29h,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_00472c30.py``
is now a module-alias transition shim resolving to this
module object."""

U32: int = 0xFFFFFFFF


def start_one_arg_error_handling_ext(edx: int = 0, ecx: int = 0,
                                     eax: int = 0, st0: float = 0.0,
                                     stack8: tuple | list | None = None) -> float:
    """Mirror of 0x472c30..0x472c46 (+ the shared tail at 0x472c50).

    edx/ecx: native EDX/ECX (param_2/param_1 per Ghidra's
             __fastcall naming); edx is forwarded as FUN_00476a70's
             param_1 by the shared tail.
    eax:     native EAX, stored at [EBP-0x20] (dword 0 of the
             local_24 buffer the tail hands to FUN_00476a70).
    st0:     x87 ST0 at entry (binary64 model).
    stack8:  native stack params (param_3..param_8); the body
             itself reads param_7/param_8 and the shared tail reads
             param_3/param_5/param_6.  Missing entries default to 0.
    Returns: the reloaded local_c (the float10 x87 result) per
             the shared tail.
    """
    if stack8 is None:
        stack8 = (0,) * 6
    s = list(stack8) + [0] * (6 - len(stack8))
    # 0x472c30-0x472c32: PUSH EBP ; MOV EBP,ESP
    # 0x472c35-0x472c37: ADD ESP,-0x20
    frame: dict = {}
    # 0x472c3a-0x472c3f: MOV dword ptr [EBP + -0x20],EAX
    frame[-0x20] = eax & U32
    # 0x472c40-0x472c43: MOV EAX,dword ptr [EBP + 0x18]
    # 0x472c46-0x472c49: MOV dword ptr [EBP + -0x10],EAX
    frame[-0x10] = s[4] & U32          # param_7
    # 0x472c4c-0x472c4f: MOV EAX,dword ptr [EBP + 0x1c]
    # 0x472c50-0x472c53: MOV dword ptr [EBP + -0xc],EAX
    frame[-0xC] = s[5] & U32           # param_8
    # 0x472c56-0x472c58: JMP 0x472c50  (into __startOneArgErrorHandling)
    from pansym.native.crt_start_one_arg_error_handling import _tail_0x472c50
    return _tail_0x472c50(edx=edx, ecx=ecx, frame=frame, st0=st0,
                          param5=s[2], param6=s[3], param3=s[0])


# Native-name alias (registry keeps FUN_00472c30 canonical for address
# lookups; clean callers crt_fpow/crt_fpow and fp_result_rescale_dispatch
# import this spelling).
FUN_00472c30 = start_one_arg_error_handling_ext
