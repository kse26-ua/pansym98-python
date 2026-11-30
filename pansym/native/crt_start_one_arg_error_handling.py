"""crt_start_one_arg_error_handling (__startOneArgErrorHandling) — CRT one-argument math error dispatcher
(Pansym98.exe @ 0x472c47; Ghidra "Library Function - Single Match",
Visual Studio CRT).

Native range: 0x472c47 .. 0x472c83 (exclusive end) — 60 addresses,
5 basic blocks (Ghidra 12.2).
Native signature: undefined __startOneArgErrorHandling() [unknown];
body signature float10 __fastcall __startOneArgErrorHandling(
    undefined4 param_1, undefined4 param_2, undefined2 param_3,
    undefined4 param_4, undefined4 param_5, undefined4 param_6)
[__fastcall: param_1=ECX, param_2=EDX; param_3..param_6 are the stack
dwords at EBP+8..EBP+0x14].
Frame: PUSH EBP; MOV EBP,ESP; ADD ESP,-0x20.
Globals touched: none.
Calls: 0x476a70 (matherr-style report/dispatch; other slice).
Callers: 0x472b4b (__math_exit), 0x46f31d, 0x46eded, 0x46ef5d,
0x46f0fd, 0x46f3ed, 0x46ed3d, 0x472b89, 0x46ee9d, 0x46f1cd,
0x46f02d.

What it does (literal):
  [EBP-0x20] = EAX            (the matherr type code, e.g. 8 from
                              __math_exit; the first dword of the 8-byte
                              local_24 buffer the report body receives)
  FSTP double [EBP-8]         (local_c = in_ST0, spilled for the reload)
  [EBP-0x1c] = ECX            (param_1)
  [EBP-0x18] = [EBP+0x10]     (param_5)
  [EBP-0x14] = [EBP+0x14]     (param_6)
  LEA EAX,[EBP+8] ; LEA ECX,[EBP-0x20] ; PUSH EAX ; PUSH ECX ; PUSH EDX
  CALL 0x476a70               — report_body(EDX, &local_24, &param_3)
  ADD ESP,0xc
  FLD double [EBP-8]          (reload local_c into ST0)
  CMP word [EBP+8],0x27f ; JZ done
  FLDCW word [EBP+8]          (no Python effect per slice convention)
  done: LEAVE ; RET

Translation notes:
- FUN_00472c30 (0x472c30) tail-JMPs into this body at 0x472c50 right
  after its own prologue; the shared continuation is factored out as
  `_tail_0x472c50()` below and used by both modules.
- The report body's Python model takes (param_1:int, param_2:_I32Buf,
  param_3:_U16); &local_24 is an _I32Buf whose dword 0 is the EAX type
  code, and &param_3 is a _U16 slot over the caller's param_3 word.
  The native code reads stack locals beyond the 8-byte local_24 buffer
  (uninitialized); the body's own translation models those reads as 0,
  which the default _I32Buf provides.
- The FSTP/FLD round trip of ST0 through local_c is exact in binary64.
- Deferred caller models invoke `FUN_00472C47(edx, ecx)` (native EDX
  first) and also use the `__startOneArgErrorHandling` alias; both
  spellings are exported.  Stack params param_3..param_6 are passed via
  `stack6` (a 4-tuple is accepted; missing entries default to 0).


Moved from the flat ``port_sync/__startOneArgErrorHandling.py`` to
``pansym/native/crt_start_one_arg_error_handling.py`` (deep-refactor step 23b,
docs/refactor/ARCHITECTURE.md); the flat module ``__startOneArgErrorHandling.py``
is now a module-alias transition shim resolving to this
module object."""

U32: int = 0xFFFFFFFF


def _tail_0x472c50(edx: int = 0, ecx: int = 0, frame: dict | None = None,
                   st0: float = 0.0, param5: int = 0, param6: int = 0,
                   param3: int = 0) -> float:
    """Shared continuation at 0x472c50 (reached in-line from
    __startOneArgErrorHandling and via JMP from FUN_00472c30).

    frame: dict holding this activation's EBP-relative locals; key -0x20
           must already hold the EAX type code stored by the prologue.
    st0:   x87 ST0 at entry to the tail (binary64 model).
    Returns: ST0 after the reload (the spilled local_c), i.e. the
             float10 result the native body leaves on the x87.
    """
    if frame is None:
        frame = {}
    from pansym.native.fp_exception_dispatch import FUN_00476a70 as matherr_report_dispatch, \
        _I32Buf, _U16                                        # 0x476a70

    # 0x472c50-0x472c55: FSTP double ptr [EBP + -0x8]
    local_c = float(st0)
    # 0x472c58-0x472c5b: MOV dword ptr [EBP + -0x1c],ECX
    frame[-0x1C] = ecx & U32
    # 0x472c5e-0x472c61: MOV EAX,dword ptr [EBP + 0x10]
    # 0x472c64-0x472c67: MOV dword ptr [EBP + -0x18],EAX
    frame[-0x18] = param5 & U32
    # 0x472c6a-0x472c6d: MOV ECX,dword ptr [EBP + 0x14]
    # 0x472c70-0x472c73: MOV dword ptr [EBP + -0x14],ECX
    frame[-0x14] = param6 & U32
    # 0x472c76-0x472c7b: LEA EAX,[EBP + 0x8] ; LEA ECX,[EBP + -0x20]
    # 0x472c7e-0x472c83: PUSH EAX ; PUSH ECX ; PUSH EDX
    # 0x472c84-0x472c89: CALL 0x476a70   (cdecl: report body(EDX,
    #                                          &local_24, &param_3))
    buf = _I32Buf(7)
    buf.a[0] = frame.get(-0x20, 0) & U32
    cw_slot = _U16(param3 & 0xFFFF)
    matherr_report_dispatch(edx & U32, buf, cw_slot)
    # 0x472c8e-0x472c93: ADD ESP,0xc
    # 0x472c96-0x472c99: FLD double ptr [EBP + -0x8]
    result = local_c
    # 0x472c9c-0x472ca1: CMP word ptr [EBP + 0x8],0x27f ; JZ 0x472c81
    if (param3 & 0xFFFF) == 0x27F:
        # 0x472c81: LEAVE ; RET
        return result
    # 0x472ca6-0x472ca9: FLDCW word ptr [EBP + 0x8]
    #                    — no Python effect (control word not modelled)
    # 0x472cac-0x472cad: LEAVE ; RET
    return result


def FUN_00472C47(edx: int = 0, ecx: int = 0, eax: int = 0, st0: float = 0.0,
                 stack6: tuple | list | None = None) -> float:
    """Mirror of 0x472c47..0x472c82.

    edx/ecx: native EDX/ECX (param_2/param_1 per Ghidra's __fastcall
             naming); edx is forwarded as the report body's param_1.
    eax:     native EAX, the matherr type code stored at [EBP-0x20].
    st0:     x87 ST0 at entry (binary64 model).
    stack6:  native stack params (param_3, param_4, param_5, param_6);
             only param_3, param_5, param_6 are read by the body.
             Missing entries default to 0.
    Returns: the reloaded local_c (the float10 x87 result).
    """
    if stack6 is None:
        stack6 = (0, 0, 0, 0)
    s = list(stack6) + [0] * (4 - len(stack6))
    # 0x472c47-0x472c49: PUSH EBP ; MOV EBP,ESP
    # 0x472c4c-0x472c4f: ADD ESP,-0x20
    frame = {}
    # 0x472c50-0x472c55: MOV dword ptr [EBP + -0x20],EAX
    frame[-0x20] = eax & U32
    # native flow continues in-line; the FSTP is the first instruction of
    # the shared tail (see _tail_0x472c50).
    return _tail_0x472c50(edx=edx, ecx=ecx, frame=frame, st0=st0,
                          param5=s[2], param6=s[3], param3=s[0])


# Alias under the CRT name; deferred caller models import
# `from __startOneArgErrorHandling import FUN_00472C47` and call
# `__startOneArgErrorHandling(edx, ecx)`.  Both spellings denote the
# native body 0x472c47..0x472c82.
__startOneArgErrorHandling = FUN_00472C47
