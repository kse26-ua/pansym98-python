"""crt_global_unwind2 (__global_unwind2) — MSVC SEH global-unwind entry (Pansym98.exe @
0x46f99c).

Native range: 0x46f99c .. 0x46f9bc (exclusive end) — 32 addresses,
2 basic blocks (Ghidra 12.2).
Native signature: undefined __global_unwind2() [unknown]; Ghidra body
signature: void __global_unwind2(PVOID param_1).
Frame: EBP frame; EBX/ESI/EDI saved.  Globals touched: -.
Calls: RtlUnwind (0x478990, IAT import).  Callers: - (none exported).

Literal behaviour: opens an EBP frame, saves EBX/ESI/EDI, then calls
RtlUnwind(TargetFrame=param_1, TargetIp=0x46f9b4, ExceptionRecord=0,
ReturnValue=0) — the MSVC global-unwind entry of an SEH filter.  The
pushed EBP before the arguments is part of the native unwind protocol
(RtlUnwind's TargetFrame convention); kept literal.

Translation notes:
- PUSH order (right-to-left stdcall): PUSH 0x0 (ReturnValue),
  PUSH 0x0 (ExceptionRecord), PUSH 0x46f9b4 (TargetIp),
  PUSH dword [EBP+0x8] (TargetFrame = param_1).
- The callee 0x478990 is RtlUnwind per index.json; import deferred.
- The second `PUSH EBP` pushes the frame pointer as the register-save
  convention requires (POP EBP after the call restores it).


Moved from the flat ``port_sync/__global_unwind2.py`` to
``pansym/native/crt_global_unwind2.py`` (deep-refactor step 23b,
docs/refactor/ARCHITECTURE.md); the flat module ``__global_unwind2.py``
is now a module-alias transition shim resolving to this
module object."""


def __global_unwind2(target_frame: int) -> None:
    """Mirror of 0x46f99c..0x46f9bb.

    target_frame: PVOID TargetFrame (native [EBP+0x8]).
    """
    # 0x46f99c-0x46f9a2: PUSH EBP ; MOV EBP,ESP ; PUSH EBX ; PUSH ESI ;
    #                    PUSH EDI
    # 0x46f9a5-0x46f9ae: PUSH EBP ; PUSH 0x0 ; PUSH 0x0 ; PUSH 0x46f9b4 ;
    #                    PUSH dword ptr [EBP + 0x8]
    exception_record = 0
    return_value = 0
    target_ip = 0x46F9B4
    # 0x46f9af-0x46f9b4: CALL 0x478990 (RtlUnwind)
    from pansym.native.crt import RtlUnwind            # native 0x478990
    RtlUnwind(target_frame, target_ip, exception_record, return_value)
    # 0x46f9b6-0x46f9bb: POP EBP ; POP EDI ; POP ESI ; POP EBX ;
    #                    MOV ESP,EBP ; POP EBP ; RET
    return
