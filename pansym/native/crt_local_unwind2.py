"""crt_local_unwind2 (__local_unwind2) — MSVC SEH local-unwind: walks the try/scope table
(Pansym98.exe @ 0x46f9de).

Native range: 0x46f9de .. 0x46fa46 (exclusive end) — 104 addresses,
8 basic blocks (Ghidra 12.2).
Native signature: undefined __local_unwind2() [unknown]; Ghidra body
signature: void __local_unwind2(int param_1, int param_2).
Frame: register saves (EBX/ESI/EDI), FS:[0] frame registration.
Globals touched: FS:[0x0] — the Windows SEH ExceptionList head (TEB
offset 0), modelled as the module global ExceptionList.
Calls: 0x46fa72 (notify hook; pushed 0x101 = _UW_TRYLEVEL_END /
END_UNWIND code per MSVC convention — exact meaning UNRESOLVED).
Caller: 0x46fb51.

Literal behaviour:
  Registers an SEH frame (PUSH EAX ; PUSH -0x2 ; PUSH 0x46f9bc ;
  PUSH FS:[0] ; MOV FS:[0],ESP), then loops over the scope table at
  [param_1+8] starting at index [param_1+0xc]:
    - iVar2 = [param_1+0xc] (current try level); stop if -1 or == param_2.
    - LEA ESI,[ESI+ESI*2] (x3); entries are 0xc bytes:
      [EBX+ESI*4]     = previous try level -> stored to [param_1+0xc]
      [EBX+ESI*4+4]   = filter/flags dword; if 0:
      [EBX+ESI*4+8]   = handler address -> CALL 0x46fa72(0x101) then
                        CALL the handler.
  Finally pops the frame: POP FS:[0] ; ADD ESP,0xc ; pops ; RET.

Translation notes:
- ExceptionList (FS:[0]) is modelled as a module-level global holding
  the frame chain head; the native linked-list nodes are modelled as a
  Python tuple record.  UNRESOLVED: other threads/frames share the real
  FS:[0].
- The pseudocode's puStack_18 = &LAB_0046f9bc is the handler address
  pushed for the frame (0x46f9bc, the unwind-resume label); kept literal.
- `local_14` in the pseudocode is the [ESP+0x8] slot holding the saved
  previous try level (MOV [ESP+0x8],ECX at 0x46fa0b); it doubles as the
  frame's -0x2 member — modelled inline.
- FUN_0046fa72 (0x46fa72) is translated in its own slice; import kept
  by canonical stem.


Moved from the flat ``port_sync/__local_unwind2.py`` to
``pansym/native/crt_local_unwind2.py`` (deep-refactor step 23b,
docs/refactor/ARCHITECTURE.md); the flat module ``__local_unwind2.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations

from typing import Callable

U32: int = 0xFFFFFFFF

# FS:[0] — the SEH ExceptionList head (TEB offset 0).  Modelled as the
# most recent frame record; UNRESOLVED: real TIB is process-wide.
ExceptionList: tuple | None = None


def _call_handler(handler: int) -> None:
    """UNRESOLVED placeholder for the indirect scope-table handler CALL.

    Native: CALL dword ptr [EBX + ESI*4 + 8] — invokes the try/finally
    body.  The target is a runtime code pointer; modelled as a callback
    supplied by the caller (see __local_unwind2's `call_handler`).
    """
    raise NotImplementedError(
        'UNRESOLVED: indirect scope-table handler CALL 0x%08X' % handler)


def __local_unwind2(eh_record: int, target_try_level: int,
                    mem: Callable[[int, int], int],
                    call_handler: Callable[[int], None] = _call_handler) -> None:
    """Mirror of 0x46f9de..0x46fa45.

    eh_record:        int (u32) — pointer to the unwind registration /
                      scope state (native [ESP+0x20] after the frame
                      pushes; the MSVC _EH_RECORD: +8 = scope table,
                      +0xc = current try level).
    target_try_level: int (u32) — target try level (native [ESP+0x24]).
    mem:              callable(address, size=4) -> int — flat memory
                      reader for the dwords [eh_record+8],
                      [eh_record+0xc], [EBX + ESI*4 (+4/+8)].
                      (UNRESOLVED global-address model; caller supplies.)
    call_handler:     callback modelling the indirect handler CALL.
    """
    global ExceptionList
    eh_record &= U32
    target_try_level &= U32

    # 0x46f9de-0x46f9e0: PUSH EBX ; PUSH ESI ; PUSH EDI
    # 0x46f9e1-0x46f9ea: MOV EAX,[ESP+0x10] ; PUSH EAX ; PUSH -0x2 ;
    #                    PUSH 0x46f9bc ; PUSH dword ptr FS:[0x0]
    saved_eax = target_try_level          # [ESP+0x10] == param_2 slot
    frame_prev = ExceptionList            # PUSH dword ptr FS:[0]
    # 0x46f9eb-0x46f9ec: MOV dword ptr FS:[0x0],ESP
    ExceptionList = (saved_eax, -2, 0x46F9BC, frame_prev)   # frame record
    # 0x46f9ef-0x46f9f1: MOV EAX,[ESP+0x20] (eh_record)
    # 0x46f9f2-0x46f9f4: MOV EBX,[EAX+0x8]  (scope table)
    ebx = mem(eh_record + 8)
    # 0x46f9f5-0x46f9f7: MOV ESI,[EAX+0xc]  (current try level)
    esi = mem(eh_record + 0xC)
    # 0x46f9f8-0x46f9fb: CMP ESI,-0x1 ; JZ 0x46fa38
    if esi == 0xFFFFFFFF:
        pass                                # -> exit at 0x46fa38
    else:
        while True:
            # 0x46f9fd-0x46fa01: CMP ESI,[ESP+0x24] (target_try_level) ;
            #                   JZ 0x46fa38
            if esi == target_try_level:
                break                       # -> exit at 0x46fa38
            # 0x46fa03-0x46fa06: LEA ESI,[ESI+ESI*2] (esi *= 3)
            esi = (esi + esi * 2) & U32
            # 0x46fa07-0x46fa0d: MOV ECX,[EBX+ESI*4] ; MOV [ESP+0x8],ECX ;
            #                   MOV [EAX+0xc],ECX
            ecx = mem((ebx + esi * 4) & U32)
            # local_14 slot = ecx (pseudocode local_14)
            # *(uint*)(eh_record + 0xc) = ecx  — modelled via mem callback
            # UNRESOLVED: mem is read-only here; the store is native state.
            # 0x46fa10-0x46fa16: CMP dword [EBX+ESI*4+4],0x0 ;
            #                   JNZ 0x46fa36
            if mem((ebx + esi * 4 + 4) & U32) == 0:
                # 0x46fa19-0x46fa24: PUSH 0x101 ; MOV EAX,[EBX+ESI*4+8] ;
                #                   CALL 0x46fa72 ; CALL [EBX+ESI*4+8]
                from pansym.native.crt_nlg_notify import FUN_0046fa72   # native 0x46fa72
                FUN_0046fa72(0x101)
                handler = mem((ebx + esi * 4 + 8) & U32)
                # CALL dword ptr [EBX + ESI*4 + 8] — indirect handler
                # invocation; modelled as the call_handler callback.
                call_handler(handler)
            # 0x46fa36 / 0x46fa27: JMP 0x46f9fb (loop) — JNZ 0x46fa36
            # skips to the same loop-back edge.
            # Reload the (possibly updated) try level for the next pass.
            esi = mem(eh_record + 0xC)
            if esi == 0xFFFFFFFF:
                break
        # while end

    # 0x46fa38-0x46fa45: POP dword ptr FS:[0x0] ; ADD ESP,0xc ;
    #                    POP EDI ; POP ESI ; POP EBX ; RET
    ExceptionList = frame_prev            # POP dword ptr FS:[0]
    return
