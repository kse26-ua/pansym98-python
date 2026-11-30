"""crt_nlg_notify — readable translation of Pansym98.exe code at
0x46fa72 (MSVC __NLG_Notify-style hook).

Native address range: 0x46fa72 .. 0x46fa8a (exclusive end), 24 addresses,
1 basic block (Ghidra 12.2).
Native signature:  undefined FUN_0046fa72()  [unknown]
Frame:             none (PUSH EBX/ECX saves)
Globals touched:   0x0048aa44 / 0x0048aa48 / 0x0048aa4c (three dwords of
                   the 0x48aa40 notification record)
Calls:            -
Caller:           0x46f9de (__local_unwind2)

What it does (literal):
  PUSH EBX ; PUSH ECX ; EBX = 0x48aa40 ;
  [0x48aa48] = [EBP+8]   (the caller's argument — 0x101 from
                          __local_unwind2)
  [0x48aa44] = EAX       (the notification code argument)
  [0x48aa4c] = EBP       (the caller's frame pointer)
  POP ECX ; POP EBX ; RET 0x4  (callee pops one dword of argument).

Translation notes:
- `unaff_EBP`/`in_EAX` in the pseudocode are the caller's EBP/EAX; the
  Python model takes them explicitly.
- RET 0x4 pops the argument the native caller pushed; modelled by the
  explicit `arg` parameter.


Moved from the flat ``port_sync/FUN_0046fa72.py`` to
``pansym/native/crt_nlg_notify.py`` (deep-refactor step 29g,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_0046fa72.py``
is now a module-alias transition shim resolving to this
module object."""

U32 = 0xFFFFFFFF

NLG_RECORD_CODE = 0         # @ 0x48aa44 (EAX, notification code)
NLG_RECORD_ARG = 0          # @ 0x48aa48 ([EBP+8], caller's argument)
NLG_RECORD_EBP = 0          # @ 0x48aa4c (caller's frame pointer)


def crt_nlg_notify(in_eax: int, arg: int, unaff_ebp: int) -> None:
    """Mirror of 0x46fa72..0x46fa89.

    in_eax:    int (u32) — native EAX (notification code).
    arg:       int (u32) — native [EBP+8] (RET 0x4-cleaned argument).
    unaff_ebp: int (u32) — native EBP of the caller.
    """
    global NLG_RECORD_CODE, NLG_RECORD_ARG, NLG_RECORD_EBP
    # 0x46fa72-0x46fa76: PUSH EBX ; PUSH ECX ; MOV EBX,0x48aa40
    # 0x46fa79-0x46fa7b: MOV ECX,[EBP+0x8]
    ecx = arg & U32
    # 0x46fa7e-0x46fa83: MOV [EBX+0x8],ECX ; MOV [EBX+0x4],EAX ;
    #                    MOV [EBX+0xc],EBP
    NLG_RECORD_ARG = ecx
    NLG_RECORD_CODE = in_eax & U32
    NLG_RECORD_EBP = unaff_ebp & U32
    # 0x46fa86-0x46fa89: POP ECX ; POP EBX ; RET 0x4
    return


# Legacy aliases added by the RUNNABLE stage (raw-name importers).
FUN_0046fa72 = crt_nlg_notify  # legacy alias for raw importers
