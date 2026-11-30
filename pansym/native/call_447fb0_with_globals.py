"""call_447fb0_with_globals — polished from FUN_00478a50 (Pansym98.exe @ 0x478a50).

Native address range: 0x478a50 .. 0x478a6e (exclusive end), 30 bytes,
2 basic blocks (Ghidra 12.2).
Native signature:  void FUN_00478a50(undefined4 param_1)   [cdecl:
                   PUSH EBP frame; ADD ESP,0xc after the call; LEAVE/RET]
Frame:             PUSH EBP; MOV EBP,ESP; ...; POP EBP; RET (no locals).
Globals touched:   DAT_00607964 (dword @ 0x607964), DAT_00607960 (dword @
                   0x607960) — both read and passed as arguments.
Calls:             FUN_00447fb0 (0x447fb0).
Callers:           none in the export index (exported but unreferenced in
                   the resolved call graph).

Translation notes:
- Argument marshalling follows the asm exactly: EAX=DAT_00607960,
  ECX=DAT_00607964, EDX=param_1; pushes in order EAX, ECX, EDX mean the
  callee sees (param_1, DAT_00607964, DAT_00607960).


Moved from the flat ``port_sync/FUN_00478a50.py`` to
``pansym/native/call_447fb0_with_globals.py`` (deep-refactor step 29k,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_00478a50.py``
is now a module-alias transition shim resolving to this
module object."""


class _I32:
    """One signed 32-bit global slot; models a dword-ptr global."""
    __slots__ = ("value",)

    def __init__(self, value=0):
        self.value = value & 0xFFFFFFFF
        if self.value & 0x80000000:
            self.value -= 0x100000000

    # pointer-deref interop: callees modelled with the [0] cell
    # convention read/write *param through subscript.
    def __getitem__(self, idx):
        return self.value

    def __setitem__(self, idx, v):
        self.value = v
DAT_00607960 = _I32()           # dword @ 0x607960
DAT_00607964 = _I32()           # dword @ 0x607964


def call_447fb0_with_globals(param_1) -> None:
    """Mirror of 0x478a50..0x478a6d."""
    # 0x478a56-0x478a61: EAX=[0x607960]; ECX=[0x607964]; EDX=[EBP+8];
    #                    PUSH EAX; PUSH ECX; PUSH EDX
    # 0x478a62: CALL 0x447fb0; ADD ESP,0xc
    from pansym.runtime.forrtl.forrtl_exception_filter import FUN_00447fb0   # native 0x447fb0 (not yet polished)
    FUN_00447fb0(param_1, DAT_00607964.value, DAT_00607960.value)
    # 0x478a68-0x478a6d: POP EBP; RET
    return
