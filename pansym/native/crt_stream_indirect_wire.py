"""crt_stream_indirect_wire — readable translation of Pansym98.exe code
at 0x46fd8f.

Native address range: 0x46fd8f .. 0x46fdaf (exclusive end), 32 addresses,
5 basic blocks (Ghidra 12.2).
Native signature:  void FUN_0046fd8f(undefined4 param_1, undefined4
                   param_2, undefined4 param_3)   [cdecl]
Frame:            none
Calls:            FUN_00474e53 (0x474e53, FILE-struct resolver; other
                  slice), FUN_0047446c (0x47446c, stream wiring; other
                  slice)
Caller:           0x46fdaf

Semantics:
- Indirect wiring helper: iVar1 = FUN_00474e53(); when 0, return;
  otherwise FUN_0047446c(param_1, param_2, param_3, iVar1).


Moved from the flat ``port_sync/FUN_0046fd8f.py`` to
``pansym/native/crt_stream_indirect_wire.py`` (deep-refactor step 29g,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_0046fd8f.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations


def crt_stream_indirect_wire(param_1, param_2, param_3, mem=None) -> None:
    """Mirror of 0x46fd8f..0x46fdae (see docstring)."""
    import pansym.native.crt_fopen as _m1                 # native 0x47446c (other slice)
    import pansym.native.crt_getstream as _m2                 # native 0x474e53 (other slice)

    FUN_0047446c = getattr(_m1, "FUN_0047446c",
                           getattr(_m1, "FUN_0047446c", None))
    FUN_00474e53 = getattr(_m2, "FUN_00474e53",
                           getattr(_m2, "FUN_00474e53".upper(), None))

    # 0x46fd8f-0x46fd96: CALL 0x474e53; TEST EAX,EAX; JNZ -> RET
    iVar1 = FUN_00474e53(mem)
    if iVar1 == 0:
        return
    # 0x46fd99-0x46fdab: FUN_0047446c(param_1, param_2, param_3, iVar1)
    FUN_0047446c(param_1, param_2, param_3, iVar1, mem)
    return
