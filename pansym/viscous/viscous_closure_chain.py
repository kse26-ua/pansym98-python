"""viscous_closure_chain (FUN_00419cb9) — readable translation of Pansym98.exe code at 0x419cb9.

Native address range: 0x419cb9 .. 0x419d24 (exclusive end), 107 addresses,
10 basic blocks (Ghidra 12.2, body range 0x419cb9-0x419d24).
Native signature:  undefined FUN_00419cb9(undefined4 param_1, undefined4
                   param_2, undefined4 param_3, undefined4 param_4,
                   undefined4 param_5)  [stdcall, RET 0x14: callee cleans
                   the five 4-byte args]
Frame:            PUSH EBP; MOV EBP,ESP; ... MOV ESP,EBP; POP EBP; RET 0x14
                  (no locals; the SUB/ADD ESP,0x4 around the FUN_00421942
                  call is stack alignment only - no semantic effect).
Caller:           FUN_0040be11 (0x40be11, part of the nonlinear/viscous
                  closure chain FUN_0041062a -> FUN_00419a85 ->
                  FUN_0040b433 -> FUN_0040be11)
Callees:          FUN_0041bab2 (0x41bab2, friction_drag_integral),
                  FUN_0041aede (0x41aede), FUN_0041ef0e (0x41ef0e),
                  FUN_0041c703 (0x41c703), FUN_00421942 (0x421942)
                  (all pending export in other slices)

Semantics: one stage of the nonlinear/viscous closure loop. Runs a gated
chain of five closure substeps; after each callee the low bit of the
shared status flag is tested and the remaining substeps are skipped once
it becomes set (JNZ to the common exit). Zero executions on the captured
runs (optional closure path never entered).

Globals touched:
  viscous_path_flag @ 0xd88ec0  int32 status flag; after each callee the
                  low bit is tested (JNZ to the common exit): the next
                  callee runs only while (viscous_path_flag & 1) == 0.

Translation notes:
- The nested-if structure of the pseudocode is exactly the listing's
  call/test/jump-exit chain (verified 1:1 against FUN_00419cb9.asm.txt).
- All five callees are pending export (other slices); imported per the
  pending-export convention under their raw FUN_ names.


Moved from the flat ``port_sync/FUN_00419cb9.py`` to
``pansym/viscous/viscous_closure_chain.py`` (deep-refactor step 28,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_00419cb9.py``
is now a module-alias transition shim resolving to this
module object."""

from pansym.viscous.viscous_closure_setup import FUN_0041aede  # native 0x41aede (pending export)
from pansym.viscous.viscous_station_table_build import FUN_0041c703  # native 0x41c703 (pending export)
from pansym.viscous.viscous_limit_growth_solve import FUN_0041ef0e  # native 0x41ef0e (pending export)
from pansym.viscous.viscous_element_march_solve import FUN_00421942  # native 0x421942 (pending export)
from pansym.viscous.friction_drag_integral import FUN_0041bab2  # native 0x41bab2 (friction_drag_integral, pending export)
from pansym.native.cells import SharedI32 as _SI32, SharedF64 as _SF64, SharedI32Arr as _SI32Arr, SharedF64Arr as _SF64Arr, SharedF32Arr as _SF32Arr  # VERIFY-stage shared native-cell store


def _i32(x: int) -> int:
    """Wrap to signed 32-bit, modelling x86 32-bit register arithmetic."""
    x &= 0xFFFFFFFF
    return x - 0x100000000 if x & 0x80000000 else x


class _I32:
    """One int32 slot; models a dword global."""
    __slots__ = ("value",)

    def __init__(self, value: int = 0):
        self.value = _i32(value)

    # pointer-deref interop: callees modelled with the [0] cell
    # convention read/write *param through subscript.
    def __getitem__(self, idx):
        return self.value

    def __setitem__(self, idx, v):
        self.value = v
# --- globals -------------------------------------------------------------------
viscous_path_flag = _SI32(0xD88EC0)    # @ 0xd88ec0 status flag (low bit gates the chain) (arena-backed: shared native cell)


def viscous_closure_chain(param_1: int, param_2: int, param_3: int,
                          param_4: int, param_5: int) -> None:
    """Mirror of 0x419cb9..0x419d22. param_1..param_5: raw ints (native
    undefined4 by value; forwarded verbatim to FUN_00421942)."""
    # 0x419cbf: CALL 0x41aede
    FUN_0041aede()
    # 0x419cc4-0x419ccd: TEST (viscous_path_flag & 1)
    if (viscous_path_flag.value & 1) == 0:
        # 0x419cd0: CALL 0x41c703
        FUN_0041c703()
        if (viscous_path_flag.value & 1) == 0:
            # 0x419cdb: CALL 0x41ef0e
            FUN_0041ef0e()
            if (viscous_path_flag.value & 1) == 0:
                # 0x419ce6-0x419cf4: CALL 0x421942 (5 stack args,
                # pushed right-to-left; SUB/ADD ESP,0x4 is alignment only).
                FUN_00421942(param_1, param_2, param_3, param_4, param_5)
                if (viscous_path_flag.value & 1) == 0:
                    # 0x419d0c: CALL 0x41bab2
                    FUN_0041bab2()
    # 0x419d1e: common exit (MOV ESP,EBP; POP EBP; RET 0x14).
    return


# Back-compat alias: polished caller FUN_0040be11.py imports
# `FUN_00419cb9 as line_influence`.
FUN_00419cb9 = viscous_closure_chain
