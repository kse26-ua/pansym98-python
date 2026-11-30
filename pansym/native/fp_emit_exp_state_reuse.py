"""fp_emit_exp_state_reuse — readable form of Pansym98.exe code at
0x471eba (native FUN_00471eba; E-format wrapper with once-flag toggling).

Native address range: 0x471eba .. 0x471ee1 (exclusive end), 39 addresses,
2 basic blocks (Ghidra 12.2).
Native signature:  undefined FUN_00471eba()  [unknown]; body signature:
                   void FUN_00471eba(undefined4 param_1,undefined4 param_2,
                                     undefined4 param_3,undefined4 param_4)
Frame:             none
Globals touched:   0x006078e0 (once flag, set to 1 then cleared)
Calls:            crt_fp_exp_notation_emitter (0x471c3d, E-format emitter)
Caller:           crt_fp_gformat_dispatch (0x471e1f)

What it does (literal):
  Sets DAT_006078e0 = 1, calls
  crt_fp_exp_notation_emitter(param_1,param_2,param_3,param_4), then clears
  DAT_006078e0 back to 0 and returns.

Note: with the once flag set, the emitter refills digits from the cached
conversion state (0x6078dc) instead of re-converting the double — this
wrapper is how the G-format dispatcher reuses the state produced by its
own FUN_0047681e call.

UNRESOLVED: the once flag is a per-module Python global cell (each raw
module carries its own DAT_006078e0); a harness sharing one native
address space must bind these cells (and the emitter modules' cells) to
one cell for the reuse to be visible across modules.


Moved from the flat ``port_sync/FUN_00471eba.py`` to
``pansym/native/fp_emit_exp_state_reuse.py`` (deep-refactor step 29h,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_00471eba.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations

U32 = 0xFFFFFFFF

# @ 0x6078e0, once flag (image 0); 1 = reuse cached conversion state
convert_once_flag = 0


def fp_emit_exp_state_reuse(param_1, param_2: bytearray, param_3: int,
                            param_4: int) -> None:
    """Mirror of 0x471eba..0x471ee0."""
    global convert_once_flag
    # 0x471eba-0x471ec3: PUSH [ESP+0x10] ; MOV byte [0x6078e0],1 ;
    #                    PUSH [ESP+0x10] ; PUSH [ESP+0x10] ; PUSH [ESP+0x10]
    convert_once_flag = 1
    # 0x471ec4-0x471ec6: CALL 0x471c3d
    from pansym.native.crt_fp_exp_notation_emitter import crt_fp_exp_notation_emitter  # native 0x471c3d (clean)
    crt_fp_exp_notation_emitter(param_1, param_2, param_3, param_4)
    # 0x471ecb-0x471ed1: AND byte [0x6078e0],0 ; ADD ESP,0x10 ; RET
    convert_once_flag = 0
    return


# Backward-compat alias for importers using the raw module/name
FUN_00471eba = fp_emit_exp_state_reuse
