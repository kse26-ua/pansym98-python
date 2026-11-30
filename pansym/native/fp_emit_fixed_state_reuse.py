"""fp_emit_fixed_state_reuse — readable form of Pansym98.exe code at
0x471ee1 (native FUN_00471ee1; fixed-notation wrapper with once-flag
toggling).

Native address range: 0x471ee1 .. 0x471f04 (exclusive end), 35 addresses,
2 basic blocks (Ghidra 12.2).
Native signature:  undefined FUN_00471ee1()  [unknown]; body signature:
                   void FUN_00471ee1(undefined4 param_1,undefined4 param_2,
                                     undefined4 param_3)
Frame:             none
Globals touched:   0x006078e0 (once flag, set to 1 then cleared)
Calls:            crt_fp_fixed_notation_emitter (0x471d41, F-format emitter)
Caller:           crt_fp_gformat_dispatch (0x471e1f)

What it does (literal):
  Sets DAT_006078e0 = 1, calls
  crt_fp_fixed_notation_emitter(param_1,param_2,param_3), then clears
  DAT_006078e0 back to 0 and returns.

Note: twin of fp_emit_exp_state_reuse (0x471eba) for the fixed-notation
emitter; the once flag makes the emitter reuse the cached conversion
state (0x6078dc) from the G-format dispatcher's own FUN_0047681e call.

UNRESOLVED: the once flag is a per-module Python global cell (each raw
module carries its own DAT_006078e0); a harness sharing one native
address space must bind these cells (and the emitter modules' cells) to
one cell for the reuse to be visible across modules.


Moved from the flat ``port_sync/FUN_00471ee1.py`` to
``pansym/native/fp_emit_fixed_state_reuse.py`` (deep-refactor step 29h,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_00471ee1.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations

U32 = 0xFFFFFFFF

# @ 0x6078e0, once flag (image 0); 1 = reuse cached conversion state
convert_once_flag = 0


def fp_emit_fixed_state_reuse(param_1, param_2: bytearray,
                              param_3: int) -> None:
    """Mirror of 0x471ee1..0x471f03."""
    global convert_once_flag
    # 0x471ee1-0x471eea: PUSH [ESP+0xc] ; MOV byte [0x6078e0],1 ;
    #                    PUSH [ESP+0xc] ; PUSH [ESP+0xc]
    convert_once_flag = 1
    # 0x471eeb-0x471eed: CALL 0x471d41
    from pansym.native.crt_fp_fixed_notation_emitter import crt_fp_fixed_notation_emitter  # native 0x471d41 (clean)
    crt_fp_fixed_notation_emitter(param_1, param_2, param_3)
    # 0x471ef2-0x471ef8: AND byte [0x6078e0],0 ; ADD ESP,0xc ; RET
    convert_once_flag = 0
    return


# Backward-compat alias for importers using the raw module/name
FUN_00471ee1 = fp_emit_fixed_state_reuse
