"""crt_fp_thunk_table_init — readable translation of Pansym98.exe code at
0x46e5a7 (FP-conversion thunk table initialisation).

Native address range: 0x46e5a7 .. 0x46e5df (exclusive end), 56 addresses,
1 basic block (Ghidra 12.2).
Native signature:  void FUN_0046e5a7(void)
Callers:          crt_fp_init (0x46e58f)
Callees:          none

Globals touched (all writes; FP-conversion thunk table):
  0x0048abc4 fp_conv_entry_a  = 0x471b99   (LAB_00471b99)
  0x0048abc0 fp_conv_cvt      = 0x471f04   (Ghidra: __cfltcvt)
  0x0048abc8 fp_conv_assign   = 0x471bff   (Ghidra: __fassign)
  0x0048abcc fp_conv_entry_b  = 0x471b3f   (FUN_00471b3f)
  0x0048abd0 fp_conv_entry_c  = 0x471be7   (LAB_00471be7)
  0x0048abd4 fp_conv_cvt_dup  = 0x471f04   (Ghidra: __cfltcvt; same target
                                             as 0x48abc0 — asm loads it once
                                             into EAX and stores twice)

Translation notes:
- Ghidra's pseudocode names two targets __cfltcvt / __fassign (MSVCRT FP
  conversion symbols); the ASM shows raw addresses.  Both names are kept as
  comments only.  UNRESOLVED: 0x471f04 and 0x471bff have no exported
  decompiled artifacts (slice artifact-missing list), so the names cannot
  be verified against a body.
- Targets are modelled as raw int addresses (no semantics inferred).


Moved from the flat ``port_sync/FUN_0046e5a7.py`` to
``pansym/native/crt_fp_thunk_table_init.py`` (deep-refactor step 29g,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_0046e5a7.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations

# FP-conversion thunk table (data-section code pointers).
fp_conv_entry_a = 0     # 0x0048abc4
fp_conv_cvt = 0         # 0x0048abc0
fp_conv_assign = 0      # 0x0048abc8
fp_conv_entry_b = 0     # 0x0048abcc
fp_conv_entry_c = 0     # 0x0048abd0
fp_conv_cvt_dup = 0     # 0x0048abd4


def crt_fp_thunk_table_init() -> None:
    """Mirror of 0x46e5a7..0x46e5de (FP thunk table initialisation)."""
    global fp_conv_entry_a, fp_conv_cvt, fp_conv_assign
    global fp_conv_entry_b, fp_conv_entry_c, fp_conv_cvt_dup

    # 0x46e5a7-0x46e5ac: MOV EAX,0x471f04 (loaded once, stored twice);
    #                    MOV dword ptr [0x0048abc4],0x471b99
    fp_conv_entry_a = 0x471B99                # LAB_00471b99
    # 0x46e5b2-0x46e5b7: MOV [0x0048abc0],EAX
    fp_conv_cvt = 0x471F04                    # Ghidra: __cfltcvt (UNRESOLVED)
    # 0x46e5bc-0x46e5c1: MOV dword ptr [0x0048abc8],0x471bff
    fp_conv_assign = 0x471BFF                 # Ghidra: __fassign (UNRESOLVED)
    # 0x46e5c6-0x46e5cb: MOV dword ptr [0x0048abcc],0x471b3f
    fp_conv_entry_b = 0x471B3F                # FUN_00471b3f
    # 0x46e5d0-0x46e5d5: MOV dword ptr [0x0048abd0],0x471be7
    fp_conv_entry_c = 0x471BE7                # LAB_00471be7
    # 0x46e5da-0x46e5df: MOV [0x0048abd4],EAX
    fp_conv_cvt_dup = 0x471F04                # Ghidra: __cfltcvt (UNRESOLVED)

    # 0x46e5df: RET
    return


# Backward-compat alias for importers using the raw module/name
# ('from FUN_0046e5a7 import FUN_0046e5a7').
FUN_0046e5a7 = crt_fp_thunk_table_init
