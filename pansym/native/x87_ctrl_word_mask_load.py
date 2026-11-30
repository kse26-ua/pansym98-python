"""x87_ctrl_word_mask_load — literal Python translation of Pansym98.exe code
at 0x472ab5 (rebuilds the x87 control word and loads it).

Native address range: 0x472ab5 .. 0x472acc (exclusive end), 23 addresses,
1 basic block (Ghidra 12.2).
Native signature:  undefined FUN_00472ab5()  [unknown]
Frame:            leaf (writes the control word through the red-zone stack
                  slot [ESP+4..ESP+7])
Globals touched:  none
Calls:            -
Callers:          0x46f4b2, 0x46ef5d, 0x46f0fd, 0x46ee9d (the one/two-arg
                  math wrappers: FSTCW [ESP]; CMP word [ESP],0x27f ;
                  CALL 0x472ab5 when the saved control word is not 0x27f)

What it does (literal):
  MOV EDX,[ESP+0x4] ; AND EDX,0x300 ; OR EDX,0x7f ;
  MOV word [ESP+0x6],DX ; FLDCW word [ESP+0x6] ; RET
  — rebuilds the x87 control word keeping only the RC/PC bits (0x300) of
  the incoming word and forcing the exception mask bits to 0x7f (all six
  x87 exceptions masked), then loads it.

Translation notes:
- Ghidra's pseudocode renders only `return;` (it does not model FLDCW);
  the assembly is authoritative and is followed literally.
- The pseudocode's extraout_ECX at the call sites reads ECX after the
  call; this leaf leaves ECX untouched, so the translation echoes the
  incoming `cw` argument back as the return value to keep the deferred
  caller models (FUN_00472ab5(in_eax) -> in_eax) working.  Documented;
  the native body has no EAX/ECX result.
- FLDCW has no Python effect per slice convention (no translated function
  tracks the control word; RC=nearest-even is assumed throughout).


Moved from the flat ``port_sync/FUN_00472ab5.py`` to
``pansym/native/x87_ctrl_word_mask_load.py`` (deep-refactor step 29h,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_00472ab5.py``
is now a module-alias transition shim resolving to this
module object."""

U32: int = 0xFFFFFFFF


def x87_ctrl_word_mask_load(cw: int = 0x27F) -> int:
    """Mirror of 0x472ab5..0x472acb.

    cw: int — native [ESP+0x4], the saved x87 control word passed by the
        caller's FSTCW spill.
    Returns: int — the incoming `cw` echoed back (models the call sites'
             extraout_ECX; the native body leaves ECX unchanged).
    """
    cw &= U32
    # 0x472ab5-0x472ab8: MOV EDX,dword ptr [ESP + 0x4]
    edx = cw
    # 0x472ab9-0x472abc: AND EDX,0x300  (keep RC+PC)
    edx = edx & 0x300
    # 0x472ac0-0x472ac3: OR EDX,0x7f    (mask all six x87 exceptions)
    edx = edx | 0x7F
    # 0x472ac6-0x472ac9: MOV word ptr [ESP + 0x6],DX
    new_cw = edx & 0xFFFF
    # 0x472acc-0x472acd: FLDCW word ptr [ESP + 0x6]
    #                    — no Python effect (control word not modelled);
    #                    new_cw computed above for callers that inspect it.
    _ = new_cw
    # 0x472acf: RET  (ECX preserved; echoed back for the caller models)
    return cw


# Native-name alias (registry keeps FUN_00472ab5 canonical for address
# lookups; clean caller crt_fpow imports this spelling).
FUN_00472ab5 = x87_ctrl_word_mask_load
