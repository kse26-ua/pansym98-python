"""fp_hi_dword_classify_adjust — literal Python translation of Pansym98.exe
code at 0x472acc (classifies the high dword of an FP result, with an
in-register FPU adjustment on the non-NaN path).

Native address range: 0x472acc .. 0x472ae5 (exclusive end), 25 addresses,
3 basic blocks (Ghidra 12.2).
Native signature:  undefined FUN_00472acc()  [unknown]; body returns a
                   dword in EAX
Frame:            leaf
Globals touched:  reads the double at 0x47d4d0 (UNRESOLVED value)
Calls:            -
Callers:          0x46f31d, 0x46eded, 0x46ef5d, 0x46f0fd, 0x46f3ed,
                  0x46ed3d, 0x46ee9d, 0x46f1cd, 0x46f02d (the one-arg
                  transcendental wrappers, on their NaN/Inf result paths)

What it does (literal):
  TEST EAX,0x80000 ; JZ 0x472ad9 ; MOV EAX,0x7 ; RET ;
  0x472ad9: FADD double ptr [0x47d4d0] ; MOV EAX,0x1 ; RET
  — classifies the high dword of an FP result: the 0x80000 bit set
  -> EAX = 7, otherwise the FPU gets FADD [0x47d4d0] (an in-register
  adjustment whose addend is UNRESOLVED) and EAX = 1.

Translation notes:
- Ghidra's pseudocode shows only the EAX classification and omits the
  FADD (Ghidra does not model the FPU datapath); the assembly is
  authoritative and the FADD is kept literally.
- The deferred caller models invoke FUN_00472acc() with no argument and
  use the result as a dword (`FUN_00472acc() & U32`), so `eax` defaults
  to 0 (native EAX = 0 -> ZF path -> return 1) and the return value is
  the plain int code.  The FADD's effect on ST0 is reported through the
  optional `st0_box` (a one-element list mutated in place), since Python
  floats are immutable.
- The addend global defaults to None (UNRESOLVED); while None the FADD
  is a documented no-op.


Moved from the flat ``port_sync/FUN_00472acc.py`` to
``pansym/native/fp_hi_dword_classify_adjust.py`` (deep-refactor step 29h,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_00472acc.py``
is now a module-alias transition shim resolving to this
module object."""

U32: int = 0xFFFFFFFF

# Globals at their native addresses.
FP_ADJUST_ADDEND_47D4D0: float | None = None   # @ 0x47d4d0, double addend (UNRESOLVED value)


def fp_hi_dword_classify_adjust(eax: int = 0,
                                st0_box: list | None = None) -> int:
    """Mirror of 0x472acc..0x472ae4.

    eax:     native EAX at entry (the high dword of the FP result
             bits); defaults to 0 for the deferred no-arg caller models.
    st0_box: None or a one-element list [float] holding the modelled x87
             ST0; element 0 is replaced with the post-FADD value when the
             0x47d4d0 addend is resolved.
    Returns: int — 7 if (eax & 0x80000) != 0, else 1.
    """
    eax &= U32
    # 0x472acc-0x472ad1: TEST EAX,0x80000
    # 0x472ad6: JZ 0x472ad9
    if eax & 0x80000:
        # 0x472ad8: MOV EAX,0x7
        # 0x472add: RET
        return 7
    # 0x472ad9-0x472ade: FADD double ptr [0x0047d4d0]
    addend = FP_ADJUST_ADDEND_47D4D0
    if addend is not None:
        if st0_box is not None and len(st0_box) >= 1:
            st0_box[0] = st0_box[0] + addend
    # UNRESOLVED: FP_ADJUST_ADDEND_47D4D0 is None — the FADD is a
    # documented no-op.
    # 0x472ae0: MOV EAX,0x1
    # 0x472ae5: RET
    return 1


# Native-name alias (registry keeps FUN_00472acc canonical for address
# lookups; clean caller crt_fcos imports this spelling).
FUN_00472acc = fp_hi_dword_classify_adjust
