"""fp_expfield_keep_inf_nan — literal Python translation of Pansym98.exe code
at 0x472b28 (keeps the exponent field of an FP result's high dword, passing
inf/nan through unchanged).

Native address range: 0x472b28 .. 0x472b3e (exclusive end), 22 addresses,
3 basic blocks (Ghidra 12.2).
Native signature:  undefined FUN_00472b28()  [unknown]; body signature
                   uint FUN_00472b28(undefined4 param_1, uint param_2)
Frame:            leaf (param_2 is the dword at [ESP+8])
Globals touched:  none
Calls:            -
Callers:          0x46ee80, 0x46f3d0, 0x46f1b0, 0x46ed20, 0x46edd0,
                  0x46f300, 0x46ef40, 0x46f010, 0x46f0e0 (the one/two-arg
                  math wrappers' result-classification tails:
                  `<this>(spilled)` on the spilled high dword)

What it does (literal):
  EAX = [ESP+8] & 0x7ff00000 ; CMP EAX,0x7ff00000 ; JZ keep ;
  RET with EAX masked ; keep: EAX = [ESP+8] ; RET
  — returns the operand's high dword unchanged when its biased exponent
  is all ones (inf/nan), otherwise returns only the exponent field.

Translation notes:
- MODEL FIX (documented, raw kept otherwise verbatim): the raw file's
  signature listed the unused [ESP+4] dword first (`param_1`), so a
  positional one-arg call `FUN_00472b28(spilled)` — the convention used
  by every clean caller — bound the spilled high dword to the UNUSED
  parameter and always returned 0.  The raw docstring itself states
  "param_2 is the first Python parameter", i.e. the spilled high dword
  was intended to be the first positional argument.  This polish puts
  the high-dword parameter first, matching both the raw docstring's
  stated intent and all caller models.


Moved from the flat ``port_sync/FUN_00472b28.py`` to
``pansym/native/fp_expfield_keep_inf_nan.py`` (deep-refactor step 29h,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_00472b28.py``
is now a module-alias transition shim resolving to this
module object."""

U32: int = 0xFFFFFFFF


def fp_expfield_keep_inf_nan(hi_dword: int = 0,
                             unused_low_dword: int = 0) -> int:
    """Mirror of 0x472b28..0x472b3d.

    hi_dword:        native [ESP+8], the high dword of the FP result bits
                     (first positional per the caller convention).
    unused_low_dword: native [ESP+4] (unused by the body).
    Returns: hi_dword unchanged if (hi_dword & 0x7ff00000) ==
             0x7ff00000, else hi_dword & 0x7ff00000.
    """
    # Caller seam: the math-wrapper thunks spill ST0 as a Python float and
    # forward it verbatim; the native operand is the HIGH DWORD of the
    # spilled double bits.  Accept the float spill convention by
    # extracting the high dword here (mechanical, no semantic change).
    if isinstance(hi_dword, float):
        import struct as _st
        hi_dword = _st.unpack("<II", _st.pack("<d", hi_dword))[1]
    hi_dword &= U32
    # 0x472b28-0x472b2b: MOV EAX,dword ptr [ESP + 0x8]
    # 0x472b2c-0x472b2f: AND EAX,0x7ff00000
    eax = hi_dword & 0x7FF00000
    # 0x472b31-0x472b36: CMP EAX,0x7ff00000 ; JZ 0x472b39
    if eax == 0x7FF00000:
        # 0x472b39-0x472b3c: MOV EAX,dword ptr [ESP + 0x8]
        eax = hi_dword
    # 0x472b3d: RET  (both paths converge on RET with EAX as selected)
    return eax


# Native-name alias (registry keeps FUN_00472b28 canonical for address
# lookups; the math-wrapper thunk family imports this spelling).
FUN_00472b28 = fp_expfield_keep_inf_nan
