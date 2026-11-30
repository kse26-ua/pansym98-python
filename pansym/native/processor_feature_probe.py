"""processor_feature_probe — readable translation of Pansym98.exe code at
0x471b16 (processor-feature probe with FP fallback).

Native address range: 0x471b16 .. 0x471b3f (exclusive end), 41 addresses,
7 basic blocks (Ghidra 12.2).
Native signature:  undefined FUN_00471b16()  [unknown]
Frame:             none (leaf)
Globals touched:   reads the strings at 0x47d41c ("KERNEL32") and
                   0x47d400 ("IsProcessorFeaturePresent")
Calls:            GetModuleHandleA (IAT 0x47a074), GetProcAddress (IAT
                   0x47a020), indirect (*feature_proc)(0),
                   fp_remainder_threshold_test (0x471ad8; clean)
Caller:           0x46e58f

What it does (literal):
  hModule = GetModuleHandleA("KERNEL32"); if found, feature_proc =
  GetProcAddress(hModule, "IsProcessorFeaturePresent"); if found, calls
  it with argument 0 and returns.  Otherwise falls back to
  fp_remainder_threshold_test() (the FP remainder threshold test).

Translation notes:
- GetModuleHandleA/GetProcAddress are IAT imports; modelled as deferred
  imports overridable via parameters.


Moved from the flat ``port_sync/FUN_00471b16.py`` to
``pansym/native/processor_feature_probe.py`` (deep-refactor step 29h,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_00471b16.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations

U32 = 0xFFFFFFFF


def processor_feature_probe(getmodulehandlea=None, getprocaddress=None) -> None:
    """Mirror of 0x471b16..0x471b3e.

    Import parameters override the deferred IAT imports.  Returns None
    (native void).
    """
    # 0x471b16-0x471b1b: PUSH 0x47d41c ("KERNEL32") ; CALL [0x47a074]
    if getmodulehandlea is None:
        from GetModuleHandleA import GetModuleHandleA  # deferred import
        getmodulehandlea = GetModuleHandleA
    hModule = getmodulehandlea(b"KERNEL32")
    # 0x471b1c-0x471b1d: TEST EAX,EAX ; JZ fallback
    if hModule:
        # 0x471b21-0x471b27: PUSH 0x47d400 ("IsProcessorFeaturePresent") ;
        #                    PUSH EAX ; CALL [0x47a020] (GetProcAddress)
        if getprocaddress is None:
            from GetProcAddress import GetProcAddress  # deferred import
            getprocaddress = GetProcAddress
        feature_proc = getprocaddress(hModule,
                                      b"IsProcessorFeaturePresent")
        # 0x471b28-0x471b29: TEST EAX,EAX ; JZ fallback
        if feature_proc:
            # 0x471b2c-0x471b2f: PUSH 0x0 ; CALL EAX ; RET
            feature_proc(0)
            return
    # 0x471b3a-0x471b3c: JMP 0x471ad8
    from pansym.native.fp_remainder_threshold_test import fp_remainder_threshold_test  # native 0x471ad8
    fp_remainder_threshold_test()
    return


# Backward-compat alias for importers using the raw module/name
# ('from FUN_00471b16 import FUN_00471b16').
FUN_00471b16 = processor_feature_probe
