"""crt_fp_init — readable translation of Pansym98.exe code at 0x46e58f
(CRT floating-point initialization: thunk table + processor feature probe).

Native address range: 0x46e58f .. 0x46e5a6 (exclusive end), 23 addresses,
4 basic blocks (Ghidra 12.2).
Native signature:  void FUN_0046e58f(void)
Callers:          crt_thread_init (0x46e227)
Callees:          crt_fp_thunk_table_init (0x46e5a7),
                  processor_feature_probe (0x471b16),
                  crt_fixed_range_init_thunk (0x471ac6)

Globals touched:
  0x00607784 g_fp_feature_probe_result  (written: result of the probe)

What it does (literal):
  crt_fp_thunk_table_init();
  g_fp_feature_probe_result = processor_feature_probe();
  crt_fixed_range_init_thunk();   (FUN_0046e628(0x10000, 0x30000) thunk)
  FNCLEX;                         (clear x87 floating-point exceptions)

Translation notes:
- 0x46e5a3: FNCLEX (clear x87 floating-point exceptions) has no Python
  effect; noted for completeness.
- processor_feature_probe / crt_fixed_range_init_thunk are clean in
  the port tree (deferred imports, overridable IAT stubs).


Moved from the flat ``port_sync/FUN_0046e58f.py`` to
``pansym/native/crt_fp_init.py`` (deep-refactor step 29g,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_0046e58f.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations

U32 = 0xFFFFFFFF

# Data-section global 0x00607784: result dword of processor_feature_probe
# (IsProcessorFeaturePresent(0) when available, FP fallback otherwise).
g_fp_feature_probe_result = 0


def crt_fp_init() -> None:
    """Mirror of 0x46e58f..0x46e5a5 (FP init: thunk table + feature probe)."""
    global g_fp_feature_probe_result

    # 0x46e58f-0x46e594: CALL 0x0046e5a7
    from pansym.native.crt_fp_thunk_table_init import crt_fp_thunk_table_init   # native 0x46e5a7
    crt_fp_thunk_table_init()

    # 0x46e599-0x46e59e: CALL 0x00471b16; MOV [0x00607784],EAX
    from pansym.native.processor_feature_probe import processor_feature_probe  # native 0x471b16
    g_fp_feature_probe_result = processor_feature_probe() & U32

    # 0x46e5a3-0x46e5a8: CALL 0x00471ac6
    from pansym.native.crt_fixed_range_init_thunk import crt_fixed_range_init_thunk  # native 0x471ac6
    crt_fixed_range_init_thunk()

    # 0x46e5a3: FNCLEX   (x87 exception clear — no Python effect)
    # 0x46e5a5: RET
    return


# Backward-compat alias for importers using the raw module/name
# ('from FUN_0046e58f import FUN_0046e58f').
FUN_0046e58f = crt_fp_init
