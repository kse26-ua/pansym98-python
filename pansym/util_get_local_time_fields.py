"""util_get_local_time_fields (get_local_time_fields, FUN_00447b40) — KERNEL32.GetLocalTime wrapper.

Native: 0x447b40 .. 0x447b94, 84 addresses, 2 blocks (Ghidra 12.2).
Native body: GetLocalTime(&local_18) (16-byte SYSTEMTIME); *param_1 =
wHour (local_18._8_2_); *param_2 = wMinute (_10_2_); *param_3 =
wSecond (_12_2_); *param_4 = (wMilliseconds & 0xffff) / 10.
Callers: 0x401862.  Callee: KERNEL32.GetLocalTime via IAT.
float10 n/a.


Moved from the flat ``port_sync/FUN_00447b40.py`` to
``pansym/util_get_local_time_fields.py`` (deep-refactor step 17,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_00447b40.py``
is now a module-alias transition shim resolving to this
module object."""

_KERNEL32_RESULT = {"GetLocalTime": (0, 0, 0, 0, 0, 0, 0, 0)}


def _KERNEL32_GetLocalTime():
    """IAT stub: GetLocalTime -> 8-tuple of SYSTEMTIME WORD fields."""
    return _KERNEL32_RESULT["GetLocalTime"]


# SYSTEMTIME fields: wYear 0, wMonth 2, wDayOfWeek 4, wDay 6, wHour 8,
# wMinute 10, wSecond 12, wMilliseconds 14 (all WORDs).
def get_local_time_fields(param_1: list, param_2: list,
                          param_3: list, param_4: list) -> None:
    """Mirror of 0x447b40..0x447b93 (SYSTEMTIME -> hour/min/sec/decisec)."""
    # 0x447b44-0x447b6b: GetLocalTime((LPSYSTEMTIME)local_18)
    st = _KERNEL32_GetLocalTime()
    local_18 = list(st) + [0] * (8 - len(st))
    param_1[0] = local_18[4]        # local_18._8_2_  (wHour)
    param_2[0] = local_18[5]        # local_18._10_2_ (wMinute)
    param_3[0] = local_18[6]        # local_18._12_2_ (wSecond)
    param_4[0] = (local_18[7] & 0xFFFF) // 10   # (ms & 0xffff) / 10
    return


# Backward-compatible native alias (used by FUN_00401862's import).
FUN_00447b40 = get_local_time_fields
