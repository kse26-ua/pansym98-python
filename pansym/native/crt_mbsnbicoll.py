"""crt_mbsnbicoll (__mbsnbicoll) — CRT MBCS case-insensitive bounded string compare
(Pansym98.exe @ 0x47165f).

Native range: 0x47165f .. 0x47169e (exclusive end) — 63 addresses,
6 basic blocks (Ghidra 12.2).
Native signature: int __cdecl __mbsnbicoll(uchar *_Str1, uchar *_Str2,
size_t _MaxCount).
Frame: PUSH EBP; plain.
Globals touched: 0x26c8444 (collation_locale_id; image 0),
0x26c8214 (collation_compare_flags; image 0).
Calls: 0x476075 (CompareStringA-style collation engine; other slice).
Callers: 0x471a07, 0x46e42e.

Literal behaviour: MBCS case-insensitive bounded compare —
0 when _MaxCount == 0; else
  result = compare_engine(collation_locale_id, 1, _Str1, _MaxCount,
                          _Str2, _MaxCount, collation_compare_flags);
0 -> 0x7fffffff (unmapped), else result - 2 (the CompareString
2/3 -> -1/0/+1 adjust).

Translation notes:
- Addresses native; `mem` optional trailing argument forwarded to the
  collation engine.


Moved from the flat ``port_sync/__mbsnbicoll.py`` to
``pansym/native/crt_mbsnbicoll.py`` (deep-refactor step 23b,
docs/refactor/ARCHITECTURE.md); the flat module ``__mbsnbicoll.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations

# 0x26c8444 — locale collation ID used as the CompareStringA Locale
# argument (image value 0 = locale-neutral in this slice).
collation_locale_id: int = 0

# 0x26c8214 — compare flags dword passed as the last engine argument
# (image value 0 in this slice).
collation_compare_flags: int = 0


def __mbsnbicoll(_Str1: int, _Str2: int, _MaxCount: int,
                 mem: bytearray | None = None) -> int:
    """Mirror of 0x47165f..0x47169d (see docstring)."""
    from pansym.native.crt_compare_string import FUN_00476075 as compare_string_engine  # 0x476075

    if _MaxCount == 0:
        return 0
    iVar1 = compare_string_engine(collation_locale_id, 1,
                                  _Str1 & 0xFFFFFFFF,
                                  _MaxCount & 0xFFFFFFFF,
                                  _Str2 & 0xFFFFFFFF,
                                  _MaxCount & 0xFFFFFFFF,
                                  collation_compare_flags, mem)
    if iVar1 == 0:
        return 0x7FFFFFFF
    return (iVar1 - 2) & 0xFFFFFFFF
