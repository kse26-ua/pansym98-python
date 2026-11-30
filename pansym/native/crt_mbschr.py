"""crt_mbschr — MBCS-aware strchr (Pansym98.exe @ 0x47631d).

Native address range: 0x47631d .. 0x476390 (exclusive end), 115 addresses,
14 basic blocks (Ghidra 12.2).
Native signature:  byte *FUN_0047631d(byte *param_1, uint param_2)
                   [cdecl]
Frame:            PUSH EBP
Globals touched:  0x26c822c (the MBCS flag; image 0),
                  the class table at 0x26c8340 ([0x26c8341 + c] & 4)
Calls:            _strchr (0x46e4c0; clean)
Caller:           0x471880 (crt_putenv)

What it does (literal):
  MBCS strchr: C-locale via _strchr; otherwise walks the string,
  treating class-bit-4 bytes as lead bytes (comparing the 16-bit pair
  CONCAT11(*p, p[1]) = (p0 << 8) | p1).  Returns the match pointer, 0
  on exhaustion (the final `(~-(uint)(param_2 != uVar1) & (uint)param_1`
  yields param_1 when the NUL itself matched the needle, else 0).

Translation notes:
- Addresses native in `mem` (optional trailing arg).
- The C-locale (_strchr) path bridges to the clean bytearray-convention
  _strchr helper: the source is read from `mem` only up to and including
  its first NUL (exactly what the native code reads), the search runs
  on a scratch buffer, and the returned cursor offset is mapped back to
  the native address (None -> 0).  Observable results are identical.


Moved from the flat ``port_sync/FUN_0047631d.py`` to
``pansym/native/crt_mbschr.py`` (deep-refactor step 29i,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_0047631d.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations

from typing import MutableMapping, Optional

from pansym.native.strchr import _strchr                      # native 0x46e4c0 (clean)

mbcs_enabled: int = 0      # 0x26c822c, image-initial value
_CLASS_TABLE = 0x26C8340   # read as [0x26c8341 + c] & 4 (in `mem`)


def crt_mbschr(s: int, needle: int,
               mem: Optional[MutableMapping[int, int]] = None) -> int:
    """Mirror of 0x47631d..0x47638f (see docstring).

    s:      int (u32) — native `byte *param_1`.
    needle: int (u32) — native `uint param_2` (byte, or 16-bit pair for
            a lead byte in the MBCS path).
    Returns: int (u32) — the match pointer, or 0.
    """
    if mem is None:
        raise ValueError("UNRESOLVED: crt_mbschr needs `mem` for the "
                         "string at 0x%x" % (s,))
    s = s & 0xFFFFFFFF
    needle = needle & 0xFFFFFFFF
    if mbcs_enabled == 0:
        # C-locale: plain _strchr.  Bridge mem -> scratch bytes (read
        # only up to and including the first NUL, exactly what the
        # native scan touches), then map the cursor offset back.
        src = bytearray()
        cursor = s
        while True:
            b = mem[cursor & 0xFFFFFFFF]
            src.append(b)
            if b == 0:
                break
            cursor = (cursor + 1) & 0xFFFFFFFF
        hit = _strchr(src, needle)
        return (s + hit) & 0xFFFFFFFF if hit is not None else 0
    while True:
        uVar1 = mem[s & 0xFFFFFFFF]
        if uVar1 == 0:
            break
        if (mem[(_CLASS_TABLE + 1 + uVar1) & 0xFFFFFFFF] & 4) == 0:
            pbVar2 = s
            if needle == uVar1:
                break
        else:
            pbVar2 = (s + 1) & 0xFFFFFFFF
            if mem[(s + 1) & 0xFFFFFFFF] == 0:
                return 0
            if needle == ((uVar1 << 8)
                          | mem[(s + 1) & 0xFFFFFFFF]):
                return s
        s = (pbVar2 + 1) & 0xFFFFFFFF
    return ((~(-(1 if needle != uVar1 else 0)) & 0xFFFFFFFF)
            & s) & 0xFFFFFFFF


# Import-contract alias: callers importing the Ghidra stem keep working.
FUN_0047631d = crt_mbschr
