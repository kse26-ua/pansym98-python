"""crt_strdup — CRT _strdup (Pansym98.exe @ 0x476390).

Native address range: 0x476390 .. 0x4763bb (exclusive end), 43 addresses,
7 basic blocks (Ghidra 12.2).
Native signature:  undefined4 FUN_00476390(char *param_1)   [cdecl]
Frame:            PUSH ESI
Calls:            _strlen (0x4716a0; clean), _malloc (0x46e1b3; clean),
                  FUN_00471790 (0x471790, crt_strcpy_tramp; clean)
Caller:           0x471a5f (crt_environ_table_copy)

What it does (literal):
  CRT _strdup: NULL -> 0; else _malloc(_strlen(param_1) + 1) and a
  crt_strcpy_tramp(dst, src) copy; returns the new block (or 0).

Translation notes:
- Addresses native in `mem` (optional trailing arg).
- All three callees are polished clean but use the bytearray/bytes-like
  buffer convention, so the source string is bridged out of `mem` (read
  only up to and including its first NUL — exactly what the native
  strlen+strcpy touch), the copy runs on a scratch destination, and the
  result is written back into `mem` at the _malloc arena address.
  Observable memory content and the returned address are identical.


Moved from the flat ``port_sync/FUN_00476390.py`` to
``pansym/native/crt_strdup.py`` (deep-refactor step 29i,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_00476390.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations

from typing import MutableMapping, Optional

from pansym.native.heap import _malloc                    # native 0x46e1b3 (clean)
from pansym.native.strlen import _strlen                    # native 0x4716a0 (clean)
from pansym.native.crt_strcpy_tramp import crt_strcpy_tramp      # native 0x471790 (clean)


def crt_strdup(s: int,
               mem: Optional[MutableMapping[int, int]] = None) -> int:
    """Mirror of 0x476390..0x4763ba (see docstring).

    s:       int (u32) — native `char *param_1` (0 == NULL).
    Returns: int (u32) — the new arena block address, or 0.
    """
    if s != 0:
        if mem is None:
            raise ValueError("UNRESOLVED: crt_strdup needs `mem` for the "
                             "source string at 0x%x" % (s & 0xFFFFFFFF))
        s = s & 0xFFFFFFFF
        # Bridge the source out of `mem` (through the first NUL,
        # exactly the bytes strlen/strcpy read).
        src = bytearray()
        cursor = s
        while True:
            b = mem[cursor & 0xFFFFFFFF]
            src.append(b)
            if b == 0:
                break
            cursor = (cursor + 1) & 0xFFFFFFFF
        # 0x47639c-0x4763a3: _strlen(param_1) ; PUSH EAX ; INC ; _malloc
        length = _strlen(src)
        block = _malloc((length + 1) & 0xFFFFFFFF)
        if block != 0:
            # 0x4763ae-0x4763b8: crt_strcpy_tramp(block, param_1)
            dst = bytearray(length + 1)
            crt_strcpy_tramp(dst, src)
            for i, b in enumerate(dst):
                mem[(block + i) & 0xFFFFFFFF] = b
            return block & 0xFFFFFFFF
    return 0


# Import-contract alias: callers importing the Ghidra stem keep working.
FUN_00476390 = crt_strdup
