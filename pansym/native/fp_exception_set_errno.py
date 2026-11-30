"""fp_exception_set_errno — polished from FUN_00478251 (Pansym98.exe @ 0x478251).

Native address range: 0x478251 .. 0x478277 (exclusive end), 38 addresses,
6 basic blocks (Ghidra 12.2).
Native signature:  undefined FUN_00478251()  [__cdecl: plain RET x2]
Frame:             none (leaf; uses [ESP+4] directly)
Globals touched:   _DAT_00607734 (dword @ 0x607734, written)
Calls:            -
Callers:          0x476a70

What it does (literal):
  Stores a small code into the CRT errno dword at 0x607734 based on the
  floating-point exception type code in param_1:
      param_1 == 1    -> 0x21   (EDOM,  domain error)
      1 < param_1 < 4 -> 0x22   (ERANGE, range error; param_1 in {2, 3})
      otherwise       -> no store
  (CMP EAX,1; JZ 21; JLE done; CMP EAX,3; JG done; store 0x22.)

Translation notes:
- The global is a module-level slot; FUN_00476d28 (another module) keeps its
  own slot for the same native address, per project convention.
- POLISH NOTE: function renamed fp_exception_set_errno; the 0x21/0x22 codes
  are CRT EDOM/ERANGE respectively.  No behavioural change.


Moved from the flat ``port_sync/FUN_00478251.py`` to
``pansym/native/fp_exception_set_errno.py`` (deep-refactor step 29k,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_00478251.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations

# CRT errno dword @ 0x607734 (native _DAT_00607734; other modules keep
# their own slot for the same native address, per project convention).
_crt_errno: int = 0


def fp_exception_set_errno(param_1: int) -> None:
    """Mirror of 0x478251..0x478277.

    param_1: int (i32) — native `int param_1`, the fp-exception type code.
    Returns: None (void).
    """
    global _crt_errno
    # 0x478251-0x478255: MOV EAX,[ESP+4]; CMP EAX,1; JZ 0x47826c
    if param_1 == 1:
        # 0x47826c-0x478273: MOV dword [0x607734],0x21; RET  (EDOM)
        _crt_errno = 0x21
        return
    # 0x478256-0x47825a: JLE 0x478276 (param_1 <= 1, i.e. < 1 here); RET
    if param_1 < 1:
        return
    # 0x478258-0x47825c: CMP EAX,3; JG 0x478276; RET
    if param_1 > 3:
        return
    # 0x47825e-0x478265: MOV dword [0x607734],0x22; RET  (ERANGE)
    _crt_errno = 0x22
    return


# Backward-compatible alias: the raw translation used the Ghidra name.
FUN_00478251 = fp_exception_set_errno
