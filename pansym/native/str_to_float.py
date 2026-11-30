"""str_to_float — CRT __atoflt: decimal string -> float (Pansym98.exe @ 0x47677a).

Native address range: 0x47677a .. 0x4767a7 (exclusive end), 45 addresses,
3 basic blocks (Ghidra 12.2).
Native signature:  undefined FUN_0047677a()  [unknown]; Ghidra body
                   signature: void FUN_0047677a(undefined4 param_1,
                   undefined4 param_2)  [__cdecl]
Frame:            PUSH EBP frame, SUB ESP,0xc (local_10[12] at [EBP-0xc]),
                  LEAVE/RET
Globals touched:  DAT_0048afd8 (via x87ext_pack_float -> x87ext_pack_ieee)
Calls:            FUN_004775f7 (0x4775f7, CRT __strgtold12 scanner),
                  x87ext_pack_float (0x476737)
Callers:          __fassign (0x471bff)

What it does (literal):
  Identical structure to str_to_double, but packs with the format record
  at DAT_0048afd8: FUN_004775f7(local_10, &src, src, 0, 0, 0, 0)
  then x87ext_pack_float(local_10, dst).  Both return values are dropped.
  (__fassign uses this wrapper for the in-place / single-dword float
  assignment path.)

Translation notes:
- UNRESOLVED (modelled): the native stack frame address of local_10 is
  modelled inside `mem` at _LFRAME12 (12 bytes), following the slice's
  scratch-frame convention (cf. _LCPINFO in FUN_00474acc).  `mem` must
  cover _LFRAME12+12.  A distinct address from str_to_double's is used so
  the two functions can operate on the same image.
- FUN_004775f7's translation takes pythonic arguments (bytearray dest,
  _I32 endptr slot, bytes-like source), so the native call is bridged:
  the string bytes are taken from `mem` at src up to the first NUL
  (C string semantics), and the native `&src` endptr slot — written
  by the callee but never read afterwards — is modelled as a private
  _I32 initialised with src's value.
- `mem` must also hold the format record at 0x48afd8 (read by
  x87ext_pack_ieee) and the destination image at dst.


Moved from the flat ``port_sync/FUN_0047677a.py`` to
``pansym/native/str_to_float.py`` (deep-refactor step 29j,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_0047677a.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations

from typing import MutableMapping, Optional

# Modelled stack frame address of local_10 (12 bytes) inside `mem`.
_LFRAME12 = 0x1F003000


def _u32(x: int) -> int:
    """Wrap to unsigned 32-bit, modelling x86 32-bit register arithmetic."""
    return x & 0xFFFFFFFF


def str_to_float(dst: int, src: int,
                 mem: Optional[MutableMapping[int, int]] = None) -> None:
    """Mirror of 0x47677a..0x4767a6.

    dst: int (u32) — native `undefined4 param_1` (output float).
    src: int (u32) — native `undefined4 param_2` (NUL-terminated
         decimal string address in `mem`).
    Returns: None.
    """
    if mem is None:
        raise ValueError("UNRESOLVED: str_to_float needs `mem` (image, "
                         "format record at 0x48afd8, string at src, "
                         "and scratch frame at 0x%x)" % _LFRAME12)
    # 0x47677a-0x476785: frame setup; XOR EAX,EAX x4 -> the four trailing
    #                    zero args of FUN_004775f7.
    # 0x476786-0x476798: FUN_004775f7(local_10, &src, src, 0, 0, 0, 0)
    # C-string seam: bytes of the literal at src up to first NUL.
    import pansym.native.str_to_ld12 as _strgtold12  # native 0x4775f7 (raw slice; polished at files.txt index 563)
    end = mem.index(0, src)
    src_bytes = bytes(mem[src:end + 1])            # include NUL
    endptr = _strgtold12._I32(src)                 # native &src slot
    local_10 = bytearray(0x0c)
    _strgtold12.FUN_004775f7(local_10, endptr, src_bytes, 0, 0, 0, 0)
    # local_10 ([EBP-0xc], 12 bytes) now holds the _LDOUBLE12; copy it
    # into the modelled frame address in `mem` for the mem-based callee.
    mem[_LFRAME12:_LFRAME12 + 0x0c] = local_10
    # 0x476799-0x4767a0: FUN_00476737(local_10, dst)
    from pansym.native.x87ext_pack_float import x87ext_pack_float  # native 0x476737
    x87ext_pack_float(_LFRAME12, dst, mem)
    # 0x4767a1-0x4767a6: ADD ESP,0x24 ; LEAVE ; RET (results dropped)
    return None


# Import-contract alias: callers importing the Ghidra stem keep working.
FUN_0047677a = str_to_float
