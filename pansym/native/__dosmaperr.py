"""__dosmaperr — CRT Win32-error -> errno mapper (Pansym98.exe @ 0x4769a1).

Native address range: 0x4769a1 .. 0x476a08 (exclusive end), 103 addresses,
11 basic blocks (Ghidra 12.2).
Native signature:  undefined FUN_004769a1(uint param_1)
                   [__cdecl: plain RET, caller cleans]
Frame:             none (leaf)
Globals touched:   crt_doserrno @ 0x607738 (dword, written = oserr);
                   crt_errno    @ 0x607734 (dword, written = mapped errno);
                   errtable at 0x48aff8 .. 0x48b160 (45 dword-pair entries,
                   read-only here)
Calls:            -
Callers:          0x474676, 0x474d75, 0x478453, 0x4745dc, 0x476d7f

What it does (literal):
  Stores oserr into _doserrno (0x607738), then linear-scans the 45-entry
  CRT errtable at 0x48aff8 (keys at +i*8, errno values at +i*8+4) for a
  matching Win32 error; on a hit it stores the paired errno into errno
  (0x607734) and returns.  On a miss:
    0x13 <= oserr <= 0x24  -> 0x0d (13)
    oserr <  0xbc          -> 0x16 (22)
    0xbc <= oserr <= 0xca  -> 0x08 (8)
    oserr >  0xca          -> 0x16 (22)
  (All range compares are unsigned: JC/JA/JBE in the asm.)

Translation notes:
- Verified against the asm: the JC at 0x4769e6 (oserr < 0xbc) targets the
  0x16 store, NOT the 0x08 store — Ghidra's pseudocode renders the same
  control flow via the comma expression
  `if ((param_1 < 0xbc) || (_DAT_00607734 = 8, 0xca < param_1))`.  The
  pseudocode and asm agree; the code above follows both.
- UNRESOLVED: the 45 errtable entries at 0x48aff8..0x48b160 are image data
  not present in the .pseudo/.asm artifacts; the table is modelled
  zero-filled.  A hit can therefore never fire in the model (all keys are
  0, so an oserr == 0 would spuriously "hit" entry 0 with value 0 —
  documented behavior, not a translation guess).


Moved from the flat ``port_sync/FUN_004769a1.py`` to
``pansym/native/__dosmaperr.py`` (deep-refactor step 29j,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_004769a1.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations
from pansym.native.cells import SharedI32 as _SI32, SharedF64 as _SF64, SharedI32Arr as _SI32Arr, SharedF64Arr as _SF64Arr, SharedF32Arr as _SF32Arr  # VERIFY-stage shared native-cell store


def _u32(x: int) -> int:
    """Wrap to unsigned 32-bit, modelling x86 32-bit register arithmetic."""
    return x & 0xFFFFFFFF


def _i32(x: int) -> int:
    """Wrap to signed 32-bit, modelling x86 32-bit register arithmetic."""
    x &= 0xFFFFFFFF
    return x - 0x100000000 if x & 0x80000000 else x


# 45 dword-pair errtable entries: Win32 error codes at 0x48aff8 + i*8,
# errno values at +4.
# UNRESOLVED: contents not available in the decompiled artifacts; modelled
# as zero-filled (see module docstring).
_ERRTABLE_KEYS = [0] * 45      # native base 0x48aff8, stride 8
_ERRTABLE_VALUES = [0] * 45    # native base 0x48affc, stride 8


class _I32:
    """One signed 32-bit global slot; models a dword-ptr CRT global."""
    __slots__ = ("value",)

    def __init__(self, value: int = 0) -> None:
        self.value = _i32(value)

    # pointer-deref interop: callees modelled with the [0] cell
    # convention read/write *param through subscript.
    def __getitem__(self, idx):
        return self.value

    def __setitem__(self, idx, v):
        self.value = v
# CRT globals at their native addresses.
crt_doserrno = _SI32(0x607738)    # @ 0x607738  — MSVCRT _doserrno, written = oserr (arena-backed: shared native cell)
crt_errno = _SI32(0x607734)       # @ 0x607734  — MSVCRT errno, receives mapped code (arena-backed: shared native cell)


def __dosmaperr(oserr: int) -> None:
    """Mirror of 0x4769a1..0x476a08 (CRT _dosmaperr).

    oserr: int (unsigned 32-bit semantics) — Win32 error code, native
           `uint param_1`.
    Returns: None.
    """
    oserr = _u32(oserr)

    # 0x4769a1-0x4769aa: XOR EDX,EDX (i = 0);
    #                   MOV [0x607738],ECX (oserr -> _doserrno);
    #                   MOV EAX,0x48aff8
    i = 0
    crt_doserrno.value = _i32(oserr)

    # 0x4769b2-0x4769c0: do {
    #   CMP ECX,[EAX]; JZ hit; ADD EAX,8; INC EDX; CMP EAX,0x48b160; JL loop }
    while True:
        if oserr == _u32(_ERRTABLE_KEYS[i]):
            # 0x4769d6 hit: EAX = [EDX*8 + 0x48affc]; MOV [0x607734],EAX
            crt_errno.value = _i32(_ERRTABLE_VALUES[i])
            return
        i += 1
        if not (0x48AFF8 + i * 8 < 0x48B160):
            break

    # 0x4769c2-0x4769cd: CMP ECX,0x13; JC past; CMP ECX,0x24; JA past;
    #                   MOV [0x607734],0xd; RET
    if 0x13 <= oserr <= 0x24:
        crt_errno.value = 0x0D
        return

    # 0x4769e3-0x476a07:
    #   CMP ECX,0xbc; JC 0x476a01 (0x16 store)
    #   CMP ECX,0xca; MOV [0x607734],8; JBE ret; MOV [0x607734],0x16; RET
    if oserr < 0xBC:
        crt_errno.value = 0x16
    elif oserr <= 0xCA:
        crt_errno.value = 0x08
    else:
        crt_errno.value = 0x16
    return


# Import-contract alias: callers importing the Ghidra stem keep working.
FUN_004769a1 = __dosmaperr
