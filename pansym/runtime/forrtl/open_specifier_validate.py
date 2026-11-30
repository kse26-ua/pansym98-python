"""open_specifier_validate (FUN_0044b450) — OPEN-specifier validation and
consistency pass over the device control block, Pansym98.exe.

Native: 0x44b450 .. 0x44b630 (exclusive end), 480 addresses, 48 basic
blocks (Ghidra 12.2).  Caller: 0x44a820 (open_unit_control_dispatch).
Callee: 0x44b660 (open_convert_specifier_apply).

Native signature:  int FUN_0044b450(int param_1, int param_2)   [cdecl]

Verified semantics (preserved from the literal translation):
- param_1[0xc] (carriage control): 1 -> clear cb[0x118] bit 0x4000; 2 ->
  set it; 0 -> leave; other -> return 0xc0000030 + (bit28 of cb[0x11c] ?
  0x20d : 0) (the NEG/SBB idiom; the Ghidra pseudo's -(uint)(...)
  rendering verified).
- param_1[0x18] in [1,3] -> store byte cb[0x10e] = value (signed range
  check; JLE/JG gates verified); outside -> return 0xc0000030 + (bit28 ?
  0x2c2 : 0).
- switch(param_1[0x6c]) (4-entry table at 0x44b630): 0 -> nothing; 1 ->
  byte cb[0x111] = 0x27; 2 -> 0; 3 -> 0x22; default -> return 0xc0000030
  + (bit28 ? 0x2bf : 0).
- switch(param_1[0x28]) (7-entry table at 0x44b640, cases 0..6, default ->
  return 0xc0000030): case 0 -> skip; case 1 -> if (cb[0x118]&0x10)
  return 0xc000002e else skip; case 2 -> shared flag-update; case 3 -> if
  (cb[0x118]&0x10) return 0xc000002e else OR 0x40 only; case 4 -> same
  gate, OR 0x80 only; cases 5/6 -> if (cb[0x118]&0x10) return 0xc000002e
  else shared flag-update.  Shared update: if (cb[0x118]&2) return
  0xc000002e; cb[0x118] |= 0x20; if param_1[0x28] == 5 also |= 0x40, if
  == 6 also |= 0x80 (== 2 -> no second store), then store.
- param_1[0x70]: 0 -> nothing; 1 -> cb[0x11c] &= 0xffffff7f; 2 ->
  cb[0x11c] = (cb[0x11c]>>1 & 0x80) | (cb[0x11c] & 0xffffff7f); other ->
  return 0xc0000030 + (bit28 ? 0x2c1 : 0).
- Final: if (cb[0x118]&0x200) == 0 && (cb[0x11c]&0x60000000) == 0 ->
  return 0; else iVar1 = open_convert_specifier_apply(cb, spec_block);
  return iVar1 if != 0 else 0.

VERIFIED AGAINST CAPSTONE 5.0.7 + PE IMAGE BYTES: both jump tables decoded
from the image (4 and 7 entries, ending exactly at the following data); the
Ghidra asm.txt visually swaps the [0x118]-modify blocks (its listing places
the OR CH,0x40 block before the AND CH,0xbf block) -- capstone resolves it:
case 1 = AND 0xffffbfff at 0x44b48f, case 2 = OR 0x4000 at 0x44b484, BOTH
storing via the shared 0x44b498 store.  The pseudo's rendering is correct.
0xc000002e = -0x3fffffd2 (returned directly by native MOV EAX,0xc000002e).

Model notes: cb is the unit control block.  The polished caller
open_unit_control_dispatch (0x44a820) passes the bytearray-backed _UCB
(get32/set32/get8/set8); the raw dword-list model (list of 32-bit cells,
cb[X>>2], byte fields packed per _wr_cb8) is kept as a fallback.  param_1
is the 39-dword specifier block (list).  cb byte fields are read via _g8
(native reads the byte at cb+0x118 for the & 0x10 gate -- MOVSX-free byte
load, same value either way).


Moved from the flat ``port_sync/FUN_0044b450.py`` to
``pansym/runtime/forrtl/open_specifier_validate.py`` (deep-refactor step 11,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_0044b450.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations

from pansym.runtime.forrtl.open_convert_specifier_apply import open_convert_specifier_apply  # native 0x44b660


def _g32(cb, off: int) -> int:
    """Dword at cb+off (_UCB get32 API, else raw dword-list model)."""
    if hasattr(cb, "get32"):
        return cb.get32(off) & 0xFFFFFFFF
    return cb[off >> 2] & 0xFFFFFFFF


def _s32(cb, off: int, val: int) -> None:
    """Store dword at cb+off."""
    if hasattr(cb, "set32"):
        cb.set32(off, val)
    else:
        cb[off >> 2] = val & 0xFFFFFFFF


def _g8(cb, off: int) -> int:
    """Byte at cb+off."""
    if hasattr(cb, "get8"):
        return cb.get8(off) & 0xFF
    i = off >> 2
    return (cb[i] >> ((off & 3) * 8)) & 0xFF


def _s8(cb, off: int, val: int) -> None:
    """Store byte at cb+off."""
    if hasattr(cb, "set8"):
        cb.set8(off, val)
        return
    i = off >> 2
    sh = (off & 3) * 8
    cb[i] = (cb[i] & ~(0xFF << sh) & 0xFFFFFFFF) | ((val & 0xFF) << sh)


def open_specifier_validate(spec_block: list, cb) -> int:
    """Mirror of 0x44b450..0x44b62b.

    spec_block: 39-dword OPEN-specifier block (list) filled by
    open_specifier_dispatch (0x44b0f0).  cb: unit control block (_UCB or
    dword list).  Returns 0 or a status dword.
    """
    # ---- spec_block[0xc]: carriage control -> cb[0x118] bit 0x4000 ----
    iVar1 = spec_block[0xC >> 2]
    if iVar1 != 0:
        if iVar1 == 1:
            uVar2 = _g32(cb, 0x118) & 0xFFFFBFFF   # 0x44b48f: and ch,0xbf
        else:
            if iVar1 != 2:
                return ((-1 if (_g32(cb, 0x11C) & 0x10000000) != 0 else 0)
                        & 0x20D) + 0xC0000030
            uVar2 = _g32(cb, 0x118) | 0x4000       # 0x44b484: or ch,0x40
        _s32(cb, 0x118, uVar2)                     # shared store 0x44b498
    # ---- spec_block[0x18]: -> byte cb[0x10e] ----
    iVar1 = spec_block[0x18 >> 2]
    if iVar1 != 0:
        if iVar1 < 1 or 3 < iVar1:
            return ((-1 if (_g32(cb, 0x11C) & 0x10000000) != 0 else 0)
                    & 0x2C2) + 0xC0000030
        _s8(cb, 0x10E, iVar1 & 0xFF)
    # ---- switch(spec_block[0x6c]): byte cb[0x111] (table at 0x44b630) ----
    if spec_block[0x6C >> 2] == 1:
        _s8(cb, 0x111, 0x27)
    elif spec_block[0x6C >> 2] == 2:
        _s8(cb, 0x111, 0)
    elif spec_block[0x6C >> 2] == 3:
        _s8(cb, 0x111, 0x22)
    elif spec_block[0x6C >> 2] != 0:
        return ((-1 if (_g32(cb, 0x11C) & 0x10000000) != 0 else 0)
                & 0x2BF) + 0xC0000030
    # ---- switch(spec_block[0x28]): cb[0x118] flag update ---------------
    # (0x44b640 7-entry table verified)
    sel = spec_block[0x28 >> 2]
    if sel == 0:
        pass                           # switchD_0044b506_caseD_0
    elif sel == 1:
        if (_g8(cb, 0x118) & 0x10) != 0:
            return -0x3FFFFFD2         # 0xc000002e
        # else -> caseD_0
    elif sel == 2:
        # shared flag-update (caseD_2)
        if (_g32(cb, 0x118) & 2) != 0:
            return -0x3FFFFFD2
        uVar2 = _g32(cb, 0x118) | 0x20
        _s32(cb, 0x118, uVar2)
        if spec_block[0x28 >> 2] == 5:  # unreachable for sel==2 (dead per asm)
            uVar2 = uVar2 | 0x40
            _s32(cb, 0x118, uVar2)
        elif spec_block[0x28 >> 2] == 6:  # unreachable for sel==2
            uVar2 = uVar2 | 0x80
            _s32(cb, 0x118, uVar2)
        # sel==2 -> caseD_0 (no second store)
    elif sel == 3:
        uVar2 = _g32(cb, 0x118)
        if (uVar2 & 0x10) != 0:
            return -0x3FFFFFD2
        _s32(cb, 0x118, uVar2 | 0x40)      # LAB_0044b553 arm
    elif sel == 4:
        uVar2 = _g32(cb, 0x118)
        if (uVar2 & 0x10) != 0:
            return -0x3FFFFFD2
        _s32(cb, 0x118, uVar2 | 0x80)      # LAB_0044b55d arm
    elif sel == 5 or sel == 6:
        if (_g8(cb, 0x118) & 0x10) != 0:
            return -0x3FFFFFD2
        # shared flag-update (caseD_2)
        if (_g32(cb, 0x118) & 2) != 0:
            return -0x3FFFFFD2
        uVar2 = _g32(cb, 0x118) | 0x20
        _s32(cb, 0x118, uVar2)
        if spec_block[0x28 >> 2] == 5:
            _s32(cb, 0x118, uVar2 | 0x40)
        else:  # == 6
            _s32(cb, 0x118, uVar2 | 0x80)
    else:
        return -0x3FFFFFD0             # 0xc0000030
    # ---- switchD_0044b506_caseD_0: spec_block[0x70] -> cb[0x11c] bit 0x80
    iVar1 = spec_block[0x70 >> 2]
    if iVar1 != 0:
        if iVar1 == 1:
            _s32(cb, 0x11C, _g32(cb, 0x11C) & 0xFFFFFF7F)
        else:
            if iVar1 != 2:
                return ((-1 if (_g32(cb, 0x11C) & 0x10000000) != 0 else 0)
                        & 0x2C1) + 0xC0000030
            _s32(cb, 0x11C, ((_g32(cb, 0x11C) >> 1) & 0x80) | (
                _g32(cb, 0x11C) & 0xFFFFFF7F))
    # ---- final consistency check / open_convert_specifier_apply --------
    if ((_g32(cb, 0x118) & 0x200) == 0
            and (_g32(cb, 0x11C) & 0x60000000) == 0):
        return 0
    iVar1 = open_convert_specifier_apply(cb, spec_block)   # 0x44b660(cb, spec)
    if iVar1 == 0:
        return 0
    return iVar1


# Backward-compatible native alias.
FUN_0044b450 = open_specifier_validate
