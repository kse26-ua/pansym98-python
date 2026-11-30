"""wseq_subrecord_length_write (FUN_00451e40) — sub-record length-field
writer for the write-sequential engine, dispatched on cb[0x10c] layout mode.

Native address range: 0x451e40 .. 0x451f4e (exclusive end), 270 addresses,
15 basic blocks (Ghidra 12.2).
Native signature:  undefined4 FUN_00451e40(int param_1, int param_2)
                   [cdecl]
Globals touched:   s_E__forrtl_build_for_wseq_c_004840bc (0x4840bc, .rdata).
Calls:             FUN_00456760.
Callers:           0x451020.

Translation notes:
- Sub-record length-field writer for the write-sequential engine, dispatched
  on cb[0x10c] (layout mode).  Modes 1/5/6/7 return 0 immediately; mode 3
  writes the 16-bit (param_2 - 2) value little-endian at *cb[0x30] (or
  *cb[0x28] when cb[0x30] is null); modes 2/4 write the 32-bit (param_2 - 4)
  value at *cb[0x30] (or *cb[0x28]), byte-reversed when cb[0x11c] bit 2 is
  set (big-endian store); default reports FUN_00456760(0xc0000008, 2,
  "E:\\forrtl_build\\for_wseq.c", 0xa5f) then returns 0.
- cb[0x28]/cb[0x30] are pointer slots (gptr/sptr); the byte stores use
  _s8p on _ptr_add-derived cursors.  param_2._2_1_ / _3_1_ are the native
  high-byte extractions of (param_2 - 4).


Moved from the flat ``port_sync/FUN_00451e40.py`` to
``pansym/runtime/forrtl/wseq_subrecord_length_write.py`` (deep-refactor step 12,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_00451e40.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations

from pansym.runtime.forrtl.unit_control_block_acquire import _UCB  # native 0x458cb0 cb model
from pansym.runtime.forrtl.error_report_basic import FUN_00456760  # native 0x456760 (polished separately)


class _Ref:
    """Opaque native address marker (string literal in .rdata)."""

    __slots__ = ("addr", "note")

    def __init__(self, addr: int, note: str = ""):
        self.addr = addr
        self.note = note

    def __repr__(self):
        return f"_Ref(0x{self.addr:08x})"


def _u32(x: int) -> int:
    return x & 0xFFFFFFFF


def _i32(x: int) -> int:
    x &= 0xFFFFFFFF
    return x - 0x100000000 if x & 0x80000000 else x


def _g32(cb, off: int) -> int:
    return cb.get32(off)


def _g8(cb, off: int) -> int:
    return cb.get8(off)


def _gptr(cb, off: int):
    return cb.get_ptr(off)


def _buf_off(p):
    if isinstance(p, tuple) and len(p) == 3 and p[0] == "PTR":
        return p[1], p[2]
    if isinstance(p, (bytearray, bytes)):
        return p, 0
    raise TypeError(f"UNRESOLVED pointer model: {p!r}")


def _ptr_add(p, n: int):
    if isinstance(p, tuple) and len(p) == 3 and p[0] == "PTR":
        return ("PTR", p[1], p[2] + n)
    if isinstance(p, int):
        return _i32(p + n)
    raise TypeError(f"UNRESOLVED pointer arithmetic on: {p!r}")


def _s8p(p, v: int) -> None:
    buf, off = _buf_off(p)
    buf[off] = v & 0xFF


S_FORRTL_WSEQ_004840BC = _Ref(0x4840BC, "E:\\forrtl_build\\for_wseq.c")


def wseq_subrecord_length_write(param_1, param_2: int) -> int:
    """Mirror of 0x451e40..0x451f4d.

    param_1: unit control block (_UCB).  param_2: length value to encode.
    Returns: 0 (always; the default arm reports via FUN_00456760 first).
    """
    kind = _g8(param_1, 0x10C)
    if kind in (1, 5, 6, 7):
        return 0
    if kind == 3:
        # 0x451e70-0x451eb5: 16-bit (param_2 - 2) at cb[0x30]/cb[0x28]
        uVar2 = _u32(param_2 + -2) & 0xFF
        uVar4 = (_u32(param_2 + -2) >> 8) & 0xFF
        if _gptr(param_1, 0x30) == 0:
            _s8p(_gptr(param_1, 0x28), uVar2)
            _s8p(_ptr_add(_gptr(param_1, 0x28), 1), uVar4)
            return 0
        _s8p(_gptr(param_1, 0x30), uVar2)
        _s8p(_ptr_add(_gptr(param_1, 0x30), 1), uVar4)
        return 0
    if kind in (2, 4):
        # 0x451eb7-0x451f48: 32-bit (param_2 - 4), endian per cb[0x11c] bit 2
        iVar3 = _u32(param_2 + -4)
        uVar2 = iVar3 & 0xFF
        uVar4 = (iVar3 >> 8) & 0xFF
        b2 = (iVar3 >> 0x10) & 0xFF   # native param_2._2_1_
        b3 = (iVar3 >> 0x18) & 0xFF   # native param_2._3_1_
        if _gptr(param_1, 0x30) == 0:
            if (_g8(param_1, 0x11C) & 2) == 0:
                _s8p(_gptr(param_1, 0x28), uVar2)
                _s8p(_ptr_add(_gptr(param_1, 0x28), 1), uVar4)
                _s8p(_ptr_add(_gptr(param_1, 0x28), 2), b2)
                _s8p(_ptr_add(_gptr(param_1, 0x28), 3), b3)
                return 0
            _s8p(_gptr(param_1, 0x28), b3)
            _s8p(_ptr_add(_gptr(param_1, 0x28), 1), b2)
            _s8p(_ptr_add(_gptr(param_1, 0x28), 2), uVar4)
            _s8p(_ptr_add(_gptr(param_1, 0x28), 3), uVar2)
            return 0
        puVar1 = _gptr(param_1, 0x30)
        if (_g8(param_1, 0x11C) & 2) == 0:
            _s8p(puVar1, uVar2)
            _s8p(_ptr_add(puVar1, 1), uVar4)
            _s8p(_ptr_add(puVar1, 2), b2)
            _s8p(_ptr_add(puVar1, 3), b3)
            return 0
        _s8p(puVar1, b3)
        _s8p(_ptr_add(puVar1, 1), b2)
        _s8p(_ptr_add(puVar1, 2), uVar4)
        _s8p(_ptr_add(puVar1, 3), uVar2)
        return 0
    # default
    FUN_00456760(0xC0000008, 2, S_FORRTL_WSEQ_004840BC, 0xA5F)
    return 0
