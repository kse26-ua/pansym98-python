"""wseq_transfer_entry (FUN_00450ae0) — FORRTL write-sequential entry
("for_wseq.c" family): cb acquire, flag decode, layout switch, then the
wseq transfer engine.

Native address range: 0x450ae0 .. 0x451003 (exclusive end), 1315 addresses,
55 basic blocks (Ghidra 12.2).
Native signature:  uint FUN_00450ae0(undefined4 param_1, int param_2,
                   uint param_3, undefined4 param_4, undefined4 param_5,
                   uint param_6)   [cdecl]
Globals touched:   s_unknown_00484060 (0x484060),
                   s_E__forrtl_build_for_wseq_c_00484068 (0x484068, .rdata).
Calls:             FUN_00456760, FUN_00456790, FUN_00455430,
                   wseq_transfer_driver, FUN_00458cb0, FUN_0044adf0.
Callers:           0x40f36c.

Translation notes:
- Write-sequential entry ("for_wseq.c" family; param_4==2 to
  FUN_00458cb0; param_1 is the caller's cell block stored at cb+0x58 by
  the callee).  On acquire status with param_3 bit0 the low word is
  returned, else FUN_00456760 reports it.  cb[0x118] bits 0x200000/
  0x400000 (param_3 bits 1/0 << 0x13) are set first plus the conditional
  bit 0x100000 from param_3 bit 5 (native XOR/AND/XOR idiom, asm
  0x450b3e..0x450b4d) and cb[0xe4] = 0.  When cb[0x118] bit0 is clear the
  flag-decode block fills cb +0x118/+0x11c/+0x120 (conditional bit
  0x200000 from param_3 bit 5, cb[0x110] byte store under the same
  0x10000 / not-in-{0,0xff} test as FUN_0044f4c0) and runs
  FUN_0044adf0(param_2, 1, 4, 2).
- Error gates: cb[0x118] & 2 -> 0xc000002f; cb[0x118] & 0x1000 with
  cb[0x11c] & 0x8000000 clear -> 0xc0000103/0xc000001f; cb[0x118] & 0x100
  -> 0xc0000100/0xc000001f; FUN_00455430(param_2, 0) failure ->
  0xc0000026.
- Layout switch (jump table 0x451004): cases 1/5 -> cb[0x2c]=cb[0x30] or
  cb[0x28], cb[0x34]=cb[0xb0]+it; 2/4 -> +4 / cb[0xb0]-8+; 3 -> byte
  writes 1/0 at target+2/+3 then +4; 6/7 -> direct, cb[0xb0]-1+; default
  (0xc0000008, 2, "E:\\forrtl_build\\for_wseq.c", 0x1c1).
- Post-switch tail: cb[0x11c] clears 0x20000/0x40000/0x2000000/0x1000000
  then sets 0x800000; when cb[0xf4]==7 (checked twice, literal) a 'K'
  (0x4b) is stored at *cb[0x2c] and cb[0x2c] advanced under cb[0x120]
  0x20, and cb[0x120] |= 0x1000; cb[0x100] = 0xffffffff; returns
  wseq_transfer_driver(param_1, param_4, param_5).
- cb access uses the _UCB model of FUN_00458cb0; +0x28/+0x30/+0x2c/+0x34
  are pointer slots (gptr/sptr), +0xb0 a dword.  wseq_transfer_driver is
  imported lazily (this batch, next file) per the cycle-breaking
  convention.


Moved from the flat ``port_sync/FUN_00450ae0.py`` to
``pansym/runtime/forrtl/wseq_transfer_entry.py`` (deep-refactor step 12,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_00450ae0.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations

from pansym.runtime.forrtl.unit_control_block_acquire import _UCB  # native 0x458cb0 cb model
from pansym.runtime.forrtl.unit_control_block_acquire import FUN_00458cb0  # native 0x458cb0
from pansym.runtime.forrtl.open_parameter_record_dispatch import FUN_0044adf0  # native 0x44adf0 (polished separately)
from pansym.runtime.forrtl.record_backspace_reposition import FUN_00455430  # native 0x455430 (polished separately)
from pansym.runtime.forrtl.error_report_basic import FUN_00456760  # native 0x456760 (polished separately)
from pansym.runtime.forrtl.error_semantics_dispatch import FUN_00456790  # native 0x456790 (polished separately)


class _Ref:
    """Opaque native address marker (string literal in .rdata)."""

    __slots__ = ("addr", "note")

    def __init__(self, addr: int, note: str = ""):
        self.addr = addr
        self.note = note

    def __repr__(self):
        return f"_Ref(0x{self.addr:08x})"


def _u32(x: int) -> int:
    """Unsigned 32-bit view of a value."""
    return x & 0xFFFFFFFF


def _i32(x: int) -> int:
    """Wrap to signed 32-bit, modelling x86 32-bit register arithmetic."""
    x &= 0xFFFFFFFF
    return x - 0x100000000 if x & 0x80000000 else x


def _c8(x: int) -> int:
    """Native (char) truncation: low 8 bits as a signed char."""
    x &= 0xFF
    return x - 0x100 if x & 0x80 else x


def _g32(cb, off: int) -> int:
    return cb.get32(off)


def _s32(cb, off: int, val: int) -> None:
    cb.set32(off, val)


def _g8(cb, off: int) -> int:
    return cb.get8(off)


def _s8(cb, off: int, val: int) -> None:
    cb.set8(off, val)


def _gptr(cb, off: int):
    """Pointer slot: ("PTR", bytearray, offset) tuple or object ref."""
    return cb.get_ptr(off)


def _sptr(cb, off: int, obj) -> None:
    cb.set_ptr(off, obj)


def _buf_off(p):
    """Normalize a ("PTR", buf, off) tuple / raw bytearray to (buf, off)."""
    if isinstance(p, tuple) and len(p) == 3 and p[0] == "PTR":
        return p[1], p[2]
    if isinstance(p, (bytearray, bytes)):
        return p, 0
    raise TypeError(f"UNRESOLVED pointer model: {p!r}")


def _ptr_add(p, n: int):
    """Native pointer + integer offset (keeps ("PTR", buf, off) shape)."""
    if isinstance(p, tuple) and len(p) == 3 and p[0] == "PTR":
        return ("PTR", p[1], p[2] + n)
    if isinstance(p, int):
        return _i32(p + n)
    raise TypeError(f"UNRESOLVED pointer arithmetic on: {p!r}")


def _s8p(p, v: int) -> None:
    """Native *p byte store for a char* (PTR tuple / bytearray)."""
    buf, off = _buf_off(p)
    buf[off] = v & 0xFF


S_UNKNOWN_00484060 = _Ref(0x484060, "unknown")
S_FORRTL_WSEQ_00484068 = _Ref(0x484068, "E:\\forrtl_build\\for_wseq.c")


def wseq_transfer_entry(param_1, param_2, param_3: int, param_4, param_5,
                        param_6: int = 0) -> int:
    """Mirror of 0x450ae0..0x451002.

    param_1: caller cell block (stored at cb+0x58 by FUN_00458cb0).
    param_2: unit number / cb out-pointer (REPLACED by FUN_00458cb0, _UCB).
    param_3: flag dword decoded into cb +0x118/+0x11c/+0x120.
    param_4, param_5: forwarded to wseq_transfer_driver.
    param_6: extra flag bits (param_3 bit31 gates & param_6 into +0x120).
    Returns: uint status (EAX).
    """
    from pansym.runtime.forrtl.wseq_transfer_driver import wseq_transfer_driver  # native 0x451020 (this batch)

    iVar3 = param_2
    # 0x450ae8-0x450afc: uVar2 = FUN_00458cb0(param_2, &param_2, param_1, 2)
    p2 = [param_2]
    uVar2 = FUN_00458cb0(param_2, p2, param_1, 2)
    param_2 = p2[0]
    uVar4 = _u32(param_3)
    if uVar2 != 0:
        # 0x450b05-0x450b18: param_3 bit0 -> low word; else report
        if (param_3 & 1) != 0:
            return uVar2 & 0xFFFF
        FUN_00456760(uVar2, 2, iVar3, S_UNKNOWN_00484060)
    # 0x450b21-0x450b6b: cb[0x118] bit pack + conditional bit 0x100000
    _s32(param_2, 0x118, (_g32(param_2, 0x118) & 0xFFF7FFFF) | ((uVar4 & 1) << 0x13))
    _s32(param_2, 0x118, (_g32(param_2, 0x118) & 0xFFEFFFFF) | ((uVar4 & 2) << 0x13))
    _s32(param_2, 0x11C,
         _g32(param_2, 0x11C) ^ ((_g32(param_2, 0x11C) ^ (uVar4 >> 5)) & 0x100000))
    _s32(param_2, 0xE4, 0)
    # 0x450b6d-0x450d9f: cb[0x118] bit0 clear -> flag-decode block
    if (_g8(param_2, 0x118) & 1) == 0:
        _s32(param_2, 0x118, (_g32(param_2, 0x118) & 0xFFBFFFFF) | ((uVar4 & 0x80) << 0xF))
        _s32(param_2, 0x11C, (_g32(param_2, 0x11C) & 0xFFFFFEFF) | ((uVar4 >> 10) & 0x100))
        _s32(param_2, 0x11C,
             ((_g32(param_2, 0x11C) ^ uVar4) & 0x8000000) ^ _g32(param_2, 0x11C))
        uVar2 = _u32(-1 if (uVar4 & 0x80000000) != 0 else 0) & param_6
        _s32(param_2, 0x11C,
             _g32(param_2, 0x11C) ^ ((_g32(param_2, 0x11C) ^ (uVar4 >> 5)) & 0x200000))
        _s32(param_2, 0x11C, (_g32(param_2, 0x11C) & 0xEFFFFFFF) | ((uVar4 & 0x8000000) << 1))
        _s32(param_2, 0x120, (_g32(param_2, 0x120) & 0xFFFFFDFF) | ((uVar4 >> 0x13) & 0x200))
        _s32(param_2, 0x120, (_g32(param_2, 0x120) & 0xFFFFFBFF) | ((uVar4 >> 0x11) & 0x400))
        _s32(param_2, 0x120, (_g32(param_2, 0x120) & 0xFFFFF7FF) | ((uVar4 >> 0x12) & 0x800))
        _s32(param_2, 0x120, (_g32(param_2, 0x120) & 0xFFFFDFFF) | ((uVar4 >> 0x10) & 0x2000))
        _s32(param_2, 0x120, (_g32(param_2, 0x120) & 0xFFFBFFFF) | ((uVar2 & 1) << 0x12))
        _s32(param_2, 0x120, (_g32(param_2, 0x120) & 0xFFFF7FFF) | ((uVar2 & 2) << 0xE))
        _s32(param_2, 0x120, (_g32(param_2, 0x120) & 0xFF9FFFFF) | ((uVar2 & 0xC) << 0x13))
        _s32(param_2, 0x11C, (_g32(param_2, 0x11C) & 0xFFFFFFFD) | ((uVar4 >> 0xF) & 2))
        cVar1 = _c8(uVar4 >> 8)
        # 0x450d38-0x450d5a: (param_3 & 0x10000) || (cVar1 != 0 && != -1)
        if ((uVar4 & 0x10000) != 0) or ((cVar1 != 0) and (cVar1 != -1)):
            _s32(param_2, 0x11C, _g32(param_2, 0x11C) | 1)
            _s8(param_2, 0x110, cVar1)
        iVar3 = FUN_0044adf0(param_2, 1, 4, 2)
        if iVar3 != 0:
            uVar4 = FUN_00456790(2, iVar3, iVar3, param_2)
            return uVar4
    iVar3 = param_2
    # 0x450da2-0x450e35: error gates
    uVar4 = _g32(param_2, 0x118)
    if (uVar4 & 2) != 0:
        uVar4 = FUN_00456790(1, 0xC000002F, 0xC000002F, param_2)
        return uVar4
    if ((uVar4 & 0x1000) != 0) and ((_g32(param_2, 0x11C) & 0x8000000) == 0):
        uVar4 = FUN_00456790(1, 0xC0000103, 0xC000001F, param_2)
        return uVar4
    if (uVar4 & 0x100) != 0:
        uVar4 = FUN_00456790(1, 0xC0000100, 0xC000001F, param_2)
        return uVar4
    iVar5 = FUN_00455430(param_2, 0)
    if iVar5 != 0:
        uVar4 = FUN_00456790(1, 0xC0000026, 0xC0000026, iVar3)
        return uVar4
    # 0x450e35-0x450f18: layout switch (jump table 0x451004)
    kind = _g8(iVar3, 0x10C)
    if kind in (1, 5):
        p30 = _gptr(iVar3, 0x30)
        if not p30:   # unset slot models the native NULL pointer
            p28 = _gptr(iVar3, 0x28)
            _sptr(iVar3, 0x2C, p28)
            _sptr(iVar3, 0x34, _ptr_add(p28, _g32(iVar3, 0xB0)))
        else:
            _sptr(iVar3, 0x2C, p30)
            _sptr(iVar3, 0x34, _ptr_add(p30, _g32(iVar3, 0xB0)))
    elif kind in (2, 4):
        if not _gptr(iVar3, 0x30):   # unset slot models the native NULL pointer
            _sptr(iVar3, 0x2C, _ptr_add(_gptr(iVar3, 0x28), 4))
        else:
            _sptr(iVar3, 0x2C, _ptr_add(_gptr(iVar3, 0x30), 4))
        _sptr(iVar3, 0x34,
              _ptr_add(_gptr(iVar3, 0x2C), _i32(_g32(iVar3, 0xB0)) + -8))
    elif kind == 3:
        if not _gptr(iVar3, 0x30):   # unset slot models the native NULL pointer
            _s8p(_ptr_add(_gptr(iVar3, 0x28), 2), 1)
            _s8p(_ptr_add(_gptr(iVar3, 0x28), 3), 0)
            iVar5 = _gptr(iVar3, 0x28)
        else:
            _s8p(_ptr_add(_gptr(iVar3, 0x30), 2), 1)
            _s8p(_ptr_add(_gptr(iVar3, 0x30), 3), 0)
            iVar5 = _gptr(iVar3, 0x30)
        _sptr(iVar3, 0x2C, _ptr_add(iVar5, 4))
        _sptr(iVar3, 0x34, _ptr_add(iVar5, _i32(_g32(iVar3, 0xB0)) + 4))
    elif kind in (6, 7):
        iVar5 = _gptr(iVar3, 0x30)
        if not iVar5:   # unset slot models the native NULL pointer
            iVar5 = _gptr(iVar3, 0x28)
        _sptr(iVar3, 0x2C, iVar5)
        _sptr(iVar3, 0x34, _ptr_add(iVar5, _i32(_g32(iVar3, 0xB0)) + -1))
    else:
        FUN_00456760(0xC0000008, 2, S_FORRTL_WSEQ_00484068, 0x1C1)
    # 0x450f18-0x450fe1: post-switch tail
    _s32(param_2, 0x11C, _g32(param_2, 0x11C) & 0xFFFDFFFF)
    _s32(param_2, 0xD0, 0)
    _s32(param_2, 0xD4, 0)
    _s32(param_2, 0x11C, _g32(param_2, 0x11C) & 0xFFFBFFFF)
    _s32(param_2, 0x11C, _g32(param_2, 0x11C) & 0xFDFFFFFF)
    _s32(param_2, 0x11C, _g32(param_2, 0x11C) & 0xFEFFFFFF)
    _s32(param_2, 0x11C, _g32(param_2, 0x11C) | 0x800000)
    if _g32(param_2, 0xF4) == 7:
        if (_g8(param_2, 0x120) & 0x20) != 0:
            _s8p(_gptr(param_2, 0x2C), 0x4B)          # native 'K'
            _sptr(param_2, 0x2C, _ptr_add(_gptr(param_2, 0x2C), 1))
        if _g32(param_2, 0xF4) == 7:
            _s32(param_2, 0x120, _g32(param_2, 0x120) | 0x1000)
    _s32(param_2, 0x100, 0xFFFFFFFF)
    uVar4 = wseq_transfer_driver(param_1, param_4, param_5)
    return uVar4


# Legacy aliases added by the RUNNABLE stage (raw-name importers).
FUN_00450ae0 = wseq_transfer_entry  # legacy alias for raw importers
