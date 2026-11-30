"""data_transfer_mode_entry (FUN_0044f4c0) — FORRTL data-transfer-mode
entry: unit acquire (mode 7), flag decode, record advance, then the
implied-DO transfer driver.

Native address range: 0x44f4c0 .. 0x44f9cb (exclusive end), 1291 addresses,
58 basic blocks (Ghidra 12.2).
Native signature:  uint FUN_0044f4c0(undefined4 param_1, int param_2,
                   uint param_3, undefined4 param_4, undefined4 param_5,
                   uint param_6)   [cdecl]
Globals touched:   s_unknown_00484058 (0x484058, .rdata).
Calls:             FUN_00456760, FUN_00456790, implied_do_transfer_driver,
                   FUN_00458cb0, FUN_0045d200, FUN_0044adf0.
Callers:           0x40bb55.

Translation notes:
- Data-transfer-mode entry (param_4==7 to FUN_00458cb0; param_1 is the
  caller's cell block, see FUN_0040bb55, stored at cb+0x58 by the callee).
  On acquire status with param_3 bit0 the low word is returned, else
  FUN_00456760 reports it.  cb[0x118] bits 0x200000/0x400000 (param_3 bits
  1/0 << 0x13) are set first; when cb[0x118] bit0 is clear the big
  param_3 flag-decode block fills cb +0x118/+0x11c/+0x120 and stores
  param_3 byte 1 into cb[0x110] when (param_3 & 0x10000) != 0 or that byte
  is neither 0 nor 0xff (cVar2 != 0 && cVar2 != -1), then
  FUN_0044adf0(param_2, 1, 1, 2) gates the flow (failure ->
  FUN_00456790(2, iVar4, iVar4, cb)).
- Error gates: cb[0x118] & 0x1000 with cb[0x11c] & 0x8000000 clear ->
  0xc0000103/0xc000001f; cb[0x118] & 0x100 -> 0xc0000100/0xc000001f.
- bVar1 (native EDX): cb[0x10c]==1 && ((cb[0x118] & 0x400000)==0 ||
  (cb[0x118] & 0x1000)==0 || cb[0x10d]!=2).  cb[0x11c] bits 0x2000000 and
  0x1000000 are always cleared.  bVar1 && cb[0xf4]!=7 -> set cb[0x11c]
  0x800000 and skip the else block; otherwise clear it and run the record
  advance: FUN_0045d200(param_2) (failure -> FUN_00456790(1, ...)), the
  cb[0xf4]==7 && cb[0x120] & 0x20 'K'-check on *cb[0x2c] (failure
  0xc000025d, else cb[0x2c]++), cb[0x38]=cb[0x2c], cb[0x90]++, clear
  cb[0x11c] 0x80000, and the cb[0x10c]==3 short-pair check (little-endian
  16-bit read at *cb[0x38]; values 1 or 3 advance cb[0x2c] by 2, anything
  else jumps to LAB_0044f9a8 -> 0xc0000023).
- cb[0x115] = 0x83, cb[0x100] = 0, then uVar5 = implied_do_transfer_driver(
  param_1, param_4, param_5).  If cb[0x11c] & 0x800000 the same
  FUN_0045d200 record advance repeats (with its own copy of the case-3
  check).  Returns uVar5.
- The native BL register is reloaded with 3 (MOV EBX,3 at 0x44f7d1) before
  the case-3 compares; Ghidra renders the cb[0x10c] compare against it as
  == 3 (asm-authoritative).
- cb access uses the _UCB model of FUN_00458cb0 (get32/set32/get8/set8
  plus get_ptr/set_ptr for +0x2c/+0x38).  implied_do_transfer_driver is
  imported lazily (this batch, next file) per the cycle-breaking
  convention.


Moved from the flat ``port_sync/FUN_0044f4c0.py`` to
``pansym/runtime/forrtl/data_transfer_mode_entry.py`` (deep-refactor step 17b,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_0044f4c0.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations

from pansym.runtime.forrtl.unit_control_block_acquire import _UCB  # native 0x458cb0 cb model
from pansym.runtime.forrtl.unit_control_block_acquire import FUN_00458cb0  # native 0x458cb0 (polished separately)
from pansym.runtime.forrtl.open_parameter_record_dispatch import FUN_0044adf0  # native 0x44adf0 (polished separately)
from pansym.runtime.forrtl.record_read_driver import FUN_0045d200  # native 0x45d200 (polished separately)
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


def _g16(buf, off: int) -> int:
    v = int.from_bytes(buf[off:off + 2], "little")
    return v - 0x10000 if v & 0x8000 else v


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


def _rd8p(p) -> int:
    """Native *p byte read for a char* (PTR tuple / bytearray)."""
    buf, off = _buf_off(p)
    return buf[off]


S_UNKNOWN_00484058 = _Ref(0x484058, "unknown")


def data_transfer_mode_entry(param_1, param_2, param_3: int, param_4,
                             param_5, param_6: int = 0) -> int:
    """Mirror of 0x44f4c0..0x44f9ca.

    param_1: caller cell block (stored at cb+0x58 by FUN_00458cb0).
    param_2: unit number / cb out-pointer (REPLACED by FUN_00458cb0, _UCB).
    param_3: flag dword decoded into cb +0x118/+0x11c/+0x120.
    param_4, param_5: forwarded to implied_do_transfer_driver.
    param_6: extra flag bits (param_3 bit31 gates & param_6 into +0x120).
    Returns: uint status (EAX).
    """
    from pansym.runtime.forrtl.implied_do_transfer_driver import implied_do_transfer_driver  # native 0x44f9d0 (this batch)

    from pansym import trace as _trace_mod
    _trace = _trace_mod.path("PANSYM_TRACE_RSEQ")
    if _trace:
        with open(_trace, "a") as _f:
            _f.write("f4c0 entry param2=%r param3=0x%x param4=%r param5=%r\n"
                     % (param_2, param_3 & 0xFFFFFFFF, param_4, param_5))

    iVar4 = param_2
    # 0x44f4c8-0x44f4dc: uVar3 = FUN_00458cb0(param_2, &param_2, param_1, 7)
    p2 = [param_2]
    uVar3 = FUN_00458cb0(param_2, p2, param_1, 7)
    param_2 = p2[0]
    uVar5 = _u32(param_3)
    if uVar3 != 0:
        # 0x44f4e6-0x44f4f9: param_3 bit0 -> low word; else report
        if (param_3 & 1) != 0:
            return uVar3 & 0xFFFF
        FUN_00456760(uVar3, 2, iVar4, S_UNKNOWN_00484058)
    _s32(param_2, 0x118, (_g32(param_2, 0x118) & 0xFFF7FFFF) | ((uVar5 & 1) << 0x13))
    _s32(param_2, 0x118, (_g32(param_2, 0x118) & 0xFFEFFFFF) | ((uVar5 & 2) << 0x13))
    # 0x44f517-0x44f73d: cb[0x118] bit0 clear -> flag-decode block
    if (_g8(param_2, 0x118) & 1) == 0:
        _s32(param_2, 0x118, (_g32(param_2, 0x118) & 0xFFBFFFFF) | ((uVar5 & 0x80) << 0xF))
        _s32(param_2, 0x11C, (_g32(param_2, 0x11C) & 0xFFFFFEFF) | ((uVar5 >> 10) & 0x100))
        _s32(param_2, 0x11C,
             ((_g32(param_2, 0x11C) ^ uVar5) & 0x8000000) ^ _g32(param_2, 0x11C))
        uVar3 = _u32(-1 if (uVar5 & 0x80000000) != 0 else 0) & param_6
        _s32(param_2, 0x11C, (_g32(param_2, 0x11C) & 0xFFDFFFFF) | ((uVar5 >> 5) & 0x200000))
        _s32(param_2, 0x11C, (_g32(param_2, 0x11C) & 0xEFFFFFFF) | ((uVar5 & 0x8000000) << 1))
        _s32(param_2, 0x120, (_g32(param_2, 0x120) & 0xFFFFFDFF) | ((uVar5 >> 0x13) & 0x200))
        _s32(param_2, 0x120, (_g32(param_2, 0x120) & 0xFFFFFBFF) | ((uVar5 >> 0x11) & 0x400))
        _s32(param_2, 0x120, (_g32(param_2, 0x120) & 0xFFFFF7FF) | ((uVar5 >> 0x12) & 0x800))
        _s32(param_2, 0x120, (_g32(param_2, 0x120) & 0xFFFFDFFF) | ((uVar5 >> 0x10) & 0x2000))
        _s32(param_2, 0x120, (_g32(param_2, 0x120) & 0xFFFBFFFF) | ((uVar3 & 1) << 0x12))
        _s32(param_2, 0x120, (_g32(param_2, 0x120) & 0xFFFF7FFF) | ((uVar3 & 2) << 0xE))
        _s32(param_2, 0x120, (_g32(param_2, 0x120) & 0xFF9FFFFF) | ((uVar3 & 0xC) << 0x13))
        _s32(param_2, 0x11C, (_g32(param_2, 0x11C) & 0xFFFFFFFD) | ((uVar5 >> 0xF) & 2))
        cVar2 = _c8(uVar5 >> 8)
        # 0x44f6d5-0x44f6f8: (param_3 & 0x10000) || (cVar2 != 0 && cVar2 != -1)
        if ((uVar5 & 0x10000) != 0) or ((cVar2 != 0) and (cVar2 != -1)):
            _s32(param_2, 0x11C, _g32(param_2, 0x11C) | 1)
            _s8(param_2, 0x110, cVar2)
        iVar4 = FUN_0044adf0(param_2, 1, 1, 2)
        if iVar4 != 0:
            uVar5 = FUN_00456790(2, iVar4, iVar4, param_2)
            return uVar5
    # 0x44f74e-0x44f7a0: error gates
    uVar5 = _g32(param_2, 0x118)
    if ((uVar5 & 0x1000) != 0) and ((_g32(param_2, 0x11C) & 0x8000000) == 0):
        uVar5 = FUN_00456790(1, 0xC0000103, 0xC000001F, param_2)
        return uVar5
    if (uVar5 & 0x100) != 0:
        uVar5 = FUN_00456790(1, 0xC0000100, 0xC000001F, param_2)
        return uVar5
    # 0x44f7a1-0x44f7d5: bVar1 (native EDX)
    bVar1 = False
    if (_g8(param_2, 0x10C) == 1
            and (((uVar5 & 0x400000) == 0)
                 or ((uVar5 & 0x1000) == 0)
                 or (_g8(param_2, 0x10D) != 2))):
        bVar1 = True
    _s32(param_2, 0x11C, _g32(param_2, 0x11C) & 0xFDFFFFFF)
    _s32(param_2, 0x11C, _g32(param_2, 0x11C) & 0xFEFFFFFF)
    lab_9a8 = False
    if bVar1 and (_g32(param_2, 0xF4) != 7):
        _s32(param_2, 0x11C, _g32(param_2, 0x11C) | 0x800000)
    else:
        _s32(param_2, 0x11C, _g32(param_2, 0x11C) & 0xFF7FFFFF)
        iVar4 = FUN_0045d200(param_2)
        if iVar4 != 0:
            uVar5 = FUN_00456790(1, iVar4, iVar4, param_2)
            return uVar5
        if (_g32(param_2, 0xF4) == 7) and ((_g32(param_2, 0x120) & 0x20) != 0):
            _s32(param_2, 0x120, _g32(param_2, 0x120) & 0xFFFFFFDF)
            if _rd8p(_gptr(param_2, 0x2C)) != 0x4B:      # native 'K'
                uVar5 = FUN_00456790(1, 0xC000025D, 0xC000025D, param_2)
                return uVar5
            _sptr(param_2, 0x2C, _ptr_add(_gptr(param_2, 0x2C), 1))
        # 0x44f886-0x44f8e4: record advance
        _sptr(param_2, 0x38, _gptr(param_2, 0x2C))
        _s32(param_2, 0x90, _g32(param_2, 0x90) + 1)
        _s32(param_2, 0x11C, _g32(param_2, 0x11C) & 0xFFF7FFFF)
        if _g8(param_2, 0x10C) == 3:
            p38, o38 = _buf_off(_gptr(param_2, 0x38))
            if (_g16(p38, o38) != 1) and (_g16(p38, o38) != 3):
                lab_9a8 = True
            else:
                _sptr(param_2, 0x2C, _ptr_add(_gptr(param_2, 0x2C), 2))
        # 0x44f8e8 (fallthrough)
    if not lab_9a8:
        _s8(param_2, 0x115, 0x83)
        _s32(param_2, 0x100, 0)
        uVar5 = implied_do_transfer_driver(param_1, param_4, param_5)
        if (_g32(param_2, 0x11C) & 0x800000) != 0:
            _s32(param_2, 0x11C, _g32(param_2, 0x11C) & 0xFF7FFFFF)
            iVar4 = FUN_0045d200(param_2)
            if iVar4 != 0:
                uVar5 = FUN_00456790(1, iVar4, iVar4, param_2)
                return uVar5
            _sptr(param_2, 0x38, _gptr(param_2, 0x2C))
            _s32(param_2, 0x90, _g32(param_2, 0x90) + 1)
            _s32(param_2, 0x11C, _g32(param_2, 0x11C) & 0xFFF7FFFF)
            if _g8(param_2, 0x10C) == 3:
                p38, o38 = _buf_off(_gptr(param_2, 0x38))
                if (_g16(p38, o38) != 1) and (_g16(p38, o38) != 3):
                    lab_9a8 = True
                else:
                    _sptr(param_2, 0x2C, _ptr_add(_gptr(param_2, 0x2C), 2))
    if lab_9a8:
        # LAB_0044f9a8
        uVar5 = FUN_00456790(1, 0xC0000023, 0xC0000023, param_2)
        return uVar5
    return uVar5


# Legacy aliases added by the RUNNABLE stage (raw-name importers).
FUN_0044f4c0 = data_transfer_mode_entry  # legacy alias for raw importers
