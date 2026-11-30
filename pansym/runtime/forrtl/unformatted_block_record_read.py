"""unformatted_block_record_read (FUN_00450220) — FORRTL unformatted /
BLOCK record reader (sub-record length parse + bounded transfer).

Native address range: 0x450220 .. 0x4504c6 (exclusive end), 678 addresses,
40 basic blocks (Ghidra 12.2).
Native signature:  int FUN_00450220(int param_1, uint *param_2, int *param_3,
                   int *param_4, int param_5, int param_6, int param_7,
                   undefined4 *param_8, int *param_9, int *param_10)
                   [cdecl]
Globals touched:   none (cb fields +0x2c/+0x34/+0x38/+0x90/+0x100/+0x115/
                   +0x11c/+0x120).
Calls:             FUN_0045d200.
Callers:           0x44f9d0 (implied_do_transfer_driver).

Translation notes:
- Unformatted/BLOCK record reader.  do {} while(true): refill via
  FUN_0045d200 when cb[0x2c] >= cb[0x34] (unsigned pointer compare, asm
  JC); the *param_2 == 0 tail-length handshake (param_7 == 1, param_5 == 0,
  param_6 <= 1 -> *param_2 = 0x7fff, *param_4 = 1) runs every iteration.
- cb[0x100] == 0 starts the sub-record length parse: cb[0x115] != 0x83 ->
  compare *cb[0x2c] against it (mismatch -> 0xc000025d via *param_8=1,
  *param_9/*param_10 = code); when the pending marker IS 0x81 the record
  is refilled if the cursor reached cb[0x34], cb[0x115] is reset to 0x83,
  and when cb[0x115] was NOT 0x7f the parse ends (0xc000026c if
  *param_4 == 0, else plain return 0).  Otherwise the next length byte is
  taken into cb[0x115]/cb[0x100] (0x82 -> 0xc0000265; 0x81 maps to a
  0x80 length), refilling first when cb[0x2c]+1 reached cb[0x34].
- Transfer: uVar7 = min(*param_2, cb[0x34]-cb[0x2c], cb[0x100]) (unsigned);
  cb[0x100] -= uVar7; when *param_4 == 0 the bytes are copied to
  *param_3, *param_2 -= uVar7, *param_3 += uVar7; cb[0x2c] += uVar7 always.
  uVar7 == 0 loops back.
- Status codes: 0xc000025d (-0x3ffffda3) length mismatch, 0xc0000265
  (-0x3ffffd9b) bad 0x82 length byte, 0xc000026c (-0x3ffffd94) missing
  length; FUN_0045d200 failures propagate through LAB_0045046a
  (*param_8 = 1, *param_9 = *param_10 = code, return code).
- cb access uses the _UCB model of FUN_00458cb0; +0x2c/+0x34/+0x38 are
  pointer slots (gptr/sptr).  Caller passes cell lists for param_2..4 and
  param_8..10 (implied_do_transfer_driver convention).


Moved from the flat ``port_sync/FUN_00450220.py`` to
``pansym/runtime/forrtl/unformatted_block_record_read.py`` (deep-refactor step 13,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_00450220.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations

from pansym.runtime.forrtl.unit_control_block_acquire import _UCB  # native 0x458cb0 cb model
from pansym.runtime.forrtl.record_read_driver import FUN_0045d200  # native 0x45d200 (polished separately)


def _u32(x: int) -> int:
    """Unsigned 32-bit view of a value."""
    return x & 0xFFFFFFFF


def _i32(x: int) -> int:
    """Wrap to signed 32-bit, modelling x86 32-bit register arithmetic."""
    x &= 0xFFFFFFFF
    return x - 0x100000000 if x & 0x80000000 else x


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


def _ptr_diff(a, b) -> int:
    """Native (int)(a - b) for two pointers into the same buffer."""
    if (isinstance(a, tuple) and isinstance(b, tuple)
            and a[0] == "PTR" and b[0] == "PTR" and a[1] is b[1]):
        return _i32(a[2] - b[2])
    if isinstance(a, int) and isinstance(b, int):
        return _i32(a - b)
    raise TypeError(f"UNRESOLVED pointer difference: {a!r} - {b!r}")


def _pu_lt(a, b) -> bool:
    """Native unsigned pointer compare (asm JC/JBE on raw addresses)."""
    if (isinstance(a, tuple) and isinstance(b, tuple)
            and a[0] == "PTR" and b[0] == "PTR" and a[1] is b[1]):
        return a[2] < b[2]
    if isinstance(a, int) and isinstance(b, int):
        return _u32(a) < _u32(b)
    raise TypeError(f"UNRESOLVED pointer compare: {a!r} < {b!r}")


def _mem_copy(dst, src, n: int) -> None:
    """Native rep movsd/rep movsb block copy of n bytes."""
    dbuf, doff = _buf_off(dst)
    sbuf, soff = _buf_off(src)
    dbuf[doff:doff + n] = sbuf[soff:soff + n]


def _mem_rd8(p) -> int:
    """Native *p byte read for a char* cursor (PTR tuple / bytearray)."""
    buf, off = _buf_off(p)
    return buf[off]


def unformatted_block_record_read(param_1, param_2, param_3, param_4,
                                  param_5: int, param_6: int, param_7: int,
                                  param_8, param_9, param_10) -> int:
    """Mirror of 0x450220..0x4504c5.

    param_1: unit cb (_UCB).  param_2/3/4: 1-element cell lists (native
    uint*/int* out params).  param_5..param_7: plain ints.  param_8/9/10:
    1-element cell lists receiving the report triple on error exits.
    Returns: int status (EAX).
    """
    while True:
        # 0x450229-0x450260: refill when cb[0x2c] >= cb[0x34] (unsigned)
        if not _pu_lt(_gptr(param_1, 0x2C), _gptr(param_1, 0x34)):
            iVar6 = FUN_0045d200(param_1)
            if iVar6 != 0:
                # LAB_0045046a
                param_8[0] = 1
                param_9[0] = iVar6
                param_10[0] = iVar6
                return iVar6
            _sptr(param_1, 0x38, _gptr(param_1, 0x2C))
            _s32(param_1, 0x90, _g32(param_1, 0x90) + 1)
            _s32(param_1, 0x11C, _g32(param_1, 0x11C) & 0xFFF7FFFF)
            _s32(param_1, 0x120, _g32(param_1, 0x120) & 0xFFFFFFDF)
        # 0x450277-0x45029f: tail-length handshake
        if param_2[0] == 0:
            if param_7 != 1:
                return 0
            if param_5 != 0:
                return 0
            if 1 < param_6:
                return 0
            param_2[0] = 0x7FFF
            param_4[0] = 1
        # 0x4502ae-0x4503b8: sub-record length parse
        if _g32(param_1, 0x100) == 0:
            cVar3 = _g8(param_1, 0x115)
            if cVar3 != -0x7D:                # native 0x83
                pcVar1 = _ptr_add(_gptr(param_1, 0x2C), 1)
                cVar4 = _mem_rd8(_gptr(param_1, 0x2C))
                _sptr(param_1, 0x2C, pcVar1)
                if cVar4 != cVar3:
                    param_8[0] = 1
                    param_9[0] = -0x3FFFFDA3  # native 0xc000025d
                    param_10[0] = -0x3FFFFDA3
                    return -0x3FFFFDA3
                if cVar3 != -0x7F:            # native 0x81
                    if param_4[0] == 0:
                        param_8[0] = 1
                        param_9[0] = -0x3FFFFD94  # native 0xc000026c
                        param_10[0] = -0x3FFFFD94
                        return -0x3FFFFD94
                    return 0
                _s8(param_1, 0x115, 0x83)
                if not _pu_lt(pcVar1, _gptr(param_1, 0x34)):
                    iVar6 = FUN_0045d200(param_1)
                    if iVar6 != 0:
                        # LAB_0045046a
                        param_8[0] = 1
                        param_9[0] = iVar6
                        param_10[0] = iVar6
                        return iVar6
                    _sptr(param_1, 0x38, _gptr(param_1, 0x2C))
                    _s32(param_1, 0x90, _g32(param_1, 0x90) + 1)
                    _s32(param_1, 0x11C, _g32(param_1, 0x11C) & 0xFFF7FFFF)
                    _s32(param_1, 0x120, _g32(param_1, 0x120) & 0xFFFFFFDF)
            _s8(param_1, 0x115, _mem_rd8(_gptr(param_1, 0x2C)))
            puVar2 = _ptr_add(_gptr(param_1, 0x2C), 1)
            bVar5 = _g8(param_1, 0x115)
            _sptr(param_1, 0x2C, puVar2)
            if bVar5 == 0x82:
                param_8[0] = 1
                param_9[0] = -0x3FFFFD9B      # native 0xc0000265
                param_10[0] = -0x3FFFFD9B
                return -0x3FFFFD9B
            _s32(param_1, 0x100, bVar5)
            if bVar5 == 0x81:
                _s32(param_1, 0x100, 0x80)
            if not _pu_lt(puVar2, _gptr(param_1, 0x34)):
                iVar6 = FUN_0045d200(param_1)
                if iVar6 != 0:
                    param_8[0] = 1
                    param_9[0] = iVar6
                    param_10[0] = iVar6
                    return iVar6
                _sptr(param_1, 0x38, _gptr(param_1, 0x2C))
                _s32(param_1, 0x90, _g32(param_1, 0x90) + 1)
                _s32(param_1, 0x11C, _g32(param_1, 0x11C) & 0xFFF7FFFF)
                _s32(param_1, 0x120, _g32(param_1, 0x120) & 0xFFFFFFDF)
        # 0x4503b9-0x450410: bounded transfer
        uVar8 = _ptr_diff(_gptr(param_1, 0x34), _gptr(param_1, 0x2C))
        uVar7 = _u32(param_2[0])
        if _u32(uVar8) < _u32(uVar7):
            uVar7 = _u32(uVar8)
        uVar8 = _g32(param_1, 0x100)
        if _u32(uVar8) < _u32(uVar7):
            uVar7 = _u32(uVar8)
        if uVar7 != 0:
            _s32(param_1, 0x100, _u32(uVar8) - uVar7)
            if param_4[0] == 0:
                from pansym import trace as _trace_mod
                _trace = _trace_mod.path("PANSYM_TRACE_RSEQ")
                if _trace:
                    with open(_trace, "a") as _f:
                        _f.write("uBRR copy dst=%r n=%d src=%r\n"
                                 % (param_3[0], uVar7, _gptr(param_1, 0x2C)))
                _mem_copy(param_3[0], _gptr(param_1, 0x2C), uVar7)
                param_2[0] = _u32(param_2[0]) - uVar7
                param_3[0] = _ptr_add(param_3[0], uVar7)
            _sptr(param_1, 0x2C, _ptr_add(_gptr(param_1, 0x2C), uVar7))
        # 0x450229: loop back
