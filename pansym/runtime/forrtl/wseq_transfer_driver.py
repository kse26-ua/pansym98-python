"""wseq_transfer_driver (FUN_00451020) — FORRTL write-sequential
data-transfer engine ("for_wseq.c" family; entered from
wseq_transfer_entry): descriptor decode loop, direct-write window loop,
'K' sequential sub-record loop, and the end-of-transfer flush.

Native address range: 0x451020 .. 0x451dfd (exclusive end), 3549 addresses,
286 basic blocks (Ghidra 12.2).
Native signature:  undefined4 FUN_00451020(int param_1, char *param_2,
                   undefined1 param_3)   [cdecl]
Frame:            PUSH EBP; MOV EBP,ESP; SUB ESP,0x104.
Globals touched:   s_E__forrtl_build_for_wseq_c_00484084 (0x484084),
                   s_E__forrtl_build_for_wseq_c_004840a0 (0x4840a0) (.rdata).
Calls:             buffered_write_or_error, FUN_0045b8c0, FUN_00452280,
                   FUN_004554f0, FUN_00456760, FUN_00455430, FUN_0045b710,
                   FUN_00451fb0, FUN_004541a0, FUN_00452300, FUN_00459210,
                   FUN_00459540, KERNEL32.SetFilePointer (IAT [0x47a03c]),
                   FUN_00456790, wseq_subrecord_length_write, FUN_0045bd50,
                   FUN_0045ba60.
Callers:           0x450ae0.

Translation notes:
- Write-sequential data-transfer engine ("for_wseq.c" family; entered from
  wseq_transfer_entry).  do/while driver with local_8 as the repetition
  counter: local_8 < 2 decodes one descriptor set via
  FUN_00459540(p2, p3, c30, st) (majority 4-arg cell-list convention; the
  on-disk FUN_00459540 module exposes a 5-arg mem-based signature --
  integration discrepancy UNRESOLVED, same as FUN_0044f9d0); otherwise the
  current local_2c (c30[0] data pointer) advances by local_20 (c30[3] item
  size) for plain items, or through the implied-DO auStack_108 / auStack_ec
  / local_60 machinery for item codes 7/8 (whole-set, with the x2 doubling
  and local_40 / local_34 toggling).
- c30 (native &local_2c) is FUN_00459540's 4-dword record: c30[0] =
  local_2c (data pointer, reassigned), c30[1] = local_28 (byte count),
  c30[2] = local_24 (item code), c30[3] = local_20 (item size / dim count).
  local_24 == 2 -> return 0; local_24 == 1 -> LAB_00451a5b final flush.
- st (native &local_c0) is the flat 24-cell region local_c0, local_bc,
  local_b8, local_b4, local_b0, local_ac, local_a8[0..17]: st[0] =
  local_c0 (item code for the 5/6/7/8 re-dispatch), st[1] = local_bc
  (triple count), st[2] = local_b8 (base pointer); descriptor triples stride
  3 cells with pair k at st[4+3k] (puVar14[-1]) and st[5+3k] (*puVar14),
  walked from &local_ac = &st[5]; the regular-shape check reads
  st[p+1] != 1 || st[p] < 1 || st[p+2] != st[p-3]*st[p-1] at p = 6,9,...
  (asm-authoritative, same convention as FUN_0044f9d0).
- Output (LAB_004513ee): local_38 == 0 builds local_c/local_10 from
  local_2c/local_14, optionally runs the FUN_0045ba60 conversion
  (local_3c != 0 && local_24 != 0x38) into local_d0, then the
  cb[0x11c] & 0x800000 record-advance prologue (FUN_00452280 buffered-write
  setup when local_8 == 1 && *param_2 == 1).  LAB_004514e2 then picks the
  direct-write window loop (FUN_004541a0 flush / FUN_0045b710 grow /
  buffered_write_or_error direct-write / SetFilePointer, dword/qword/generic
  tail copies) when cb[0xf4] != 7, or the 'K' sequential sub-record loop
  (0x81/0x82 length-byte protocol, jump table 0x451e00 layout switch) when
  cb[0xf4] == 7.  LAB_00451a5b is the local_24 == 1 end-of-transfer flush
  (backspace / FUN_004554f0 / FUN_00451fb0 / FUN_00452300 / FUN_004541a0
  final buffer write, then FUN_00459210 semaphore release).
- cb access uses the _UCB model of FUN_00458cb0 (get32/set32/get8/set8 plus
  the ptrs dict via get_ptr/set_ptr); pointer-valued cb slots
  +0x28/+0x30/+0x2c/+0x34/+0x38/+0x80 use gptr/sptr with _ptr_add; +0xb0 is
  a dword added to pointers.  buffered_write_or_error / FUN_00452280 /
  FUN_00451fb0 / FUN_00452300 / wseq_subrecord_length_write are imported
  lazily per the cycle-breaking convention; FUN_00452300 is a 1-arg call
  (asm PUSH EBX = cb) though the Ghidra pseudocode text shows
  FUN_00452300() -- asm-authoritative.  All mem-based callees
  (FUN_00459540 / FUN_0045b8c0 / FUN_0045ba60 / FUN_0045b710 /
  FUN_0045bd50) are invoked with their native (mem-dropped) arity;
  integration discrepancy UNRESOLVED.  FUN_00456760(0x4000005f, 0) is a
  native 2-arg call (on-disk model takes >= 3) -- UNRESOLVED.  The generic
  dword+byte tail copies are modelled by _mem_copy (rep movsd + rep movsb).
  LAB_00451a5b is factored into the nested _flush_final() (it always
  returns); its LAB_00451a80 core is factored into _do_00451a80() returning
  None on fall-through (to the +0x90 counter block) or an int to return.


Moved from the flat ``port_sync/FUN_00451020.py`` to
``pansym/runtime/forrtl/wseq_transfer_driver.py`` (deep-refactor step 12,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_00451020.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations

from pansym.runtime.forrtl.unit_control_block_acquire import _UCB  # native 0x458cb0 cb model
from pansym.runtime.forrtl.descriptor_item_parse import FUN_00459540  # native 0x459540 (polished separately)
from pansym.runtime.forrtl.symtab_collision_bump import FUN_0045b8c0  # native 0x45b8c0 (polished separately)
from pansym.runtime.forrtl.convert_values import FUN_0045bd50  # native 0x45bd50 (polished separately)
from pansym.runtime.forrtl.error_report_basic import FUN_00456760  # native 0x456760 (polished separately)
from pansym.runtime.forrtl.error_semantics_dispatch import FUN_00456790  # native 0x456790 (polished separately)
from pansym.runtime.forrtl.record_backspace_reposition import FUN_00455430  # native 0x455430 (polished separately)
from pansym.runtime.forrtl.write import FUN_0045b710  # native 0x45b710 (polished separately)
from pansym.runtime.forrtl.record_grow_flush_write import FUN_004541a0  # native 0x4541a0 (polished separately)
from pansym.runtime.forrtl.write import FUN_004554f0  # native 0x4554f0 (polished separately)
from pansym.runtime.forrtl.unit_detach_forwarder import FUN_00459210  # native 0x459210 (polished separately)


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
    """Normalize a ("PTR", buf, off) tuple / raw bytearray / arena cursor
    to (buf, off)."""
    if isinstance(p, tuple) and len(p) == 3 and p[0] == "PTR":
        return p[1], p[2]
    if isinstance(p, (bytearray, bytes)):
        return p, 0
    if isinstance(p, _ArenaCur):
        return p, 0
    raise TypeError(f"UNRESOLVED pointer model: {p!r}")


def _ptr_add(p, n: int):
    """Native pointer + integer offset (keeps ("PTR", buf, off) shape)."""
    if isinstance(p, tuple) and len(p) == 3 and p[0] == "PTR":
        return ("PTR", p[1], p[2] + n)
    if isinstance(p, _ArenaCur):
        return _ArenaCur(p.addr + n)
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


def _ptr_low(p) -> int:
    """Low bits of a native pointer (PTR-tuple offset, or raw int)."""
    if isinstance(p, tuple) and len(p) == 3 and p[0] == "PTR":
        return p[2]
    if isinstance(p, _ArenaCur):
        return p.addr
    if isinstance(p, int):
        return p
    raise TypeError(f"UNRESOLVED pointer low bits: {p!r}")


def _mem_copy(dst, src, n: int) -> None:
    """Native rep movsd/rep movsb block copy of n bytes."""
    dbuf, doff = _buf_off(dst)
    sbuf, soff = _buf_off(src)
    dbuf[doff:doff + n] = sbuf[soff:soff + n]


def _s8p(p, v: int) -> None:
    """Native *p byte store for a char* (PTR tuple / bytearray)."""
    buf, off = _buf_off(p)
    buf[off] = v & 0xFF


class _ArenaCur:
    """Cursor over the shared image arena at an absolute native address.

    The descriptor parser hands data pointers back as raw native ints
    (e.g. 0x5e8b98, the float32 frame-buffer row); this cursor lets the
    transfer engine read those bytes through the arena without copying.
    """

    __slots__ = ("addr",)

    def __init__(self, addr: int):
        self.addr = addr & 0xFFFFFFFF

    def __getitem__(self, i):
        from pansym.native.arena import image_arena
        a = image_arena()
        if isinstance(i, slice):
            start = i.start or 0
            stop = i.stop if i.stop is not None else start
            return bytes(a.get((self.addr + k) & 0xFFFFFFFF, 0) & 0xFF
                         for k in range(start, stop))
        return a.get((self.addr + _i32(i)) & 0xFFFFFFFF, 0) & 0xFF

    def __setitem__(self, i, v) -> None:
        from pansym.native.arena import image_arena
        a = image_arena()
        if isinstance(i, slice):
            start = i.start or 0
            blob = bytes(v)
            for k, b in enumerate(blob):
                a[(self.addr + start + k) & 0xFFFFFFFF] = b & 0xFF
        else:
            a[(self.addr + _i32(i)) & 0xFFFFFFFF] = v & 0xFF


def _dp(v):
    """Normalise a raw native data pointer (int) to an arena cursor."""
    if isinstance(v, int) and not isinstance(v, bool):
        return _ArenaCur(v)
    return v


def _byte_at(p) -> int:
    """Native *p for the char* cursor cell (first byte)."""
    if isinstance(p, tuple) and len(p) == 3 and p[0] == "PTR":
        return p[1][p[2]]
    if isinstance(p, (bytearray, bytes)):
        return p[0]
    raise TypeError(f"UNRESOLVED byte read on: {p!r}")


def _g32b(buf, off: int) -> int:
    """Raw 4-byte little-endian load from a plain bytearray (not a _UCB)."""
    return int.from_bytes(buf[off:off + 4], "little")


def _s32b(buf, off: int, val: int) -> None:
    """Raw 4-byte little-endian store into a plain bytearray (not a _UCB)."""
    buf[off:off + 4] = _u32(val).to_bytes(4, "little")


def _cb_link_get(param_1):
    """Native *(param_1 + 4): the cb pointer of the caller's cell block."""
    if isinstance(param_1, list):
        return param_1[1]
    if isinstance(param_1, _UCB):
        return param_1.get_ptr(4)
    raise TypeError(f"UNRESOLVED cb link type: {type(param_1)!r}")


def _cb_link_clear(param_1) -> None:
    """Native *(param_1 + 4) = 0."""
    if isinstance(param_1, list):
        param_1[1] = 0
        return
    if isinstance(param_1, _UCB):
        param_1.set_ptr(4, 0)
        return
    raise TypeError(f"UNRESOLVED cb link type: {type(param_1)!r}")


# ---------------------------------------------------------------------------
# KERNEL32 imports (external to the binary).  IAT slot:
#   dword [0x47a03c] -> SetFilePointer
_KERNEL32_RESULT = {"SetFilePointer": 0xFFFFFFFF}


def _KERNEL32_SetFilePointer(hFile, lDistanceToMove, lpDistanceToMoveHigh,
                             dwMoveMethod):
    """IAT 0x47a03c: KERNEL32.SetFilePointer(...) -> DWORD (new file offset;
    0xffffffff on failure).  Native semantics live in kernel32.dll; stub
    returns the configured result so the branch structure is exercised."""
    return _KERNEL32_RESULT["SetFilePointer"]


S_FORRTL_WSEQ_00484084 = _Ref(0x484084, "E:\\forrtl_build\\for_wseq.c")
S_FORRTL_WSEQ_004840A0 = _Ref(0x4840A0, "E:\\forrtl_build\\for_wseq.c")


def _do_00451a80(iVar2):
    """Native LAB_00451a80 (cb[0xf4]==7 sub-record tail + final write
    dispatch of the end-of-transfer flush).  Returns an int status for
    wseq_transfer_driver to return, or None to fall through to the +0x90
    counter block (LAB_00451da0 path)."""
    from pansym.runtime.forrtl.wseq_record_terminal_direct_write import FUN_00451fb0  # native 0x451fb0 (pending)
    from pansym.runtime.forrtl.wseq_record_terminal_flush import FUN_00452300  # native 0x452300 (pending)

    if _g32(iVar2, 0xF4) == 7:
        if _i32(_g32(iVar2, 0x100)) < 0:
            puVar12 = _gptr(iVar2, 0x2C)
            if _i32(_ptr_diff(_gptr(iVar2, 0x34), puVar12)) < 2:
                iVar9 = FUN_004541a0(iVar2)
                if iVar9 != 0:
                    return FUN_00456790(1, iVar9, iVar9, iVar2)
                _s32(iVar2, 0x120, _g32(iVar2, 0x120) & 0xFFFFFFDF)
                iVar9 = FUN_00455430(iVar2, 0)
                if iVar9 != 0:
                    # LAB_00451ccd
                    return FUN_00456790(1, 0xC0000026, 0xC0000026, iVar2)
                kind = _g8(iVar2, 0x10C)
                if kind in (1, 5):
                    iVar9 = _gptr(iVar2, 0x30)
                    if iVar9 == 0:
                        p28 = _gptr(iVar2, 0x28)
                        _sptr(iVar2, 0x2C, p28)
                        _sptr(iVar2, 0x34, _ptr_add(p28, _g32(iVar2, 0xB0)))
                    else:
                        _sptr(iVar2, 0x2C, iVar9)
                        _sptr(iVar2, 0x34, _ptr_add(iVar9, _g32(iVar2, 0xB0)))
                elif kind in (2, 4):
                    if _gptr(iVar2, 0x30) == 0:
                        _sptr(iVar2, 0x2C, _ptr_add(_gptr(iVar2, 0x28), 4))
                    else:
                        _sptr(iVar2, 0x2C, _ptr_add(_gptr(iVar2, 0x30), 4))
                    _sptr(iVar2, 0x34,
                          _ptr_add(_gptr(iVar2, 0x2C), _i32(_g32(iVar2, 0xB0)) + -8))
                elif kind == 3:
                    if _gptr(iVar2, 0x30) == 0:
                        _s8p(_ptr_add(_gptr(iVar2, 0x28), 2), 1)
                        _s8p(_ptr_add(_gptr(iVar2, 0x28), 3), 0)
                        iVar9 = _gptr(iVar2, 0x28)
                    else:
                        _s8p(_ptr_add(_gptr(iVar2, 0x30), 2), 1)
                        _s8p(_ptr_add(_gptr(iVar2, 0x30), 3), 0)
                        iVar9 = _gptr(iVar2, 0x30)
                    _sptr(iVar2, 0x2C, _ptr_add(iVar9, 4))
                    _sptr(iVar2, 0x34, _ptr_add(iVar9, _i32(_g32(iVar2, 0xB0)) + 4))
                elif kind in (6, 7):
                    iVar9 = _gptr(iVar2, 0x30)
                    if iVar9 == 0:
                        iVar9 = _gptr(iVar2, 0x28)
                    _sptr(iVar2, 0x2C, iVar9)
                    _sptr(iVar2, 0x34, _ptr_add(iVar9, _i32(_g32(iVar2, 0xB0)) + -1))
                else:
                    FUN_00456760(0xC0000008, 2, S_FORRTL_WSEQ_004840A0, 0x8B8)
                puVar12 = _gptr(iVar2, 0x2C)
                iVar9 = _ptr_diff(_gptr(iVar2, 0x34), puVar12)
                if _i32(_g32(iVar2, 0x100)) <= iVar9:
                    iVar9 = _g32(iVar2, 0x100)
                _s32(iVar2, 0x104, iVar9)
            # 0x451bf3-0x451c21: emit the 0x81 length-lead byte
            _s8(iVar2, 0x115, 0x81)
            _s8p(puVar12, 0x81)
            iVar17 = _ptr_add(_gptr(iVar2, 0x2C), 1)
            _sptr(iVar2, 0x2C, iVar17)
            iVar9 = _g8(iVar2, 0x115) - (1 if _g8(iVar2, 0x115) == 0x81 else 0)
            iVar17 = _ptr_diff(_gptr(iVar2, 0x34), iVar17)
            _s32(iVar2, 0x100, iVar9)
            if _i32(iVar17) < _i32(iVar9):
                iVar9 = iVar17
            _s32(iVar2, 0x104, iVar9)
        # 0x451c27-0x451c86: emit the 0x80 - cb[0x100] trailing byte
        bVar7 = _u32(0x80 - _i32(_g8(iVar2, 0x100))) & 0xFF
        _s8(iVar2, 0x115, bVar7)
        _s8p(_gptr(iVar2, 0x2C), bVar7)
        iVar9 = _ptr_add(_gptr(iVar2, 0x2C), 1)
        _sptr(iVar2, 0x2C, iVar9)
        iVar9 = _ptr_diff(iVar9, _gptr(iVar2, 0x28)) - _g8(iVar2, 0x115) - 2
        if _i32(iVar9) < 0:
            DVar10 = _KERNEL32_SetFilePointer(_g32(iVar2, 0xA4), iVar9, None, 1)
            if _u32(DVar10) == 0xFFFFFFFF:
                # LAB_00451ccd
                return FUN_00456790(1, 0xC0000026, 0xC0000026, iVar2)
            iVar17 = FUN_004554f0(iVar2, 0x115, 1)  # native &cb[0x115]
            if _i32(iVar17) == -1:
                # LAB_00451ccd
                return FUN_00456790(1, 0xC0000026, 0xC0000026, iVar2)
            DVar10 = _KERNEL32_SetFilePointer(_g32(iVar2, 0xA4), _i32(-1 - iVar9), None, 1)
            if _u32(DVar10) == 0xFFFFFFFF:
                # LAB_00451ccd
                return FUN_00456790(1, 0xC0000026, 0xC0000026, iVar2)
        else:
            recbuf, recoff = _buf_off(_gptr(iVar2, 0x28))
            recbuf[recoff + iVar9] = _g8(iVar2, 0x115)
    # 0x451ce4-0x451d02: mode-3 descriptor flag OR
    if _g8(iVar2, 0x10C) == 3:
        iVar9 = _gptr(iVar2, 0x30)
        if iVar9 == 0:
            p28 = _gptr(iVar2, 0x28)
            uVar5 = _byte_at(_ptr_add(p28, 3))
            _s8p(_ptr_add(p28, 2), _byte_at(_ptr_add(p28, 2)) | 2)
            iVar9 = _gptr(iVar2, 0x28)
        else:
            uVar5 = _byte_at(_ptr_add(iVar9, 3))
            _s8p(_ptr_add(iVar9, 2), _byte_at(_ptr_add(iVar9, 2)) | 2)
            iVar9 = _gptr(iVar2, 0x30)
        _s8p(_ptr_add(iVar9, 3), uVar5)
    # 0x451d02-0x451d46: final buffer-write dispatch
    if (_g32(iVar2, 0x11C) & 0x20000) == 0:
        if (_g32(iVar2, 0x11C) & 0x2000000) == 0:
            iVar9 = FUN_004541a0(iVar2)
        else:
            iVar9 = FUN_00452300(iVar2)  # native 1-arg (asm PUSH EBX = cb)
    else:
        iVar9 = FUN_00451fb0(iVar2)
    if iVar9 != 0:
        return FUN_00456790(1, iVar9, iVar9, iVar2)
    return None  # fall through to the +0x90 counter block (LAB_00451da0 path)


def _flush_final(iVar2, param_1) -> int:
    """Native LAB_00451a5b .. 0x451dfd (local_24 == 1 end-of-transfer
    flush).  Always returns an int status."""
    from pansym.runtime.forrtl.wseq_record_terminal_direct_write import FUN_00451fb0  # native 0x451fb0 (pending)

    run_51a80 = False
    run_inc = True
    # 0x451a5b: if (cb[0xe4] == 0) -> LAB_00451a80; else residue-check tail
    if _g32(iVar2, 0xE4) != 0:
        iVar9 = _gptr(iVar2, 0x30)
        _s32(iVar2, 0xE4, 0)
        if iVar9 == 0:
            iVar9 = _gptr(iVar2, 0x28)
        if _gptr(iVar2, 0x2C) != iVar9:
            run_51a80 = True
        elif (_g32(iVar2, 0x11C) & 0x20000) == 0:
            run_inc = False            # goto LAB_00451da0 (skip +0x90 block)
        else:
            uVar16 = FUN_00451fb0(iVar2)
            if uVar16 != 0:
                # LAB_00451d5f
                return FUN_00456790(1, uVar16, uVar16, iVar2)
            # uVar16 == 0 falls through to the +0x90 block
    else:
        run_51a80 = True
    if run_51a80:
        r = _do_00451a80(iVar2)
        if r is not None:
            return r
    if run_inc:
        _s32(iVar2, 0x90, _g32(iVar2, 0x90) + 1)
        _s32(iVar2, 0x11C, _g32(iVar2, 0x11C) & 0xFFF7FFFF)
        _s32(iVar2, 0x120, _g32(iVar2, 0x120) & 0xFFFFFFDF)
    # LAB_00451da0
    _s32(iVar2, 0x118, _g32(iVar2, 0x118) & 0xFDC6FFFF)
    _s32(iVar2, 0x11C, _g32(iVar2, 0x11C) & 0xFFFFFddf)
    iVar9 = FUN_00459210(_g32(iVar2, 0xB8))
    if iVar9 == 0:
        _cb_link_clear(param_1)  # native *(param_1 + 4) = 0
        return 0
    return FUN_00456790(0, iVar9, iVar9, iVar2)


def wseq_transfer_driver(param_1, param_2, param_3) -> int:
    """Mirror of 0x451020..0x451dfc.

    param_1: caller cell block (list) whose +4 slot holds the unit cb (_UCB).
    param_2: char * cursor cell (native pass-by-reference).
    param_3: byte cursor cell (native pass-by-reference).
    Returns: uint status (EAX).
    """
    from pansym.runtime.forrtl.buffered_write_or_error import buffered_write_or_error  # native 0x451f70 (this batch)
    from pansym.runtime.forrtl.write import FUN_00452280  # native 0x452280 (pending)
    from pansym.runtime.forrtl.wseq_subrecord_length_write import wseq_subrecord_length_write  # native 0x451e40 (this batch)

    iVar2 = _cb_link_get(param_1)
    local_38 = 0
    local_40 = 0
    local_34 = 0
    local_30 = 0
    local_18 = 0
    local_8 = 1
    # c30 record (native &local_2c): data ptr, byte count, item code, size.
    c30 = [0, 0, 0, 0]
    local_2c = 0
    local_28 = 0
    local_24 = 0
    local_20 = 0
    # st region (native &local_c0): 24 flat cells (see module docstring).
    st = [0] * 24
    # Native stack arrays of the implied-DO machinery (persist across
    # iterations, zero-filled like fresh stack).
    auStack_108 = [0] * 7
    auStack_ec = [0] * 7
    local_60 = [0] * 7
    local_44 = 0
    local_3c = 0
    local_1c = 0
    local_14 = 0
    local_10 = 0
    local_c = 0
    local_d0 = bytearray(16)  # native undefined4 local_d0 [4]
    p2 = [param_2]
    p3 = [param_3]
    while True:  # LAB_0045104a
        if local_8 < 2:
            # 0x45104a-0x4510d0: decode one descriptor set
            local_3c = _g32(iVar2, 0x11C) & 1
            iVar9 = FUN_00459540(p2, p3, c30, st)
            local_2c, local_28, local_24, local_20 = (_dp(c30[0]), c30[1],
                                                      c30[2], c30[3])
            if iVar9 != 0:
                return FUN_00456790(1, iVar9, iVar9, iVar2)
            if local_24 == 2:
                return 0
            if local_24 == 1:
                return _flush_final(iVar2, param_1)
            if (st[0] == 8) or (st[0] == 7):
                # 0x45121c-0x4513e2: whole-set (implied-DO) item
                if local_20 == 0:
                    local_8 = 0
                else:
                    local_8 = _i32(local_28) // _i32(local_20)
                local_14 = local_20
                if local_8 == 0:
                    local_38 = 1
                    continue  # goto LAB_0045104a
                if ((local_24 < 0x1C) or (0x2C < local_24)) and (local_24 != 0x34):
                    local_40 = 0
                    uVar16 = local_20
                else:
                    local_40 = 1
                    local_34 = 1
                    uVar16 = local_20 * 2
                run_offset = False
                direct_base = False
                if (st[1] < 1) or (uVar16 != st[5]) or (st[3] < st[4]) or (st[4] != 1):
                    run_offset = True
                else:
                    bVar6 = True
                    if 1 < st[1]:
                        p = 6
                        iVar9 = 1
                        while iVar9 < st[1]:
                            if (st[p + 1] != 1) or (st[p] < 1) \
                                    or (st[p + 2] != st[p - 3] * st[p - 1]):
                                bVar6 = False
                            iVar9 = iVar9 + 1
                            p = p + 3
                    if not bVar6:
                        run_offset = True
                    elif (_g8(iVar2, 0x11C) & 1) == 0:
                        local_8 = 1
                        local_14 = local_28
                        direct_base = True  # LAB_00451318 (bVar6 true)
                    else:
                        l2c = [local_2c]
                        uVar16 = FUN_0045bd50(l2c, iVar2)
                        local_2c = l2c[0]
                        if uVar16 != 0:
                            run_offset = True
                        else:
                            local_3c = uVar16
                            local_8 = 1
                            local_14 = local_28
                            direct_base = True  # LAB_00451318
                if run_offset:
                    # LAB_00451324: compute the implied-DO base offset
                    iVar9 = st[1]
                    iVar17 = 0
                    if 0 < iVar9:
                        pp = 5  # &st[5] = &local_ac
                        while iVar17 < iVar9:
                            uVar16 = st[pp - 1]
                            uVar3 = st[pp]
                            auStack_108[iVar17] = uVar16
                            auStack_ec[iVar17] = uVar3
                            local_60[iVar17] = uVar16
                            iVar17 = iVar17 + 1
                            pp = pp + 3
                    iVar17 = 0
                    iVar15 = 0
                    if 0 < iVar9:
                        while iVar17 < iVar9:
                            iVar15 = iVar15 + (local_60[iVar17] - auStack_108[iVar17]) * auStack_ec[iVar17]
                            iVar17 = iVar17 + 1
                    local_2c = _ptr_add(_dp(st[2]), iVar15)
                    FUN_0045b8c0(0, local_60, st)
                if direct_base:
                    local_2c = _dp(st[2])
                # 0x4513a1-0x4513e2: alignment probes
                if local_14 == 4:
                    if ((_g8(iVar2, 0x2C) & 3) == 0) and ((_u32(_ptr_low(local_2c)) & 3) == 0):
                        local_30 = 1
                    else:
                        local_30 = 0
                elif local_14 == 8:
                    cond8 = False
                    if (_g8(iVar2, 0x2C) & 7) != 0:
                        cond8 = True
                    else:
                        local_18 = 1  # native (local_18 = 1, ...) comma op
                        if (_u32(_ptr_low(local_2c)) & 7) != 0:
                            cond8 = True
                    if cond8:
                        local_18 = 0
                _s32(iVar2, 0xE4, 0)  # goto LAB_004513e4
            elif (st[0] != 5) and (st[0] != 6):
                # 0x45117b-0x451198: plain whole-record item
                if ((local_24 < 0x1C) or (0x2C < local_24)) and (local_24 != 0x34):
                    local_8 = 1
                    local_14 = local_28
                    _s32(iVar2, 0xE4, 0)  # LAB_004511a1
                else:
                    local_8 = 2
                    local_14 = local_20
                    _s32(iVar2, 0xE4, 0)
            else:
                # 0x4511ac-0x4511a1: scalar (5/6) item
                iVar9 = 1
                local_14 = local_28
                local_8 = 1
                if (_g8(iVar2, 0x11C) & 1) != 0:
                    l2c = [local_2c]
                    iVar17 = FUN_0045bd50(l2c, iVar2)
                    local_2c = l2c[0]
                    if iVar17 == 0:
                        local_3c = 0
                    elif local_20 == 0:
                        iVar9 = 0
                        local_14 = local_20
                        local_8 = 0
                    else:
                        local_14 = local_20
                        iVar9 = _i32(local_28) // _i32(local_20)
                        local_8 = iVar9
                if (_g32(iVar2, 0x11C) & 0x100) != 0:
                    if iVar9 == 0:
                        _s32(iVar2, 0xE4, 1)
                        local_38 = 1
                        continue  # goto LAB_0045104a
                    _s32(iVar2, 0xE4, 0)  # LAB_004511a1
        else:
            # 0x451006-0x4513e4: advance within a multi-item set
            skip_e4_clear = False
            if (st[0] == 8) or (st[0] == 7):
                if local_34 != 0:
                    local_2c = _ptr_add(local_2c, local_20)
                    local_8 = local_8 - 1
                    local_34 = 0
                    skip_e4_clear = True  # goto LAB_004513ee (skip *(0xe4)=0)
                else:
                    if local_40 != 0:
                        local_34 = 1
                    iVar9 = 0
                    iVar17 = 0
                    if 0 < st[1]:
                        while iVar9 < st[1]:
                            iVar17 = iVar17 + (local_60[iVar9] - auStack_108[iVar9]) * auStack_ec[iVar9]
                            iVar9 = iVar9 + 1
                    local_2c = _ptr_add(_dp(st[2]), iVar17)
                    FUN_0045b8c0(0, local_60, st)
                    local_8 = local_8 - 1
            else:
                local_2c = _ptr_add(local_2c, local_20)
                local_8 = local_8 - 1
            if not skip_e4_clear:
                _s32(iVar2, 0xE4, 0)  # LAB_004513e4
        # ----- LAB_004513ee: output section -----
        if local_38 == 0:
            local_c = local_2c
            local_10 = local_14
            if (local_3c != 0) and (local_24 != 0x38):
                # 0x451447-0x45146f: FUN_0045ba60 conversion into local_d0
                l2c = [local_2c]
                iVar9 = FUN_0045ba60(l2c, local_14, iVar2, local_d0)
                local_2c = l2c[0]
                local_c = ("PTR", local_d0, 0)  # native local_c = local_d0
                if iVar9 != 0:
                    # native 2-arg call (on-disk model >= 3) -- UNRESOLVED
                    FUN_00456760(0x4000005F, 0)
            uVar3 = local_14
            uVar16 = _g32(iVar2, 0x11C)
            if ((uVar16 & 0x800000) == 0) or (local_8 != 1) or (_byte_at(p2[0]) != 1):
                if (uVar16 & 0x800000) != 0:
                    _s32(iVar2, 0x11C, uVar16 & 0xFF7FFFFF)
            else:
                _s32(iVar2, 0x11C, uVar16 & 0xFF7FFFFF)
                iVar9 = FUN_00452280(iVar2, local_c, local_14)
                if iVar9 != 0:
                    do_common = True
                    if _i32(_ptr_diff(_gptr(iVar2, 0x34), _gptr(iVar2, 0x2C))) < _i32(uVar3):
                        if ((_g32(iVar2, 0x118) & 0x8000) == 0) or (_g8(iVar2, 0x10C) == 1) \
                                or (_g8(iVar2, 0x10C) == 3):
                            do_common = False  # goto LAB_004514e2
                        else:
                            _sptr(iVar2, 0x80, local_c)
                    else:
                        _sptr(iVar2, 0x80, local_c)
                    if do_common:
                        _s32(iVar2, 0xF0, uVar3)
                        _s32(iVar2, 0x11C, _g32(iVar2, 0x11C) | 0x2000000)
            # ----- LAB_004514e2 -----
            uVar16 = _g32(iVar2, 0x11C) & 0x2000000
            if (uVar16 == 0) and (_g32(iVar2, 0xF4) != 7):
                # 0x514f0-0x517cb: direct-write window loop
                puVar11 = _gptr(iVar2, 0x2C)
                puVar12 = _gptr(iVar2, 0x34)
                iVar9 = 0
                if _i32(_ptr_diff(puVar12, puVar11)) < _i32(local_14):
                    local_44 = 1
                    while True:
                        uVar3 = local_10
                        if _g8(iVar2, 0x10C) == 3:
                            local_1c = _ptr_diff(puVar12, puVar11)
                            _mem_copy(puVar11, local_c, local_1c)
                            local_10 = local_10 - local_1c
                            local_c = _ptr_add(local_c, local_1c)
                            _sptr(iVar2, 0x2C, _ptr_add(_gptr(iVar2, 0x2C), local_1c))
                            uVar16 = FUN_004541a0(iVar2)
                            if uVar16 != 0:
                                # LAB_00451d5f
                                return FUN_00456790(1, uVar16, uVar16, iVar2)
                            if _gptr(iVar2, 0x30) == 0:
                                _s8p(_ptr_add(_gptr(iVar2, 0x28), 2), 0)
                                _s8p(_ptr_add(_gptr(iVar2, 0x28), 3), 0)
                                iVar9 = _gptr(iVar2, 0x28)
                            else:
                                _s8p(_ptr_add(_gptr(iVar2, 0x30), 2), 0)
                                _s8p(_ptr_add(_gptr(iVar2, 0x30), 3), 0)
                                iVar9 = _gptr(iVar2, 0x30)
                            _sptr(iVar2, 0x2C, _ptr_add(iVar9, 4))
                        else:
                            uVar16 = local_10
                            if _i32(local_10) < 0x201:
                                uVar16 = 0x200
                            local_1c = _g32(iVar2, 0xB0)
                            if _i32(uVar16) < _i32(_u32(local_1c) >> 3):
                                uVar16 = _u32(local_1c) >> 3
                            if (_g32(iVar2, 0x11C) & 0x20000) == 0:
                                uVar13 = _g32(iVar2, 0xAC)
                                uVar4 = _g32(iVar2, 0xB4)
                                iVar9 = FUN_0045b710(iVar2, uVar16)
                                uVar3 = local_10
                                if iVar9 != 0:
                                    if ((_g32(iVar2, 0x118) & 0x8000) == 0) \
                                            or (_g8(iVar2, 0x10C) == 1):
                                        return FUN_00456790(1, 0xC0000042, 0xC0000042, iVar2)
                                    _s32(iVar2, 0xAC, uVar13)
                                    _s32(iVar2, 0xB4, uVar4)
                                    _s32(iVar2, 0xB0, local_1c)
                                    iVar17 = _ptr_diff(_gptr(iVar2, 0x2C), _gptr(iVar2, 0x28))
                                    _s32(iVar2, 0x11C, _g32(iVar2, 0x11C) | 0x20000)
                                    iVar9 = iVar17 + local_10
                                    _s32(iVar2, 0xD4, iVar9)
                                    if (_byte_at(p2[0]) == 1) and (local_8 == 1):
                                        uVar16 = wseq_subrecord_length_write(iVar2, iVar9)
                                        if uVar16 != 0:
                                            # LAB_00451d5f
                                            return FUN_00456790(1, uVar16, uVar16, iVar2)
                                        _s32(iVar2, 0x11C, _g32(iVar2, 0x11C) | 0x40000)
                                    else:
                                        DVar10 = _KERNEL32_SetFilePointer(_g32(iVar2, 0xA4), 0, None, 1)
                                        _s32(iVar2, 0xD0, DVar10)
                                    uVar16 = buffered_write_or_error(iVar2, _gptr(iVar2, 0x28), iVar17)
                                    if (uVar16 != 0) or ((uVar16 := buffered_write_or_error(iVar2, local_c, uVar3)) != 0):
                                        # LAB_00451d5f
                                        return FUN_00456790(1, uVar16, uVar16, iVar2)
                                    local_10 = uVar16
                                    _sptr(iVar2, 0x2C, _gptr(iVar2, 0x28))
                            else:
                                iVar9 = _ptr_diff(puVar11, _gptr(iVar2, 0x28))
                                _s32(iVar2, 0xD4, _g32(iVar2, 0xD4) + iVar9 + local_10)
                                uVar16 = buffered_write_or_error(iVar2, _gptr(iVar2, 0x28), iVar9)
                                if (uVar16 != 0) or ((uVar16 := buffered_write_or_error(iVar2, local_c, uVar3)) != 0):
                                    # LAB_00451d5f
                                    return FUN_00456790(1, uVar16, uVar16, iVar2)
                                local_10 = 0
                                _sptr(iVar2, 0x2C, _gptr(iVar2, 0x28))
                        puVar11 = _gptr(iVar2, 0x2C)
                        puVar12 = _gptr(iVar2, 0x34)
                        if not (_i32(_ptr_diff(puVar12, puVar11)) < _i32(local_10)):
                            break
                    iVar9 = local_44
                # 0x51730-0x517cb: alignment re-probe + tail copy
                if (local_30 == 0) or (iVar9 == 0):
                    if (local_18 != 0) and (iVar9 != 0):
                        # native (... || (local_18 = 1, (local_c & 7) != 0))
                        if (_g8(iVar2, 0x2C) & 7) != 0:
                            local_18 = 0
                        else:
                            local_18 = 1
                            if (_u32(_ptr_low(local_c)) & 7) != 0:
                                local_18 = 0
                elif ((_g8(iVar2, 0x2C) & 3) == 0) and ((_u32(_ptr_low(local_c)) & 3) == 0):
                    local_30 = 1
                else:
                    local_30 = 0
                if local_10 == 4:
                    if local_30 != 0:
                        dbuf, doff = _buf_off(_gptr(iVar2, 0x2C))
                        sbuf, soff = _buf_off(local_c)
                        _s32b(dbuf, doff, _g32b(sbuf, soff))
                        _sptr(iVar2, 0x2C, _ptr_add(_gptr(iVar2, 0x2C), 4))
                        continue  # goto LAB_0045104a
                elif (local_10 == 8) and (local_18 != 0):
                    dbuf, doff = _buf_off(_gptr(iVar2, 0x2C))
                    sbuf, soff = _buf_off(local_c)
                    _s32b(dbuf, doff, _g32b(sbuf, soff))
                    _s32b(dbuf, doff + 4, _g32b(sbuf, soff + 4))
                    _sptr(iVar2, 0x2C, _ptr_add(_gptr(iVar2, 0x2C), 8))
                    continue  # goto LAB_0045104a
                _mem_copy(_gptr(iVar2, 0x2C), local_c, local_10)
                _sptr(iVar2, 0x2C, _ptr_add(_gptr(iVar2, 0x2C), local_10))
                continue  # goto LAB_0045104a
            # ----- cb[0xf4] == 7 sequential sub-record loop -----
            if (uVar16 == 0) and (_g32(iVar2, 0xF4) == 7):
                puVar11 = local_c
                while True:
                    puVar12 = _gptr(iVar2, 0x2C)
                    if _i32(_ptr_diff(_gptr(iVar2, 0x34), puVar12)) < 2:
                        uVar16 = FUN_004541a0(iVar2)
                        if uVar16 != 0:
                            # LAB_00451d5f
                            return FUN_00456790(1, uVar16, uVar16, iVar2)
                        _s32(iVar2, 0x120, _g32(iVar2, 0x120) & 0xFFFFFFDF)
                        iVar9 = FUN_00455430(iVar2, 0)
                        if iVar9 != 0:
                            # LAB_00451ccd
                            return FUN_00456790(1, 0xC0000026, 0xC0000026, iVar2)
                        kind = _g8(iVar2, 0x10C)
                        if kind in (1, 5):
                            if _gptr(iVar2, 0x30) == 0:
                                p28 = _gptr(iVar2, 0x28)
                                _sptr(iVar2, 0x2C, p28)
                                _sptr(iVar2, 0x34, _ptr_add(p28, _g32(iVar2, 0xB0)))
                            else:
                                p30 = _gptr(iVar2, 0x30)
                                _sptr(iVar2, 0x2C, p30)
                                _sptr(iVar2, 0x34, _ptr_add(_gptr(iVar2, 0x2C), _g32(iVar2, 0xB0)))
                        elif kind in (2, 4):
                            iVar9 = _gptr(iVar2, 0x30)
                            if iVar9 == 0:
                                iVar9 = _gptr(iVar2, 0x28)
                            _sptr(iVar2, 0x2C, _ptr_add(iVar9, 4))
                            _sptr(iVar2, 0x34,
                                  _ptr_add(_gptr(iVar2, 0x2C), _i32(_g32(iVar2, 0xB0)) + -8))
                        elif kind == 3:
                            if _gptr(iVar2, 0x30) == 0:
                                _s8p(_ptr_add(_gptr(iVar2, 0x28), 2), 1)
                                _s8p(_ptr_add(_gptr(iVar2, 0x28), 3), 0)
                                iVar9 = _gptr(iVar2, 0x28)
                            else:
                                _s8p(_ptr_add(_gptr(iVar2, 0x30), 2), 1)
                                _s8p(_ptr_add(_gptr(iVar2, 0x30), 3), 0)
                                iVar9 = _gptr(iVar2, 0x30)
                            _sptr(iVar2, 0x2C, _ptr_add(iVar9, 4))
                            _sptr(iVar2, 0x34, _ptr_add(_gptr(iVar2, 0x2C), _g32(iVar2, 0xB0)))
                        elif kind in (6, 7):
                            if _gptr(iVar2, 0x30) == 0:
                                _sptr(iVar2, 0x2C, _gptr(iVar2, 0x28))
                            else:
                                _sptr(iVar2, 0x2C, _gptr(iVar2, 0x30))
                            _sptr(iVar2, 0x34,
                                  _ptr_add(_gptr(iVar2, 0x2C), _i32(_g32(iVar2, 0xB0)) + -1))
                        else:
                            FUN_00456760(0xC0000008, 2, S_FORRTL_WSEQ_00484084, 0x7C0)
                        puVar12 = _gptr(iVar2, 0x2C)
                        iVar9 = _ptr_diff(_gptr(iVar2, 0x34), puVar12)
                        if _i32(_g32(iVar2, 0x100)) <= iVar9:
                            iVar9 = _g32(iVar2, 0x100)
                        _s32(iVar2, 0x104, iVar9)
                        puVar11 = local_c
                    if _i32(_g32(iVar2, 0x100)) < 0:
                        _s8(iVar2, 0x115, 0x81)
                        _s8p(puVar12, 0x81)
                        _sptr(iVar2, 0x2C, _ptr_add(_gptr(iVar2, 0x2C), 1))
                        iVar17 = _g8(iVar2, 0x115) - (1 if _g8(iVar2, 0x115) == 0x81 else 0)
                        iVar9 = _ptr_diff(_gptr(iVar2, 0x34), _gptr(iVar2, 0x2C))
                        _s32(iVar2, 0x100, iVar17)
                        if _i32(iVar17) <= _i32(iVar9):
                            iVar9 = iVar17
                        _s32(iVar2, 0x104, iVar9)
                    if local_10 == 0:
                        break
                    if _g32(iVar2, 0x100) == 0:
                        _s32(iVar2, 0x100, 0xFFFFFFFF)
                        _s8p(_gptr(iVar2, 0x2C), _g8(iVar2, 0x115))
                        _sptr(iVar2, 0x2C, _ptr_add(_gptr(iVar2, 0x2C), 1))
                    else:
                        local_1c = _g32(iVar2, 0x104)
                        if _u32(local_10) <= _u32(_g32(iVar2, 0x104)):
                            local_1c = local_10
                        if local_1c != 0:
                            _mem_copy(_gptr(iVar2, 0x2C), puVar11, local_1c)
                            local_10 = local_10 - local_1c
                            puVar11 = _ptr_add(puVar11, local_1c)
                            _s32(iVar2, 0x104, _g32(iVar2, 0x104) - local_1c)
                            _s32(iVar2, 0x100, _g32(iVar2, 0x100) - local_1c)
                            _sptr(iVar2, 0x2C, _ptr_add(_gptr(iVar2, 0x2C), local_1c))
                            local_c = puVar11
        # 0x45104a (bottom): loop back
        continue
