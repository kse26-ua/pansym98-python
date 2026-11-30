"""record_grow_flush_write (FUN_004541a0) — FORRTL for_put.c record
finalize/write helper: computes the record length from the cursor offset,
grows the buffer when needed, applies the access-mode terminator
(zero-pad / length prefixes / parity pad / CR LF / CR), writes the record
and post-processes (last-error slot, optional SetEndOfFile).

Native address range: 0x4541a0 .. 0x454495 (exclusive end), 757 addresses,
58 basic blocks (Ghidra 12.2).
Native signature:  int FUN_004541a0(int param_1)   [cdecl]
Frame:             PUSH EBP; MOV EBP,ESP; PUSH ECX ([EBP-4] slot); PUSH
                   ESI/EDI
Globals touched:   s_E__forrtl_build_for_put_c_00484150 (0x484150,
                   for_put.c source-path string, kept as SRC ref).
Calls:             record_write_funnel (0x4554f0); FUN_00456790 (0x456790);
                   FUN_00456760 (0x456760); FUN_0045b710 (0x45b710);
                   KERNEL32.GetLastError via IAT [0x47a004];
                   KERNEL32.SetEndOfFile via IAT [0x47a040]
Callers:           0x451020 (wseq_transfer_driver), 0x44ee30
                   (for_stop_message_builder), 0x4525b0
                   (wseq_seq_record_prologue).

Translation notes:
- Record flush/grow helper: computes the record length uVar9 as the
  offset of cursor cb[0x2c] from the record base (cb[0x30], else
  cb[0x28]) — a raw-address subtraction in the native code, modelled as
  an offset difference; grows the buffer via FUN_0045b710 when the length
  +4 exceeds cb[0xac]; runs the access-mode switch on cb[0x10c]
  (terminator/prefix/parity handling); then writes the record through
  record_write_funnel and post-processes (clear cb[0x118] bit 0x4000000;
  GetLastError into cb[0xa8] on a -1 write; optional SetEndOfFile when
  cb[0x118] bit 0x80000000 was set).
- Multi-byte stores: the native code writes record-length prefixes byte
  by byte with AL/AH juggling; _store32/_store16 reproduce the exact
  little-endian (cb[0x11c] bit 0x2 clear) / big-endian (bit set) byte
  placement verified against the listing.
- cb+0xa8 (DWORD last-error slot) and cb+0xac (buffer size) have no slot
  in the shared _UnitCB model (FUN_004467f0); UNRESOLVED: kept in the
  module-level side dict _CB_SIDE keyed by (id(cb), offset) until the
  control-block model is extended.
- The native case-3 parity test (uVar9 & 0x80000001 with the sign-bit
  fix-up) is rendered literally.
- KERNEL32 stubs follow the FUN_00476d28 convention: module-local
  _KERNEL32_* functions returning configured placeholder results.


Moved from the flat ``port_sync/FUN_004541a0.py`` to
``pansym/runtime/forrtl/record_grow_flush_write.py`` (deep-refactor step 12,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_004541a0.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations

from pansym.runtime.forrtl.write import record_write_funnel  # native 0x4554f0 (this batch)
from pansym.runtime.forrtl.error_semantics_dispatch import FUN_00456790  # native 0x456790 (pending)
from pansym.runtime.forrtl.error_report_basic import FUN_00456760  # native 0x456760 (pending)
from pansym.runtime.forrtl.write import FUN_0045b710  # native 0x45b710 (pending)


class _Ref:
    """Opaque native address marker (string literal in .rdata)."""
    __slots__ = ("addr", "note")

    def __init__(self, addr: int, note: str = ""):
        self.addr = addr
        self.note = note

    def __repr__(self):
        return f"_Ref(0x{self.addr:08x})"


def _i32(x: int) -> int:
    """Wrap to signed 32-bit, modelling x86 32-bit register arithmetic."""
    x &= 0xFFFFFFFF
    return x - 0x100000000 if x & 0x80000000 else x


def _u32(x: int) -> int:
    """Unsigned 32-bit view of a value."""
    return x & 0xFFFFFFFF


def _buf_base(p):
    """Normalize a ("PTR", buf, off) tuple / raw bytearray to (buf, off).

    Accepts both the 3-tuple ("PTR", buf, off) cursor shape and the
    bare (buf, off) 2-tuple."""
    if isinstance(p, tuple):
        if len(p) >= 3 and p[0] == "PTR":
            return p[1], p[2]
        return p[0], p[1]
    return p, 0


def _store32(buf, off: int, val: int, big: bool) -> None:
    """Native 4-byte store with AL/AH/byte-slot juggling: little-endian
    when big is False, big-endian when True."""
    v = _u32(val)
    if big:
        buf[off] = (v >> 24) & 0xFF
        buf[off + 1] = (v >> 16) & 0xFF
        buf[off + 2] = (v >> 8) & 0xFF
        buf[off + 3] = v & 0xFF
    else:
        buf[off] = v & 0xFF
        buf[off + 1] = (v >> 8) & 0xFF
        buf[off + 2] = (v >> 16) & 0xFF
        buf[off + 3] = (v >> 24) & 0xFF


def _store16(buf, off: int, val: int) -> None:
    """Native 2-byte little-endian store ((char)v, (char)(v >> 8))."""
    v = _u32(val)
    buf[off] = v & 0xFF
    buf[off + 1] = (v >> 8) & 0xFF


SRC_REF_FORRTL_FOR_PUT_C_00484150 = _Ref(0x484150, "E:\\forrtl_build\\for_put.c")

# UNRESOLVED: side storage for cb dword fields with no _UnitCB slot.
_CB_SIDE = {}


def _cb8(cb, off: int) -> int:
    """Byte field of the control block (native movsx-byte width)."""
    if hasattr(cb, "get8"):
        return cb.get8(off) & 0xFF
    return getattr(cb, "f%x" % off, 0) & 0xFF


def _get_cb(cb, name: str, off: int) -> int:
    """Read a cb dword field; falls back to the side dict when the shared
    _UnitCB model has no slot for it."""
    if hasattr(cb, name):
        return getattr(cb, name)
    return _CB_SIDE.get((id(cb), off), 0)


def _set_cb(cb, name: str, off: int, val: int) -> None:
    """Write a cb dword field; falls back to the side dict when the shared
    _UnitCB model has no slot for it."""
    if hasattr(cb, name):
        setattr(cb, name, val)
    else:
        _CB_SIDE[(id(cb), off)] = val


# ---------------------------------------------------------------------------
# KERNEL32 imports (external to the binary).  IAT slots:
#   dword [0x47a004] -> GetLastError   dword [0x47a040] -> SetEndOfFile
_KERNEL32_RESULT = {"GetLastError": 0, "SetEndOfFile": 1}


def _KERNEL32_GetLastError() -> int:
    """IAT 0x47a004: KERNEL32.GetLastError() -> DWORD (last error code)."""
    return _KERNEL32_RESULT["GetLastError"]


def _KERNEL32_SetEndOfFile(hFile) -> int:
    """IAT 0x47a040: KERNEL32.SetEndOfFile(hFile) -> BOOL.

    Native semantics live in kernel32.dll; stub returns the configured
    result (nonzero = success) so the branch structure is exercised.
    """
    return _KERNEL32_RESULT["SetEndOfFile"]


def record_grow_flush_write(cb) -> int:
    """Mirror of 0x4541a0..0x454494.

    cb: unit control block (see docstring).
    Returns: 0 or an error status.
    """
    iVar3 = cb
    # 0x4541ab-0x4541b6: iVar4 = cb[0x30] ? cb[0x30] : cb[0x28]
    iVar4 = cb.f30
    if _i32(iVar4 if iVar4 is not None else 0) == 0:
        iVar4 = cb.f28
    base_buf, base_off = _buf_base(iVar4)
    # 0x4541b6-0x4541c2: uVar9 = cb[0x2c] - iVar4 (offset difference in the
    #                    ("PTR",buf,off) model); uVar5 = uVar9 + 4
    _f2c_buf, _f2c_off = _buf_base(cb.f2c)
    uVar9 = _u32(_f2c_off) - _u32(base_off)
    uVar5 = uVar9 + 4
    # 0x4541c2-0x4541fa: grow check
    # (CMP uVar5,cb[0xac]; JBE skip; two FUN_0045b710 grows; error when
    #  cb[0xac] < uVar9 or mode != 1)
    if _u32(uVar5) > _u32(_get_cb(cb, "fAC", 0xAC)):
        iVar4 = FUN_0045b710(cb, 0x200)
        if _i32(iVar4) != 0:
            iVar4 = FUN_0045b710(cb, 4)
            if _i32(iVar4) != 0:
                if _u32(uVar9) > _u32(_get_cb(cb, "fAC", 0xAC)) or \
                   _i32(_cb8(cb, 0x10C)) != 1:
                    iVar4 = FUN_00456790(1, 0xC0000042, 0xC0000042, cb)
                    return iVar4
    # 0x454215-0x4543fb: switch (cb[0x10c]) — native MOVSX byte load
    # (0fbe860c010000): only the low byte of the dword field is the mode.
    _m8 = _cb8(cb, 0x10C)
    m = _m8 - 0x100 if _m8 & 0x80 else _m8
    if m == 1:
        # 0x45421e-0x45424c: pad with zeros up to cb[0xb0]
        if _u32(uVar9) < _u32(cb.fb0):
            uVar9 = _u32(cb.fb0) - uVar9
            wbuf, woff = _buf_base(cb.f2c)
            cnt = uVar9 >> 2
            while cnt != 0:
                wbuf[woff:woff + 4] = b"\x00\x00\x00\x00"
                woff += 4
                cnt -= 1
            cnt = uVar9 & 3
            while cnt != 0:
                wbuf[woff:woff + 1] = b"\x00"
                woff += 1
                cnt -= 1
            uVar9 = _u32(cb.fb0)
    elif m == 2 or m == 4:
        # 0x454254-0x45431f: two 4-byte length prefixes (record header at
        #                    the base, trailer at the cursor), endianness
        #                    from cb[0x11c] bit 0x2; uVar9 += 4
        big = (_u32(cb.f11c) & 2) != 0
        if _i32(cb.f30 if cb.f30 is not None else 0) == 0:
            hbuf, hoff = _buf_base(cb.f28)
            iVar4 = _u32(uVar9) - 4
        else:
            hbuf, hoff = _buf_base(cb.f30)
            iVar4 = _u32(_u32(_buf_base(cb.f2c)[1]) - _u32(hoff)) - 4
        _store32(hbuf, hoff, iVar4, big)
        wbuf, woff = _buf_base(cb.f2c)
        _store32(wbuf, woff, iVar4, big)
        uVar9 = uVar5
    elif m == 3:
        # 0x454326-0x4543a9: 2-byte little-endian length at the base, then
        #                    the odd-parity pad byte
        if _i32(cb.f30 if cb.f30 is not None else 0) == 0:
            hbuf, hoff = _buf_base(cb.f28)
            _store16(hbuf, hoff, _u32(uVar9) - 2)
        else:
            hbuf, hoff = _buf_base(cb.f30)
            v = (_u32(_u32(_buf_base(cb.f2c)[1]) - _u32(hoff)) & 0xFFFF) - 2
            _store16(hbuf, hoff, v)
        uVar5 = _u32(uVar9) & 0x80000001
        bVar12 = (uVar5 == 0)
        if _i32(uVar5) < 0:
            bVar12 = ((_u32(uVar5 - 1) | 0xFFFFFFFE) == 0xFFFFFFFF)
        if not bVar12:
            hbuf[hoff + uVar9] = 0
            uVar9 = _u32(uVar9) + 1
    elif m == 5:
        # 0x4543b0: break
        pass
    elif m == 6:
        # 0x4543b6-0x4543cb: append CR LF
        if _i32(cb.f30 if cb.f30 is not None else 0) == 0:
            wbuf, woff = _buf_base(cb.f28)
        else:
            wbuf, woff = _buf_base(cb.f30)
        wbuf[woff + uVar9] = 0x0D
        wbuf[woff + uVar9 + 1] = 0x0A
        uVar9 = _u32(uVar9) + 2
    elif m == 7:
        # 0x4543d7-0x4543e2: append CR
        if _i32(cb.f30 if cb.f30 is not None else 0) == 0:
            wbuf, woff = _buf_base(cb.f28)
        else:
            wbuf, woff = _buf_base(cb.f30)
        wbuf[woff + uVar9] = 0x0D
        uVar9 = _u32(uVar9) + 1
    else:
        # 0x4543e2: FUN_00456760(0xc0000008, 2, s, 0x1e8)
        from pansym import trace as _trace
        if _trace.enabled("PANSYM_FATAL_TRACE"):
            print("record_grow_flush_write: INVALID MODE m=%r f10c=%r f118=0x%08X f11c=0x%08X f11c_bit0_2=%d"
                  % (m, cb.f10c, _u32(cb.f118), _u32(cb.f11c), (_u32(cb.f11c) & 2)))
        FUN_00456760(0xC0000008, 2, SRC_REF_FORRTL_FOR_PUT_C_00484150, 0x1E8)
    # 0x4543fb-0x45440a: iVar4 = cb[0x30] ? cb[0x30] : cb[0x28];
    #                    iVar4 = record_write_funnel(cb, iVar4, uVar9)
    iVar4 = cb.f30
    if _i32(iVar4 if iVar4 is not None else 0) == 0:
        iVar4 = cb.f28
    iVar4 = record_write_funnel(iVar3, iVar4, uVar9)
    # 0x454412-0x45441c: uVar5 = cb[0x118]; cb[0x118] &= 0xfbffffff
    uVar5 = _u32(cb.f118)
    cb.f118 = uVar5 & 0xFBFFFFFF
    if iVar4 == -1:
        # 0x454425-0x454437: cb[0xa8] = GetLastError(); return 0xc0000026
        DVar6 = _KERNEL32_GetLastError()
        _set_cb(cb, "fA8", 0xA8, DVar6)
        return 0xC0000026
    if (uVar5 & 0x80000000) != 0:
        # 0x454443-0x45448d: SetEndOfFile(cb[0xa4]) with error mapping
        iVar4 = 0
        BVar7 = _KERNEL32_SetEndOfFile(cb.fa4)
        if BVar7 == 0:
            DVar6 = _KERNEL32_GetLastError()
            _set_cb(cb, "fA8", 0xA8, DVar6)
            iVar4 = 0xC0000026
        cb.f118 = _u32(cb.f118) & 0x7FFFFFFF
        if iVar4 != 0:
            return iVar4
    # 0x45448d: return 0
    return 0


# Backward-compat alias: earlier polished modules import the raw name.
FUN_004541a0 = record_grow_flush_write
