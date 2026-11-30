"""wseq_lis_acquire (FUN_0044c790) — FORRTL device/unit acquire for
list-directed write (for_wseq_lis.c entry helper).

Native address range: 0x44c790 .. 0x44cdb9 (exclusive end), 1577 addresses,
101 basic blocks (Ghidra 12.2).
Native signature:  uint FUN_0044c790(undefined4 param_1, int param_2,
                   uint param_3, undefined4 param_4, undefined4 param_5,
                   uint param_6)   [cdecl]
Globals touched:   unit control block dword/byte fields +0x118/+0x11c/
                   +0x120/+0xe4/+0xe8/+0x3c/+0x38/+0x2c/+0x34/+0xb0/+0x90/
                   +0x10c/+0x10e/+0x108 (ushort)/+0x111 (byte)/+0x28/+0x30
                   (buffer ptrs)/+0xa4 (handle)/+0x7c (aux record)/+0x4c
                   (table ptr); error context @ 0x483e9c; source-file name
                   for the default-case error @ 0x483ea4;
                   KERNEL32 IAT slot [0x47a0a0] (GetFileType).
Calls:             FUN_00458cb0, FUN_00456760, FUN_004544c0, FUN_00456790,
                   FUN_0044adf0, FUN_00455430, wseq_lis_write_engine,
                   KERNEL32.GetFileType (IAT).
Callers:           0x426c35, 0x4419b1, 0x4018c8, 0x432360.

Translation notes:
- Device/unit "acquire for list-directed write" helper, the sibling of
  FUN_00444f80 ("wseq_fmt" vs "wseq_lis"); the same record-layout switch
  on cb[0x10c] appears here (and five more times inside
  wseq_lis_write_engine).  Control-block access uses the bytearray-backed
  _UCB model of FUN_00458cb0 (get32/set32/get8/set8 + ptrs dict holding
  ("PTR", bytearray, offset) cursor tuples); passing a cb of any other
  model is an integration concern.
- First FUN_00458cb0(param_2, &param_2, param_1, 0x26) resolves (and may
  REPLACE via the &param_2 out-pointer) the unit control block; on status
  != 0 with param_3 bit0 the low word of the status is returned, else
  FUN_00456760 reports the error (arg3 = original unit number).
- The +0x118 & 0x100 related-unit block rebinds `unit` to the related unit
  cb (cb[0x7c] aux record, dword +0xc) when it differs from param_2; the
  +0x11c&4 / +0x10e==1 fixup rewrites byte buffer[+5] of the related
  cb[0x28] (' ' -> '$', '+' -> NUL) and clears the bit; FUN_004544c0(unit)
  flushes, byte cb[0x7c]->+0x1e is cleared, a flush error returns
  FUN_00456790(1, s, s, unit), otherwise related cb[0x90] += 1
  and cb[0x11c] &= 0xfff7ffff.
- Flag packing: param_3 (flags) and the param_6-derived mask
  (0xffffffff if flags bit31 set else 0, & param_6) are packed into
  cb+0x118/0x11c/0x120 exactly as listed; cb+0xe4 = cb+0xe8 = 0.
- Status gates: +0x118 bit1 -> 0xc000002f; bit 0x2000 -> 0xc000001f;
  bit 0x1000 without +0x11c bit 0x8000000 -> 0xc0000103/0xc000001f;
  without bit 0x100 -> 0xc0000101/0xc000001f.
- GetFileType stub follows the FUN_00444f80 convention (local function,
  default 0, only compared against 2).


Moved from the flat ``port_sync/FUN_0044c790.py`` to
``pansym/runtime/forrtl/wseq_lis_acquire.py`` (deep-refactor step 12,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_0044c790.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations

# wseq_lis_write_engine is imported lazily inside _wseq_lis_finish: this
# module and wseq_lis_write_engine reference each other (it imports the
# shared helpers from here), so a module-level import would be circular.


def _u32(x: int) -> int:
    """Unsigned 32-bit view of a value."""
    return x & 0xFFFFFFFF


def _i32(x: int) -> int:
    """Wrap to signed 32-bit, modelling x86 32-bit register arithmetic."""
    x &= 0xFFFFFFFF
    return x - 0x100000000 if x & 0x80000000 else x


class _Ref:
    """Address-of marker for unknown native data/globals."""

    def __init__(self, addr: int, note: str = ""):
        self.addr = addr
        self.note = note

    def __repr__(self):
        return f"_Ref(0x{self.addr:08x})"


# ---------------------------------------------------------------------------
# Control-block accessors (FUN_00458cb0 _UCB model: buf + ptrs dict).
# ---------------------------------------------------------------------------

def _g32(cb, off: int) -> int:
    return cb.get32(off)


def _s32(cb, off: int, val: int) -> None:
    cb.set32(off, val)


def _g8(cb, off: int) -> int:
    return cb.get8(off)


def _s8(cb, off: int, val: int) -> None:
    cb.set8(off, val)


def _g16(cb, off: int) -> int:
    v = int.from_bytes(cb.buf[off:off + 2], "little")
    return v - 0x10000 if v & 0x8000 else v


def _gptr(cb, off: int):
    """Pointer slot: ("PTR", bytearray, offset) tuple or object ref."""
    return cb.get_ptr(off)


def _sptr(cb, off: int, obj) -> None:
    cb.set_ptr(off, obj)


def _ptr_off(p) -> int:
    return p[2]


def _ptr_buf(p) -> bytearray:
    return p[1]


def _ptr_add(p, n: int):
    return ("PTR", p[1], p[2] + n)


# 0x483e9c: error-context argument for FUN_00456760.
ERRCTX_WSEQ_LIS_00483E9C = _Ref(0x483E9C, "unknown")
# 0x483ea4: source-file name string (per the Ghidra symbol name) for the
# default-case error report.
SRC_FOR_WSEQ_LIS_C_00483EA4 = _Ref(
    0x483EA4, "E:\\forrtl_build\\for_wseq_lis.c (per symbol name)")


# GetFileType (KERNEL32) reached through IAT slot 0x47a0a0.
# Integration hook: replaced by the environment providing the real call.
def GetFileType(handle) -> int:
    """UNRESOLVED EXTERNAL: KERNEL32!GetFileType(handle).

    Only compared against 2 (FILE_TYPE_CHAR); the default stub returns 0,
    which matches "not a character device" and keeps the native branch
    structure exercisable (same convention as FUN_00444f80).
    """
    return 0


def wseq_lis_acquire(param_1, param_2: int, param_3: int, param_4,
                     param_5, param_6: int = 0) -> int:
    """Mirror of 0x44c790..0x44cdb8.

    param_1:   iolist head (opaque; passed on to wseq_lis_write_engine).
    param_2:   int unit number on entry; REBOUND to the unit control block
               by FUN_00458cb0 (native &param_2 write).
    param_3:   uint control flag word.
    param_4/5: cursor slots handed to wseq_lis_write_engine.
    param_6:   uint, masked into mask6 when param_3 bit31 is set.
    Returns: uint status (EAX).
    """
    from pansym import trace as _trace
    _lt = _trace.path("PANSYM_TRACE_LIS")
    if _lt:
        with open(_lt, "a") as _tf:
            _tf.write("ACQUIRE unit=%r flags=%#x\n" % (param_2, _u32(param_3)))
    from pansym.runtime.forrtl.unit_control_block_acquire import FUN_00458cb0  # native 0x458cb0 (polished separately)
    from pansym.runtime.forrtl.error_report_basic import FUN_00456760  # native 0x456760 (polished separately)
    from pansym.runtime.forrtl.error_semantics_dispatch import FUN_00456790  # native 0x456790 (polished separately)
    from pansym.runtime.forrtl.open_parameter_record_dispatch import FUN_0044adf0  # native 0x44adf0 (polished separately)
    from pansym.runtime.forrtl.record_backspace_reposition import FUN_00455430  # native 0x455430 (polished separately)
    from pansym.runtime.forrtl.record_carriage_control_flush import FUN_004544c0  # native 0x4544c0 (polished separately)

    # 0x44c796-0x44c7a2: iVar5 = param_2; uVar2 = FUN_00458cb0(param_2,
    #                    &param_2, param_1, 0x26)
    unit = param_2
    p2out = [param_2]
    status = FUN_00458cb0(param_2, p2out, param_1, 0x26)
    param_2 = p2out[0]
    flags = _u32(param_3)
    if status != 0:
        # TEST BL,1; JZ -> error report; else return low word
        if (flags & 1) != 0:
            return status & 0xFFFF
        # 0x44c7ae-0x44c7b8: FUN_00456760(status, 2, unit, s_unknown_00483e9c)
        FUN_00456760(status, 2, unit, ERRCTX_WSEQ_LIS_00483E9C)
    # ---- related-unit rebind (0x44c7bc..0x44c820) ----
    if (((_u32(_g32(param_2, 0x118)) & 0x100) != 0
            and _gptr(param_2, 0x7C) is not None
            and _g8(_gptr(param_2, 0x7C), 0x1E) != 0)):
        unit = _gptr(_gptr(param_2, 0x7C), 0xC)   # *(int*)(aux + 0xc)
        if unit is not None and unit != param_2:
            if ((_u32(_g32(unit, 0x11C)) & 4) != 0) and (_g8(unit, 0x10E) == 1):
                # 0x44c7f0-0x44c80a: fixup buffer[+5] (' ' -> '$', '+' -> NUL)
                p = _gptr(unit, 0x28)
                ch = _ptr_buf(p)[_ptr_off(p) + 5]
                if ch == 0x20:                      # ' '
                    _ptr_buf(p)[_ptr_off(p) + 5] = 0x24      # '$'
                elif ch == 0x2B:                    # '+'
                    _ptr_buf(p)[_ptr_off(p) + 5] = 0           # NUL
                _s32(unit, 0x11C, _u32(_g32(unit, 0x11C)) & 0xFFFFFFFB)
            # 0x44c80a-0x44c80f: iVar3 = FUN_004544c0(unit)
            flush_status = FUN_004544c0(unit)
            if _gptr(param_2, 0x7C) is not None:
                _s8(_gptr(param_2, 0x7C), 0x1E, 0)
            if flush_status != 0:
                return FUN_00456790(1, flush_status, flush_status, unit)
            _s32(unit, 0x90, _i32(_g32(unit, 0x90)) + 1)
            _s32(unit, 0x11C, _u32(_g32(unit, 0x11C)) & 0xFFF7FFFF)
    # ---- pack `flags` (param_3) into the block ----
    # cb+0x118 / +0x11c / +0xe4 / +0xe8 (0x44c824..0x44c884)
    _s32(param_2, 0x118,
         ((flags & 1) << 0x13) | (_u32(_g32(param_2, 0x118)) & 0xFFF7FFFF))
    _s32(param_2, 0x118,
         ((flags & 2) << 0x13) | (_u32(_g32(param_2, 0x118)) & 0xFFEFFFFF))
    _s32(param_2, 0x11C,
         _u32(_g32(param_2, 0x11C))
         ^ ((flags >> 5 ^ _u32(_g32(param_2, 0x11C))) & 0x100000))
    _s32(param_2, 0xE4, 0)
    _s32(param_2, 0xE8, 0)
    if (_u32(_g32(param_2, 0x118)) & 1) == 0:
        _s32(param_2, 0x118,
             ((flags & 0x80) << 0xF) | (_u32(_g32(param_2, 0x118)) & 0xFFBFFFFF))
        _s32(param_2, 0x11C,
             (flags >> 10 & 0x100) | (_u32(_g32(param_2, 0x11C)) & 0xFFFFFEFF))
        _s32(param_2, 0x11C,
             ((_u32(_g32(param_2, 0x11C)) ^ flags) & 0x8000000)
             ^ _u32(_g32(param_2, 0x11C)))
        mask6 = (0xFFFFFFFF if (flags & 0x80000000) != 0 else 0) \
            & _u32(param_6)
        _s32(param_2, 0x11C,
             _u32(_g32(param_2, 0x11C))
             ^ ((flags >> 5 ^ _u32(_g32(param_2, 0x11C))) & 0x200000))
        _s32(param_2, 0x11C,
             ((flags & 0x8000000) << 1) | (_u32(_g32(param_2, 0x11C))
                                           & 0xEFFFFFFF))
        _s32(param_2, 0x120,
             (flags >> 0x13 & 0x200) | (_u32(_g32(param_2, 0x120)) & 0xFFFFFDFF))
        _s32(param_2, 0x120,
             (flags >> 0x11 & 0x400) | (_u32(_g32(param_2, 0x120)) & 0xFFFFFBFF))
        _s32(param_2, 0x120,
             (flags >> 0x12 & 0x800) | (_u32(_g32(param_2, 0x120)) & 0xFFFFF7FF))
        _s32(param_2, 0x120,
             (flags >> 0x10 & 0x2000) | (_u32(_g32(param_2, 0x120)) & 0xFFFFDFFF))
        _s32(param_2, 0x120,
             (mask6 & 1) << 0x12 | (_u32(_g32(param_2, 0x120)) & 0xFFFBFFFF))
        _s32(param_2, 0x120,
             (mask6 & 2) << 0xE | (_u32(_g32(param_2, 0x120)) & 0xFFFF7FFF))
        _s32(param_2, 0x120,
             (mask6 & 0xC) << 0x13 | (_u32(_g32(param_2, 0x120)) & 0xFF9FFFFF))
        # 0x44c8e6-0x44c8f0: iVar5 = FUN_0044adf0(param_2, 1, 4, 1)
        unit = FUN_0044adf0(param_2, 1, 4, 1)
        if unit != 0:
            return FUN_00456790(2, unit, unit, param_2)
    # ---- status gates ----
    unit = param_2
    flags = _u32(_g32(param_2, 0x118))
    if (flags & 2) == 2:
        return FUN_00456790(1, 0xC000002F, 0xC000002F, param_2)
    if (flags & 0x2000) == 0x2000:
        return FUN_00456790(1, 0xC000001F, 0xC000001F, param_2)
    if ((flags & 0x1000) != 0) and ((_u32(_g32(param_2, 0x11C)) & 0x8000000)
                                    == 0):
        return FUN_00456790(1, 0xC0000103, 0xC000001F, param_2)
    if (flags & 0x100) == 0:
        return FUN_00456790(1, 0xC0000101, 0xC000001F, param_2)
    # ---- table setup (0x44c945..0x44c95b) ----
    table = _gptr(param_2, 0x4C)         # cb[0x4c] dword table pointer
    if table is None:
        # native cb[0x4c] always holds the side table (created with the
        # control block); create it when the model cb lacks it
        table = [0] * 0x15
        _sptr(param_2, 0x4C, table)
    for i in range(9):
        table[i] = 0
    table[0] = param_2
    # ---- pending related-unit write (0x44c95b..0x44c983) ----
    if (_gptr(param_2, 0x7C) is not None
            and _g8(_gptr(param_2, 0x7C), 0x1E) != 0):
        _s32(param_2, 0x3C, 0)
        if _gptr(param_2, 0x7C) is not None:
            _s8(_gptr(param_2, 0x7C), 0x1E, 0)
        return _wseq_lis_finish(param_1, param_2, param_4, param_5, table)
    # 0x44c983-0x44c98f: iVar3 = FUN_00455430(param_2, 0)
    flush_status = FUN_00455430(param_2, 0)
    if flush_status != 0:
        return FUN_00456790(1, 0xC0000026, 0xC0000026, unit)
    if record_layout_reset(param_2, SRC_FOR_WSEQ_LIS_C_00483EA4,
                           0x2A3) == "case3":
        return FUN_00456790(1, 0xC000002C, 0xC000002C, unit)
    # ---- post-switch block (0x44cad6..0x44cc9f) ----
    _s32(param_2, 0x3C, 0)
    _sptr(param_2, 0x38, _gptr(param_2, 0x2C))
    flags = _u32(_g32(param_2, 0xB0))
    if _gptr(param_2, 0x30) is None:
        buf_ptr = _gptr(param_2, 0x28)
    else:
        buf_ptr = _gptr(param_2, 0x30)
    # space-fill `flags` bytes at the buffer with 0x20 (dword then tail)
    buf, off = _ptr_buf(buf_ptr), _ptr_off(buf_ptr)
    full, rem = flags >> 2, flags & 3
    for _ in range(full):
        buf[off:off + 4] = b"\x20\x20\x20\x20"
        off += 4
    for _ in range(rem):
        buf[off:off + 1] = b"\x20"
        off += 1
    # ---- LAB_0044cd3e ----
    return _wseq_lis_finish(param_1, param_2, param_4, param_5, table)


def record_layout_reset(cb, s_name, line: int):
    """Native record-layout switch + adjustment (one of the six inline
    copies; this instance is the entry-path copy at 0x44c98f..0x44cad6,
    default-case source name/line passed by the caller).

    switch (*(char*)(cb+0x10c)) with cases 1/5, 2/4, 3 (returns
    FUN_00456790(1, 0xc000002c, 0xc000002c, cb) -- rendered by callers of
    the 0x2c-returning copies), 6/7 and default (FUN_00456760(0xc0000008,
    2, s_name, line)); then the shared adjustment:

        if (((cb[0x11c] & 0x8000000) == 0) || ((cb[0x118] & 0x100) == 0)
            || ((cb[0x118] & 0x1000) == 0) || (cb[0x10c] != 1))
            if (cb[0x10e] == 2) { if (cb[0x10c] != 7 && != 6) cb[0x34]--; }
            else if (cb[0x10e] == 1) { same --; cb[0x2c] += 5; }

    Returns "case3" when the native case-3 arm executes (the three
    call-site copies that share the 0xc000002c return dispatch on it).
    """
    from pansym.runtime.forrtl.error_report_basic import FUN_00456760  # native 0x456760 (polished separately)

    t = _g8(cb, 0x10C)
    if t in (1, 5):
        p = _gptr(cb, 0x30)
        if p is None:
            p = _gptr(cb, 0x28)
        _sptr(cb, 0x2C, p)
        off = _ptr_off(p) + _i32(_g32(cb, 0xB0))
        _sptr(cb, 0x34, ("PTR", _ptr_buf(p), off))
        if (((_u32(_g32(cb, 0x11C)) & 0x8000000) != 0)
                and ((_u32(_g32(cb, 0x118)) & 0x100) != 0)
                and ((_u32(_g32(cb, 0x118)) & 0x1000) != 0)
                and (_g8(cb, 0x10C) == 1)):
            _sptr(cb, 0x34, ("PTR", _ptr_buf(p), off - 2))
    elif t in (2, 4):
        p = _gptr(cb, 0x30)
        if p is None:
            p = _gptr(cb, 0x28)
        _sptr(cb, 0x2C, _ptr_add(p, 4))
        _sptr(cb, 0x34, ("PTR", _ptr_buf(p),
                         _i32(_g32(cb, 0xB0)) - 8 + _ptr_off(p) + 4))
    elif t == 3:
        return "case3"
    elif t in (6, 7):
        p = _gptr(cb, 0x30)
        if p is None:
            p = _gptr(cb, 0x28)
        _sptr(cb, 0x2C, p)
        _sptr(cb, 0x34, ("PTR", _ptr_buf(p),
                         _i32(_g32(cb, 0xB0)) - 1 + _ptr_off(p)))
    else:
        FUN_00456760(0xC0000008, 2, s_name, line)
    # ---- shared adjustment ----
    if (((_u32(_g32(cb, 0x11C)) & 0x8000000) == 0)
            or ((_u32(_g32(cb, 0x118)) & 0x100) == 0)
            or ((_u32(_g32(cb, 0x118)) & 0x1000) == 0)
            or (_g8(cb, 0x10C) != 1)):
        p34 = _gptr(cb, 0x34)
        p2c = _gptr(cb, 0x2C)
        if _g8(cb, 0x10E) == 2:
            if _g8(cb, 0x10C) != 7 and _g8(cb, 0x10C) != 6:
                _sptr(cb, 0x34, _ptr_add(p34, -1))
        elif _g8(cb, 0x10E) == 1:
            if _g8(cb, 0x10C) != 7 and _g8(cb, 0x10C) != 6:
                _sptr(cb, 0x34, _ptr_add(p34, -1))
            _sptr(cb, 0x2C, _ptr_add(p2c, 5))
    return None


def _wseq_lis_finish(param_1, param_2, param_4, param_5, table) -> int:
    """Native LAB_0044cd3e tail (0x44cc9f..0x44cdb8)."""
    from pansym.runtime.forrtl.record_backspace_reposition import FUN_00455430  # native 0x455430 (polished separately)

    # 0x44cc9f-0x44cca6: table[8] = table[8] | 0x100000
    table[8] = _u32(table[8]) | 0x100000
    if ((((_u32(_g32(param_2, 0x11C)) & 0x100) != 0)
            and (_gptr(param_2, 0x7C) is not None)
            and (_g8(_gptr(param_2, 0x7C), 0x1F) != 0))
            and GetFileType(_gptr(param_2, 0xA4)) != 2):
        if _gptr(param_2, 0x7C) is not None:
            _s8(_gptr(param_2, 0x7C), 0x1F, 0)
        FUN_00455430(param_2, 0)
    # 0x44cd0a-0x44cd16: uVar4 = wseq_lis_write_engine(param_1, param_4, param_5)
    from pansym.runtime.forrtl.wseq_lis_write_engine import wseq_lis_write_engine  # lazy (circular at module level)
    status = wseq_lis_write_engine(param_1, param_4, param_5)
    if table[5] != 0:
        status = table[5]
    return status


# Legacy aliases added by the RUNNABLE stage (raw-name importers).
FUN_0044c790 = wseq_lis_acquire  # legacy alias for raw importers
