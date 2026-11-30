"""wseq_lis_write_engine (FUN_0044cde0) — FORRTL list-directed write engine
(for_wseq_lis.c item loop).

Native address range: 0x44cde0 .. 0x44e2b6 (exclusive end), 5334 addresses,
443 basic blocks (Ghidra 12.2).
Native signature:  int FUN_0044cde0(int param_1, undefined1 param_2,
                   undefined1 param_3)   [cdecl]
Globals touched:   unit control block fields +0x118/+0x11c/+0x120/+0xe4/
                   +0xe8/+0x2c/+0x34/+0x38/+0x3c/+0x90/+0xb0/+0xb8/+0xac/
                   +0x108 (ushort)/+0x10c/+0x10e/+0x111 (byte)/+0x28/+0x30
                   (buffer slots)/+0x4c (table ptr); type-info byte tables
                   @ 0x47ba7c / 0x47b980 (selected by cb[0x120]&0x800);
                   default-case error source names @ 0x483ec4/0x483ee4/
                   0x483f04/0x483f24/0x483f44/0x483f64, one per inline copy
                   of the layout switch.
Calls:             FUN_0044e3b0, FUN_00459990, FUN_00459a00, FUN_0045b8c0,
                   FUN_00455430, FUN_00456760, FUN_00456790, FUN_00459a20,
                   FUN_00459540, FUN_004544c0, FUN_00459210.
Callers:           0x426c35, 0x4018c8, 0x432360, 0x44c790.

Translation notes:
- The "wseq_lis" list-directed write engine: iterates the iolist via
  FUN_00459540, dispatches per item type (local_28), formats into the unit
  record buffer via FUN_00459a20 / FUN_0044e3b0, flushes via
  FUN_004544c0/FUN_00455430, and terminates via LAB_0044dff6.  The control
  block uses the bytearray-backed _UCB model of FUN_00458cb0 (see
  wseq_lis_acquire); param_1 is the iolist head list with param_1[1] = cb
  (native *(param_1+4), written back as 0 on the success tail).
- SIX inline copies of the record-layout switch on cb[0x10c] exist in the
  native code (one per flush site); all are textually identical except for
  the default-case source name/line and are rendered through the shared
  helper `record_layout_reset` imported from wseq_lis_acquire.  Its "case3"
  return models the native case-3 arm (switchD_0044e0fd_caseD_3 -> return
  FUN_00456790(1, 0xc000002c, 0xc000002c, cb)), raised here as _Case3C.
- Stack-region cells: FUN_00459540(&param_2, &param_3, &local_30,
  &local_160) decodes the item descriptor into ADJACENT stack dwords.
  Modelled as flat cell lists `c30` (local_30, local_2c, local_28,
  local_24, local_20, local_1c, [local_18], local_14) and `c160`
  (local_160, local_15c, local_158, then the 19-dword triples area where
  pair k is c160[3+3k], c160[4+3k] -- native piVar6[-1]/piVar6[0] with
  piVar6 stepping by 3 from &local_14c).  Same cell-list convention as the
  other FUN_00459540 callers (FUN_004455e0/FUN_004467f0/FUN_004495b0);
  the on-disk FUN_00459540 module currently exposes a 5-arg mem-based
  signature -- an integration discrepancy; callers use the majority 4-arg
  cell-list convention.
- Gotos are modelled with exceptions: _GotoD58e (LAB_0044d58e, the shared
  format-and-emit tail of the numeric/string switch arms), _CaseD12
  (switchD_0044d1cd_caseD_12 -> return 0xc0000026), _Case3C (the case-3
  layout arm -> return 0xc000002c), _E07b (LAB_0044e07b -> return
  0xc0000042).  LAB_0044dff6 is terminal (always returns) and is rendered
  as `_wseq_lis_terminate` invoked with `return`.
- FUN_00459a20 is called as (out_cell, table, cursor) and FUN_0045b8c0 as
  (0, list, out_cell), matching the majority caller convention.
- 0x47ba7c / 0x47b980 are native type-info byte tables indexed by
  item code * 4 (entry: [0]=width byte (MOVSX for compares), [1..2]=short
  fields, [3]=flag byte); loaded read-only from the PE image via
  pe_image.read_va at import time (zero-filled fallback if unavailable).
- Buffer slots are ("PTR", bytearray, offset) tuples in the _UCB ptrs dict;
  `**p = x` is buf[off] = x, pointer increments move the offset, pointer
  equality is tuple equality.  Native slots that are read as raw dwords in
  width arithmetic (cb+0x28/+0x2c/+0x30) are viewed through `_dw` (the
  tuple offset), which matches the native buffer-relative cursor values.


Moved from the flat ``port_sync/FUN_0044cde0.py`` to
``pansym/runtime/forrtl/wseq_lis_write_engine.py`` (deep-refactor step 12,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_0044cde0.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations

from pansym.runtime.forrtl.wseq_lis_acquire import (  # same-slice sibling (owns the shared helpers)
    record_layout_reset,
    _g32, _s32, _g8, _s8, _g16, _gptr, _sptr,
    _ptr_off, _ptr_buf, _ptr_add,
    _u32, _i32, _Ref,
)
# FUN_0044e3b0 is imported lazily inside the item switch: this module and
# FUN_0044e3b0 reference each other (FUN_0044e3b0 imports the flush helpers
# from here), so a module-level import would be circular.
from pansym.native.heap import FUN_00459990  # native 0x459990 (polished separately)
from pansym.runtime.forrtl.free_notify_callback import FUN_00459a00  # native 0x459a00 (polished separately)
from pansym.runtime.forrtl.symtab_collision_bump import FUN_0045b8c0  # native 0x45b8c0 (polished separately)
from pansym.runtime.forrtl.record_backspace_reposition import FUN_00455430  # native 0x455430 (polished separately)
from pansym.runtime.forrtl.error_report_basic import FUN_00456760  # native 0x456760 (polished separately)
from pansym.runtime.forrtl.error_semantics_dispatch import FUN_00456790  # native 0x456790 (polished separately)
from pansym.runtime.forrtl.write import FUN_00459a20  # native 0x459a20 (polished separately)
from pansym.runtime.forrtl.descriptor_item_parse import FUN_00459540  # native 0x459540 (polished separately)
from pansym.runtime.forrtl.record_carriage_control_flush import FUN_004544c0  # native 0x4544c0 (polished separately)
from pansym.runtime.forrtl.unit_detach_forwarder import FUN_00459210  # native 0x459210 (polished separately)

# Default-case error source names, one per inline copy of the record-layout
# switch (addresses per Ghidra names).
S_LIS_00483EC4 = _Ref(0x483EC4, "E:\\forrtl_build\\for_wseq_lis.c (per symbol name)")
S_LIS_00483EE4 = _Ref(0x483EE4, "E:\\forrtl_build\\for_wseq_lis.c (per symbol name)")
S_LIS_00483F04 = _Ref(0x483F04, "E:\\forrtl_build\\for_wseq_lis.c (per symbol name)")
S_LIS_00483F24 = _Ref(0x483F24, "E:\\forrtl_build\\for_wseq_lis.c (per symbol name)")
S_LIS_00483F44 = _Ref(0x483F44, "E:\\forrtl_build\\for_wseq_lis.c (per symbol name)")
S_LIS_00483F64 = _Ref(0x483F64, "E:\\forrtl_build\\for_wseq_lis.c (per symbol name)")

# 0x47ba7c / 0x47b980 type-info byte tables: read-only .rdata, indexed by
# item code * 4 (entry: [0]=width byte (MOVSX for compares), [1..2]=short
# fields, [3]=flag byte).  Loaded from the PE image (read-only); falls
# back to zero-filled placeholders when the image is unavailable.
try:
    from pansym.native.arena import read_va as _read_va

    _TI_0047BA7C = bytearray(_read_va(0x47BA7C, 0x100))
    _TI_0047B980 = bytearray(_read_va(0x47B980, 0x100))
except Exception:                      # image unreadable: zero placeholders
    _TI_0047BA7C = bytearray(0x100)
    _TI_0047B980 = bytearray(0x100)


class _GotoD58e(Exception):
    """goto LAB_0044d58e (format-and-emit tail of the item switch)."""


class _CaseD12(Exception):
    """goto switchD_0044d1cd_caseD_12 (return 0xc0000026)."""


class _Case3C(Exception):
    """goto switchD_0044e0fd_caseD_3 (return 0xc000002c)."""


class _E07b(Exception):
    """goto LAB_0044e07b (return 0xc0000042)."""


def _idiv32(a: int, b: int) -> int:
    """x86 IDIV: signed truncation-toward-zero division."""
    q = abs(a) // abs(b)
    return -q if (a < 0) != (b < 0) else q


def _lis_trace_record(cb, tag: str) -> None:
    """Env-gated record trace (PANSYM_TRACE_LIS): log the record content at
    a flush point.  Inert without the environment variable."""
    from pansym import trace as _trace
    t = _trace.path("PANSYM_TRACE_LIS")
    if not t:
        return
    try:
        start = _gptr(cb, 0x28)
        cur = _gptr(cb, 0x2C)
        if start is not None and cur is not None and start[1] is cur[1]:
            n = _ptr_off(cur) - _ptr_off(start)
            rec = bytes(_ptr_buf(cur)[0:max(n, 0)])
        else:
            n = -1
            rec = b"?"
        with open(t, "a") as f:
            f.write("FLUSH %s unit=%#x n=%d rec=%r\n"
                    % (tag, _u32(_g32(cb, 0xB8)), n, rec))
    except Exception:
        pass


def _lis_trace_item(cb, local_28, local_160, local_24, local_30) -> None:
    """Env-gated item trace (PANSYM_TRACE_LIS): log each decoded iolist
    item.  Inert without the environment variable."""
    from pansym import trace as _trace
    t = _trace.path("PANSYM_TRACE_LIS")
    if not t:
        return
    try:
        d = b""
        if isinstance(local_30, tuple):
            d = bytes(_ptr_buf(local_30)[_ptr_off(local_30):
                                          _ptr_off(local_30)
                                          + min(max(_i32(local_24), 0), 32)])
        with open(t, "a") as f:
            f.write("ITEM unit=%#x type=%#x code=%#x len=%r data=%r\n"
                    % (_u32(_g32(cb, 0xB8)), _u32(local_28), _u32(local_160),
                       local_24, d))
    except Exception:
        pass


def _movsx8(b: int) -> int:
    return b - 0x100 if b & 0x80 else b


def _dw(cb, off: int) -> int:
    """Dword view of a possibly-pointer slot: the ("PTR",buf,off) offset
    when the slot holds a buffer cursor, else the raw little-endian dword
    (native buffer-relative cursor values match the tuple offsets)."""
    p = _gptr(cb, off)
    if p is not None:
        return _u32(_ptr_off(p))
    return _u32(_g32(cb, off))


def _r8(p, n: int) -> int:
    """Native *(char*)((int)p + n)."""
    return _ptr_buf(p)[_ptr_off(p) + n]


def _w8(p, n: int, val: int) -> None:
    _ptr_buf(p)[_ptr_off(p) + n] = val & 0xFF


def _copy_bytes(dst, src, n: int) -> None:
    """Native dword-then-tail byte copy *dst++ = *src++ for n bytes."""
    db, do = _ptr_buf(dst), _ptr_off(dst)
    sb, so = _ptr_buf(src), _ptr_off(src)
    full, rem = n >> 2, n & 3
    for _ in range(full):
        db[do:do + 4] = sb[so:so + 4]
        do += 4
        so += 4
    for _ in range(rem):
        db[do] = sb[so]
        do += 1
        so += 1


def _store_byte_at_ptr(p, val: int) -> None:
    _ptr_buf(p)[_ptr_off(p)] = val & 0xFF


def _recompute_width(cb) -> int:
    """Native width recompute (identical at every flush site):
    local_8 = cb[0x30] ? (cb[0x108] - cb[0x2c]) + cb[0x30]
                      : (cb[0x28] - cb[0x2c]) + cb[0x108]."""
    local_8 = _dw(cb, 0x30)
    if local_8 == 0:
        iVar4 = _dw(cb, 0x28) - _dw(cb, 0x2C)
        local_8 = _u32(_g16(cb, 0x108))
    else:
        iVar4 = _u32(_g16(cb, 0x108)) - _dw(cb, 0x2C)
    return _u32(iVar4 + local_8)


def _flush_and_rebind(cb, local_10, s_name, line: int) -> None:
    """Native flush-site shared body (flush copies A/B/C/D/E): the
    FUN_004544c0 / FUN_00455430 error gate, the record-layout switch (+
    adjustment inside `record_layout_reset`), the post-switch rebind
    (f38=f2c, f3c=0, f90+=1, f11c &= 0xfff7ffff), table[8] |= 0x100000,
    cb[0xe4] = cb[0xe8] = 0.  Raises _CaseD12 / _Case3C exactly like the
    native gotos."""
    _lis_trace_record(cb, "rebind")
    iVar4 = FUN_004544c0(cb)
    if iVar4 == 0:
        iVar4 = FUN_00455430(cb, 0)
        if iVar4 != 0:
            raise _CaseD12()
        if record_layout_reset(cb, s_name, line) == "case3":
            raise _Case3C()
        _sptr(cb, 0x38, _gptr(cb, 0x2C))
        _s32(cb, 0x3C, 0)
        _s32(cb, 0x90, _i32(_g32(cb, 0x90)) + 1)
        _s32(cb, 0x11C, _u32(_g32(cb, 0x11C)) & 0xFFF7FFFF)
    else:
        local_10[5] = iVar4          # native *(int*)(local_10 + 0x14)
    local_10[8] = _u32(local_10[8]) | 0x100000
    _s32(cb, 0xE4, 0)
    _s32(cb, 0xE8, 0)
    return None


def _wseq_lis_terminate(param_1, cb, local_10, local_28, local_c) -> int:
    """Native LAB_0044dff6 terminal block (0x44dff6..0x44e2b5)."""
    iVar4 = local_10[5]              # native *(int*)(local_10 + 0x14)
    if iVar4 != 0:
        return FUN_00456790(1, iVar4, iVar4, cb)
    if local_28 != 1:
        return local_c
    if _g32(cb, 0xE4) != 0:
        _s32(cb, 0xE4, 0)
        if (_u32(_g32(cb, 0x120)) & 0x20000) != 0:
            _s32(cb, 0x120, _u32(_g32(cb, 0x120)) & 0xFFFDFFFF)
    iVar4 = _gptr(cb, 0x30)
    iVar8 = _gptr(cb, 0x3C)
    if iVar4 is None:
        if iVar8 is None:
            iVar8 = _gptr(cb, 0x2C)
        iVar4 = _gptr(cb, 0x28)
    elif iVar8 is None:
        iVar8 = _gptr(cb, 0x2C)
    if (iVar8 == iVar4) and ((_u32(local_10[8]) & 0x100000) != 0):
        if _u32(_g32(cb, 0xB0)) < 2:
            return FUN_00456790(1, 0xC0000042, 0xC0000042, cb)
        _store_byte_at_ptr(_gptr(cb, 0x2C), 0x20)
        _sptr(cb, 0x2C, _ptr_add(_gptr(cb, 0x2C), 1))
        local_10[8] = _u32(local_10[8]) & 0xFFEFFFFF
    _lis_trace_record(cb, "term")
    iVar4 = FUN_004544c0(cb)
    if iVar4 == 0:
        iVar4 = FUN_00455430(cb, 0)
        if iVar4 != 0:
            return FUN_00456790(1, 0xC0000026, 0xC0000026, cb)
        if record_layout_reset(cb, S_LIS_00483F64, 0x7A1) == "case3":
            return FUN_00456790(1, 0xC000002C, 0xC000002C, cb)
        _s32(cb, 0x3C, 0)
        _sptr(cb, 0x38, _gptr(cb, 0x2C))
        _s32(cb, 0x90, _i32(_g32(cb, 0x90)) + 1)
        _s32(cb, 0x11C, _u32(_g32(cb, 0x11C)) & 0xFFF7FFFF)
    else:
        local_10[5] = iVar4
    local_10[8] = _u32(local_10[8]) | 0x100000
    _s32(cb, 0xE4, 0)
    _s32(cb, 0xE8, 0)
    iVar4 = local_10[5]
    if iVar4 == 0:
        _s32(cb, 0x118, _u32(_g32(cb, 0x118)) & 0xFDC6FFFF)
        _s32(cb, 0x120, _u32(_g32(cb, 0x120)) & 0xFFFDFFFF)
        _s32(cb, 0x11C, _u32(_g32(cb, 0x11C)) & 0xFFFFFDDF)
        # native *(int*)(cb + 0xb8) is the unit-number dword (not a pointer)
        iVar4 = FUN_00459210(_g32(cb, 0xB8))
        param_1[1] = 0               # native *(int*)(param_1 + 4) = 0
        return iVar4
    return FUN_00456790(1, iVar4, iVar4, cb)


def wseq_lis_write_engine(param_1, param_2, param_3) -> int:
    """Mirror of 0x44cde0..0x44e2b5.

    param_1: iolist head list with param_1[1] = unit control block.
    param_2/3: cursor bytes (native `undefined1`, passed by reference to
               FUN_00459540).
    Returns: int status (EAX).
    """
    # Native pushes param_2/param_3 BY VALUE: the parse loop advances the
    # engine's own frame slots while the caller's cells (re-initialised at
    # every write statement) keep the descriptor base.  The port models the
    # cell CONTENT with shared descriptor objects (_Ref), and the bridge
    # write-back would otherwise leave the shared ref advanced by +2/+4 —
    # the next write through the same descriptor then decodes the
    # terminator at base+2 and emits an EMPTY record (the trailing 76-space
    # line).  Snapshot/restore keeps each write statement re-seeded.
    saved_p2 = getattr(param_2, "addr", None)
    saved_p3 = getattr(param_3, "addr", None)
    try:
        return _wseq_lis_write_engine_impl(param_1, param_2, param_3)
    finally:
        if saved_p2 is not None:
            param_2.addr = saved_p2
        if saved_p3 is not None:
            param_3.addr = saved_p3


def _wseq_lis_write_engine_impl(param_1, param_2, param_3) -> int:
    """Body of 0x44cde0..0x44e2b5 (see wseq_lis_write_engine)."""
    cb = param_1[1]                    # native *(int*)(param_1 + 4)
    local_40 = 0
    local_10 = _gptr(cb, 0x4C)         # native *(int*)(cb + 0x4c)
    local_10[5] = 0                    # native *(cb[0x4c] + 0x14) = 0
    # local_ac: 21-dword table, zeroed, [0] = cb
    local_ac = [0] * 21
    local_ac[0] = cb
    local_3c = 0
    # local_60 = local_60 | 0x8000000 (native uninitialised-read idiom)
    local_60 = 0x8000000
    local_c = 0
    c30 = [0] * 8                      # &local_30 stack-region cells
    c160 = [0] * 22                    # &local_160 region + triples area
    local_18 = 1
    local_54 = _TI_0047BA7C            # &type-info table 0x47ba7c
    if (_u32(_g32(cb, 0x120)) & 0x800) == 0:
        local_54 = _TI_0047B980        # &type-info table 0x47b980
    local_8 = _recompute_width(cb)
    if _g8(cb, 0x10E) == 1:
        local_8 = _u32(local_8 - 1)
    if _i32(local_8) < 0:
        local_8 = 0
    # persistent decode state (stack slots live across the main loop)
    local_30 = None
    local_158 = None
    local_160 = 0
    local_15c = 0
    local_24 = 0
    local_28 = 0
    local_38 = 0
    local_44 = 0
    local_74 = 0
    local_6c = 0
    local_58 = 0
    aiStack_100 = [0] * 7
    aiStack_e4 = [0] * 7
    local_c8 = [0] * 7
    local_1a0 = bytearray(64)

    while True:                        # LAB_0044ce8d do-while(true)
        try:
            if (_u32(local_10[8]) & 0x200) == 0x200:
                return _wseq_lis_terminate(param_1, cb, local_10, local_28,
                                           local_c)
            if 1 < _i32(local_18):
                # ---- item advance block (0x44cea8..0x44d11d) ----
                if (local_160 == 8) or (local_160 == 7):
                    if local_3c != 0:
                        local_30 = _ptr_add(local_30, local_24)
                        local_18 = _i32(local_18) - 1
                        local_3c = 0
                        raise _GotoD58e()
                    if local_44 != 0:
                        local_3c = 1
                    iVar5 = 0
                    for iVar4 in range(max(0, _i32(local_15c))):
                        iVar5 += (local_c8[iVar4] - aiStack_100[iVar4]) \
                            * aiStack_e4[iVar4]
                    local_30 = _ptr_add(local_158, iVar5)
                    out160c = [local_160]
                    FUN_0045b8c0(0, local_c8, out160c)
                    local_160 = out160c[0]
                else:
                    local_30 = _ptr_add(local_30, local_24)
                local_18 = _i32(local_18) - 1
                _s32(cb, 0x120, _u32(_g32(cb, 0x120)) | 0x20000)
                _s32(cb, 0xE4, 0)
                # fall into LAB_0044d14a
            else:
                # ---- fetch next item descriptor (0x44d11d..0x44d1f6) ----
                p2 = [param_2]
                p3 = [param_3]
                local_c = FUN_00459540(p2, p3, c30, c160)
                param_2 = p2[0]
                param_3 = p3[0]
                local_30 = c30[0]
                if isinstance(local_30, int):
                    # descriptor bridge hands the data pointer back as a raw
                    # image-arena address; the direct-copy item paths (case
                    # 0x38, repeat advance) speak ("PTR", buf, off).
                    from pansym.native.arena import image_arena as _image_arena
                    from pansym.runtime.forrtl.open_parameter_record_dispatch import _ArenaView as _ArenaView
                    local_30 = ("PTR", _ArenaView(_image_arena(),
                                                  local_30 & 0xFFFFFFFF), 0)
                local_2c = c30[1]
                local_28 = c30[2]
                local_24 = c30[3]
                local_160 = c160[0]
                local_15c = c160[1]
                local_158 = c160[2]
                _lis_trace_item(cb, local_28, local_160, local_24, local_30)
                if local_c != 0:
                    return FUN_00456790(1, local_c, local_c, cb)
                if local_28 == 2:
                    return 0
                if local_28 == 1:
                    return _wseq_lis_terminate(param_1, cb, local_10, local_28,
                                               local_c)
                if (local_160 == 8) or (local_160 == 7):
                    if local_24 == 0:
                        if (_u32(_g32(cb, 0x11C)) & 0x100) == 0:
                            local_18 = 0
                            local_40 = 1
                            continue     # goto LAB_0044ce8d
                        local_18 = local_2c
                    else:
                        local_18 = _idiv32(_i32(local_2c), _i32(local_24))
                    if local_18 != 0:
                        if ((local_28 < 0x1C) or (0x2C < local_28)) \
                                and (local_28 != 0x34):
                            local_44 = 0
                        else:
                            local_44 = 1
                            local_3c = 1
                        # triples load (native piVar6[-1]/piVar6[0], step 3)
                        for iVar4 in range(max(0, _i32(local_15c))):
                            iVar5 = c160[3 + 3 * iVar4]
                            iVar8 = c160[4 + 3 * iVar4]
                            aiStack_100[iVar4] = iVar5
                            aiStack_e4[iVar4] = iVar8
                            local_c8[iVar4] = iVar5
                        iVar5 = 0
                        for iVar4 in range(max(0, _i32(local_15c))):
                            iVar5 += (local_c8[iVar4] - aiStack_100[iVar4]) \
                                * aiStack_e4[iVar4]
                        local_30 = _ptr_add(local_158, iVar5)
                        out160c = [local_160]
                        FUN_0045b8c0(0, local_c8, out160c)
                        local_160 = out160c[0]
                        _s32(cb, 0xE4, 0)
                        _s32(cb, 0x120, _u32(_g32(cb, 0x120)) | 0x20000)
                        # goto LAB_0044d14a
                    else:
                        local_40 = 1
                        continue         # goto LAB_0044ce8d
                elif (local_160 != 5) and (local_160 != 6):
                    if ((local_28 < 0x1C) or (0x2C < local_28)) \
                            and (local_28 != 0x34):
                        local_18 = 1
                    else:
                        local_18 = 2
                    # LAB_0044cfeb:
                    _s32(cb, 0xE4, 0)
                    _s32(cb, 0x120, _u32(_g32(cb, 0x120)) | 0x20000)
                    # goto LAB_0044d14a
                else:
                    if local_24 == 0:
                        local_18 = (0xFFFFFFFF
                                    if (_u32(_g32(cb, 0x11C)) & 0x100) != 0
                                    else 0) & local_2c
                    else:
                        local_18 = _idiv32(_i32(local_2c), _i32(local_24))
                    if (_u32(_g32(cb, 0x11C)) & 0x100) == 0:
                        pass             # goto LAB_0044d14a
                    elif local_18 != 0:
                        # LAB_0044cfeb:
                        _s32(cb, 0xE4, 0)
                        _s32(cb, 0x120,
                             _u32(_g32(cb, 0x120)) | 0x20000)
                        # goto LAB_0044d14a
                    else:
                        _s32(cb, 0xE4, 1)
                        local_40 = 1
                        continue         # loop

            # ================= LAB_0044d14a =================
            if local_40 == 0:
                try:
                    local_38 = local_28
                    # local_58 = local_54 + local_28 * 4 (byte table entry)
                    local_58 = local_28 * 4
                    if local_54[local_58] == 0:
                        return FUN_00456790(1, 0xC0000030, 0xC0000030, cb)
                    if local_28 != 0x38:
                        # local_68 = 1; unpack the 4-byte table entry
                        local_74 = _movsx8(local_54[local_58])
                        local_6c = int.from_bytes(
                            local_54[local_58 + 1:local_58 + 3], "little",
                            signed=True)
                        local_6a = int.from_bytes(
                            local_54[local_58 + 3:local_58 + 5], "little",
                            signed=True)
                        local_64 = local_54[local_58 + 3]
                        local_60 = 0x8000000
                        local_5c = (_u32(_g32(cb, 0x120)) >> 0xB) & 1
                        # Descriptor record for output_edit_dispatch (native
                        # unpack stores at 0x44d17b-0x44d1af): width dword at
                        # +0x38, word(movsx byte+1) at +0x40, word(movsx
                        # byte+2) at +0x42, tag byte(byte+3) at +0x48,
                        # 0x8000000 at +0x4c, (cb[0x120]>>0xb)&1 at +0x50.
                        # (The +0x40 word is overwritten with 1 at the
                        # numeric dispatch tail, 0x44d3aa/0x44d3af.)
                        local_ac[0xE] = _u32(local_74)
                        local_ac[0x10] = ((_u32(_movsx8(local_54[local_58 + 2]))
                                           & 0xFFFF) << 16) \
                            | (_u32(_movsx8(local_54[local_58 + 1])) & 0xFFFF)
                        local_ac[0x12] = local_64
                        local_ac[0x13] = 0x8000000
                        local_ac[0x14] = local_5c
                    t = local_28
                    if t in (5, 6, 7, 8, 9, 10, 0xB, 0xC, 0xD, 0xE, 0xF,
                             0x10, 0x11):
                        # numeric types (0x44d1f8..0x44d3f8)
                        if _i32(local_8) < _movsx8(local_54[local_58]):
                            # flush copy A (0x44d209..0x44d3b0)
                            _flush_and_rebind(cb, local_10,
                                              S_LIS_00483EC4, 0x501)
                            local_8 = _recompute_width(cb)
                            if _g8(cb, 0x10E) == 1:
                                local_8 = _u32(local_8 - 1)
                                local_6c = 1
                                raise _GotoD58e()
                        local_6c = 1
                        raise _GotoD58e()
                    elif t in (0x19, 0x1A, 0x2D, 0x2E, 0x30, 0x32):
                        # string types (0x44d3f8..0x44d58e)
                        if _i32(local_8) < _movsx8(local_54[local_58]):
                            # flush copy B (0x44d408..0x44d56c)
                            _flush_and_rebind(cb, local_10,
                                              S_LIS_00483EE4, 0x53E)
                            local_8 = _recompute_width(cb)
                            if _g8(cb, 0x10E) == 1:
                                local_8 = _u32(local_8 - 1)
                        # fall into LAB_0044d58e
                    elif t in (0x1C, 0x1D, 0x1F, 0x28, 0x2A, 0x2B, 0x2C,
                               0x34):
                        # native FUN_0044e3b0(cb, &local_30, local_ac,
                        #                     local_1a0): the &local_30
                        #                     argument is the whole stack
                        #                     region (c30); local_30 itself
                        #                     is cells[0].
                        from pansym.runtime.forrtl.wseq_lis_complex_item_emit import FUN_0044e3b0  # lazy (polished separately)
                        local_c = FUN_0044e3b0(cb, c30, local_ac,
                                               local_1a0)
                        local_30 = c30[0]
                        # break -> LAB_0044df65
                    elif t == 0x38:
                        local_c = _write_item_case_38(cb, local_10, local_30,
                                                      local_24, local_8,
                                                      local_38)
                        # break -> LAB_0044df65 (local_8 not needed further)
                    else:
                        raise _CaseD12()
                except _GotoD58e:
                    # ---- LAB_0044d58e (0x44d58e..0x44d5f8) ----
                    # native FUN_00459a20(&local_30, local_ac, cb[0x2c]):
                    # &local_30 is the whole stack region (c30).
                    # record +0x40 word: native mov word [ebp-0x68],1 at
                    # 0x44d3aa/0x44d3af (the numeric tail; the string tail
                    # leaves the unpack value = local_6c).
                    local_ac[0x10] = (_u32(local_ac[0x10]) & 0xFFFF0000) \
                        | (_u32(local_6c) & 0xFFFF)
                    local_c = FUN_00459a20(c30, local_ac, _gptr(cb, 0x2C))
                    local_30 = c30[0]
                    if (local_c != 0) and (local_c == -0x7FFFFFC1):
                        if (_u32(_g32(cb, 0x11C)) & 0x100000) == 0:
                            local_10[5] = 0x8000003F
                        local_c = 0
                    _s32(cb, 0xE8, local_38)
                    _sptr(cb, 0x2C, _ptr_add(_gptr(cb, 0x2C), local_74))
                    # break -> LAB_0044df65

            # ---- LAB_0044df65 (0x44df65..0x44df7d) ----
            if (_u32(local_10[8]) & 0x100000) == 0x100000:
                local_10[8] = _u32(local_10[8]) & 0xFFEFFFFF
            if local_c != 0:
                return _wseq_lis_terminate(param_1, cb, local_10, local_28,
                                           local_c)
            if local_38 != 0x38:
                local_8 = _u32(local_8 - _movsx8(local_54[local_58]))
            # goto LAB_0044ce8d (loop)
        except _CaseD12:
            return FUN_00456790(1, 0xC0000026, 0xC0000026, cb)
        except _Case3C:
            return FUN_00456790(1, 0xC000002C, 0xC000002C, cb)
        except _E07b:
            return FUN_00456790(1, 0xC0000042, 0xC0000042, cb)


def _write_item_case_38(cb, local_10, local_30, local_24, local_8,
                        local_38) -> int:
    """Native switch case 0x38 (0x44d5f8..0x44df65).

    Returns local_c for the surrounding break to LAB_0044df65.  Raises
    _CaseD12 / _E07b / _Case3C exactly like the native gotos.  local_c is
    0 at case entry (any non-zero value would have exited at LAB_0044df65
    in the previous iteration).
    """
    local_c = 0
    local_4c = local_24
    local_14 = local_24
    local_50 = local_30
    local_20 = None                       # native local_20 = NULL
    local_34 = 0
    local_48 = local_8
    local_1c = local_30
    if (_u32(_g32(cb, 0x11C)) & 0x100) != 0:
        local_34 = 1 if _g8(cb, 0x111) != 0 else 0
    if ((_u32(local_10[8]) & 0x100000) != 0) \
            and (_i32(local_24) <= _i32(local_8)):
        _store_byte_at_ptr(_gptr(cb, 0x2C), 0x20)
        _sptr(cb, 0x2C, _ptr_add(_gptr(cb, 0x2C), 1))
        local_10[8] = _u32(local_10[8]) & 0xFFEFFFFF
        if _g8(cb, 0x10E) != 1:
            local_8 = _u32(local_8 - 1)
    uVar10 = local_8
    if (_u32(_g32(cb, 0x11C)) & 0x100) != 0:
        if local_34 == 0:
            if ((((_u32(_g32(cb, 0x11C)) & 0x200000) == 0)
                    and (_g32(cb, 0xE8) != 0)
                    and (_g32(cb, 0xE8) != 0x38))
                    and (0 < _i32(local_8))):
                _store_byte_at_ptr(_gptr(cb, 0x2C), 0x20)
                uVar10 = _u32(local_8 - 1)
                _sptr(cb, 0x2C, _ptr_add(_gptr(cb, 0x2C), 1))
                local_8 = uVar10
        else:
            out20c = [None]
            local_c = FUN_00459990(_gptr(cb, 0xAC), 0, out20c)
            if local_c != 0:
                return local_c
            bVar12 = _g32(cb, 0xE8) != 0
            local_20 = out20c[0]
            local_1c = local_20
            if bVar12:
                _store_byte_at_ptr(local_20, 0x20)
            uVar7 = 1 if bVar12 else 0
            _w8(local_20, uVar7, _g8(cb, 0x111))
            iVar5 = uVar7 + 1
            iVar4 = 0
            if 0 < _i32(local_4c):
                while True:
                    iVar8 = iVar5
                    ch = _r8(local_50, iVar4)
                    if ch == _g8(cb, 0x111):
                        if iVar5 == _g32(cb, 0xB0):
                            raise _CaseD12()
                        iVar8 = iVar5 + 1
                        _w8(local_20, iVar5, ch)
                    if iVar8 == _g32(cb, 0xB0):
                        raise _CaseD12()
                    iVar5 = iVar8 + 1
                    iVar4 += 1
                    _w8(local_20, iVar8, ch)
                    if not (iVar4 < _i32(local_4c)):
                        break
            if iVar5 == _g32(cb, 0xB0):
                raise _CaseD12()
            _w8(local_20, iVar5, _g8(cb, 0x111))
            local_14 = iVar5 + 1
    if (_u32(_g32(cb, 0xB0)) < 2) and (_i32(uVar10) < _i32(local_14)):
        raise _E07b()
    if (_i32(local_48) < _i32(local_14)) \
            and ((_gptr(cb, 0x2C) != _gptr(cb, 0x28))
                 and (_gptr(cb, 0x2C) != _gptr(cb, 0x30))):
        puVar2 = _gptr(cb, 0x2C)
        if (local_48 == _u32(_g16(cb, 0x108))) \
                or ((_u32(_g32(cb, 0x120)) & 0x800) != 0):
            if (_u32(local_10[8]) & 0x100000) != 0:
                _store_byte_at_ptr(puVar2, 0x20)
                _sptr(cb, 0x2C, _ptr_add(_gptr(cb, 0x2C), 1))
                local_10[8] = _u32(local_10[8]) & 0xFFEFFFFF
                uVar10 = _u32(uVar10 - 1)
            # copy uVar10 bytes local_1c -> cb[0x2c] (dword loop, tail)
            puVar9 = local_1c
            puVar11 = _gptr(cb, 0x2C)
            for _ in range(uVar10 >> 2):
                _copy_bytes(puVar11, puVar9, 4)
                puVar9 = _ptr_add(puVar9, 4)
                puVar11 = _ptr_add(puVar11, 4)
            local_14 = _u32(local_14 - uVar10)
            for _ in range(uVar10 & 3):
                _copy_bytes(puVar11, puVar9, 1)
                puVar9 = _ptr_add(puVar9, 1)
                puVar11 = _ptr_add(puVar11, 1)
            local_1c = _ptr_add(local_1c, uVar10)
            _sptr(cb, 0x2C, _ptr_add(_gptr(cb, 0x2C), uVar10))
        # flush copy C (0x44d644..0x44d6f8, s 0x483f04 / line 0x65d)
        _flush_and_rebind(cb, local_10, S_LIS_00483F04, 0x65D)
        # width recompute variant (0x44d6f8..0x44d74b)
        iVar4 = _dw(cb, 0x30)
        if iVar4 == 0:
            iVar4 = _dw(cb, 0x28)
            iVar5 = _u32(_g16(cb, 0x108)) - _dw(cb, 0x2C)
        else:
            iVar5 = _u32(_g16(cb, 0x108)) - _dw(cb, 0x2C)
        uVar10 = _u32(iVar5 + iVar4)
        local_8 = uVar10
        if _g8(cb, 0x10E) == 1:
            uVar10 = _u32(uVar10 - 1)
            local_8 = uVar10
    if _i32(uVar10) < _i32(local_14):
        while True:                   # do-while (0x44d74b..0x44da4f)
            if (_u32(local_10[8]) & 0x100000) != 0:
                if (_u32(_g32(cb, 0x11C)) & 0x100) == 0:
                    _store_byte_at_ptr(_gptr(cb, 0x2C), 0x20)
                    cVar1 = _g8(cb, 0x10E)
                    _sptr(cb, 0x2C, _ptr_add(_gptr(cb, 0x2C), 1))
                    # joined_r0x0044da3b:
                    if cVar1 != 1:
                        local_8 = _u32(local_8 - 1)
                elif local_34 == 0:
                    _store_byte_at_ptr(_gptr(cb, 0x2C), 0x20)
                    cVar1 = _g8(cb, 0x10E)
                    _sptr(cb, 0x2C, _ptr_add(_gptr(cb, 0x2C), 1))
                    # goto joined_r0x0044da3b:
                    if cVar1 != 1:
                        local_8 = _u32(local_8 - 1)
                local_10[8] = _u32(local_10[8]) & 0xFFEFFFFF
            # copy local_8 bytes local_1c -> cb[0x2c]
            puVar9 = local_1c
            puVar11 = _gptr(cb, 0x2C)
            for _ in range(local_8 >> 2):
                _copy_bytes(puVar11, puVar9, 4)
                puVar9 = _ptr_add(puVar9, 4)
                puVar11 = _ptr_add(puVar11, 4)
            local_1c = _ptr_add(local_1c, local_8)
            for _ in range(local_8 & 3):
                _copy_bytes(puVar11, puVar9, 1)
                puVar9 = _ptr_add(puVar9, 1)
                puVar11 = _ptr_add(puVar11, 1)
            local_14 = _u32(local_14 - local_8)
            _sptr(cb, 0x2C, _ptr_add(_gptr(cb, 0x2C), local_8))
            local_c = FUN_004544c0(cb)
            if local_c == 0:
                iVar4 = FUN_00455430(cb, 0)
                if iVar4 != 0:
                    raise _CaseD12()
                # flush copy D (0x44d8b3.., s 0x483f24 / line 0x695)
                _flush_and_rebind(cb, local_10, S_LIS_00483F24, 0x695)
            else:
                local_10[5] = local_c
            local_10[8] = _u32(local_10[8]) | 0x100000
            local_8 = _recompute_width(cb)
            if _g8(cb, 0x10E) == 1:
                local_8 = _u32(local_8 - 1)
            if local_c != 0:
                break                # goto LAB_0044df65
            if not (_i32(local_8) < _i32(local_14)):
                break
    if local_c == 0:
        # post-loop block (0x44da4f..0x44df65)
        if (_u32(local_10[8]) & 0x100000) != 0:
            if (_u32(_g32(cb, 0x11C)) & 0x100) == 0:
                _store_byte_at_ptr(_gptr(cb, 0x2C), 0x20)
                cVar1 = _g8(cb, 0x10E)
                _sptr(cb, 0x2C, _ptr_add(_gptr(cb, 0x2C), 1))
                # joined_r0x0044dcaa:
                if cVar1 != 1:
                    local_8 = _u32(local_8 - 1)
            elif local_34 == 0:
                _store_byte_at_ptr(_gptr(cb, 0x2C), 0x20)
                cVar1 = _g8(cb, 0x10E)
                _sptr(cb, 0x2C, _ptr_add(_gptr(cb, 0x2C), 1))
                # goto joined_r0x0044dcaa:
                if cVar1 != 1:
                    local_8 = _u32(local_8 - 1)
            local_10[8] = _u32(local_10[8]) & 0xFFEFFFFF
        if _i32(local_8) < _i32(local_14):
            puVar9 = local_1c
            puVar11 = _gptr(cb, 0x2C)
            for _ in range(local_8 >> 2):
                _copy_bytes(puVar11, puVar9, 4)
                puVar9 = _ptr_add(puVar9, 4)
                puVar11 = _ptr_add(puVar11, 4)
            local_1c = _ptr_add(local_1c, local_8)
            for _ in range(local_8 & 3):
                _copy_bytes(puVar11, puVar9, 1)
                puVar9 = _ptr_add(puVar9, 1)
                puVar11 = _ptr_add(puVar11, 1)
            local_14 = _u32(local_14 - local_8)
            _sptr(cb, 0x2C, _ptr_add(_gptr(cb, 0x2C), local_8))
            local_c = FUN_004544c0(cb)
            if local_c == 0:
                iVar4 = FUN_00455430(cb, 0)
                if iVar4 != 0:
                    raise _CaseD12()
                # flush copy E (0x44dcb4.., s 0x483f44 / line 0x6dc)
                _flush_and_rebind(cb, local_10, S_LIS_00483F44, 0x6DC)
            else:
                local_10[5] = local_c
            local_10[8] = _u32(local_10[8]) | 0x100000
            puVar2 = _gptr(cb, 0x2C)
            _s32(cb, 0xE4, 0)
            _s32(cb, 0xE8, 0)
            if _g32(cb, 0x30) == 0:
                local_8 = _u32(
                    (_dw(cb, 0x28) + _u32(_g16(cb, 0x108)))
                    - _ptr_off(puVar2))
            else:
                local_8 = _u32(
                    (_u32(_g16(cb, 0x108)) - _ptr_off(puVar2))
                    + _dw(cb, 0x30))
            if _g8(cb, 0x10E) == 1:
                local_8 = _u32(local_8 - 1)
            if (_u32(local_10[8]) & 0x100000) != 0:
                if ((_u32(_g32(cb, 0x11C)) & 0x100) == 0) \
                        and (_i32(local_14) <= _i32(_u32(local_8 - 1))):
                    _store_byte_at_ptr(puVar2, 0x20)
                    _sptr(cb, 0x2C, _ptr_add(_gptr(cb, 0x2C), 1))
                    if _g8(cb, 0x10E) != 1:
                        local_8 = _u32(local_8 - 1)
                elif local_34 == 0:
                    if _i32(local_14) <= _i32(_u32(local_8 - 1)):
                        _store_byte_at_ptr(puVar2, 0x20)
                        _sptr(cb, 0x2C, _ptr_add(_gptr(cb, 0x2C), 1))
                        if _g8(cb, 0x10E) != 1:
                            local_8 = _u32(local_8 - 1)
                local_10[8] = _u32(local_10[8]) & 0xFFEFFFFF
        # copy the remaining local_14 bytes (0x44ddc6..0x44de2a)
        puVar9 = local_1c
        puVar11 = _gptr(cb, 0x2C)
        for _ in range(local_14 >> 2):
            _copy_bytes(puVar11, puVar9, 4)
            puVar9 = _ptr_add(puVar9, 4)
            puVar11 = _ptr_add(puVar11, 4)
        for _ in range(local_14 & 3):
            _copy_bytes(puVar11, puVar9, 1)
            puVar9 = _ptr_add(puVar9, 1)
            puVar11 = _ptr_add(puVar11, 1)
        local_8 = _u32(local_8 - local_14)
        _sptr(cb, 0x2C, _ptr_add(_gptr(cb, 0x2C), local_14))
        if local_20 is not None:
            local_c = FUN_00459a00(local_20)
            if local_c != 0:
                return local_c
        _s32(cb, 0xE8, local_38)
    return local_c


# Legacy aliases added by the RUNNABLE stage (raw-name importers).
FUN_0044cde0 = wseq_lis_write_engine  # legacy alias for raw importers
