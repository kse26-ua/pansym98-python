"""formatted_write (FUN_00444f80) — Fortran formatted WRITE entry
(forrtl for_wseq_fmt.c): fetches the unit control block for the unit,
packs the flag word into cb+0x118/0x11c/0x120, builds the 21-dword iolist
side table at cb+0x48, resolves the record layout, and finally calls the
format engine write_record_value (FUN_004455e0).

Native address range: 0x444f80 .. 0x4455bd (exclusive end), 1597 addresses,
94 basic blocks (Ghidra 12.2).
Native signature:  uint FUN_00444f80(undefined4 param_1, int param_2,
                   uint param_3, undefined4 param_4, undefined4 param_5,
                   int param_6, uint param_7)   [cdecl, 7 args]
Frame:             PUSH EBP; MOV EBP,ESP; PUSH ECX; PUSH EBX/ESI/EDI
                   local: local_8 @ EBP-0x4 (Ghidra local_8, int)
Globals touched:   s_>unknown_0048396f (0x48396f, error string +1),
                   s_E__forrtl_build_for_wseq_fmt_c_00483978 (0x483978)
Calls:             unit_control_block_acquire (0x458cb0); error_report_basic
                   (0x456760); error_semantics_dispatch (0x456790);
                   record_backspace_reposition (0x455430);
                   format_keyword_boolean_classify (0x4466a0, this batch);
                   format_statement_compiler (0x455780);
                   write_record_value (0x4455e0, this batch);
                   GetFileType (EXTERNAL KERNEL32, via IAT[0x47a0a0])
Callers:           31 user-program writers (FUN_00401000, FUN_004014c7,
                   FUN_004018c8, ...) and column_block_pack_dedup
                   (FUN_00444ae2, this batch)

Translation notes (facts preserved from the literal translation):
- The control block is the _UCB produced by unit_control_block_acquire
  (FUN_00458cb0); fields via the shared helpers from wseq_lis_acquire
  (FUN_0044c790); pointer fields are ("PTR", bytearray, offset) 3-tuples;
  the 21-dword side table at cb+0x48 comes from the shared `_table21`
  convention (FUN_004467f0).
- param_2: int unit number on entry; REBOUND to the unit control block
  by unit_control_block_acquire (native &param_2 write).
- param_3 flag bits are packed into cb+0x118/0x11c/0x120 with the native
  shift/mask idioms, verbatim.  In the table[2] branch the native reuses
  the param_3 stack slot: `flags` is rebound to the
  format_statement_compiler result there (kept literal).
- The record-layout dispatch (switch on cb+0x10c plus the LAB_00445475
  adjustment) is rendered through the shared record_layout_reset helper
  (same approach as FUN_0044cde0); "case3" models the native case-3 arm
  (return error_semantics_dispatch(1, 0xc000002c, 0xc000002c, cb)).
- format_keyword_boolean_classify(&param_4, &param_5, &local_8) takes
  addresses of the param_4/param_5 stack slots: modelled as 1-element
  lists; on return the (possibly advanced) values are written back into
  the locals used for the final write_record_value call
  (UNRESOLVED cursor binding: the native slots are raw char*/byte*
  addresses; buffer indirection reconciled at integration).
- GetFileType is an external KERNEL32 call through IAT[0x47a0a0]; the
  translation keeps the call behind a module hook so an integration
  environment can supply it.
- The trailing write_record_value(param_1, param_4, param_5) passes the
  (possibly updated) param_4/param_5 values as native raw cursor slots;
  the cursor convention of write_record_value is built by the caller —
  here the native code passes the raw stack-slot addresses, so the values
  are handed over unchanged (see write_record_value for the cursor model).
- cb+0x7c aux record: `_AuxRec7C` attribute shape (FUN_004467f0),
  matching the duck-typed access in record_carriage_control_flush and
  unit_aux_record_maintain.


Moved from the flat ``port_sync/FUN_00444f80.py`` to
``pansym/runtime/forrtl/formatted_write.py`` (deep-refactor step 12,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_00444f80.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations

from pansym.runtime.forrtl.wseq_lis_acquire import (  # same-slice sibling (owns the shared helpers)
    record_layout_reset,
    _g32, _s32, _g8, _s8, _gptr, _sptr,
    _ptr_off, _ptr_buf, _ptr_add,
    _u32, _i32, _Ref,
)
from pansym.runtime.forrtl.int_to_string import _table21, _AuxRec7C  # shared cb side models
# unit_control_block_acquire is imported lazily inside formatted_write:
# FUN_00458cb0 transitively needs FUN_00448e20 (pending polish in a later
# batch), same lazy convention as wseq_lis_acquire (FUN_0044c790).
from pansym.runtime.forrtl.error_report_basic import error_report_basic  # native 0x456760
from pansym.runtime.forrtl.error_semantics_dispatch import error_semantics_dispatch  # native 0x456790
from pansym.runtime.forrtl.record_backspace_reposition import record_backspace_reposition  # native 0x455430
from pansym.runtime.forrtl.format_statement_compiler import format_statement_compiler  # native 0x455780
from pansym.runtime.forrtl.format_keyword_boolean_classify import format_keyword_boolean_classify  # native 0x4466a0
from pansym.runtime.forrtl.write_record_value import write_record_value  # native 0x4455e0 (this batch)


# GetFileType (KERNEL32) reached through IAT slot 0x47a0a0.
# Integration hook: replaced by the environment providing the real call.
def GetFileType(handle) -> int:
    """UNRESOLVED EXTERNAL: KERNEL32!GetFileType(handle).

    Only compared against 2 (FILE_TYPE_CHAR) at 0x4454f9-0x4454fe; the
    default stub returns 0, which matches "not a character device" and
    keeps the native branch structure exercisable.
    """
    return 0


S_UNKNOWN_0048396F_P1 = _Ref(0x483970, ">unknown (s_>unknown_0048396f + 1)")
S_FORRTL_WSEQ_FMT_00483978 = _Ref(0x483978, "E:\\forrtl_build\\for_wseq_fmt.c")


def _space_fill_to_end(cb) -> None:
    """Fill cb[0x2c]..cb[0x34] with 0x20 (STOSD.REP 0x20202020 + STOSB.REP);
    cb[0x38] receives the fill-start cursor; cb[0x3c] = cb[0x2c] after."""
    start = _gptr(cb, 0x2C)
    buf, off = _ptr_buf(start), _ptr_off(start)
    end = _ptr_off(_gptr(cb, 0x34))
    n = end - off
    # RUNNABLE-stage guard: same seam as write_record_value's copy
    # (FUN_004455e0._space_fill_to_end): a cursor pair spanning more
    # than the unit's buffer size can only come from a lost cursor in
    # the sparse arena model; filling it would flood the dict-backed
    # arena byte-by-byte (UNRESOLVED divergence, model seam).
    try:
        _cap = (_u32(_g32(cb, 0xAC))) + 0x1000
    except Exception:
        _cap = 0x11000
    if n > _cap:
        n = 0
    _sptr(cb, 0x38, ("PTR", buf, off))
    full, rem = n >> 2, n & 3
    for _ in range(full):
        buf[off:off + 4] = b"\x20\x20\x20\x20"
        off += 4
    for _ in range(rem):
        buf[off:off + 1] = b"\x20"
        off += 1
    _sptr(cb, 0x3C, _gptr(cb, 0x2C))       # cb[0x3c] = cb[0x2c]


def formatted_write(param_1, param_2: int, param_3: int, param_4, param_5,
                    param_6, param_7: int = 0) -> int:
    """Mirror of 0x444f80..0x4455bc.

    param_1:   iolist head (opaque; stored into the table and passed on).
    param_2:   int unit number on entry; REBOUND to the unit control block
               by unit_control_block_acquire (native &param_2 write).
    param_3:   uint control flag word.
    param_4/5: cursor slots (raw values; format_keyword_boolean_classify
               may advance them).
    param_6:   value-record pointer (native `int`).
    param_7:   uint, used only when param_3 bit31 is set.
    Returns: uint status (EAX).
    """
    # 0x444f87-0x444f9a: arg save; unit_control_block_acquire(param_2,
    #                    &param_2, param_1, 0x26)
    # Native receives &param_4 / &param_5 (stack slots holding the static
    # cursor addresses); the decode callees advance the slot, but the
    # caller re-materialises the original address at each call site.  _Ref
    # markers model the slot: clone them so the shared static objects are
    # never mutated across calls.
    if hasattr(param_4, "addr") and isinstance(getattr(param_4, "addr"), int):
        param_4 = type(param_4)(param_4.addr)
    if hasattr(param_5, "addr") and isinstance(getattr(param_5, "addr"), int):
        param_5 = type(param_5)(param_5.addr)
    from pansym.runtime.forrtl.unit_control_block_acquire import as_link_cell, unit_control_block_acquire  # lazy:
    param_1 = as_link_cell(param_1)
    # lazy import: its chain needs FUN_00448e20 (pending polish)
    unit = param_2                       # native iVar3 = param_2 (unit no.)
    p2out = [None]
    status = unit_control_block_acquire(param_2, p2out, param_1, 0x26)
    cb = p2out[0]                        # native param_2 := control block
    flags = _u32(param_3)
    # 0x444f9c-0x444fa3: TEST EAX,EAX; JZ 0x444fc8
    if status != 0:
        # 0x444fa5-0x444fa7: TEST BL,1; JZ 0x444fb7
        if flags & 1:
            # 0x444fa9-0x444fb2: AND EAX,0xffff; epilogue
            return status & 0xFFFF
        # 0x444fb7-0x444fc1: error_report_basic(EAX, 2, unit, s_+1)
        error_report_basic(status, 2, unit, S_UNKNOWN_0048396F_P1)

    # ---- pack `flags` (param_3) into the block ----
    # cb+0x118 (0x444fc8..0x444fe1)
    _s32(cb, 0x118, ((flags & 1) << 0x13) | (_u32(_g32(cb, 0x118)) & 0xFFF7FFFF))
    _s32(cb, 0x118, ((flags & 2) << 0x13) | (_u32(_g32(cb, 0x118)) & 0xFFEFFFFF))
    # cb+0x11c (0x444fe1..0x44503a)
    f11c = _u32(_g32(cb, 0x11C))
    _s32(cb, 0x11C, f11c ^ ((f11c ^ (flags >> 8)) & 0xC000))
    f11c = _u32(_g32(cb, 0x11C))
    _s32(cb, 0x11C, f11c ^ ((f11c ^ (flags >> 8)) & 0x10000))
    f11c = _u32(_g32(cb, 0x11C))
    _s32(cb, 0x11C, f11c ^ ((f11c ^ (flags >> 5)) & 0x100000))
    # 0x445021-0x445029: cb[0xe4] = 0; cb[0xec] = 0
    _s32(cb, 0xE4, 0)
    _s32(cb, 0xEC, 0)
    # if ((cb[0x118] & 1) == 0) { ... }  (0x44502a: TEST AL,1; JNZ 0x445245)
    if (_u32(_g32(cb, 0x118)) & 1) == 0:
        # cb+0x118 bit pack (0x44503a..0x445043)
        _s32(cb, 0x118, ((flags & 0x80) << 0xF) | (_u32(_g32(cb, 0x118)) & 0xFFBFFFFF))
        # cb+0x11c (0x445043..0x445083)
        _s32(cb, 0x11C, (flags >> 10 & 0x100) | (_u32(_g32(cb, 0x11C)) & 0xFFFFFEFF))
        f11c = _u32(_g32(cb, 0x11C))
        _s32(cb, 0x11C, ((f11c ^ flags) & 0x8000000) ^ f11c)
        mask7 = (0xFFFFFFFF if (flags & 0x80000000) != 0 else 0) & _u32(param_7)
        f11c = _u32(_g32(cb, 0x11C))
        _s32(cb, 0x11C, f11c ^ ((f11c ^ (flags >> 5)) & 0x200000))
        _s32(cb, 0x11C, ((flags & 0x8000000) << 1) | (_u32(_g32(cb, 0x11C)) & 0xEFFFFFFF))
        # cb+0x120 (0x445083..0x4450d8)
        _s32(cb, 0x120, (flags >> 0x13 & 0x200) | (_u32(_g32(cb, 0x120)) & 0xFFFFFDFF))
        _s32(cb, 0x120, (flags >> 0x11 & 0x400) | (_u32(_g32(cb, 0x120)) & 0xFFFFFBFF))
        _s32(cb, 0x120, (flags >> 0x12 & 0x800) | (_u32(_g32(cb, 0x120)) & 0xFFFFF7FF))
        _s32(cb, 0x120, (flags >> 0x10 & 0x2000) | (_u32(_g32(cb, 0x120)) & 0xFFFFDFFF))
        _s32(cb, 0x120, (mask7 & 1) << 0x12 | (_u32(_g32(cb, 0x120)) & 0xFFFBFFFF))
        _s32(cb, 0x120, (mask7 & 2) << 0xE | (_u32(_g32(cb, 0x120)) & 0xFFFF7FFF))
        _s32(cb, 0x120, (mask7 & 0xC) << 0x13 | (_u32(_g32(cb, 0x120)) & 0xFF9FFFFF))
        # 0x4450d8-0x4450e2: iVar3 = FUN_0044adf0(cb, 1, 4, 1)
        from pansym.runtime.forrtl.open_parameter_record_dispatch import FUN_0044adf0  # native 0x44adf0 (pending polish in a later batch; lazy so this module stays importable)
        iVar3 = FUN_0044adf0(cb, 1, 4, 1)
        if iVar3 != 0:
            # 0x4450e7-0x4450f3: return error_semantics_dispatch(2, ...)
            return error_semantics_dispatch(2, iVar3, iVar3, cb)
    # 0x445245: status = cb[0x118]
    status = _u32(_g32(cb, 0x118))
    # if ((status & 2) != 0) return error_semantics_dispatch(1, 0xc000002f,)
    if status & 2:
        return error_semantics_dispatch(1, 0xC000002F, 0xC000002F, cb)
    # 0x44526b..0x4452b6 gate
    if (((status & 0x1000) != 0) and ((_u32(_g32(cb, 0x11C)) & 0x8000000) != 0)
        and (_g8(cb, 0x10E) == 1)) or \
       ((status & 0x1000) != 0 and ((_u32(_g32(cb, 0x11C)) & 0x8000000) == 0)):
        return error_semantics_dispatch(1, 0xC0000103, 0xC000001F, cb)
    if (status & 0x100) == 0:
        return error_semantics_dispatch(1, 0xC0000101, 0xC000001F, cb)
    # 0x4452d7: table = cb[0x48]; zero 0x15 dwords; table[0] = cb
    table = _table21(cb)
    for i in range(0x15):
        table[i] = 0
    table[0] = cb
    # 0x4452f4-0x4452f7: TEST BL,8; JZ 0x44532d
    if (flags & 8) == 0:
        # 0x44532d-0x445330: table[2] = param_6
        table[2] = param_6
    else:
        # 0x4452f9-0x445305: format_statement_compiler(param_6, &param_3)
        p3out = [_u32(param_3)]
        iVar3 = format_statement_compiler(param_6, p3out)
        flags = _u32(p3out[0])           # native rebinds the param_3 slot
        if iVar3 != 0:
            # 0x44530a-0x445316: return error_semantics_dispatch(1, ...)
            return error_semantics_dispatch(1, iVar3, iVar3, cb)
        # 0x44531a-0x445324: table[2] = new param_3; table[0x13] |= 0x2000000
        table[2] = flags
        table[0x13] = _u32(table[0x13]) | 0x2000000
    # 0x445333-0x445341: if (cb[0x7c] && byte[cb[0x7c]+0x1e])
    #                    goto LAB_004454e2
    aux = _gptr(cb, 0x7C)
    if aux is not None and aux.f1e != 0:
        pass                             # -> LAB_004454e2 below
    else:
        # 0x44534c-0x445358: record_backspace_reposition(cb, 0)
        iVar5 = record_backspace_reposition(cb, 0)
        if iVar5 != 0:
            # 0x44535d-0x445369: return error_semantics_dispatch(
            #                    1, 0xc0000026, ...)
            return error_semantics_dispatch(1, 0xC0000026, 0xC0000026, cb)
        # ---- record-layout dispatch (switch on cb+0x10c) ----
        if record_layout_reset(cb, S_FORRTL_WSEQ_FMT_00483978,
                               0x221) == "case3":
            return error_semantics_dispatch(1, 0xC000002C, 0xC000002C, cb)
        # ---- space fill (0x4454ab..0x4454d5) ----
        _space_fill_to_end(cb)
    # ================= LAB_004454e2 =================
    # if ((cb[0x11c] & 0x100) != 0) { ... }
    if (_u32(_g32(cb, 0x11C)) & 0x100) != 0:
        aux = _gptr(cb, 0x7C)
        if aux is not None and aux.f1f != 0:
            # 0x4454f3-0x4454fe: DVar6 = GetFileType(cb[0xa4]);
            #                   if (DVar6 != 2) { ... }
            dev_type = GetFileType(_gptr(cb, 0xA4))
            if dev_type != 2:
                if aux is not None:
                    aux.f1f = 0
                record_backspace_reposition(cb, 0)
        if (flags & 0x80000) == 0:
            if aux is not None:
                aux.f1e = 0
        else:
            # 0x445549-0x445572: format_keyword_boolean_classify(&param_4,
            #                    &param_5, &local_8)
            # UNRESOLVED cursor binding: native passes &param_4 / &param_5
            # (addresses of its own stack slots, dereferenced as char* /
            # byte* by the callee).  Modelled as 1-element slot lists;
            # buffer indirection reconciled at integration.
            p4 = [param_4]
            p5 = [param_5]
            l8 = [0]
            iVar3 = format_keyword_boolean_classify(p4, p5, l8)
            param_4 = p4[0]
            param_5 = p5[0]
            local_8 = l8[0]
            if iVar3 != 0:
                return error_semantics_dispatch(1, iVar3, iVar3, cb)
            if local_8 == 0:
                aux.f1e = 1                  # native faults if aux null
                aux.fc = cb                  # native cb[0x7c]+0x0c = cb
            elif aux is not None:
                aux.f1e = 0
    # 0x445572-0x44557e: return write_record_value(param_1, param_4, param_5)
    # UNRESOLVED cursor binding: native passes the ADDRESSES of its param_4 /
    # param_5 stack slots; write_record_value models them as cursors.  The
    # raw slot values are handed over here and wrapped by the integration
    # layer.
    return write_record_value(param_1, param_4, param_5)


# Backward-compatible native alias (FUN_00401000/FUN_004018c8 and this
# batch's column_block_pack_dedup import FUN_00444f80).
FUN_00444f80 = formatted_write
