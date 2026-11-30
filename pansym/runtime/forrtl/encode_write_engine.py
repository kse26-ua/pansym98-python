"""encode_write_engine (FUN_00446c90) — internal-formatted-write (ENCODE,
unit -5) format executor; the sibling of write_record_value (FUN_004455e0)
with the copy-out-to-cb+0x6c record buffer and the record-advance model.

Native address range: 0x446c90 .. 0x447949 (exclusive end), 3257 addresses,
245 basic blocks (Ghidra 12.2).
Native signature:  undefined4 FUN_00446c90(int param_1, char *param_2,
                   undefined1 param_3)   [cdecl, 3 args]
Frame:             PUSH EBP; MOV EBP,ESP; SUB ESP,0x124; PUSH EBX/ESI/EDI
                   locals (Ghidra names / EBP offsets):
                   local_128[64] @ -0x128, aiStack_e8[7] @ -0xe4,
                   aiStack_cc[7] @ -0xc8, local_b0 @ -0xac, local_ac @ -0xa8,
                   local_a8 @ -0xa4, local_9c[19] @ -0x98, local_50[7] @ -0x4c,
                   local_34 @ -0x34, local_30 @ -0x2c, local_2c @ -0x28,
                   local_24 @ -0x20, local_20 @ -0x1c, local_1c @ -0x18,
                   local_18 @ -0x14, local_14 @ -0x10, local_10 @ -0xc,
                   local_c @ -0x8, local_8 @ -0x4
Globals touched:   DAT_0047b68c (edit-descriptor data table, read),
                   DAT_0047b56d / UNK_0047b56e / UNK_0047b56f (byte triples),
                   DAT_0047b4e3, DAT_0047b4f8 (byte tables),
                   DAT_0047b538 (short table),
                   jump/index byte tables 0x44794c / 0x447964 / 0x447980 /
                   0x4479b0 (dispatch only, no data reads)
Calls:             heap_block_allocate (0x459990); free_notify_callback
                   (0x459a00); descriptor_item_classify_forward (0x459910);
                   symtab_collision_bump (0x45b8c0); descriptor_item_classify
                   (0x459880); error_semantics_dispatch (0x456790);
                   output_edit_dispatch (0x459a20); unit_detach_forwarder
                   (0x459210); descriptor_item_parse (0x459540);
                   format_interpreter_loop (0x45af20)
Caller:            int_to_string (FUN_004467f0, this batch)

Translation notes (facts preserved from the literal translation):
- Control block: cb = param_1[1] (native *(param_1+4)), the _UCB produced
  by unit_control_block_acquire; cb fields via the shared helpers imported
  from wseq_lis_acquire (FUN_0044c790).  FUN_004467f0 (the caller) imports
  this module at its top level, so the shared models come from
  FUN_0044c790 (no circular import); the value helpers (_i32/_u32/_i8/
  _i16/_lo16/_set_lo16/_set_hi16/_idiv32) are defined locally here with
  identical semantics, and the runtime objects are duck-typed: param_1 is
  a sequence with the cb at index 1, param_2 / param_3 are format cursors
  (the _Cur class of write_record_value), cb pointer fields are
  ("PTR", bytearray, off) 3-tuples.
- The 21-dword side table at cb+0x48 is modelled by the local `_table21`
  (same dual-shape unwrap as FUN_004467f0; see that module).  piVar11[0x10]
  receives two separate 16-bit writes and signed low-16 reads;
  _set_lo16/_set_hi16/_lo16 mirror that.
- The triples walk: native LEA ECX,[EBP-0x98] reads dword pairs
  ([ECX-4],[ECX]) stepping 0xc bytes; modelled with the flat list
  `triples_area` where triples_area[n] is the dword at EBP-0x9c+4n, i.e.
  iVar8 = triples_area[3k], iVar3 = triples_area[3k+1] (same convention as
  write_record_value).
- UNRESOLVED data: DAT_0047b68c and the width tables (DAT_0047b56d trio,
  DAT_0047b4e3, DAT_0047b4f8, DAT_0047b538) are not present in the
  deterministic export; zero-filled placeholders are used (semantics
  preserved; reconciled when the .rdata bytes are read from the binary).
- UNRESOLVED: local_1c (EBP-0x18) is read but never written in this
  function — written by the decode callees through the &local_20 / &local_b0
  pointer arguments (see below).  Modelled as the input cell
  STACK_RESIDUE_EBP_0x18 (default 0), same convention as write_record_value.
- UNRESOLVED callee-bindings (fixed when the callees are reconciled,
  same integration-discrepancy notes as the other callers):
  descriptor_item_parse(&p2,&p3,&local_20,&local_b0) and
  descriptor_item_classify_forward(&p2,&p3,&local_20,&local_b0,local_8)
  write dword records at &local_20 (local_20, local_1c, local_18, local_14
  @ EBP-0x1c..-0x10) and &local_b0 (local_b0, local_ac, local_a8,
  local_9c/triples @ EBP-0xac..); only the record heads local_20 / local_b0
  are modelled as output cells here, local_18 / local_14 / local_ac /
  local_a8 keep their initialiser values until the callee translations
  land.  output_edit_dispatch(&local_20, table, cursor) and
  heap_block_allocate(n, 0, out) pointer conventions are likewise bound
  with those translations.  The calls keep the majority caller-argument
  shapes (4-arg cell-list for descriptor_item_parse etc.).
- The repeated native copy-out block (MOVSD/MOVSB cb[0x28] -> cb[0x6c],
  free_notify_callback(cb[0x28]), cb[0x28] = cb[0x6c], cursor fields
  0x2c/0x34/0x38 shifted by the native address delta, cb[0x6c] = 0) is
  _copy_out_to_6c; the delta shift is a base swap in the ("PTR",buf,off)
  model and preserves offsets exactly.
- Raw-address unsigned compares between cursors (same record buffer) are
  modelled as offset compares, per the slice convention.
- Forward gotos that always end in a return are helper functions
  (_record_flush_tail, _flush_error); LAB_004471ab is _bump_repeat_count;
  the edit-descriptor second switch with its emit tail is
  _edit_descriptor_dispatch, returning ("ret", value) when native flow
  ends in a return, else None.


Moved from the flat ``port_sync/FUN_00446c90.py`` to
``pansym/runtime/forrtl/encode_write_engine.py`` (deep-refactor step 12,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_00446c90.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations

from pansym.runtime.forrtl.wseq_lis_acquire import (  # same-slice sibling (owns the shared helpers)
    _g32, _s32, _g8, _s8, _gptr, _sptr,
    _ptr_off, _ptr_buf, _ptr_add,
    _u32, _i32, _Ref,
)
from pansym.runtime.forrtl.error_semantics_dispatch import error_semantics_dispatch  # native 0x456790
from pansym.runtime.forrtl.unit_detach_forwarder import unit_detach_forwarder  # native 0x459210
from pansym.runtime.forrtl.descriptor_item_parse import descriptor_item_parse  # native 0x459540
from pansym.runtime.forrtl.descriptor_item_classify import descriptor_item_classify  # native 0x459880
from pansym.runtime.forrtl.descriptor_item_classify_forward import descriptor_item_classify_forward  # native 0x459910
from pansym.native.heap import heap_block_allocate  # native 0x459990
from pansym.runtime.forrtl.free_notify_callback import free_notify_callback  # native 0x459a00
from pansym.runtime.forrtl.write import output_edit_dispatch  # native 0x459a20
from pansym.runtime.forrtl.format_interpreter_loop import format_interpreter_loop  # native 0x45af20
from pansym.runtime.forrtl.symtab_collision_bump import symtab_collision_bump  # native 0x45b8c0


def _i8(x: int) -> int:
    """Sign-extend a byte to int32 (MOVSX)."""
    x &= 0xFF
    return x - 0x100 if x & 0x80 else x


def _i16(x: int) -> int:
    """Wrap to signed 16-bit."""
    x &= 0xFFFF
    return x - 0x10000 if x & 0x8000 else x


def _lo16(word: int) -> int:
    """Signed low 16 bits of a dword (native (short) read of the low half)."""
    return _i16(word & 0xFFFF)


def _set_lo16(word: int, val: int) -> int:
    """Write the low 16 bits of a dword cell (native *(short*)p = v)."""
    return (word & 0xFFFF0000) | (_u32(val) & 0xFFFF)


def _set_hi16(word: int, val: int) -> int:
    """Write the high 16 bits of a dword cell (native *(short*)(p+2) = v)."""
    return (word & 0x0000FFFF) | ((_u32(val) & 0xFFFF) << 16)


def _idiv32(a: int, b: int) -> int:
    """x86 IDIV: signed 32-bit division truncated toward zero.

    (Native would raise #DE on INT_MIN/-1 or /0; both call sites are
    guarded by a TEST ECX,ECX / JZ in the native code.)
    """
    q = abs(a) // abs(b)
    if (a < 0) != (b < 0):
        q = -q
    return q


def _buf_base(p):
    """Normalize a ("PTR", buf, off) tuple / raw bytearray to (buf, off).

    Accepts both the 3-tuple ("PTR", buf, off) cursor shape and the
    bare (buf, off) 2-tuple."""
    if isinstance(p, tuple):
        if len(p) >= 3 and p[0] == "PTR":
            return p[1], p[2]
        return p[0], p[1]
    return p, 0


def _table21(cb) -> list:
    """The 21-dword side table at cb+0x48 (dual-shape unwrap; see
    FUN_004467f0 for the full convention)."""
    p = _gptr(cb, 0x48)
    if p is None:
        p = _gptr(cb, 0x4C)
    if p is None:
        blk = [0] * 0x15
        _sptr(cb, 0x48, (None, blk))
        return blk
    if isinstance(p, tuple) and len(p) == 2 and isinstance(p[1], list):
        return p[1]
    return p


def _peek(cur) -> int:
    """Byte at a format cursor (native `*param_2`, MOVSX-neutral read).

    _Cur cursors expose .buf/.off; raw byte buffers read at index 0.
    UNRESOLVED: opaque caller cursors (e.g. _Ref markers) read as 0 —
    the native bytes are bound when the caller's format-string storage
    is reconciled at integration.
    """
    buf = getattr(cur, "buf", None)
    if buf is not None:
        return buf[cur.off]
    if isinstance(cur, (bytearray, bytes)):
        return cur[0]
    return 0


# Globals at their native addresses.
# UNRESOLVED: native contents not present in the export artifacts;
# zero-filled placeholders (see docstring).
DAT_0047B68C = [None] * 21                       # @ 0x47b68c  data ptr table
DAT_0047B56D = bytearray(28 * 3)                 # @ 0x47b56d  byte triples [i*3]
UNK_0047B56E = DAT_0047B56D                      # @ 0x47b56e  (alias, +1)
UNK_0047B56F = DAT_0047B56D                      # @ 0x47b56f  (alias, +2)
DAT_0047B4E3 = bytearray(0x20)                   # @ 0x47b4e3  byte table
DAT_0047B4F8 = bytearray(0x20)                   # @ 0x47b4f8  byte table
DAT_0047B538 = [0] * 0x40                        # @ 0x47b538  short table

# UNRESOLVED: uninitialised stack slot read at EBP-0x18 (see docstring).
STACK_RESIDUE_EBP_0x18 = [0]


def _copy_out_to_6c(cb) -> None:
    """Native copy-out block (repeated at 0x4475af / 0x44766b / 0x4476cd /
    0x44773d / 0x4477e3 / 0x44785f / 0x4478cf / 0x4475c8 and joined at
    0x447765): copy cb[0x88] bytes cb[0x28] -> cb[0x6c] (MOVSD.REP +
    MOVSB.REP), free cb[0x28], then cb[0x28] = cb[0x6c] and the cursors
    0x2c/0x34/0x38 are shifted by the native address delta
    (old 0x28 - 0x6c); cb[0x6c] = 0.  The delta shift is an exact base
    swap in the ("PTR",buf,off) model (offsets are buffer-relative)."""
    if _gptr(cb, 0x6C) is not None:
        n = _u32(_g32(cb, 0x88))
        sbuf, soff = _buf_base(_gptr(cb, 0x28))
        dbuf, doff = _buf_base(_gptr(cb, 0x6C))
        cnt = n >> 2
        while cnt != 0:
            dbuf[doff:doff + 4] = sbuf[soff:soff + 4]
            doff += 4
            soff += 4
            cnt -= 1
        cnt = n & 3
        while cnt != 0:
            dbuf[doff:doff + 1] = sbuf[soff:soff + 1]
            doff += 1
            soff += 1
            cnt -= 1
        free_notify_callback(_gptr(cb, 0x28))
        # cursors are re-based onto the surviving buffer, offsets preserved
        _sptr(cb, 0x28, _gptr(cb, 0x6C))
        _sptr(cb, 0x2C, ("PTR", _ptr_buf(_gptr(cb, 0x28)), _ptr_off(_gptr(cb, 0x2C))))
        _sptr(cb, 0x34, ("PTR", _ptr_buf(_gptr(cb, 0x28)), _ptr_off(_gptr(cb, 0x34))))
        _sptr(cb, 0x38, ("PTR", _ptr_buf(_gptr(cb, 0x28)), _ptr_off(_gptr(cb, 0x38))))
        _sptr(cb, 0x6C, None)


def _flush_error(cb, code: int) -> int:
    """Native error-exit shape: copy-out block, then
    return error_semantics_dispatch(1, code, code, cb)."""
    _copy_out_to_6c(cb)
    return error_semantics_dispatch(1, code, code, cb)


def _record_flush_tail(param_1, cb) -> int:
    """Native LAB_00447558 (record flush; every native path ends in a
    return)."""
    _copy_out_to_6c(cb)
    piVar11 = _table21(cb)
    # 0x4475d0-0x4475ed: if (table[0x13] & 0x2000000) clear it, free
    #                     table[1]; non-zero free result -> error return
    if (piVar11[0x13] & 0x2000000) != 0:
        piVar11[0x13] = _u32(piVar11[0x13]) & 0xFDFFFFFF
        iVar5 = free_notify_callback(piVar11[1])
        if iVar5 != 0:
            # LAB_004475d9:
            return error_semantics_dispatch(1, iVar5, iVar5, cb)
    # 0x4478eb-0x447906: iVar5 = table[4]
    iVar5 = _i32(piVar11[4])
    if iVar5 == 0:
        # 0x47906..: clear cb+0x118 / cb+0x11c bits, final close
        _s32(cb, 0x118, _u32(_g32(cb, 0x118)) & 0xFDC6FFFF)
        _s32(cb, 0x11C, _u32(_g32(cb, 0x11C)) & 0xFFFFFddf)
        uVar6 = unit_detach_forwarder(_g32(cb, 0xB8))
        param_1[1] = 0
        return uVar6
    return error_semantics_dispatch(1, iVar5, iVar5, cb)


def _bump_repeat_count(piVar11) -> None:
    """Native LAB_004471ab: bump the repeat count (table[3])."""
    if _i32(piVar11[3]) == 0:
        piVar11[3] = 2
    else:
        piVar11[3] = _i32(piVar11[3]) + 1


def _record_advance(cb):
    """Native LAB_00446e76 (record advance, shared by cases 0x02 and 0x12).

    Returns ("ret", value) when native flow ends in a return, else None
    (flow continues at the loop tail 0x4474ef)."""
    # 0x446e76-0x446e8a: iVar5 = cb[0x94] - 1; cb[0x38] = cb[0x2c];
    #                    cb[0x94] = iVar5
    iVar5 = _i32(_g32(cb, 0x94)) - 1
    _sptr(cb, 0x38, _gptr(cb, 0x2C))
    _s32(cb, 0x94, iVar5)
    if iVar5 < 1:
        # 0x447679: last record -> copy-out + error 0xc000001b
        return ("ret", _flush_error(cb, 0xC000001B))
    # 0x446e8a-0x446e9d: STOSD.REP 0x20202020 + STOSB.REP, count cb[0xb0],
    #                    starting at cursor cb[0x2c] (native EDI advances but
    #                    the stored cursor is NOT updated)
    buf, off = _buf_base(_gptr(cb, 0x2C))
    n = _u32(_g32(cb, 0xB0))
    cnt = n >> 2
    while cnt != 0:
        buf[off:off + 4] = b"\x20\x20\x20\x20"
        off += 4
        cnt -= 1
    cnt = n & 3
    while cnt != 0:
        buf[off:off + 1] = b"\x20"
        off += 1
        cnt -= 1
    return None


def _edit_descriptor_dispatch(cb, local_18, local_14, local_20, local_128):
    """Native 0x447206..0x4474ef: edit-descriptor second switch plus the
    field-width / emit tail.

    Returns ("ret", value, local_18) when native flow ends in a return, else
    (None, local_18); native flow otherwise continues at the loop tail
    0x4474ef.  local_28 in the native code is the saved table pointer
    (== cb table throughout)."""
    piVar11 = _table21(cb)
    local_28 = piVar11
    # 0x4471e4-0x447203: DAT_0047b68c remap of local_18 (native reads
    # *(char*)(table_entry + local_18); zero-filled placeholder -> 0).
    if (_u32(_g32(cb, 0x11C)) & 0x10000) != 0:
        ent = DAT_0047B68C[_i8(piVar11[0x12])]
        if ent is not None:
            iVar5 = _i8(ent[local_18]) if isinstance(ent, (bytearray, bytes)) else 0
            if iVar5 != 0:
                local_18 = iVar5
    # 0x447206: switch ((char)table[0x12])  (second level, 0x13..0x2d)
    op2 = _i8(piVar11[0x12])

    def _lab4728a():
        # 0x44728a: three-byte record at 0x47b56d + local_18*3
        iVar5 = local_18 * 3
        piVar11[0xE] = _i8(DAT_0047B56D[iVar5])
        piVar11[0x10] = _set_lo16(piVar11[0x10], _i8(DAT_0047B56D[iVar5 + 1]))
        piVar11[0x10] = _set_hi16(piVar11[0x10], _i8(DAT_0047B56D[iVar5 + 2]))

    def _err_4780b():
        # LAB_0044780b: copy-out + error 0xc000003d
        return ("ret", _flush_error(cb, 0xC000003D))

    if op2 == 0x13:
        # 0x447209: table[0xe] = local_14
        piVar11[0xE] = local_14
    elif op2 in (0x14, 0x15, 0x16, 0x2E, 0x31):
        if (local_18 < 0x19) or (0x34 < local_18):
            return _err_4780b(), local_18
        _lab4728a()
    elif op2 == 0x17:
        if (0x18 < local_18) and (local_18 < 0x35):
            _lab4728a()
        elif (local_18 < 5) or (0x11 < local_18):
            return _err_4780b(), local_18
        else:
            # 0x447231: table[0xe] = (char)DAT_0047b4e3[local_18]
            piVar11[0xE] = _i8(DAT_0047B4E3[local_18])
    elif op2 == 0x18:
        if (local_18 < 5) or (0x11 < local_18):
            return _err_4780b(), local_18
        # 0x44723c -> LAB_004473a9: table[0xe] = (char)DAT_0047b4e3[local_18]
        piVar11[0xE] = _i8(DAT_0047B4E3[local_18])
    elif op2 == 0x19:
        if (local_18 < 5) or (0x11 < local_18):
            return _err_4780b(), local_18
        # 0x447259: table[0xe] = 2
        piVar11[0xE] = 2
    elif op2 in (0x1A, 0x1B):
        # 0x447261: cVar1 = (char)DAT_0047b4f8[local_18]
        cVar1 = _i8(DAT_0047B4F8[local_18])
        piVar11[0xE] = cVar1
        if cVar1 == -1:
            iVar5 = local_14 * 3
            if iVar5 < 7:
                iVar5 = 7
            # LAB_004473a9:
            piVar11[0xE] = iVar5
    elif op2 in (0x1E, 0x1F, 0x20, 0x21, 0x2F, 0x30, 0x32, 0x33):
        if piVar11[0xE] == 0:
            piVar11[0x14] = _u32(piVar11[0x14]) | 2
            iVar5 = _i8(DAT_0047B56D[local_18 * 3]) + _lo16(piVar11[0x10])
            # LAB_004473a9:
            piVar11[0xE] = iVar5
    elif op2 in (0x24, 0x25):            # '$', '%'
        if piVar11[0xE] == 0:
            piVar11[0x14] = _u32(piVar11[0x14]) | 2
            piVar11[0xE] = _i8(DAT_0047B4E3[local_18])
    elif op2 in (0x27, 0x28, 0x29, 0x2A):   # '\'', '(', ')', '*'
        if piVar11[0xE] == 0:
            piVar11[0x14] = _u32(piVar11[0x14]) | 2
            iVar5 = _i8(DAT_0047B4F8[local_18])
            # LAB_004473a9:
            piVar11[0xE] = iVar5
    elif op2 == 0x2B:                    # '+'
        # 0x4472cb: sVar2 = *(short*)(DAT_0047b538 + local_18*2)
        sVar2 = _i16(DAT_0047B538[local_18])
        piVar11[0xE] = sVar2
        if sVar2 == -1:
            iVar5 = local_14 * 4
            if iVar5 < 0x11:
                iVar5 = 0x11
            # LAB_004473a9:
            piVar11[0xE] = iVar5
    elif op2 in (0x2C, 0x2D):            # ',', '-'
        if piVar11[0xE] == 0:
            piVar11[0x14] = _u32(piVar11[0x14]) | 2
            piVar11[0xE] = _i16(DAT_0047B538[local_18])
    # (no default: other op2 values fall straight through)

    # 0x4473ac: if (table byte 0x14 & 2) — build the blank-padded field
    local_10 = None
    local_34 = None
    if (piVar11[0x14] & 2) != 0:
        if _u32(piVar11[0xE]) < 0x41:
            local_10 = [local_128, 0]     # EDI = EBP-0x124; [EBP-0x30] = 0
            local_34 = None
        else:
            out10 = [None]
            iVar5 = heap_block_allocate(piVar11[0xE], 0, out10)
            if iVar5 != 0:
                # LAB_004475d9:
                return ("ret", error_semantics_dispatch(1, iVar5, iVar5, cb)), local_18
            local_34 = out10[0]
            local_10 = [_buf_base(out10[0])[0], 0]
        # 0x4473ed-0x447400: STOSD.REP 0x20202020 + STOSB.REP, count table[0xe]
        buf, off = local_10[0], local_10[1]
        n = _u32(piVar11[0xE])
        cnt = n >> 2
        while cnt != 0:
            buf[off:off + 4] = b"    "
            off += 4
            cnt -= 1
        cnt = n & 3
        while cnt != 0:
            buf[off:off + 1] = b" "
            off += 1
            cnt -= 1
        local_10[1] = off
        # 0x447400-0x447436: output_edit_dispatch(&local_20, table, local_10)
        out20c = [local_20]
        iVar5 = output_edit_dispatch(out20c, piVar11, local_10)
        local_20 = out20c[0]
        if iVar5 != 0:
            if iVar5 != -0x7FFFFFC1:      # 0x8000003f
                # LAB_004475d9:
                return ("ret", error_semantics_dispatch(1, iVar5, iVar5, cb)), local_18
            if (_u32(_g32(cb, 0x11C)) & 0x100000) == 0:
                piVar11[4] = -0x7FFFFFC1
        # 0x44743d-0x447454: strip leading spaces from the field
        iVar5 = _i32(piVar11[0xE])
        while (iVar5 != 0) and (local_10[0][local_10[1]] == 0x20):
            local_10[1] += 1
            iVar5 = _i32(piVar11[0xE]) - 1
            piVar11[0xE] = iVar5
    # 0x447454-0x447465: overflow check (native raw-address unsigned
    # compare; offsets compared here, same record buffer)
    if _u32(_ptr_off(_gptr(cb, 0x34))) < _u32(_i32(piVar11[0xE]) + _ptr_off(_gptr(cb, 0x2C))):
        # joined_r0x0044776a: copy-out + error 0xc0000042
        return ("ret", _flush_error(cb, 0xC0000042)), local_18
    if (piVar11[0x14] & 2) != 0:
        # 0x447472-0x447496: byte-copy the field into the record buffer
        iVar5 = _i32(piVar11[0xE])
        while iVar5 != 0:
            wbuf, woff = _buf_base(_gptr(cb, 0x2C))
            wbuf[woff] = local_10[0][local_10[1]]
            _sptr(cb, 0x2C, ("PTR", wbuf, woff + 1))
            local_10[1] += 1
            iVar5 = _i32(local_28[0xE]) - 1
            local_28[0xE] = iVar5
        # 0x447496-0x4474b2: clear table[0x14] bit 2, free the scratch buf
        local_28[0x14] = _u32(local_28[0x14]) & 0xFFFFFFFD
        if local_34 is not None:
            free_notify_callback(local_34)
        return None, local_18            # JMP 0x4474ef (loop tail)
    # 0x4474b4-0x4474e4: output_edit_dispatch(&local_20, table, cb[0x2c])
    #                    then cb[0x2c] += table[0xe]
    out20c = [local_20]
    iVar5 = output_edit_dispatch(out20c, piVar11, _gptr(cb, 0x2C))
    local_20 = out20c[0]
    if iVar5 != 0:
        if iVar5 != -0x7FFFFFC1:          # 0x8000003f
            # LAB_004475d9:
            return ("ret", error_semantics_dispatch(1, iVar5, iVar5, cb)), local_18
        if (_u32(_g32(cb, 0x11C)) & 0x100000) == 0:
            piVar11[4] = -0x7FFFFFC1
    _sptr(cb, 0x2C, _ptr_add(_gptr(cb, 0x2C), _i32(piVar11[0xE])))
    return None, local_18                # JMP 0x4474ef (loop tail)


def _edit_or_bump_tail(param_1, cb, local_2c, local_18, local_14, local_20,
                       local_128):
    """Native LAB_004471a4: if (local_2c == 0) run the edit-descriptor
    dispatch; else fall to LAB_004471ab (bump the repeat count).

    Returns (ret, local_18): ret is None (flow continues at the loop tail
    0x4474ef) or the value the native function returns."""
    piVar11 = _table21(cb)
    if local_2c == 0:
        # 0x4471c7: table[0x13] &= 0xf7ffffff
        piVar11[0x13] = _u32(piVar11[0x13]) & 0xF7FFFFFF
        ret, local_18 = _edit_descriptor_dispatch(cb, local_18, local_14,
                                                  local_20, local_128)
        if ret is not None:
            return ret[1], local_18
        return None, local_18            # loop tail
    _bump_repeat_count(piVar11)
    return None, local_18                # loop tail


def encode_write_engine(param_1, param_2, param_3) -> int:
    """Mirror of 0x446c90..0x447948 (format executor for internal writes).

    param_1:   iolist head (opaque sequence; *(param_1+4) is the unit
               control block, modelled as param_1[1]).
    param_2:   format-string cursor (native `char *`; advanced in place by
               the decode callees; the _Cur class of write_record_value).
    param_3:   second decode cursor (native `undefined1` by ref).
    Returns: undefined4 status (EAX).
    """
    # 0x446c90-0x446cc2: prologue; cb = [param_1+4]; locals init
    local_8 = 1          # @ -0x4   (Ghidra local_8, uint)
    local_2c = 0         # @ -0x28
    local_30 = 0         # @ -0x2c
    local_c = 0          # @ -0x8
    cb = param_1[1]
    if cb == 0:
        return 0
    # 0x446cc2-0x446ccb: piVar11 = cb+0x48 table; local_28 = piVar11
    piVar11 = _table21(cb)
    local_28 = piVar11
    # 0x446ccc-0x446ccf: if (cb[0x94] < 1) -> LAB_00447558
    if _i32(_g32(cb, 0x94)) < 1:
        return _record_flush_tail(param_1, cb)

    # loop-carried locals
    local_24 = 0
    local_20 = 0
    local_b0 = 0
    local_ac = 0
    local_a8 = 0
    local_14 = 0
    local_18 = 0
    local_128 = bytearray(64)            # @ -0x128
    triples_area = [0] * 20              # dwords from EBP-0x9c (see docstring)
    aiStack_e8 = [0] * 7                 # @ -0xe4
    aiStack_cc = [0] * 7                 # @ -0xc8
    local_50 = [0] * 7                   # @ -0x4c

    while True:                          # LAB_00446cd6 (main loop head)
        # 0x446cd6-0x446cdc: iVar5 = table[3]
        iVar5 = _i32(piVar11[3])
        if iVar5 < 2:
            # ---- iVar5 < 2 branch (0x446d83..0x446dd2) ----
            cVar1 = _i8(_peek(param_2))          # MOVSX
            if (cVar1 == 2) and (local_c == 0) and (_i32(local_8) < 2):
                # 0x446d98-0x446d9e: table[0x13] |= 0x20000000; LAB_46d9e
                piVar11[0x13] = _u32(piVar11[0x13]) | 0x20000000
                uVar4 = _u32(piVar11[0x13]) & 0xBFFFFFFF
            else:
                uVar4 = _u32(piVar11[0x13])
                # 0x446d62-0x446d67: table[0x13] = uVar4 & 0xdfffffff
                piVar11[0x13] = uVar4 & 0xDFFFFFFF
                if (cVar1 != 1) or (local_c != 0) or (_i32(local_8) > 1):
                    # LAB_00446d9e:
                    uVar4 = _u32(piVar11[0x13]) & 0xBFFFFFFF
                else:
                    uVar4 = (uVar4 & 0xDFFFFFFF) | 0x40000000
            # 0x446da6: table[0x13] = uVar4
            piVar11[0x13] = uVar4
            # 0x446da6-0x446dad: local_24 = format_interpreter_loop(cb)
            local_24 = format_interpreter_loop(cb)
            if local_24 != 0:
                # LAB_004475ed: copy-out + error return(local_24)
                return _flush_error(cb, local_24)
            if ((piVar11[0x13] & 0x10000000) != 0) and \
               ((piVar11[0x13] & 0x20000000) != 0):
                # 0x47658/0x47665 -> LAB_0044766c
                cb_live = _i32(piVar11[3])
                if cb_live < 1:
                    return 0
                # LAB_0044766c:
                piVar11[3] = cb_live + 1
                return 0
        else:
            # ---- iVar5 >= 2 branch (0x446cc2..0x446d54) ----
            uVar4 = _u32(piVar11[0x13])
            # 0x446cc2-0x446cc9: table[3] = iVar5 - 1
            piVar11[3] = iVar5 - 1
            if (uVar4 & 0x10000000) != 0 and (uVar4 & 0x20000000) != 0:
                cVar1 = _i8(_peek(param_2))
                if (cVar1 == 2) and (local_c == 0) and (_i32(local_8) < 2):
                    # 0x446d0e-0x446d21: table[0x13] = uVar4 | 0x20000000;
                    #                    LAB_46d21
                    piVar11[0x13] = uVar4 | 0x20000000
                    uVar4 = _u32(piVar11[0x13]) & 0xBFFFFFFF
                else:
                    piVar11[0x13] = uVar4 & 0xDFFFFFFF
                    if (cVar1 != 1) or (local_c != 0) or (_i32(local_8) > 1):
                        # LAB_00446d21:
                        uVar4 = _u32(piVar11[0x13]) & 0xBFFFFFFF
                    else:
                        uVar4 = (uVar4 & 0xDFFFFFFF) | 0x40000000
                piVar11[0x13] = uVar4
                local_24 = format_interpreter_loop(cb)
                if local_24 != 0:
                    # LAB_004475ed:
                    return _flush_error(cb, local_24)
                uVar4 = _u32(piVar11[0x13])
                piVar11[3] = iVar5 - 1
                if (uVar4 & 0x10000000) != 0 and (uVar4 & 0x20000000) != 0:
                    piVar11[3] = iVar5
                    return 0
                piVar11[0x13] = uVar4 | 0x20000000
        # 0x446dd2: switch ((char)table[0x12])   (uVar4 = local_8 on entry)
        op = _i8(piVar11[0x12])

        if op == 2:
            # ================= case 0x02 =================
            cVar1 = _i8(_peek(param_2))
            if cVar1 == 1:
                # LAB_00446e41:
                if _i32(local_8) < 2:
                    return _record_flush_tail(param_1, cb)
            else:
                if (cVar1 != 2) and ((piVar11[0x13] & 0x200000) == 0):
                    if (_u32(_g32(cb, 0x11C)) & 0x100) == 0 or \
                       (piVar11[0x13] & 0x80000000) == 0:
                        decode_ok = False
                    else:
                        out20 = [0]
                        outb0 = [0]
                        iVar5 = descriptor_item_classify_forward(param_2, param_3, out20, outb0,
                                                                 local_8)
                        # UNRESOLVED callee-binding: the callee also writes
                        # local_20 / local_b0 (and the local_1c / local_18 /
                        # local_14 / local_ac / local_a8 / triples fields)
                        # through args 3/4; bound with its translation.
                        decode_ok = (iVar5 != 0)
                    if not decode_ok:
                        # 0x4476e9: copy-out + error 0xc000003c
                        return _flush_error(cb, 0xC000003C)
                    if (_i8(_peek(param_2)) == 2) and \
                       (_i32(local_8) < 2):
                        # LAB_00447775:
                        piVar11[3] = 2
                        return 0
                    return _record_flush_tail(param_1, cb)
                # native re-test (cVar1 is unchanged in this branch; dead
                # in the native code but kept literal)
                if cVar1 == 1:
                    # LAB_00446e41:
                    if _i32(local_8) < 2:
                        return _record_flush_tail(param_1, cb)
            if (cVar1 == 2) and (_i32(local_8) < 2):
                piVar11[3] = 2
                return 0
            # 0x446e3d-0x446e58: cb[0x2c] = cb[0x34];
            #                    cb[0x34] = cb[0xb4] + cb[0x34]
            _sptr(cb, 0x2C, _gptr(cb, 0x34))
            _sptr(cb, 0x34, _ptr_add(_gptr(cb, 0x34), _i32(_g32(cb, 0xB4))))
            r = _record_advance(cb)
            if r is not None:
                return r[1]

        elif op == 0x10:
            # ================= case 0x10 =================
            pass                             # break

        elif op == 0x11:
            # ================= case 0x11 =================
            if _i32(local_8) < 2:
                if _i8(_peek(param_2)) == 1:
                    return _record_flush_tail(param_1, cb)
                if _i8(_peek(param_2)) != 2:
                    iVar5 = descriptor_item_classify(param_2, param_3, local_8)
                    if iVar5 == 2:
                        # LAB_00447775:
                        piVar11[3] = 2
                        return 0
                    if iVar5 == 1:
                        return _record_flush_tail(param_1, cb)
            # break

        elif op == 0x12:
            # ================= case 0x12 =================
            # 0x446e41-0x446e58: cb[0x2c] = cb[0x34];
            #                    cb[0x34] = cb[0xb4] + cb[0x34]
            _sptr(cb, 0x2C, _gptr(cb, 0x34))
            _sptr(cb, 0x34, _ptr_add(_gptr(cb, 0x34), _i32(_g32(cb, 0xB4))))
            r = _record_advance(cb)
            if r is not None:
                return r[1]

        elif op == 0x1C:
            # ================= case 0x1c =================
            iVar5 = piVar11[0xF]             # char* field of the table
            iVar8 = 0
            if 0 < _i32(piVar11[0xE]):
                while True:
                    wbuf, woff = _buf_base(_gptr(cb, 0x2C))
                    src = piVar11[0xF]
                    wbuf[woff] = src[iVar8] if isinstance(src, (bytearray, bytes)) else 0
                    _sptr(cb, 0x2C, ("PTR", wbuf, woff + 1))
                    uVar4 = _ptr_off(_gptr(cb, 0x2C))   # native reads back stored cursor
                    # per-byte overflow check (unsigned; offsets compared)
                    if _u32(_ptr_off(_gptr(cb, 0x34))) < uVar4:
                        # joined_r0x0044776a: copy-out + error 0xc0000042
                        return _flush_error(cb, 0xC0000042)
                    iVar8 += 1
                    if not (iVar8 < _i32(piVar11[0xE])):
                        break
            # 0x446eec-0x446ef4: high-water cb[0x3c] = max(cb[0x2c], cb[0x3c])
            hw = _gptr(cb, 0x2C)
            if _gptr(cb, 0x3C) is not None and _u32(_ptr_off(_gptr(cb, 0x2C))) <= _u32(_ptr_off(_gptr(cb, 0x3C))):
                hw = _gptr(cb, 0x3C)
            _sptr(cb, 0x3C, hw)

        else:
            # ================= default case =================
            if _i32(local_8) > 1:
                # ---- scale-factor accumulation (0x446f02..0x446ffe) ----
                if local_b0 == 8 or local_b0 == 7:
                    if local_c == 0:
                        if local_30 != 0:
                            local_c = 1
                        iVar5 = 0
                        iVar8 = 0
                        if 0 < local_ac:
                            while True:
                                iVar8 = iVar8 + (local_50[iVar5] - aiStack_e8[iVar5]) * aiStack_cc[iVar5]
                                iVar5 = iVar5 + 1
                                if not (iVar5 < local_ac):
                                    break
                        local_20 = local_a8 + iVar8
                        # native param_3 = &desc {+4=bound(local_ac), +0xc=triples(triples_area)}
                        symtab_collision_bump(0, local_50, [0, local_ac, 0] + triples_area)
                        # LAB_00446ffe:
                        local_8 = local_8 - 1
                    else:
                        local_20 = local_20 + local_14
                        local_8 = local_8 - 1
                        local_c = 0
                else:
                    local_20 = local_20 + local_14
                    if local_c == 0:
                        # LAB_00446ffe:
                        local_8 = local_8 - 1
                    else:
                        local_c = 0
                        local_8 = local_8 - 1
                # goto LAB_004471a4
                ret, local_18 = _edit_or_bump_tail(param_1, cb, local_2c,
                                                   local_18, local_14, local_20,
                                                   local_128)
                if ret is not None:
                    return ret
            else:
                # ---- decode branch (0x446fde..0x4471a4) ----
                out20 = [0]
                outb0 = [0]
                local_24 = descriptor_item_parse(param_2, param_3, out20, outb0)
                local_20 = out20[0]
                local_b0 = outb0[0]
                # UNRESOLVED callee-binding: native descriptor_item_parse
                # also writes the dword record at &local_20 (local_1c,
                # local_18, local_14) and the record at &local_b0
                # (local_ac, local_a8, local_9c/triples); fields bound with
                # its translation.  Until then local_18/local_14/
                # local_ac/local_a8 keep their initialiser values.
                if local_24 != 0:
                    return _flush_error(cb, local_24)
                if local_18 == 2:
                    cb_live = _i32(piVar11[3])
                    if cb_live == 0:
                        piVar11[3] = 2
                        return 0
                    # LAB_0044766c:
                    piVar11[3] = cb_live + 1
                    return 0
                if local_18 == 1:
                    return _record_flush_tail(param_1, cb)
                if local_b0 == 8 or local_b0 == 7:
                    goto471ab = False
                    if local_14 == 0:
                        if (_u32(_g32(cb, 0x11C)) & 0x100) == 0:
                            local_8 = 0
                            local_2c = 1
                            # goto LAB_004471ab
                            _bump_repeat_count(piVar11)
                            goto471ab = True
                        else:
                            # local_8 = local_1c (uninitialised stack slot)
                            local_8 = _u32(STACK_RESIDUE_EBP_0x18[0])
                    else:
                        local_8 = _idiv32(_i32(STACK_RESIDUE_EBP_0x18[0]),
                                          local_14)
                    if not goto471ab:
                        if local_8 != 0:
                            # 0x447108: range check -> local_30 / local_c
                            if ((local_18 < 0x1C) or (0x2C < local_18)) and \
                               local_18 != 0x34:
                                local_30 = 0
                            else:
                                local_30 = 1
                                local_c = 1
                            # 0x44712b-0x44718a: fill aiStack_e8 / aiStack_cc /
                            #                    local_50 from the triples
                            iVar5 = 0
                            if 0 < local_ac:
                                while True:
                                    iVar8 = triples_area[3 * iVar5]
                                    iVar3 = triples_area[3 * iVar5 + 1]
                                    aiStack_e8[iVar5] = iVar8
                                    aiStack_cc[iVar5] = iVar3
                                    local_50[iVar5] = iVar8
                                    iVar5 = iVar5 + 1
                                    if not (iVar5 < local_ac):
                                        break
                            iVar5 = 0
                            iVar8 = 0
                            if 0 < local_ac:
                                while True:
                                    iVar8 = iVar8 + (local_50[iVar5] - aiStack_e8[iVar5]) * aiStack_cc[iVar5]
                                    iVar5 = iVar5 + 1
                                    if not (iVar5 < local_ac):
                                        break
                            local_20 = local_a8 + iVar8
                            # native param_3 = &desc {+4=bound(local_ac), +0xc=triples(triples_area)}
                            symtab_collision_bump(0, local_50, [0, local_ac, 0] + triples_area)
                            # goto LAB_004471a4
                            ret, local_18 = _edit_or_bump_tail(
                                param_1, cb, local_2c, local_18, local_14,
                                local_20, local_128)
                            if ret is not None:
                                return ret
                        else:
                            local_2c = 1
                            # fall to LAB_004471ab
                            _bump_repeat_count(piVar11)
                elif local_b0 == 5 or local_b0 == 6:
                    if local_14 == 0:
                        # NEG/SBB: local_8 = -(uint)((cb[0x11c]&0x100)!=0) &
                        #          local_1c
                        local_8 = (0xFFFFFFFF if (_u32(_g32(cb, 0x11C)) & 0x100) != 0
                                   else 0) & _u32(STACK_RESIDUE_EBP_0x18[0])
                    else:
                        local_8 = _idiv32(_i32(STACK_RESIDUE_EBP_0x18[0]),
                                          local_14)
                    if ((_u32(_g32(cb, 0x11C)) & 0x100) != 0) and (local_8 == 0):
                        local_2c = 1
                        # goto LAB_004471ab
                        _bump_repeat_count(piVar11)
                    else:
                        # LAB_004471a4:
                        ret, local_18 = _edit_or_bump_tail(
                            param_1, cb, local_2c, local_18, local_14,
                            local_20, local_128)
                        if ret is not None:
                            return ret
                else:
                    if ((local_18 < 0x1C) or (0x2C < local_18)) and \
                       local_18 != 0x34:
                        local_8 = 1
                    else:
                        local_8 = 2
                        local_c = 1
                    # LAB_004471a4:
                    ret, local_18 = _edit_or_bump_tail(
                        param_1, cb, local_2c, local_18, local_14,
                        local_20, local_128)
                    if ret is not None:
                        return ret

        # 0x4474ef (loop tail): if (cb[0x94] < 1) -> LAB_00447558
        if _i32(_g32(cb, 0x94)) < 1:
            return _record_flush_tail(param_1, cb)
        # goto LAB_00446cd6


# Backward-compatible native alias.
FUN_00446c90 = encode_write_engine
