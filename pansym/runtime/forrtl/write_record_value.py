"""write_record_value (FUN_004455e0) — Fortran sequential formatted-WRITE
format executor (for_wseq_fmt.c engine): walks the compiled format
(controlled by the 21-dword side table at cb+0x48), decodes iolist
descriptor items, resolves edit-descriptor widths, and emits fields into
the unit record buffer.

Native address range: 0x4455e0 .. 0x4465d4 (exclusive end), 4084 addresses,
350 basic blocks (Ghidra 12.2).
Native signature:  undefined4 FUN_004455e0(int param_1, char *param_2,
                   undefined1 param_3)   [cdecl, 3 args]
Frame:             PUSH EBP; MOV EBP,ESP; SUB ESP,0x124; PUSH EBX/ESI/EDI
                   locals (Ghidra names / EBP offsets):
                   local_128[64] @ -0x128, aiStack_e8[7] @ -0xe4,
                   aiStack_cc[7] @ -0xc8, local_b0 @ -0xac, local_ac @ -0xa8,
                   local_a8 @ -0xa4, local_9c[19] @ -0x98, local_50[7] @ -0x4c,
                   local_34 @ -0x34, local_30 @ -0x2c, local_2c @ -0x28,
                   local_28 @ -0x24, local_24 @ -0x20, local_20 @ -0x1c,
                   local_1c @ -0x18, local_18 @ -0x14, local_14 @ -0x10,
                   local_10 @ -0xc, local_c @ -0x8, local_8 @ -0x4
Globals touched:   DAT_0047b68c (edit-descriptor data table, read),
                   DAT_0047b56d / UNK_0047b56e / UNK_0047b56f (byte triples),
                   DAT_0047b4e3, DAT_0047b4f8 (byte tables),
                   DAT_0047b538 (short table),
                   s_E__forrtl_build_for_wseq_fmt_c_004839b8,
                   s_E__forrtl_build_for_wseq_fmt_c_00483998 (error strings)
Calls:             heap_block_allocate (0x459990); symtab_collision_bump
                   (0x45b8c0); record_backspace_reposition (0x455430);
                   error_report_basic (0x456760); unit_buffer_grow (0x45b710);
                   output_edit_dispatch (0x459a20); descriptor_item_parse
                   (0x459540); format_interpreter_loop (0x45af20);
                   record_carriage_control_flush (0x4544c0);
                   free_notify_callback (0x459a00);
                   descriptor_item_classify (0x459880);
                   error_semantics_dispatch (0x456790)
Callers:           formatted_write (FUN_00444f80, this batch), 25
                   user-program writers, column_block_pack_dedup
                   (FUN_00444ae2, this batch)

Translation notes (facts preserved from the literal translation):
- Control block: cb = param_1[1] (native *(param_1 + 4)), the _UCB
  produced by unit_control_block_acquire; fields via the shared helpers
  from wseq_lis_acquire (FUN_0044c790); pointer fields are ("PTR",
  bytearray, offset) 3-tuples.  `table` below is the 21-dword side table
  at cb+0x48 via the shared `_table21` convention (FUN_004467f0).
- Cursors: param_2 / param_3 are mutable _Cur objects (buffer + offset);
  `*param_2` reads one sign-extended byte via `_peek`.  The decode callees
  advance them in place (conventions fixed with their translations, same
  slice; majority caller shapes kept).
- Pointer comparisons compare offsets within the record buffer (all
  native cursors derive from cb+0x28; unit_buffer_grow's grow will remap
  them).
- Forward gotos are modelled with exceptions (_FlushFinal, _ErrorExit);
  both targets always end in a return, so the mapping is exact.
  `goto LAB_00445615` is `continue`.  The shared default-case tails
  (_tail_e34/_tail_ea8/_tail_f94/_tail_f9b) return the _CONTINUE sentinel
  or a ("ret", value) pair.
- The record-layout dispatch (switch on cb+0x10c with the LAB_00445b5f /
  LAB_004458f4 adjustment, identical at both inline copies) is rendered
  through the shared record_layout_reset helper (same approach as
  FUN_0044cde0); "case3" models the native case-3 arm
  (return error_semantics_dispatch(1, 0xc000002c, 0xc000002c, cb)).
- The table dword at index 0x10 receives two separate 16-bit writes and a
  signed-low-16 read; _set_lo16/_set_hi16/_lo16 mirror that.
- The triple array: native reads dword pairs at (local_9c[-1+3k],
  local_9c[3k]); modelled by the flat list `triples_area` where
  triples_area[n] is the dword at EBP-0x9c+4n.
- UNRESOLVED data: DAT_0047b68c and the width tables (DAT_0047b56d trio,
  DAT_0047b4e3, DAT_0047b4f8, DAT_0047b538) are not present in the
  deterministic export; zero-filled placeholders are used (semantics
  preserved; reconciled when the .rdata bytes are read from the binary).
- UNRESOLVED: local_1c (EBP-0x18) is read but never written here — the
  native code reads an uninitialised stack slot (stable caller-frame
  residue in practice).  Modelled as input cell STACK_RESIDUE_EBP_0x18
  (default 0).
- The (local_50[i] - aiStack_cc[i]) accumulation is rendered literally
  even though both arrays are filled from the same triple component.


Moved from the flat ``port_sync/FUN_004455e0.py`` to
``pansym/runtime/forrtl/write_record_value.py`` (deep-refactor step 12,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_004455e0.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations

import os as _os

from pansym.runtime.forrtl.wseq_lis_acquire import (  # same-slice sibling (owns the shared helpers)
    record_layout_reset,
    _g32, _s32, _g8, _s8, _g16, _gptr, _sptr,
    _ptr_off, _ptr_buf, _ptr_add,
    _u32, _i32, _Ref,
)
from pansym.runtime.forrtl.int_to_string import _table21  # shared 21-dword side-table convention
from pansym.native.heap import heap_block_allocate  # native 0x459990
from pansym.runtime.forrtl.symtab_collision_bump import symtab_collision_bump  # native 0x45b8c0
from pansym.runtime.forrtl.record_backspace_reposition import record_backspace_reposition  # native 0x455430
from pansym.runtime.forrtl.error_report_basic import error_report_basic  # native 0x456760
from pansym.runtime.forrtl.write import unit_buffer_grow  # native 0x45b710
from pansym.runtime.forrtl.write import output_edit_dispatch  # native 0x459a20
from pansym.runtime.forrtl.unit_detach_forwarder import unit_detach_forwarder  # native 0x459210
from pansym.runtime.forrtl.descriptor_item_parse import descriptor_item_parse  # native 0x459540
from pansym.runtime.forrtl.format_interpreter_loop import format_interpreter_loop  # native 0x45af20
from pansym.runtime.forrtl.record_carriage_control_flush import record_carriage_control_flush  # native 0x4544c0
from pansym.runtime.forrtl.free_notify_callback import free_notify_callback  # native 0x459a00
from pansym.runtime.forrtl.descriptor_item_classify_forward import descriptor_item_classify_forward  # native 0x459910
from pansym.runtime.forrtl.descriptor_item_classify import descriptor_item_classify  # native 0x459880
from pansym.runtime.forrtl.error_semantics_dispatch import error_semantics_dispatch  # native 0x456790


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
    """x86 IDIV: signed 32-bit division truncated toward zero."""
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


class _Cur:
    """Mutable native cursor (char *): a buffer plus a byte offset.

    Native &param_2 / &param_3 are handed to the decode routines, which
    advance the pointer in place; the offset models that mutation.
    """

    __slots__ = ("buf", "off")

    def __init__(self, buf, off: int = 0):
        self.buf = buf
        self.off = off


def _peek(cur) -> int:
    """Byte at a format cursor (native `*param_2`).

    _Cur cursors expose .buf/.off; raw byte buffers read at index 0;
    _Ref/int cursors read the PE image at their native address (the
    banner format cursors live in .rdata)."""
    buf = getattr(cur, "buf", None)
    if buf is not None:
        return buf[cur.off]
    if isinstance(cur, (bytearray, bytes)):
        return cur[0]
    addr = getattr(cur, "addr", None)
    if not isinstance(addr, int):
        addr = cur if isinstance(cur, int) else None
    if isinstance(addr, int):
        from pansym.native.arena import image_arena
        return image_arena().get(addr & 0xFFFFFFFF, 0) & 0xFF
    return 0


class _FlushFinal(Exception):
    """Native `goto LAB_00446383` (final-record flush; always ends in a
    return)."""


class _ErrorExit(Exception):
    """Native `goto LAB_00446581` (error exit returning
    error_semantics_dispatch result)."""

    def __init__(self, status):
        super().__init__()
        self.status = status


_CONTINUE = object()   # sentinel: native flow reaches `goto LAB_00445615`

# Globals at their native addresses.
# Edit-descriptor data tables: read-only .rdata, indexed by the
# item type code (up to 0x34).  Loaded from the PE image (read-only)
# via pe_image.read_va at import time; falls back to zero-filled
# placeholders when the image is unavailable.
try:
    from pansym.native.arena import read_va as _read_va
    import struct as _struct

    _B68C_PTRS = _struct.unpack("<21I", _read_va(0x47B68C, 21 * 4))
    DAT_0047B68C = [bytearray(_read_va(_p, 0x40)) if _p else None
                      for _p in _B68C_PTRS]     # @ 0x47b68c
    DAT_0047B56D = bytearray(_read_va(0x47B56D, 0xA0))  # @ 0x47b56d
    DAT_0047B4E3 = bytearray(_read_va(0x47B4E3, 0x20))  # @ 0x47b4e3
    DAT_0047B4F8 = bytearray(_read_va(0x47B4F8, 0x40))  # @ 0x47b4f8
    DAT_0047B538 = list(_struct.unpack("<64h", _read_va(0x47B538, 0x80)))
except Exception:                      # image unreadable: zero placeholders
    DAT_0047B68C = [None] * 21
    DAT_0047B56D = bytearray(0xA0)
    DAT_0047B4E3 = bytearray(0x20)
    DAT_0047B4F8 = bytearray(0x40)
    DAT_0047B538 = [0] * 64
UNK_0047B56E = DAT_0047B56D                      # @ 0x47b56e  (alias, +1)
UNK_0047B56F = DAT_0047B56D                      # @ 0x47b56f  (alias, +2)

S_FORRTL_WSEQ_FMT_004839B8 = _Ref(0x4839B8, "E:\\forrtl_build\\for_wseq_fmt.c")
S_FORRTL_WSEQ_FMT_00483998 = _Ref(0x483998, "E:\\forrtl_build\\for_wseq_fmt.c")

# UNRESOLVED: uninitialised stack slot read at EBP-0x18 (see docstring).
STACK_RESIDUE_EBP_0x18 = [0]


def _cursor_raw_value(cur) -> int:
    """The native dword value of a cursor slot: a bytearray-backed
    ("PTR", buf, off) stores the offset; an arena-view-backed
    ("PTR", view, off) stores the absolute arena address
    (view.base + off)."""
    if isinstance(cur[1], (bytearray, bytes)):
        return int(cur[2]) & 0xFFFFFFFF
    if hasattr(cur[1], "base") and hasattr(cur[1], "arena"):
        return (int(cur[1].base) + int(cur[2])) & 0xFFFFFFFF
    return None


def _sync_cursor_to_raw(cb, off: int) -> None:
    """Write a cursor slot's native dword value into the cb raw
    dword so raw-mem callees (format_interpreter_loop's X/T-advance
    opcodes 0x0b/0x0c/0x0d/0x0e, which read and mutate cb+0x2c /
    cb+0x34) see the live cursors.  Native stores cursor dwords in
    the cb itself; the port keeps cursors as object tuples."""
    cur = _gptr(cb, off)
    if isinstance(cur, tuple) and len(cur) >= 3:
        raw = _cursor_raw_value(cur)
        if raw is not None:
            _s32(cb, off, raw)


def _resync_cursor_from_raw(cb, off: int) -> None:
    """Mirror a raw cursor dword mutated by a raw-mem callee back
    into the cursor tuple (companion of _sync_cursor_to_raw)."""
    cur = _gptr(cb, off)
    if not (isinstance(cur, tuple) and len(cur) >= 3):
        return
    raw = _u32(_g32(cb, off))
    if isinstance(cur[1], (bytearray, bytes)):
        if raw != cur[2]:
            _sptr(cb, off, ("PTR", cur[1], raw))
    elif hasattr(cur[1], "base") and hasattr(cur[1], "arena"):
        new_off = (raw - int(cur[1].base)) & 0xFFFFFFFF
        if new_off != cur[2]:
            _sptr(cb, off, ("PTR", cur[1], new_off))


def _space_fill_to_end(cb) -> None:
    """Fill cb[0x2c]..cb[0x34] with 0x20 (STOSD.REP 0x20202020 + STOSB.REP);
    cb[0x38] receives the fill-start cursor (native stores it at block
    entry).  cb[0x3c] is set by the call sites (native ordering differs
    per copy)."""
    start = _gptr(cb, 0x2C)
    buf, off = _buf_base(start)
    end = _ptr_off(_gptr(cb, 0x34))
    n = end - off
    # RUNNABLE-stage guard: a cursor pair spanning more than the unit's
    # buffer size can only come from a lost cursor in the sparse arena
    # model (native record buffers are < cb+0xAC bytes); filling it would
    # flood the dict-backed arena (UNRESOLVED divergence, model seam).
    try:
        _cap = (_g32(cb, 0xAC) & 0xFFFFFFFF) + 0x1000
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


def _tail_f9b(table) -> None:
    """Native LAB_00445f9b: bump the repeat count (table[3])."""
    if table[3] == 0:
        table[3] = 2
    else:
        table[3] = table[3] + 1


def _push_table_to_arena(table, cb):
    """Serialize the 21-dword fmt-state list into the cb's arena copy so
    raw-mem callees (format_interpreter_loop) observe the same state.

    Object entries are mapped to their native addresses: the cb itself
    becomes its synthetic arena base, _Ref markers keep their .addr,
    ("PTR", backing, off) cursors and strings are staged into a synthetic
    region of the arena.  Returns the fmt-state arena address or None."""
    arena = getattr(cb, "ptrs", {}).get("__arena__")
    if arena is None:
        return None
    from pansym.runtime.forrtl.unit_control_block_acquire import _CB_RAW_BASE
    A = _g32(cb, 0x48) & 0xFFFFFFFF
    if not A:
        return None
    for i in range(0x15):
        v = table[i] if i < len(table) else 0
        w = 0
        if isinstance(v, int):
            w = v & 0xFFFFFFFF
        elif v is cb:
            w = _CB_RAW_BASE & 0xFFFFFFFF
        elif hasattr(v, "addr") and isinstance(getattr(v, "addr"), int):
            w = v.addr & 0xFFFFFFFF
        elif (isinstance(v, (tuple, list)) and len(v) >= 3
                and isinstance(v[1], (bytearray, bytes))):
            data = bytes(v[1][int(v[2]):]) + b"\x00"
            base = (0x23000000 + i * 0x100000) & 0xFFFFFFFF
            for k, b in enumerate(data):
                arena[(base + k) & 0xFFFFFFFF] = b
            w = base
        elif isinstance(v, str):
            data = v.encode("ascii", "replace") + b"\x00"
            base = (0x23000000 + i * 0x100000) & 0xFFFFFFFF
            for k, b in enumerate(data):
                arena[(base + k) & 0xFFFFFFFF] = b
            w = base
        for k in range(4):
            arena[(A + i * 4 + k) & 0xFFFFFFFF] = (w >> (8 * k)) & 0xFF
    return A


def _pull_table_from_arena(table, cb, A) -> None:
    """Copy the arena fmt-state dwords back into the Python list after a
    raw-mem callee returns.  Slot 0 keeps the cb object reference."""
    arena = getattr(cb, "ptrs", {}).get("__arena__")
    if arena is None or not A:
        return
    for i in range(1, 0x15):
        b = 0
        for k in range(4):
            b |= (arena.get((A + i * 4 + k) & 0xFFFFFFFF, 0) & 0xFF) << (8 * k)
        table[i] = b


def _lab46544(table, cb, param_1):
    """Native LAB_00446544 (terminal)."""
    if (table[0x13] & 0x2000000) != 0:
        table[0x13] = _u32(table[0x13]) & 0xFDFFFFFF
        iVar11 = free_notify_callback(table[1])
        if iVar11 != 0:
            return ("ret", error_semantics_dispatch(1, iVar11, iVar11, cb))
    iVar7 = table[4]
    if iVar7 == 0:
        _s32(cb, 0x118, _u32(_g32(cb, 0x118)) & 0xFDC6FFFF)
        _s32(cb, 0x11C, _u32(_g32(cb, 0x11C)) & 0xFFFFFddf)
        uVar8 = unit_detach_forwarder(_g32(cb, 0xB8))
        param_1[1] = None          # native *(param_1 + 4) = 0
        return ("ret", uVar8)
    # LAB_00446581:
    return ("ret", error_semantics_dispatch(1, iVar7, iVar7, cb))


def write_record_value(param_1, param_2, param_3) -> int:
    """Mirror of 0x4455e0..0x4465d3.

    param_1: list (iolist head); param_1[1] is the unit control block
             (native *(param_1 + 4)).
    param_2: format cursor (native `char *`, advanced in place by decode
             callees; the _Cur class above for native-shaped callers).
    param_3: second decode cursor (native `undefined1` passed by ref).
    Returns: undefined4 status (EAX).
    """
    # Native passes &param_4 / &param_5 (stack slots holding the char*);
    # the decode callees advance the slot.  _Ref markers model that slot,
    # so clone them per call — the caller re-materialises the original
    # address at each call site (lea ecx,[imm]).
    if hasattr(param_2, "addr") and isinstance(getattr(param_2, "addr"), int):
        param_2 = type(param_2)(param_2.addr)
    if hasattr(param_3, "addr") and isinstance(getattr(param_3, "addr"), int):
        param_3 = type(param_3)(param_3.addr)
    # 0x4455ec-0x445601: prologue; cb = [EBP+0x8]+4; locals init
    local_8 = 1          # @ -0x4   repeat counter (Ghidra local_8, uint)
    local_28 = 0         # @ -0x24  pending-flush flag
    local_2c = 0         # @ -0x28  scale-factor mode
    local_c = 0          # @ -0x8   triplet/implied-do flag
    from pansym.runtime.forrtl.unit_control_block_acquire import as_link_cell
    param_1 = as_link_cell(param_1)
    cb = param_1[1]
    # 0x4455fd-0x445601: CMP ESI,0; JNZ 0x44560f
    # (a None slot models the native null cb pointer, *(param_1 + 4) == 0)
    if not cb:
        return 0
    # 0x44560f-0x445619: table = cb[0x48]; EBX = table
    table = _table21(cb)
    # loop-carried locals
    local_30 = 0
    local_20 = 0
    local_1c = 0
    item_rec = [0, 0, 0, 0]      # native item record block at EBP-0x1c
    local_b0 = 0
    local_ac = 0
    local_a8 = 0
    local_14 = 0
    local_18 = 0
    local_128 = bytearray(64)            # @ -0x128  field scratch
    triples_area = [0] * 20              # dwords from EBP-0x9c (see docstring)
    dims_block = [0] * 24                # dwords from EBP-0xac: {tag, ndim,
                                         # base, then per-dim triples
                                         # (hi, lo, stride)}; filled by the
                                         # tag-7/8 parse, read by the
                                         # repeat-advance walk
    aiStack_e8 = [0] * 7                 # @ -0xe4  triple component 2
    aiStack_cc = [0] * 7                 # @ -0xc8  triple component 1
    local_50 = [0] * 7                   # @ -0x4c  triple component 1 (copy)

    try:
        while True:                      # LAB_00445615 (main loop head)
            # 0x44561a-0x445622: table; iVar11 = table[3]
            iVar11 = _i32(table[3])
            if iVar11 < 2:
                # ---- iVar11 < 2 branch (0x445624..0x445720) ----
                cVar1 = _i8(_peek(param_2))          # MOVSX
                if cVar1 == 2 and local_c == 0 and _i32(local_8) < 2:
                    # 0x44563f-0x445643: table[0x13] |= 0x20000000
                    table[0x13] = _u32(table[0x13]) | 0x20000000
                    # LAB_004456f0:
                    uVar6 = _u32(table[0x13]) & 0xBFFFFFFF
                else:
                    uVar6 = _u32(table[0x13])
                    # 0x445649-0x44564c: table[0x13] = uVar6 & 0xdfffffff
                    table[0x13] = uVar6 & 0xDFFFFFFF
                    if cVar1 != 1 or local_c != 0 or _i32(local_8) > 1:
                        # LAB_004456f0:
                        uVar6 = _u32(table[0x13]) & 0xBFFFFFFF
                    else:
                        uVar6 = (uVar6 & 0xDFFFFFFF) | 0x40000000
                # 0x4456d7-0x4456dc: table[0x13] = uVar6
                table[0x13] = uVar6
                # 0x4456dd-0x4456e2: format_interpreter_loop(cb)
                _sync_cursor_to_raw(cb, 0x2C)
                _sync_cursor_to_raw(cb, 0x34)
                _rawA = _push_table_to_arena(table, cb)
                iVar7 = format_interpreter_loop(cb)
                if _rawA is not None:
                    _pull_table_from_arena(table, cb, _rawA)
                _resync_cursor_from_raw(cb, 0x2C)
                _resync_cursor_from_raw(cb, 0x34)
                if iVar7 == 0:
                    if ((table[0x13] & 0x10000000) == 0) or \
                       ((table[0x13] & 0x20000000) == 0):
                        pass             # -> LAB_00445721 (switch)
                    else:
                        iVar11 = _i32(table[3])
                        if iVar11 < 1:
                            return 0
                        # LAB_004463f3 -> LAB_004463f4:
                        table[3] = iVar11 + 1
                        return 0
                else:
                    raise _ErrorExit(iVar7)
            else:
                # ---- iVar11 >= 2 branch ----
                uVar6 = _u32(table[0x13])
                # 0x445622-0x445626: table[3] = iVar11 - 1
                table[3] = iVar11 - 1
                if (uVar6 & 0x10000000) != 0 and (uVar6 & 0x20000000) != 0:
                    cVar1 = _i8(_peek(param_2))
                    if cVar1 == 2 and local_c == 0 and _i32(local_8) < 2:
                        table[0x13] = uVar6 | 0x20000000
                        # LAB_00445667:
                        uVar6 = _u32(table[0x13]) & 0xBFFFFFFF
                    else:
                        table[0x13] = uVar6 & 0xDFFFFFFF
                        if cVar1 != 1 or local_c != 0 or _i32(local_8) > 1:
                            # LAB_00445667:
                            uVar6 = _u32(table[0x13]) & 0xBFFFFFFF
                        else:
                            uVar6 = (uVar6 & 0xDFFFFFFF) | 0x40000000
                    table[0x13] = uVar6
                    _sync_cursor_to_raw(cb, 0x2C)
                    _sync_cursor_to_raw(cb, 0x34)
                    _rawA = _push_table_to_arena(table, cb)
                    iVar7 = format_interpreter_loop(cb)
                    if _rawA is not None:
                        _pull_table_from_arena(table, cb, _rawA)
                    _resync_cursor_from_raw(cb, 0x2C)
                    _resync_cursor_from_raw(cb, 0x34)
                    if iVar7 != 0:
                        raise _ErrorExit(iVar7)
                    uVar6 = _u32(table[0x13])
                    table[3] = iVar11 - 1
                    if (uVar6 & 0x10000000) != 0 and (uVar6 & 0x20000000) != 0:
                        table[3] = iVar11
                        return 0
                    table[0x13] = uVar6 | 0x20000000
            # LAB_00445721: switch ((char)table[0x12])
            op = _i8(table[0x12])

            if op == 2:
                # ================= case 0x02 =================
                local_30 = 0
                cVar1 = _i8(_peek(param_2))
                if cVar1 == 1:
                    # LAB_0044598e:
                    if _i32(local_8) < 2:
                        raise _FlushFinal()
                else:
                    if cVar1 != 2 and (table[0x13] & 0x200000) == 0:
                        out20 = [0, 0, 0, 0]     # native 4-dword item record
                        outb0 = [0]
                        iVar11 = descriptor_item_classify_forward(param_2, param_3, out20, outb0, local_8)
                        if (_u32(_g32(cb, 0x11C)) & 0x100) == 0 or (table[0x13] & 0x80000000) == 0 \
                           or iVar11 == 0:
                            return error_semantics_dispatch(1, 0xC000003C, 0xC000003C, cb)
                        if _i8(_peek(param_2)) == 2:
                            iVar11 = 2
                            if _i32(local_8) < 2:
                                # LAB_004463f4:
                                table[3] = iVar11
                                return 0
                        raise _FlushFinal()
                    # native re-test (cVar1 is unchanged here); dead but kept
                    if cVar1 == 1 and _i32(local_8) < 2:
                        raise _FlushFinal()
                if cVar1 == 2:
                    iVar11 = 2
                    if _i32(local_8) < 2:
                        # LAB_004463f4:
                        table[3] = iVar11
                        return 0
                # 0x4459a7-0x4459b7: aux = cb[0x7c]; clear +0x1e flag
                aux = _gptr(cb, 0x7C)
                if aux is not None and aux.f1e != 0:
                    aux.f1e = 0
                    local_30 = 1
                # if ((cb[0xe4] == 0) || (cb[0xe4] = 0, (cb[0x120] & 0x20000))
                #    || (cb[0xec] == 0))
                if _g32(cb, 0xE4) == 0:
                    do_rec = True
                else:
                    _s32(cb, 0xE4, 0)           # comma-expression assignment
                    do_rec = (_u32(_g32(cb, 0x120)) & 0x20000) != 0
                if not do_rec:
                    do_rec = _g32(cb, 0xEC) == 0
                if do_rec:
                    if (_u32(_g32(cb, 0x11C)) & 4) != 0 and (_g8(cb, 0x10E) == 1):
                        buf, base = _buf_base(_gptr(cb, 0x28))
                        if buf[base + 5] == 0x20:        # ' '
                            buf[base + 5] = 0x24         # '$'
                        elif buf[base + 5] == 0x2B:      # '+'
                            buf[base + 5] = 0
                        _s32(cb, 0x11C, _u32(_g32(cb, 0x11C)) & 0xFFFFFFFB)
                    iVar7 = record_carriage_control_flush(cb)
                    if iVar7 != 0:
                        raise _ErrorExit(iVar7)
                    _s32(cb, 0x90, _i32(_g32(cb, 0x90)) + 1)
                    _s32(cb, 0x11C, _u32(_g32(cb, 0x11C)) & 0xFFF7FFFF)
                    iVar11 = record_backspace_reposition(cb, 0)
                    if iVar11 != 0:
                        # LAB_0044641c:
                        return error_semantics_dispatch(1, 0xC0000026, 0xC0000026, cb)
                    # ---- record-layout dispatch (0x4581a copy) ----
                    if record_layout_reset(cb, S_FORRTL_WSEQ_FMT_004839B8,
                                           0x4B7) == "case3":
                        return error_semantics_dispatch(1, 0xC000002C, 0xC000002C, cb)
                    _space_fill_to_end(cb)
                    _sptr(cb, 0x3C, 0)           # cb[0x3c] = 0
                    _s32(cb, 0xEC, 1)
                    _s32(cb, 0x120, _u32(_g32(cb, 0x120)) & 0xFFFDFFFF)
                if local_30 != 0:
                    _gptr(cb, 0x7C).f1e = 1
                _sptr(cb, 0x3C, _gptr(cb, 0x2C))      # cb[0x3c] = cb[0x2c]
                continue                         # goto LAB_00445615

            elif op == 0x10:
                # ================= case 0x10 =================
                if (_u32(_g32(cb, 0x11C)) & 0x8000000) == 0:
                    _s32(cb, 0x11C, _u32(_g32(cb, 0x11C)) | 4)
                else:
                    aux = _gptr(cb, 0x7C)
                    aux.f1e = 1
                    aux.fc = cb
                continue                         # goto LAB_00445615

            elif op == 0x11:
                # ================= case 0x11: break =================
                pass

            elif op == 0x12:
                # ================= case 0x12 =================
                aux = _gptr(cb, 0x7C)
                bVar5 = False
                if aux is not None and aux.f1e != 0:
                    aux.f1e = 0
                    bVar5 = True
                if (_u32(_g32(cb, 0x11C)) & 4) != 0 and (_g8(cb, 0x10E) == 1):
                    buf, base = _buf_base(_gptr(cb, 0x28))
                    if buf[base + 5] == 0x20:
                        buf[base + 5] = 0x24
                    elif buf[base + 5] == 0x2B:
                        buf[base + 5] = 0
                    _s32(cb, 0x11C, _u32(_g32(cb, 0x11C)) & 0xFFFFFFFB)
                iVar7 = record_carriage_control_flush(cb)
                if iVar7 != 0:
                    raise _ErrorExit(iVar7)
                _s32(cb, 0x90, _i32(_g32(cb, 0x90)) + 1)
                _s32(cb, 0x11C, _u32(_g32(cb, 0x11C)) & 0xFFF7FFFF)
                iVar11 = record_backspace_reposition(cb, 0)
                if iVar11 != 0:
                    return error_semantics_dispatch(1, 0xC0000026, 0xC0000026, cb)
                # ---- record-layout dispatch (LAB_004458f4 copy) ----
                if record_layout_reset(cb, S_FORRTL_WSEQ_FMT_00483998,
                                       999) == "case3":
                    return error_semantics_dispatch(1, 0xC000002C, 0xC000002C, cb)
                _space_fill_to_end(cb)
                _sptr(cb, 0x3C, _gptr(cb, 0x2C))      # cb[0x3c] = cb[0x2c]
                _s32(cb, 0xE4, 0)
                if bVar5:
                    _gptr(cb, 0x7C).f1e = 1
                continue                         # goto LAB_00445615

            elif op == 0x1C:
                # ================= case 0x1c =================
                iVar7 = 0
                iVar11 = table[0xF]              # char* field of the table
                table_alias = table
                while 0 < table_alias[0xE]:
                    while True:
                        wbuf, woff = _buf_base(_gptr(cb, 0x2C))
                        src = table_alias[0xF]
                        if isinstance(src, (bytearray, bytes)):
                            wbuf[woff] = src[iVar7]
                        elif isinstance(src, int) and src:
                            # native char* into the image (.rdata literal):
                            # the bytes live in the PE image, served by the
                            # shared arena (same convention as _peek).
                            from pansym.native.arena import image_arena as _ia_f
                            wbuf[woff] = _ia_f().get(
                                (src + iVar7) & 0xFFFFFFFF, 0) & 0xFF
                        else:
                            wbuf[woff] = 0
                        _sptr(cb, 0x2C, ("PTR", wbuf, woff + 1))
                        uVar6 = _ptr_off(_gptr(cb, 0x2C))
                        if _u32(_ptr_off(_gptr(cb, 0x34))) < _u32(uVar6):
                            uVar6 = _u32(table_alias[0xE])
                            if _i32(uVar6) < 0x201:
                                uVar6 = 0x200
                            uVar12 = _u32(_g32(cb, 0xB0)) >> 3
                            if _i32(uVar6) < _i32(uVar12):
                                uVar6 = uVar12
                            iVar10 = unit_buffer_grow(cb, uVar6)
                            if iVar10 != 0:
                                # LAB_00446491:
                                return error_semantics_dispatch(1, 0xC0000042, 0xC0000042, cb)
                            table_alias = table
                        iVar7 += 1
                        break
                    if not (iVar7 < table_alias[0xE]):
                        break
                # high-water update
                hw = _gptr(cb, 0x2C)
                if _gptr(cb, 0x3C) is not None and _u32(_ptr_off(_gptr(cb, 0x2C))) <= _u32(_ptr_off(_gptr(cb, 0x3C))):
                    hw = _gptr(cb, 0x3C)
                _sptr(cb, 0x3C, hw)
                _s32(cb, 0xE4, 0)
                _s32(cb, 0x120, _u32(_g32(cb, 0x120)) | 0x20000)
                continue                         # goto LAB_00445615

            else:
                # ================= default case =================
                if _i32(local_8) < 2:
                    # native 4-dword item record at EBP-0x1c:
                    # {local_20, local_1c, local_18, local_14}
                    iVar7 = descriptor_item_parse(param_2, param_3, item_rec,
                                                  dims_block)
                    from pansym import trace as _trace
                    _dipp = _trace.path("PANSYM_TRACE_DIP")
                    if _dipp and hasattr(param_3, "ptr"):
                        with open(_dipp, "a") as _tf:
                            _tf.write("dip ptr=%r f_58=%r f_50=%r f_4c=%r tag=%r" % (
                                getattr(param_3, "ptr", None), getattr(param_3, "f_58", None),
                                getattr(param_3, "f_50", None), getattr(param_3, "f_4c", None),
                                getattr(param_3, "tag", None)))
                    local_20 = item_rec[0]
                    local_1c = item_rec[1]
                    local_18 = item_rec[2]
                    local_14 = item_rec[3]
                    local_b0 = dims_block[0]
                    local_ac = dims_block[1]   # ndim bound ([ebp-0xa8])
                    local_a8 = dims_block[2]   # array base ([ebp-0xa4])
                    if local_b0 == 7 or local_b0 == 8:
                        # native copy block (0x445f0d-0x445f30, runs on the
                        # first element of a 7/8-tag array item): seed the
                        # subscript arrays from the dims-block triples ONCE;
                        # symtab_collision_bump then advances local_50.
                        for _k in range(min(_i32(local_ac), 7)):
                            local_50[_k] = dims_block[4 + 3 * _k]    # lo
                            aiStack_cc[_k] = dims_block[4 + 3 * _k]  # lo
                            aiStack_e8[_k] = dims_block[5 + 3 * _k]  # stride
                    iVar11 = local_ac
                    if iVar7 != 0:
                        raise _ErrorExit(iVar7)
                    if local_18 == 2:
                        iVar11 = _i32(table[3])
                        if iVar11 == 0:
                            table[3] = 2
                            return 0
                        # LAB_004463f3 -> 463f4:
                        table[3] = iVar11 + 1
                        return 0
                    if local_18 == 1:
                        raise _FlushFinal()
                    if local_b0 != 8 and local_b0 != 7:
                        if local_b0 == 5 or local_b0 == 6:
                            if local_14 == 0:
                                local_8 = (0xFFFFFFFF if (_u32(_g32(cb, 0x11C)) & 0x100) != 0 else 0) & \
                                          _u32(local_1c)
                            else:
                                local_8 = _idiv32(_i32(local_1c), local_14)
                            if (_u32(_g32(cb, 0x11C)) & 0x100) == 0:
                                r = _tail_f94(table, cb, local_28, local_128,
                                              local_14, local_18, local_20,
                                              item_rec)
                                if r is not _CONTINUE:
                                    return r[1]
                                continue
                            if local_8 == 0:
                                _s32(cb, 0xE4, 1)
                                local_28 = 1
                                _tail_f9b(table)
                                continue
                        elif ((local_18 < 0x1C) or (0x2C < local_18)) and local_18 != 0x34:
                            local_8 = 1
                        else:
                            local_8 = 2
                            local_c = 1
                        # goto LAB_00445e34
                        _s32(cb, 0xE4, 0)
                        _s32(cb, 0x120, _u32(_g32(cb, 0x120)) | 0x20000)
                        r = _tail_f94(table, cb, local_28, local_128,
                                      local_14, local_18, local_20, item_rec)
                        if r is not _CONTINUE:
                            return r[1]
                        continue
                    # ---- local_b0 == 8 or 7 ----
                    if local_14 == 0:
                        if (_u32(_g32(cb, 0x11C)) & 0x100) != 0:
                            local_8 = _u32(local_1c)
                            r = _tail_ea8(table, cb, local_8, local_28, local_20,
                                          local_ac, local_a8, local_b0, local_14,
                                          local_18, aiStack_cc, aiStack_e8, local_50,
                                          dims_block, table, local_128, item_rec)
                            if r is not _CONTINUE:
                                return r[1]
                            continue
                        local_8 = 0
                        local_28 = 1
                        _tail_f9b(table)
                        continue
                    else:
                        local_8 = _idiv32(_i32(local_1c), local_14)
                        r = _tail_ea8(table, cb, local_8, local_28, local_20,
                                      local_ac, local_a8, local_b0, local_14,
                                      local_18, aiStack_cc, aiStack_e8, local_50,
                                      dims_block, table, local_128, item_rec)
                        if r is not _CONTINUE:
                            return r[1]
                        continue
                else:
                    # ---- local_8 >= 2: advance-only path ----
                    jump_e34 = False
                    if local_b0 == 8 or local_b0 == 7:
                        if local_c == 0:
                            if local_2c != 0:
                                local_c = 1
                            iVar7 = 0
                            iVar11 = 0
                            if 0 < local_ac:
                                while True:
                                    iVar7 = _i32(iVar7 + _i32(local_50[iVar11] - aiStack_cc[iVar11])
                                                 * aiStack_e8[iVar11])
                                    iVar11 += 1
                                    if not (iVar11 < local_ac):
                                        break
                            local_20 = local_a8 + iVar7
                            # native param_3 = &desc = the dims block ([ebp-0xac]):
                            # {+4=bound(ndim), +0xc=triples (hi, lo, stride) per dim}
                            symtab_collision_bump(0, local_50, dims_block)
                            local_8 = _i32(local_8 - 1)    # LAB_00445db3
                            jump_e34 = True
                        else:
                            local_20 = local_20 + local_14
                            local_8 = _i32(local_8 - 1)
                            local_c = 0
                    else:
                        local_20 = local_20 + local_14
                        if local_c == 0:
                            local_8 = _i32(local_8 - 1)    # LAB_00445db3
                        else:
                            local_c = 0
                            local_8 = _i32(local_8 - 1)
                        jump_e34 = True                    # falls into 45e34
                    if jump_e34:
                        _s32(cb, 0xE4, 0)                  # LAB_00445e34
                        _s32(cb, 0x120, _u32(_g32(cb, 0x120)) | 0x20000)
                    r = _tail_f94(table, cb, local_28, local_128,
                                  local_14, local_18, local_20, item_rec)
                    if r is not _CONTINUE:
                        return r[1]
                    continue

            # ---- after-switch tail (reached via case 0x11 break) ----
            # 0x4463cd..0x4463e4
            if 1 < _i32(local_8):
                continue                         # goto LAB_00445615
            if _i8(_peek(param_2)) == 1:
                raise _FlushFinal()
            if _i8(_peek(param_2)) == 2:
                iVar11 = 2
            else:
                iVar11 = descriptor_item_classify(param_2, param_3, local_8)
            if iVar11 == 2:
                table[3] = 2
                return 0
            if iVar11 == 1:
                raise _FlushFinal()
            continue                             # goto LAB_00445615

    except _ErrorExit as g:
        from pansym import trace as _trace
        if _trace.enabled("PANSYM_FATAL_TRACE"):
            import traceback
            traceback.print_exception(type(g), g, g.__traceback__)
            print("write_record_value _ErrorExit status=0x%08X f118=0x%08X"
                  % (g.status & 0xFFFFFFFF, _g32(cb, 0x118)))
        return error_semantics_dispatch(1, g.status, g.status, cb)
    except _FlushFinal:
        pass
    # ===== LAB_00446383 (terminal block) =====
    aux = _gptr(cb, 0x7C)
    if aux is None or aux.f1e == 0:
        if (_g32(cb, 0xE4) != 0) or (local_28 != 0 and _g32(cb, 0xEC) != 0):
            _s32(cb, 0xE4, 0)
            if (_u32(_g32(cb, 0x120)) & 0x20000) == 0:
                if _g32(cb, 0xEC) != 0:
                    return _lab46544(table, cb, param_1)[1]
            else:
                _s32(cb, 0x120, _u32(_g32(cb, 0x120)) & 0xFFFDFFFF)
        if (_u32(_g32(cb, 0x11C)) & 4) != 0 and (_g8(cb, 0x10E) == 1):
            buf, base = _buf_base(_gptr(cb, 0x28))
            if buf[base + 5] == 0x20:
                buf[base + 5] = 0x24
            elif buf[base + 5] == 0x2B:
                buf[base + 5] = 0
            _s32(cb, 0x11C, _u32(_g32(cb, 0x11C)) & 0xFFFFFFFB)
        iVar11 = record_carriage_control_flush(cb)
        if iVar11 != 0:
            return error_semantics_dispatch(1, iVar11, iVar11, cb)
        _s32(cb, 0x90, _i32(_g32(cb, 0x90)) + 1)
        _s32(cb, 0x11C, _u32(_g32(cb, 0x11C)) & 0xFFF7FFFF)
        _s32(cb, 0x120, _u32(_g32(cb, 0x120)) & 0xFFFDFFFF)
    return _lab46544(table, cb, param_1)[1]


def _tail_ea8(table, cb, local_8, local_28, local_20, local_ac, local_a8, local_b0,
              local_14, local_18, aiStack_cc, aiStack_e8, local_50,
              dims_block, local_24, local_128, item_rec=None):
    """Native LAB_00445ea8 block.

    Returns _CONTINUE (native flow reaches `goto LAB_00445615` after
    LAB_00445f9b) or ("ret", value).
    """
    if local_8 != 0:
        if ((local_18 < 0x1C) or (0x2C < local_18)) and local_18 != 0x34:
            local_2c = 0
        else:
            local_2c = 1
            # local_c = 1 (native local_c; not observable after this tail)
        # subscript arrays were seeded once from the dims-block triples
        # at parse time (the native copy block runs on the first element
        # only; the arrays persist in the frame across the repeat loop).
        iVar7 = 0
        iVar11 = local_ac
        iVar10 = 0
        if 0 < iVar11:
            while True:
                iVar10 = _i32(iVar10 + _i32(local_50[iVar7] - aiStack_cc[iVar7])
                              * aiStack_e8[iVar7])
                iVar7 += 1
                if not (iVar7 < iVar11):
                    break
        local_20 = local_a8 + iVar10
        # native param_3 = &desc = the dims block ([ebp-0xac]):
        # {+4=bound(ndim), +0xc=triples (hi, lo, stride) per dim}
        symtab_collision_bump(0, local_50, dims_block)
        _s32(cb, 0xE4, 0)
        _s32(cb, 0x120, _u32(_g32(cb, 0x120)) | 0x20000)
        # goto LAB_00445f94
        return _tail_f94(table, cb, 0, local_128, local_14, local_18, local_20,
                         item_rec)
    # local_28 = 1; fall to LAB_00445f9b
    _tail_f9b(table)
    return _CONTINUE


def _tail_f94(table, cb, local_28, local_128, local_14, local_18, local_20,
              item_rec=None):
    """Native LAB_00445f94 (format execution tail).

    Returns _CONTINUE (native `goto LAB_00445615`, or LAB_00445f9b then
    `goto LAB_00445615`) or ("ret", value).
    """
    # Native output_edit_dispatch (0x459a20) receives &item_record
    # (EBP-0x1c), whose FIRST DWORD IS local_20: the driver advances
    # local_20 between repeated elements (local_20 += local_14), so the
    # record's data pointer must be re-synced before every emission.
    # Without this every repeat re-reads element 0 (the RAZBIWKA cosine
    # table echoed as all zeros).
    if item_rec is not None:
        item_rec[0] = (local_20 & 0xFFFFFFFF
                       if isinstance(local_20, int) else local_20)
    if local_28 != 0:
        _tail_f9b(table)
        return _CONTINUE
    # table[0x13] &= 0xf7ffffff
    table[0x13] = _u32(table[0x13]) & 0xF7FFFFFF
    # reversion-table remap (index (char)table[0x12], signed)
    idx = _i8(table[0x12])
    ent = DAT_0047B68C[idx] if 0 <= idx < len(DAT_0047B68C) else None
    if ent is not None:
        cval = ent[local_18] if isinstance(ent, (bytearray, bytes)) else 0
        iVar11 = _i8(cval)
        if iVar11 != 0:
            local_18 = iVar11
    # switch ((char)table[0x12]) — width resolution
    op = _i8(table[0x12])
    if op == 0x13:
        iVar11 = local_14
        table[0xE] = iVar11          # LAB_004461a2
    elif op in (0x14, 0x15, 0x16, 0x2E, 0x31):
        if (local_18 < 0x19) or (0x34 < local_18):
            return ("ret", error_semantics_dispatch(1, 0xC000003D, 0xC000003D, cb))
        iVar11 = local_18 * 3
        table[0xE] = _i8(DAT_0047B56D[iVar11])
        table[0x10] = _set_lo16(table[0x10], _i8(UNK_0047B56E[iVar11]))
        table[0x10] = _set_hi16(table[0x10], _i8(UNK_0047B56F[iVar11]))
    elif op == 0x17:
        if (local_18 < 0x19) or (0x34 < local_18):
            # switchD_0044600f_caseD_18:
            if (local_18 < 5) or (0x11 < local_18):
                return ("ret", error_semantics_dispatch(1, 0xC000003D, 0xC000003D, cb))
            table[0xE] = _i8(DAT_0047B4E3[local_18])
        else:
            iVar11 = local_18 * 3
            table[0xE] = _i8(DAT_0047B56D[iVar11])
            table[0x10] = _set_lo16(table[0x10], _i8(UNK_0047B56E[iVar11]))
            table[0x10] = _set_hi16(table[0x10], _i8(UNK_0047B56F[iVar11]))
    elif op == 0x18:
        # switchD_0044600f_caseD_18:
        if (local_18 < 5) or (0x11 < local_18):
            return ("ret", error_semantics_dispatch(1, 0xC000003D, 0xC000003D, cb))
        table[0xE] = _i8(DAT_0047B4E3[local_18])
    elif op == 0x19:
        if (local_18 < 5) or (0x11 < local_18):
            return ("ret", error_semantics_dispatch(1, 0xC000003D, 0xC000003D, cb))
        table[0xE] = 2
    elif op in (0x1A, 0x1B):
        cVar1 = _i8(DAT_0047B4F8[local_18])
        table[0xE] = cVar1
        if cVar1 == -1:
            iVar11 = local_14 * 3
            if local_14 * 3 < 7:
                iVar11 = 7
            table[0xE] = iVar11          # LAB_004461a2
    elif op in (0x1E, 0x1F, 0x20, 0x21, 0x2F, 0x30, 0x32, 0x33):
        if table[0xE] == 0:
            table[0x14] = _u32(table[0x14]) | 2
            iVar11 = _i8(DAT_0047B56D[local_18 * 3]) + _lo16(table[0x10])
            table[0xE] = iVar11          # LAB_004461a2
    elif op in (0x24, 0x25):              # '$', '%'
        if table[0xE] == 0:
            table[0x14] = _u32(table[0x14]) | 2
            table[0xE] = _i8(DAT_0047B4E3[local_18])
    elif op in (0x27, 0x28, 0x29, 0x2A):   # '\'', '(', ')', '*'
        if table[0xE] == 0:
            table[0x14] = _u32(table[0x14]) | 2
            iVar11 = _i8(DAT_0047B4F8[local_18])
            table[0xE] = iVar11          # LAB_004461a2
    elif op == 0x2B:                      # '+'
        sVar2 = _i16(DAT_0047B538[local_18])
        table[0xE] = sVar2
        if sVar2 == -1:
            iVar11 = local_14 * 4
            if local_14 * 4 < 0x11:
                iVar11 = 0x11
            table[0xE] = iVar11          # LAB_004461a2
    elif op in (0x2C, 0x2D):              # ',', '-'
        if table[0xE] == 0:
            table[0x14] = _u32(table[0x14]) | 2
            table[0xE] = _i16(DAT_0047B538[local_18])
    # if ((table dword 0x14 & 2) != 0)
    if (table[0x14] & 2) != 0:
        if _u32(table[0xE]) < 0x41:
            sp_buf, sp_off, local_34 = local_128, 0, 0
        else:
            out10 = [None]
            iVar7 = heap_block_allocate(table[0xE], 0, out10)
            if iVar7 != 0:
                return ("ret", error_semantics_dispatch(1, iVar7, iVar7, cb))
            sp_buf, sp_off = _buf_base(out10[0])
            local_34 = out10[0]
        uVar6 = _u32(table[0xE]) >> 2
        while uVar6 != 0:
            uVar6 -= 1
            sp_buf[sp_off:sp_off + 4] = b"\x20\x20\x20\x20"   # blank field
            sp_off += 4
        for _ in range(_u32(table[0xE]) & 3):
            sp_buf[sp_off:sp_off + 1] = b"\x20"
            sp_off += 1
        iVar7 = output_edit_dispatch(item_rec if item_rec is not None else local_20,
                                     table, sp_buf)
        if iVar7 != 0:
            if iVar7 != -0x7FFFFFC1:
                return ("ret", error_semantics_dispatch(1, iVar7, iVar7, cb))
            if (_u32(_g32(cb, 0x11C)) & 0x100000) == 0:
                table[4] = -0x7FFFFFC1
        iVar11 = table[0xE]
        while iVar11 != 0 and sp_buf[sp_off] == 0x20:
            sp_off += 1
            iVar11 = table[0xE] - 1
            table[0xE] = iVar11
    else:
        sp_buf = sp_off = local_34 = None
    # 0x4461e9-0x44621f: buffer grow check (native CMP/JBE on the 32-bit
    # cursor dwords is UNSIGNED: grow only when (width + cb+0x2c) exceeds
    # cb+0x34 in unsigned pointer order)
    uVar6 = _u32(table[0xE])
    if _u32(_ptr_off(_gptr(cb, 0x34))) < _u32(uVar6 + _ptr_off(_gptr(cb, 0x2C))):
        if _i32(uVar6) < 0x201:
            uVar6 = 0x200
        uVar12 = _u32(_g32(cb, 0xB0)) >> 3
        if _i32(uVar6) < _i32(uVar12):
            uVar6 = uVar12
        iVar11 = unit_buffer_grow(cb, uVar6)
        if iVar11 != 0:
            # LAB_00446491:
            return ("ret", error_semantics_dispatch(1, 0xC0000042, 0xC0000042, cb))
    if (table[0x14] & 2) == 0:
        iVar7 = output_edit_dispatch(item_rec if item_rec is not None else local_20,
                                     table, _gptr(cb, 0x2C))
        if iVar7 != 0:
            if iVar7 != -0x7FFFFFC1:
                return ("ret", error_semantics_dispatch(1, iVar7, iVar7, cb))
            if (_u32(_g32(cb, 0x11C)) & 0x100000) == 0:
                table[4] = -0x7FFFFFC1
        _sptr(cb, 0x2C, _ptr_add(_gptr(cb, 0x2C), table[0xE]))
    else:
        iVar11 = table[0xE]
        while iVar11 != 0:
            wbuf, woff = _buf_base(_gptr(cb, 0x2C))
            wbuf[woff] = sp_buf[sp_off]
            _sptr(cb, 0x2C, ("PTR", wbuf, woff + 1))
            sp_off += 1
            iVar11 = table[0xE] - 1
            table[0xE] = iVar11
        table[0x14] = _u32(table[0x14]) & 0xFFFFFFFD
        if local_34 is not None and local_34 != 0:
            free_notify_callback(local_34)
    # high-water update (native CMP/JA unsigned)
    hw = _gptr(cb, 0x2C)
    if _gptr(cb, 0x3C) is not None and _u32(_ptr_off(_gptr(cb, 0x2C))) <= _u32(_ptr_off(_gptr(cb, 0x3C))):
        hw = _gptr(cb, 0x3C)
    _sptr(cb, 0x3C, hw)
    return _CONTINUE              # goto LAB_00445615


# Backward-compatible native alias (FUN_004018c8/FUN_00404db8 and this
# batch's column_block_pack_dedup import FUN_004455e0).
FUN_004455e0 = write_record_value
