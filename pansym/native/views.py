"""views — arena views and the ("PTR", backing, off) cursor
convention (deep-refactor step 8, docs/refactor/ARCHITECTURE.md
section 4).

Moved from the flat ``port_sync/descriptor_bridge.py`` (the
descriptor bridging below, verbatim) plus the ``_ArenaView``
class extracted from ``FUN_0044adf0.py`` (verbatim; that module
keeps a re-import alias).  The flat module
``descriptor_bridge.py`` is now a module-alias transition shim
resolving to this module object.

Contract (ARCHITECTURE.md section 4, native/views.py): cursor
tuples are immutable; identity matters (they are cached in unit
control blocks, cb.ptrs[0x28] — cycles 31/40).  The two repair
points for the cycle-31 defect class and the rationale for the
in-place heap fix are documented in native/heap.py.

--- original descriptor_bridge docstring (verbatim) ---

descriptor_bridge — object-model <-> raw-mem bridging for the
descriptor_item_parse / descriptor_item_classify_forward family
(RUNNABLE-stage integration seam).

The polished callees speak the raw-mem model: every parameter is the
native ADDRESS OF A DWORD CELL, read/written through `mem`.  For the
cursor params the cell holds the char* cursor (the callee dereferences
it and stores the advanced pointer back); for the output params the cell
receives a dword result.  The polished callers (write_record_value et
al.) hold object-model values: _Cur-style cursors (.buf/.off), _Ref
address markers, ints, and one-element output lists.

bridge_descriptor_cells() stages those objects into an image-backed
arena, invokes the raw callee, and propagates the in-place mutations
back (cursor offsets advanced by the callee, output cell values).
"""

from __future__ import annotations


def _is_cur(v) -> bool:
    return (hasattr(v, "buf") and hasattr(v, "off")
            and not isinstance(v, (int, list, tuple, dict)))


def _record_obj(v):
    """native &value-slot: a _Q-style 8-byte slot ({lo,hi} dwords) whose
    dwords form the desc stream for list-directed READ value items
    (evidence: panel 0x40238a-0x4023b1 passes &[EBP-0x38], the 8-byte
    slot holding &DAT_026c5dcx, as FUN_004495b0 param_3; the parse reads
    the data pointer as dword at the desc cursor, i.e. the slot's lo
    dword).  Accepts the bare slot or a [slot, 0] cursor cell."""
    if hasattr(v, "lo") and hasattr(v, "hi"):
        return v
    if (isinstance(v, (list, tuple)) and len(v) == 2
            and hasattr(v[0], "lo") and hasattr(v[0], "hi")):
        return v[0]
    return None


# VERIFY FIX: monotonic sequence giving every scalar float token staged
# by stage_cursor its own 256-byte slot at 0x30000000+n*0x100 (see the
# bare-float / _F64 branches in stage_cursor).  The previous
# 0x25100000 + slot*0x100000 base repeated across bridged calls, so
# deferred engine reads picked up unrelated later tokens' bytes.
_FLOAT_STAGE_SEQ = [0]

# VERIFY FIX (header value leak): monotonic sequence giving every bridged
# call its OWN descriptor-stream base.  The previous fixed per-slot base
# (0x25100000 + slot*0x100000) was shared by every call, and tag-1 items
# resolve item_rec[0] = the cursor position itself, so all tokens of all
# calls aliased one address; a deferred record-flush read then picked up
# whichever token was staged last (every FUN_004223f8 header field printed
# the last max_residual).  Native hands each call its own stack slot.
_STREAM_SEQ = [0]


def bridge_descriptor_cells(raw_fn, cursor, desc_cursor, item_rec, dims,
                            extra=(), arena=None):
    """Call raw_fn(cursor_cell, desc_cell, item_rec_cell, dims_cell,
    *extra, mem) with caller objects staged into an image-backed arena.

    cursor/desc_cursor: _Cur-style (.buf/.off), _Ref-like (.addr int),
    int address, or None.
    item_rec/dims: one-element lists receiving dword results.
    Returns raw_fn's return value.
    """
    from pansym.native.arena import image_arena
    if arena is None:
        arena = image_arena()

    _STREAM_SEQ[0] = (_STREAM_SEQ[0] + 1) & 0x3FF
    ubase = (0x40000000 + _STREAM_SEQ[0] * 0x80000) & 0xFFFFFFFF

    cursor_cells = []   # (cell_addr, staged_base, cur)
    out_cells = []      # (cell_addr, out_list)

    def _stage_elem(v, base: int, i: int, slot: int):
        """Stage one stream element at base+i*4; returns its dword, or None
        when the bytes were written inline (REAL*8 records)."""
        if isinstance(v, int):
            return v & 0xFFFFFFFF
        if isinstance(v, float):
            # VERIFY FIX (header value leak): a float record must be INLINE
            # at the stream position — tag-1 items resolve item_rec[0] = the
            # cursor itself (native &local_6c holds the double inline), so
            # staging a pointer dword made the engine read the pointer bytes
            # as the double (and the deferred flush read whatever token last
            # overwrote the shared stream base).  8 bytes are written at
            # base+i*4 (clobbering the next grid dword, matching the native
            # contiguous-record layout).
            import struct as _st
            for k, b in enumerate(_st.pack("<d", v)):
                arena[(base + i * 4 + k) & 0xFFFFFFFF] = b
            from pansym import trace as _trace_mod
            _bp = _trace_mod.path("PANSYM_TRACE_BRIDGE")
            if _bp:
                with open(_bp, "a") as _f:
                    _f.write("  stage_float_inline %r -> %#x\n" % (v, base + i * 4))
            return None
        return _stage_dword(arena, v, 64 + slot, i)

    def stage_cursor(value, slot: int) -> int:
        cell = (0x25000000 + slot * 0x100) & 0xFFFFFFFF
        # unwrap a one-element cell wrapper around a _Ptr LEA token
        # (the wseq/rseq drivers pass [param] as the &cell convention).
        if (isinstance(value, (list, tuple)) and len(value) == 1
                and hasattr(value[0], "slot")
                and isinstance(getattr(value[0], "slot", None), (int, list))):
            value = value[0]
        # _Ptr-style LEA wrapper: .slot is the referent of the native
        # address-of.  An int slot stages the pointer VALUE itself (e.g.
        # &0x47a844 passed as the wseq format-cursor cell: the cell content
        # IS 0x47a844 and the descriptor bytes are the cell's own image
        # bytes, served by the arena).  A list slot stages the list's
        # dwords contiguously as the block the cell points at (native
        # &block[0] descriptor streams, e.g. the wseq iolist block).
        _slot = getattr(value, "slot", None)
        if isinstance(_slot, int):
            ptr = _slot & 0xFFFFFFFF
            cursor_cells.append((cell, ("CELLWRITE", _slot & 0xFFFFFFFF),
                                 value))
        elif isinstance(_slot, list):
            base = (ubase + slot * 0x40000) & 0xFFFFFFFF
            for i, v in enumerate(_slot):
                w = _stage_elem(v, base, i, slot)
                if w is not None:
                    for k in range(4):
                        arena[(base + i * 4 + k) & 0xFFFFFFFF] = (w >> (8 * k)) & 0xFF
            ptr = base
            cursor_cells.append((cell, base, _slot))
        elif value is None:
            ptr = 0
        elif _is_cur(value):
            try:
                data = bytes(value.buf[value.off:]) + b"\x00"
            except (TypeError, IndexError, KeyError):
                data = b"\x00"
            base = (ubase + slot * 0x40000) & 0xFFFFFFFF
            for k, b in enumerate(data):
                arena[(base + k) & 0xFFFFFFFF] = b
            ptr = base
            cursor_cells.append((cell, base, value))
        elif (isinstance(value, list) and len(value) == 1
                and (_is_cur(value[0])
                     or (hasattr(value[0], "addr")
                         and isinstance(getattr(value[0], "addr"), int))
                     or (isinstance(value[0], list) and len(value[0]) == 2
                         and isinstance(value[0][0], list)))):
            # one-element cursor CELL (native &param): stage the inner
            # cursor and point the cell at it; the callee's advance maps
            # back onto the inner cursor.
            inner = value[0]
            if isinstance(inner, list):
                buf, idx = inner[0], int(inner[1])
                data = bytes((b if isinstance(b, int) else ord(b)) & 0xFF
                             for b in buf[idx:]) + bytes([0])
                base2 = (ubase + slot * 0x40000) & 0xFFFFFFFF
                for k, b in enumerate(data):
                    arena[(base2 + k) & 0xFFFFFFFF] = b
                ptr = base2
                cursor_cells.append((cell, base2, inner, "chars"))
            elif _is_cur(inner):
                try:
                    data = bytes(inner.buf[inner.off:]) + bytes([0])
                except (TypeError, IndexError, KeyError):
                    data = bytes([0])
                base2 = (ubase + slot * 0x40000) & 0xFFFFFFFF
                for k, b in enumerate(data):
                    arena[(base2 + k) & 0xFFFFFFFF] = b
                ptr = base2
                cursor_cells.append((cell, base2, inner))
            else:
                ptr = getattr(inner, "addr", 0) & 0xFFFFFFFF
                cursor_cells.append((cell, None, inner))
        elif (isinstance(value, list) and len(value) == 1
                and _record_obj(value[0]) is not None):
            # native &value-slot (see _record_obj): stage the slot's two
            # dwords [lo, hi] as the desc record; the callee's advance of
            # the desc cursor cell consumes record dwords.
            rec = _record_obj(value[0])
            base = (ubase + slot * 0x40000) & 0xFFFFFFFF
            for i, w in enumerate((rec.lo & 0xFFFFFFFF,
                                   rec.hi & 0xFFFFFFFF)):
                for k in range(4):
                    arena[(base + i * 4 + k) & 0xFFFFFFFF] = (w >> (8 * k)) & 0xFF
            ptr = base
            cursor_cells.append((cell, base, rec, "record"))
        elif (isinstance(value, list) and len(value) == 1
                and isinstance(value[0], list) and len(value[0]) == 1
                and isinstance(value[0][0], list)
                and all(isinstance(x, int) for x in value[0][0])):
            # doubly-wrapped dword-block cell (STM p3c=[fmt_value]
            # with fmt_value=[dope]): stage the inner block so the
            # cell addresses the descriptor dwords directly.
            inner2 = value[0][0]
            cell = (0x25000000 + slot * 0x100) & 0xFFFFFFFF
            base = (ubase + slot * 0x40000) & 0xFFFFFFFF
            for i2, v2 in enumerate(inner2):
                w2 = v2 & 0xFFFFFFFF if isinstance(v2, int) else 0
                for k in range(4):
                    arena[(base + i2 * 4 + k) & 0xFFFFFFFF] = (w2 >> (8 * k)) & 0xFF
            ptr = base
            cursor_cells.append((cell, base, None, "static"))
        elif (isinstance(value, list) and len(value) == 1
                and isinstance(value[0], list)
                and not _is_cur(value[0])
                and _record_obj(value[0]) is None
                and not (len(value[0]) == 2
                         and isinstance(value[0][0], list))):
            # native &iolist: a one-element wrapper around a multi-dword
            # descriptor list; stage the INNER list's dwords as the desc
            # stream.  Native passes the slot by value, so the callee's
            # advance is not written back (kind "static").
            inner = value[0]
            base = (ubase + slot * 0x40000) & 0xFFFFFFFF
            strbase = (0x26100000 + slot * 0x100000) & 0xFFFFFFFF
            for i, v in enumerate(inner):
                if isinstance(v, int):
                    w = v & 0xFFFFFFFF
                elif isinstance(v, str):
                    data = v.encode("ascii", "replace") + b"\x00"
                    sb = (strbase + i * 0x1000) & 0xFFFFFFFF
                    for k, b in enumerate(data):
                        arena[(sb + k) & 0xFFFFFFFF] = b
                    w = sb
                elif isinstance(v, (bytearray, bytes)):
                    data = bytes(v) + b"\x00"
                    sb = (strbase + i * 0x1000) & 0xFFFFFFFF
                    for k, b in enumerate(data):
                        arena[(sb + k) & 0xFFFFFFFF] = b
                    w = sb
                else:
                    w = _stage_elem(v, base, i, slot)
                if w is not None:
                    for k in range(4):
                        arena[(base + i * 4 + k) & 0xFFFFFFFF] = (w >> (8 * k)) & 0xFF
            ptr = base
            cursor_cells.append((cell, base, None, "static"))
        elif isinstance(value, list):
            # iolist-style dword cursor: each element becomes a dword
            # (ints verbatim; str/bytes staged in a side region with their
            # staged address as the dword).  The callee advances the cursor
            # cell; the advance is written back as consumed front elements.
            base = (ubase + slot * 0x40000) & 0xFFFFFFFF
            strbase = (0x26100000 + slot * 0x100000) & 0xFFFFFFFF
            for i, v in enumerate(value):
                if (isinstance(v, list) and len(v) == 2
                        and isinstance(v[0], list)):
                    # [buffer, index] char-cursor cell: stage the remaining
                    # bytes; the callee's cell advance maps back onto the
                    # index (chars consumed).
                    buf, idx = v[0], int(v[1])
                    data = bytes((b if isinstance(b, int) else ord(b)) & 0xFF
                                 for b in buf[idx:]) + bytes([0])
                    sb = (strbase + i * 0x1000) & 0xFFFFFFFF
                    for k, b in enumerate(data):
                        arena[(sb + k) & 0xFFFFFFFF] = b
                    w = sb
                    slot_cell = (base + i * 4) & 0xFFFFFFFF
                    cursor_cells.append((slot_cell, sb, v, "chars"))
                elif isinstance(v, int):
                    w = v & 0xFFFFFFFF
                elif isinstance(v, str):
                    data = v.encode("ascii", "replace") + b"\x00"
                    sb = (strbase + i * 0x1000) & 0xFFFFFFFF
                    for k, b in enumerate(data):
                        arena[(sb + k) & 0xFFFFFFFF] = b
                    w = sb
                elif isinstance(v, (bytearray, bytes)):
                    data = bytes(v) + b"\x00"
                    sb = (strbase + i * 0x1000) & 0xFFFFFFFF
                    for k, b in enumerate(data):
                        arena[(sb + k) & 0xFFFFFFFF] = b
                    w = sb
                else:
                    w = _stage_elem(v, base, i, slot)
                if w is not None:
                    for k in range(4):
                        arena[(base + i * 4 + k) & 0xFFFFFFFF] = (w >> (8 * k)) & 0xFF
            ptr = base
            cursor_cells.append((cell, base, value))
        elif all(hasattr(value, a) for a in ("f_58", "ptr", "f_50", "f_4c", "tag")):
            # VERIFY iteration-25: 5-dword I/O descriptor {1, ptr, 1, count,
            # 8} (FUN_004223f8 strip block, _Io5 class).  Previously fell
            # through every branch to ptr = 0, so the strip descriptor
            # staged as a null pointer: descriptor_item_parse read zeros,
            # the report solution section printed a single 0.000000, and
            # the record chain terminated.  Stage the 5 dwords; the callee
            # advances the desc cursor past consumed dwords, so re-staging
            # must skip them (mirrors the kind "record" write-back).
            adv = getattr(value, "_adv", 0)
            dwords = ([value.f_58 & 0xFFFFFFFF, value.ptr & 0xFFFFFFFF,
                       value.f_50 & 0xFFFFFFFF, value.f_4c & 0xFFFFFFFF,
                       value.tag & 0xFFFFFFFF][adv:] + [0] * 8)[:8]
            base = (ubase + slot * 0x40000) & 0xFFFFFFFF
            for i, w in enumerate(dwords):
                for k in range(4):
                    arena[(base + i * 4 + k) & 0xFFFFFFFF] = (w >> (8 * k)) & 0xFF
            ptr = base
            cursor_cells.append((cell, base, value, "io5"))
        else:
            addr = getattr(value, "addr", None)
            if isinstance(addr, int):
                ptr = addr & 0xFFFFFFFF   # image bytes served by the arena
                cursor_cells.append((cell, None, value))
            elif isinstance(value, int):
                ptr = value & 0xFFFFFFFF
                cursor_cells.append((cell, None, value))
            elif isinstance(value, float):
                # bare numeric value item (e.g. FUN_00427070 debug report 2
                # passes network_geometry[k + f] raw floats as the value
                # token): stage the IEEE-754 double so the descriptor's
                # data pointer reads real bytes (previously fell through
                # to ptr = 0 and the field printed as 0.000).
                # VERIFY FIX: the base must be UNIQUE per staged token —
                # 0x25100000 + slot*0x100000 repeats for every token of
                # every bridged call with the same arg slot, so a token
                # whose value the engine reads LATER (deferred/record-
                # buffered formats) saw the bytes of an unrelated later
                # token (intermittent 0.000 / -0.000 fields in the
                # KOORDINATI report).  Unique addresses in the unused
                # 0x30000000 synthetic region keep every token's bytes
                # intact for the lifetime of the arena.
                import struct as _st
                _FLOAT_STAGE_SEQ[0] = (_FLOAT_STAGE_SEQ[0] + 1) & 0x3FFFF
                base = (0x30000000 + _FLOAT_STAGE_SEQ[0] * 0x100) & 0xFFFFFFFF
                for k, b in enumerate(_st.pack("<d", value)):
                    arena[(base + k) & 0xFFFFFFFF] = b
                ptr = base
                cursor_cells.append((cell, None, value, "slot"))
            elif hasattr(value, "lo") and hasattr(value, "hi"):
                # native stack slot holding a value INLINE (the by-value
                # slot convention: the descriptor's data pointer is the
                # slot address itself, so the engine reads the value from
                # the staged slot bytes).  Covers _Pair8/_Q-style slots.
                base = (ubase + slot * 0x40000) & 0xFFFFFFFF
                for i, w in enumerate((value.lo & 0xFFFFFFFF,
                                       value.hi & 0xFFFFFFFF)):
                    for k in range(4):
                        arena[(base + i * 4 + k) & 0xFFFFFFFF] = (w >> (8 * k)) & 0xFF
                ptr = base
                cursor_cells.append((cell, None, value, "slot"))
            elif hasattr(value, "value") and isinstance(value.value, float):
                import struct as _st
                # VERIFY FIX: unique per-token staging (same collision as
                # the bare-float branch above).
                _FLOAT_STAGE_SEQ[0] = (_FLOAT_STAGE_SEQ[0] + 1) & 0x3FFFF
                base = (0x30000000 + _FLOAT_STAGE_SEQ[0] * 0x100) & 0xFFFFFFFF
                for k, b in enumerate(_st.pack("<d", value.value)):
                    arena[(base + k) & 0xFFFFFFFF] = b
                ptr = base
                cursor_cells.append((cell, None, value, "slot"))
            elif hasattr(value, "value") and isinstance(value.value, int):
                base = (ubase + slot * 0x40000) & 0xFFFFFFFF
                w = value.value & 0xFFFFFFFF
                for k in range(4):
                    arena[(base + k) & 0xFFFFFFFF] = (w >> (8 * k)) & 0xFF
                ptr = base
                cursor_cells.append((cell, None, value, "slot"))
            else:
                ptr = 0
        for k in range(4):
            arena[(cell + k) & 0xFFFFFFFF] = (ptr >> (8 * k)) & 0xFF
        return cell

    def stage_out(value, slot: int):
        # NOTE: out cells live above the cursor cells (0x250000xx) — the
        # previous 0x250001xx base collided with the desc cursor cell.
        if value is None:
            return None             # omitted from the raw call
        cell = (0x25000400 + slot * 0x100) & 0xFFFFFFFF
        if isinstance(value, list) and value:
            out_cells.append((cell, value))
            for i in range(len(value)):
                v = value[i] & 0xFFFFFFFF if isinstance(value[i], int) else 0
                for k in range(4):
                    arena[(cell + i * 4 + k) & 0xFFFFFFFF] = (v >> (8 * k)) & 0xFF
        return cell

    cursor_cell = stage_cursor(cursor, 0)
    desc_cell = stage_cursor(desc_cursor, 1)
    item_cell = stage_out(item_rec, 0)
    dims_cell = stage_out(dims, 1)

    from pansym import trace as _trace_mod
    _trace = _trace_mod.path("PANSYM_TRACE_BRIDGE")
    if _trace:
        with open(_trace, "a") as _f:
            _f.write("bridge raw_fn=%s cursor=%r desc=%r item_rec=%r dims=%r\n"
                     % (getattr(raw_fn, "__name__", raw_fn), cursor,
                        desc_cursor, item_rec, dims))
            _f.write("  cells: cursor=%#x desc=%#x item=%r dims=%r\n"
                     % (cursor_cell, desc_cell, item_cell, dims_cell))

    call_args = [cursor_cell, desc_cell, item_cell, dims_cell]
    while call_args and call_args[-1] is None:
        call_args.pop()
    try:
        return raw_fn(*call_args, *extra, arena)
    finally:
        def r32(a):
            v = 0
            for k in range(4):
                v |= (arena.get((a + k) & 0xFFFFFFFF, 0) & 0xFF) << (8 * k)
            return v
        for entry in cursor_cells:
            cell, base, cur = entry[0], entry[1], entry[2]
            kind = entry[3] if len(entry) > 3 else None
            newptr = r32(cell)
            if isinstance(base, tuple) and base[0] == "CELLWRITE":
                # native &cell whose only model is the _Ptr wrapper itself:
                # the callee advanced the cursor cell (e.g. cursor += 2 per
                # parsed item); mirror the advanced pointer into the
                # wrapper's slot so the next parse in the same driver loop
                # continues the descriptor stream.
                cur.slot = newptr & 0xFFFFFFFF
                continue
            if base is None:
                # _Ref / raw-int cursor: the callee advanced the pointer
                # cell itself; mirror the advanced pointer back.
                if hasattr(cur, "addr"):
                    cur.addr = newptr & 0xFFFFFFFF
                continue
            delta = (newptr - base) & 0xFFFFFFFF
            if kind == "static":
                # native &slot passed by value: no write-back.
                continue
            if kind == "io5":
                # desc cursor consumed delta//4 dwords: remember the
                # skip count so a re-stage presents the remaining record.
                if 0 < delta < 0x10000000:
                    try:
                        cur._adv = delta // 4
                    except AttributeError:
                        pass
                continue
            if kind == "record":
                # desc cursor consumed `delta//4` record dwords: the native
                # &slot pointer advanced, so the remaining record (slot
                # dwords shifted left) is what a subsequent parse sees.
                if 0 < delta < 0x10000000:
                    nd = delta // 4
                    dwords = ([cur.lo & 0xFFFFFFFF, cur.hi & 0xFFFFFFFF]
                              [nd:] + [0, 0])[:2]
                    for _attr, _w in (("lo", dwords[0]), ("hi", dwords[1])):
                        setattr(cur, _attr,
                                _w - 0x100000000 if _w & 0x80000000 else _w)
                continue
            if kind == "chars":
                # chars consumed: advance the [buffer, index] cell index
                if delta < 0x10000000:
                    cur[1] = int(cur[1]) + delta
            elif isinstance(cur, list):
                # dword-cursor advance: drop the consumed front dwords
                nd = delta // 4
                if 0 < nd <= len(cur):
                    del cur[:nd]
            elif delta < 0x10000000:        # sane advance, not garbage
                cur.off = int(cur.off) + delta
        for cell, out in out_cells:
            for i in range(len(out)):
                out[i] = r32(cell + i * 4)
        if _trace:
            with open(_trace, "a") as _f:
                _f.write("  out: item_rec=%r dims0=%r\n"
                         % (item_rec, dims[0] if isinstance(dims, list) and dims else None))


def stage_value(arena, value, slot: int):
    """Stage one object-model value into the arena; returns the native
    address/int to hand to a raw-mem callee.  Lists become dword blocks
    (mutations written back by unstage_value); _Cur-style cursors become
    staged buffers whose pointer cell lives at a per-slot cell address
    (see bridge_raw_call)."""
    if isinstance(value, list):
        base = (0x27000000 + slot * 0x10000) & 0xFFFFFFFF
        for i, v in enumerate(value):
            w = _stage_dword(arena, v, slot, i)
            for k in range(4):
                arena[(base + i * 4 + k) & 0xFFFFFFFF] = (w >> (8 * k)) & 0xFF
        return base
    if _is_cur(value):
        data = b""
        try:
            data = bytes(value.buf[value.off:]) + b"\x00"
        except (TypeError, IndexError, KeyError):
            pass
        base = (0x28000000 + slot * 0x100000) & 0xFFFFFFFF
        for k, b in enumerate(data):
            arena[(base + k) & 0xFFFFFFFF] = b
        cell = (0x27008000 + slot * 0x100) & 0xFFFFFFFF
        for k in range(4):
            arena[(cell + k) & 0xFFFFFFFF] = (base >> (8 * k)) & 0xFF
        return cell          # address of the pointer cell (native &cursor)
    if (isinstance(value, tuple) and len(value) >= 3
            and hasattr(value[1], "base") and hasattr(value[1], "arena")
            and value[1].arena is arena):
        # ("PTR", _ArenaView, off) over the SAME image arena the raw
        # callee reads: hand over the absolute address directly
        # (writes land in the shared arena; no copy-back needed).
        return (int(value[1].base) + int(value[2])) & 0xFFFFFFFF
    if (isinstance(value, tuple) and len(value) >= 3
            and isinstance(value[1], (bytearray, bytes))):
        # ("PTR", backing, off) cursor passed as a direct char*: stage
        # the remaining bytes and hand over the staged base address.
        backing, off = value[1], int(value[2])
        data = bytes(backing[off:]) + b"\x00"
        base = (0x28000000 + slot * 0x100000) & 0xFFFFFFFF
        for k, b in enumerate(data):
            arena[(base + k) & 0xFFFFFFFF] = b
        return base
    if isinstance(value, (bytearray, bytes)):
        # raw output/scratch buffer (e.g. _tail_f94's sp_buf): stage the
        # bytes; unstage_value copies the callee's bytes back.
        base = (0x28000000 + slot * 0x100000) & 0xFFFFFFFF
        for k, b in enumerate(bytes(value) + b"\x00"):
            arena[(base + k) & 0xFFFFFFFF] = b
        return base
    if (isinstance(value, tuple) and len(value) >= 2
            and isinstance(value[0], (bytearray, bytes))):
        # (backing, off) pair (heap-arena scratch base from _buf_base)
        backing, off = value[0], int(value[1])
        base = (0x28000000 + slot * 0x100000) & 0xFFFFFFFF
        for k, b in enumerate(bytes(backing[off:]) + b"\x00"):
            arena[(base + k) & 0xFFFFFFFF] = b
        return base
    addr = getattr(value, "addr", None)
    if isinstance(addr, int):
        return addr & 0xFFFFFFFF
    if isinstance(value, int):
        return value & 0xFFFFFFFF
    return 0


def _stage_dword(arena, v, slot: int, idx: int) -> int:
    """Stage one list element as a dword; returns the dword value."""
    if isinstance(v, int):
        return v & 0xFFFFFFFF
    if isinstance(v, float):
        # VERIFY FIX (header value leak): a float inside a staged list
        # (e.g. FUN_004223f8 debug-block l6c=[mach_number.value]) must
        # get its own value bytes at a UNIQUE address — the previous
        # fallthrough staged dword 0, and giving it the repeated
        # per-slot base made deferred engine reads pick up unrelated
        # later tokens (every header field printed the last
        # max_residual).  Same unique-sequence convention as the
        # bare-float branch in stage_cursor.
        import struct as _st
        _FLOAT_STAGE_SEQ[0] = (_FLOAT_STAGE_SEQ[0] + 1) & 0x3FFFF
        base = (0x30000000 + _FLOAT_STAGE_SEQ[0] * 0x100) & 0xFFFFFFFF
        for k, b in enumerate(_st.pack("<d", v)):
            arena[(base + k) & 0xFFFFFFFF] = b
        from pansym import trace as _trace_mod
        _bp = _trace_mod.path("PANSYM_TRACE_BRIDGE")
        if _bp:
            with open(_bp, "a") as _f:
                _f.write("  stage_float %r -> %#x\n" % (v, base))
        return base
    if isinstance(v, str):
        data = v.encode("ascii", "replace") + b"\x00"
        sb = (0x2A000000 + slot * 0x100000 + idx * 0x1000) & 0xFFFFFFFF
        for k, b in enumerate(data):
            arena[(sb + k) & 0xFFFFFFFF] = b
        return sb
    if isinstance(v, (bytearray, bytes)):
        data = bytes(v) + b"\x00"
        sb = (0x2A000000 + slot * 0x100000 + idx * 0x1000) & 0xFFFFFFFF
        for k, b in enumerate(data):
            arena[(sb + k) & 0xFFFFFFFF] = b
        return sb
    if hasattr(v, "get32") and hasattr(v, "buf"):
        # unit control block object: materialise its image at the shared
        # synthetic cb base so raw callees can dereference it.
        from pansym.runtime.forrtl.unit_control_block_acquire import _CB_RAW_BASE
        for j, bb in enumerate(bytes(v.buf)):
            arena[(_CB_RAW_BASE + j) & 0xFFFFFFFF] = bb
        return _CB_RAW_BASE & 0xFFFFFFFF
    addr = getattr(v, "addr", None)
    if isinstance(addr, int):
        return addr & 0xFFFFFFFF
    return 0


def unstage_value(arena, value, staged, slot: int) -> None:
    """Write arena mutations back into the object-model value."""
    if isinstance(value, list):
        base = (0x27000000 + slot * 0x10000) & 0xFFFFFFFF
        for i in range(len(value)):
            if not isinstance(value[i], int):
                continue          # object references stay objects
            w = 0
            for k in range(4):
                w |= (arena.get((base + i * 4 + k) & 0xFFFFFFFF, 0) & 0xFF) << (8 * k)
            value[i] = w
    elif _is_cur(value):
        base = (0x28000000 + slot * 0x100000) & 0xFFFFFFFF
        cell = (0x27008000 + slot * 0x100) & 0xFFFFFFFF
        newptr = 0
        for k in range(4):
            newptr |= (arena.get((cell + k) & 0xFFFFFFFF, 0) & 0xFF) << (8 * k)
        delta = (newptr - base) & 0xFFFFFFFF
        if delta < 0x10000000:
            value.off = int(value.off) + delta
    elif (isinstance(value, tuple) and len(value) >= 3
            and isinstance(value[1], (bytearray, bytes))):
        # write the callee's output bytes back into the backing buffer
        backing, off = value[1], int(value[2])
        base = (0x28000000 + slot * 0x100000) & 0xFFFFFFFF
        n = min(len(backing) - off, 0x10000)
        for k in range(max(0, n)):
            backing[off + k] = arena.get((base + k) & 0xFFFFFFFF, 0) & 0xFF

    elif isinstance(value, bytearray):
        base = (0x28000000 + slot * 0x100000) & 0xFFFFFFFF
        n = min(len(value), 0x10000)
        for k in range(n):
            value[k] = arena.get((base + k) & 0xFFFFFFFF, 0) & 0xFF

    elif (isinstance(value, tuple) and len(value) >= 2
            and isinstance(value[0], bytearray)):
        backing, off = value[0], int(value[1])
        base = (0x28000000 + slot * 0x100000) & 0xFFFFFFFF
        n = min(len(backing) - off, 0x10000)
        for k in range(max(0, n)):
            backing[off + k] = arena.get((base + k) & 0xFFFFFFFF, 0) & 0xFF


def bridge_raw_call(raw_fn, args, arena=None):
    """Generic object->raw bridge: stage every arg, append the arena as
    `mem`, call, then propagate mutations back.  Returns the result."""
    from pansym.native.arena import image_arena
    if arena is None:
        arena = image_arena()
    staged = [stage_value(arena, a, i) for i, a in enumerate(args)]
    try:
        return raw_fn(*staged, arena)
    finally:
        for i, a in enumerate(args):
            unstage_value(arena, a, staged[i], i)


class _ArenaView:
    """Bytearray-like window over a sparse byte-addressed arena dict.

    Backs the ("PTR", buf, off) cursor model for blocks that live in the
    driver's raw-mem arena (record buffer at cb+0x28/+0x30): reads of
    untouched addresses return 0 (lazy-commit / BSS convention)."""

    def __init__(self, arena: dict, base: int, size: int = 0x100000):
        self.arena = arena
        self.base = base
        self.size = size

    def __getitem__(self, i):
        if isinstance(i, slice):
            return bytes(self.arena.get(self.base + k, 0)
                         for k in range(*i.indices(self.size)))
        if i < 0:
            i += self.size
        return self.arena.get(self.base + i, 0)

    def __setitem__(self, i, v) -> None:
        if isinstance(i, slice):
            start = i.start or 0
            if start < 0:
                start += self.size
            for k, b in enumerate(bytes(v)):
                self.arena[(self.base + start + k) & 0xFFFFFFFF] = b & 0xFF
            return
        if i < 0:
            i += self.size
        self.arena[(self.base + i) & 0xFFFFFFFF] = v & 0xFF

    def __len__(self) -> int:
        return self.size
