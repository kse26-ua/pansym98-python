"""implied_do_transfer_driver (FUN_0044f9d0) — FORRTL implied-DO /
data-transfer driver (descriptor decode loop + record transfer).

Native address range: 0x44f9d0 .. 0x45021f (exclusive end), 2127 addresses,
168 basic blocks (Ghidra 12.2).
Native signature:  int FUN_0044f9d0(int param_1, char *param_2,
                   undefined1 param_3)   [cdecl]
Frame:            PUSH EBP; MOV EBP,ESP; SUB ESP,0x108.
Globals touched:   none (param_1[1] (native *(param_1 + 4)) holds the cb
                   pointer and is cleared on the local_54 success tail).
Calls:             FUN_0045b8c0, FUN_00456760, FUN_00456790,
                   unformatted_block_record_read, FUN_0045d200, FUN_0045bd50,
                   FUN_0045b910, FUN_00459210, FUN_00459540.
Callers:           0x44f4c0 (data_transfer_mode_entry).

Translation notes:
- Implied-DO / data-transfer driver: do {} while(true) with local_8 as the
  repetition counter.  local_8 < 2 decodes one descriptor with
  FUN_00459540(p2, p3, c30, st) (majority 4-arg cell-list convention; the
  on-disk FUN_00459540 module exposes a 5-arg mem-based signature --
  integration discrepancy, UNRESOLVED); otherwise the current local_30 /
  local_c pair advances by local_24 (c30[3], the item size/dim count) with
  the local_10/local_50 whole-set special handling for item codes 7/8.
  Every iteration runs the cb[0x11c] & 0x800000 record-advance tail
  (FUN_0045d200 + case-3 short-pair check 1/3 -> advance +2) and the
  local_54 / local_58 consumers.
- c30 (native &local_30) is FUN_00459540's 4-dword record: c30[0] =
  local_30 (data pointer), c30[1] = local_2c (byte count), c30[2] =
  local_28 (item code), c30[3] = local_24 (item size / dim count).
- st (native &local_b8) is the flat region local_b8, local_b4, local_b0,
  local_ac, local_a8, local_a4, local_a0[0..17]: st[0] = local_b8 (item
  code for the 5/6/7/8 re-dispatch), st[1] = local_b4 (triple count),
  st[2] = local_b0 (base pointer); descriptor triples stride 3 cells with
  pair k at st[5+3k], st[6+3k] (native puVar9[-1]/*puVar9 stepping by 3
  from &local_a4; the assembly walk base is &local_a0[0] = st[6] and is
  treated as authoritative).
- Regular-shape check (asm 0x44fc5c..): st[7+3k] != 1 || st[6+3k] < 1 ||
  st[8+3k] != st[3+3k] * st[5+3k] -> bVar3 = false; on the regular path
  with cb[0x11c] bit0 set, FUN_0045bd50(l30, iVar7) (2-arg cell
  convention; on-disk FUN_0045bd50 carries a trailing mem arg, UNRESOLVED)
  decides between the direct (local_30 = st[2]) and computed layouts;
  LAB_0044fcd0 then re-establishes local_8 = 1 / local_c = c30[1].
- Record transfer: cb ptr slots +0x2c/+0x34/+0x38 are the source window
  (_gptr/_sptr); whole-window drains loop while (cb[0x34] - cb[0x2c]) <
  local_14 (FUN_0045d200 between chunks; case 3 rejects short values
  0x1a/2/3 with 0xc0000043, case 5 always rejects with 0xc0000043), then
  the tail copy is dword (local_14 == 4 && local_34), qword (local_14 ==
  8 && local_20), or generic bytes.  cb[0xf4] == 7 routes through
  unformatted_block_record_read(iVar7, l14, l18, l44, local_10, local_8,
  (int)*param_2, l48, l40, l3c) instead; its failure is reported as
  FUN_00456790(l48[0], l40[0], l3c[0], iVar7) (LAB_0045018e).
- FUN_00456760(0x4000005f, 0) is a native 2-argument call (asm PUSH 0 /
  PUSH 0x4000005f); the on-disk FUN_00456760 model takes (param_1,
  param_2, param_3, *_ignored) -- integration discrepancy UNRESOLVED.
- cb access uses the _UCB model of FUN_00458cb0 (get32/set32/get8/set8
  plus the ptrs dict via get_ptr/set_ptr).  param_1 is a cell block (list)
  with the cb pointer at index 1 (native *(param_1 + 4)), per the
  FUN_0040bb55 caller convention.  unformatted_block_record_read is
  imported lazily (this batch, next file) per the cycle-breaking
  convention.


Moved from the flat ``port_sync/FUN_0044f9d0.py`` to
``pansym/runtime/forrtl/implied_do_transfer_driver.py`` (deep-refactor step 17b,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_0044f9d0.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations

from pansym.runtime.forrtl.unit_control_block_acquire import _UCB  # native 0x458cb0 cb model
from pansym.runtime.forrtl.descriptor_item_parse import FUN_00459540  # native 0x459540 (polished separately)
from pansym.runtime.forrtl.symtab_collision_bump import FUN_0045b8c0  # native 0x45b8c0 (polished separately)
from pansym.runtime.forrtl.convert_values import FUN_0045bd50  # native 0x45bd50 (polished separately)
from pansym.runtime.forrtl.convert_source_value_inplace import FUN_0045b910  # native 0x45b910 (polished separately)
from pansym.runtime.forrtl.error_report_basic import FUN_00456760  # native 0x456760 (polished separately)
from pansym.runtime.forrtl.error_semantics_dispatch import FUN_00456790  # native 0x456790 (polished separately)
from pansym.runtime.forrtl.record_read_driver import FUN_0045d200  # native 0x45d200 (polished separately)
from pansym.runtime.forrtl.unit_detach_forwarder import FUN_00459210  # native 0x459210 (polished separately)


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


def _g16(buf, off: int) -> int:
    v = int.from_bytes(buf[off:off + 2], "little")
    return v - 0x10000 if v & 0x8000 else v


def _g8(cb, off: int) -> int:
    return cb.get8(off)


def _gptr(cb, off: int):
    """Pointer slot: ("PTR", bytearray, offset) tuple or object ref."""
    return cb.get_ptr(off)


def _sptr(cb, off: int, obj) -> None:
    cb.set_ptr(off, obj)


class _ArenaCur:
    """Cursor over the shared image arena at an absolute native address.

    The descriptor parser hands data pointers back as raw native ints;
    this cursor lets the transfer engine read those bytes through the
    arena without copying (same convention as FUN_00451020._ArenaCur)."""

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


def _ptr_low(p) -> int:
    """Low bits of a native pointer (PTR-tuple offset, arena address, or
    raw int)."""
    if isinstance(p, tuple) and len(p) == 3 and p[0] == "PTR":
        return p[2]
    if isinstance(p, _ArenaCur):
        return p.addr
    if isinstance(p, int):
        return p
    raise TypeError(f"UNRESOLVED pointer low bits: {p!r}")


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


def _mem_copy(dst, src, n: int) -> None:
    """Native rep movsd/rep movsb block copy of n bytes."""
    dbuf, doff = _buf_off(dst)
    sbuf, soff = _buf_off(src)
    dbuf[doff:doff + n] = sbuf[soff:soff + n]


def _rd16p(p) -> int:
    """Native **(short **)p-style 16-bit little-endian read."""
    buf, off = _buf_off(p)
    return _g16(buf, off)


def _byte_at(p) -> int:
    """Native *p for the char* cursor cell (first byte)."""
    if isinstance(p, tuple) and len(p) == 3 and p[0] == "PTR":
        return p[1][p[2]]
    if isinstance(p, (bytearray, bytes)):
        return p[0]
    raise TypeError(f"UNRESOLVED byte read on: {p!r}")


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


def implied_do_transfer_driver(param_1, param_2, param_3) -> int:
    """Mirror of 0x44f9d0..0x45021e.

    param_1: cell block (list) whose +4 slot holds the unit cb (_UCB).
    param_2: char * cursor cell (native pass-by-reference).
    param_3: byte cursor cell (native pass-by-reference).
    Returns: int status (EAX).
    """
    from pansym.runtime.forrtl.unformatted_block_record_read import unformatted_block_record_read  # native 0x450220 (this batch)

    iVar7 = _cb_link_get(param_1)
    local_54 = 0
    local_58 = 0
    local_50 = 0
    local_10 = 0
    local_34 = 0
    local_20 = 0
    local_44 = 0
    local_8 = 1
    # FUN_00459540's &local_30 4-dword record.
    c30 = [0, 0, 0, 0]                    # local_30, local_2c, local_28, local_24
    # Flat 24-cell region: local_b8, local_b4, local_b0, local_ac, local_a8,
    # local_a4, local_a0[0..17] (FUN_00459540's &local_b8 out-region).
    st = [0] * 24
    # Native stack arrays of the implied-DO machinery (persist across
    # iterations, zero-filled placeholders like fresh stack).
    f0 = [0] * 7                          # native auStack_f0 [7]
    s10c = [0] * 7                        # native auStack_10c [7]
    d4 = [0] * 7                          # native local_d4 [7]
    local_30 = 0
    local_38 = 0
    local_c = 0
    local_14 = 0
    local_18 = 0
    local_48 = 0
    local_40 = 0
    local_3c = 0
    local_4c = 0
    local_1c = 0
    p2 = [param_2]
    p3 = [param_3]
    while True:
        if local_8 < 2:
            # 0x44fad0-0x44fb0d: decode one descriptor set
            local_38 = _g32(iVar7, 0x11C) & 1
            iVar6 = FUN_00459540(p2, p3, c30, st)
            local_30 = _dp(c30[0])
            local_1c = iVar6
            if iVar6 != 0:
                iVar7 = FUN_00456790(1, iVar6, iVar6, iVar7)
                return iVar7
            if c30[2] == 2:
                return 0
            if c30[2] == 1:
                local_54 = 1
            elif (st[0] == 8) or (st[0] == 7):
                # 0x44fbd9-0x44fda5: implied-DO triple set
                if c30[3] == 0:
                    local_8 = 0
                else:
                    local_8 = _i32(c30[1]) // _i32(c30[3])
                local_c = c30[3]
                if local_8 == 0:
                    local_58 = 1
                else:
                    if ((c30[2] < 0x1C) or (0x2C < c30[2])) and (c30[2] != 0x34):
                        local_50 = 0
                    else:
                        local_50 = 1
                        local_10 = 1
                    goto_fcd8 = False
                    if (st[1] < 1) or (c30[3] != st[5]) \
                            or (st[3] < st[4] or (st[4] != 1)):
                        goto_fcd8 = True
                    else:
                        bVar3 = True
                        if 1 < st[1]:
                            piVar4 = 6     # local_a0 base (flat st index)
                            iVar6 = 1
                            while True:
                                if not bVar3:
                                    break
                                if ((st[piVar4 + 1] != 1) or (st[piVar4] < 1)
                                        or (st[piVar4 + 2] != st[piVar4 - 3] * st[piVar4 - 1])):
                                    bVar3 = False
                                iVar6 = iVar6 + 1
                                piVar4 = piVar4 + 3
                                if not (iVar6 < st[1]):
                                    break
                            if not bVar3:
                                goto_fcd8 = True
                        if not goto_fcd8:
                            if (_g8(iVar7, 0x11C) & 1) == 0:
                                if bVar3:
                                    local_8 = 1
                                    local_c = c30[1]
                                    goto_fcd0 = True
                                else:
                                    goto_fcd0 = False
                                    goto_fcd8 = True
                            else:
                                uVar5 = FUN_0045bd50(c30, iVar7)
                                c30[0] = local_30
                                if uVar5 != 0:
                                    goto_fcd0 = False
                                    goto_fcd8 = True
                                else:
                                    local_38 = uVar5
                                    local_8 = 1
                                    local_c = c30[1]
                                    goto_fcd0 = True
                            if goto_fcd0:
                                # LAB_0044fcd0
                                local_8 = 1
                                local_c = c30[1]
                                if not bVar3:
                                    goto_fcd8 = True
                                else:
                                    local_30 = _dp(st[2])
                    if goto_fcd8:
                        # LAB_0044fcd8: compute the implied-DO base offset.
                        # Dope-vector triples at st[3+3i]={extent, lower,
                        # stride}: the DO-variable array d4 (== f0) starts at
                        # the LOWER bounds st[4+3i] and the per-dim byte
                        # scale is the STRIDE st[5+3i], so that
                        #   offset = sum_i (d4[i]-f0[i]) * s10c[i]
                        # walks column-major (4-byte steps within a column,
                        # 400-byte column stride for the 58x58 f32 read).
                        # VERIFY FIX: the reads were shifted one dword late
                        # (f0=st[5+3i]=stride, s10c=st[6+3i]=extent), which
                        # stepped dst +58 bytes/item instead of +4 and never
                        # advanced the outer dimension.  FUN_0045b8c0's walk
                        # (compare extent st[3+3i], reset to lower st[4+3i])
                        # is unchanged.
                        iVar6 = st[1]
                        iVar8 = 0
                        if 0 < iVar6:
                            puVar9 = 6     # &local_a0[0]
                            while True:
                                uVar5 = st[puVar9 - 2]
                                uVar11 = st[puVar9 - 1]
                                f0[iVar8] = uVar5
                                s10c[iVar8] = uVar11
                                d4[iVar8] = uVar5
                                iVar8 = iVar8 + 1
                                puVar9 = puVar9 + 3
                                if not (iVar8 < iVar6):
                                    break
                        iVar8 = 0
                        iVar10 = 0
                        if 0 < iVar6:
                            while True:
                                iVar10 = iVar10 + (d4[iVar8] - f0[iVar8]) * s10c[iVar8]
                                iVar8 = iVar8 + 1
                                if not (iVar8 < iVar6):
                                    break
                        local_30 = _ptr_add(_dp(st[2]), iVar10)
                        FUN_0045b8c0(0, d4, st)
                    if local_c == 4:
                        # 0x44fd61-0x44fd96: alignment probes
                        if ((_g8(iVar7, 0x2C) & 3) == 0) and ((_ptr_low(local_30) & 3) == 0):
                            local_34 = 1
                        else:
                            local_34 = 0
                    elif (local_c == 8
                            and (((_g8(iVar7, 0x2C) & 7) != 0)
                                 or (local_20 := 1, (_ptr_low(local_30) & 7) != 0))):
                        local_20 = 0
            elif (st[0] == 5) or (st[0] == 6):
                # 0x44fb6d-0x44fbc6
                local_8 = 1
                local_c = c30[1]
                if (_g8(iVar7, 0x11C) & 1) != 0:
                    iVar6 = FUN_0045bd50(c30, iVar7)
                    c30[0] = local_30
                    if iVar6 == 0:
                        local_38 = 0
                    elif c30[3] == 0:
                        local_8 = 0
                        local_c = c30[3]
                    else:
                        local_c = c30[3]
                        local_8 = _i32(c30[1]) // _i32(c30[3])
            elif ((c30[2] < 0x1C) or (0x2C < c30[2])) and (c30[2] != 0x34):
                local_8 = 1
                local_c = c30[1]
            else:
                local_8 = 2
                local_c = c30[3]
                local_10 = 1
        elif (st[0] == 8) or (st[0] == 7):
            # 0x44fa31-0x44faa5: advance within an implied-DO set
            if local_10 == 0:
                if local_50 != 0:
                    local_10 = 1
                iVar6 = 0
                iVar8 = 0
                if 0 < st[1]:
                    while True:
                        iVar8 = iVar8 + (d4[iVar6] - f0[iVar6]) * s10c[iVar6]
                        iVar6 = iVar6 + 1
                        if not (iVar6 < st[1]):
                            break
                local_30 = _ptr_add(_dp(st[2]), iVar8)
                FUN_0045b8c0(0, d4, st)
                # LAB_0044fac8
                local_8 = local_8 + -1
            else:
                local_30 = _ptr_add(local_30, c30[3])
                local_8 = local_8 + -1
                local_10 = 0
        else:
            # 0x44fa0f-0x44fa30
            local_30 = _ptr_add(local_30, c30[3])
            if local_10 == 0:
                # LAB_0044fac8
                local_8 = local_8 + -1
            else:
                local_10 = 0
                local_8 = local_8 + -1
        # 0x44fda7-0x44fe59: per-iteration record-advance tail
        if (_g32(iVar7, 0x11C) & 0x800000) != 0:
            uVar5 = _g32(iVar7, 0x11C) & 0xFF7FFFFF
            _s32(iVar7, 0x11C, uVar5)
            if (local_8 == 1) and (_byte_at(p2[0]) == 1):
                # native *param_2 == '\x01'
                _sptr(iVar7, 0x80, local_30)
                _s32(iVar7, 0xF0, local_c)
                _s32(iVar7, 0x11C, uVar5 | 0x1000000)
            iVar6 = FUN_0045d200(iVar7)
            local_1c = iVar6
            if iVar6 != 0:
                # LAB_004501aa
                iVar7 = FUN_00456790(1, iVar6, iVar6, iVar7)
                return iVar7
            uVar5 = _g32(iVar7, 0x11C)
            psVar1 = _gptr(iVar7, 0x2C)
            _sptr(iVar7, 0x38, psVar1)
            _s32(iVar7, 0x90, _g32(iVar7, 0x90) + 1)
            _s32(iVar7, 0x11C, uVar5 & 0xFFF7FFFF)
            if _g8(iVar7, 0x10C) == 3:
                if (_rd16p(psVar1) != 1) and (_rd16p(psVar1) != 3):
                    iVar7 = FUN_00456790(1, 0xC0000023, 0xC0000023, iVar7)
                    return iVar7
                _sptr(iVar7, 0x2C, _ptr_add(psVar1, 2))
            _s32(iVar7, 0x11C, uVar5 & 0xFEF7FFFF)
        # 0x44fe5e-0x450008: local_54 consumer
        if local_54 != 0:
            if c30[2] == 1:
                if _g8(iVar7, 0x10C) == 3:
                    sVar2 = _rd16p(_gptr(iVar7, 0x38))
                    while ((sVar2 != 0x1A) and (sVar2 != 2)) and (sVar2 != 3):
                        iVar6 = FUN_0045d200(iVar7)
                        if iVar6 != 0:
                            # LAB_004501aa
                            iVar7 = FUN_00456790(1, iVar6, iVar6, iVar7)
                            return iVar7
                        sVar2 = _rd16p(_gptr(iVar7, 0x2C))
                if ((_g32(iVar7, 0x11C) & 0x2000000) == 0
                        and (_g32(iVar7, 0xF4) == 7)
                        and (local_44 == 0)):
                    l14 = [0]
                    l18 = [local_18]
                    l44 = [local_44]
                    l48 = [0]
                    l40 = [0]
                    l3c = [0]
                    iVar6 = unformatted_block_record_read(iVar7, l14, l18, l44, 0,
                                                          local_8, 1, l48, l40, l3c)
                    local_14, local_18, local_44 = l14[0], l18[0], l44[0]
                    local_48, local_40, local_3c = l48[0], l40[0], l3c[0]
                    if iVar6 != 0:
                        # LAB_0045018e
                        iVar7 = FUN_00456790(local_48, local_40, local_3c, iVar7)
                        return iVar7
                _s32(iVar7, 0x118, _g32(iVar7, 0x118) & 0xFDC6FFFF)
                _s32(iVar7, 0x11C, _g32(iVar7, 0x11C) & 0xFFFFFddf)
                local_1c = FUN_00459210(_g32(iVar7, 0xB8))
                if local_1c != 0:
                    iVar7 = FUN_00456790(0, local_1c, local_1c, iVar7)
                    return iVar7
                _cb_link_clear(param_1)
                local_1c = 0
            return local_1c
        # 0x450008-0x450089: record transfer (local_58 == 0)
        if local_58 == 0:
            local_18 = _dp(local_30) if isinstance(local_30, int) else local_30
            local_14 = local_c
            local_4c = 0
            uVar5 = _g32(iVar7, 0x11C) & 0x2000000
            if (uVar5 == 0) and (_g32(iVar7, 0xF4) != 7):
                puVar12 = _gptr(iVar7, 0x2C)
                uVar5 = _ptr_diff(_gptr(iVar7, 0x34), puVar12)
                if _i32(uVar5) < _i32(local_14):
                    local_4c = 1
                    from pansym import trace as _trace_mod
                    _trace = _trace_mod.path("PANSYM_TRACE_RSEQ")
                    if _trace:
                        with open(_trace, "a") as _f:
                            _f.write("driver copy dst=%r n=%d src=%r f4=%d op=%d local_58=%d local_54=%d local_14=%d\n"
                                     % (local_18, uVar5, puVar12,
                                        _g32(iVar7, 0xF4), _g8(iVar7, 0x10C),
                                        local_58, local_54, local_14))
                    # 0x44ffb9..0x4501c4 (asm-authoritative): copy the
                    # available window once; mode==3 then advances whole
                    # records via FUN_0045d200 until the record-type short
                    # at the cursor is a data record (0x1A/2/3); mode!=3
                    # exits after the single pass.  Either way the transfer
                    # then ENDS through the 0x450140 tail (0x11c bit 0x20000
                    # / f4==7 / local_40 gate the block-record read) into the
                    # 0x4501c4 cleanup + success return -- no tail copies.
                    _mem_copy(local_18, puVar12, uVar5)
                    _sptr(iVar7, 0x2C, _ptr_add(_gptr(iVar7, 0x2C), uVar5))
                    local_14 = local_14 - uVar5
                    local_18 = _ptr_add(local_18, uVar5)
                    if _g8(iVar7, 0x10C) == 3:
                        sVar2 = _rd16p(_gptr(iVar7, 0x38))
                        while not (((sVar2 == 0x1A) or (sVar2 == 2))
                                   or (sVar2 == 3)):
                            iVar6 = FUN_0045d200(iVar7)
                            local_1c = iVar6
                            if iVar6 != 0:
                                # LAB_004501aa
                                iVar7 = FUN_00456790(1, iVar6, iVar6, iVar7)
                                return iVar7
                            sVar2 = _rd16p(_gptr(iVar7, 0x2C))
                        _sptr(iVar7, 0x38, _gptr(iVar7, 0x2C))
                    # 0x450140 tail: the transfer ends here.
                    if ((_g32(iVar7, 0x11C) & 0x20000) == 0
                            and (_g32(iVar7, 0xF4) == 7)
                            and local_40 == 0):
                        l14 = [local_14]
                        l18 = [local_18]
                        l44 = [local_44]
                        l48 = [local_48]
                        l40 = [local_40]
                        l3c = [local_3c]
                        local_1c = unformatted_block_record_read(
                            iVar7, l14, l18, l44, local_10, local_8,
                            _byte_at(p2[0]), l48, l40, l3c)
                        local_14, local_18, local_44 = (l14[0], l18[0],
                                                        l44[0])
                        local_48, local_40, local_3c = (l48[0], l40[0],
                                                        l3c[0])
                        if local_1c != 0:
                            # LAB_0045018e
                            iVar7 = FUN_00456790(local_48, local_40,
                                                 local_3c, iVar7)
                            return iVar7
                    # 0x4501c4 cleanup + 0x450211 success tail
                    _s32(iVar7, 0x118, _g32(iVar7, 0x118) & 0xFDC6FFFF)
                    _s32(iVar7, 0x11C, _g32(iVar7, 0x11C) & 0xFFFFDFFF)
                    iVar6 = FUN_00459210(_g32(iVar7, 0xB8))
                    if iVar6 != 0:
                        return FUN_00456790(0, iVar6, iVar6, iVar7)
                    _cb_link_clear(param_1)
                    return 0
                if (local_34 == 0) or (local_4c == 0):
                    if ((local_20 != 0) and (local_4c != 0)
                            and (((_g8(iVar7, 0x2C) & 7) != 0)
                                 or (local_20 := 1, (_ptr_low(local_18) & 7) != 0))):
                        local_20 = 0
                elif ((_g8(iVar7, 0x2C) & 3) == 0) and ((_ptr_low(local_18) & 3) == 0):
                    local_34 = 1
                else:
                    local_34 = 0
                if local_14 == 4:
                    if local_34 == 0:
                        # LAB_0044fff7
                        _mem_copy(local_18, _gptr(iVar7, 0x2C), local_14)
                        _sptr(iVar7, 0x2C, _ptr_add(_gptr(iVar7, 0x2C), local_14))
                    else:
                        from pansym import trace as _trace_mod
                        _trace = _trace_mod.path("PANSYM_TRACE_RSEQ")
                        if _trace:
                            with open(_trace, "a") as _f:
                                _f.write("item4s32 dst=%#x src=%r\n" % (
                                    local_18.addr if isinstance(local_18, _ArenaCur) else -1,
                                    _gptr(iVar7, 0x2C)))
                        srcb, srco = _buf_off(_gptr(iVar7, 0x2C))
                        dstb, dsto = _buf_off(local_18)
                        _s32b(dstb, dsto, _g32b(srcb, srco))
                        _sptr(iVar7, 0x2C, _ptr_add(_gptr(iVar7, 0x2C), 4))
                else:
                    if (local_14 != 8) or (local_20 == 0):
                        # LAB_0044fff7
                        _mem_copy(local_18, _gptr(iVar7, 0x2C), local_14)
                        _sptr(iVar7, 0x2C, _ptr_add(_gptr(iVar7, 0x2C), local_14))
                    else:
                        srcb, srco = _buf_off(_gptr(iVar7, 0x2C))
                        dstb, dsto = _buf_off(local_18)
                        _s32b(dstb, dsto, _g32b(srcb, srco))
                        _s32b(dstb, dsto + 4, _g32b(srcb, srco + 4))
                        _sptr(iVar7, 0x2C, _ptr_add(_gptr(iVar7, 0x2C), 8))
            elif (uVar5 == 0) and (_g32(iVar7, 0xF4) == 7):
                l14 = [local_14]
                l18 = [local_18]
                l44 = [local_44]
                l48 = [local_48]
                l40 = [local_40]
                l3c = [local_3c]
                local_1c = unformatted_block_record_read(iVar7, l14, l18, l44,
                                                         local_10, local_8,
                                                         _byte_at(p2[0]), l48,
                                                         l40, l3c)
                local_14, local_18, local_44 = l14[0], l18[0], l44[0]
                local_48, local_40, local_3c = l48[0], l40[0], l3c[0]
                if local_1c != 0:
                    # LAB_0045018e
                    iVar7 = FUN_00456790(local_48, local_40, local_3c, iVar7)
                    return iVar7
            if local_38 != 0:
                l30 = [local_30]
                local_1c = FUN_0045b910(l30, iVar7, local_c)
                local_30 = _dp(l30[0])
                if local_1c != 0:
                    # native PUSH 0 / PUSH 0x4000005f (2 args; on-disk model
                    # takes >= 3 -- integration discrepancy UNRESOLVED)
                    FUN_00456760(0x4000005F, 0)
        # 0x44fa00: loop back


def _s32b(buf, off: int, val: int) -> None:
    """Raw 4-byte little-endian store into a plain bytearray (not a _UCB)."""
    buf[off:off + 4] = _u32(val).to_bytes(4, "little")


def _g32b(buf, off: int) -> int:
    """Raw 4-byte little-endian load from a plain bytearray (not a _UCB)."""
    return int.from_bytes(buf[off:off + 4], "little")
