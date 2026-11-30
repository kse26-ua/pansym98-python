"""wseq_record_emit_engine (FUN_00452cd0) — FORRTL for_wseq.c sequential-
write record emission engine: descriptor decode, repeat/implied-DO
machinery, per-record-kind dispatch and the exit block.

Native address range: 0x452cd0 .. 0x453346 (exclusive end), 1654 addresses,
154 basic blocks (Ghidra 12.2).
Native signature:  int FUN_00452cd0(int param_1,undefined1 param_2,
                    undefined1 param_3)   [cdecl]
Frame:             PUSH EBP; MOV EBP,ESP; SUB ESP,0x134; PUSH EBX/ESI/EDI.
Globals touched:   DAT_0047ba7c / DAT_0047b980 (0x47ba7c/0x47b980, 4-byte
                   per-record format tables chosen by cb[0x120] bit 0x800;
                   bytes embedded verbatim from the PE image).
Calls:             FUN_00459540, FUN_00456790, FUN_0045b8c0,
                   format_token_dispatch, FUN_0045a4d0, wseq_field_value_store,
                   FUN_00459a00, FUN_00459210, FUN_00453e10.
Callers:           0x452960, 0x43fd18, 0x4267a4, 0x432360.

Translation notes:
- Sequential-write (wseq) record emission engine: param_1 is the caller
  cell block (list) whose +4 slot (index 1) holds the unit cb (_UCB of
  FUN_00458cb0); local_c = that cb.  iVar4 = cb[0x4c] dword table block
  (list, accessed as tab[off>>2]); status dword at +0x14, flags at +0x20,
  counter at +0x10, cursor slots at +0x8/+0xc/+0x18/+0x1c, +0x4 passed to
  FUN_00459a00.
- Descriptor decode: FUN_00459540(&param_2,&param_3,&local_1c,&local_138)
  with the 4-dword record at &local_1c (r1c list): r1c[0]=data ptr
  (local_1c), r1c[1]=local_18, r1c[2]=item code (local_14), r1c[3]=size
  (local_10).  The dim triples land at &local_138 (rec flat list):
  rec[0]=format tag (local_138), rec[1]=ndim (local_134), rec[2]=running
  product (local_130), triples from rec[3] ({rec[3+3k],rec[4+3k],
  rec[5+3k]}; the gather loop reads rec[4+3k] and rec[5+3k], skipping
  rec[3+3k]).  FUN_0045b8c0(0,local_a0,&local_138) re-walks those triples.
- Repeat count machinery: uVar7 (EBX) counts down; local_24 skip flag,
  local_28/local_20 whole-set (implied-DO) state, local_30 cached count.
  The uVar7<2 / uVar7>=2 dual path and the 7/8 (dim-walk) vs 5/6 vs
  simple-item dispatch follow the asm exactly (the NEG/SBB mask idiom
  block at 0x452e5c belongs to the 5/6 case; the 7/8 local_10==0 path is
  the 0x452e9a block: cb[0x11c]&0x100 clear -> uVar7=0, local_24=1, loop
  top; else uVar7=local_18 through the shared local_30 zero check).
- Record-kind switch on local_14 with groups {5..0xc, 0xd..0x11,
  0x19/0x1a/0x2d/0x2e/0x30/0x32, 0x1c/0x1d/0x1f/0x28/0x2a/0x2b/0x2c/0x34,
  0x38, default->*(iVar4+0x14)=0xc0000040 then exit}.  local_44/42 are
  (short)(char) table bytes (local_44 zeroed when iVar4+0x20 bit 0x1000000
  clear).  local_38 carries the 0x40 / 0x4000000 mode bits to the emit
  helpers; local_3c/local_40 are dead stores kept for line fidelity.
- Loop bottom: *(iVar4+0x20) &= 0xffefffff; local_8 != 0 -> *(iVar4+0x14)
  = local_8.  Exit block LAB_00453284: status dword 0 -> local_14 != 1
  returns local_8; local_14 == 1 funnels through FUN_00459a00(iVar4[1]),
  FUN_00459210(cb[0xb8]) and *(param_1+4) = 0; status dword nonzero ->
  FUN_00456790(1,status,status,local_c) after FUN_00459a00 == 0, else
  FUN_00456790(0,iVar3,iVar3,local_c).
- mem-based callees (FUN_00459540 / FUN_0045b8c0 / FUN_0045a4d0 on disk)
  are invoked with their native (mem-dropped) arity and list cells, per
  the FUN_00451020 sibling convention; integration with the mem mapping
  is an environment concern.


Moved from the flat ``port_sync/FUN_00452cd0.py`` to
``pansym/runtime/forrtl/wseq_record_emit_engine.py`` (deep-refactor step 12,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_00452cd0.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations

from pansym.runtime.forrtl.descriptor_item_parse import FUN_00459540  # native 0x459540 (pending)
from pansym.runtime.forrtl.error_semantics_dispatch import FUN_00456790  # native 0x456790 (pending)
from pansym.runtime.forrtl.symtab_collision_bump import FUN_0045b8c0  # native 0x45b8c0 (pending)
from pansym.runtime.forrtl.format_token_dispatch import format_token_dispatch  # native 0x4533a0 (this batch)
from pansym.runtime.forrtl.input_edit_dispatch import FUN_0045a4d0  # native 0x45a4d0 (pending)
from pansym.runtime.forrtl.wseq_field_value_store import wseq_field_value_store  # native 0x453b60 (this batch)
from pansym.runtime.forrtl.free_notify_callback import FUN_00459a00  # native 0x459a00 (pending)
from pansym.runtime.forrtl.unit_detach_forwarder import FUN_00459210  # native 0x459210 (pending)
from pansym.runtime.forrtl.format import FUN_00453e10  # native 0x453e10 (pending)


def _u32(x: int) -> int:
    """Unsigned 32-bit view of a value."""
    return x & 0xFFFFFFFF


def _i32(x: int) -> int:
    """Wrap to signed 32-bit, modelling x86 32-bit register arithmetic."""
    x &= 0xFFFFFFFF
    return x - 0x100000000 if x & 0x80000000 else x


def _idiv(a: int, b: int) -> int:
    """Native IDIV: 32-bit signed division truncated toward zero."""
    a = _i32(a)
    b = _i32(b)
    q = abs(a) // abs(b)
    if (a < 0) != (b < 0):
        q = -q
    return _i32(q)


# ---------------------------------------------------------------------------
# iVar4 table-block accessors (plain dword list, tab[off>>2]).
# ---------------------------------------------------------------------------

def _tg32(tab, off: int) -> int:
    return _u32(tab[off >> 2])


def _ts32(tab, off: int, val: int) -> None:
    tab[off >> 2] = _u32(val)


# Format tables (bytes verbatim from the PE image, 4 bytes per record).
DAT_0047BA7C = bytes.fromhex(
    "00000000000000000000000000000000000000000c0000240c0000240c000024"
    "0c0000240c0000240c0000241600002416000024020000260200002602000026"
    "0200002602000026000000000000000000000000000000000000000000000000"
    "000000000f070223100602230f0702230e070223100602230e0702230e070223"
    "0000000000000000000000000000000000000000000000000000000000000000"
    "190f03232a21042317100223170f03231710032318100223180f03232b210423"
    "190f03232b2104232b2104232b2104232a210423000000000000000000000000"
    "ff00001d")
DAT_0047B980 = bytes.fromhex(
    "0000000000000000000000000000000000000000050000240500002407000024"
    "070000240c0000240c0000241600002416000024020000260200002602000026"
    "0200002602000026000000000000000000000000000000000000000000000000"
    "000000000f0702230f0702230f0702230e0702230e0702230e0702230e070223"
    "0000000000000000000000000000000000000000000000000000000000000000"
    "170f03232a21042317100223170f03231710032318100223180f03232b210423"
    "180f03232b2104232b2104232b2104232a210423000000000000000000000000"
    "ff00001d")


def _exit_lab_00453284(param_1, local_14, local_8, local_c, iVar4) -> int:
    """Native exit block LAB_00453284 (always returns)."""
    if _i32(iVar4[0x14 >> 2]) == 0:            # *(int*)(iVar4+0x14) == 0
        if local_14 != 1:
            return local_8
        iVar3 = FUN_00459a00(iVar4[0x4 >> 2])  # native *(iVar4 + 4)
        if iVar3 == 0:
            iVar3 = FUN_00459210(local_c.get32(0xB8))  # native *(local_c+0xb8)
            if iVar3 == 0:
                param_1[1] = 0                 # native *(param_1 + 4) = 0
                return 0
            return FUN_00456790(0, iVar3, iVar3, local_c)
    else:
        iVar3 = FUN_00459a00(iVar4[0x4 >> 2])
        if iVar3 == 0:
            st = iVar4[0x14 >> 2]              # native *(iVar4 + 0x14)
            return FUN_00456790(1, st, st, local_c)
    return FUN_00456790(0, iVar3, iVar3, local_c)


def wseq_record_emit_engine(param_1, param_2, param_3) -> int:
    """Mirror of 0x452cd0..0x453345.

    param_1: caller cell block (list) whose +4 slot (index 1) holds the
    unit cb (_UCB).  param_2/param_3: byte cursor cells (native
    pass-by-reference).  Returns: int status (EAX).
    """
    local_c = param_1[1]                   # native *(int*)(param_1 + 4)
    local_24 = 0
    local_28 = 0
    local_20 = 0
    iVar4 = local_c.get_ptr(0x4C)          # native *(int*)(local_c + 0x4c)
    local_8 = 0
    uVar7 = 1
    _ts32(iVar4, 0x14, 0)                  # native *(iVar4 + 0x14) = 0
    local_38 = 0
    local_34 = 0
    local_2c = DAT_0047BA7C                # native &DAT_0047ba7c
    if (local_c.get32(0x120) & 0x800) == 0:
        local_2c = DAT_0047B980            # native &DAT_0047b980
    # r1c record (native &local_1c): [0]=local_1c [1]=local_18
    #                               [2]=local_14 [3]=local_10
    r1c = [0, 0, 0, 0]
    # rec block (native &local_138): [0]=local_138 [1]=local_134
    #                                [2]=local_130, triples from [3]
    rec = [0] * 24
    local_a0 = [0] * 7                     # native local_a0[7]
    aiStack_d8 = [0] * 7                   # native aiStack_d8[7]
    aiStack_bc = [0] * 7                   # native aiStack_bc[7]
    # native undefined1 local_84[56] at [EBP-0x80]; the emit helpers
    # (FUN_0045a4d0/FUN_00453b60) write descriptor fields up to +0x50,
    # overlapping adjacent locals in the native frame union — modelled
    # with the larger 0x80-byte frame slice.
    local_84 = bytearray(0x80)
    p2 = [param_2]
    p3 = [param_3]
    while True:                            # do { LAB_00452d20 ...
        if _i32(uVar7) < 2:
            # 0x452dce-0x452e31: decode one descriptor set
            local_8 = FUN_00459540(p2, p3, r1c, rec)
            local_1c, local_18, local_14, local_10 = r1c[0], r1c[1], r1c[2], r1c[3]
            if local_8 != 0:
                iVar4 = FUN_00456790(1, local_8, local_8, local_c)
                return iVar4
            if local_14 == 2:
                return 0
            if local_14 == 1:
                return _exit_lab_00453284(param_1, local_14, local_8, local_c, iVar4)
            iVar3 = local_14
            if (rec[0] == 8) or (rec[0] == 7):
                # 0x452e9a-0x452f5d: whole-set (implied-DO) item
                if local_10 == 0:
                    if (local_c.get32(0x11C) & 0x100) == 0:
                        uVar7 = 0
                        local_24 = 1
                        continue           # goto LAB_00452d20
                    uVar7 = local_18
                else:
                    uVar7 = _idiv(local_18, local_10)
                local_30 = uVar7
                if uVar7 == 0:
                    local_24 = 1
                    continue               # goto LAB_00452d20
                if ((local_14 < 0x1C) or (0x2C < local_14)) and (local_14 != 0x34):
                    local_28 = 0
                else:
                    local_28 = 1
                    local_20 = 1
                iVar3 = 0
                if 0 < rec[1]:
                    piVar6 = 5             # native &local_124 + 4 (rec[5])
                    while True:
                        iVar5 = rec[piVar6 - 1]      # native piVar6[-1]
                        iVar1 = rec[piVar6]          # native *piVar6
                        aiStack_bc[iVar3] = iVar5
                        aiStack_d8[iVar3] = iVar1
                        local_a0[iVar3] = iVar5
                        iVar3 = iVar3 + 1
                        piVar6 = piVar6 + 3
                        if not (iVar3 < rec[1]):
                            break
                uVar7 = local_30
                iVar3 = 0
                iVar5 = 0
                if 0 < rec[1]:
                    while True:
                        iVar5 = _i32(iVar5 + _i32(_i32(local_a0[iVar3]
                                     - aiStack_bc[iVar3]) * aiStack_d8[iVar3]))
                        iVar3 = iVar3 + 1
                        if not (iVar3 < rec[1]):
                            break
                local_1c = _i32(rec[2] + iVar5)
                r1c[0] = local_1c          # keep the record slot in sync
                FUN_0045b8c0(0, local_a0, rec)
                iVar3 = local_14
            elif (rec[0] == 5) or (rec[0] == 6):
                # 0x452e4a-0x452ede: sized simple item
                if local_10 == 0:
                    uVar7 = (-1 if (local_c.get32(0x11C) & 0x100) != 0
                             else 0) & _u32(local_18)
                else:
                    uVar7 = _idiv(local_18, local_10)
                if ((local_c.get32(0x11C) & 0x100) != 0) and (uVar7 == 0):
                    local_24 = 1
                    continue               # goto LAB_00452d20
            elif ((local_14 < 0x1C) or (0x2C < local_14)) and (local_14 != 0x34):
                uVar7 = 1
            else:
                uVar7 = 2
        elif (rec[0] == 8) or (rec[0] == 7):
            # 0x452d4a-0x452da2: implied-DO countdown
            if local_20 == 0:
                if local_28 != 0:
                    local_20 = 1
                iVar3 = 0
                iVar5 = 0
                if 0 < rec[1]:
                    while True:
                        iVar5 = _i32(iVar5 + _i32(_i32(local_a0[iVar3]
                                     - aiStack_bc[iVar3]) * aiStack_d8[iVar3]))
                        iVar3 = iVar3 + 1
                        if not (iVar3 < rec[1]):
                            break
                local_1c = _i32(rec[2] + iVar5)
                r1c[0] = local_1c          # keep the record slot in sync
                FUN_0045b8c0(0, local_a0, rec)
                uVar7 = _u32(uVar7 - 1)
                iVar3 = local_14
            else:
                uVar7 = _u32(uVar7 - 1)
                local_1c = _i32(local_1c + local_10)
                r1c[0] = local_1c          # keep the record slot in sync
                local_20 = 0
        else:
            uVar7 = _u32(uVar7 - 1)
            local_1c = _i32(local_1c + local_10)
            r1c[0] = local_1c              # keep the record slot in sync
        # 0x452f5d-0x452fdd: post-dispatch counter/flag maintenance
        if (local_24 != 0) or ((_tg32(iVar4, 0x20) & 0x200) != 0):
            continue                       # goto LAB_00452d20
        if _i32(iVar4[0x10 >> 2]) < 1:
            if (_tg32(iVar4, 0x20) & 0x10) == 0:
                _ts32(iVar4, 0x20, _tg32(iVar4, 0x20) & 0x100000)
                iVar3 = local_14
            if (_tg32(iVar4, 0x20) & 1) == 0:
                _ts32(iVar4, 0x18, 0)
                _ts32(iVar4, 0x1C, 0)
                format_token_dispatch(local_c, local_14)
                iVar3 = local_14
                if _i32(iVar4[0x14 >> 2]) != 0:
                    return _exit_lab_00453284(param_1, local_14, local_8,
                                              local_c, iVar4)
            if ((0 < _i32(iVar4[0x10 >> 2]))
                    and ((_tg32(iVar4, 0x20) & 0x10) != 0)
                    and ((iVar3 < 0x1C) or (0x2C < iVar3))
                    and (iVar3 != 0x34)):
                _ts32(iVar4, 0x10, _i32(iVar4[0x10 >> 2]) - 1)
                iVar3 = local_14           # native LAB_0045302c
        else:
            if (_tg32(iVar4, 0x20) & 0x10) == 0:
                _ts32(iVar4, 0x10, _i32(iVar4[0x10 >> 2]) - 1)
            else:
                if ((_tg32(iVar4, 0x20) & 1) != 0) or \
                   ((_tg32(iVar4, 0x20) & 0x80000) != 0):
                    iVar3 = local_14       # native LAB_0045302f fall-in
                else:
                    _ts32(iVar4, 0x18, 0)
                    format_token_dispatch(local_c, local_14)
        # LAB_0045302f
        uVar2 = _tg32(iVar4, 0x20)
        if (uVar2 & 0x200) != 0:
            continue                       # goto LAB_00452d20
        if (0 < _i32(iVar4[0x10 >> 2])) and ((uVar2 & 0x200000) != 0):
            if ((uVar2 & 0x10) == 0) or ((uVar7 & 1) == 0):
                _ts32(iVar4, 0x8, _tg32(iVar4, 0x1C))
                if uVar2 & 0x10 == 0:
                    _ts32(iVar4, 0x20, uVar2 & 0xFFDFFFFF)   # LAB_00453067
            else:
                _ts32(iVar4, 0xC, _tg32(iVar4, 0x1C))
                _ts32(iVar4, 0x20, uVar2 & 0xFFDFFFFF)       # LAB_00453067
            iVar3 = local_14
        # 0x45306f-0x4530b2: per-record table bytes + local_38 reset
        local_38 = 0
        local_34 = 0
        local_4c = _tg32(iVar4, 0x18)      # native local_4c (dead store)
        local_40 = 0
        local_3c = local_2c[iVar3 * 4 + 3]
        b1 = local_2c[iVar3 * 4 + 1]
        b2 = local_2c[iVar3 * 4 + 2]
        local_44 = b1 - 0x100 if b1 & 0x80 else b1   # (short)(char) byte
        local_42 = b2 - 0x100 if b2 & 0x80 else b2   # (short)(char) byte
        if (_tg32(iVar4, 0x20) & 0x1000000) == 0:
            local_44 = 0
        # 0x4530b5-0x45323f: record-kind dispatch (jump table 0x453348 /
        # byte table 0x453360; rendered here as the equivalent switch).
        if iVar3 in (5, 6, 7, 8, 9, 10, 0xB, 0xC):
            if (_tg32(iVar4, 0x20) & 4) == 4:
                uVar8 = _tg32(iVar4, 0x1C)              # native LAB_00453205
                local_8 = FUN_0045a4d0(local_84, uVar8, r1c)   # 0x453250
            else:
                local_8 = wseq_field_value_store(iVar4, r1c, local_44, local_84)
        elif iVar3 in (0xD, 0xE, 0xF, 0x10, 0x11):
            if (_tg32(iVar4, 0x20) & 2) == 0:
                local_8 = wseq_field_value_store(iVar4, r1c, local_44, local_84)
            else:
                local_38 = 0x4000000
                uVar8 = _tg32(iVar4, 0x1C)
                local_8 = FUN_0045a4d0(local_84, uVar8, r1c)   # 0x453250
        elif iVar3 in (0x19, 0x1A, 0x2D, 0x2E, 0x30, 0x32):
            if (_tg32(iVar4, 0x20) & 8) == 0:
                local_8 = wseq_field_value_store(iVar4, r1c, local_44, local_84)
            else:
                local_38 = 0x40
                local_8 = FUN_0045a4d0(local_84, _tg32(iVar4, 0x1C), r1c)
                if (_tg32(iVar4, 0x20) & 0x10) != 0:
                    FUN_00453e10(local_c)
        elif iVar3 in (0x1C, 0x1D, 0x1F, 0x28, 0x2A, 0x2B, 0x2C, 0x34):
            uVar2 = _tg32(iVar4, 0x20)
            if (uVar2 & 1) == 0:
                if 0 < _i32(iVar4[0x10 >> 2]):
                    if (uVar7 & 1) == 0:
                        _ts32(iVar4, 0x1C, _tg32(iVar4, 0x8))
                    else:
                        _ts32(iVar4, 0x1C, _tg32(iVar4, 0xC))
                        _ts32(iVar4, 0x10, _i32(iVar4[0x10 >> 2]) - 1)
                if ((uVar2 & 0x18) == 0) or ((uVar2 & 2) != 0):
                    local_8 = wseq_field_value_store(iVar4, r1c, local_44, local_84)
                else:
                    local_38 = (local_38 & 0xFFFF7FFF) | 0x40  # AND CH,0x7f
                    local_8 = FUN_0045a4d0(local_84, _tg32(iVar4, 0x1C), r1c)
                uVar2 = _tg32(iVar4, 0x20)
                if ((uVar2 & 0x1000) != 0) and ((uVar2 & 0x10000) == 0):
                    _ts32(iVar4, 0x20, uVar2 | 0x40000)
                if (_tg32(iVar4, 0x20) & 0x10000) != 0:
                    _ts32(iVar4, 0x20, _tg32(iVar4, 0x20) | 0x80000)
                uVar2 = _tg32(iVar4, 0x20)
                if (((uVar2 & 0x40000) == 0) or ((uVar2 & 0x80000) == 0)) \
                        and ((uVar2 & 0x10) == 0):
                    _ts32(iVar4, 0x20, uVar2 | 0x11)
            elif uVar7 == 2:
                _ts32(iVar4, 0x20, uVar2 | 0x10)
            else:
                _ts32(iVar4, 0x20, uVar2 & 0xFFFFFFEF)
        elif iVar3 == 0x38:
            if (_tg32(iVar4, 0x20) & 0x20) != 0:
                local_38 = 0x4000000
                uVar8 = _tg32(iVar4, 0x1C)              # native LAB_00453205
                local_8 = FUN_0045a4d0(local_84, uVar8, r1c)   # 0x453250
            elif (_tg32(iVar4, 0x20) & 1) == 0:
                _ts32(iVar4, 0x14, 0xC000003B)
        else:
            _ts32(iVar4, 0x14, 0xC0000040)
            return _exit_lab_00453284(param_1, local_14, local_8, local_c, iVar4)
        # 0x45325b-0x4532c6: loop bottom
        _ts32(iVar4, 0x20, _tg32(iVar4, 0x20) & 0xFFEFFFFF)
        if local_8 != 0:
            _ts32(iVar4, 0x14, local_8)
    # native do-while(true) — no loop exit other than returns above


# Legacy aliases added by the RUNNABLE stage (raw-name importers).
FUN_00452cd0 = wseq_record_emit_engine  # legacy alias for raw importers
