"""format_statement_compiler (FUN_00455780) — FORRTL FORMAT-statement
compiler front end: character-class-driven token walk with nested
switch dispatch (Pansym98.exe).

Native address range: 0x455780 .. 0x456544 (exclusive end), 3524 addresses,
359 basic blocks (Ghidra 12.2).
Native signature:  int FUN_00455780(int *param_1,int *param_2)   [cdecl]
Frame:             PUSH EBP; MOV EBP,ESP; SUB ESP,0x44 (locals
                   [EBP-0x44]=local_48, [EBP-0x40]=local_44,
                   [EBP-0x3c]=local_40, [EBP-0x38]=local_3c,
                   [EBP-0x34]=local_38, [EBP-0x30]=local_34,
                   [EBP-0x2c]=local_30, [EBP-0x28]=local_2c,
                   [EBP-0x24]=local_28, [EBP-0x20]=local_24,
                   [EBP-0x1c]=local_20, [EBP-0x18]=local_1c,
                   [EBP-0x14]=local_18, [EBP-0x10]=local_14,
                   [EBP-0xc]=local_10, [EBP-8]=local_c, [EBP-4]=local_5,
                   [EBP+8]=param_1, [EBP+0xc]=param_2); PUSH EBX/ESI/EDI
Globals touched:   DAT_0047b1c4 (0x47b1c4, byte classification table),
                   s_E__forrtl_build_for_fmt_comp_c_00484188 (0x484188)
Calls:             FUN_00459990 (0x459990); FUN_00459a00 (0x459a00);
                   FUN_00456760 (0x456760, error_report_basic); FUN_004565c0
                   (0x4565c0, format_token_serialize)
Callers:           0x444f80, 0x4467f0, 0x449050

Translation notes:
- FORMAT-statement compiler front end.  Allocates a 0x200-byte work area
  through FUN_00459990(0x200,0,&local_24), then walks the format string
  (cursor at fmt_ctx[2]) with a do-while over local_20 < local_14,
  classifying each character through the byte table at
  g_format_char_class_table
  (case-folded a-z -> A-Z before the lookup, MOVSX indexing so bytes
  >= 0x80 read the 128 bytes *preceding* the table).  Compiled tokens go
  through format_token_serialize(&local_48); local_48 - local_40 is the number of
  bytes emitted so far (local_40 stays 0).
- The classification table was read from the binary via a targeted REA
  spot-check (evidence ev_660c86b1..., ev_05ca081f...): 128 bytes at
  0x47b144 (reachable through negative signed indices) followed by the
  128 bytes at 0x47b1c4.  Bytes of DAT_0047b1c4 past offset 0x7f are
  unreachable through the sign-extended index and are not modelled.
- The contiguous locals local_48..local_28 form the 9-dword compile-state
  block that format_token_serialize receives as a single int* (verified against the
  format_token_serialize listing: [0]=write cursor, [1]=capacity in 0x200 blocks
  (local_44, initialised 1), [2]=bytes used (local_40, initialised 0),
  [3]=token code (local_3c), [4]=sub-state (local_38), [5]=source dword
  (local_34), [6]=length (local_30), [7]=flag (local_2c), [8]=field
  (local_28)).  Each call site packs these nine locals into _st9 and
  unpacks them afterwards, modelling the native by-reference pass.
- local_48 - local_40 (cursor minus used count, advanced in lockstep by
  format_token_serialize) is the work-area base pointer handed to FUN_00459a00 and
  stored through out_area; rendered via the _wbase() helper.
- pcVar9 / local_c / pcVar5 are format-string cursors ("PTR", buf, off);
  pcVar3/pcVar6/pcVar7/local_34/local_30/local_2c/local_28 are small
  integers kept natively as char* (digit accumulators, counts, flags).
- fmt_ctx is modelled as a sequence: fmt_ctx[0] is the unit number used
  in error messages (clamped to 0x50), fmt_ctx[2] the format cursor.
  out_area is modelled as a one-element list (native int* out-param).
- The nested-switch gotos are rendered with the same LAB_ label names;
  `goto LAB_00456237` is modelled with the _to_56237 flag, which exits
  to the success path (LAB_004562ce) when local_1c == 0 and otherwise
  joins the loop tail.


Moved from the flat ``port_sync/FUN_00455780.py`` to
``pansym/runtime/forrtl/format_statement_compiler.py`` (deep-refactor step 14,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_00455780.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations

from pansym.native.heap import FUN_00459990  # native 0x459990 (this slice, later batch)
from pansym.runtime.forrtl.free_notify_callback import FUN_00459a00  # native 0x459a00 (this slice, later batch)
from pansym.runtime.forrtl.error_report_basic import error_report_basic  # native 0x456760
from pansym.runtime.forrtl.format_token_serialize import format_token_serialize  # native 0x4565c0


class _Ref:
    """Opaque native address marker (string literal in .rdata)."""
    __slots__ = ("addr", "note")

    def __init__(self, addr, note=""):
        self.addr = addr
        self.note = note

    def __repr__(self):
        return f"_Ref(0x{self.addr:08x})"


def _i32(x):
    """Wrap to signed 32-bit, modelling x86 32-bit register arithmetic."""
    x &= 0xFFFFFFFF
    return x - 0x100000000 if x & 0x80000000 else x


def _u32(x):
    """Unsigned 32-bit view of a value."""
    return x & 0xFFFFFFFF


def _i8(x):
    """Wrap to signed 8-bit (MOVSX of a byte)."""
    x &= 0xFF
    return x - 0x100 if x & 0x80 else x


def _buf_base(p):
    """Normalize a ("PTR", buf, off) tuple / raw bytearray to (buf, off).

    Accepts both the 3-tuple ("PTR", buf, off) cursor shape and the
    bare (buf, off) 2-tuple."""
    if isinstance(p, tuple):
        if len(p) >= 3 and p[0] == "PTR":
            return p[1], p[2]
        return p[0], p[1]
    return p, 0


SRC_REF_FORRTL_FOR_FMT_COMP_C = _Ref(0x484188,
                                        "E:\\forrtl_build\\for_fmt_comp.c")

# Classification table at 0x47b1c4 with its 128 reachable preceding bytes
# at 0x47b144 (native index is the sign-extended char, so byte values
# 0x80..0xff index -128..-1).  Read from the binary via targeted REA
# spot-check (see docstring); UNRESOLVED: none for offsets -128..0x7f.
g_format_char_class_table = bytearray((
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x01, 0x00, 0x00, 0x00, 0x7c, 0x3d, 0x48, 0x00, 0x06, 0x00, 0x00, 0x00,
    0x02, 0x00, 0x00, 0x00, 0x84, 0x3d, 0x48, 0x00, 0x08, 0x00, 0x00, 0x00,
    0x03, 0x00, 0x00, 0x00, 0x90, 0x3d, 0x48, 0x00, 0x06, 0x00, 0x00, 0x00,
    0x04, 0x00, 0x00, 0x00, 0x98, 0x3d, 0x48, 0x00, 0x06, 0x00, 0x00, 0x00,
    0x05, 0x00, 0x00, 0x00, 0xa0, 0x3d, 0x48, 0x00, 0x06, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x01, 0x00, 0x00, 0x00, 0xa8, 0x3d, 0x48, 0x00, 0x02, 0x00, 0x00, 0x00,
    0x02, 0x00, 0x00, 0x00, 0xac, 0x3d, 0x48, 0x00, 0x03, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x80, 0x3f,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x1c, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x1c, 0x00, 0x0b, 0x00, 0x07, 0x00, 0x00, 0x00, 0x0b, 0x04,
    0x05, 0x00, 0x02, 0x09, 0x01, 0x0a, 0x06, 0x03, 0x03, 0x03, 0x03, 0x03,
    0x03, 0x03, 0x03, 0x03, 0x03, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x0c,
    0x0d, 0x00, 0x0e, 0x0f, 0x10, 0x11, 0x12, 0x13, 0x00, 0x00, 0x14, 0x00,
    0x00, 0x15, 0x16, 0x17, 0x00, 0x18, 0x19, 0x00, 0x00, 0x00, 0x00, 0x1a,
    0x00, 0x1b, 0x00, 0x1d, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x02, 0x00, 0x01, 0x00, 0x02, 0x00, 0x02, 0x00,
    0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x1d, 0x01,
    0x1e, 0x01, 0x1f, 0x01, 0x21, 0x01, 0x22, 0x01, 0x25, 0x01, 0x26, 0x01,
    0x28, 0x01, 0x2a, 0x02, 0x00, 0x02, 0x00, 0x03, 0x00, 0x03, 0x20, 0x04,
    0x00, 0x03, 0x00, 0x03, 0x23, 0x04, 0x00, 0x00, 0x00, 0x03, 0x00, 0x02,
    0x00, 0x00, 0x00, 0x03, 0x00, 0x00, 0x00, 0x03, 0x00, 0x01, 0x2d, 0x00,
    0x00, 0x03, 0x00, 0x01, 0x2f, 0x03, 0x30, 0x04, 0x00, 0x01, 0x32, 0x03,
    0x33, 0x04, 0x00,
))


def _classify(ch: int) -> int:
    """MOVSX EBX,byte ptr [EBX + 0x47b1c4]: signed-char index lookup."""
    return _i8(g_format_char_class_table[_i8(ch) + 128])


def _advance(cur, n: int = 1):
    """Cursor + n (native pointer arithmetic)."""
    buf, off = _buf_base(cur)
    return ("PTR", buf, off + n)


def format_statement_compiler(fmt_ctx, out_area) -> int:
    """Mirror of 0x455780..0x456543.

    fmt_ctx: sequence; fmt_ctx[0] unit number, fmt_ctx[2] the format
    string ("PTR", buf, off).  out_area: one-element list (native int*).
    Returns: 0 on success, else a status (0xC000003E = -0x3fffffc2 on the
    FUN_00459a00-failure paths) or an error from the callees.
    """
    # 0x455790-0x4557a5: allocate the 0x200-byte work area
    _out24 = [None]
    iVar1 = FUN_00459990(0x200, 0, _out24)
    if _i32(iVar1) != 0:
        return iVar1
    local_24 = _out24[0]
    local_48 = local_24
    iVar1 = 0
    local_c = fmt_ctx[2]
    pcVar3 = 0
    local_44 = 1
    bVar8 = False
    local_34 = 0
    local_30 = 0
    local_2c = 0
    local_28 = 0
    local_40 = 0
    local_38 = 0
    local_14 = 0x7FFFFFFF
    local_10 = 0
    local_1c = 0

    def _wbase():
        # native local_48 - local_40: the cursor minus the used-byte
        # count is the work-area base pointer (format_token_serialize advances
        # cursor and used count in lockstep).
        return ("PTR", local_48[0], local_48[1] - local_40)
    _sbuf, _soff = _buf_base(local_c)
    if _sbuf[_soff] == 0x20:
        # 0x4557de-0x4557f2: skip leading spaces
        while True:
            local_c = _advance(local_c, 1)
            local_14 = local_14 - 1
            _sbuf, _soff = _buf_base(local_c)
            if _sbuf[_soff] != 0x20:
                break
    _sbuf, _soff = _buf_base(local_c)
    if _sbuf[_soff] == 0x28:  # '('
        local_20 = 0
        pcVar6 = 0
        if 0 < local_14:
            while True:
                # 0x455835-0x4558a1: read char, case-fold, classify
                pcVar9 = local_c
                _sbuf, _soff = _buf_base(local_c)
                local_5 = _sbuf[_soff]
                pcVar5 = _advance(local_c, 1)
                if 0x60 < local_5 < 0x7B:
                    local_5 = local_5 - 0x20
                _cbuf, _coff = _buf_base(pcVar5)
                cVar4 = _cbuf[_coff]
                if 0x60 < cVar4 < 0x7B:
                    cVar4 = cVar4 - 0x20
                local_18 = local_5
                pcVar7 = pcVar6
                cls = _classify(local_18)
                # native: MOVSX; DEC; unsigned-compare vs 0x1c
                _to_56237 = False
                if cls == 1:
                    # 0x4558a8
                    if local_10 == 0 and not bVar8:
                        local_10 = -1
                        local_c = pcVar5
                        _to_56237 = True
                    else:
                        iVar1 = _i32(fmt_ctx[0])
                        if 0x50 < iVar1:
                            iVar1 = 0x50
                        local_c = pcVar5
                        error_report_basic(0x4000003A, 2, iVar1, pcVar9)
                        iVar1 = FUN_00459a00(_wbase())
                        bVar8 = iVar1 == 0
                        # goto LAB_00456532
                        if bVar8:
                            return -0x3FFFFFC2
                        return iVar1
                elif cls == 2:
                    # 0x4558bd
                    if local_10 == 0 and not bVar8:
                        local_10 = 1
                        # break (loop tail)
                    else:
                        iVar1 = _i32(fmt_ctx[0])
                        # joined_r0x00456482
                        if 0x50 < iVar1:
                            iVar1 = 0x50
                        local_c = pcVar5
                        error_report_basic(0x4000003A, 2, iVar1, pcVar9)
                        iVar1 = _wbase()
                        # LAB_00456528
                        iVar1 = FUN_00459a00(iVar1)
                        bVar8 = iVar1 == 0
                        if bVar8:
                            return -0x3FFFFFC2
                        return iVar1
                elif cls == 3:
                    # 0x4558c7: digit accumulation
                    bVar8 = True
                    pcVar7 = (local_18 - 0x30) + pcVar6 * 10
                elif cls == 4:
                    # 0x4558dd
                    if local_1c != 0:
                        if local_3c != 0 or local_10 == -1:
                            # LAB_00456368
                            iVar1 = _i32(fmt_ctx[0])
                            if iVar1 < 0x51:
                                pass
                            else:
                                iVar1 = 0x50
                                local_c = pcVar5
                                # LAB_00455810
                                error_report_basic(0x4000003A, 2, iVar1, pcVar9)
                                iVar1 = FUN_00459a00(_wbase())
                                bVar8 = iVar1 == 0
                                if bVar8:
                                    return -0x3FFFFFC2
                                return iVar1
                            # LAB_0045640d
                            local_c = pcVar5
                            pcVar9 = _advance(local_c, -1)
                            error_report_basic(0x4000003A, 2, iVar1, pcVar9)
                            iVar1 = FUN_00459a00(_wbase())
                            bVar8 = iVar1 == 0
                            if bVar8:
                                return -0x3FFFFFC2
                            return iVar1
                        local_38 = 1
                        local_34 = pcVar6
                        if pcVar6 < 2:
                            local_34 = 1
                        local_3c = 3
                        local_c = pcVar5
                        _st9 = [local_48, local_44, local_40, local_3c, local_38,
                                local_34, local_30, local_2c, local_28]
                        iVar1 = format_token_serialize(_st9)
                        (local_48, local_44, local_40, local_3c, local_38,
                         local_30, local_2c, local_28) = _st9
                        if iVar1 != 0:
                            # LAB_0045635a -> LAB_004564a2
                            iVar2 = FUN_00459a00(_wbase())
                            if iVar2 == 0:
                                return iVar1
                            return iVar2
                        pcVar6 = 0
                        bVar8 = False
                        local_34 = 0
                        local_30 = 0
                        local_2c = 0
                        local_28 = 0
                        local_38 = 0
                        # LAB_00455968
                        local_1c = local_1c + 1
                        iVar1 = local_38
                        pcVar3 = local_34
                        pcVar7 = pcVar6
                        if 8 < local_1c:
                            # LAB_00456450
                            iVar1 = _i32(fmt_ctx[0])
                            pcVar5 = local_c
                            if 0x50 < iVar1:
                                iVar1 = 0x50
                            # LAB_0045640d
                            local_c = pcVar5
                            pcVar9 = _advance(local_c, -1)
                            error_report_basic(0x4000003A, 2, iVar1, pcVar9)
                            iVar1 = FUN_00459a00(_wbase())
                            bVar8 = iVar1 == 0
                            if bVar8:
                                return -0x3FFFFFC2
                            return iVar1
                        _to_56237 = True
                    else:
                        local_3c = 1
                        local_c = pcVar5
                        _st9 = [local_48, local_44, local_40, local_3c, local_38,
                                local_34, local_30, local_2c, local_28]
                        local_18 = format_token_serialize(_st9)
                        (local_48, local_44, local_40, local_3c, local_38,
                         local_30, local_2c, local_28) = _st9
                        if local_18 == 0:
                            local_18 = 0
                            # LAB_00455968
                            local_1c = local_1c + 1
                            iVar1 = local_38
                            pcVar3 = local_34
                            pcVar7 = pcVar6
                            if 8 < local_1c:
                                iVar1 = _i32(fmt_ctx[0])
                                pcVar5 = local_c
                                if 0x50 < iVar1:
                                    iVar1 = 0x50
                                local_c = pcVar5
                                pcVar9 = _advance(local_c, -1)
                                error_report_basic(0x4000003A, 2, iVar1, pcVar9)
                                iVar1 = FUN_00459a00(_wbase())
                                bVar8 = iVar1 == 0
                                if bVar8:
                                    return -0x3FFFFFC2
                                return iVar1
                            _to_56237 = True
                        else:
                            # LAB_0045634c -> LAB_00456460
                            iVar1 = _wbase()
                            iVar1 = FUN_00459a00(iVar1)
                            if iVar1 == 0:
                                return local_18
                            return iVar1
                elif cls == 5:
                    # 0x45599b
                    local_c = pcVar5
                    if local_1c != 0 and local_10 == 0:
                        if bVar8:
                            local_38 = iVar1 + 1
                            if iVar1 == 1:
                                local_30 = pcVar6
                            elif iVar1 == 2:
                                local_2c = pcVar6
                            else:
                                if iVar1 != 3:
                                    # LAB_00456385
                                    local_c = pcVar5
                                    iVar1 = FUN_00459a00(_wbase())
                                    bVar8 = iVar1 == 0
                                    if bVar8:
                                        return -0x3FFFFFC2
                                    return iVar1
                                local_28 = pcVar6
                            pcVar6 = 0
                            bVar8 = False
                        if local_3c != 0:
                            _st9 = [local_48, local_44, local_40, local_3c, local_38,
                                    local_34, local_30, local_2c, local_28]
                            iVar1 = format_token_serialize(_st9)
                            (local_48, local_44, local_40, local_3c, local_38,
                             local_30, local_2c, local_28) = _st9
                            if iVar1 != 0:
                                # LAB_0045639d -> LAB_004564a2
                                iVar2 = FUN_00459a00(_wbase())
                                if iVar2 == 0:
                                    return iVar1
                                return iVar2
                            pcVar6 = 0
                            bVar8 = False
                            local_34 = 0
                            local_30 = 0
                            local_2c = 0
                            local_28 = 0
                            local_38 = 0
                        if local_1c != 1:
                            local_3c = 4
                            _st9 = [local_48, local_44, local_40, local_3c, local_38,
                                    local_34, local_30, local_2c, local_28]
                            local_18 = format_token_serialize(_st9)
                            (local_48, local_44, local_40, local_3c, local_38,
                             local_30, local_2c, local_28) = _st9
                            if local_18 != 0:
                                # LAB_004563ab -> LAB_00456460
                                iVar1 = _wbase()
                                iVar1 = FUN_00459a00(iVar1)
                                if iVar1 == 0:
                                    return local_18
                                return iVar1
                            local_1c = local_1c - 1
                            local_18 = 0
                            iVar1 = local_38
                            pcVar3 = local_34
                            pcVar7 = pcVar6
                            _to_56237 = True
                        else:
                            local_3c = 2
                            _st9 = [local_48, local_44, local_40, local_3c, local_38,
                                    local_34, local_30, local_2c, local_28]
                            iVar1 = format_token_serialize(_st9)
                            (local_48, local_44, local_40, local_3c, local_38,
                             local_30, local_2c, local_28) = _st9
                            if iVar1 != 0:
                                # LAB_00456499 -> LAB_004564a2
                                iVar2 = FUN_00459a00(_wbase())
                                if iVar2 == 0:
                                    return iVar1
                                return iVar2
                            # LAB_004562ce
                            out_area[0] = _wbase()
                            iVar1 = 0
                            return iVar1
                    else:
                        # LAB_00456450
                        iVar1 = _i32(fmt_ctx[0])
                        pcVar5 = local_c
                        if 0x50 < iVar1:
                            iVar1 = 0x50
                        # LAB_0045640d
                        local_c = pcVar5
                        pcVar9 = _advance(local_c, -1)
                        error_report_basic(0x4000003A, 2, iVar1, pcVar9)
                        iVar1 = FUN_00459a00(_wbase())
                        bVar8 = iVar1 == 0
                        if bVar8:
                            return -0x3FFFFFC2
                        return iVar1
                elif cls == 6:
                    # 0x4559c4
                    if local_10 == 0:
                        local_c = pcVar5
                        if local_3c != 0:
                            if bVar8:
                                local_38 = iVar1 + 1
                                if iVar1 == 1:
                                    local_30 = pcVar6
                                elif iVar1 == 2:
                                    local_2c = pcVar6
                                else:
                                    if iVar1 != 3:
                                        # LAB_00456385
                                        local_c = pcVar5
                                        iVar1 = FUN_00459a00(_wbase())
                                        bVar8 = iVar1 == 0
                                        if bVar8:
                                            return -0x3FFFFFC2
                                        return iVar1
                                    local_28 = pcVar6
                            _st9 = [local_48, local_44, local_40, local_3c, local_38,
                                    local_34, local_30, local_2c, local_28]
                            iVar1 = format_token_serialize(_st9)
                            (local_48, local_44, local_40, local_3c, local_38,
                             local_30, local_2c, local_28) = _st9
                            if iVar1 != 0:
                                # LAB_0045639d -> LAB_004564a2
                                iVar2 = FUN_00459a00(_wbase())
                                if iVar2 == 0:
                                    return iVar1
                                return iVar2
                            pcVar6 = 0
                            bVar8 = False
                            local_34 = 0
                            local_30 = 0
                            local_2c = 0
                            local_28 = 0
                            local_38 = 0
                        local_3c = 0x12
                        if bVar8:
                            local_34 = pcVar6
                        _st9 = [local_48, local_44, local_40, local_3c, local_38,
                                local_34, local_30, local_2c, local_28]
                        iVar1 = format_token_serialize(_st9)
                        (local_48, local_44, local_40, local_3c, local_38,
                         local_30, local_2c, local_28) = _st9
                        # joined_r0x0045621a
                        if iVar1 != 0:
                            # LAB_00456499 -> LAB_004564a2
                            iVar2 = FUN_00459a00(_wbase())
                            if iVar2 == 0:
                                return iVar1
                            return iVar2
                        # LAB_00456220
                        bVar8 = False
                        local_34 = 0
                        local_30 = 0
                        local_2c = 0
                        local_28 = 0
                        local_38 = 0
                        iVar1 = 0
                        pcVar3 = 0
                        pcVar7 = 0
                        _to_56237 = True
                    else:
                        # LAB_00456368
                        iVar1 = _i32(fmt_ctx[0])
                        if iVar1 < 0x51:
                            # LAB_0045640d
                            local_c = pcVar5
                            pcVar9 = _advance(local_c, -1)
                            error_report_basic(0x4000003A, 2, iVar1, pcVar9)
                            iVar1 = FUN_00459a00(_wbase())
                            bVar8 = iVar1 == 0
                            if bVar8:
                                return -0x3FFFFFC2
                            return iVar1
                        iVar1 = 0x50
                        local_c = pcVar5
                        # LAB_00455810
                        error_report_basic(0x4000003A, 2, iVar1, pcVar9)
                        iVar1 = FUN_00459a00(_wbase())
                        bVar8 = iVar1 == 0
                        if bVar8:
                            return -0x3FFFFFC2
                        return iVar1
                elif cls == 7 or cls == 0x1D:
                    # 0x455a2e / shared
                    if local_10 == 0:
                        local_c = pcVar5
                        if local_3c != 0:
                            if bVar8:
                                local_38 = iVar1 + 1
                                if iVar1 == 1:
                                    local_30 = pcVar6
                                elif iVar1 == 2:
                                    local_2c = pcVar6
                                else:
                                    if iVar1 != 3:
                                        # LAB_00456385
                                        local_c = pcVar5
                                        iVar1 = FUN_00459a00(_wbase())
                                        bVar8 = iVar1 == 0
                                        if bVar8:
                                            return -0x3FFFFFC2
                                        return iVar1
                                    local_28 = pcVar6
                            _st9 = [local_48, local_44, local_40, local_3c, local_38,
                                    local_34, local_30, local_2c, local_28]
                            iVar1 = format_token_serialize(_st9)
                            (local_48, local_44, local_40, local_3c, local_38,
                             local_30, local_2c, local_28) = _st9
                            if iVar1 != 0:
                                # LAB_0045639d -> LAB_004564a2
                                iVar2 = FUN_00459a00(_wbase())
                                if iVar2 == 0:
                                    return iVar1
                                return iVar2
                            pcVar6 = 0
                            bVar8 = False
                            local_34 = 0
                            local_30 = 0
                            local_2c = 0
                            local_28 = 0
                            local_38 = 0
                        local_3c = 0x10
                        # LAB_00455dac
                        _st9 = [local_48, local_44, local_40, local_3c, local_38,
                                local_34, local_30, local_2c, local_28]
                        local_18 = format_token_serialize(_st9)
                        (local_48, local_44, local_40, local_3c, local_38,
                         local_30, local_2c, local_28) = _st9
                        if local_18 != 0:
                            # LAB_0045634c -> LAB_00456460
                            iVar1 = _wbase()
                            iVar1 = FUN_00459a00(iVar1)
                            if iVar1 == 0:
                                return local_18
                            return iVar1
                        local_18 = 0
                        iVar1 = local_38
                        pcVar3 = local_34
                        pcVar7 = pcVar6
                        _to_56237 = True
                    else:
                        # LAB_004563b9
                        iVar1 = _i32(fmt_ctx[0])
                        if iVar1 < 0x51:
                            # LAB_0045640d
                            local_c = pcVar5
                            pcVar9 = _advance(local_c, -1)
                            error_report_basic(0x4000003A, 2, iVar1, pcVar9)
                            iVar1 = FUN_00459a00(_wbase())
                            bVar8 = iVar1 == 0
                            if bVar8:
                                return -0x3FFFFFC2
                            return iVar1
                        iVar1 = 0x50
                        local_c = pcVar5
                        error_report_basic(0x4000003A, 2, iVar1, pcVar9)
                        iVar1 = FUN_00459a00(_wbase())
                        bVar8 = iVar1 == 0
                        if bVar8:
                            return -0x3FFFFFC2
                        return iVar1
                elif cls == 8:
                    # 0x455b1f
                    if local_10 != 0:
                        # LAB_004563b9
                        iVar1 = _i32(fmt_ctx[0])
                        if iVar1 < 0x51:
                            local_c = pcVar5
                            pcVar9 = _advance(local_c, -1)
                            error_report_basic(0x4000003A, 2, iVar1, pcVar9)
                            iVar1 = FUN_00459a00(_wbase())
                            bVar8 = iVar1 == 0
                            if bVar8:
                                return -0x3FFFFFC2
                            return iVar1
                        iVar1 = 0x50
                        local_c = pcVar5
                        error_report_basic(0x4000003A, 2, iVar1, pcVar9)
                        iVar1 = FUN_00459a00(_wbase())
                        bVar8 = iVar1 == 0
                        if bVar8:
                            return -0x3FFFFFC2
                        return iVar1
                    local_c = pcVar5
                    if local_3c != 0:
                        if bVar8:
                            local_38 = iVar1 + 1
                            if iVar1 == 1:
                                local_30 = pcVar6
                            elif iVar1 == 2:
                                local_2c = pcVar6
                            else:
                                if iVar1 != 3:
                                    # LAB_00456385
                                    local_c = pcVar5
                                    iVar1 = FUN_00459a00(_wbase())
                                    bVar8 = iVar1 == 0
                                    if bVar8:
                                        return -0x3FFFFFC2
                                    return iVar1
                                local_28 = pcVar6
                        _st9 = [local_48, local_44, local_40, local_3c, local_38,
                                local_34, local_30, local_2c, local_28]
                        iVar1 = format_token_serialize(_st9)
                        (local_48, local_44, local_40, local_3c, local_38,
                         local_30, local_2c, local_28) = _st9
                        if iVar1 != 0:
                            # LAB_0045639d -> LAB_004564a2
                            iVar2 = FUN_00459a00(_wbase())
                            if iVar2 == 0:
                                return iVar1
                            return iVar2
                        pcVar6 = 0
                        bVar8 = False
                        local_34 = 0
                        local_30 = 0
                        local_2c = 0
                        local_28 = 0
                        local_38 = 0
                    local_3c = 0x11
                    # LAB_00455dac
                    _st9 = [local_48, local_44, local_40, local_3c, local_38,
                            local_34, local_30, local_2c, local_28]
                    local_18 = format_token_serialize(_st9)
                    (local_48, local_44, local_40, local_3c, local_38,
                     local_30, local_2c, local_28) = _st9
                    if local_18 != 0:
                        iVar1 = _wbase()
                        iVar1 = FUN_00459a00(iVar1)
                        if iVar1 == 0:
                            return local_18
                        return iVar1
                    local_18 = 0
                    iVar1 = local_38
                    pcVar3 = local_34
                    pcVar7 = pcVar6
                    _to_56237 = True
                elif cls == 9:
                    # 0x455b73
                    if local_3c == 0:
                        local_c = pcVar5
                        if not bVar8:
                            if local_10 == 0:
                                pass  # break (loop tail)
                            else:
                                # LAB_00456450
                                iVar1 = _i32(fmt_ctx[0])
                                pcVar5 = local_c
                                if 0x50 < iVar1:
                                    iVar1 = 0x50
                                local_c = pcVar5
                                pcVar9 = _advance(local_c, -1)
                                error_report_basic(0x4000003A, 2, iVar1, pcVar9)
                                iVar1 = FUN_00459a00(_wbase())
                                bVar8 = iVar1 == 0
                                if bVar8:
                                    return -0x3FFFFFC2
                                return iVar1
                        else:
                            # LAB_00456450
                            iVar1 = _i32(fmt_ctx[0])
                            pcVar5 = local_c
                            if 0x50 < iVar1:
                                iVar1 = 0x50
                            local_c = pcVar5
                            pcVar9 = _advance(local_c, -1)
                            error_report_basic(0x4000003A, 2, iVar1, pcVar9)
                            iVar1 = FUN_00459a00(_wbase())
                            bVar8 = iVar1 == 0
                            if bVar8:
                                return -0x3FFFFFC2
                            return iVar1
                    else:
                        if bVar8:
                            local_38 = iVar1 + 1
                            if iVar1 == 1:
                                local_30 = pcVar6
                            elif iVar1 == 2:
                                local_2c = pcVar6
                            else:
                                if iVar1 != 3:
                                    # LAB_00456385
                                    local_c = pcVar5
                                    iVar1 = FUN_00459a00(_wbase())
                                    bVar8 = iVar1 == 0
                                    if bVar8:
                                        return -0x3FFFFFC2
                                    return iVar1
                                local_28 = pcVar6
                        local_c = pcVar5
                        _st9 = [local_48, local_44, local_40, local_3c, local_38,
                                local_34, local_30, local_2c, local_28]
                        iVar1 = format_token_serialize(_st9)
                        (local_48, local_44, local_40, local_3c, local_38,
                         local_30, local_2c, local_28) = _st9
                        if iVar1 != 0:
                            # LAB_0045635a -> LAB_004564a2
                            iVar2 = FUN_00459a00(_wbase())
                            if iVar2 == 0:
                                return iVar1
                            return iVar2
                        # LAB_00456220
                        bVar8 = False
                        local_34 = 0
                        local_30 = 0
                        local_2c = 0
                        local_28 = 0
                        local_38 = 0
                        iVar1 = 0
                        pcVar3 = 0
                        pcVar7 = 0
                        _to_56237 = True
                elif cls == 10:
                    # 0x455c04
                    if (local_3c == 0 or not bVar8 or local_10 != 0
                            or 2 < iVar1):
                        # switchD_00455885_default -> joined_r0x004564ef
                        iVar1 = _i32(fmt_ctx[0])
                        local_c = pcVar5
                        if 0x50 < iVar1:
                            iVar1 = 0x50
                        error_report_basic(0x4000003A, 2, iVar1,
                                     _advance(local_c, -1))
                        iVar1 = _wbase()
                        iVar1 = FUN_00459a00(iVar1)
                        bVar8 = iVar1 == 0
                        if bVar8:
                            return -0x3FFFFFC2
                        return iVar1
                    iVar1 = iVar1 + 1
                    pcVar7 = 0
                    local_38 = iVar1
                    local_30 = pcVar6
                elif cls == 0x0B:
                    # 0x455c22
                    if local_10 == 0 and not (bVar8 and local_3c == 0):
                        local_c = pcVar5
                        if bVar8:
                            local_38 = iVar1 + 1
                            if iVar1 == 1:
                                local_30 = pcVar6
                            elif iVar1 == 2:
                                local_2c = pcVar6
                            else:
                                if iVar1 != 3:
                                    # LAB_00456385
                                    local_c = pcVar5
                                    iVar1 = FUN_00459a00(_wbase())
                                    bVar8 = iVar1 == 0
                                    if bVar8:
                                        return -0x3FFFFFC2
                                    return iVar1
                                local_28 = pcVar6
                            _st9 = [local_48, local_44, local_40, local_3c, local_38,
                                    local_34, local_30, local_2c, local_28]
                            iVar1 = format_token_serialize(_st9)
                            (local_48, local_44, local_40, local_3c, local_38,
                             local_30, local_2c, local_28) = _st9
                            if iVar1 != 0:
                                # LAB_0045639d -> LAB_004564a2
                                iVar2 = FUN_00459a00(_wbase())
                                if iVar2 == 0:
                                    return iVar1
                                return iVar2
                            local_30 = 0
                            local_2c = 0
                            local_28 = 0
                        local_38 = 2
                        local_34 = local_c
                        iVar1 = 0
                        while True:
                            pcVar9 = local_c
                            iVar2 = iVar1
                            local_c = _advance(pcVar9, 1)
                            local_14 = local_14 - 1
                            iVar1 = iVar2 + 1
                            _cb, _co = _buf_base(pcVar9)
                            if _cb[_co] != local_5:
                                break
                        _cb, _co = _buf_base(local_c)
                        if _cb[_co] == local_5:
                            iVar1 = iVar2 + 2
                        if iVar1 != 1:
                            local_30 = iVar1 - 1
                            # LAB_00455f6a
                            local_38 = 2
                            local_3c = 0x1C
                            _st9 = [local_48, local_44, local_40, local_3c, local_38,
                                    local_34, local_30, local_2c, local_28]
                            iVar1 = format_token_serialize(_st9)
                            (local_48, local_44, local_40, local_3c, local_38,
                             local_30, local_2c, local_28) = _st9
                            if iVar1 != 0:
                                # LAB_0045639d -> LAB_004564a2
                                iVar2 = FUN_00459a00(_wbase())
                                if iVar2 == 0:
                                    return iVar1
                                return iVar2
                            # LAB_00456220
                            bVar8 = False
                            local_34 = 0
                            local_30 = 0
                            local_2c = 0
                            local_28 = 0
                            local_38 = 0
                            iVar1 = 0
                            pcVar3 = 0
                            pcVar7 = 0
                            _to_56237 = True
                        else:
                            _cb, _co = _buf_base(pcVar9)
                            if _cb[_co - 2] != local_5:
                                # LAB_00456220 -> ... -> LAB_00455810
                                iVar1 = _i32(fmt_ctx[0])
                                if 0x50 < iVar1:
                                    iVar1 = 0x50
                                error_report_basic(0x4000003A, 2, iVar1, pcVar9)
                                iVar1 = FUN_00459a00(_wbase())
                                bVar8 = iVar1 == 0
                                if bVar8:
                                    return -0x3FFFFFC2
                                return iVar1
                            # LAB_00456220
                            bVar8 = False
                            local_34 = 0
                            local_30 = 0
                            local_2c = 0
                            local_28 = 0
                            local_38 = 0
                            iVar1 = 0
                            pcVar3 = 0
                            pcVar7 = 0
                            _to_56237 = True
                    else:
                        # LAB_0045648d -> joined_r0x0045641f
                        iVar1 = _i32(fmt_ctx[0])
                        if 0x50 < iVar1:
                            iVar1 = 0x50
                        local_c = pcVar5
                        error_report_basic(0x4000003A, 2, iVar1, pcVar9)
                        iVar1 = FUN_00459a00(_wbase())
                        bVar8 = iVar1 == 0
                        if bVar8:
                            return -0x3FFFFFC2
                        return iVar1
                elif cls == 0x0C:
                    # 0x455cf9
                    if local_10 != 0 or local_3c != 0:
                        # LAB_0045647a -> joined_r0x00456482
                        iVar1 = _i32(fmt_ctx[0])
                        if 0x50 < iVar1:
                            iVar1 = 0x50
                        local_c = pcVar5
                        error_report_basic(0x4000003A, 2, iVar1, pcVar9)
                        iVar1 = _wbase()
                        iVar1 = FUN_00459a00(iVar1)
                        bVar8 = iVar1 == 0
                        if bVar8:
                            return -0x3FFFFFC2
                        return iVar1
                    local_3c = 0x13
                    local_c = pcVar5
                    if bVar8:
                        # joined_r0x00455e45
                        if pcVar3 != 0:
                            # LAB_004563e8 -> LAB_00456530
                            iVar1 = FUN_00459a00(_wbase())
                            bVar8 = iVar1 == 0
                            if bVar8:
                                return -0x3FFFFFC2
                            return iVar1
                        iVar1 = 1
                        local_38 = 1
                        bVar8 = False
                        pcVar3 = pcVar6
                        pcVar7 = 0
                        local_34 = pcVar6
                        pcVar5 = local_c
                        # break (loop tail)
                    else:
                        # joined_r0x00455e52
                        if pcVar3 != 0:
                            iVar1 = FUN_00459a00(_wbase())
                            bVar8 = iVar1 == 0
                            if bVar8:
                                return -0x3FFFFFC2
                            return iVar1
                        iVar1 = 1
                        pcVar3 = 1
                        local_38 = 1
                        local_34 = 1
                        pcVar5 = local_c
                elif cls == 0x0D:
                    # 0x455d52
                    if cVar4 == 0x4E or cVar4 == 0x5A:  # 'N' / 'Z'
                        if not bVar8 and local_10 == 0 and local_3c == 0:
                            _cb, _co = _buf_base(pcVar5)
                            cVar4 = _cb[_co]
                            local_c = _advance(local_c, 2)
                            if 0x60 < cVar4 < 0x7B:
                                cVar4 = cVar4 - 0x20
                            local_14 = local_14 - 1
                            if cVar4 == 0x4E:
                                local_3c = 5
                            elif cVar4 == 0x5A:
                                local_3c = 6
                            else:
                                error_report_basic(0xC0000008, 2,
                                             SRC_REF_FORRTL_FOR_FMT_COMP_C,
                                             0x4FA)
                            # LAB_00455dac
                            _st9 = [local_48, local_44, local_40, local_3c, local_38,
                                    local_34, local_30, local_2c, local_28]
                            local_18 = format_token_serialize(_st9)
                            (local_48, local_44, local_40, local_3c, local_38,
                             local_30, local_2c, local_28) = _st9
                            if local_18 != 0:
                                iVar1 = _wbase()
                                iVar1 = FUN_00459a00(iVar1)
                                if iVar1 == 0:
                                    return local_18
                                return iVar1
                            local_18 = 0
                            iVar1 = local_38
                            pcVar3 = local_34
                            pcVar7 = pcVar6
                            _to_56237 = True
                        else:
                            iVar1 = _i32(fmt_ctx[0])
                            local_c = pcVar5
                            # LAB_00456403
                            pcVar5 = local_c
                            if 0x50 < iVar1:
                                iVar1 = 0x50
                            # LAB_0045640d
                            local_c = pcVar5
                            pcVar9 = _advance(local_c, -1)
                            error_report_basic(0x4000003A, 2, iVar1, pcVar9)
                            iVar1 = FUN_00459a00(_wbase())
                            bVar8 = iVar1 == 0
                            if bVar8:
                                return -0x3FFFFFC2
                            return iVar1
                    else:
                        if local_10 == 0 and local_3c == 0:
                            local_3c = 0x2B
                            # joined_r0x00456006
                            if bVar8:
                                # LAB_00456008
                                local_c = pcVar5
                                if pcVar3 != 0:
                                    iVar1 = FUN_00459a00(_wbase())
                                    bVar8 = iVar1 == 0
                                    if bVar8:
                                        return -0x3FFFFFC2
                                    return iVar1
                                # LAB_0045626b
                                bVar8 = False
                                pcVar7 = 0
                                local_34 = pcVar6
                                # LAB_00456293
                                local_38 = 1
                                iVar1 = 1
                                local_2c = 1
                                pcVar3 = local_34
                            else:
                                # LAB_00456015
                                local_c = pcVar5
                                if pcVar3 == 0:
                                    # LAB_00456286
                                    local_34 = 1
                                # LAB_00456293
                                local_38 = 1
                                iVar1 = 1
                                local_2c = 1
                                pcVar3 = local_34
                        else:
                            # LAB_0045647a -> joined_r0x00456482
                            iVar1 = _i32(fmt_ctx[0])
                            if 0x50 < iVar1:
                                iVar1 = 0x50
                            local_c = pcVar5
                            error_report_basic(0x4000003A, 2, iVar1, pcVar9)
                            iVar1 = _wbase()
                            iVar1 = FUN_00459a00(iVar1)
                            bVar8 = iVar1 == 0
                            if bVar8:
                                return -0x3FFFFFC2
                            return iVar1
                elif cls == 0x0E:
                    # 0x455dcf
                    if local_10 != 0 or local_3c != 0:
                        # switchD_00455885_default -> joined_r0x004564ef
                        iVar1 = _i32(fmt_ctx[0])
                        local_c = pcVar5
                        if 0x50 < iVar1:
                            iVar1 = 0x50
                        error_report_basic(0x4000003A, 2, iVar1,
                                     _advance(local_c, -1))
                        iVar1 = _wbase()
                        iVar1 = FUN_00459a00(iVar1)
                        bVar8 = iVar1 == 0
                        if bVar8:
                            return -0x3FFFFFC2
                        return iVar1
                    local_3c = 0x14
                    # joined_r0x00455fc3
                    local_c = pcVar5
                    if not bVar8:
                        # joined_r0x00455e52
                        if pcVar3 != 0:
                            iVar1 = FUN_00459a00(_wbase())
                            bVar8 = iVar1 == 0
                            if bVar8:
                                return -0x3FFFFFC2
                            return iVar1
                        iVar1 = 1
                        pcVar3 = 1
                        local_38 = 1
                        local_34 = 1
                        pcVar5 = local_c
                    else:
                        # joined_r0x00455e45
                        if pcVar3 != 0:
                            iVar1 = FUN_00459a00(_wbase())
                            bVar8 = iVar1 == 0
                            if bVar8:
                                return -0x3FFFFFC2
                            return iVar1
                        iVar1 = 1
                        local_38 = 1
                        bVar8 = False
                        pcVar3 = pcVar6
                        pcVar7 = 0
                        local_34 = pcVar6
                        pcVar5 = local_c
                elif cls == 0x0F:
                    # 0x455e37
                    _fell_to_default = False
                    if local_10 == 0:
                        if iVar1 == 0:
                            if local_3c == 0:
                                if cVar4 == 0x4E:  # 'N'
                                    local_3c = 0x2E
                                    pcVar5 = _advance(local_c, 2)
                                elif cVar4 == 0x53:  # 'S'
                                    local_3c = 0x31
                                    pcVar5 = _advance(local_c, 2)
                                else:
                                    local_3c = 0x15
                                # joined_r0x00455fc3
                                local_c = pcVar5
                                if not bVar8:
                                    if pcVar3 != 0:
                                        iVar1 = FUN_00459a00(_wbase())
                                        bVar8 = iVar1 == 0
                                        if bVar8:
                                            return -0x3FFFFFC2
                                        return iVar1
                                    iVar1 = 1
                                    pcVar3 = 1
                                    local_38 = 1
                                    local_34 = 1
                                    pcVar5 = local_c
                                else:
                                    if pcVar3 != 0:
                                        iVar1 = FUN_00459a00(_wbase())
                                        bVar8 = iVar1 == 0
                                        if bVar8:
                                            return -0x3FFFFFC2
                                        return iVar1
                                    iVar1 = 1
                                    local_38 = 1
                                    bVar8 = False
                                    pcVar3 = pcVar6
                                    pcVar7 = 0
                                    local_34 = pcVar6
                                    pcVar5 = local_c
                            else:
                                _fell_to_default = True
                        elif iVar1 == 2:
                            if local_3c == 0x17:
                                local_3c = 0x23
                            elif local_3c == 0x15:
                                local_3c = 0x20
                            elif local_3c == 0x2E:
                                local_3c = 0x30
                            elif local_3c == 0x31:
                                local_3c = 0x33
                            else:
                                _fell_to_default = True
                            if not _fell_to_default and bVar8:
                                iVar1 = 3
                                local_38 = 3
                                bVar8 = False
                                pcVar7 = 0
                                local_2c = pcVar6
                            # else break (loop tail)
                        else:
                            _fell_to_default = True
                    else:
                        _fell_to_default = True
                    if _fell_to_default:
                        # switchD_00455885_default -> joined_r0x004564ef
                        iVar1 = _i32(fmt_ctx[0])
                        local_c = pcVar5
                        if 0x50 < iVar1:
                            iVar1 = 0x50
                        error_report_basic(0x4000003A, 2, iVar1,
                                     _advance(local_c, -1))
                        iVar1 = _wbase()
                        iVar1 = FUN_00459a00(iVar1)
                        bVar8 = iVar1 == 0
                        if bVar8:
                            return -0x3FFFFFC2
                        return iVar1
                elif cls == 0x10:
                    # 0x455ef3
                    if local_10 == 0 and local_3c == 0:
                        local_3c = 0x16
                        # joined_r0x00455fc3
                        local_c = pcVar5
                        if not bVar8:
                            if pcVar3 != 0:
                                iVar1 = FUN_00459a00(_wbase())
                                bVar8 = iVar1 == 0
                                if bVar8:
                                    return -0x3FFFFFC2
                                return iVar1
                            iVar1 = 1
                            pcVar3 = 1
                            local_38 = 1
                            local_34 = 1
                            pcVar5 = local_c
                        else:
                            if pcVar3 != 0:
                                iVar1 = FUN_00459a00(_wbase())
                                bVar8 = iVar1 == 0
                                if bVar8:
                                    return -0x3FFFFFC2
                                return iVar1
                            iVar1 = 1
                            local_38 = 1
                            bVar8 = False
                            pcVar3 = pcVar6
                            pcVar7 = 0
                            local_34 = pcVar6
                            pcVar5 = local_c
                    else:
                        # switchD_00455885_default
                        iVar1 = _i32(fmt_ctx[0])
                        local_c = pcVar5
                        if 0x50 < iVar1:
                            iVar1 = 0x50
                        error_report_basic(0x4000003A, 2, iVar1,
                                     _advance(local_c, -1))
                        iVar1 = _wbase()
                        iVar1 = FUN_00459a00(iVar1)
                        bVar8 = iVar1 == 0
                        if bVar8:
                            return -0x3FFFFFC2
                        return iVar1
                elif cls == 0x11:
                    # 0x455f2a
                    if local_10 == 0 and local_3c == 0:
                        local_3c = 0x17
                        local_c = pcVar5
                        if not bVar8:
                            if pcVar3 != 0:
                                iVar1 = FUN_00459a00(_wbase())
                                bVar8 = iVar1 == 0
                                if bVar8:
                                    return -0x3FFFFFC2
                                return iVar1
                            iVar1 = 1
                            pcVar3 = 1
                            local_38 = 1
                            local_34 = 1
                            pcVar5 = local_c
                        else:
                            if pcVar3 != 0:
                                iVar1 = FUN_00459a00(_wbase())
                                bVar8 = iVar1 == 0
                                if bVar8:
                                    return -0x3FFFFFC2
                                return iVar1
                            iVar1 = 1
                            local_38 = 1
                            bVar8 = False
                            pcVar3 = pcVar6
                            pcVar7 = 0
                            local_34 = pcVar6
                            pcVar5 = local_c
                    else:
                        # switchD_00455885_default
                        iVar1 = _i32(fmt_ctx[0])
                        local_c = pcVar5
                        if 0x50 < iVar1:
                            iVar1 = 0x50
                        error_report_basic(0x4000003A, 2, iVar1,
                                     _advance(local_c, -1))
                        iVar1 = _wbase()
                        iVar1 = FUN_00459a00(iVar1)
                        bVar8 = iVar1 == 0
                        if bVar8:
                            return -0x3FFFFFC2
                        return iVar1
                elif cls == 0x12:
                    # 0x455f61
                    if local_10 != 0 or local_3c != 0:
                        # LAB_0045648d -> joined_r0x0045641f
                        iVar1 = _i32(fmt_ctx[0])
                        if 0x50 < iVar1:
                            iVar1 = 0x50
                        local_c = pcVar5
                        error_report_basic(0x4000003A, 2, iVar1, pcVar9)
                        iVar1 = FUN_00459a00(_wbase())
                        bVar8 = iVar1 == 0
                        if bVar8:
                            return -0x3FFFFFC2
                        return iVar1
                    if not bVar8:
                        pcVar6 = 1
                    local_c = pcVar5
                    pcVar3 = pcVar6
                    while True:
                        local_c = _advance(local_c, 1)
                        local_14 = local_14 - 1
                        pcVar3 = pcVar3 - 1
                        if not (0 < pcVar3):
                            break
                    local_34 = pcVar5
                    local_30 = pcVar6
                    # LAB_00455f6a
                    local_38 = 2
                    local_3c = 0x1C
                    _st9 = [local_48, local_44, local_40, local_3c, local_38,
                            local_34, local_30, local_2c, local_28]
                    iVar1 = format_token_serialize(_st9)
                    (local_48, local_44, local_40, local_3c, local_38,
                     local_30, local_2c, local_28) = _st9
                    if iVar1 != 0:
                        iVar2 = FUN_00459a00(_wbase())
                        if iVar2 == 0:
                            return iVar1
                        return iVar2
                    bVar8 = False
                    local_34 = 0
                    local_30 = 0
                    local_2c = 0
                    local_28 = 0
                    local_38 = 0
                    iVar1 = 0
                    pcVar3 = 0
                    pcVar7 = 0
                    _to_56237 = True
                elif cls == 0x13:
                    # 0x455f9f
                    if local_10 == 0 and local_3c == 0:
                        local_3c = 0x18
                        if not bVar8:
                            # LAB_00456015
                            local_c = pcVar5
                            if pcVar3 == 0:
                                local_34 = 1
                            # LAB_00456293
                            local_38 = 1
                            iVar1 = 1
                            local_2c = 1
                            pcVar3 = local_34
                        else:
                            # LAB_00456008
                            local_c = pcVar5
                            if pcVar3 != 0:
                                iVar1 = FUN_00459a00(_wbase())
                                bVar8 = iVar1 == 0
                                if bVar8:
                                    return -0x3FFFFFC2
                                return iVar1
                            # LAB_0045626b
                            bVar8 = False
                            pcVar7 = 0
                            local_34 = pcVar6
                            # LAB_00456293
                            local_38 = 1
                            iVar1 = 1
                            local_2c = 1
                            pcVar3 = local_34
                    else:
                        # LAB_0045647a -> joined_r0x00456482
                        iVar1 = _i32(fmt_ctx[0])
                        if 0x50 < iVar1:
                            iVar1 = 0x50
                        local_c = pcVar5
                        error_report_basic(0x4000003A, 2, iVar1, pcVar9)
                        iVar1 = _wbase()
                        iVar1 = FUN_00459a00(iVar1)
                        bVar8 = iVar1 == 0
                        if bVar8:
                            return -0x3FFFFFC2
                        return iVar1
                elif cls == 0x14:
                    # 0x455fd3
                    if local_10 == 0 and local_3c == 0:
                        local_3c = 0x19
                        local_c = pcVar5
                        if not bVar8:
                            if pcVar3 != 0:
                                iVar1 = FUN_00459a00(_wbase())
                                bVar8 = iVar1 == 0
                                if bVar8:
                                    return -0x3FFFFFC2
                                return iVar1
                            iVar1 = 1
                            pcVar3 = 1
                            local_38 = 1
                            local_34 = 1
                            pcVar5 = local_c
                        else:
                            if pcVar3 != 0:
                                iVar1 = FUN_00459a00(_wbase())
                                bVar8 = iVar1 == 0
                                if bVar8:
                                    return -0x3FFFFFC2
                                return iVar1
                            iVar1 = 1
                            local_38 = 1
                            bVar8 = False
                            pcVar3 = pcVar6
                            pcVar7 = 0
                            local_34 = pcVar6
                            pcVar5 = local_c
                    else:
                        # LAB_0045647a
                        iVar1 = _i32(fmt_ctx[0])
                        if 0x50 < iVar1:
                            iVar1 = 0x50
                        local_c = pcVar5
                        error_report_basic(0x4000003A, 2, iVar1, pcVar9)
                        iVar1 = _wbase()
                        iVar1 = FUN_00459a00(iVar1)
                        bVar8 = iVar1 == 0
                        if bVar8:
                            return -0x3FFFFFC2
                        return iVar1
                elif cls == 0x15:
                    # 0x456000
                    if local_10 == 0 and local_3c == 0:
                        local_3c = 0x1A
                        # joined_r0x00456006
                        if bVar8:
                            # LAB_00456008
                            local_c = pcVar5
                            if pcVar3 != 0:
                                iVar1 = FUN_00459a00(_wbase())
                                bVar8 = iVar1 == 0
                                if bVar8:
                                    return -0x3FFFFFC2
                                return iVar1
                            bVar8 = False
                            pcVar7 = 0
                            local_34 = pcVar6
                            local_38 = 1
                            iVar1 = 1
                            local_2c = 1
                            pcVar3 = local_34
                        else:
                            # LAB_00456015
                            local_c = pcVar5
                            if pcVar3 == 0:
                                local_34 = 1
                            local_38 = 1
                            iVar1 = 1
                            local_2c = 1
                            pcVar3 = local_34
                    else:
                        # LAB_0045647a
                        iVar1 = _i32(fmt_ctx[0])
                        if 0x50 < iVar1:
                            iVar1 = 0x50
                        local_c = pcVar5
                        error_report_basic(0x4000003A, 2, iVar1, pcVar9)
                        iVar1 = _wbase()
                        iVar1 = FUN_00459a00(iVar1)
                        bVar8 = iVar1 == 0
                        if bVar8:
                            return -0x3FFFFFC2
                        return iVar1
                elif cls == 0x16:
                    # 0x45602f
                    if local_3c != 0:
                        # LAB_0045648d -> joined_r0x0045641f
                        iVar1 = _i32(fmt_ctx[0])
                        if 0x50 < iVar1:
                            iVar1 = 0x50
                        local_c = pcVar5
                        error_report_basic(0x4000003A, 2, iVar1, pcVar9)
                        iVar1 = FUN_00459a00(_wbase())
                        bVar8 = iVar1 == 0
                        if bVar8:
                            return -0x3FFFFFC2
                        return iVar1
                    if local_10 != 0:
                        if not bVar8:
                            # joined_r0x0045641f
                            iVar1 = _i32(fmt_ctx[0])
                            if 0x50 < iVar1:
                                iVar1 = 0x50
                            local_c = pcVar5
                            error_report_basic(0x4000003A, 2, iVar1, pcVar9)
                            iVar1 = FUN_00459a00(_wbase())
                            bVar8 = iVar1 == 0
                            if bVar8:
                                return -0x3FFFFFC2
                            return iVar1
                        if local_10 < 0:
                            pcVar6 = -pcVar6
                    local_38 = 2
                    local_3c = 10
                    local_30 = pcVar6
                    local_c = pcVar5
                    _st9 = [local_48, local_44, local_40, local_3c, local_38,
                            local_34, local_30, local_2c, local_28]
                    iVar1 = format_token_serialize(_st9)
                    (local_48, local_44, local_40, local_3c, local_38,
                     local_30, local_2c, local_28) = _st9
                    if iVar1 != 0:
                        # LAB_00456499 -> LAB_004564a2
                        iVar2 = FUN_00459a00(_wbase())
                        if iVar2 == 0:
                            return iVar1
                        return iVar2
                    bVar8 = False
                    local_34 = 0
                    local_30 = 0
                    local_2c = 0
                    local_28 = 0
                    local_38 = 0
                    local_10 = 0
                    iVar1 = 0
                    pcVar3 = 0
                    pcVar7 = 0
                    _to_56237 = True
                elif cls == 0x17:
                    # 0x456070
                    local_c = pcVar5
                    if bVar8 or local_10 != 0 or local_3c != 0:
                        # LAB_00456450
                        iVar1 = _i32(fmt_ctx[0])
                        pcVar5 = local_c
                        if 0x50 < iVar1:
                            iVar1 = 0x50
                        local_c = pcVar5
                        pcVar9 = _advance(local_c, -1)
                        error_report_basic(0x4000003A, 2, iVar1, pcVar9)
                        iVar1 = FUN_00459a00(_wbase())
                        bVar8 = iVar1 == 0
                        if bVar8:
                            return -0x3FFFFFC2
                        return iVar1
                    local_3c = 0x0F
                    _st9 = [local_48, local_44, local_40, local_3c, local_38,
                            local_34, local_30, local_2c, local_28]
                    local_18 = format_token_serialize(_st9)
                    (local_48, local_44, local_40, local_3c, local_38,
                     local_30, local_2c, local_28) = _st9
                    if local_18 != 0:
                        # LAB_004563ab -> LAB_00456460
                        iVar1 = _wbase()
                        iVar1 = FUN_00459a00(iVar1)
                        if iVar1 == 0:
                            return local_18
                        return iVar1
                    local_18 = 0
                    iVar1 = local_38
                    pcVar3 = local_34
                    _to_56237 = True
                elif cls == 0x18:
                    # 0x4560a3
                    if bVar8 or local_10 != 0 or local_3c != 0:
                        # LAB_0045648d -> joined_r0x0045641f
                        iVar1 = _i32(fmt_ctx[0])
                        if 0x50 < iVar1:
                            iVar1 = 0x50
                        local_c = pcVar5
                        error_report_basic(0x4000003A, 2, iVar1, pcVar9)
                        iVar1 = FUN_00459a00(_wbase())
                        bVar8 = iVar1 == 0
                        if bVar8:
                            return -0x3FFFFFC2
                        return iVar1
                    _cb, _co = _buf_base(pcVar5)
                    cVar4 = _cb[_co]
                    if 0x60 < cVar4 < 0x7B:
                        cVar4 = cVar4 - 0x20
                    if cVar4 == 0x50:  # 'P'
                        local_c = _advance(local_c, 2)
                        local_14 = local_14 - 1
                        local_3c = 7
                    elif cVar4 == 0x53:  # 'S'
                        local_c = _advance(local_c, 2)
                        local_14 = local_14 - 1
                        local_3c = 8
                    else:
                        local_3c = 9
                        local_c = pcVar5
                    _st9 = [local_48, local_44, local_40, local_3c, local_38,
                            local_34, local_30, local_2c, local_28]
                    local_18 = format_token_serialize(_st9)
                    (local_48, local_44, local_40, local_3c, local_38,
                     local_30, local_2c, local_28) = _st9
                    if local_18 != 0:
                        iVar1 = _wbase()
                        iVar1 = FUN_00459a00(iVar1)
                        if iVar1 == 0:
                            return local_18
                        return iVar1
                    local_18 = 0
                    iVar1 = local_38
                    pcVar3 = local_34
                    _to_56237 = True
                elif cls == 0x19:
                    # 0x456114
                    if bVar8 or local_10 != 0 or local_3c != 0:
                        # LAB_0045647a -> joined_r0x00456482
                        iVar1 = _i32(fmt_ctx[0])
                        if 0x50 < iVar1:
                            iVar1 = 0x50
                        local_c = pcVar5
                        error_report_basic(0x4000003A, 2, iVar1, pcVar9)
                        iVar1 = _wbase()
                        iVar1 = FUN_00459a00(iVar1)
                        bVar8 = iVar1 == 0
                        if bVar8:
                            return -0x3FFFFFC2
                        return iVar1
                    _cb, _co = _buf_base(pcVar5)
                    cVar4 = _cb[_co]
                    if 0x60 < cVar4 < 0x7B:
                        cVar4 = cVar4 - 0x20
                    if cVar4 == 0x4C:  # 'L'
                        local_c = _advance(local_c, 2)
                        local_14 = local_14 - 1
                        local_3c = 0x0D
                    elif cVar4 == 0x52:  # 'R'
                        local_c = _advance(local_c, 2)
                        local_14 = local_14 - 1
                        local_3c = 0x0E
                    else:
                        local_3c = 0x0C
                        local_c = pcVar5
                    if pcVar3 != 0:
                        iVar1 = FUN_00459a00(_wbase())
                        bVar8 = iVar1 == 0
                        if bVar8:
                            return -0x3FFFFFC2
                        return iVar1
                    iVar1 = 1
                    local_38 = 1
                    local_34 = pcVar3
                    pcVar5 = local_c
                elif cls == 0x1A:
                    # 0x456187
                    if local_10 != 0:
                        # LAB_0045648d -> joined_r0x0045641f
                        iVar1 = _i32(fmt_ctx[0])
                        if 0x50 < iVar1:
                            iVar1 = 0x50
                        local_c = pcVar5
                        error_report_basic(0x4000003A, 2, iVar1, pcVar9)
                        iVar1 = FUN_00459a00(_wbase())
                        bVar8 = iVar1 == 0
                        if bVar8:
                            return -0x3FFFFFC2
                        return iVar1
                    if not bVar8:
                        pcVar6 = 1
                    local_3c = 0x0B
                    if pcVar3 != 0:
                        # LAB_00456385
                        local_c = pcVar5
                        iVar1 = FUN_00459a00(_wbase())
                        bVar8 = iVar1 == 0
                        if bVar8:
                            return -0x3FFFFFC2
                        return iVar1
                    local_38 = 1
                    local_34 = pcVar6
                    local_c = pcVar5
                    _st9 = [local_48, local_44, local_40, local_3c, local_38,
                            local_34, local_30, local_2c, local_28]
                    iVar1 = format_token_serialize(_st9)
                    (local_48, local_44, local_40, local_3c, local_38,
                     local_30, local_2c, local_28) = _st9
                    # joined_r0x0045621a
                    if iVar1 != 0:
                        iVar2 = FUN_00459a00(_wbase())
                        if iVar2 == 0:
                            return iVar1
                        return iVar2
                    bVar8 = False
                    local_34 = 0
                    local_30 = 0
                    local_2c = 0
                    local_28 = 0
                    local_38 = 0
                    iVar1 = 0
                    pcVar3 = 0
                    pcVar7 = 0
                    _to_56237 = True
                elif cls == 0x1B:
                    # 0x4561c9
                    if local_10 != 0 or local_3c != 0:
                        # joined_r0x004564ef
                        iVar1 = _i32(fmt_ctx[0])
                        local_c = pcVar5
                        if 0x50 < iVar1:
                            iVar1 = 0x50
                        error_report_basic(0x4000003A, 2, iVar1,
                                     _advance(local_c, -1))
                        iVar1 = _wbase()
                        iVar1 = FUN_00459a00(iVar1)
                        bVar8 = iVar1 == 0
                        if bVar8:
                            return -0x3FFFFFC2
                        return iVar1
                    local_3c = 0x1B
                    if bVar8:
                        if pcVar3 != 0:
                            # LAB_004564bb
                            local_c = pcVar5
                            iVar1 = FUN_00459a00(_wbase())
                            if iVar1 == 0:
                                return -0x3FFFFFC2
                            return iVar1
                        # LAB_0045626b
                        bVar8 = False
                        pcVar7 = 0
                        local_34 = pcVar6
                        local_38 = 1
                        iVar1 = 1
                        local_2c = 1
                        pcVar3 = local_34
                    else:
                        if pcVar3 != 0:
                            # LAB_004564bb
                            local_c = pcVar5
                            iVar1 = FUN_00459a00(_wbase())
                            if iVar1 == 0:
                                return -0x3FFFFFC2
                            return iVar1
                        # LAB_00456286 -> LAB_00456293
                        local_34 = 1
                        local_38 = 1
                        iVar1 = 1
                        local_2c = 1
                        pcVar3 = local_34
                elif cls == 0x1C:
                    # 0x456203: break (loop tail)
                    pass
                else:
                    # switchD_00455885_default -> joined_r0x004564ef
                    iVar1 = _i32(fmt_ctx[0])
                    local_c = pcVar5
                    if 0x50 < iVar1:
                        iVar1 = 0x50
                    error_report_basic(0x4000003A, 2, iVar1, _advance(local_c, -1))
                    iVar1 = _wbase()
                    iVar1 = FUN_00459a00(iVar1)
                    bVar8 = iVar1 == 0
                    if bVar8:
                        return -0x3FFFFFC2
                    return iVar1
                # ---- loop tail -------------------------------------------------
                if _to_56237:
                    # LAB_00456237
                    pcVar5 = local_c
                    if local_1c == 0:
                        # LAB_004562ce
                        out_area[0] = _wbase()
                        return 0
                local_c = pcVar5
                local_20 = local_20 + 1
                pcVar6 = pcVar7
                if not (local_20 < local_14):
                    break
            # 0x45646b-0x4564a0: ran out of format with local_1c != 0
            if local_1c != 0:
                iVar1 = _i32(fmt_ctx[0])
                if 0x50 < iVar1:
                    iVar1 = 0x50
                error_report_basic(0x4000003A, 2, iVar1, _advance(local_c, -1))
                iVar1 = _wbase()
                iVar1 = FUN_00459a00(iVar1)
                bVar8 = iVar1 == 0
                if bVar8:
                    return -0x3FFFFFC2
                return iVar1
        # LAB_004562ce
        out_area[0] = _wbase()
        iVar1 = 0
    else:
        iVar1 = _i32(fmt_ctx[0])
        if 0x50 < iVar1:
            iVar1 = 0x50
        pcVar9 = local_c
        # LAB_00455810
        error_report_basic(0x4000003A, 2, iVar1, pcVar9)
        iVar1 = FUN_00459a00(_wbase())
        bVar8 = iVar1 == 0
        if bVar8:
            return -0x3FFFFFC2
    return iVar1


# Backward-compat alias: callers import the raw name.
FUN_00455780 = format_statement_compiler
