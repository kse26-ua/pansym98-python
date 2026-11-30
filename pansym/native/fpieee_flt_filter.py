"""fpieee_flt_filter — polished from FUN_00478a80 (Pansym98.exe @ 0x478a80).

Native address range: 0x478a80 .. 0x478fb6 (exclusive end), 1334 addresses,
132 basic blocks (Ghidra 12.2).
Native signature:  code *FUN_00478a80(uint param_1, int *param_2,
                   code *param_3)   [cdecl PUSH EBP frame; SUB ESP,0x7c]
Frame:             EBP frame with 0x7c bytes of stack locals:
                     [EBP-0x7c] local_80   (dword)   -> stk[0x00]
                     [EBP-0x78] local_7c   (dword)   -> stk[0x04]
                     [EBP-0x74] local_78   (dword)   -> stk[0x08]
                     [EBP-0x70] local_74   (dword)   -> stk[0x0c]
                     [EBP-0x6c] local_70   (24 bytes: value+tag record)
                                                       -> stk[0x10]
                     [EBP-0x54] local_58   (24 bytes)  -> stk[0x28]
                     [EBP-0x3c] local_40   (16 bytes)  -> stk[0x40]
                     [EBP-0x2c] local_30   (dword; tag word of local_40's
                                            record at -0x3c+0x10) -> stk[0x50]
                     [EBP-0x24] local_28   (float10, 10 bytes) -> stk[0x58]
                     [EBP-0x18] local_1c   (12 bytes)  -> stk[0x64]
                     [EBP-0x0c] local_10   (dword; saved &tbl[uVar11])
                                                       -> stk[0x70]
                     [EBP-0x08] local_c    (undefined8/double)
                                                       -> stk[0x74]
                     [EBP-0x04] scratch    (dword; aliases the HIGH dword
                                            of local_c, 0x74+4=0x78) -> stk[0x78]
Globals touched:   DAT_0048b53c (dword table @ 0x48b53c, indexed by a 6-bit
                   key uVar11); DAT_0047d6a0 (dword), DAT_0047d6a4 (dword).
Calls:            fpieee_fill_operand (0x478fb6); __UpdateFpCtxt (0x47912d);
                  __AdjustLocation (0x4792f1); type_in_10_16 (0x47930d);
                  fpctxt_load_operand10 (0x479322); indirect callback *param_3.
Callers:           none in the export index (callback-style entry).

This is the __fpieee_flt-family FP-exception filter: param_1 is the
exception code (STATUS_FLOAT_DIVIDE_BY_ZERO 0xc000008e,
STATUS_FLOAT_INEXACT_RESULT 0xc000008f, STATUS_FLOAT_INVALID_OPERATION
0xc0000090, STATUS_FLOAT_OVERFLOW 0xc0000091, STATUS_FLOAT_UNDERFLOW
0xc0000093) and param_2 points at the FP context record; param_3 is the
user callback consulted for the disposition of each operand.

Translation notes (memory model):
- One emulated stack frame `stk` (bytearray(0x7c)) holds every local.
  `local_c` (8 bytes @ 0x74) and the scratch dword (@ 0x78) genuinely alias:
  scratch IS the high dword of local_c (this is why Ghidra's pseudocode
  renders the scratch selects as writes to local_c via CONCAT expressions).
- Pointer slots are modeled with the _PTRS side table: a 32-bit memory slot
  either holds an int (data) or a P object (native pointer). This mirrors
  the machine state where a dword is either data or an address.
- param_2 is an int* pointing at two pointer slots: param_2[0] -> a record
  whose +0x14 field is the callback argument; param_2[1] -> the FP context
  record base (native address iVar3). Both must be P objects (or compatible)
  when supplied by the caller — UNRESOLVED for external callers, since this
  function has no local caller.
- local_80/local_78/local_7c/local_74/local_30 and the low dword of
  local_c are read by the machine before ever being written (uninitialized
  stack). They are initialized to 0 here ONLY so the translation is
  runnable; UNRESOLVED: native initial values are indeterminate.
- x87 note: FILD/FSCALE/FSTP extended sequences are modeled with binary64
  Python floats; the binary runs 80-bit intermediates (extended double at
  [EBP-0x24]), so low-order bits may differ from the real silicon.
  FSCALE is modeled as math.ldexp(st, int(src)) — the x87 FSCALE semantics
  ST(1) * 2^trunc(ST(0)).
- FNINIT / FNCLEX are control-word ops with no data effect: noted, not
  modeled.


Moved from the flat ``port_sync/FUN_00478a80.py`` to
``pansym/native/fpieee_flt_filter.py`` (deep-refactor step 29k,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_00478a80.py``
is now a module-alias transition shim resolving to this
module object."""

import math
import struct

# ---------------------------------------------------------------------------
# memory model helpers
# ---------------------------------------------------------------------------

_PTRS = {}                      # (id(buf), off) -> P : dword slot holding a ptr


class P:
    """Native pointer: (emulated buffer, byte offset). Arithmetic (ADD/LEA)
    yields another P, mirroring 32-bit pointer arithmetic."""
    __slots__ = ("buf", "off")

    def __init__(self, buf, off=0):
        self.buf = buf
        self.off = off

    def __add__(self, n):
        return P(self.buf, self.off + n)


def _u32(x: int) -> int:
    return x & 0xFFFFFFFF


def _i32(x: int) -> int:
    x &= 0xFFFFFFFF
    return x - 0x100000000 if x & 0x80000000 else x


def _ld32(p):
    """MOV reg, dword ptr [p] — returns int or P per the slot contents."""
    v = _PTRS.get((id(p.buf), p.off))
    if v is not None:
        return v
    return struct.unpack_from('<i', p.buf, p.off)[0]


def _st32(p, v) -> None:
    """MOV dword ptr [p], reg — stores data int or pointer P."""
    if isinstance(v, P):
        _PTRS[(id(p.buf), p.off)] = v
    else:
        _PTRS.pop((id(p.buf), p.off), None)
        struct.pack_into('<I', p.buf, p.off, _u32(v))


def _ld16u(p) -> int:
    return struct.unpack_from('<H', p.buf, p.off)[0]


def _x87_fscale(st: float, src) -> float:
    """x87 FSCALE: ST(1) * 2^trunc(ST(0)).  80-bit in the binary; binary64
    here (see module note on x87 rounding)."""
    return math.ldexp(st, int(src))


# ---------------------------------------------------------------------------
# globals
# ---------------------------------------------------------------------------

DAT_0048b53c = bytearray(64 * 4)    # dword table @ 0x48b53c, keyed by 6-bit
                                    # uVar11 (entry count UNRESOLVED: 64 is
                                    # the full key space)


class _I32:
    __slots__ = ("value",)

    def __init__(self, value=0):
        self.value = _i32(value)

    # pointer-deref interop: callees modelled with the [0] cell
    # convention read/write *param through subscript.
    def __getitem__(self, idx):
        return self.value

    def __setitem__(self, idx, v):
        self.value = v
DAT_0047d6a0 = _I32()           # dword @ 0x47d6a0
DAT_0047d6a4 = _I32()           # dword @ 0x47d6a4

# Frame-local offsets within stk (see docstring map).
_L80, _L7C, _L78, _L74 = 0x00, 0x04, 0x08, 0x0C
_L70, _L58, _L40, _L30 = 0x10, 0x28, 0x40, 0x50
_L28, _L1C, _L10, _LC, _M4 = 0x58, 0x64, 0x70, 0x74, 0x78


def fpieee_flt_filter(param_1: int, param_2, param_3):
    """Mirror of 0x478a80..0x478fb5.

    param_1: uint 32-bit exception code (0xc000008e..0xc0000093).
    param_2: P (int*) -> [P(record), P(fp-context)] as described above.
    param_3: callable — the indirect callback (*param_3)(arg).
    Returns a code * (callback result, -1, or 0).
    """
    stk = bytearray(0x7C)
    # 0x478a89-0x478ab5: entry filter.
    #   CMP EAX,0xc000008e/8f/90/91/93; all five jump to 0x478aad; else 0.
    if param_1 not in (0xC000008E, 0xC000008F, 0xC0000090,
                       0xC0000091, 0xC0000093):
        return 0
    # 0x478aad-0x478ac7: EAX=*param_2; EBX=param_2[1]; EAX+=0x14; EBX+=0x1c;
    #                    FNINIT; EAX=[EAX]
    rec = _ld32(param_2)                # *param_2 (native pointer)
    iVar3 = _ld32(param_2 + 4)          # param_2[1] (native context pointer)
    # FNINIT — FPU control init, no data effect.
    eax = _ld32(rec + 0x14)             # *(*param_2 + 0x14)
    puVar12 = iVar3 + 0x1c              # EBX = param_2[1] + 0x1c
    # 0x478ac9: TEST EAX,EAX; JZ 0x478ada
    if eax != 0:
        # 0x478acb-0x478ad2: PUSH EAX; CALL [EBP+0x10]; CMP EAX,-1
        pcVar4 = param_3(eax)
        # 0x478ad4-0x478ad6: JNZ 0x478fb3 (return EAX)
        if pcVar4 != -1:
            return pcVar4
        # 0x478ad7: AND byte [EBX+4],0
        _st8(puVar12 + 4, 0)
        return pcVar4                     # EAX == -1
    # 0x478ada-0x478ae2: EAX=[EBX+0xc]; CL=[EAX]; ECX&=0xfffffff8;
    #                    CMP CL,0xd8; JZ 0x478aee
    ppe = _ld32(puVar12 + 0xC)          # *(puVar12 + 0xc) = **(iVar3+0x28)
    if (_ld8(ppe) & 0xF8) != 0xD8:
        return 0
    # 0x478aee-0x478af0: AX = word [EAX]  (uVar2 = **(ushort**)(iVar3+0x28))
    uVar2 = _ld16u(ppe)
    # 0x478af6-0x478b1c: uVar11 dispatch key build:
    #   ECX=((uVar2&0xc000)==0xc000 ? 1 : 0) | ((uVar2&7)<<1);
    #   ECX=(ECX<<3) | ((uVar2>>0xb)&7)
    uVar11 = ((((1 if (uVar2 & 0xC000) == 0xC000 else 0)
                | ((uVar2 & 7) << 1)) << 3) | ((uVar2 >> 0xB) & 7))
    # 0x478b1e-0x478b2e: EAX=[ECX*4+0x48b53c]&0xfff; ESI=0x48b53c+ECX*4;
    #                    EAX<<=5; ECX=[EBP-0x7c]&0xfffe001f; EAX|=ECX;
    #                    [EBP-0xc]=ESI; [EBP-0x7c]=EAX
    puVar1 = P(DAT_0048b53c, uVar11 * 4)
    tbl = struct.unpack_from('<I', DAT_0048b53c, uVar11 * 4)[0]
    uVar5 = (tbl & 0xFFF) << 5
    # UNRESOLVED: stk[0x00] (local_80) is read uninitialized here.
    old80 = struct.unpack_from('<I', stk, _L80)[0]
    uVar6 = uVar5 | (old80 & 0xFFFE001F)
    local_10 = puVar1                     # [EBP-0xc] = &tbl[uVar11]
    struct.pack_into('<I', stk, _L80, uVar6)
    # 0x478b23-0x478b26: EDX=[EBX]; ECX=[EBX+4]; [EBP-0x4]=EDX
    uVar11 = _ld32(puVar12)             # *puVar12
    uVar14 = _ld32(puVar12 + 4)         # *(iVar3 + 0x20)
    struct.pack_into('<I', stk, _M4, _u32(uVar11))
    # 0x478b29-0x478b83: first select on (uVar11 & 0xc00) -> low byte of
    #   local_80 (AL ops), per pseudocode lines 65-80.
    uVar13 = uVar11 & 0xC00
    if uVar13 == 0:
        local_80 = uVar5 | (uVar6 & 0xFFFE001C)
    elif uVar13 == 0x400:
        local_80 = uVar5 | (uVar6 & 0xFFFE001D) | 1
    elif uVar13 == 0x800:
        local_80 = uVar5 | (uVar6 & 0xFFFE001E) | 2
    else:
        local_80 = uVar6
        if uVar13 == 0xC00:
            local_80 = uVar6 | 3
    # 0x478b87-0x478bac: second select on (uVar11 & 0x300), AL ops.
    uVar5b = uVar11 & 0x300
    if uVar5b == 0:
        local_80 = (local_80 & 0xFFFFFFEB) | 8
    elif uVar5b == 0x200:
        local_80 = (local_80 & 0xFFFFFFE7) | 4
    elif uVar5b == 0x300:
        local_80 = local_80 & 0xFFFFFFE3
    struct.pack_into('<I', stk, _L80, _u32(local_80))
    # 0x478bae-0x478c14: NOT uVar11 (into stk[0x78]/local_c high dword);
    #   local_78 build from ~uVar11; PUSH 1 -> EDI.
    uVar11 = (~struct.unpack_from('<I', stk, _M4)[0]) & 0xFFFFFFFF   # NOT EAX
    struct.pack_into('<I', stk, _M4, uVar11)        # uVar11 now holds ~orig
    # 0x478bb5-0x478bdb: EDX=(uVar11>>2&8 | uVar11&0x10)>>2 | uVar11&8;
    #   EDX=(EDX>>1) | ((uVar11&1)<<3 | uVar11&4)<<1 | local_78&0xffffffe0
    uVar13 = (uVar11 >> 2) & 8
    # UNRESOLVED: stk[0x08] (local_78) read uninitialized.
    old78 = struct.unpack_from('<I', stk, _L78)[0]
    local_78 = ((((uVar13 | (uVar11 & 0x10)) >> 2 | (uVar11 & 8)) >> 1)
                | (((uVar11 & 1) << 3 | (uVar11 & 4)) << 1)
                | (old78 & 0xFFFFFFE0))
    struct.pack_into('<I', stk, _L78, _u32(local_78))
    # 0x478be0-0x478c40: same formula for local_74 from uVar14 (=*(iVar3+0x20));
    #   POP EDI -> uVar5 = 1.
    uVar6b = (uVar14 >> 2) & 8
    # UNRESOLVED: stk[0x0c] (local_74) read uninitialized.
    old74 = struct.unpack_from('<I', stk, _L74)[0]
    local_74 = ((((uVar6b | (uVar14 & 0x10)) >> 2 | (uVar14 & 8)) >> 1)
                | (((uVar14 & 1) << 3 | (uVar14 & 4)) << 1)
                | (old74 & 0xFFFFFFE0))
    struct.pack_into('<I', stk, _L74, _u32(local_74))
    uVar5 = 1
    # 0x478c44-0x478ca2: bit-pair conditionals building local_7c in ECX.
    uVar6 = 0 if (uVar13 == 0 or uVar6b == 0) else uVar5
    uVar13b = 0 if ((uVar11 & 0x10) == 0 or (uVar14 & 0x10) == 0) else uVar5
    uVar7 = 0 if ((uVar11 & 8) == 0 or (uVar14 & 8) == 0) else uVar5
    uVar8 = 0 if ((uVar11 & 4) == 0 or (uVar14 & 4) == 0) else uVar5
    if (uVar11 & 1) == 0 or (uVar14 & 1) == 0:
        uVar5 = 0
    # UNRESOLVED: stk[0x04] (local_7c) read uninitialized.
    old7c = struct.unpack_from('<I', stk, _L7C)[0]
    local_7c = ((uVar5 << 4) | (uVar8 << 3) | (uVar7 << 2) | (uVar13b << 1)
                | ((old7c ^ ((uVar6 ^ old7c) & 1)) & 0xFFFFFFE1))
    struct.pack_into('<I', stk, _L7C, _u32(local_7c))
    # 0x478ca7-0x478d1f: uVar11 = *puVar1; two 5-bit selects -> scratch
    #   (local_c high dword) and EDI; third select -> [EBP+0xc].
    uVar11 = struct.unpack_from('<I', DAT_0048b53c, local_10.off)[0]
    if (uVar11 & 0x1F000) == 0x8000:
        sel1 = (uVar2 >> 8) & 7
    else:
        sel1 = (uVar11 >> 0xC) & 0x1F
    # pseudocode: local_c = (double)(CONCAT.. & mask) — materializes as the
    # scratch dword (high half of local_c) receiving the 5-bit select.
    struct.pack_into('<I', stk, _M4, sel1)          # local_c._4_4_ = sel1
    if (uVar11 & 0x3E0000) == 0x100000:
        uVar14 = (uVar2 >> 8) & 7
    else:
        uVar14 = (uVar11 >> 0x11) & 0x1F
    if (uVar11 & 0x7C00000) == 0x2000000:
        uVar5 = (uVar2 >> 8) & 7
    else:
        uVar5 = (uVar11 >> 0x16) & 0x1F
    # 0x478d21-0x478d3f: dispatch on param_1.  Path C (LAB_00478e1c) is
    # reachable both directly (param_1 == 0xc000008f) and by goto from path D,
    # so it is modeled as an inner function mirroring 0x478e1c..0x478eb0.
    def _path_C():
        # LAB_00478e1c: __AdjustLocation on all three selects.
        from pansym.native.crt_adjust_location import __AdjustLocation
        shift = _i32(struct.unpack_from('<I', DAT_0048b53c, local_10.off)[0] << 2) >> 0x1D
        p1 = __AdjustLocation(sel1, shift)      # -> EAX, kept in [EBP+8]
        uVar11b = __AdjustLocation(uVar14, shift)
        uVar5c = __AdjustLocation(uVar5, shift)
        if p1 == uVar5c:
            p1 = 0x1F
        if uVar11b == uVar5c:
            uVar11b = 0x1F
        from pansym.native.fpieee_fill_operand import fpieee_fill_operand
        fpieee_fill_operand(P(stk, _L40), puVar12, uVar5c)
        fpieee_fill_operand(P(stk, _L70), puVar12, p1)
        fpieee_fill_operand(P(stk, _L58), puVar12, uVar11b)
        pc = param_3(P(stk, _L80))              # (*param_3)(&local_80)
        if pc != -1:
            return pc
        # LAB_00478ea5 with iVar9 = 0: __UpdateFpCtxt then goto LAB_00478f19.
        from pansym.native.crt_update_fp_ctxt import __UpdateFpCtxt
        __UpdateFpCtxt(puVar12, P(stk, _L40), uVar5c, 0)
        return -1                               # (code *)0xffffffff

    def _path_B():
        # LAB_00478eb4: direct record fill (0x478eb4..0x478f0a).
        from pansym.native.fpieee_fill_operand import fpieee_fill_operand
        fpieee_fill_operand(P(stk, _L70), puVar12, sel1)   # local_c._4_4_
        fpieee_fill_operand(P(stk, _L58), puVar12, uVar14)
        fpieee_fill_operand(P(stk, _L40), puVar12, uVar5)
        # local_30 &= 0xfffffffe
        v = struct.unpack_from('<I', stk, _L30)[0]
        struct.pack_into('<I', stk, _L30, v & 0xFFFFFFFE)
        pc = param_3(P(stk, _L80))
        if pc != -1:
            return pc
        tbl2 = struct.unpack_from('<I', DAT_0048b53c, local_10.off)[0]
        iVar9b = _i32(tbl2 << 2) >> 0x1D
        from pansym.native.crt_update_fp_ctxt import __UpdateFpCtxt
        __UpdateFpCtxt(puVar12, P(stk, _L40), uVar5, iVar9b)
        return -1                               # (code *)0xffffffff

    def _path_D():
        # LAB_00478d58 (0x478d2c..0x478e19), param_1 0xc0000091/0xc0000093.
        from pansym.native.type_in_10_16 import type_in_10_16
        iVar9b = type_in_10_16((struct.unpack_from('<I', DAT_0048b53c, local_10.off)[0] >> 0x16) & 0x1F)
        if iVar9b == 0:
            return _path_C()                    # goto LAB_00478e1c
        from pansym.native.fpieee_fill_operand import fpieee_fill_operand
        fpieee_fill_operand(P(stk, _L70), puVar12, sel1)
        from pansym.native.fpctxt_load_operand10 import fpctxt_load_operand10
        pVar10 = fpctxt_load_operand10(P(stk, _L1C), puVar12, 0)
        # 0x478d85-0x478d91: copy 10 bytes (MOVSD/MOVSD/MOVSW) to local_28
        stk[_L28:_L28 + 10] = bytes(pVar10.buf[pVar10.off:pVar10.off + 10])
        # local_30 |= 1 (OR AL,1 on tag byte), then select 0x47d6a0/0x47d6a4
        stk[_L30] = stk[_L30] | 1
        if uVar5 == 0xD:
            stk[_L30] = stk[_L30] & 0xE1
            iVar9b = DAT_0047d6a0.value
        else:
            stk[_L30] = (stk[_L30] & 0xE3) | 3
            iVar9b = DAT_0047d6a4.value
        if param_1 == 0xC0000091:
            iVar9b = -iVar9b
        # NEG EAX (for 0xc0000091) then [EBP-0x4]=EAX (local_c high dword);
        # FILD dword [EBP-0x4]; FLD extended [EBP-0x24]; FSCALE; FSTP ST1;
        # FSTP extended [EBP-0x24]
        struct.pack_into('<i', stk, _M4, _i32(iVar9b))
        st80 = _ld80(stk, _L28)
        res = _x87_fscale(st80, struct.unpack_from('<i', stk, _M4)[0])
        _st80(stk, _L28, res)
        if uVar5 == 0xD:
            # FLD extended; FSTP float (scratch); FLD float; FSTP float
            # [EBP-0x3c] — local_40[0] stored as binary32.
            f32 = struct.unpack('<f', struct.pack('<f', res))[0]
            struct.pack_into('<f', stk, _L40, f32)
        else:
            # FLD extended; FSTP double [EBP-0x8](local_c); FLD double;
            # FSTP double [EBP-0x3c] — local_40[0] and local_c both get it.
            d64 = struct.unpack('<d', struct.pack('<d', res))[0]
            struct.pack_into('<d', stk, _LC, d64)     # local_c = (double)
            struct.pack_into('<d', stk, _L40, d64)    # local_40[0]
        # FNCLEX — no data effect.
        pc = param_3(P(stk, _L80))
        if pc != -1:
            return pc
        iVar9c = _i32(struct.unpack_from('<I', DAT_0048b53c, local_10.off)[0] << 2) >> 0x1D
        from pansym.native.crt_update_fp_ctxt import __UpdateFpCtxt
        __UpdateFpCtxt(puVar12, P(stk, _L40), uVar5, iVar9c)
        return -1                               # (code *)0xffffffff

    # Dispatch (asm 0x478d21-0x478d3f):
    #   0xc000008e -> 0x478eb4 (B); 0xc000008f -> 0x478e1c (C);
    #   0xc0000090 -> 0x478eb4 (B); 0xc0000091 -> 0x478d58 (D);
    #   0xc0000093 -> 0x478d2c (D);  otherwise -> 0x478f0d (unreachable).
    if param_1 in (0xC000008E, 0xC0000090):
        ret = _path_B()
    elif param_1 == 0xC000008F:
        ret = _path_C()
    elif param_1 in (0xC0000091, 0xC0000093):
        ret = _path_D()
    else:
        # 0x478f0d-0x478f12: unreachable via the entry filter; kept verbatim.
        # EDI = [EBP+0x10]; if (EDI != -1) return EDI;
        return param_3 if param_3 != -1 else -1
    if ret != -1:
        return ret
    # LAB_00478f19 (0x478f19-0x478fb3): write-back of local_80/local_78
    # into *puVar12, byte [EBX+4] cleared first.
    _st8(puVar12 + 4, 0)                        # AND byte [EBX+4],0
    uVar11 = _ld32(puVar12)
    local_80 = struct.unpack_from('<I', stk, _L80)[0]
    uVar14 = local_80 & 3
    if uVar14 == 0:
        uVar11 = uVar11 & 0xFFFFF3FF
    elif uVar14 == 1:
        uVar11 = (uVar11 & 0xFFFFF7FF) | 0x400
    elif uVar14 == 2:
        uVar11 = (uVar11 & 0xFFFFFBFF) | 0x800
    elif uVar14 == 3:
        uVar11 = uVar11 | 0xC00
    uVar14 = (local_80 >> 2) & 7
    if uVar14 == 0:
        uVar11 = uVar11 | 0x300
    elif uVar14 == 1:
        uVar11 = (uVar11 & 0xFFFFFEFF) | 0x200
    elif uVar14 == 2:
        uVar11 = uVar11 & 0xFFFFFCFF
    local_78 = struct.unpack_from('<I', stk, _L78)[0]
    if (local_78 & 1) == 0:
        uVar11 = uVar11 | 0x20
    else:
        uVar11 = uVar11 & 0xFFFFFFDF
    if (local_78 & 2) == 0:
        uVar11 = uVar11 | 0x10
    else:
        uVar11 = uVar11 & 0xFFFFFFEF
    if (local_78 & 4) == 0:
        uVar11 = uVar11 | 8
    else:
        uVar11 = uVar11 & 0xFFFFFFF7
    if (local_78 & 8) == 0:
        uVar11 = uVar11 | 4
    else:
        uVar11 = uVar11 & 0xFFFFFFFB
    if (local_78 & 0x10) == 0:
        uVar11 = uVar11 | 1
    else:
        uVar11 = uVar11 & 0xFFFFFFFE
    _st32(puVar12, uVar11)
    # End of LAB_00478f19: return param_3, which every fall-through path has
    # set to (code *)0xffffffff.
    return -1


def _ld8(p) -> int:
    """MOV reg8, byte ptr [p]."""
    return p.buf[p.off]


def _st8(p, v) -> None:
    """MOV byte ptr [p], reg8."""
    p.buf[p.off] = v & 0xFF


def _ld80(buf, off: int) -> float:
    """FLD extended double ptr — read an 80-bit x87 value. Modeled as the
    binary64 value of the 10-byte little-endian 80-bit encoding (sign, 15-bit
    biased exponent, 64-bit mantissa); UNRESOLVED low-order precision vs.
    native 80-bit intermediates (see module note)."""
    b = bytes(buf[off:off + 10])
    sign = -1.0 if (b[9] & 0x80) else 1.0
    exp = ((b[9] & 0x7F) << 8) | b[8]
    mant = int.from_bytes(b[0:8], 'little')
    if exp == 0:
        return sign * (mant / (1 << 63)) * (2.0 ** (-16382))  # denormal
    return sign * (1.0 + mant / (1 << 64)) * (2.0 ** (exp - 16383))


def _st80(buf, off: int, val: float) -> None:
    """FSTP extended double ptr — write binary64 `val` in 80-bit format."""
    import struct as _s
    m, e = math.frexp(abs(val))          # val = m * 2^e, 0.5 <= m < 1
    if val == 0.0:
        mant, exp, sign = 0, 0, (1 if math.copysign(1.0, val) < 0 else 0)
    else:
        mant = int(m * (1 << 64))
        exp = e - 1 + 16383
        sign = 1 if val < 0 else 0
    b = bytearray(10)
    b[0:8] = mant.to_bytes(8, 'little')
    b[8] = exp & 0xFF
    b[9] = ((exp >> 8) & 0x7F) | (0x80 if sign else 0)
    buf[off:off + 10] = bytes(b)
