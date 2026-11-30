"""fp_test_and_raise — FP pending-exception checker ("test and raise").
(Pansym98.exe @ 0x47803a).

Native address range: 0x47803a .. 0x478251 (exclusive end), 535 addresses,
63 basic blocks (Ghidra 12.2).
Native signature:  undefined fp_test_and_raise(uint pending, double *val,
                      uint enables)   [__cdecl: ADD ESP,0xc after internal
                      calls, caller cleans]
Frame:             PUSH EBP; MOV EBP,ESP; SUB ESP,0xc; PUSH EBX/EDI(/ESI)
                   ... POP; LEAVE; RET (SETZ AL return)
Globals touched:   FP_CONST_47ACE0 (double compare constant @ 0x47ace0;
                   UNRESOLVED value — image data not present in the
                   artifacts, modelled as 0.0);
                   _DAT_0048b160 (double @ 0x48b160, UNRESOLVED, modelled
                   as 0.0); _DAT_0048b170 (double @ 0x48b170, UNRESOLVED,
                   modelled as 0.0)
Calls:            FUN_004782b7 (0x4782b7); decompose_double (0x476bc3)
Caller:           0x476a70

What it does (literal):
  FP exception checker ("test-and-raise"): for each exception bit set in
  `pending` whose enable bit is set in `enables`, calls FUN_004782b7(bit)
  to induce the x87 condition and clears that bit from the pending mask:
      (pending&8,   enables&1)   -> FUN_004782b7(1),     mask &= ~8
      (pending&4,   enables&4)   -> FUN_004782b7(4),     mask &= ~4
      (pending&1,   enables&8)   -> FUN_004782b7(8),     mask &= ~1,
                                    then *val = +-b160 / +-b170 chosen
                                    by rounding mode (enables & 0xc00) and
                                    by the sign of *val vs FP_CONST_47ACE0
      (pending&2,   enables&0x10) -> decompose *val with
                                    decompose_double, rebuild with
                                    sticky-bit right shifts, *val = result;
                                    if sticky FUN_004782b7(0x10);
                                    mask &= ~2
      (pending&0x10, enables&0x20)-> FUN_004782b7(0x20); mask &= ~0x10
  Returns 1 (SETZ) iff the remaining pending mask is 0.

Translation notes:
- `val` is a native `double *`.  The only caller (FUN_00476a70.py) passes
  its `_I32Ptr` dword view (`.buf.a` list + `.off` dword offset); the
  double is the dword pair a[off], a[off+1].  Beyond-end reads are
  modelled as 0 (uninitialized stack, UNRESOLVED); writes grow the list.
- The rounding-mode dispatch block (enables & 0xc00) follows the
  ASSEMBLY.  The Ghidra pseudocode and the asm CONTRADICT each other for
  the 0x800 case (pseudocode: *val <= ace0 -> -b170 else +b160;
  asm 0x4780e1: JBE 0x478121 loads b160 and negates -> -b160, fall-through
  loads b170 -> +b170).  Per project convention the asm is authoritative;
  the divergence is marked UNRESOLVED at the case.  Polarity helper:
  after FCOMP a, ace0 + SAHF, "JA taken" means strictly-greater-and-
  ordered (cf==0 and zf==0); "JBE taken" means <= or unordered (cf==1 or
  zf==1).
- The NaN subtlety of FCOMP+SAHF is kept: JZ after FCOMP is taken on
  equal OR unordered (C3), so the decompose_double block is skipped for
  NaN as well as for exact equality with FP_CONST_47ACE0 (modelled via
  _fcomp_flags, the same helper as FUN_00476bc3.py).
- The local double copy is manipulated at the dword/bit level (SHR dword,
  OR byte) exactly as the asm does at 0x4781b4-0x478201; the pseudocode's
  CONCAT44 rendering is the same 64-bit logical right shift with sticky
  capture.  The local is therefore kept as the 64-bit pattern (u64).
- bit-52 set: OR byte [EBP-6],0x10 after AND 0xf — modelled as
  `pattern |= 0x10000000000000` (byte 2 of the low dword, low nibble).
- The sign re-application (TEST EDX,EDX / FCHS) uses the CF of the earlier
  FCOMP against FP_CONST_47ACE0: below OR unordered -> negate
  (0x4781bf-0x4781d3).
- POLISH NOTE: function renamed fp_test_and_raise; decompose_double wired
  to its polished name; FUN_004782b7 stays a deferred raw import (not yet
  polished); no behavioural change.


Moved from the flat ``port_sync/FUN_0047803a.py`` to
``pansym/native/fp_test_and_raise.py`` (deep-refactor step 29k,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_0047803a.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations

import math
import struct

from typing import Any

from pansym.native.decompose_double import decompose_double, _I32   # native 0x476bc3 (clean)


def _u32(x: int) -> int:
    """Wrap to unsigned 32-bit, modelling x86 32-bit register arithmetic."""
    return x & 0xFFFFFFFF


def _i32(x: int) -> int:
    """Wrap to signed 32-bit, modelling x86 32-bit register arithmetic."""
    x &= 0xFFFFFFFF
    return x - 0x100000000 if x & 0x80000000 else x


class _F64:
    """One float64 slot; models a `_DAT_` double constant global."""

    __slots__ = ("value",)

    def __init__(self, value: float = 0.0):
        self.value = float(value)

    # pointer-deref interop: callees modelled with the [0] cell
    # convention read/write *param through subscript.
    def __getitem__(self, idx):
        return self.value

    def __setitem__(self, idx, v):
        self.value = v
# Global constants at their native addresses.
# UNRESOLVED: the double constants at 0x47ace0 / 0x48b160 / 0x48b170 are
# image data not present in the decompiled artifacts; modelled as 0.0.
# FP_CONST_47ACE0 is the same native address used by decompose_double /
# fp_classify (each module keeps its own slot, per project convention).
FP_CONST_47ACE0 = _F64(0.0)   # @ 0x47ace0
FP_CONST_48B160 = _F64(0.0)   # @ 0x48b160
FP_CONST_48B170 = _F64(0.0)   # @ 0x48b170


def _fcomp_flags(a: float, b: float) -> tuple:
    """Flags produced by FCOMP b after FLD a, via FNSTSW AX / SAHF.

    Maps to condition codes C3 (ZF) and C0 (CF):
      a > b      -> ZF=0, CF=0
      a < b      -> ZF=0, CF=1
      a == b     -> ZF=1, CF=0
      unordered  -> ZF=1, CF=1   (any NaN operand)
    """
    if math.isnan(a) or math.isnan(b):
        return 1, 1
    if a == b:
        return 1, 0
    if a < b:
        return 0, 1
    return 0, 0


def _dbl(lo: int, hi: int) -> float:
    """Reinterpret (lo, hi) u32 halves as an IEEE-754 double."""
    return struct.unpack("<d", struct.pack("<II", lo & 0xFFFFFFFF, hi & 0xFFFFFFFF))[0]


def _val_get32(val: Any, i: int) -> int:
    """Dword i of the native `double *val` view (dword offset .off + i)."""
    a = val.buf.a
    idx = val.off + i
    return _u32(a[idx]) if idx < len(a) else 0   # beyond-end: uninitialized (UNRESOLVED)


def _val_set32(val: Any, i: int, v: int) -> None:
    a = val.buf.a
    idx = val.off + i
    while len(a) <= idx:
        a.append(0)
    a[idx] = _u32(v)


def _val_get(val: Any) -> float:
    """*val as a Python float (native FLD double)."""
    return _dbl(_val_get32(val, 0), _val_get32(val, 1))


def _val_set(val: Any, v: float) -> None:
    """*val = v (native FSTP double)."""
    lo, hi = struct.unpack("<II", struct.pack("<d", float(v)))
    _val_set32(val, 0, lo)
    _val_set32(val, 1, hi)


def fp_test_and_raise(pending: int, val: Any, enables: int) -> int:
    """Mirror of 0x47803a..0x478251 (see docstring).

    pending: int (u32) — native `uint pending` (pending-exception mask).
    val:     dword view (`.buf.a` + `.off`) — native `double *val`.
    enables: int (u32) — native `uint enables` (exception-enable mask).
    Returns: int — 1 iff the remaining pending mask is 0 (native SETZ AL).
    """
    import pansym.native.fp_induce_x87_condition as _m1               # native 0x4782b7 (pending raw)
    FUN_004782b7 = getattr(_m1, "FUN_004782b7", None)

    pending = _u32(pending)
    enables = _u32(enables)

    # 0x478047-0x47804e: EDI = pending & 0x1f; EBX = 1 (bVar2 = true)
    mask = pending & 0x1F
    sticky_ret = True

    # 0x47804f-0x478064: TEST AL,0x8; JZ 0x478065; TEST [EBP+0x10],BL;
    #                   JZ 0x478065; PUSH 1; CALL 0x4782b7; AND EDI,0xfffffff7
    if ((pending & 8) != 0) and ((enables & 1) != 0):
        FUN_004782b7(1)
        mask = pending & 0x17
        # -> LAB_0047822f
    # 0x478065-0x47807a: TEST AL,0x4; JZ 0x47807f; TEST [EBP+0x10],0x4;
    #                   JZ 0x47807f; PUSH 4; CALL 0x4782b7; AND EDI,0xfffffffb
    elif ((pending & 4) != 0) and ((enables & 4) != 0):
        FUN_004782b7(4)
        mask = pending & 0x1B
        # -> LAB_0047822f
    # 0x47807f-0x478098: TEST BL,AL; JZ 0x478159; TEST [EBP+0x10],0x8;
    #                   JZ 0x478159; PUSH 8; CALL 0x4782b7
    elif ((pending & 1) != 0) and ((enables & 8) != 0):
        FUN_004782b7(8)
        # 0x47809c-0x4780a2: ECX = enables & 0xc00
        rc = enables & 0xC00
        # Rounding-mode sign stores, ASM polarity (FCOMP FP_CONST_47ACE0).
        if rc == 0:
            # 0x478131-0x478152: JA 0x478149 skips FCHS:
            #   *val >  ace0 -> +b160 ; *val <= ace0 (or NaN) -> FCHS (-b160)
            _zf, _cf = _fcomp_flags(_val_get(val), FP_CONST_47ACE0.value)
            if _cf == 0 and _zf == 0:
                _val_set(val, FP_CONST_48B160.value)
            else:
                _val_set(val, -FP_CONST_48B160.value)
        elif rc == 0x400:
            # 0x478109-0x478108: JBE 0x4780f9 -> FLD b170, FCHS (-b170);
            #                   fall-through -> FLD b160 (+b160)
            _zf, _cf = _fcomp_flags(_val_get(val), FP_CONST_47ACE0.value)
            if _cf == 1 or _zf == 1:
                _val_set(val, -FP_CONST_48B170.value)
            else:
                _val_set(val, FP_CONST_48B160.value)
        elif rc == 0x800:
            # 0x4780e1-0x4780f7: JBE 0x478121 -> FLD b160, FCHS (-b160);
            #                   fall-through -> FLD b170 (+b170)
            # UNRESOLVED: decompiled/FUN_0047803a.pseudo.txt lines 99-104
            # render this case as "*val <= ace0 -> -b170, else +b160",
            # which contradicts the asm; the ASM is authoritative and is
            # followed.
            _zf, _cf = _fcomp_flags(_val_get(val), FP_CONST_47ACE0.value)
            if _cf == 1 or _zf == 1:
                _val_set(val, -FP_CONST_48B160.value)
            else:
                _val_set(val, FP_CONST_48B170.value)
        elif rc == 0xC00:
            # 0x4780b4-0x4780d9: JA 0x4780d9 skips FCHS:
            #   *val >  ace0 -> +b170 ; *val <= ace0 (or NaN) -> FCHS (-b170)
            _zf, _cf = _fcomp_flags(_val_get(val), FP_CONST_47ACE0.value)
            if _cf == 0 and _zf == 0:
                _val_set(val, FP_CONST_48B170.value)
            else:
                _val_set(val, -FP_CONST_48B170.value)
        # 0x478151-0x478156: AND EDI,0xfffffffe (mask = pending & 0x1e);
        #                   JMP 0x47822f
        mask = pending & 0x1E
    else:
        # 0x478159-0x478161: TEST AL,0x2; JZ 0x47822f;
        #                   TEST [EBP+0x10],0x10; JZ 0x47822f
        if ((pending & 2) != 0) and ((enables & 0x10) != 0):
            # 0x478163-0x478174: XOR ESI,ESI; TEST AL,0x10; JZ 0x478176;
            #                    MOV ESI,EBX  (has_inexact = (pending & 0x10) != 0)
            has_inexact = (pending & 0x10) != 0
            # 0x478176-0x478181: FLD double [EAX]; FSTP [EBP-0xc];
            #                    FLD [EBP-0xc]; FCOMP [0x47ace0]; FNSTSW AX;
            #                    SAHF; JZ 0x47821d
            # JZ = equal OR unordered (C3 set) -> skip the decompose block.
            zf, _cf = _fcomp_flags(_val_get(val), FP_CONST_47ACE0.value)
            if not zf:
                # 0x478181-0x478196: LEA EAX,[EBP-4]; PUSH EAX; PUSH ECX;
                #                    PUSH ECX; FSTP [ESP]; CALL 0x476bc3;
                #                    ADD ESP,0xc; FSTP double [EBP-0xc]
                # exp_cell ([EBP-4]) is written by the callee; pre-call it
                # is uninitialized stack (modelled 0, UNRESOLVED).
                exp_cell = _I32(0)
                mant = decompose_double(_val_get32(val, 0),
                                        _val_get32(val, 1), exp_cell)
                exp_code = _i32(exp_cell.value)
                # FSTP double [EBP-0xc]: the 80-bit result is rounded to
                # binary64 (the Python float already is binary64).  The
                # local is manipulated at the bit level below, so it is
                # kept as the 64-bit pattern.
                pattern = struct.unpack(
                    "<Q", struct.pack("<d", float(mant)))[0]
                # 0x47819b-0x47819e: ECX = exp_code + 0xfffffa00 (-0x600)
                exp_code = _i32(exp_code + -0x600)
                # 0x4781a1-0x4781a8: CMP ECX,0xfffffbce; JGE 0x4781bf
                if exp_code < -0x432:
                    # 0x4781ab-0x4781b7: FLDZ; ESI = EBX; FSTP [EBP-0xc];
                    #                    JMP 0x478213
                    pattern = 0            # FLDZ -> +0.0
                    has_inexact = True     # ESI = EBX
                else:
                    # 0x4781bf-0x4781d3: sign flag (value BEFORE the bit-52
                    # OR below — asm order: the FCOMP compare at 0x4781bf
                    # precedes the OR at 0x4781d5):
                    #   FLD [EBP-0xc]; FCOMP [0x47ace0]; FNSTSW; SAHF;
                    #   JNC 0x4781d1 (not below and ordered -> EDX = 0);
                    #   else EDX = EBX (below or unordered -> negate later)
                    _zf2, cf2 = _fcomp_flags(
                        _dbl(pattern & 0xFFFFFFFF, (pattern >> 32) & 0xFFFFFFFF),
                        FP_CONST_47ACE0.value)
                    negate = 1 if cf2 == 1 else 0   # JNC -> 0 else EBX
                    # 0x4781d5-0x4781de: MOV AL,byte [EBP-6]; AND EAX,0xf;
                    #                   OR AL,0x10; MOV word [EBP-6],AX
                    # == low dword byte 2, low nibble |= 0x10  (bit 52)
                    pattern = _u32(pattern | 0x10000000000000)
                    # 0x4781e4-0x4781ea: CMP ECX,0xfffffc03; JGE 0x478207
                    if exp_code < -0x3FD:
                        # 0x4781ea-0x478201: sticky shift loop,
                        #   count = 0xfffffc03 - ECX iterations:
                        #     TEST byte [EBP-0xc],1; JZ shift;
                        #     TEST ESI,ESI; JNZ shift; ESI = EBX (sticky)
                        #     SHR dword [EBP-0xc],1;
                        #     TEST byte [EBP-8],1; JZ ; OR byte [EBP-9],0x80
                        #     SHR dword [EBP-8],1; DEC count; JNZ loop
                        count = _i32(_u32(0xFFFFFC03 - exp_code))
                        while count != 0:
                            if (pattern & 1) != 0 and not has_inexact:
                                has_inexact = True
                            lo32 = pattern & 0xFFFFFFFF
                            hi32 = (pattern >> 32) & 0xFFFFFFFF
                            lo32 >>= 1                    # SHR dword [EBP-0xc]
                            if hi32 & 1:
                                lo32 |= 0x80000000        # OR byte [EBP-9],0x80
                            hi32 >>= 1                    # SHR dword [EBP-8]
                            pattern = (hi32 << 32) | lo32
                            count -= 1
                    # 0x478207-0x478213: TEST EDX,EDX; JZ 0x478213;
                    #                    FLD [EBP-0xc]; FCHS; FSTP [EBP-0xc]
                    if negate != 0:
                        pattern = _u32(pattern ^ 0x8000000000000000)
                # 0x478213-0x47821d (reached from both sub-paths; the FLDZ
                # path jumps here directly): FSTP double [val]
                _val_set(val, _dbl(pattern & 0xFFFFFFFF,
                                   (pattern >> 32) & 0xFFFFFFFF))
                # pseudocode: sticky_ret = has_inexact
                sticky_ret = has_inexact
                # 0x47821d-0x478231: TEST ESI,ESI; JZ 0x47822c;
                #                    PUSH 0x10; CALL 0x4782b7
                if sticky_ret:
                    FUN_004782b7(0x10)
                # 0x47822c: AND EDI,0xfffffffd (mask = pending & 0x1d)
                mask = pending & 0x1D
            else:
                # 0x47821d (equal/unordered path): sticky_ret stays 1 ->
                # the FUN_004782b7(0x10) call is taken as well (TEST ESI,
                # ESI with ESI=EBX=1 does not jump).
                FUN_004782b7(0x10)
                mask = pending & 0x1D
        # else: mask stays pending & 0x1f

    # LAB_0047822f — 0x47822f-0x47824f:
    #   TEST byte [EBP+8],0x10; JZ 0x478246; TEST [EBP+0x10],0x20;
    #   JZ 0x478246; PUSH 0x20; CALL 0x4782b7; AND EDI,0xffffffef
    if ((pending & 0x10) != 0) and ((enables & 0x20) != 0):
        FUN_004782b7(0x20)
        mask = _u32(mask & 0xFFFFFFEF)

    # 0x478246-0x47824f: XOR EAX,EAX; TEST EDI,EDI; SETZ AL
    return 1 if mask == 0 else 0


# Backward-compatible alias: the raw translation used the FUN_ name.
FUN_0047803a = fp_test_and_raise
