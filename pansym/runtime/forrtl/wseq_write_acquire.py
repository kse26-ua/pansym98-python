"""wseq_write_acquire (FUN_00452960) — FORRTL unit "acquire for write"
(mode 7) entry: UCB validation/replacement, flag packing into
cb+0x118/+0x11c/+0x120, status gates, table setup, and the tail into the
wseq record emit engine (FUN_00452cd0).  Sibling of FUN_0044a820 (OPEN)
and wseq_lis_acquire (0x44c790).

Native address range: 0x452960 .. 0x452ccb (exclusive end), 875 addresses,
32 basic blocks (Ghidra 12.2).
Native signature:  uint FUN_00452960(int param_1,undefined4 param_2,
                    uint param_3,undefined4 param_4,undefined4 param_5,
                    uint param_6)   [cdecl]
Frame:             PUSH EBP; MOV EBP,ESP; PUSH EBX/ESI/EDI (param_1=ESI,
                   param_2=EDI, param_3=EBX saved across calls).
Globals touched:   s_unknown_00484148 (0x484148, .data global, content
                   UNRESOLVED — address pushed verbatim as the FUN_00456760
                   context argument).
Calls:             FUN_00458cb0, FUN_00456760, FUN_0044adf0, FUN_00456790,
                   FUN_0045d200, FUN_00459990, wseq_record_emit_engine.
Callers:           0x43fd18, 0x4267a4, 0x432360.

Translation notes:
- Unit "acquire for write" sibling of FUN_0044a820 (OPEN) and
  FUN_0044c790 (list-directed write): first FUN_00458cb0(param_2,
  &param_1, param_1, 7) validates/replaces the unit cb (param_1 stack
  slot written through the pointer, modelled with the P1CELL list); on
  status != 0, param_3 bit0 returns the low word, else FUN_00456760(
  status,2,param_2,s_unknown_00484148) reports and flow continues.
- Flag packing into cb+0x118/+0x11c/+0x120 from param_3 (uVar6) and the
  param_6 mask (NEG/SBB idiom: -(uint)((uVar6 & 0x80000000) != 0) &
  param_6) exactly as listed; when cb+0x118 bit0 is CLEAR the extended
  set is applied and FUN_0044adf0(param_1,1,1,1) reports on nonzero
  (FUN_00456790(2,iVar5,iVar5,param_1)).
- Status gates: cb+0x118 bit 0x2000 -> FUN_00456790(1,0xc0000102,
  0xc000001f,param_1); bit 0x100 clear -> FUN_00456790(1,0xc0000101,
  0xc000001f,param_1).
- Table setup: piVar1 = cb[0x4c] pointer block (9 dwords zeroed with
  STOSD.REP, piVar1[0] = param_1).  If cb[0x7c] is null or its byte
  +0x1f is NUL: FUN_0045d200(param_1) reports on nonzero, else cb[0x90]
  += 1, cb[0x11c] &= 0xfff7ffff, &= 0xfbffffff, piVar1[8] |= 0x100000.
  Else cb+0x38 = cb+0x2c and (when cb[0x7c] nonnull) cb[0x7c] byte
  +0x1f = 0.
- Tail: iVar5 = FUN_00459990(0x802,0,piVar1+1); on 0 the allocated block
  lands in piVar1[1] and wseq_record_emit_engine(iVar2,param_4,param_5) is
  the result; else FUN_00456790(1,iVar5,iVar5,param_1).  iVar2 is the
  ORIGINAL param_1 value saved in ESI before the cb replace.
- Control-block access uses the bytearray-backed _UCB model of
  FUN_00458cb0 (get32/set32/get8/set8 + ptrs dict); cb[0x7c] is assumed
  to reference another _UCB-like object for its byte +0x1f.


Moved from the flat ``port_sync/FUN_00452960.py`` to
``pansym/runtime/forrtl/wseq_write_acquire.py`` (deep-refactor step 12,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_00452960.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations

from pansym.runtime.forrtl.unit_control_block_acquire import FUN_00458cb0  # native 0x458cb0 (module file is FUN_00458cb0.py)
from pansym.runtime.forrtl.error_report_basic import FUN_00456760  # native 0x456760 (pending)
from pansym.runtime.forrtl.error_semantics_dispatch import FUN_00456790  # native 0x456790 (pending)
from pansym.runtime.forrtl.open_parameter_record_dispatch import FUN_0044adf0  # native 0x44adf0 (pending)
from pansym.native.heap import FUN_00459990  # native 0x459990 (pending)
from pansym.runtime.forrtl.record_read_driver import FUN_0045d200  # native 0x45d200 (pending)
from pansym.runtime.forrtl.wseq_record_emit_engine import wseq_record_emit_engine  # native 0x452cd0 (this batch)


class _Ref:
    """Address-of marker for unknown native data/globals."""

    __slots__ = ("addr", "note")

    def __init__(self, addr: int, note: str = ""):
        self.addr = addr
        self.note = note

    def __repr__(self):
        return f"_Ref(0x{self.addr:08x})"


def _u32(x: int) -> int:
    """Unsigned 32-bit view of a value."""
    return x & 0xFFFFFFFF


def _i32(x: int) -> int:
    """Wrap to signed 32-bit, modelling x86 32-bit register arithmetic."""
    x &= 0xFFFFFFFF
    return x - 0x100000000 if x & 0x80000000 else x


# ---------------------------------------------------------------------------
# Control-block accessors (FUN_00458cb0 _UCB model: buf + ptrs dict).
# ---------------------------------------------------------------------------

def _g32(cb, off: int) -> int:
    return cb.get32(off)


def _s32(cb, off: int, val: int) -> None:
    cb.set32(off, val)


def _g8(cb, off: int) -> int:
    return cb.get8(off)


def _s8(cb, off: int, val: int) -> None:
    cb.set8(off, val)


def _gptr(cb, off: int):
    """Pointer slot: ("PTR", bytearray, offset) tuple or object ref."""
    return cb.get_ptr(off)


# s_unknown_00484148 (0x484148): .data global whose content is
# UNRESOLVED; its address is pushed verbatim as the FUN_00456760 context.
S_UNKNOWN_00484148 = _Ref(0x484148, "UNRESOLVED .data global")


def wseq_write_acquire(param_1, param_2, param_3, param_4, param_5,
                       param_6) -> int:
    """Mirror of 0x452960..0x452cca.

    param_1: unit cb (_UCB) or caller block; may be REPLACED by
    FUN_00458cb0 through the &param_1 out-pointer.  param_2: unit number.
    param_3: flag word.  param_4/param_5: forwarded to
    wseq_record_emit_engine.  param_6: mask for the sign-derived flag
    nibble.  Returns uint status.
    """
    P1CELL = [param_1]                 # &param_1 forwarded to FUN_00458cb0
    uVar3 = param_2
    iVar2 = param_1                    # ESI save of the original param_1
    uVar4 = FUN_00458cb0(param_2, P1CELL, param_1, 7)
    param_1 = P1CELL[0]                # native reload of [EBP+8] after call
    uVar6 = _u32(param_3)              # EBX
    if uVar4 != 0:
        if (uVar6 & 1) != 0:
            return uVar4 & 0xFFFF
        FUN_00456760(uVar4, 2, uVar3, S_UNKNOWN_00484148)
    _s32(param_1, 0x118, ((uVar6 & 1) << 0x13)
         | (_u32(_g32(param_1, 0x118)) & 0xFFF7FFFF))
    _s32(param_1, 0x118, ((uVar6 & 2) << 0x13)
         | (_u32(_g32(param_1, 0x118)) & 0xFFEFFFFF))
    if (_g32(param_1, 0x118) & 1) == 0:
        _s32(param_1, 0x118, ((uVar6 & 0x80) << 0xF)
             | (_u32(_g32(param_1, 0x118)) & 0xFFBFFFFF))
        _s32(param_1, 0x11C, ((uVar6 >> 10) & 0x100)
             | (_u32(_g32(param_1, 0x11C)) & 0xFFFFFEFF))
        _s32(param_1, 0x11C, ((_u32(_g32(param_1, 0x11C)) ^ uVar6) & 0x8000000)
             ^ _u32(_g32(param_1, 0x11C)))
        uVar4 = (-1 if (uVar6 & 0x80000000) != 0 else 0) & _u32(param_6)
        _s32(param_1, 0x11C, ((uVar6 >> 5) & 0x200000)
             | (_u32(_g32(param_1, 0x11C)) & 0xFFDFFFFF))
        _s32(param_1, 0x11C, ((uVar6 & 0x8000000) << 1)
             | (_u32(_g32(param_1, 0x11C)) & 0xEFFFFFFF))
        _s32(param_1, 0x120, ((uVar6 >> 0x13) & 0x200)
             | (_u32(_g32(param_1, 0x120)) & 0xFFFFFDFF))
        _s32(param_1, 0x120, ((uVar6 >> 0x11) & 0x400)
             | (_u32(_g32(param_1, 0x120)) & 0xFFFFFBFF))
        _s32(param_1, 0x120, ((uVar6 >> 0x12) & 0x800)
             | (_u32(_g32(param_1, 0x120)) & 0xFFFFF7FF))
        _s32(param_1, 0x120, ((uVar6 >> 0x10) & 0x2000)
             | (_u32(_g32(param_1, 0x120)) & 0xFFFFDFFF))
        _s32(param_1, 0x120, ((uVar4 & 1) << 0x12)
             | (_u32(_g32(param_1, 0x120)) & 0xFFFBFFFF))
        _s32(param_1, 0x120, ((uVar4 & 2) << 0xE)
             | (_u32(_g32(param_1, 0x120)) & 0xFFFF7FFF))
        _s32(param_1, 0x120, ((uVar4 & 0xC) << 0x13)
             | (_u32(_g32(param_1, 0x120)) & 0xFF9FFFFF))
        iVar5 = FUN_0044adf0(param_1, 1, 1, 1)
        if iVar5 != 0:
            uVar6 = FUN_00456790(2, iVar5, iVar5, param_1)
            return uVar6
    if (_g32(param_1, 0x118) & 0x2000) != 0:
        uVar6 = FUN_00456790(1, 0xC0000102, 0xC000001F, param_1)
        return uVar6
    if (_g32(param_1, 0x118) & 0x100) == 0:
        uVar6 = FUN_00456790(1, 0xC0000101, 0xC000001F, param_1)
        return uVar6
    piVar1 = _gptr(param_1, 0x4C)      # native *(int**)(param_1 + 0x4c)
    for _ in range(9):                 # native STOSD.REP ECX=9
        piVar1[_] = 0
    piVar1[0] = param_1                # native *piVar1 = param_1
    aux = _gptr(param_1, 0x7C)         # native *(int*)(param_1 + 0x7c)
    if aux is None or _g8(aux, 0x1F) == 0:
        iVar5 = FUN_0045d200(param_1)
        if iVar5 != 0:
            uVar6 = FUN_00456790(1, iVar5, iVar5, param_1)
            return uVar6
        _s32(param_1, 0x90, _i32(_g32(param_1, 0x90)) + 1)  # native INC
        _s32(param_1, 0x11C, _u32(_g32(param_1, 0x11C)) & 0xFFF7FFFF)
        _s32(param_1, 0x11C, _u32(_g32(param_1, 0x11C)) & 0xFBFFFFFF)
        piVar1[8] = _u32(piVar1[8]) | 0x100000    # native piVar1[8] |=
    else:
        _s32(param_1, 0x38, _g32(param_1, 0x2C))
        if aux is not None:
            _s8(aux, 0x1F, 0)          # native *(aux + 0x1f) = 0
    out1 = [None]                      # native piVar1 + 1 out-cell
    iVar5 = FUN_00459990(0x802, 0, out1)
    if iVar5 == 0:
        piVar1[1] = out1[0]            # native *(piVar1 + 1) = block
        uVar6 = wseq_record_emit_engine(iVar2, param_4, param_5)
        return uVar6
    uVar6 = FUN_00456790(1, iVar5, iVar5, param_1)
    return uVar6


# Legacy aliases added by the RUNNABLE stage (raw-name importers).
FUN_00452960 = wseq_write_acquire  # legacy alias for raw importers
