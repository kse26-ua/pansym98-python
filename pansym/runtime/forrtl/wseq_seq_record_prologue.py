"""wseq_seq_record_prologue (FUN_004525b0) — FORRTL for_wseq.c
sequential-unformatted record prologue: flush, output-window reposition per
the cb[0x10c] access mode, optional 0x4b marker, grow/flush, and the 0x82
record-initial byte.

Native address range: 0x4525b0 .. 0x45288c (exclusive end), 732 addresses,
56 basic blocks (Ghidra 12.2).
Native signature:  int FUN_004525b0(int param_1)   [cdecl]
Frame:             PUSH EBP; MOV EBP,ESP; PUSH EBX/ESI
Globals touched:   s_E__forrtl_build_for_wseq_c_00484110 (0x484110),
                   s_E__forrtl_build_for_wseq_c_0048412c (0x48412c)
Calls:             FUN_00455430 (0x455430); FUN_00456790 (0x456790);
                   FUN_00456760 (0x456760); FUN_004541a0 (0x4541a0)
Callers:           0x44bd90, 0x45d200, 0x4613b0

Translation notes:
- Sequential-unformatted record prologue: only acts when cb[0xf4] == 7 and
  cb[0x120] bit 0x1000 are set.  Flushes the current record
  (FUN_00455430(cb, 0); non-zero -> error 0xc0000026 through
  FUN_00456790), repositions the output window cb[0x2c]/cb[0x34] per the
  access mode byte cb[0x10c] (two identical switch copies in the native
  code, shared here as _reposition_record), optionally emits a 0x4b marker
  byte (cb[0x120] bit 0x20), grows/flushes via FUN_004541a0 when the
  cursor passed cb[0x34], and finally emits the 0x82 record-initial byte.
- cb[0xf4] has no slot in the shared _UnitCB model (FUN_004467f0);
  UNRESOLVED: read via getattr with a 0 placeholder until the control-block
  model is extended.
- Pointer fields cb[0x28]/cb[0x30] are buffer objects in the shared model;
  native pointer arithmetic on them is modelled with ("PTR", buf, off)
  tuples (_as_ptr).  Raw-address unsigned compares between cb[0x2c] and
  cb[0x34] are offset compares (same buffer by construction).
- cb[0x10c] is a byte access-mode selector: modes 1/5, 2/4, 3, 6/7 select
  repositioning shapes; anything else reports 0xc0000008 through
  FUN_00456760 with the two source-line variants (0xf93 / 0xfb4).


Moved from the flat ``port_sync/FUN_004525b0.py`` to
``pansym/runtime/forrtl/wseq_seq_record_prologue.py`` (deep-refactor step 12,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_004525b0.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations

from pansym.runtime.forrtl.record_backspace_reposition import FUN_00455430  # native 0x455430 (pending)
from pansym.runtime.forrtl.error_semantics_dispatch import FUN_00456790  # native 0x456790 (pending)
from pansym.runtime.forrtl.error_report_basic import FUN_00456760  # native 0x456760 (pending)
from pansym.runtime.forrtl.record_grow_flush_write import FUN_004541a0  # native 0x4541a0 (pending)


class _Ref:
    """Opaque native address marker (string literal in .rdata)."""

    __slots__ = ("addr", "note")

    def __init__(self, addr: int, note: str = ""):
        self.addr = addr
        self.note = note

    def __repr__(self):
        return f"_Ref(0x{self.addr:08x})"


def _i8(x: int) -> int:
    """Sign-extend a byte to int32 (MOVSX)."""
    x &= 0xFF
    return x - 0x100 if x & 0x80 else x


def _i32(x: int) -> int:
    """Wrap to signed 32-bit, modelling x86 32-bit register arithmetic."""
    x &= 0xFFFFFFFF
    return x - 0x100000000 if x & 0x80000000 else x


def _u32(x: int) -> int:
    """Unsigned 32-bit view of a value."""
    return x & 0xFFFFFFFF


def _as_ptr(p):
    """Native pointer value -> ("PTR", buf, off) tuple (raw bytearray is
    offset 0; an existing tuple passes through)."""
    if isinstance(p, tuple):
        return p
    return (p, 0)


def _buf_base(p):
    """Normalize a ("PTR", buf, off) tuple / raw bytearray to (buf, off).

    Accepts both the 3-tuple ("PTR", buf, off) cursor shape and the
    bare (buf, off) 2-tuple."""
    if isinstance(p, tuple):
        if len(p) >= 3 and p[0] == "PTR":
            return p[1], p[2]
        return p[0], p[1]
    return p, 0


S_FORRTL_WSEQ_00484110 = _Ref(0x484110, "E:\\forrtl_build\\for_wseq.c")
S_FORRTL_WSEQ_0048412C = _Ref(0x48412C, "E:\\forrtl_build\\for_wseq.c")


def _reposition_record(param_1) -> bool:
    """Native switch at 0x4525fc / 0x45275d (two identical copies) on the
    access-mode byte cb[0x10c].  Repositions cb[0x2c]/cb[0x34].
    Returns True when a known mode was handled; False for the default
    case (the caller issues the FUN_00456760 report with its own args)."""
    # 0x4525fc-0x45260b: MOVSX EAX,cb[0x10c]; DEC EAX; CMP EAX,6; JA default
    m = _i8(param_1.f10c)
    if m in (1, 5):
        # 0x452613/0x45261f: cb[0x30] ? window at cb[0x30] : window at
        #                    cb[0x28]
        if _i32(param_1.f30 if param_1.f30 is not None else 0) == 0:
            param_1.f2c = _as_ptr(param_1.f28)
            param_1.f34 = (param_1.f2c[0], param_1.f2c[1] + _i32(param_1.fb0))
        else:
            param_1.f2c = _as_ptr(param_1.f30)
            param_1.f34 = (param_1.f2c[0], param_1.f2c[1] + _i32(param_1.fb0))
        return True
    if m in (2, 4):
        # 0x452628-0x452642: iVar1 = cb[0x30] ? cb[0x30] : cb[0x28];
        #                    cb[0x2c] = iVar1+4;
        #                    cb[0x34] = cb[0xb0] - 8 + iVar1 + 4
        iVar1 = param_1.f30
        if _i32(iVar1 if iVar1 is not None else 0) == 0:
            iVar1 = param_1.f28
        buf, base = _buf_base(iVar1)
        param_1.f2c = (buf, base + 4)
        param_1.f34 = (buf, base + 4 + _i32(param_1.fb0) - 8)
        return True
    if m == 3:
        # 0x452644-0x452673: poke control bytes at buffer+2/+3, then
        #                    cb[0x2c] = base+4; cb[0x34] = cb[0xb0]+base+4
        if _i32(param_1.f30 if param_1.f30 is not None else 0) == 0:
            buf, base = _buf_base(param_1.f28)
        else:
            buf, base = _buf_base(param_1.f30)
        buf[base + 2] = 1
        buf[base + 3] = 0
        param_1.f2c = (buf, base + 4)
        param_1.f34 = (buf, base + 4 + _i32(param_1.fb0))
        return True
    if m in (6, 7):
        # 0x45267a-0x452694: cb[0x2c] = cb[0x30] ? cb[0x30] : cb[0x28];
        #                    cb[0x34] = cb[0xb0] - 1 + cb[0x2c]
        if _i32(param_1.f30 if param_1.f30 is not None else 0) == 0:
            param_1.f2c = _as_ptr(param_1.f28)
        else:
            param_1.f2c = _as_ptr(param_1.f30)
        param_1.f34 = (param_1.f2c[0], param_1.f2c[1] + _i32(param_1.fb0) - 1)
        return True
    return False


def wseq_seq_record_prologue(param_1) -> int:
    """Mirror of 0x4525b0..0x45288b.

    param_1: unit control block (see docstring).
    Returns: 0 or an error status.
    """
    # 0x4525b6-0x4525c1: CMP cb[0xf4],7; JNZ exit; TEST cb[0x120],0x1000; JZ
    if _i32(getattr(param_1, "fF4", 0)) != 7:   # UNRESOLVED cb field
        return 0
    if (_u32(param_1.f120) & 0x1000) == 0:
        return 0
    # 0x4525c8-0x4525da: iVar1 = FUN_00455430(param_1, 0)
    iVar1 = FUN_00455430(param_1, 0)
    if iVar1 != 0:
        # 0x4525e2-0x4525ec: report 0xc0000026
        iVar1 = FUN_00456790(1, 0xC0000026, 0xC0000026, param_1)
        return iVar1
    # ---- first switch copy (0x4525fc..0x4526e2) ----
    if not _reposition_record(param_1):
        # default: FUN_00456760(0xc0000008, 2, s, 0xf93)
        FUN_00456760(0xC0000008, 2, S_FORRTL_WSEQ_00484110, 0xF93)
    # 0x4526e2-0x4526f8: if (cb[0x120] & 0x20) emit 0x4b
    if (_u32(param_1.f120) & 0x20) != 0:
        wbuf, woff = param_1.f2c[0], param_1.f2c[1]
        wbuf[woff] = 0x4B
        param_1.f2c = (wbuf, woff + 1)
    # 0x4526f8-0x452713: if (cb[0x34] < cb[0x2c]) grow/flush
    # (native unsigned raw-address compare; offsets compared here)
    if _u32(param_1.f34[1]) < _u32(param_1.f2c[1]):
        iVar1 = FUN_004541a0(param_1)
        if iVar1 != 0:
            return iVar1
        # 0x452722-0x45272c: cb[0x90]++; cb[0x11c] &= 0xfff7ffff
        param_1.f90 = _i32(param_1.f90) + 1
        param_1.f11c = _u32(param_1.f11c) & 0xFFF7FFFF
        # 0x45272c-0x45273e: iVar1 = FUN_00455430(param_1, 0)
        iVar1 = FUN_00455430(param_1, 0)
        if iVar1 != 0:
            # 0x452746-0x452750: report 0xc0000026
            iVar1 = FUN_00456790(1, 0xC0000026, 0xC0000026, param_1)
            return iVar1
        # ---- second (identical) switch copy (0x45275d..0x45283d) ----
        if not _reposition_record(param_1):
            # default: FUN_00456760(0xc0000008, 2, s, 0xfb4)
            FUN_00456760(0xC0000008, 2, S_FORRTL_WSEQ_0048412C, 0xFB4)
    # 0x45283e-0x45284a: emit the 0x82 record-initial byte
    wbuf, woff = param_1.f2c[0], param_1.f2c[1]
    wbuf[woff] = 0x82
    param_1.f2c = (wbuf, woff + 1)
    # 0x45284a-0x452852: iVar1 = FUN_004541a0(param_1)
    iVar1 = FUN_004541a0(param_1)
    if iVar1 != 0:
        return iVar1
    # 0x45285d-0x452873: cb[0x90]++; cb[0x11c] &= 0xfff7ffff;
    #                    cb[0x120] &= 0xffffefff
    param_1.f90 = _i32(param_1.f90) + 1
    param_1.f11c = _u32(param_1.f11c) & 0xFFF7FFFF
    param_1.f120 = _u32(param_1.f120) & 0xFFFFEFFF
    # 0x452880: return 0
    return 0


# Legacy aliases added by the RUNNABLE stage (raw-name importers).
FUN_004525b0 = wseq_seq_record_prologue  # legacy alias for raw importers
