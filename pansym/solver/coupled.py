"""coupled (combine_unit_flow_solutions, FUN_0040f664) — literal Python translation of Pansym98.exe code at 0x40f664.

Native address range: 0x40f664 .. 0x41062a (exclusive end), 4038 addresses,
149 basic blocks (Ghidra 12.2, body range 0x40f664-0x41062a).
Native signature:  void FUN_0040f664(void)   [no arguments]
Frame:             PUSH EBP; MOV EBP,ESP; SUB ESP,0x80; PUSH EBX/ESI/EDI;
                   spills EBP-0x4 .. EBP-0x54 (named per Ghidra at first
                   use). Epilogue: POP EDI/ESI/EBX; MOV ESP,EBP; POP EBP; RET.
Globals touched:   DAT_026c5dac (int32 flag @ 0x26c5dac), DAT_026c5d90
                   (int32 flag @ 0x26c5d90), DAT_026735f0 (int32 @
                   0x26735f0), DAT_026735f4 (int32 flag @ 0x26735f4),
                   DAT_026735f8 (int32 counter @ 0x26735f8; Ghidra types it
                   double* but every use is an int count), DAT_024e2e00
                   (int32 count array @ 0x24e2e00, [0]=outer count, walked
                   +1 reading per-group counts), DAT_00d7f530 (int32 @
                   0xd7f530, iteration count), DAT_00d7f528 (double @
                   0xd7f528, threshold), DAT_026735e0 (int32 flag[6] @
                   0x26735e0), DAT_005cade8 (int32 @ 0x5cade8), DAT_005cade0
                   (double max-residual @ 0x5cade0), DAT_024e47f4 /
                   DAT_024e47f0 (int32 @ 0x24e47f4 / 0x24e47f0),
                   DAT_005cadf8 / DAT_005cadec / DAT_005cadf0 / DAT_005cadf4
                   (int32 index block @ 0x5cadf8..), DAT_02673540 /
                   DAT_02673548 (doubles @ 0x2673540 / 0x2673548, FSINCOS
                   inputs), DAT_02618ee0 (double @ 0x2618ee0), DAT_02673508
                   (double @ 0x2673508); double arrays: DAT_02647c90,
                   DAT_00d77830, DAT_005d14c0, DAT_026ae200, DAT_02634430,
                   DAT_02615068, DAT_0261cd60 (row stride 1999 elements =
                   0x3e78 bytes), DAT_005cd650, DAT_005c6f68, DAT_00542378,
                   DAT_00542370, DAT_005cd330, DAT_005cd648, DAT_01df2280,
                   DAT_01ddea00, DAT_01dcb180, DAT_01dde9f8, DAT_01df2278,
                   DAT_01dcb178, DAT_004b9908, DAT_004bd780, DAT_004bd788,
                   DAT_0053e500, DAT_0053e4f8, DAT_004b9910, DAT_005caf08,
                   DAT_005cae00, DAT_02624a50; opaque records passed by
                   address: DAT_0047a700, DAT_0047a5d4, DAT_0047a854,
                   DAT_0047ee1c, DAT_0047a720, DAT_0047a5b0, DAT_0047ee78,
                   DAT_0047a84c, DAT_0047a85c (small int-pair control
                   blocks, contents verified from binary bytes, semantics
                   UNRESOLVED).
Calls:             FUN_0040bb55 (0x40bb55), FUN_00408ab2 (0x408ab2),
                   FUN_004122f1 (0x4122f1), FUN_00444f80 (0x444f80, cdecl),
                   FUN_004455e0 (0x4455e0, cdecl).
Callers:           0x4018c8, 0x406104 (from index.json).

Translation notes:
- All integer arithmetic is signed 32-bit (x86 register semantics); _i32 wraps.
- x87 modelling: float10 (80-bit) values/ops modelled as Python floats
  (binary64); 80-bit vs binary64 last-ulp differences possible (global note).
- The fcos/fsin intrinsics of the pseudo (lines 790-793) are real FSINCOS
  x87 instructions in the asm (FUN_0040f664.asm.txt lines 1133-1143);
  modelled with math.cos / math.sin.
- The 4x-unrolled copy loops and the strided dot-product loops are
  transcribed literally. The two heavily repeated shapes are factored into
  module helpers (_copy_doubles, _dot_b) whose bodies are literal mirrors
  of the pseudo pattern; all other loop shapes are inlined with the exact
  group order k=3,2,1,0 shown in the pseudo.
- DAT_005c6f68[j - 0x212fc] and DAT_005c6f68[j - 0x1097e] (pseudo lines
  213-224) are address folds: 0x5c6f68 - 0x212fc*8 == 0x4bd788 and
  0x5c6f68 - 0x1097e*8 == 0x542378, i.e. the writes land in the
  DAT_004bd788 / DAT_00542378 regions. They are translated literally as
  offsets into the DAT_005c6f68 sparse array (negative indices);
  cross-array aliasing by absolute address is NOT modelled (UNRESOLVED,
  same convention as FUN_0040d657.py: per-array sparse dicts).
- local_44 / local_4c are 8-byte stack unions (two int32 halves, used both
  as a byte-offset/int pair and once as a double bit pattern,
  CONCAT44 at pseudo line 777); modelled as [lo, hi] int32 pairs with
  struct-based bit reinterpretation at the CONCAT44 site.
- Pointer arithmetic convention: Ghidra (double*)(X + CONST) with X
  pointer-typed is element arithmetic; explicit (int) casts are byte
  arithmetic (converted via //8). Verified against the asm, which uses
  byte LEA/ADD throughout (e.g. +0x8 per element, +0xf9e0 = 0x1f3c*8).
- DAT_005cadf8 block (pseudo lines 319-322) is written by the
  local_54 == local_68 branch and read by the residual block (line 429+).
- UNRESOLVED: FUN_00444f80 / FUN_004455e0 semantics (address-constant
  arguments suggest formatted external-IO control blocks; bodies exported
  separately under their own translations). Calls keep exact argument lists.


Moved from the flat ``port_sync/FUN_0040f664.py`` to
``pansym/solver/coupled.py`` (deep-refactor step 27,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_0040f664.py``
is now a module-alias transition shim resolving to this
module object."""

import math
from pansym import trace as _trace
import struct

from pansym.report.stage_boundary_reset import FUN_00408ab2 as unit_reset_dispatch  # native 0x408ab2 (exported separately)
from pansym.linalg.storage import FUN_0040bb55 as float_matrix_converter  # native 0x40bb55 (exported separately)
from pansym.linalg.invert import FUN_004122f1 as invert_full_pivot  # native 0x4122f1 (exported separately)
from pansym.runtime.forrtl.formatted_write import FUN_00444f80 as formatted_write  # native 0x444f80 (exported separately)
from pansym.runtime.forrtl.write_record_value import FUN_004455e0 as write_record_value  # native 0x4455e0 (exported separately)
from pansym.native.cells import SharedI32 as _SI32, SharedF64 as _SF64, SharedI32Arr as _SI32Arr, SharedF64Arr as _SF64Arr, SharedF32Arr as _SF32Arr  # VERIFY-stage shared native-cell store
from pansym.runtime.forrtl.wseq_lis_acquire import _Ref as _Ref  # native-address cursor markers (format cursors / iolist cells)


def _i32(x):
    """Wrap to signed 32-bit, modelling x86 32-bit register arithmetic."""
    x &= 0xFFFFFFFF
    return x - 0x100000000 if x & 0x80000000 else x


class _I32:
    """One signed 32-bit slot; models a dword global."""
    __slots__ = ("value",)

    def __init__(self, value=0):
        self.value = _i32(value)

    # pointer-deref interop: callees modelled with the [0] cell
    # convention read/write *param through subscript.
    def __getitem__(self, idx):
        return self.value

    def __setitem__(self, idx, v):
        self.value = v
class _F64:
    """One double slot; models an 8-byte global."""
    __slots__ = ("value",)

    def __init__(self, value=0.0):
        self.value = float(value)

    # pointer-deref interop: callees modelled with the [0] cell
    # convention read/write *param through subscript.
    def __getitem__(self, idx):
        return self.value

    def __setitem__(self, idx, v):
        self.value = v
class _I32Arr:
    """Sparse int32 array; index 0 is the native base address."""
    __slots__ = ("name", "cells")

    def __init__(self, name):
        self.name = name
        self.cells = {}

    def get(self, idx):
        return self.cells.get(_i32(idx), 0)

    def set(self, idx, v):
        self.cells[_i32(idx)] = _i32(v)


class _F64Arr:
    """Sparse float64 array; index 0 is the native base address.

    Unwritten elements read as 0.0 (the binary zero-initialises its BSS).
    """

    __slots__ = ("name", "cells")

    def __init__(self, name):
        self.name = name
        self.cells = {}

    def get(self, idx):
        return self.cells.get(_i32(idx), 0.0)

    def set(self, idx, v):
        self.cells[_i32(idx)] = float(v)


def _copy_doubles(dst, dst_idx, src, src_idx, n):
    """Literal mirror of the pseudo 4x-unrolled copy loop."""
    while 3 < n:
        n -= 4
        dst.set(dst_idx, src.get(src_idx))
        dst.set(dst_idx + 1, src.get(src_idx + 1))
        dst.set(dst_idx + 2, src.get(src_idx + 2))
        dst.set(dst_idx + 3, src.get(src_idx + 3))
        dst_idx += 4
        src_idx += 4
    while 0 < n:
        n -= 1
        dst.set(dst_idx, src.get(src_idx))
        dst_idx += 1
        src_idx += 1


def _dot_b(a, a_idx, b, b_idx, n, acc):
    """Literal mirror of the pseudo strided dot loop (family B).

    a strides +100 elements per term (+400 per unrolled group), b strides
    +1 (+4 per group); group order k=3,2,1,0 onto acc. Returns final sum.

    VERIFY iteration-27: retained for reference only -- superseded by
    _dot_b_x87 (the native FPU order differs; see below).
    """
    while 3 < n:
        n -= 4
        acc = (a.get(a_idx + 300) * b.get(b_idx + 3)
               + a.get(a_idx + 200) * b.get(b_idx + 2)
               + a.get(a_idx + 100) * b.get(b_idx + 1)
               + a.get(a_idx) * b.get(b_idx) + acc)
        a_idx += 400
        b_idx += 4
    while 0 < n:
        n -= 1
        acc = a.get(a_idx) * b.get(b_idx) + acc
        a_idx += 100
        b_idx += 1
    return acc


# ---------------------------------------------------------------------
# VERIFY iteration-27 (structure): x87 dot SEQUENCES mapped from capstone
# (pointer PRE-ADVANCES +0xc80/+0x20 before the negative-displacement
# reads, so the effective group order is (a+0,b+0), (a+100,b+1),
# (a+200,b+2), (a+300,b+3)):
#   cd330 dot 0x40fbbb-0x40fc0d: MEMORY accumulator (fadd [mem] + fstp
#     [mem] per unrolled group of 4 -> f64 rounding every 4 terms);
#     scalar remainder rounds acc through f64 per term.
#   cd648 dot 0x40fcb9-0x40fd1c: PURE REGISTER chain (fld 0.0 per
#     element, faddp throughout, single f64 round at the terminal
#     fsub/fstp: cd648[k] = f64(cd648[k] - dot)).
#   mirror dot 0x40fdaf-0x40fe5c: REGISTER chain; flow0[e] =
#     f64(cd648-cd330) (fsub); mirror[e] = f64(dot).
#   second-tri dot 0x40ff9a-0x40fffd: REGISTER chain; plane[e] =
#     f64(plane[e] - dot).
# VERIFY cycle-13 (precision, MEASURED): the binary sets the x87 control
# word at runtime (data16 fldcw, cf. cycle-11 rowfill evidence); the
# effective precision during all of FUN_0040f664 is DOUBLE.  Proof
# (validation/debug/b9910_row_producer_20261125/): for the mirror dot
# feeding 0x4c1600, a strict binary64 forward chain over the NATIVE
# captured inputs (mirror_inputs.log) reproduces the native stored dot
# BIT-EXACTLY, while the 80-bit emulation (x87fpu) does NOT.  The dots
# below therefore evaluate in binary64 with the native op order (every
# step rounds to f64); the earlier 80-bit register emulation was too
# wide for this function.  Do NOT reintroduce f80 here without new
# contrary binary64-capture evidence.
# ---------------------------------------------------------------------


def _dot_b_x87(a, a_idx, b, b_idx, n):
    """binary64 REGISTER-mode strided dot (native fld/fmul/faddp chain at
    effective double precision: every step rounds to f64; cycle-13
    proven bit-exact vs native for the 0x40fdaf mirror-dot shape).
    Group order (a+0,b+0),(a+100,b+1),(a+200,b+2),(a+300,b+3); a strides
    +400, b +4 per group.  Returns the f64 accumulator."""
    acc = 0.0
    while 3 < n:
        n -= 4
        acc = acc + a.get(a_idx) * b.get(b_idx)
        acc = acc + a.get(a_idx + 100) * b.get(b_idx + 1)
        acc = acc + a.get(a_idx + 200) * b.get(b_idx + 2)
        acc = acc + a.get(a_idx + 300) * b.get(b_idx + 3)
        a_idx += 400
        b_idx += 4
    while 0 < n:
        n -= 1
        acc = acc + a.get(a_idx) * b.get(b_idx)
        a_idx += 100
        b_idx += 1
    return acc


def _dot_a_x87(a, a_idx, b, b_idx, n):
    """binary64 MEMORY-accumulator strided dot (native fadd [mem] +
    fstp [mem] per unrolled group of 4 at effective double precision):
    t = f64(p0 + acc); t = f64(t + p1); t = f64(t + p2); acc = f64(t +
    p3); scalar remainder acc = f64(p + acc) per term.  Group order as
    _dot_b_x87.  Returns the final f64 accumulator."""
    acc = 0.0
    while 3 < n:
        n -= 4
        t = a.get(a_idx) * b.get(b_idx) + acc
        t = t + a.get(a_idx + 100) * b.get(b_idx + 1)
        t = t + a.get(a_idx + 200) * b.get(b_idx + 2)
        acc = t + a.get(a_idx + 300) * b.get(b_idx + 3)
        a_idx += 400
        b_idx += 4
    while 0 < n:
        n -= 1
        acc = a.get(a_idx) * b.get(b_idx) + acc
        a_idx += 100
        b_idx += 1
    return acc


_PERPASS_LOG = _trace.path("PANSYM_TRACE_PERPASS")
_SITE_LOG = _trace.path("PANSYM_TRACE_SITES")
_STRIPSTORE_LOG = _trace.path("PANSYM_TRACE_STRIPSTORE")
_site_counts = {}


def _trace_site(site, n, va):
    """Env-gated store-site row counter (PANSYM_TRACE_SITES=file path)."""
    if not _SITE_LOG or n < 2 or n > 4:
        return
    if va < 0x53E500 or va >= 0x560000:
        return
    row = round((va - 0x53E500) / 0x3E78)
    key = "%s|%d|%d" % (site, n, row)
    _site_counts[key] = _site_counts.get(key, 0) + 1


def _flush_sites():
    if not _SITE_LOG:
        return
    import json as _json
    try:
        with open(_SITE_LOG) as f:
            old = _json.load(f)
    except Exception:
        old = {}
    old.update(_site_counts)
    with open(_SITE_LOG, "w") as f:
        _json.dump(old, f, indent=1)


def _trace_perpass(tag, n):
    """Env-gated per-pass solver dump (PANSYM_TRACE_PERPASS=file path).

    Dumps MAT (0x5caf10, row stride 0x110 bytes), flow rows 1..n first 6
    elements (0x53e500 + k*0x3e78) and cae00 nonzeros — mirroring the native
    frida probe (scratch/frida_perpass.py) for a direct per-pass diff.
    """
    if not _PERPASS_LOG or n > 34:
        return
    import json as _json
    from pansym.native.arena import image_arena
    a = image_arena()
    rd = lambda va: struct.unpack("<d", bytes(a.get((va + k) & 0xFFFFFFFF, 0)
                                              for k in range(8)))[0]
    out = {"tag": tag, "n": n}
    mat = []
    for j in range(n):
        for i in range(n):
            v = rd(0x5CAF10 + j * 0x110 + i * 8)
            if v != 0.0:
                mat.append([j, i, v])
    out["mat_nz"] = len(mat)
    out["mat"] = mat[:80]
    fl = []
    for k in range(1, min(n, 3) + 1):
        fl.append([k, [rd(0x53E500 + k * 0x3E78 + e * 8)
                       for e in range(116)]])
    out["flow"] = fl
    cae = []
    for j in range(0, n + 1):
        for i in range(0, min(4, n + 2)):
            v = rd(0x5CAE00 + j * 0x110 + i * 8)
            if v != 0.0:
                cae.append([j, i, v])
    out["cae"] = cae[:40]
    out["etot"] = element_total.value
    out["maxres"] = max_residual.value
    out["bstrip"] = {}
    for _a in (0x4C1600, 0x4C1700, 0x4C5480, 0x4C1780, 0x4C1880):
        out["bstrip"]["0x%x" % _a] = [rd(_a + e * 8) for e in range(6)]
    if tag == "pre" and n == 2 and _trace.enabled("PANSYM_NEARSCAN"):
        _target = 0.2335681959327841
        _hits = []
        for _va in range(0, 0x2600000, 8):
            _b = bytes(a.get((_va + k) & 0xFFFFFFFF, 0) & 0xFF for k in range(8))
            _v = struct.unpack("<d", _b)[0]
            if abs(_v - _target) < 1e-9:
                _hits.append(_va)
                if len(_hits) > 12:
                    break
        with open(_PERPASS_LOG + ".near", "w") as _nf:
            _nf.write(repr([hex(h) for h in _hits]))
    out["cd648"] = [rd(0x5CD648 + e * 8) for e in range(6)]
    out["cd330"] = [rd(0x5CD330 + e * 8) for e in range(6)]
    # VERIFY iteration-17: full producer inputs at the first solve, mirroring
    # scratch/frida_iter17_pre2.py for a direct port-vs-native diff.
    if tag == "pre" and n == 2 and _trace.enabled("PANSYM_TRACE_PRE2"):
        def _row(b):
            return [rd(b + e * 8) for e in range(116)]
        out["flow1_full"] = [rd(0x53E500 + 0x3E78 + e * 8) for e in range(116)]
        out["flow2_full"] = [rd(0x53E500 + 2 * 0x3E78 + e * 8) for e in range(116)]
        out["cd330_full"] = _row(0x5CD330)
        out["cd648_full"] = _row(0x5CD648)
        out["seed_row2"] = _row(0x5CD650 + 0x3E78)
        out["mirror_row1"] = _row(0x4BD780 + 0x3E78)
        out["bblock"] = _row(0x4B9908 + 0x3E78)
        out["h_1dde9f8"] = _row(0x1DDE9F8)[:24]
        out["h_1dcb178"] = _row(0x1DCB178)[:24]
        out["h_1df2278"] = _row(0x1DF2278)[:24]
        out["h_1ddea00"] = _row(0x1DDEA00)[:24]
        out["h_1dcb180"] = _row(0x1DCB180)[:24]
        out["h_1df2280"] = _row(0x1DF2280)[:24]
        # VERIFY iteration-24: second-tri B operand (mirror plane row 1 =
        # 0x4bd780+0x3e78) and the zero-store plane row 0 heads.
        out["h_4c14f8"] = _row(0x4C14F8)[:116]
        out["h_542358"] = _row(0x542358)[:16]
        out["h_542370"] = _row(0x542370)[:16]
        # f32 converter source streams (heads + cursor positions)
        import struct as _st2
        def _rf32(va):
            _b = bytes(a.get((va + k) & 0xFFFFFFFF, 0) & 0xFF
                       for k in range(4))
            return _st2.unpack("<f", _b)[0]
        out["s_d8cbfc"] = [_rf32(0xD8CBFC + e * 4) for e in range(32)]
        out["s_1cceffc"] = [_rf32(0x1CCEFFC + e * 4) for e in range(32)]
        out["s_4b39b4"] = [_rf32(0x4B39B4 + e * 4) for e in range(32)]
        # VERIFY iteration-24: full heads of the f32 converter streams
        out["s3_full"] = [_rf32(0xD8CBFC + e * 4) for e in range(4096)]
        out["s4_full"] = [_rf32(0x1CCEFFC + e * 4) for e in range(2048)]
        # iteration-17: is the 0x4c1600 mirror/B region backed by real arena
        # writes or only by stale image-fallback bytes?  Count dict keys.
        _keys = [k for k in dict.keys(a)
                 if 0x4C0000 <= (k & 0xFFFFFFFF) < 0x4C3000]
        out["arena_keys_4c"] = {"n": len(_keys),
                                "lo": min(_keys) if _keys else None,
                                "hi": max(_keys) if _keys else None}
        out["m_4c1600_in_dict"] = (0x4C1600 in a)
        out["m_4c1c00_in_dict"] = (0x4C1C00 in a)
    out["cnt3"] = rd(0x24E47F0) if False else None
    from pansym.native.cells import SharedI32 as _SI32t
    _c3 = _SI32t(0x24E47F0)
    _c4 = _SI32t(0x24E47F4)
    out["cnt3"] = _c3.value
    out["cnt4"] = _c4.value
    out["m1dcb180"] = [rd(0x1DCB180 + e * 8) for e in range(6)]
    out["m1ddea00"] = [rd(0x1DDEA00 + e * 8) for e in range(6)]
    out["m1df2280"] = [rd(0x1DF2280 + e * 8) for e in range(6)]
    if _trace.enabled("PANSYM_ARENA_WATCH"):
        with open("arena_watch.log", "a") as _wf:
            _wf.write("MARK %s n=%d\n" % (tag, n))
            _wf.write("PROBE 0x53e578 in_dict=%r id=%#x bytes=%r\n" % (
                (0x53E578 in a), id(a),
                bytes(a.get((0x53E578 + k) & 0xFFFFFFFF, 0) & 0xFF
                      for k in range(8))))
            if tag == "pre" and n == 2 and fl:
                import struct as _st
                _needle = _st.pack("<d", fl[0][1][0])
                _hits = []
                for _va in range(0, 0x600000, 8):
                    _b = bytes(a.get((_va + k) & 0xFFFFFFFF, 0) & 0xFF
                               for k in range(8))
                    if _b == _needle:
                        _hits.append(_va)
                        if len(_hits) > 8:
                            break
                _wf.write("NEEDLE %r hits=%r\n" % (fl[0][1][0],
                                                   [hex(h) for h in _hits]))
    with open(_PERPASS_LOG, "a") as f:
        f.write(_json.dumps(out) + "\n")
    # VERIFY iteration-17: PANSYM_WATCH_STOP_AT_PRE2=1 disables the arena
    # write watch once the first solve's pre-dump is recorded (bounds the
    # arena_watch.log to pass-1 pre-solve writes).
    if (tag == "pre" and n == 2
            and _trace.enabled("PANSYM_WATCH_STOP_AT_PRE2")):
        import pansym.native.arena as _pi
        _pi._WRITE_WATCH = None


def _pair_from_double(d):
    """Bit-reinterpret a double as an [lo, hi] int32 pair (stack union)."""
    lo, hi = struct.unpack('<ii', struct.pack('<d', d))
    return [lo, hi]


def _double_from_pair(lo, hi):
    """CONCAT44(hi, lo) reinterpreted as a double (pseudo line 777)."""
    return struct.unpack('<d', struct.pack('<II', lo & 0xFFFFFFFF,
                                           hi & 0xFFFFFFFF))[0]


# Globals at their native addresses.
wake_coupling_flag = _SI32(0x26C5DAC)      # @ 0x26c5dac flag (arena-backed: shared 0x26c5d block)
iteration_passes = _SI32(0x26C5D90)      # @ 0x26c5d90 flag (arena-backed: shared 0x26c5d block)
DAT_026735f0 = _SI32(0x26735F0)      # @ 0x26735f0 (arena-backed: shared native cell)
DAT_026735f4 = _SI32(0x26735F4)      # @ 0x26735f4 flag (arena-backed: shared native cell)
element_total = _SI32(0x26735F8)      # @ 0x26735f8 counter (int despite pseudo's cast) (arena-backed: shared native cell)
group_size_table = _SI32Arr(0x24E2E00)   # @ 0x24e2e00 int32 count array (arena-backed: shared native array)
iteration_count = _SI32(0xD7F530)      # @ 0xd7f530 iteration count (arena-backed: shared native cell)
residual_threshold = _SF64(0xD7F528)      # @ 0xd7f528 threshold (arena-backed: shared native cell)
six_row_flags = _SI32Arr(0x26735E0)   # @ 0x26735e0 int32 flag[6] (arena-backed: shared native array)
active_iteration_index = _SI32(0x5CADE8)      # @ 0x5cade8 (arena-backed: shared native cell)
max_residual = _SF64(0x5CADE0)      # @ 0x5cade0 running max |residual| (arena-backed: shared native cell)
element_counter_4 = _SI32(0x24E47F4)      # @ 0x24e47f4 (arena-backed: shared native cell)
element_counter_3 = _SI32(0x24E47F0)      # @ 0x24e47f0 (arena-backed: shared native cell)
DAT_005cadf8 = _SI32(0x5CADF8)      # @ 0x5cadf8 index block (arena-backed: shared native cell)
DAT_005cadec = _SI32(0x5CADEC)      # @ 0x5cadec (arena-backed: shared native cell)
DAT_005cadf0 = _SI32(0x5CADF0)      # @ 0x5cadf0 (arena-backed: shared native cell)
DAT_005cadf4 = _SI32(0x5CADF4)      # @ 0x5cadf4 (arena-backed: shared native cell)
DAT_02673540 = _SF64(0x2673540)      # @ 0x2673540 FSINCOS input (arena-backed: shared native cell)
DAT_02673548 = _SF64(0x2673548)      # @ 0x2673548 FSINCOS input (arena-backed: shared native cell)
blend_weight = _SF64(0x2618EE0)      # @ 0x2618ee0 (arena-backed: shared native cell)
DAT_02673508 = _SF64(0x2673508)      # @ 0x2673508 (arena-backed: shared native cell)

class _AF64Arr:
    """Absolute-element-indexed float64 array (idx = native VA // 8).

    VERIFY iteration-11 fix: several combine-step arrays are addressed by
    the raw translation as (0xBASE + byte_off) // 8 — an ABSOLUTE element
    index.  Feeding that to the base-addressed SharedF64Arr (base + idx*8)
    double-counted the base and the stores landed ~9x away, leaving the
    FUN_004122f1 combine matrix all-zero (singular).  This view indexes the
    arena by idx*8 directly, matching the native flat addressing."""

    __slots__ = ("name",)

    def __init__(self, name):
        self.name = name

    @staticmethod
    def _arena():
        from pansym.native.arena import image_arena
        return image_arena()

    def get(self, idx):
        import struct as _st
        a = self._arena()
        off = ((_i32(idx) & 0xFFFFFFFF) * 8) & 0xFFFFFFFF
        b = bytes(a.get((off + k) & 0xFFFFFFFF, 0) & 0xFF for k in range(8))
        return _st.unpack("<d", b)[0]

    def set(self, idx, v):
        import struct as _st
        a = self._arena()
        off = ((_i32(idx) & 0xFFFFFFFF) * 8) & 0xFFFFFFFF
        for k, bb in enumerate(_st.pack("<d", float(v))):
            a[(off + k) & 0xFFFFFFFF] = bb


DAT_02647c90 = _SF64Arr(0x2647C90)   # @ 0x2647c90 (arena-backed: shared native array)
DAT_00d77830 = _SF64Arr(0xD77830)   # @ 0xd77830 (arena-backed: shared native array)
DAT_005d14c0 = _SF64Arr(0x5D14C0)   # @ 0x5d14c0 (arena-backed: shared native array)
DAT_026ae200 = _SF64Arr(0x26AE200)   # @ 0x26ae200 (arena-backed: shared native array)
DAT_02634430 = _SF64Arr(0x2634430)   # @ 0x2634430 (arena-backed: shared native array)
DAT_02615068 = _SF64Arr(0x2615068)   # @ 0x2615068 (arena-backed: shared native array)
DAT_0261cd60 = _SF64Arr(0x261CD60)   # @ 0x261cd60 (arena-backed: shared native array)
DAT_005cd650 = _SF64Arr(0x5CD650)   # @ 0x5cd650 (arena-backed: shared native array)
DAT_005c6f68 = _SF64Arr(0x5C6F68)   # @ 0x5c6f68 (arena-backed: shared native array)
DAT_00542378 = _AF64Arr(0x542378)   # @ 0x542378 (arena-backed: shared native array)
DAT_00542370 = _AF64Arr(0x542370)   # @ 0x542370 (arena-backed: shared native array)
DAT_005cd330 = _SF64Arr(0x5CD330)   # @ 0x5cd330 (arena-backed: shared native array)
DAT_005cd648 = _SF64Arr(0x5CD648)   # @ 0x5cd648 (arena-backed: shared native array)
DAT_01df2280 = _SF64Arr(0x1DF2280)   # @ 0x1df2280 (arena-backed: shared native array)
DAT_01ddea00 = _SF64Arr(0x1DDEA00)   # @ 0x1ddea00 (arena-backed: shared native array)
DAT_01dcb180 = _SF64Arr(0x1DCB180)   # @ 0x1dcb180 (arena-backed: shared native array)
DAT_01dde9f8 = _AF64Arr(0x1DDE9F8)   # @ 0x1dde9f8 (arena-backed: shared native array)
DAT_01df2278 = _AF64Arr(0x1DF2278)   # @ 0x1df2278 (arena-backed: shared native array)
DAT_01dcb178 = _AF64Arr(0x1DCB178)   # @ 0x1dcb178 (arena-backed: shared native array)
DAT_004b9908 = _AF64Arr(0x4B9908)   # @ 0x4b9908 (arena-backed: shared native array)
DAT_004bd780 = _AF64Arr(0x4BD780)   # @ 0x4bd780 (arena-backed: shared native array)
DAT_004bd788 = _AF64Arr(0x4BD788)   # @ 0x4bd788 (arena-backed: shared native array)
DAT_0053e500 = _AF64Arr(0x53E500)   # @ 0x53e500 (arena-backed: shared native array)
DAT_0053e4f8 = _AF64Arr(0x53E4F8)   # @ 0x53e4f8 (arena-backed: shared native array)
DAT_004b9910 = _AF64Arr(0x4B9910)   # @ 0x4b9910 (arena-backed: shared native array)
DAT_005caf08 = _AF64Arr(0x5CAF08)   # @ 0x5caf08 (arena-backed: shared native array)
DAT_005cae00 = _SF64Arr(0x5CAE00)   # @ 0x5cae00 (arena-backed: shared native array)
DAT_02624a50 = _SF64Arr(0x2624A50)   # @ 0x2624a50 (arena-backed: shared native array)

# Opaque control-block records passed by address (contents verified from
# binary bytes as int32 pairs; semantics UNRESOLVED — see docstring).
DAT_0047a700 = _SI32(0x47A700)   # @ 0x47a700 selector cell (arena-backed; image value 4)
DAT_0047a5d4 = _SI32(0x47A5D4)   # @ 0x47a5d4 selector cell (arena-backed; image value 3)
# Small .rdata control cells: native passes their ADDRESSES (format cursors
# and iolist heads); _Ref markers resolve through the shared image arena.
# (Replaces dict markers whose keys no consumer read and whose snapshot
# "raw" dwords were stale vs the image bytes.)
DAT_0047a854 = _Ref(0x47A854)   # @ 0x47a854 format cursor cell
DAT_0047ee1c = _Ref(0x47EE1C)   # @ 0x47ee1c iolist cell
DAT_0047a720 = _Ref(0x47A720)   # @ 0x47a720 format cursor cell
DAT_0047a5b0 = _Ref(0x47A5B0)   # @ 0x47a5b0 format cursor cell
DAT_0047ee78 = _Ref(0x47EE78)   # @ 0x47ee78 iolist cell
DAT_0047a84c = _Ref(0x47A84C)   # @ 0x47a84c format cursor cell
DAT_0047a85c = _SI32(0x47A85C)   # @ 0x47a85c stride cell (arena-backed: image dwords (34, 100); native passes its address to invert_full_pivot)

_ZERO = 0.0   # _DAT_0047a730 (verified 0.0)
_ONE = 1.0    # _DAT_0047a6a8 (verified 1.0)


def combine_unit_flow_solutions() -> None:
    """Mirror of 0x40f664..0x410629 (void(void))."""
    if _PERPASS_LOG and _trace.enabled("PANSYM_TRACE_FLOWENTRY"):
        import json as _json, struct as _st
        from pansym.native.arena import image_arena as _ia
        _ar = _ia()
        _rd = lambda va: _st.unpack("<d", bytes(
            _ar.get((va + k) & 0xFFFFFFFF, 0) & 0xFF for k in range(8)))[0]
        combine_unit_flow_solutions._invoc = getattr(
            combine_unit_flow_solutions, "_invoc", 0) + 1
        _fe = {"tag": "f664entry", "invoc":
               combine_unit_flow_solutions._invoc,
               "flow": [[k, [_rd(0x53E500 + k * 0x3E78 + e * 8)
                             for e in range(116)]] for k in range(0, 4)],
               "maxres": max_residual.value}
        with open(_PERPASS_LOG, "a") as _f:
            _f.write(_json.dumps(_fe) + "\n")
        if _trace.enabled("PANSYM_TRACE_MATRICES"):
            import json as _jm
            def _rng(va0, n):
                return [_rd(va0 + e * 8) for e in range(n)]
            _mm = {"tag": "matrices",
                   "mA": _rng(0x1DCB180, 10000),
                   "mB": _rng(0x1DDEA00, 10000),
                   "mC": _rng(0x1DF2280, 10000)}
            with open(_PERPASS_LOG + ".matrices", "w") as _mf:
                _mf.write(_jm.dumps(_mm))
            if _trace.enabled("PANSYM_STOP_AFTER_MATRICES"):
                # VERIFY iteration-18 harness gate: the influence matrices are
                # fully produced by FUN_00406af4, which has already returned
                # when this entry trace fires; skip the 3.5-minute solve.
                raise SystemExit(0)
    # ---- 0x40f664+: flag preamble ----
    bVar29 = wake_coupling_flag.value != 0
    if bVar29:
        DAT_026735f0.value = 1
    iteration_count.value = 0x21
    residual_threshold.value = 0.0001          # _DAT_0047a690 (verified 1e-4)
    element_total.value = 0
    local_14 = 0                          # running element offset
    local_18 = group_size_table.get(0)        # outer count copy
    # ---- first block copy (0x40f6a4+) ----
    if 0 < local_18:
        local_1c = 1                      # element idx into group_size_table
        while True:
            local_20 = group_size_table.get(local_1c)
            if 0 < local_20:
                pdVar10 = local_14        # elem idx into DAT_02647c90
                pdVar20 = local_14        # elem idx into DAT_00d77830
                iVar19 = local_20
                puVar22 = local_14        # elem idx into DAT_005d14c0
                pdVar17 = local_14        # elem idx into DAT_026ae200
                while True:
                    element_total.value = _i32(element_total.value + 1)
                    DAT_005d14c0.set(puVar22 + 1,
                                     -DAT_026ae200.get(pdVar17 + 1))
                    DAT_005d14c0.set(puVar22 + 2000,
                                     -DAT_026ae200.get(pdVar17 + 2000))
                    in_ST0 = DAT_026ae200.get(pdVar17 + 3999)
                    pdVar26 = pdVar17 + 1
                    DAT_005d14c0.set(puVar22 + 3999, -in_ST0)
                    if DAT_026735f4.value != 0:
                        in_ST0 = (DAT_026ae200.get(pdVar26)
                                  * DAT_02647c90.get(pdVar10 - 0x7ce)
                                  + DAT_026ae200.get(pdVar17 + 2000)
                                  * DAT_02647c90.get(pdVar10 + 1))
                        DAT_005d14c0.set(
                            puVar22 + 9996,
                            -(DAT_026ae200.get(pdVar17 + 3999)
                              * DAT_02647c90.get(pdVar10 + 2000) + in_ST0))
                    if bVar29:
                        in_ST0 = (DAT_026ae200.get(pdVar26)
                                  * DAT_00d77830.get(pdVar20 - 0x7ce)
                                  + DAT_026ae200.get(pdVar17 + 2000)
                                  * DAT_00d77830.get(pdVar20 + 1))
                        DAT_005d14c0.set(
                            puVar22 + 7997,
                            -(DAT_026ae200.get(pdVar17 + 3999)
                              * DAT_00d77830.get(pdVar20 + 2000) + in_ST0))
                    iVar19 = _i32(iVar19 - 1)
                    pdVar10 = _i32(pdVar10 + 1)
                    pdVar20 = _i32(pdVar20 + 1)
                    puVar22 = _i32(puVar22 + 1)
                    pdVar17 = pdVar26
                    if not (0 < iVar19):
                        break
            local_14 = _i32(local_14 + local_20)
            local_1c = _i32(local_1c + 1)
            local_18 = _i32(local_18 - 1)
            if not (0 < local_18):
                break

    pdVar10 = element_total.value          # count
    # ---- copy DAT_02634430 -> DAT_02615068 (0x40f78f+) ----
    if iteration_passes.value != 0 and 0 < pdVar10:
        _copy_doubles(DAT_02615068, 0, DAT_02634430, 0, pdVar10)

    # ---- zero the six 1999-element rows of DAT_0261cd60 (0x40f830+) ----
    iVar13 = 6
    piVar6 = 0                            # element idx into six_row_flags
    iVar19 = 0x3e78                       # byte offset (row stride)
    while True:
        if six_row_flags.get(piVar6) != 0 and 0 < pdVar10:
            row = iVar19 // 8             # element base of this row
            j = 0
            n = pdVar10
            while 3 < n:                  # 4x-unrolled zero fill (pseudo
                n -= 4                    # lines 171-186)
                DAT_0261cd60.set(row + j, _ZERO)
                DAT_0261cd60.set(row + j + 1, _ZERO)
                DAT_0261cd60.set(row + j + 2, _ZERO)
                DAT_0261cd60.set(row + j + 3, _ZERO)
                j += 4
            while 0 < n:
                n -= 1
                DAT_0261cd60.set(row + j, _ZERO)
                j += 1
        iVar19 = _i32(iVar19 + 0x3e78)
        iVar13 = _i32(iVar13 - 1)
        piVar6 = _i32(piVar6 + 1)
        if not (0 < iVar13):
            break

    # ---- pre-loop flag sweep zero-fill (native 0x40f841-0x40f8ba) ----
    # VERIFY iteration-25: native ECX walks 0x3e78,0x7cf0,...,0x13a30 and,
    # for EACH of the 6 rows of 0x26735e0 whose flag cell is non-zero,
    # fills element_total qwords at 0x261cd60+ECX with [0x47a730].
    # six_row_flags = [1,0,0,0,0,0] so in practice only the row-1 slot is
    # zero-filled; the port previously had NO zero-fill, leaving stale
    # solution rows in DAT_0261cd60 that the report strip then printed.
    _zf_base = 0x26735E0
    _zf_ecx = 0x3E78
    for _zf_r in range(6):
        if six_row_flags.get(_zf_r + 1) != 0:
            _zf_n = element_total.value
            _zf_i = 0
            while _zf_n > 0:
                DAT_0261cd60.set((_zf_ecx // 8) + _zf_i, _ZERO)
                _zf_n -= 1
                _zf_i += 1
        _zf_ecx = _i32(_zf_ecx + 0x3E78)

    # ---- outer six-flag loop (0x40f84e+) ----
    local_10 = 6
    local_14 = 0                          # idx into six_row_flags
    local_18 = 0x3e78                     # byte offset into DAT_0261cd60
    while True:
        pdVar10 = element_total.value
        if six_row_flags.get(local_14) != 0:
            if 0 < pdVar10:
                # copy DAT_005cd650[+row] -> DAT_005c6f68, with the row's
                # mirror slots (pseudo lines 200-242, literal offsets)
                row = local_18 // 8
                j = 0
                n = pdVar10
                while 3 < n:
                    n -= 4
                    DAT_005c6f68.set(j, DAT_005cd650.get(row + j))
                    DAT_005c6f68.set(j - 0x212fc, DAT_0261cd60.get(row + j))
                    DAT_005c6f68.set(j - 0x1097e, _ZERO)
                    DAT_005c6f68.set(j + 1, DAT_005cd650.get(row + j + 1))
                    DAT_005c6f68.set(j - 0x212fb,
                                     DAT_0261cd60.get(row + j + 1))
                    DAT_005c6f68.set(j - 0x1097d, _ZERO)
                    DAT_005c6f68.set(j + 2, DAT_005cd650.get(row + j + 2))
                    DAT_005c6f68.set(j - 0x212fa,
                                     DAT_0261cd60.get(row + j + 2))
                    DAT_005c6f68.set(j - 0x1097c, _ZERO)
                    DAT_005c6f68.set(j + 3, DAT_005cd650.get(row + j + 3))
                    DAT_005c6f68.set(j - 0x212f9,
                                     DAT_0261cd60.get(row + j + 3))
                    DAT_005c6f68.set(j - 0x1097b, _ZERO)
                    j += 4
                while 0 < n:
                    n -= 1
                    DAT_005c6f68.set(j, DAT_005cd650.get(row + j))
                    DAT_005c6f68.set(j - 0x212fc, DAT_0261cd60.get(row + j))
                    DAT_005c6f68.set(j - 0x1097e, _ZERO)
                    j += 1

            # ---- inner iteration over iteration_count steps ----
            local_3c = iteration_count.value
            local_44 = [0x3e78, 1]        # [lo=byte offset, hi=counter]
            local_4c = [0, 2]             # [lo=running idx, hi=counter]
            if 0 < iteration_count.value:
                while True:  # do-while (0 < local_3c)
                    max_residual.value = _ZERO
                    element_counter_4.value = 0
                    element_counter_3.value = 0
                    if 0 < pdVar10:
                        # row self-copy into head and into
                        # DAT_00542378[+local_44_lo] (pseudo lines 255-289)
                        if _SITE_LOG:
                            _trace_site("self", local_4c[1],
                                        0x542378 + local_44[0])
                        _copy_doubles(DAT_005cd650, 0,
                                      DAT_005cd650, local_18 // 8, pdVar10)
                        _copy_doubles(DAT_00542378,
                                      (0x542378 + local_44[0]) // 8,
                                      DAT_005cd650, local_18 // 8, pdVar10)

                    # ---- triangular passes over group_size_table (0x40fa7c+)
                    local_4c[0] = 1
                    local_50 = group_size_table.get(0)
                    local_54 = 1
                    if 0 < group_size_table.get(0):
                        local_58 = 1      # idx into group_size_table
                        while True:
                            local_5c = group_size_table.get(local_58)
                            local_64 = group_size_table.get(0)
                            iVar19 = _i32(local_4c[0] + local_5c)
                            local_68 = 1
                            if 0 < group_size_table.get(0):
                                local_6c = 1
                                iVar14 = _i32(((iVar19 - 1)
                                               - local_4c[0]) + 1)
                                iVar13 = 1
                                while True:
                                    local_c = group_size_table.get(local_6c)
                                    iVar15 = _i32(local_c + iVar13)
                                    iVar16 = _i32(iVar15 - 1)
                                    if local_54 == local_68:
                                        # diagonal branch (0x40fb44+)
                                        float_matrix_converter(DAT_0047a700,
                                                     DAT_01df2280,
                                                     local_5c, local_c)
                                        DAT_005cadf8.value = local_4c[0]
                                        DAT_005cadec.value = iVar16
                                        DAT_005cadf0.value = iVar13
                                        DAT_005cadf4.value = _i32(iVar19 - 1)
                                        float_matrix_converter(DAT_0047a5d4,
                                                     DAT_01ddea00,
                                                     local_5c, local_c)
                                        if 0 < iVar14:
                                            # family A dots into
                                            # DAT_005cd330 (0x40fb90+)
                                            # x87 MEMORY-accumulator dot
                                            # (iteration-27: native fadd
                                            # [mem] rounds acc to f64 per
                                            # unrolled 4-group; group
                                            # order (a+0,b+0)..(a+300,b+3)
                                            # with acc entering on the
                                            # first product; capstone
                                            # 0x40fbbb-0x40fc0d incl. the
                                            # +0xc80 pointer pre-advance)
                                            k = 0             # pdVar10 walk
                                            iVar27 = _i32(iVar16 - iVar13 + 1)
                                            local_78 = 1
                                            iVar16 = iVar14
                                            while True:
                                                if 0 < iVar27:
                                                    a_idx = (local_78 * 8
                                                             + 0x1dde9f8) // 8
                                                    # VERIFY iteration-16:
                                                    # ASM-AUTHORITATIVE
                                                    # (0x40fb70-0x40fb8b):
                                                    # B = 0x4b9908 + iVar13*8
                                                    # + local_44_lo.  The
                                                    # iteration-15 frida
                                                    # probe that suggested
                                                    # (iVar13-2)*8 had its
                                                    # iVar13 attribution
                                                    # off by 2 (native
                                                    # groups are [2,58,58]
                                                    # so iVar13 is 1 or 59;
                                                    # 1*8=+8 and 59*8=+0x1d8
                                                    # match both observed
                                                    # probe points).  The
                                                    # (iVar13-2)*8 experiment
                                                    # produced E+143 garbage
                                                    # (group 1 dots zeroed).
                                                    b_idx = ((0x4b9908
                                                              + iVar13 * 8
                                                              + local_44[0])
                                                             // 8)
                                                    DAT_005cd330.set(
                                                        k,
                                                        _dot_a_x87(
                                                            DAT_01dde9f8,
                                                            a_idx,
                                                            DAT_004b9908,
                                                            b_idx,
                                                            iVar27))
                                                local_78 += 1
                                                k += 1
                                                iVar16 -= 1
                                                if not (0 < iVar16):
                                                    break
                                    # off-diagonal is the else of the native
                                    # if; the diagonal branch above falls
                                    # through to the same loop step
                                    if not (local_54 == local_68):
                                        # off-diagonal branch (0x40fc20+)
                                        float_matrix_converter(DAT_0047a5d4,
                                                     DAT_01dcb180,
                                                     local_5c, local_c)
                                        if 0 < iVar14:
                                            iVar27 = _i32(iVar16 - iVar13 + 1)
                                            local_78 = 8
                                            k = local_4c[0]  # DAT_005cd648
                                            iVar16 = iVar14
                                            while True:
                                                _dot = _ZERO
                                                if 0 < iVar27:
                                                    a_idx = (local_78
                                                             + 0x1dcb178) // 8
                                                    # VERIFY iteration-16:
                                                    # ASM-AUTHORITATIVE, same
                                                    # formula as the diagonal
                                                    # branch (0x40fc67-
                                                    # 0x40fc8a: SHL ESI,0x3
                                                    # with ESI=iVar13).
                                                    b_idx = ((0x4b9908
                                                              + iVar13 * 8
                                                              + local_44[0])
                                                             // 8)
                                                    # binary64 REGISTER dot
                                                    # (effective precision
                                                    # double; cycle-13 proven
                                                    # bit-exact vs native)
                                                    _dot = _dot_b_x87(
                                                        DAT_01dcb178, a_idx,
                                                        DAT_004b9908, b_idx,
                                                        iVar27)
                                                local_78 += 8
                                                iVar16 -= 1
                                                # x87 fsub at double
                                                # precision == plain f64 sub
                                                if _trace.enabled(
                                                        "PANSYM_TRACE_CD648"):
                                                    import json as _cj
                                                    _rec = {
                                                            "i": local_4c[1],
                                                            "k": k,
                                                            "old": DAT_005cd648
                                                            .get(k),
                                                            "dot": _dot,
                                                            "a_idx": a_idx
                                                            if 0 < iVar27
                                                            else None,
                                                            "b_idx": b_idx
                                                            if 0 < iVar27
                                                            else None,
                                                            "n": iVar27,
                                                        }
                                                    if k == 10 and 0 < iVar27:
                                                        _rec["aval"] = [
                                                            DAT_01dcb178.get(
                                                                a_idx + 100*t)
                                                            for t in range(iVar27)]
                                                        _rec["bval"] = [
                                                            DAT_004b9908.get(
                                                                b_idx + t)
                                                            for t in range(iVar27)]
                                                    with open(_trace.path("PANSYM_TRACE_CD648"),
                                                              "a") as _cf:
                                                        _cf.write(_cj.dumps(
                                                            _rec) + "\n")
                                                DAT_005cd648.set(
                                                    k,
                                                    DAT_005cd648.get(k) - _dot)
                                                k += 1
                                                if not (0 < iVar16):
                                                    break
                                    local_68 = _i32(local_68 + 1)
                                    local_6c = _i32(local_6c + 1)
                                    local_64 = _i32(local_64 - 1)
                                    iVar13 = iVar15
                                    if not (0 < local_64):
                                        break
                            # ---- residual block (0x40fdc2+) ----
                            iVar13 = _i32((DAT_005cadf4.value
                                           - DAT_005cadf8.value) + 1)
                            if _PERPASS_LOG and _trace.enabled(
                                    "PANSYM_TRACE_RESBLOCK"):
                                import json as _rj
                                with open(_PERPASS_LOG + ".resblock", "a") as _rf:
                                    _rf.write(_rj.dumps({
                                        "n": local_4c[1],
                                        "cadf8": DAT_005cadf8.value,
                                        "cadec": DAT_005cadec.value,
                                        "cadf0": DAT_005cadf0.value,
                                        "cadf4": DAT_005cadf4.value,
                                        "iVar13": iVar13,
                                        "iVar14": _i32((DAT_005cadec.value
                                                        - DAT_005cadf0.value) + 1),
                                    }) + "\n")
                            if 0 < iVar13:
                                iVar14 = _i32((DAT_005cadec.value
                                               - DAT_005cadf0.value) + 1)
                                local_64 = 1
                                k330 = 0              # idx into DAT_005cd330
                                kc60 = DAT_005cadf8.value  # idx DAT_005cd648
                                # pdVar10 elem base into DAT_0053e4f8
                                # (native 0x40fd6d-0x40fda3: ESI = cadf8*8 +
                                # local_44_lo + 0x53e4f8 — the port had
                                # dropped the 0x53e4f8 base, storing the
                                # flow rows at ~0x3e78 and losing them)
                                p_idx = ((0x53e4f8
                                          + DAT_005cadf8.value * 8
                                          + local_44[0]) // 8)
                                while True:
                                    # x87 fsub at effective double precision
                                    # == plain f64 sub (cycle-13); stored to
                                    # the flow plane (0x40fdbd-0x40fdc9);
                                    # the mirror dot is a binary64 REGISTER
                                    # chain (0x40fdaf+)
                                    if _SITE_LOG:
                                        _trace_site(
                                            "res", local_4c[1], p_idx * 8)
                                    DAT_0053e4f8.set(
                                        p_idx,
                                        DAT_005cd648.get(kc60)
                                        - DAT_005cd330.get(k330))
                                    _dot = _ZERO
                                    if 0 < iVar14:
                                        a_idx = ((local_64 * 8
                                                  + 0x1df2278) // 8)
                                        b_idx = DAT_005cadf0.value
                                        _dot = _dot_b_x87(DAT_01df2278, a_idx,
                                                          DAT_005cd648, b_idx,
                                                          iVar14)
                                        if _PERPASS_LOG and _trace.enabled(
                                                "PANSYM_TRACE_MIRROR"):
                                            import json as _mj
                                            with open(_PERPASS_LOG
                                                      + ".mirror", "a") as _mf:
                                                _mf.write(_mj.dumps({
                                                    "n": local_4c[1],
                                                    "p_idx": p_idx,
                                                    "a_idx": a_idx,
                                                    "b_idx": b_idx,
                                                    "cnt": iVar14,
                                                    "dot_f64": _dot,
                                                    "aval": [DAT_01df2278.get(
                                                        a_idx + 100 * t)
                                                        for t in range(iVar14)],
                                                    "bval": [DAT_005cd648.get(
                                                        b_idx + t)
                                                        for t in range(iVar14)],
                                                }) + "\n")
                                    # VERIFY iteration-17: displacement
                                    # CONFIRMED by direct capstone
                                    # disassembly of the binary:
                                    # 0x40fe41  fst qword ptr [esi -
                                    # 0x80d78]  (-0x101af elements).  An
                                    # earlier "fix" to -0x100ef came from a
                                    # bad hand-computed hex subtraction of
                                    # the Ghidra-rendered disp32 and was
                                    # REVERTED; capstone is authoritative.
                                    DAT_0053e4f8.set(p_idx - 0x101af, _dot)
                                    local_64 = _i32(local_64 + 1)
                                    k330 += 1
                                    kc60 += 1
                                    p_idx += 1
                                    iVar13 = _i32(iVar13 - 1)
                                    if not (0 < iVar13):
                                        break
                            local_54 = _i32(local_54 + 1)
                            local_58 = _i32(local_58 + 1)
                            local_50 = _i32(local_50 - 1)
                            local_4c[0] = iVar19
                            if not (0 < local_50):
                                break

                    # ---- second triangular pass (0x40fe66+) ----
                    unit_reset_dispatch(DAT_0047a5d4)
                    iVar19 = 1
                    local_4c[0] = group_size_table.get(0)
                    if 0 < group_size_table.get(0):
                        local_50 = 1      # idx into group_size_table
                        while True:
                            local_58 = group_size_table.get(0)
                            local_5c = group_size_table.get(local_50)
                            local_54 = _i32(local_5c + iVar19 - 1)
                            if 0 < group_size_table.get(0):
                                iVar13 = _i32(local_54 + (1 - iVar19))
                                iVar14 = _i32(iVar19 * 8 + local_44[0])
                                local_60 = 1
                                iVar19 = 1
                                while True:
                                    local_c = group_size_table.get(local_60)
                                    iVar15 = _i32(local_c + iVar19)
                                    float_matrix_converter(DAT_0047a5d4,
                                                 DAT_01dcb180,
                                                 local_5c, local_c)
                                    if 0 < iVar13:
                                        iVar16 = _i32(iVar15 - iVar19)
                                        local_70 = 8
                                        b_idx = ((0x4bd780 + iVar19 * 8
                                                  + local_44[0]) // 8)
                                        p_idx = ((iVar14 + 0x542370) // 8)
                                        iVar19 = iVar13
                                        _tri_log = _trace.path(
                                            "PANSYM_TRACE_TRI")
                                        while True:
                                            _dot = _ZERO
                                            if 0 < iVar16:
                                                a_idx = ((local_70
                                                          + 0x1dcb178) // 8)
                                                _dot = _dot_b_x87(
                                                    DAT_01dcb178, a_idx,
                                                    DAT_004bd780, b_idx,
                                                    iVar16)
                                            local_70 += 8
                                            iVar19 -= 1
                                            if _SITE_LOG:
                                                _trace_site(
                                                    "tri", local_4c[1],
                                                    p_idx * 8)
                                            if _tri_log and local_4c[1] <= 3:
                                                with open(_tri_log, "a") as _tf:
                                                    _tf.write("%d %d %d %d %r %r %r" % (
                                                        local_4c[1], p_idx * 8,
                                                        (local_70 - 8) // 8,
                                                        iVar16,
                                                        DAT_00542370.get(p_idx),
                                                        _dot,
                                                        DAT_00542370.get(p_idx)
                                                        - _dot))
                                                    if local_4c[1] == 2 and p_idx * 8 == 0x5461F0:
                                                        _a0 = DAT_01dcb178.get(
                                                            (local_70 - 8
                                                             + 0x1dcb178) // 8)
                                                        _b0 = DAT_004bd780.get(
                                                            (0x4bd780 + 8
                                                             + local_44[0]) // 8)
                                                        _tf.write(" a0=%r b0=%r"
                                                                  % (_a0, _b0))
                                                        # cycle-23 evidence:
                                                        # full operand vectors
                                                        # of this dot (native
                                                        # tri2ops.log capture)
                                                        _acol = [DAT_01dcb178.get(
                                                            (8 + t * 0x320
                                                             + 0x1dcb178) // 8)
                                                            for t in range(iVar16)]
                                                        _brow = [DAT_004bd780.get(
                                                            (0x4bd780 + 8
                                                             + local_44[0]) // 8
                                                            + t)
                                                            for t in range(iVar16)]
                                                        _tf.write(" acol=%r brow=%r"
                                                                  % (_acol, _brow))
                                                    _tf.write("\n")
                                            # x87 fsub at effective double
                                            # precision == plain f64 sub
                                            # (cycle-13); 0x40fff1-0x40fffd
                                            DAT_00542370.set(
                                                p_idx,
                                                DAT_00542370.get(p_idx)
                                                - _dot)
                                            p_idx += 1
                                            if not (0 < iVar19):
                                                break
                                    local_60 = _i32(local_60 + 1)
                                    local_58 = _i32(local_58 - 1)
                                    iVar19 = iVar15
                                    if not (0 < local_58):
                                        break
                            iVar19 = _i32(local_54 + 1)
                            local_50 = _i32(local_50 + 1)
                            local_4c[0] = _i32(local_4c[0] - 1)
                            if not (0 < local_4c[0]):
                                break

                    # ---- max |residual| over the row (0x40fffc+) ----
                    pdVar10 = element_total.value
                    local_4c[0] = 1 if element_total.value < 1 else 0
                    if local_4c[0] == 0:
                        idx = (0x542378 + local_44[0]) // 8
                        nn = pdVar10
                        while 0 < nn:
                            nn -= 1
                            in_ST0 = abs(DAT_00542378.get(idx))
                            if max_residual.value < in_ST0:
                                max_residual.value = in_ST0
                            idx += 1
                    active_iteration_index.value = local_4c[1]
                    if max_residual.value < residual_threshold.value:
                        break
                    local_50 = local_4c[1]
                    local_54 = local_4c[1]
                    local_58 = 1
                    if 0 < local_4c[1]:
                        local_5c = 8
                        bVar29 = 3 < element_total.value
                        local_60 = 0x3e78
                        while True:  # local_54 times (0x410031+)
                            local_68 = local_4c[1]
                            r_idx = (0x5caf08 + local_5c) // 8
                            iVar19 = 0x3e78
                            while True:  # local_68 times
                                in_ST0 = _ZERO
                                if local_4c[0] == 0:
                                    a_idx = (0x53e500 + iVar19) // 8
                                    b_idx = (0x53e500 + local_60) // 8
                                    n = element_total.value
                                    while 3 < n:
                                        n -= 4
                                        in_ST0 = (
                                            DAT_0053e500.get(a_idx + 3)
                                            * DAT_0053e500.get(b_idx + 3)
                                            + DAT_0053e500.get(a_idx + 2)
                                            * DAT_0053e500.get(b_idx + 2)
                                            + DAT_0053e500.get(a_idx + 1)
                                            * DAT_0053e500.get(b_idx + 1)
                                            + DAT_0053e500.get(a_idx)
                                            * DAT_0053e500.get(b_idx)
                                            + in_ST0)
                                        a_idx += 4
                                        b_idx += 4
                                    while 0 < n:
                                        n -= 1
                                        in_ST0 = (DAT_0053e500.get(a_idx)
                                                  * DAT_0053e500.get(b_idx)
                                                  + in_ST0)
                                        a_idx += 1
                                        b_idx += 1
                                DAT_005caf08.set(r_idx, in_ST0)
                                if local_4c[1] == local_58:
                                    DAT_005caf08.set(r_idx, _ONE)
                                iVar19 = _i32(iVar19 + 0x3e78)
                                local_68 = _i32(local_68 - 1)
                                r_idx += 0x22
                                if not (0 < local_68):
                                    break
                            local_58 = _i32(local_58 + 1)
                            local_5c = _i32(local_5c + 8)
                            local_60 = _i32(local_60 + 0x3e78)
                            local_54 = _i32(local_54 - 1)
                            if not (0 < local_54):
                                break

                    # ---- invert_full_pivot solve + copies (0x4101db+) ----
                    # native: arg2 = &[EBP-0x4c] where [EBP-0x4c] = the per-pass
                    # counter [EBP-0x44] (2..34 across the 33 passes; set at
                    # 0x4100b5 `mov [ebp-0x4c], esi` from esi=[ebp-0x44],
                    # verified frida: solve n = 2,3,...,34).  The previous
                    # translation passed local_50 (group_size_table.get(0),
                    # constant 2), so every pass solved n=2 and the real
                    # n=3..34 solves never happened (cae00 kept [0,1]).
                    # The callee is read-only on *param_2 (verified asm: read
                    # once at 0x412305, never written).
                    if _trace.enabled("PANSYM_TRACE_PERPASS"):
                        _trace_perpass("pre", local_4c[1])
                    invert_full_pivot(DAT_005caf10_marker, _I32(local_4c[1]),
                                 DAT_0047a85c)
                    if _PERPASS_LOG and local_4c[1] <= 5:
                        import json as _json
                        from pansym.native.arena import image_arena as _ia
                        _ar = _ia()
                        _cae = {"tag": "cae", "n": local_4c[1],
                                "head": [DAT_005cae00.get(i)
                                         for i in range(6)]}
                        _s2 = []
                        for _e in range(6):
                            _off = (0x4C1600 + _e * 8) & 0xFFFFFFFF
                            _b = bytes(_ar.get((_off + k) & 0xFFFFFFFF, 0)
                                       for k in range(8))
                            _s2.append(struct.unpack("<d", _b)[0])
                        _cae["strip2"] = _s2
                        _b2 = []
                        for _e in range(6):
                            _off = (0x4C1A00 + _e * 8) & 0xFFFFFFFF
                            _b = bytes(_ar.get((_off + k) & 0xFFFFFFFF, 0)
                                       for k in range(8))
                            _b2.append(struct.unpack("<d", _b)[0])
                        _cae["dotB2"] = _b2
                        _m1 = []
                        for _e in range(6):
                            _off = (0x4C15F8 + _e * 8) & 0xFFFFFFFF
                            _b = bytes(_ar.get((_off + k) & 0xFFFFFFFF, 0)
                                       for k in range(8))
                            _m1.append(struct.unpack("<d", _b)[0])
                        _cae["Mcol1"] = _m1
                        with open(_PERPASS_LOG, "a") as _f:
                            _f.write(_json.dumps(_cae) + "\n")
                    if _trace.enabled("PANSYM_TRACE_PERPASS"):
                        _trace_perpass("post", local_4c[1])
                    pdVar20 = local_4c[1]
                    local_8 = 1 if local_4c[1] < 1 else 0
                    if local_8 == 0:
                        _copy_doubles(DAT_005cae00, 0,
                                      DAT_005cae00, local_4c[1] * 0x22,
                                      local_4c[1])
                    pdVar10 = element_total.value
                    if 0 < pdVar10:
                        local_54 = 1          # element idx (was (double*)0x8)
                        local_58 = 1 if local_4c[1] < 4 else 0
                        j = 0
                        n = pdVar10
                        s_idx = (0x4bd788 + local_44[0]) // 8
                        while 0 < n:
                            n -= 1
                            in_ST0 = _ZERO
                            if local_8 == 0:
                                a_idx = local_54 + 0x97af0   # DAT_004bd780
                                # VERIFY iteration-16 FIX: native reloads
                                # ECX = &cae00 (0x4102a7 LEA ECX,[0x5cae00])
                                # for EVERY row j, so each row's dot reads
                                # cae[0..n).  The port had b_idx = j (the
                                # running row counter), shifting every row's
                                # cae window by j (rows >= n read zeros ->
                                # elimination strip mostly zero -> pass-3
                                # first-tri dots starve -> solver explosion).
                                b_idx = 0                     # DAT_005cae00
                                m = local_4c[1]   # dot length = solve n
                                                  # (native 0x41029a EDX=EDI=n)
                                while 3 < m:
                                    m -= 4
                                    in_ST0 = (
                                        DAT_005cae00.get(b_idx + 3)
                                        * DAT_004bd780.get(a_idx + 0x176d)
                                        + DAT_005cae00.get(b_idx + 2)
                                        * DAT_004bd780.get(a_idx + 0xf9e)
                                        + DAT_005cae00.get(b_idx + 1)
                                        * DAT_004bd780.get(a_idx + 1999)
                                        + DAT_005cae00.get(b_idx)
                                        * DAT_004bd780.get(a_idx)
                                        + in_ST0)
                                    a_idx += 0x1f3c
                                    b_idx += 4
                                while 0 < m:
                                    m -= 1
                                    dVar2 = DAT_005cae00.get(b_idx)
                                    dVar3 = DAT_004bd780.get(a_idx)
                                    in_ST0 = dVar2 * dVar3 + in_ST0
                                    a_idx += 1999
                                    b_idx += 1
                            local_54 = _i32(local_54 + 1)
                            if _STRIPSTORE_LOG:
                                # cycle-13 evidence: per-store dump of the
                                # b9910-plane extrapolation writer (native
                                # 0x410315 "fstl (%esi)").  Logs the stored
                                # value, the cae00 weights, the bd780 block
                                # operands at the NATIVE element base
                                # (0x4bd788 + 8*elem, row stride 0x3e78),
                                # and a strict-sequential (native faddp
                                # order) recomputation "seq".
                                import json as _ssj
                                _ss_rec = {"i": local_44[1],
                                           "lo": local_44[0], "e": j,
                                           "byte": s_idx * 8,
                                           "n": local_4c[1], "v": in_ST0}
                                if local_8 == 0:
                                    _nn = local_4c[1]
                                    _w = [DAT_005cae00.get(_t)
                                          for _t in range(_nn)]
                                    _e0 = j + 1 + 0x97af0   # byte 0x4bd788+8*j
                                    _b = [DAT_004bd780.get(_e0 + _t * 1999)
                                          for _t in range(_nn)]
                                    _ss_rec["w"] = _w
                                    _ss_rec["b"] = _b
                                    _acc = _ZERO
                                    for _t in range(_nn):
                                        _acc = (_w[_t] * _b[_t]) + _acc
                                    _ss_rec["seq"] = _acc
                                with open(_STRIPSTORE_LOG, "a") as _sf:
                                    _sf.write(_ssj.dumps(_ss_rec) + "\n")
                            DAT_004bd788.set(s_idx, in_ST0)
                            j += 1
                            s_idx += 1
                    local_44[1] = _i32(local_44[1] + 1)
                    local_44[0] = _i32(local_44[0] + 0x3e78)
                    local_4c[1] = _i32(local_4c[1] + 1)
                    local_3c = _i32(local_3c - 1)
                    if not (0 < local_3c):
                        break

            # ---- copy result row back (0x410325+, pseudo lines 736-763)
            if 0 < element_total.value:
                src = (0x4b9910 // 8) + active_iteration_index.value * 1999
                _copy_doubles(DAT_0261cd60, local_18 // 8,
                              DAT_004b9910, src, element_total.value)
                if _trace.enabled("PANSYM_TRACE_ROWCP") and local_18 == 0x3e78:
                    import struct as _stc
                    print('{"ev":"rowcp","ait":%d,"src11":"%s"}' % (
                        active_iteration_index.value,
                        _stc.pack("<d", DAT_004b9910.get(src + 11)).hex()),
                        flush=True)

            # ---- formatted_write / write_record_value report block (0x4103d2+) ----
            local_4c = _pair_from_double(max_residual.value)
            local_38 = [0, 0, 0, 0, 0, 0]
            formatted_write(local_38, 0x42, 0x784ff00, DAT_0047a854,
                         list(local_4c), DAT_0047ee1c)
            local_4c[0] = active_iteration_index.value
            write_record_value(local_38, DAT_0047a720, list(local_4c))
            d = _double_from_pair(local_44[1], local_4c[1])
            local_4c = _pair_from_double(d)
            local_38[0] = 0
            formatted_write(local_38, 0xFFFFFFFF, 0x784ff00, DAT_0047a5b0,
                         list(local_4c), DAT_0047ee78)
            local_44 = _pair_from_double(max_residual.value)
            write_record_value(local_38, DAT_0047a84c, list(local_44))
        local_18 = _i32(local_18 + 0x3e78)
        local_10 = _i32(local_10 - 1)
        local_14 = _i32(local_14 + 1)
        if not (0 < local_10):
            break

    # ---- FSINCOS tail (0x410510+) ----
    # VERIFY iteration-24: dump the copy-result-back source plane and the
    # six-row block heads at f664 exit (solution-strip forensics).
    if _trace.enabled("PANSYM_TRACE_STRIP"):
        import json as _sj
        from pansym.native.arena import image_arena as _ia
        _ar = _ia()
        _rd = lambda va: struct.unpack("<d", bytes(
            _ar.get((va + k) & 0xFFFFFFFF, 0) & 0xFF for k in range(8)))[0]
        _out = {"tag": "strip", "active_idx": active_iteration_index.value}
        for _r in range(4):
            _out["cd60_row%d" % _r] = [_rd(0x261CD60 + _r * 0x3E78 + e * 8)
                                       for e in range(116)]
            _out["b9910_row%d" % _r] = [_rd(0x4B9910 + _r * 1999 * 8 + e * 8)
                                        for e in range(116)]
        with open(_trace.path("PANSYM_TRACE_STRIP"), "w") as _sf:
            _sf.write(_sj.dumps(_out))
    fVar4 = math.cos(DAT_02673540.value)   # fcos / FSINCOS
    fVar30 = math.sin(DAT_02673540.value)  # fsin / FSINCOS
    fVar5 = math.cos(DAT_02673548.value)
    fVar31 = math.sin(DAT_02673548.value)
    fVar32 = fVar31
    fVar33 = fVar5
    if iteration_passes.value != 0 and 0 < element_total.value:
        fVar32 = _ONE - blend_weight.value
        j = 0
        n = element_total.value
        while 3 < n:
            n -= 4
            DAT_02634430.set(j, fVar32 * DAT_02615068.get(j)
                             + blend_weight.value * DAT_02634430.get(j))
            DAT_02634430.set(j + 1, fVar32 * DAT_02615068.get(j + 1)
                             + blend_weight.value * DAT_02634430.get(j + 1))
            DAT_02634430.set(j + 2, fVar32 * DAT_02615068.get(j + 2)
                             + blend_weight.value * DAT_02634430.get(j + 2))
            fVar33 = blend_weight.value * DAT_02634430.get(j + 3)
            DAT_02634430.set(j + 3, fVar32 * DAT_02615068.get(j + 3)
                             + fVar33)
            j += 4
        while 0 < n:
            n -= 1
            fVar33 = blend_weight.value * DAT_02634430.get(j)
            DAT_02634430.set(j, fVar32 * DAT_02615068.get(j) + fVar33)
            j += 1

    # ---- final rotation loop (0x410597+) ----
    pdVar10 = element_total.value
    if 0 < pdVar10:
        j = 0
        n = pdVar10
        while 0 < n:
            n -= 1
            bVar29 = wake_coupling_flag.value != 0
            fVar32 = ((DAT_02624a50.get(j + 1999) * fVar31
                       + DAT_02624a50.get(j - 1999) * fVar4 * fVar5
                       + DAT_02624a50.get(j) * fVar30 * fVar5
                       + DAT_02624a50.get(j + 0xf9e))
                      * DAT_02673508.value)
            DAT_02624a50.set(j - 0xf9e, fVar32)
            if _trace.enabled("PANSYM_TRACE_CROT") and j == 6:
                import struct as _st6
                print('{"ev":"crot6","in_m1999":"%s","in_0":"%s",'
                      '"in_p1999":"%s","in_pf9e":"%s","out":"%s"}' % (
                      _st6.pack("<d", DAT_02624a50.get(j - 1999)).hex(),
                      _st6.pack("<d", DAT_02624a50.get(j)).hex(),
                      _st6.pack("<d", DAT_02624a50.get(j + 1999)).hex(),
                      _st6.pack("<d", DAT_02624a50.get(j + 0xf9e)).hex(),
                      _st6.pack("<d", fVar32).hex()), flush=True)
            if bVar29:
                DAT_02624a50.set(j - 0xf9e,
                                 fVar32 + DAT_02624a50.get(j + 0x176d))
            if iteration_passes.value != 0:
                DAT_02624a50.set(j - 0xf9e,
                                 DAT_02673508.value
                                 * DAT_02624a50.get(j + 0x1f3c)
                                 + DAT_02624a50.get(j - 0xf9e))
            if _trace.enabled("PANSYM_TRACE_CROT") and j == 6:
                import struct as _st6b
                print('{"ev":"crot6fin","itp":%d,"b29":%d,'
                      '"in_1f3c":"%s","final":"%s"}' % (
                      1 if iteration_passes.value != 0 else 0,
                      1 if bVar29 else 0,
                      _st6b.pack("<d", DAT_02624a50.get(j + 0x1f3c)).hex(),
                      _st6b.pack("<d", DAT_02624a50.get(j - 0xf9e)).hex()),
                      flush=True)
            j += 1
    _flush_sites()
    return


# Native passes the absolute byte address 0x5caf10 as param_1 (LEA ESI,[0x5caf10]
# at 0x4101e7); invert_full_pivot keys its arena-backed MAT by address//8.
DAT_005caf10_marker = 0x5caf10


# Native-name alias (registry keeps FUN_0040f664 canonical for address lookups).
FUN_0040f664 = combine_unit_flow_solutions
