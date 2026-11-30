"""assembly (apply_gunpack_transform, FUN_00406af4) — literal Python translation of Pansym98.exe code at 0x406af4.

Native address range: 0x406af4 .. 0x408ab1 (exclusive end), 8126 bytes,
178 basic blocks (Ghidra 12.2, body range 0x406af4-0x408ab1).
Native signature:  undefined4 *FUN_00406af4(void)  [cdecl, plain RET; no
                   arguments; EAX at exit is the last FUN_0040f36c result]
Frame:            PUSH EBP; MOV EBP,ESP; SUB ESP,0x9c; PUSH EBX,ESI,EDI;
                  ... POP EDI,ESI,EBX; MOV ESP,EBP; POP EBP; RET
Globals touched:  int32 scalars DAT_024e47f0, DAT_024e47f4, DAT_024e2e00,
                  DAT_026c58e0, DAT_026c58e8, DAT_026080c0, DAT_024e2de8,
                  DAT_024e2dec, DAT_024e2de4, DAT_024e2de0,
                  DAT_005f45a0, DAT_005f45a4, DAT_005f45a8;
                  double scalar _DAT_026735c0; double scratch block
                  0x024e2ce0..0x024e2dcf (_DAT_024e2ce0 .. _DAT_024e2dc8);
                  double arrays based at 0x26a2698, 0x26a6510, 0x26aa388,
                  0x26738f8, 0x2677770, 0x267b5e8, 0x267f460, 0x26832d8,
                  0x2687150, 0x268afc8, 0x268ee40, 0x2692cb8, 0x2696b30,
                  0x269a9a8, 0x269e820, 0x26c1a58, 0x26b2078, 0x5f4268,
                  0x5f3778, 0x5f3f50, 0x1dcae60, 0x1dcb180, 0x1dcb498,
                  0x1dcb178, 0x1dc3c18, 0x1dde6e0, 0x1ddea00, 0x1df2280;
                  int32 arrays based at 0x24e2e04, 0x2608158, 0x26080c0,
                  0x26c5b4c, 0x1e05b04, 0x1dc6fdc, 0x1dcae54;
                  float32 arrays based at 0x1e03ea0, 0x1f28bc8, 0x204d8f0,
                  0x2172618, 0x2297340, 0x23bc068.
Calls:            FUN_00444f80 (0x444f80), FUN_0044bd90 (0x44bd90),
                  FUN_0041219b (0x41219b), FUN_00419564 (0x419564),
                  FUN_0044c058 (0x44c058), FUN_004137c3 (0x4137c3),
                  FUN_00412b5e (0x412b5e), FUN_0040f36c (0x40f36c),
                  FUN_004122f1 (0x4122f1)
Caller:           FUN_004018c8 (0x4018c8)

Translation notes:
- All integer arithmetic is signed 32-bit (x86 register semantics); _i32 wraps.
- x87 float10 is modelled as Python float (binary64). All x87 loads/stores
  here are to binary64 memory operands, so binary64 modelling is exact for
  memory round-trips; intermediate 80-bit rounding of multiply/add chains may
  differ from binary64 in the last ulp (commented "80-bit" at those sites).
- Float (binary32) loads/stores are modelled with _f32 (struct pack/unpack
  'f'), which reproduces the FLD float / FSTP float round-trips exactly.
- Pointers into the large native arrays are modelled as integer BYTE offsets
  into the corresponding _Arr object (negative offsets model puVar18[-500]
  style addressing). Double strides: 8 bytes/element.
- _ROUND_HALF models 0x407537/0x408045: FILD int; FMUL float 0.5f; FLDCW
  with RC=truncate; FISTP. 0.5f is exact, so this is truncation toward zero
  of x*0.5.
- UNRESOLVED items (pseudo/asm disagreements, assembly trusted) are marked
  inline with UNRESOLVED: comments.


Moved from the flat ``port_sync/FUN_00406af4.py`` to
``pansym/influence/assembly.py`` (deep-refactor step 26,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_00406af4.py``
is now a module-alias transition shim resolving to this
module object."""

from pansym.influence.narrow import FUN_0040f36c as matrix_type_converter  # native 0x40f36c (exported separately)
from pansym.influence.gunpack_config_init import FUN_0041219b  # native 0x41219b (exported separately)
from pansym.linalg.invert import FUN_004122f1 as invert_full_pivot  # native 0x4122f1 (exported separately)
from pansym.influence.reduced_quadrilateral_influence import FUN_00412b5e as reduced_quadrilateral_influence  # native 0x412b5e (exported separately)
from pansym.influence.self_influence import FUN_004137c3 as panel_self_influence_f5  # native 0x4137c3 (exported separately)
from pansym.influence.wake_network_influence import FUN_00419564 as wake_network_influence  # native 0x419564 (exported separately)
from pansym.runtime.forrtl.formatted_write import FUN_00444f80 as formatted_write  # native 0x444f80 (exported separately)
from pansym.runtime.forrtl.io_rewind_unit import FUN_0044bd90 as io_rewind_unit  # native 0x44bd90 (exported separately)
from pansym.native.crtmath import FUN_0044c058 as x87_sqrt  # native 0x44c058 (exported separately)
from pansym.native.cells import SharedI32 as _SI32, SharedF64 as _SF64, SharedI32Arr as _SI32Arr, SharedF64Arr as _SF64Arr, SharedF32Arr as _SF32Arr  # VERIFY-stage shared native-cell store
from pansym.native.x87 import xload as _xl, xstore as _xs, xadd as _xadd, xmul as _xmul
from pansym.native.x87 import xsub as _xsub, xsqrt as _xsqrt0
from pansym.native.x87 import xadd53 as _xadd53, xsub53 as _xsub53
from pansym.native.x87 import xmul53 as _xmul53, xsqrt53 as _xsqrt53


def _xsqrt(a):
    """FSQRT on X values; native FSQRT of a negative yields QNaN."""
    if a.hi != a.hi or a.hi < 0.0:
        return _xl(float('nan'))
    return _xsqrt0(a)


def _mac_f64(a, b, c):
    """binary64 multiply-accumulate: RN(a*b + c), the FUN_00406af4 mA
    assembly-loop accumulation store (capstone fmul/fadd/fstp m64).

    VERIFY cycle-24 (precision, MEASURED): the effective x87 precision of
    the 06af4 assembly loop at runtime is DOUBLE (fpcw=0x027F, PC=53,
    captured at the store sites), not extended.  Proof
    (validation/debug/ma_assembly_20261126/): native cdb operand captures
    of the plane-A stores for cells 0x1dcb180/0x1dcb188/0x1dcb190/
    0x1dcb4a0 replay BIT-EXACTLY as strict binary64 chains in the native
    op order over the captured operands — 672/672 S997 (0x407997,
    (sel*ibc)*w0+cell), 8/8 S9F4 (0x4079f4, (sum*ibc)*wp+cell), 32/32
    S898 (0x407898, d70*ibc+cell), 8/8 S84F (0x40784f, d58*ibc+cell),
    32/32 SE9B (0x407e9b, (S*dx)*ibc+cell); the 80-bit model misses
    183/672 S997 and 2/8 S9F4 addends.  The mB/mC select sums
    (d90+da8 / d98+db0 family) are likewise RN53 (672/672).  Same class
    as the cycle-23 _smooth_x87 finding.  Do NOT reintroduce f80 here
    without new contrary binary64-capture evidence."""
    return a * b + c


def _smooth_x87(prev, m, nxt, w1, w2, w3):
    """binary64 smoothing 3-term store (capstone 0x40889a-0x4088cc:
    t = RN(m*w2); t = RN(t + prev*w1); t = RN(t + next*w3); store f64).

    VERIFY cycle-23 (precision, MEASURED): the effective x87 precision of
    this chain at runtime is DOUBLE, not extended.  Proof
    (validation/debug/solution_chain_20261126/): for the pre-inversion mA
    cell 0x1dcb188 (invocation 1), the native cdb operand capture
    (native/smooth.log: prev 0x3fb4a865a3da5313, m 0xbfb3568ec063b5df,
    nxt 0xbeddf700bee274e6, w1 0xbfe5e2c144d989b7, w2 0x3fe7586e4cdb8b4e,
    w3 0x3f6095cb030297fe) replayed as a strict binary64 chain in the
    native op order reproduces the native stored value
    -0.11029889024989246 (native/maw.log write-watch eip 0x4088f6,
    native/preinv.log) BIT-EXACTLY, while the 80-bit model produced the
    port's divergent -0.11029889024989248 (1 ULP).  Same class as the
    cycle-13 FUN_0040f664 finding (runtime fldcw forces PC=53).  The
    2334/3364-cell 1-ULP pre-inversion matrix divergence collapsed to the
    f64 model.  Do NOT reintroduce f80 here without new contrary
    binary64-capture evidence."""
    t = m * w2
    t = t + prev * w1
    t = t + nxt * w3
    return t


def _i32(x):
    """Wrap to signed 32-bit, modelling x86 32-bit register arithmetic."""
    x &= 0xFFFFFFFF
    return x - 0x100000000 if x & 0x80000000 else x


def _f32(x):
    """Round a Python float to binary32 (models FSTP float / FLD float)."""
    import struct
    return struct.unpack('<f', struct.pack('<f', x))[0]


def _trunc_half(x):
    """0x407537: FILD x; FMUL 0.5f; FISTP with truncate-toward-zero CW."""
    return int(_f32(x) * 0.5)  # int() truncates toward zero, as FISTP does


# ---------------------------------------------------------------------------
# Memory model.  Each native array is a dict keyed by BYTE offset from its
# base address; untouched cells read as 0 (int32) or 0.0 (double/float32).
# ---------------------------------------------------------------------------

class _I32Arr:
    """int32 array; models dword-ptr addressing (wraps on store)."""
    def __init__(self):
        self._d = {}

    def get(self, off):
        return self._d.get(off, 0)

    def set(self, off, v):
        self._d[off] = _i32(v)


class _F64Arr:
    """double array; models qword-ptr addressing."""
    def __init__(self):
        self._d = {}

    def get(self, off):
        return self._d.get(off, 0.0)

    def set(self, off, v):
        self._d[off] = v


class _F32Arr:
    """float32 array; stores round to binary32 (FSTP float)."""
    def __init__(self):
        self._d = {}

    def get(self, off):
        return self._d.get(off, 0.0)

    def set(self, off, v):
        self._d[off] = _f32(v)


class _I32:
    """One signed 32-bit global slot; models a dword-ptr global."""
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
    """One double global slot; models a qword-ptr global."""
    __slots__ = ("value",)

    def __init__(self, value=0.0):
        self.value = value

    # pointer-deref interop: callees modelled with the [0] cell
    # convention read/write *param through subscript.
    def __getitem__(self, idx):
        return self.value

    def __setitem__(self, idx, v):
        self.value = v
class _Ptr:
    """Opaque pointer to one slot; models LEA of a global (&DAT_...).
    When the slot holds an int it IS the native address (static
    address-taken tokens); the io runtime clones cursors via .addr."""
    __slots__ = ("slot",)

    def __init__(self, slot=None):
        self.slot = slot

    @property
    def addr(self):
        return self.slot if isinstance(self.slot, int) else None

    @addr.setter
    def addr(self, v):
        self.slot = v

    @property
    def value(self):
        """Dereference (native *p): the wrapped slot's current value.
        A plain int/float slot models a by-value local (no address taken
        on the write side); reads pass the value through."""
        s = self.slot
        return s.value if hasattr(s, "value") else s

    @value.setter
    def value(self, v):
        self.slot.value = v


# Scratch double block 0x024e2ce0 .. 0x024e2dcf (8 bytes per slot).
_DAT_024e2ce0 = _SF64(0x24E2CE0)   # @ 0x24e2ce0 (arena-backed: shared native cell)
_DAT_024e2ce8 = _SF64(0x24E2CE8)   # @ 0x24e2ce8 (arena-backed: shared native cell)
_DAT_024e2cf0 = _SF64(0x24E2CF0)   # @ 0x24e2cf0 (arena-backed: shared native cell)
_DAT_024e2cf8 = _SF64(0x24E2CF8)   # @ 0x24e2cf8 (arena-backed: shared native cell)
_DAT_024e2d00 = _SF64(0x24E2D00)   # @ 0x24e2d00 (arena-backed: shared native cell)
_DAT_024e2d08 = _SF64(0x24E2D08)   # @ 0x24e2d08 (arena-backed: shared native cell)
_DAT_024e2d10 = _SF64(0x24E2D10)   # @ 0x24e2d10 (arena-backed: shared native cell)
_DAT_024e2d18 = _SF64(0x24E2D18)   # @ 0x24e2d18 (arena-backed: shared native cell)
_DAT_024e2d20 = _SF64(0x24E2D20)   # @ 0x24e2d20 (arena-backed: shared native cell)
_DAT_024e2d28 = _SF64(0x24E2D28)   # @ 0x24e2d28 (arena-backed: shared native cell)
_DAT_024e2d30 = _SF64(0x24E2D30)   # @ 0x24e2d30 (arena-backed: shared native cell)
_DAT_024e2d38 = _SF64(0x24E2D38)   # @ 0x24e2d38 (arena-backed: shared native cell)
_DAT_024e2d40 = _SF64(0x24E2D40)   # @ 0x24e2d40 (arena-backed: shared native cell)
_DAT_024e2d48 = _SF64(0x24E2D48)   # @ 0x24e2d48 (arena-backed: shared native cell)
_DAT_024e2d50 = _SF64(0x24E2D50)   # @ 0x24e2d50 (arena-backed: shared native cell)
_DAT_024e2d58 = _SF64(0x24E2D58)   # @ 0x24e2d58 (arena-backed: shared native cell)
_DAT_024e2d60 = _SF64(0x24E2D60)   # @ 0x24e2d60 (arena-backed: shared native cell)
_DAT_024e2d68 = _SF64(0x24E2D68)   # @ 0x24e2d68 (arena-backed: shared native cell)
_DAT_024e2d70 = _SF64(0x24E2D70)   # @ 0x24e2d70 (arena-backed: shared native cell)
_DAT_024e2d78 = _SF64(0x24E2D78)   # @ 0x24e2d78 (arena-backed: shared native cell)
_DAT_024e2d80 = _SF64(0x24E2D80)   # @ 0x24e2d80 (arena-backed: shared native cell)
_DAT_024e2d88 = _SF64(0x24E2D88)   # @ 0x24e2d88 (arena-backed: shared native cell)
_DAT_024e2d90 = _SF64(0x24E2D90)   # @ 0x24e2d90 (arena-backed: shared native cell)
_DAT_024e2d98 = _SF64(0x24E2D98)   # @ 0x24e2d98 (arena-backed: shared native cell)
_DAT_024e2da0 = _SF64(0x24E2DA0)   # @ 0x24e2da0 (arena-backed: shared native cell)
_DAT_024e2da8 = _SF64(0x24E2DA8)   # @ 0x24e2da8 (arena-backed: shared native cell)
_DAT_024e2db0 = _SF64(0x24E2DB0)   # @ 0x24e2db0 (arena-backed: shared native cell)
_DAT_024e2db8 = _SF64(0x24E2DB8)   # @ 0x24e2db8 (arena-backed: shared native cell)
_DAT_024e2dc0 = _SF64(0x24E2DC0)   # @ 0x24e2dc0 (arena-backed: shared native cell)
_DAT_024e2dc8 = _SF64(0x24E2DC8)   # @ 0x24e2dc8 (arena-backed: shared native cell)

# Double scalar.
inv_beta_compressibility = _SF64(0x26735C0)   # @ 0x26735c0 (arena-backed: shared native cell)

# int32 scalars.
DAT_024e47f0 = _SI32(0x24E47F0)   # @ 0x24e47f0 (arena-backed: shared native cell)
DAT_024e47f4 = _SI32(0x24E47F4)   # @ 0x24e47f4 (arena-backed: shared native cell)
DAT_024e2e00 = _SI32(0x24E2E00)   # @ 0x24e2e00 (arena-backed: shared native cell)
panel_count = _SI32(0x26C58E0)   # @ 0x26c58e0 (arena-backed: shared native cell)
DAT_026c58e8 = _SI32(0x26C58E8)   # @ 0x26c58e8 (arena-backed: shared native cell)
DAT_024e2de8 = _SI32(0x24E2DE8)   # @ 0x24e2de8 (arena-backed: shared native cell)
DAT_024e2dec = _SI32(0x24E2DEC)   # @ 0x24e2dec (arena-backed: shared native cell)
DAT_024e2de4 = _SI32(0x24E2DE4)   # @ 0x24e2de4 (arena-backed: shared native cell)
DAT_024e2de0 = _SI32(0x24E2DE0)   # @ 0x24e2de0 (arena-backed: shared native cell)
DAT_005f45a0 = _SI32(0x5F45A0)   # @ 0x5f45a0 (arena-backed: shared native cell)
DAT_005f45a4 = _SI32(0x5F45A4)   # @ 0x5f45a4 (arena-backed: shared native cell)
DAT_005f45a8 = _SI32(0x5F45A8)   # @ 0x5f45a8 (arena-backed: shared native cell)

# Double arrays (byte-offset keyed).
class _B64:
    """Byte-offset view over an element-indexed SharedF64Arr.

    VERIFY iteration-11 fix: native FUN_00406af4 addressing is purely
    byte-based (LEA [reg+base] pointers walking by +8/+0x320 and
    [reg+byte_disp] displacements such as 0x13880 = 10000 doubles).
    The raw translation fed these byte offsets to the ELEMENT-indexed
    SharedF64Arr (base + idx*8), inflating every solver-matrix address
    by 8x and leaving the Gauss-Jordan matrix unpopulated.  This view
    restores the native byte semantics (idx >> 3)."""
    __slots__ = ("_a",)

    def __init__(self, a):
        self._a = a

    def get(self, off, default=None):
        return self._a.get(_i32(off) >> 3)

    def set(self, off, v):
        # cycle-29 extension (env-gated, inert unless PANSYM_TRACE_MA_ASM
        # names an output path): log EVERY byte-view store whose absolute
        # native address (array base + byte offset) is in the
        # PANSYM_TRACE_MA_ASM_CELLS watch set, with old/new values, so the
        # port store timeline for one cell can be aligned store-by-store
        # against the native cdb write-watch (e.g. the unhooked
        # 0x407a9d-0x407bd7 second-select accumulation stores).
        if _MA_ASM_TRACE_PATH is not None:
            _addr = (self._a._base + (_i32(off) >> 3) * 8) & 0xFFFFFFFF
            if _addr in _MA_ASM_CELLS:
                if _MA_ASM_TRACE_STATE["f"] is None:
                    _MA_ASM_TRACE_STATE["f"] = open(_MA_ASM_TRACE_PATH, "w")
                import json as _json
                _MA_ASM_TRACE_STATE["f"].write(_json.dumps({
                    "site": "B64SET", "dst": _addr,
                    "old": self._a.get(_i32(off) >> 3), "new": v}) + "\n")
                _MA_ASM_TRACE_STATE["f"].flush()
        self._a.set(_i32(off) >> 3, v)


class _B32:
    """Byte-offset view over an element-indexed SharedF32Arr (idx >> 2)."""
    __slots__ = ("_a",)

    def __init__(self, a):
        self._a = a

    def get(self, off, default=None):
        return self._a.get(_i32(off) >> 2)

    def set(self, off, v):
        self._a.set(_i32(off) >> 2, v)


ARR_026a2698 = _SF64Arr(0x26A2698)   # @ 0x26a2698 (arena-backed: shared native array)
ARR_026a2698_B = _B64(ARR_026a2698)
ARR_026a6510 = _SF64Arr(0x26A6510)   # @ 0x26a6510 (arena-backed: shared native array)
ARR_026a6510_B = _B64(ARR_026a6510)
ARR_026aa388 = _SF64Arr(0x26AA388)   # @ 0x26aa388 (arena-backed: shared native array)
ARR_026aa388_B = _B64(ARR_026aa388)
ARR_026738f8 = _SF64Arr(0x26738F8)   # @ 0x26738f8 (arena-backed: shared native array)
ARR_026738f8_B = _B64(ARR_026738f8)
ARR_02677770 = _SF64Arr(0x2677770)   # @ 0x2677770 (arena-backed: shared native array)
ARR_02677770_B = _B64(ARR_02677770)
ARR_0267b5e8 = _SF64Arr(0x267B5E8)   # @ 0x267b5e8 (arena-backed: shared native array)
ARR_0267b5e8_B = _B64(ARR_0267b5e8)
ARR_0267f460 = _SF64Arr(0x267F460)   # @ 0x267f460 (arena-backed: shared native array)
ARR_0267f460_B = _B64(ARR_0267f460)
ARR_026832d8 = _SF64Arr(0x26832D8)   # @ 0x26832d8 (arena-backed: shared native array)
ARR_026832d8_B = _B64(ARR_026832d8)
ARR_02687150 = _SF64Arr(0x2687150)   # @ 0x2687150 (arena-backed: shared native array)
ARR_02687150_B = _B64(ARR_02687150)
ARR_0268afc8 = _SF64Arr(0x268AFC8)   # @ 0x268afc8 (arena-backed: shared native array)
ARR_0268afc8_B = _B64(ARR_0268afc8)
ARR_0268ee40 = _SF64Arr(0x268EE40)   # @ 0x268ee40 (arena-backed: shared native array)
ARR_0268ee40_B = _B64(ARR_0268ee40)
ARR_02692cb8 = _SF64Arr(0x2692CB8)   # @ 0x2692cb8 (arena-backed: shared native array)
ARR_02692cb8_B = _B64(ARR_02692cb8)
ARR_02696b30 = _SF64Arr(0x2696B30)   # @ 0x2696b30 (arena-backed: shared native array)
ARR_02696b30_B = _B64(ARR_02696b30)
ARR_0269a9a8 = _SF64Arr(0x269A9A8)   # @ 0x269a9a8 (arena-backed: shared native array)
ARR_0269a9a8_B = _B64(ARR_0269a9a8)
ARR_0269e820 = _SF64Arr(0x269E820)   # @ 0x269e820 (arena-backed: shared native array)
ARR_0269e820_B = _B64(ARR_0269e820)
ARR_026c1a58 = _SF64Arr(0x26C1A58)   # @ 0x26c1a58 (arena-backed: shared native array)
ARR_026c1a58_B = _B64(ARR_026c1a58)
ARR_026b2078 = _SF64Arr(0x26B2078)   # @ 0x26b2078 (arena-backed: shared native array)
ARR_026b2078_B = _B64(ARR_026b2078)
ARR_005f4268 = _SF64Arr(0x5F4268)   # @ 0x5f4268 (arena-backed: shared native array)
ARR_005f4268_B = _B64(ARR_005f4268)
ARR_005f3778 = _SF64Arr(0x5F3778)   # @ 0x5f3778 (arena-backed: shared native array)
ARR_005f3778_B = _B64(ARR_005f3778)
ARR_005f3f50 = _SF64Arr(0x5F3F50)   # @ 0x5f3f50 (arena-backed: shared native array)
ARR_005f3f50_B = _B64(ARR_005f3f50)
ARR_01dcae60 = _SF64Arr(0x1DCAE60)   # @ 0x1dcae60 (arena-backed: shared native array)
ARR_01dcae60_B = _B64(ARR_01dcae60)
ARR_01dcb180_E = _SF64Arr(0x1DCB180)
ARR_01dcb180_B = _B64(ARR_01dcb180_E)   # @ 0x1dcb180 (arena-backed: shared native array)
ARR_01dcb498 = _SF64Arr(0x1DCB498)   # @ 0x1dcb498 (arena-backed: shared native array)
ARR_01dcb498_B = _B64(ARR_01dcb498)
ARR_01dcb178 = _SF64Arr(0x1DCB178)   # @ 0x1dcb178 (arena-backed: shared native array)
ARR_01dcb178_B = _B64(ARR_01dcb178)
ARR_01dc3c18 = _SF64Arr(0x1DC3C18)   # @ 0x1dc3c18 (arena-backed: shared native array)
ARR_01dc3c18_B = _B64(ARR_01dc3c18)
ARR_01dde6e0 = _SF64Arr(0x1DDE6E0)   # @ 0x1dde6e0 (arena-backed: shared native array)
ARR_01dde6e0_B = _B64(ARR_01dde6e0)
ARR_01ddea00 = _SF64Arr(0x1DDEA00)   # @ 0x1ddea00 (arena-backed: shared native array)
ARR_01ddea00_B = _B64(ARR_01ddea00)
ARR_01df2280 = _SF64Arr(0x1DF2280)   # @ 0x1df2280 (arena-backed: shared native array)
ARR_01df2280_B = _B64(ARR_01df2280)

# int32 arrays (byte-offset keyed).
ARR_024e2e04 = _SI32Arr(0x24E2E04)   # @ 0x24e2e04 (arena-backed: shared native array)
ARR_02608158 = _SI32Arr(0x2608158)   # @ 0x2608158 (arena-backed: shared native array)
ARR_026080c0 = _SI32Arr(0x26080C0)   # @ 0x26080c0 (element 0 is iteration_continue_flag) (arena-backed: shared native array)
ARR_026c5b4c = _SI32Arr(0x26C5B4C)   # @ 0x26c5b4c (arena-backed: shared native array)
ARR_01e05b04 = _SI32Arr(0x1E05B04)   # @ 0x1e05b04 (arena-backed: shared native array)
ARR_01dc6fdc = _SI32Arr(0x1DC6FDC)   # @ 0x1dc6fdc (arena-backed: shared native array)
ARR_01dcae54 = _SI32Arr(0x1DCAE54)   # @ 0x1dcae54 (arena-backed: shared native array)

# float32 arrays (byte-offset keyed).
ARR_01e03ea0 = _SF32Arr(0x1E03EA0)   # @ 0x1e03ea0 (arena-backed: shared native array)
ARR_01e03ea0_B = _B32(ARR_01e03ea0)
ARR_01f28bc8 = _SF32Arr(0x1F28BC8)   # @ 0x1f28bc8 (arena-backed: shared native array)
ARR_01f28bc8_B = _B32(ARR_01f28bc8)
ARR_0204d8f0 = _SF32Arr(0x204D8F0)   # @ 0x204d8f0 (arena-backed: shared native array)
ARR_0204d8f0_B = _B32(ARR_0204d8f0)
ARR_02172618 = _SF32Arr(0x2172618)   # @ 0x2172618 (arena-backed: shared native array)
ARR_02172618_B = _B32(ARR_02172618)
ARR_02297340 = _SF32Arr(0x2297340)   # @ 0x2297340 (arena-backed: shared native array)
ARR_02297340_B = _B32(ARR_02297340)
ARR_023bc068 = _SF32Arr(0x23BC068)   # @ 0x23bc068 (arena-backed: shared native array)
ARR_023bc068_B = _B32(ARR_023bc068)

# Constants referenced by address in the native code.
DAT_0047a868 = _Ptr(0x47A868)   # @ 0x47a868 (address taken, passed to formatted_write)
DAT_0047a870 = _Ptr(0x47A870)   # @ 0x47a870 (holds the literal " Matrix")
DAT_0047e968 = _Ptr(0x47E968)   # @ 0x47e968 (address taken, passed to formatted_write)
DAT_0047a864 = _Ptr(0x47A864)   # @ 0x47a864 (address taken, passed to matrix_type_converter)
DAT_0047a860 = _Ptr(0x47A860)   # @ 0x47a860 (address taken, passed to invert_full_pivot)
_DAT_0047a860_cell = _SI32(0x47A860)   # stride cell: arena-backed view of the same dword
DAT_0047a700 = _Ptr(0x47A700)   # @ 0x47a700 (address taken, passed to matrix_type_converter)
DAT_0047a5d4 = _Ptr(0x47A5D4)   # @ 0x47a5d4 (address taken, passed to matrix_type_converter)
# Native constants: 0x47a730 = 0.0, 0x47a7c8 = 0.25, 0x47a7d0 = 1e-08,
# 0x47a7f0/0x47a7f4 = 1000000.0, 0x47a52c = 0.5f.
# Receivers for wake_network_influence results:
DAT_005f4598 = _SF64(0x5F4598)   # @ 0x5f4598 (arena-backed: shared native cell)
DAT_005f4590 = _SF64(0x5F4590)   # @ 0x5f4590 (arena-backed: shared native cell)
DAT_005f4588 = _SF64(0x5F4588)   # @ 0x5f4588 (arena-backed: shared native cell)


# ---------------------------------------------------------------------------
# VERIFY iteration-18 instrumentation (env-gated, inert unless
# PANSYM_TRACE_6AF4_F5 names an output path): logs every
# panel_self_influence_f5 (site 1/2) and reduced_quadrilateral_influence
# (site 3) call with its input triple, its 15 output accumulator cells and
# the surrounding accumulation-loop context, so the port sequence can be
# diffed against a native frida capture instruction-by-instruction.
# ---------------------------------------------------------------------------
from pansym import trace as _trace
_F5_TRACE_PATH = _trace.path("PANSYM_TRACE_6AF4_F5")
_F5_TRACE_STATE = {"f": None, "n": 0}


def _f5_trace(site, k, row, col, c21, b28, w80, w0, wm):
    if not _F5_TRACE_PATH:
        return
    if _F5_TRACE_STATE["f"] is None:
        _F5_TRACE_STATE["f"] = open(_F5_TRACE_PATH, "w")
    import json as _json
    _F5_TRACE_STATE["n"] += 1
    _F5_TRACE_STATE["f"].write(_json.dumps({
        "i": _F5_TRACE_STATE["n"], "site": site, "k": k, "row": row,
        "col": col, "c21": c21, "b28": 1 if b28 else 0, "w80": w80,
        "w0": w0, "wm": wm,
        "in": [_DAT_024e2d40.value, _DAT_024e2d48.value,
               _DAT_024e2d50.value],
        "C": inv_beta_compressibility.value,
        "out": [_DAT_024e2d58.value, _DAT_024e2d60.value,
                _DAT_024e2d68.value, _DAT_024e2d70.value,
                _DAT_024e2d78.value, _DAT_024e2d80.value,
                _DAT_024e2d88.value, _DAT_024e2d90.value,
                _DAT_024e2d98.value, _DAT_024e2da0.value,
                _DAT_024e2da8.value, _DAT_024e2db0.value,
                _DAT_024e2db8.value, _DAT_024e2dc0.value,
                _DAT_024e2dc8.value]}) + "\n")


# VERIFY cycle-24 instrumentation (env-gated, inert unless
# PANSYM_TRACE_MA_ASM names an output path): logs every mA plane-A
# accumulation store of the 06af4 assembly loop that lands on the four
# control cells (native 0x1dcb180/0x1dcb188/0x1dcb190/0x1dcb4a0), with
# old value, stored value and the store operands, so the port sequence
# can be diffed against the native cdb operand capture
# (validation/debug/ma_assembly_20261126/).
_MA_ASM_TRACE_PATH = _trace.path("PANSYM_TRACE_MA_ASM")
_MA_ASM_TRACE_STATE = {"f": None}
_MA_ASM_CELLS = (0x1DCB180, 0x1DCB188, 0x1DCB190, 0x1DCB4A0)
# cycle-26 extension (env-gated, inert when unset):
# PANSYM_TRACE_MA_ASM_CELLS = comma-separated hex addresses replacing the
# default control-cell set (e.g. "0x1dd0a28" for the r28c37 pin).
if _trace.enabled("PANSYM_TRACE_MA_ASM_CELLS"):
    _MA_ASM_CELLS = tuple(
        int(_t, 16) for _t in
        _trace.path("PANSYM_TRACE_MA_ASM_CELLS").split(",") if _t.strip())


def _ma_asm_f(v):
    return _xs(v) if hasattr(v, "hi") else v


def _ma_asm_trace(site, dst, old, new, ops):
    if not _MA_ASM_TRACE_PATH or dst not in _MA_ASM_CELLS:
        return
    if _MA_ASM_TRACE_STATE["f"] is None:
        _MA_ASM_TRACE_STATE["f"] = open(_MA_ASM_TRACE_PATH, "w")
    import json as _json
    _MA_ASM_TRACE_STATE["f"].write(_json.dumps({
        "site": site, "dst": dst, "old": old, "new": new,
        "ops": {k: _ma_asm_f(v) for k, v in ops.items()}}) + "\n")
    _MA_ASM_TRACE_STATE["f"].flush()


def apply_gunpack_transform():
    """Mirror of 0x406af4..0x408ab1.  Returns the last matrix_type_converter result
    (native EAX; modelled as the Python return value of that callee)."""
    # ---- 0x406af4-0x406b58: local_2c = 0; local_34 = 7; local_30 = " Matrix";
    #      formatted_write(&local_2c, 0xffffffff, 0x784ff00, &DAT_0047a868,
    #                   &local_34, &DAT_0047e968); io_rewind_unit(&local_2c, 2,
    #                   0x784ff00)  (both cdecl, caller cleans the stack)
    if _F5_TRACE_PATH:  # iteration-18 probe: group-table state at entry
        import json as _json
        with open(_F5_TRACE_PATH + ".groups", "w") as _gf:
            _gf.write(_json.dumps({
                "e2e00": DAT_024e2e00.value,
                "panel_count": panel_count.value,
                "e2e04": [ARR_024e2e04.get(i) for i in range(16)],
                "e05b04": [ARR_01e05b04.get(i) for i in range(16)],
                "c58e8": DAT_026c58e8.value,
                "26c5b4c": [ARR_026c5b4c.get(i) for i in range(16)],
                "26080c0": ARR_026080c0.get(0),
                "2608158": [ARR_02608158.get(i) for i in range(8)],
            }))
    local_2c = 0
    local_30 = 1            # native local_30 counter (starts as (char*)0x1)
    local_34 = _I32(7)      # native local_34 (int* holding 7)
    formatted_write(_Ptr(local_2c), _i32(-1), 0x784ff00, DAT_0047a868,
                 _Ptr(local_34), DAT_0047e968)
    local_2c = 0
    io_rewind_unit(_Ptr(local_2c), 2, 0x784ff00)

    # ---- 0x406b5b-0x406b84: local_10 = 1; DAT_024e47f0 = 0; DAT_024e47f4 = 0;
    #      puVar9 = FUN_0041219b(); if (iteration_continue_flag == 0) goto 0x40700d.
    local_10 = 1
    DAT_024e47f0.value = 0
    DAT_024e47f4.value = 0
    puVar9 = FUN_0041219b()
    if ARR_026080c0.get(0) != 0:
        # ================= 0x406b8a .. 0x40700d: stage 1 =================
        # ---- 0x406b8a-0x406bc2: puVar9 = sum of DAT_024e2e04[0..DAT_024e2e00)
        #      (32-bit wrapping adds; 4x unrolled, then remainder).
        puVar9 = 0
        if 0 < DAT_024e2e00.value:
            piVar24 = 0        # byte offset into ARR_024e2e04
            iVar14 = DAT_024e2e00.value
            if 3 < iVar14:
                while True:
                    # 0x406b9e: EAX += [ESI] + [ESI+4] + [ESI+8] + [ESI+0xc]
                    puVar9 = _i32(puVar9
                                  + ARR_024e2e04.get((piVar24 + 0xc) >> 2)
                                  + ARR_024e2e04.get((piVar24 + 8) >> 2)
                                  + ARR_024e2e04.get((piVar24 + 4) >> 2)
                                  + ARR_024e2e04.get(piVar24 >> 2))
                    piVar24 = _i32(piVar24 + 0x10)
                    iVar14 = _i32(iVar14 - 4)
                    if not (3 < iVar14):
                        break
                if iVar14 < 1:
                    pass  # goto LAB_00406bc2 (falls through)
                else:
                    while True:
                        puVar9 = _i32(puVar9 + ARR_024e2e04.get(piVar24 >> 2))
                        piVar24 = _i32(piVar24 + 4)
                        iVar14 = _i32(iVar14 - 1)
                        if not (0 < iVar14):
                            break
            else:
                while True:
                    puVar9 = _i32(puVar9 + ARR_024e2e04.get(piVar24 >> 2))
                    piVar24 = _i32(piVar24 + 4)
                    iVar14 = _i32(iVar14 - 1)
                    if not (0 < iVar14):
                        break
        # LAB_00406bc2: outer loop, local_14 = panel_count iterations.
        DAT_024e2de8.value = 1
        local_14 = panel_count.value
        while 0 < local_14:
            # ---- 0x406bdd-0x406c16: load the three _DAT_024e2d4x globals.
            k = DAT_024e2de8.value
            _DAT_024e2d40.value = ARR_026a2698_B.get(k * 8)
            _DAT_024e2d48.value = ARR_026a6510_B.get(k * 8)
            _DAT_024e2d50.value = ARR_026aa388_B.get(k * 8)
            # ---- 0x406c1c-0x406c96: x87 cluster (all ops 80-bit):
            #      FSQRT argument (capstone-decoded 0x406c1c-0x406c86, stack
            #      trace verified): (02687150-026832d8)^2 +
            #      (C*026738f8 - C*02677770)^2 + (02696b30-02692cb8)^2.
            #      VERIFY iteration-18 FIX: the bare x87_sqrt() call
            #      modelled ST0 as 0 (sqrt(0)=0), corrupting the stage-1
            #      clamp inputs (local_1c) for wake_network_influence.
            fVar32 = (ARR_02687150_B.get(k * 8)
                      - ARR_026832d8_B.get(k * 8)) ** 2          # 80-bit
            fVar29 = (inv_beta_compressibility.value * ARR_026738f8_B.get(k * 8)
                      - inv_beta_compressibility.value * ARR_02677770_B.get(k * 8))  # 80-bit
            fVar29 = x87_sqrt(
                (ARR_02687150_B.get(k * 8) - ARR_026832d8_B.get(k * 8)) ** 2
                + fVar29 ** 2
                + (ARR_02696b30_B.get(k * 8)
                   - ARR_02692cb8_B.get(k * 8)) ** 2)       # 0x406c96
            local_1c = fVar29             # FSTP double [EBP + -0x18]
            # ---- 0x406c9e-0x406d18: second x87 cluster; FSQRT argument
            #      (same decode): (0268ee40-0268afc8)^2 +
            #      (C*0267b5e8 - C*0267f460)^2 + (0269e820-0269a9a8)^2.
            in_ST2 = (ARR_0268ee40_B.get(k * 8)
                      - ARR_0268afc8_B.get(k * 8)) ** 2          # 80-bit
            in_ST3 = (inv_beta_compressibility.value * ARR_0267b5e8_B.get(k * 8)
                      - inv_beta_compressibility.value * ARR_0267f460_B.get(k * 8))  # 80-bit
            fVar29 = x87_sqrt(
                (ARR_0268ee40_B.get(k * 8) - ARR_0268afc8_B.get(k * 8)) ** 2
                + in_ST3 ** 2
                + (ARR_0269e820_B.get(k * 8)
                   - ARR_0269a9a8_B.get(k * 8)) ** 2)       # 0x406d18
            # ---- 0x406d1f-0x406d8b: the four 1e-08 clamp comparisons
            #      (FCOMP against 1e-08 at 0x47a7d0; JP on C0|C3 == unordered
            #      or below; the decompiler's rendering is followed).
            if local_1c < 1e-08:
                local_1c = fVar29
            if fVar29 < 1e-08:
                fVar29 = local_1c
            if local_1c < 1e-08 and fVar29 < 1e-08:
                local_1c = 1000000.0      # 0x47a7f0
            if local_1c < 1e-08 and fVar29 < 1e-08:
                fVar29 = 1000000.0        # 0x47a7f0
            # ---- 0x406d8b-0x406e14: local_20 = 1;
            #      fVar30 = min(C*DAT_026c1a58[k], fVar29, local_1c);
            #      local_1c = fVar30 * 0.25  (0x47a7c8).
            local_20 = 1
            fVar30 = inv_beta_compressibility.value * ARR_026c1a58_B.get(k * 8)
            if fVar29 < fVar30:
                fVar30 = fVar29
            if local_1c < fVar30:
                fVar30 = local_1c
            local_1c = fVar30 * 0.25
            # ---- 0x406dfc-0x406feb: for local_c = 1 .. iteration_continue_flag:
            #      dispatch on ARR_02608158[local_c].
            iVar14 = ARR_026080c0.get(0)
            local_c = 1
            while 0 < iVar14:
                uVar17 = ARR_02608158.get(local_c * 4) & 0xFFFFFFFF
                # 0x406e33/0x406e58: types 3, 0x32, 0, 1, 0x28 -> first store
                if (uVar17 == 3 or uVar17 == 0x32
                        or uVar17 == 0 or uVar17 == 1 or uVar17 == 0x28):
                    # 0x406f31 block: call wake_network_influence, store results into
                    # ARR_01e03ea0 / ARR_01f28bc8 / ARR_0204d8f0 (float32).
                    fVar29 = wake_network_influence(
                        _Ptr(_DAT_024e2d40), _Ptr(_DAT_024e2d48),
                        _Ptr(_DAT_024e2d50), _Ptr(local_c),
                        DAT_005f4598, DAT_005f4590, DAT_005f4588,
                        _Ptr(local_1c), _Ptr(local_20))
                    # 0x406ecb-0x406fe1: f32 stores; index = de8*4 + c*0x1f3c
                    iVar15 = _i32(DAT_024e2de8.value * 4 + local_c * 0x1f3c)
                    if (_trace.enabled("PANSYM_TRACE_GEO")
                            and iVar15 == 15996):
                        from pansym.influence.wake_network_influence import \
                            pass_count_total as _pct19
                        with open(_trace.path("PANSYM_TRACE_GEO"), "a") as _gf:
                            _gf.write(
                                "fill15996 c=%r de8=%r v=%r in=%r lc=%r l1c=%r "
                                "l20=%r pct=%r\n"
                                % (local_c, DAT_024e2de8.value,
                                   DAT_005f4590.value, _DAT_024e2d40.value,
                                   _DAT_024e2d48.value, _DAT_024e2d50.value,
                                   local_1c, _pct19.value))
                    ARR_01e03ea0_B.set(iVar15, DAT_005f4598.value)
                    ARR_01f28bc8_B.set(iVar15, DAT_005f4590.value)
                    ARR_0204d8f0_B.set(iVar15, DAT_005f4588.value)
                # 0x406e73: types 2, 10 -> second store block (0x406e79).
                elif uVar17 == 2 or uVar17 == 10:
                    fVar29 = wake_network_influence(
                        _Ptr(_DAT_024e2d40), _Ptr(_DAT_024e2d48),
                        _Ptr(_DAT_024e2d50), _Ptr(local_c),
                        DAT_005f4598, DAT_005f4590, DAT_005f4588,
                        _Ptr(local_1c), _Ptr(local_20))
                    iVar15 = _i32(DAT_024e2de8.value * 4 + local_c * 0x1f3c)
                    ARR_02172618_B.set(iVar15, DAT_005f4598.value)
                    ARR_02297340_B.set(iVar15, DAT_005f4590.value)
                    ARR_023bc068_B.set(iVar15, DAT_005f4588.value)
                # all other types: no store.
                local_c = _i32(local_c + 1)
                iVar14 = _i32(iVar14 - 1)
            # ---- 0x406ff1-0x407007: loop tail.
            DAT_024e2de8.value = _i32(DAT_024e2de8.value + 1)
            local_14 = _i32(local_14 - 1)
    # ---- 0x40700d-0x407059: local_14 = DAT_024e2e00; local_1c =
    #      CONCAT44(1, &DAT_024e2e04); if (DAT_024e2e00 <= 0) goto 0x408a9d.
    local_14 = DAT_024e2e00.value
    if 0 < local_14:
        local_1c_lo = 0            # byte offset 0 == &DAT_024e2e04 in
        local_1c_hi = 1            #   ARR_024e2e04; high dword starts at 1
        while 0 < local_14:
            # ---- 0x40702e-0x407059 (per outer iteration): local_30 = 1;
            #      local_20 = *local_1c_lo; local_24 = 1 (raw int bits);
            #      local_28 = 1; local_2c = DAT_024e2e00; if (<= 0) skip.
            local_30 = 1
            local_20 = ARR_024e2e04.get(local_1c_lo >> 2)
            local_24 = 1           # raw int32; float reinterpret = 1.4e-45f
            local_28 = 1
            local_2c = DAT_024e2e00.value
            if 0 < local_2c:
                # ---- 0x40705f-0x407075: local_34 = &DAT_01e05b04;
                #      local_38 = &DAT_024e2e04; local_3c = local_10 - 1.
                local_34 = 0       # byte offset into ARR_01e05b04
                local_38 = 0       # byte offset into ARR_024e2e04
                local_3c = _i32(local_10 - 1)
                while 0 < local_2c:
                    # ---- 0x407075-0x4070ec: find element index
                    #      DAT_005f45a0 such that DAT_005f45a8 <= local_30 <=
                    #      DAT_005f45a4, scanning ARR_026c5b4c.
                    iVar15 = local_20
                    iVar14 = ARR_024e2e04.get(local_38 >> 2)
                    if 0 < DAT_026c58e8.value:
                        piVar24 = 0    # byte offset into ARR_026c5b4c
                        iVar10 = DAT_026c58e8.value
                        iVar25 = 1
                        while True:
                            DAT_005f45a0.value = iVar25
                            DAT_005f45a8.value = ARR_026c5b4c.get(piVar24)
                            DAT_005f45a4.value = DAT_024e2e00.value
                            if DAT_005f45a0.value < DAT_026c58e8.value:
                                DAT_005f45a4.value = _i32(
                                    ARR_026c5b4c.get(piVar24 + 4) - 1)
                            # 0x4070bd: if (local_30 <= a4 && a8 <= local_30)
                            #      break;
                            if (local_30 <= DAT_005f45a4.value
                                    and DAT_005f45a8.value <= local_30):
                                break
                            piVar24 = _i32(piVar24 + 4)
                            iVar10 = _i32(iVar10 - 1)
                            iVar25 = _i32(DAT_005f45a0.value + 1)
                            if not (0 < iVar10):
                                break
                    # ---- 0x4070ec-0x4071d0: derive cVar21 (0..3) from
                    #      type ARR_026080c0[DAT_005f45a0] and local_30.
                    cVar21 = 0     # [EBP + -0x44]
                    iVar10 = ARR_026080c0.get(DAT_005f45a0.value * 4)
                    if iVar10 != 0:
                        uVar17 = 1 if (iVar10 == 1 or iVar10 == 2) else 0
                        if iVar10 == 3:
                            uVar17 = 2
                        iVar25 = _i32(DAT_005f45a4.value - uVar17)
                        if (local_30 == DAT_005f45a8.value
                                or local_30 == iVar25):
                            cVar21 = 1 if (local_30 == DAT_005f45a8.value
                                           and iVar10 == 1) else 0
                            cVar13 = 1 if (local_30 == DAT_005f45a8.value
                                           or bool(cVar21)) else 0
                            if local_30 == iVar25:
                                cVar13 = 2
                            if iVar10 == 3:
                                cVar21 = cVar13
                            if iVar10 == 2 and local_30 == iVar25:
                                cVar21 = 2
                            cVar13 = 3
                            if DAT_005f45a8.value != iVar25:
                                cVar13 = cVar21
                            if iVar10 == 3 and local_30 == iVar25:
                                cVar21 = cVar13
                    # ---- 0x4071d0-0x407319: zero ARR_005f3778 rows and
                    #      ARR_01dcb178 for iVar15 rows of iVar14 columns.
                    local_4c = local_20
                    iVar10 = 1
                    bVar3 = 0 < local_20
                    if bVar3:
                        puVar18 = 0    # byte offset into ARR_005f3778
                        iVar25 = local_20
                        while True:
                            ARR_005f3778_B.set(puVar18, 0.0)
                            ARR_005f3778_B.set(puVar18 - 0xfa0, 0.0)  # [-500]
                            ARR_005f3778_B.set(puVar18 - 0x7d0, 0.0)  # [-250]
                            if 0 < iVar14:
                                puVar23 = _i32(iVar10 * 8)  # into 01dcb178
                                iVar22 = iVar14
                                if 3 < iVar14:
                                    while True:
                                        iVar22 = _i32(iVar22 - 4)
                                        ARR_01dcb178_B.set(puVar23, 0.0)
                                        puVar1 = _i32(puVar23 + 0xc80)
                                        ARR_01dcb178_B.set(puVar23 + 0x13880, 0.0)
                                        ARR_01dcb178_B.set(puVar23 + 0x27100, 0.0)
                                        ARR_01dcb178_B.set(puVar23 + 0x320, 0.0)
                                        ARR_01dcb178_B.set(puVar23 + 0x13ba0, 0.0)
                                        ARR_01dcb178_B.set(puVar23 + 0x27420, 0.0)
                                        ARR_01dcb178_B.set(puVar23 + 0x640, 0.0)
                                        ARR_01dcb178_B.set(puVar23 + 0x13ec0, 0.0)
                                        ARR_01dcb178_B.set(puVar23 + 0x27740, 0.0)
                                        ARR_01dcb178_B.set(puVar23 + 0x960, 0.0)
                                        ARR_01dcb178_B.set(puVar23 + 0x141e0, 0.0)
                                        ARR_01dcb178_B.set(puVar23 + 0x27a60, 0.0)
                                        puVar23 = puVar1
                                        if not (3 < iVar22):
                                            break
                                    if iVar22 < 1:
                                        pass  # goto LAB_0040730c
                                    else:
                                        while True:
                                            iVar22 = _i32(iVar22 - 1)
                                            ARR_01dcb178_B.set(puVar23, 0.0)
                                            ARR_01dcb178_B.set(puVar23 + 0x13880, 0.0)
                                            ARR_01dcb178_B.set(puVar23 + 0x27100, 0.0)
                                            puVar23 = _i32(puVar23 + 0x320)
                                            if not (0 < iVar22):
                                                break
                                else:
                                    while True:
                                        iVar22 = _i32(iVar22 - 1)
                                        ARR_01dcb178_B.set(puVar23, 0.0)
                                        ARR_01dcb178_B.set(puVar23 + 0x13880, 0.0)
                                        ARR_01dcb178_B.set(puVar23 + 0x27100, 0.0)
                                        puVar23 = _i32(puVar23 + 0x320)
                                        if not (0 < iVar22):
                                            break
                            # LAB_0040730c:
                            iVar10 = _i32(iVar10 + 1)
                            puVar18 = _i32(puVar18 + 8)
                            iVar25 = _i32(iVar25 - 1)
                            if not (0 < iVar25):
                                break
                    # ---- 0x407319-0x407339: v = ARR_024e2e04[local_38+0x5a0];
                    #      if (v == 1 || v != 3) -> big branch (0x407537);
                    #      else (v == 3) -> simple branch (0x40733f, loop A).
                    v_5a0 = ARR_024e2e04.get((local_38 >> 2) + 0x168)
                    if v_5a0 == 1 or v_5a0 != 3:
                        # ======== 0x407537: big branch (v == 1 or v != 3)
                        # FILD local_3c(c=local_20); FMUL 0.5f; trunc -> local_54
                        local_5c = 2
                        local_60 = 0
                        iVar10 = _i32(local_24 - 1)
                        local_54 = _trunc_half(iVar14)  # FILD [EBP-0x3c]=iVar14
                        # VERIFY iteration-19 FIX: native 0x407573 FISTP writes
                        # the halved value BACK to [EBP-0x3c]; every later
                        # reader (0x40777e k-loop bound, 0x407cce geo-pass
                        # column count, 0x4085a5 second geo pass, and the
                        # [-0x50] copy at 0x407c8f/0x40759f) sees the HALVED
                        # count (29 of 58).  The translation kept iVar14 raw
                        # (58) downstream, doubling those loops.
                        iVar14 = local_54
                        bVar4 = 0 < local_54
                        DAT_024e2dec.value = iVar10
                        local_40 = local_54
                        while True:  # 0x407366, runs local_5c == 2 times
                            DAT_024e2de4.value = local_60
                            local_6c = local_40
                            local_70 = 1
                            if bVar4:
                                local_78 = 0        # byte off, ARR_005f4268
                                local_7c = 0x320    # byte add to ARR_01dcb180
                                local_80 = -1
                                local_74 = _i32((local_54 + 1) * 800)
                                while True:  # 0x4075a2, local_6c columns
                                    DAT_024e2dec.value = _i32(
                                        DAT_024e2dec.value + 1)
                                    d = DAT_024e2dec.value * 8
                                    # ---- 0x407605-0x407746 (capstone):
                                    #      f29p/f30p = RN(ibc*f8/b5e8); the
                                    #      FSQRT argument composes as
                                    #      sq3+(sq2+sq1) (stack trace
                                    #      0x4076f5-0x40772f: sq1=(d00-d10)^2,
                                    #      sq2=(f29p-f30p)^2, sq3=(d20-d30)^2);
                                    #      the plain-cell stagings d00..d38
                                    #      are f64 memory copies.  VERIFY
                                    #      iteration-33: full x87 conversion
                                    #      (was f64 composition -> 1-ulp
                                    #      w4268 diffs into the cVar21
                                    #                              stores).
                                    # VERIFY cycle-27 (precision, MEASURED):
                                    #      this staging runs at fpcw=0x027F
                                    #      (PC=53), captured at the 0x40773d
                                    #      fst for all 232 hits of the
                                    #      example case (validation/debug/
                                    #      sibling_stage_20261126/); the full
                                    #      chain (four ibc products, three
                                    #      diffs, three squares, two sum
                                    #      adds, CRT sqrt, cumulative add)
                                    #      replays BIT-EXACTLY as strict
                                    #      binary64 (x53 family: 232/232
                                    #      sqrt, 224/224 cumulative) and NOT
                                    #      as the 80-bit chain modelled here
                                    #      before (56/232 resp. 84/224).
                                    _ibc0 = _xl(inv_beta_compressibility.value)
                                    _f29p = _xmul53(
                                        _ibc0,
                                        _xl(ARR_026738f8_B.get(d)))
                                    _DAT_024e2ce0.value = _xs(_f29p)
                                    _DAT_024e2ce8.value = _xs(
                                        _xmul53(
                                            _ibc0,
                                            _xl(ARR_02677770_B.get(d))))
                                    _f30p = _xmul53(
                                        _ibc0,
                                        _xl(ARR_0267b5e8_B.get(d)))
                                    _DAT_024e2cf0.value = _xs(_f30p)
                                    _DAT_024e2cf8.value = _xs(
                                        _xmul53(
                                            _ibc0,
                                            _xl(ARR_0267f460_B.get(d))))
                                    _DAT_024e2d00.value = ARR_026832d8_B.get(d)
                                    _DAT_024e2d08.value = ARR_02687150_B.get(d)
                                    _DAT_024e2d10.value = ARR_0268afc8_B.get(d)
                                    _DAT_024e2d18.value = ARR_0268ee40_B.get(d)
                                    _DAT_024e2d20.value = ARR_02692cb8_B.get(d)
                                    _DAT_024e2d28.value = ARR_02696b30_B.get(d)
                                    _DAT_024e2d30.value = ARR_0269a9a8_B.get(d)
                                    _DAT_024e2d38.value = ARR_0269e820_B.get(d)
                                    _d1 = _xsub53(
                                        _xl(_DAT_024e2d00.value),
                                        _xl(_DAT_024e2d10.value))
                                    _sq1 = _xmul53(_d1, _d1)
                                    _d2 = _xsub53(_f29p, _f30p)
                                    _sq2 = _xmul53(_d2, _d2)
                                    _part = _xadd53(_sq2, _sq1)
                                    _d3 = _xsub53(
                                        _xl(_DAT_024e2d20.value),
                                        _xl(_DAT_024e2d30.value))
                                    _sq3 = _xmul53(_d3, _d3)
                                    _arg53 = _xadd53(_sq3, _part)
                                    _sqX = (
                                        _xsqrt53(_arg53)
                                        if _arg53.hi >= 0.0 else
                                        _xl(float('nan')))
                                    ARR_005f4268_B.set(local_78, _xs(_sqX))
                                    if -1 < local_80:
                                        ARR_005f4268_B.set(
                                            local_78 - 0x320,
                                            _xs(_xadd53(
                                                _sqX,
                                                _xl(ARR_005f4268_B.get(
                                                    local_78 - 8)))))
                                    DAT_024e2de8.value = local_3c
                                    DAT_024e2de0.value = 1
                                    local_84 = iVar15
                                    local_88 = 1
                                    if bVar3:
                                        # ---- 0x407779-0x407c15: inner
                                        # accumulation (panel_self_influence_f5).
                                        bVar28 = local_70 != local_40
                                        pdVar26 = 0      # into ARR_01dcb180
                                        local_8c = local_7c  # into 01dcb180
                                        local_90 = local_74  # into 01dcae60
                                        pdVar20 = local_7c   # into 01dcae60
                                        while True:  # 0x4077d5
                                            DAT_024e2de8.value = _i32(
                                                DAT_024e2de8.value + 1)
                                            k8 = DAT_024e2de8.value * 8
                                            _DAT_024e2d40.value = (
                                                _xs(_xmul(
                                                    _xl(inv_beta_compressibility.value),
                                                    _xl(ARR_026a2698_B.get(k8)))))
                                            _DAT_024e2d48.value = (
                                                ARR_026a6510_B.get(k8))
                                            _DAT_024e2d50.value = (
                                                ARR_026aa388_B.get(k8))
                                            panel_self_influence_f5()  # 0x40781f
                                            _f5_trace(1, DAT_024e2de8.value,
                                                      _i32(iVar15 - local_84),
                                                      _i32(local_70 - 1),
                                                      cVar21, bVar28,
                                                      local_80,
                                                      ARR_005f4268_B.get(0),
                                                      ARR_005f4268_B.get(
                                                          local_78 - 8))
                                            fVar29 = inv_beta_compressibility.value
                                            _ibc = _xl(fVar29)
                                            if bVar28:
                                                # 0x407841-0x40787d:
                                                # mA += RN(d58*ibc + cell);
                                                # mB/mC += cell (binary64,
                                                # VERIFY cycle-24: fpcw
                                                # 0x027F PC=53 at the store).
                                                _v = _mac_f64(
                                                    _DAT_024e2d58.value,
                                                    fVar29,
                                                    ARR_01dcb180_B.get(
                                                        local_8c))
                                                _ma_asm_trace(
                                                    "S84F",
                                                    0x1DCB180 + local_8c,
                                                    ARR_01dcb180_B.get(
                                                        local_8c),
                                                    _v,
                                                    {"d58": _DAT_024e2d58
                                                        .value,
                                                     "ibc": fVar29})
                                                ARR_01dcb180_B.set(
                                                    local_8c, _v)
                                                ARR_01dcb180_B.set(
                                                    local_8c + 0x13880,
                                                    _DAT_024e2d60.value
                                                    + ARR_01dcb180_B.get(
                                                        local_8c + 0x13880))
                                                ARR_01dcb180_B.set(
                                                    local_8c + 0x27100,
                                                    _DAT_024e2d68.value
                                                    + ARR_01dcb180_B.get(
                                                        local_8c + 0x27100))
                                            # 0x407889-0x4078ba (ae60 plane 1)
                                            _v = _mac_f64(
                                                _DAT_024e2d70.value,
                                                fVar29,
                                                ARR_01dcae60_B.get(pdVar20))
                                            _ma_asm_trace(
                                                "S898", 0x1DCAE60 + pdVar20,
                                                ARR_01dcae60_B.get(pdVar20),
                                                _v,
                                                {"d70": _DAT_024e2d70.value,
                                                 "ibc": fVar29})
                                            ARR_01dcae60_B.set(pdVar20, _v)
                                            ARR_01dcae60_B.set(
                                                pdVar20 + 0x13880,
                                                _DAT_024e2d78.value
                                                + ARR_01dcae60_B.get(
                                                    pdVar20 + 0x13880))
                                            ARR_01dcae60_B.set(
                                                pdVar20 + 0x27100,
                                                _DAT_024e2d80.value
                                                + ARR_01dcae60_B.get(
                                                    pdVar20 + 0x27100))
                                            # 0x4078c0-0x4078ea (ae60 plane 2;
                                            # db8/dc0/dc8 = acc_13/14/15)
                                            _v = _mac_f64(
                                                _DAT_024e2db8.value,
                                                fVar29,
                                                ARR_01dcae60_B.get(local_90))
                                            _ma_asm_trace(
                                                "S8C8", 0x1DCAE60 + local_90,
                                                ARR_01dcae60_B.get(local_90),
                                                _v,
                                                {"db8": _DAT_024e2db8.value,
                                                 "ibc": fVar29})
                                            ARR_01dcae60_B.set(local_90, _v)
                                            ARR_01dcae60_B.set(
                                                local_90 + 0x13880,
                                                _DAT_024e2dc0.value
                                                + ARR_01dcae60_B.get(
                                                    local_90 + 0x13880))
                                            ARR_01dcae60_B.set(
                                                local_90 + 0x27100,
                                                _DAT_024e2dc8.value
                                                + ARR_01dcae60_B.get(
                                                    local_90 + 0x27100))
                                            if local_80 != -1:
                                                # 0x4078f6-0x40797c: cVar21
                                                # select of d88/da0 sums.
                                                # VERIFY cycle-24: the
                                                # selects/sums and the
                                                # 0x40798d-0x407a14 store
                                                # arithmetic are binary64
                                                # (fpcw 0x027F PC=53 at the
                                                # store; 672/672 captured
                                                # addends replay f64-exact).
                                                _w0 = ARR_005f4268_B.get(0)
                                                if cVar21 == 1:
                                                    fVar32 = _DAT_024e2da0.value
                                                    dVar6 = _DAT_024e2da8.value
                                                    dVar7 = _DAT_024e2db0.value
                                                elif cVar21 == 2:
                                                    fVar32 = _DAT_024e2d88.value
                                                    dVar6 = _DAT_024e2d90.value
                                                    dVar7 = _DAT_024e2d98.value
                                                elif cVar21 == 3:
                                                    fVar32 = 0.0
                                                    dVar6 = 0.0
                                                    dVar7 = 0.0
                                                else:  # 0 (or default
                                                    # LAB_00407956)
                                                    fVar32 = (
                                                        _DAT_024e2d88.value
                                                        + _DAT_024e2da0.value)
                                                    dVar6 = (
                                                        _DAT_024e2d90.value
                                                        + _DAT_024e2da8.value)
                                                    dVar7 = (
                                                        _DAT_024e2d98.value
                                                        + _DAT_024e2db0.value)
                                                # 0x40798d-0x4079bd:
                                                # mA[pdVar26] += RN((sel*ibc)
                                                # *w0 + cell); mB/mC += RN(
                                                # selB*w0 + cell) (binary64,
                                                # VERIFY cycle-24).
                                                _newA = _mac_f64(
                                                    fVar32 * fVar29, _w0,
                                                    ARR_01dcb180_B.get(
                                                        pdVar26))
                                                if _trace.enabled(
                                                        "PANSYM_TRACE_C21"):
                                                    import json as _cj
                                                    with open(
                                                            _trace.path("PANSYM_TRACE_C21"),
                                                            "a") as _cf:
                                                        _cf.write(_cj.dumps({
                                                            "dst": (0x1DCB180
                                                                    + pdVar26)
                                                            & 0xFFFFFFFF,
                                                            "val": _newA,
                                                            "f32sel": cVar21,
                                                            "d88": _DAT_024e2d88.value,
                                                            "da0": _DAT_024e2da0.value,
                                                            "d90": _DAT_024e2d90.value,
                                                            "da8": _DAT_024e2da8.value,
                                                            "d98": _DAT_024e2d98.value,
                                                            "db0": _DAT_024e2db0.value,
                                                            "w4268": ARR_005f4268_B.get(0),
                                                            "ibc": _DAT_024e2d58.value,
                                                        }) + "\n")
                                                _ma_asm_old997 = (
                                                    ARR_01dcb180_B.get(
                                                        pdVar26))
                                                ARR_01dcb180_B.set(
                                                    pdVar26, _newA)
                                                _ma_asm_trace(
                                                    "S997",
                                                    0x1DCB180 + pdVar26,
                                                    _ma_asm_old997,
                                                    _newA,
                                                    {"f32sel": cVar21,
                                                     "sel": fVar32,
                                                     "d88": _DAT_024e2d88
                                                         .value,
                                                     "da0": _DAT_024e2da0
                                                         .value,
                                                     "ibc": fVar29,
                                                     "w0": ARR_005f4268_B
                                                         .get(0)})
                                                ARR_01dcb180_B.set(
                                                    pdVar26 + 0x13880,
                                                    _mac_f64(
                                                        dVar6, _w0,
                                                        ARR_01dcb180_B.get(
                                                            pdVar26
                                                            + 0x13880)))
                                                ARR_01dcb180_B.set(
                                                    pdVar26 + 0x27100,
                                                    _mac_f64(
                                                        dVar7, _w0,
                                                        ARR_01dcb180_B.get(
                                                            pdVar26
                                                            + 0x27100)))
                                                # 0x4079c3-0x407a14: ae60 sum
                                                # stores (binary64 sums and
                                                # store arithmetic, VERIFY
                                                # cycle-24).  The 0x407a20
                                                # second-select block consumes
                                                # the same RN53 sums (VERIFY
                                                # cycle-29: fpcw=0x027F at the
                                                # block's stores; it now
                                                # recomputes them as f64 at
                                                # its own select site).
                                                fVar32 = (
                                                    _DAT_024e2d88.value
                                                    + _DAT_024e2da0.value)
                                                in_ST2 = (
                                                    _DAT_024e2d90.value
                                                    + _DAT_024e2da8.value)
                                                in_ST3 = (
                                                    _DAT_024e2d98.value
                                                    + _DAT_024e2db0.value)
                                                _wp = ARR_005f4268_B.get(
                                                    local_78 - 8)
                                                _v = _mac_f64(
                                                    fVar32 * fVar29, _wp,
                                                    ARR_01dcae60_B.get(
                                                        pdVar20))
                                                _ma_asm_trace(
                                                    "S9F4",
                                                    0x1DCAE60 + pdVar20,
                                                    ARR_01dcae60_B.get(
                                                        pdVar20),
                                                    _v,
                                                    {"sel": fVar32,
                                                     "d88": _DAT_024e2d88
                                                         .value,
                                                     "da0": _DAT_024e2da0
                                                         .value,
                                                     "ibc": fVar29,
                                                     "wp": ARR_005f4268_B
                                                         .get(local_78 - 8)})
                                                ARR_01dcae60_B.set(
                                                    pdVar20, _v)
                                                ARR_01dcae60_B.set(
                                                    pdVar20 + 0x13880,
                                                    _mac_f64(
                                                        in_ST2, _wp,
                                                        ARR_01dcae60_B.get(
                                                            pdVar20
                                                            + 0x13880)))
                                                ARR_01dcae60_B.set(
                                                    pdVar20 + 0x27100,
                                                    _mac_f64(
                                                        in_ST3, _wp,
                                                        ARR_01dcae60_B.get(
                                                            pdVar20
                                                            + 0x27100)))
                                                if local_80 != 0:
                                                    # 0x407a20-0x407a88:
                                                    # second cVar21 select.
                                                    # VERIFY cycle-29
                                                    # (precision, MEASURED):
                                                    # the whole second-select
                                                    # accumulation block
                                                    # (0x407a9d-0x407bd7) runs
                                                    # at PC=53 (fpcw=0x027F
                                                    # captured at the
                                                    # 0x407ae5 plane-B fstp,
                                                    # validation/debug/
                                                    # r1c16_watch_20261126/):
                                                    # the select sums are the
                                                    # RN53 f64 sums (same
                                                    # values the 0x4079c3-
                                                    # 0x407a14 block computed;
                                                    # captured st6 selB is a
                                                    # 53-bit value), fVar29 is
                                                    # RN53(ibc*sel), and every
                                                    # store replays as
                                                    # RN53(RN53(sel*w)+cell)
                                                    # (first divergent store
                                                    # of cell 0x1ddeda0: 53-bit
                                                    # replay == native
                                                    # 0xbf6a5adec15353f2,
                                                    # 80-bit replay == the
                                                    # pre-fix port value
                                                    # 0xbf6a5adec15353f1).
                                                    # Do NOT reintroduce
                                                    # 80-bit staging here
                                                    # without new contrary
                                                    # binary64-capture
                                                    # evidence.
                                                    if cVar21 == 1:
                                                        in_ST6 = _xl(_DAT_024e2db0.value)
                                                        in_ST4 = _xl(_DAT_024e2da0.value)
                                                        in_ST5 = _xl(_DAT_024e2da8.value)
                                                    elif cVar21 == 2:
                                                        in_ST6 = _xl(_DAT_024e2d98.value)
                                                        in_ST4 = _xl(_DAT_024e2d88.value)
                                                        in_ST5 = _xl(_DAT_024e2d90.value)
                                                    elif cVar21 == 3:
                                                        in_ST6 = _xl(0.0)
                                                        in_ST4 = _xl(0.0)
                                                        in_ST5 = _xl(0.0)
                                                    else:  # 0 / LAB_00407a80
                                                        in_ST6 = _xl(
                                                            _DAT_024e2d98.value
                                                            + _DAT_024e2db0.value)
                                                        in_ST4 = _xl(
                                                            _DAT_024e2d88.value
                                                            + _DAT_024e2da0.value)
                                                        in_ST5 = _xl(
                                                            _DAT_024e2d90.value
                                                            + _DAT_024e2da8.value)
                                                    if 0 < local_80:
                                                        # 0x407a9d-0x407aac:
                                                        # fVar29 = RN53(ibc *
                                                        # in_ST4), carried
                                                        # across the column
                                                        # loop (native keeps
                                                        # it in ST0).
                                                        fVar29 = _xmul53(_ibc,
                                                                         in_ST4)
                                                        pdVar12 = _i32(
                                                            local_88 * 8)
                                                        pdVar11 = local_80
                                                        pdVar16 = 0  # 005f3f50
                                                        pdVar19 = 0  # 005f3f50
                                                        if 3 < local_80:
                                                            while True:
                                                                pdVar11 = _i32(pdVar11 - 4)
                                                                pdVar16 = _i32(pdVar19 + 0x20)
                                                                pdVar2 = _i32(pdVar12 + 0xc80)
                                                                ARR_01dcb498_B.set(
                                                                    pdVar12,
                                                                    _xs(_xadd53(_xmul53(fVar29, _xl(ARR_005f3f50_B.get(pdVar19))), _xl(ARR_01dcb498_B.get(pdVar12)))))
                                                                ARR_01dcb498_B.set(
                                                                    pdVar12 + 0x13880,
                                                                    _xs(_xadd53(_xmul53(in_ST5, _xl(ARR_005f3f50_B.get(pdVar19))), _xl(ARR_01dcb498_B.get(pdVar12 + 0x13880)))))
                                                                ARR_01dcb498_B.set(
                                                                    pdVar12 + 0x27100,
                                                                    _xs(_xadd53(_xmul53(in_ST6, _xl(ARR_005f3f50_B.get(pdVar19))), _xl(ARR_01dcb498_B.get(pdVar12 + 0x27100)))))
                                                                ARR_01dcb498_B.set(
                                                                    pdVar12 + 0x320,
                                                                    _xs(_xadd53(_xmul53(fVar29, _xl(ARR_005f3f50_B.get(pdVar19 + 8))), _xl(ARR_01dcb498_B.get(pdVar12 + 0x320)))))
                                                                ARR_01dcb498_B.set(
                                                                    pdVar12 + 0x13ba0,
                                                                    _xs(_xadd53(_xmul53(in_ST5, _xl(ARR_005f3f50_B.get(pdVar19 + 8))), _xl(ARR_01dcb498_B.get(pdVar12 + 0x13ba0)))))
                                                                ARR_01dcb498_B.set(
                                                                    pdVar12 + 0x27420,
                                                                    _xs(_xadd53(_xmul53(in_ST6, _xl(ARR_005f3f50_B.get(pdVar19 + 8))), _xl(ARR_01dcb498_B.get(pdVar12 + 0x27420)))))
                                                                ARR_01dcb498_B.set(
                                                                    pdVar12 + 0x640,
                                                                    _xs(_xadd53(_xmul53(fVar29, _xl(ARR_005f3f50_B.get(pdVar19 + 0x10))), _xl(ARR_01dcb498_B.get(pdVar12 + 0x640)))))
                                                                ARR_01dcb498_B.set(
                                                                    pdVar12 + 0x13ec0,
                                                                    _xs(_xadd53(_xmul53(in_ST5, _xl(ARR_005f3f50_B.get(pdVar19 + 0x10))), _xl(ARR_01dcb498_B.get(pdVar12 + 0x13ec0)))))
                                                                ARR_01dcb498_B.set(
                                                                    pdVar12 + 0x27740,
                                                                    _xs(_xadd53(_xmul53(in_ST6, _xl(ARR_005f3f50_B.get(pdVar19 + 0x10))), _xl(ARR_01dcb498_B.get(pdVar12 + 0x27740)))))
                                                                ARR_01dcb498_B.set(
                                                                    pdVar12 + 0x960,
                                                                    _xs(_xadd53(_xmul53(fVar29, _xl(ARR_005f3f50_B.get(pdVar19 + 0x18))), _xl(ARR_01dcb498_B.get(pdVar12 + 0x960)))))
                                                                ARR_01dcb498_B.set(
                                                                    pdVar12 + 0x141e0,
                                                                    _xs(_xadd53(_xmul53(in_ST5, _xl(ARR_005f3f50_B.get(pdVar19 + 0x18))), _xl(ARR_01dcb498_B.get(pdVar12 + 0x141e0)))))
                                                                ARR_01dcb498_B.set(
                                                                    pdVar12 + 0x27a60,
                                                                    _xs(_xadd53(_xmul53(in_ST6, _xl(ARR_005f3f50_B.get(pdVar19 + 0x18))), _xl(ARR_01dcb498_B.get(pdVar12 + 0x27a60)))))
                                                                pdVar19 = pdVar16
                                                                pdVar12 = pdVar2
                                                                if not (3 < pdVar11):
                                                                    break
                                                            if pdVar11 < 1:
                                                                pass  # 0x407bdb
                                                            else:
                                                                while True:
                                                                    pdVar11 = _i32(pdVar11 - 1)
                                                                    ARR_01dcb498_B.set(
                                                                        pdVar12,
                                                                        _xs(_xadd53(_xmul53(fVar29, _xl(ARR_005f3f50_B.get(pdVar16))), _xl(ARR_01dcb498_B.get(pdVar12)))))
                                                                    ARR_01dcb498_B.set(
                                                                        pdVar12 + 0x13880,
                                                                        _xs(_xadd53(_xmul53(in_ST5, _xl(ARR_005f3f50_B.get(pdVar16))), _xl(ARR_01dcb498_B.get(pdVar12 + 0x13880)))))
                                                                    ARR_01dcb498_B.set(
                                                                        pdVar12 + 0x27100,
                                                                        _xs(_xadd53(_xmul53(in_ST6, _xl(ARR_005f3f50_B.get(pdVar16))), _xl(ARR_01dcb498_B.get(pdVar12 + 0x27100)))))
                                                                    pdVar16 = _i32(pdVar16 + 8)
                                                                    pdVar12 = _i32(pdVar12 + 0x320)
                                                                    if not (0 < pdVar11):
                                                                        break
                                                        else:
                                                            while True:
                                                                pdVar11 = _i32(pdVar11 - 1)
                                                                ARR_01dcb498_B.set(
                                                                    pdVar12,
                                                                    _xs(_xadd53(_xmul53(fVar29, _xl(ARR_005f3f50_B.get(pdVar16))), _xl(ARR_01dcb498_B.get(pdVar12)))))
                                                                ARR_01dcb498_B.set(
                                                                    pdVar12 + 0x13880,
                                                                    _xs(_xadd53(_xmul53(in_ST5, _xl(ARR_005f3f50_B.get(pdVar16))), _xl(ARR_01dcb498_B.get(pdVar12 + 0x13880)))))
                                                                ARR_01dcb498_B.set(
                                                                    pdVar12 + 0x27100,
                                                                    _xs(_xadd53(_xmul53(in_ST6, _xl(ARR_005f3f50_B.get(pdVar16))), _xl(ARR_01dcb498_B.get(pdVar12 + 0x27100)))))
                                                                pdVar16 = _i32(pdVar16 + 8)
                                                                pdVar12 = _i32(pdVar12 + 0x320)
                                                                if not (0 < pdVar11):
                                                                    break
                                            # LAB_00407bdb: loop tail.
                                            local_88 = _i32(local_88 + 1)
                                            local_8c = _i32(local_8c + 8)
                                            local_90 = _i32(local_90 + 8)
                                            pdVar26 = _i32(pdVar26 + 8)
                                            pdVar20 = _i32(pdVar20 + 8)
                                            local_84 = _i32(local_84 - 1)
                                            if not (0 < local_84):
                                                break
                                    # 0x407bdb: column loop tail.
                                    local_70 = _i32(local_70 + 1)
                                    local_74 = _i32(local_74 + 800)
                                    local_78 = _i32(local_78 + 8)
                                    local_7c = _i32(local_7c + 0x320)
                                    local_80 = _i32(local_80 + 1)
                                    local_6c = _i32(local_6c - 1)
                                    if not (0 < local_6c):
                                        break
                            # 0x407c59: two-iteration loop tail.
                            local_60 = _i32(local_60 + 1)
                            local_5c = _i32(local_5c - 1)
                            if not (0 < local_5c):
                                break
                        # ---- 0x407c6f-0x407f0b: if (ARR_026080c0[0] != 0 &&
                        #      bVar3): extra pass consuming the float32 arrays
                        #      filled in stage 1 and the d88..da0 doubles.
                        #      NOTE: the column count is iVar14 (asm reads
                        #      [EBP-0x3c]); the pseudocode's "local_6c =
                        #      local_40" is a decompiler artifact -- the
                        #      effective bounds differ for odd iVar14.
                        if ARR_026080c0.get(0) != 0 and bVar3:
                            if _trace.enabled("PANSYM_TRACE_GEO"):
                                with open(_trace.path("PANSYM_TRACE_GEO"),
                                          "a") as _gf:
                                    _gf.write(
                                        "geo1-enter flag=%r bVar3=%r bVar4=%r\n"
                                        % (ARR_026080c0.get(0), bVar3,
                                           bVar4))
                            DAT_024e2de8.value = local_3c
                            local_54 = local_40
                            local_48 = iVar15
                            local_60 = 8
                            local_5c = _i32(local_3c << 2)
                            while True:  # 0x407ca8, local_48 rows
                                DAT_024e2de8.value = _i32(
                                    DAT_024e2de8.value + 1)
                                local_5c = _i32(local_5c + 4)  # 0x407cb2
                                local_68 = 2
                                DAT_024e2dec.value = iVar10
                                while True:  # 0x407cce, 2 passes
                                    local_6c = iVar14
                                    if _trace.enabled("PANSYM_TRACE_GEO"):
                                        with open(_trace.path("PANSYM_TRACE_GEO"),
                                                  "a") as _gf:
                                            _gf.write(
                                                "geo1-pass local_6c=%r "
                                                "e2e04=%r flag5a0=%r\n"
                                                % (local_6c,
                                                   ARR_024e2e04.get(
                                                       local_38 >> 2),
                                                   ARR_024e2e04.get(
                                                       (local_38 >> 2)
                                                       + 0x5A0)))
                                    local_70 = 1
                                    if bVar4:
                                        local_7c = 0       # ARR_005f4268
                                        pdVar20 = local_60   # ARR_01dcb178
                                        # ARR_01dc6fdc / ARR_026738f8 pointers;
                                        # both advanced before use, so asm
                                        # offsets +0x1f3c/+0x7cf0/... equal the
                                        # pseudocode's +8000/[3999] forms.
                                        local_78i = _i32(
                                            DAT_024e2dec.value * 4)
                                        local_74d = _i32(
                                            DAT_024e2dec.value * 8)
                                        while True:  # 0x407d18, local_6c cols
                                            DAT_024e2dec.value = _i32(
                                                DAT_024e2dec.value + 1)
                                            local_74d = _i32(local_74d + 8)
                                            local_78i = _i32(local_78i + 4)
                                            # VERIFY iteration-19 FIX: the
                                            # native gate reads dword ptr
                                            # [EBP-0x34]+0x1680 (capstone
                                            # 0x407d3c), i.e. ARR_024e2e04
                                            # ELEMENT 0x5A0 (group-walk base
                                            # [EBP-0x34] = 0x24e2e04+g*4);
                                            # the translation had reused the
                                            # v-gate displacement 0x5a0 bytes
                                            # (element 0x168), reading the
                                            # wrong flag and skipping the
                                            # whole geometric body.
                                            if (ARR_024e2e04.get(
                                                    (local_38 >> 2) + 0x5A0) == 0):
                                                # ---- 0x407d49-0x407dfd
                                                # (capstone): f29p/f30p RN80
                                                # products (0x407d49-0x407d67),
                                                # FSQRT argument sq3+(sq2+sq1)
                                                # RN80 (stack trace 0x407da5-
                                                # 0x407ddd, same layout as the
                                                # k-loop: st0=f29p, st1=f30p,
                                                # st2=d00, st3=d10, st4=d20,
                                                # st5=d30 -- the `fst st(n)`
                                                # during-push index shift
                                                # accounted), fst [edi] +
                                                # cumulative RN80 add.
                                                # VERIFY iteration-33 x87 conv.
                                                # VERIFY cycle-26 (precision,
                                                # MEASURED): this staging runs
                                                # at fpcw=0x027F (PC=53),
                                                # captured at the 0x407def
                                                # fst for the r28c37 edge
                                                # (validation/debug/
                                                # se9b_s_20261126/); the
                                                # native d2 diff, the CRT
                                                # sqrt result and the
                                                # cumulative store all replay
                                                # BIT-EXACTLY as strict
                                                # binary64 (x53 family), NOT
                                                # as the 80-bit chain
                                                # modelled here before (the
                                                # r28c37 S defect: port
                                                # 0.012638011245880185 vs
                                                # native 0.012638011245880262,
                                                # 44 ULP via the S*dy/S*dz
                                                # plane-B/C addends).
                                                _ibc0 = _xl(
                                                    inv_beta_compressibility.value)
                                                _f29p = _xmul53(
                                                    _ibc0,
                                                    _xl(ARR_026738f8_B.get(
                                                        local_74d)))
                                                _DAT_024e2ce0.value = _xs(_f29p)
                                                _f30p = _xmul53(
                                                    _ibc0,
                                                    _xl(ARR_026738f8_B.get(
                                                        local_74d + 0x7cf0)))
                                                _DAT_024e2cf0.value = _xs(_f30p)
                                                _DAT_024e2d00.value = (
                                                    ARR_026738f8_B.get(
                                                        local_74d + 0xf9e0))
                                                _DAT_024e2d10.value = (
                                                    ARR_026738f8_B.get(
                                                        local_74d + 0x176d0))
                                                _DAT_024e2d20.value = (
                                                    ARR_026738f8_B.get(
                                                        local_74d + 0x1f3c0))
                                                _DAT_024e2d30.value = (
                                                    ARR_026738f8_B.get(
                                                        local_74d + 0x270b0))
                                                _d1 = _xsub53(
                                                    _xl(_DAT_024e2d00.value),
                                                    _xl(_DAT_024e2d10.value))
                                                _sq1 = _xmul53(_d1, _d1)
                                                _d2 = _xsub53(_f29p, _f30p)
                                                _sq2 = _xmul53(_d2, _d2)
                                                _part = _xadd53(_sq2, _sq1)
                                                _d3 = _xsub53(
                                                    _xl(_DAT_024e2d20.value),
                                                    _xl(_DAT_024e2d30.value))
                                                _sq3 = _xmul53(_d3, _d3)
                                                _arg53 = _xadd53(_sq3, _part)
                                                _sqX = (
                                                    _xsqrt53(_arg53)
                                                    if _arg53.hi >= 0.0 else
                                                    _xl(float('nan')))
                                                ARR_005f4268_B.set(
                                                    local_7c, _xs(_sqX))
                                                # native ST0 holds the PC=53
                                                # (f64-clean) sqrt; the
                                                # increments consume it
                                                # directly unless the
                                                # cumulative store ran (then
                                                # the f64 cell reload at
                                                # 0x407e0c replaces ST0).
                                                fVar29 = _sqX
                                                if 1 < local_70:
                                                    ARR_005f4268_B.set(
                                                        local_7c - 0x320,
                                                        _xs(_xadd53(
                                                            _sqX,
                                                            _xl(ARR_005f4268_B.get(
                                                                local_7c - 8)))))
                                                    fVar29 = _xl(
                                                        ARR_005f4268_B.get(
                                                            local_7c - 0x320))
                                                # cycle-26 probe (env-gated,
                                                # inert unless
                                                # PANSYM_TRACE_SE9B_S names an
                                                # output path and
                                                # PANSYM_TRACE_MA_ASM_CELLS
                                                # holds the plane-0 store
                                                # address): dump the full
                                                # sqrt-staging state for the
                                                # iteration whose plane-0
                                                # store hits the pinned cell.
                                                if (_trace.enabled(
                                                        "PANSYM_TRACE_SE9B_S")
                                                        and (0x1DCB178
                                                             + pdVar20)
                                                        in _MA_ASM_CELLS):
                                                    import json as _sj
                                                    with open(_trace.path("PANSYM_TRACE_SE9B_S"),
                                                            "a") as _sf:
                                                        _sf.write(_sj.dumps({
                                                            "dst": 0x1DCB178
                                                                + pdVar20,
                                                            "local_7c":
                                                                local_7c,
                                                            "local_74d":
                                                                local_74d,
                                                            "local_70":
                                                                local_70,
                                                            "cell_addr":
                                                                (0x5F4268
                                                                 + local_7c)
                                                                & 0xFFFFFFFF,
                                                            "src": [
                                                                ARR_026738f8_B
                                                                .get(local_74d
                                                                     + _o)
                                                                for _o in (
                                                                    0, 0x7CF0,
                                                                    0xF9E0,
                                                                    0x176D0,
                                                                    0x1F3C0,
                                                                    0x270B0)],
                                                            "ce0": _ma_asm_f(
                                                                _f29p),
                                                            "cf0": _ma_asm_f(
                                                                _f30p),
                                                            "d1": _ma_asm_f(
                                                                _d1),
                                                            "d2": _ma_asm_f(
                                                                _d2),
                                                            "d3": _ma_asm_f(
                                                                _d3),
                                                            "sqX": _ma_asm_f(
                                                                _sqX),
                                                            "prev_cum":
                                                                ARR_005f4268_B
                                                                .get(
                                                                    local_7c
                                                                    - 8),
                                                            "cum":
                                                                ARR_005f4268_B
                                                                .get(
                                                                    local_7c
                                                                    - 0x320),
                                                            "S": _ma_asm_f(
                                                                fVar29),
                                                        }) + "\n")
                                                # 0x407e1a/0x407e20: asm offsets
                                                # +0x1f3c / +0 (post-increment
                                                # pointer) == pseudo +8000/+4.
                                                # VERIFY iteration-19 FIX:
                                                # native reads DWORDS at BYTE
                                                # offsets ([EBP-0x74]+0x1f3c /
                                                # [EBP-0x74]); local_78i is a
                                                # BYTE offset, so the
                                                # element-indexed _SI32Arr.get
                                                # needs >>2 (the missing shift
                                                # read float bits as indices,
                                                # zeroing every geometric
                                                # increment).
                                                iVar14w = _i32(
                                                    ARR_01dc6fdc.get(
                                                        (local_78i + 0x1f3c)
                                                        >> 2)
                                                    * 0x1f3c)
                                                iVar25w = _i32(
                                                    ARR_01dc6fdc.get(
                                                        local_78i >> 2)
                                                    * 0x1f3c)
                                                # asm float bases 0x1e03ea0/
                                                # 0x1f28bc8/0x204d8f0 with the
                                                # row-top +4 on local_5c equal
                                                # the pseudo bases ..a4/..cc/..f4.
                                                # 0x407e5b-0x407eb9
                                                # (capstone): f32 loads
                                                # (fld dword, exact f32->80);
                                                # VERIFY cycle-24: the diffs
                                                # and the increments are
                                                # binary64 (fpcw 0x027F
                                                # PC=53; 32/32 captured
                                                # addends replay f64-exact):
                                                # (S*d1)*ibc + cell,
                                                # (S*d2/3) + cell.
                                                fVar32 = (
                                                    ARR_01e03ea0_B.get(
                                                        local_5c + iVar25w)
                                                    - ARR_01e03ea0_B.get(
                                                        local_5c + iVar14w))
                                                in_ST2 = (
                                                    ARR_01f28bc8_B.get(
                                                        local_5c + iVar25w)
                                                    - ARR_01f28bc8_B.get(
                                                        local_5c + iVar14w))
                                                in_ST3 = (
                                                    ARR_0204d8f0_B.get(
                                                        local_5c + iVar25w)
                                                    - ARR_0204d8f0_B.get(
                                                        local_5c + iVar14w))
                                                _Sf = _ma_asm_f(fVar29)
                                                _v = _mac_f64(
                                                    _Sf * fVar32,
                                                    inv_beta_compressibility
                                                    .value,
                                                    ARR_01dcb178_B.get(
                                                        pdVar20))
                                                _ma_asm_trace(
                                                    "SE9B",
                                                    0x1DCB178 + pdVar20,
                                                    ARR_01dcb178_B.get(
                                                        pdVar20),
                                                    _v,
                                                    {"S": fVar29,
                                                     "dx": fVar32,
                                                     "dy": in_ST2,
                                                     "dz": in_ST3,
                                                     "ibc":
                                                         inv_beta_compressibility
                                                         .value})
                                                ARR_01dcb178_B.set(
                                                    pdVar20, _v)
                                                if (_trace.enabled("PANSYM_TRACE_GEO")
                                                        and pdVar20 in (0x5788, 0x57A8)):
                                                    with open(_trace.path("PANSYM_TRACE_GEO"),
                                                              "a") as _gf:
                                                        _gf.write(
                                                            "geo1-mB2800 "
                                                            "f29=%r s2=%r "
                                                            "l5c=%r i14w=%r "
                                                            "i25w=%r a=%r b=%r "
                                                            "inc=%r col=%r "
                                                            "dec=%r rowleft=%r "
                                                            "l7c=%r wcur=%r "
                                                            "wprev=%r wprow=%r\n"
                                                            % (_ma_asm_f(fVar29),
                                                               _ma_asm_f(in_ST2),
                                                               local_5c,
                                                               iVar14w,
                                                               iVar25w,
                                                               ARR_01f28bc8_B.get(
                                                                   local_5c
                                                                   + iVar25w),
                                                               ARR_01f28bc8_B.get(
                                                                   local_5c
                                                                   + iVar14w),
                                                               (_ma_asm_f(
                                                                   fVar29)
                                                                * fVar32)
                                                               * inv_beta_compressibility.value,
                                                               local_70,
                                                               DAT_024e2dec.value,
                                                               local_48,
                                                               local_7c,
                                                               ARR_005f4268_B.get(
                                                                   local_7c),
                                                               ARR_005f4268_B.get(
                                                                   local_7c - 8),
                                                               ARR_005f4268_B.get(
                                                                   local_7c
                                                                   - 0x320)))
                                                ARR_01dcb178_B.set(
                                                    pdVar20 + 0x13880,
                                                    _mac_f64(
                                                        _Sf, in_ST2,
                                                        ARR_01dcb178_B.get(
                                                            pdVar20 + 0x13880)))
                                                ARR_01dcb178_B.set(
                                                    pdVar20 + 0x27100,
                                                    _mac_f64(
                                                        _Sf, in_ST3,
                                                        ARR_01dcb178_B.get(
                                                            pdVar20 + 0x27100)))
                                            local_70 = _i32(local_70 + 1)
                                            local_7c = _i32(local_7c + 8)
                                            pdVar20 = _i32(pdVar20 + 0x320)
                                            local_6c = _i32(local_6c - 1)
                                            # VERIFY iteration-22 FIX: no
                                            # native counterpart increments
                                            # local_78i / local_74d at the
                                            # column-loop tail (capstone
                                            # 0x407ebf-0x407ede increments
                                            # only [EBP-0x6c], [EBP-0x78],
                                            # [EBP-0x68] and ESI); the
                                            # translation advanced the dword
                                            # table pointer and the geometry
                                            # pointer TWICE per column (the
                                            # head increments at 0x407d21/
                                            # 0x407d2b/0x407d31 already
                                            # cover them), shifting every
                                            # computed segment length by one
                                            # column (port w4268[c] held
                                            # native w4268[c-1]: 0.0094685
                                            # vs 0.0031695 at slot 224).
                                            if not (0 < local_6c):
                                                break
                                    local_68 = _i32(local_68 - 1)
                                    if not (0 < local_68):
                                        break
                                local_60 = _i32(local_60 + 8)
                                local_48 = _i32(local_48 - 1)
                                if not (0 < local_48):
                                    break
                        # ---- 0x407f0b-0x407ff1: if (*local_34 == 0)
                        #      goto 0x4087ec (skip the second accumulation).
                        if ARR_01e05b04.get(local_34) != 0:
                            # 0x407f1a: if (bVar3) zero ARR_005f3778 rows.
                            if bVar3:
                                iVar14z = local_20
                                puVar18 = 0    # into ARR_005f3778
                                puVar23 = 0    # into ARR_005f3778
                                if 3 < iVar14z:
                                    while True:
                                        iVar14z = _i32(iVar14z - 4)
                                        ARR_005f3778_B.set(puVar23, 0.0)
                                        puVar18 = _i32(puVar23 + 0x20)
                                        ARR_005f3778_B.set(puVar18 - 0xfc0, 0.0)
                                        ARR_005f3778_B.set(puVar18 - 0x7f0, 0.0)
                                        ARR_005f3778_B.set(puVar18 - 0x18, 0.0)
                                        ARR_005f3778_B.set(puVar18 - 0xfb8, 0.0)
                                        ARR_005f3778_B.set(puVar18 - 0x7e8, 0.0)
                                        ARR_005f3778_B.set(puVar18 - 0x10, 0.0)
                                        ARR_005f3778_B.set(puVar18 - 0xfb0, 0.0)
                                        ARR_005f3778_B.set(puVar18 - 0x7e0, 0.0)
                                        ARR_005f3778_B.set(puVar18 - 8, 0.0)
                                        ARR_005f3778_B.set(puVar18 - 0xfa8, 0.0)
                                        ARR_005f3778_B.set(puVar18 - 0x7d8, 0.0)
                                        puVar23 = puVar18
                                        if not (3 < iVar14z):
                                            break
                                    if iVar14z < 1:
                                        pass  # goto LAB_00407ff1
                                    else:
                                        while True:
                                            iVar14z = _i32(iVar14z - 1)
                                            ARR_005f3778_B.set(puVar18, 0.0)
                                            puVar18 = _i32(puVar18 + 8)
                                            ARR_005f3778_B.set(puVar18 - 0xfa8, 0.0)
                                            ARR_005f3778_B.set(puVar18 - 0x7d8, 0.0)
                                            if not (0 < iVar14z):
                                                break
                                else:
                                    while True:
                                        iVar14z = _i32(iVar14z - 1)
                                        ARR_005f3778_B.set(puVar18, 0.0)
                                        puVar18 = _i32(puVar18 + 8)
                                        ARR_005f3778_B.set(puVar18 - 0xfa8, 0.0)
                                        ARR_005f3778_B.set(puVar18 - 0x7d8, 0.0)
                                        if not (0 < iVar14z):
                                            break
                            # ---- LAB_00407ff1 (0x407ff1-0x408539): second
                            # accumulation over ARR_01dc3c18.  [-0x50] holds
                            # the column count: iVar14 if the 0x407c6f block
                            # ran, else the ROUND value (local_40).  The
                            # pseudocode renders this as "local_54 = local_40"
                            # throughout; UNRESOLVED: assembly shows [-0x50]
                            # is overwritten with iVar14 at 0x407c8f, and
                            # 0x408027 reads it back -- assembly trusted.
                            w_m50 = iVar14 if (ARR_026080c0.get(0) != 0
                                               and bVar3) else local_40
                            iVar14b = DAT_024e2dec.value   # 0x407ff4 save
                            iVar10 = _i32(local_28 - 1)
                            DAT_024e2dec.value = -1
                            local_60 = 2
                            local_68 = 0
                            local_5c = iVar10
                            while True:  # 0x408024, do-while local_60
                                DAT_024e2de4.value = local_68
                                local_6c = w_m50
                                local_70 = 1
                                if 0 < w_m50:
                                    local_74 = 0       # into ARR_005f4268
                                    local_78 = 0x320   # byte add 01dcb180
                                    local_7c = -1
                                    local_80 = _i32(local_5c * 8)  # 01dc3c18
                                    while True:  # 0x408069, local_6c columns
                                        local_5c = _i32(local_5c + 1)
                                        local_80 = _i32(local_80 + 8)
                                        d = local_80
                                        # ---- 0x40807c-0x40817a (capstone):
                                        #      mirrors region 1: f29p/f30p
                                        #      RN80 products, FSQRT argument
                                        #      sq3+(sq2+sq1) in RN80 (stack
                                        #      trace 0x408129-0x408155),
                                        #      plain-cell stagings f64.
                                        #      VERIFY iteration-33 x87 conv.
                                        _ibc0 = _xl(inv_beta_compressibility.value)
                                        _f29p = _xmul(_ibc0,
                                                      _xl(ARR_01dc3c18_B.get(d)))
                                        _DAT_024e2ce0.value = _xs(_f29p)
                                        _DAT_024e2ce8.value = _xs(
                                            _xmul(_ibc0,
                                                  _xl(ARR_01dc3c18_B.get(
                                                      d + 0x320))))
                                        _f30p = _xmul(_ibc0,
                                                      _xl(ARR_01dc3c18_B.get(
                                                          d + 0x640)))
                                        _DAT_024e2cf0.value = _xs(_f30p)
                                        _DAT_024e2cf8.value = _xs(
                                            _xmul(_ibc0,
                                                  _xl(ARR_01dc3c18_B.get(
                                                      d + 0x960))))
                                        _DAT_024e2d00.value = ARR_01dc3c18_B.get(
                                            d + 0xc80)
                                        _DAT_024e2d08.value = ARR_01dc3c18_B.get(
                                            d + 0xfa0)
                                        _DAT_024e2d10.value = ARR_01dc3c18_B.get(
                                            d + 0x12c0)
                                        _DAT_024e2d18.value = ARR_01dc3c18_B.get(
                                            d + 0x15e0)
                                        _DAT_024e2d20.value = ARR_01dc3c18_B.get(
                                            d + 0x1900)
                                        _DAT_024e2d28.value = ARR_01dc3c18_B.get(
                                            d + 0x1c20)
                                        _DAT_024e2d30.value = ARR_01dc3c18_B.get(
                                            d + 0x1f40)
                                        _DAT_024e2d38.value = ARR_01dc3c18_B.get(
                                            d + 0x2260)
                                        _d1 = _xsub(_xl(_DAT_024e2d00.value),
                                                    _xl(_DAT_024e2d10.value))
                                        _sq1 = _xmul(_d1, _d1)
                                        _d2 = _xsub(_f29p, _f30p)
                                        _sq2 = _xmul(_d2, _d2)
                                        _part = _xadd(_sq2, _sq1)
                                        _d3 = _xsub(_xl(_DAT_024e2d20.value),
                                                    _xl(_DAT_024e2d30.value))
                                        _sq3 = _xmul(_d3, _d3)
                                        _sqX = _xsqrt(_xadd(_sq3, _part))
                                        ARR_005f4268_B.set(local_74, _xs(_sqX))
                                        if -1 < local_7c:
                                            ARR_005f4268_B.set(
                                                local_74 - 0x320,
                                                _xs(_xadd(
                                                    _sqX,
                                                    _xl(ARR_005f4268_B.get(
                                                        local_74 - 8)))))
                                        DAT_024e2de8.value = local_3c
                                        DAT_024e2de0.value = 1
                                        local_84 = iVar15
                                        local_88 = 1
                                        if bVar3:
                                            # 0x4081ad-0x4084d6: accumulation
                                            # (panel_self_influence_f5); no cVar21 select
                                            # here -- the d88/da0 sums are
                                            # used unconditionally.
                                            pdVar26 = 0      # into 01dcb180
                                            local_8c = local_78
                                            pdVar20 = local_78  # into 01dcae60
                                            while True:  # 0x4081fc
                                                DAT_024e2de8.value = _i32(
                                                    DAT_024e2de8.value + 1)
                                                k8 = DAT_024e2de8.value * 8
                                                _DAT_024e2d40.value = (
                                                    _xs(_xmul(
                                                        _xl(inv_beta_compressibility.value),
                                                        _xl(ARR_026a2698_B.get(k8)))))
                                                _DAT_024e2d48.value = (
                                                    ARR_026a6510_B.get(k8))
                                                _DAT_024e2d50.value = (
                                                    ARR_026aa388_B.get(k8))
                                                panel_self_influence_f5()  # 0x408246
                                                _f5_trace(2, DAT_024e2de8.value,
                                                          _i32(iVar15 - local_84),
                                                          _i32(local_70 - 1),
                                                          None, None,
                                                          local_7c,
                                                          ARR_005f4268_B.get(0),
                                                          ARR_005f4268_B.get(
                                                              local_74 - 8))
                                                # 0x40824b-0x408286: RN80
                                                # sums (x87 stack, X-carried).
                                                # VERIFY iteration-33 x87 conv.
                                                fVar29 = _xadd(
                                                    _xl(_DAT_024e2d88.value),
                                                    _xl(_DAT_024e2da0.value))
                                                fVar32 = _xadd(
                                                    _xl(_DAT_024e2d90.value),
                                                    _xl(_DAT_024e2da8.value))
                                                in_ST2 = _xadd(
                                                    _xl(_DAT_024e2d98.value),
                                                    _xl(_DAT_024e2db0.value))
                                                _ibc = _xl(
                                                    inv_beta_compressibility.value)
                                                if local_70 != w_m50:
                                                    # 0x40828a-0x4082d0:
                                                    # d58*80 ibc +80 cell;
                                                    # d60/d68 +80 cell.
                                                    ARR_01dcb180_B.set(
                                                        local_8c,
                                                        _xs(_xadd(
                                                            _xmul(
                                                                _xl(_DAT_024e2d58
                                                                    .value),
                                                                _ibc),
                                                            _xl(ARR_01dcb180_B.get(
                                                                local_8c)))))
                                                    ARR_01dcb180_B.set(
                                                        local_8c + 0x13880,
                                                        _xs(_xadd(
                                                            _xl(_DAT_024e2d60
                                                                .value),
                                                            _xl(ARR_01dcb180_B.get(
                                                                local_8c
                                                                + 0x13880)))))
                                                    ARR_01dcb180_B.set(
                                                        local_8c + 0x27100,
                                                        _xs(_xadd(
                                                            _xl(_DAT_024e2d68
                                                                .value),
                                                            _xl(ARR_01dcb180_B.get(
                                                                local_8c
                                                                + 0x27100)))))
                                                # 0x4082e0-0x408314 (ae60)
                                                ARR_01dcae60_B.set(
                                                    pdVar20,
                                                    _xs(_xadd(
                                                        _xmul(
                                                            _xl(_DAT_024e2d70
                                                                .value),
                                                            _ibc),
                                                        _xl(ARR_01dcae60_B.get(
                                                            pdVar20)))))
                                                ARR_01dcae60_B.set(
                                                    pdVar20 + 0x13880,
                                                    _xs(_xadd(
                                                        _xl(_DAT_024e2d78.value),
                                                        _xl(ARR_01dcae60_B.get(
                                                            pdVar20 + 0x13880)))))
                                                ARR_01dcae60_B.set(
                                                    pdVar20 + 0x27100,
                                                    _xs(_xadd(
                                                        _xl(_DAT_024e2d80.value),
                                                        _xl(ARR_01dcae60_B.get(
                                                            pdVar20 + 0x27100)))))
                                                if local_7c != -1:
                                                    # 0x408320-0x408334:
                                                    # fVar29 = S1 *80 ibc.
                                                    fVar29 = _xmul(fVar29, _ibc)
                                                    _w0 = _xl(ARR_005f4268_B.get(
                                                        0))
                                                    ARR_01dcb180_B.set(
                                                        pdVar26,
                                                        _xs(_xadd(
                                                            _xmul(_w0, fVar29),
                                                            _xl(ARR_01dcb180_B.get(
                                                                pdVar26)))))
                                                    ARR_01dcb180_B.set(
                                                        pdVar26 + 0x13880,
                                                        _xs(_xadd(
                                                            _xmul(fVar32, _w0),
                                                            _xl(ARR_01dcb180_B.get(
                                                                pdVar26
                                                                + 0x13880)))))
                                                    ARR_01dcb180_B.set(
                                                        pdVar26 + 0x27100,
                                                        _xs(_xadd(
                                                            _xmul(in_ST2, _w0),
                                                            _xl(ARR_01dcb180_B.get(
                                                                pdVar26
                                                                + 0x27100)))))
                                                    _wp = _xl(
                                                        ARR_005f4268_B.get(
                                                            local_74 - 8))
                                                    ARR_01dcae60_B.set(
                                                        pdVar20,
                                                        _xs(_xadd(
                                                            _xmul(fVar29, _wp),
                                                            _xl(ARR_01dcae60_B.get(
                                                                pdVar20)))))
                                                    ARR_01dcae60_B.set(
                                                        pdVar20 + 0x13880,
                                                        _xs(_xadd(
                                                            _xmul(fVar32, _wp),
                                                            _xl(ARR_01dcae60_B.get(
                                                                pdVar20
                                                                + 0x13880)))))
                                                    ARR_01dcae60_B.set(
                                                        pdVar20 + 0x27100,
                                                        _xs(_xadd(
                                                            _xmul(in_ST2, _wp),
                                                            _xl(ARR_01dcae60_B.get(
                                                                pdVar20
                                                                + 0x27100)))))
                                                    if (local_7c != 0
                                                            and 0 < local_7c):
                                                        pdVar12 = _i32(
                                                            local_88 * 8)
                                                        pdVar16 = 0  # 005f3f50
                                                        pdVar11 = 0  # 005f3f50
                                                        pdVar19 = local_7c
                                                        if 3 < local_7c:
                                                            while True:
                                                                pdVar19 = _i32(pdVar19 - 4)
                                                                pdVar16 = _i32(pdVar11 + 0x20)
                                                                pdVar2 = _i32(pdVar12 + 0xc80)
                                                                ARR_01dcb498_B.set(
                                                                    pdVar12,
                                                                    _xs(_xadd(_xmul(fVar29, _xl(ARR_005f3f50_B.get(pdVar11))), _xl(ARR_01dcb498_B.get(pdVar12)))))
                                                                ARR_01dcb498_B.set(
                                                                    pdVar12 + 0x13880,
                                                                    _xs(_xadd(_xmul(fVar32, _xl(ARR_005f3f50_B.get(pdVar11))), _xl(ARR_01dcb498_B.get(pdVar12 + 0x13880)))))
                                                                ARR_01dcb498_B.set(
                                                                    pdVar12 + 0x27100,
                                                                    _xs(_xadd(_xmul(in_ST2, _xl(ARR_005f3f50_B.get(pdVar11))), _xl(ARR_01dcb498_B.get(pdVar12 + 0x27100)))))
                                                                ARR_01dcb498_B.set(
                                                                    pdVar12 + 0x320,
                                                                    _xs(_xadd(_xmul(fVar29, _xl(ARR_005f3f50_B.get(pdVar11 + 8))), _xl(ARR_01dcb498_B.get(pdVar12 + 0x320)))))
                                                                ARR_01dcb498_B.set(
                                                                    pdVar12 + 0x13ba0,
                                                                    _xs(_xadd(_xmul(fVar32, _xl(ARR_005f3f50_B.get(pdVar11 + 8))), _xl(ARR_01dcb498_B.get(pdVar12 + 0x13ba0)))))
                                                                ARR_01dcb498_B.set(
                                                                    pdVar12 + 0x27420,
                                                                    _xs(_xadd(_xmul(in_ST2, _xl(ARR_005f3f50_B.get(pdVar11 + 8))), _xl(ARR_01dcb498_B.get(pdVar12 + 0x27420)))))
                                                                ARR_01dcb498_B.set(
                                                                    pdVar12 + 0x640,
                                                                    _xs(_xadd(_xmul(fVar29, _xl(ARR_005f3f50_B.get(pdVar11 + 0x10))), _xl(ARR_01dcb498_B.get(pdVar12 + 0x640)))))
                                                                ARR_01dcb498_B.set(
                                                                    pdVar12 + 0x13ec0,
                                                                    _xs(_xadd(_xmul(fVar32, _xl(ARR_005f3f50_B.get(pdVar11 + 0x10))), _xl(ARR_01dcb498_B.get(pdVar12 + 0x13ec0)))))
                                                                ARR_01dcb498_B.set(
                                                                    pdVar12 + 0x27740,
                                                                    _xs(_xadd(_xmul(in_ST2, _xl(ARR_005f3f50_B.get(pdVar11 + 0x10))), _xl(ARR_01dcb498_B.get(pdVar12 + 0x27740)))))
                                                                ARR_01dcb498_B.set(
                                                                    pdVar12 + 0x960,
                                                                    _xs(_xadd(_xmul(fVar29, _xl(ARR_005f3f50_B.get(pdVar11 + 0x18))), _xl(ARR_01dcb498_B.get(pdVar12 + 0x960)))))
                                                                ARR_01dcb498_B.set(
                                                                    pdVar12 + 0x141e0,
                                                                    _xs(_xadd(_xmul(fVar32, _xl(ARR_005f3f50_B.get(pdVar11 + 0x18))), _xl(ARR_01dcb498_B.get(pdVar12 + 0x141e0)))))
                                                                ARR_01dcb498_B.set(
                                                                    pdVar12 + 0x27a60,
                                                                    _xs(_xadd(_xmul(in_ST2, _xl(ARR_005f3f50_B.get(pdVar11 + 0x18))), _xl(ARR_01dcb498_B.get(pdVar12 + 0x27a60)))))
                                                                pdVar11 = pdVar16
                                                                pdVar12 = pdVar2
                                                                if not (3 < pdVar19):
                                                                    break
                                                            if pdVar19 < 1:
                                                                pass  # 0x4084d6
                                                            else:
                                                                while True:
                                                                    pdVar19 = _i32(pdVar19 - 1)
                                                                    ARR_01dcb498_B.set(
                                                                        pdVar12,
                                                                        _xs(_xadd(_xmul(fVar29, _xl(ARR_005f3f50_B.get(pdVar16))), _xl(ARR_01dcb498_B.get(pdVar12)))))
                                                                    ARR_01dcb498_B.set(
                                                                        pdVar12 + 0x13880,
                                                                        _xs(_xadd(_xmul(fVar32, _xl(ARR_005f3f50_B.get(pdVar16))), _xl(ARR_01dcb498_B.get(pdVar12 + 0x13880)))))
                                                                    ARR_01dcb498_B.set(
                                                                        pdVar12 + 0x27100,
                                                                        _xs(_xadd(_xmul(in_ST2, _xl(ARR_005f3f50_B.get(pdVar16))), _xl(ARR_01dcb498_B.get(pdVar12 + 0x27100)))))
                                                                    pdVar12 = _i32(pdVar12 + 0x320)
                                                                    pdVar16 = _i32(pdVar16 + 8)
                                                                    if not (0 < pdVar19):
                                                                        break
                                                        else:
                                                            while True:
                                                                pdVar19 = _i32(pdVar19 - 1)
                                                                ARR_01dcb498_B.set(
                                                                    pdVar12,
                                                                    _xs(_xadd(_xmul(fVar29, _xl(ARR_005f3f50_B.get(pdVar16))), _xl(ARR_01dcb498_B.get(pdVar12)))))
                                                                ARR_01dcb498_B.set(
                                                                    pdVar12 + 0x13880,
                                                                    _xs(_xadd(_xmul(fVar32, _xl(ARR_005f3f50_B.get(pdVar16))), _xl(ARR_01dcb498_B.get(pdVar12 + 0x13880)))))
                                                                ARR_01dcb498_B.set(
                                                                    pdVar12 + 0x27100,
                                                                    _xs(_xadd(_xmul(in_ST2, _xl(ARR_005f3f50_B.get(pdVar16))), _xl(ARR_01dcb498_B.get(pdVar12 + 0x27100)))))
                                                                pdVar12 = _i32(pdVar12 + 0x320)
                                                                pdVar16 = _i32(pdVar16 + 8)
                                                                if not (0 < pdVar19):
                                                                    break
                                                # LAB_004084d6: loop tail.
                                                local_88 = _i32(local_88 + 1)
                                                local_8c = _i32(local_8c + 8)
                                                pdVar26 = _i32(pdVar26 + 8)
                                                pdVar20 = _i32(pdVar20 + 8)
                                                local_84 = _i32(local_84 - 1)
                                                if not (0 < local_84):
                                                    break
                                        # 0x408507: column loop tail.
                                        local_70 = _i32(local_70 + 1)
                                        local_74 = _i32(local_74 + 8)
                                        local_78 = _i32(local_78 + 0x320)
                                        local_7c = _i32(local_7c + 1)
                                        local_6c = _i32(local_6c - 1)
                                        if not (0 < local_6c):
                                            break
                                # 0x408539: two-iteration loop tail.
                                local_68 = _i32(local_68 + 1)
                                local_60 = _i32(local_60 - 1)
                                if not (0 < local_60):
                                    break
                            # ---- 0x40854f-0x4087dc: if (ARR_026080c0[0] &&
                            #      bVar3): second extra pass, this time over
                            #      the 0x2172618 float32 arrays.  Column count
                            #      is iVar14 (asm [EBP-0x3c]); UNRESOLVED: the
                            #      pseudocode renders it as local_40 via the
                            #      same [-0x50]/local_54 merge as above --
                            #      assembly trusted.
                            if _trace.enabled("PANSYM_TRACE_GEO"):
                                with open(_trace.path("PANSYM_TRACE_GEO"),
                                          "a") as _gf:
                                    _gf.write(
                                        "geo-gate flag=%r bVar3=%r\n"
                                        % (ARR_026080c0.get(0), bVar3))
                            if ARR_026080c0.get(0) != 0 and bVar3:
                                # iteration-19 probe: this geometric pass is
                                # native-mandatory (adds +-1.8e-4 twice per
                                # sub-phase to mB[2800]); verify the port
                                # actually runs it.
                                if _trace.enabled("PANSYM_TRACE_GEO"):
                                    with open(_trace.path("PANSYM_TRACE_GEO"),
                                              "a") as _gf:
                                        _gf.write("geo-enter "
                                                  "flag=%r bVar3=%r\n"
                                                  % (ARR_026080c0.get(0),
                                                     bVar3))
                                DAT_024e2de8.value = local_3c
                                local_54 = 8
                                local_50 = _i32(local_3c << 2)
                                local_4c = iVar15
                                while True:  # 0x408582, local_4c rows
                                    DAT_024e2de8.value = _i32(
                                        DAT_024e2de8.value + 1)
                                    local_50 = _i32(local_50 + 4)  # 0x40858c
                                    local_60 = 2
                                    local_5c = iVar10
                                    while True:  # 0x4085a5, 2 passes
                                        local_68 = iVar14
                                        local_6c = 1
                                        if bVar4:
                                            # iteration-19: same displacement
                                            # fix as the first geo pass
                                            # (native [EAX+0x1680] at
                                            # 0x4085c8 -> element 0x5A0).
                                            iVar15z = ARR_024e2e04.get(
                                                (local_38 >> 2) + 0x5A0)
                                            local_78 = 0     # ARR_005f4268
                                            pdVar20 = local_54  # 01dcb178
                                            local_74i = _i32(local_5c * 4)
                                            local_70d = _i32(local_5c * 8)
                                            while True:  # 0x4085fb, cols
                                                local_5c = _i32(local_5c + 1)
                                                local_70d = _i32(local_70d + 8)
                                                local_74i = _i32(local_74i + 4)
                                                dd = local_70d
                                                # ---- 0x408613-0x4086c8
                                                # (capstone): mirrors geo pass
                                                # 1 (f29p/f30p RN80, FSQRT arg
                                                # sq3+(sq2+sq1) RN80, fst +
                                                # cumulative RN80 add).
                                                # VERIFY iteration-33 x87 conv.
                                                _ibc0 = _xl(
                                                    inv_beta_compressibility.value)
                                                _f29p = _xmul(
                                                    _ibc0,
                                                    _xl(ARR_01dc3c18_B.get(dd)))
                                                _DAT_024e2ce0.value = _xs(_f29p)
                                                _f30p = _xmul(
                                                    _ibc0,
                                                    _xl(ARR_01dc3c18_B.get(
                                                        dd + 0x640)))
                                                _DAT_024e2cf0.value = _xs(_f30p)
                                                _DAT_024e2d00.value = (
                                                    ARR_01dc3c18_B.get(dd + 0xc80))
                                                _DAT_024e2d10.value = (
                                                    ARR_01dc3c18_B.get(dd + 0x12c0))
                                                _DAT_024e2d20.value = (
                                                    ARR_01dc3c18_B.get(dd + 0x1900))
                                                _DAT_024e2d30.value = (
                                                    ARR_01dc3c18_B.get(dd + 0x1f40))
                                                _d1 = _xsub(_xl(_DAT_024e2d00.value),
                                                            _xl(_DAT_024e2d10.value))
                                                _sq1 = _xmul(_d1, _d1)
                                                _d2 = _xsub(_f29p, _f30p)
                                                _sq2 = _xmul(_d2, _d2)
                                                _part = _xadd(_sq2, _sq1)
                                                _d3 = _xsub(_xl(_DAT_024e2d20.value),
                                                            _xl(_DAT_024e2d30.value))
                                                _sq3 = _xmul(_d3, _d3)
                                                _sqX = _xsqrt(_xadd(_sq3, _part))
                                                ARR_005f4268_B.set(local_78, _xs(_sqX))
                                                fVar29 = _sqX
                                                if 1 < local_6c:
                                                    ARR_005f4268_B.set(
                                                        local_78 - 0x320,
                                                        _xs(_xadd(
                                                            _sqX,
                                                            _xl(ARR_005f4268_B.get(
                                                                local_78 - 8)))))
                                                    fVar29 = _xl(
                                                        ARR_005f4268_B.get(
                                                            local_78 - 0x320))
                                                # asm offsets +0x190 / +0 with
                                                # the post-increment pointer ==
                                                # pseudo +0x194 / +4.
                                                # iteration-19: same >>2 byte-
                                                # offset fix as the first pass.
                                                iVar25x = _i32(
                                                    ARR_01dcae54.get(
                                                        (local_74i + 0x190)
                                                        >> 2)
                                                    * 0x1f3c)
                                                iVar22x = _i32(
                                                    ARR_01dcae54.get(
                                                        local_74i >> 2)
                                                    * 0x1f3c)
                                                # 0x408723-0x40878a
                                                # (capstone): f32 loads, RN80
                                                # diffs; increments (d1*80
                                                # sqrt)*80 ibc +80 cell,
                                                # (d2/3*80 sqrt)+80 cell.
                                                # VERIFY iteration-33 x87 conv.
                                                fVar32 = _xsub(
                                                    _xl(ARR_02172618_B.get(
                                                        local_50 + iVar22x)),
                                                    _xl(ARR_02172618_B.get(
                                                        local_50 + iVar25x)))
                                                in_ST2 = _xsub(
                                                    _xl(ARR_02297340_B.get(
                                                        local_50 + iVar22x)),
                                                    _xl(ARR_02297340_B.get(
                                                        local_50 + iVar25x)))
                                                in_ST3 = _xsub(
                                                    _xl(ARR_023bc068_B.get(
                                                        local_50 + iVar22x)),
                                                    _xl(ARR_023bc068_B.get(
                                                        local_50 + iVar25x)))
                                                if iVar15z != 1:
                                                    if (_trace.enabled("PANSYM_TRACE_GEO")
                                                            and pdVar20 in (0x5788, 0x57A8)):
                                                        with open(_trace.path("PANSYM_TRACE_GEO"),
                                                                  "a") as _gf:
                                                            _gf.write(
                                                                "geo-mB2800 "
                                                                "iVar15z=%r "
                                                                "f29=%r f32=%r "
                                                                "s2=%r s3=%r\n"
                                                                % (iVar15z,
                                                                   _xs(fVar29),
                                                                   _xs(fVar32),
                                                                   _xs(in_ST2),
                                                                   _xs(in_ST3)))
                                                    ARR_01dcb178_B.set(
                                                        pdVar20,
                                                        _xs(_xadd(
                                                            _xmul(_xmul(fVar32,
                                                                       fVar29),
                                                                  _xl(
                                                                      inv_beta_compressibility.value)),
                                                            _xl(ARR_01dcb178_B.get(
                                                                pdVar20)))))
                                                    ARR_01dcb178_B.set(
                                                        pdVar20 + 0x13880,
                                                        _xs(_xadd(
                                                            _xmul(in_ST2, fVar29),
                                                            _xl(ARR_01dcb178_B.get(
                                                                pdVar20 + 0x13880)))))
                                                    ARR_01dcb178_B.set(
                                                        pdVar20 + 0x27100,
                                                        _xs(_xadd(
                                                            _xmul(in_ST3, fVar29),
                                                            _xl(ARR_01dcb178_B.get(
                                                                pdVar20 + 0x27100)))))
                                                local_6c = _i32(local_6c + 1)
                                                local_78 = _i32(local_78 + 8)
                                                pdVar20 = _i32(pdVar20 + 0x320)
                                                local_68 = _i32(local_68 - 1)
                                                if not (0 < local_68):
                                                    break
                                        local_60 = _i32(local_60 - 1)
                                        if not (0 < local_60):
                                            break
                                    local_54 = _i32(local_54 + 8)
                                    local_4c = _i32(local_4c - 1)
                                    if not (0 < local_4c):
                                        break
                            # ---- 0x4087dc-0x4087e9: local_28 = local_5c+1;
                            #      DAT_024e2dec = saved value (iVar14b).
                            local_28 = _i32(local_5c + 1)
                            DAT_024e2dec.value = iVar14b
                    else:
                        # ======== 0x40733f: v == 3 simple branch ========
                        DAT_024e2dec.value = _i32(local_24 - 1)
                        DAT_024e2de4.value = 0
                        local_40 = iVar14
                        if 0 < iVar14:
                            local_54 = 800
                            while True:  # 0x40735d, do-while iVar14
                                DAT_024e2dec.value = _i32(
                                    DAT_024e2dec.value + 1)
                                DAT_024e2de8.value = local_3c
                                d = DAT_024e2dec.value * 8
                                _DAT_024e2ce0.value = (
                                    inv_beta_compressibility.value * ARR_026738f8_B.get(d))
                                DAT_024e2de0.value = 1
                                _DAT_024e2ce8.value = (
                                    inv_beta_compressibility.value * ARR_02677770_B.get(d))
                                _DAT_024e2cf0.value = (
                                    inv_beta_compressibility.value * ARR_0267b5e8_B.get(d))
                                _DAT_024e2cf8.value = (
                                    inv_beta_compressibility.value * ARR_0267f460_B.get(d))
                                _DAT_024e2d00.value = ARR_026832d8_B.get(d)
                                _DAT_024e2d08.value = ARR_02687150_B.get(d)
                                _DAT_024e2d10.value = ARR_0268afc8_B.get(d)
                                _DAT_024e2d18.value = ARR_0268ee40_B.get(d)
                                _DAT_024e2d20.value = ARR_02692cb8_B.get(d)
                                _DAT_024e2d28.value = ARR_02696b30_B.get(d)
                                _DAT_024e2d30.value = ARR_0269a9a8_B.get(d)
                                _DAT_024e2d38.value = ARR_0269e820_B.get(d)
                                if bVar3:
                                    # 0x407489-0x407518: reduced_quadrilateral_influence pass.
                                    pdVar20 = local_54   # into ARR_01dcae60
                                    iVar10 = iVar15      # == local_20
                                    while True:
                                        DAT_024e2de8.value = _i32(
                                            DAT_024e2de8.value + 1)
                                        k8 = DAT_024e2de8.value * 8
                                        _DAT_024e2d40.value = (
                                            _xs(_xmul(
                                                _xl(inv_beta_compressibility.value),
                                                _xl(ARR_026a2698_B.get(k8)))))
                                        _DAT_024e2d48.value = (
                                            ARR_026a6510_B.get(k8))
                                        _DAT_024e2d50.value = (
                                            ARR_026aa388_B.get(k8))
                                        fVar29 = reduced_quadrilateral_influence()  # 0x4074d9
                                        _f5_trace(3, DAT_024e2de8.value,
                                                  _i32(iVar15 - iVar10),
                                                  _i32(local_54 // 800 - 1),
                                                  None, None, None, None, None)
                                        ARR_01dcae60_B.set(
                                            pdVar20,
                                            _DAT_024e2db8.value
                                            * inv_beta_compressibility.value
                                            + ARR_01dcae60_B.get(pdVar20))
                                        ARR_01dcae60_B.set(
                                            pdVar20 + 0x13880,
                                            _DAT_024e2dc0.value
                                            + ARR_01dcae60_B.get(
                                                pdVar20 + 0x13880))
                                        ARR_01dcae60_B.set(
                                            pdVar20 + 0x27100,
                                            _DAT_024e2dc8.value
                                            + ARR_01dcae60_B.get(
                                                pdVar20 + 0x27100))
                                        pdVar20 = _i32(pdVar20 + 8)
                                        iVar10 = _i32(iVar10 - 1)
                                        if not (0 < iVar10):
                                            break
                                local_54 = _i32(local_54 + 800)
                                iVar14 = _i32(iVar14 - 1)
                                if not (0 < iVar14):
                                    break
                    # ---- 0x4087ec-0x408846: three matrix_type_converter calls on
                    #      ARR_01dcb180 / ARR_01ddea00 / ARR_01df2280 with
                    #      &local_20 and &local_44 as callee-filled slots.
                    # Native [EBP-0x40] (local_44) is stack residue: the only
                    # prior writer in this frame is 0x40708d
                    #     mov ebx,[edx]  (edx == &DAT_024e2e04, fixed)
                    #     mov [ebp-0x3c],ebx ; mov [ebp-0x40],ebx
                    # at the head of this same inner loop, so at the call
                    # sites it holds dword @0x24e2e04 == ARR_024e2e04[0]
                    # (== 58 at runtime; the callee only READS *param_4 -
                    # verified 0x40f377 is the sole [ebp+0x14] access in
                    # FUN_0040f36c).  Model the residue verbatim; the
                    # earlier "Model as 0" comment was wrong (it zeroed the
                    # row count, skipping the callee's f64->f32 copy so the
                    # unit-2 matrix records were empty).
                    local_20_box = _I32(local_20)
                    local_44_box = _I32(ARR_024e2e04.get(0))
                    matrix_type_converter(DAT_0047a864, _Ptr(ARR_01dcb180_E),
                                 _Ptr(local_20_box), _Ptr(local_44_box))
                    matrix_type_converter(DAT_0047a864, _Ptr(ARR_01ddea00),
                                 _Ptr(local_20_box), _Ptr(local_44_box))
                    matrix_type_converter(DAT_0047a864, _Ptr(ARR_01df2280),
                                 _Ptr(local_20_box), _Ptr(local_44_box))
                    local_20 = local_20_box.value
                    local_44 = local_44_box.value
                    # ---- 0x40884b-0x4089b5: if (0 < local_44) smoothing
                    #      pass over ARR_01dde6e0 rows.
                    if 0 < local_44:
                        # iteration-19 probe: log the full smoothing
                        # combination whenever the target cell
                        # 0x1DD0900 (mA elem 2800) is the store address
                        # (ARR_01dde6e0_B base 0x1dde6e0, store offset
                        # pdVar20-0x13880 -> pdVar20 == 0x60A0).
                        _SMOOTH_LOG = _trace.path("PANSYM_TRACE_SMOOTH")
                        # cycle-26 extension (env-gated, inert when unset):
                        # PANSYM_TRACE_SMOOTH_ADDR = hex store address; when
                        # set, all four unrolled-group elements are checked
                        # and only the matching store is logged.
                        _SMOOTH_ADDRF = _trace.path(
                            "PANSYM_TRACE_SMOOTH_ADDR")
                        iVar15 = 800
                        local_40 = local_20
                        iVar14 = local_44
                        while True:  # 0x40886c rows
                            DAT_024e2de8.value = local_3c
                            if 0 < local_20:
                                puVar27 = _i32(local_3c * 8)  # ARR_026b2078
                                pdVar20 = iVar15              # ARR_01dde6e0
                                iVar10 = local_20
                                if 3 < local_20:
                                    while True:
                                        DAT_024e2de8.value = _i32(
                                            DAT_024e2de8.value + 4)
                                        if _SMOOTH_LOG and (
                                                _SMOOTH_ADDRF is None
                                                or (0x1DDE6E0 + pdVar20
                                                    - 0x13880)
                                                & 0xFFFFFFFF
                                                == int(_SMOOTH_ADDRF, 16)):
                                            import json as _sj
                                            with open(_SMOOTH_LOG, "a") as _sf:
                                                _sf.write(_sj.dumps({
                                                    "addr": (0x1DDE6E0
                                                             + pdVar20
                                                             - 0x13880)
                                                    & 0xFFFFFFFF,
                                                    "col": DAT_024e2de8.value,
                                                    "prev": ARR_01dde6e0_B.get(
                                                        pdVar20 - 0x13880),
                                                    "m": ARR_01dde6e0_B.get(
                                                        pdVar20),
                                                    "p": ARR_01dde6e0_B.get(
                                                        pdVar20 + 0x13880),
                                                    "w1": ARR_026b2078_B.get(
                                                        puVar27 - 0x3e70),
                                                    "w2": ARR_026b2078_B.get(
                                                        puVar27 + 8),
                                                    "w3": ARR_026b2078_B.get(
                                                        puVar27 + 0x3e80),
                                                    "val": ((
                                                        ARR_01dde6e0_B.get(
                                                            pdVar20 - 0x13880)
                                                        * ARR_026b2078_B.get(
                                                            puVar27 - 0x3e70)
                                                        + ARR_01dde6e0_B.get(
                                                            pdVar20)
                                                        * ARR_026b2078_B.get(
                                                            puVar27 + 8))
                                                        + ARR_01dde6e0_B.get(
                                                            pdVar20 + 0x13880)
                                                        * ARR_026b2078_B.get(
                                                            puVar27 + 0x3e80)),
                                                }) + "\n")
                                        if _SMOOTH_LOG and _SMOOTH_ADDRF \
                                                is not None:
                                            for _k in (1, 2, 3):
                                                if (0x1DDE6E0 + pdVar20
                                                        - 0x13880 + _k * 8) \
                                                        & 0xFFFFFFFF \
                                                        != int(_SMOOTH_ADDRF,
                                                               16):
                                                    continue
                                                import json as _sj
                                                with open(_SMOOTH_LOG,
                                                          "a") as _sf:
                                                    _sf.write(_sj.dumps({
                                                        "addr": (0x1DDE6E0
                                                                 + pdVar20
                                                                 - 0x13880
                                                                 + _k * 8)
                                                        & 0xFFFFFFFF,
                                                        "col": DAT_024e2de8
                                                            .value,
                                                        "elem": _k,
                                                        "prev":
                                                            ARR_01dde6e0_B.get(
                                                                pdVar20
                                                                - 0x13880
                                                                + _k * 8),
                                                        "m":
                                                            ARR_01dde6e0_B.get(
                                                                pdVar20
                                                                + _k * 8),
                                                        "p":
                                                            ARR_01dde6e0_B.get(
                                                                pdVar20
                                                                + 0x13880
                                                                + _k * 8),
                                                        "w1":
                                                            ARR_026b2078_B.get(
                                                                puVar27
                                                                - 0x3e70
                                                                + _k * 8),
                                                        "w2":
                                                            ARR_026b2078_B.get(
                                                                puVar27
                                                                + 8
                                                                + _k * 8),
                                                        "w3":
                                                            ARR_026b2078_B.get(
                                                                puVar27
                                                                + 0x3e80
                                                                + _k * 8),
                                                    }) + "\n")
                                        ARR_01dde6e0_B.set(pdVar20 - 0x13880,
                                            _smooth_x87(
                                                ARR_01dde6e0_B.get(pdVar20 - 0x13880),
                                                ARR_01dde6e0_B.get(pdVar20),
                                                ARR_01dde6e0_B.get(pdVar20 + 0x13880),
                                                ARR_026b2078_B.get(puVar27 - 0x3e70),
                                                ARR_026b2078_B.get(puVar27 + 8),
                                                ARR_026b2078_B.get(puVar27 + 0x3e80)))
                                        ARR_01dde6e0_B.set(pdVar20 - 0x13878,
                                            _smooth_x87(
                                                ARR_01dde6e0_B.get(pdVar20 - 0x13878),
                                                ARR_01dde6e0_B.get(pdVar20 + 8),
                                                ARR_01dde6e0_B.get(pdVar20 + 0x13888),
                                                ARR_026b2078_B.get(puVar27 - 0x3e68),
                                                ARR_026b2078_B.get(puVar27 + 0x10),
                                                ARR_026b2078_B.get(puVar27 + 0x3e88)))
                                        ARR_01dde6e0_B.set(pdVar20 - 0x13870,
                                            _smooth_x87(
                                                ARR_01dde6e0_B.get(pdVar20 - 0x13870),
                                                ARR_01dde6e0_B.get(pdVar20 + 0x10),
                                                ARR_01dde6e0_B.get(pdVar20 + 0x13890),
                                                ARR_026b2078_B.get(puVar27 - 0x3e60),
                                                ARR_026b2078_B.get(puVar27 + 0x18),
                                                ARR_026b2078_B.get(puVar27 + 0x3e90)))
                                        ARR_01dde6e0_B.set(pdVar20 - 0x13868,
                                            _smooth_x87(
                                                ARR_01dde6e0_B.get(pdVar20 - 0x13868),
                                                ARR_01dde6e0_B.get(pdVar20 + 0x18),
                                                ARR_01dde6e0_B.get(pdVar20 + 0x13898),
                                                ARR_026b2078_B.get(puVar27 - 0x3e58),
                                                ARR_026b2078_B.get(puVar27 + 0x20),
                                                ARR_026b2078_B.get(puVar27 + 0x3e98)))
                                        pdVar20 = _i32(pdVar20 + 0x20)
                                        puVar27 = _i32(puVar27 + 0x20)
                                        iVar10 = _i32(iVar10 - 4)
                                        if not (3 < iVar10):
                                            break
                                    if iVar10 < 1:
                                        pass  # LAB_004089a7
                                    else:
                                        while True:
                                            DAT_024e2de8.value = _i32(
                                                DAT_024e2de8.value + 1)
                                            ARR_01dde6e0_B.set(pdVar20 - 0x13880,
                                            _smooth_x87(
                                                ARR_01dde6e0_B.get(pdVar20 - 0x13880),
                                                ARR_01dde6e0_B.get(pdVar20),
                                                ARR_01dde6e0_B.get(pdVar20 + 0x13880),
                                                ARR_026b2078_B.get(puVar27 - 0x3e70),
                                                ARR_026b2078_B.get(puVar27 + 8),
                                                ARR_026b2078_B.get(puVar27 + 0x3e80)))
                                            pdVar20 = _i32(pdVar20 + 8)
                                            puVar27 = _i32(puVar27 + 8)
                                            iVar10 = _i32(iVar10 - 1)
                                            if not (0 < iVar10):
                                                break
                                else:
                                    while True:
                                        DAT_024e2de8.value = _i32(
                                            DAT_024e2de8.value + 1)
                                        ARR_01dde6e0_B.set(pdVar20 - 0x13880,
                                            _smooth_x87(
                                                ARR_01dde6e0_B.get(pdVar20 - 0x13880),
                                                ARR_01dde6e0_B.get(pdVar20),
                                                ARR_01dde6e0_B.get(pdVar20 + 0x13880),
                                                ARR_026b2078_B.get(puVar27 - 0x3e70),
                                                ARR_026b2078_B.get(puVar27 + 8),
                                                ARR_026b2078_B.get(puVar27 + 0x3e80)))
                                        pdVar20 = _i32(pdVar20 + 8)
                                        puVar27 = _i32(puVar27 + 8)
                                        iVar10 = _i32(iVar10 - 1)
                                        if not (0 < iVar10):
                                            break
                            # LAB_004089a7: row loop tail.
                            iVar15 = _i32(iVar15 + 800)
                            iVar14 = _i32(iVar14 - 1)
                            if not (0 < iVar14):
                                break
                    # ---- 0x4089b5-0x408a44: final dispatch; both arms end
                    #      in matrix_type_converter(puVar27, 0x1dcb180, &local_20,
                    #      &local_44).
                    if local_1c_hi == local_30:
                        matrix_type_converter(DAT_0047a5d4, _Ptr(ARR_01dcb180_E),
                                     _Ptr(local_20_box), _Ptr(local_44_box))
                        if _F5_TRACE_PATH:  # iteration-19 probe: pre-inversion
                            import json as _json, struct as _st
                            from pansym.native.arena import image_arena as _ia
                            _ar = _ia()
                            _rd = lambda va: _st.unpack("<d", bytes(
                                _ar.get((va + k) & 0xFFFFFFFF, 0) & 0xFF
                                for k in range(8)))[0]
                            def _rng(va0, n):
                                return [_rd(va0 + e * 8) for e in range(n)]
                            # iteration 19: append ONE RECORD PER INVOCATION
                            # (native invert_full_pivot runs once per outer
                            # group; iteration 18 overwrote this file so the
                            # port's LAST invocation was compared against the
                            # native FIRST capture - invocation mismatch).
                            _preinv_state = apply_gunpack_transform.__dict__.setdefault(
                                "_preinv_count", 0) + 1
                            apply_gunpack_transform._preinv_count = _preinv_state
                            with open(_F5_TRACE_PATH + ".preinv", "a") as _pf:
                                _pf.write(_json.dumps({
                                    "invoc": _preinv_state,
                                    "mA": _rng(0x1DCB180, 10000),
                                    "mB": _rng(0x1DDEA00, 10000),
                                    "mC": _rng(0x1DF2280, 10000),
                                    "scratch": _rng(0x1DDE6E0, 10000)}) + "\n")
                        fVar29 = invert_full_pivot(0x1DCB180, local_20_box,
                                              _DAT_0047a860_cell)
                        if _F5_TRACE_PATH:  # iteration-19: post-inversion mA
                            with open(_F5_TRACE_PATH + ".preinv", "a") as _pf:
                                _pf.write(_json.dumps({
                                    "invoc": -_preinv_state,  # negative = post
                                    "mA": _rng(0x1DCB180, 10000),
                                    "mB": _rng(0x1DDEA00, 10000),
                                    "mC": _rng(0x1DF2280, 10000)}) + "\n")
                        puVar27 = DAT_0047a700
                    else:
                        puVar27 = DAT_0047a5d4
                    puVar9 = matrix_type_converter(puVar27, _Ptr(ARR_01dcb180_E),
                                          _Ptr(local_20_box),
                                          _Ptr(local_44_box))
                    # ---- 0x408a44-0x408a6f: j-loop tail.
                    local_20 = local_20_box.value
                    local_44 = local_44_box.value
                    local_24 = _i32(local_24 + local_44)
                    local_30 = _i32(local_30 + 1)
                    local_34 = _i32(local_34 + 4)
                    local_38 = _i32(local_38 + 4)
                    local_2c = _i32(local_2c - 1)
                # ---- 0x408a75-0x408a97: outer loop tail.
                local_10 = _i32(local_10 + local_20)
                local_1c_lo = _i32(local_1c_lo + 4)
                local_1c_hi = _i32(local_1c_hi + 1)
                local_14 = _i32(local_14 - 1)
    # ---- 0x408a9d-0x408ab1: ffree chain (register-stack bookkeeping),
    #      POP EDI,ESI,EBX; leave; return EAX (== puVar9).
    return puVar9


# Native-name alias (registry keeps FUN_00406af4 canonical for address lookups).
FUN_00406af4 = apply_gunpack_transform
