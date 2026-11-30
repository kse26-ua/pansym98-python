"""quad_panel_normal_engine (FUN_004338c5) — polished translation of
Pansym98.exe code at 0x4338c5.

Native address range: 0x4338c5 .. 0x433ad2 (exclusive end), 525 addresses,
4 basic blocks (Ghidra 12.2).
Native signature:  undefined FUN_004338c5()  [unknown]
Callers:           0x43f58f, 0x427bc1 (panel_segment_merge_build),
                   0x43eea6, 0x433ad2 (panel_normal_fill_pass), 0x435e68.
Callees:           x87_sqrt (0x44c058, polished — WAIT stub taking the x87
                   ST0 argument positionally).
Constants:         double@0x47ab58 = 0.25, double@0x47ab38 = 0.5.

Semantics (registry):
  Consumes 12 corner coordinates of one quadrilateral panel
  (corner1..4 x/y/z), forms the two diagonal-difference vectors
  v1 = (q2+q4-q1-q3)/2 and v2 = (q1+q3-q2-q4)/2, and writes:
    panel_centroid_{x,y,z} = sum of the 4 corners * 0.25
    panel_normal_{x,y,z}   = (v1 x v2) / |v1 x v2 projection|
  plus the three normalizer magnitudes.  FUN_00433ad2 stores the results
  into the geometry_plane_01 record block; the upper-panel normal
  [-0.954, +0.299, 0] is reproduced by this engine.

Translation notes (preserved verbatim from the raw translation):
- x87_sqrt is called with a value on the x87 stack (ST0 = sum of two
  squared terms, per the FADDP/FADD sequence before each CALL); its return
  (ST0) is used as the normalizer fVar8.  Per iteration-6 convention the
  ST0 argument is passed positionally.
- All arithmetic is x87 80-bit in the native; Python uses binary64
  (rounding differences possible — marked inline).
- ffree(...) / FSTP ST1 keep-copy idioms: no data-flow effect here.
- UNRESOLVED: none.


Moved from the flat ``port_sync/FUN_004338c5.py`` to
``pansym/geometry/quad_panel_normal_engine.py`` (deep-refactor step 22,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_004338c5.py``
is now a module-alias transition shim resolving to this
module object."""

from pansym.native.crtmath import FUN_0044c058  # native 0x44c058 x87_sqrt (polished)

x87_sqrt = FUN_0044c058


class _F64:
    """One float64 slot.  When `addr` (a native address) is given the slot
    is arena-backed: the 8 bytes live at `addr` in the image arena (same
    pattern as FUN_0042b357._F64)."""
    __slots__ = ("_v", "_addr")

    def __init__(self, value: float = 0.0, addr: int = None):
        self._v = float(value)
        self._addr = addr

    @staticmethod
    def _arena():
        from pansym.native.arena import image_arena
        return image_arena()

    @property
    def value(self):
        if self._addr is None:
            return self._v
        a = self._arena()
        off = self._addr & 0xFFFFFFFF
        b = bytes(a.get((off + k) & 0xFFFFFFFF, 0) & 0xFF for k in range(8))
        import struct as _struct
        return _struct.unpack("<d", b)[0]

    @value.setter
    def value(self, v):
        self._v = float(v)
        if self._addr is not None:
            a = self._arena()
            off = self._addr & 0xFFFFFFFF
            import struct as _struct
            for k, bb in enumerate(_struct.pack("<d", float(v))):
                a[(off + k) & 0xFFFFFFFF] = bb

    # pointer-deref interop: callees modelled with the [0] cell
    # convention read/write *param through subscript.
    def __getitem__(self, idx):
        return self.value

    def __setitem__(self, idx, v):
        self.value = v
C_QUARTER = 0.25   # double at 0x47ab58
C_HALF = 0.5       # double at 0x47ab38

# ------------------------------------------------------------ F64 globals
# (shared family: FUN_00427bc1 section 2 fills 0x65c390..0x65c3e8 from its
# panel array and reads back 0x65c360..0x65c388 / 0x65c3f0 / 0x65c3f8;
# FUN_00433ad2 shares these module cells as the one physical storage)
# RUNNABLE-stage aliasing fix: all arena-backed at their native addresses
# (same pattern as FUN_0042b357/FUN_00427bc1).
panel_centroid_x = _F64(addr=0x65C360)     # @ 0x65c360
panel_centroid_y = _F64(addr=0x65C368)     # @ 0x65c368
panel_centroid_z = _F64(addr=0x65C370)     # @ 0x65c370
panel_normal_x = _F64(addr=0x65C378)       # @ 0x65c378
panel_normal_y = _F64(addr=0x65C380)       # @ 0x65c380
panel_normal_z = _F64(addr=0x65C388)       # @ 0x65c388
normal_projection_norm = _F64(addr=0x65C3F0)  # @ 0x65c3f0  |cross| normalizer (2D minor)
diag_vector1_norm = _F64(addr=0x65C3F8)    # @ 0x65c3f8  |v1|
diag_vector2_norm = _F64(addr=0x65C400)    # @ 0x65c400  |v2|
corner1_x = _F64(addr=0x65C390)            # @ 0x65c390
corner2_x = _F64(addr=0x65C398)            # @ 0x65c398
corner3_x = _F64(addr=0x65C3A0)            # @ 0x65c3a0
corner4_x = _F64(addr=0x65C3A8)            # @ 0x65c3a8
corner1_y = _F64(addr=0x65C3B0)            # @ 0x65c3b0
corner2_y = _F64(addr=0x65C3B8)            # @ 0x65c3b8
corner3_y = _F64(addr=0x65C3C0)            # @ 0x65c3c0
corner4_y = _F64(addr=0x65C3C8)            # @ 0x65c3c8
corner1_z = _F64(addr=0x65C3D0)            # @ 0x65c3d0
corner2_z = _F64(addr=0x65C3D8)            # @ 0x65c3d8
corner3_z = _F64(addr=0x65C3E0)            # @ 0x65c3e0
corner4_z = _F64(addr=0x65C3E8)            # @ 0x65c3e8


def quad_panel_normal_engine() -> None:
    # 0x4338d3-0x43390a: three centroid sums * 0.25.
    panel_centroid_x.value = ((corner1_x.value + corner2_x.value +
                               corner3_x.value + corner4_x.value)
                              * C_QUARTER)
    panel_centroid_y.value = ((corner1_y.value + corner2_y.value +
                               corner3_y.value + corner4_y.value)
                              * C_QUARTER)
    panel_centroid_z.value = ((corner1_z.value + corner2_z.value +
                               corner3_z.value + corner4_z.value)
                              * C_QUARTER)
    # 0x43390d-0x433932: first diagonal-difference triple * 0.5.
    diag1_x = (((corner3_x.value + corner4_x.value)
                - corner1_x.value) - corner2_x.value) * C_HALF
    diag1_y = (((corner3_y.value + corner4_y.value)
                - corner1_y.value) - corner2_y.value) * C_HALF
    diag1_z = (((corner3_z.value + corner4_z.value)
                - corner1_z.value) - corner2_z.value) * C_HALF
    # 0x433934-0x433957: diag_vector1_norm = x87_sqrt(|diag1|^2)  (ST0 arg)
    _st0 = diag1_x * diag1_x + diag1_y * diag1_y + diag1_z * diag1_z  # 80-bit native
    fVar8 = x87_sqrt(_st0)
    diag_vector1_norm.value = fVar8
    # 0x433959-0x43397e: second diagonal-difference triple * 0.5.
    diag2_x = (((corner2_x.value + corner4_x.value)
                - corner1_x.value) - corner3_x.value) * C_HALF
    diag2_y = (((corner2_y.value + corner4_y.value)
                - corner1_y.value) - corner3_y.value) * C_HALF
    diag2_z = (((corner2_z.value + corner4_z.value)
                - corner1_z.value) - corner3_z.value) * C_HALF
    # 0x433980-0x4339a3: diag_vector2_norm = x87_sqrt(|diag2|^2)
    _st0 = diag2_x * diag2_x + diag2_y * diag2_y + diag2_z * diag2_z  # 80-bit native
    fVar8 = x87_sqrt(_st0)
    diag_vector2_norm.value = fVar8
    # 0x4339a5-0x4339d7: 2x2 minors of (diag1, diag2) (FSUBR = ST1 - ST0).
    cross_x = diag2_z * diag1_y - diag2_y * diag1_z
    cross_y = diag2_x * diag1_z - diag2_z * diag1_x
    # VERIFY iteration-23 FIX (native-verified, frida 0x4338cc/0x433b76 +
    # corner-exact replay): the FSQRT argument at 0x4339c3-0x4339f3 is the
    # FULL three-term cross ssq |cross|^2 = cx^2 + cy^2 + cz^2, NOT the
    # (cross_x, cross_y) projection.  Evidence: native panel_normal_row /
    # normal_projection_norm at 0x65c378/80/88/0x65c3f0 equal
    # cross/sqrt(|cross|^2) and sqrt(|cross|^2) to 15 digits on all 342
    # fill-pass calls (sqrt(xy-only) leaves |n| = 1.0001112, the 1.1e-4 mA
    # smoothing-weight residual).
    cross_z = diag2_y * diag1_x - diag2_x * diag1_y
    _st0 = (cross_x * cross_x + cross_y * cross_y
            + cross_z * cross_z)             # 80-bit native
    fVar8 = x87_sqrt(_st0)
    # FDIV sites route through the x87 divide model: the FPU never raises
    # (0/0 -> QNaN, x/0 -> signed inf), Python's `/` would.
    panel_normal_x.value = _x87_div(cross_x, fVar8)             # FDIV ST0,ST1
    panel_normal_y.value = _x87_div(cross_y, fVar8)
    normal_projection_norm.value = fVar8                        # FST double [..]
    panel_normal_z.value = _x87_div(cross_z, fVar8)             # FDIV ST0,ST2
    # trailing FFREE ST1 / FFREE ST0: FPU housekeeping only
    return


FUN_004338c5 = quad_panel_normal_engine  # legacy alias used by FUN_00427bc1


def _x87_div(a: float, b: float) -> float:
    """x87 FDIV with the default masked status word: division by zero
    yields a signed infinity (0/0 and inf/inf yield the quiet NaN);
    the FPU never raises.  Python's `/` raises ZeroDivisionError, so the
    FDIV sites that can see a zero divisor route through this model
    (same helper as FUN_0042b357._x87_div)."""
    import math as _math
    try:
        return a / b
    except ZeroDivisionError:
        if a == 0.0 or a != a or b != b:
            return float("nan")
        neg = (_math.copysign(1.0, a) < 0.0) != (_math.copysign(1.0, b) < 0.0)
        return -float("inf") if neg else float("inf")

