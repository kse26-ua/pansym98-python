"""wake_network_influence (FUN_00419564) — readable translation of Pansym98.exe code at 0x419564.

Native address range: 0x419564 .. 0x419a04 (exclusive end), 1184 addresses,
13 basic blocks (Ghidra 12.2, body range 0x419564-0x419a04).
Native signature:  undefined wake_network_influence(double *param_1,
                   double *param_2, double *param_3, int *param_4,
                   double *param_5, double *param_6, double *param_7,
                   undefined4 param_8, undefined4 param_9)
                   [stdcall; stack args cleaned by callee (RET 0x24)]
Frame:            PUSH EBP; MOV EBP,ESP; SUB ESP,0x74; PUSH EBX/ESI/EDI;
                  ... POP EDI/ESI/EBX; MOV ESP,EBP; POP EBP; RET 0x24
                  double locals local_74 @ EBP-0x74 .. local_24 @ EBP-0x28
                  (passed by address to the callees); dword locals local_10
                  @ EBP-0x10, local_c @ EBP-0xc, local_8 @ EBP-0x4; the
                  caller aligns the stack with SUB ESP,0x4 around each
                  15-argument callee call (asm 155/227/311) - no semantic
                  effect, omitted.
Callers:          FUN_00406af4 (0x406af4, apply_gunpack_transform),
                  FUN_00416e41 (0x416e41, network influence assembly driver)
Callees:          point_distance (0x412156, FUN_00412156),
                  line_influence_core (0x40ecb9, FUN_0040ecb9),
                  FUN_00419a04 (0x419a04, cross products + norm; polished
                  in the same batch as cross_product_norm)

Globals touched (native address in comment; float64 unless noted):
  int32 arrays (indexed by *param_4, the element index):
    seg_start_index @ 0x2608540   base segment index iVar1
    seg_end_index @ 0x2608928     second segment index local_10
    seg_mode_flag @ 0x2608d10     mode flag iVar2 (== 1 skips the segment block)
  float64 arrays (element index):
    wake_seg_geometry @ 0x255fcf0  x plane of the segment block; via
                   +10000/+20000/+30000/+40000/+50000 strides: y, z,
                   scaled-x (inv_beta * x), y2, z2 of the per-element record
    wake_vertex_y @ 0x2573570  near-vertex y [i]
    wake_vertex_z @ 0x2586df0  near-vertex z [i]
    work_coords @ 0x259a670  far-vertex x (multiplied by inv_beta)
    wake_far_y @ 0x25adef0  far-vertex y [i] (rendered as a CONCAT44 pair)
    wake_far_z @ 0x25c1770  far-vertex z [i] (rendered as a CONCAT44 pair)
  constants (UNRESOLVED values; zero-initialised placeholders):
    const_zero @ 0x47a730      the 0.0 constant (halves verified elsewhere)
    distance_threshold @ 0x47a778  compared against the segment distance
    pass_count_total @ 0x26c5d48
    influence_threshold_b @ 0x47a6a0
    inv_beta_compressibility @ 0x26735c0  1/beta = 1/sqrt(1-M^2)
  callee outputs (this module's cells, passed to the callees):
    cross_out_norm @ 0x48ef68  + cross_out_1/2/3 @ 0x48ef70/78/80
                   (FUN_00419a04 outputs)
    line_out_x @ 0x48ef60, line_out_y @ 0x48ef58, line_out_z @ 0x48ef50
                   (line_influence_core outputs)

Calls:
  point_distance(a1..a6) — six value cells; returns the norm-like float10
                (single value in the existing translation).
  FUN_00419a04(a1..a6, o1..o4) — six input value cells, four output cells;
                cross products + norm outputs.
  line_influence_core(p1..p9, u4, int*, o1..o3, int*) — per the existing
                translation's signature (param_10 unused undefined4,
                param_11 _I32 control flag, param_12..14 _F64 outputs,
                param_15 _I32 mode flag).

Translation notes:
- All integer arithmetic is signed 32-bit; _i32 wraps.
- x87: float10 modelled as Python float (binary64); global rounding note.
- TYPE PUN (UNRESOLVED): the native passes caller param_9 (undefined4, by
  value) in the callee's param_11 slot, which the callee DEREFERENCES as an
  int pointer (FUN_0040ecb9 asm 0x40ecf4: MOV EDX,[EBP+0x30]; FILD [EDX]).
  The caller's param_9 is therefore modelled as an _I32 whose value IS the
  pointer/address value being passed; the true native semantics depend on
  what address the callers put in param_9 (likely a small-integer-as-address
  convention or a Ghidra signature artifact). param_8 maps to the callee's
  unused param_10 and is passed through verbatim.
- `in_ST0 = extraout_ST1` after point_distance is a Ghidra x87 artifact (the
  value left in ST1); it is only consumed by ffree() and never affects
  memory - modelled as a no-op and flagged.
- The iVar1/local_10 indices are used directly as element indices into the
  geometry arrays (caller asm uses [reg*0x8 + base] addressing throughout,
  e.g. 0x419584-0x4195b0, so the pseudo's `&SYMBOL + i` is element-unit
  pointer arithmetic).


Moved from the flat ``port_sync/FUN_00419564.py`` to
``pansym/influence/wake_network_influence.py`` (deep-refactor step 25,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_00419564.py``
is now a module-alias transition shim resolving to this
module object."""

from pansym.influence.cross_product_and_norm import cross_product_and_norm as cross_product_norm  # native 0x419a04
from pansym.influence.point_distance import point_distance  # native 0x412156 (exported)
from pansym.influence.line_influence_core import line_influence_core  # native 0x40ecb9 (exported)
from pansym.native.cells import SharedI32 as _SI32, SharedF64 as _SF64, SharedI32Arr as _SI32Arr, SharedF64Arr as _SF64Arr, SharedF32Arr as _SF32Arr  # VERIFY-stage shared native-cell store


def _i32(x):
    """Wrap to signed 32-bit, modelling x86 32-bit register arithmetic."""
    x &= 0xFFFFFFFF
    return x - 0x100000000 if x & 0x80000000 else x


class _I32:
    """One int32 slot; models a dword global or flag."""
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
    """One float64 cell; models a qword global, local, or accumulator."""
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
    """Sparse int32 array; index 0 is the native base (dword index)."""
    __slots__ = ("name", "cells")

    def __init__(self, name):
        self.name = name
        self.cells = {}

    def get(self, idx):
        return self.cells.get(_i32(idx), 0)

    def set(self, idx, v):
        self.cells[_i32(idx)] = _i32(v)


class _F64Arr:
    """Sparse float64 array; index 0 is the native base element."""

    __slots__ = ("name", "cells")

    def __init__(self, name):
        self.name = name
        self.cells = {}

    def get(self, idx):
        return self.cells.get(_i32(idx), 0.0)

    def set(self, idx, v):
        self.cells[_i32(idx)] = float(v)


# --- int32 arrays ----------------------------------------------------------------
seg_start_index = _SI32Arr(0x2608540)   # @ 0x2608540 (raw I2608540) (arena-backed: shared native array)
seg_end_index = _SI32Arr(0x2608928)       # @ 0x2608928 (raw I2608928) (arena-backed: shared native array)
seg_mode_flag = _SI32Arr(0x2608D10)       # @ 0x2608d10 (raw I2608d10) (arena-backed: shared native array)

# --- float64 arrays --------------------------------------------------------------
wake_seg_geometry = _SF64Arr(0x255FCF0)   # @ 0x255fcf0 (raw D255fcf0) (arena-backed: shared native array)
wake_vertex_y = _SF64Arr(0x2573570)           # @ 0x2573570 (raw D2573570) (arena-backed: shared native array)
wake_vertex_z = _SF64Arr(0x2586DF0)           # @ 0x2586df0 (raw D2586df0) (arena-backed: shared native array)
work_coords = _SF64Arr(0x259A670)   # @ 0x259a670 (raw D259a670) (arena-backed: shared native array)
wake_far_y = _SF64Arr(0x25ADEF0)                 # @ 0x25adef0 (raw D25adef0) (arena-backed: shared native array)
wake_far_z = _SF64Arr(0x25C1770)                 # @ 0x25c1770 (raw D25c1770) (arena-backed: shared native array)

# --- constants (zero-initialised placeholders; UNRESOLVED values) ------------------
const_zero = _F64()                  # @ 0x47a730  (0.0 constant, halves verified)
distance_threshold = _F64()          # @ 0x47a778  (UNRESOLVED value)
pass_count_total = _SF64(0x26C5D48)       # @ 0x26c5d48 (UNRESOLVED value) (arena-backed: shared 0x26c5d block)
influence_threshold_b = _F64()       # @ 0x47a6a0  (UNRESOLVED value)
inv_beta_compressibility = _SF64(0x26735C0)    # @ 0x26735c0 1/sqrt(1-M^2) (arena-backed: shared native cell)

# --- callee outputs (this module's cells) -----------------------------------------
cross_out_norm = _F64()    # @ 0x48ef68  FUN_00419a04 norm output
cross_out_1 = _F64()       # @ 0x48ef70
cross_out_2 = _F64()       # @ 0x48ef78
cross_out_3 = _F64()       # @ 0x48ef80
line_out_x = _F64()        # @ 0x48ef60  line_influence_core x output
line_out_y = _F64()        # @ 0x48ef58
line_out_z = _F64()        # @ 0x48ef50


def _fdiv(a: float, b: float) -> float:
    """x87 FDIV semantics: division never traps.  x/0 -> signed INF
    (0/0 or INF/INF -> NaN), matching the native FPU flag-only behavior."""
    import math as _m
    a = float(a); b = float(b)
    if b != 0.0:
        return a / b
    if a != a or b != b:
        return float('nan')
    if a == 0.0:
        return float('nan')
    neg = (_m.copysign(1.0, a) < 0.0) != (_m.copysign(1.0, b) < 0.0)
    return -float('inf') if neg else float('inf')



def _addr_of(p):
    """Address-of for pointer wrappers passed by value: the wrapped int
    slot IS the native address (small-integer-as-address convention, see
    the TYPE PUN note); plain values pass through."""
    a = getattr(p, "addr", None)
    if isinstance(a, int):
        return a
    if hasattr(p, "value"):
        v = p.value
        return v if isinstance(v, int) else 0
    return p



def wake_network_influence(param_1, param_2, param_3, param_4, param_5,
                           param_6, param_7, param_8, param_9) -> None:
    """Mirror of 0x419564..0x419a02.

    param_1/2/3/5/6/7: objects with a ``.value`` float attribute (native
    ``double *``). param_4: object with an int ``.value`` (native ``int *``).
    param_8/param_9: raw ints (native ``undefined4`` by value; see the
    TYPE PUN note in the module docstring).
    """
    # 0x419578-0x41959e: zero the three accumulators; read the indices.
    from pansym import trace as _trace
    _geo_trace = _trace.path("PANSYM_TRACE_GEO")
    param_5.value = const_zero.value
    iVar2 = param_4.value
    iVar1 = seg_start_index.get(param_4.value)
    param_6.value = const_zero.value
    local_10 = seg_end_index.get(iVar2)
    iVar2 = seg_mode_flag.get(param_4.value)
    param_7.value = const_zero.value
    local_c = iVar1
    if _geo_trace and param_4.value == 2:
        with open(_geo_trace, "a") as _gf:
            _gf.write("wake-head i1=%r i10=%r mode=%r\n"
                      % (iVar1, local_10, iVar2))
    if iVar2 != 1:
        # 0x4195b4-0x4195e6: point_distance segment distance.
        fVar4 = point_distance(
            _F64(wake_seg_geometry.get(iVar1)),
            _F64(wake_vertex_y.get(iVar1)),
            _F64(wake_vertex_z.get(iVar1)),
            _F64(wake_seg_geometry.get(local_10)),
            _F64(wake_vertex_y.get(local_10)),
            _F64(wake_vertex_z.get(local_10)))
        local_1c = float(fVar4)
        # in_ST0 = extraout_ST1 — UNRESOLVED x87 artifact (ffree-only).
        if _geo_trace and param_4.value == 2:
            with open(_geo_trace, "a") as _gf:
                _gf.write("wake-gates f4=%r i1=%r i10=%r i2flag=%r dist_t=%r\n"
                          % (fVar4, iVar1, local_10, iVar2,
                             distance_threshold.value))
        if distance_threshold.value <= fVar4:
            # 0x41961d-0x419654: local differences and the cross-product call.
            local_24 = (wake_seg_geometry.get(local_10)
                        - wake_seg_geometry.get(iVar1))
            local_2c = (wake_vertex_y.get(local_10)
                        - wake_vertex_y.get(iVar1))
            local_34 = (wake_vertex_z.get(local_10)
                        - wake_vertex_z.get(iVar1))
            local_3c = param_1.value
            local_44 = local_3c - wake_seg_geometry.get(iVar1)
            local_4c = param_2.value
            local_54 = local_4c - wake_vertex_y.get(iVar1)
            local_5c = param_3.value
            local_64 = local_5c - wake_vertex_z.get(iVar1)
            cross_product_norm(
                _F64(local_24), _F64(local_2c), _F64(local_34),
                _F64(local_44), _F64(local_54), _F64(local_64),
                cross_out_3, cross_out_2, cross_out_1, cross_out_norm)
            in_ST0 = _fdiv(cross_out_norm.value, local_1c)
            if in_ST0 < pass_count_total.value * influence_threshold_b.value:
                iVar2 = local_10 - local_c
                if 0 < iVar2:
                    pdVar3 = iVar1
                    while True:  # per-element integral (0x4196b2+)
                        local_24 = _F64(inv_beta_compressibility.value
                                        * wake_seg_geometry.get(pdVar3))
                        local_8 = _I32(0)
                        local_2c = _F64(wake_seg_geometry.get(pdVar3 + 10000))
                        local_34 = _F64(wake_seg_geometry.get(pdVar3 + 20000))
                        local_1c_v = _F64(inv_beta_compressibility.value
                                          * wake_seg_geometry.get(pdVar3 + 30000))
                        local_44 = _F64(wake_seg_geometry.get(pdVar3 + 40000))
                        local_54 = _F64(wake_seg_geometry.get(pdVar3 + 50000))
                        local_64 = _F64(inv_beta_compressibility.value * local_3c)
                        local_6c = _F64(local_4c)
                        local_74 = _F64(local_5c)
                        line_influence_core(
                            local_24, local_2c, local_34, local_1c_v,
                            local_44, local_54, local_64, local_6c,
                            local_74, param_8, _I32(_addr_of(param_9)),
                            line_out_x, line_out_y, line_out_z,
                            local_8)
                        if _geo_trace:
                            with open(_geo_trace, "a") as _gf:
                                _gf.write(
                                    "lic-loop p1=%r p4=%r p7=%r mode=%r "
                                    "out=(%r,%r,%r) n=%r\n"
                                    % (local_24.value, local_1c_v.value,
                                       local_64.value, local_8.value,
                                       line_out_x.value, line_out_y.value,
                                       line_out_z.value, iVar2))
                        pdVar3 = pdVar3 + 1
                        iVar2 = iVar2 + -1
                        param_5.value = line_out_x.value + param_5.value
                        param_6.value = line_out_y.value + param_6.value
                        param_7.value = line_out_z.value + param_7.value
                        if not (0 < iVar2):
                            break
            else:
                # 0x4197ba-0x419827: single far-element call.
                local_24 = _F64(inv_beta_compressibility.value
                                * wake_seg_geometry.get(iVar1))
                iVar2 = local_10 + -1
                local_2c = _F64(wake_vertex_y.get(iVar1))
                local_54 = _F64(wake_far_z.get(iVar2))
                local_34 = _F64(wake_vertex_z.get(iVar1))
                local_44 = _F64(wake_far_y.get(iVar2))
                local_6c = _F64(local_4c)
                local_74 = _F64(local_5c)
                local_8 = _I32(0)
                local_1c_v = _F64(inv_beta_compressibility.value
                                  * work_coords.get(iVar2))
                local_64 = _F64(inv_beta_compressibility.value * local_3c)
                line_influence_core(
                    local_24, local_2c, local_34, local_1c_v,
                    local_44, local_54, local_64, local_6c,
                    local_74, param_8, _I32(_addr_of(param_9)),
                    line_out_x, line_out_y, line_out_z,
                    local_8)
                param_5.value = line_out_x.value + const_zero.value
                param_6.value = line_out_y.value + const_zero.value
                param_7.value = line_out_z.value + const_zero.value
    # 0x419832-0x41998e: common tail — near-element contribution.
    from pansym import trace as _trace
    _geo_trace = _trace.path("PANSYM_TRACE_GEO")
    local_24 = _F64(inv_beta_compressibility.value
                    * wake_seg_geometry.get(local_10))
    local_8 = _I32(1)
    local_2c = _F64(wake_vertex_y.get(local_10))
    local_34 = _F64(wake_vertex_z.get(local_10))
    local_1c_v = _F64(inv_beta_compressibility.value
                      * work_coords.get(local_10))
    local_44 = _F64(wake_far_y.get(local_10))
    local_54 = _F64(wake_far_z.get(local_10))
    local_64 = _F64(inv_beta_compressibility.value * param_1.value)
    local_6c = _F64(param_2.value)
    local_74 = _F64(param_3.value)
    line_influence_core(
        local_24, local_2c, local_34, local_1c_v,
        local_44, local_54, local_64, local_6c,
        local_74, param_8, _I32(_addr_of(param_9)),
        line_out_x, line_out_y, line_out_z,
        local_8)
    if _geo_trace:
        with open(_geo_trace, "a") as _gf:
            _gf.write("lic-tail p1=%r p2=%r p3=%r p4=%r p5=%r p6=%r "
                      "p7=%r p8=%r mode=%r out=(%r,%r,%r)\n"
                      % (local_24.value, local_2c.value, local_34.value,
                         local_1c_v.value, local_44.value, local_54.value,
                         local_64.value, local_6c.value, local_8.value,
                         line_out_x.value, line_out_y.value,
                         line_out_z.value))
    param_5.value = line_out_x.value + param_5.value
    param_6.value = line_out_y.value + param_6.value
    param_7.value = line_out_z.value + param_7.value
    return


# Legacy aliases added by the RUNNABLE stage (raw-name importers).
FUN_00419564 = wake_network_influence  # legacy alias for raw importers
