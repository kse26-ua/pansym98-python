"""panel_normal_fill_pass (FUN_00433ad2) — polished translation of
Pansym98.exe code at 0x433ad2.

Native address range: 0x433ad2 .. 0x433c84 (exclusive end), 434 addresses,
12 basic blocks (Ghidra 12.2).
Native signature:  undefined FUN_00433ad2()  [unknown]
Callers:           0x427070 (input_card_dispatch_driver), 0x43a7d9.
Callees:           quad_panel_normal_engine (0x4338c5, polished — this
                   stream); shares that module's 0x65c3xx cells as the one
                   physical storage.

Semantics:
  For every point of every row (group_size_table rows, row_selector_row[k]
  points each), loads the 12 quad-corner coordinates out of the
  geometry_plane_01 per-point record block, runs quad_panel_normal_engine,
  and stores centroid, (possibly negated) unit normal, the projection
  normalizer and |diag1| back into the record block.

Translation notes (preserved verbatim from the raw translation):
- All offsets verified against the listing.  The negative-sign branch:
  native 0x433c0a-0x433c11: CMP iVar1,1; JNZ -> plain; CMP EDI(iVar6),
  iVar2; JLE -> plain — so negate iff (iVar1 == 1 && iVar2 < iVar6),
  exactly Ghidra's rendering (iVar6 starts at 2 and steps +2 per point).
- The result stores at +0x36a98/+0x3a910/+0x3e788/+0x42600/+0x4a2f0 are
  relative to the pre-advance puVar4: the native advances EBX by 8 first
  and then stores at EBX+0x36a90/... (== puVar4+0x36a98/...), matching the
  pseudo.
- The quad_panel_normal_engine argument/result globals (0x65c3xx cells)
  are referenced through that module so both units share one storage (the
  native globals are one physical memory).
- UNRESOLVED: none.


Moved from the flat ``port_sync/FUN_00433ad2.py`` to
``pansym/geometry/panel_normal_fill_pass.py`` (deep-refactor step 22,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_00433ad2.py``
is now a module-alias transition shim resolving to this
module object."""

import pansym.geometry.quad_panel_normal_engine as _engine  # native 0x4338c5 (polished, this stream);
from pansym.native.cells import SharedI32 as _SI32, SharedF64 as _SF64, SharedI32Arr as _SI32Arr, SharedF64Arr as _SF64Arr, SharedF32Arr as _SF32Arr  # VERIFY-stage shared native-cell store
                               # its module globals are the 0x65c3xx cells


class _I32:
    __slots__ = ("value",)

    def __init__(self, value: int = 0):
        self.value = value

    # pointer-deref interop: callees modelled with the [0] cell
    # convention read/write *param through subscript.
    def __getitem__(self, idx):
        return self.value

    def __setitem__(self, idx, v):
        self.value = v
class _I32Arr:
    __slots__ = ("name", "cells")

    def __init__(self, name: str):
        self.name = name
        self.cells = {}

    def __getitem__(self, idx: int) -> int:
        return self.cells.get(idx, 0)

    def __setitem__(self, idx: int, v: int) -> None:
        self.cells[idx] = v


class _F64Arr:
    __slots__ = ("name", "cells")

    def __init__(self, name: str):
        self.name = name
        self.cells = {}

    def __getitem__(self, idx: int) -> float:
        return self.cells.get(idx, 0.0)

    def __setitem__(self, idx: int, v: float) -> None:
        self.cells[idx] = float(v)


group_size_table = _SI32(0x24E2E00)     # @ 0x24e2e00 (row count) (arena-backed: shared native cell)
row_selector_row = _SI32Arr(0x24E33A4)   # @ 0x24e33a4 (per-row count) (arena-backed: shared native array)
geometry_plane_01 = _SF64Arr(0x2677770)  # @ 0x2677770 (per-point (arena-backed: shared native array)
#                                     records, stride 8)

# quad_panel_normal_engine argument/result block (physical 0x65c3xx cells):
panel_centroid_x = _engine.panel_centroid_x        # @ 0x65c360
panel_centroid_y = _engine.panel_centroid_y        # @ 0x65c368
panel_centroid_z = _engine.panel_centroid_z        # @ 0x65c370
panel_normal_x = _engine.panel_normal_x            # @ 0x65c378
panel_normal_y = _engine.panel_normal_y            # @ 0x65c380
panel_normal_z = _engine.panel_normal_z            # @ 0x65c388
normal_projection_norm = _engine.normal_projection_norm  # @ 0x65c3f0
diag_vector1_norm = _engine.diag_vector1_norm      # @ 0x65c3f8
diag_vector2_norm = _engine.diag_vector2_norm      # @ 0x65c400
corner1_x = _engine.corner1_x                      # @ 0x65c390
corner2_x = _engine.corner2_x                      # @ 0x65c398
corner3_x = _engine.corner3_x                      # @ 0x65c3a0
corner4_x = _engine.corner4_x                      # @ 0x65c3a8
corner1_y = _engine.corner1_y                      # @ 0x65c3b0
corner2_y = _engine.corner2_y                      # @ 0x65c3b8
corner3_y = _engine.corner3_y                      # @ 0x65c3c0
corner4_y = _engine.corner4_y                      # @ 0x65c3c8
corner1_z = _engine.corner1_z                      # @ 0x65c3d0
corner2_z = _engine.corner2_z                      # @ 0x65c3d8
corner3_z = _engine.corner3_z                      # @ 0x65c3e0
corner4_z = _engine.corner4_z                      # @ 0x65c3e8


def panel_normal_fill_pass() -> None:
    # 0x433ade-0x433af1: setup.
    local_c = 0
    local_10 = group_size_table.value
    in_ST0 = 0.0
    if 0 < group_size_table.value:
        local_14 = 0                     # &row_selector_row
        while True:  # do { ... } while (0 < local_10)
            iVar1 = row_selector_row[local_14]
            iVar2 = row_selector_row[local_14 + -0x168]
            if 0 < iVar2:
                iVar6 = 2
                puVar4 = local_c         # element base of geometry_plane_01
                iVar5 = iVar2
                while True:  # do { ... } while (0 < iVar5)
                    # 0x433b24-0x433b70: load the 12 input doubles.
                    corner1_x.value = geometry_plane_01[puVar4 + 1]        # +8
                    local_c = local_c + 1
                    corner2_x.value = geometry_plane_01[puVar4 + -1998]    # -0x3e70
                    corner3_x.value = geometry_plane_01[puVar4 + 3999]     # +0x7cf8
                    corner4_x.value = geometry_plane_01[puVar4 + 2000]     # +16000
                    corner1_y.value = geometry_plane_01[puVar4 + 7997]     # +0xf9e8
                    corner2_y.value = geometry_plane_01[puVar4 + 5998]     # +0xbb70
                    corner3_y.value = geometry_plane_01[puVar4 + 11995]    # +0x176d8
                    corner4_y.value = geometry_plane_01[puVar4 + 9996]     # +0x13860
                    corner1_z.value = geometry_plane_01[puVar4 + 15993]    # +0x1f3c8
                    corner2_z.value = geometry_plane_01[puVar4 + 13994]    # +0x1b550
                    corner3_z.value = geometry_plane_01[puVar4 + 19991]    # +0x270b8
                    corner4_z.value = geometry_plane_01[puVar4 + 17992]    # +0x23240
                    # ffree(in_ST0): FPU housekeeping only
                    _engine.quad_panel_normal_engine()
                    # VERIFY iteration-18 instrumentation (env-gated):
                    # log the 12 corner inputs + 3 centroid outputs of the
                    # first engine calls for native diffing.
                    from pansym import trace as _trace
                    _cp = _trace.path("PANSYM_TRACE_33AD2_CORNERS")
                    if _cp:
                        _st = getattr(panel_normal_fill_pass, "_corn", 0)
                        import json as _json
                        if _st == 0:
                            _f = open(_cp, "w")
                            panel_normal_fill_pass._cornf = _f
                        _f = panel_normal_fill_pass._cornf
                        _f.write(_json.dumps({
                            "i": _st + 1,
                            "cx": [corner1_x.value, corner2_x.value,
                                   corner3_x.value, corner4_x.value],
                            "cy": [corner1_y.value, corner2_y.value,
                                   corner3_y.value, corner4_y.value],
                            "cz": [corner1_z.value, corner2_z.value,
                                   corner3_z.value, corner4_z.value],
                            "cent": [panel_centroid_x.value,
                                     panel_centroid_y.value,
                                     panel_centroid_z.value],
                            "nrm": [panel_normal_x.value,
                                    panel_normal_y.value,
                                    panel_normal_z.value],
                            "proj": normal_projection_norm.value,
                            "d1": diag_vector1_norm.value,
                            "d2": diag_vector2_norm.value,
                        }) + "\n")
                        panel_normal_fill_pass._corn = _st + 1
                    # 0x433b76-0x433b8e: store the three centroid sums.
                    geometry_plane_01[puVar4 + 21990] = panel_centroid_x.value  # +0x2af30
                    geometry_plane_01[puVar4 + 23989] = panel_centroid_y.value  # +0x2eda8
                    geometry_plane_01[puVar4 + 25988] = panel_centroid_z.value  # +0x32c20
                    # 0x433c0a-0x433c11: negate iff iVar1 == 1 && iVar2 < iVar6.
                    if iVar1 == 1 and iVar2 < iVar6:
                        geometry_plane_01[puVar4 + 27987] = -panel_normal_x.value  # +0x36a98
                        geometry_plane_01[puVar4 + 29986] = -panel_normal_y.value  # +0x3a910
                        dVar3 = -panel_normal_z.value
                    else:
                        geometry_plane_01[puVar4 + 27987] = panel_normal_x.value
                        geometry_plane_01[puVar4 + 29986] = panel_normal_y.value
                        dVar3 = panel_normal_z.value
                    iVar6 = iVar6 + 2
                    iVar5 = iVar5 + -1
                    geometry_plane_01[puVar4 + 31985] = dVar3              # +0x3e788
                    geometry_plane_01[puVar4 + 33984] = normal_projection_norm.value  # +0x42600
                    in_ST0 = diag_vector1_norm.value
                    geometry_plane_01[puVar4 + 37982] = abs(in_ST0)        # +0x4a2f0
                    # VERIFY FIX: puVar4 is an ELEMENT cursor (every offset
                    # above is element-sized: 0x2af30/8 = 21990 etc.).  The
                    # native EBX byte pointer steps +8 bytes = +1 ELEMENT
                    # per point; stepping +8 elements here scattered the
                    # centroid/normal stores 8 records apart and left
                    # KONTROLNIH rows 2..116 reading zero.
                    puVar4 = puVar4 + 1
                    if not (0 < iVar5):
                        break
            local_10 = local_10 + -1
            local_14 = local_14 + 1
            if not (0 < local_10):
                break
    # ffree(in_ST0): FPU housekeeping only
    return


FUN_00433ad2 = panel_normal_fill_pass  # legacy alias used by FUN_00427070
