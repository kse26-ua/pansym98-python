"""Regression test: FUN_00424732 section-1 induction-sweep transcription.

Cycle-33 evidence (validation/debug/indvel_table_20261127/):
- native disassembly (native_strip_loop_disasm.txt,
  native_correction_block_disasm.txt, native_section2_disasm.txt,
  native_report_disasm.txt): the six sqrt arguments of the section-1
  strip loop are FULL 3-plane squared distances
  (d1^2)*scale_sq_sq + d2^2 + d3^2 — the d3 pair uses the POSITIVE
  offsets +0x1f3c/+0xf9e (fld [reg+0xf9e0]/[reg+0x7cf0], e.g.
  0x424883-0x42489d) or +0x1f3b/+0xf9d for the previous-point
  correction pairs (fld [reg+0xf9d8]/[reg+0x7ce8], 0x4249a2-0x4249ba);
  the previous-point correction sums are scaled by [EBP-0x50] =
  strip_point_weights[b_idx]*0.5 (fmul [ebp-0x50] at 0x424a35 and
  0x424b33), NOT by sqrt(arg1); the strip accumulator cell is element
  cnt+1 of the 0x66f290 array (fstp [ebx-0x8] with ebx = 0x66f2a0+8*cnt
  at 0x42480d, [ecx-0x8] at 0x424955, [eax-0x8] at 0x424a3b); the
  corner copies land at element cnt+1 (fstp [ecx*8+0x66dc18] etc. at
  0x424b82-0x424bb8) from source rows point_hi+2 (fld
  [edx*8+0x671358] with edx = point_hi+1 at 0x424b7b).
- port arena dump (arena_dump_mixed.txt): pre-fix port state — corner
  planes filled only at element 2, accumulator at elements 1/2
  (0.61479/0.605734), report row 2 all zeros.
- offline simulation (simulate_fix.py output, section1_sim_output.txt)
  over the captured input arrays reproduces the native ou table values
  to all printed digits: GVOR row1 0.494107 (sim 0.4941072658057661),
  row2 0.493547 (sim 0.49354654180563917); native reference ou lines
  517-518 archived in native_505_522.txt / native_515_521.txt.

The pre-fix port dropped the d3 plane pair from all six sqrt args,
scaled the correction arms by sqrt(arg1), and shifted the accumulator
and corner-copy indices one element low — producing the all-zero
second induced-velocity table row and wrong row-1 columns 3-5.

These tests stage the captured native input arrays (section1_fixture.json)
and pin the section-1 arena side effects; they FAIL on the pre-fix
transcription.
"""
import base64
import json
import struct
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import pansym.report.induction as sweep
from pansym.native.arena import image_arena

_FIXTURE = (Path(__file__).resolve().parent
            / "fixtures" / "section1_fixture.json")

# strip loop read window relative to the coords base 0x268afd0: element
# indices [-0x2edc, +0x1f3c+115] (the negative indices alias the cells
# below the array — native reads flat memory there too).
_COORDS_LO = 0x268AFD0 - 0x176E0
_COORDS_HI = 0x268AFD0 + 8 * 8120
_WEIGHTS_LO = 0x261CD60
_WEIGHTS_HI = 0x261CD60 + 8 * 200


def _w_f64(arena, addr, value):
    for k, b in enumerate(struct.pack("<d", float(value))):
        arena[(addr + k) & 0xFFFFFFFF] = b


def _w_i32(arena, addr, value):
    v = int(value) & 0xFFFFFFFF
    for k in range(4):
        arena[(addr + k) & 0xFFFFFFFF] = (v >> (8 * k)) & 0xFF


def _r_f64(arena, addr):
    return struct.unpack(
        "<d", bytes(arena.get((addr + k) & 0xFFFFFFFF, 0) & 0xFF
                    for k in range(8)))[0]


def _stage(fx):
    arena = image_arena()
    _w_i32(arena, 0x24E2E00, fx["group_size_table"])
    for i in range(2):
        _w_i32(arena, 0x24E2E04 + 4 * i, fx["row_point_counts"][i])
        _w_i32(arena, 0x24E2E04 + 4 * (i + 0x168), fx["flags"][i])
        _w_i32(arena, 0x24E2E04 + 4 * (i + 0x4EC), fx["extras"][i])
    _w_f64(arena, 0x26735C0, fx["inv_beta"])
    # section-2/report scalar cells (sweep-entry snapshot,
    # sweep_snapshots.json)
    _w_f64(arena, 0x26C5D48, fx["pass_count_total"])
    _w_f64(arena, 0x26C5D40, fx["state_scale_divisor"])
    _w_f64(arena, 0x2673538, fx["mirror_plane_offset"])
    _w_i32(arena, 0x26C5DC0, fx["mirror_pass_selector_a"])
    _w_i32(arena, 0x26C5DC4, fx["mirror_pass_selector_b"])
    _w_i32(arena, 0x26C5DA0, fx["carry_copy_row_count"])
    for k, b in enumerate(base64.b64decode(fx["coords_bytes_b64"])):
        arena[_COORDS_LO + k] = b
    for k, b in enumerate(base64.b64decode(fx["weights_bytes_b64"])):
        arena[_WEIGHTS_LO + k] = b
    for k in range(5):
        _w_f64(arena, 0x671350 + 8 * k, fx["sx0"][k])
        _w_f64(arena, 0x671728 + 8 * k, fx["sx1"][k])
        _w_f64(arena, 0x6722B0 + 8 * k, fx["sy0"][k])
        _w_f64(arena, 0x672688 + 8 * k, fx["sy1"][k])
    return arena


def _run_sweep():
    fx = json.loads(_FIXTURE.read_text())
    arena = _stage(fx)
    # the report engines are irrelevant to the section-1 side effects
    # under test; stub them so the sweep runs standalone.
    saved = (sweep.FUN_00444f80, sweep.FUN_004455e0)
    sweep.FUN_00444f80 = lambda *a, **k: None
    sweep.FUN_004455e0 = lambda *a, **k: None
    try:
        sweep.panel_strip_induction_sweep()
    finally:
        sweep.FUN_00444f80, sweep.FUN_004455e0 = saved
    return fx, arena


def test_strip_strengths_land_at_native_cells():
    fx, arena = _run_sweep()
    # native accumulator cells: element cnt+1 of the 0x66f290 array.
    assert _r_f64(arena, 0x66F290 + 8 * 2) == fx["expect_P2"]
    assert _r_f64(arena, 0x66F290 + 8 * 3) == fx["expect_P3"]


def test_corner_copies_land_at_native_cells():
    fx, arena = _run_sweep()
    # native corner slots: element cnt+1 (0x66dc18 + 8*cnt etc.).
    assert _r_f64(arena, 0x66DC10 + 8 * 2) == fx["expect_cornerA2"]
    assert _r_f64(arena, 0x66DC10 + 8 * 3) == fx["expect_cornerA3"]
    assert _r_f64(arena, 0x66ECF0 + 8 * 3) == fx["expect_cornerD3"]


def test_row_totals_match_strengths():
    fx, arena = _run_sweep()
    assert _r_f64(arena, 0x5F7B08) == fx["expect_totals0"]
    assert _r_f64(arena, 0x5F7B08 + 8) == fx["expect_totals1"]


def test_report_row2_cells_nonzero():
    # the ou 517-518 defect: pre-fix report row 2 read all-zero cells.
    fx, arena = _run_sweep()
    assert _r_f64(arena, 0x66DC10 + 8 * 3) != 0.0   # corner A row 2
    assert _r_f64(arena, 0x66F290 + 8 * 3) != 0.0   # strength row 2
