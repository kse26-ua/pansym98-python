"""pansym.report — converter / report stage (ARCHITECTURE.md section 2.9).

Pressure/force/moment integration + Cp writer + table-A converter +
NBL summary + velocity tables (pressure_force_moment_integrate
FUN_004223f8 with its probe helpers report_geometry_probe_driver
FUN_00405c30 and stage_boundary_reset FUN_00408ab2), the strip
induction sweep (induction.py, panel_strip_induction_sweep
FUN_00424732), the contour band (contour_band_driver FUN_0042558c,
contour_row_march FUN_0042608a, cubic_hermite_eval FUN_004266b6) and
the side reports (point_plane_report FUN_004267a4,
record_descent_link_report FUN_00426c35).

All modules are semantic-named individuals: the pressure/contours/side
merges were rejected per the collision rule (merge_safety3, session 6 —
_F64 / _Cell32 class mirrors and the mutable DAT_0047a8d8 mirror);
induction.py is the single-module architecture target.
"""
