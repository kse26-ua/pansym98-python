# PANSYM Python port — deep-refactor architecture design

Status: Phase A design document (no code changes). Baseline: battery 38/38
strict (`git tag strict-38of38`, commit 6e224ce), `pytest -q` 196 passed +
2 known pre-existing panel-114 failures.

Scope: restructure `port_sync/` (~610 flat modules, decompiled style,
`FUN_00406af4.py` etc., pure stdlib, Python 3.13) into an idiomatic
`pansym/` package with a solver architecture, for GitHub publication.
The port is bit-exact against native Pansym98.exe on all 38 curated cases;
this refactor must preserve that property at every step.

---

## 1. Non-negotiable invariants

These are load-bearing semantics, not cleanup targets. Every refactoring
step is gated on them (see section 7).

1. **Arena memory model.** The port emulates native flat memory:
   `pe_image.image_arena()` (one shared `_ImageArena` dict shadowing the PE
   image, with image-byte fallback reads via `PANSYM_IMAGE`), `crt_mem`
   (flat byte-addressed bump heap), `shared_cells` (SharedF64/SharedI32/...
   aliased native cells), `_ArenaView` / `("PTR", view, off)` tuples
   (descriptor_bridge, FUN_0044adf0). Aliasing is SEMANTIC:
   `scratch[2406] == packed[3006]` drove real behavior (cycle 36);
   the smoothing base 0x2507e98 aliases packed 0x2506bd8 (cycle 15);
   the bump-heap in-place realloc mirrors native CRT realloc (cycle 31).
   The refactored design keeps an explicit, documented memory-model layer
   (`pansym/native/`).
2. **x87 numeric semantics.** `x87fpu.py` encodes measured native FPU
   behavior: the double-double 80-bit family (`X`, `xadd/xsub/xmul/xdiv/
   xsqrt`, `xdot_reg/xdot_mem`) and the PC=53 family
   (`xadd53/xsub53/xmul53/xdiv53/xsqrt53`, fpcw=0x027F captured at the
   native stores, cycles 23-29). The 64-bit-significand transcendentals
   (`_sincos64` cycle 18, `_one_minus_fcos64_half` cycle 21, `_acos64`
   cycle 22, `_rn53_dec`, `math_wait_stub_op1b_st0` cycles 22/39) model
   FPATAN/FCOS/FSINCOS delivering UN-ROUNDED 64-bit ST0. This becomes
   `pansym/native/x87.py` + `pansym/native/crtmath.py`, documented as the
   "native numeric semantics" module. Precision context is PER STAGE
   (see section 8); never unify it.
3. **Operation order / association.** Many fixes were pure
   association-order: the f5 loop tail `ratio_term + (product + old)`
   (cycle 25), the three-term norms `l24^2 + (l14^2 + l1c^2)` (cycle 34)
   and `comp_a^2 + (comp_f^2 + comp_g^2)` (cycle 35), the converter
   unrolled step-by-4 (cycle 11), the writer n>=4 association
   `(((p3+p2)+p1)+p0)+acc` deliberately KEPT different from native
   sequential faddp (cycle 40, documented known limitation). Coding rule:
   **no refactoring pass may reorder, re-associate, or "simplify" a float
   expression transcribed from the native code.** Idiom passes touch
   control flow, names, and comments only.
4. **Env-gated trace hooks.** The `PANSYM_TRACE_*` / `PANSYM_DUMP_*` /
   `PANSYM_ARENA_WATCH` family (~80 variables across 38 modules) is the
   evidence infrastructure used by every cycle. A clean tracing facade
   (`pansym/trace.py`) replaces the ad-hoc `os.environ.get` checks, but
   every existing env var name keeps working unchanged.
5. **Bit-exactness gate.** Every step is one commit and must pass:
   - `python3 validation/run_port_battery_local.py --workers 4`
     (38/38 strict: input.ou byte-identical modulo CPU-time lines,
     res byte-exact), and
   - `python3 -m pytest -q` (196 passed + exactly the 2 known panel-114
     failures).
   Trace-hook inertness rule (from cycles 17-40): with all PANSYM_* trace
   vars unset, output must be byte-identical to the untraced run.

---

## 2. Pipeline map

Whole-solver stage map built from STATE.md (cycles 9-40), ROADMAP.md, and
the port source. Native addresses are the Ghidra function entries.
"Cycles" lists the port-sync cycles that established the stage semantics.

### 2.0 Process bootstrap (CRT entry)

| Piece | FUN / file | Native | Notes |
|---|---|---|---|
| CRT startup | `entry.py` (`crt_entry`), `FUN_0046DF90` | 0x46df90 | SEH frame, GetVersion, CRT init chain, argv |
| CRT init chain | FUN_004706b7, FUN_0046e094, FUN_0047050c, FUN_004703da, FUN_0047018d, FUN_004700d4, FUN_0046e227 | 0x4706b7.. | heap/io/argv/env/thread init |
| SEH filter + main dispatch | FUN_004789a0 (`seh_filter`), FUN_0046eab9 | 0x4789a0 | calls the Fortran main |
| FORRTL runtime init | FUN_00447ba0, FUN_00447d50 (`command_line_to_argv`) | 0x447ba0 | argv from command line |
| Exit path | FUN_0046e254 (`crt_exit`), FUN_0045c250 (`forrtl_exit_handler_drain`), `flsall.py` | 0x46e254 | ExitProcess stub raises SystemExit |

Proposed module: `pansym/native/crt.py`, `pansym/runtime/forrtl/init.py`.

### 2.1 Main program (solver orchestrator)

`FUN_004018c8` (0x4018c8..0x404db4) — the Fortran MAIN. Stage sequence
(native call sites in parentheses):

1. IO init, banner, input read (see 2.2).
2. `FUN_00427070()` (0x402a0b) — input card dispatch + whole geometry
   phase (2.3).
3. `FUN_00406af4()` (0x40391c) — influence matrix assembly + inversion
   (2.5/2.6).
4. Zero fills; `FUN_0040f664()` (0x403aef) — coupled iteration (2.7).
5. Optional `FUN_00406104()` (0x403b17, wake_coupling_flag) — nonlinear
   outer driver (2.4).
6. Refinement pass: `FUN_00404db8()` (0x403b4a, wake relaxation),
   `FUN_00408ab2` x3, `FUN_00406af4` (0x403b79), `FUN_0040f664` (0x403bba).
7. Inner iteration do-while: `FUN_004223f8` (0x403ea9),
   `FUN_00424732` (0x403eb1); viscous pass loop: `FUN_0041062a`
   (0x4041c8), `FUN_0040f664` (0x404256), `FUN_004223f8` (0x4042b9),
   `FUN_00424732` (0x4042d7); side passes `FUN_004267a4` (0x404301),
   `FUN_0042558c` (0x40443e).
8. Report writes, res append, DXF/3DO export, next-run alpha/beta/mach
   read, loop or stop.

Proposed module: `pansym/main.py` (+ `pansym/solver/driver.py` for the
iteration-loop pieces).

### 2.2 Input parsing (input.in reader)

Fortran READ path driven by main and by `FUN_00427070`:

| Role | FUN | Native |
|---|---|---|
| Card dispatch driver | FUN_00427070 (`input_card_dispatch_driver`) | 0x427070 |
| List-directed read items | FUN_00449050 (`open_unit_setup`), FUN_004495b0 (`sequential_transfer_machine`) | 0x449050/0x4495b0 |
| Record read driver | FUN_0045d200 | 0x45d200 |
| Input edit dispatch | FUN_0045a4d0 | 0x45a4d0 |
| Field converters | FUN_00462ee0 (`input_edit_to_double`), FUN_00463aa0, FUN_00463f20, FUN_00463f70, FUN_004643b0 | 0x462ee0.. |
| Decimal parse | FUN_0046a250 (`parse_decimal_string_to_double`, correctly-rounded strtod — exonerated cycle 20), FUN_0046d4c0 | 0x46a250 |
| Config normalization | in main (0x402734; viscous `config[13]` writer 0x464377 — viscous writer attempt 2) | — |

Proposed modules: `pansym/input/cards.py` (FUN_00427070),
`pansym/runtime/forrtl/read.py` + `pansym/runtime/forrtl/convert.py`.

### 2.3 Geometry pipeline (driven by FUN_00427070)

| Stage | FUN (role) | Native | Cycles |
|---|---|---|---|
| Geometry input assembly | FUN_00432360 (`geometry_input_assembly_driver`) | 0x432360 | — |
| Segment merge | FUN_00427bc1 (`panel_segment_merge_build`) | 0x427bc1 | 14 (candidate) |
| Section normalize/emit | FUN_0043fd18 (`section_profile_normalize_emit`) | 0x43fd18 | 20 (sin/cos swap fix) |
| Point-row interpolation | FUN_0042f99e (`point_row_interpolation_driver`) | 0x42f99e | — |
| Geometry record writer | FUN_0042e065 (`geometry_record_writer`) | 0x42e065 | — |
| W1 record build driver | FUN_0042b357 (`panel_record_build_driver`) | 0x42b357 | 15-21, 36 (strip angle), 38 |
| Three-axis rotation | FUN_0042aa02 (`three_axis_point_rotation`) | 0x42aa02 | 18 (PC=53 + 64-bit FSINCOS), 19 |
| Record rotations/scaling | FUN_00433e96, FUN_0043aa85, FUN_00433c84 (`scale_assembled_records`, dead on battery — cycle 17) | 0x433e96.. | 16, 17 |
| Spline knot build | FUN_0044191b (`spline_knot_table_build`) | 0x44191b | 22 (acos clamp), 38, 39 (FSUBR 64-bit) |
| Spline setup/eval | FUN_0043fa51 (`spline_second_derivative_setup`), FUN_0044178f (`knot_table_spline_eval`) | 0x43fa51/0x44178f | 22, 39 (both exonerated bit-exact) |
| Spacing tables | FUN_00441690 (`spacing_table_fill`), FUN_00441531 (`spacing_table_fill_fraction`) | 0x441690/0x441531 | 21 (64-bit FCOS) |
| Curve resample | FUN_0042acaa (`decimate_and_resample_curve`) | 0x42acaa | — |
| Smoothing | FUN_004352b7 (`smooth_row_records`; packed/smoothing arena alias) | 0x4352b7 | 15, 16, 36 |
| Smoothing phase D tail | FUN_00435034 (`chord_table_interpolate_3d`, via FUN_00435e68) | 0x435034 | 15, 16 |
| Normal engine | FUN_004338c5 (`quad_panel_normal_engine`; effectively binary64 — cycle 14) | 0x4338c5 | 13, 14, 38 |
| Normal fill pass | FUN_00433ad2 (`panel_normal_fill_pass`; 3x116 pass structure) | 0x433ad2 | 13-15, 38 |
| Normal dispatch/recompute | FUN_0043a7d9, FUN_0043eea6, FUN_0043b8a1 (`panel_geometry_process`) | 0x43a7d9.. | — |
| Strip/section fill | FUN_0043e5b2 (`network_record_strip_fill`), FUN_0043f58f (`strip_interpolation_finalize`), FUN_0043a8c4 | 0x43e5b2.. | — |
| Interpolation helpers | FUN_004342c8, FUN_004346ae, FUN_00434713, FUN_00434cc3, FUN_00440def, FUN_00441498 | 0x4342c8.. | — |

Proposed modules: `pansym/geometry/{assembly,segments,sections,records,
rotation,spline,smoothing,normals,strips,interpolation}.py`.

### 2.4 Wake / nonlinear outer driver

| Stage | FUN | Native | Notes |
|---|---|---|---|
| Nonlinear outer driver | FUN_00406104 | 0x406104 | does NOT call FUN_0041062a (item-4 correction) |
| Freestream setup | FUN_004127d8 (`freestream_flow_setup`) | 0x4127d8 | /57.29999923706055 conversion |
| Zero-Mach correction | FUN_004152ea (`zero_mach_correction_pass`) | 0x4152ea | |
| Surface update | FUN_004157a7 (`panel_surface_update_pass`) | 0x4157a7 | |
| Block influence accumulate | FUN_00416c05 (`block_influence_accumulate`) | 0x416c05 | |
| Row carry build | FUN_004165c0 (`panel_row_carry_build`) | 0x4165c0 | |
| Wake relaxation | FUN_00404db8 (STATE: wake relaxation, not viscous driver) | 0x404db8 | |
| Wake line extension | FUN_0043f39f (`wake_line_extension_builder`) | 0x43f39f | |

Proposed modules: `pansym/solver/outer.py`, `pansym/solver/wake.py`.

### 2.5 Influence matrix assembly

| Stage | FUN (role) | Native | Cycles |
|---|---|---|---|
| Assembly driver | FUN_00406af4 (assembly loop S84F/S898/S8C8/S997/S9F4/SE9B, sqrt-staging blocks SIB1-3, second-select block, smoothing chain; fpcw=0x027F everywhere captured) | 0x406af4 | 23, 24, 26, 27, 29 |
| Self-influence f5 | FUN_004137c3 (`panel_self_influence_f5`; PC=53 family, correction cross products, loop-tail association) | 0x4137c3 | 25, 28 |
| Config init | FUN_0041219b (`gunpack_config_init`) | 0x41219b | — |
| Reduced quadrilateral influence | FUN_00412b5e (`reduced_quadrilateral_influence`) | 0x412b5e | F5 attempts (0x414b13 fsubr accumulation) |
| Influence engine | FUN_00416e41 (`influence_engine`; fldcw 0x4179c8 — effective double) | 0x416e41 | 11 |
| Panel-pair dispatch | FUN_0040598f (calls FUN_00416e41 + kernels) | 0x40598f | — |
| Kernel integrals | FUN_0040d299, FUN_0040d657, FUN_0040e012, FUN_00408b00 | 0x40d299.. | — |
| Farfield tail | FUN_0041a2c5 (`influence_farfield_tail`), FUN_0040d1eb | 0x41a2c5 | — |
| Mirror split | FUN_0041a821 (`spanwise_mirror_split`), FUN_00420ab5 (`minmax_index_scan`) | 0x41a821 | — |
| Wake network influence | FUN_00419564 (`wake_network_influence`), FUN_0040ecb9 | 0x419564 | — |
| f32 narrowing converter | FUN_0040f36c (case-4 f64->f32 stream producer s3/s4) | 0x40f36c | 23, 30 |

Proposed modules: `pansym/influence/{assembly,self_influence,engine,
kernels,wake,narrow,config}.py`.

### 2.6 Matrix inversion

| Stage | FUN | Native | Cycles |
|---|---|---|---|
| Full-pivot inversion | FUN_004122f1 (`invert_full_pivot`; binary64 full-pivot division + target-minus-product elimination; post-inversion mA/mB/mC 0/10000 bit-exact both invocations) | 0x4122f1 | 30 (exonerated), Gram attempt 5 (representation rule) |
| Storage converter / pivot copy | FUN_0040bb55 (pure storage converter, no FP; pivot-division site carries no FP arithmetic — cycle 38) | 0x40bb55 | 9, 38 |

Proposed modules: `pansym/linalg/invert.py`, `pansym/linalg/storage.py`.

### 2.7 Coupled iteration

| Stage | FUN (role) | Native | Cycles |
|---|---|---|---|
| Coupled solve driver | FUN_0040f664 (`combine_unit_flow_solutions`): Gram-extrapolated unit solutions, mirror dots (0x40fe41), b9910 source plane copy, cae00 weights, writer pass 0x410315, binary64 dots (cycle 13) | 0x40f664 | 12, 13, 37, 38, 40 |

Writer facts to preserve: single writer pass on variant04; w0 2-ulp
residual inert (row-0 operand all-zero); n>=4 unrolled association
deliberately port-order (cycle 40 known limitation).

Proposed module: `pansym/solver/coupled.py`.

### 2.8 Viscous chain (inactive on the battery; translated, gated by config[13])

| Stage | FUN | Native |
|---|---|---|
| Mass-defect driver | FUN_0041062a | 0x41062a |
| Closure step / chain | FUN_00419a85, FUN_0040b433, FUN_0040be11 | 0x419a85.. |
| Closure dispatch | FUN_00419cb9 (`viscous_closure_chain`) | 0x419cb9 |
| Closure stages | FUN_0041aede, FUN_0041c703, FUN_0041ef0e, FUN_00421942, FUN_0041bab2 | 0x41aede.. |
| History smoothing | FUN_00419d24 (`smooth_viscous_history`) | 0x419d24 |
| Driver helper | FUN_0040b8dd | 0x40b8dd |
| Quadrature/table helpers | FUN_00420b8b, FUN_00420e49, FUN_00420f04, FUN_0042101d, FUN_0042112f, FUN_0042131e, FUN_004214c2, FUN_0042155e, FUN_0042173e, FUN_00421876, FUN_00420ab5, FUN_00420b41 | 0x420b8b.. |

Note: FUN_0041155e (station v-table producer, recovered in pansym_solver
helpers) has NO port_sync module — see open questions.

Proposed modules: `pansym/viscous/{driver,closure,quadrature}.py`.

### 2.9 Converter / report stage

| Stage | FUN (role) | Native | Cycles |
|---|---|---|---|
| Pressure/force/moment integrate + Cp writer + table-A converter + NBL summary + velocity tables | FUN_004223f8 (`pressure_force_moment_integrate`; group-table walk re-anchor, unrolled fill step-4, `_strip_norm`, `_area_norm`) | 0x4223f8 | 9, 10, 11, 30, 32, 34, 35 |
| Helper | FUN_00405c30 | 0x405c30 | — |
| Strip induction sweep (induced drag, LAMBDAEF; C_1_4PI image constant 0.07957746933150284 = 1/(4*pi_f32), NOT true 1/(4*pi)) | FUN_00424732 (`panel_strip_induction_sweep`) | 0x424732 | 33, 37 |
| Point-plane report | FUN_004267a4 | 0x4267a4 | 22 (op-0x1b consumer) |
| Contour band | FUN_0042558c, FUN_0042608a, FUN_004266b6 | 0x42558c.. | — |
| Descent link report | FUN_00426c35 | 0x426c35 | — |

Proposed modules: `pansym/report/{pressure,induction,contours,side}.py`.

### 2.10 Solution writer + FORRTL output / formatter

| Stage | FUN | Native | Cycles |
|---|---|---|---|
| Formatted write entry | FUN_00444f80, FUN_004455e0, FUN_0044c790, FUN_0044cde0, FUN_00446c90 (`encode_write_engine`) | 0x444f80.. | — |
| wseq transfer engine | FUN_00450ae0 (entry), FUN_00451020 (driver/window loop), FUN_00451f70, FUN_00451fb0, FUN_00452280, FUN_00452300, FUN_004525b0, FUN_00452960, FUN_00452cd0, FUN_004541a0, FUN_004544c0, FUN_00455430, FUN_004554f0 | 0x450ae0.. | 30, 31 |
| Record buffer grow | FUN_0045b710 (`unit_buffer_grow`; native extends heap-tail blocks IN PLACE — the crt_mem fix mirrors this) | 0x45b710 | 31 |
| Format interpreter/compiler | FUN_0045af20, FUN_00455780, FUN_004533a0, FUN_004536e0, FUN_00453b60, FUN_00453df0, FUN_00453e10, FUN_00453f10, FUN_0045b690 | 0x45af20.. | — |
| Field formatters | FUN_00462270 (`format_double_field`; signed kind-code test cycle 32), FUN_00462f40, FUN_00461a00..FUN_00463f20 family | 0x462270.. | 32, 34 (print path exonerated) |
| Number<->string | FUN_00467f60 + `_f67f60_header`, FUN_0046b510, FUN_0046a250 | 0x467f60.. | 20 |
| Unit management | FUN_00458cb0..FUN_0045d190 (UCB acquire/create/release), FUN_0044a820/FUN_0044adf0 (open dispatch; unit-open caches the cb+0x28 PTR tuple), FUN_0045dc00, FUN_00460490, FUN_004613b0 | 0x458cb0.. | 31, 40 |
| Record read (SCRATCH etc.) | FUN_0045d200 (`record_read_driver`), FUN_00450220 | 0x45d200 | — |
| Error reporting | FUN_00456760..FUN_00458cb0 (forrtl errors, stackwalk) | 0x456760.. | — |

Proposed modules: `pansym/runtime/forrtl/{io,write,read,format,convert,
errors,units}.py`.

### 2.11 CRT math stubs (native numeric semantics consumers)

| Stage | FUN | Native | Cycles |
|---|---|---|---|
| WAIT-stub op dispatch | FUN_0045c4d0, FUN_0045c910, FUN_0045c990, FUN_0045c490 | 0x45c4d0.. | — |
| op 0x15 cos / 0x16 sin / 0x18 sqrt / 0x1b acos | FUN_0044c007, FUN_0044c022, FUN_0044c058, FUN_0044c0ac (+`_acos64`, `math_wait_stub_op1b_st0`) | 0x44c007.. | 18, 21, 22, 39 |
| CRT transcendentals | FUN_0046ed3d (`crt_fcos`), FUN_0046ef5d (`crt_facos`; FPATAN 64-bit ST0, not PC-affected), FUN_0046eded, FUN_0046ee9d, FUN_0046f0fd, FUN_0046f1cd, FUN_0046f31d, FUN_0046f3ed, FUN_0046f4b2, FUN_0046f02d | 0x46ed3d.. | 22 |
| 64-bit-significand helpers | `_sincos64`/`_mul53` in FUN_0042aa02, `_one_minus_fcos64_half` in FUN_00441690, `_rn53_dec` — consolidate into `pansym/native/crtmath.py` (re-export shims keep current import sites) | — | 18, 21, 22, 39 |

Proposed modules: `pansym/native/crtmath.py`, `pansym/runtime/crt/math.py`.

### 2.12 Memory model + OS/CRT shims

| Piece | Files |
|---|---|
| Image arena | `pe_image.py` (`image_arena`, `read_va`, `PANSYM_IMAGE`, `PANSYM_ARENA_WATCH`) |
| Flat heap | `crt_mem.py` (bump heap; in-place tail realloc — cycle 31), `_malloc.py`, FUN_00470aa3..FUN_004712ec (sbh small-block heap), FUN_00459990/FUN_004599d0 (`heap_block_allocate/reallocate`) |
| Shared cells | `shared_cells.py` |
| Views / PTR tuples | `descriptor_bridge.py`, `_ArenaView` (currently defined in FUN_0044adf0) |
| KERNEL32 emulation | `kernel32_io.py`, Get*/Heap*/Free*/WideCharToMultiByte/SetHandleCount/GetStartupInfoA/GetStdHandle/GetFileType/GetVersion/GetModuleFileNameA stubs |
| CRT support | `__allmul/__allshl/__aulldiv/__aullrem/__ftol/__frnd/...`, FUN_0046xxxx crt_* family, `flsall.py`, `RtlUnwind.py` |
| Misc hardware/utility | FUN_004479e0 (`sleep_ms`), FUN_00447a00/00447a20 (`port_out/in`), FUN_00447a40 (`pc_beep`), FUN_00401804 (`beep_tone`), FUN_00401862 (`local_time_seconds`), FUN_00447b40 |
| DXF export | FUN_00401000 (`dxf_write_entities`), FUN_004014c7 (`dxf_write_3dface_coords`) |

Proposed modules: `pansym/native/{arena,heap,cells,views,kernel32,crt}.py`,
`pansym/export/dxf.py`, `pansym/util.py`.

---

## 3. Target package structure

```
port_sync/
  entry.py                      # thin runner shim -> pansym.native.crt:crt_entry (kept for the battery runner)
  pansym.py                     # REMOVED as flat module; console script moves to pansym/cli.py
  FUN_*.py, __*.py, ...         # transition shims only (module-alias idiom, section 5.2); removed at the end
  pansym/
    __init__.py                 # version, no imports (import-time side-effect free)
    __main__.py                 # python -m pansym input.in
    cli.py                      # console-script harness (today's pansym.py: chdir semantics, kernel32 install)
    main.py                     # FUN_004018c8 — solver orchestrator (stage sequence of section 2.1)
    trace.py                    # tracing facade (section 6); honors every PANSYM_* env var name
    native/
      __init__.py
      arena.py                  # pe_image.image_arena/_ImageArena, read_va, PANSYM_IMAGE/PANSYM_ARENA_WATCH
      views.py                  # _ArenaView, ("PTR", view, off) tuples, descriptor_bridge bridging
      cells.py                  # shared_cells SharedF64/SharedI32/SharedF32(+Arr) aliased native cells
      heap.py                   # crt_mem bump heap (in-place tail realloc), _malloc, sbh_* small-block heap
      x87.py                    # x87fpu: X double-double, xadd/xsub/... , PC=53 x*53 family, xdot_reg/xdot_mem
      crtmath.py                # WAIT-stub op dispatch + 64-bit-significand transcendentals
                                # (_sincos64, _acos64, _one_minus_fcos64_half, _rn53_dec, op1b _st0 pair)
      kernel32.py               # kernel32_io real-file-backed stubs + KERNEL32 import stubs
      crt.py                    # CRT startup/exit/argv/env/signal (entry.py chain, FUN_0046xxxx, __* helpers)
    runtime/
      __init__.py
      forrtl/
        __init__.py
        init.py                 # forrtl_runtime_init, argv, exit-handler drain
        units.py                # unit control blocks, open/close/inquire/rewind, name tables
        read.py                 # record_read_driver + list-directed/sequential read machines
        write.py                # wseq transfer engine, record grow/flush, encode engine
        format.py               # format compiler/interpreter + F/E/D/I/L field formatters
        convert.py              # binary<->decimal conversion (parse_decimal_string_to_double, format_double_to_string, f32 families)
        errors.py               # forrtl error reporting, stackwalk, message tables
    input/
      __init__.py
      cards.py                  # FUN_00427070 input_card_dispatch_driver (card parse + geometry phase driver)
    geometry/
      __init__.py
      assembly.py               # FUN_00432360 geometry_input_assembly_driver
      segments.py               # FUN_00427bc1 panel_segment_merge_build
      sections.py               # FUN_0043fd18 section_profile_normalize_emit
      records.py                # FUN_0042b357 panel_record_build_driver (W1), FUN_0042e065, FUN_0042f99e
      rotation.py               # FUN_0042aa02 three_axis_point_rotation, FUN_00433e96, FUN_0043aa85, FUN_00433c84 (dead-code stage kept)
      spline.py                 # FUN_0044191b, FUN_0043fa51, FUN_0044178f, FUN_00441690, FUN_00441531, FUN_0042acaa
      smoothing.py              # FUN_004352b7 smooth_row_records, FUN_00435034 phase-D, FUN_00435e68
      normals.py                # FUN_004338c5 engine, FUN_00433ad2 fill pass, FUN_0043a7d9, FUN_0043eea6, FUN_0043b8a1
      strips.py                 # FUN_0043e5b2, FUN_0043f58f, FUN_0043a8c4, FUN_0044360d
      interpolation.py          # FUN_004342c8, FUN_004346ae, FUN_00434713, FUN_00434cc3, FUN_00440def, FUN_00441498, FUN_004441498-class helpers
    influence/
      __init__.py
      assembly.py               # FUN_00406af4 (assembly loop, sqrt-staging SIB1-3, second-select, smoothing chain)
      self_influence.py         # FUN_004137c3 panel_self_influence_f5
      engine.py                 # FUN_00416e41 influence_engine, FUN_0040598f dispatcher
      kernels.py                # FUN_0040d299, FUN_0040d657, FUN_0040e012, FUN_00408b00, FUN_0041a2c5, FUN_0040d1eb
      wake.py                   # FUN_00419564, FUN_0040ecb9, FUN_0041a821, FUN_00420ab5
      reduced.py                # FUN_00412b5e reduced_quadrilateral_influence, FUN_0041219b gunpack_config_init
      narrow.py                 # FUN_0040f36c f64->f32 narrowing storage converter
    linalg/
      __init__.py
      invert.py                 # FUN_004122f1 invert_full_pivot
      storage.py                # FUN_0040bb55 storage converter / pivot copy
    solver/
      __init__.py
      coupled.py                # FUN_0040f664 combine_unit_flow_solutions (Gram weights, mirror dots, writer 0x410315)
      outer.py                  # FUN_00406104 + FUN_004127d8, FUN_004152ea, FUN_004157a7, FUN_00416c05, FUN_004165c0
      wake_relax.py             # FUN_00404db8 wake relaxation, FUN_0043f39f
    viscous/
      __init__.py
      driver.py                 # FUN_0041062a mass-defect driver, FUN_0040b8dd
      closure.py                # FUN_00419a85, FUN_0040b433, FUN_0040be11, FUN_00419cb9, FUN_0041aede,
                                # FUN_0041c703, FUN_0041ef0e, FUN_00421942, FUN_0041bab2, FUN_00419d24
      quadrature.py             # FUN_00420b8b family, FUN_0042155e/FUN_00421876 tables
    report/
      __init__.py
      pressure.py               # FUN_004223f8 converter + Cp writer + NBL summary + velocity tables, FUN_00405c30
      induction.py              # FUN_00424732 panel_strip_induction_sweep
      contours.py               # FUN_0042558c, FUN_0042608a, FUN_004266b6
      side.py                   # FUN_004267a4, FUN_00426c35
    export/
      __init__.py
      dxf.py                    # FUN_00401000, FUN_004014c7
    util.py                     # beep/time/sleep/port-io misc (FUN_00401804, FUN_00401862, FUN_004479e0, ...)
```

Every module keeps the native address and the original `FUN_xxxxxxxx`
name in its docstring header (traceability contract; the cycle evidence
in STATE.md references these names).

---

## 4. Memory-model layer design (`pansym/native/`)

The memory model is a first-class, documented layer, not an implementation
detail:

- `native/arena.py` — one shared `_ImageArena` per process
  (`image_arena()` singleton). Contract: byte-addressed dict; writes land
  in the dict shadow; reads of never-written addresses fall back to PE
  image bytes (`PANSYM_IMAGE`), then BSS zero. The `PANSYM_ARENA_WATCH`
  write/read watch stays here. Docstring must state the aliasing
  invariant with the two canonical examples (scratch[2406]==packed[3006],
  cycle 36; smoothing base aliases packed, cycle 15).
- `native/heap.py` — bump heap + sbh. Contract: 16-byte alignment idiom
  (`0x118&0x200`-style dword alignment), **in-place extension of
  heap-tail blocks on realloc** (native CRT realloc semantics, cycle 31),
  move-with-copy only for non-tail blocks; live-range backing
  zero-extension. Known limitation carried verbatim: the unit-open-cached
  `cb.ptrs[0x28]` PTR tuple goes stale on a non-tail move
  (unreachable in the battery — cycle 40).
- `native/views.py` — `_ArenaView` and the `("PTR", backing, off)` tuple
  convention. Tuples are immutable cursors; identity matters (they are
  cached in unit control blocks). Docstring documents the two repair
  points for the cycle-31 defect class and why the in-place fix was
  chosen.
- `native/cells.py` — Shared* cell classes: the multi-module aliasing
  convention (one object per native address, handed to every module that
  touches the cell). Rule: a native cell is created in exactly one place;
  everyone else imports the shared object.
- `native/x87.py` + `native/crtmath.py` — see invariant 2. Per-stage
  precision contexts are documented in a table in the `x87.py` docstring:
  effective-binary64 (PC=53) for FUN_0040f664 dots, FUN_00406af4
  assembly/smoothing/staging, FUN_004137c3, FUN_004223f8 fill,
  FUN_00424732 section 2, FUN_004338c5; 64-bit-significand
  transcendentals with un-rounded ST0 consumption for FSINCOS
  (FUN_0042aa02), FCOS (FUN_00441690/FUN_00441531), FPATAN/op-0x1b
  (FUN_0044191b first-loop clamp and third-loop FSUBR).

---

## 5. Tracing facade design (`pansym/trace.py`)

### 5.1 API

```python
# pansym/trace.py
enabled(name) -> bool          # cached env lookup, name without prefix
emit(name, event, **fields)    # JSONL to the per-hook sink, no-op when disabled
watch_range(name)              # arena watch interval parser (PANSYM_ARENA_WATCH)
```

- All ~80 existing env var names (`PANSYM_TRACE_*`, `PANSYM_DUMP_*`,
  `PANSYM_ARENA_WATCH`, `PANSYM_DEBUG_MAIN`, `PANSYM_STOP_AFTER_*`,
  `PANSYM_WATCH_*`, `PANSYM_K32_SWEEP_LOG`, `PANSYM_IMAGE`, ...) keep
  working unchanged; the facade reads the same variables. A registry dict
  in `trace.py` lists every supported name, its module, and its cycle
  origin — this doubles as the evidence-hook inventory.
- Env is read once at import (same semantics as today); `emit` is a
  single cheap `if` when disabled. Inertness gate: env-off run
  byte-identical ou/res (per cycles 17-40 practice).

### 5.2 Migration shim idiom (used by every move step)

When `FUN_00406af4.py` moves to `pansym/influence/assembly.py`, the old
file becomes a one-line module alias, NOT a `from ... import *`
re-export (star imports freeze rebinding of module globals and break the
shared-cell conventions):

```python
# FUN_00406af4.py  (transition shim)
import sys as _sys, importlib as _il
_sys.modules[__name__] = _il.import_module("pansym.influence.assembly")
```

This makes the old name resolve to the SAME module object: attribute
reads/writes, `from FUN_x import name`, and `import FUN_x as m` all stay
live. Repo-root tests (`test_port_*.py` insert `port_sync/` into
`sys.path` and import flat names) keep passing unmodified. Shims are
removed only in the final phase, in the same commit that updates the
tests' imports.

---

## 6. Refactoring sequence (each step = ONE battery-gated commit)

Gate per step: `python3 validation/run_port_battery_local.py --workers 4`
(38/38 strict) AND `python3 -m pytest -q` (196 + 2 known). Steps are
ordered safest-first. Phases 1-3 are pure moves/renames: **no float
expression may be edited** (not even whitespace inside an expression).

### Phase 0 — Baseline freeze (2 steps)

1. Record baseline (battery JSON, pytest counts) in
   `docs/refactor/PROGRESS.md`; confirm tag `strict-38of38`.
2. Add `test_port_module_map.py`: imports every port module, snapshots
   the PANSYM_* env-var inventory and the flat-module list. This is the
   guard rail for all later steps.

### Phase 1 — Package skeleton + native layer (8 steps)

3. Create `port_sync/pansym/` skeleton (empty `__init__.py` files only).
4. `x87fpu.py` -> `pansym/native/x87.py` (+ shim).
5. `pe_image.py` -> `pansym/native/arena.py` (+ shim).
6. `crt_mem.py`, `_malloc.py`, sbh family -> `pansym/native/heap.py` (+ shims).
7. `shared_cells.py` -> `pansym/native/cells.py` (+ shim).
8. `descriptor_bridge.py` + `_ArenaView` extraction -> `pansym/native/views.py`
   (FUN_0044adf0 keeps a re-import alias).
9. `kernel32_io.py` + KERNEL32 stub modules -> `pansym/native/kernel32.py`.
10. CRT startup/exit/argv/env family + `entry.py` chain ->
    `pansym/native/crt.py`; `entry.py` becomes a thin runner (battery
    entry point unchanged).

### Phase 2 — FORRTL runtime (6 steps)

11. Unit management (UCB acquire/create/release, open/close/inquire) ->
    `runtime/forrtl/units.py`.
12. wseq write engine + buffer grow + flush -> `runtime/forrtl/write.py`.
13. Read path (record_read_driver, transfer machines) ->
    `runtime/forrtl/read.py`.
14. Format compiler/interpreter + field formatters ->
    `runtime/forrtl/format.py` (FUN_00462270 moved verbatim).
15. Binary<->decimal conversion -> `runtime/forrtl/convert.py`
    (`_f67f60_header` becomes `convert_tables.py`).
16. FORRTL errors/stackwalk + init/exit -> `runtime/forrtl/errors.py`,
    `runtime/forrtl/init.py`.

### Phase 3 — Solver stages (12 steps)

17. `pansym/util.py` + `export/dxf.py` (leaf modules first).
18. CRT math stubs + 64-bit transcendentals -> `native/crtmath.py` +
    `runtime/crt/math.py` (consolidate `_sincos64`/`_acos64`/
    `_one_minus_fcos64_half`/`_rn53_dec`; original modules re-import).
19. Input: `input/cards.py` (FUN_00427070) — moved as one unit with its
    geometry-phase call sites intact.
20. Geometry A: `geometry/spline.py` (6 modules).
21. Geometry B: `geometry/rotation.py` + `geometry/records.py`.
22. Geometry C: `geometry/smoothing.py` + `geometry/normals.py`.
23. Geometry D: `geometry/{assembly,segments,sections,strips,
    interpolation}.py`.
24. Influence A: `influence/self_influence.py` + `influence/reduced.py`.
25. Influence B: `influence/engine.py` + `influence/kernels.py` +
    `influence/wake.py`.
26. Influence C: `influence/assembly.py` (FUN_00406af4) +
    `influence/narrow.py`; `linalg/{invert,storage}.py`.
27. Solver: `solver/coupled.py` (FUN_0040f664), `solver/outer.py`,
    `solver/wake_relax.py`.
28. Viscous: `viscous/{driver,closure,quadrature}.py`.
29. Report: `report/{pressure,induction,contours,side}.py`; main ->
    `pansym/main.py`.

### Phase 4 — Naming / docstring passes (8 steps, one per package)

30-37. Per package (`native`, `runtime/forrtl`, `input`+`geometry`,
`influence`, `linalg`+`solver`, `viscous`, `report`+`export`, `main`):
add semantic function names (`panel_self_influence_f5 = FUN_004137c3`
style aliases inside the module), normalize docstrings (English,
native address, cycle references), keep every `FUN_xxxxxxxx` binding.
No code-motion, no expression edits.

### Phase 5 — Idiom passes (6 steps)

38-43. Per package group: remove genuinely dead locals, convert
transcription artifacts that cannot touch float semantics (e.g.
`while True` + break -> for loops ONLY where the loop bounds are integer
and the body is unchanged), consolidate duplicated `_i32`/`_u32` helpers
into `pansym/native/cells.py` re-exports. Explicitly forbidden: touching
any float expression, any `& U32` mask, any loop trip-count arithmetic,
any dict iteration that feeds numeric output.

### Phase 6 — Trace facade (4 steps)

44. Land `pansym/trace.py` with the full env-var registry (no call-site
    changes yet); add facade self-tests (env-off inertness).
45. Convert `native/` + `runtime/forrtl/` call sites to the facade.
46. Convert `geometry/` + `influence/` + `solver/` call sites.
47. Convert `report/` + remaining call sites; delete the last ad-hoc
    `os.environ.get("PANSYM_...")` outside `trace.py`.

### Phase 7 — Entry point / packaging polish (4 steps)

48. `pansym/__main__.py` + `pansym/cli.py`; retire flat `pansym.py`;
    update `pyproject.toml` console script.
49. Update `validation/run_port_battery_local.py` to invoke
    `python -m pansym` (keeping `entry.py` working); update
    `pansym.spec` (PyInstaller) module enumeration.
50. Remove transition shims; update `test_port_*.py` imports to the
    package paths (same commit); module-map test updated.
51. README/VALIDATION refresh for the new layout; final full gate +
    fresh-clone verification.

**Total: 51 steps** (2 + 8 + 6 + 12 + 8 + 6 + 4 + 4 + 1 buffer for the
module-map test in step 2 counted within Phase 0). Expect 45-55 commits;
each individually revertable with `git revert` without touching any other
step.

---

## 7. Risk register

| # | Risk | Mechanism | Guard |
|---|---|---|---|
| 1 | Float op reordering / re-association | Idiom pass "simplifies" `a + (b + c)` to `a + b + c`, hoists a subexpression, or swaps operand order; 1-ULP drifts amplify through cancellation chains (cycle 25: ~1e5x) | Coding rule (invariant 3): moves/renames never edit expressions; diff review rule "any changed line inside a float expression = reject"; battery + ULP regression tests after every step |
| 2 | Association-order "fixes" | A well-meaning pass aligns the writer n>=4 association with native sequential faddp (cycle 40 documented difference, invisible on the battery) | Section 8 list; the port order is load-bearing-by-decision; changes require a failing curated case first (evidence-before-fix rule) |
| 3 | u32 wrap semantics lost | Removing `& 0xFFFFFFFF` / `_i32()` "redundant" masks; Python ints are unbounded, native wraps (cycle 32: signed-vs-unsigned kind-code test) | Masks are verbatim-frozen; `test_port_eformat_sign.py`-style tests; idiom passes may not touch integer expressions either in phases 1-3 |
| 4 | Arena aliasing broken | Constructing a second arena, copying cells, or "deduplicating" the scratch/packed overlay (cycles 15, 36) | `image_arena()` singleton contract in `native/arena.py`; module-map test asserts one arena instance; `shared_cells` single-creation rule |
| 5 | bytearray/heap aliasing + realloc semantics | "Improving" `heap_realloc_addr` to always move+copy, or changing alignment | Cycle-31 in-place tail-extension contract documented in `native/heap.py`; `test_port_wseq_grow_inplace.py` gates |
| 6 | PTR tuple identity / stale cursor | Re-interning, copying, or re-creating cached `("PTR", view, off)` tuples (cb.ptrs[0x28], cycle 31/40) | `native/views.py` documents tuple immutability + the cached-cursor sites; no changes to FUN_0044adf0/FUN_0044a820 caching behavior |
| 7 | Module-global rebinding via shim | `from shim import *` freezes values; later rebinding in the real module invisible to importers | Mandatory module-alias shim idiom (section 5.2); forbidden-shim-pattern lint in `test_port_module_map.py` |
| 8 | Import order / circular imports | Decompiled modules import lazily inside functions; package `__init__.py` that eagerly imports submodules can create cycles or change import-time side effects | All `__init__.py` empty; lazy imports kept verbatim in phases 1-3; battery after every move |
| 9 | Trace hook loss or rename | Moving a module drops an env check or renames a var; evidence scripts silently produce nothing | Env-var registry in `trace.py` + inventory snapshot test; inertness proof per Phase-6 step (env-off byte-identical) |
| 10 | lru_cache key change on transcendentals | `_sincos64` cache keyed by angle BITS; changing to value keys conflates +0.0/-0.0 (cycle 19 identity at -0.0 is load-bearing) | Keys stay bit-exact (`struct` bits); `test_port_rotation_fsincos.py` gates |
| 11 | Dict iteration order | Refactor changes insertion order of an arena/cell dict that some loop iterates | Rule: numeric output paths never iterate the arena; code review + battery |
| 12 | Formatter drift | FUN_00462270/FUN_00467f60 depend on exact bit manipulation and the image constant tables (`_f67f60_header`) | Moved verbatim (steps 14-15); `test_port_eformat_sign.py`, NBL/AREA norm tests gate |
| 13 | Image-constant substitution | Replacing image-byte constants with computed values (C_1_4PI = 1/(4*pi_f32) image bytes, NOT 1/(4*pi) — cycle 37; C_47AB98 = 2pi image bytes) | Constants keep image-byte provenance comments; `test_port_spline_fsubr64.py` gates |
| 14 | Test harness breakage | `test_port_*.py` import flat names via sys.path; moving without shims breaks 196 tests | Shims land in the same commit as each move; test import update deferred to step 50 |
| 15 | Battery runner breakage | Runner invokes `port_sync/entry.py` with `PANSYM_IMAGE` | `entry.py` stays a working runner until step 49; runner update is its own gated step |

---

## 8. What NOT to refactor (load-bearing oddities)

1. **Arena aliasing overlays** — scratch[2406]==packed[3006] (cycle 36);
   smoothing base 0x2507e98 aliases packed 0x2506bd8 (cycle 15);
   `0x652c90` transform-target aliasing of input_x/panel2 records
   (cycle 20/21 analysis). No copying, no deduplication.
2. **Bump-heap in-place tail realloc** (cycle 31) and the unit-open-cached
   `cb.ptrs[0x28]` tuple (cycle 40 known limitation — kept, documented).
3. **Per-stage x87 precision contexts** — effective-binary64 (PC=53)
   stages vs 64-bit-significand transcendental stages (section 4 table).
   Never unify; never convert a PC=53 stage to the double-double family
   or vice versa (cycles 13, 23-29, 37: each direction measured wrong
   somewhere).
4. **Association orders** — f5 loop tail `ratio_term + (product + old)`
   (cycle 25); `_strip_norm` `l24^2 + (l14^2 + l1c^2)` (cycle 34);
   `_area_norm` `comp_a^2 + (comp_f^2 + comp_g^2)` (cycle 35); writer
   n>=4 `(((p3+p2)+p1)+p0)+acc` KEPT as-is (cycle 40 decision);
   converter unrolled step-by-4 (cycle 11).
5. **Un-rounded 64-bit ST0 consumption** — op-0x1b FPATAN: first-loop
   clamp FCOMP/FSUB and third-loop FSUBR consume the un-rounded value
   (`math_wait_stub_op1b_st0`, cycles 22/39); FCOS in the station
   generators consumed un-rounded (cycle 21); FSINCOS 64-bit products
   (cycle 18). The `math_wait_stub_op1b` (hi-only) vs `_st0` (pair)
   distinction is semantic.
6. **Image-byte constants** — C_1_4PI = 0.07957746933150284 (cycle 37);
   C_47AB98 (2pi image bytes); `6.2831853` constant; `/57.29999923706055`
   (proven list); `_f67f60_header` tables. No "constant cleanup".
7. **`_strip_angle(dy, dz) = -atan2(dy, dz) + 0.0`** — the `+ 0.0` is the
   IEEE `0.0 - (+0.0) = +0.0` normalization (cycle 36). Do not simplify.
8. **Identity chains kept verbatim** — FUN_0043fd18 normalize
   `((nx-(+0.0))*1.0+(+0.0))-(-0.0)` (cycle 20: NOT algebraically
   simplified; the slot identities are partially unresolved and recorded
   in the module evidence comment).
9. **Dead-on-battery code paths kept** — FUN_00433c84 scale stage
   (aux_pass_flag_e8 == 0, cycle 17); SIB2/SIB3 staging blocks on the
   80-bit model (no fpcw evidence obtainable, cycle 27); bd88-block
   rotation (angle -0.0 identity, cycle 19); FUN_004352b7 alternate
   branches. No deletion, no speculative "fixes" (each needs its own
   capture first).
10. **E-format signed kind-code test** — `-1 < _i32(cell_sign[0])`
    (cycle 32). The `_i32` wrap is the native `test eax,eax / jl`.
11. **Op-code side effects of math stub calls** — e.g. the op-0x15 stub
    call kept in FUN_00441690 even where the value comes from
    `_one_minus_fcos64_half` (cycle 21).
12. **UNRESOLVED markers** (~1,109 lines across 398 modules) — they are
    the documentation of what is modelled vs translated. Keep (and carry
    into the new docstrings).
13. **f32 narrowing boundaries** — FUN_0040f36c case-4 demotion, the f32
    streams s3/s4, and the binary32 storage rules are semantics, not
    precision bugs (cycles 23, 30).
14. **The two known panel-114 test failures** — pre-existing, protected;
    no refactoring step may "fix" or silence them.
15. **Trace env var names** — the entire PANSYM_* family (section 5.1).

---

## 9. Open questions (functions not classifiable from the knowledge base)

The following port modules have no semantic name in their docstrings and
no cycle evidence assigning them a role; they are provisionally grouped
by call-graph position only. Each needs a docstring-level classification
(read of the translated body) before its Phase-3 move; none blocks the
design.

| Module | Callers | Provisional grouping |
|---|---|---|
| FUN_0040598f | FUN_00404db8, FUN_004157a7, FUN_0042608a, FUN_004267a4, FUN_004152ea | influence panel-pair dispatcher (calls FUN_00416e41 + kernel family) |
| FUN_00405c30 | FUN_004223f8 | report-stage helper |
| FUN_00408ab2 | main (x3, refinement pass) | small stdcall helper, role unknown |
| FUN_00408b00 | FUN_0040d299, FUN_00416e41, FUN_0040d657 | influence kernel helper |
| FUN_0040b433 | FUN_00419a85 | viscous closure chain |
| FUN_0040b8dd | FUN_0041062a | viscous driver helper |
| FUN_0040be11 | FUN_0040b433 | viscous closure chain |
| FUN_0040d1eb | FUN_0041a2c5, FUN_004157a7 | float64 scalar table init (0x00d88e20 block) |
| FUN_0040d299 / FUN_0040d657 / FUN_0040e012 | FUN_0040598f, FUN_00416c05, FUN_00416e41 | influence kernel integrals |
| FUN_0040ecb9 | FUN_00419564 | wake-network influence kernel |

Additional open items:

- **JET.3do writer identity** — JET.3do is a deterministic output file
  (byte-identical in the native re-baseline), but the knowledge base does
  not name its producing FUN (candidates: FUN_0042e065
  `geometry_record_writer`, the DXF family). Classify before the Phase-3
  export step.
- **FUN_0041155e** (station v-table producer, recovered in
  `pansym_solver.py` helpers) has NO port_sync module; the port's viscous
  chain is the literal translation without the recovered helpers. Decide
  during Phase 3 whether `viscous/` documents this gap in its package
  docstring (recommended) or ports the helpers.
- **FUN_00401804/FUN_00401862/FUN_004479e0/FUN_00447a00/00447a20/
  FUN_00447a40** (beep/time/sleep/port-io) — hardware-era utilities;
  confirm they are unreachable in the battery before grouping into
  `util.py` (reachability probe, same recipe as cycle 27).
- **`FUN_0046DF90.py` vs `entry.py`** — both carry the CRT entry; confirm
  which is canonical at step 10 and keep exactly one implementation.
