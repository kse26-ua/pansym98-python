"""trace — PANSYM_ evidence-hook facade (Phase 6, step 44).

No native code address: this module is port-side evidence infrastructure
(ARCHITECTURE.md invariant 4 and section 5), not a translation of native
code.

The PANSYM_ environment-variable family is the project's binary64
evidence infrastructure: every hook site in the solver reads one of the
87 registered variables and, when it is set, emits a trace/dump in a
site-specific format consumed by the analysis scripts under
validation/debug/.  This module centralizes the CHECK mechanism only:

- every variable name keeps working unchanged (same semantics, same
  output bytes, same gating behavior — the registry below is the
  inventory, mirrored by the frozen set in test_port_module_map.py);
- reads are LIVE (no caching): each call re-reads os.environ, exactly
  like the ad-hoc ``os.environ.get(...)`` sites being replaced.  Read
  TIMING is therefore a property of the call site, not of this module:
  a facade call at module scope keeps the site's import-time read
  semantics, a call inside a function keeps its per-call semantics.
  Conversions in steps 45-47 must keep the call at the same scope as
  the env read it replaces;
- with no PANSYM_ variables set the facade is inert: ``enabled`` is
  False, ``path`` is None, ``append`` writes nothing and creates no
  file, ``watch_range`` is None — byte-identical output to a no-hook
  build (the cycles 17-40 inertness rule).

API
---
enabled(name) -> bool
    Truthiness of the variable, identical to
    ``bool(os.environ.get(name))``: unset and empty string are False,
    any other value (including "0") is True.  Covers the boolean gate
    sites (``if os.environ.get(name):``).
path(name) -> str | None
    The exact variable value (None when unset, "" when set empty).
    Covers path-valued hooks and the import-time cached sites
    (``_TRACE_X = os.environ.get(name)`` at module scope becomes
    ``_TRACE_X = trace.path(name)`` — still an import-time read).
append(name, text) -> bool
    The dominant emit pattern: when the variable names a path, open it
    in append mode (default encoding, exactly like the current sites),
    write ``text``, close; returns True when written.  Byte-identical
    to the ``if os.environ.get(name): with open(os.environ[name], "a")
    as f: f.write(text)`` idiom.  Sites with persistent handles, "w"
    opens, side-file naming or stdout JSON emitters keep their own
    emit mechanics and convert only the env read.
watch_range(name) -> tuple[int, int] | None
    Parser for the arena-watch range spec ("LO-HI", hex, split on the
    first dash), mirroring the arena.py import-time parse.

Registry
--------
REGISTRY maps every supported variable name to a Hook(subsystem, kind,
timing, sites, description):

- subsystem: the package group of the primary hook site(s);
- kind: "flag" (value used only for truthiness), "path" (value is a
  file path), "spec" (structured value: range / address list / count),
  "control" (gate that changes control flow, e.g. SystemExit), or
  "config" (not a trace hook: PANSYM_IMAGE);
- timing: where the current sites read the variable — "import"
  (module scope), "call" (inside functions), or "import+call";
- sites: package-relative paths of every current hook site;
- description: one line, derived from the hook site.

The registry is verified against the frozen inventory and the live
tree scan by test_port_trace_facade.py.
"""

import os as _os
from collections import namedtuple as _namedtuple

Hook = _namedtuple("Hook", ("subsystem", "kind", "timing", "sites",
                            "description"))


def enabled(name):
    """Live boolean gate: ``bool(os.environ.get(name))``, no caching."""
    return bool(_os.environ.get(name))


def path(name, default=None):
    """Live value read: the exact variable value, ``default`` when unset.

    Mirrors ``os.environ.get(name, default)`` exactly (a set-but-empty
    value returns "" — the default applies only when the name is unset).
    """
    return _os.environ.get(name, default)


def append(name, text):
    """Append ``text`` to the file named by the variable; no-op when unset.

    Mirrors the dominant hook idiom (open(path, "a"), one write, close)
    byte-for-byte.  Returns True when a write happened.
    """
    target = _os.environ.get(name)
    if not target:
        return False
    with open(target, "a") as _f:
        _f.write(text)
    return True


def watch_range(name):
    """Parse a "LO-HI" hex range spec; None when unset or dash-less.

    Mirrors the arena.py import-time parse of the arena-watch variable
    (split on the FIRST dash, both halves int(x, 16)).
    """
    spec = _os.environ.get(name, "")
    if spec and "-" in spec:
        _lo, _hi = spec.split("-", 1)
        return (int(_lo, 16), int(_hi, 16))
    return None


# ---------------------------------------------------------------------------
# Env-var registry: the 87-name evidence-hook inventory (frozen; guarded by
# test_port_module_map.py and test_port_trace_facade.py).  Grouped by
# subsystem; sites are package-relative paths current at step 44.
# ---------------------------------------------------------------------------

REGISTRY = {
    # ---- native (memory model / CRT / kernel32) --------------------------
    "PANSYM_ARENA_WATCH": Hook(
        "native", "spec", "import+call",
        ("pansym/native/arena.py", "pansym/solver/coupled.py"),
        "Hex LO-HI address range; arena writes (and reads, unless the "
        "writes-only flag is set) touching the range are logged with stack "
        "traces to arena_watch.log; coupled.py adds MARK/PROBE pass "
        "markers to the same file."),
    "PANSYM_WATCH_WRITES_ONLY": Hook(
        "native", "flag", "import",
        ("pansym/native/arena.py",),
        "Suppress read logging of the watched arena range (Gram-dot reads "
        "would flood the log); writes stay logged."),
    "PANSYM_IMAGE": Hook(
        "native", "config", "call",
        ("pansym/native/arena.py",),
        "PE image path override: first candidate for the arena image-byte "
        "fallback reads (not a trace hook; the battery sets it)."),
    "PANSYM_EXIT_TRACE": Hook(
        "native", "flag", "call",
        ("pansym/native/crt_exit_common.py",),
        "On a nonzero ExitProcess code, append the exit code and a stack "
        "trace to stm_trace.log."),
    "PANSYM_TRACE_BARE_SQRT": Hook(
        "native", "flag", "call",
        ("pansym/native/crtmath.py",),
        "Print the caller site of each discarded-ST0 sqrt_wait_stub call "
        "to stderr (enumerates the remaining discarded-ST0 sites)."),
    "PANSYM_K32_SWEEP_LOG": Hook(
        "native", "path", "call",
        ("pansym/native/kernel32.py",),
        "Write the KERNEL32 stub sweep results of kernel32.install() to "
        "the given path."),
    "PANSYM_TRACE_WMEM": Hook(
        "native", "path", "call",
        ("pansym/native/kernel32.py",),
        "Log emulated-memory writes into the 0x20002000..0x20010000 "
        "window (address, length, payload tail) as text."),
    "PANSYM_TRACE_WFILE": Hook(
        "native", "path", "call",
        ("pansym/native/kernel32.py",),
        "Log every WriteFile (handle, path, length, payload) as text."),
    "PANSYM_TRACE_RSEQ": Hook(
        "runtime/forrtl", "path", "call",
        ("pansym/native/kernel32.py",
         "pansym/runtime/forrtl/data_transfer_mode_entry.py",
         "pansym/runtime/forrtl/implied_do_transfer_driver.py",
         "pansym/runtime/forrtl/record_read_driver.py",
         "pansym/runtime/forrtl/unformatted_block_record_read.py",
         "pansym/linalg/storage.py"),
        "Shared read/record sequence log across the ReadFile, FORRTL "
        "read-driver, transfer-driver and storage-converter sites."),
    "PANSYM_DEBUG_MAIN": Hook(
        "native", "flag", "call",
        ("pansym/native/seh_filter.py",),
        "Wrap the main-solver call so any exception appends a traceback "
        "to main_debug.log before propagating."),
    "PANSYM_TRACE_BRIDGE": Hook(
        "native", "path", "call",
        ("pansym/native/views.py",),
        "Descriptor-bridge staging trace (stage_float/stage_dword and "
        "bridge_descriptor_cells cell dumps) as text."),

    # ---- runtime/forrtl --------------------------------------------------
    "PANSYM_DFLT_TRACE": Hook(
        "runtime/forrtl", "flag", "call",
        ("pansym/runtime/forrtl/sequential_transfer_machine.py",),
        "Default-format HEAD trace (lc/fcb3/l1c) to head.log."),
    "PANSYM_EDIT_TRACE": Hook(
        "runtime/forrtl", "flag", "call",
        ("pansym/runtime/forrtl/sequential_transfer_machine.py",),
        "Input-edit dispatch trace (format tag/width) to stm_trace.log."),
    "PANSYM_FATAL_TRACE": Hook(
        "runtime/forrtl", "flag", "call",
        ("pansym/runtime/forrtl/format_interpreter_loop.py",
         "pansym/runtime/forrtl/forrtl_error_formatter.py",
         "pansym/runtime/forrtl/record_grow_flush_write.py",
         "pansym/runtime/forrtl/write_record_value.py"),
        "Print stack traces and error state at the FORRTL fatal/error "
        "exits (format-token reject, severe formatter, invalid record "
        "mode, write _ErrorExit)."),
    "PANSYM_FMT_DUMP": Hook(
        "runtime/forrtl", "spec", "call",
        ("pansym/runtime/forrtl/sequential_transfer_machine.py",),
        "Dump the first N format-item descriptors to stm_trace.log; N is "
        "the integer value of the variable (default 1)."),
    "PANSYM_FMT_DUMP_N": Hook(
        "runtime/forrtl", "spec", "call",
        ("pansym/runtime/forrtl/sequential_transfer_machine.py",),
        "Mutable counter for the FMT_DUMP limit: read and incremented in "
        "os.environ by the hook itself (the one env-writing hook)."),
    "PANSYM_FMT_TRACE": Hook(
        "runtime/forrtl", "flag", "call",
        ("pansym/runtime/forrtl/format_interpreter_loop.py",),
        "Format-interpreter opcode/dispatch trace to fmt_trace.log."),
    "PANSYM_FMT_TRACE2": Hook(
        "runtime/forrtl", "flag", "call",
        ("pansym/runtime/forrtl/format_interpreter_loop.py",),
        "Format-interpreter input/state trace (cursor + state words) to "
        "fmt2_trace.log."),
    "PANSYM_RRD_TRACE": Hook(
        "runtime/forrtl", "flag", "call",
        ("pansym/runtime/forrtl/record_read_driver.py",),
        "Record-read driver state dumps (op/cursor words/record head) to "
        "stm_trace.log."),
    "PANSYM_SCAN_TRACE": Hook(
        "runtime/forrtl", "flag", "call",
        ("pansym/runtime/forrtl/sequential_transfer_machine.py",),
        "Scan-phase allocbuf trace (buffer head bytes) to stm_trace.log."),
    "PANSYM_STM_TRACE": Hook(
        "runtime/forrtl", "flag", "call",
        ("pansym/runtime/forrtl/sequential_transfer_machine.py",),
        "Transfer-machine state trace (tag/scanw/cursor words) to "
        "stm_trace.log."),
    "PANSYM_STM_TRACE2": Hook(
        "runtime/forrtl", "flag", "call",
        ("pansym/runtime/forrtl/sequential_transfer_machine.py",),
        "Transfer-machine HEAD trace (fcb3/fcb2/tag/flags) to "
        "stm2_trace.log."),
    "PANSYM_DUMP_FMT_ENTRY": Hook(
        "runtime/forrtl", "path", "call",
        ("pansym/runtime/forrtl/format_double_field.py",),
        "JSONL of every format_double_field call: value bits + field "
        "descriptor (width/scale/frac/exp)."),
    "PANSYM_TRACE_EFMT": Hook(
        "runtime/forrtl", "path", "call",
        ("pansym/runtime/forrtl/format_double_field.py",),
        "E-emit sign-decision cell JSONL (the cycle-32 signed kind-code "
        "evidence hook)."),
    "PANSYM_TRACE_DIP": Hook(
        "runtime/forrtl", "path", "call",
        ("pansym/runtime/forrtl/write_record_value.py",),
        "Descriptor-item pointer/field trace (ptr/f_58/f_50/f_4c/tag) as "
        "text."),
    "PANSYM_TRACE_GROW": Hook(
        "runtime/forrtl", "path", "call",
        ("pansym/runtime/forrtl/write.py",),
        "unit_buffer_grow record-buffer grow trace (in-place tail "
        "extension vs move, cycle-31 evidence) as text."),
    "PANSYM_TRACE_LIS": Hook(
        "runtime/forrtl", "path", "call",
        ("pansym/runtime/forrtl/wseq_lis_acquire.py",
         "pansym/runtime/forrtl/wseq_lis_write_engine.py"),
        "List-directed unit acquire/record/item trace (buffer cursor "
        "windows) as text."),

    # ---- input -----------------------------------------------------------
    "PANSYM_TRACE_TBL": Hook(
        "input", "path", "call",
        ("pansym/input/cards.py",),
        "Debug report 2 (12-field window): JSON dump of the card-dispatch "
        "table state read back through the image arena."),

    # ---- geometry --------------------------------------------------------
    "PANSYM_STRIP_TRACE": Hook(
        "geometry", "flag", "call",
        ("pansym/geometry/sections.py",),
        "Section/strip pass ENTER/exit traces (sidx/mode/sign/count) to "
        "stm_trace.log (six sites in section_profile_normalize_emit)."),
    "PANSYM_TRACE_33AD2_CORNERS": Hook(
        "geometry", "path", "call",
        ("pansym/geometry/panel_normal_fill_pass.py",),
        "Corner data of the first engine calls as JSON; the file is "
        "opened once (mode w) and the handle kept on the function."),
    "PANSYM_TRACE_W1COPY": Hook(
        "geometry", "flag", "import",
        ("pansym/geometry/panel_record_build_driver.py",),
        "W1 copy/rotation events (rot/store bit patterns) as JSON lines "
        "on stdout — the divergent-store trace between the xfm loop and "
        "the W1 copy."),
    "PANSYM_TRACE_FAM6": Hook(
        "geometry", "flag", "import",
        ("pansym/geometry/panel_record_build_driver.py",),
        "Binary64 capture of every write to record_family_06 element 5 "
        "(assembled_records[3005], native 0x24f07c8) as JSON lines on "
        "stdout."),
    "PANSYM_TRACE_SRCTAB": Hook(
        "geometry", "flag", "call",
        ("pansym/geometry/panel_record_build_driver.py",),
        "Source-table dump (record_copy_source head bit patterns) as "
        "JSON on stdout."),
    "PANSYM_TRACE_SCALE": Hook(
        "geometry", "flag", "import",
        ("pansym/geometry/scale_assembled_records.py",),
        "Scaling-stage events as JSON lines on stdout (the cycle-17 "
        "dead-on-battery stage)."),
    "PANSYM_TRACE_352B": Hook(
        "geometry", "flag", "import",
        ("pansym/geometry/smooth_row_records.py",),
        "Smoothing row/pass events (row starts, spans, group sizes) as "
        "JSON lines on stdout (cycle-16 evidence)."),
    "PANSYM_TRACE_4191B": Hook(
        "geometry", "flag", "import",
        ("pansym/geometry/spline_knot_table_build.py",),
        "Spline knot-table build events as JSON lines on stdout."),
    "PANSYM_SHAR_DEBUG": Hook(
        "geometry", "path", "import",
        ("pansym/geometry/strip_interpolation_finalize.py",),
        "Capture per-panel area contributions: JSONL to the path, plus "
        ".table/.gp side files."),

    # ---- influence -------------------------------------------------------
    "PANSYM_TRACE_6AF4_F5": Hook(
        "influence", "path", "import",
        ("pansym/influence/assembly.py",),
        "f5 self-influence operand trace; side files .groups (entry "
        "group-table state) and .preinv (pre/post-inversion mA)."),
    "PANSYM_TRACE_MA_ASM": Hook(
        "influence", "path", "import",
        ("pansym/influence/assembly.py",),
        "Influence-matrix assembly control-cell trace (mA assembly, "
        "diffed against the native cdb operand capture)."),
    "PANSYM_TRACE_MA_ASM_CELLS": Hook(
        "influence", "spec", "import",
        ("pansym/influence/assembly.py",),
        "Comma-separated hex addresses replacing the default MA_ASM "
        "control-cell set (e.g. a single pinned plane-0 store)."),
    "PANSYM_TRACE_C21": Hook(
        "influence", "path", "call",
        ("pansym/influence/assembly.py",),
        "c21 multiply-accumulate operand JSON per assembly store."),
    "PANSYM_TRACE_GEO": Hook(
        "influence", "path", "call",
        ("pansym/influence/assembly.py",
         "pansym/influence/wake_network_influence.py"),
        "Geometry fill/store trace (fill15996 and friends) as text."),
    "PANSYM_TRACE_GEO_LIC": Hook(
        "influence", "path", "call",
        ("pansym/influence/line_influence_core.py",),
        "Per-call line-influence log (one open handle per call) as text."),
    "PANSYM_TRACE_SE9B_S": Hook(
        "influence", "path", "call",
        ("pansym/influence/assembly.py",),
        "Full sqrt-staging state dump for the iteration whose plane-0 "
        "store hits the pinned cell."),
    "PANSYM_TRACE_SMOOTH": Hook(
        "influence", "path", "call",
        ("pansym/influence/assembly.py",),
        "Smoothing-chain store trace as text."),
    "PANSYM_TRACE_SMOOTH_ADDR": Hook(
        "influence", "spec", "call",
        ("pansym/influence/assembly.py",),
        "Hex store address filter: when set, only the matching smoothing "
        "store (of the four unrolled-group elements) is logged."),
    "PANSYM_TRACE_F36C": Hook(
        "influence", "path", "call",
        ("pansym/influence/narrow.py",),
        "f64->f32 narrowing converter call trace (selector/counters) as "
        "text."),
    "PANSYM_TRACE_F36C_TAB": Hook(
        "influence", "path", "call",
        ("pansym/influence/narrow.py",),
        "Full f64 source rows of the case-4 narrowing calls as JSONL "
        "(the cycle-23 native f64tab.log diff)."),
    "PANSYM_TRACE_F36C_APPEND": Hook(
        "influence", "path", "call",
        ("pansym/influence/narrow.py",),
        "Append-mode row-loop log of the narrowing converter."),
    "PANSYM_TRACE_WSEQ": Hook(
        "influence", "path", "call",
        ("pansym/influence/narrow.py",),
        "Unit-2 wseq record JSONL (descriptor dims + staged data head, "
        "for the native 13456-byte record stream diff)."),
    "PANSYM_TRACE_WSEQ_FULL": Hook(
        "influence", "flag", "call",
        ("pansym/influence/narrow.py",),
        "Include the full f32 frame payload in the WSEQ records."),
    "PANSYM_TRACE_F5LOOP": Hook(
        "influence", "path", "call",
        ("pansym/influence/self_influence.py",),
        "Per-iteration loop-tail values (f72i + the Q2R2 products, olds "
        "and news) as JSONL (cycle-25 evidence)."),
    "PANSYM_TRACE_F5CASE": Hook(
        "influence", "path", "call",
        ("pansym/influence/self_influence.py",),
        "Per-case native shape flags (case b63 b58 b30 b59) as text."),
    "PANSYM_TRACE_F5ACC": Hook(
        "influence", "path", "call",
        ("pansym/influence/self_influence.py",),
        "acc_01/13/15 input cells + acc_14 operands as JSONL "
        "(iteration-33 probe)."),
    "PANSYM_TRACE_F5ACC2": Hook(
        "influence", "path", "call",
        ("pansym/influence/self_influence.py",),
        "set1 acc_01 pass-2 slot operands as JSONL."),
    "PANSYM_TRACE_F5ACC3": Hook(
        "influence", "path", "call",
        ("pansym/influence/self_influence.py",),
        "Center-correction block intermediates (qc, center diffs, "
        "products, denominator) as JSONL."),
    "PANSYM_TRACE_F5ACC4": Hook(
        "influence", "path", "call",
        ("pansym/influence/self_influence.py",),
        "qc snapshot at the TOP of the correction block (before "
        "mid-block writes) as JSONL."),

    # ---- linalg ----------------------------------------------------------
    "PANSYM_TRACE_BB55": Hook(
        "linalg", "path", "call",
        ("pansym/linalg/storage.py",),
        "float_matrix_converter call trace (selector/params) as text "
        "(iteration-26 evidence)."),

    # ---- solver ----------------------------------------------------------
    "PANSYM_TRACE_PERPASS": Hook(
        "solver", "path", "import",
        ("pansym/solver/coupled.py",),
        "Per-pass solver dump path (MAT rows, flow rows, cae00 nonzeros, "
        "pre/post inversion; mirrors the native frida per-pass probe); "
        "base name for the .matrices/.resblock/.mirror side files."),
    "PANSYM_TRACE_SITES": Hook(
        "solver", "path", "import",
        ("pansym/solver/coupled.py",),
        "Per-site store counters (self/res/tri sites); the file is read "
        "back and rewritten between passes."),
    "PANSYM_TRACE_STRIPSTORE": Hook(
        "solver", "path", "import",
        ("pansym/solver/coupled.py",),
        "Per-store dump of the b9910-plane extrapolation writer (native "
        "0x410315 fstl; cycle-13 evidence) as text."),
    "PANSYM_NEARSCAN": Hook(
        "solver", "flag", "call",
        ("pansym/solver/coupled.py",),
        "At the pre-2 pass, scan the arena for doubles near the target "
        "constant and record the hits in the per-pass dump."),
    "PANSYM_TRACE_PRE2": Hook(
        "solver", "flag", "call",
        ("pansym/solver/coupled.py",),
        "Full producer inputs at the first solve (pre-2) in the per-pass "
        "dump (iteration-17 evidence)."),
    "PANSYM_TRACE_FLOWENTRY": Hook(
        "solver", "flag", "call",
        ("pansym/solver/coupled.py",),
        "Flow-entry JSON record at solve entry (written to the PERPASS "
        "path)."),
    "PANSYM_TRACE_MATRICES": Hook(
        "solver", "flag", "call",
        ("pansym/solver/coupled.py",),
        "Dump mA/mB/mC (10000 elements each) to the PERPASS path with "
        "the .matrices suffix."),
    "PANSYM_STOP_AFTER_MATRICES": Hook(
        "solver", "control", "call",
        ("pansym/solver/coupled.py",),
        "Raise SystemExit(0) after the influence matrices are dumped "
        "(skips the multi-minute solve; iteration-18 harness gate)."),
    "PANSYM_TRACE_ROWCP": Hook(
        "solver", "flag", "call",
        ("pansym/solver/coupled.py",),
        "Row self-copy source (b9910 element 11) bit pattern as JSON on "
        "stdout."),
    "PANSYM_TRACE_STRIP": Hook(
        "solver", "path", "call",
        ("pansym/solver/coupled.py",),
        "Copy-result-back source plane + six-row block heads at the "
        "f664 exit (JSON, mode w, to the variable's path)."),
    "PANSYM_TRACE_CROT": Hook(
        "solver", "flag", "call",
        ("pansym/solver/coupled.py",),
        "j==6 carry-rotation operand bit patterns as JSON on stdout."),
    "PANSYM_TRACE_CD648": Hook(
        "solver", "path", "call",
        ("pansym/solver/coupled.py",),
        "cd648 dot-update JSON per element (with the k==10 operand "
        "values)."),
    "PANSYM_TRACE_RESBLOCK": Hook(
        "solver", "flag", "call",
        ("pansym/solver/coupled.py",),
        "Result-block JSON to the PERPASS path with the .resblock "
        "suffix."),
    "PANSYM_TRACE_MIRROR": Hook(
        "solver", "flag", "call",
        ("pansym/solver/coupled.py",),
        "Mirror-dot JSON to the PERPASS path with the .mirror suffix."),
    "PANSYM_TRACE_TRI": Hook(
        "solver", "path", "call",
        ("pansym/solver/coupled.py",),
        "Triangular-solve dot trace (passes <= 3) as text."),
    "PANSYM_WATCH_STOP_AT_PRE2": Hook(
        "solver", "control", "call",
        ("pansym/solver/coupled.py",),
        "Disable the arena write watch after the pre-2 pass (clears "
        "pe_image._WRITE_WATCH, limiting arena_watch.log to pass-1 "
        "writes)."),
    "PANSYM_TRACE_AREA": Hook(
        "solver", "path", "call",
        ("pansym/solver/panel_surface_update_pass.py",),
        "AREA1/AREA2 cross-product norm traces as text."),

    # ---- report ----------------------------------------------------------
    "PANSYM_TRACE_24732": Hook(
        "report", "flag", "import",
        ("pansym/report/induction.py",),
        "Strip-induction sweep events (acc/s2_entry/diff/merge/rowtot/"
        "scaled/ratio) as JSON lines on stdout (cycle-37 evidence)."),
    "PANSYM_TRACE_W11": Hook(
        "report", "flag", "import",
        ("pansym/report/pressure_force_moment_integrate.py",),
        "strip_point_weights[11] divergence probe (strip_i 6/11 operand "
        "bit patterns) as JSON on stdout."),
    "PANSYM_DUMP_223F8_STREAMS": Hook(
        "report", "path", "call",
        ("pansym/report/pressure_force_moment_integrate.py",),
        "Dump the f32 converter streams s3/s4 + counters at report entry "
        "as JSON (iteration-26 evidence)."),
    "PANSYM_DUMP_CVT": Hook(
        "report", "path", "call",
        ("pansym/report/pressure_force_moment_integrate.py",),
        "Group-table walk JSONL at every converter main-loop entry."),
    "PANSYM_DUMP_CVT_FULL": Hook(
        "report", "flag", "call",
        ("pansym/report/pressure_force_moment_integrate.py",),
        "Include the full influence-mirror table rows in the DUMP_CVT "
        "records."),
    "PANSYM_TRACE_AREA_SQ": Hook(
        "report", "path", "call",
        ("pansym/report/pressure_force_moment_integrate.py",),
        "Area-squared operands as JSON (captured before the product "
        "assignments overwrite them)."),
    "PANSYM_TRACE_PNROW": Hook(
        "report", "path", "call",
        ("pansym/report/pressure_force_moment_integrate.py",),
        "Point-load row VAs/values + VN dot-product operands as JSON."),
    "PANSYM_TRACE_STRIPDBG": Hook(
        "report", "path", "call",
        ("pansym/report/pressure_force_moment_integrate.py",),
        "Strip I/O-descriptor row-0 head + debug flag as text; also "
        "gates the nested VEL dump site."),
    "PANSYM_TRACE_VEL": Hook(
        "report", "path", "call",
        ("pansym/report/pressure_force_moment_integrate.py",),
        "IBLOCK velocity sources / report-separator velocity dumps (two "
        "sites) as text."),
    "PANSYM_TRACE_VROW": Hook(
        "report", "path", "call",
        ("pansym/report/pressure_force_moment_integrate.py",),
        "Velocity triple + direction cosines + flow_accum row + "
        "influence-mirror stride planes as JSON (cycle-4 evidence)."),

    # ---- main ------------------------------------------------------------
    "PANSYM_TRACE_TITLE_ECHO": Hook(
        "main", "path", "call",
        ("pansym/main.py",),
        "Title-card echo trace (string length + buffer head) as text."),
    "PANSYM_STOP_AFTER_INPUT_CARDS": Hook(
        "main", "control", "call",
        ("pansym/main.py",),
        "Raise SystemExit(0) right after the input-cards dispatch (fast "
        "geometry dumps; iteration-18 harness gate)."),
}
