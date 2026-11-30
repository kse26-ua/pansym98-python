# Pansym98 Python Port

A bit-exact Python reimplementation of **Pansym98.exe** — a 1999-era
Fortran 77 panel-method aerodynamics solver (3D lifting-surface /
vortex-lattice code, CVF runtime) — recovered function-by-function from
the original binary (decompiled bodies; native addresses preserved in
comments and, where the function name survives, in identifiers, e.g.
the body of native `0x4018c8`).

- The solver lives in the **`pansym` package** (`pansym/native/`,
  `pansym/runtime/forrtl/`, `pansym/geometry/`, `pansym/influence/`,
  `pansym/solver/`, `pansym/viscous/`, `pansym/report/`, ...), pure
  Python standard library (no numpy, no third-party dependencies).
- Entry point: `python -m pansym input.in` (or the installed `pansym`
  console script), mirroring the PE/CRT startup chain, the Fortran I/O
  state machine, the x87/CRT support code, and the solver itself.

## Requirements

- **Python 3.10+**, standard library only. The tree is syntax-clean at
  the 3.10 grammar and uses no post-3.10 standard-library APIs; it was
  developed and validated on CPython 3.13+.
- **The original `Pansym98.exe` image.** The port serves the native
  `.rdata`/`.data` bytes (constant tables, format strings) straight
  from the PE image at runtime, so a run needs the original executable
  reachable. `Pansym98.exe` is **not included** in this repository
  (third-party proprietary software); it is needed only to run the
  solver and for differential re-validation against the native oracle.
  The image is resolved from, in order:
  1. the `PANSYM_IMAGE` environment variable,
  2. a PyInstaller bundle (`sys._MEIPASS`),
  3. a copy next to `pansym/native/arena.py`,
  4. `Pansym98.exe` in the current working directory (which, for a run,
     is the input file's directory).

## Quick start

```sh
# install (console script `pansym`):
pip install -e .

# or run straight from the source tree:
PYTHONPATH=. python -m pansym --help

# run a case: place Pansym98.exe next to the case's input.in, then
python -m pansym /path/to/case/input.in
# ...or point at the image explicitly:
PANSYM_IMAGE=/path/to/Pansym98.exe python -m pansym /path/to/case/input.in
```

The run chdirs to the input file's directory (like the native exe):
`input.ou`, `res` and `fort.*` land next to the input file.

## Tests

```sh
python3 -m pytest -q
```

The suite (82 tests) pins the bit-exact numeric semantics of the
translated kernels against archived native binary64 captures; the two
capture fixtures they replay are under `tests/fixtures/`. The
full-input validation battery itself is not part of this repository: it
requires the original executable and the curated case archive.

## Native-semantics layer

The port is not an idiomatic rewrite: it reproduces the native
binary64/x87 arithmetic step by step (including x87 FDIV/FSQRT edge
semantics, the CRT's 80-bit intermediates and the Fortran
formatted-I/O record machine), because the acceptance criterion is
byte-identical output, not approximate agreement. Runtime state that
has no flat-memory model in the translation is marked **UNRESOLVED**
in the sources and stubbed to be observationally equivalent where
verified. The design, invariants (frozen float expressions, frozen
`PANSYM_*` evidence hooks, trace facade) and the gated step sequence
are documented in
[`docs/refactor/ARCHITECTURE.md`](docs/refactor/ARCHITECTURE.md).

## Validation status

Against the archived native oracle (38 curated cases: 36 example cases
across the clarky / naca0015 / sc2-0714 families plus the variant04
naca0012 pair), the port is **38/38 STRICT PASS**: every case's
`input.ou` is byte-identical to native modulo CPU-time lines and every
`res` is byte-exact.

Documented numeric-behavior notes (all measured, all masked at every
curated output):

1. A 2-ulp residual in the writer weights (`0x5cae00` cell 0); inert
   while row 0 of the writer operand block is all-zero (true on all
   curated cases).
2. The writer's unrolled n>=4 accumulation associates
   `(((p3+p2)+p1)+p0)+acc` vs the native sequential faddp chain: 1-ulp
   class store diffs on ~30% of n>=4 records in the example cases,
   invisible in `ou`/`res` on all 38 curated cases.
3. ~1e-10 `element_scale_weights` diffs (all 116 strengths), masked at
   print precision.
4. faV/faW 1e-11/1e-14 ULP residuals, masked at print precision.
5. A stale-anchor path on a non-tail record-buffer move is unreachable
   on the curated cases (single invariant buffer base across all
   curated grows) but would need re-anchoring for adversarial inputs.

## Output contract

Like the native exe, everything is resolved relative to the **current
working directory** (= the input file's directory when run through
`pansym`):

- `input.ou` — the main formatted report (fixed-width records).
- `res` — appended summary results file.
- `fort.2`, `fort.37`, `JET.3do` — Fortran scratch/units as opened by
  the case.

## Exit codes

- **0** — normal Fortran `STOP` termination: the CRT exit chain ends in
  `ExitProcess(uExitCode)`, where the KERNEL32 stub raises
  `SystemExit(uExitCode)`; a normal STOP passes 0.
- **non-zero** — real error paths keep their native codes: forrtl fatal
  errors exit with the native status handed to the CRT exit chain (e.g.
  a missing input file exits `0xC000001D`).

## Standalone executable (optional)

```sh
pip install PyInstaller
pyinstaller pansym.spec --noconfirm   # -> dist/pansym (one-file)
```

The spec bundles the package sources (the kernel32 stub sweep
enumerates the package directory at runtime) and, when present in the
source tree, the `Pansym98.exe` image as a data file, so the one-file
executable is standalone.

## Harness note

`pansym.native.kernel32.install()` sweeps the `pansym` package tree and
imports every module to patch the per-module KERNEL32 placeholder stubs
(`CreateFileA`, `WriteFile`, `SetFilePointer`, ...) with real-file-backed
implementations. The sweep must complete fully for correct I/O; it skips
modules that fail to import. `PANSYM_K32_SWEEP_LOG=1` makes it log
per-module results to `k32_sweep.log` for diagnostics.

## License / use

No license is granted; all rights reserved. Pansym98 is third-party
proprietary software; this translation exists to keep the solver
runnable and inspectable. Redistribution terms of the original program
apply to derived outputs; no license to the original software is
granted here. The original `Pansym98.exe` is not distributed with this
repository and is needed only for running the port and for differential
re-validation against the native oracle.
