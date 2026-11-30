"""cli — console-script / ``python -m pansym`` harness for the Pansym98
Python port (deep-refactor step 48, docs/refactor/ARCHITECTURE.md).

Absorbs the retired flat ``pansym.py`` launcher.  It wires up the same
KERNEL32/file-I/O integration as the CRT entry harness
(``pansym.native.crt.crt_entry``, native 0x46df90), changes the working
directory to the input file's directory for the duration of the run (the
port, like the native exe, resolves ``input.in``, ``input.ou``, ``res``
and ``fort.*`` relative to the current directory), and restores the
caller's cwd afterwards.

Exit codes: 0 on normal Fortran STOP termination (the CRT ExitProcess
stub raises SystemExit(0)); non-zero on real error paths (forrtl fatal
errors propagate their native status, e.g. 0xC000001D for a missing
input file).
"""

from __future__ import annotations

import argparse
import os
import sys

from pansym import __version__


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="pansym",
        description="Run the Pansym98 Python port (panel aerodynamics "
                    "solver, native CRT entry chain 0x46df90) on an "
                    "input deck.",
        epilog="The run chdirs to the input file's directory, like the "
               "native exe: input.ou, res and fort.* land next to the "
               "input file.",
    )
    parser.add_argument("--version", action="version",
                        version="%(prog)s " + __version__)
    parser.add_argument("input_file",
                        help="case input deck (e.g. input.in)")
    parser.add_argument("extra_args", nargs=argparse.REMAINDER,
                        help="further tokens appended verbatim to the "
                             "emulated command line (CRT argv convention "
                             "of FUN_00447d50)")
    return parser


def main(argv=None) -> int:
    """Console-script / frozen-exe entry point."""
    ns = _build_parser().parse_args(argv)
    args = [ns.input_file] + list(ns.extra_args)

    target_dir = os.path.dirname(os.path.abspath(ns.input_file))
    prev_cwd = os.getcwd()
    os.chdir(target_dir)
    try:
        # Same mechanical wiring as the retired flat pansym.py / the
        # entry.py __main__ harness.  Imports stay function-local AFTER
        # the chdir: image/arena resolution and import-time hooks must
        # see the run directory, exactly as before.
        import pansym.native.crt as _crt
        import pansym.native.kernel32 as _k32
        import pansym.runtime.forrtl.command_line_to_argv as _crt_argv

        _crt._KERNEL32_RESULT["GetVersion"] = 0x0A000004  # per raw default
        cmdline = "Pansym98.exe " + " ".join(args)
        _crt_argv.command_line_chars[:] = list(cmdline)
        _k32.install()  # real-file-backed I/O
        # Normal termination raises SystemExit(0) from the CRT ExitProcess
        # stub; let it propagate (console scripts sys.exit(main())).
        _crt.crt_entry(mem=lambda addr, size=4: 0)
    finally:
        os.chdir(prev_cwd)
    return 0


if __name__ == "__main__":
    sys.exit(main())
