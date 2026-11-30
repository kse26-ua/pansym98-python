"""__main__ — ``python -m pansym input.in`` entry (deep-refactor step 48,
docs/refactor/ARCHITECTURE.md).

Thin wrapper over :func:`pansym.cli.main`; see that module for the run
contract (chdir semantics, KERNEL32 wiring, exit codes).  The
``__name__`` guard keeps a plain ``import pansym.__main__`` side-effect
free.
"""

import sys

from pansym.cli import main

if __name__ == "__main__":
    sys.exit(main())
