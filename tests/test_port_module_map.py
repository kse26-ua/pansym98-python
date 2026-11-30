"""Module-map guard rail for the port_sync deep refactor.

Design: docs/refactor/ARCHITECTURE.md (Phase 0, step 2; risk register
items 7 and 14).  This test freezes two inventories of the port tree:

1. The flat-module list (2 ``.py`` modules directly under the
   repository root, after step 50 removed the 611 transition shims:
   ``entry.py``, the documented compatibility forwarder, and
   ``setup.py``, the packaging script).  Phases 1-3 moved the modules
   into the ``pansym`` package; step 50a pointed every consumer import
   at the package paths and step 50b deleted the shims, so the flat
   name set is now frozen at the two survivors.  The port-module
   importability guard walks the package tree instead.
2. The ``PANSYM_*`` environment-variable inventory (87 names) — the
   evidence-hook family of ARCHITECTURE.md invariant 4.  No refactor
   step may drop or rename one of these variables.

It also lints the transition-shim idiom (ARCHITECTURE.md section 5.2):
shims must use the module-alias idiom (``sys.modules[__name__] =
importlib.import_module(...)``); ``from ... import *`` re-exports are
forbidden because they freeze module-global rebinding and break the
shared-cell conventions.

Inventories derived from the baseline tree (battery 38/38 strict, tag
strict-38of38); see docs/refactor/PROGRESS.md.
"""
import importlib
import os
import re
import sys
from pathlib import Path

# The port tree is the repository root (package ``pansym/`` plus the
# flat survivors ``entry.py`` / ``setup.py``); the tests live in
# ``tests/`` one level below it.
PORT_SYNC = Path(__file__).resolve().parents[1]

# Packaging script, not a port module: it needs setuptools and is never
# imported by the solver, the battery, or the tests.
NON_PORT_MODULES = frozenset({"setup"})

# Frozen flat-module inventory (2 names; 613 at the step-49 tree —
# step 50 removed the 611 module-alias transition shims).
FROZEN_MODULES = frozenset("""
    entry setup
""".split())

# Frozen PANSYM_* environment-variable inventory (87 names).
FROZEN_ENV_VARS = frozenset("""
    PANSYM_ARENA_WATCH PANSYM_DEBUG_MAIN PANSYM_DFLT_TRACE PANSYM_DUMP_223F8_STREAMS PANSYM_DUMP_CVT PANSYM_DUMP_CVT_FULL
    PANSYM_DUMP_FMT_ENTRY PANSYM_EDIT_TRACE PANSYM_EXIT_TRACE PANSYM_FATAL_TRACE PANSYM_FMT_DUMP PANSYM_FMT_DUMP_N
    PANSYM_FMT_TRACE PANSYM_FMT_TRACE2 PANSYM_IMAGE PANSYM_K32_SWEEP_LOG PANSYM_NEARSCAN PANSYM_RRD_TRACE
    PANSYM_SCAN_TRACE PANSYM_SHAR_DEBUG PANSYM_STM_TRACE PANSYM_STM_TRACE2 PANSYM_STOP_AFTER_INPUT_CARDS PANSYM_STOP_AFTER_MATRICES
    PANSYM_STRIP_TRACE PANSYM_TRACE_24732 PANSYM_TRACE_33AD2_CORNERS PANSYM_TRACE_352B PANSYM_TRACE_4191B PANSYM_TRACE_6AF4_F5
    PANSYM_TRACE_AREA PANSYM_TRACE_AREA_SQ PANSYM_TRACE_BARE_SQRT PANSYM_TRACE_BB55 PANSYM_TRACE_BRIDGE PANSYM_TRACE_C21
    PANSYM_TRACE_CD648 PANSYM_TRACE_CROT PANSYM_TRACE_DIP PANSYM_TRACE_EFMT PANSYM_TRACE_F36C PANSYM_TRACE_F36C_APPEND
    PANSYM_TRACE_F36C_TAB PANSYM_TRACE_F5ACC PANSYM_TRACE_F5ACC2 PANSYM_TRACE_F5ACC3 PANSYM_TRACE_F5ACC4 PANSYM_TRACE_F5CASE
    PANSYM_TRACE_F5LOOP PANSYM_TRACE_FAM6 PANSYM_TRACE_FLOWENTRY PANSYM_TRACE_GEO PANSYM_TRACE_GEO_LIC PANSYM_TRACE_GROW
    PANSYM_TRACE_LIS PANSYM_TRACE_MATRICES PANSYM_TRACE_MA_ASM PANSYM_TRACE_MA_ASM_CELLS PANSYM_TRACE_MIRROR PANSYM_TRACE_PERPASS
    PANSYM_TRACE_PNROW PANSYM_TRACE_PRE2 PANSYM_TRACE_RESBLOCK PANSYM_TRACE_ROWCP PANSYM_TRACE_RSEQ PANSYM_TRACE_SCALE
    PANSYM_TRACE_SE9B_S PANSYM_TRACE_SITES PANSYM_TRACE_SMOOTH PANSYM_TRACE_SMOOTH_ADDR PANSYM_TRACE_SRCTAB PANSYM_TRACE_STRIP
    PANSYM_TRACE_STRIPDBG PANSYM_TRACE_STRIPSTORE PANSYM_TRACE_TBL PANSYM_TRACE_TITLE_ECHO PANSYM_TRACE_TRI PANSYM_TRACE_VEL
    PANSYM_TRACE_VROW PANSYM_TRACE_W11 PANSYM_TRACE_W1COPY PANSYM_TRACE_WFILE PANSYM_TRACE_WMEM PANSYM_TRACE_WSEQ
    PANSYM_TRACE_WSEQ_FULL PANSYM_WATCH_STOP_AT_PRE2 PANSYM_WATCH_WRITES_ONLY
""".split())

ENV_PATTERN = re.compile(r"PANSYM_[A-Z0-9_]+")
SHIM_PATTERN = re.compile(r"sys\.modules\[__name__\]\s*=")
STAR_IMPORT_PATTERN = re.compile(r"^\s*from\s+\S+\s+import\s+\*", re.MULTILINE)


def _flat_module_names():
    return {
        entry[:-3]
        for entry in os.listdir(PORT_SYNC)
        if entry.endswith(".py")
    }


def _walk_port_sources():
    for root, dirs, files in os.walk(PORT_SYNC):
        dirs[:] = [
            d for d in dirs
            if d not in ("__pycache__", "build", "pansym98_port.egg-info",
                         "tests", "docs", ".git")
        ]
        for name in files:
            if name.endswith(".py"):
                yield Path(root) / name


def test_flat_module_inventory_unchanged():
    """The flat-module name set is frozen for Phases 0-3."""
    current = _flat_module_names()
    missing = FROZEN_MODULES - current
    added = current - FROZEN_MODULES
    assert not missing, (
        "flat port modules disappeared (shim missing?): %s" % sorted(missing)
    )
    assert not added, (
        "unexpected new flat modules (expected package modules live under "
        "pansym/): %s" % sorted(added)
    )


def _package_module_names():
    names = []
    pkg_root = PORT_SYNC / "pansym"
    for root, dirs, files in os.walk(pkg_root):
        dirs[:] = [d for d in dirs if d != "__pycache__"]
        for name in files:
            if not name.endswith(".py"):
                continue
            rel = (Path(root) / name).relative_to(PORT_SYNC)
            mod = str(rel)[:-3].replace(os.sep, ".")
            if mod.endswith(".__init__"):
                mod = mod[:-9]
            names.append(mod)
    return sorted(set(names))


def test_all_port_modules_importable():
    """Every port module imports cleanly (module-map guard).

    Covers the ``pansym`` package tree plus the frozen flat survivors.
    Importing must stay side-effect safe: the solver runs only via the
    entry points, never at import time.
    """
    sys.path.insert(0, str(PORT_SYNC))
    try:
        failures = {}
        names = _package_module_names() + sorted(FROZEN_MODULES
                                                 - NON_PORT_MODULES)
        for name in names:
            try:
                importlib.import_module(name)
            except BaseException as exc:  # noqa: BLE001 - report everything
                failures[name] = repr(exc)
        assert not failures, "modules failing to import: %s" % failures
    finally:
        sys.path.remove(str(PORT_SYNC))


def test_env_var_inventory_unchanged():
    """The PANSYM_* evidence-hook family is frozen (invariant 4)."""
    found = set()
    for path in _walk_port_sources():
        found.update(ENV_PATTERN.findall(path.read_text(encoding="utf-8",
                                                        errors="replace")))
    missing = FROZEN_ENV_VARS - found
    added = found - FROZEN_ENV_VARS
    assert not missing, "PANSYM_* env vars lost: %s" % sorted(missing)
    assert not added, (
        "new PANSYM_* env vars appeared without a registry update: %s"
        % sorted(added)
    )


def test_no_star_import_shims():
    """Forbidden-shim-pattern lint (risk register item 7).

    ``from x import *`` in a shim freezes module-global rebinding and
    breaks shared-cell aliasing; shims must use the module-alias idiom.
    """
    offenders = [
        str(path.relative_to(PORT_SYNC))
        for path in _walk_port_sources()
        if STAR_IMPORT_PATTERN.search(path.read_text(encoding="utf-8",
                                                     errors="replace"))
    ]
    assert not offenders, "star-import shim pattern found: %s" % offenders


def test_transition_shims_use_module_alias_idiom():
    """Alias modules (the entry.py forwarder) keep rebinding live.

    Step 50 removed the 611 transition shims; the module-alias idiom
    lint stays for the entry.py compatibility forwarder and any future
    alias module."""
    sys.path.insert(0, str(PORT_SYNC))
    try:
        for name in sorted(FROZEN_MODULES - NON_PORT_MODULES):
            path = PORT_SYNC / (name + ".py")
            text = path.read_text(encoding="utf-8", errors="replace")
            if not SHIM_PATTERN.search(text):
                continue
            assert "importlib" in text, (
                "%s: module-alias shim must go through importlib" % name
            )
            module = importlib.import_module(name)
            assert sys.modules[name] is module
    finally:
        sys.path.remove(str(PORT_SYNC))
