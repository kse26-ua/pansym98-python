"""Facade self-tests for pansym/trace.py (Phase 6, step 44).

Pins the tracing-facade contract of ARCHITECTURE.md section 5:

1. the registry is exactly the frozen 87-name PANSYM_ inventory
   (test_port_module_map.py) and every registered name is referenced by
   at least one hook module in the tree (scan excluding trace.py);
2. every registry entry is well-formed (kind/timing vocabularies, site
   files exist and mention the name);
3. env-off inertness: with every registered variable scrubbed, the
   facade is a no-op (enabled False, path None, append writes nothing,
   watch_range None) and importing the module creates no files;
4. semantics: enabled() matches os.environ.get truthiness exactly,
   path() returns the exact value, reads are LIVE (no caching — the
   per-site read timing of steps 45-47 depends on this), append()
   mirrors the open(path, "a") idiom byte-for-byte, and watch_range()
   mirrors the arena.py range parse.
"""
import os
import re
import subprocess
import sys
from pathlib import Path

import pytest

# The port tree is the repository root (the ``pansym`` package);
# the tests live in ``tests/`` one level below it.
REPO_ROOT = Path(__file__).resolve().parents[1]
PORT_SYNC = REPO_ROOT
sys.path.insert(0, str(PORT_SYNC))

import pansym.trace as trace  # noqa: E402

from test_port_module_map import ENV_PATTERN, FROZEN_ENV_VARS  # noqa: E402

KINDS = frozenset({"flag", "path", "spec", "control", "config"})
TIMINGS = frozenset({"import", "call", "import+call"})


@pytest.fixture
def scrubbed_env(monkeypatch):
    """Remove every registered PANSYM_ variable from the environment."""
    for name in FROZEN_ENV_VARS:
        monkeypatch.delenv(name, raising=False)
    return monkeypatch


def test_registry_matches_frozen_inventory():
    """The registry is exactly the frozen 87-name evidence-hook set."""
    assert set(trace.REGISTRY) == set(FROZEN_ENV_VARS)


def test_registry_matches_tree_scan():
    """Every registered name has at least one hook site in the tree.

    The scan excludes trace.py itself (the registry would trivially
    satisfy it) so a registered-but-unreferenced name fails here.
    """
    found = set()
    for root, dirs, files in os.walk(PORT_SYNC):
        dirs[:] = [d for d in dirs
                   if d not in ("__pycache__", "build",
                                "pansym98_port.egg-info",
                                "tests", "docs", ".git")]
        for name in files:
            if not name.endswith(".py"):
                continue
            path = Path(root) / name
            if path.samefile(PORT_SYNC / "pansym" / "trace.py"):
                continue
            found.update(ENV_PATTERN.findall(
                path.read_text(encoding="utf-8", errors="replace")))
    assert found == set(trace.REGISTRY)


def test_registry_entries_well_formed():
    """Each entry uses the declared vocabularies and real site files."""
    for name, hook in trace.REGISTRY.items():
        assert name in FROZEN_ENV_VARS
        assert hook.kind in KINDS, (name, hook.kind)
        assert hook.timing in TIMINGS, (name, hook.timing)
        assert hook.subsystem and hook.description
        assert hook.sites, name
        for site in hook.sites:
            site_path = PORT_SYNC / site
            assert site_path.is_file(), (name, site)
            assert name in site_path.read_text(encoding="utf-8",
                                               errors="replace"), (name, site)


def test_env_off_inertness(scrubbed_env, tmp_path):
    """With no PANSYM_ variable set the facade is a complete no-op."""
    for name in sorted(FROZEN_ENV_VARS):
        assert trace.enabled(name) is False, name
        assert trace.path(name) is None, name
        assert trace.watch_range(name) is None, name
        assert trace.append(name, "must-not-be-written") is False, name
    assert list(tmp_path.iterdir()) == []


def test_import_creates_no_files(scrubbed_env, tmp_path):
    """Importing pansym.trace in a clean interpreter has no side effects."""
    env = {k: v for k, v in os.environ.items()
           if not k.startswith("PANSYM_")}
    code = ("import sys; sys.path.insert(0, %r); import pansym.trace"
            % str(PORT_SYNC))
    subprocess.run([sys.executable, "-c", code], cwd=tmp_path, env=env,
                   check=True)
    assert list(tmp_path.iterdir()) == []


@pytest.mark.parametrize("value,expected", [
    (None, False), ("", False), ("0", True), ("1", True),
    ("/tmp/some.log", True), ("off", True),
])
def test_enabled_matches_environ_truthiness(scrubbed_env, value, expected):
    """enabled() is exactly bool(os.environ.get(name)) — never parsed."""
    if value is None:
        assert trace.enabled("PANSYM_TRACE_GEO") is False
    else:
        scrubbed_env.setenv("PANSYM_TRACE_GEO", value)
        assert trace.enabled("PANSYM_TRACE_GEO") is expected


@pytest.mark.parametrize("value", [None, "", "0", "/tmp/some.log"])
def test_path_returns_exact_value(scrubbed_env, value):
    """path() returns the variable value verbatim (None when unset)."""
    if value is None:
        assert trace.path("PANSYM_TRACE_GEO") is None
    else:
        scrubbed_env.setenv("PANSYM_TRACE_GEO", value)
        assert trace.path("PANSYM_TRACE_GEO") == value


def test_reads_are_live_not_cached(scrubbed_env):
    """No caching: set/unset after import is observed immediately.

    This pins the per-call read semantics that the step 45-47
    conversions rely on (module-scope calls keep import-time timing,
    function-scope calls keep per-call timing).
    """
    assert trace.enabled("PANSYM_TRACE_GEO") is False
    scrubbed_env.setenv("PANSYM_TRACE_GEO", "/tmp/x.log")
    assert trace.enabled("PANSYM_TRACE_GEO") is True
    assert trace.path("PANSYM_TRACE_GEO") == "/tmp/x.log"
    scrubbed_env.delenv("PANSYM_TRACE_GEO")
    assert trace.enabled("PANSYM_TRACE_GEO") is False
    assert trace.path("PANSYM_TRACE_GEO") is None


def test_append_mirrors_open_append_idiom(scrubbed_env, tmp_path):
    """append() writes exact bytes, appends across calls, creates the file."""
    target = tmp_path / "hook.log"
    scrubbed_env.setenv("PANSYM_TRACE_GEO", str(target))
    assert trace.append("PANSYM_TRACE_GEO", "first\n") is True
    assert trace.append("PANSYM_TRACE_GEO", "second\n") is True
    assert target.read_bytes() == b"first\nsecond\n"
    # Empty value is falsy at every current site: no write, no file.
    scrubbed_env.setenv("PANSYM_TRACE_GEO", "")
    assert trace.append("PANSYM_TRACE_GEO", "third\n") is False
    assert target.read_bytes() == b"first\nsecond\n"


@pytest.mark.parametrize("spec,expected", [
    (None, None), ("", None), ("nondash", None),
    ("0x1000-0x1FFF", (0x1000, 0x1FFF)),
    ("1000-2000", (0x1000, 0x2000)),
    ("0-FF", (0, 0xFF)),
])
def test_watch_range_mirrors_arena_parse(scrubbed_env, spec, expected):
    """watch_range() matches the arena.py import-time range parse."""
    if spec is None:
        assert trace.watch_range("PANSYM_ARENA_WATCH") is None
    else:
        scrubbed_env.setenv("PANSYM_ARENA_WATCH", spec)
        assert trace.watch_range("PANSYM_ARENA_WATCH") == expected
