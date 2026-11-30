"""arena (pe_image) — read-only access to the Pansym98.exe PE image data sections.

Moved from the flat ``port_sync/pe_image.py`` to ``pansym/native/arena.py``
(deep-refactor step 5, docs/refactor/ARCHITECTURE.md); the flat module
``pe_image.py`` is now a module-alias transition shim resolving to this
module object.  This is the image-arena layer of ARCHITECTURE.md
invariant 1: ONE shared ``_ImageArena`` per process (``image_arena()``
singleton); aliasing is semantic (scratch[2406] == packed[3006], cycle
36; smoothing base 0x2507e98 aliases packed 0x2506bd8, cycle 15).

Path-resolution note carried from the move: candidate 3 below
("next to this module") now resolves relative to
``pansym/native/`` instead of the source-tree root; the battery sets
PANSYM_IMAGE (candidate 1) and the repo-root test runs resolve the
byte-identical Pansym98.exe via the cwd candidate, so the served bytes
are unchanged in every gated environment.

The polished raw-mem models address data-section contents by their native
VAs (0x47xxxx .rdata/.data).  This module maps a VA to file bytes via the
PE section table so arenas can serve image reads for addresses never
written at runtime (copy-on-write shadow: runtime stores land in the
arena dict, untouched cells read back image bytes or BSS zeroes).

Only reads Pansym98.exe images; the file is never modified.  The image
is resolved from (in order): the PANSYM_IMAGE environment variable, the
PyInstaller bundle (sys._MEIPASS), a copy next to this module, or the
current working directory.  When no image is found at all, every read
serves zeroes instead of raising."""

from __future__ import annotations

import os
import struct

from pansym import trace as _trace

_state: dict | None = None


def _candidate_paths():
    """Image resolution order (first existing file wins):
    1. PANSYM_IMAGE environment override (existing behaviour).
    2. PyInstaller one-file bundle (sys._MEIPASS) — the exe is bundled
       as a data file next to the extracted sources.
    3. A copy shipped next to this module (source-tree asset).
    4. Pansym98.exe in the current working directory (the curated lab
       cases already ship one).
    """
    yield _trace.path("PANSYM_IMAGE", "")
    meipass = getattr(__import__("sys"), "_MEIPASS", None)
    if meipass:
        yield os.path.join(meipass, "Pansym98.exe")
    yield os.path.join(os.path.dirname(os.path.abspath(__file__)),
                       "Pansym98.exe")
    yield os.path.join(os.getcwd(), "Pansym98.exe")


def _image_path() -> str | None:
    for cand in _candidate_paths():
        if cand and os.path.isfile(cand):
            return cand
    return None


def _load() -> dict:
    global _state
    if _state is not None:
        return _state
    path = _image_path()
    if path is None:
        # No image available anywhere: serve zeroes for every address
        # (same net effect as BSS reads; never raises).
        _state = {"data": b"", "base": 0, "secs": []}
        return _state
    with open(path, "rb") as f:
        data = f.read()
    pe = struct.unpack_from("<I", data, 0x3C)[0]
    if data[pe:pe + 4] != b"PE\x00\x00":
        raise ValueError("not a PE image: %s" % path)
    nsec = struct.unpack_from("<H", data, pe + 6)[0]
    opt_size = struct.unpack_from("<H", data, pe + 20)[0]
    image_base = struct.unpack_from("<I", data, pe + 0x34)[0]
    sec_off = pe + 24 + opt_size
    secs = []
    for i in range(nsec):
        off = sec_off + 40 * i
        vsize, vaddr, rsize, raddr = struct.unpack_from("<IIII", data, off + 8)
        secs.append((vaddr, vsize, raddr, rsize))
    _state = {"data": data, "base": image_base, "secs": secs}
    return _state


def read_va(va: int, n: int):
    """Return `n` image bytes at virtual address `va` (zero-padded), or
    None when `va` is outside every section.  BSS tails (beyond the raw
    data) read as zeroes, matching the zero-initialised native image."""
    st = _load()
    rva = (va - st["base"]) & 0xFFFFFFFF
    if rva >= 0x80000000:          # not a user-space VA of this image
        return None
    data = st["data"]
    for vaddr, vsize, raddr, rsize in st["secs"]:
        if vaddr <= rva < vaddr + max(vsize, rsize):
            off = rva - vaddr
            if off >= rsize:
                return b"\x00" * n
            return data[raddr + off:raddr + off + n].ljust(n, b"\x00")
    return None


def image_arena() -> dict:
    """The shared byte-addressed dict shadowing the PE image: runtime stores
    land in the dict; reads of never-written addresses fall back to image
    bytes (then BSS zeroes), for both mem[addr] and .get(addr, 0).

    A single arena is shared by all callers so that staged blocks (e.g.
    descriptor bridges handing out data pointers) stay readable across
    separate bridged calls."""

    class _ImageArena(dict):
        def __setitem__(self, key, value):
            dbg = _WRITE_WATCH
            if dbg is not None and dbg[0] <= (key & 0xFFFFFFFF) <= dbg[1]:
                import traceback
                with open("arena_watch.log", "a") as f:
                    f.write("write 0x%08X = %r\n" % (key & 0xFFFFFFFF, value))
                    traceback.print_stack(file=f)
            dict.__setitem__(self, key, value)

        def __missing__(self, key):
            # Serve image bytes without caching: read patterns can scan
            # large ranges, and caching every address would balloon the
            # dict (writes still land in the dict shadow, as before).
            self._watch_read(key)
            b = read_va(key & 0xFFFFFFFF, 1)
            return b[0] if b is not None else 0

        def get(self, key, default=None):
            v = dict.get(self, key)
            if v is not None:
                return v
            self._watch_read(key)
            b = read_va(key & 0xFFFFFFFF, 1)
            if b is not None:
                return b[0]
            return 0 if default is None else default

        @staticmethod
        def _watch_read(key):
            if _WATCH_WRITES_ONLY:
                return
            dbg = _WRITE_WATCH
            if dbg is not None and dbg[0] <= (key & 0xFFFFFFFF) <= dbg[1]:
                import traceback
                with open("arena_watch.log", "a") as f:
                    f.write("READ  0x%08X\n" % (key & 0xFFFFFFFF,))
                    traceback.print_stack(file=f)

    global _SHARED_ARENA
    if _SHARED_ARENA is None:
        _SHARED_ARENA = _ImageArena()
    return _SHARED_ARENA


# VERIFY-stage debug hook: PANSYM_ARENA_WATCH=0xSTART-0xEND logs every
# arena byte write in that inclusive range (with stack) to arena_watch.log
# in the current working directory.  Off by default.
_WRITE_WATCH = _trace.watch_range("PANSYM_ARENA_WATCH")
# VERIFY iteration-17: PANSYM_WATCH_WRITES_ONLY=1 suppresses read logging
# (Gram-dot reads of the watched range would otherwise flood the log).
_WATCH_WRITES_ONLY = _trace.enabled("PANSYM_WATCH_WRITES_ONLY")


_SHARED_ARENA = None
