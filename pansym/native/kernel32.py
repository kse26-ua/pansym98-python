"""kernel32 (kernel32_io) — real-file-backed KERNEL32 stubs (RUNNABLE smoke harness). No native code address (KERNEL32 API surface).

Bridges the polished forrtl I/O stack to the operating system so the
smoke case performs real file I/O in the current working directory:

- CreateFileA opens real files (relative paths against the process cwd,
  i.e. the smoke case dir) or returns console handles for CON/CONOUT$/CONIN$;
- ReadFile / WriteFile move bytes between real files / console streams
  and the translation models' buffers (mem addresses or ("PTR", buf, off)
  cursors);
- SetFilePointer / SetEndOfFile / CloseHandle / GetFileType / GetLastError
  follow the native contracts.

Installed only by the entry.py __main__ harness; the polished modules
keep their documented UNRESOLVED defaults otherwise.  The "active mem"
is registered by wrapping the mem-receiving entry points, so the stubs
can resolve raw buffer addresses without changing polished call sites.

Moved from the flat ``port_sync/kernel32_io.py`` to ``pansym/native/kernel32.py``
(deep-refactor step 9, docs/refactor/ARCHITECTURE.md);
the flat module ``kernel32_io.py`` is now a module-alias
transition shim resolving to this module object.  This
module deliberately keeps its own module-level state
(e.g. ``_KERNEL32_RESULT``): merging the KERNEL32 stubs
would unify per-module bindings — a semantic change, not
a move (see docs/refactor/PROGRESS.md step 6/9 notes).
"""

from __future__ import annotations

import os
import sys
from collections.abc import MutableMapping

from pansym import trace as _trace_mod

_LAST_ERROR = [0]
_FILES: dict[int, object] = {}
_NEXT_HANDLE = [0x9000]
_ACTIVE_MEM: list[MutableMapping | None] = [None]

# Canonical native std handles (the CRT fd table and GetStdHandle agree
# on these negative constants).
STD_IN_HANDLE = -10 & 0xFFFFFFFF     # 0xFFFFFFF6
STD_OUT_HANDLE = -11 & 0xFFFFFFFF    # 0xFFFFFFF5
STD_ERR_HANDLE = -12 & 0xFFFFFFFF    # 0xFFFFFFF4
_FILES[STD_IN_HANDLE] = None         # installed lazily as _Console
_FILES[STD_OUT_HANDLE] = None
_FILES[STD_ERR_HANDLE] = None

GENERIC_READ = 0x80000000
GENERIC_WRITE = 0x40000000
CREATE_NEW = 1
CREATE_ALWAYS = 2
OPEN_EXISTING = 3
OPEN_ALWAYS = 4
TRUNCATE_EXISTING = 5
INVALID_HANDLE = 0xFFFFFFFF
ERROR_FILE_NOT_FOUND = 2
ERROR_ACCESS_DENIED = 5
ERROR_ALREADY_EXISTS = 0xB7
FILE_TYPE_CHAR = 2
FILE_TYPE_DISK = 1


def set_active_mem(mem) -> None:
    """Register the raw-memory mapping current callees address buffers in,
    and stage the documented .rdata image strings into it (the forrtl
    open slice reads string/device literals from mem at their native
    addresses; contents are documented verbatim in the polished modules'
    header constants)."""
    if isinstance(mem, MutableMapping):
        _ACTIVE_MEM[0] = mem
        _stage_image_strings(mem)


# .rdata image strings used by the forrtl open/read slice, documented in
# the polished modules' headers (FUN_0045dc00 / FUN_0045fe50 /
# FUN_0045cf00 / FUN_004609c0).  Key: native address; value: bytes to
# stage (NUL-terminated).  The two pointer cells hold synthetic addresses
# in the free 0x48a0xx region.
_STAGE_STRINGS = {
    0x489DA0: b"CON\x00",            # FUN_0045cf00 s_CON
    0x489DA4: b"CONOUT$\x00",        # FUN_0045cf00 s_CONOUT
    0x489DAC: b"CONIN$\x00",         # FUN_0045cf00 s_CONIN
    0x489DB4: b"CONOUT$\x00",        # FUN_0045cf00 s_CONOUT
    0x489DF8: b"USER\x00",           # FUN_0045dc00 s_USER
    0x489E00: b"E:\\forrtl\\build\\for_nt_open_proc.c\x00",
    0x489E24: b"USER\x00",           # FUN_0045dc00 s_USER
    0x489E2C: b"CON\x00",            # FUN_0045dc00 PTR s_CON
    0x489E30: b"COM1\x00",           # FUN_0045dc00 s_COM1 byte pair
    0x489E38: b"Unit %i\x00",        # FUN_0045dc00 s_UNIT_I
    0x489E40: b"E:\\forrtl\\build\\for_nt_open_proc.c\x00",
    0x489E64: b"FOR_READ\x00",       # FUN_0045fe50
    0x489E70: b"FOR_ACCEPT\x00",
    0x489E7C: b"FOR_TYPE\x00",
    0x489E88: b"FOR_PRINT\x00",
    0x489E94: b"FORT%d\x00",
    0x489E9C: b"fort.%d\x00",
    0x489EA4: b"SCRATCH\x00",
    0x489EAC: b"\\\x00",             # backslash
    0x489EB0: b"FOR\x00",
    0x489EFC: b"Open: Select File for Unit \x00",   # FUN_004609c0
    0x489F20: b"File Open Error\x00",
    0x489F30: b"A File Must be Selected\r\rTerminate Program?\x00",
    0x489F5C: b"File name missing or blank...\x00",
    0x489F9C: b"E:\\forrtl\\build\\for_nt_open_proc.c\x00",
}
_STAGE_POINTERS = {
    0x489DDC: (0x48A000, b"CONIN$\x00"),    # PTR_DAT_00489ddc -> "CONIN$"
    0x489DE0: (0x48A010, b"CONOUT$\x00"),   # PTR_DAT_00489de0 -> "CONOUT$"
}
_STAGE_DONE: set[int] = set()


def _stage_image_strings(mem) -> None:
    if id(mem) in _STAGE_DONE:
        return
    _STAGE_DONE.add(id(mem))
    for addr, data in _STAGE_STRINGS.items():
        for i, b in enumerate(data):
            mem[(addr + i) & 0xFFFFFFFF] = b
    for cell, (tgt, data) in _STAGE_POINTERS.items():
        for i, b in enumerate(data):
            mem[(tgt + i) & 0xFFFFFFFF] = b
        for i in range(4):
            mem[(cell + i) & 0xFFFFFFFF] = (tgt >> (8 * i)) & 0xFF


def _mem_read(addr: int, n: int) -> bytes:
    mem = _ACTIVE_MEM[0]
    if mem is None or not isinstance(addr, int):
        return b""
    out = bytearray()
    for i in range(n):
        out.append(mem[(addr + i) & 0xFFFFFFFF] & 0xFF)
    return bytes(out)


def _mem_write(addr: int, data: bytes) -> None:
    _wr_trace = _trace_mod.path("PANSYM_TRACE_WMEM")
    if _wr_trace and 0x20002000 <= (addr & 0xFFFFFFFF) <= 0x20010000:
        with open(_wr_trace, "a") as _f:
            _f.write("wmem %#x n=%d tail=%r\n"
                     % (addr & 0xFFFFFFFF, len(data), data[-24:]))
    mem = _ACTIVE_MEM[0]
    if mem is None:
        return
    for i, b in enumerate(data):
        mem[(addr + i) & 0xFFFFFFFF] = b
    # Mirror into a registered live heap backing when the destination is
    # a synthetic bump-heap block: object-model readers through
    # ("PTR", bytearray, off) cursors then observe the same bytes as
    # arena-view readers (the raw Fortran I/O layer writes at the
    # synthetic address; the polished allocator hands out the backing).
    try:
        from pansym.native.heap import _HEAP_LIVE
        for base, live in _HEAP_LIVE.items():
            if base <= addr < base + len(live):
                off = addr - base
                n = min(len(data), len(live) - off)
                live[off:off + n] = data[:n]
                break
    except Exception:
        pass


def _read_cstr(addr: int) -> bytes:
    mem = _ACTIVE_MEM[0]
    if mem is None:
        return b""
    out = bytearray()
    off = addr & 0xFFFFFFFF
    for _ in range(4096):
        c = mem[off] & 0xFF
        if c == 0:
            break
        out.append(c)
        off += 1
    return bytes(out)


class _Console:
    """Console pseudo-file (stdin/stdout/stderr by access mode)."""

    def __init__(self, kind: str):
        self.kind = kind          # 'in' | 'out' | 'err'
        self.pos = 0

    def read(self, n: int) -> bytes:
        stream = sys.stdin.buffer
        data = stream.read(n)
        self.pos += len(data)
        return data

    def write(self, data: bytes) -> int:
        if self.kind == 'err':
            sys.stderr.buffer.write(data)
            sys.stderr.buffer.flush()
        else:
            sys.stdout.buffer.write(data)
            sys.stdout.buffer.flush()
        self.pos += len(data)
        return len(data)

    def seek(self, off: int, whence: int = 0) -> int:
        self.pos = off if whence == 0 else self.pos
        return self.pos

    def tell(self) -> int:
        return self.pos

    def truncate(self, size=None) -> int:
        return 0

    def close(self) -> int:
        return 1


def _decode_name(name) -> str:
    if isinstance(name, int):
        raw = _read_cstr(name)
    elif isinstance(name, (bytes, bytearray)):
        raw = bytes(name).split(b"\x00")[0]
    else:
        raw = str(name).encode("ascii", "replace")
    return raw.decode("ascii", "replace").rstrip()


def _unwrap(v):
    """Opaque _Ref address markers expose .addr; handles must be ints."""
    addr = getattr(v, "addr", None)
    return addr if isinstance(addr, int) else v


def CreateFileA(name, access: int, share: int, sec, disp: int,
                flags: int, tmpl) -> int:
    """Real-file-backed CreateFileA.  Returns a handle or INVALID_HANDLE_VALUE
    with _LAST_ERROR set (native contract)."""
    name = _unwrap(name)
    label = _decode_name(name).upper()
    if label in ("CON", "CONIN$", "CONOUT$", "PRN", "NUL"):
        kind = 'in' if (access & GENERIC_READ and not access & GENERIC_WRITE
                        or label == "CONIN$") else (
            'err' if label == "CON" and (flags & 0xFF) == 0 else 'out')
        if label == "CONIN$":
            kind = 'in'
        h = _NEXT_HANDLE[0]
        _NEXT_HANDLE[0] += 4
        _FILES[h] = _Console(kind)
        return h

    path = _decode_name(name)
    want_read = bool(access & GENERIC_READ)
    want_write = bool(access & GENERIC_WRITE) or access == 0
    exists = os.path.exists(path)
    if disp == OPEN_EXISTING:
        if not exists:
            _LAST_ERROR[0] = ERROR_FILE_NOT_FOUND
            return INVALID_HANDLE
        mode = "r+b" if want_write else "rb"
    elif disp == CREATE_NEW:
        if exists:
            _LAST_ERROR[0] = ERROR_ALREADY_EXISTS
            return INVALID_HANDLE
        mode = "w+b"
    elif disp == CREATE_ALWAYS:
        mode = "w+b"
    elif disp == TRUNCATE_EXISTING:
        if not exists:
            _LAST_ERROR[0] = ERROR_FILE_NOT_FOUND
            return INVALID_HANDLE
        mode = "r+b"
    else:  # OPEN_ALWAYS / default
        if exists and want_read and not want_write:
            mode = "rb"
        else:
            mode = "r+b" if exists else "w+b"
    try:
        f = open(path, mode)
    except OSError as exc:
        _LAST_ERROR[0] = ERROR_ACCESS_DENIED
        return INVALID_HANDLE
    if disp == TRUNCATE_EXISTING:
        f.truncate(0)
    h = _NEXT_HANDLE[0]
    _NEXT_HANDLE[0] += 4
    _FILES[h] = f
    if (want_write and disp == OPEN_ALWAYS and isinstance(flags, int)
            and not (flags & 0x40000000)          # FILE_FLAG_RANDOM_ACCESS
            and hasattr(f, "truncate")):
        # forrtl sequential-write open semantics: an existing file is
        # replaced, not appended (verified natively: a 100 KB stale
        # input.ou yields exactly the fresh 45493-byte file).  The port's
        # error-termination path never closes handles, so the truncate must
        # happen here at open, not at close.
        try:
            f.seek(0)
            f.truncate(0)
        except OSError:
            pass
    return h


def _resolve_payload(buf, n: int) -> bytes:
    if isinstance(buf, tuple) and len(buf) >= 3:
        _, backing, off = buf[0], buf[1], buf[2]
        try:
            return bytes(backing[int(off):int(off) + n])
        except (TypeError, IndexError, KeyError):
            return b""
    if isinstance(buf, (bytearray, bytes)):
        return bytes(buf[:n])
    if isinstance(buf, int):
        return _mem_read(buf, n)
    return b""


def WriteFile(hFile, buf, n: int, written_cell, overlapped) -> int:
    hFile = _unwrap(hFile) & 0xFFFFFFFF
    f = _console_for(hFile)
    if f is None:
        _LAST_ERROR[0] = 6  # ERROR_INVALID_HANDLE
        if isinstance(written_cell, list):
            written_cell[0] = 0
        return 0
    data = _resolve_payload(buf, n & 0xFFFFFFFF)
    _wtrace = _trace_mod.path("PANSYM_TRACE_WFILE")
    if _wtrace:
        with open(_wtrace, "a") as _tf:
            _path = getattr(f, "name", repr(f))
            _tf.write("WriteFile h=0x%x path=%s n=%d data=%r\n"
                      % (hFile, _path, n & 0xFFFFFFFF, data))
    try:
        written = f.write(data)
    except OSError:
        _LAST_ERROR[0] = 5
        if isinstance(written_cell, list):
            written_cell[0] = 0
        return 0
    if isinstance(written_cell, list):
        written_cell[0] = written & 0xFFFFFFFF
    return 1


def ReadFile(hFile, buf, count: int, out_cell, overlapped) -> int:
    hFile = _unwrap(hFile) & 0xFFFFFFFF
    f = _console_for(hFile)
    if f is None:
        _LAST_ERROR[0] = 6
        if isinstance(out_cell, list):
            out_cell[0] = 0
        return 0
    try:
        data = f.read(count & 0xFFFFFFFF)
    except OSError:
        _LAST_ERROR[0] = 5
        if isinstance(out_cell, list):
            out_cell[0] = 0
        return 0
    _trace = _trace_mod.path("PANSYM_TRACE_RSEQ")
    if _trace:
        with open(_trace, "a") as _tf:
            _path = getattr(f, "name", repr(f))
            _am = _ACTIVE_MEM[0]
            _tf.write("ReadFile h=0x%x path=%s count=%d got=%d dst=%r active_mem=%r id=%#x\n"
                      % (hFile, _path, count & 0xFFFFFFFF, len(data), buf,
                         type(_am).__name__, id(_am) if _am is not None else 0))
    if isinstance(buf, tuple) and len(buf) >= 3 and buf[1] is not None:
        backing, off = buf[1], int(buf[2])
        backing[off:off + len(data)] = data
    elif isinstance(buf, int):
        _mem_write(buf, data)
    if isinstance(out_cell, list):
        out_cell[0] = len(data) & 0xFFFFFFFF
    return 1


def CloseHandle(handle: int) -> int:
    handle = _unwrap(handle) & 0xFFFFFFFF
    if handle in (STD_IN_HANDLE, STD_OUT_HANDLE, STD_ERR_HANDLE):
        return 1
    f = _FILES.pop(handle, None)
    if f is None:
        return 0
    try:
        f.close()
    except OSError:
        return 0
    return 1


def SetFilePointer(handle: int, dist: int, disthigh, method: int) -> int:
    handle = _unwrap(handle) & 0xFFFFFFFF
    f = _console_for(handle)
    if f is None:
        _LAST_ERROR[0] = 6
        return INVALID_HANDLE
    whence = method & 0xFFFFFFFF
    dist = dist & 0xFFFFFFFF
    if dist & 0x80000000:
        dist -= 0x100000000
    try:
        pos = f.seek(dist, whence)
    except OSError:
        _LAST_ERROR[0] = 5
        return INVALID_HANDLE
    return pos & 0xFFFFFFFF


def SetEndOfFile(handle: int) -> int:
    handle = _unwrap(handle) & 0xFFFFFFFF
    f = _console_for(handle)
    if f is None:
        return 0
    try:
        f.truncate(f.tell())
    except OSError:
        return 0
    return 1


def GetFileType(handle: int) -> int:
    handle = _unwrap(handle) & 0xFFFFFFFF
    f = _console_for(handle)
    if isinstance(f, _Console):
        return FILE_TYPE_CHAR
    if f is not None:
        return FILE_TYPE_DISK
    return 0


def GetLastError() -> int:
    return _LAST_ERROR[0]


def _console_for(handle: int):
    h = handle & 0xFFFFFFFF
    if h in (STD_IN_HANDLE, STD_OUT_HANDLE, STD_ERR_HANDLE):
        kind = {STD_IN_HANDLE: 'in', STD_OUT_HANDLE: 'out',
                STD_ERR_HANDLE: 'err'}[h]
        f = _FILES.get(h)
        if f is None:
            f = _Console(kind)
            _FILES[h] = f
        return f
    return _FILES.get(h)


def GetStdHandle(n: int) -> int:
    n = n & 0xFFFFFFFF
    if n == STD_ERR_HANDLE:
        return STD_ERR_HANDLE
    if n == STD_OUT_HANDLE:
        return STD_OUT_HANDLE
    return STD_IN_HANDLE


def install() -> None:
    """Patch the polished modules' EXTERNAL stubs with the real-backed
    versions and wrap the mem-receiving entry points to register the
    active raw-memory mapping."""
    import pansym.runtime.forrtl.unit_open_driver as m_open
    import pansym.runtime.forrtl.write as m_funnel
    import pansym.native.crt_nmsg_write as m_nmsg
    import pansym.native.crt_lowlevel_write as m_low

    m_open.CreateFileA = CreateFileA
    m_open.CloseHandle = CloseHandle
    m_open.SetEndOfFile = SetEndOfFile
    m_open.SetFilePointer = SetFilePointer
    m_open.ReadFile = ReadFile
    m_open.GetFileType = GetFileType
    m_open.GetLastError = GetLastError

    m_funnel._KERNEL32_WriteFile = WriteFile
    m_funnel._KERNEL32_GetStdHandle = GetStdHandle

    m_nmsg.WriteFile = WriteFile
    m_nmsg.GetStdHandle = GetStdHandle

    m_low.WriteFile = WriteFile
    m_low.GetLastError = GetLastError

    # Sweep every module that defines its own placeholder KERNEL32 stub
    # under a canonical name and replace it (deferred 'from X import Y'
    # copies included) with the real-backed implementation.
    import importlib
    import os as _os
    _sweep_log = _trace_mod.path("PANSYM_K32_SWEEP_LOG")
    stub_names = {
        "GetStdHandle": GetStdHandle,
        "GetFileType": GetFileType,
        "ReadFile": ReadFile,
        "WriteFile": WriteFile,
        "CreateFileA": CreateFileA,
        "CloseHandle": CloseHandle,
        "SetFilePointer": SetFilePointer,
        "SetEndOfFile": SetEndOfFile,
        "GetLastError": GetLastError,
    }
    # Deep-refactor step 50 (docs/refactor/ARCHITECTURE.md): with the
    # transition shims removed, the sweep walks the pansym package tree
    # directly.  (The pre-step-50 sweep anchored at the flat port_sync
    # root and imported every flat shim; each shim resolved to the same
    # package module object this walk imports directly.)
    _pkg_root = _os.path.dirname(_os.path.dirname(
        _os.path.abspath(__file__)))
    for _dirpath, _dirnames, _filenames in _os.walk(_pkg_root):
        _dirnames[:] = sorted(d for d in _dirnames if d != "__pycache__")
        for fn in sorted(_filenames):
            if not fn.endswith(".py") or fn == "__init__.py":
                continue
            _rel = _os.path.relpath(_os.path.join(_dirpath, fn), _pkg_root)
            _modname = "pansym." + _rel[:-3].replace(_os.sep, ".")
            if _modname == "pansym.native.kernel32":
                continue
            try:
                mod = importlib.import_module(_modname)
            except BaseException as _e:
                # BaseException (not just Exception): a swept module may
                # run argv-driven code on import and raise SystemExit,
                # which must not abort the remaining sweep.
                if _sweep_log:
                    with open("k32_sweep.log", "a") as _f:
                        _f.write("FAIL %s %r\n" % (_modname, _e))
                continue
            if _sweep_log:
                with open("k32_sweep.log", "a") as _f:
                    _f.write("OK   %s\n" % _modname)
            for name, impl in stub_names.items():
                cur = vars(mod).get(name)
                if callable(cur) and cur is not impl:
                    _replace_everywhere(cur, impl)

    # Register the active mem at the mem-receiving entry points (the
    # stubs resolve raw buffer addresses against it).  Deferred-import
    # holders keep their own bindings of these functions, so replace
    # every module-level reference, not just the defining module's.
    for mod in (m_open, m_low):
        for name in ("unit_open_driver", "crt_lowlevel_write"):
            fn = getattr(mod, name, None)
            if fn is not None:
                _replace_everywhere(fn, _mem_tracking(fn))


def _replace_everywhere(orig, new) -> None:
    """Replace module-level bindings of `orig` with `new` across the
    loaded package (deferred 'from X import Y' copies included)."""
    for mod in list(sys.modules.values()):
        try:
            d = vars(mod)
        except TypeError:
            continue
        for name, val in list(d.items()):
            if val is orig:
                try:
                    d[name] = new
                except (AttributeError, TypeError):
                    pass


def _mem_tracking(fn):
    def wrapper(*args, **kwargs):
        for a in args:
            if isinstance(a, MutableMapping):
                set_active_mem(a)
                break
        else:
            for v in kwargs.values():
                if isinstance(v, MutableMapping):
                    set_active_mem(v)
                    break
        return fn(*args, **kwargs)
    wrapper.__name__ = getattr(fn, "__name__", "wrapper")
    wrapper.__doc__ = getattr(fn, "__doc__", None)
    return wrapper
