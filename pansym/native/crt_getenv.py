"""crt_getenv — readable translation of Pansym98.exe code at 0x46e42e
(CRT getenv: case-insensitive environ scan for "name=").

Native address range: 0x46e42e .. 0x46e4ab (exclusive end), 125 addresses,
19 basic blocks (Ghidra 12.2).
Native signature:  int FUN_0046e42e(uchar *param_1)   [cdecl]
Frame:            PUSH EBX/ESI/EDI
Globals touched:  DAT_026c95a4 (0x26c95a4, environ-initialized flag;
                  image 0), DAT_0060775c (0x60775c, environ pointer
                  array; image 0), DAT_00607764 (0x607764, lazy-init
                  flag; image 0)
Calls:            crt_environ_convert_wide (FUN_0047171b, 0x47171b,
                  environ lazy init; clean), _strlen (0x4716a0, CRT;
                  clean helper), __mbsnbicoll (0x47165f, CRT; clean helper)
Callers:          0x44b660, 0x45bde0, 0x45fe50, 0x458b30, 0x456cf0,
                  0x4617b0

Semantics:
- CRT getenv: scans the environ pointer table (an array of "name=value"
  string pointers, terminated by a null pointer) for an entry whose name
  equals param_1 case-insensitively (__mbsnbicoll over strlen(param_1)
  bytes) followed by '='.  Returns a pointer PAST the "name=" prefix, or
  0.  When the table pointer is null but the lazy-init flag is set, the
  initializer crt_environ_convert_wide runs first (and the table is
  re-checked).
- The name length must be STRICTLY less than the entry length (unsigned
  JBE in the asm) so the '=' test reads inside the entry.
- All strings/table cells are native addresses inside the flat
  byte-addressable memory model `mem`.

Translation notes:
- `mem` is an optional trailing argument.  The clean one-argument callers
  (e.g. stderr_stream_init_once FUN_00456cf0, error_banner_dispatch
  FUN_00458b30) rely on the image-initial state, in which the
  environ-initialized flag is 0 and the native function returns 0 without
  touching memory; `mem` is therefore only required once the scan would
  actually read (UNRESOLVED raise then), and the flag checks are kept in
  the asm order ahead of it.
- _strlen is wired to the clean helper _strlen.py which takes the
  bytes-like string itself (no mem); the raw call passed (addr, mem).
  The bytes come from _cstr_bytes (NUL included), per the clean-caller
  convention in FUN_0047072c.  __mbsnbicoll's clean signature already
  takes native addresses plus optional mem, so its raw call is kept.
- Callers may pass an opaque address marker (an object with .addr, e.g.
  the _Ref convention) instead of a bare int; it is coerced at entry.


Moved from the flat ``port_sync/FUN_0046e42e.py`` to
``pansym/native/crt_getenv.py`` (deep-refactor step 29g,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_0046e42e.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations

U32 = 0xFFFFFFFF

_environ_initialized = 0     # 0x26c95a4, image-initial value
_environ_table = 0           # 0x60775c, environ pointer array (native addr)
_environ_lazy_flag = 0       # 0x607764


def _r32m(mem, addr: int) -> int:
    return (mem[addr] | (mem[addr + 1] << 8) | (mem[addr + 2] << 16)
            | (mem[addr + 3] << 24)) & U32


def _cstr_bytes(mem, addr: int) -> bytes:
    """The NUL-terminated C string at `addr` in `mem`, terminator included
    (the buffer shape the clean _strlen helper expects)."""
    end = addr
    while mem[end] != 0:
        end += 1
    return bytes(mem[addr:end + 1])


def crt_getenv(param_1, mem=None) -> int:
    """Mirror of 0x46e42e..0x46e4aa (see docstring).

    param_1: native address of the name C string (or an object with
    .addr); mem: flat byte-addressable memory.  Returns the native
    address just past "name=", or 0.
    """
    from pansym.native.strlen import _strlen                    # native 0x4716a0 (clean)
    from pansym.native.crt_mbsnbicoll import __mbsnbicoll          # native 0x47165f (clean)
    from pansym.native.crt_environ_convert_wide import crt_environ_convert_wide  # 0x47171b (clean)

    # Opaque native address marker (an object with .addr) is accepted.
    param_1 = getattr(param_1, "addr", param_1)

    # 0x46e42e-0x46e45d: guard chain (asm order)
    if _environ_initialized == 0:
        return 0
    if _environ_table == 0:
        if _environ_lazy_flag == 0:
            return 0
        iVar1 = crt_environ_convert_wide(mem)
        if iVar1 != 0:
            return 0
        if _environ_table == 0:
            return 0
    if param_1 == 0:
        return 0

    if mem is None:
        raise ValueError("UNRESOLVED: crt_getenv needs `mem` to read the "
                         "name at param_1 (0x%x) and the environ table"
                         % (param_1 & U32,))

    # 0x46e465-0x46e4a0: the name scan
    name_len = _strlen(_cstr_bytes(mem, param_1))
    cursor = _environ_table & U32
    while True:
        entry = _r32m(mem, cursor)
        if entry == 0:
            return 0
        entry_len = _strlen(_cstr_bytes(mem, entry))
        if name_len < entry_len and mem[entry + name_len] == 0x3D:   # '='
            if __mbsnbicoll(entry, param_1, name_len, mem) == 0:
                return (entry + 1 + name_len) & U32
        cursor = (cursor + 4) & U32


# Backward-compat alias for importers using the raw module/name
# ('from FUN_0046e42e import FUN_0046e42e').
FUN_0046e42e = crt_getenv
