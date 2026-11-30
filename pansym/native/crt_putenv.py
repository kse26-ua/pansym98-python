"""crt_putenv — readable translation of Pansym98.exe code at 0x471880
(putenv-style environ maintenance, VS _putenv-style).

Native address range: 0x471880 .. 0x471a07 (exclusive end), 391 addresses,
49 basic blocks (Ghidra 12.2).
Native signature:  undefined4 FUN_00471880(char *param_1, int param_2)
                   [cdecl]
Frame:            PUSH EBP; PUSH ECX x2 (locals); PUSH EBX/ESI/EDI;
                  EBX = the delete_entry flag (equals_ptr[1] == 0)
Globals touched:  environ_table @ 0x60775c (0x60775c, environ table;
                  image 0), environ_table_end @ 0x607760 (0x607760,
                  table end sentinel; image 0), environ_table_wide @
                  0x607764 (0x607764, wide environ; image 0)
Calls:            FUN_0047631d (0x47631d, strchr-like; pending raw),
                  FUN_00471a5f (0x471a5f, crt_environ_table_copy; this
                  slice), _malloc (0x46e1b3; clean helper), FUN_0047171b
                  (0x47171b, crt_environ_convert_wide; clean helper),
                  FUN_00471a07 (0x471a07, crt_environ_find; this slice),
                  FUN_0046fdc2 (0x46fdc2, realloc; pending raw),
                  FUN_0046e184 (0x46e184, free; pending raw), _strlen
                  (0x4716a0; clean helper), FUN_00471790 (0x471790,
                  crt_strcpy_tramp; clean helper), SetEnvironmentVariableA
                  via [0x47a0f8] (EXTERNAL:0x3f)
Caller:           0x47171b (crt_environ_convert_wide)

Semantics (literal, preserved from the raw translation):
  putenv-style environ maintenance: finds the '=' in "name=value",
  grows/allocates the pointer table as needed (crt_environ_table_copy,
  crt_environ_convert_wide when the wide table exists and the entry has
  a value), inserts or replaces the entry (realloc down on delete), and
  when param_2 != 0 mirrors the update through SetEnvironmentVariableA
  with a scratch copy whose '=' is replaced by NUL.
  The SetEnvironmentVariableA value expression
  (~-(uint)delete_entry & (equals_ptr + off + 1)) yields the value pointer
  for non-empty values and 0 for deletions — kept literally.

Translation notes:
- Table cells/strings are native addresses in `mem` (optional trailing
  argument); callees follow the established address+mem convention.
- MODEL FIXES relative to the raw translation (documented, observable
  behaviour unchanged):
  * _strlen is wired to the clean helper _strlen.py which takes the
    bytes-like string itself; the raw call passed (addr, mem) which does
    not match that helper's signature.  The bytes come from _rd_cstr.
  * crt_strcpy_tramp is wired to the polished helper FUN_00471790.py,
    which models buffers as bytearray + offset.  The scratch copy lives
    in the flat `mem` model at its native arena address, so the call goes
    through the _strcpy_at window adapter (read window -> clean helper ->
    write back), same pattern as crt_nmsg_write (FUN_0047072c); the
    observable mem contents are identical.


Moved from the flat ``port_sync/FUN_00471880.py`` to
``pansym/native/crt_putenv.py`` (deep-refactor step 29h,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_00471880.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations

from pansym.native.heap import _malloc                  # native 0x46e1b3 (clean helper)

U32 = 0xFFFFFFFF

environ_table: int = 0       # 0x60775c, environ table (image 0)
environ_table_end: int = 0   # 0x607760, table end sentinel (image 0)
environ_table_wide: int = 0  # 0x607764, wide environ table (image 0)


def SetEnvironmentVariableA(name, value):
    """UNRESOLVED EXTERNAL: KERNEL32!SetEnvironmentVariableA
    ([0x47a0f8] IAT, EXTERNAL:0x3f)."""
    return 1


def _r32(mem, a: int) -> int:
    a &= U32
    return (mem[a] | (mem[a + 1] << 8) | (mem[a + 2] << 16)
            | (mem[a + 3] << 24)) & U32


def _w32(mem, a: int, v: int) -> None:
    a &= U32
    v &= U32
    mem[a] = v & 0xFF
    mem[a + 1] = (v >> 8) & 0xFF
    mem[a + 2] = (v >> 16) & 0xFF
    mem[a + 3] = (v >> 24) & 0xFF


def _i32(x: int) -> int:
    x &= U32
    return x - 0x100000000 if x & 0x80000000 else x


def _rd_cstr(mem, addr: int) -> bytes:
    """NUL-terminated string bytes from the flat `mem` model."""
    addr &= U32
    end = addr
    while mem[end] != 0:
        end += 1
    return bytes(mem[addr:end])


def _mem_window(mem, addr: int, size: int) -> bytearray:
    """`size`-byte mutable window over the flat `mem` model at `addr`."""
    try:
        return bytearray(mem[addr:addr + size])
    except TypeError:
        win = bytearray(size)
        for i in range(size):
            win[i] = mem[(addr + i) & U32]
        return win


def _mem_write_back(mem, addr: int, buf) -> None:
    try:
        mem[addr:addr + len(buf)] = bytes(buf)
    except TypeError:
        for i, b in enumerate(buf):
            mem[(addr + i) & U32] = b


def _strcpy_at(mem, dest_addr: int, src_bytes: bytes, size: int) -> None:
    """crt_strcpy_tramp adapter over the flat `mem` buffer model."""
    from pansym.native.crt_strcpy_tramp import crt_strcpy_tramp    # native 0x471790 (clean)
    win = _mem_window(mem, dest_addr, size)
    crt_strcpy_tramp(win, src_bytes)
    _mem_write_back(mem, dest_addr, win)


def crt_putenv(param_1: int, param_2: int, mem=None) -> int:
    """Mirror of 0x471880..0x471a06 (see docstring).

    param_1: int — native char * "name=value" string address.
    param_2: int — nonzero mirrors the update through
             SetEnvironmentVariableA.
    mem:     flat byte model holding the environ tables.
    """
    global environ_table, environ_table_wide
    import pansym.native.crt_free as _m0                 # native 0x46e184 (pending raw)
    import pansym.native.crt_realloc as _m6                 # native 0x46fdc2 (pending raw)
    import pansym.native.crt_strcpy_tramp as _m1                 # native 0x471790 (clean)
    import pansym.native.crt_mbschr as _m5                 # native 0x47631d (pending raw)
    from pansym.native.crt_environ_find import crt_environ_find       # native 0x471a07 (clean)
    from pansym.native.crt_environ_table_copy import crt_environ_table_copy  # 0x471a5f (clean)
    from pansym.native.crt_environ_convert_wide import crt_environ_convert_wide  # 0x47171b (clean)
    from pansym.native.strlen import _strlen               # native 0x4716a0 (clean)

    FUN_0046e184 = getattr(_m0, "FUN_0046e184",
                           getattr(_m0, "FUN_0046e184".upper(), None))
    FUN_0046fdc2 = getattr(_m6, "FUN_0046fdc2",
                           getattr(_m6, "FUN_0046fdc2".upper(), None))
    FUN_00471790 = getattr(_m1, "crt_strcpy_tramp",
                           getattr(_m1, "FUN_00471790", None))
    FUN_0047631d = getattr(_m5, "FUN_0047631d",
                           getattr(_m5, "FUN_0047631d".upper(), None))

    if mem is None:
        raise ValueError("UNRESOLVED: crt_putenv needs `mem` for the "
                         "environ table")
    param_1 = param_1 & U32
    # 0x471895-0x4718b7: the '=' scan and guards
    if param_1 == 0:
        return 0xFFFFFFFF
    equals_ptr = FUN_0047631d(param_1, 0x3D, mem)
    if equals_ptr == 0:
        return 0xFFFFFFFF
    if param_1 == equals_ptr:
        return 0xFFFFFFFF
    delete_entry = 1 if mem[(equals_ptr + 1) & U32] == 0 else 0
    # 0x4718b7-0x471922: table materialization
    if environ_table == environ_table_end:
        environ_table = crt_environ_table_copy(environ_table, mem)
    if environ_table == 0:
        if param_2 == 0 or environ_table_wide == 0:
            if delete_entry:
                return 0
            environ_table = _malloc(4)
            if environ_table == 0:
                return 0xFFFFFFFF
            _w32(mem, environ_table, 0)
            if environ_table_wide == 0:
                environ_table_wide = _malloc(4)
                if environ_table_wide == 0:
                    return 0xFFFFFFFF
                _w32(mem, environ_table_wide, 0)
        else:
            convert_result = crt_environ_convert_wide(mem)
            if convert_result != 0:
                return 0xFFFFFFFF
    # 0x471922-0x4719b4: the insert / replace / delete
    table = environ_table
    index = crt_environ_find(param_1, (equals_ptr - param_1) & U32, mem)
    if _i32(index) < 0 or _r32(mem, table) == 0:
        if delete_entry:
            return 0
        if _i32(index) < 0:
            index = (-_i32(index)) & U32
        table = FUN_0046fdc2(table, (index * 4 + 8) & U32)
        if table == 0:
            return 0xFFFFFFFF
        _w32(mem, (table + index * 4) & U32, param_1)
        _w32(mem, (table + index * 4 + 4) & U32, 0)
    else:
        if not delete_entry:
            _w32(mem, (table + index * 4) & U32, param_1)
            # goto LAB_004719b4
            return _lab_004719b4(param_1, param_2, mem, equals_ptr)
        cell = (table + index * 4) & U32
        FUN_0046e184(_r32(mem, (table + index * 4) & U32))
        while _r32(mem, cell) != 0:
            index = (index + 1) & U32
            _w32(mem, cell, _r32(mem, (cell + 4) & U32))
            cell = (cell + 4) & U32
        table = FUN_0046fdc2(table, (index << 2) & U32)
        if table == 0:
            return _lab_004719b4(param_1, param_2, mem, equals_ptr)
    environ_table = table
    return _lab_004719b4(param_1, param_2, mem, equals_ptr)


def _lab_004719b4(param_1: int, param_2: int, mem, equals_ptr: int) -> int:
    """LAB_004719b4: the SetEnvironmentVariableA mirror."""
    import pansym.native.crt_free as _m0                 # native 0x46e184 (pending raw)
    FUN_0046e184 = getattr(_m0, "FUN_0046e184",
                           getattr(_m0, "FUN_0046e184".upper(), None))
    if param_2 != 0:
        name_len = _strlen(_rd_cstr(mem, param_1))
        scratch_size = (name_len + 2) & U32
        scratch_name = _malloc(scratch_size)
        if scratch_name != 0:
            _strcpy_at(mem, scratch_name, _rd_cstr(mem, param_1) + b"\x00",
                       scratch_size)
            scratch_delta = (scratch_name - param_1) & U32
            mem[(equals_ptr + scratch_delta) & U32] = 0
            delete_entry = 1 if mem[(equals_ptr + 1) & U32] == 0 else 0
            value = ((~(-(1 if delete_entry else 0)) & U32)
                     & ((equals_ptr + scratch_delta + 1) & U32))
            SetEnvironmentVariableA(scratch_name, value)
            FUN_0046e184(scratch_name)
    return 0


# Backward-compat alias for importers using the raw module/name
# ('from FUN_00471880 import FUN_00471880').
FUN_00471880 = crt_putenv
