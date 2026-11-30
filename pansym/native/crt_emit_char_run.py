"""crt_emit_char_run — readable translation of Pansym98.exe code at
0x47286a (string writer of the printf engine).

Native address range: 0x47286a .. 0x4728a2 (exclusive end), 56 addresses,
6 basic blocks (Ghidra 12.2).
Native signature:  void FUN_0047286a(char *param_1, int param_2,
                   undefined4 param_3, int *param_4)   [cdecl]
Frame:            PUSH EBX (+PUSH ESI/EDI)
Calls:            crt_stream_putc_locked (0x472804; this slice, clean)
Caller:           0x4720c3 (crt_printf_output_engine)

Semantics:
- String writer: writes `count` bytes from `buf` through
  crt_stream_putc_locked (sign-extended bytes), stopping early when
  *count_cell becomes -1.  `buf` is a native address inside `mem`
  (optional trailing argument).


Moved from the flat ``port_sync/FUN_0047286a.py`` to
``pansym/native/crt_emit_char_run.py`` (deep-refactor step 29h,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_0047286a.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations


def _r32(mem, a: int) -> int:
    a &= 0xFFFFFFFF
    return (mem[a] | (mem[a + 1] << 8) | (mem[a + 2] << 16)
            | (mem[a + 3] << 24)) & 0xFFFFFFFF


def _i32(x: int) -> int:
    x &= 0xFFFFFFFF
    return x - 0x100000000 if x & 0x80000000 else x


def crt_emit_char_run(buf: int, count: int, file_ptr: int, count_cell: int,
                      mem=None) -> None:
    """Mirror of 0x47286a..0x4728a1 (see docstring)."""
    from pansym.native.crt_stream_putc_locked import crt_stream_putc_locked   # native 0x472804

    if mem is None:
        raise ValueError("UNRESOLVED: crt_emit_char_run needs `mem` for "
                         "the buffer at 0x%x" % (buf,))
    # 0x472872-0x47289a: the do-while copy loop (signed count, MOVSX)
    if 0 < _i32(count):
        while True:
            count = (count - 1) & 0xFFFFFFFF
            ch = _i32(mem[buf & 0xFFFFFFFF]) & 0xFF
            ch = ch - 0x100 if ch & 0x80 else ch       # MOVSX
            buf = (buf + 1) & 0xFFFFFFFF
            crt_stream_putc_locked(ch & 0xFFFFFFFF, file_ptr, count_cell,
                                   mem)
            if _r32(mem, count_cell) == 0xFFFFFFFF:
                return
            if not (0 < _i32(count)):
                break
    return


# Backward-compatibility alias for raw-name importers.
FUN_0047286a = crt_emit_char_run
