"""crt_emit_pad_chars — readable translation of Pansym98.exe code at
0x472839 (pad writer of the printf engine).

Native address range: 0x472839 .. 0x47286a (exclusive end), 49 addresses,
6 basic blocks (Ghidra 12.2).
Native signature:  void FUN_00472839(undefined4 param_1, int param_2,
                   undefined4 param_3, int *param_4)   [cdecl]
Frame:            PUSH ESI/EDI
Calls:            crt_stream_putc_locked (0x472804; this slice, clean)
Caller:           0x4720c3 (crt_printf_output_engine)

Semantics:
- Pad writer: emits `ch` `count` times via crt_stream_putc_locked,
  stopping early when *count_cell becomes -1.


Moved from the flat ``port_sync/FUN_00472839.py`` to
``pansym/native/crt_emit_pad_chars.py`` (deep-refactor step 29h,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_00472839.py``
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


def crt_emit_pad_chars(ch: int, count: int, file_ptr: int, count_cell: int,
                       mem=None) -> None:
    """Mirror of 0x472839..0x472869 (see docstring)."""
    from pansym.native.crt_stream_putc_locked import crt_stream_putc_locked   # native 0x472804

    if mem is None:
        raise ValueError("UNRESOLVED: crt_emit_pad_chars needs `mem` for "
                         "the count cell at 0x%x" % (count_cell,))
    # 0x47283f-0x472867: the do-while pad loop (signed count)
    while True:
        if _i32(count) < 1:
            return
        count = (count - 1) & 0xFFFFFFFF
        crt_stream_putc_locked(ch & 0xFFFFFFFF, file_ptr, count_cell, mem)
        if _r32(mem, count_cell) == 0xFFFFFFFF:
            return


# Backward-compatibility alias for raw-name importers.
FUN_00472839 = crt_emit_pad_chars
