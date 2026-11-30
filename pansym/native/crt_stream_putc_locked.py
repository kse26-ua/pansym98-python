"""crt_stream_putc_locked — readable translation of Pansym98.exe code at
0x472804 (single-character FILE writer used by the printf engine).

Native address range: 0x472804 .. 0x472839 (exclusive end), 53 addresses,
7 basic blocks (Ghidra 12.2).
Native signature:  void FUN_00472804(uint param_1, int *param_2,
                   int *param_3)   [cdecl]
Frame:            PUSH EBP; plain
Calls:            crt_flsbuf (0x46f886; clean in this tree)
Callers:          0x4720c3 (crt_printf_output_engine), 0x47286a
                  (crt_emit_char_run), 0x472839 (crt_emit_pad_chars)

Semantics:
- Single-character FILE writer: decrements count @ param_2+4; negative
  -> crt_flsbuf(ch, param_2); otherwise stores the byte at the cursor
  *param_2 and advances it.  A 0xffffffff result stores *param_3 = -1,
  else *param_3 is incremented.
- param_2 is the FILE native address (cursor @ +0, count @ +4);
  `mem` optional trailing argument (see crt_flsbuf).


Moved from the flat ``port_sync/FUN_00472804.py`` to
``pansym/native/crt_stream_putc_locked.py`` (deep-refactor step 29h,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_00472804.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations


def _r32(mem, a: int) -> int:
    a &= 0xFFFFFFFF
    return (mem[a] | (mem[a + 1] << 8) | (mem[a + 2] << 16)
            | (mem[a + 3] << 24)) & 0xFFFFFFFF


def _w32(mem, a: int, v: int) -> None:
    a &= 0xFFFFFFFF
    v &= 0xFFFFFFFF
    mem[a] = v & 0xFF
    mem[a + 1] = (v >> 8) & 0xFF
    mem[a + 2] = (v >> 16) & 0xFF
    mem[a + 3] = (v >> 24) & 0xFF


def _i32(x: int) -> int:
    x &= 0xFFFFFFFF
    return x - 0x100000000 if x & 0x80000000 else x


def crt_stream_putc_locked(ch: int, file_ptr: int, count_cell: int,
                           mem=None) -> None:
    """Mirror of 0x472804..0x472838 (see docstring)."""
    from pansym.native.crt_flsbuf import crt_flsbuf as FUN_0046f886  # native 0x46f886 (clean)

    if mem is None:
        raise ValueError("UNRESOLVED: crt_stream_putc_locked needs `mem` "
                         "for the FILE struct at 0x%x" % (file_ptr,))
    # 0x47280d-0x47281d: DEC count; JS -> the _flsbuf arm
    _w32(mem, file_ptr + 4,
         (_r32(mem, file_ptr + 4) - 1) & 0xFFFFFFFF)
    if _i32(_r32(mem, file_ptr + 4)) < 0:
        ch = FUN_0046f886(ch & 0xFFFFFFFF, file_ptr, mem)
    else:
        _w32(mem, _r32(mem, file_ptr) & 0xFFFFFFFF, ch & 0xFF)
        _w32(mem, file_ptr, (_r32(mem, file_ptr) + 1) & 0xFFFFFFFF)
        ch = ch & 0xFF
    # 0x472828-0x472838: the count/flag update
    if ch == 0xFFFFFFFF:
        _w32(mem, count_cell, 0xFFFFFFFF)
        return
    _w32(mem, count_cell, (_r32(mem, count_cell) + 1) & 0xFFFFFFFF)
    return


# Backward-compatibility alias for raw-name importers.
FUN_00472804 = crt_stream_putc_locked
