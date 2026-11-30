"""crt_sprintf1 — sprintf wrapper at 0x46ec3d (Pansym98.exe).

Native address range: 0x46ec3d .. 0x46ec8f (exclusive end), 82 addresses,
6 basic blocks (Ghidra 12.2).
Native signature:  undefined4 FUN_0046ec3d(undefined1 *param_1,
                   undefined4 param_2, undefined1 param_3)   [cdecl]
Frame:            PUSH EBP; SUB ESP,0x20; locals: local_24 @ [EBP-0x20]
                  (the output cursor cell), local_1c @ [EBP-0x1c] = 1
                  (0x7fffffff pre-decrement guard), local_20 @ [EBP-0x18]
                  = 0x42, local_18 @ [EBP-0x14] (the format arg cell);
                  the param_3 stack slot itself is &param_3-passed
Calls:            FUN_004720c3 (0x4720c3, vsnprintf-style engine; other
                  slice), FUN_0046f886 (0x46f886, format-error abort;
                  other slice)
Callers:          0x457f20, 0x44b660, 0x45fe50, 0x456be0, 0x456d50,
                  0x4609c0, 0x45dc00, 0x4617b0, 0x458290

Translation notes (facts preserved from the literal translation):
- sprintf wrapper: cursor = param_1 (the output cursor); written =
  FUN_004720c3(&cursor, param_2, &param_3); the pre-decremented
  0x7fffffff guard decides between FUN_0046f886(0, &cursor) and
  *cursor = 0 (the guard is 0x7ffffffe >= 0 for any single call, so
  the abort path is unreachable here — kept literal).
- All addresses are native inside the caller's `mem`; `mem` is an
  optional trailing argument (this stream's FUN_0045fe50 passes it;
  callees FUN_004720c3/FUN_0046f886 belong to other slices — the
  &cell bridges use one-element lists per the FUN_004609c0 convention,
  flagged UNRESOLVED cross-module).


Moved from the flat ``port_sync/FUN_0046ec3d.py`` to
``pansym/native/crt_sprintf1.py`` (deep-refactor step 29g,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_0046ec3d.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations

U32 = 0xFFFFFFFF


def crt_sprintf1(output_ptr, format_ptr, *args, mem=None) -> int:
    """Mirror of 0x46ec3d..0x46ec8e (sprintf wrapper).

    Variadic integration form: format arguments are accepted positionally
    (native stack-passed args), staged as dwords in a raw-memory arena;
    ("PTR", backing, off) cursor / _Ref buffer arguments are staged with
    their content (mutations copied back after).  A trailing mapping
    argument is taken as `mem`.
    """
    from collections.abc import MutableMapping
    if args and isinstance(args[-1], MutableMapping):
        mem = args[-1]
        args = args[:-1]
    from pansym.native.views import stage_value, unstage_value
    from pansym.native.arena import image_arena
    if mem is None:
        mem = image_arena()

    out_staged = stage_value(mem, output_ptr, 0)
    fmt_staged = stage_value(mem, format_ptr, 1)

    # stage the format args as a dword stack block
    argbase = 0x29000000
    for i, a in enumerate(args):
        if isinstance(a, int):
            w = a & U32
        elif hasattr(a, "addr") and isinstance(getattr(a, "addr"), int):
            w = a.addr & U32
        elif isinstance(a, str):
            data = a.encode("ascii", "replace") + b"\x00"
            base = (0x2A000000 + i * 0x10000) & U32
            for k, b in enumerate(data):
                mem[(base + k) & U32] = b
            w = base
        else:
            w = stage_value(mem, a, 2 + i) & U32
        for k in range(4):
            mem[(argbase + i * 4 + k) & U32] = (w >> (8 * k)) & 0xFF

    # 0x46ec48-0x46ec5d: locals (asm order: local_18=param_1...).
    # The FILE struct {cursor @+0, count @+4} is staged in the arena so the
    # engine's address arithmetic (file_ptr + 4) works on an int address.
    cursor_addr = 0x2900FF00              # [EBP-0x20]: output cursor cell
    guard = 0x7FFFFFFF                    # [EBP-0x1c]: pre-dec guard
    engine_flags = 0x42                   # [EBP-0x18]: engine flags
    arg_cell = [argbase]                  # [EBP+0x10]: va cursor = &args
    for k in range(4):
        mem[(cursor_addr + k) & U32] = ((out_staged & U32) >> (8 * k)) & 0xFF
        mem[(cursor_addr + 4 + k) & U32] = (0x7FFFFFFF >> (8 * k)) & 0xFF
    from pansym.native.crt_printf_output_engine import FUN_004720c3  # native 0x4720c3 (other slice)
    from pansym.native.crt_flsbuf import crt_flsbuf as FUN_0046f886  # native 0x46f886
    # 0x46ec5d-0x46ec69: FUN_004720c3(&cursor, format_ptr, &format_arg)
    written = FUN_004720c3(cursor_addr, fmt_staged, arg_cell, mem)
    # 0x46ec6c-0x46ec76: DEC guard; JS -> the abort path
    guard -= 1
    if guard < 0:
        FUN_0046f886(0, cursor_addr, mem)
    else:
        # 0x46ec7f: *cursor = 0 (NUL-terminate the output)
        cur = 0
        for k in range(4):
            cur |= (mem.get((cursor_addr + k) & U32, 0) & 0xFF) << (8 * k)
        mem[cur & U32] = 0
    unstage_value(mem, output_ptr, out_staged, 0)
    return written


def _crt_sprintf1_single(output_ptr: int, format_ptr: int, format_arg: int,
                         mem=None) -> int:
    """Single-format-arg body (the pre-variadic polished form)."""
    from pansym.native.crt_printf_output_engine import FUN_004720c3  # native 0x4720c3 (other slice)
    from pansym.native.crt_flsbuf import crt_flsbuf as FUN_0046f886  # native 0x46f886 (other slice)

    # 0x46ec48-0x46ec5d: locals setup (asm order: local_18=param_1... the
    # [EBP-0x18] slot receives param_1 per the listing; the pseudo names
    # the working cells local_24 (cursor) / local_1c (guard)).
    cursor = [output_ptr & U32]           # [EBP-0x20]: output cursor
    guard = 0x7FFFFFFF                    # [EBP-0x1c]: pre-dec guard
    engine_flags = 0x42                   # [EBP-0x18]: engine flags
    arg_cell = [format_arg & 0xFF]        # [EBP+0x10]: the format arg
    # 0x46ec5d-0x46ec69: FUN_004720c3(&cursor, format_ptr, &format_arg)
    written = FUN_004720c3(cursor, format_ptr, arg_cell, mem)
    # 0x46ec6c-0x46ec76: DEC guard; JS -> the abort path
    guard -= 1
    if guard < 0:
        FUN_0046f886(0, cursor, mem)
    else:
        # 0x46ec7f: *cursor = 0 (NUL-terminate the output)
        if mem is not None:
            mem[cursor[0] & U32] = 0
        else:
            raise ValueError("UNRESOLVED: crt_sprintf1 needs `mem` to "
                             "NUL-terminate the output at 0x%x"
                             % (cursor[0],))
    return written


# Legacy aliases added by the RUNNABLE stage (raw-name importers).
FUN_0046ec3d = crt_sprintf1  # legacy alias for raw importers
