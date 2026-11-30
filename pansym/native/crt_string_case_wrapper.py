"""crt_string_case_wrapper — readable translation of Pansym98.exe code
at 0x46ffad (MSVCRT case-converting string wrapper, _strlwr/_strupr-style
front end).

Native address range: 0x46ffad .. 0x46ffe1 (exclusive end), 52 addresses,
3 basic blocks (Ghidra 12.2).
Native signature:  void FUN_0046ffad(char *param_1, undefined4 param_2,
                   undefined1 param_3)   [cdecl]
Frame:            PUSH EBP; SUB ESP,0x20; locals: local_24 @ [EBP-0x20],
                  local_20 @ [EBP-0x1c] (the strlen result, stored but
                  never read), local_1c @ [EBP-0x18] = param_1,
                  local_18 @ [EBP-0x14] = 0x49
Calls:            _strlen (0x4716a0; clean), FUN_00475205
                  (0x475205, case-converting engine; pending raw)
Caller:           0x45be80

Semantics (literal):
- One-shot wrapper: computes _strlen(param_1) into local_20 (dead
  store) and calls FUN_00475205(&local_24, param_2, &param_3) with
  local_24 = param_1 and the flags byte 0x49.
- Addresses native; `mem` optional trailing argument.

Wiring notes (this polish):
- _strlen wired to the clean helper (clean signature takes no mem, so
  the raw mem pass-through is dropped — the raw clean-dir _strlen has
  the same single-argument shape).
- FUN_00475205 (the case-converting engine) is pending raw; the
  deferred getattr pattern is kept.  The flags byte 0x49 is handed to
  the engine by reference (arg_cell), exactly as the native passes
  &param_3.


Moved from the flat ``port_sync/FUN_0046ffad.py`` to
``pansym/native/crt_string_case_wrapper.py`` (deep-refactor step 29h,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_0046ffad.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations


def crt_string_case_wrapper(param_1: int, param_2, param_3: int,
                            mem=None) -> None:
    """Mirror of 0x46ffad..0x46ffe0 (see docstring)."""
    from pansym.native.strlen import _strlen                # native 0x4716a0 (clean)
    import pansym.native.crt_scanf_engine as _m1                 # native 0x475205 (pending raw)

    case_engine = getattr(_m1, "FUN_00475205",
                          getattr(_m1, "FUN_00475205".upper(), None))

    flags_const = 0x49                        # [EBP-0x14]
    src = param_1 & 0xFFFFFFFF                # [EBP-0x18]
    cursor_cell = [src]                       # [EBP-0x20]: the cursor cell
    strlen_result = _strlen(src)              # [EBP-0x1c] (dead store)
    arg_cell = [param_3 & 0xFF]               # [EBP+0x10]: the format arg
    # 0x46ffd5-0x46ffdc: FUN_00475205(&local_24, param_2, &param_3)
    case_engine(cursor_cell, param_2, arg_cell, mem)
    return


# Legacy aliases added by the RUNNABLE stage (raw-name importers).
FUN_0046ffad = crt_string_case_wrapper  # legacy alias for raw importers
