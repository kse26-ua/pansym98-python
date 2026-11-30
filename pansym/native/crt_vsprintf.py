"""crt_vsprintf — vsnprintf-engine va_list wrapper at 0x46f835
(Pansym98.exe).

Native address range: 0x46f835 .. 0x46f886 (exclusive end), 81 addresses,
6 basic blocks (Ghidra 12.2).
Native signature:  undefined4 FUN_0046f835(undefined1 *param_1,
                   undefined4 param_2, undefined4 param_3)   [cdecl]
Frame:            PUSH EBP; SUB ESP,0x20; locals: local_24 @ [EBP-0x20]
                  (the output cursor cell), local_1c @ [EBP-0x1c] =
                  0x7fffffff (pre-decrement guard), local_20 @ [EBP-0x18]
                  = 0x42
Calls:            FUN_004720c3 (0x4720c3, vsnprintf-style engine; other
                  slice), FUN_0046f886 (0x46f886, low-level write; later
                  in this slice)
Caller:           0x456d50

Translation notes (facts preserved from the literal translation):
- vsnprintf-with-va_list wrapper (contrast crt_sprintf1 / FUN_0046ec3d,
  which passes &arg): uVar1 = FUN_004720c3(&local_24, param_2, param_3)
  with param_3 already a pointer; the 0x7fffffff pre-decrement guard
  picks FUN_0046f886(0, &local_24) vs *local_24 = 0 (guard never trips).
- All addresses native; `mem` optional trailing argument (see
  crt_sprintf1 / FUN_0046ec3d).


Moved from the flat ``port_sync/FUN_0046f835.py`` to
``pansym/native/crt_vsprintf.py`` (deep-refactor step 29g,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_0046f835.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations


def crt_vsprintf(param_1, param_2, param_3, mem=None) -> int:
    """Mirror of 0x46f835..0x46f885 (see docstring).

    Integration bridge: when `mem` is omitted and the buffer arguments
    are ("PTR", backing, off) cursors, they are staged into an
    image-backed arena for the raw body (mutations copied back after).
    """
    if mem is None and (isinstance(param_1, tuple)
                        or isinstance(param_2, tuple)):
        from pansym.native.views import bridge_raw_call
        return bridge_raw_call(_crt_vsprintf_impl, (param_1, param_2, param_3))
    return _crt_vsprintf_impl(param_1, param_2, param_3, mem)


def _crt_vsprintf_impl(param_1: int, param_2: int, param_3: int,
                       mem: bytearray | None = None) -> int:
    from pansym.native.crt_printf_output_engine import FUN_004720c3      # native 0x4720c3 (other slice)
    from pansym.native.crt_flsbuf import crt_flsbuf as FUN_0046f886      # native 0x46f886 (later in this slice)

    local_1c = [param_1 & 0xFFFFFFFF]         # [EBP-0x20]: output cursor
    local_20 = 0x7FFFFFFF                     # [EBP-0x1c]: pre-dec guard
    local_18 = 0x42                           # [EBP-0x18]: engine flags
    # 0x46f858-0x46f863: FUN_004720c3(&local_24, param_2, param_3)
    uVar1 = FUN_004720c3(local_1c, param_2, param_3, mem)
    # 0x46f866-0x46f870: DEC guard; JS -> the abort path
    local_20 = local_20 - 1
    if local_20 < 0:
        FUN_0046f886(0, local_1c, mem)
    else:
        # 0x46f879: *local_24 = 0 (NUL-terminate the output)
        if mem is not None:
            mem[local_1c[0] & 0xFFFFFFFF] = 0
        else:
            raise ValueError("UNRESOLVED: crt_vsprintf needs `mem` to "
                             "NUL-terminate the output at 0x%x"
                             % (local_1c[0],))
    return uVar1


# Backward-compatible native alias.
FUN_0046f835 = crt_vsprintf
