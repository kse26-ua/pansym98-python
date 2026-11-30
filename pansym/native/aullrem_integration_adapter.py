"""aullrem_integration_adapter (FUN_00474d00) — integration adapter for the __aullrem translation.

Native address range: 0x474d00 .. 0x474d75 (exclusive end) — the CRT
64/64 unsigned remainder helper whose index.json `name` is `__aullrem`.
The canonical literal translation lives in __aullrem.py (files are
named by the index.json `name` field).  This module exists because
stream s3's FUN_004720c3.py hard-imports `FUN_00474d00` and fetches the
attribute `FUN_00474d00` from it.

CALL-SITE ARITY RESOLUTION (2026-11-18, stream s2, evidence-based):

The ONLY native caller is 0x4720c3 (see __aullrem.pseudo.txt "Callers",
call_graph.json, and FUN_004720c3.asm.txt line ~463):

    MOV EAX,dword ptr [EBP + -0xc]   ; the radix cell
    CDQ                              ; EDX:EAX = sign-extended radix (divisor)
    PUSH EDX                         ; -> divisor_hi
    PUSH EAX                         ; -> divisor_lo
    PUSH EDI                         ; -> dividend_hi
    PUSH ESI                         ; -> dividend_lo
    CALL 0x00474d00                  ; __aullrem, RET 0x10 (4 stack args)
    MOV EBX,EAX                      ; caller consumes ONLY EAX (ADD EBX,0x30)
                                     ; EDX (remainder high) is discarded

So the native contract is definitively 4 args (dividend lo/hi, divisor
lo/hi) returning the 64-bit remainder EDX:EAX of which the caller uses
only EAX.

Stream s3's translation (FUN_004720c3.py, digit loop) models the
64-bit running value `lVar12` as ONE Python int and calls

    aullrem(lVar12, local_10 & 0xFFFFFFFF, local_40 & 0xFFFFFFFF)

i.e. THREE positional args (dividend-as-single-int, divisor lo, divisor
hi) and expects a single-int remainder.  The 3-arg shape is s3's
modelling choice for the same native push sequence (dividend lo+hi
combined into one int; divisor lo = radix, divisor hi = CDQ sign
extension), and the single-int return matches the native caller using
only EAX.

This module therefore exposes `FUN_00474d00` as an arity-dispatching
adapter, fully determined by the disassembly above:
  * 4 args (div_lo, div_hi, dvs_lo, dvs_hi) -> canonical (eax, edx) pair;
  * 3 args (dividend_int, dvs_lo, dvs_hi)   -> eax only (u32), splitting
    the combined dividend int into its low/high dwords exactly as the
    native PUSH ESI / PUSH EDI pair does.
Both shapes reduce to the canonical __aullrem.py implementation;
no formula substitution, no guessed semantics.


Moved from the flat ``port_sync/FUN_00474d00.py`` to
``pansym/native/aullrem_integration_adapter.py`` (deep-refactor step 29i,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_00474d00.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations

from typing import Tuple, Union

from pansym.native.__aullrem import __aullrem as _canonical

U32: int = 0xFFFFFFFF

__aullrem = _canonical


def FUN_00474d00(*args: int) -> Union[Tuple[int, int], int]:
    """Adapter for the 0x474d00 __aullrem call sites.

    4-arg form: FUN_00474d00(div_lo, div_hi, dvs_lo, dvs_hi)
        -> (eax, edx) u32 remainder pair (canonical __aullrem result).
    3-arg form: FUN_00474d00(dividend_int, dvs_lo, dvs_hi)
        -> eax (u32) only, modelling the single native caller 0x4720c3
           which consumes EAX and discards EDX.  `dividend_int` is split
           into low/high dwords as by PUSH ESI / PUSH EDI.
    """
    if len(args) == 4:
        return _canonical(args[0], args[1], args[2], args[3])
    if len(args) == 3:
        dividend, dvs_lo, dvs_hi = args
        eax, _edx = _canonical(dividend & U32, (dividend >> 32) & U32,
                               dvs_lo, dvs_hi)
        return eax
    raise TypeError(
        "FUN_00474d00 (__aullrem @ 0x474d00): expected 4 args "
        "(div_lo, div_hi, dvs_lo, dvs_hi) or 3 args "
        "(dividend_int, dvs_lo, dvs_hi), got %d" % len(args))
