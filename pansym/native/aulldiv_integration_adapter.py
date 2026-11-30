"""aulldiv_integration_adapter (FUN_00470030) — integration adapter for the __aulldiv translation.

Native address range: 0x470030 .. 0x470098 (exclusive end) — the CRT
64/64 unsigned division helper whose index.json `name` is `__aulldiv`
(export_order index 310, stream s2 slice [196,391); the canonical literal
translation lives in python/__aulldiv.py).  This module exists because
stream s3's python/FUN_004720c3.py hard-imports `FUN_00470030`:

    from FUN_00470030 import FUN_00470030

CALL-SITE ARITY RESOLUTION (2026-11-18, stream s2, evidence-based,
same pattern as python/FUN_00474d00.py):

One native caller is 0x4720c3 (FUN_004720c3.asm.txt ~line 458-474, the
printf digit loop; __aulldiv also has callers 0x461f60 and 0x4620f0 in
other slices which use the canonical 4-arg form directly):

    PUSH ESI / PUSH EDI          ; dividend low/high (running value)
    PUSH dword ptr [EBP + -0x40] ; divisor low  (radix)
    PUSH dword ptr [EBP + -0x3c] ; divisor high (CDQ sign extension)
    CALL 0x00470030              ; __aulldiv, RET 0x10 (4 stack args)
    MOV ESI,EAX                  ; caller keeps BOTH halves of the
    MOV EDI,EDX                  ; 64-bit quotient EDX:EAX

So the native contract is definitively 4 args (dividend lo/hi, divisor
lo/hi) returning the 64-bit quotient EDX:EAX, and this caller consumes
the FULL 64-bit result (unlike the __aullrem call site, which uses EAX
only).

Stream s3's translation (python/FUN_004720c3.py, digit loop) models the
64-bit running value `lVar12` as ONE Python int and calls

    lVar12 = aulldiv(lVar12, local_44 & 0xFFFFFFFF, local_40 & 0xFFFFFFFF)

i.e. THREE positional args (dividend-as-single-int, divisor lo, divisor
hi) and expects the quotient back as a single combined int.  The 3-arg
shape is s3's modelling choice for the same native push sequence
(dividend lo+hi combined into one int; divisor lo = radix, divisor hi =
CDQ sign extension), and the combined-int return matches the native
caller's MOV ESI,EAX / MOV EDI,EDX.

This module therefore exposes `FUN_00470030` as an arity-dispatching
adapter, fully determined by the disassembly above:
  * 4 args (div_lo, div_hi, dvs_lo, dvs_hi) -> canonical (eax, edx)
    u32 quotient pair;
  * 3 args (dividend_int, dvs_lo, dvs_hi)   -> the full 64-bit quotient
    as ONE Python int ((edx << 32) | eax), splitting the combined
    dividend int into its low/high dwords exactly as the native
    PUSH ESI / PUSH EDI pair does.
Both shapes reduce to the canonical python/__aulldiv.py implementation;
no formula substitution, no guessed semantics.

Naming note (polish stream s3): the module is unchanged from the s2
adapter except for this header; the registry entry
`0x4700d4 -> crt_aulldiv_adapter` refers to a DIFFERENT native function
(see FUN_004700d4.py, the environment-pointer table builder) — that
registry conflict is recorded in knowledge/name_registry_new.s3.json.


Moved from the flat ``port_sync/FUN_00470030.py`` to
``pansym/native/aulldiv_integration_adapter.py`` (deep-refactor step 29h,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_00470030.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations

from pansym.native.__aulldiv import __aulldiv as _canonical

U32 = 0xFFFFFFFF

__aulldiv = _canonical


def FUN_00470030(*args):
    """Adapter for the 0x470030 __aulldiv call sites.

    4-arg form: FUN_00470030(div_lo, div_hi, dvs_lo, dvs_hi)
        -> (eax, edx) u32 quotient pair (canonical __aulldiv result).
    3-arg form: FUN_00470030(dividend_int, dvs_lo, dvs_hi)
        -> the 64-bit quotient as one Python int ((edx << 32) | eax),
           modelling native caller 0x4720c3 which keeps EAX and EDX
           (MOV ESI,EAX ; MOV EDI,EDX).  `dividend_int` is split into
           low/high dwords as by PUSH ESI / PUSH EDI.
    """
    if len(args) == 4:
        return _canonical(args[0], args[1], args[2], args[3])
    if len(args) == 3:
        dividend, dvs_lo, dvs_hi = args
        eax, edx = _canonical(dividend & U32, (dividend >> 32) & U32,
                              dvs_lo, dvs_hi)
        return (edx << 32) | eax
    raise TypeError(
        "FUN_00470030 (__aulldiv @ 0x470030): expected 4 args "
        "(div_lo, div_hi, dvs_lo, dvs_hi) or 3 args "
        "(dividend_int, dvs_lo, dvs_hi), got %d" % len(args))
