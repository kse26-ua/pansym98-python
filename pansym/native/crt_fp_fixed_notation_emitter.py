"""crt_fp_fixed_notation_emitter — readable form of Pansym98.exe code at
0x471d41 (native FUN_00471d41; FP fixed-notation formatter,
fcvt-style F-format emitter).

Native address range: 0x471d41 .. 0x471e1f (exclusive end), 222 addresses,
23 basic blocks (Ghidra 12.2).
Native signature:  undefined FUN_00471d41()  [unknown]; body signature:
                   undefined1 * FUN_00471d41(undefined8 *param_1,
                                             undefined1 *param_2,
                                             size_t param_3)
Frame:             PUSH EBX/EBP/ESI/EDI
Globals touched:   0x006078dc (conversion-state pointer), 0x006078e0
                   (once flag), 0x006078e4 (cached digit count),
                   0x0048a634 (decimal char)
Calls:            FUN_0047681e (0x47681e, pending raw),
                   FUN_004767a7 (0x4767a7, pending raw),
                   string_shift_right (0x471f55, clean),
                   _memset (0x476940, clean helper)
Callers:          0x471f04 (__cfltcvt), fp_emit_fixed_state_reuse (0x471ee1)

What it does (literal):
  When DAT_006078e0 == 0: piVar1 = FUN_0047681e(*param_1) and
  FUN_004767a7(dest + (*piVar1 == '-'), piVar1[1] + param_3, piVar1) writes
  the digit run; otherwise, when DAT_006078e4 == param_3, a '0' + NUL pair
  is stored at dest + (*state == '-') + param_3.  Then: sign emission;
  integral digit handling (leading '0' via string_shift_right(puVar3,1)
  refill when the exponent < 1, else skip piVar1[1] digits); and when
  param_3 > 0 the decimal point plus, for negative exponents, a zero fill
  of min(-piVar1[1], param_3) bytes (string_shift_right then _memset 0x30).

Translation notes:
- param_2 is modelled as a mutable bytearray; piVar1 is the opaque state
  from FUN_0047681e (index [0] = sign dword, [1] = decimal exponent).
- string_shift_right refill calls are kept even though their only
  model-visible effect is through the shared state (FUN_0047681e pending).
- _memset is the on-disk VS CRT helper (imported directly, clean).


Moved from the flat ``port_sync/FUN_00471d41.py`` to
``pansym/native/crt_fp_fixed_notation_emitter.py`` (deep-refactor step 29h,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_00471d41.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations

U32 = 0xFFFFFFFF

# @ 0x6078dc, conversion-state pointer (image None)
conversion_state_ptr = None
# @ 0x6078e0, once flag (image 0); 1 = reuse cached state
convert_once_flag = 0
# @ 0x6078e4, cached digit count (image 0)
cached_digit_count = 0
# @ 0x48a634, decimal char ('.' modelled)
decimal_point_char = 0x2E


def crt_fp_fixed_notation_emitter(param_1, param_2: bytearray,
                                  param_3: int) -> bytearray:
    """Mirror of 0x471d41..0x471e1e.

    param_1: bytes/float source — native undefined8 *.
    param_2: bytearray — native undefined1 * destination.
    param_3: int (u32) — native size_t [ESP+0x1c] (fraction digit count).
    Returns param_2 (native EAX).
    """
    global conversion_state_ptr
    param_3 &= U32
    # 0x471d41-0x471d4a: CMP byte [0x6078e0],0 ; saves ; JZ convert
    piVar1 = conversion_state_ptr
    if convert_once_flag == 0:
        # 0x471d7c-0x471d88: FLD double [EAX] ; FSTP [ESP] ;
        #                    CALL 0x47681e
        from pansym.native.double_to_decimal_string import FUN_0047681e    # native 0x47681e (pending raw)
        piVar1 = FUN_0047681e(param_1)
        conversion_state_ptr = piVar1
        # 0x471d96-0x471dac: PUSH ESI ; EAX = [ESI+4] + EBX(param_3) ;
        #   EAX2 = (*ESI == 0x2d) + EBP(param_2) ; PUSH count ; PUSH dest ;
        #   CALL 0x4767a7
        from pansym.native.gcvt_digit_string_build import FUN_004767a7    # native 0x4767a7 (pending raw)
        FUN_004767a7(param_2, piVar1[1] + param_3, piVar1)
    elif cached_digit_count == param_3:
        # 0x471d4f-0x471d6a: SETZ CL ; ADD ECX,EAX ; ADD ECX,EBP ;
        #                    MOV byte [EAX],0x30 ; AND byte [EAX+1],0
        iVar2 = (1 if piVar1[0] == 0x2D else 0) + cached_digit_count
        param_2[iVar2] = 0x30
        param_2[iVar2 + 1] = 0

    # 0x471dac-0x471db8: sign emission
    puVar3 = 0                                 # cursor into param_2
    if piVar1[0] == 0x2D:
        param_2[0] = 0x2D
        puVar3 = 1
    # 0x471dba-0x471dd1: exponent < 1 -> leading zero
    if piVar1[1] < 1:
        from pansym.native.string_shift_right import string_shift_right  # native 0x471f55 (clean)
        string_shift_right(puVar3, 1)
        param_2[puVar3] = 0x30
        puVar3 += 1
    else:
        puVar3 += piVar1[1]
    # 0x471dd3-0x471e18: fractional part
    if 0 < _s32(param_3):
        from pansym.native.string_shift_right import string_shift_right
        string_shift_right(puVar3, 1)
        param_2[puVar3] = decimal_point_char & 0xFF
        puVar3 += 1
        iVar2 = piVar1[1]
        if iVar2 < 0:
            if (convert_once_flag != 0) or (-iVar2 <= _s32(param_3)):
                param_3 = _u32(-iVar2)
            string_shift_right(puVar3 + 1, param_3)
            from pansym.native.crt_memset import _memset        # native 0x476940 (clean helper)
            _memset(memoryview(param_2)[puVar3 + 1:], 0x30, param_3)
    return param_2


def _s32(x: int) -> int:
    x &= U32
    return x - 0x100000000 if x >= 0x80000000 else x


def _u32(x: int) -> int:
    return x & U32


# Backward-compat alias for importers using the raw module/name
FUN_00471d41 = crt_fp_fixed_notation_emitter
