"""crt_fp_exp_notation_emitter — readable form of Pansym98.exe code at
0x471c3d (native FUN_00471c3d; FP exponent-notation formatter,
ecvt/fcvt-style E-format emitter).

Native address range: 0x471c3d .. 0x471d41 (exclusive end), 260 addresses,
22 basic blocks (Ghidra 12.2).
Native signature:  undefined FUN_00471c3d()  [unknown]; body signature:
                   undefined1 * FUN_00471c3d(undefined8 *param_1,
                                             undefined1 *param_2,
                                             int param_3, int param_4)
Frame:             EBP frame; PUSH EBX/ESI/EDI
Globals touched:   0x006078dc (conversion-state pointer), 0x006078e0
                   (once flag), 0x0048a634 (decimal char), string template
                   at 0x47d428 (appended via crt_strcpy_tramp 0x471790)
Calls:            FUN_0047681e (0x47681e, double->state, pending raw),
                   FUN_004767a7 (0x4767a7, digit writer, pending raw),
                   string_shift_right (0x471f55, digits refill, clean),
                   crt_strcpy_tramp (0x471790, strcat trampoline, clean)
Callers:          0x471f04 (__cfltcvt), fp_emit_exp_state_reuse (0x471eba)

What it does (literal):
  When DAT_006078e0 == 0: piVar1 = FUN_0047681e(*param_1) converts the
  double, then FUN_004767a7(dest + (0 < param_3) + (*piVar1 == '-'),
  param_3 + 1, piVar1) writes the digit run; otherwise
  string_shift_right refills from the cached state.  A leading '-' is
  emitted, the decimal point (DAT_0048a634) is swapped into position when
  param_3 > 0, and the "E+00"-style template at 0x47d428 is strcat'ed on.
  With param_4 != 0 an 'E' is written, and when the state's first digit is
  not '0' the exponent (piVar1[1] - 1, absolute value) is encoded by ADDing
  digit values over the template's '0' characters (hundreds / tens / ones).

Translation notes:
- ASM followed where the pseudocode loses arguments: the crt_strcpy_tramp
  call is crt_strcpy_tramp(cursor + (DAT_006078e0 == 0) + param_3, 0x47d428)
  per the PUSH order at 0x471cc9-0x471cda (the pseudocode renders it as
  FUN_00471790()).
- The template bytes at 0x47d428 were not read in the raw session; modelled
  as the module global exp_template_0x47d428, default None — UNRESOLVED.
  Callers/tests set it (MS CRT convention is b"E+00").
- param_2 is modelled as a mutable bytearray; piVar1 is the opaque state
  object from FUN_0047681e (index [0] = sign dword, [1] = exponent,
  [3] = first-digit char container).
- The IDIV-based digit decomposition (CDQ ; IDIV 100 / 10 ; ADD byte) is
  kept instruction-literal, including the INC ECX cursor placements.


Moved from the flat ``port_sync/FUN_00471c3d.py`` to
``pansym/native/crt_fp_exp_notation_emitter.py`` (deep-refactor step 29h,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_00471c3d.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations

U32 = 0xFFFFFFFF

# @ 0x6078dc, conversion-state pointer (image None)
conversion_state_ptr = None
# @ 0x6078e0, once flag (image 0); 1 = reuse cached state
convert_once_flag = 0
# @ 0x48a634, decimal char ('.' modelled)
decimal_point_char = 0x2E
# @ 0x47d428, "E+00" exponent template; UNRESOLVED (never read)
exp_template_0x47d428 = None


def crt_fp_exp_notation_emitter(param_1, param_2: bytearray, param_3: int,
                                param_4: int) -> bytearray:
    """Mirror of 0x471c3d..0x471d40.

    param_1: bytes/float source — native undefined8 * (the double bits).
    param_2: bytearray — native undefined1 * destination.
    param_3: int — native [EBP+0x10] (digits before the decimal point).
    param_4: int — native [EBP+0x14] ('E' selector).
    Returns param_2 (native EAX).
    """
    global conversion_state_ptr
    # 0x471c3d-0x471c46: frame ; CMP byte [0x6078e0],0 ; JZ convert
    if convert_once_flag == 0:
        # 0x471c72-0x471c7e: FLD double [EAX] ; FSTP [ESP] ;
        #                    CALL 0x47681e
        from pansym.native.double_to_decimal_string import FUN_0047681e    # native 0x47681e (pending raw)
        piVar1 = FUN_0047681e(param_1)
        conversion_state_ptr = piVar1
        # 0x471c83-0x471c99: PUSH ESI ; MOV EDX,[EBP+0xc] ; LEA EAX,[EBX+1]
        #   with EBX = param_3 ; SETZ AL (*ESI == 0x2d) ; SETG CL (0 < EBX)
        #   ADD EDX,EAX ; ADD ECX,EDX ; PUSH ECX ; CALL 0x4767a7
        from pansym.native.gcvt_digit_string_build import FUN_004767a7    # native 0x4767a7 (pending raw)
        FUN_004767a7(param_2, (0 < param_3) + (1 if piVar1[0] == 0x2D else 0),
                     param_3 + 1, piVar1)
    else:
        # 0x471c4a-0x471c66: MOV EBX,[EBP+0x10] ; MOV EAX,[0x6078dc] ;
        #   SETG CL ; SETZ (CMP [EAX],0x2d) ; ADD ECX,[EBP+0xc] ;
        #   PUSH ECX ; CALL 0x471f55
        from pansym.native.string_shift_right import string_shift_right  # native 0x471f55 (clean)
        piVar1 = conversion_state_ptr
        string_shift_right(param_2, (0 < param_3) + (1 if piVar1[0] == 0x2D else 0))

    # 0x471caa-0x471cb3: CMP [ESI],0x2d ; MOV EAX,[EBP+0xc] ; JNZ no-sign
    off = 0
    if piVar1[0] == 0x2D:
        param_2[off] = 0x2D
        off += 1
    # 0x471cb6-0x471cc7: TEST EBX,EBX ; JLE skip ; decimal-point swap
    if 0 < param_3:
        # 0x471cbc-0x471cc7: MOV CL,[EAX+1] ; MOV [EAX],CL ;
        #                    MOV CL,[0x48a634] ; MOV [EAX+1],CL
        param_2[off] = param_2[off + 1]
        param_2[off + 1] = decimal_point_char & 0xFF
    # 0x471cc9-0x471cda: PUSH 0x47d428 ; CMP byte [0x6078e0],0 ; SETZ CL ;
    #                    ADD ECX,EAX ; ADD ECX,EBX ; PUSH ECX ;
    #                    CALL 0x471790
    from pansym.native.crt_strcpy_tramp import crt_strcpy_tramp    # native 0x471790 (clean)
    dest = off + (1 if convert_once_flag == 0 else 0) + param_3
    puVar2 = crt_strcpy_tramp(_TailView(param_2, dest), exp_template_0x47d428)
    puVar2 = dest                              # model: strcat returns dest
    # 0x471cdf-0x471ce6: CMP [EBP+0x14],0 ; MOV ECX,EAX ; JZ no-E
    ecx = puVar2
    if param_4 != 0:
        # 0x471ceb-0x471ced: MOV byte [ECX],0x45 ; MOV EAX,[ESI+0xc]
        param_2[ecx] = 0x45
    # 0x471cee-0x471cf1: INC ECX ; CMP byte [EAX],0x30 ; JZ done
    ecx += 1
    if piVar1[3] != 0x30:
        # 0x471cfa-0x471d09: MOV EBX,[ESI+4] ; DEC EBX ; JNS pos ;
        #                    NEG EBX ; MOV byte [ECX],0x2d ; INC ECX
        iVar3 = piVar1[1] - 1
        if iVar3 < 0:
            iVar3 = -iVar3
            param_2[ecx] = 0x2D
            ecx += 1
        # 0x471d0c-0x471d1c: CMP EBX,0x64 ; JL skip ; IDIV 100
        if 99 < iVar3:
            param_2[ecx] = (param_2[ecx] + iVar3 // 100) & 0xFF
            iVar3 = iVar3 % 100
            ecx += 1
        # 0x471d1f-0x471d2f: CMP EBX,0xa ; JL ones ; IDIV 10
        if 9 < iVar3:
            param_2[ecx] = (param_2[ecx] + iVar3 // 10) & 0xFF
            iVar3 = iVar3 % 10
        param_2[ecx + 1] = (param_2[ecx + 1] + iVar3) & 0xFF
    return param_2


class _TailView:
    """Writable view of param_2[dest:] so crt_strcpy_tramp can append into
    the destination buffer at an offset (models the raw-pointer dest
    argument).
    """

    def __init__(self, buf: bytearray, base: int):
        self.buf = buf
        self.base = base

    def __setitem__(self, i, v):
        self.buf[self.base + i] = v

    def __getitem__(self, i):
        if isinstance(i, slice):
            return self.buf[self.base + i.start:self.base + i.stop]
        return self.buf[self.base + i]

    def __len__(self):
        return max(0, len(self.buf) - self.base)


# Backward-compat alias for importers using the raw module/name
FUN_00471c3d = crt_fp_exp_notation_emitter
