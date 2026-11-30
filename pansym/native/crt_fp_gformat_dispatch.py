"""crt_fp_gformat_dispatch — readable form of Pansym98.exe code at
0x471e1f (native FUN_00471e1f; G-format FP formatter dispatcher).

Native address range: 0x471e1f .. 0x471eba (exclusive end), 155 addresses,
12 basic blocks (Ghidra 12.2).
Native signature:  undefined FUN_00471e1f()  [unknown]; body signature:
                   void FUN_00471e1f(undefined8 *param_1,int param_2,
                                     int param_3,undefined4 param_4)
Frame:             EBP frame; PUSH EBX/ESI/EDI
Globals touched:   0x006078dc (conversion-state pointer), 0x006078e4
                   (cached exponent-1), 0x006078e8 (regrow flag)
Calls:            FUN_0047681e (0x47681e, pending raw),
                   FUN_004767a7 (0x4767a7, pending raw),
                   fp_emit_exp_state_reuse (0x471eba, clean),
                   fp_emit_fixed_state_reuse (0x471ee1, clean)
Caller:           __cfltcvt (0x471f04)

What it does (literal):
  Converts *param_1 via FUN_0047681e and caches the state at DAT_006078dc.
  DAT_006078e4 = state[1] - 1 (the G-format exponent).  FUN_004767a7 writes
  param_3 digits at dest + (*state == '-').  The regrow flag DAT_006078e8
  records whether the exponent shrank after re-rounding; DAT_006078e4 is
  refreshed.  When the exponent is < -4 or >= param_3 the E-format path
  fp_emit_exp_state_reuse(param_1,param_2,param_3,param_4) runs; otherwise,
  when the regrow flag is set, the digit run is walked to its end and the
  last digit is NUL-trimmed, then
  fp_emit_fixed_state_reuse(param_1,param_2,param_3) emits the
  fixed-notation form.

Translation notes:
- param_2 is modelled as a mutable bytearray (FUN_004767a7 writes into
  it); the state object piVar1 comes from FUN_0047681e (index [0] = sign
  dword, [1] = decimal exponent).
- The `pcVar2[-1] = 0` trim uses the sign-adjusted cursor ESI (pcVar1):
  modelled on the same cursor, writing at len-1 of the walked run.


Moved from the flat ``port_sync/FUN_00471e1f.py`` to
``pansym/native/crt_fp_gformat_dispatch.py`` (deep-refactor step 29h,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_00471e1f.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations

U32 = 0xFFFFFFFF

# @ 0x6078dc, conversion-state pointer (image None)
conversion_state_ptr = None
# @ 0x6078e4, cached exponent-1 (image 0)
cached_exponent_minus1 = 0
# @ 0x6078e8, regrow flag (image 0)
regrow_flag = 0


def crt_fp_gformat_dispatch(param_1, param_2: bytearray, param_3: int,
                            param_4: int) -> None:
    """Mirror of 0x471e1f..0x471eb9.

    param_1: bytes/float source — native undefined8 *.
    param_2: bytearray — native destination.
    param_3: int — native [EBP+0x10] (digit count).
    param_4: int — native [EBP+0x14] (caps selector, passed to E-path).
    """
    global conversion_state_ptr, cached_exponent_minus1, regrow_flag
    # 0x471e1f-0x471e29: frame ; MOV EDI,[EBP+0x8]
    # 0x471e2c-0x471e35: FLD double [EDI] ; FSTP [ESP] ; CALL 0x47681e
    from pansym.native.double_to_decimal_string import FUN_0047681e        # native 0x47681e (pending raw)
    conversion_state_ptr = FUN_0047681e(param_1)
    piVar1 = conversion_state_ptr
    # 0x471e3a-0x471e43: MOV ECX,[EAX+4] ; DEC ECX ; MOV [0x6078e4],ECX
    cached_exponent_minus1 = piVar1[1] - 1
    # 0x471e4b-0x471e5b: SETZ CL (*EAX == 0x2d) ; ADD ECX,[EBP+0xc] ;
    #                    MOV ESI,ECX ; PUSH ESI ; CALL 0x4767a7
    from pansym.native.gcvt_digit_string_build import FUN_004767a7        # native 0x4767a7 (pending raw)
    pcVar1 = (1 if piVar1[0] == 0x2D else 0) + 0
    FUN_004767a7(param_2, pcVar1, param_3, piVar1)
    # 0x471e60-0x471e72: ECX = [EAX+4]-1 ; SETL CL ([0x6078e4] < ECX) ;
    #                    MOV [0x6078e8],CL ; EAX = [EAX+4]-1 ;
    #                    MOV [0x6078e4],EAX
    regrow_flag = 1 if cached_exponent_minus1 < piVar1[1] - 1 else 0
    cached_exponent_minus1 = piVar1[1] - 1
    # 0x471e79-0x471e83: CMP EAX,-4 ; JL E-path ; CMP EAX,EBX ; JGE E-path
    if cached_exponent_minus1 < -4 or param_3 <= cached_exponent_minus1:
        # 0x471ea5-0x471eb2: PUSH [EBP+0x14] ; PUSH EBX ; PUSH [EBP+0xc] ;
        #                    PUSH EDI ; CALL 0x471eba
        from pansym.native.fp_emit_exp_state_reuse import fp_emit_exp_state_reuse  # native 0x471eba (clean)
        fp_emit_exp_state_reuse(param_1, param_2, param_3, param_4)
        return
    # fixed-notation path
    # 0x471e85-0x471e87: TEST CL,CL ; JZ no-trim
    if regrow_flag:
        # 0x471e8c-0x471e94: walk ESI to the NUL, then AND [ESI-2],0
        # (trim last digit: pcVar2[-1] = 0 with pcVar2 = final NUL cursor)
        i = pcVar1
        while True:
            if i >= len(param_2) or param_2[i] == 0:
                break
            i += 1
        if i - 1 >= 0:
            param_2[i - 1] = 0
    # 0x471e96-0x471ea3: PUSH EBX ; PUSH [EBP+0xc] ; PUSH EDI ;
    #                    CALL 0x471ee1
    from pansym.native.fp_emit_fixed_state_reuse import fp_emit_fixed_state_reuse  # native 0x471ee1 (clean)
    fp_emit_fixed_state_reuse(param_1, param_2, param_3)
    return


# Backward-compat alias for importers using the raw module/name
FUN_00471e1f = crt_fp_gformat_dispatch
