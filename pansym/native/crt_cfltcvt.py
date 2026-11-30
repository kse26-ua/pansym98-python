"""crt_cfltcvt (__cfltcvt) — VS 2003 float-format dispatcher (Pansym98.exe @ 0x471f04).

Native range: 0x471f04 .. 0x471f55 (81 addresses, 9 basic blocks, Ghidra 12.2).
Native signature: errno_t __cdecl __cfltcvt(double *arg, char *buffer,
                     size_t sizeInBytes, int format, int precision, int caps)

Literal behaviour — dispatch on the format character held in the 4th stack
argument (native [EBP+0x10]; Ghidra's signature names it sizeInBytes, but the
compares against 0x65/0x45/0x66 prove it is the format character; positional
order kept literal):
    'e' / 'E' (0x65/0x45) -> FUN_00471c3d (E-format): (arg, buffer, precision, caps)
    'f'       (0x66)      -> FUN_00471d41 (F-format): (arg, buffer, precision)
    otherwise             -> FUN_00471e1f (G-format): (arg, buffer, precision, caps)
Callee argument order follows the native PUSH order exactly (right-to-left).
No globals touched.  Used by the printf family via import.


Moved from the flat ``port_sync/__cfltcvt.py`` to
``pansym/native/crt_cfltcvt.py`` (deep-refactor step 23b,
docs/refactor/ARCHITECTURE.md); the flat module ``__cfltcvt.py``
is now a module-alias transition shim resolving to this
module object."""


def __cfltcvt(arg, buffer, format_char, precision, caps):
    """Mirror of 0x471f04..0x471f54 (see docstring).

    arg / buffer: native double* / char* (passed through to the callee).
    format_char: int — native [EBP+0x10], the format selector ('e','E','f',...).
    precision / caps: int — remaining native arguments.
    Returns the callee result (native EAX).
    """
    # 0x471f04-0x471f11: frame ; CMP [EBP+0x10],0x65 ; JZ E ;
    #                    CMP [EBP+0x10],0x45 ; JZ E
    if format_char == 0x65 or format_char == 0x45:          # 'e' / 'E'
        # 0x471f3f-0x471f4e: PUSH [EBP+0x18] ; PUSH [EBP+0x14] ;
        #                    PUSH [EBP+0xc] ; PUSH [EBP+8] ; CALL 0x471c3d
        from pansym.native.crt_fp_exp_notation_emitter import FUN_00471c3d as e_format_convert  # native 0x471c3d
        return e_format_convert(arg, buffer, precision, caps)
    # 0x471f14-0x471f17: CMP [EBP+0x10],0x66 ; JNZ G
    if format_char == 0x66:                                 # 'f'
        # 0x471f19-0x471f26: PUSH [EBP+0x14] ; PUSH [EBP+0xc] ;
        #                    PUSH [EBP+8] ; CALL 0x471d41 ; ADD ESP,0xc
        from pansym.native.crt_fp_fixed_notation_emitter import FUN_00471d41 as f_format_convert  # native 0x471d41
        return f_format_convert(arg, buffer, precision)
    # 0x471f2c-0x471f3a: PUSH [EBP+0x18] ; PUSH [EBP+0x14] ;
    #                    PUSH [EBP+0xc] ; PUSH [EBP+8] ; CALL 0x471e1f ;
    #                    JMP 0x471f50
    from pansym.native.crt_fp_gformat_dispatch import FUN_00471e1f as g_format_convert  # native 0x471e1f
    return g_format_convert(arg, buffer, precision, caps)
