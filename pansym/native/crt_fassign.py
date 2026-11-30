"""crt_fassign (__fassign) — CRT FP-assignment helper (Pansym98.exe @ 0x471bff, VS 2003).

Native range: 0x471bff .. 0x471c3d (62 addresses, 5 basic blocks, Ghidra 12.2).
Native signature: void __cdecl __fassign(int flag, char *argument,
                                         char *number).
Frame: EBP frame, two local dwords.  Globals touched: none.
Callers: - (used by FP-assignment thunks).
Callees: FUN_0047677a (0x47677a, in-place convert), FUN_0047674d (0x47674d,
local 8-byte fill).

Literal behaviour:
  flag == 0: FUN_0047677a(&number, number) — converts in place through a
             pointer to the `number` cell — then *(char **)argument = number.
  otherwise: FUN_0047674d(&local_c) fills an 8-byte local, and
             *(undefined4 *)argument = local_c,
             *(undefined4 *)(argument + 4) = local_8 (a double store).

Translation notes:
- `number` and `argument` are pointer targets; the Python model uses mutable
  one-element lists (cells) for both.  FUN_0047677a receives the cell (its
  native &number) plus the cell value.
- FUN_0047674d/FUN_0047677a are translated later in this slice (files.txt
  indices 536/537); imports deferred to call time.


Moved from the flat ``port_sync/__fassign.py`` to
``pansym/native/crt_fassign.py`` (deep-refactor step 23b,
docs/refactor/ARCHITECTURE.md); the flat module ``__fassign.py``
is now a module-alias transition shim resolving to this
module object."""

U32 = 0xFFFFFFFF


def __fassign(flag: int, argument, number) -> None:
    """Mirror of 0x471bff..0x471c3c.

    flag:     int — native [EBP+0x8].
    argument: mutable cell (1-element list) or bytearray — native
              char *argument.
    number:   mutable cell (1-element list) or bytes-like — native
              char *number (flag == 0 path takes its address).
    """
    # 0x471bff-0x471c05: frame ; PUSH ECX ; PUSH ECX ;
    #                    CMP dword [EBP+0x8],0
    if flag == 0:
        # 0x471c28-0x471c2d: LEA EAX,[EBP+0x10] ; PUSH EAX ;
        #                    CALL 0x47677a
        from pansym.native.str_to_float import FUN_0047677a as convert_number_inplace  # native 0x47677a
        convert_number_inplace(number, number)
        # 0x471c32-0x471c37: MOV EAX,[EBP+0xc] ; MOV ECX,[EBP+0x10] ;
        #                    MOV [EAX],ECX
        if isinstance(argument, list):
            argument[0] = number[0] if isinstance(number, list) else number
        else:
            raise TypeError('argument must be a mutable cell (list)')
        return
    # 0x471c0a-0x471c0f: PUSH [EBP+0x10] ; LEA EAX,[EBP-8] ; PUSH EAX ;
    #                    CALL 0x47674d
    local = [None, None]                         # local_c, local_8 cells
    from pansym.native.str_to_double import FUN_0047674d as load_number_value  # native 0x47674d
    load_number_value(number, local)
    # 0x471c14-0x471c21: MOV EAX,[EBP+0xc] ; MOV ECX,[EBP-8] ; MOV [EAX],ECX
    #                    ; MOV ECX,[EBP-4] ; MOV [EAX+4],ECX
    if isinstance(argument, bytearray):
        argument[0:4] = (local[0] & U32).to_bytes(4, 'little')
        argument[4:8] = (local[1] & U32).to_bytes(4, 'little')
    elif isinstance(argument, list):
        argument[0] = local
    else:
        raise TypeError('argument must be a bytearray or cell')
    return
