"""crt_ultoa_core — readable translation of Pansym98.exe code at
0x46fcb3.

Native address range: 0x46fcb3 .. 0x46fd0f (exclusive end), 92 addresses,
11 basic blocks (Ghidra 12.2).
Native signature:  undefined FUN_0046fcb3()  [unknown]; Ghidra body
                   signature:
                   void FUN_0046fcb3(uint param_1,char *param_2,uint param_3,
                                     int param_4)
                   (unsigned integer-to-ASCII helper, ultoa-style)
Frame:             EBP frame; PUSH EBX/ESI/EDI saves
Globals touched:   none
Calls:            -
Callers:          0x46fd0f (crt_itoa_forwarder)

What it does (literal):
  If param_4 != 0: writes '-' at param_2, advances, and negates param_1.
  Then generates digits of the (now unsigned) value in base param_3,
  least-significant first, with digit chars '0'-'9' (uVar3 < 10) or
  'W'+uVar3 = 'a'-style (ADD BL,0x57) for larger remainders; writes the
  NUL terminator; then reverses the digit run in place
  (swap *pcVar2 / *param_2 moving inward while param_2 < pcVar2).

Translation notes:
- param_2 is modelled as a mutable bytearray with an integer cursor
  (same convention as _memset/_strncpy).
- The DIV instructions are 32-bit unsigned (XOR EDX,EDX ; DIV); Python's
  // and % on the u32-wrapped value match.
- pcVar1/pcVar2/EDI track the end of the generated run; the reversal
  bounds use native pointer compare (JC = unsigned below) modelled on
  cursor indices.


Moved from the flat ``port_sync/FUN_0046fcb3.py`` to
``pansym/native/crt_ultoa_core.py`` (deep-refactor step 29g,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_0046fcb3.py``
is now a module-alias transition shim resolving to this
module object."""

U32 = 0xFFFFFFFF


def crt_ultoa_core(param_1: int, param_2: bytearray, param_3: int,
                   param_4: int) -> None:
    """Mirror of 0x46fcb3..0x46fd0e.

    param_1: int (u32) — value to convert.
    param_2: bytearray — output buffer (native char *).
    param_3: int (u32) — radix (native uint).
    param_4: int — nonzero -> leading '-' and negate.
    """
    param_1 &= U32
    param_3 &= U32
    off = 0

    # 0x46fcb3-0x46fcbc: PUSH EBP ; MOV EBP,ESP ;
    #                    CMP dword [EBP+0x14] (param_4),0 ; MOV ECX,[EBP+0xc]
    #                    (param_2) ; PUSH EBX ; PUSH ESI ; PUSH EDI ;
    #                    JZ 0x46fccd
    run_end = off
    if param_4 != 0:
        # 0x46fcbf-0x46fcc7: MOV ESI,[EBP+0x8] (param_1) ; MOV byte [ECX],0x2d
        #                    ; INC ECX ; NEG ESI ; JMP 0x46fcd0
        param_2[off] = 0x2D                    # '-'
        off += 1
        param_1 = (-param_1) & U32
        run_end = off

    # 0x46fccd-0x46fcd0 (JZ target): MOV ESI,[EBP+0x8] / MOV EDI,ECX entry
    run_start = off                          # start of digit run
    esi = param_1
    while True:
        # 0x46fcd0-0x46fcda: MOV EAX,ESI ; XOR EDX,EDX ; DIV [EBP+0x10]
        #                    (param_3) ; MOV EAX,ESI ; MOV EBX,EDX ;
        #                    XOR EDX,EDX ; DIV [EBP+0x10]
        digit = esi % param_3                # first DIV remainder
        esi = (esi // param_3) & U32         # second DIV quotient
        # 0x46fcdc-0x46fce3: CMP EBX,0x9 ; MOV ESI,EAX ; JBE 0x46fcee
        c = digit
        if digit < 10:
            # 0x46fcee-0x46fcef: ADD BL,0x30
            c = c + 0x30
        else:
            # 0x46fce9-0x46fcea: ADD BL,0x57 ; JMP 0x46fcf1
            c = c + 0x57
        # 0x46fcf1-0x46fcf7: MOV byte [ECX],BL ; INC ECX ; TEST ESI,ESI ;
        #                    JA 0x46fcd2
        param_2[off] = c & 0xFF
        off += 1
        run_end = off
        if esi == 0:
            break
    # 0x46fcf9-0x46fcfa: AND byte [ECX],0x0  (NUL terminate)
    param_2[off] = 0
    # 0x46fcfc-0x46fd03: DEC ECX ; MOV DL,[EDI] ; MOV AL,[ECX] ;
    #                    MOV [ECX],DL ; MOV [EDI],AL ; DEC ECX ; INC EDI
    hi = run_end - 1                         # DEC ECX — last digit
    lo = run_start                           # INC EDI — first digit
    while True:
        c = param_2[lo]
        tmp = param_2[hi]
        param_2[hi] = c
        param_2[lo] = tmp
        hi -= 1
        lo += 1
        # 0x46fd06-0x46fd07: CMP EDI,ECX ; JC 0x46fcfc
        if not (lo < hi):
            break
    # 0x46fd09-0x46fd0e: POP EDI ; POP ESI ; POP EBX ; POP EBP ; RET
    return
