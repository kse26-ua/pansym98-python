"""crt_parse_cmdline — readable translation of Pansym98.exe code at
0x470226 (MSVCRT command-line parser, parse_cmdline-style).

Native address range: 0x470226 .. 0x4703da (exclusive end), 436 addresses,
71 basic blocks (Ghidra 12.2).
Native signature:  undefined FUN_00470226()  [unknown]; body signature:
                   void FUN_00470226(byte *param_1, undefined4 *param_2,
                                     byte *param_3, int *param_4,
                                     int *param_5)
Frame:             EBP frame; PUSH EBX/ESI/EDI saves
Globals touched:   reads the byte-class table at 0x26c8340 (+bVar1+1, bit
                   0x4 — MBCS lead-byte style classification; table bytes
                   UNRESOLVED, modelled as 0)
Calls:            -
Caller:           FUN_0047018d (0x47018d, clean crt_arg_init)

What it does (literal):
  argv[0] handling: if the command line starts with a double quote, the
  first arg runs to the closing quote (backslash-escaped characters
  counted via the class table); otherwise it runs to the first space/tab
  or NUL.  Then the argument vector loop: skip blanks; per argument
  handle backslash runs (halved inside/outside quotes, odd counts escape
  the quote), quote toggling with "" -> literal quote, blank termination
  only outside quotes; write each argument NUL-terminated into param_3
  and its pointer into the param_2 table.  Pass 1 (param_3 == NULL) only
  counts: *param_4 = argc, *param_5 = byte count.

Translation notes:
- param_1 is modelled as bytes with an integer cursor; param_3 as a
  bytearray (or None for the sizing pass); param_2 as a list (or None).
  *param_4 / *param_5 are modelled as the returned (argc, nbytes) pair.
- The byte-class table lookup ((table[bVar1 + 1] & 4) != 0) is the native
  MBCS lead-byte test; table bytes are UNRESOLVED and modelled as 0,
  which disables the two-byte character paths (identical observable
  behaviour for single-byte / ASCII input).
- `*puVar6 = param_3` stores the current out-buffer cursor as the argv
  pointer; modelled as appending the cursor integer to the table list.
- The pseudocode is complete for all 71 blocks and is followed line by
  line; the asm listing cross-checks (quote toggle, SHR EBX,0x1
  backslash halving, SETZ DL store at [EBP+0x18] == bVar2).


Moved from the flat ``port_sync/FUN_00470226.py`` to
``pansym/native/crt_parse_cmdline.py`` (deep-refactor step 29h,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_00470226.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations

U32 = 0xFFFFFFFF

# Byte-class table at 0x26c8340 (native read offset +bVar1+1, bit 0x4).
# UNRESOLVED: table bytes; modelled as 0 (no MBCS lead bytes).
BYTE_CLASS_TABLE = bytearray(0x101)        # @ 0x26c8340


def _is_lead_byte(b):
    """Native `*(byte *)(0x26c8340 + b + 1) & 4` test (MBCS lead-byte)."""
    return (BYTE_CLASS_TABLE[(b + 1) & 0xFF] & 4) != 0


def crt_parse_cmdline(param_1, param_3=None, param_2=None):
    """Mirror of 0x470226..0x4703d9.

    param_1: bytes — native byte * (command line).
    param_3: bytearray or None — native byte * out-buffer (None = sizing
             pass, native param_3 == NULL).
    param_2: list or None — native undefined4 * table (None = native
             param_2 == NULL).
    Returns: (out_bytes_or_None, argc, nbytes) — the native *param_2
             writes plus *param_4 / *param_5.
    """
    # 0x470226-0x470248: frame; ECX=[EBP+0x18] (param_5) ;
    #                    EAX=[EBP+0x14] (param_4) ; ESI=[EBP+0x10] (param_3)
    #                    EDI=[EBP+0xc] (param_2) ; AND [ECX],0 ;
    #                    MOV [EAX],1
    nbytes = 0                                # *param_5
    argc = 1                                  # *param_4
    out = param_3
    o = 0                                     # param_3 cursor
    tab = param_2
    t = 0                                     # param_2 / puVar6 cursor

    i = 0                                     # param_1 cursor
    # 0x47024a-0x470253: TEST EDI,EDI ; JZ skip ; MOV [EDI],ESI ; ADD EDI,4
    if tab is not None:
        tab.append(o)
        t += 1

    # 0x470258: CMP byte [EAX],0x22 ; JNZ else-path
    if param_1[i] == 0x22:
        # ---- quoted argv[0] (0x47025e loop) ----
        while True:
            # 0x47025e-0x470268: MOV DL,[EAX+1] ; INC EAX ; CMP DL,0x22 ;
            #                    JZ exit ; TEST DL,DL ; JZ exit
            cur = param_1[i + 1]
            cursor = i + 1
            if cur == 0x22 or cur == 0:
                break
            # 0x470270-0x470274: MOVZX EDX,DL ; TEST [EDX+0x26c8341],0x4 ;
            #                    JZ plain
            if _is_lead_byte(cur):
                # 0x470276-0x470280: INC [ECX] ; TEST ESI,ESI ; JZ plain2
                nbytes += 1
                if out is not None:
                    # 0x470282-0x470287: MOV DL,[EAX] ; MOV [ESI],DL ;
                    #                    INC ESI ; INC EAX ; INC [ECX]
                    out[o] = param_1[cursor]
                    o += 1
                    cursor = i + 2
            # 0x47028a-0x47028f: INC [ECX] ; param_1 = cursor ;
            #                    TEST ESI,ESI ; JZ loop-top
            nbytes += 1
            i = cursor
            if out is not None:
                # 0x470291-0x470298: MOV DL,[EAX] ; MOV [ESI],DL ; INC ESI
                out[o] = param_1[cursor]
                o += 1
        # 0x4702d0 region (exit): INC [ECX] ; TEST ESI,ESI ; JZ no-NUL
        nbytes += 1
        if out is not None:
            # 0x4702d4: AND byte [ESI],0 ; INC ESI
            out[o] = 0
            o += 1
        # 0x4702da-0x4702de: CMP byte [EAX],0x22 ; JNZ common
        if param_1[cursor] == 0x22:
            # 0x4702e0-0x4702e1: INC EAX ; JMP common
            cursor = i + 2
    else:
        # ---- unquoted argv[0] (0x470299 loop) ----
        while True:
            # 0x4702a4-0x4702a9: INC [ECX] ; TEST ESI,ESI ; JZ skip-copy
            nbytes += 1
            if out is not None:
                # 0x47029f region: MOV DL,[EAX] ; MOV [ESI],DL ; INC ESI
                out[o] = param_1[i]
                o += 1
            # 0x4702ab-0x4702ad: MOV DL,[EAX] ; MOVZX EBX,DL ...
            cur = param_1[i]
            cursor = i + 1
            # 0x4702b6-0x4702ba: TEST [EBX+0x26c8341],0x4 ; JZ checks
            if _is_lead_byte(cur):
                # 0x4702bf-0x4702c6: INC [ECX] ; TEST ESI,ESI ; JZ adv
                nbytes += 1
                if out is not None:
                    # 0x4702c8-0x4702cc: MOV BL,[EAX] ; MOV [ESI],BL ;
                    #                    INC ESI ; INC EAX
                    out[o] = param_1[cursor]
                    o += 1
                cursor = i + 2
            # 0x4702cf-0x4702d6: CMP DL,0x20 ; JZ sp/tab exit ;
            #                    TEST DL,DL ; JZ NUL exit ; CMP DL,9 ;
            #                    JNZ loop
            if cur == 0x20:
                break
            if cur == 0:
                # 0x4702d1: DEC EAX (cursor-1); JMP common
                cursor -= 1
                break
            if cur == 9:
                break
            i = cursor
        # while-exit for 0x20 / 9: terminate the copied arg
        if cur != 0:
            # 0x4702d4 region (TEST DL,DL ; JNZ 0x4702d4):
            # AND byte [ESI-1],0
            if out is not None:
                out[o - 1] = 0

    # ---- common argv loop (0x4702dc / 0x4702e0) ----
    # 0x4702dc: AND dword [EBP+0x18],0   (bVar2 = false)
    in_quotes = False                         # [EBP+0x18]
    # puVar6 = param_2
    store_ptr = tab is not None
    # 0x4702e9: outer while (*cursor != 0)
    while True:
        b = param_1[cursor] if cursor < len(param_1) else 0
        if b == 0:
            break
        # 0x4702eb-0x4702f8: skip 0x20 / 0x9 blanks
        while True:
            b = param_1[cursor] if cursor < len(param_1) else 0
            if b == 0x20 or b == 9:
                cursor += 1
            else:
                break
        # 0x4702fa: CMP byte [EAX],0 ; JZ final
        if (param_1[cursor] if cursor < len(param_1) else 0) == 0:
            break
        # 0x470300-0x470309: TEST EDI,EDI ; JZ skip ; MOV [EDI],ESI ;
        #                    ADD EDI,4 ; INC [EDX]  (store arg pointer)
        if store_ptr:
            tab.append(o)
            t += 1
        # 0x47030d-0x470312: MOV [EBP+0x8],1 (copy flag) ; XOR EBX,EBX
        argc += 1
        while True:
            copy_char = True                  # [EBP+0x8]
            backslash_count = 0               # EBX
            # 0x47031b-0x470322: count backslash run
            while (param_1[cursor] if cursor < len(param_1)
                   else 0) == 0x5C:
                cursor += 1
                backslash_count += 1
            # 0x470324-0x470327: CMP byte [EAX],0x22 ; JNZ emit-slashes
            if (param_1[cursor] if cursor < len(param_1) else 0) == 0x22:
                # 0x470329-0x47032b: TEST BL,0x1 ; JNZ halve-only
                if (backslash_count & 1) == 0:
                    # 0x47032d-0x470335: XOR EDI,EDI ; CMP [EBP+0x18],EDI ;
                    #                    JZ toggle ; CMP [EAX+1],0x22
                    if (not in_quotes) or (param_1[cursor + 1] != 0x22):
                        copy_char = False
                    else:
                        cursor += 1
                    # 0x470342-0x47034a: toggle [EBP+0x18] (in_quotes);
                    #                    MOV EDI,[EBP+0xc] (puVar6 reload)
                    in_quotes = not in_quotes
                    store_ptr = tab is not None
                backslash_count >>= 1
            # 0x47034d-0x47036a: emit backslash_count backslashes
            if backslash_count != 0:
                while True:
                    if out is not None:
                        out[o] = 0x5C
                        o += 1
                    nbytes += 1
                    backslash_count -= 1
                    if backslash_count == 0:
                        break
            # 0x47036c-0x47036f: MOV DL,[EAX] ; TEST DL,DL ; JZ arg-end
            cur = param_1[cursor] if cursor < len(param_1) else 0
            if cur == 0 or (not in_quotes and (cur == 0x20 or cur == 9)):
                break
            # 0x470376-0x470379: CMP [EBP+0x8],0 ; JZ advance
            if copy_char:
                if out is None:
                    # 0x4703a3-0x4703ac: sizing pass — count lead bytes
                    if _is_lead_byte(cur):
                        cursor += 1
                        nbytes += 1
                else:
                    # 0x470380-0x47038f: copy lead byte + next byte
                    if _is_lead_byte(cur):
                        out[o] = cur
                        o += 1
                        cursor += 1
                        nbytes += 1
                    out[o] = param_1[cursor]
                    o += 1
                nbytes += 1
            cursor += 1
        # 0x4703b4-0x4703bb: arg NUL-terminate
        if out is not None:
            out[o] = 0
            o += 1
        nbytes += 1
    # 0x4703c9-0x4703d0: TEST EDI,EDI ; JZ skip ; AND [EDI],0 ; INC [EAX]
    if store_ptr:
        tab.append(0)
    argc += 1
    return (bytes(out) if out is not None else None), argc, nbytes


# Backward-compat alias for importers using the raw module/name
# ('from FUN_00470226 import FUN_00470226').
FUN_00470226 = crt_parse_cmdline
