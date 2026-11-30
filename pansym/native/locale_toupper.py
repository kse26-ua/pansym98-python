"""locale_toupper (FUN_0046e0b8) — single-character uppercase mapper for the
active locale (Pansym98.exe).

Native address range: 0x46e0b8 .. 0x46e184 (exclusive end), 204 addresses,
20 basic blocks (Ghidra 12.2).
Native signature:  uint FUN_0046e0b8(uint param_1)   [cdecl]
Frame:            PUSH EBP; MOV EBP,ESP; PUSH ECX (local_8 @ [EBP-4]);
                  PUSH EBX; LEAVE; RET
Globals touched:  DAT_006078bc (0x6078bc, locale handle; image value 0 =
                  C locale), DAT_0048a630 (0x48a630, CP max-char flag;
                  image value 1), PTR_DAT_0048a424 (pointer cell at
                  0x48a424; PE image value 0x48a42e -> 512-byte lead/trail
                  table, bytes read verbatim from the PE image)
Calls:            FUN_0046e78e (0x46e78e), crt_lcmapstringA (FUN_0047087f,
                  0x47087f, LCMapStringW-style wrapper)
Callers:          0x44b8f0, 0x44ae80, 0x4466a0, 0x44a400

Translation notes:
- Single-character uppercase mapper (toupper for the active locale).
  C locale (DAT_006078bc == 0): ASCII fold only ('a'..'z' -> -0x20,
  signed compares).  Other locales: characters < 0x100 must have
  mbctype bit 0x02 set (table[c*2] & 2, or FUN_0046e78e(c, 2) when
  DAT_0048a630 > 1) to proceed; the char is then widened to 1 or 2
  bytes and mapped by crt_lcmapstringA(locale, 0x200, buf, len, out, 3, 0,
  1); result 0 -> identity, 1 -> byte, else word.
- PSEUDOCODE/DISASSEMBLY DISCREPANCY (resolved for the asm, verified
  against the raw PE bytes): the Ghidra pseudocode swaps the two
  branch bodies of the lead-byte test.  The machine code is
  `TEST byte [EDX+ECX*2+1],0x80; JZ 0x46e139`, and 0x46e139 is the
  {hi,lo}/len-2 block (PUSH 2 stays on the stack as the length
  argument, JMP lands after the PUSH EAX slot), while the fall-through
  clears byte 1 and pushes length 1.  Translation follows the
  disassembly.
- Callers (FUN_004466a0 and siblings, other streams) invoke this with
  a single argument and no `mem`; the globals are therefore
  module-level cells and the 512-byte table a module-level bytearray
  (initial PE image bytes; runtime locale code may rewrite it).
  UNRESOLVED: table bytes after any runtime locale initialization.
- The 2-byte source buffer is the incoming param_1 stack slot
  ([EBP+8..0xa]); modelled as a bytearray local.  The out cell is the
  FUN_004609c0 one-element-list bridge.


Moved from the flat ``port_sync/FUN_0046e0b8.py`` to
``pansym/native/locale_toupper.py`` (deep-refactor step 29g,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_0046e0b8.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations

_DAT_006078BC = 0          # 0x6078bc, PE image value (0 = C locale)
_DAT_0048A630 = 1          # 0x48a630, PE image value
_PTR_DAT_0048A424 = 0x48A424   # pointer cell; image value 0x48a42e
_PTR_TARGET = 0x48A42E     # PE image value of the pointer cell

# 512-byte lead/trail table at 0x48a42e (initial PE image bytes; 2 bytes
# per character code, 256 entries).
_MBCTYPE_IMG = bytes.fromhex(
    "2000200020002000200020002000200020002800280028002800280020002000"
    "2000200020002000200020002000200020002000200020002000200020002000"
    "4800100010001000100010001000100010001000100010001000100010001000"
    "8400840084008400840084008400840084008400100010001000100010001000"
    "1000810081008100810081008100010001000100010001000100010001000100"
    "0100010001000100010001000100010001000100010010001000100010001000"
    "1000820082008200820082008200020002000200020002000200020002000200"
    "0200020002000200020002000200020002000200020010001000100010002000"
    "0000000000000000000000000000000000000000000000000000000000000000"
    "0000000000000000000000000000000000000000000000000000000000000000"
    "0000000000000000000000000000000000000000000000000000000000000000"
    "0000000000000000000000000000000000000000000000000000000000000000"
    "0000000000000000000000000000000000000000000000000000000000000000"
    "0000000000000000000000000000000000000000000000000000000000000000"
    "0000000000000000000000000000000000000000000000000000000000000000"
    "0000000000000000000000000000000000000000000000000000000000000000"
)

# Runtime table store: native target address -> bytes (integration may
# replace or extend after locale initialization).
_TABLES = {_PTR_TARGET: _MBCTYPE_IMG}


def _i32(x: int) -> int:
    """Wrap to signed 32-bit, modelling x86 32-bit register arithmetic."""
    x &= 0xFFFFFFFF
    return x - 0x100000000 if x & 0x80000000 else x


def _table_byte(idx: int) -> int:
    """Byte read through the PTR_DAT_0048a424 pointer cell.

    idx is the native table offset (code * 2 [+ 1]).  UNRESOLVED: when
    the pointer cell is repointed at runtime, _TABLES must be updated
    by the integration layer; unknown targets read as 0.
    """
    tab = _TABLES.get(_PTR_TARGET, b"")
    return tab[idx] if 0 <= idx < len(tab) else 0


def locale_toupper(param_1: int) -> int:
    """Mirror of 0x46e0b8..0x46e183 (see docstring).

    param_1: the character (u32; callers sign-extend a byte).  Returns
    the upper-cased character (u32).
    """
    from pansym.native.locale_ctype_probe import FUN_0046e78e    # native 0x46e78e (other slice)
    from pansym.native.crt_lcmapstringA import crt_lcmapstringA   # native 0x47087f (clean)

    uVar1 = param_1 & 0xFFFFFFFF
    # 0x46e0bb-0x46e0c2: CMP DAT_006078bc,0; JZ -> C-locale ASCII fold
    if _DAT_006078BC == 0:
        # 0x46e0c4-0x46e0d9: signed 'a'..'z' test; SUB 0x20 inside
        if _i32(param_1) < 0x61:
            return param_1 & 0xFFFFFFFF      # JMP 0x46e181 (LEAVE; RET)
        if _i32(param_1) > 0x7A:
            return param_1 & 0xFFFFFFFF      # JMP 0x46e181
        return (param_1 - 0x20) & 0xFFFFFFFF
    # 0x46e0e3-0x46e0e9: CMP EBX(param_1),0x100; JGE -> skip bit-2 test
    if _i32(param_1) < 0x100:
        # 0x46e0eb-0x46e0f2: CMP DAT_0048a630,1; JLE -> direct table read
        if _i32(_DAT_0048A630) <= 1:
            # 0x46e103-0x46e10c: AL = byte [PTR_DAT_0048a424 + EBX*2]; & 2
            uVar2 = (_table_byte((param_1 & 0xFFFFFFFF) * 2) & 0xFF) & 2
        else:
            # 0x46e0f4-0x46e101: uVar2 = FUN_0046e78e(param_1, 2)
            uVar2 = FUN_0046e78e(param_1, 2) & 0xFFFFFFFF
        # 0x46e10e-0x46e112: TEST EAX,EAX; JZ -> return identity
        if uVar2 == 0:
            return param_1 & 0xFFFFFFFF      # JMP 0x46e181
    # 0x46e116-0x46e137: TEST byte [EDX + ECX*2 + 1],0x80
    #   (EDX = [0x48a424] table base, ECX = ((int)param_1 >> 8) & 0xff)
    _ecx = (_i32(param_1) >> 8) & 0xFF
    _buf = bytearray(4)                      # the [EBP+8] param slot reused
    if (_table_byte(_ecx * 2 + 1) & 0x80) == 0:
        # 0x46e139-0x46e13d (JZ taken): two bytes {hi, lo}, length 2
        _buf[0] = _ecx & 0xFF                # MOV byte [EBP+8],AL (hi)
        _buf[1] = param_1 & 0xFF             # MOV byte [EBP+9],BL (lo)
        uVar4 = 2                            # PUSH 2 (stack arg, JMP 0x46e142)
    else:
        # fall-through: one byte {lo}, length 1 (byte 1 cleared)
        _buf[1] = 0                          # AND byte [EBP+9],0
        _buf[0] = param_1 & 0xFF             # MOV byte [EBP+8],BL
        uVar4 = 1                            # PUSH 1 / POP EAX
    # 0x46e142-0x46e165: crt_lcmapstringA(DAT_006078bc, 0x200, &buf, uVar4,
    #                                    &local_8, 3, 0, 1); ADD ESP,0x20
    local_8 = [0]                            # native [EBP-4] out cell
    iVar3 = crt_lcmapstringA(_DAT_006078BC, 0x200, _buf, uVar4, local_8, 3, 0, 1)
    # 0x46e167-0x46e17f: TEST EAX,EAX; JZ -> identity; CMP 1; word/byte
    if iVar3 == 0:
        return uVar1
    if iVar3 == 1:
        return local_8[0] & 0xFF             # MOVZX EAX, byte [EBP-4]
    return local_8[0] & 0xFFFF               # word at [EBP-4]


FUN_0046e0b8 = locale_toupper
