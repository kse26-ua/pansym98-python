"""locale_ctype_probe (FUN_0046e78e) — single-character ctype probe for the
active locale (Pansym98.exe).

Native address range: 0x46e78e .. 0x46e803 (exclusive end), 117 addresses,
10 basic blocks (Ghidra 12.2).
Native signature:  uint FUN_0046e78e(int param_1, uint param_2)
                   (Ghidra shows a spurious leading `undefined4`
                   thiscall param; the asm has exactly two stack args:
                   the character at [EBP+8] and the mask at [EBP+0xc])
Frame:            PUSH EBP; MOV EBP,ESP; PUSH ECX (the 2-byte buffer at
                  [EBP-4]); LEAVE; RET
Globals touched:  PTR_DAT_0048a424 (pointer cell at 0x48a424; PE image
                  value 0x48a42e -> the 512-byte lead/trail table, same
                  table as locale_toupper (FUN_0046e0b8))
Calls:            crt_get_string_type (FUN_00471f7a, 0x471f7a,
                  GetStringTypeW-style wrapper; clean)
Callers:          0x471b3f, 0x447d50, 0x4772c3, 0x475c2a, 0x4775f7,
                  0x45be80, 0x46fee2, locale_toupper (0x46e0b8), 0x475205

Translation notes:
- Single-character ctype probe: characters < 0x100 (after the +1
  unsigned wrap trick, i.e. param+1 <= 0x100) read the table word
  directly (PTR_DAT_0048a424[c*2] as a WORD); larger codes are widened
  to 1 or 2 bytes and mapped through crt_get_string_type(1, &buf, len,
  &out_word, 0, 0, 1), returning 0 when that call returns 0.  The
  result is ANDed with the caller's mask (param_3 in the pseudo).
- PSEUDOCODE BYTE ORDER (raw-byte verified at 0x46e7ac..0x46e7da): the
  CONCAT rendering of the 2-byte branch gives {lo,hi}, but the machine
  code writes byte0 = CL = (c >> 8) & 0xff, byte1 = AL = c & 0xff
  (i.e. {hi,lo}), matching locale_toupper (FUN_0046e0b8).  The
  branch POLARITY here is the conventional one: bit CLEAR -> single
  byte {lo} / len 1 (JZ 0x46e7d1); bit SET -> {hi,lo} / len 2
  (fall-through).  The disassembly is authoritative for the byte order.
- The out cell is the stack word at [EBP+0xa] (the pseudo's
  "(int)&param_2 + 2" artifact); the result reads it back with MOVZX.
- The table is the same 512-byte image as locale_toupper (FUN_0046e0b8);
  it is imported here to avoid a circular import and flagged as a
  shared copy.


Moved from the flat ``port_sync/FUN_0046e78e.py`` to
``pansym/native/locale_ctype_probe.py`` (deep-refactor step 29g,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_0046e78e.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations

_PTR_DAT_0048A424 = 0x48A424   # pointer cell; image value 0x48a42e
_PTR_TARGET = 0x48A42E

# Shared copy of the 512-byte lead/trail table at 0x48a42e (initial PE
# image bytes; see locale_toupper (FUN_0046e0b8)._MBCTYPE_IMG — runtime
# locale code may rewrite both copies).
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

_TABLES = {_PTR_TARGET: _MBCTYPE_IMG}


def _i32(x: int) -> int:
    x &= 0xFFFFFFFF
    return x - 0x100000000 if x & 0x80000000 else x


def _table_byte(idx: int) -> int:
    """Byte read through the PTR_DAT_0048a424 pointer cell."""
    tab = _TABLES.get(_PTR_TARGET, b"")
    return tab[idx] if 0 <= idx < len(tab) else 0


def locale_ctype_probe(param_1: int, param_2: int) -> int:
    """Mirror of 0x46e78e..0x46e802 (see docstring).

    param_1: the character (u32; callers pass a zero-extended byte);
    param_2: the ctype mask.  Returns table_word/mapped_word & mask.
    """
    # 0x46e7a1-0x46e7a9: LEA ECX,[EAX+1]; CMP ECX,0x100; JA -> wide path
    if ((param_1 + 1) & 0xFFFFFFFF) <= 0x100:
        # direct table word read (native MOVZX EAX, word [ECX+EAX*2])
        tab = _TABLES.get(_PTR_TARGET, b"")
        off = (param_1 & 0xFFFFFFFF) * 2
        if off + 1 < len(tab):
            word = tab[off] | (tab[off + 1] << 8)
        else:
            word = 0                              # UNRESOLVED wild read guard
        return word & (param_2 & 0xFFFFFFFF)
    from pansym.native.crt_get_string_type import crt_get_string_type   # native 0x471f7a (clean)
    # 0x46e7ac-0x46e7da: lead-byte test (raw-byte verified byte order)
    _ecx = (_i32(param_1) >> 8) & 0xFF
    _buf = bytearray(4)                           # the [EBP-4] slot reused
    if (_table_byte(_ecx * 2 + 1) & 0x80) == 0:
        # JZ 0x46e7d1: single byte {lo}, length 1
        _buf[1] = 0                               # AND byte [EBP-3],0
        _buf[0] = param_1 & 0xFF                  # MOV byte [EBP-4],AL
        uVar2 = 1                                 # PUSH 1 / POP EAX
    else:
        # fall-through: two bytes {hi, lo}, length 2
        _buf[2] = 0                               # AND byte [EBP-2],0
        _buf[0] = _ecx & 0xFF                     # MOV byte [EBP-4],CL
        _buf[1] = param_1 & 0xFF                  # MOV byte [EBP-3],AL
        uVar2 = 2                                 # PUSH 2 (stack arg)
    # 0x46e7da-0x46e7f5: crt_get_string_type(1, &buf, uVar2, &out, 0, 0, 1)
    out_word = [0]                                # native word at [EBP+0xa]
    iVar1 = crt_get_string_type(1, _buf, uVar2, out_word, 0, 0, 1)
    if iVar1 == 0:
        return 0
    # 0x46e7fa: MOVZX EAX, word [EBP+0xa]; AND EAX, [EBP+0xc]
    return (out_word[0] & 0xFFFF) & (param_2 & 0xFFFFFFFF)


FUN_0046e78e = locale_ctype_probe
