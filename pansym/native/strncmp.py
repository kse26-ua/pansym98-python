"""strncmp (_strncmp) — CRT strncmp (Pansym98.exe @ 0x46fff0).

Native range: 0x46fff0 .. 0x470028 (exclusive end) — 56 addresses,
6 basic blocks (Ghidra 12.2).
Native signature: int __cdecl _strncmp(char *_Str1, char *_Str2,
                                      size_t _MaxCount)
Frame: EBP frame; PUSH EDI/ESI/EBX saves
Globals touched: none
Calls: -
Callers: 0x45c4d0

Literal behaviour: VS CRT strncmp.  JECXZ 0x470021: _MaxCount == 0 ->
return 0.
  Phase 1 (0x46fffb region): XOR EAX,EAX ; SCASB.REPNE with EDI=_Str1,
  ECX=_MaxCount scans for the NUL — len_capped = NEG ECX + EBX is the
  length of _Str1 capped at _MaxCount.
  Phase 2: EDI=_Str1, ESI=_Str2 ; CMPSB.REPE compares up to len_capped
  bytes (ECX = len_capped), stopping at the first mismatch.
  Phase 3 (0x470011 region): AL = [ESI-1] (last _Str2 byte) ;
  XOR ECX,ECX ; CMP AL,[EDI-1] ;
    JA  0x47001f -> NOT ECX ; MOV EAX,ECX        (Str2 > Str1 -> -1)
    JZ  0x470021 -> MOV EAX,ECX  (ECX==0)         (equal -> 0)
    fallthrough: DEC ECX ; DEC ECX ; NOT ECX ; MOV EAX,ECX
                                                  (Str2 < Str1 -> 1)
  (Jump targets resolved from the listing's instruction order and the
  pseudocode's uVar5 = ~uVar5 mapping.)

Translation notes:
- _Str1/_Str2 are modelled as readable bytes-like objects with integer
  cursors; the native return of 0 / 1 / -1 is modelled as the signed int.
- Phase-1 reads and phase-2 compares use zero-padding past the buffer
  end (UNRESOLVED model limitation, shared convention).
- Edge: when len_capped == 0 (empty _Str1), CMPSB compares nothing and
  the phase-3 reads touch the byte BEFORE each buffer ([ESI-1]/[EDI-1]).
  The native read is page-safe but content is caller-memory garbage;
  modelled as 0 — UNRESOLVED.


Moved from the flat ``port_sync/_strncmp.py`` to
``pansym/native/strncmp.py`` (deep-refactor step 23b,
docs/refactor/ARCHITECTURE.md); the flat module ``_strncmp.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations

from typing import Sequence


def _u32(x: int) -> int:
    """Wrap to unsigned 32-bit, modelling x86 32-bit register arithmetic."""
    return x & 0xFFFFFFFF


def _byte_at(buf: Sequence[int], off: int) -> int:
    """Byte load; bytes outside the buffer model as 0 (see module notes).

    UNRESOLVED model limitation: offsets outside `buf` (including the
    [ESI-1]/[EDI-1] pre-buffer reads) read as 0.
    """
    if 0 <= off < len(buf):
        return buf[off]
    return 0


def _strncmp(_Str1: Sequence[int], _Str2: Sequence[int],
             _MaxCount: int) -> int:
    """Mirror of 0x46fff0..0x470027 (see docstring).

    _Str1/_Str2: bytes-like — native char *.
    _MaxCount: int (u32) — native size_t.
    Returns: 0 (equal / _MaxCount == 0), 1 (_Str1 > _Str2), or
             -1 (_Str1 < _Str2) per the native uVar5 encoding.
    """
    _MaxCount = _u32(_MaxCount)

    # 0x46fff0-0x46fff8: PUSH EBP ; MOV EBP,ESP ; PUSH EDI ; PUSH ESI ;
    #                    PUSH EBX ; MOV ECX,[EBP+0x10] (_MaxCount)
    # 0x46fffa: JECXZ 0x470021
    if _MaxCount == 0:
        return 0

    # ---- phase 1: SCASB.REPNE strlen(_Str1) capped at _MaxCount ----
    # 0x46fffc-0x470003: MOV EBX,ECX ; MOV EDI,[EBP+0x8] (_Str1) ;
    #                    MOV ESI,EDI ; XOR EAX,EAX ; SCASB.REPNE ES:EDI
    ebx = _MaxCount
    str1_off = 0                             # EDI cursor
    eax = 0                                  # AL = 0 (NUL scan target)
    ecx = ebx
    while True:
        # SCASB.REPNE: compare AL with [EDI], stop on match or ECX==0
        if ecx == 0:
            break
        if _byte_at(_Str1, str1_off) == eax:
            str1_off += 1                    # SCASB always advances once
            ecx = _u32(ecx - 1)
            break
        str1_off += 1
        ecx = _u32(ecx - 1)
    # 0x470005-0x470008: NEG ECX ; ADD ECX,EBX  (len_capped = scanned len)
    len_capped = _u32(ecx * -1 + ebx)
    # 0x470009-0x47000c: MOV EDI,ESI ; MOV ESI,[EBP+0xc] (_Str2)
    str1_off = 0                             # _Str1 cursor reset
    str2_off = 0                             # _Str2 cursor

    # ---- phase 2: CMPSB.REPE compare loop (ECX = len_capped) ----
    # Pseudocode: do { pcVar6 = _Str2 ; pcVar7 = _Str1 ; if (len_capped
    # == 0) break ; len_capped-- ; ... } while (cVar1 == cVar2)
    ecx = len_capped
    while True:
        str2_cur = str2_off
        str1_cur = str1_off
        if ecx == 0:
            break
        ecx = _u32(ecx - 1)
        str1_byte = _byte_at(_Str1, str1_off)   # *_Str1 (CMPSB left)
        str2_byte = _byte_at(_Str2, str2_off)   # *_Str2 (CMPSB right)
        str2_off += 1
        str1_off += 1
        if str2_byte != str1_byte:
            break

    # ---- phase 3: classify the last compared byte pair (0x470011) ----
    # 0x470011-0x470017: MOV AL,[ESI-1] ; XOR ECX,ECX ; CMP AL,[EDI-1]
    al = _byte_at(_Str2, str2_off - 1)
    ecx = 0
    str1_prev = _byte_at(_Str1, str1_off - 1)
    # 0x47001b: JA 0x47001f  (Str2 byte > Str1 byte, unsigned)
    if al > str1_prev:
        # 0x47001f-0x470022: NOT ECX ; MOV EAX,ECX  -> ~0 = -1
        uVar5 = _u32(~ecx)
    elif al == str1_prev:
        # 0x47001d: JZ 0x470021 -> MOV EAX,ECX (ECX == 0)
        uVar5 = 0
    else:
        # fallthrough: DEC ECX ; DEC ECX ; NOT ECX ; MOV EAX,ECX -> 1
        ecx = _u32(ecx - 1)
        ecx = _u32(ecx - 1)
        ecx = _u32(~ecx)
        uVar5 = ecx
    # 0x470024-0x470027: POP EBX ; POP ESI ; POP EDI ; LEAVE ; RET
    return uVar5 if uVar5 < 0x80000000 else uVar5 - 0x100000000
