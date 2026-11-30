"""strrchr (_strrchr) — CRT strrchr (Pansym98.exe @ 0x477d60).

Native range: 0x477d60 .. 0x477d87 (exclusive end) — 39 addresses,
4 basic blocks (Ghidra 12.2).
Native signature: char *__cdecl _strrchr(char *_Str, int _Ch)
                  [__cdecl: plain RET, caller cleans]
Frame: PUSH EBP; MOV EBP,ESP; PUSH EDI ... POP EDI; LEAVE; RET
Globals touched: -
Calls: -
Callers: - (library function; no in-image callers)

Literal behaviour: CRT _strrchr — find the LAST occurrence of (char)_Ch
in the NUL-terminated string _Str.  First loop scans forward for the NUL
(REPNE SCASB with AL=0, ECX=-1, DF=0), giving the string length; second
loop scans backward from the NUL with DF=1 (REPNE SCASB with
AL=(char)_Ch).  Returns a pointer to the match, or 0 (NULL) if none.

Translation notes:
- The string is modelled as a Python bytearray; native pointers are
  modelled as integer byte offsets into it.  The return value is the
  integer offset of the match, or None for the native NULL pointer.
- The backward scan quirk is kept verbatim: if no match is found the
  native code still compares the byte at offset 0 after the loop
  (INC EDI before CMP), so a match is reported iff _Str[0] == (char)_Ch
  in that case — which is exactly the literal semantics of both artifacts.
- (char)_Ch is the low byte of _Ch (MOV AL,byte [EBP+0xc]).
- Pseudocode `do { ... } while (...)` loops are rendered as Python
  ``while True`` with the condition at the bottom, preserving the
  break-on-count semantics of REPNE SCASB (remaining == 0 exit).


Moved from the flat ``port_sync/_strrchr.py`` to
``pansym/native/strrchr.py`` (deep-refactor step 23b,
docs/refactor/ARCHITECTURE.md); the flat module ``_strrchr.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations

from typing import Optional, Sequence


def _strrchr(_Str: Sequence[int], _Ch: int) -> Optional[int]:
    """Mirror of 0x477d60..0x477d86 (see docstring).

    _Str:  bytes-like — native ``char *_Str``.
    _Ch:   int — native ``int _Ch``; only the low byte is used.
    Returns: int — byte offset of the last match, or None (native NULL).
    """
    ch = _Ch & 0xFF                 # AL = byte [EBP+0xc]  ((char)_Ch)

    # 0x477d67-0x477d6a: MOV EDI,[EBP+8] (_Str); XOR EAX,EAX (AL=0);
    #                   OR ECX,0xffffffff (remaining = -1)
    off = 0                         # EDI cursor (byte offset into _Str)
    remaining = -1                  # ECX

    # 0x477d6b: SCASB.REPNE ES:EDI  — forward scan for NUL.
    # Pseudocode: do { pcVar4 = _Str; if (remaining == 0) break;
    #                  remaining = remaining + -1; pcVar4 = _Str + 1;
    #                  cVar1 = *_Str; _Str = pcVar4; } while (cVar1 != 0);
    while True:
        cursor = off                # pcVar4 = _Str
        if remaining == 0:
            break
        remaining = remaining - 1
        cursor = off + 1
        cVar1 = _Str[off]
        off = cursor
        if cVar1 == 0:
            break

    # 0x477d6f-0x477d71: INC ECX; NEG ECX (remaining = -(remaining + 1));
    #                   DEC EDI (cursor = NUL position)
    remaining = -(remaining + 1)
    cursor = cursor - 1

    # 0x477d72-0x477d74: MOV AL,byte [EBP+0xc]; STD (DF=1, backward)
    # 0x477d75: SCASB.REPNE ES:EDI
    # Pseudocode: do { pcVar3 = cursor; if (remaining == 0) break;
    #                  remaining = remaining + -1; pcVar3 = cursor + -1;
    #                  cVar1 = *cursor; cursor = pcVar3; }
    #              while ((char)_Ch != cVar1);
    while True:
        prev_cursor = cursor
        if remaining == 0:
            break
        remaining = remaining - 1
        prev_cursor = cursor - 1
        cVar1 = _Str[cursor]
        cursor = prev_cursor
        if ch != cVar1:
            continue
        break

    # 0x477d77-0x477d78: CLD-partner: INC EDI (prev_cursor = prev_cursor + 1)
    # 0x477d79-0x477d7e: CMP byte [EDI],AL; JZ 0x477d81
    #                   XOR EAX,EAX; JMP 0x477d83   (NULL)
    # 0x477d81: MOV EAX,EDI   (match)
    prev_cursor = prev_cursor + 1
    if _Str[prev_cursor] != ch:
        return None                 # native (char *)0x0
    return prev_cursor
