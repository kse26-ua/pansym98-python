"""strcmpi (__strcmpi) — CRT case-insensitive strcmp (Pansym98.exe @ 0x46ec90).

Native range: 0x46ec90 .. 0x46ed1c (exclusive end) — 140 addresses,
15 basic blocks (Ghidra 12.2).
Native signature: int __cdecl __strcmpi(char *_Str1, char *_Str2).
Frame: PUSH EBP; PUSH EDI/ESI/EBX; LEAVE; RET.
Globals touched: 0x6078bc (crt_locale_handle; image value 0 = C locale).
Calls: 0x46fee2 (MBCS case-fold helper; other slice).
Callers: 0x45cf00, 0x45dc00, 0x44bc10, 0x460490.

Literal behaviour:
- Case-insensitive strcmp.  C locale (crt_locale_handle == 0): the
  AL/AH register loop with the native fold idiom (SUB 0x41; CMP 0x1a;
  SBB CL,CL; AND CL,0x20; ADD; ADD 0x41) returning -1/0/+1 via the
  SBB/SBB encoding.  Other locales: both bytes folded through the
  MBCS case-fold helper — the first call passes two visible args
  (cVar1, iVar7) per the pseudo, the second call consumes ONE
  LEFTOVER STACK DWORD (the earlier PUSH EAX; the callee convention is
  the fold helper's owner's, marked UNRESOLVED cross-module).
- The C-locale equal-exit fires one iteration after both NUL bytes
  were seen equal (the previous AL == 0 test at the loop top).
- Strings are native addresses inside the caller's `mem`; `mem` is an
  optional trailing argument (address-only callers from other streams
  get the UNRESOLVED guard).


Moved from the flat ``port_sync/__strcmpi.py`` to
``pansym/native/strcmpi.py`` (deep-refactor step 23b,
docs/refactor/ARCHITECTURE.md); the flat module ``__strcmpi.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations

# 0x6078bc — CRT locale handle (image value 0 = C locale).
crt_locale_handle: int = 0


def _fold(c: int) -> int:
    """The native AL fold idiom: 'a'..'z' -> 'A'..'Z' (byte-exact)."""
    t = (c - 0x41) & 0xFF
    if t < 0x1A:
        t = (t + 0x20) & 0xFF
    return (t + 0x41) & 0xFF


def __strcmpi(_Str1: int, _Str2: int, mem: bytearray | None = None) -> int:
    """Mirror of 0x46ec90..0x46ed1b (see docstring)."""
    if mem is None:
        raise ValueError("UNRESOLVED: __strcmpi needs `mem` to read the "
                         "strings at 0x%x / 0x%x" % (_Str1, _Str2))
    a = _Str1 & 0xFFFFFFFF
    b = _Str2 & 0xFFFFFFFF
    if crt_locale_handle == 0:
        # 0x46ecab-0x46ece0: the C-locale AL/AH loop
        bVar5 = 0xFF
        while True:
            cVar6 = 0
            if bVar5 == 0:
                break                        # LAB_0046ecde (equal)
            bVar5 = mem[b]
            b = (b + 1) & 0xFFFFFFFF
            bVar4 = mem[a]
            a = (a + 1) & 0xFFFFFFFF
            if bVar4 == bVar5:
                continue
            bVar3 = _fold(bVar5)             # folded _Str2 char
            bVar5 = _fold(bVar4)             # folded _Str1 char
            if bVar5 == bVar3:
                continue
            # native: SBB AL,AL; SBB AL,0xff; MOVSX -> -1 / +1
            cVar6 = (1 if bVar5 < bVar3 else 0) * -2 + 1
            break
        return cVar6
    else:
        from pansym.native.crt_tolower import FUN_0046fee2 as mbcs_case_fold  # 0x46fee2
        # 0x46ece3-0x46ed17: the locale-aware fold loop
        iVar7 = 0xFF
        while True:
            if iVar7 & 0xFF == 0:
                return iVar7
            cVar6 = mem[b]
            b = (b + 1) & 0xFFFFFFFF
            iVar7 = ((iVar7 & 0xFFFFFF00) | cVar6) & 0xFFFFFFFF
            cVar1 = mem[a]
            a = (a + 1) & 0xFFFFFFFF
            if cVar6 == cVar1:
                continue
            # native: PUSH EAX; PUSH EBX; CALL (cdecl: the callee reads
            # ONE arg = EBX = cVar1; the EAX dword stays as leftover)
            bVar5 = mbcs_case_fold(cVar1, mem)
            # second call: the leftover EAX dword becomes the arg
            iVar7 = mbcs_case_fold(iVar7, mem)
            if bVar5 == (iVar7 & 0xFF):
                continue
            uVar2 = 1 if bVar5 < (iVar7 & 0xFF) else 0
            iVar7 = (1 - uVar2) - (1 if uVar2 != 0 else 0)
            return iVar7 & 0xFFFFFFFF
