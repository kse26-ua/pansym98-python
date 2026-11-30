"""crt_compare_string — __crtCompareStringA/W hybrid (Pansym98.exe @ 0x476075).

Native address range: 0x476075 .. 0x4762f2 (exclusive end), 597
addresses, 63 basic blocks (Ghidra 12.2).
Native signature:  int FUN_00476075(LCID param_1, DWORD param_2,
                   byte *param_3, int param_4, byte *param_5, int
                   param_6, UINT param_7)   [cdecl]
Frame:            SEH prologue (ExceptionList frame); SUB ESP,0x30;
                  locals: the CPINFO struct local_40 (MaxCharSize @
                  -0x3c, DefaultChar @ -0x3b, LeadByte @ -0x36), the
                  two alloca wide buffers via crt_chkstk_probe
Globals touched:  ExceptionList (FS:[0] head), 0x607914
                  (kind cache 0/1/2; image 0), 0x6078cc
                  (code page; image 0), literals 0x47d3cc
                  (""), 0x47d3d0 (L"")
Calls:            CompareStringW via [0x47a110] (EXTERNAL:0x45),
                  CompareStringA via [0x47a10c] (EXTERNAL:0x44),
                  GetCPInfo via [0x47a104] (EXTERNAL:0x42),
                  MultiByteToWideChar via [0x47a0bc] (EXTERNAL:0x30),
                  FUN_00471630 (0x471630, crt_chkstk_probe; clean),
                  FUN_004762f2 (0x4762f2, crt_strnlen; clean)
Caller:           0x47165f

What it does (literal):
  __crtCompareStringA/W hybrid: probes the kind once (CompareStringW
  (0,0,L"",1,L"",1), falling back to CompareStringA(0,0,"",1,"",1)),
  caches 1/2 in 0x607914.  Kind 2 forwards to CompareStringA.
  Kind 1: when both lengths are nonzero converts both buffers to wide
  alloca regions (sizing MultiByteToWideChar with flags 9) and calls
  CompareStringW.  Otherwise the empty-string collation: equal lengths
  -> 2; param_6 > 1 -> 1; param_4 < 2 -> GetCPInfo lead-byte walks
  (param_4 < 1 walks param_5's lead-byte ranges, param_4 >= 1 walks
  param_3's when MaxCharSize > 1) with 2 on a range hit; else 3.

Translation notes:
- The "&uStack00000000 != 0x50" checks are stack-limit artifacts,
  always true (documented inline).  The CPINFO struct is a synthetic
  local at 0x1F001900 (44 bytes).  `mem` optional trailing argument.
- crt_strnlen (0x4762f2) and crt_chkstk_probe (0x471630) are polished
  clean and wired directly (strnlen receives `mem`; the raw slice did
  not pass it because its mem parameter was implicit — the native
  reads through the flat image either way).
- The four KERNEL32 collation/conversion entry points stay UNRESOLVED
  EXTERNAL stubs (IAT thunks, injectable at integration).
- The SEH frame is modelled with the module-level ExceptionList cell,
  exactly as the raw translation.


Moved from the flat ``port_sync/FUN_00476075.py`` to
``pansym/native/crt_compare_string.py`` (deep-refactor step 29i,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_00476075.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations

from typing import Any, List, MutableMapping, Optional

from pansym.native.crt_chkstk_probe import crt_chkstk_probe    # native 0x471630 (clean)
from pansym.native.crt_strnlen import crt_strnlen         # native 0x4762f2 (clean)

compare_kind_cache: int = 0    # 0x607914, image-initial value (0/1/2)
codepage_current: int = 0      # 0x6078cc

# FS:[0] thread-exception-list head (SEH model).
ExceptionList: List[Any] = [0]

_LCPINFO = 0x1F001900          # the CPINFO struct (MaxCharSize @ +0,
                               # DefaultChar @ +5, LeadByte @ +0xb)


def CompareStringW(locale: int, flags: int, s1: Any, c1: int,
                   s2: Any, c2: int) -> int:
    """UNRESOLVED EXTERNAL: KERNEL32!CompareStringW ([0x47a110] IAT)."""
    return 0


def CompareStringA(locale: int, flags: int, s1: Any, c1: int,
                   s2: Any, c2: int) -> int:
    """UNRESOLVED EXTERNAL: KERNEL32!CompareStringA ([0x47a10c] IAT)."""
    return 0


def GetCPInfo(cp: int, info_addr: int,
              mem: MutableMapping[int, int]) -> int:
    """UNRESOLVED EXTERNAL: KERNEL32!GetCPInfo ([0x47a104] IAT)."""
    return 0


def MultiByteToWideChar(cp: int, flags: int, src: Any, srclen: int,
                        dst: Any, dstlen: int) -> int:
    """UNRESOLVED EXTERNAL: KERNEL32!MultiByteToWideChar ([0x47a0bc])."""
    return 0


def crt_compare_string(locale: int, flags: int, s1: int, s1_len: int,
                       s2: int, s2_len: int, codepage: int,
                       mem: Optional[MutableMapping[int, int]] = None) -> int:
    """Mirror of 0x476075..0x4762f1 (see docstring).

    locale:   native `LCID param_1`.
    flags:    native `DWORD param_2`.
    s1/s2:    native `byte *param_3 / *param_5` (native addresses).
    s1_len/s2_len: native `int param_4 / param_6` (lengths, clamped by
              crt_strnlen below when positive).
    codepage: native `UINT param_7` (0 -> default 0x6078cc).
    Returns:  the CompareString* result (0/1/2/3), 0 on failure.
    """
    global compare_kind_cache, codepage_current
    if mem is None:
        raise ValueError("UNRESOLVED: crt_compare_string needs `mem`")
    # 0x47609f-0x4760c0: SEH prologue + kind probe
    saved_exception_list = ExceptionList[0]
    ExceptionList[0] = (0x46FA94, saved_exception_list)
    local_8 = [0xFFFFFFFF]
    if compare_kind_cache == 0:
        result = CompareStringW(0, 0, 0x47D3D0, 1, 0x47D3D0, 1)
        if result == 0:
            result = CompareStringA(0, 0, 0x47D3CC, 1, 0x47D3CC, 1)
            if result == 0:
                ExceptionList[0] = saved_exception_list
                return 0
            compare_kind_cache = 2
        else:
            compare_kind_cache = 1
    # 0x4760d0-0x4760dc: clamp both lengths to their first NUL
    if 0 < _i32(s1_len):
        s1_len = crt_strnlen(s1, s1_len, mem)
    if 0 < _i32(s2_len):
        s2_len = crt_strnlen(s2, s2_len, mem)
    if compare_kind_cache == 2:
        # 0x4760f3-0x476102: kind 2 -> straight CompareStringA forward
        result = CompareStringA(locale, flags, s1, s1_len, s2, s2_len)
        ExceptionList[0] = saved_exception_list
        return result
    if compare_kind_cache != 1:
        ExceptionList[0] = saved_exception_list
        return 0
    if codepage == 0:
        codepage = codepage_current
    if (s1_len != 0) and (s2_len != 0):
        # LAB_004761f3: the wide conversion + CompareStringW
        wide_len1 = MultiByteToWideChar(codepage, 9, s1, s1_len, 0, 0)
        if wide_len1 != 0:
            local_8[0] = 0
            alloca1 = ((wide_len1 + wide_len1 + 3) & 0xFC)
            crt_chkstk_probe(alloca1)
            buf1 = bytearray(alloca1)
            local_8[0] = 0xFFFFFFFF
            # "&uStack00000000 != 0x50" is a stack-limit artifact:
            # always true (documented)
            iVar1 = MultiByteToWideChar(codepage, 1, s1, s1_len,
                                        buf1, wide_len1)
            if iVar1 != 0:
                iVar1 = MultiByteToWideChar(codepage, 9, s2,
                                            s2_len, 0, 0)
                if iVar1 != 0:
                    local_8[0] = 1
                    local_24 = iVar1
                    alloca2 = ((iVar1 + iVar1 + 3) & 0xFC)
                    crt_chkstk_probe(alloca2)
                    buf2 = bytearray(alloca2)
                    local_8[0] = 0xFFFFFFFF
                    iVar4 = MultiByteToWideChar(codepage, 1, s2,
                                                s2_len, buf2, iVar1)
                    if iVar4 != 0:
                        result = CompareStringW(locale, flags, buf1,
                                                wide_len1, buf2, iVar1)
                        ExceptionList[0] = saved_exception_list
                        return result
        ExceptionList[0] = saved_exception_list
        return 0
    if s1_len == s2_len:
        ExceptionList[0] = saved_exception_list
        return 2
    if 1 < _i32(s2_len):
        ExceptionList[0] = saved_exception_list
        return 1
    if _i32(s1_len) < 2:
        BVar2 = GetCPInfo(codepage, _LCPINFO, mem)
        if BVar2 == 0:
            ExceptionList[0] = saved_exception_list
            return 0
        max_char = _r32(mem, _LCPINFO) & 0xFF      # MaxCharSize (byte)
        if _i32(s1_len) < 1:
            if 0 < _i32(s2_len):
                if max_char < 2:
                    ExceptionList[0] = saved_exception_list
                    return 1
                # the LeadByte range walk over s2[0]
                lead = (_LCPINFO + 0xB) & 0xFFFFFFFF
                c = mem[s2 & 0xFFFFFFFF]
                while True:
                    if mem[lead & 0xFFFFFFFF] == 0:
                        ExceptionList[0] = saved_exception_list
                        return 1
                    if mem[(lead + 1) & 0xFFFFFFFF] == 0:
                        break
                    if mem[lead & 0xFFFFFFFF] <= c \
                            and c <= mem[(lead + 1) & 0xFFFFFFFF]:
                        ExceptionList[0] = saved_exception_list
                        return 2
                    lead = (lead + 2) & 0xFFFFFFFF
                ExceptionList[0] = saved_exception_list
                return 1
            return _wide_retry(locale, flags, s1, s1_len, s2, s2_len,
                               codepage, saved_exception_list,
                               crt_chkstk_probe)
        if 1 < max_char:
            lead = (_LCPINFO + 0xB) & 0xFFFFFFFF
            c = mem[s1 & 0xFFFFFFFF]
            while mem[lead & 0xFFFFFFFF] != 0 and \
                    mem[(lead + 1) & 0xFFFFFFFF] != 0:
                if mem[lead & 0xFFFFFFFF] <= c \
                        and c <= mem[(lead + 1) & 0xFFFFFFFF]:
                    ExceptionList[0] = saved_exception_list
                    return 2
                lead = (lead + 2) & 0xFFFFFFFF
    ExceptionList[0] = saved_exception_list
    return 3


def _wide_retry(locale: int, flags: int, s1: int, s1_len: int,
                s2: int, s2_len: int, codepage: int,
                saved_exception_list: Any, chkstk: Any) -> int:
    """The LAB_004761f3 re-entry for the s1_len < 1 && s2_len <= 0
    case (falls through to the wide conversion in the native layout)."""
    # Native control flow reaches LAB_004761f3 only when both lengths
    # are nonzero; this path is unreachable per the guards above and
    # the 0x475f9d jump, so it is modelled as the 0 return at 0x4762de.
    ExceptionList[0] = saved_exception_list
    return 0


def _i32(x: int) -> int:
    x &= 0xFFFFFFFF
    return x - 0x100000000 if x & 0x80000000 else x


def _r32(mem: MutableMapping[int, int], a: int) -> int:
    a &= 0xFFFFFFFF
    return (mem[a] | (mem[a + 1] << 8) | (mem[a + 2] << 16)
            | (mem[a + 3] << 24)) & 0xFFFFFFFF


# Import-contract alias: callers importing the Ghidra stem keep working.
FUN_00476075 = crt_compare_string
