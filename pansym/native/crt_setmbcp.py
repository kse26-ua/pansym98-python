"""crt_setmbcp — CRT MBCS code-page switch
(Pansym98.exe @ 0x47488d; MSVCRT _setmbcp shape).

Native address range: 0x47488d .. 0x474a26 (exclusive end), 409 addresses,
38 basic blocks (Ghidra 12.2).
Native signature:  int FUN_0047488d(undefined4 param_1)   [__cdecl]
Frame:            PUSH EBP; MOV EBP,ESP; SUB ESP,0x18; PUSH EBX/ESI/EDI;
                  ... POP EDI/ESI/EBX; LEAVE; RET
Globals touched:   DAT_026c8214 (current code page @ 0x26c8214),
                   DAT_026c822c (MBCS flag @ 0x26c822c),
                   DAT_026c8444 (mb-locale id @ 0x26c8444),
                   DAT_026c8220/224/228 (dword table @ 0x26c8220/
                   0x26c8224/0x26c8228), DAT_00607904 (OS-CP flag @
                   0x607904), the 257-byte class table at 0x26c8340
                   (via `mem`), the static code-page tables at
                   0x48aeb0..0x48afa8 (via `mem`; image bss, UNRESOLVED)
                   — all image bss except where noted.
Calls (indirect): GetCPInfo via [0x47a104] (KERNEL32 IAT;
                  UNRESOLVED external)
Calls:            crt_get_system_codepage (0x474a26),
                  crt_codepage_to_lcid (0x474a70),
                  crt_reset_mbc_tables (0x474aa3),
                  crt_rebuild_mbc_tables (0x474acc)
Caller:           0x474c51

What it does (literal):
  Code-page switch routine (CRT setmbcp-style):
    CodePage = crt_get_system_codepage(param_1)
    if CodePage == DAT_026c8214: return 0
    if CodePage == 0: crt_reset_mbc_tables(); -> rebuild
    scan the static table 0x48aeb8 + 0x30*i (i = 0..; last entry below
    0x48afa8) for a row whose first dword == CodePage:
      hit: clear the 257-byte class table; for each of 4 rows
           (8-byte range lists at 0x48aec8 + hit*0x30 + row*8, flag byte
           at 0x48aeb0 + row) OR class[0x26c8341+c] |= flag for every
           c in each (low,high) pair; DAT_026c822c=1; DAT_026c8214=
           CodePage; DAT_026c8444 = crt_codepage_to_lcid(CodePage); copy 3
           dwords from 0x48aebc + hit*0x30 into DAT_026c8220/224/228;
           -> rebuild
    miss and CodePage != 0: GetCPInfo(CodePage, &local_1c)
      == 1: clear the class table; DAT_026c8214 = CodePage;
            DAT_026c8444 = 0;
            MaxCharSize <= 1 -> DAT_026c822c = 0, zero the 3 dwords;
            else: walk LeadByte (low,high) pairs (CPINFO layout:
            MaxCharSize @0, DefaultChar[2] @4, LeadByte @6) OR-ing
            class[0x26c8341+c] |= 4; OR class[0x26c8341+c] |= 8 for
            c in 1..0xfe; DAT_026c8444 = crt_codepage_to_lcid(CodePage);
            DAT_026c822c = 1; zero the 3 dwords;
      != 1: if DAT_00607904 == 0 return -1; else crt_reset_mbc_tables();
            -> rebuild
    rebuild: crt_rebuild_mbc_tables(); return 0

Translation notes:
- ASM AUTHORITY on the table strides: Ghidra's pseudocode advances the
  scan pointer by 0xc (UINT* typing) but the asm adds 0x30 per row;
  the row hit index is scaled by 0x30 (LEA ESI,[EDX+EDX*2]; SHL ESI,4).
- ASM line-order authority on the tail: the CodePage == DAT_026c8214
  early-out (JZ 0x474a1a) lands on XOR EAX,EAX and returns 0 without
  calling crt_rebuild_mbc_tables; the crt_reset_mbc_tables/
  crt_rebuild_mbc_tables pair sits at 0x474a10/0x474a15 and is shared
  by the CodePage==0 and GetCPInfo-fail paths.
- local_1c is a 16-byte CPINFO (see crt_rebuild_mbc_tables docstring);
  the lead-byte walk starts at buffer offset 6, matching both the asm
  (byte [EBP-0x12] / [EBP-0x11]) and the pseudocode (LeadByte[0]).
- The static tables at 0x48aeb0..0x48afa8 are zero-initialised bss in
  the image; their runtime rows are UNRESOLVED.  They are addressed
  through `mem`.
- The 257-byte clears (STOSD.REP 0x40 + STOSB) are modelled as byte
  loops, identical byte result.
- DAT_00607904 mirrors the flag owned by crt_get_system_codepage (same
  native address 0x607904); kept as a module-local slot per house
  convention.
- POLISH NOTE: function renamed crt_setmbcp; callees wired to their
  clean names (raw aliases kept in their modules); no behavioural
  change.


Moved from the flat ``port_sync/FUN_0047488d.py`` to
``pansym/native/crt_setmbcp.py`` (deep-refactor step 29i,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_0047488d.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations

from typing import MutableMapping, Optional

import pansym.native.crt_reset_mbc_tables as _m_reset
import pansym.native.crt_rebuild_mbc_tables as _m_rebuild
import pansym.native.crt_get_system_codepage as _m_syscp
import pansym.native.crt_codepage_to_lcid as _m_cploc

crt_reset_mbc_tables = getattr(_m_reset, "crt_reset_mbc_tables",
                               getattr(_m_reset, "FUN_00474aa3", None))
crt_rebuild_mbc_tables = getattr(_m_rebuild, "crt_rebuild_mbc_tables",
                                 getattr(_m_rebuild, "FUN_00474acc", None))
crt_get_system_codepage = getattr(_m_syscp, "crt_get_system_codepage",
                                  getattr(_m_syscp, "FUN_00474a26", None))
crt_codepage_to_lcid = getattr(_m_cploc, "crt_codepage_to_lcid",
                               getattr(_m_cploc, "FUN_00474a70", None))

# Globals at their native addresses (image-initial values).
# UNRESOLVED: runtime-initialised CRT state, modelled zero-filled.
current_code_page = 0        # @ 0x26c8214, DAT_026c8214
mbcs_enabled = 0             # @ 0x26c822c, DAT_026c822c
mb_locale_id = 0             # @ 0x26c8444, DAT_026c8444
cp_dword_0 = 0               # @ 0x26c8220, DAT_026c8220
cp_dword_1 = 0               # @ 0x26c8224, DAT_026c8224
cp_dword_2 = 0               # @ 0x26c8228, DAT_026c8228
cp_came_from_os = 0          # @ 0x607904, DAT_00607904
                             # (same address as crt_get_system_codepage's
                             # slot; kept module-local per house convention)
_CLASS_TABLE = 0x26C8340     # 257-byte class table, in `mem`
_CP_TABLE = 0x48AEB8         # static code-page rows, 0x30 bytes each,
                             # last row below 0x48AFA8, in `mem`
_CP_ROW_RANGES = 0x48AEC8    # + row*0x30 + sub*8, in `mem`
_CP_ROW_FLAGS = 0x48AEB0     # + sub, per-subtable flag byte, in `mem`
_CP_ROW_DWORDS = 0x48AEBC    # + row*0x30, 3 dwords copied to 0x26c8220

# The CPINFO struct handed to GetCPInfo (16 bytes; see
# crt_rebuild_mbc_tables).
_LCPINFO = 0x1F001B00

_KERNEL32_RESULT = {"GetCPInfo": 0}


def GetCPInfo(cp: int, info_addr: int,
              mem: MutableMapping[int, int]) -> int:
    """UNRESOLVED EXTERNAL: KERNEL32!GetCPInfo ([0x47a104] IAT).

    Stub returns the configured result (nonzero = success); on success
    a single-byte MaxCharSize=1 image is written so the branch
    structure is exercised (multi-byte lead-byte data stays zero).
    """
    result = _KERNEL32_RESULT["GetCPInfo"]
    if result == 1:
        a = info_addr & 0xFFFFFFFF
        if a < len(mem):
            mem[a] = 1
        else:
            # UNRESOLVED: `_mem` window does not cover the CPINFO image;
            # the kernel32 result is still honoured for branch structure.
            pass
    return result


def _u32(x: int) -> int:
    """Wrap to unsigned 32-bit, modelling x86 32-bit register arithmetic."""
    return x & 0xFFFFFFFF


def _i32(x: int) -> int:
    """Wrap to signed 32-bit, modelling x86 32-bit register arithmetic."""
    x &= 0xFFFFFFFF
    return x - 0x100000000 if x & 0x80000000 else x


def _r32(mem: MutableMapping[int, int], a: int) -> int:
    a &= 0xFFFFFFFF
    return (mem[a] | (mem[a + 1] << 8) | (mem[a + 2] << 16)
            | (mem[a + 3] << 24)) & 0xFFFFFFFF


def _clear_class_table(mem: MutableMapping[int, int]) -> None:
    """STOSD.REP 0x40 + STOSB: zero the 257 bytes at 0x26c8340."""
    for off in range(0x101):
        mem[(_CLASS_TABLE + off) & 0xFFFFFFFF] = 0


def crt_setmbcp(param_1: int,
                mem: Optional[MutableMapping[int, int]] = None) -> int:
    """Mirror of 0x47488d..0x474a25.

    param_1: uint — the requested code page (magic 0xfffffffc..0xfffffffe
    resolved by crt_get_system_codepage).
    Returns: int — 0, or -1 when GetCPInfo fails for a caller-supplied
             code page.
    """
    global current_code_page, mbcs_enabled, mb_locale_id
    global cp_dword_0, cp_dword_1, cp_dword_2

    if mem is None:
        raise ValueError("UNRESOLVED: crt_setmbcp needs `mem` for the "
                         "class table and code-page tables")
    param_1 = _u32(param_1)

    # 0x4748a2-0x4748ad: PUSH [EBP+8]; CALL 0x474a26; MOV ESI,EAX; POP ECX
    CodePage = crt_get_system_codepage(param_1)
    # 0x4748b2-0x4748b8: CMP ESI,[0x26c8214]; MOV [EBP+8],ESI; JZ 0x474a1a
    if _u32(CodePage) == _u32(current_code_page):
        # 0x474a1a: XOR EAX,EAX; JMP 0x474a21 (return 0, no rebuild)
        return 0
    # 0x4748bd-0x4748c0: XOR EBX,EBX; CMP ESI,EBX; JZ 0x474a10
    if CodePage == 0:
        # 0x474a10: CALL 0x474aa3 (crt_reset_mbc_tables)
        #           -> falls to 0x474a15
        crt_reset_mbc_tables(mem)
        crt_rebuild_mbc_tables(mem)
        return 0
    # 0x4748c2-0x4748cb: XOR EDX,EDX; MOV EAX,0x48aeb8;
    #                   CMP [EAX],ESI; JZ 0x474937; ADD EAX,0x30; INC EDX;
    #                   CMP EAX,0x48afa8; JL loop
    row = 0
    while _r32(mem, _CP_TABLE + row * 0x30) != _u32(CodePage):
        row += 1
        if not (_CP_TABLE + row * 0x30 < 0x48AFA8):
            break
    if _CP_TABLE + row * 0x30 < 0x48AFA8:
        # ---- table hit (0x474937) ----
        # 0x474937-0x47494d: clear 0x40 dwords + 1 byte at 0x26c8340;
        #                   ESI = EDX*3*0x10 = EDX*0x30; local_8 = 0;
        #                   STOSB
        _clear_class_table(mem)
        sub_row = 0                           # local_8
        row_base = row * 0x30
        # 0x47494e-0x474953: LEA EBX,[ESI+0x48aec8]
        range_ptr = row_base + _CP_ROW_RANGES
        # row loop: do { ... local_8++; EBX += 8; } while (local_8 < 4)
        while True:
            # 0x474953-0x474956: CMP byte[EBX],0; MOV ECX,EBX; JZ row-done
            pair_ptr = range_ptr
            while mem[pair_ptr & 0xFFFFFFFF] != 0:
                # 0x47495a-0x47495e: MOV DL,[ECX+1]; TEST; JZ row-done
                high = mem[(pair_ptr + 1) & 0xFFFFFFFF]
                if high == 0:
                    break
                # 0x474960-0x474967: EAX=byte[ECX]; EDI=DL; CMP; JA advance
                low = mem[pair_ptr & 0xFFFFFFFF]
                if low <= high:
                    # 0x474974-0x47497e: DL = flag byte [local_8+0x48aeb0];
                    #   OR byte[EAX+0x26c8341],DL; INC EAX; CMP EAX,EDI;
                    #   JBE 0x474974
                    flag = mem[(_CP_ROW_FLAGS + sub_row) & 0xFFFFFFFF]
                    while True:
                        a = (_CLASS_TABLE + 1 + low) & 0xFFFFFFFF
                        mem[a] = mem[a] | flag
                        low += 1
                        if not (low <= high):
                            break
                # advance (0x47497f): INC ECX; INC ECX; CMP byte[ECX],0;
                #                    JNZ 0x47495a
                pair_ptr += 2
            # row done (0x474986): INC local_8; EBX += 8; CMP local_8,4;
            #                     JC 0x474953
            sub_row += 1
            range_ptr += 8
            if not (sub_row < 4):
                break
        # 0x47498b-0x4749aa: EAX=[EBP+8]; [0x26c822c]=1; [0x26c8214]=EAX;
        #                   CALL 0x474a70; ESI=0x48aebc+EDX*0x30;
        #                   copy 3 dwords -> 0x26c8220/224/228;
        #                   [0x26c8444]=EAX; JMP 0x474a15
        mbcs_enabled = 1
        current_code_page = CodePage
        mb_locale_id = crt_codepage_to_lcid(CodePage)
        src = _CP_ROW_DWORDS + row * 0x30
        cp_dword_0 = _r32(mem, src)
        cp_dword_1 = _r32(mem, src + 4)
        cp_dword_2 = _r32(mem, src + 8)
    else:
        # ---- table miss: ask the OS (0x4748d1) ----
        # 0x4748d1-0x4748dc: LEA EAX,[EBP-0x18]; PUSH EAX; PUSH ESI;
        #                   CALL [0x47a104] (GetCPInfo)
        BVar6 = GetCPInfo(CodePage, _LCPINFO, mem)
        # 0x4748e1: CMP EAX,1; JNZ 0x474a08
        if BVar6 == 1:
            # 0x4748e6-0x474900: clear 0x40 dwords + 1 byte;
            #                   CMP dword[EBP-0x18],1; [0x26c8214]=ESI;
            #                   [0x26c8444]=EBX(0); JBE 0x4749f6
            _clear_class_table(mem)
            current_code_page = CodePage
            mb_locale_id = 0
            max_char_size = _r32(mem, _LCPINFO)
            if max_char_size > 1:
                # 0x474902-0x474906: CMP byte[EBP-0x12],0 (LeadByte[0]);
                #                   JZ 0x4749cc
                if mem[(_LCPINFO + 0x6) & 0xFFFFFFFF] != 0:
                    # 0x474908: LEA ECX,[EBP-0x11] (LeadByte[1])
                    lead_off = 0x7
                    while True:
                        # 0x474914-0x47491b: DL=byte[ECX]; TEST;
                        #                   JZ 0x4749cc
                        high = mem[(_LCPINFO + lead_off) & 0xFFFFFFFF]
                        if high == 0:
                            break
                        # 0x47491c-0x474923: EAX=byte[ECX-1]; EDX=DL;
                        #                   CMP EAX,EDX; JA 0x4749c0
                        low = mem[(_LCPINFO + lead_off - 1) & 0xFFFFFFFF]
                        if low <= high:
                            # 0x474925-0x474928: OR byte[EAX+0x26c8341],4;
                            #   INC EAX; CMP EAX,EDX; JBE 0x474925
                            while True:
                                a = (_CLASS_TABLE + 1 + low) & 0xFFFFFFFF
                                mem[a] = mem[a] | 0x4
                                low += 1
                                if not (low <= high):
                                    break
                        # 0x4749c0-0x4749c7: INC ECX x2; CMP byte[ECX-1],0;
                        #                   JNZ 0x474914
                        lead_off += 2
                        if mem[(_LCPINFO + lead_off - 1) & 0xFFFFFFFF] == 0:
                            break
                # 0x4749cc-0x4749d8: EAX=1; OR byte[EAX+0x26c8341],8;
                #                   INC EAX; CMP EAX,0xff; JC 0x4749cf
                c = 1
                while True:
                    a = (_CLASS_TABLE + 1 + c) & 0xFFFFFFFF
                    mem[a] = mem[a] | 0x8
                    c += 1
                    if not (c < 0xFF):
                        break
                # 0x4749da-0x4749e1: PUSH ESI; CALL 0x474a70;
                #                   [0x26c8444]=EAX
                mb_locale_id = crt_codepage_to_lcid(CodePage)
                # 0x4749e6-0x4749ea: [0x26c822c]=1
                mbcs_enabled = 1
            else:
                # 0x4749f6 (JBE): [0x26c822c]=EBX(0)
                mbcs_enabled = 0
            # 0x4749fc-0x474a03: zero the 3 dwords; JMP 0x474a15
            cp_dword_0 = 0
            cp_dword_1 = 0
            cp_dword_2 = 0
        else:
            # 0x474a08-0x474a0d: CMP [0x607904],EBX; JZ 0x474a1e
            if cp_came_from_os == 0:
                # 0x474a1e: OR EAX,0xffffffff; -> return -1
                return -1
            # fall: CALL 0x474aa3 -> 0x474a15
            crt_reset_mbc_tables(mem)
    # 0x474a15: CALL 0x474acc (crt_rebuild_mbc_tables)
    crt_rebuild_mbc_tables(mem)
    # 0x474a1a: XOR EAX,EAX; -> return 0
    return 0


# Import-contract aliases: callers importing the Ghidra stem keep working.
FUN_0047488d = crt_setmbcp
