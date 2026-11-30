"""crt_rebuild_mbc_tables — CRT per-byte class/casemap rebuild
(Pansym98.exe @ 0x474acc; MSVCRT setmbcp rebuild shape).

Native address range: 0x474acc .. 0x474c51 (exclusive end), 389 addresses,
33 basic blocks (Ghidra 12.2).
Native signature:  void FUN_00474acc(void)   [__cdecl]
Frame:            PUSH EBP; MOV EBP,ESP; SUB ESP,0x514; PUSH ESI; ...;
                  LEAVE; RET (no EBP-based register saves besides ESI)
Globals touched:   DAT_026c8214 (current code page @ 0x26c8214),
                   DAT_026c8444 (mb-locale id @ 0x26c8444), the class
                   table byte at 0x26c8341+index and the casemap byte at
                   0x26c8240+index (both written via `mem`) — image bss
                   (UNRESOLVED runtime values).
Calls (indirect): GetCPInfo via [0x47a104] (KERNEL32 IAT;
                  UNRESOLVED external)
Calls:            crt_get_string_type (0x471f7a), crt_lcmapstringA
                  (0x47087f)
Caller:           crt_setmbcp (0x47488d)

What it does (literal):
  Rebuilds the per-byte class/casemap tables for the current code page.
    BVar2 = GetCPInfo(DAT_026c8214, &local_18)
    if BVar2 == 1:
      local_118[0..0xff] = 0..0xff; local_118[0] = 0x20
      if local_18.LeadByte[0] != 0:
          walk (low,high) pairs from LeadByte[0..1], LeadByte[2..3], ...
          while the next low byte != 0; for low <= j <= high set
          local_118[j] = 0x20
      crt_get_string_type(1, local_118, 0x100, local_518, DAT_026c8214,
                          DAT_026c8444, 0)
      crt_lcmapstringA(DAT_026c8444, 0x100, local_118, 0x100, local_218,
                       0x100, DAT_026c8214, 0)
      crt_lcmapstringA(DAT_026c8444, 0x200, local_118, 0x100, local_318,
                       0x100, DAT_026c8214, 0)
      for c in 0..0xff:
        word = local_518[c]
        if word & 1:  class[0x26c8341+c] |= 0x10; casemap[0x26c8240+c] =
                                                          local_218[c]
        elif word & 2: class[0x26c8341+c] |= 0x20; casemap[0x26c8240+c] =
                                                          local_318[c]
        else: casemap[0x26c8240+c] = 0
    else:
      C-locale fallback: 'A'..'Z' -> class |= 0x10, casemap = c+0x20;
      'a'..'z' -> class |= 0x20, casemap = c-0x20; other casemap = 0.

Translation notes:
- local_18 is a CPINFO struct (16 bytes): MaxCharSize dword at offset 0,
  DefaultChar[2] at offset 4, LeadByte[12] at offset 6.  The lead-byte
  walk therefore starts at buffer offset 6 (asm byte [EBP-0xe] with the
  struct at EBP-0x14); Ghidra's pseudocode agrees (LeadByte[0]).
- The GetCPInfo output buffer is modelled inside `mem` at _LCPINFO
  (same convention as FUN_00476075, which uses 0x1F001900; this module
  uses 0x1F001A00 to keep the two allocations distinct).
- STOSD.REP 0x20202020 + STOSB.REP fills are modelled as byte loops
  (identical byte result).
- The stack buffers local_518/local_318/local_218/local_118 are passed
  to crt_get_string_type / crt_lcmapstringA as opaque buffer objects per
  the house (buf, off)-style convention; the callees' kernel32 stubs do
  not dereference them.
- The (&DAT_026c8240)[c] = 0 stores are modelled via `mem`; the
  `AND byte,0` in the asm is a decompiler-style zero store.
- POLISH NOTE: function renamed crt_rebuild_mbc_tables; callees wired to
  their clean names (raw aliases kept in their modules); no behavioural
  change.


Moved from the flat ``port_sync/FUN_00474acc.py`` to
``pansym/native/crt_rebuild_mbc_tables.py`` (deep-refactor step 29i,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_00474acc.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations

from typing import List, MutableMapping, Optional

# Globals at their native addresses (image-initial values).
# UNRESOLVED: runtime-initialised CRT state, modelled zero-filled.
current_code_page = 0        # @ 0x26c8214, DAT_026c8214
mb_locale_id = 0             # @ 0x26c8444, DAT_026c8444
_CLASS_TABLE = 0x26C8340     # class byte for char c read/written at +1+c
_CASEMAP = 0x26C8240         # casemap byte for char c at +c

# The CPINFO struct handed to GetCPInfo: MaxCharSize @ +0,
# DefaultChar @ +4, LeadByte @ +6 (16 bytes total).
_LCPINFO = 0x1F001A00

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


def _r32(mem: MutableMapping[int, int], a: int) -> int:
    a &= 0xFFFFFFFF
    return (mem[a] | (mem[a + 1] << 8) | (mem[a + 2] << 16)
            | (mem[a + 3] << 24)) & 0xFFFFFFFF


def crt_rebuild_mbc_tables(mem: Optional[MutableMapping[int, int]] = None
                           ) -> None:
    """Mirror of 0x474acc..0x474c50."""
    import pansym.native.crt_lcmapstringA as _m1                 # native 0x47087f (clean)
    import pansym.native.crt_get_string_type as _m2                 # native 0x471f7a (clean)
    crt_lcmapstringA = getattr(_m1, "crt_lcmapstringA",
                               getattr(_m1, "FUN_0047087f", None))
    crt_get_string_type = getattr(_m2, "crt_get_string_type",
                                  getattr(_m2, "FUN_00471f7a", None))

    if mem is None:
        raise ValueError("UNRESOLVED: crt_rebuild_mbc_tables needs `mem`")

    # Frame layout (SUB ESP,0x514):
    #   local_518  ushort[256]  @ EBP-0x514
    #   local_318  byte[256]    @ EBP-0x314
    #   local_218  byte[256]    @ EBP-0x214
    #   local_118  byte[256]    @ EBP-0x114
    #   local_18   CPINFO[16]   @ EBP-0x14   (in `mem` at _LCPINFO)
    local_518: List[int] = [0] * 0x100
    local_318 = bytearray(0x100)
    local_218 = bytearray(0x100)
    local_118 = bytearray(0x100)

    # 0x474ad5-0x474ae1: LEA EAX,[EBP-0x18]; PUSH EAX;
    #                   PUSH [0x26c8214]; CALL [0x47a104] (GetCPInfo)
    BVar2 = GetCPInfo(current_code_page, _LCPINFO, mem)
    # 0x474ae6: CMP EAX,1; JNZ 0x474c05
    if BVar2 == 1:
        # 0x474aeb-0x474aff: fill local_118[c] = c for c in 0..0xff
        for c in range(0x100):
            local_118[c] = c & 0xFF
        # 0x474b01-0x474b04: MOV byte [EBP-0x114],0x20  (local_118[0])
        local_118[0] = 0x20
        # 0x474b05-0x474b09: MOV AL,[EBP-0xe] (LeadByte[0]); TEST; JZ done
        if mem[(_LCPINFO + 0x6) & 0xFFFFFFFF] != 0:
            # 0x474b0b-0x474b0e: PUSH EBX/EDI; LEA EDX,[EBP-0xd]
            #                   (EDX -> LeadByte[1])
            lead_off = 0x7                      # offset of LeadByte[1]
            while True:
                # 0x474b15-0x474b1c: MOVZX ECX,byte[EDX]; MOVZX EAX,AL;
                #                   CMP EAX,ECX; JA 0x474b3c
                high = mem[(_LCPINFO + lead_off) & 0xFFFFFFFF]
                low = mem[(_LCPINFO + lead_off - 1) & 0xFFFFFFFF]
                if low <= high:
                    # 0x474b1e-0x474b2a: SUB ECX,EAX; LEA EDI,local_118[EAX];
                    #                   INC ECX; EAX=0x20202020; EBX=ECX;
                    #                   SHR ECX,2; STOSD.REP; ECX=EBX&3;
                    #                   STOSB.REP
                    for k in range(high - low + 1):
                        local_118[low + k] = 0x20
                # 0x474b3c-0x474b43: INC EDX; INC EDX; MOV AL,[EDX-1];
                #                   TEST AL,AL; JNZ 0x474b15
                lead_off += 2
                if mem[(_LCPINFO + lead_off - 1) & 0xFFFFFFFF] == 0:
                    break
            # 0x474b45-0x474b46: POP EDI; POP EBX
        # 0x474b47-0x474b66: crt_get_string_type(1, local_118, 0x100,
        #                   local_518, current_code_page, mb_locale_id, 0)
        crt_get_string_type(1, local_118, 0x100, local_518,
                            current_code_page, mb_locale_id, 0)
        # 0x474b6b-0x474b8a: crt_lcmapstringA(mb_locale_id, 0x100,
        #                   local_118, 0x100, local_218, 0x100,
        #                   current_code_page, 0)
        crt_lcmapstringA(mb_locale_id, 0x100, local_118, 0x100, local_218,
                         0x100, current_code_page, 0)
        # 0x474b8f-0x474bae: crt_lcmapstringA(mb_locale_id, 0x200,
        #                   local_118, 0x100, local_318, 0x100,
        #                   current_code_page, 0);
        #                   ADD ESP,0x5c  (three cdecl calls cleaned)
        crt_lcmapstringA(mb_locale_id, 0x200, local_118, 0x100, local_318,
                         0x100, current_code_page, 0)
        # 0x474bb3-0x474bc0: XOR EAX; LEA ECX,local_518; ESI=0x100
        c = 0
        while True:
            # 0x474bc2-0x474bc7: MOV DX,word[ECX]; TEST DL,1; JZ 0x474be0
            word = local_518[c]
            if (word & 0x1) != 0:
                # 0x474bc9-0x474bd6: OR byte[EAX+0x26c8341],0x10;
                #                   MOV DL,[EBP+EAX+0xfffffdec] (local_218);
                #                   MOV byte[EAX+0x26c8240],DL
                a = (_CLASS_TABLE + 1 + c) & 0xFFFFFFFF
                mem[a] = mem[a] | 0x10
                mem[(_CASEMAP + c) & 0xFFFFFFFF] = local_218[c]
            else:
                # 0x474be0-0x474be3: TEST DL,2; JZ 0x474bf5
                if (word & 0x2) != 0:
                    # 0x474be5-0x474bf2: OR byte[EAX+0x26c8341],0x20;
                    #                   MOV DL,[EBP+EAX+0xfffffcec] (local_318)
                    a = (_CLASS_TABLE + 1 + c) & 0xFFFFFFFF
                    mem[a] = mem[a] | 0x20
                    mem[(_CASEMAP + c) & 0xFFFFFFFF] = local_318[c]
                else:
                    # 0x474bf5-0x474bf9: AND byte[EAX+0x26c8240],0
                    mem[(_CASEMAP + c) & 0xFFFFFFFF] = 0
            # 0x474bfa-0x474bff: INC EAX; INC ECX x2; CMP EAX,ESI; JC loop
            c += 1
            if not (c < 0x100):
                break
        # 0x474c01: JMP 0x474c4e
    else:
        # 0x474c05-0x474c0a: XOR EAX,EAX; ESI=0x100
        c = 0
        while True:
            # 0x474c0c-0x474c11: CMP EAX,0x41; JC 0x474c2a; CMP EAX,0x5a;
            #                   JA 0x474c2a
            if 0x41 <= c <= 0x5A:
                # 0x474c13-0x474c20: OR byte[EAX+0x26c8341],0x10;
                #                   CL=AL+0x20; MOV byte[EAX+0x26c8240],CL
                a = (_CLASS_TABLE + 1 + c) & 0xFFFFFFFF
                mem[a] = mem[a] | 0x10
                mem[(_CASEMAP + c) & 0xFFFFFFFF] = (c + 0x20) & 0xFF
            elif 0x61 <= c <= 0x7A:
                # 0x474c2a: CMP EAX,0x61; JC 0x474c42; CMP EAX,0x7a;
                #          JA 0x474c42
                # 0x474c31-0x474c3e: OR byte[EAX+0x26c8341],0x20;
                #                   CL=AL-0x20; MOV byte[EAX+0x26c8240],CL
                a = (_CLASS_TABLE + 1 + c) & 0xFFFFFFFF
                mem[a] = mem[a] | 0x20
                mem[(_CASEMAP + c) & 0xFFFFFFFF] = (c - 0x20) & 0xFF
            else:
                # 0x474c42-0x474c46: AND byte[EAX+0x26c8240],0
                mem[(_CASEMAP + c) & 0xFFFFFFFF] = 0
            # 0x474c47-0x474c4c: INC EAX; CMP EAX,ESI; JC 0x474c0c
            c += 1
            if not (c < 0x100):
                break
    # 0x474c4e-0x474c51: POP ESI; LEAVE; RET
    return None


# Import-contract aliases: callers importing the Ghidra stem keep working.
FUN_00474acc = crt_rebuild_mbc_tables
