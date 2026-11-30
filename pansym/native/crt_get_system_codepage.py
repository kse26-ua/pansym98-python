"""crt_get_system_codepage — CRT code-page selector resolver
(Pansym98.exe @ 0x474a26; MSVCRT getSystemCP shape).

Native address range: 0x474a26 .. 0x474a70 (exclusive end), 74 addresses,
7 basic blocks (Ghidra 12.2).
Native signature:  UINT FUN_00474a26(UINT param_1)   [__cdecl]
Frame:            register-only; tail JMPs to the IAT for the two
                  Get*CP thunks; plain RET otherwise
Globals touched:   DAT_00607904 (flag @ 0x607904),
                   DAT_006078cc (cached code page @ 0x6078cc) — both
                   image bss (UNRESOLVED runtime values, modelled as 0).
Calls (indirect): GetOEMCP via [0x47a108], GetACP via [0x47a028]
                  (both KERNEL32 IAT slots; UNRESOLVED externals)
Caller:           crt_setmbcp (0x47488d)

What it does (literal):
  AND [0x607904],0                      (clear the flag first)
  if param_1 == 0xfffffffe: [0x607904]=1; return GetOEMCP()
  if param_1 == 0xfffffffd: [0x607904]=1; return GetACP()
  if param_1 == 0xfffffffc: EAX=[0x6078cc]; [0x607904]=1; return EAX
  return param_1                        (flag stays 0)

Translation notes:
- The negative literals are compared as raw u32 bit patterns
  (CMP EAX,-2 / -3 / -4).
- GetOEMCP/GetACP are tail calls through the IAT; modelled as stubs.
- POLISH NOTE: function renamed crt_get_system_codepage; no behavioural
  change.


Moved from the flat ``port_sync/FUN_00474a26.py`` to
``pansym/native/crt_get_system_codepage.py`` (deep-refactor step 29i,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_00474a26.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations

# Globals at their native addresses (image-initial values).
# UNRESOLVED: runtime-initialised CRT state, modelled zero-filled.
cp_came_from_os = 0          # @ 0x607904, DAT_00607904
cached_default_cp = 0        # @ 0x6078cc, DAT_006078cc


def _u32(x: int) -> int:
    """Wrap to unsigned 32-bit, modelling x86 32-bit register arithmetic."""
    return x & 0xFFFFFFFF


def GetOEMCP() -> int:
    """UNRESOLVED EXTERNAL: KERNEL32!GetOEMCP ([0x47a108] IAT)."""
    return 0


def GetACP() -> int:
    """UNRESOLVED EXTERNAL: KERNEL32!GetACP ([0x47a028] IAT)."""
    return 0


def crt_get_system_codepage(param_1: int) -> int:
    """Mirror of 0x474a26..0x474a6f.

    param_1: uint — code-page selector (0xfffffffe/0xfffffffd/0xfffffffc
    are the magic OS-query values).
    Returns: uint — the resolved code page.
    """
    global cp_came_from_os
    param_1 = _u32(param_1)

    # 0x474a29: AND dword [0x607904],0
    cp_came_from_os = 0
    # 0x474a30-0x474a33: CMP EAX,-2; JNZ 0x474a46
    if param_1 == _u32(-2):
        # 0x474a35-0x474a3a: MOV [0x607904],1; JMP [0x47a108] (GetOEMCP)
        cp_came_from_os = 1
        return GetOEMCP()
    # 0x474a46-0x474a49: CMP EAX,-3; JNZ 0x474a5b
    if param_1 == _u32(-3):
        # 0x474a4b-0x474a50: MOV [0x607904],1; JMP [0x47a028] (GetACP)
        cp_came_from_os = 1
        return GetACP()
    # 0x474a5b-0x474a5e: CMP EAX,-4; JNZ 0x474a6f
    if param_1 == _u32(-4):
        # 0x474a60-0x474a67: MOV EAX,[0x6078cc]; MOV [0x607904],1; RET
        cp_came_from_os = 1
        return _u32(cached_default_cp)
    # 0x474a6f: RET (EAX == param_1, flag already cleared)
    return param_1


# Import-contract aliases: callers importing the Ghidra stem keep working.
FUN_00474a26 = crt_get_system_codepage
