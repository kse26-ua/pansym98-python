"""util_pc_beep (pc_beep, FUN_00447a40) — PC-speaker beep helper (Pansym98.exe).

Native: 0x447a40 .. 0x447b33, 243 addresses, 21 blocks (Ghidra 12.2).
Callers: 0x401804.  Callees: port_in (0x447a20), port_out (0x447a00),
crt_sleep (0x46e57c), GetVersionExA/Beep (KERNEL32, via IAT).

PC-speaker beep helper: on Win9x (platformId == 1) drives the PIT
through port I/O; otherwise calls Beep().  Translated literally from the
Ghidra pseudo (branch structure: cache word beep_platform_cache,
initialised to -10; -10 -> GetVersionExA; platform != 1 -> cache 0 ->
Beep; platform 1 -> cache 1 -> port path; cache 0 -> Beep; cache 1 ->
port path).

Translation notes (facts preserved from the literal translation):
- The PIT count programmed on the port path is native
  `0x1234dc / (longlong)(int)DVar1` (C truncating division, CDQ/IDIV).
- Port sequence (platform-1 path): out 0x43,0xb6; out 0x42,count-lo/hi;
  in 0x61; out 0x61,(val|3); crt_sleep(duration); out 0x61,(val&~3).
- DVar5 (duration) is clamped to a minimum of 0x4b ms on the port path.


Moved from the flat ``port_sync/FUN_00447a40.py`` to
``pansym/util_pc_beep.py`` (deep-refactor step 17,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_00447a40.py``
is now a module-alias transition shim resolving to this
module object."""

from pansym.util import port_out          # native 0x447a00 (OUT DX,EAX)
from pansym.util import port_in           # native 0x447a20 (IN EAX,DX)
from pansym.native.crt_sleep import crt_sleep         # native 0x46e57c (KERNEL32 Sleep)

_KERNEL32_RESULT = {"GetVersionExA": (1, 0, 0), "Beep": None}


def _KERNEL32_GetVersionExA():
    """IAT stub: GetVersionExA -> (dwPlatformId, dwMajor, dwMinor, ...)."""
    return _KERNEL32_RESULT["GetVersionExA"]


def _KERNEL32_Beep(dwFreq: int, dwDuration: int):
    """IAT stub: KERNEL32.Beep(dwFreq, dwDuration) -> None."""
    return _KERNEL32_RESULT["Beep"]


beep_platform_cache = [-10]    # @ 0x483a30 (int cache word, initial -10)
DAT_00483a30 = beep_platform_cache     # legacy alias


def _i32(x: int) -> int:
    """Wrap to signed 32-bit, modelling x86 32-bit register arithmetic."""
    x &= 0xFFFFFFFF
    return x - 0x100000000 if x & 0x80000000 else x


def _c_trunc_div(n: int, d: int) -> int:
    """C truncating division (native CDQ/IDIV, 64-bit dividend)."""
    q = abs(n) // abs(d)
    return q if (n < 0) == (d < 0) else -q


def pc_beep(param_1: list, param_2: list) -> None:
    """Mirror of 0x447a40..0x447b32 (beep helper; see docstring)."""
    DVar1 = param_1[0]         # native *param_1: frequency
    DVar5 = param_2[0]         # native *param_2: duration
    uVar4 = 0
    if beep_platform_cache[0] == -10:
        # local_98.dwOSVersionInfoSize = 0x94; GetVersionExA(&local_98)
        plat, _maj, _min = _KERNEL32_GetVersionExA()
        if plat != 1:
            beep_platform_cache[0] = 0
            # LAB_00447a99
            _KERNEL32_Beep(param_1[0], param_2[0])
            return
        beep_platform_cache[0] = 1
    elif beep_platform_cache[0] == 0:
        # LAB_00447a99
        _KERNEL32_Beep(param_1[0], param_2[0])
        return
    iVar3 = 0
    if DVar1 != 0:
        if DVar5 < 0x4b:
            DVar5 = 0x4b
        port_out(0x43, 0xb6)
        lVar2 = _c_trunc_div(0x1234dc, DVar1)
        # native: lVar2 = 0x1234dc / (longlong)(int)DVar1 (C trunc division)
        iVar3 = lVar2 & 0xFFFFFFFF
        if iVar3 & 0x80000000:
            iVar3 -= 0x100000000
        port_out(0x42, ((lVar2 >> 0x10) & 0xFFFF) << 16
                 | (lVar2 & 0xFF))
        port_out(0x42, (lVar2 >> 8) & 0xFF)
        uVar4 = port_in(0x61)
        port_out(0x61, uVar4 | 3)
    crt_sleep(DVar5)
    if iVar3 == 0:
        return
    port_out(0x61, uVar4 & 0xFFFFFFFC)
    return


# Backward-compatible native alias (used by FUN_00401804's import).
FUN_00447a40 = pc_beep
