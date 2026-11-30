"""stackwalk_module_base_probe (FUN_00457c20) — imagehlp StackWalk
GetModuleBaseRoutine callback: VirtualQuery on the address, then
GetModuleFileNameA on the containing module; on failure the
"****Can't get image name*" fallback string is copied into the image-name
buffer and the handle is returned anyway.

Native address range: 0x457c20 .. 0x457c78 (exclusive end), 88 addresses,
5 basic blocks (Ghidra 12.2).
Native signature:  HMODULE FUN_00457c20(undefined4 param_1,
                    LPCVOID param_2)   [cdecl, RET 0x8 — callee cleans]
Globals touched:   g_virtual_query_block (0x6072e8, MEMORY_BASIC_INFORMATION,
                   0x1c bytes; module handle field at 0x6072ec),
                   g_module_handle_cell (0x6072ec), g_image_name_buffer
                   (0x606384, 0x400-byte name buffer),
                   S_CANT_GET_IMAGE_NAME_004891B8 (0x4891b8).
Calls:             KERNEL32.VirtualQuery (IAT [0x47a064]),
                   KERNEL32.GetModuleFileNameA (IAT [0x47a060]).
Callers:           stackwalk_function_table_access (0x457c80).

Translation notes:
- Module-name probe: VirtualQuery(param_2, &g_virtual_query_block, 0x1c); on a
  nonzero GetModuleFileNameA(g_module_handle_cell, &g_image_name_buffer,
  0x400) the handle is returned; otherwise the 26-byte fallback string at
  0x4891b8 ("****Can't get image name*") is copied into g_image_name_buffer
  (6 dwords + 1 word via MOVSD.REP/MOVSW) and the handle is returned
  anyway.  The two KERNEL32 imports follow the module-local stub
  convention (wseq_record_terminal_direct_write family); results are
  placeholder-configurable.


Moved from the flat ``port_sync/FUN_00457c20.py`` to
``pansym/runtime/forrtl/stackwalk_module_base_probe.py`` (deep-refactor step 16,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_00457c20.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations

# KERNEL32 imports (external to the binary).  IAT slots:
#   [0x47a064] VirtualQuery  [0x47a060] GetModuleFileNameA
_KERNEL32_RESULT = {"VirtualQuery": 0, "GetModuleFileNameA": 0}


def _KERNEL32_VirtualQuery(lpAddress, lpBuffer, dwLength) -> int:
    """IAT 0x47a064: KERNEL32.VirtualQuery(...) -> DWORD."""
    return _KERNEL32_RESULT["VirtualQuery"]


def _KERNEL32_GetModuleFileNameA(hModule, lpFilename, nSize) -> int:
    """IAT 0x47a060: KERNEL32.GetModuleFileNameA(...) -> DWORD."""
    return _KERNEL32_RESULT["GetModuleFileNameA"]


# Globals (module state).
g_virtual_query_block = bytearray(0x1C)   # MEMORY_BASIC_INFORMATION (0x6072e8)
g_module_handle_cell = [None]             # module handle (0x6072ec cell)
g_image_name_buffer = bytearray(0x400)    # image-name buffer (0x606384)
# s @0x4891b8 (26 bytes: 6 dwords + 1 word copied by the fallback).
S_CANT_GET_IMAGE_NAME_004891B8 = b"****Can't get image name*\x00"


def stackwalk_module_base_probe(param_1, param_2):
    """Mirror of 0x457c20..0x457c77.  Returns the module handle."""
    _KERNEL32_VirtualQuery(param_2, g_virtual_query_block, 0x1C)
    DVar1 = _KERNEL32_GetModuleFileNameA(g_module_handle_cell[0], g_image_name_buffer, 0x400)
    if DVar1 != 0:
        return g_module_handle_cell[0]
    pHVar2 = g_module_handle_cell[0]
    # native copy loop: 6 dwords + 1 word from 0x4891b8 into 0x606384
    g_image_name_buffer[0:26] = S_CANT_GET_IMAGE_NAME_004891B8[0:26]
    return pHVar2


# Backward-compatible native alias.
FUN_00457c20 = stackwalk_module_base_probe
