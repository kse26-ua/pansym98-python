"""stackwalk_map_debug_record (FUN_00457d80) — imagehlp debug-record mapper:
cache probe first, then open the module image file read-only, map it
read-only, and return map_base + dword[param_1+0x18] (debug-directory
PointerToRawData), caching the (entry, pointer) pair.

Native address range: 0x457d80 .. 0x457e81 (exclusive end), 257 addresses,
24 basic blocks (Ghidra 12.2).
Native signature:  int FUN_00457d80(int param_1,HMODULE param_2)
                   [cdecl, caller cleans]
Globals touched:   g_debug_record_cache_count (0x607310, cache entry count),
                   g_debug_record_cache (0x604310, cache of
                   (debug-dir entry address, mapped record pointer)
                   pairs, 8 bytes per entry),
                   g_debug_record_file_name_buffer (0x6067a4, 0x800-byte
                   file-name buffer).
Calls:             KERNEL32.GetModuleFileNameA (IAT),
                   KERNEL32.CreateFileA, KERNEL32.GetLastError,
                   KERNEL32.CreateFileMappingA, KERNEL32.MapViewOfFile,
                   KERNEL32.CloseHandle.
Callers:           stackwalk_function_table_access (0x457c80).

Translation notes:
- Cache probe first: linear scan of g_debug_record_cache_count entries
  comparing param_1 against the key dword at entry base +0x0; on a hit the
  value dword at entry base +0x4 is returned.
- On a miss the module image file is opened read-only
  (CreateFileA(GENERIC_READ, SHARE_READ, OPEN_EXISTING,
  FILE_ATTRIBUTE_NORMAL|0x10000080? — flags 0x10000080 verbatim)) and
  mapped read-only (CreateFileMappingA PAGE_READONLY=2,
  MapViewOfFile FILE_MAP_READ=4).
- The returned pointer is dword[param_1+0x18] (debug-dir
  PointerToRawData) + the map base, cached, and the count incremented.
  Note the native code never closes hFile/hFileMappingObject on the
  success path — handles stay open deliberately (mapping lifetime).
- KERNEL32 imports follow the module-local stub convention
  (wseq_record_terminal_direct_write family); results are
  placeholder-configurable via _KERNEL32_RESULT.  Memory reads for
  dword[param_1+0x18] go through _MEM32; unmapped reads raise UNRESOLVED.


Moved from the flat ``port_sync/FUN_00457d80.py`` to
``pansym/runtime/forrtl/stackwalk_map_debug_record.py`` (deep-refactor step 16,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_00457d80.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations

# KERNEL32 imports (external to the binary).
_KERNEL32_RESULT = {
    "GetModuleFileNameA": 0,
    "CreateFileA": -1,              # native INVALID_HANDLE_VALUE
    "CreateFileMappingA": 0,
    "MapViewOfFile": 0,
    "GetLastError": 0,
    "CloseHandle": 0,
}


def _KERNEL32_GetModuleFileNameA(hModule, lpFilename, nSize) -> int:
    """KERNEL32.GetModuleFileNameA(...) -> DWORD."""
    return _KERNEL32_RESULT["GetModuleFileNameA"]


def _KERNEL32_CreateFileA(lpFileName, dwDesiredAccess, dwShareMode,
                          lpSecurityAttributes, dwCreationDisposition,
                          dwFlagsAndAttributes, hTemplateFile):
    """KERNEL32.CreateFileA(...) -> HANDLE."""
    return _KERNEL32_RESULT["CreateFileA"]


def _KERNEL32_GetLastError() -> int:
    """KERNEL32.GetLastError() -> DWORD."""
    return _KERNEL32_RESULT["GetLastError"]


def _KERNEL32_CreateFileMappingA(hFile, lpSecurityAttributes, flProtect,
                                 dwMaximumSizeHigh, dwMaximumSizeLow, lpName):
    """KERNEL32.CreateFileMappingA(...) -> HANDLE."""
    return _KERNEL32_RESULT["CreateFileMappingA"]


def _KERNEL32_MapViewOfFile(hFileMappingObject, dwDesiredAccess,
                            dwFileOffsetHigh, dwFileOffsetLow,
                            dwNumberOfBytesToMap):
    """KERNEL32.MapViewOfFile(...) -> LPVOID."""
    return _KERNEL32_RESULT["MapViewOfFile"]


def _KERNEL32_CloseHandle(hObject) -> int:
    """KERNEL32.CloseHandle(...) -> BOOL."""
    return _KERNEL32_RESULT["CloseHandle"]


# Globals (module state).
g_debug_record_cache_count = [0]             # cache entry count (0x607310 cell)
g_debug_record_cache = []                    # 0x604310: list of [key, value] pairs
g_debug_record_file_name_buffer = bytearray(0x800)  # 0x6067a4

# Flat memory model for dword reads at absolute addresses.
_MEM32 = {}


def _rd32(addr: int) -> int:
    if addr not in _MEM32:
        raise KeyError(f"UNRESOLVED dword read at {addr:#x}")
    return _MEM32[addr]


def stackwalk_map_debug_record(param_1, param_2) -> int:
    """Mirror of 0x457d80..0x457e80.  Returns mapped record pointer or 0."""
    uVar1 = 0
    if g_debug_record_cache_count[0] != 0:
        for entry in g_debug_record_cache:  # piVar5 walks 8-byte entries
            if param_1 == entry[0]:
                return entry[1]
            uVar1 = uVar1 + 1
            if not (uVar1 < g_debug_record_cache_count[0]):
                break
    DVar2 = _KERNEL32_GetModuleFileNameA(param_2, g_debug_record_file_name_buffer, 0x800)
    if DVar2 == 0:
        return 0
    hFile = _KERNEL32_CreateFileA(
        g_debug_record_file_name_buffer, 0x80000000, 1, None, 3, 0x10000080, None)
    if hFile == -1:  # native (HANDLE)0xffffffff
        _KERNEL32_GetLastError()
        return 0
    hFileMappingObject = _KERNEL32_CreateFileMappingA(
        hFile, None, 2, 0, 0, None)
    _KERNEL32_GetLastError()
    if hFileMappingObject == 0:
        _KERNEL32_CloseHandle(hFile)
        return 0
    pvVar3 = _KERNEL32_MapViewOfFile(hFileMappingObject, 4, 0, 0, 0)
    if pvVar3 == 0:
        _KERNEL32_GetLastError()
        _KERNEL32_CloseHandle(hFile)
        _KERNEL32_CloseHandle(hFileMappingObject)
        return 0
    iVar4 = _rd32(param_1 + 0x18) + pvVar3
    g_debug_record_cache.append([param_1, iVar4])
    g_debug_record_cache_count[0] = g_debug_record_cache_count[0] + 1
    return iVar4


# Backward-compatible native alias.
FUN_00457d80 = stackwalk_map_debug_record
