"""pc_module_name_resolve (FUN_00458570) — resolves the module file name for
the PC value *param_1 (VirtualQuery AllocationBase -> GetModuleFileNameA)
and copies it (strlen bytes, NUL NOT included) into param_2; copies the 7
bytes "Unknown" when VirtualQuery fails or GetModuleFileNameA returns 0.
Always returns 0 (Pansym98.exe FORRTL stack-trace support).

Native address range: 0x458570 .. 0x45862d (exclusive end), 189 addresses,
7 basic blocks (Ghidra 12.2).
Native signature:  undefined4 FUN_00458570(undefined4 *param_1,char *param_2)
                    [cdecl]
Frame:             PUSH EBP; MOV EBP,ESP; PUSH ESI/EDI
Globals touched:   g_pc_query_mbi (0x604020, MEMORY_BASIC_INFORMATION
                   block, 0x1c bytes; +0x04 AllocationBase read as
                   0x604024), g_module_path_buffer (0x6071e0, 0x104-byte
                   module path buffer, 0x41 dwords zeroed before use),
                   s_Unknown_0047b2e8 (0x47b2e8, "Unknown")
Calls:             KERNEL32.VirtualQuery via IAT [0x47a064];
                   KERNEL32.GetModuleFileNameA via IAT [0x47a060]
Callers:           stack_trace_frame_render (0x457f20)

Translation notes (facts preserved from the literal translation):
- The native copy loops move exactly strlen bytes (dword (len >> 2) then
  byte (len & 3) chunks); no terminator is written by this function.
- KERNEL32 stubs follow the FUN_00476d28 convention: module-local
  _KERNEL32_* functions returning configured placeholder results (0 for
  VirtualQuery/GetModuleFileNameA, so the "Unknown" fallback path is the
  static default).


Moved from the flat ``port_sync/FUN_00458570.py`` to
``pansym/runtime/forrtl/pc_module_name_resolve.py`` (deep-refactor step 16,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_00458570.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations


def _buf_base(p):
    """Normalize a ("PTR", buf, off) tuple / raw bytearray to (buf, off).

    Accepts both the 3-tuple ("PTR", buf, off) cursor shape and the
    bare (buf, off) 2-tuple."""
    if isinstance(p, tuple):
        if len(p) >= 3 and p[0] == "PTR":
            return p[1], p[2]
        return p[0], p[1]
    return p, 0


def _strlen(cur) -> int:
    """Native SCASB strlen idiom."""
    buf, off = _buf_base(cur)
    n = 0
    while buf[off + n] != 0:
        n += 1
    return n


def _g32(buf: bytearray, off: int) -> int:
    x = int.from_bytes(buf[off:off + 4], "little")
    return x - 0x100000000 if x & 0x80000000 else x


# MEMORY_BASIC_INFORMATION block at 0x604020 (filled by VirtualQuery).
g_pc_query_mbi = bytearray(0x1C)
# Module path buffer at 0x6071e0 (0x41 dwords zeroed, then GetModuleFileNameA).
g_module_path_buffer = bytearray(0x104)
S_UNKNOWN_0047B2E8 = b"Unknown\x00"

_KERNEL32_RESULT = {"VirtualQuery": 0, "GetModuleFileNameA": 0}


def _KERNEL32_VirtualQuery(lpAddress: int, lpBuffer: bytearray,
                           dwLength: int) -> int:
    """KERNEL32.VirtualQuery via IAT [0x47a064]; placeholder stub."""
    return _KERNEL32_RESULT["VirtualQuery"]


def _KERNEL32_GetModuleFileNameA(hModule: int, lpFilename: bytearray,
                                 nSize: int) -> int:
    """KERNEL32.GetModuleFileNameA via IAT [0x47a060]; placeholder stub."""
    return _KERNEL32_RESULT["GetModuleFileNameA"]


def _copy_bytes(dst_buf: bytearray, dst_off: int, src: bytes,
                n: int) -> int:
    """Native dword (n >> 2) + byte (n & 3) copy loop."""
    nd = n >> 2
    for _i in range(nd):
        dst_buf[dst_off:dst_off + 4] = src[_i * 4:_i * 4 + 4]
        dst_off += 4
    for _i in range(n & 3):
        dst_buf[dst_off] = src[nd * 4 + _i]
        dst_off += 1
    return dst_off


def pc_module_name_resolve(param_1, param_2) -> int:
    """Mirror of 0x458570..0x45862c (see docstring)."""
    pbuf, poff = _buf_base(param_2)
    SVar2 = _KERNEL32_VirtualQuery(_g32(*_buf_base(param_1)),
                                   g_pc_query_mbi, 0x1C)
    if SVar2 != 0:
        # STOSD.REP: zero 0x41 dwords at 0x6071e0
        for _i in range(0x41):
            g_module_path_buffer[_i * 4:_i * 4 + 4] = b"\x00\x00\x00\x00"
        DVar3 = _KERNEL32_GetModuleFileNameA(_g32(g_pc_query_mbi, 0x4),
                                             g_module_path_buffer, 0x104)
        if DVar3 != 0:
            uVar4 = _strlen(g_module_path_buffer)
            _copy_bytes(pbuf, poff, bytes(g_module_path_buffer), uVar4)
            return 0
        # GetModuleFileNameA == 0: copy "Unknown" (7 bytes, no NUL)
        _copy_bytes(pbuf, poff, S_UNKNOWN_0047B2E8,
                    _strlen(S_UNKNOWN_0047B2E8))
        return 0
    # VirtualQuery == 0: copy "Unknown" (7 bytes, no NUL)
    _copy_bytes(pbuf, poff, S_UNKNOWN_0047B2E8, _strlen(S_UNKNOWN_0047B2E8))
    return 0


# Backward-compatible native aliases.
FUN_00458570 = pc_module_name_resolve
