"""error_banner_dispatch (FUN_00458b30) — GUI/console error-banner
dispatcher: first appends the message to the FOR_DIAGNOSTIC_LOG_FILE (env
lookup -> fopen "a" -> fprintf "%s" -> fclose) when the env var is set;
then, unless FOR_DISABLE_DIAGNOSTIC_DISPLAY is set, either writes the
banner via FUN_00478970 (console paths, caption "Visual Fortran run-time
error " when param_1 == 0 else "run-time error ", style 0x2010), or, when
FUN_00458c60() == 2, shows it with user32!MessageBoxA(0, param_2, caption,
0x12010); failure paths log the message to the stderr FILE* cell at
0x48a800 with the "%s" formats at 0x489a78/0x489a7c/0x489a80
(Pansym98.exe FORRTL diagnostics).

Native address range: 0x458b30 .. 0x458c58 (exclusive end), 296 addresses,
32 basic blocks (Ghidra 12.2).
Native signature:  undefined4 FUN_00458b30(int param_1,undefined4 param_2)
                    [cdecl]
Frame:             PUSH EBP; MOV EBP,ESP; PUSH ESI/EDI
Globals touched:   g_console_gui_mode_flag (0x60795c int flag),
                   g_stderr_file_cell (0x48a800 FILE* cell for
                   crt_stream_locked_sprintf), string literals at
                   0x47b2f0/0x47b310/0x489a20..0x489a84
Calls:             FUN_0046e42e (0x46e42e, getenv, pending polish);
                   crt_stream_lockflag_wire (0x46fdaf, fopen);
                   crt_stream_locked_sprintf (0x46f6ff, fprintf);
                   crt_fclose_core (0x46fd39, fclose);
                   FUN_0045bde0 (0x45bde0, env-flag probe, pending polish);
                   FUN_00478970 (0x478970, banner writer, pending polish);
                   FUN_00458c60 (0x458c60, display-mode probe, pending
                   polish);
                   KERNEL32.LoadLibraryA via IAT [0x47a024];
                   KERNEL32.GetProcAddress via IAT [0x47a020] (MessageBoxA)
Callers:           forrtl_error_formatter (0x456d50)

Translation notes (facts preserved from the literal translation):
- String literals were read verbatim from the binary (PE section read;
  file offset == VA - 0x400000 in .data/.rdata).
- KERNEL32 stubs follow the FUN_00476d28 convention (LoadLibraryA /
  GetProcAddress return 0, so the MessageBoxA path short-circuits to the
  0x489a78 log in a stub run).
- The indirect MessageBoxA call is modelled by _user32_MessageBoxA
  returning 0 (placeholder), matching the native iVar1 == 0 failure path.


Moved from the flat ``port_sync/FUN_00458b30.py`` to
``pansym/runtime/forrtl/error_banner_dispatch.py`` (deep-refactor step 16,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_00458b30.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations

from pansym.native.crt_getenv import FUN_0046e42e  # native 0x46e42e (getenv; pending polish)
from pansym.native.crt_stream_lockflag_wire import crt_stream_lockflag_wire  # native 0x46fdaf (fopen)
from pansym.native.crt_stream_locked_sprintf import crt_stream_locked_sprintf  # native 0x46f6ff (fprintf)
from pansym.native.crt_fclose_core import crt_fclose_core  # native 0x46fd39 (fclose)
from pansym.runtime.forrtl.deref_logical_string_test import FUN_0045bde0  # native 0x45bde0 (pending polish)
from pansym.native.report_error_ret0 import FUN_00478970  # native 0x478970 (pending polish)
from pansym.runtime.forrtl.errors import FUN_00458c60  # native 0x458c60 (pending polish)


def _buf_base(p):
    """Normalize a ("PTR", buf, off) tuple / raw bytearray to (buf, off).

    Accepts both the 3-tuple ("PTR", buf, off) cursor shape and the
    bare (buf, off) 2-tuple."""
    if isinstance(p, tuple):
        if len(p) >= 3 and p[0] == "PTR":
            return p[1], p[2]
        return p[0], p[1]
    return p, 0


# 0x60795c: int32 console/GUI routing mode flag (module-level cell).
g_console_gui_mode_flag = [0]
# 0x48a800: FILE* cell used by the crt_stream_locked_sprintf log paths.
g_stderr_file_cell = [0]

S_MSGBOXA_00489A20 = b"MessageBoxA\x00"
S_LOGFILE_00489A2C = b"FOR_DIAGNOSTIC_LOG_FILE\x00"
S_MODE_A_00489A44 = b"a\x00\x00\x00\x00"
S_FMT_S_00489A48 = b"%s\x00\x00"
S_NODISPLAY_00489A4C = b"FOR_DISABLE_DIAGNOSTIC_DISPLAY\x00"
S_USER32_00489A6C = b"user32.dll\x00"
S_FMT_S_00489A78 = b"%s\x00"
S_FMT_S_00489A7C = b"%s\x00"
S_FMT_S_00489A80 = b"%s\x00"
S_VISUAL_0047B2F0 = b"Visual Fortran run-time error \x00\x00"
S_RUNTIME_0047B310 = b"run-time error \x00"

_KERNEL32_RESULT = {"LoadLibraryA": 0, "GetProcAddress": 0}


def _KERNEL32_LoadLibraryA(lpLibFileName: bytes) -> int:
    """KERNEL32.LoadLibraryA via IAT [0x47a024]; placeholder stub."""
    return _KERNEL32_RESULT["LoadLibraryA"]


def _KERNEL32_GetProcAddress(hModule: int, lpProcName: bytes) -> int:
    """KERNEL32.GetProcAddress via IAT [0x47a020]; placeholder stub."""
    return _KERNEL32_RESULT["GetProcAddress"]


def _user32_MessageBoxA(hWnd: int, lpText, lpCaption: bytes,
                        uType: int) -> int:
    """Indirect call through the MessageBoxA FARPROC; placeholder stub."""
    return 0


def error_banner_dispatch(param_1: int, param_2) -> int:
    """Mirror of 0x458b30..0x458c57 (see docstring)."""
    iVar1 = FUN_0046e42e(S_LOGFILE_00489A2C)
    if iVar1 != 0:
        iVar1 = crt_stream_lockflag_wire(iVar1, S_MODE_A_00489A44)
        if iVar1 != 0:
            crt_stream_locked_sprintf(iVar1, S_FMT_S_00489A48, param_2)
            crt_fclose_core(iVar1)
    iVar1 = FUN_0045bde0(S_NODISPLAY_00489A4C)
    if iVar1 == 0:
        if g_console_gui_mode_flag[0] != 0:
            if param_1 == 0:
                FUN_00478970(param_2, S_VISUAL_0047B2F0, 0x2010)
                return 0
            FUN_00478970(param_2, S_RUNTIME_0047B310, 0x2010)
            return 0
        iVar1 = FUN_00458c60()
        if iVar1 == 2:
            hModule = _KERNEL32_LoadLibraryA(S_USER32_00489A6C)
            pFVar2 = 0
            if hModule != 0:
                pFVar2 = _KERNEL32_GetProcAddress(hModule,
                                                  S_MSGBOXA_00489A20)
            if hModule == 0 or pFVar2 == 0:
                crt_stream_locked_sprintf(g_stderr_file_cell,
                                          S_FMT_S_00489A78, param_2)
                return 0
            pcVar3 = S_VISUAL_0047B2F0
            if param_1 != 0:
                pcVar3 = S_RUNTIME_0047B310
            iVar1 = _user32_MessageBoxA(0, param_2, pcVar3, 0x12010)
            if iVar1 == 0:
                crt_stream_locked_sprintf(g_stderr_file_cell,
                                          S_FMT_S_00489A7C, param_2)
                return 0
            return 0
        crt_stream_locked_sprintf(g_stderr_file_cell, S_FMT_S_00489A80,
                                  param_2)
    return 0


# Backward-compatible native aliases.
FUN_00458b30 = error_banner_dispatch
