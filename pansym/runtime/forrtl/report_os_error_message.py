"""report_os_error_message (FUN_00456be0) — FORRTL OS-error-message helper:
FormatMessageA for the system error text, then console or GUI routing
(Pansym98.exe).

Native address range: 0x456be0 .. 0x456cec (exclusive end), 268 addresses,
19 basic blocks (Ghidra 12.2).
Native signature:  void FUN_00456be0(char *param_1,CHAR *param_2)   [cdecl]
Frame:             PUSH EBP; MOV EBP,ESP; SUB ESP,0x400 (local_404 buffer
                   at [EBP-0x400]); PUSH EBX/ESI
Globals touched:   DAT_0060795c (0x60795c, registered
                   g_user_exit_hook_present; here the console/GUI routing
                   mode flag of for_diags.c), DAT_0048a800 (0x48a800,
                   stderr FILE*), s_FormatMessage_failed_for_sysmem_m_00488f80
                   (0x488f80), s__s___s_00488fb4 (0x488fb4),
                   s__s___s_00488fbc (0x488fbc)
Calls:             FUN_0046ec3d (0x46ec3d, crt_sprintf1);
                   FUN_00456cf0 (0x456cf0, stderr_stream_init_once);
                   FUN_0046f6ff (0x46f6ff, crt_stream_locked_sprintf);
                   FUN_00459990 (0x459990); FUN_00478970 (0x478970);
                   FUN_00459a00 (0x459a00);
                   KERNEL32.FormatMessageA via IAT [0x47a050]
Callers:           0x456790 (error_semantics_dispatch)

Translation notes:
- OS-error-message helper: FormatMessageA(0x1200, NULL, error_code (the
  OS error code), 0, local_404, 0x400, NULL); on failure builds
  "FormatMessage failed for system message %u" through crt_sprintf1, else
  terminates at DVar3.  After stderr_stream_init_once, the console path
  (g_user_exit_hook_present == 0) prints "%s: %s" to g_stderr_stream_ptr
  (stderr); the GUI path mallocs len(prefix)+1+len(local_404) bytes,
  formats into it, and writes "Visual Fortran run-time error " plus the
  buffer through FUN_00478970, freeing the malloc when it was used.
- The two strlen idioms (~uVar5 and ~uVar6 - 1 after the do-while loops)
  are rendered by _strlen.
- String literals are _Ref placeholders; their exact bytes are not needed
  by the branch structure (UNRESOLVED contents per the Ghidra labels).


Moved from the flat ``port_sync/FUN_00456be0.py`` to
``pansym/runtime/forrtl/report_os_error_message.py`` (deep-refactor step 16,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_00456be0.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations

from pansym.native.crt_sprintf1 import crt_sprintf1  # native 0x46ec3d (CRT sprintf)
from pansym.runtime.forrtl.errors import stderr_stream_init_once  # native 0x456cf0
from pansym.native.crt_stream_locked_sprintf import crt_stream_locked_sprintf  # native 0x46f6ff
from pansym.native.heap import FUN_00459990  # native 0x459990 (this slice, later batch)
from pansym.native.report_error_ret0 import FUN_00478970  # native 0x478970 (this slice, later batch)
from pansym.runtime.forrtl.free_notify_callback import FUN_00459a00  # native 0x459a00 (this slice, later batch)


class _Ref:
    """Opaque native address marker (string literal in .rdata)."""
    __slots__ = ("addr", "note")

    def __init__(self, addr: int, note: str = "") -> None:
        self.addr = addr
        self.note = note

    def __repr__(self) -> str:
        return f"_Ref(0x{self.addr:08x})"


def _i32(x: int) -> int:
    """Wrap to signed 32-bit, modelling x86 32-bit register arithmetic."""
    x &= 0xFFFFFFFF
    return x - 0x100000000 if x & 0x80000000 else x


def _u32(x: int) -> int:
    """Unsigned 32-bit view of a value."""
    return x & 0xFFFFFFFF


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
    """Native strlen idiom (~uVar after the do-while)."""
    buf, off = _buf_base(cur)
    n = 0
    while buf[off + n] != 0:
        n += 1
    return n


# DAT_0060795c (0x60795c): int32 mode flag (module-level cell).  Registered
# name g_user_exit_hook_present (for_stop.c role); here it routes the
# console/GUI paths of for_diags.c.
g_user_exit_hook_present = [0]

# stderr FILE* at 0x48a800 (native initialised data; placeholder).
g_stderr_stream_ptr = [None]

S_FMTMSG_FAILED = _Ref(0x488F80,
                       "FormatMessage failed for system message %u")
S_SS_CONSOLE = _Ref(0x488FB4, "%s: %s")
S_SS_GUI = _Ref(0x488FBC, "%s: %s")


# ---------------------------------------------------------------------------
# KERNEL32 imports (external to the binary).  IAT slot:
#   dword [0x47a050] -> FormatMessageA
_KERNEL32_RESULT = {"FormatMessageA": 0}


def _KERNEL32_FormatMessageA(dwFlags: int, lpSource, dwMessageId: int,
                             dwLanguageId: int, lpBuffer, nSize: int,
                             Arguments) -> int:
    """IAT 0x47a050: KERNEL32.FormatMessageA(...) -> DWORD.

    Stub returns the configured count; 0 exercises the failure branch.
    """
    return _KERNEL32_RESULT["FormatMessageA"]


def report_os_error_message(prefix, error_code) -> None:
    """Mirror of 0x456be0..0x456ceb.

    prefix: message-prefix string cursor; error_code: OS error code.
    """
    pCVar2 = error_code
    local_404 = bytearray(1024)
    # 0x456bf7-0x456c11: FormatMessageA(0x1200, 0, error_code, 0, ...)
    DVar3 = _KERNEL32_FormatMessageA(0x1200, None, _u32(error_code), 0,
                                     ("PTR", local_404, 0), 0x400, None)
    if DVar3 == 0:
        crt_sprintf1(("PTR", local_404, 0), S_FMTMSG_FAILED, pCVar2)
    else:
        local_404[DVar3] = 0
    stderr_stream_init_once()
    if g_user_exit_hook_present[0] == 0:
        crt_stream_locked_sprintf(g_stderr_stream_ptr, S_SS_CONSOLE, prefix,
                                  ("PTR", local_404, 0))
        return
    uVar5 = _strlen(prefix)
    uVar6 = _strlen(("PTR", local_404, 0))
    # 0x456c84: FUN_00459990(~uVar5 + (~uVar6 - 1), 0, &error_code)
    _out = [None]
    iVar4 = FUN_00459990((uVar5 + 1) + uVar6, 0, _out)
    if iVar4 == 0:
        error_code = _out[0]
        crt_sprintf1(error_code, S_SS_GUI, prefix, ("PTR", local_404, 0))
    else:
        error_code = ("PTR", local_404, 0)
    FUN_00478970(error_code, "Visual Fortran run-time error ", 0x2010)
    if iVar4 == 0:
        FUN_00459a00(error_code)
    return


# Backward-compat alias: callers import the raw name.
FUN_00456be0 = report_os_error_message
