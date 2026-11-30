"""stack_trace_emit_imagehlp (FUN_00457710) — FORRTL stack-trace emitter:
loads imagehlp.dll, resolves StackWalk/SymInitialize/SymCleanup/
SymFunctionTableAccess/ImagehlpApiVersionEx, walks the stack through
StackWalk with the FUN_00457b80/0x457c80/0x457c20 callback triple, lets
FUN_00457f20 render each frame into param_2, then appends the
"Incrementally linked image" notice when the append flag was set.

Native address range: 0x457710 .. 0x457b71 (exclusive end), 986 addresses,
54 basic blocks (Ghidra 12.2).
Native signature:  undefined4 FUN_00457710(undefined4 *param_1,char *param_2)
                    [cdecl]
Frame:             PUSH EBP; MOV EBP,ESP; SEH prologue (PUSH -1 / PUSH
                   0x47b320 scopetable / PUSH 0x46fa94 handler / MOV
                   FS:[0],ESP); SUB ESP,0x58 (locals [EBP-0x54]=0x4890d0,
                   [EBP-0x40]=0x489108 dead store, [EBP-0x38]=FUN_00458c90
                   result, [EBP-0x48]=saved EBP, [EBP-0x50]=saved ESP,
                   [EBP-0x1c]=CS word, [EBP-0x28]=SS word, [EBP-0x30]=1
                   then env flag, [EBP-0x3c]=local_40, [EBP-0x34]=frame
                   counter, [EBP-0x2c]=append flag, [EBP-0x24]=GetLastError,
                   [EBP-0x20]=StackWalk result, [EBP-0x4]=SEH try level);
                   PUSH EBX/ESI/EDI
Globals touched:   g_imagehlp_module_handle (0x26c81f4) +
                   g_imagehlp_pfn_stack_walk / g_imagehlp_pfn_sym_initialize /
                   g_imagehlp_pfn_sym_cleanup / g_imagehlp_pfn_api_version_ex /
                   g_imagehlp_pfn_function_table_access (FARPROC cells at
                   0x26c81f0..0x26c8207), g_stackwalk_frame_block (0x606310,
                   0x1d dwords, fields at +0x04/+0x08/+0x0c/+0x14/+0x18/
                   +0x1c/+0x24/+0x28; +0x0c is the loop-continue dword),
                   g_stackwalk_context_block (0x604040, 0xb3 dwords),
                   g_imagehlp_api_version (0x6071d8, 4 words),
                   g_emit_buffer_remaining (0x48a7e4 LF counter),
                   g_emit_buffer_cursor (0x48a7e0 LF buffer cursor).
Calls:             FUN_00458c90 (0x458c90); KERNEL32.LoadLibraryA via IAT
                   [0x47a024]; KERNEL32.GetProcAddress via IAT [0x47a020];
                   FUN_0045bde0 (0x45bde0); FUN_00458290 (0x458290);
                   KERNEL32.GetCurrentProcess via IAT [0x47a01c];
                   KERNEL32.GetCurrentThread via IAT [0x47a05c];
                   KERNEL32.SetLastError via IAT [0x47a030];
                   KERNEL32.GetLastError via IAT [0x47a004];
                   ImagehlpApiVersionEx via g_imagehlp_pfn_api_version_ex;
                   StackWalk via g_imagehlp_pfn_stack_walk (callback args
                   FUN_00457b80/0x457c80/0x457c20); FUN_00457f20 (0x457f20);
                   crt_flsbuf (0x46f886); SymCleanup via
                   g_imagehlp_pfn_sym_cleanup; KERNEL32.FreeLibrary via IAT
                   [0x47a058].
Callers:           forrtl_error_formatter (0x456d50).

Translation notes:
- SEH prologue/epilogue (FS:[0] chain with scopetable 0x47b320 and handler
  0x46fa94, try-level local_8) is modelled by saving/restoring the
  module-level _SEH_EXCEPTIONLIST cell; the native handler body is not part
  of this function.
- The CS/SS words captured into local_20/local_2c are runtime segment
  register values; they are modelled as 0 placeholders (UNRESOLVED: actual
  CS/SS values are unknowable statically).
- String literals at 0x4890d0..0x4891b6 were read from the binary via a
  targeted REA spot-check (read_bytes at 0x4890d0, 240 bytes) and are
  embedded verbatim below.
- The dead store [EBP-0x40] = 0x489108 ("\nStack trace terminated
  abnormally.\n") is kept for fidelity; the dword is never read.
- FUN_00458290(param_1[1], param_2) runs only when **param_1 != 0 and the
  FOR_ENABLE_VERBOSE_STACK_TRACE env flag is UNSET (asm TEST EAX,EAX /
  JZ: local_30 = 1 when FUN_0045bde0 returns nonzero, and the call is
  skipped when local_30 != 0).  The pseudocode renders the same test as
  `(local_40 != 0) && (iVar3 != 0)` because Ghidra merged [EBP-0x30] into
  iVar3; the disassembly is authoritative.
- ImagehlpApiVersionEx fills the API_VERSION block at 0x6071d8 (words
  {7,0,0,0} pre-set); the call is skipped when g_imagehlp_pfn_api_version_ex
  == 0.
- The StackWalk loop calls (*g_imagehlp_pfn_stack_walk)(0x14c, process,
  thread, &g_stackwalk_frame_block, &g_stackwalk_context_block,
  FUN_00457b80, FUN_00457c80, FUN_00457c20, 0) and breaks to LAB_00457ac3
  (skipping the GetLastError/LF emit) when FUN_00457f20 returns 0 or the
  loop-continue dword at frame block +0x0c is 0.
- The LF emit after a normal loop exit is the standard buffered-byte idiom:
  decrement g_emit_buffer_remaining; if it went negative call
  crt_flsbuf(10, &g_emit_buffer_cursor), else store 10 at the cursor and
  bump it.
- The trailing append (append-flag == 1) copies the
  "\nIncrementally linked image--PC correlation disabled.\n" prefix (NUL
  included) to param_2 either at param_2+strlen(param_2) or, when
  0x4000 - strlen(param_2) < strlen(prefix)+1 (signed JL), truncated at
  param_2 + 0x3fff - strlen(prefix); dword (SHR 2) then byte (AND 3) copies.
- KERNEL32 stubs follow the FUN_00476d28 convention: module-local
  _KERNEL32_* functions returning configured placeholder results (0 for
  LoadLibraryA/GetProcAddress handles, so the imagehlp block is statically
  skipped; the FARPROC cells are then never called in a stub run).
- The FARPROC cells hold native code addresses; in a stub run they are 0
  and the guard tests skip the calls, matching the native short-circuit.


Moved from the flat ``port_sync/FUN_00457710.py`` to
``pansym/runtime/forrtl/stack_trace_emit_imagehlp.py`` (deep-refactor step 16,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_00457710.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations

from pansym.runtime.forrtl.errors import FUN_00458c90  # native 0x458c90 (pending polish)
from pansym.runtime.forrtl.deref_logical_string_test import FUN_0045bde0  # native 0x45bde0 (pending polish)
from pansym.runtime.forrtl.errors import FUN_00458290  # native 0x458290 (pending polish)
from pansym.runtime.forrtl.stack_trace_frame_render import FUN_00457f20  # native 0x457f20 (pending polish)
from pansym.native.crt_flsbuf import crt_flsbuf  # native 0x46f886 (polished)
# StackWalk callbacks (other slices): referenced by address only.
from pansym.runtime.forrtl.stackwalk_read_memory import FUN_00457b80  # native 0x457b80 (pending polish)
from pansym.runtime.forrtl.stackwalk_function_table_access import FUN_00457c80  # native 0x457c80 (pending polish)
from pansym.runtime.forrtl.stackwalk_module_base_probe import FUN_00457c20  # native 0x457c20 (pending polish)


class _Ref:
    """Opaque native address marker (string literal in .rdata)."""
    __slots__ = ("addr", "note")

    def __init__(self, addr: int, note: str = ""):
        self.addr = addr
        self.note = note

    def __repr__(self):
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
    """Native SCASB strlen idiom."""
    buf, off = _buf_base(cur)
    n = 0
    while buf[off + n] != 0:
        n += 1
    return n


def _g16(buf, off: int) -> int:
    return buf[off] | (buf[off + 1] << 8)


def _p16(buf, off: int, val: int) -> None:
    v = val & 0xFFFF
    buf[off] = v & 0xFF
    buf[off + 1] = (v >> 8) & 0xFF


def _g32(buf, off: int) -> int:
    return _i32(int.from_bytes(buf[off:off + 4], "little"))


def _p32(buf, off: int, val: int) -> None:
    buf[off:off + 4] = _u32(val).to_bytes(4, "little")


# --- string literals at 0x4890d0..0x4891b6 (REA read_bytes 0x4890d0, 240 B)
S_INCREMENTAL_LINK_MSG_004890D0 = (
    b"\nIncrementally linked image--PC correlation disabled.\n\x00"
)
S_STACK_TRACE_TERM_MSG_00489108 = b"\nStack trace terminated abnormally.\n\x00"  # dead store
S_IMAGEHLP_DLL_00489130 = b"imagehlp.dll\x00"
S_STACKWALK_PROC_00489140 = b"StackWalk\x00"
S_SYMINITIALIZE_PROC_0048914C = b"SymInitialize\x00"
S_SYMCLEANUP_PROC_0048915C = b"SymCleanup\x00\x00"
S_APIVERSIONEX_PROC_00489168 = b"ImagehlpApiVersionEx\x00"
S_FUNCTABLEACCESS_PROC_00489180 = b"SymFunctionTableAccess\x00"
S_VERBOSE_TRACE_ENV_00489198 = b"FOR_ENABLE_VERBOSE_STACK_TRACE\x00"

# --- module-level native globals
# SEH chain head (native FS:[0]).
_SEH_EXCEPTIONLIST = [None]

# imagehlp.dll HMODULE + FARPROC cells at 0x26c81f0..0x26c8207.
g_imagehlp_module_handle = [0]                 # LoadLibraryA result (0x26c81f4)
g_imagehlp_pfn_stack_walk = [0]                # GetProcAddress: StackWalk (0x26c81f0)
g_imagehlp_pfn_sym_initialize = [0]            # GetProcAddress: SymInitialize (0x26c81f8)
g_imagehlp_pfn_sym_cleanup = [0]               # GetProcAddress: SymCleanup (0x26c8200)
g_imagehlp_pfn_api_version_ex = [0]            # GetProcAddress: ImagehlpApiVersionEx (0x26c81fc)
g_imagehlp_pfn_function_table_access = [0]     # GetProcAddress: SymFunctionTableAccess (0x26c8204)

# StackWalk frame block at 0x606310 (0x1d dwords zeroed by STOSD.REP).
g_stackwalk_frame_block = bytearray(0x1D * 4)
# Context block at 0x604040 (0xb3 dwords zeroed when local_40 == 0).
g_stackwalk_context_block = bytearray(0xB3 * 4)
# API_VERSION block at 0x6071d8 (4 words).
g_imagehlp_api_version = bytearray(8)
# Buffered-LF cursor state at 0x48a7e0/0x48a7e4.
g_emit_buffer_cursor = ["PTR", bytearray(4096), 0]  # native &0x48a7e0 cell
g_emit_buffer_remaining = [0]                  # remaining-bytes counter (0x48a7e4)

# UNRESOLVED: native CS/SS segment values are runtime register values.
_NATIVE_CS = 0
_NATIVE_SS = 0

_KERNEL32_RESULT = {
    "LoadLibraryA": 0,
    "GetProcAddress": 0,
    "GetCurrentProcess": 0,
    "GetCurrentThread": 0,
    "SetLastError": 0,
    "GetLastError": 0,
    "FreeLibrary": 1,
}


def _KERNEL32_LoadLibraryA(lpLibFileName) -> int:
    """KERNEL32.LoadLibraryA via IAT [0x47a024]; placeholder stub."""
    return _KERNEL32_RESULT["LoadLibraryA"]


def _KERNEL32_GetProcAddress(hModule, lpProcName) -> int:
    """KERNEL32.GetProcAddress via IAT [0x47a020]; placeholder stub."""
    return _KERNEL32_RESULT["GetProcAddress"]


def _KERNEL32_GetCurrentProcess() -> int:
    """KERNEL32.GetCurrentProcess via IAT [0x47a01c]; placeholder stub."""
    return _KERNEL32_RESULT["GetCurrentProcess"]


def _KERNEL32_GetCurrentThread() -> int:
    """KERNEL32.GetCurrentThread via IAT [0x47a05c]; placeholder stub."""
    return _KERNEL32_RESULT["GetCurrentThread"]


def _KERNEL32_SetLastError(dwErrCode) -> None:
    """KERNEL32.SetLastError via IAT [0x47a030]; placeholder stub."""
    return _KERNEL32_RESULT["SetLastError"]


def _KERNEL32_GetLastError() -> int:
    """KERNEL32.GetLastError via IAT [0x47a004]; placeholder stub."""
    return _KERNEL32_RESULT["GetLastError"]


def _KERNEL32_FreeLibrary(hLibModule) -> int:
    """KERNEL32.FreeLibrary via IAT [0x47a058]; placeholder stub."""
    return _KERNEL32_RESULT["FreeLibrary"]


def _imagehlp_StackWalk(MachineType, hProcess, hThread, StackFrame,
                        ContextRecord, ReadMemoryRoutine,
                        FunctionTableAccessRoutine, GetModuleBaseRoutine,
                        Translator):
    """Indirect call through g_imagehlp_pfn_stack_walk (imagehlp StackWalk).

    UNRESOLVED: the FARPROC is an opaque native address; in a stub run the
    cell is 0 and this is never reached.  Returns 0 to end the walk.
    """
    return 0


def _imagehlp_SymInitialize(hProcess, UserSearchPath, fInvadeProcess):
    """Indirect call through g_imagehlp_pfn_sym_initialize (imagehlp SymInitialize)."""
    return 0


def _imagehlp_SymCleanup(hProcess):
    """Indirect call through g_imagehlp_pfn_sym_cleanup (imagehlp SymCleanup)."""
    return 0


def _imagehlp_ImagehlpApiVersionEx(App):
    """Indirect call through g_imagehlp_pfn_api_version_ex (ImagehlpApiVersionEx)."""
    return None


def stack_trace_emit_imagehlp(param_1, param_2) -> int:
    """Mirror of 0x457710..0x457b70 (see docstring)."""
    # SEH prologue: PUSH -1 / PUSH 0x47b320 / PUSH 0x46fa94 / FS:[0]=&local_14
    _saved_exceptionlist = _SEH_EXCEPTIONLIST[0]
    local_8 = -0x1  # native try level (PUSH -1)
    _SEH_EXCEPTIONLIST[0] = (local_8, 0x47B320, 0x46FA94, _saved_exceptionlist)

    local_58 = ("PTR", S_INCREMENTAL_LINK_MSG_004890D0, 0)  # [EBP-0x54] = 0x4890d0
    _dead_store = ("PTR", S_STACK_TRACE_TERM_MSG_00489108, 0)  # [EBP-0x40] = 0x489108 (never read)
    local_20 = _NATIVE_CS  # MOV word ptr [EBP-0x1c],CS (UNRESOLVED placeholder)
    local_2c = _NATIVE_SS  # MOV word ptr [EBP-0x28],SS (UNRESOLVED placeholder)

    uVar2 = FUN_00458c90()
    local_14_saved_esp_ebp = None  # native [EBP-0x48]/[EBP-0x50] save of EBP/ESP

    g_imagehlp_module_handle[0] = 0
    g_imagehlp_module_handle[0] = _KERNEL32_LoadLibraryA(S_IMAGEHLP_DLL_00489130)
    if g_imagehlp_module_handle[0] != 0:
        g_imagehlp_pfn_stack_walk[0] = 0
        g_imagehlp_pfn_sym_initialize[0] = 0
        g_imagehlp_pfn_sym_cleanup[0] = 0
        g_imagehlp_pfn_api_version_ex[0] = 0
        g_imagehlp_pfn_function_table_access[0] = 0
        g_imagehlp_pfn_stack_walk[0] = _KERNEL32_GetProcAddress(g_imagehlp_module_handle[0], S_STACKWALK_PROC_00489140)
        g_imagehlp_pfn_sym_initialize[0] = _KERNEL32_GetProcAddress(g_imagehlp_module_handle[0], S_SYMINITIALIZE_PROC_0048914C)
        g_imagehlp_pfn_sym_cleanup[0] = _KERNEL32_GetProcAddress(g_imagehlp_module_handle[0], S_SYMCLEANUP_PROC_0048915C)
        g_imagehlp_pfn_api_version_ex[0] = _KERNEL32_GetProcAddress(g_imagehlp_module_handle[0], S_APIVERSIONEX_PROC_00489168)
        g_imagehlp_pfn_function_table_access[0] = _KERNEL32_GetProcAddress(g_imagehlp_module_handle[0], S_FUNCTABLEACCESS_PROC_00489180)
        if ((((g_imagehlp_pfn_stack_walk[0] != 0) and (g_imagehlp_pfn_sym_initialize[0] != 0)) and
             (g_imagehlp_pfn_sym_cleanup[0] != 0)) and (g_imagehlp_pfn_function_table_access[0] != 0)):
            local_30 = 1
            iVar3 = FUN_0045bde0(S_VERBOSE_TRACE_ENV_00489198)
            if iVar3 == 0:
                local_30 = 0
            local_40 = 0
            if param_1 is not None and param_1 != 0:
                # native MOV ECX,[ESI]; MOV EDX,[ECX] (**param_1)
                local_40 = param_1[0][0] if isinstance(param_1[0], list) else 0
            if (local_40 != 0) and (local_30 == 0):
                FUN_00458290(param_1[1], param_2)
            pvVar4 = _KERNEL32_GetCurrentProcess()
            pvVar5 = _KERNEL32_GetCurrentThread()
            _KERNEL32_SetLastError(0)
            iVar6 = _imagehlp_SymInitialize(pvVar4, 0, 1)
            if iVar6 == 0:
                _KERNEL32_GetLastError()
            # STOSD.REP: zero 0x1d dwords at 0x606310
            for _i in range(0x1D):
                _p32(g_stackwalk_frame_block, _i * 4, 0)
            _p32(g_stackwalk_frame_block, 0x08, 3)   # +0x08 = 3
            _p32(g_stackwalk_frame_block, 0x2C, 3)   # +0x2c = 3
            _p32(g_stackwalk_frame_block, 0x20, 3)   # +0x20 = 3
            if local_40 == 0:
                # STOSD.REP: zero 0xb3 dwords at 0x604040
                for _i in range(0xB3):
                    _p32(g_stackwalk_context_block, _i * 4, 0)
                _p16(g_stackwalk_frame_block, 0x04, local_20)  # +0x04 word = CS
                _p16(g_stackwalk_frame_block, 0x28, local_2c)  # +0x28 word = SS
                _p32(g_stackwalk_frame_block, 0x00, uVar2)     # +0x00 = FUN_00458c90 result
                # +0x18 = saved EBP, +0x24 = saved ESP
                _p32(g_stackwalk_frame_block, 0x18, 0)  # UNRESOLVED: native saved EBP
                _p32(g_stackwalk_frame_block, 0x24, 0)  # UNRESOLVED: native saved ESP
            else:
                ctx = param_1[1]  # native block pointer (dword fields)
                cbuf, coff = _buf_base(ctx)
                _p16(g_stackwalk_frame_block, 0x04, _g16(cbuf, coff + 0xBC))
                _p16(g_stackwalk_frame_block, 0x28, _g16(cbuf, coff + 200))
                local_2c = _g16(cbuf, coff + 200)
                _p32(g_stackwalk_frame_block, 0x00, _g32(cbuf, coff + 0xB8))
                _p32(g_stackwalk_frame_block, 0x18, _g32(cbuf, coff + 0xB4))
                _p32(g_stackwalk_frame_block, 0x24, _g32(cbuf, coff + 0xC4))
            # API_VERSION at 0x6071d8: {7,0,0,0}
            _p16(g_imagehlp_api_version, 0, 7)
            _p16(g_imagehlp_api_version, 2, 0)
            _p16(g_imagehlp_api_version, 4, 0)
            _p16(g_imagehlp_api_version, 6, 0)
            _p16(g_stackwalk_frame_block, 0x1C, local_2c)  # +0x1c = local_2c
            if g_imagehlp_pfn_api_version_ex[0] != 0:
                _imagehlp_ImagehlpApiVersionEx(g_imagehlp_api_version)
            local_8 = 0
            iVar6 = 0
            append_flag = [0]  # native [EBP-0x2c] cell (passed as &flag to FUN_00457f20)
            local_24 = 0
            _to_ac3 = False
            while True:
                local_24 = _imagehlp_StackWalk(
                    0x14C, pvVar4, pvVar5, g_stackwalk_frame_block,
                    g_stackwalk_context_block,
                    FUN_00457b80, FUN_00457c80, FUN_00457c20, 0)
                if local_24 == 0:
                    break
                iVar7 = FUN_00457f20(g_stackwalk_frame_block, iVar3 == 0, iVar6,
                                     param_2, append_flag)
                if (iVar7 == 0) or (_g32(g_stackwalk_frame_block, 0x0C) == 0):  # +0x0c loop-continue
                    _to_ac3 = True  # native JZ chain to LAB_00457ac3
                    break
                iVar6 = iVar6 + 1
            if not _to_ac3:
                local_28 = _KERNEL32_GetLastError()
                g_emit_buffer_remaining[0] = g_emit_buffer_remaining[0] + -1
                if g_emit_buffer_remaining[0] < 0:
                    crt_flsbuf(10, g_emit_buffer_cursor)
                else:
                    g_emit_buffer_cursor[1][g_emit_buffer_cursor[2]] = 10
                    g_emit_buffer_cursor[2] = g_emit_buffer_cursor[2] + 1  # native INC dword ptr [0x48a7e0]
            # LAB_00457ac3:
            local_8 = -0x1
            if append_flag[0] == 1:
                pbuf, poff = _buf_base(local_58)
                uVar8 = _strlen((pbuf, poff))       # strlen(prefix)
                uVar9 = _strlen(param_2)            # strlen(param_2)
                if _i32(0x4000 - uVar9) < _i32(uVar8 + 1):
                    # truncation path (native JL 0x457b20): dest fits 0x4000
                    uVar10 = uVar8 + 1
                    sbuf = pbuf
                    soff = poff
                    dbuf, doff = _buf_base(param_2)
                    doff = doff + (0x3FFF - uVar8)
                else:
                    # append at end of param_2
                    uVar10 = uVar8 + 1
                    sbuf = pbuf
                    soff = poff
                    dbuf, doff = _buf_base(param_2)
                    doff = doff + uVar9
                # dword copy of (uVar10 >> 2) dwords, then (uVar10 & 3) bytes
                nd = uVar10 >> 2
                for _i in range(nd):
                    dbuf[doff:doff + 4] = sbuf[soff:soff + 4]
                    soff += 4
                    doff += 4
                for _i in range(uVar10 & 3):
                    dbuf[doff] = sbuf[soff]
                    soff += 1
                    doff += 1
            _imagehlp_SymCleanup(pvVar4)
            _KERNEL32_FreeLibrary(g_imagehlp_module_handle[0])
    # SEH epilogue: MOV FS:[0],local_14
    _SEH_EXCEPTIONLIST[0] = _saved_exceptionlist
    return 0


# Backward-compatible native aliases.
FUN_00457710 = stack_trace_emit_imagehlp
FUN_0046f886 = crt_flsbuf
