"""crt_signal — MSVCRT signal() installer at 0x46e803 (Pansym98.exe).

Native address range: 0x46e803 .. 0x46e90f (exclusive end), 268 addresses,
34 basic blocks (Ghidra 12.2).
Native signature:  int FUN_0046e803(int param_1, int param_2)   [cdecl]
Callers:          0x00447f00, 0x0045ce80, 0x00447fb0, 0x0045ceb0
Callees:          KERNEL32.SetConsoleCtrlHandler via IAT dword [0x47a02c];
                  KERNEL32.GetLastError    via IAT dword [0x47a004];
                  signal_table_find_by_number (0x46ea74, polished helper)

Globals touched:
  0x00607734 (dword, written = 0x16 on the error paths)  -> g_signal_errno
  0x00607738 (dword, written = GetLastError() result)    -> g_signal_last_error
  0x00607788 (dword, read+written for param_1 == 2)      -> g_sigint_handler
  0x0060778c (dword, read+written for param_1 == 0x15)   -> g_sigbreak_handler
  0x00607790 (dword, read+written for param_1 == 0x16)   -> g_sigabrt_handler
  0x00607794 (dword, read+written for param_1 == 0xf)    -> g_sigterm_handler
  0x00607798 (dword, read+written; "ctrl handler installed" flag)
                                                       -> g_ctrl_handler_installed
  0x0048a6c0 (dword, read; signal-table entry count)     -> SIGNAL_TABLE_ENTRY_COUNT
  0x0048a640 (signal table base; 3-dword entries {?, sig, value})

Signal numbers (MSVCRT values, per the sibling dispatcher 0x46e947):
  2 = SIGINT, 4 = SIGILL, 8 = SIGFPE, 0xb = SIGSEGV, 0xf = SIGTERM,
  0x15 = SIGBREAK, 0x16 = SIGABRT.

Translation notes (facts preserved from the literal translation):
- Ghidra emits /* WARNING: Globals starting with '_' overlap smaller
  symbols at the same address */ for 0x00607734; no smaller symbol is
  visible in the artifacts, so the overlap is not modelled (UNRESOLVED).
- Signal-table walk (param_1 in {8,4,0xb}): ASM advances EAX by 0xc bytes
  per iteration and compares against 0x48a640 + count*3 dwords
  (LEA EDX,[EDX+EDX*2]; LEA EDX,[EDX*4+0x48a640]).  Modelled as an index
  into 3-dword slots of the flat dword table below.
- The ctrl-handler install runs only for param_1 == 2 or 0x15 when
  g_ctrl_handler_installed == 0; param_1 == 0x16 or 0xf jump straight to
  the value-dispatch label (ASM 0x46e87e: CMP ESI,0x15 ; JNZ 0x46e8a3).
- The else-dispatch (param_1 == 0x16 reaches it too when the specific
  stores above do not apply — pseudocode's final `else` branch): ASM
  0x46e908 loads param_2 directly into EAX and jumps to the shared
  epilogue without storing anywhere.
- The polished callee signal_table_find_by_number returns the matched
  entry's native address (pointer model) or 0; this module converts that
  address back into an offset of its own flat table model, preserving
  the native [EAX+0x8] read (entry[2]) exactly.


Moved from the flat ``port_sync/FUN_0046e803.py`` to
``pansym/native/crt_signal.py`` (deep-refactor step 29g,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_0046e803.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations

U32 = 0xFFFFFFFF

# MSVCRT signal numbers (match the 0x46e947 dispatcher's doc).
SIGINT = 0x2
SIGILL = 0x4
SIGFPE = 0x8
SIGSEGV = 0xB
SIGTERM = 0xF
SIGBREAK = 0x15
SIGABRT = 0x16

EINVAL = 0x16  # error code stored on every failure path


def _u32(x: int) -> int:
    """Wrap to unsigned 32-bit, modelling x86 32-bit register arithmetic."""
    return x & U32


def _i32(x: int) -> int:
    """Wrap to signed 32-bit, modelling x86 32-bit register arithmetic."""
    x &= U32
    return x - 0x100000000 if x & 0x80000000 else x


# ---------------------------------------------------------------------------
# Globals at their native addresses.  Runtime-initialised CRT state is not
# present in the artifacts (UNRESOLVED), modelled zero-filled.
g_signal_errno = 0           # @ 0x607734, error class code (EINVAL on errors)
g_signal_last_error = 0      # @ 0x607738, last error value
g_sigint_handler = 0         # @ 0x607788, SIGINT (2) handler cell
g_sigbreak_handler = 0       # @ 0x60778c, SIGBREAK (0x15) handler cell
g_sigabrt_handler = 0        # @ 0x607790, SIGABRT (0x16) handler cell
g_sigterm_handler = 0        # @ 0x607794, SIGTERM (0xf) handler cell
g_ctrl_handler_installed = 0 # @ 0x607798, handler-installed flag
SIGNAL_TABLE_ENTRY_COUNT = 0 # @ 0x48a6c0, signal-table entry count
# Signal table @ 0x48a640: entries of 3 dwords {unk, signal, value}.
# Modelled as a flat dword list; UNRESOLVED: runtime contents not in artifacts.
_SIGNAL_TABLE_BASE = 0x48A640
_SIGNAL_TABLE_DWORDS = [0] * (0x100 * 3)


# ---------------------------------------------------------------------------
# KERNEL32 imports (external to the binary).  IAT slots:
#   dword [0x47a02c] -> SetConsoleCtrlHandler
#   dword [0x47a004] -> GetLastError
_KERNEL32_RESULT = {"SetConsoleCtrlHandler": 1, "GetLastError": 0}


def _SetConsoleCtrlHandler(HandlerRoutine: int, Add: int) -> int:
    """IAT 0x47a02c: KERNEL32.SetConsoleCtrlHandler(fn, add) -> BOOL."""
    return _KERNEL32_RESULT["SetConsoleCtrlHandler"]


def _GetLastError() -> int:
    """IAT 0x47a004: KERNEL32.GetLastError() -> DWORD (last error code)."""
    return _KERNEL32_RESULT["GetLastError"]


# Native address passed as the HandlerRoutine argument of
# SetConsoleCtrlHandler (ASM pushes 0x46e90f).
CTRL_HANDLER_ROUTINE = 0x46E90F


# ---------------------------------------------------------------------------
def crt_signal(signal_number: int, handler_value: int) -> int:
    """Mirror of 0x46e803..0x46e90f (MSVCRT signal(): install/set handler).

    signal_number: MSVCRT signal number (2/4/8/0xb/0xf/0x15/0x16).
    handler_value: the new handler value (0 = SIG_DFL, 1 = SIG_IGN,
        native code address otherwise).
    Returns the previous value for the handled mode/signal, or -1 on error.
    """
    global g_signal_errno, g_signal_last_error
    global g_sigint_handler, g_sigbreak_handler, g_sigabrt_handler
    global g_sigterm_handler, g_ctrl_handler_installed

    param_1 = _i32(signal_number)
    param_2 = _i32(handler_value)

    # 0x46e80b-0x46e816: MOV EDI,[EBP+0xc] (param_2) ; CMP EDI,0x4 ; JZ err ;
    #                    CMP EDI,0x3 ; JZ err
    if param_2 == 4:
        g_signal_errno = EINVAL
        return -1
    if param_2 == 3:
        g_signal_errno = EINVAL
        return -1

    # 0x46e81e-0x46e846: MOV ESI,[EBP+0x8] (param_1) ; CMP ESI,0x2/0x15/0x16/
    #                    0xf/0x8/0x4 ; JZ handlers ; CMP ESI,0xb ; JNZ err
    if param_1 in (SIGFPE, SIGILL, SIGSEGV):
        # 0x46e847-0x46e84d: PUSH ESI ; CALL 0x46ea74 ; TEST EAX,EAX
        from pansym.native.signal_table_find_by_number import signal_table_find_by_number  # native 0x46ea74
        entry_addr = signal_table_find_by_number(param_1)
        if entry_addr == 0:
            g_signal_errno = EINVAL
            return -1
        # Convert the callee's pointer-model return to a flat-table dword
        # offset; [EAX+0x8] below is entry[2] of the matched 3-dword slot.
        entry_off = (entry_addr - _SIGNAL_TABLE_BASE) // 4
        # 0x46e855-0x46e85b: MOV ECX,[EAX+0x8] (previous_value = entry[2]) ;
        #                    CMP [EAX+0x4],ESI ; JNZ return-previous
        previous_value = _SIGNAL_TABLE_DWORDS[entry_off + 2]
        idx = 0                       # byte offset of current entry from base
        while True:
            slot = idx // 4
            if _SIGNAL_TABLE_DWORDS[slot + 1] != param_1:
                return previous_value
            # 0x46e85d-0x46e860: MOV [EAX+0x8],EDI (entry[2] = param_2)
            _SIGNAL_TABLE_DWORDS[slot + 2] = param_2
            # 0x46e861-0x46e86b: ADD EAX,0xc ; bound = 0x48a640 + count*0xc ;
            #                    CMP EAX,EDX ; JNC return-previous ; JMP loop-top
            idx += 0xC
            bound = SIGNAL_TABLE_ENTRY_COUNT * 0xC
            if idx >= bound:
                return previous_value

    # 0x46e87e-0x46e881: (param_1 == 0x16/0xf land here via 0x46e87e)
    #                    CMP ESI,0x15 ; JNZ 0x46e8a3  (skip handler install)
    if param_1 in (SIGINT, SIGBREAK):
        # 0x46e883-0x46e88a: CMP [0x00607798],0x0 ; JNZ 0x46e8a3
        if g_ctrl_handler_installed == 0:
            # 0x46e88c-0x46e893: PUSH 0x1 ; PUSH 0x46e90f ;
            #                    CALL dword [0x47a02c] (SetConsoleCtrlHandler)
            BVar5 = _SetConsoleCtrlHandler(CTRL_HANDLER_ROUTINE, 1)
            # 0x46e896-0x46e898: CMP EAX,0x1 ; JNZ failure
            if _u32(BVar5) != 1:
                # 0x46e8c2-0x46e8cc: CALL [0x47a004] (GetLastError) ;
                #                    MOV [0x607738],EAX ; MOV [0x607734],0x16 ;
                #                    OR EAX,0xffffffff ; epilogue
                g_signal_last_error = _GetLastError()
                g_signal_errno = EINVAL
                return -1
            # 0x46e89c-0x46e8a1: MOV [0x00607798],EAX
            g_ctrl_handler_installed = 1

    # LAB_0046e8a3 — value dispatch.
    # 0x46e8a3-0x46e8b7: DEC ESI x2 (param_1 == 2) ; SUB 0xd (0xf) ;
    #                    SUB 0x6 (0x15) ; DEC (0x16) ; JNZ else-case
    if param_1 == SIGINT:
        # 0x46e8de-0x46e8e6: MOV ECX,[0x607788] ; MOV [0x607788],EDI
        previous_value = g_sigint_handler
        g_sigint_handler = param_2
    elif param_1 == SIGTERM:
        # 0x46e8fa-0x46e902: MOV ECX,[0x607794] ; MOV [0x607794],EDI
        previous_value = g_sigterm_handler
        g_sigterm_handler = param_2
    elif param_1 == SIGBREAK:
        # 0x46e8ec-0x46e8f4: MOV ECX,[0x60778c] ; MOV [0x60778c],EDI
        previous_value = g_sigbreak_handler
        g_sigbreak_handler = param_2
    elif param_1 == SIGABRT:
        # 0x46e8bc-0x46e8c0: MOV ECX,[0x607790] ; MOV [0x607790],EDI
        previous_value = g_sigabrt_handler
        g_sigabrt_handler = param_2
    else:
        # 0x46e908-0x46e90b: MOV ECX,[EBP+0xc] ; MOV EAX,ECX (return param_2)
        previous_value = param_2
    # 0x46e90b-0x46e90e: shared epilogue: POP EDI ; POP ESI ; POP EBP ; RET
    return previous_value


# Deferred-import alias: callers translated earlier import FUN_0046e803.
FUN_0046e803 = crt_signal
