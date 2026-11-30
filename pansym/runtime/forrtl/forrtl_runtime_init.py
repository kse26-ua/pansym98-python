"""forrtl_runtime_init (FUN_00447ba0) — FORRTL one-shot runtime
initialisation: handler-state block setup, console-control registration,
error-mode/env probes, and the first x87 control-word update.

Native: 0x447ba0 .. 0x447d43 (exclusive end), 419 addresses, 36 basic
blocks (Ghidra 12.2).  Callers: 0x4789a0 (seh_filter).
Callees: FUN_00448e20 (pending), heap_block_allocate (0x459990),
free_notify_callback (0x459a00), empty_stub_ret (0x478960),
deref_logical_string_test (0x45bde0), x87_exception_clear (0x46e5df),
command_line_to_argv (0x447d50), x87_control_word_update_masked
(0x46e628).  Externals via IAT: SetLastError [0x47a030],
SetConsoleCtrlHandler [0x47a02c], SetErrorMode [0x47a008],
GetACP [0x47a028].

Translation notes (facts preserved from the literal translation):
- Structure verified against asm.txt: one-shot guard runtime_init_done;
  heap_block_allocate (0x50/0x2cc/0xc/0x8 bytes via allocate(size,0,&out));
  failure path frees all four out-pointers (nulls included) and sets
  g_error_handler_block = 0; success path zero-fills 0x14 then 0xb3 dwords
  (STOSD.REP) and links local_8 -> local_c -> {local_14, local_10}.
- Block content model: the 0x50/0x2cc/0xc/0x8 blocks are consumed as dword
  lists by forrtl_exception_filter (0x447fb0).  The allocated cursors are
  kept for the null checks / free path; the linked structure is modelled
  as g_error_handler_block[0] = state_block with
  state_block = [rec_pair, 0, 0], rec_pair = [record_copy, context_copy],
  matching the FUN_00447fb0 handler-state convention
  ([REC, flag1, flag2] with REC = [0x14-dword record, 0xb3-dword context]).
- uVar2 = ((runtime_flag_word & 0xf) << 1) ^ 0x1f; +0x1000000 iff bit 0x10000
  set AND bit 0x200 clear (asm TEST CH,0x2 = bit 9) — verified.
- empty_stub_ret (0x478960) is called with raw code addresses 0x45c1f0 /
  0x45c220 and later with the GetACP() result; the native body is a
  single RET ignoring its stack arguments (stdcall caller cleans), so the
  calls are kept argument-free here — integration note, not a divergence.
- deref_logical_string_test is called with the address of the string at
  0x483a40 (env string placeholder); != 0 -> SetErrorMode(0x8003).
- g_scratch_name_count / g_scratch_name_table (registry names of
  0x26c8208 / 0x26c820c) receive the CRT argc/argv cell copies here;
  command_line_to_argv() builds the argv table when crt argc == 0.


Moved from the flat ``port_sync/FUN_00447ba0.py`` to
``pansym/runtime/forrtl/forrtl_runtime_init.py`` (deep-refactor step 16,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_00447ba0.py``
is now a module-alias transition shim resolving to this
module object."""

from pansym.runtime.forrtl.unit_mgmt_once_init import FUN_00448e20  # native 0x448e20 (pending polish)
from pansym.native.heap import heap_block_allocate          # native 0x459990
from pansym.runtime.forrtl.free_notify_callback import free_notify_callback         # native 0x459a00
from pansym.native.empty_stub_ret import empty_stub_ret               # native 0x478960
from pansym.runtime.forrtl.deref_logical_string_test import deref_logical_string_test    # native 0x45bde0
from pansym.native.x87_exception_clear import x87_exception_clear          # native 0x46e5df
from pansym.runtime.forrtl.command_line_to_argv import command_line_to_argv         # native 0x447d50
from pansym.runtime.forrtl.console_control_handler import console_control_handler      # native 0x447f00
from pansym.native.x87_control_word_update_masked import x87_control_word_update_masked  # native 0x46e628

_KERNEL32_RESULT = {
    "SetLastError": None,
    "SetConsoleCtrlHandler": None,
    "SetErrorMode": None,
    "GetACP": 0,
}


def _KERNEL32_SetLastError(code: int) -> None:
    """IAT 0x47a030: KERNEL32.SetLastError(code) (stub)."""
    return _KERNEL32_RESULT["SetLastError"]


def _KERNEL32_SetConsoleCtrlHandler(handler, add: int) -> None:
    """IAT 0x47a02c: KERNEL32.SetConsoleCtrlHandler(handler, add) (stub)."""
    return _KERNEL32_RESULT["SetConsoleCtrlHandler"]


def _KERNEL32_SetErrorMode(mode: int) -> None:
    """IAT 0x47a008: KERNEL32.SetErrorMode(mode) (stub)."""
    return _KERNEL32_RESULT["SetErrorMode"]


def _KERNEL32_GetACP() -> int:
    """IAT 0x47a028: KERNEL32.GetACP() -> code page (stub)."""
    return _KERNEL32_RESULT["GetACP"]


runtime_init_reentrancy_flag = [0]     # @ 0x603ff0
runtime_init_done = [0]                # @ 0x603ff4 (one-shot init flag)
crt_argc_cell = [0]                    # @ 0x607750 (CRT __argc)
crt_argv_cell = [0]                    # @ 0x607754 (CRT __argv)
runtime_flag_word = [0]                # @ 0x603fd4
g_error_handler_block = [None]         # @ 0x26c8210 (registry name, s2)
g_scratch_name_count = [0]             # @ 0x26c8208 (argv count role here)
g_scratch_name_table = [0]             # @ 0x26c820c (argv buffer role here)

S_ENV_NOERROR_DIALOGS = 0x483a40   # .rdata env-string address placeholder

# Legacy aliases for the raw global names.
DAT_00603FF0 = runtime_init_reentrancy_flag
DAT_00603FF4 = runtime_init_done
DAT_00607750 = crt_argc_cell
DAT_00607754 = crt_argv_cell
DAT_00603FD4 = runtime_flag_word
DAT_026C8210 = g_error_handler_block
DAT_026C8208 = g_scratch_name_count
DAT_026C820C = g_scratch_name_table
S_FOR_NOERROR_DIALOGS_00483A40 = S_ENV_NOERROR_DIALOGS


def forrtl_runtime_init() -> None:
    """Mirror of 0x447ba0..0x447d42 (one-shot FORRTL init; see docstring)."""
    FUN_00448e20()                       # unit-management init (pending polish)
    if runtime_init_reentrancy_flag[0] == 0:
        runtime_init_reentrancy_flag[0] = 1
    if runtime_init_done[0] == 0:
        out_14 = [None]                  # 0x50-byte exception-record copy block
        out_10 = [None]                  # 0x2cc-byte context-record copy block
        out_8 = [None]                   # 0xc-byte handler state block
        out_c = [None]                   # 0x8-byte record-pair block
        heap_block_allocate(0x50, 0, out_14)
        heap_block_allocate(0x2cc, 0, out_10)
        heap_block_allocate(0xc, 0, out_8)
        heap_block_allocate(8, 0, out_c)
        if (out_14[0] in (None, 0) or out_10[0] in (None, 0)
                or out_8[0] in (None, 0) or out_c[0] in (None, 0)):
            free_notify_callback(out_14[0])
            free_notify_callback(out_10[0])
            free_notify_callback(out_8[0])
            free_notify_callback(out_c[0])
            g_error_handler_block[0] = None
        else:
            # STOSD.REP fills (0x14 then 0xb3 dwords), modelled on the
            # dword-list block convention of forrtl_exception_filter.
            record_copy = [0] * 0x14     # native local_14 block content
            context_copy = [0] * 0xB3    # native local_10 block content
            for i in range(0x14):
                record_copy[i] = 0
            for i in range(0xB3):
                context_copy[i] = 0
            rec_pair = [record_copy, context_copy]   # native local_c block
            rec_pair[0] = record_copy
            rec_pair[1] = context_copy
            state_block = [rec_pair, 0, 0]           # native local_8 block
            state_block[1] = 0
            state_block[2] = 0
            state_block[0] = rec_pair
            g_error_handler_block[0] = state_block
        _KERNEL32_SetLastError(0)
        # native registers console_control_handler (0x447f00) with the OS
        _KERNEL32_SetConsoleCtrlHandler(console_control_handler, 1)
        # native calls FUN_00478960(0x45c1f0) / FUN_00478960(0x45c220);
        # the target is a single-RET stub that ignores its stack arguments
        empty_stub_ret()
        empty_stub_ret()
        iVar3 = deref_logical_string_test(S_ENV_NOERROR_DIALOGS)
        if iVar3 != 0:
            _KERNEL32_SetErrorMode(0x8003)
        x87_exception_clear()
        UVar1 = _KERNEL32_GetACP()
        # native FUN_00478960(UVar1) — same single-RET stub
        empty_stub_ret()
        g_scratch_name_count[0] = crt_argc_cell[0]
        g_scratch_name_table[0] = crt_argv_cell[0]
        if crt_argc_cell[0] == 0:
            command_line_to_argv()
        uVar2 = ((runtime_flag_word[0] & 0xf) << 1) ^ 0x1f
        if ((runtime_flag_word[0] & 0x10000) != 0
                and (runtime_flag_word[0] & 0x200) == 0):
            uVar2 = uVar2 + 0x1000000
        x87_control_word_update_masked(uVar2, 0x308001f)
        runtime_init_done[0] = 1
    runtime_init_reentrancy_flag[0] = 0
    return


# Backward-compatible native alias.
FUN_00447ba0 = forrtl_runtime_init
