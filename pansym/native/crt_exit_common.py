"""crt_exit_common — readable translation of Pansym98.exe code at
0x46e276 (CRT exit core: nested-exit guard, flags, atexit walk, CRT
table runs, ExitProcess).

Native address range: 0x46e276 .. 0x46e30f (exclusive end), 153 addresses,
16 basic blocks (Ghidra 12.2).
Native signature:  void FUN_0046e276(UINT param_1, int param_2, int param_3)
Frame:            PUSH EDI/PUSH 1/POP EDI; PUSH EBX (param_3 saved in BL);
                  PUSH ESI around the atexit loop; plain RET
Globals touched:  DAT_0060777c (0x60777c, exit-in-progress flag; image 0),
                  _DAT_00607778 (0x607778, exit-done flag), DAT_00607774
                  (0x607774, byte), DAT_026c95b0 (0x26c95b0, atexit array
                  base; image 0), DAT_026c95ac (0x26c95ac, atexit array
                  top; image 0), IAT cells 0x47a01c (GetCurrentProcess,
                  EXTERNAL:0x2f), 0x47a0b8 (TerminateProcess,
                  EXTERNAL:0x8), 0x47a0ac (ExitProcess, EXTERNAL:0x2c)
Calls:            GetCurrentProcess / TerminateProcess / ExitProcess via
                  IAT, crt_initterm (FUN_0046e30f, 0x46e30f, this slice;
                  called with the .CRT$XA/.CRT$XZ range pairs
                  0x47e01c..0x47e028 and 0x47e02c..0x47e030)
Callers:          crt_exit (FUN_0046e254, 0x46e254, this slice; flavour
                  (code, 0, 0)), __exit (FUN_0046e265, clean helper;
                  flavour (code, 1, 0))

Semantics:
- CRT exit core.  When the exit-in-progress flag == 1 (nested exit),
  terminate hard via GetCurrentProcess/TerminateProcess.  Otherwise:
  set the exit flags (exit-done = 1, flag-byte = (byte)param_3); when
  param_2 == 0 run the atexit function-pointer array (dwords from
  array-top-4 DOWN TO and including the array base, calling every
  non-null pointer) and the first crt_initterm walker; then always run
  the second crt_initterm walker; and unless param_3 != 0 set the
  exit-in-progress flag = 1 and ExitProcess(param_1).
- The atexit loop bounds checks are unsigned (JC/JNC): the array is
  walked while the cursor stays at or above the base.
- KERNEL32 entry points are module-local stubs (_KERNEL32_RESULT
  convention).  The atexit cells / handler pointers hold NATIVE function
  addresses: UNRESOLVED: integration maps them to Python callables via
  _NATIVE_REGISTRY / _ATEXIT_CELLS (runtime CRT state, image-empty).

Translation notes:
- Param flavours (asm-evidenced at the forwarders): param_2 == 0 -> run
  the atexit array + first table walk (the exit()/cexit() flavour);
  param_2 == 1 -> skip them (the _exit()/_cexit-return flavour).
  param_3 == 0 -> ExitProcess at the end; param_3 != 0 -> return without
  terminating (the _cexit() flavour).
- crt_initterm takes an optional trailing `mem` byte model; forwarded
  from our own optional trailing `mem` (None by default — the table
  walks then raise their UNRESOLVED error only if a table is actually
  non-empty; empty ranges are plain no-ops, as in the asm).


Moved from the flat ``port_sync/FUN_0046e276.py`` to
``pansym/native/crt_exit_common.py`` (deep-refactor step 29g,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_0046e276.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations

U32 = 0xFFFFFFFF

# Data-section globals (module-level u32 slots, image-initial values).
_exit_in_progress = 0        # 0x60777c
_exit_done_flag = 0          # 0x607778
_exit_flag_byte = 0          # 0x607774 (byte)
_atexit_array_base = 0       # 0x26c95b0 (image 0)
_atexit_array_top = 0        # 0x26c95ac (image 0)

# Native address constants passed to the crt_initterm walker.
_XA_LO = 0x47E01C          # &DAT_0047e01c
_XA_HI = 0x47E028          # &DAT_0047e028
_XZ_LO = 0x47E02C          # &DAT_0047e02c
_XZ_HI = 0x47E030          # &DAT_0047e030

_KERNEL32_RESULT = {
    "GetCurrentProcess": 0xFFFFFFFF,
    "TerminateProcess": 1,
    "ExitProcess": None,
}

# Runtime registries (integration hooks for native function pointers).
_NATIVE_REGISTRY = {}
_ATEXIT_CELLS = {}


def GetCurrentProcess() -> int:
    """UNRESOLVED EXTERNAL: KERNEL32!GetCurrentProcess ([0x47a01c] IAT).

    Stub returns the native pseudo-handle CURRENT_PROCESS_HANDLE."""
    return _KERNEL32_RESULT["GetCurrentProcess"] & U32


def TerminateProcess(hProcess: int, uExitCode: int) -> int:
    """UNRESOLVED EXTERNAL: KERNEL32!TerminateProcess ([0x47a0b8] IAT)."""
    return _KERNEL32_RESULT["TerminateProcess"]


def ExitProcess(uExitCode: int) -> None:
    """UNRESOLVED EXTERNAL: KERNEL32!ExitProcess ([0x47a0ac] IAT).

    Native terminates the process at this point (no return); model as
    SystemExit so the translated run ends the same way."""
    from pansym import trace as _trace
    if _trace.enabled("PANSYM_EXIT_TRACE") and uExitCode != 0:
        import traceback
        with open("stm_trace.log", "a") as _f:
            _f.write("EXIT TRACE code=%r\n" % (uExitCode,))
            traceback.print_stack(file=_f)
    raise SystemExit(uExitCode)


def _call_native(addr: int):
    """UNRESOLVED: resolve a native function pointer to a Python callable."""
    fn = _NATIVE_REGISTRY.get(addr)
    if fn is None:
        raise AssertionError(
            "UNRESOLVED: no Python callable registered for native "
            "address 0x%x" % addr)
    return fn


def _atexit_cell(addr: int) -> int:
    """UNRESOLVED: dword cell of the runtime atexit array."""
    return _ATEXIT_CELLS.get(addr, 0)


def crt_exit_common(param_1: int, param_2: int, param_3: int,
                    mem=None) -> None:
    """Mirror of 0x46e276..0x46e30e (see docstring).

    param_1: exit code; param_2: 0 -> run atexit tables; param_3: 0 ->
    ExitProcess at the end.  mem: optional flat byte model for the table
    walks (forwarded to crt_initterm).
    """
    from pansym.native.crt_initterm import crt_initterm       # native 0x46e30f (this slice)

    global _exit_in_progress, _exit_done_flag, _exit_flag_byte
    # 0x46e276-0x46e293: nested-exit fast path
    if _exit_in_progress == 1:
        uExitCode = param_1 & U32
        hProcess = GetCurrentProcess()
        TerminateProcess(hProcess, uExitCode)
    # 0x46e293-0x46e29b: set the exit flags
    _exit_done_flag = 1
    _exit_flag_byte = param_3 & 0xFF
    if param_2 == 0:
        # 0x46e29e-0x46e2d6: atexit array walk (top-4 down to base)
        if _atexit_array_base != 0:
            cursor = (_atexit_array_top - 4) & U32
            if (_atexit_array_base & U32) <= cursor:
                while True:
                    # 0x46e2c2: MOV EAX,[ESI]; TEST EAX,EAX; JZ skip; CALL
                    cell = _atexit_cell(cursor)
                    if cell != 0:
                        _call_native(cell)()
                    # 0x46e2ca: SUB ESI,4; CMP ESI,[0x26c95b0]; JNC loop
                    cursor = (cursor - 4) & U32
                    if cursor < (_atexit_array_base & U32):
                        break
        # exit-time tables: read through the shared flat-memory model
    # (all-zero / image data -> no registered terminators, matching the
    # startup convention in crt_thread_init).
    if mem is None:
        from pansym.native.heap import process_mem as mem
    # 0x46e2d6-0x46e2e0: crt_initterm(&DAT_0047e01c, &DAT_0047e028)
    crt_initterm(_XA_LO, _XA_HI, mem)
    # 0x46e2e0-0x46e2ea: crt_initterm(&DAT_0047e02c, &DAT_0047e030)
    crt_initterm(_XZ_LO, _XZ_HI, mem)
    if param_3 == 0:
        # 0x46e2f0-0x46e30c: DAT_0060777c = 1; ExitProcess(param_1)
        _exit_in_progress = 1
        ExitProcess(param_1 & U32)
    return


# Backward-compat alias for importers using the raw module/name
# ('from FUN_0046e276 import FUN_0046e276').
FUN_0046e276 = crt_exit_common
