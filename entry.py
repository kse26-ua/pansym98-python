"""entry — compatibility forwarder for the CRT entry harness
(deep-refactor steps 10/49, docs/refactor/ARCHITECTURE.md).

The crt_entry implementation (Pansym98.exe @ 0x46df90) lives in
``pansym/native/crt.py``; importing this module aliases that module
object.  Run as a script (``python entry.py input.in``) it performs the
same mechanical wiring as the packaged entry point (KERNEL32 stub
values, command-line scratch table for the CRT argv convention of
FUN_00447d50, real-file-backed kernel32 I/O) and calls
``pansym.native.crt.crt_entry``.  Since step 49 the battery runner
invokes ``python -m pansym`` (pansym.cli); this file remains because
the documented source-tree invocation (port_sync/README.md) uses it.
The final main_setup_b double-dereference has no flat memory model:
mem returns 0 (UNRESOLVED, same as the original harness).
"""
import sys as _sys
import importlib as _il

if __name__ == "__main__":
    _crt = _il.import_module("pansym.native.crt")
    import pansym.runtime.forrtl.command_line_to_argv as _crt_argv
    import pansym.native.kernel32 as _k32

    _crt._KERNEL32_RESULT["GetVersion"] = 0x0A000004    # per raw default
    _args = _sys.argv[1:] or ["input.in"]
    _cmdline = "Pansym98.exe " + " ".join(_args)
    _crt_argv.command_line_chars[:] = list(_cmdline)
    _k32.install()                                      # real-file-backed I/O
    _crt.crt_entry(mem=lambda addr, size=4: 0)
else:
    _sys.modules[__name__] = _il.import_module("pansym.native.crt")
