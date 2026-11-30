"""crt_stream_lockflag_wire — readable translation of Pansym98.exe code
at 0x46fdaf.

Native address range: 0x46fdaf .. 0x46fdc2 (exclusive end), 19 addresses,
2 basic blocks (Ghidra 12.2).
Native signature:  void FUN_0046fdaf(undefined4 param_1, undefined4
                   param_2)   [cdecl]
Frame:            none
Calls:            FUN_0046fd8f (0x46fd8f, resolver-gated stream wire;
                  this slice, polished as crt_stream_indirect_wire)
Caller:           0x458b30

Semantics:
- One-shot forwarder: crt_stream_indirect_wire(param_1, param_2, 0x40).
  The 0x40 dword is the flag argument consumed by the pending
  FUN_0047446c wire callee; its bit meaning is UNRESOLVED (callee still
  raw-pending), so the literal constant is preserved.


Moved from the flat ``port_sync/FUN_0046fdaf.py`` to
``pansym/native/crt_stream_lockflag_wire.py`` (deep-refactor step 29g,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_0046fdaf.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations


def crt_stream_lockflag_wire(param_1: int, param_2: int, mem=None) -> None:
    """Mirror of 0x46fdaf..0x46fdc1 (see docstring)."""
    from pansym.native.crt_stream_indirect_wire import crt_stream_indirect_wire   # native 0x46fd8f

    # 0x46fdaf-0x46fdbd: PUSH 0x40; PUSH param_2; PUSH param_1; CALL
    crt_stream_indirect_wire(param_1, param_2, 0x40, mem)
    return
