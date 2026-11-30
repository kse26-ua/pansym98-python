"""crt_stream_locked_sprintf — stream-locked sprintf at 0x46f6ff
(Pansym98.exe).

Native address range: 0x46f6ff .. 0x46f731 (exclusive end), 50 addresses,
4 basic blocks (Ghidra 12.2).
Native signature:  undefined4 FUN_0046f6ff(undefined4 param_1,
                   undefined4 param_2, undefined1 param_3)   [cdecl]
Frame:            PUSH EBP; PUSH ESI/EDI (lock token / result)
Calls:            FUN_004741c0 (0x4741c0, stream lock; other slice),
                  FUN_004720c3 (0x4720c3, vsnprintf-style engine; other
                  slice), FUN_0047424d (0x47424d, stream unlock; other
                  slice)
Callers:          0x458b30, 0x456be0

Translation notes (facts preserved from the literal translation):
- Locked sprintf: uVar1 = FUN_004741c0(param_1) (the lock, keyed by
  the destination); uVar2 = FUN_004720c3(param_1, param_2, &param_3);
  FUN_0047424d(uVar1, param_1) (the unlock); returns uVar2.
- All addresses are native; `mem` is an optional trailing argument,
  forwarded to the engine (see crt_sprintf1 / FUN_0046ec3d for the
  convention).
- The callees belong to other slices; imported lazily.  The &param_3
  bridge is a one-element list (FUN_004609c0 convention), flagged
  UNRESOLVED cross-module.


Moved from the flat ``port_sync/FUN_0046f6ff.py`` to
``pansym/native/crt_stream_locked_sprintf.py`` (deep-refactor step 29g,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_0046f6ff.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations


def crt_stream_locked_sprintf(param_1, param_2, param_3,
                              mem: bytes | None = None) -> int:
    """Mirror of 0x46f6ff..0x46f730 (see docstring).

    Integration bridge: when `mem` is omitted, param_1 (the FILE cell)
    may be a one-element list and param_2/_Ref param_3 address markers;
    they are staged into an image-backed arena (the CRT FILE structs are
    served from the PE image) for the raw-body callees.
    """
    if mem is None:
        from pansym.native.views import bridge_raw_call
        return bridge_raw_call(_crt_stream_locked_sprintf_impl,
                               (param_1, param_2, param_3))
    return _crt_stream_locked_sprintf_impl(param_1, param_2, param_3, mem)


def _crt_stream_locked_sprintf_impl(param_1: int, param_2: int, param_3: int,
                                    mem: bytes | None = None) -> int:
    from pansym.native.crt_stbuf import FUN_004741c0    # native 0x4741c0 (other slice)
    from pansym.native.crt_printf_output_engine import FUN_004720c3    # native 0x4720c3 (other slice)
    from pansym.native.crt_ftbuf import FUN_0047424d    # native 0x47424d (other slice)

    # 0x46f70b-0x46f712: uVar1 = FUN_004741c0(param_1)
    uVar1 = FUN_004741c0(param_1, mem)
    # 0x46f715-0x46f721: uVar2 = FUN_004720c3(param_1, param_2, &param_3)
    arg_cell = [param_3 & 0xFF]
    uVar2 = FUN_004720c3(param_1, param_2, arg_cell, mem)
    # 0x46f721-0x46f72b: FUN_0047424d(uVar1, param_1)
    FUN_0047424d(uVar1, param_1, mem)
    return uVar2
