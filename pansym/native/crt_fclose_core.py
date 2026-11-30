"""crt_fclose_core — readable translation of Pansym98.exe code at
0x46fd39.

Native address range: 0x46fd39 .. 0x46fd8f (exclusive end), 86 addresses,
13 basic blocks (Ghidra 12.2).
Native signature:  undefined4 FUN_0046fd39(FILE *param_1)   [cdecl]
Frame:            PUSH ESI (param_1); PUSH EDI (the result)
Globals touched:  none (all access through the FILE struct)
Calls:            FUN_0047439a (0x47439a, flush; other slice),
                  __freebuf (0x474e28; clean helper), FUN_00474d75
                  (0x474d75, close; other slice), FUN_0046e184 (0x46e184,
                  free; not yet polished — raw import kept)
Callers:          0x46f7ea, 0x458b30

Semantics:
- fclose core: uVar2 = 0xffffffff; when _flag & 0x40 -> keep -1; when
  _flag & 0x83 -> uVar2 = FUN_0047439a(param_1) (flush), __freebuf,
  iVar1 = FUN_00474d75(_file); iVar1 < 0 -> -1; else when _tmpfname
  (FILE+0x1c) != 0: FUN_0046e184(_tmpfname); _tmpfname = 0.  _flag = 0
  on every path; returns uVar2.
- FILE fields: _flag @ +0xc (byte-tested), _file @ +0x10, _tmpfname @
  +0x1c.  param_1 is the FILE native address inside the caller's `mem`
  (optional trailing argument).


Moved from the flat ``port_sync/FUN_0046fd39.py`` to
``pansym/native/crt_fclose_core.py`` (deep-refactor step 29g,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_0046fd39.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations

U32 = 0xFFFFFFFF


def _r32m(mem, addr: int) -> int:
    return (mem[addr] | (mem[addr + 1] << 8) | (mem[addr + 2] << 16)
            | (mem[addr + 3] << 24)) & U32


def _w32m(mem, addr: int, val: int) -> None:
    val &= U32
    mem[addr] = val & 0xFF
    mem[addr + 1] = (val >> 8) & 0xFF
    mem[addr + 2] = (val >> 16) & 0xFF
    mem[addr + 3] = (val >> 24) & 0xFF


def _i32(x: int) -> int:
    x &= U32
    return x - 0x100000000 if x & 0x80000000 else x


def crt_fclose_core(param_1: int, mem=None) -> int:
    """Mirror of 0x46fd39..0x46fd8e (see docstring).

    Returns 0 on success of the flush/close chain, 0xffffffff on the
    error / skip paths.
    """
    from pansym.native.crt_free import FUN_0046e184      # native 0x46e184 (not yet polished)
    import pansym.native.crt_flush_stream_buffer as _m1                 # native 0x47439a (other slice)
    import pansym.native.crt_close as _m2                 # native 0x474d75 (other slice)
    from pansym.native.crt_freebuf import __freebuf            # native 0x474e28 (clean helper)

    # On-disk def spelling varies between streams; resolve both cases.
    FUN_0047439a = getattr(_m1, "FUN_0047439a",
                           getattr(_m1, "FUN_0047439a", None))
    FUN_00474d75 = getattr(_m2, "FUN_00474d75",
                           getattr(_m2, "FUN_00474d75", None))

    if mem is None:
        raise ValueError("UNRESOLVED: crt_fclose_core needs `mem` for the "
                         "FILE struct at 0x%x" % (param_1,))
    result = 0xFFFFFFFF
    flag = _r32m(mem, (param_1 + 0xC) & U32)
    # 0x46fd42-0x46fd4b: TEST AL,0x40
    if (flag & 0x40) == 0:
        # 0x46fd4e-0x46fd86: TEST AL,0x83
        if (flag & 0x83) != 0:
            result = FUN_0047439a(param_1, mem)
            __freebuf(param_1, mem)
            iVar1 = FUN_00474d75(_r32m(mem, (param_1 + 0x10) & U32),
                                 mem)
            if _i32(iVar1) < 0:
                result = 0xFFFFFFFF
            else:
                tmpfname = _r32m(mem, (param_1 + 0x1C) & U32)
                if tmpfname != 0:
                    FUN_0046e184(tmpfname)
                    _w32m(mem, (param_1 + 0x1C) & U32, 0)
    # else: result stays 0xffffffff
    # 0x46fd86-0x46fd8b: _flag = 0
    _w32m(mem, (param_1 + 0xC) & U32, 0)
    return result


# Legacy aliases added by the RUNNABLE stage (raw-name importers).
FUN_0046fd39 = crt_fclose_core  # legacy alias for raw importers
