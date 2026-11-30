"""crt_stderr_stream_wire — stderr FILE structure wiring at 0x46f7ea
(Pansym98.exe).

Native address range: 0x46f7ea .. 0x46f81e (exclusive end), 52 addresses,
5 basic blocks (Ghidra 12.2).
Native signature:  void FUN_0046f7ea(undefined4 param_1, undefined4
                   param_2, undefined4 *param_3)   [cdecl]
Frame:            PUSH ESI (param_3 kept in ESI throughout)
Calls:            FUN_0046fd39 (0x46fd39, flush/close helper; other
                  slice), FUN_0047446c (0x47446c, stream wiring; other
                  slice)
Caller:           0x456cf0

Translation notes (facts preserved from the literal translation):
- stderr-FILE wiring helper: when the flag byte at param_3+0xc has any
  of bits 0x83 set, run FUN_0046fd39(param_3) first; then zero the
  four dwords at param_3+0/4/8/0xc (asm order: +8, +0, +0xc, +4) and
  call FUN_0047446c(param_1, param_2, 0x40, param_3).
- The bit test is on the raw BYTE at +0xc (native TEST byte [ESI+0xc],
  0x83).
- param_3 is a native 16-byte structure address: with `mem` (optional
  trailing argument) the dword fields go through it; address-only
  callers (other streams) rely on the integration layer, flagged
  UNRESOLVED.


Moved from the flat ``port_sync/FUN_0046f7ea.py`` to
``pansym/native/crt_stderr_stream_wire.py`` (deep-refactor step 29g,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_0046f7ea.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations


def _r32m(mem: bytes, addr: int) -> int:
    return (mem[addr] | (mem[addr + 1] << 8) | (mem[addr + 2] << 16)
            | (mem[addr + 3] << 24)) & 0xFFFFFFFF


def _w32m(mem: bytes, addr: int, val: int) -> None:
    val &= 0xFFFFFFFF
    mem[addr] = val & 0xFF
    mem[addr + 1] = (val >> 8) & 0xFF
    mem[addr + 2] = (val >> 16) & 0xFF
    mem[addr + 3] = (val >> 24) & 0xFF


def crt_stderr_stream_wire(param_1: int, param_2: int, param_3: int,
                           mem: bytearray | None = None) -> None:
    """Mirror of 0x46f7ea..0x46f81d (see docstring)."""
    from pansym.native.crt_fclose_core import FUN_0046fd39    # native 0x46fd39 (other slice)
    from pansym.native.crt_fopen import FUN_0047446c    # native 0x47446c (other slice)

    if mem is None:
        raise ValueError("UNRESOLVED: crt_stderr_stream_wire needs `mem` for "
                         "the structure at param_3 (0x%x)" % (param_3,))
    # 0x46f7ee-0x46f7fb: TEST byte [ESI+0xc],0x83
    if (mem[(param_3 + 0xC) & 0xFFFFFFFF] & 0x83) != 0:
        FUN_0046fd39(param_3, mem)
    # 0x46f7fc-0x46f80c: the four dword clears (asm order +8,+0,+0xc,+4)
    _w32m(mem, (param_3 + 8) & 0xFFFFFFFF, 0)
    _w32m(mem, param_3 & 0xFFFFFFFF, 0)
    _w32m(mem, (param_3 + 0xC) & 0xFFFFFFFF, 0)
    _w32m(mem, (param_3 + 4) & 0xFFFFFFFF, 0)
    # 0x46f80c-0x46f818: FUN_0047446c(param_1, param_2, 0x40, param_3)
    FUN_0047446c(param_1, param_2, 0x40, param_3, mem)
    return
