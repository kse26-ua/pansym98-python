"""crt_environ_convert_wide — wide-environ to multibyte conversion loop
(Pansym98.exe @ 0x47171b).

Native address range: 0x47171b .. 0x471789 (exclusive end), 110 addresses,
13 basic blocks (Ghidra 12.2).
Native signature:  undefined4 FUN_0047171b(void)   [cdecl]
Frame:            PUSH ECX/EBX/EBP/ESI/EDI
Globals touched:  DAT_00607764 (0x607764, the wide environ pointer
                  array; image 0)
Calls:            WideCharToMultiByte via [0x47a0d4] (EXTERNAL:0x36),
                  _malloc/FUN_0046e1b3 (0x46e1b3; clean helper),
                  FUN_00471880 (0x471880, environ table builder; next in
                  this stream's range, still raw-pending)
Callers:          0x471880, 0x46e42e

Translation notes (preserved from the raw literal translation):
- Environ conversion: walks the wide string array at DAT_00607764,
  converting each entry to multibyte (WideCharToMultiByte(1, 0, src, -1,
  NULL, 0, NULL, NULL) sizing, _malloc, then the real conversion) and
  handing it to FUN_00471880(str, 0).  Returns 0 at the array
  terminator, 0xffffffff on any conversion/allocation failure.
- The wide strings and the array cells are native addresses inside the
  caller's `mem` (optional trailing argument); WideCharToMultiByte is a
  module-local stub whose real behaviour is UNRESOLVED (returns 0 ->
  the failure arm) until integration supplies it.
- _malloc is the clean helper in pansym/native/heap.py (native
  0x46e1b3).  FUN_00471880 is deferred raw (polish lands next batch);
  the import stays raw-named until then.


Moved from the flat ``port_sync/FUN_0047171b.py`` to
``pansym/native/crt_environ_convert_wide.py`` (deep-refactor step 29h,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_0047171b.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations

from pansym.native.heap import _malloc                  # native 0x46e1b3 (clean helper)

# 0x607764 — the wide environ pointer array (PE image-initial value 0,
# runtime-updated CRT global); kept as an assignable module cell.
wide_environ_pointer_array: int = 0


def WideCharToMultiByte(cp: int, flags: int, src: int, srclen: int,
                        dst: int, dstlen: int, defchar: int,
                        useddef: int, mem=None) -> int:
    """UNRESOLVED EXTERNAL: KERNEL32!WideCharToMultiByte ([0x47a0d4])."""
    return 0


def _r32(mem, a: int) -> int:
    a &= 0xFFFFFFFF
    return (mem[a] | (mem[a + 1] << 8) | (mem[a + 2] << 16)
            | (mem[a + 3] << 24)) & 0xFFFFFFFF


def crt_environ_convert_wide(mem=None) -> int:
    """Mirror of 0x47171b..0x471788 (see docstring). Returns 0 at the
    array terminator, 0xffffffff on conversion/allocation failure."""
    import pansym.native.crt_putenv as _m1                 # native 0x471880 (raw-pending)
    environ_table_builder = getattr(
        _m1, "FUN_00471880",
        getattr(_m1, "FUN_00471880".upper(), None))

    if mem is None:
        raise ValueError("UNRESOLVED: crt_environ_convert_wide needs "
                         "`mem` for the wide environ array at 0x%x"
                         % wide_environ_pointer_array)
    puVar2 = wide_environ_pointer_array & 0xFFFFFFFF
    lpWideCharStr = _r32(mem, puVar2)
    while True:
        if lpWideCharStr == 0:
            return 0
        _Size = WideCharToMultiByte(1, 0, lpWideCharStr, -1, 0, 0, 0, 0,
                                    mem)
        if _Size == 0:
            break
        lpMultiByteStr = _malloc(_Size & 0xFFFFFFFF)
        if lpMultiByteStr == 0:
            break
        iVar1 = WideCharToMultiByte(1, 0, _r32(mem, puVar2), -1,
                                    lpMultiByteStr, _Size & 0xFFFFFFFF, 0,
                                    0, mem)
        if iVar1 == 0:
            break
        environ_table_builder(lpMultiByteStr, 0, mem)
        puVar2 = (puVar2 + 4) & 0xFFFFFFFF
        lpWideCharStr = _r32(mem, puVar2)
    return 0xFFFFFFFF
