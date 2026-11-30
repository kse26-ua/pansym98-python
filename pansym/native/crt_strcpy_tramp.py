"""crt_strcpy_tramp — strcpy trampoline, VS CRT style
(Pansym98.exe @ 0x471790).

Native address range: 0x471790 .. 0x471797 (exclusive end), 7 addresses,
1 basic block (Ghidra 12.2).
Native signature:  undefined FUN_00471790()  [unknown]; body signature
                   uint * FUN_00471790(uint *param_1,uint *param_2)
Frame:             PUSH EDI (trampoline)
Globals touched:   none
Calls:            tail jump to 0x471801 (the shared copy loop; here it
                   is followed per the pseudocode)
Callers:          0x471880, 0x471c3d, 0x4700d4, 0x476390, 0x47072c,
                   0x477ac8

What it does (literal, preserved from the raw translation):
  The exported asm body is a two-instruction trampoline:
    PUSH EDI ; MOV EDI,[ESP+0x8] ; JMP 0x471801
  i.e. it tail-jumps into the shared string-copy loop with EDI = param_1
  (destination).  Ghidra's pseudocode decompiles through the jump and
  renders the full strcpy semantics: byte prologue until param_2 is
  4-aligned, then the dword loop with the (u ^ 0xffffffff ^ (u +
  0x7efefeff)) & 0x81010100 zero-byte detector, writing the full or
  partial final dword (short + byte0/byte0+1 forms included).

Translation notes:
- ASM vs pseudocode: the asm listing contains only the trampoline; the
  copy loop at 0x471801 is absent from the export — UNRESOLVED block;
  pseudocode followed (every line below maps to a pseudocode statement).
- param_1 is modelled as a mutable bytearray; param_2 as a readable
  bytes-like object; both cursors are integer offsets (same convention
  as _memset/_strncpy).  Returns param_1 (native EAX).
- Dword loads zero-pad past the buffer end (UNRESOLVED model limitation,
  shared convention).


Moved from the flat ``port_sync/FUN_00471790.py`` to
``pansym/native/crt_strcpy_tramp.py`` (deep-refactor step 29h,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_00471790.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations

import struct

U32 = 0xFFFFFFFF


def _load_dword(buf, off: int) -> int:
    """Dword load with zero padding past the end of `buf` (see notes)."""
    chunk = bytes(buf[off:off + 4])
    return struct.unpack('<I', chunk.ljust(4, b'\x00'))[0]


def crt_strcpy_tramp(param_1, param_2):
    """Mirror of 0x471790..0x471796 (through the 0x471801 copy loop).

    param_1: bytearray — native uint * destination.
    param_2: bytes-like — native uint * source.
    Returns: param_1 (native EAX = destination pointer).
    """
    # 0x471790-0x471796: PUSH EDI ; MOV EDI,[ESP+0x8] ; JMP 0x471801
    # (EDI = param_1; the copy loop follows per the pseudocode)
    puVar4 = 0                               # EDI cursor
    src = 0                                  # param_2 cursor
    _src_addr = 0                            # modelled base alignment

    # pseudocode: while (((uint)param_2 & 3) != 0) { byte copy ... }
    if (_src_addr & 3) != 0:
        # dead under the aligned-base model, kept verbatim
        while (_src_addr + src) & 3 != 0:
            bVar1 = _load_dword(param_2, src) & 0xFF
            src += 1
            if bVar1 == 0:
                param_1[puVar4] = 0
                return param_1
            param_1[puVar4] = bVar1
            puVar4 += 1

    while True:
        # do { uVar2 = uVar3 = *param_2; param_2 += 4; detector... }
        uVar2 = _load_dword(param_2, src)
        uVar3 = _load_dword(param_2, src)
        src += 4
        if ((uVar2 ^ 0xFFFFFFFF ^ ((uVar2 + 0x7EFEFEFF) & U32))
                & 0x81010100) != 0:
            # 0x4717f0 region exits (LAB_00471878 targets)
            if (uVar3 & 0xFF) == 0:
                # *(byte *)puVar4 = (byte)uVar3 ; return param_1
                param_1[puVar4] = uVar3 & 0xFF
                return param_1
            if (uVar3 & 0xFF00) == 0:
                # *(short *)puVar4 = (short)uVar3 ; return param_1
                param_1[puVar4:puVar4 + 2] = struct.pack('<H', uVar3 & 0xFFFF)
                return param_1
            if (uVar3 & 0xFF0000) == 0:
                # *(short *)puVar4 = (short)uVar3 ;
                # *(byte *)(puVar4+2) = 0 ; return param_1
                param_1[puVar4:puVar4 + 2] = struct.pack('<H', uVar3 & 0xFFFF)
                param_1[puVar4 + 2] = 0
                return param_1
            if (uVar3 & 0xFF000000) == 0:
                # *puVar4 = uVar3 ; return param_1
                param_1[puVar4:puVar4 + 4] = struct.pack('<I', uVar3)
                return param_1
        # *puVar4 = uVar3 ; puVar4 += 4
        param_1[puVar4:puVar4 + 4] = struct.pack('<I', uVar3)
        puVar4 += 4
