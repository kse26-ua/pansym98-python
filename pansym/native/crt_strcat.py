"""crt_strcat — strcat, VS CRT style (Pansym98.exe @ 0x4717a0).

Native address range: 0x4717a0 .. 0x471880 (exclusive end), 224 addresses,
28 basic blocks (Ghidra 12.2).
Native signature:  undefined FUN_004717a0()  [unknown]; body signature
                   uint * FUN_004717a0(uint *param_1,uint *param_2)
Frame:             PUSH EDI
Globals touched:   none
Calls:            - (the 0x471801 copy loop is shared with
                   crt_strcpy_tramp's tail jump; here it is inline)
Caller:           0x47072c

What it does (literal, preserved from the raw translation):
  Finds the end of param_1 (byte prologue to 4-alignment, then the dword
  loop with the (u ^ 0xffffffff ^ (u + 0x7efefeff)) & 0x81010100 detector;
  puVar5 = one past the last non-NUL byte — actually at the NUL), then
  copies param_2 onto it with the identical dword-copy scheme (full or
  partial final dword: byte / short / short+0 / dword forms).
  Returns param_1.

Translation notes:
- param_1 is modelled as a mutable bytearray; param_2 as a readable
  bytes-like object; cursors are integer offsets (same convention as
  _memset/_strncpy/crt_strcpy_tramp).
- The pointer-alignment prologues are kept verbatim under the 4-aligned
  base model (identical observable results).
- Dword loads zero-pad past the buffer end (UNRESOLVED model limitation,
  shared convention).


Moved from the flat ``port_sync/FUN_004717a0.py`` to
``pansym/native/crt_strcat.py`` (deep-refactor step 29h,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_004717a0.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations

import struct

U32 = 0xFFFFFFFF


def _load_dword(buf, off: int) -> int:
    """Dword load with zero padding past the end of `buf` (see notes)."""
    chunk = bytes(buf[off:off + 4])
    return struct.unpack('<I', chunk.ljust(4, b'\x00'))[0]


def crt_strcat(param_1, param_2):
    """Mirror of 0x4717a0..0x47187f.

    param_1: bytearray — native uint * destination.
    param_2: bytes-like — native uint * source.
    Returns: param_1 (native EAX).
    """
    # 0x4717a0-0x4717a5: MOV ECX,[ESP+0x4] (param_1) ; PUSH EDI ;
    #                    TEST ECX,0x3 ; JZ aligned
    _p1_addr = 0                             # modelled base alignment
    puVar3 = 0                               # param_1 scan cursor
    if (_p1_addr & 3) != 0:
        # dead under the aligned-base model, kept verbatim
        while (_p1_addr + puVar3) & 3 != 0:
            uVar4 = _load_dword(param_1, puVar3)
            puVar3 += 1
            if (uVar4 & 0xFF) == 0:
                puVar5 = puVar3 - 1          # LAB_004717ef
                return _copy_loop(param_1, puVar5, param_2)

    # ---- strlen-style end scan (LAB_004717bc) ----
    while True:
        while True:
            # 0x4717bc-0x4717c7: dword detector loop
            puVar5 = puVar3
            puVar3 = puVar5 + 4
            uVar4 = _load_dword(param_1, puVar5)
            if ((uVar4 ^ 0xFFFFFFFF ^ ((uVar4 + 0x7EFEFEFF) & U32))
                    & 0x81010100) != 0:
                break
        # 0x4717d2-0x4717de: byte0/byte1 tests, then the outer
        # 0xff0000 / 0xff000000 pair
        if (uVar4 & 0xFF) == 0:
            break                            # joined_r0x0047180b at puVar5
        if (uVar4 & 0xFF00) == 0:
            puVar5 = puVar5 + 1
            break
        if (uVar4 & 0xFF0000) == 0:
            puVar5 = puVar5 + 2
            break                            # via joined_r0x0047180b
        if (uVar4 & 0xFF000000) == 0:
            break                            # puVar5 unchanged
    return _copy_loop(param_1, puVar5, param_2)


def _copy_loop(param_1, puVar5: int, param_2):
    """The 0x471801 shared copy loop (also crt_strcpy_tramp's jump target).

    Copies param_2 (with NUL) onto param_1 at cursor puVar5; returns
    param_1.
    """
    # 0x4717fe-0x471804: LEA EDI,[...] ; MOV ECX,[ESP+0xc] (param_2)
    edi = puVar5
    src = 0
    _src_addr = 0                            # modelled base alignment
    if (_src_addr & 3) != 0:
        # dead under the aligned-base model, kept verbatim
        while (_src_addr + src) & 3 != 0:
            bVar1 = _load_dword(param_2, src) & 0xFF
            src += 1
            if bVar1 == 0:
                param_1[edi] = 0             # LAB_00471878
                return param_1
            param_1[edi] = bVar1
            edi += 1
    while True:
        # 0x471826 region: dword copy with the zero-byte detector
        uVar2 = _load_dword(param_2, src)
        uVar4 = _load_dword(param_2, src)
        src += 4
        if ((uVar2 ^ 0xFFFFFFFF ^ ((uVar2 + 0x7EFEFEFF) & U32))
                & 0x81010100) != 0:
            if (uVar4 & 0xFF) == 0:
                param_1[edi] = uVar4 & 0xFF  # LAB_00471878
                return param_1
            if (uVar4 & 0xFF00) == 0:
                param_1[edi:edi + 2] = struct.pack('<H', uVar4 & 0xFFFF)
                return param_1
            if (uVar4 & 0xFF0000) == 0:
                param_1[edi:edi + 2] = struct.pack('<H', uVar4 & 0xFFFF)
                param_1[edi + 2] = 0
                return param_1
            if (uVar4 & 0xFF000000) == 0:
                param_1[edi:edi + 4] = struct.pack('<I', uVar4)
                return param_1
        param_1[edi:edi + 4] = struct.pack('<I', uVar4)
        edi += 4
