"""convert_source_value_inplace (FUN_0045b910) — FORRTL typed-value
conversion (endian swap + indirect dispatch-table conversion) applied
in place to a source buffer, in Pansym98.exe.

Native address range: 0x45b910 .. 0x45ba58 (exclusive end), 328 addresses,
28 basic blocks (Ghidra 12.2, body range 0x45b910-0x45ba58).
Native signature:  undefined4 FUN_0045b910(int *param_1,int param_2,
                   int param_3)   [cdecl, plain RET — caller cleans]
Frame:            PUSH EBP; MOV EBP,ESP; SUB ESP,0x10; PUSH EBX,ESI,EDI;
                  epilogue variants: POP EDI,ESI,EBX; MOV ESP,EBP; POP EBP; RET
Caller:           FUN_0044f9d0 (0x44f9d0)
Calls:            none directly — one indirect call through the pointer
                  table at 0x47b87c

Globals touched (data section, modelled as module-level tables):
  DAT_0047B7B8  (0x47b7b8): int32 table indexed by param_1[2]; -1 = invalid
  PTR_FUN_0047B87C (0x47b87c): code-pointer table indexed by
                  (cVar3 + DAT_0047b7b8[param_1[2]] * 5)

Translation notes:
- Pointers are modelled as native addresses (ints) into the caller-provided
  raw-memory mapping `mem` (address -> byte). param_1 is the address of a
  descriptor: dword [param_1] = source buffer pointer (iVar4), dword
  [param_1+8] = type index; param_2 is a descriptor base with a byte at
  +0x110 and a flags dword at +0x11c.
- The globals live in the binary's data section; the deterministic Ghidra
  export covers code only, so the two tables are modelled as injectable
  module-level lists.  UNRESOLVED: table CONTENTS (which code pointers the
  data section holds) are not part of the exported artifacts.
- 0x45b91e-0x45b92a: gate — byte-swap path only when (flags & 2) AND
  5 <= param_1[2] <= 0x11 (signed JL/JG); otherwise the cVar3 path.
- Both symmetric-swap loops are the classic XOR byte-pair swap; loop 1
  (0x45b951-0x45b96a) RETURNS 0 immediately after swapping; loop 2
  (0x45b9b7-0x45b9d0) falls through to the dispatch-table lookup.
- cVar3-path range gate (0x45b975-0x45b989): the dispatch runs only for
  0x19 <= param_1[2] <= 0x1f or 0x28 <= param_1[2] <= 0x30; anything else
  returns 0 (0x45ba4f).
- param_3/2 is computed as native idiv-style halving: CDQ; SUB EAX,EDX;
  SAR EAX,1 (truncation toward zero for every int32).
- Dispatch (0x45b9d2-0x45ba1b): table[param_1[2]] == -1 -> 0x4000005f;
  fn = PTR_FUN[cVar3 + table*5]; if fn != 0: EAX = fn(*param_1, 0,
  &local_14); EAX != 1 -> 0x4000005f; else param_3==4 stores local_14 at
  **param_1 and returns 0; param_3==8 stores local_14 and local_10
  (EBP-0xc) and falls to return 0.  UNRESOLVED: the indirect callee's
  identity (an exported-in-data function pointer).


Moved from the flat ``port_sync/FUN_0045b910.py`` to
``pansym/runtime/forrtl/convert_source_value_inplace.py`` (deep-refactor step 17b,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_0045b910.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations

import struct

# Data-section tables (see notes above).  Sizes are lower bounds covering
# every index the code can form; entries default to "invalid"/NULL.
DAT_0047B7B8 = [-1] * 0x40            # int32 table at 0x47b7b8
PTR_FUN_0047B87C = [None] * 0x200     # code-pointer table at 0x47b87c


def _i32(x: int) -> int:
    """Wrap to signed 32-bit, modelling x86 32-bit register arithmetic."""
    x &= 0xFFFFFFFF
    return x - 0x100000000 if x & 0x80000000 else x


def _r32(mem, addr: int) -> int:
    """Dword load (little-endian), signed value."""
    return struct.unpack_from("<i", mem, addr)[0]


def _w32(mem, addr: int, val: int) -> None:
    """Dword store (little-endian)."""
    struct.pack_into("<I", mem, addr, val & 0xFFFFFFFF)


def _r8(mem, addr: int) -> int:
    """Byte load."""
    return mem[addr] & 0xFF


def _w8(mem, addr: int, val: int) -> None:
    """Byte store."""
    mem[addr] = val & 0xFF


def _half(x: int) -> int:
    """Native (CDQ;SUB;SAR 1) halving: truncation toward zero for int32."""
    x = _i32(x)
    return _i32((x - (1 if x < 0 else 0)) >> 1)


def convert_source_value_inplace(param_1: int, param_2: int, param_3: int,
                                 mem) -> int:
    """Mirror of 0x45b910..0x45ba56.

    param_1: native address of the source descriptor (dword [param_1] =
             buffer pointer, dword [param_1+8] = type index).
    param_2: native address of the format descriptor (byte at +0x110,
             flags dword at +0x11c).
    param_3: signed dword byte count (native ``int param_3``).
    mem: raw memory mapping (address -> byte).
    Returns: 0, 0x4000005f, or 0 (see notes).
    """
    param_3 = _i32(param_3)

    # 0x45b91b-0x45b91e: EBX = *param_1 (iVar4); ECX = [param_2+0x11c] & 2
    iVar4 = _r32(mem, param_1)
    uVar5 = struct.unpack_from("<I", mem, param_2 + 0x11C)[0] & 2

    # 0x45b91f-0x45b92a: if (uVar5==0) || (param_1[2]<5) || (param_1[2]>0x11)
    type_idx = _r32(mem, param_1 + 8)
    if uVar5 == 0 or type_idx < 5 or type_idx > 0x11:
        # ---- cVar3 path ----
        # 0x45b972-0x45b979: EDX = MOVSX(byte [param_2+0x110]) (cVar3);
        #                    EAX = param_1[2]; [EBP+0xc] = EDX
        cVar3 = _r8(mem, param_2 + 0x110)
        cVar3 = cVar3 - 0x100 if cVar3 & 0x80 else cVar3
        iVar7 = type_idx

        # 0x45b97a-0x45b989: range gate 0x19..0x1f or 0x28..0x30,
        #                    otherwise return 0 (0x45ba4f)
        if (0x19 <= iVar7 <= 0x1F) or (0x28 <= iVar7 <= 0x30):
            # 0x45b99b-0x45b9b5: symmetric XOR swap, only when
            #                    (uVar5 != 0) && (cVar3 == 0)
            if uVar5 != 0 and cVar3 == 0:
                iVar7 = 0
                if 0 < _half(param_3):
                    pbVar6 = iVar4 - 1 + param_3
                    # do-while (0x45b9b7-0x45b9d0)
                    while True:
                        # 0x45b9b7-0x45b9c2
                        cl = _r8(mem, iVar7 + iVar4)
                        dl = _r8(mem, pbVar6)
                        dl = dl ^ cl
                        cl = cl ^ dl
                        _w8(mem, iVar7 + iVar4, cl)
                        cl = _r8(mem, pbVar6)
                        cl = cl ^ dl
                        iVar7 = iVar7 + 1
                        _w8(mem, pbVar6, cl)
                        pbVar6 = pbVar6 - 1
                        if not (iVar7 < _half(param_3)):
                            break

            # 0x45b9d2-0x45b9e9: EAX = DAT_0047b7b8[param_1[2]];
            #                    CMP EAX,-1; JZ -> return 0x4000005f
            tab = DAT_0047B7B8[_r32(mem, param_1 + 8)]
            if tab == -1:
                return 0x4000005F
            # 0x45b9ed-0x45ba03: EAX = PTR_FUN[cVar3 + tab*5]; TEST; JZ ->
            #                    return 0 (0x45ba4f)
            fn = PTR_FUN_0047B87C[cVar3 + tab * 5]
            if fn is not None:
                # locals: local_14 @ EBP-0x10, local_10 @ EBP-0xc
                local_14 = [0]
                local_10 = [0]
                # 0x45ba07-0x45ba13: CALL fn(iVar4, 0, &local_14)
                iVar4 = fn(iVar4, 0, local_14, local_10, mem)
                # 0x45ba16-0x45ba1b: CMP EAX,1; JZ -> success path
                if iVar4 != 1:
                    return 0x4000005F
                # 0x45ba1d-0x45ba2e: if param_3 == 4: **param_1 = local_14
                if param_3 == 4:
                    _w32(mem, _r32(mem, param_1), local_14[0])
                    return 0
                # 0x45ba38-0x45ba4d: if param_3 == 8: store local_14 and
                #                    local_10 at **param_1 / **param_1+4
                if param_3 == 8:
                    _w32(mem, _r32(mem, param_1), local_14[0])
                    _w32(mem, _r32(mem, param_1) + 4, local_10[0])
        # 0x45ba4f-0x45ba56: XOR EAX,EAX; epilogue; RET
        return 0

    # ---- byte-swap path (0x45b92b-0x45b96e): returns 0 unconditionally ----
    iVar7 = 0
    if 0 < _half(param_3):
        pbVar6 = iVar4 - 1 + param_3
        # do-while (0x45b951-0x45b96a)
        while True:
            # 0x45b951-0x45b95c
            cl = _r8(mem, iVar7 + iVar4)
            dl = cl
            dl = dl ^ _r8(mem, pbVar6)
            cl = cl ^ dl
            _w8(mem, iVar7 + iVar4, cl)
            cl = _r8(mem, pbVar6)
            cl = cl ^ dl
            iVar7 = iVar7 + 1
            _w8(mem, pbVar6, cl)
            pbVar6 = pbVar6 - 1
            if not (iVar7 < _half(param_3)):
                break
    # 0x45b96d-0x45b976: XOR EAX,EAX; POP EDI,ESI,EBX; epilogue; RET
    return 0


# Backward-compat alias: callers import the raw name.
FUN_0045b910 = convert_source_value_inplace
