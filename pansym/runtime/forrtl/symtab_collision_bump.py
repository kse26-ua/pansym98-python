"""symtab_collision_bump (FUN_0045b8c0) — FORRTL symbol-table collision
counter bump in Pansym98.exe.

Native address range: 0x45b8c0 .. 0x45b90b (exclusive end), 75 addresses,
9 basic blocks (Ghidra 12.2, body range 0x45b8c0-0x45b90b).
Native signature:  void FUN_0045b8c0(int param_1,int param_2,int param_3)
                   [cdecl, plain RET — caller cleans]
Frame:            PUSH EBP; MOV EBP,ESP; PUSH EBX,ESI,EDI;
                  ... POP EDI,ESI,EBX; POP EBP; RET
Callers:          FUN_0044cde0, FUN_0044f9d0, FUN_00451020, FUN_00446c90,
                  FUN_004495b0, FUN_004455e0, FUN_00452cd0
Calls:            none (leaf)

Translation notes:
- All three parameters are native addresses into the caller-provided
  raw-memory mapping `mem` (address -> byte): param_2 is an int32 array,
  param_3 is a descriptor whose dword at +4 is a signed bound; the table
  walk reads triples of dwords starting at param_3 + (param_1*3+3)*4.
- Outer guard (0x45b8cd-0x45b8d0): CMP EAX,[EBX+4]; JGE 0x45b906 — the body
  runs only for param_1 < bound, SIGNED.
- Loop (0x45b8de-0x45b8f5): do-while over piVar2/piVar1; the walk stops and
  bumps when *piVar2 < *piVar1 (JL 0x45b900), continues (re-reading both
  cells each round) while *piVar2 >= *piVar1; on equality *piVar2 = piVar1[1]
  before the advance; exit-with-return when param_1 reaches the bound.
- Bump exit (0x45b900-0x45b903): INC dword ptr [param_2 + param_1*4].


Moved from the flat ``port_sync/FUN_0045b8c0.py`` to
``pansym/runtime/forrtl/symtab_collision_bump.py`` (deep-refactor step 29e,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_0045b8c0.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations

import struct


def _i32(x: int) -> int:
    """Wrap to signed 32-bit, modelling x86 32-bit register arithmetic."""
    x &= 0xFFFFFFFF
    return x - 0x100000000 if x & 0x80000000 else x


def _r32(mem, addr: int) -> int:
    """Dword load (little-endian)."""
    return struct.unpack_from("<i", mem, addr)[0]


def _w32(mem, addr: int, val: int) -> None:
    """Dword store (little-endian)."""
    struct.pack_into("<I", mem, addr, val & 0xFFFFFFFF)


def symtab_collision_bump(param_1: int, param_2, param_3, mem=None) -> None:
    """Mirror of 0x45b8c0..0x45b909.

    Two argument conventions:
    - raw-mem form: param_2 / param_3 are native addresses into the
      caller-provided raw-memory mapping `mem` (address -> byte);
    - object form (polished callers): param_2 is a python list of int32
      (bumped in place) and param_3 is a descriptor list whose dword at
      index 1 is the signed bound and whose triple-dword records start at
      index 3 (native +4 / +0xc offsets divided by 4).

    Native layout both cases: dword at +4 = signed bound; the walk reads
    triples of dwords starting at +0xc, comparing each triple's first
    dword against the array cell, copying the triple's second dword over
    the cell on equality, and bumping the cell by one when it is smaller.
    """
    param_1 = _i32(param_1)

    if not isinstance(param_2, int):
        # ---- object form ----
        bound = _i32(param_3[1])
        if param_1 < bound:
            i = param_1
            while True:
                v2 = _i32(param_2[i])
                v1 = _i32(param_3[3 + 3 * i])
                if v2 < v1:
                    break
                if v2 == v1:
                    param_2[i] = _i32(param_3[3 + 3 * i + 1])
                i = _i32(i + 1)
                if i >= bound:
                    return
            param_2[i] = _i32(v2 + 1)
        return

    # ---- raw-mem form ----
    # 0x45b8cd-0x45b8d0: CMP EAX,[EBX+4]; JGE 0x45b906 (epilogue, no-op)
    if param_1 < _r32(mem, param_3 + 4):
        # 0x45b8d2-0x45b8dd: EDX = param_2 + param_1*4 (piVar2);
        #                    ECX = param_3 + (param_1*3+3)*4 (piVar1)
        off2 = param_1 * 4
        off1 = (param_1 * 3 + 3) * 4
        while True:
            # 0x45b8de-0x45b8e4: ESI = *piVar2; EDI = *piVar1; CMP; JL bump
            v2 = _r32(mem, param_2 + off2)
            v1 = _r32(mem, param_3 + off1)
            if v2 < v1:
                break
            # 0x45b8e6-0x45b8ea: equality case — *piVar2 = piVar1[1]
            if v2 == v1:
                _w32(mem, param_2 + off2, _r32(mem, param_3 + off1 + 4))
            # 0x45b8ec-0x45b8f0: param_1++; piVar1 += 3 dwords; piVar2 += 1
            param_1 = _i32(param_1 + 1)
            off1 += 12
            off2 += 4
            # 0x45b8f1-0x45b8f5: CMP param_1,bound; JL 0x45b8de; else return
            if param_1 >= _r32(mem, param_3 + 4):
                return
        # 0x45b900-0x45b903: *piVar2 = *piVar2 + 1
        _w32(mem, param_2 + off2, _i32(v2 + 1))

    # 0x45b906-0x45b90a: POP EDI,ESI,EBX; POP EBP; RET
    return


# Backward-compat alias: callers import the raw name.
FUN_0045b8c0 = symtab_collision_bump
