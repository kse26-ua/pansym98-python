"""unit_info_from_index (FUN_0045c0e0) — FORRTL per-unit info lookup by table
index, in Pansym98.exe.

Native address range: 0x45c0e0 .. 0x45c146 (exclusive end), 102 addresses,
15 basic blocks (Ghidra 12.2, body range 0x45c0e0-0x45c146).
Native signature:  int FUN_0045c0e0(int param_1)  [cdecl, plain RET]
Frame:            PUSH EBP; MOV EBP,ESP; ... POP EBP; RET
Caller:           unit_info_query (0x45bef0)
Calls:            FUN_00478980 (0x478980)

Globals touched (read-only):
  DAT_026c6e64 — pointer table, 8-byte stride; element at index (param_1+5)
                 is read as an int* (only the dword at +0 of the element).

What it does (literal):
  Validate param_1 as a table index (-4 <= param_1 <= 0x63); P =
  *(int*)(0x26c6e64 + (param_1+5)*8).  If P != 0 and (P->byte@0x118 & 1) and
  (P->byte@0x120 & 0x40): result = (P->dword@0xfc in {0,1,2}) ? FUN_00478980()
  : P->dword@0xa4; if 0x400 <= result <= 0x428 return result.  Otherwise -1.

Translation notes:
- Index validation follows the assembly's signed compares (JL/JZ at -5, JGE
  at 0x69 after ADD 5).  Valid range is param_1 in [-4, 0x63].
- The table and P's struct are read through `mem` (address -> byte); the
  table entry pointer P is itself read from mem at 0x26c6e64+(param_1+5)*8.
- The pseudocode reuses iVar2 for both the pointer P and the numeric result;
  distinct locals (P / res) are used here for clarity — same live values.


Moved from the flat ``port_sync/FUN_0045c0e0.py`` to
``pansym/runtime/forrtl/unit_info_from_index.py`` (deep-refactor step 11,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_0045c0e0.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations

from pansym.native.report_error_ret_minus1 import FUN_00478980  # native 0x478980 (another stream's slice)


def _i32(x: int) -> int:
    x &= 0xFFFFFFFF
    return x - 0x100000000 if x & 0x80000000 else x


def _r8(mem, addr: int) -> int:
    return mem[addr] & 0xFF


def _r32(mem, addr: int) -> int:
    """Dword load (little-endian)."""
    return (mem[addr] | (mem[addr + 1] << 8) | (mem[addr + 2] << 16)
            | (mem[addr + 3] << 24)) & 0xFFFFFFFF


def unit_info_from_index(param_1: int, mem) -> int:
    """Mirror of 0x45c0e0..0x45c146.

    param_1: int — native `int param_1` (signed table index).
    mem:     raw memory mapping (address -> byte).
    Returns: int — table-derived value in [0x400,0x428], or -1.
    """
    # 0x45c0ea-0x45c0f3: CMP EAX,-5; JL/JZ -> return -1; ADD EAX,5; CMP 0x69; JGE -> -1
    if param_1 < -5:
        return -1
    if param_1 == -5:
        return -1
    if (param_1 + 5) >= 0x69:
        return -1
    # 0x45c0f5: EAX = *(int*)(0x26c6e64 + (param_1+5)*8)  -> P
    P = _i32(_r32(mem, 0x26C6E64 + (param_1 + 5) * 8))
    # 0x45c0fc: TEST EAX,EAX; JZ -> return -1
    if P == 0:
        return -1
    # 0x45c102: TEST byte [P+0x118],0x1; JZ -> -1
    if (_r8(mem, P + 0x118) & 1) == 0:
        return -1
    # 0x45c108: TEST byte [P+0x120],0x40; JZ -> -1
    if (_r8(mem, P + 0x120) & 0x40) == 0:
        return -1
    # 0x45c10e-0x45c11c: iVar1 = P->dword@0xfc; if in {1,0,2} -> FUN_00478980()
    iVar1 = _i32(_r32(mem, P + 0xFC))
    if iVar1 == 1 or iVar1 == 0 or iVar1 == 2:
        res = FUN_00478980()              # 0x45c12e: CALL 0x478980
    else:
        res = _i32(_r32(mem, P + 0xA4))   # 0x45c122: MOV EAX,[P+0xa4]
    # 0x45c133-0x45c13c: CMP EAX,0x400; JL -> -1; CMP EAX,0x428; JLE -> return res
    if res < 0x400:
        return -1
    if res <= 0x428:
        return res
    return -1


# Backward-compatible native alias.
FUN_0045c0e0 = unit_info_from_index
