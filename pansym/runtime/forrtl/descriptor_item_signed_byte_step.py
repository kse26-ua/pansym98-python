"""descriptor_item_signed_byte_step (FUN_00459840) — FORRTL descriptor-item
helper (for_desc_item.c family): runs descriptor_item_parse and, only when
it returns 0, stores a SIGN-extended byte (MOVSX) of *cursor through
param_5 and advances *cursor by 2 (plain 32-bit add, wraps).  Pointers are
modelled as native addresses (ints) into the caller-provided raw-memory
mapping `mem` (address -> byte), same convention as FUN_0045bc30.py
(Pansym98.exe).

Native address range: 0x459840 .. 0x459874 (exclusive end), 52 addresses,
4 basic blocks (Ghidra 12.2, body range 0x459840-0x459874).
Native signature:  void FUN_00459840(int *param_1,undefined4 param_2,
                   undefined4 param_3,undefined4 param_4,int *param_5)
                   [cdecl, plain RET — caller cleans]
Frame:            PUSH EBP; MOV EBP,ESP; PUSH ESI; ... POP ESI; POP EBP; RET
Callers:          FUN_0044ed80 (0x44ed80), FUN_0044b0f0 (0x44b0f0)
Calls:            descriptor_item_parse (0x459540)
Globals touched:  none (all access is through pointer arguments)

Translation notes (facts preserved from the literal translation):
- 0x45984f-0x459853: TEST EAX,EAX; JNZ 0x459871 — the store block runs only
  when descriptor_item_parse returns 0.
- 0x459855-0x459859: *param_5 = MOVSX(byte at address *param_1) — a
  SIGN-extended byte load.
- 0x45985b-0x459862: *param_1 = *param_1 + 2 (plain 32-bit add, wraps).


Moved from the flat ``port_sync/FUN_00459840.py`` to
``pansym/runtime/forrtl/descriptor_item_signed_byte_step.py`` (deep-refactor step 17b,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_00459840.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations

from pansym.runtime.forrtl.descriptor_item_parse import descriptor_item_parse  # native 0x459540


def _i32(x: int) -> int:
    """Wrap to signed 32-bit, modelling x86 32-bit register arithmetic."""
    x &= 0xFFFFFFFF
    return x - 0x100000000 if x & 0x80000000 else x


def _r32(mem, addr: int) -> int:
    """Dword load (little-endian)."""
    return (mem[addr] | (mem[addr + 1] << 8) | (mem[addr + 2] << 16)
            | (mem[addr + 3] << 24)) & 0xFFFFFFFF


def _r8sx(mem, addr: int) -> int:
    """Byte load with MOVSX (sign extension) to a signed 32-bit value."""
    b = mem[addr] & 0xFF
    return b - 0x100 if b & 0x80 else b


def _w32(mem, addr: int, val: int) -> None:
    """Dword store (little-endian)."""
    val &= 0xFFFFFFFF
    mem[addr] = val & 0xFF
    mem[addr + 1] = (val >> 8) & 0xFF
    mem[addr + 2] = (val >> 16) & 0xFF
    mem[addr + 3] = (val >> 24) & 0xFF


def descriptor_item_signed_byte_step(cursor_addr: int, param_2: int,
                                     param_3: int, param_4: int,
                                     out_addr: int, mem) -> int:
    """Mirror of 0x459840..0x459872.

    cursor_addr: native address of a dword cell holding a raw pointer that
    is advanced by 2 on success; param_2..param_4: opaque dwords forwarded
    verbatim to descriptor_item_parse; out_addr: native address of a dword
    cell receiving the sign-extended byte; mem: raw memory mapping.
    """
    # 0x45984a-0x45984e: CALL 0x459540(param_1,param_2,param_3,param_4)
    status = descriptor_item_parse(cursor_addr, param_2, param_3, param_4,
                                   mem)

    # 0x45984f-0x459853: TEST EAX,EAX; JNZ 0x459871 (skip block on failure)
    if status == 0:
        # 0x459855-0x459859: ECX = *cursor_addr; EDX = MOVSX(byte [ECX]);
        #                    *out_addr = EDX
        _w32(mem, out_addr, _i32(_r8sx(mem, _r32(mem, cursor_addr))))
        # 0x45985b-0x459862: *cursor_addr = *cursor_addr + 2
        _w32(mem, cursor_addr, _i32(_r32(mem, cursor_addr) + 2))

    # 0x459871-0x459873: POP ESI; POP EBP; RET — native EAX at RET is the
    # parse status (untouched by the store block); callers test it.
    return status


# Backward-compatible native aliases.
FUN_00459840 = descriptor_item_signed_byte_step
