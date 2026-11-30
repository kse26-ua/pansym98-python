"""unaligned_dword_load (FUN_0045d140) — unaligned little-endian 32-bit
load through the raw-memory mapping `mem` (Pansym98.exe).

Native address range: 0x45d140 .. 0x45d183 (exclusive end), 67 addresses,
3 basic blocks (Ghidra 12.2).
Native signature:  undefined FUN_0045d140(uint param_1)  [unknown]
Callers:           unit_name_hash (0x45d0d0), 0x45ba60
Callees:           -

What it does (literal):
  ECX = param_1; EAX = param_1 & 0xfc; ECX = param_1 & 3; if ECX == 0
  (JZ 0x45d171): return *(uint*)(param_1 & 0xfffffffc).  Else:
  EDX = [EAX+4]; EAX = [EAX]; ECX = (4 - off) << 3; EDX <<= CL;
  ECX = off*8; EAX >>= CL; return EAX | EDX.  That is an unaligned
  little-endian 32-bit load: dword at (param_1 & ~3) >> (off*8) |
  next dword << ((4-off)*8).  The JZ-target block in the asm
  (SHR EAX,CL with CL=0, XOR EDX,EDX, OR EAX,EDX) reduces to the same
  plain aligned dword load; both followed.
- Memory access is modelled through the raw-memory mapping `mem`
  (address -> byte), same convention as the heap-wrapper family.


Moved from the flat ``port_sync/FUN_0045d140.py`` to
``pansym/runtime/forrtl/unaligned_dword_load.py`` (deep-refactor step 29e,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_0045d140.py``
is now a module-alias transition shim resolving to this
module object."""


def _r32(mem, addr: int) -> int:
    """Dword load (little-endian)."""
    return (mem[addr] | (mem[addr + 1] << 8) | (mem[addr + 2] << 16)
            | (mem[addr + 3] << 24)) & 0xFFFFFFFF


def unaligned_dword_load(param_1: int, mem) -> int:
    """Mirror of 0x45d140..0x45d182 (unaligned dword load).

    param_1: native address (uint).  mem: raw memory mapping
    (address -> byte).  Returns the 32-bit value at param_1 (native EAX).
    """
    # 0x45d140-0x45d145: PUSH EBP; MOV EBP,ESP; MOV ECX,[EBP+8]; PUSH ESI
    # 0x45d148-0x45d14b: MOV EAX,ECX; AND AL,0xfc  (EAX = param_1 & 0xfffffffc)
    base = param_1 & 0xFFFFFFFC
    # 0x45d14c-0x45d151: AND ECX,0x3; MOV ESI,ECX; JZ 0x45d171
    off = param_1 & 3
    if off == 0:
        # 0x45d171-0x45d182: MOV EAX,[EAX]; SHR EAX,CL (CL = 0*8 = 0);
        #                   XOR EDX,EDX; OR EAX,EDX -> plain aligned dword
        return _r32(mem, base)
    # 0x45d153-0x45d15b: MOV EDX,[EAX+4]; MOV EAX,[EAX];
    #                   MOV ECX,0x4; SUB ECX,ESI; SHL ECX,0x3; SHL EDX,CL
    hi = _r32(mem, base + 4)
    lo = _r32(mem, base)
    hi = (hi << ((4 - off) * 8)) & 0xFFFFFFFF
    # 0x45d15c-0x45d16a: LEA ECX,[ESI*8+0x0]; POP ESI; SHR EAX,CL;
    #                   OR EAX,EDX; POP EBP; RET
    lo = lo >> (off * 8)
    return (lo | hi) & 0xFFFFFFFF


# Backward-compatible native alias.
FUN_0045d140 = unaligned_dword_load
