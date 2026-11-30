"""unit_info_query (FUN_0045bef0) — FORRTL per-unit info lookup by unit
control block, in Pansym98.exe.

Native address range: 0x45bef0 .. 0x45c0db (exclusive end), 491 addresses,
28 basic blocks (Ghidra 12.2, body range 0x45bef0-0x45c0db).
Native signature:  undefined4 FUN_0045bef0(int param_1)  [cdecl]
Frame:            PUSH EBP; MOV EBP,ESP; SUB ESP,0x20; PUSH ESI; PUSH EDI;
                  ... MOV ESP,EBP; POP EBP; RET
Caller:           FUN_0045c1f0 (0x45c1f0)
Calls:            unit_control_block_acquire (0x458cb0, clean);
                  unit_info_from_index (0x45c0e0, this slice);
                  FUN_0044adf0 (0x44adf0); FUN_00456790 (0x456790,
                  error_semantics_dispatch, clean); FUN_00478980 (0x478980);
                  unit_detach_forwarder (0x459210, clean)

What it does (literal):
  1. iVar3 = param_1; iVar1 = unit_control_block_acquire(param_1,
     &param_1, local_24, 4).  If iVar1 != 0, return
     unit_info_from_index(iVar3).
  2. If (param_1->byte@0x118 & 1) == 0:
       - if iVar3 in {0,5,6}: run a 10-step read-modify-write on the
         dwords at param_1+0x11c and param_1+0x120 (bit set/clear/move),
         then iVar1 = FUN_0044adf0(param_1,1,4,1); if iVar1 != 0 return
         error_semantics_dispatch(2, iVar1, iVar1, param_1).
       - if (param_1->byte@0x118 & 1) == 0: unit_detach_forwarder(iVar3);
         return -1.
  3. iVar1 = param_1->dword@0xfc; if iVar1 in {0,1,2}:
     uVar2 = FUN_00478980(); elif (param_1->byte@0x120 & 0x40)==0:
     uVar2 = -1; else uVar2 = param_1->dword@0xa4.
  4. iVar3 = unit_detach_forwarder(iVar3); if iVar3 == 0 return uVar2;
     else return -1.

Translation notes:
- param_1 is a native int used as a struct pointer (all struct access is
  via `mem` at param_1+offset).  It is also compared against the small
  sentinels 0/5/6 (iVar3 == 0/5/6) exactly as the binary does; those
  comparisons are integer compares on the raw value, independent of the
  pointer dereferences.
- unit_control_block_acquire receives &param_1 (a real in/out pointer to
  the param_1 stack slot, LEA [EBP+0x8]) — modelled as a 1-element list
  `param_1_out`; the possibly-updated value is read back after the call.
  Its 3rd arg is the 32-byte local_24 buffer, modelled as a bytearray.
- The 10-step RMW on +0x11c/+0x120 follows the assembly instruction-by-
  instruction (OR CH,1; bit 0x200000 move via SHR 6; bit 0x10000000 via
  SHL 1 of bit 0x8000000; then five (shift,mask) transfers of bits
  0x40000,0x20000,0x10000,0x4000,0x2000 from +0x11c into bits
  0x200,0x400,0x800,0x2000,0x4000 of +0x120).  Equivalent to the
  pseudocode.
- NOTE: the clean unit_detach_forwarder (0x459210) is annotated `-> None`
  while the native code tests its EAX return; the literal EAX test is kept
  here verbatim (integration reconciles against the raw translation).


Moved from the flat ``port_sync/FUN_0045bef0.py`` to
``pansym/runtime/forrtl/unit_info_query.py`` (deep-refactor step 11,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_0045bef0.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations

from pansym.runtime.forrtl.unit_control_block_acquire import unit_control_block_acquire  # native 0x458cb0 (clean)
from pansym.runtime.forrtl.error_semantics_dispatch import error_semantics_dispatch  # native 0x456790 (clean)
from pansym.runtime.forrtl.unit_detach_forwarder import unit_detach_forwarder      # native 0x459210 (clean)
from pansym.runtime.forrtl.unit_info_from_index import unit_info_from_index       # native 0x45c0e0 (this slice)


def _i32(x: int) -> int:
    """Wrap to signed 32-bit, modelling x86 32-bit register arithmetic."""
    x &= 0xFFFFFFFF
    return x - 0x100000000 if x & 0x80000000 else x


def _r8(mem, addr: int) -> int:
    return mem[addr] & 0xFF


def _r32(mem, addr: int) -> int:
    """Dword load (little-endian)."""
    return (mem[addr] | (mem[addr + 1] << 8) | (mem[addr + 2] << 16)
            | (mem[addr + 3] << 24)) & 0xFFFFFFFF


def _w32(mem, addr: int, val: int) -> None:
    """Dword store (little-endian)."""
    val &= 0xFFFFFFFF
    mem[addr] = val & 0xFF
    mem[addr + 1] = (val >> 8) & 0xFF
    mem[addr + 2] = (val >> 16) & 0xFF
    mem[addr + 3] = (val >> 24) & 0xFF


def unit_info_query(param_1: int, mem) -> int:
    """Mirror of 0x45bef0..0x45c0db.

    param_1: int — native `int param_1` (unit id / struct pointer; also
             compared to the sentinels 0/5/6 as a raw int).
    mem:     raw memory mapping (address -> byte) covering the param_1
             struct.
    Returns: undefined4 (0xffffffff / uVar2 / error_semantics_dispatch(...)
             result).
    """
    from pansym.runtime.forrtl.open_parameter_record_dispatch import FUN_0044adf0  # native 0x44adf0
    from pansym.native.report_error_ret_minus1 import FUN_00478980  # native 0x478980

    # 0x45bef9-0x45bf0f: EDI = param_1; EAX = &local_24; PUSH 4; ECX = &param_1;
    #                   PUSH &local_24; PUSH &param_1; PUSH EDI; CALL 0x458cb0
    iVar3 = param_1
    local_24 = bytearray(32)          # @ EBP-0x20 (32-byte buffer)
    param_1_out = [param_1]           # &param_1 (LEA [EBP+0x8]) in/out slot
    iVar1 = unit_control_block_acquire(param_1, param_1_out, local_24, 4)
    param_1 = param_1_out[0]          # read back any update through &param_1
    # 0x45bf15: TEST EAX,EAX; JZ 0x45bf21
    if iVar1 != 0:
        # 0x45bf17-0x45bf1f: PUSH EDI(iVar3); CALL 0x45c0e0; return its result
        return unit_info_from_index(iVar3)

    # 0x45bf21-0x45bf27: EAX = param_1; TEST byte [EAX+0x118],0x1; JNZ 0x45c08c
    if (_r8(mem, param_1 + 0x118) & 1) == 0:
        # 0x45bf2e-0x45bf3c: if (iVar3==0 || iVar3==5 || iVar3==6)
        if iVar3 == 0 or iVar3 == 5 or iVar3 == 6:
            # ---- 10-step RMW on +0x11c / +0x120 (0x45bf3e-0x45c069) ----
            # 0x45bf3e-0x45bf48: dword[0x11c] |= 0x100  (OR CH,1 sets byte+1 bit0)
            c11c = _r32(mem, param_1 + 0x11C) | 0x100
            _w32(mem, param_1 + 0x11C, c11c)
            # 0x45bf4e-0x45bf5c: bit 0x200000 = (dword[0x11c] >> 6) & 0x200000,
            #                  cleared-then-set in dword[0x11c]
            c11c = _r32(mem, param_1 + 0x11C)
            c11c = ((c11c >> 6) & 0x200000) | (c11c & 0xFFDFFFFF)
            _w32(mem, param_1 + 0x11C, c11c)
            # 0x45bf5f-0x45bf6d: bit 0x1000000 = (dword[0x11c] & 0x8000000) << 1
            c11c = _r32(mem, param_1 + 0x11C)
            c11c = ((c11c & 0x8000000) << 1) | (c11c & 0xEFFFFFFF)
            _w32(mem, param_1 + 0x11C, c11c)
            # 0x45bf70-0x45c069: five (shift,mask) transfers +0x11c -> +0x120
            c11c = _r32(mem, param_1 + 0x11C)
            c120 = _r32(mem, param_1 + 0x120)
            c120 = ((c11c >> 0x12) & 0x200) | (c120 & 0xFFFFFDFF)   # 0x45bf70
            _w32(mem, param_1 + 0x120, c120)
            c120 = _r32(mem, param_1 + 0x120)
            c120 = ((c11c >> 0x11) & 0x400) | (c120 & 0xFFFFFBFF)   # 0x45bf7c
            _w32(mem, param_1 + 0x120, c120)
            c120 = _r32(mem, param_1 + 0x120)
            c120 = ((c11c >> 0x10) & 0x800) | (c120 & 0xFFFFF7FF)   # 0x45bf88
            _w32(mem, param_1 + 0x120, c120)
            c120 = _r32(mem, param_1 + 0x120)
            c120 = ((c11c >> 0x0E) & 0x2000) | (c120 & 0xFFFFDFFF)  # 0x45bf94
            _w32(mem, param_1 + 0x120, c120)
            c120 = _r32(mem, param_1 + 0x120)
            c120 = ((c11c >> 0x0D) & 0x4000) | (c120 & 0xFFFFBFFF)  # 0x45bfa0
            _w32(mem, param_1 + 0x120, c120)

            # 0x45c069-0x45c06c: iVar1 = FUN_0044adf0(param_1,1,4,1)
            iVar1 = FUN_0044adf0(param_1, 1, 4, 1)
            # 0x45c06e: TEST EAX,EAX; JZ 0x45c071
            if iVar1 != 0:
                # 0x45c071-0x45c081: return FUN_00456790(2, iVar1, iVar1, param_1)
                return error_semantics_dispatch(2, iVar1, iVar1, param_1)

        # 0x45c071-0x45c081 (JZ target): re-test byte@0x118 bit0
        if (_r8(mem, param_1 + 0x118) & 1) == 0:
            # 0x45c083-0x45c08a: unit_detach_forwarder(iVar3); return -1
            unit_detach_forwarder(iVar3)
            return 0xFFFFFFFF

    # LAB_0045c08c:
    # 0x45c08c-0x45c0b4: iVar1 = param_1->dword@0xfc; if in {1,0,2} -> FUN_00478980
    iVar1 = _i32(_r32(mem, param_1 + 0xFC))
    if iVar1 == 1 or iVar1 == 0 or iVar1 == 2:
        # 0x45c0b6: CALL 0x478980; MOV ESI,EAX
        uVar2 = FUN_00478980()
    elif (_r8(mem, param_1 + 0x120) & 0x40) == 0:
        # 0x45c0b1: OR ESI,0xffffffff — uVar2 = -1
        uVar2 = 0xFFFFFFFF
    else:
        # 0x45c0ad: MOV ESI,dword [EAX+0xa4] — uVar2 = param_1->dword@0xa4
        uVar2 = _r32(mem, param_1 + 0xA4)

    # 0x45c0bd-0x45c0c4: iVar3 = unit_detach_forwarder(iVar3); TEST EAX,EAX; JZ 0x45c0d3
    iVar3 = unit_detach_forwarder(iVar3)
    if iVar3 == 0:
        # 0x45c0d3: MOV EAX,ESI — return uVar2
        return uVar2
    # 0x45c0d6: OR EAX,0xffffffff — return -1
    return 0xFFFFFFFF


# Backward-compatible native alias.
FUN_0045bef0 = unit_info_query
