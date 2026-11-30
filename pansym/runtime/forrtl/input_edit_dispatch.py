"""input_edit_dispatch (FUN_0045a4d0) — FORRTL input-editing dispatch
driver over a parsed format descriptor (input side; companion to the
output-side output_edit_dispatch at 0x459a20).

Native address range: 0x45a4d0 .. 0x45ac8c (exclusive end), 1980 addresses,
161 basic blocks (Ghidra 12.2, body range 0x45a4d0-0x45ac8c).
Native signature:  undefined4 FUN_0045a4d0(int param_1,char *param_2,
                   undefined4 *param_3)   [cdecl, plain RET]
Frame:            PUSH EBP; MOV EBP,ESP; SUB ESP,0x10; PUSH EBX,ESI,EDI;
                  epilogue: POP EDI,ESI,EBX; MOV ESP,EBP; POP EBP; RET
Callers:          FUN_00453b60, FUN_004536e0, FUN_004495b0, FUN_00452cd0
Calls:            FUN_00463f20 (0x463f20), FUN_00463aa0 (0x463aa0),
                  checked_store_i8 (0x45ae50), FUN_004640a0 (0x4640a0),
                  FUN_00463fc0 (0x463fc0), checked_store_i16 (0x45aeb0),
                  checked_store_u16 (0x45aee0), FUN_00464520 (0x464520),
                  FUN_00463f70 (0x463f70), FUN_004643b0 (0x4643b0),
                  FUN_00462ee0 (0x462ee0), checked_store_u8 (0x45ae80),
                  FUN_004646c0 (0x4646c0)

Translation notes (facts preserved from the literal translation):
- Pointers are modelled as native addresses (ints) into the caller-provided
  raw-memory mapping `mem` (address -> byte). param_1 is a descriptor base
  (bytes/words/dwords read at +0x38, +0x40, +0x42, +0x44, +0x48, +0x4c);
  param_2 is a char buffer (source text); param_3 is a 4-dword descriptor
  ([0] = data pointer, [1] = secondary dword, [2] = type tag, [3] = length).
- The outer switch on cVar3 = *(char*)(param_1+0x48) is a jump table
  (index table 0x45acac, target table 0x45ac8c, range 0x13..0x43);
  Ghidra's pseudocode rendering of the case groups is followed verbatim.
  default -> return 0xc0000030.
- The case_float_flag/case_l_edit/case_a_edit inner switches on param_3[2]
  are likewise jump tables (index tables 0x45ae34/0x45ad3c/0x45ad8c /
  target tables 0x45ae28/0x45ad20/0x45ad70); their defaults return
  0xc000003d (propagated via the sentinel status -0x3FFFFC3 so the
  0x45ac20 epilogue is bypassed, exactly as the native direct return).
- Flag word flags (EDI in the listing): base 0x40 when cVar3 in
  {'#',' ','0','3'}, then OR-mapped from *(uint*)(param_1+0x4c):
  bit0x2 -> 0x40, bit0x1 -> 0x2, bit0x4000 -> 0x1000, bit0x8000 -> 0x800,
  bit0x10000 -> 0x2000, bit0x40000 -> 0x400, bit0x80000 -> 0x4000.
- The cVar3 width selector used by the numeric cases:
  cVar3 = (-((flags & 2) != 0) & 0x3e) + 2  (2 or 0x40, i.e. NEG CL; SBB;
  AND 0x3e; ADD 2 in the listing).
- Copy loops use native MOVSD.REP + MOVSB.REP shapes (dword loop of
  count>>2, then byte loop of count&3).  The 0x13/0x1c/0x1d string case
  pads with 0x20 bytes from index uVar4 up to param_3[3]-1.
- Epilogue (0x45ac20-0x45ac8a): return 0 when local_status (status, EBP-0x4)
  is 0, 10 or 12; otherwise 0xc0000040.
- Callees not yet exported in this slice (all 0x46xxxx) are imported
  lazily so this module stays importable out of export order.


Moved from the flat ``port_sync/FUN_0045a4d0.py`` to
``pansym/runtime/forrtl/input_edit_dispatch.py`` (deep-refactor step 13,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_0045a4d0.py``
is now a module-alias transition shim resolving to this
module object."""

import struct

from pansym.runtime.forrtl.read import checked_store_i8   # native 0x45ae50
from pansym.runtime.forrtl.read import checked_store_u8   # native 0x45ae80
from pansym.runtime.forrtl.read import checked_store_i16  # native 0x45aeb0
from pansym.runtime.forrtl.read import checked_store_u16  # native 0x45aee0


def _i32(x: int) -> int:
    """Wrap to signed 32-bit, modelling x86 32-bit register arithmetic."""
    x &= 0xFFFFFFFF
    return x - 0x100000000 if x & 0x80000000 else x


def _u32(x: int) -> int:
    """Wrap to unsigned 32-bit."""
    return x & 0xFFFFFFFF


def _r32u(mem, addr: int) -> int:
    """Dword load (little-endian), unsigned value."""
    return (mem[addr] | (mem[addr + 1] << 8)
            | (mem[addr + 2] << 16) | (mem[addr + 3] << 24)) & 0xFFFFFFFF


def _r32s(mem, addr: int) -> int:
    """Dword load (little-endian), signed value."""
    v = _r32u(mem, addr)
    return v - 0x100000000 if v & 0x80000000 else v


def _w32(mem, addr: int, val: int) -> None:
    """Dword store (little-endian)."""
    val &= 0xFFFFFFFF
    mem[addr] = val & 0xFF
    mem[addr + 1] = (val >> 8) & 0xFF
    mem[addr + 2] = (val >> 16) & 0xFF
    mem[addr + 3] = (val >> 24) & 0xFF


def _r8(mem, addr: int) -> int:
    """Byte load."""
    return mem[addr] & 0xFF


def _w8(mem, addr: int, val: int) -> None:
    """Byte store."""
    mem[addr] = val & 0xFF


def _r8sxb(mem, addr: int) -> int:
    """Byte load with MOVSX to signed value."""
    b = mem[addr] & 0xFF
    return b - 0x100 if b & 0x80 else b


def _r16s(mem, addr: int) -> int:
    """Word load (little-endian), signed value (MOVSX source)."""
    v = (mem[addr] | (mem[addr + 1] << 8)) & 0xFFFF
    return v - 0x10000 if v & 0x8000 else v


def _w16(mem, addr: int, val: int) -> None:
    """Word store (little-endian)."""
    mem[addr] = val & 0xFF
    mem[addr + 1] = (val >> 8) & 0xFF


def _field_bytes(mem, addr: int, width: int) -> bytes:
    """Materialise the `width` field bytes at the raw arena address for
    the object-model parser callees (native char* + length)."""
    if not isinstance(addr, int) or addr == 0:
        return b""
    return bytes(mem.get((addr + i) & 0xFFFFFFFF, 0) & 0xFF
                 for i in range(max(0, width)))


def input_edit_dispatch(param_1: int, param_2: int, param_3: int, mem) -> int:
    """Mirror of 0x45a4d0..0x45ac8a.

    param_1: native address of the format descriptor.
    param_2: native address of the char buffer (source text).
    param_3: native address of the 4-dword value descriptor.
    mem: raw memory mapping (address -> byte).
    Returns: 0 / 0xc0000030 / 0xc000003d / 0xc0000040 (see notes).
    """
    local_status = 0    # status, native slot [EBP-0x4]
    local_10 = 0        # scratch dword, native slot [EBP-0x8]/[EBP-0xc]

    # 0x45a4dd-0x45a4e1: tag = *(char*)(param_1 + 0x48)
    b = _r8(mem, param_1 + 0x48)
    tag = b - 0x100 if b & 0x80 else b

    # 0x45a4e4-0x45a4f4: outer jump table, range 0x13..0x43 (JA -> default)
    if not (0x13 <= tag <= 0x43):
        # 0x45ac80-0x45ac8a: return 0xc0000030
        return 0xC0000030
    # ================= case_float_flag group =================
    # case 0x14,0x15,0x16,0x1e,0x1f,0x20,0x21,0x2e,0x2f,0x30,0x31,0x32,0x33
    if tag in (0x14, 0x15, 0x16, 0x1E, 0x1F, 0x20, 0x21,
               0x2E, 0x2F, 0x30, 0x31, 0x32, 0x33):
        # 0x45aae3-0x45aae8: if tag in '#',' ','0','3': flags = 0x40
        flags = 0
        if tag in (0x23, 0x20, 0x30, 0x33):
            flags = 0x40
        # 0x45aae8-0x45ab3e: OR-map from *(uint*)(param_1+0x4c)
        desc_flags = _r32u(mem, param_1 + 0x4C)
        if desc_flags & 0x2:
            flags |= 0x40
        if desc_flags & 0x1:
            flags |= 0x2
        if desc_flags & 0x4000:
            flags |= 0x1000
        if desc_flags & 0x8000:
            flags |= 0x800
        if desc_flags & 0x10000:
            flags |= 0x2000
        if desc_flags & 0x40000:
            flags |= 0x400
        if desc_flags & 0x80000:
            flags |= 0x4000

        # inner switch on param_3[2] (0x45ab40-0x45ab5e, JA -> 0xc000003d)
        t = _r32s(mem, param_3 + 8)
        if t in (0x1A, 0x1B, 0x1C, 0x1D, 0x1E):
            # 0x45ab60-0x45ab82: float path via FUN_00463aa0 or -1.0f const
            data_ptr = _r32u(mem, param_3)
            if (desc_flags & 0x4000000) == 0:
                from pansym.runtime.forrtl.read import FUN_00463aa0  # native 0x463aa0
                local_status = FUN_00463aa0(
                    param_2, _r32u(mem, param_1 + 0x38),
                    _r8sxb(mem, param_1 + 0x44), _r16s(mem, param_1 + 0x40),
                    flags, data_ptr, mem)
            elif _r8(mem, param_2) in (0x66, 0x46):   # 'f' / 'F'
                _w32(mem, data_ptr, 0)
            else:
                _w32(mem, data_ptr, 0xBF800000)
        elif t in (0x28, 0x29, 0x2C, 0x30, 0x31):
            # 0x45ab8e-0x45ac1b: double path via FUN_00462ee0 or -1.0 const
            data_ptr = _r32u(mem, param_3)
            if (desc_flags & 0x4000000) == 0:
                from pansym.runtime.forrtl.read import FUN_00462ee0  # native 0x462ee0
                local_status = FUN_00462ee0(
                    param_2, _r32u(mem, param_1 + 0x38),
                    _r8sxb(mem, param_1 + 0x44), _r16s(mem, param_1 + 0x40),
                    flags, data_ptr, mem)
            else:
                if _r8(mem, param_2) in (0x66, 0x46):  # 'f' / 'F'
                    local_10 = 0
                else:
                    local_10 = 0xBFF00000
                _w32(mem, data_ptr, 0)
                _w32(mem, data_ptr + 4, local_10)
        else:
            # switchD_0045ab52_caseD_1f: 0x45ac74-0x45ac7e
            return 0xC000003D

    # ============ case 0x17,0x22,0x23 + fall-through string case ==========
    elif tag in (0x17, 0x22, 0x23):
        item_type = _r32s(mem, param_3 + 8)
        if 4 < item_type < 0xD:
            # 0x45a9fa-0x45aa06: zero words at +0x40/+0x42, goto case_l_edit
            _w16(mem, param_1 + 0x40, 0)
            _w16(mem, param_1 + 0x42, 0)
            return _finish(_case_l_edit(param_1, param_2, param_3, mem))
        if 0xC < item_type < 0x12:
            # 0x45aa40-0x45aa4c: zero words, goto case_a_edit
            _w16(mem, param_1 + 0x40, 0)
            _w16(mem, param_1 + 0x42, 0)
            return _finish(_case_a_edit(param_1, param_2, param_3, mem))
        if item_type < 0x38 or item_type > 0x39:
            # goto switchD_0045a501_caseD_14 (the block above)
            return _finish(_case_float_flag(param_1, param_2, param_3, mem))
        # 0x38/0x39: zero words, fall through into the 0x13 case body
        _w16(mem, param_1 + 0x40, 0)
        _w16(mem, param_1 + 0x42, 0)
        return _finish(_case_string_copy(param_1, param_2, param_3, mem))

    # ================= case 0x13,0x1c,0x1d: string copy ===================
    elif tag in (0x13, 0x1C, 0x1D):
        return _finish(_case_string_copy(param_1, param_2, param_3, mem))

    # ================= case 0x18,0x24,0x25 ================================
    elif tag in (0x18, 0x24, 0x25):
        return _finish(_case_l_edit(param_1, param_2, param_3, mem))

    # ================= case 0x19,0x26 =====================================
    elif tag in (0x19, 0x26):
        return _finish(_case_a_edit(param_1, param_2, param_3, mem))

    # ================= case 0x1a,0x27,0x28 (size 2) =======================
    elif tag in (0x1A, 0x27, 0x28):
        return _finish(_case_int_group(param_1, param_2, param_3, mem, 2))

    # ================= case 0x1b,0x29,0x2a (size 0x10) ====================
    elif tag in (0x1B, 0x29, 0x2A):
        return _finish(_case_int_group(param_1, param_2, param_3, mem, 0x10))

    # ================= case 0x2b,0x2c,0x2d (size 2) =======================
    elif tag in (0x2B, 0x2C, 0x2D):
        return _finish(_case_int_group(param_1, param_2, param_3, mem, 2))

    else:
        # default: 0x45ac80-0x45ac8a: return 0xc0000030
        return 0xC0000030

    return _epilogue(local_status)


def _epilogue(local_status: int) -> int:
    """0x45ac20-0x45ac8a: 0 when status in {0,10,12}, else 0xc0000040."""
    if local_status == 0 or local_status == 10 or local_status == 12:
        return 0
    return 0xC0000040


def _finish(local_status: int) -> int:
    """Direct-return discriminator for the inner-switch default.

    The native inner-switch defaults RETURN 0xc000003d directly (0x45ac74),
    bypassing the 0x45ac20 epilogue.  The case helpers above signal that
    path with the impossible-status sentinel -0x3FFFFC3; map it back here.
    """
    if local_status == -0x3FFFFC3:
        return 0xC000003D
    return _epilogue(local_status)


def _case_float_flag(param_1: int, param_2: int, param_3: int, mem) -> int:
    """switchD_0045a501_caseD_14 body (flag build + float/double dispatch).

    Re-enters the flag-building block reached via the 0x17-family goto.
    Returns the local_status status.
    """
    # 0x45aae3-0x45aae8: (tag re-read at +0x48 by the native goto target)
    b = _r8(mem, param_1 + 0x48)
    tag = b - 0x100 if b & 0x80 else b
    flags = 0
    if tag in (0x23, 0x20, 0x30, 0x33):
        flags = 0x40
    desc_flags = _r32u(mem, param_1 + 0x4C)
    if desc_flags & 0x2:
        flags |= 0x40
    if desc_flags & 0x1:
        flags |= 0x2
    if desc_flags & 0x4000:
        flags |= 0x1000
    if desc_flags & 0x8000:
        flags |= 0x800
    if desc_flags & 0x10000:
        flags |= 0x2000
    if desc_flags & 0x40000:
        flags |= 0x400
    if desc_flags & 0x80000:
        flags |= 0x4000

    local_status = 0
    t = _r32s(mem, param_3 + 8)
    if t in (0x1A, 0x1B, 0x1C, 0x1D, 0x1E):
        data_ptr = _r32u(mem, param_3)
        if (desc_flags & 0x4000000) == 0:
            from pansym.runtime.forrtl.read import FUN_00463aa0  # native 0x463aa0
            local_status = FUN_00463aa0(
                param_2, _r32u(mem, param_1 + 0x38),
                _r8sxb(mem, param_1 + 0x44), _r16s(mem, param_1 + 0x40),
                flags, data_ptr, mem)
        elif _r8(mem, param_2) in (0x66, 0x46):
            _w32(mem, data_ptr, 0)
        else:
            _w32(mem, data_ptr, 0xBF800000)
    elif t in (0x28, 0x29, 0x2C, 0x30, 0x31):
        data_ptr = _r32u(mem, param_3)
        local_10 = 0xBFF00000
        if (desc_flags & 0x4000000) == 0:
            from pansym.runtime.forrtl.read import FUN_00462ee0  # native 0x462ee0
            local_status = FUN_00462ee0(
                param_2, _r32u(mem, param_1 + 0x38),
                _r8sxb(mem, param_1 + 0x44), _r16s(mem, param_1 + 0x40),
                flags, data_ptr, mem)
        else:
            if _r8(mem, param_2) in (0x66, 0x46):
                local_10 = 0
            _w32(mem, data_ptr, 0)
            _w32(mem, data_ptr + 4, local_10)
    else:
        # switchD_0045ab52_caseD_1f: return 0xc000003d — propagated as a
        # sentinel status so the caller's epilogue is bypassed.  The native
        # code returns 0xc000003d DIRECTLY (0x45ac74), so mirror that:
        return -0x3FFFFC3  # sentinel; see _finish
    return local_status


def _case_string_copy(param_1: int, param_2: int, param_3: int, mem) -> int:
    """case 0x13/0x1c/0x1d body: counted string copy with space padding.

    Returns 0 (native fall-through to the epilogue with local_status == 0).
    """
    # 0x45aa52-0x45aa70 entry (via case_a_edit table / direct case)
    count = _r32u(mem, param_3 + 12)          # param_3[3] (count)
    width = _r32u(mem, param_1 + 0x38)        # width limit
    dest = _r32u(mem, param_3)                # *param_3 (destination)
    if _i32(count) < _i32(width):
        # 0x45a87e-0x45a896: if !(flags & 0x4000000): param_2 += width-count
        if (_r32u(mem, param_1 + 0x4C) & 0x4000000) == 0:
            param_2 = _u32(param_2 + (width - count))
        # copy `count` bytes from param_2 to dest (MOVSD.REP + MOVSB.REP)
        n = count
        while (n >> 2) != 0:
            _w32(mem, dest, _r32u(mem, param_2))
            param_2 = param_2 + 4
            dest = dest + 4
            n = n - 4
        # byte tail (count & 3 of the ORIGINAL count)
        tail = count & 3
        while tail != 0:
            _w8(mem, dest, _r8(mem, param_2))
            param_2 = param_2 + 1
            dest = dest + 1
            tail = tail - 1
    else:
        # copy `width` bytes, then pad spaces up to param_3[3]
        pad_dst = dest
        n = width
        while (n >> 2) != 0:
            _w32(mem, pad_dst, _r32u(mem, param_2))
            param_2 = param_2 + 4
            pad_dst = pad_dst + 4
            n = n - 4
        tail = width & 3
        while tail != 0:
            _w8(mem, pad_dst, _r8(mem, param_2))
            param_2 = param_2 + 1
            pad_dst = pad_dst + 1
            tail = tail - 1
        if _i32(width) < _i32(_r32u(mem, param_3 + 12)):
            uVar5 = width  # native: do { uVar5=uVar4+1; dest[uVar4]=0x20;
            while True:    #              uVar4=uVar5; } while (uVar5 < cnt)
                uVar5 = _u32(width + 1)
                _w8(mem, dest + width, 0x20)
                width = uVar5
                if not (_i32(uVar5) < _i32(_r32u(mem, param_3 + 12))):
                    break
    return 0


def _case_l_edit(param_1: int, param_2: int, param_3: int, mem) -> int:
    """switchD_0045a501_caseD_18 body (0x18/0x24/0x25 + 0x17-family goto).

    Returns the local_status status (0xc000003d propagates as sentinel
    -0x3FFFFC3, handled by the top-level dispatcher).
    """
    desc_flags = _r32u(mem, param_1 + 0x4C)
    # 0x45a83e-0x45a84d: width_sel = (-((desc_flags & 2) != 0) & 0x3e) + 2
    width_sel = ((-1 if (desc_flags & 2) != 0 else 0) & 0x3E) + 2
    local_status = 0
    t = _r32s(mem, param_3 + 8)
    if t in (5, 0xE):
        if (desc_flags & 0x4000000) == 0:
            from pansym.runtime.forrtl.read import FUN_00463f20  # native 0x463f20
            slot = [0]
            local_status = FUN_00463f20(
                _field_bytes(mem, param_2, _r32u(mem, param_1 + 0x38)),
                _r32u(mem, param_1 + 0x38), width_sel, slot)
        else:
            from pansym.runtime.forrtl.read import FUN_004643b0  # native 0x4643b0
            cell = [param_2]
            local_status = FUN_004643b0(param_2, _r32u(mem, param_1 + 0x38),
                                        0x4000000, cell, mem)
            param_2 = cell[0]
        # 0x45a89c-0x45a8a4: checked_store_i8(param_2, *param_3, &local_status)
        # native: FUN_00463f20's *param_4 overwrites the caller's param_2
        # slot with the parsed int, which the checked store then ranges.
        status_cell = [local_status]
        checked_store_i8(slot[0] if (desc_flags & 0x4000000) == 0 else param_2,
                         _r32u(mem, param_3), status_cell, mem)
        local_status = status_cell[0]
    elif t == 6:
        from pansym.runtime.forrtl.read import FUN_00463f70  # native 0x463f70
        cell = [param_2]
        local_status = FUN_00463f70(param_2, _r32u(mem, param_1 + 0x38), 10,
                                    width_sel, cell, mem)
        param_2 = cell[0]
        status_cell = [local_status]
        checked_store_u8(param_2, _r32u(mem, param_3), status_cell, mem)
        local_status = status_cell[0]
    elif t in (7, 0xF):
        if (desc_flags & 0x4000000) == 0:
            from pansym.runtime.forrtl.read import FUN_00463f20  # native 0x463f20
            slot = [0]
            local_status = FUN_00463f20(
                _field_bytes(mem, param_2, _r32u(mem, param_1 + 0x38)),
                _r32u(mem, param_1 + 0x38), width_sel, slot)
        else:
            from pansym.runtime.forrtl.read import FUN_004643b0  # native 0x4643b0
            cell = [param_2]
            local_status = FUN_004643b0(param_2, _r32u(mem, param_1 + 0x38),
                                        0x4000000, cell, mem)
            param_2 = cell[0]
        status_cell = [local_status]
        checked_store_i16(slot[0] if (desc_flags & 0x4000000) == 0 else param_2,
                          _r32u(mem, param_3), status_cell, mem)
        local_status = status_cell[0]
    elif t == 8:
        from pansym.runtime.forrtl.read import FUN_00463f70  # native 0x463f70
        cell = [param_2]
        local_status = FUN_00463f70(param_2, _r32u(mem, param_1 + 0x38), 10,
                                    width_sel, cell, mem)
        param_2 = cell[0]
        status_cell = [local_status]
        checked_store_u16(param_2, _r32u(mem, param_3), status_cell, mem)
        local_status = status_cell[0]
    elif t in (9, 0xD, 0x10):
        data_ptr = _r32u(mem, param_3)
        if (desc_flags & 0x4000000) == 0:
            from pansym.runtime.forrtl.read import FUN_00463f20  # native 0x463f20
            # native PUSHes *param_3 (the data ptr) as FUN_00463f20's
            # param_4: the narrowed int is stored straight at data_ptr.
            slot = [0]
            local_status = FUN_00463f20(
                _field_bytes(mem, param_2, _r32u(mem, param_1 + 0x38)),
                _r32u(mem, param_1 + 0x38), width_sel, slot)
            _w32(mem, data_ptr, slot[0])
        else:
            # LAB_0045ac43
            from pansym.runtime.forrtl.read import FUN_004643b0  # native 0x4643b0
            local_status = FUN_004643b0(param_2, _r32u(mem, param_1 + 0x38),
                                        0x4000000, data_ptr, mem)
    elif t == 10:
        from pansym.runtime.forrtl.read import FUN_00463f70  # native 0x463f70
        local_status = FUN_00463f70(param_2, _r32u(mem, param_1 + 0x38), 10,
                                    width_sel, _r32u(mem, param_3), mem)
    elif t in (0xB, 0x11):
        if (desc_flags & 0x4000000) == 0:
            from pansym.runtime.forrtl.read import FUN_00463fc0  # native 0x463fc0
            local_status = FUN_00463fc0(param_2, _r32u(mem, param_1 + 0x38),
                                        width_sel, mem)
        else:
            from pansym.runtime.forrtl.input_edit_to_logical64 import FUN_00464520  # native 0x464520
            local_status = FUN_00464520(param_2, _r32u(mem, param_1 + 0x38),
                                        0x4000000, _r32u(mem, param_3), mem)
    elif t == 0xC:
        from pansym.runtime.forrtl.read import FUN_004640a0  # native 0x4640a0
        local_status = FUN_004640a0(param_2, _r32u(mem, param_1 + 0x38), 10,
                                    width_sel, _r32u(mem, param_3), mem)
    else:
        # switchD_0045ab52_caseD_1f: native returns 0xc000003d directly
        return -0x3FFFFC3
    return local_status


def _case_a_edit(param_1: int, param_2: int, param_3: int, mem) -> int:
    """switchD_0045a501_caseD_19 body (0x19/0x26 + 0x17-family goto).

    All inner paths use the 0x4000000-mode callees.  Returns local_status
    (sentinel -0x3FFFFC3 marks the direct 0xc000003d return).
    """
    local_status = 0
    t = _r32s(mem, param_3 + 8)
    if t in (5, 6, 0xE):
        from pansym.runtime.forrtl.read import FUN_004643b0  # native 0x4643b0
        cell = [param_2]
        local_status = FUN_004643b0(param_2, _r32u(mem, param_1 + 0x38),
                                    0x4000000, cell, mem)
        param_2 = cell[0]
        status_cell = [local_status]
        checked_store_i8(param_2, _r32u(mem, param_3), status_cell, mem)
        local_status = status_cell[0]
    elif t in (7, 8, 0xF):
        from pansym.runtime.forrtl.read import FUN_004643b0  # native 0x4643b0
        cell = [param_2]
        local_status = FUN_004643b0(param_2, _r32u(mem, param_1 + 0x38),
                                    0x4000000, cell, mem)
        param_2 = cell[0]
        status_cell = [local_status]
        checked_store_i16(param_2, _r32u(mem, param_3), status_cell, mem)
        local_status = status_cell[0]
    elif t in (9, 0xA, 0xD, 0x10):
        # LAB_0045ac43
        from pansym.runtime.forrtl.read import FUN_004643b0  # native 0x4643b0
        local_status = FUN_004643b0(param_2, _r32u(mem, param_1 + 0x38),
                                    0x4000000, _r32u(mem, param_3), mem)
    elif t in (0xB, 0xC, 0x11):
        from pansym.runtime.forrtl.input_edit_to_logical64 import FUN_00464520  # native 0x464520
        local_status = FUN_00464520(param_2, _r32u(mem, param_1 + 0x38),
                                    0x4000000, _r32u(mem, param_3), mem)
    else:
        return -0x3FFFFC3
    return local_status


def _case_int_group(param_1: int, param_2: int, param_3: int, mem,
                    size: int) -> int:
    """caseD_1a/1b/2b bodies (0x1a,0x27,0x28 / 0x1b,0x29,0x2a / 0x2b,0x2c,0x2d).

    ``size`` is the native second operand (2, 0x10, or 2 respectively).
    Returns local_status (sentinel -0x3FFFFC3 marks the direct 0xc000003d).
    """
    desc_flags = _r32u(mem, param_1 + 0x4C)
    width_sel = ((-1 if (desc_flags & 2) != 0 else 0) & 0x3E) + 2
    local_status = 0
    t = _r32s(mem, param_3 + 8)
    if t in (5, 6, 0xE):
        # 0x45a500-0x45a52d shape: param_3 slot zeroed, FUN_004646c0(..,1,
        # size, width_sel, &slot), then checked_store_u8(slot, *param_3, &local_status)
        from pansym.runtime.forrtl.parse_based_byte_stream import FUN_004646c0  # native 0x4646c0
        slot = [0]
        local_status = FUN_004646c0(param_2, _r32u(mem, param_1 + 0x38), 1,
                                    size, width_sel, slot, mem)
        status_cell = [local_status]
        checked_store_u8(slot[0], _r32u(mem, param_3), status_cell, mem)
        local_status = status_cell[0]
    elif t in (7, 8, 0xF):
        from pansym.runtime.forrtl.parse_based_byte_stream import FUN_004646c0  # native 0x4646c0
        slot = [0]
        local_status = FUN_004646c0(param_2, _r32u(mem, param_1 + 0x38), 2,
                                    size, width_sel, slot, mem)
        status_cell = [local_status]
        checked_store_u16(slot[0], _r32u(mem, param_3), status_cell, mem)
        local_status = status_cell[0]
    elif t in (9, 0xA, 0x10, 0x1A, 0x1B, 0x1C, 0x1D, 0x1E):
        # LAB_0045a7af: uVar9 = 4
        from pansym.runtime.forrtl.parse_based_byte_stream import FUN_004646c0  # native 0x4646c0
        local_status = FUN_004646c0(param_2, _r32u(mem, param_1 + 0x38), 4,
                                    size, width_sel, _r32u(mem, param_3), mem)
    elif t in (0xB, 0xC, 0x11):
        from pansym.runtime.forrtl.parse_based_byte_stream import FUN_004646c0  # native 0x4646c0
        local_status = FUN_004646c0(param_2, _r32u(mem, param_1 + 0x38), 8,
                                    size, width_sel, _r32u(mem, param_3), mem)
    elif t in (0x28, 0x29, 0x2C, 0x30, 0x31):
        from pansym.runtime.forrtl.parse_based_byte_stream import FUN_004646c0  # native 0x4646c0
        local_status = FUN_004646c0(param_2, _r32u(mem, param_1 + 0x38), 8,
                                    size, width_sel, _r32u(mem, param_3), mem)
    elif t == 0x38:
        # LAB_0045a7b1: uVar9 = param_3[1]; uVar8 = size
        from pansym.runtime.forrtl.parse_based_byte_stream import FUN_004646c0  # native 0x4646c0
        local_status = FUN_004646c0(param_2, _r32u(mem, param_1 + 0x38),
                                    _r32u(mem, param_3 + 4), size, width_sel,
                                    _r32u(mem, param_3), mem)
    else:
        # default: LAB_0045a812 -> FUN_00463f70(.., size, width_sel, *param_3)
        from pansym.runtime.forrtl.read import FUN_00463f70  # native 0x463f70
        local_status = FUN_00463f70(param_2, _r32u(mem, param_1 + 0x38),
                                    size, width_sel, _r32u(mem, param_3), mem)
    return local_status


# Backward-compatible native aliases.
FUN_0045a4d0 = input_edit_dispatch
