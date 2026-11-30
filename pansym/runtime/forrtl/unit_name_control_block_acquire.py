"""unit_name_control_block_acquire (FUN_0045cf00) — FORRTL unit-name
control-block lookup/creation in the sorted hash-bucket list (Pansym98.exe).

Native address range: 0x45cf00 .. 0x45d0ce (exclusive end), 462 addresses,
41 basic blocks (Ghidra 12.2).
Native signature:  int FUN_0045cf00(int param_1)   [cdecl]
Frame:            PUSH EBP; MOV EBP,ESP; SUB ESP,0x10; PUSH EBX/ESI/EDI
                  locals: local_10 @ EBP-0x10, local_c @ EBP-0xc,
                  local_8 (out cell) @ EBP-4
Globals touched:  unit_name_hash_buckets (DAT_026c5e00, 0x26c5e00,
                  hash-bucket head-pointer table, 8 bytes per bucket: head
                  dword at +i*8), io_pending_flag (DAT_0060795c, 0x60795c),
                  device-name literals at 0x489da0 ("CON", Ghidra label
                  PTR_DAT_00489da0), 0x489da4 ("CONOUT$"), 0x489dac
                  ("CONIN$", label s_CONIN__00489dac), 0x489db4 ("CONOUT$",
                  label s_CONOUT__00489db4) — all read verbatim from the PE
                  image
Calls:            FUN_0046ec90 (__strcmpi case-insensitive compare,
                  EXTERNAL-owned), GetFileType via IAT [0x47a0a0]
                  (EXTERNAL:0x29, KERNEL32), unit_name_hash (FUN_0045d0d0),
                  heap_alloc (FUN_00459990), free_shim (FUN_00459a00)
Callers:          unit_open_driver (FUN_0045dc00)

What it does (literal order):
  1. local_c = *(char **)(param_1 + 0x50)              (device name)
  2. console device-name rewrite:
       if *(param_1 + 0xf4) == 1 and strcmpi(local_c, "CON") == 0:
            local_c = "CONOUT$"
       else if strcmpi(local_c, "CONIN$") == 0 and
           (GetFileType(*(HANDLE *)(param_1 + 0xa4)) == 2 or
            (io_pending_flag != 0 and
             GetFileType(*(param_1 + 0xa4)) == 0)):
            local_c = "CONOUT$"
       (asm order verified at 0x45cf2a-0x45cf7e)
  3. iVar3 = unit_name_hash(local_c)                   (bucket index)
  4. walk bucket head at 0x26c5e00 + iVar3*8; inline strcmp
     (two bytes per iteration, unsigned byte compare, SBB EAX,EAX /
     SBB EAX,-1 idiom for the sign) against node name node[2] (+0x8):
       cmp < 1:  if node != NULL and cmp == 0 -> found(LAB_0045d0b8);
                 else stop walk
       cmp > 0:  local_10 = node; node = *(int **)node (next dword)
  5. not found: heap_alloc(0x24, 0, &local_8) allocates a 0x24-byte node;
     on success the name buffer is allocated with
     heap_alloc(strlen + 1, 0, &local_8[2]) (out-cell at node + 0x8), the
     string is copied in, and the node is sorted-inserted:
       node[0] = piVar9 (walk stop node, may be NULL)
       if piVar9 != NULL: piVar9[1] = node
       node[1] = local_10 (predecessor, may be NULL)
       if local_10 == NULL: bucket head = node
       else:                 *local_10 = node
       node[6] = 0 (+0x18), bytes +0x1c..+0x1f = 0, byte +0x20 = 0
       node[5] = iVar3 (+0x14); piVar9 = node
     If the second allocation fails: free_shim(local_8); return code.
  6. LAB_0045d0b8 (found or inserted): *(param_1 + 0x7c) = piVar9;
     piVar9[6] += 1; return 0.
  7. return status (0 on success; heap_alloc status otherwise).
- Everything is address-based in the caller-provided raw-memory mapping
  `mem` (address -> byte): param_1, the name string, the bucket table and
  the heap nodes (heap_alloc/free_shim carve their blocks out of the same
  address space).
- GetFileType is a module-local KERNEL32 stub (default returns 0).
- __strcmpi is imported lazily; native push order is (string2, string1);
  the mem mapping is appended so the callee can read the strings:
  __strcmpi(addr2, addr1, mem).  0 == equal per the TEST/JNZ usage here.


Moved from the flat ``port_sync/FUN_0045cf00.py`` to
``pansym/runtime/forrtl/unit_name_control_block_acquire.py`` (deep-refactor step 29e,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_0045cf00.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations

from pansym.runtime.forrtl.units import unit_name_hash  # native 0x45d0d0 (string hash; polished this batch)
from pansym.native.heap import FUN_00459990 as heap_alloc  # native 0x459990 (heap alloc wrapper)
from pansym.runtime.forrtl.free_notify_callback import FUN_00459a00 as free_shim  # native 0x459a00 (free shim)


# Globals (image addresses).
_UNIT_NAME_HASH_BUCKETS = 0x26C5E00   # DAT_026c5e00: bucket head-pointer table
_IO_PENDING_FLAG = 0x60795C           # DAT_0060795c: I/O pending flag
_PTR_S_CON_00489DA0 = 0x489DA0        # "CON"      (Ghidra label PTR_DAT_00489da0)
_S_CONOUT_00489DA4 = 0x489DA4         # "CONOUT$"
_S_CONIN_00489DAC = 0x489DAC          # "CONIN$"   (label s_CONIN__00489dac)
_S_CONOUT_00489DB4 = 0x489DB4         # "CONOUT$"  (label s_CONOUT__00489db4)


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


# GetFileType (KERNEL32) reached through IAT slot 0x47a0a0 (EXTERNAL:0x29).
# Integration hook: replaced by the environment providing the real call.
def GetFileType(handle: int) -> int:
    """UNRESOLVED EXTERNAL: KERNEL32!GetFileType(handle).

    Compared against 2 (FILE_TYPE_CHAR) and 0 here; the default stub
    returns 0, which matches "not a character device" and keeps the
    native branch structure exercisable.
    """
    return 0


def _strcmp(mem, pa: int, pb: int) -> int:
    """Inline native strcmp semantics (unsigned byte compare, SBB idiom).

    Returns < 0, 0, > 0 exactly as the two-bytes-per-iteration loop with
    SBB EAX,EAX / SBB EAX,-1 produces for unsigned char compares.
    """
    while True:
        a = mem[pa] & 0xFF
        b = mem[pb] & 0xFF
        if a != b:
            # 0x45cfc6: SBB EAX,EAX; SBB EAX,-1  ->  (1 - (a<b)) - (a<b)
            return (1 - (1 if a < b else 0)) - (1 if a < b else 0)
        if a == 0:
            return 0
        a2 = mem[pa + 1] & 0xFF
        b2 = mem[pb + 1] & 0xFF
        if a2 != b2:
            return (1 - (1 if a2 < b2 else 0)) - (1 if a2 < b2 else 0)
        if a2 == 0:
            return 0
        pa += 2
        pb += 2


def unit_name_control_block_acquire(param_1: int, mem) -> int:
    """Mirror of 0x45cf00..0x45d0cd (unit-name control-block lookup/create).

    param_1: native address of the unit control block; mem: raw memory
    mapping (address -> byte) covering image and heap.
    Returns: 0 on success (control block linked at param_1 + 0x7c,
    refcount incremented), otherwise a heap_alloc status code.
    """
    from pansym.native.strcmpi import __strcmpi as _strcmpi  # native 0x46ec90 (__strcmpi)

    # 0x45cf10-0x45cf18: EAX = *(param_1 + 0xf4); EBX = *(param_1 + 0x50)
    #                   (local_c = device name pointer)
    local_c = _r32(mem, param_1 + 0x50)

    # 0x45cf1a-0x45cf36: if *(param_1 + 0xf4) == 1 and
    #                    strcmpi(local_c, "CON") == 0 -> local_c = "CONOUT$"
    if _r32(mem, param_1 + 0xF4) == 1:
        # 0x45cf1f-0x45cf2a: PUSH 0x489da0; PUSH EBX; CALL __strcmpi
        if _strcmpi(_PTR_S_CON_00489DA0, local_c, mem) == 0:
            # 0x45cf32: MOV [EBP-0x8], 0x489da4 ; JMP 0x45cf7b
            local_c = _S_CONOUT_00489DA4
        else:
            rewritten = _maybe_rewrite_device_name(local_c, param_1, mem)
            if rewritten is not None:
                local_c = rewritten
    else:
        rewritten = _maybe_rewrite_device_name(local_c, param_1, mem)
        if rewritten is not None:
            local_c = rewritten
    # (helper below keeps the literal else-branch structure of 0x45cf38..)

    # 0x45cf7b-0x45cf89: iVar3 = unit_name_hash(local_c); EBX = bucket head;
    #                    local_10 = iVar3; local_8cell = NULL
    iVar3 = unit_name_hash(local_c, mem)
    local_10 = 0
    piVar2 = _r32(mem, (_UNIT_NAME_HASH_BUCKETS + iVar3 * 8) & 0xFFFFFFFF)

    # 0x45cf8f-0x45cfe3: sorted bucket walk with inline strcmp
    while True:
        piVar9 = piVar2
        if piVar9 == 0:
            break
        # 0x45cf98-0x45cfcb: compare local_c vs node name node[2] (+0x8)
        iVar6 = _strcmp(mem, local_c, _r32(mem, piVar9 + 0x8))
        if iVar6 < 1:
            # 0x45cfd5-0x45cfe3: (piVar9 != NULL guaranteed) == 0 -> found
            if iVar6 == 0:
                # JZ 0x45d0b8: *(param_1 + 0x7c) = piVar9; refcount++
                return _link_control_block_and_retain(mem, param_1, piVar9)
            break
        local_10 = piVar9
        piVar2 = _r32(mem, piVar9)

    # 0x45cfe6-0x45d018: node = heap_alloc(0x24, 0, &local_8cell)
    local_8cell = [0]
    from pansym.native.heap import heap_alloc_addr   # integer-address out-cell bridge
    iVar6 = heap_alloc_addr(0x24, 0, local_8cell)
    if iVar6 == 0:
        local_8 = local_8cell[0]
        # 0x45d01d-0x45d02d: name buffer alloc (out cell at node + 0x8);
        #                   strlen via SCASB.REPNE / NOT ECX
        uVar7 = 0xFFFFFFFF
        pbVar10 = local_c
        while True:
            if uVar7 == 0:
                break
            uVar7 = (uVar7 - 1) & 0xFFFFFFFF
            bVar1 = mem[pbVar10] & 0xFF
            pbVar10 += 1
            if bVar1 == 0:
                break
        name_cell = [0]
        iVar6 = heap_alloc_addr((~uVar7) & 0xFFFFFFFF, 0, name_cell)
        _w32(mem, local_8 + 0x8, name_cell[0])
        if iVar6 != 0:
            # 0x45d034-0x45d041: free_shim(node); return iVar6
            free_shim(local_8)
            return iVar6
        # 0x45d046-0x45d052: re-walk to compute length; EDI = name start
        uVar7 = 0xFFFFFFFF
        pbVar10 = local_c
        while True:
            if uVar7 == 0:
                break
            uVar7 = (uVar7 - 1) & 0xFFFFFFFF
            bVar1 = mem[pbVar10] & 0xFF
            pbVar10 += 1
            if bVar1 == 0:
                break
        uVar7 = (~uVar7) & 0xFFFFFFFF
        pbVar10 = (pbVar10 - uVar7) & 0xFFFFFFFF
        # 0x45d055-0x45d067: copy uVar7 bytes into the name buffer
        pbVar5 = _r32(mem, local_8 + 0x8)
        for _ in range(uVar7 >> 2):
            _w32(mem, pbVar5, _r32(mem, pbVar10))
            pbVar10 += 4
            pbVar5 += 4
        for _ in range(uVar7 & 3):
            mem[pbVar5] = mem[pbVar10] & 0xFF
            pbVar10 += 1
            pbVar5 += 1
        # 0x45d06a-0x45d082: sorted insertion
        _w32(mem, local_8, piVar9)
        if piVar9 != 0:
            _w32(mem, piVar9 + 0x4, local_8)
        _w32(mem, local_8 + 0x4, local_10)
        if local_10 == 0:
            _w32(mem, (_UNIT_NAME_HASH_BUCKETS + iVar3 * 8) & 0xFFFFFFFF,
                 local_8)
        else:
            _w32(mem, local_10, local_8)
        # 0x45d067-0x45d0a3: zero tail fields
        _w32(mem, local_8 + 0x18, 0)
        mem[local_8 + 0x1C] = 0
        mem[local_8 + 0x1D] = 0
        mem[local_8 + 0x1E] = 0
        mem[local_8 + 0x1F] = 0
        mem[local_8 + 0x20] = 0
        _w32(mem, local_8 + 0x14, iVar3 & 0xFFFFFFFF)
        piVar9 = local_8
        # fall into LAB_0045d0b8
        return _link_control_block_and_retain(mem, param_1, piVar9)
    return iVar6


def _maybe_rewrite_device_name(local_c: int, param_1: int, mem):
    """The else half of the device-name rewrite (0x45cf38..0x45cf7e).

    CONIN$ with a character device handle (or the io_pending_flag gate)
    is rewritten to CONOUT$.  Returns the new local_c when the rewrite
    fires, else None.  Extracted only to keep the linear if/else nesting
    literal.
    """
    from pansym.native.strcmpi import __strcmpi as _strcmpi  # native 0x46ec90 (__strcmpi)

    # 0x45cf38-0x45cf42: strcmpi(local_c, 0x489dac); JNZ -> no rewrite
    if _strcmpi(_S_CONIN_00489DAC, local_c, mem) != 0:
        return None
    # 0x45cf44-0x45cf55: DVar4 = GetFileType(*(param_1 + 0xa4))
    if GetFileType(_r32(mem, param_1 + 0xA4)) == 2:
        return _S_CONOUT_00489DB4
    # 0x45cf57-0x45cf66: io_pending_flag gate; second GetFileType
    if _r32(mem, _IO_PENDING_FLAG) != 0:
        if GetFileType(_r32(mem, param_1 + 0xA4)) == 0:
            # 0x45cf6e: MOV [EBP-0x8], 0x489db4
            return _S_CONOUT_00489DB4
    return None


def _link_control_block_and_retain(mem, param_1: int, piVar9: int) -> int:
    """LAB_0045d0b8: publish the node and bump its refcount."""
    # 0x45d0b8-0x45d0c5: *(param_1 + 0x7c) = piVar9; piVar9[6] += 1; ret 0
    _w32(mem, param_1 + 0x7C, piVar9)
    _w32(mem, piVar9 + 0x18, (_r32(mem, piVar9 + 0x18) + 1) & 0xFFFFFFFF)
    return 0


# Backward-compatible native alias.
FUN_0045cf00 = unit_name_control_block_acquire
