"""unit_open_driver (FUN_0045dc00) — FORTRAN unit-open driver of
for_nt_open_proc.c (Pansym98.exe).

Native address range: 0x45dc00 .. 0x45fc3e (exclusive end), 8254 addresses,
654 basic blocks (Ghidra 12.2).
Native signature:  int FUN_0045dc00(undefined4 *param_1, char *param_2)
                    [cdecl]
Frame:            EBP frame, SUB ESP,0x150; locals: filename buffer
                  local_150 @ EBP-0x150, local_14c @ EBP-0x14c,
                  local_4c..local_3c @ EBP-0x4c..-0x3c (5 dwords),
                  local_38 @ EBP-0x38, local_34 @ EBP-0x34,
                  local_30 @ EBP-0x30, 9-byte read-back buffer
                  local_2c..bStack_24 @ EBP-0x2c, local_20 @ EBP-0x20,
                  local_1c @ EBP-0x1c, local_18 @ EBP-0x18,
                  local_14 @ EBP-0x14, local_10 @ EBP-0x10,
                  local_c @ EBP-0xc, local_8 @ EBP-8
Globals touched:  io_pending_flag (DAT_0060795c, 0x60795c, I/O pending
                  flag), exit_handler_gate (DAT_00604010, 0x604010,
                  exit-handler one-shot gate set to 1 on success),
                  string/device literals at 0x489df8 ("USER"), 0x489e24
                  ("USER"), PTR_DAT_00489e2c ("CON"), 0x489e30/0x489e34
                  ("COM1" byte pair), 0x489e38 ("Unit %i"), 0x489e00 /
                  0x489e40 ("E:\\forrtl\\build\\for_nt_open_proc.c") —
                  all read verbatim from the PE image
Calls:            FUN_0045fe50 (0x45fe50, open-param block decoder; this
                  slice), heap_alloc (FUN_00459990), free_shim
                  (FUN_00459a00), FUN_00456760 / FUN_00456790 (0x456760 /
                  0x456790, message shims), unit_name_control_block_acquire
                  (FUN_0045cf00), FUN_004544c0 / FUN_0044b660 / FUN_0044bc10
                  (other slices), FUN_00478970 (0x478970, pipe helper),
                  FUN_0046ec90 (__strcmpi), FUN_0046ec3d (0x46ec3d,
                  sprintf-style), FUN_0046e330 (0x46e330, strncpy),
                  CreateFileA (EXTERNAL:0x1d), CloseHandle
                  (EXTERNAL:0x14), SetEndOfFile (EXTERNAL:0x11),
                  SetFilePointer (EXTERNAL:0x10), GetLastError
                  (EXTERNAL:0x2), ReadFile (EXTERNAL:0x22), GetFileType
                  (EXTERNAL:0x29)
Callers:          0x4609c0, 0x44adf0, 0x44a820

What it does (literal):
  param_1 is the open-parameter dword block (>= 0x27 dwords; modelled as
  an _I32Buf-like with dword list `.a`), param_2 the unit control block
  NATIVE ADDRESS in `mem`.  All pcVar2 field accesses go through the
  raw-memory mapping `mem`; param_1[i] reads/writes go through the dword
  list.
  Synthetic stack frame: native stack locals live at synthetic mem
  addresses (FUN_0045c250 OSVERSIONINFOA convention):
      local_150 filename buffer : 0x1F000000, 0x100 bytes
      local_4c..local_3c        : 0x1F000100, 5 dwords
      local_34                  : 0x1F000114, 1 dword
      read-back buffer local_2c : 0x1F000120, 9 bytes
      local_14 (seek scratch)   : 0x1F000140, 1 dword
  (&local_150 / &local_4c / &local_2c are forwarded to callees as these
  synthetic addresses; FUN_0045fe50 in this slice shares this contract.)
  param_2 (the char * formal) is additionally reused as a ReadFile
  bytes-read scratch slot (native &(param_2) as LPDWORD); modelled as the
  variable param_2_v.
  Early returns use the _EarlyReturn exception, caught at the single
  entry point unit_open_driver; this mirrors the native multiple RET
  sites.
  The `(-(uint)(cond) & mask) + base` status idiom renders cond ? base :
  base + mask; translated literally with Python two's-complement &.
  Byte-sized tests like `(pcVar2[0x118] & 2U)` are native BYTE reads at
  cb+0x118 (NOT dwords) and are modelled as mem[cb + off] & mask.
  The 9-byte read-back dword assembly at 0x45f2e4-0x45f30d is a
  little-endian (or big-endian when cb+0x11c bit 1 is set) dword built
  from buffer bytes +5..+8; the CONCAT11/CONCAT12 rendering reduces to
  int.from_bytes(bytes[+5:+9], 'little'/'big') (documented inline).
  The USEROPEN indirect call (*(code *)param_1[0x19])(...) is UNRESOLVED:
  modelled as invoking a Python callable stored at param_1[0x19] with
  the eight native argument addresses in native order.
  KERNEL32 stubs are module-local placeholders.
  Heap blocks are native addresses carved from a mem arena (the
  FUN_0046e1b3 contract fixed later in this slice, index 510); the
  heap_alloc out-cells are bridged with one-element lists and written
  back into mem.


Moved from the flat ``port_sync/FUN_0045dc00.py`` to
``pansym/runtime/forrtl/unit_open_driver.py`` (deep-refactor step 11,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_0045dc00.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations

from pansym.native.heap import FUN_00459990 as heap_alloc  # native 0x459990 (heap alloc wrapper)
from pansym.native.heap import heap_alloc_addr as _heap_alloc_addr  # integer-address out-cell bridge
from pansym.runtime.forrtl.free_notify_callback import FUN_00459a00 as free_shim  # native 0x459a00 (free shim)
from pansym.runtime.forrtl.unit_name_control_block_acquire import unit_name_control_block_acquire  # native 0x45cf00 (polished this batch)


# Globals (image addresses).
_IO_PENDING_FLAG = 0x60795C            # DAT_0060795c: I/O pending flag
_EXIT_HANDLER_GATE = 0x604010          # DAT_00604010: exit-handler one-shot gate
_S_USER_00489DF8 = 0x489DF8            # "USER"
_S_USER_00489E24 = 0x489E24            # "USER"
_PTR_S_CON_00489E2C = 0x489E2C         # "CON"
_S_COM1_00489E30 = 0x489E30            # "COM1" byte 0
_S_COM1_TAIL_00489E34 = 0x489E34       # "COM1" trailing byte
_S_UNIT_I_00489E38 = 0x489E38          # "Unit %i"
_S_NT_OPEN_00489E00 = 0x489E00         # "E:\forrtl\build\for_nt_open_proc.c"
_S_NT_OPEN_00489E40 = 0x489E40         # "E:\forrtl\build\for_nt_open_proc.c"

# Synthetic stack frame addresses (see docstring).
_L150 = 0x1F000000           # filename buffer, 0x100 bytes
_L4C = 0x1F000100            # 5 dwords local_4c..local_3c
_L34 = 0x1F000114            # local_34 dword
_L2C = 0x1F000120            # 9-byte read-back buffer
_L14 = 0x1F000140            # seek scratch dword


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


def _i32(x: int) -> int:
    """Wrap to signed 32-bit, modelling x86 32-bit register arithmetic."""
    x &= 0xFFFFFFFF
    return x - 0x100000000 if x & 0x80000000 else x


def _pi(param_1, i: int) -> int:
    """Dword load from the open-parameter block (native param_1[i])."""
    return param_1.a[i] & 0xFFFFFFFF


def _si(param_1, i: int, val: int) -> None:
    """Dword store into the open-parameter block (native param_1[i] = val)."""
    param_1.a[i] = val & 0xFFFFFFFF


def _alloc(mem, size: int, cell_addr: int) -> int:
    """heap_alloc bridged to a mem out-cell (native &cell).

    The polished heap_block_allocate writes a ("PTR", bytearray, 0)
    cursor into the out-cell; the driver's raw-mem model needs an integer
    address, so heap_alloc_addr materialises the block at a synthetic
    bump address and that address is stored (integration seam, contents
    zero-initialised either way)."""
    from pansym.native.heap import heap_alloc_addr
    cell = [0]
    status = heap_alloc_addr(size, 0, cell)
    _w32(mem, cell_addr, cell[0])
    return status


def _copy_bytes(mem, dst: int, src: int, n: int) -> None:
    """Native MOVSD.REP/MOVSB.REP block copy (dword chunks then bytes)."""
    n &= 0xFFFFFFFF
    for _ in range(n >> 2):
        _w32(mem, dst, _r32(mem, src))
        src = (src + 4) & 0xFFFFFFFF
        dst = (dst + 4) & 0xFFFFFFFF
    for _ in range(n & 3):
        mem[dst] = mem[src] & 0xFF
        src = (src + 1) & 0xFFFFFFFF
        dst = (dst + 1) & 0xFFFFFFFF


def _strlen(mem, addr: int) -> int:
    """The native SCASB-style strlen idioms used throughout (NUL count)."""
    n = 0xFFFFFFFF
    off = addr
    while True:
        if n == 0:
            break
        n = (n - 1) & 0xFFFFFFFF
        if mem[off] & 0xFF == 0:
            break
        off += 1
    return (~n) & 0xFFFFFFFF


# KERNEL32 stubs (FUN_00459020 convention; integration hooks).
_KERNEL32_RESULT = {"GetLastError": 0, "SetFilePointer": 0,
                    "ReadFile": (1, 0)}


def GetLastError() -> int:
    """UNRESOLVED EXTERNAL: KERNEL32!GetLastError.  Configurable stub."""
    return _KERNEL32_RESULT["GetLastError"]


def CreateFileA(name: int, access: int, share: int, sec: int,
                disp: int, flags: int, tmpl: int) -> int:
    """UNRESOLVED EXTERNAL: KERNEL32!CreateFileA.  Default invalid handle."""
    return 0xFFFFFFFF


def CloseHandle(handle: int) -> int:
    """UNRESOLVED EXTERNAL: KERNEL32!CloseHandle.  Default no-op."""
    return 1


def SetEndOfFile(handle: int) -> int:
    """UNRESOLVED EXTERNAL: KERNEL32!SetEndOfFile.  Default success."""
    return 1


def SetFilePointer(handle: int, dist: int, disthigh, method: int) -> int:
    """UNRESOLVED EXTERNAL: KERNEL32!SetFilePointer.  Configurable stub."""
    return _KERNEL32_RESULT["SetFilePointer"]


def ReadFile(handle: int, buf, count: int, out_cell, overlapped: int) -> int:
    """UNRESOLVED EXTERNAL: KERNEL32!ReadFile.  Default 0 bytes, BOOL 1."""
    bret, nbytes = _KERNEL32_RESULT["ReadFile"]
    out_cell[0] = nbytes & 0xFFFFFFFF
    return bret


def GetFileType(handle: int) -> int:
    """UNRESOLVED EXTERNAL: KERNEL32!GetFileType.  Default 0."""
    return 0


class _EarlyReturn(Exception):
    """Internal control flow mirroring the native multiple RET sites."""

    def __init__(self, value: int):
        super().__init__(value)
        self.value = value


def unit_open_driver(param_1, param_2: int, mem) -> int:
    """Mirror of 0x45dc00..0x45fc3d (unit-open driver, for_nt_open_proc.c).

    param_1: open-parameter dword block (_I32Buf-like, >= 0x27 dwords);
    param_2: native address of the unit control block; mem: raw memory
    mapping (address -> byte).  Returns 0 or a status dword.
    """
    try:
        return _open_impl(param_1, param_2, mem)
    except _EarlyReturn as e:
        return e.value


def _open_impl(param_1, param_2: int, mem) -> int:
    from pansym.runtime.forrtl.decode_open_filename import FUN_0045fe50  # native 0x45fe50 (this slice)
    from pansym.runtime.forrtl.record_carriage_control_flush import FUN_004544c0  # native 0x4544c0 (other slice)
    from pansym.runtime.forrtl.open_convert_specifier_apply import FUN_0044b660  # native 0x44b660 (other slice)
    from pansym.runtime.forrtl.filename_extension_classify import FUN_0044bc10  # native 0x44bc10 (other slice)
    from pansym.runtime.forrtl.error_semantics_dispatch import FUN_00456790  # native 0x456790 (other slice)
    from pansym.native.report_error_ret0 import FUN_00478970  # native 0x478970 (pending this slice)
    from pansym.native.strcmpi import __strcmpi as _strcmpi  # native 0x46ec90 (__strcmpi)
    from pansym.native.crt_sprintf1 import FUN_0046ec3d  # native 0x46ec3d (sprintf-style; other slice)
    from pansym.native.strncpy import _strncpy as _native_strncpy  # native 0x46e330 (strncpy)

    pcVar2 = param_2
    param_2_v = param_2                     # native param_2 slot reuse
    local_34 = 1
    local_10 = 1
    local_1c = 0
    local_18 = 0
    local_c = 0
    local_8 = 0
    local_14 = 0
    local_20 = 0
    local_38 = 0
    local_30 = 0
    sVar17 = 0

    # === 0x45dc58-0x45dc7c: default open-mode fixup ===================
    if (((_r32(mem, pcVar2 + 0x11C) & 0x8000000) != 0 and _pi(param_1, 0x1F) == 0)
            and _pi(param_1, 0xB) == 0 and _pi(param_1, 0x15) == 0):
        _si(param_1, 0x15, 3)
    # === 0x45dc7f-0x45dc99: local_4c..local_3c = param_1[0x15,0xb,0xc,8,9]
    _w32(mem, _L4C + 0x0, _pi(param_1, 0x15))
    _w32(mem, _L4C + 0x4, _pi(param_1, 0xB))
    _w32(mem, _L4C + 0x8, _pi(param_1, 0xC))
    _w32(mem, _L4C + 0xC, _pi(param_1, 8))
    _w32(mem, _L4C + 0x10, _pi(param_1, 9))
    # === 0x45dc9c: FUN_0045fe50(param_2, &local_4c, &local_150, &local_34)
    iVar3 = FUN_0045fe50(pcVar2, _L4C, _L150, _L34, mem)
    local_34 = _r32(mem, _L34)
    if iVar3 != 0:
        raise _EarlyReturn(iVar3 & 0xFFFFFFFF)
    # strlen(local_150); *(short *)(cb + 0x10a) = len; name buffer alloc
    sVar10 = (_strlen(mem, _L150) - 1) & 0xFFFF
    _w32(mem, pcVar2 + 0x10A, sVar10)
    iVar3 = _alloc(mem, (sVar10 + 1) & 0xFFFFFFFF, pcVar2 + 0x50)
    uVar4 = local_8
    if iVar3 != 0:
        raise _EarlyReturn(iVar3 & 0xFFFFFFFF)
    _copy_bytes(mem, _r32(mem, pcVar2 + 0x50), _L150, _strlen(mem, _L150))
    # === 0x45dd2f-0x45dd43: record counter init =======================
    if _r32(mem, pcVar2 + 0x90) == 0:
        _w32(mem, pcVar2 + 0x90, 1)
    # === 0x45dd46-0x45dd6d: carriage-control / share flags ============
    if _pi(param_1, 0x11) == 0:
        local_1c |= 0xC0000000
    else:
        _w32(mem, pcVar2 + 0x118, _r32(mem, pcVar2 + 0x118) | 2)
        local_1c |= 0x80000000
        _w32(mem, pcVar2 + 0x11C, _r32(mem, pcVar2 + 0x11C) | 0x400000)

    # === switch(param_1[0x1a]) share mode 1 ===========================
    sw = _pi(param_1, 0x1A)
    if sw == 1:
        _w32(mem, pcVar2 + 0x118, _r32(mem, pcVar2 + 0x118) | 2)
        local_1c = (local_1c & 0x3FFFFFFF) | 0x80000000
        local_10 = 0
    elif sw == 2:
        if (mem[pcVar2 + 0x118] & 2) != 0:
            raise _EarlyReturn(0xC000002E)      # native -0x3fffffd2
        local_1c |= 0xC0000000
        if (_r32(mem, pcVar2 + 0x11C) & 0x8000000) != 0:
            local_10 = 0
    elif sw == 3:
        if (mem[pcVar2 + 0x118] & 2) != 0:
            raise _EarlyReturn(0xC000002E)
        _w32(mem, pcVar2 + 0x11C, _r32(mem, pcVar2 + 0x11C) | 0x40)
        local_1c = (local_1c & 0x3FFFFFFF) | 0x40000000
        local_10 = 0
    elif sw != 0:
        raise _EarlyReturn((((-(1 if (_r32(mem, pcVar2 + 0x11C) & 0x10000000) != 0 else 0))
                             & 0x2BD) + 0xC0000030) & 0xFFFFFFFF)

    # === switch(param_1[0x22]) share mode 2 ===========================
    sw = _pi(param_1, 0x22)
    if sw == 1:
        _w32(mem, pcVar2 + 0x118, _r32(mem, pcVar2 + 0x118) | 2)
        local_1c = (local_1c & 0x3FFFFFFF) | 0x80000000
        local_10 = 0
    elif sw == 2:
        if (mem[pcVar2 + 0x118] & 2) != 0:
            raise _EarlyReturn(0xC000002E)
        local_1c |= 0xC0000000
        if (_r32(mem, pcVar2 + 0x11C) & 0x8000000) != 0:
            local_10 = 0
    elif sw == 3:
        if (mem[pcVar2 + 0x118] & 2) != 0:
            raise _EarlyReturn(0xC000002E)
        _w32(mem, pcVar2 + 0x11C, _r32(mem, pcVar2 + 0x11C) | 0x40)
        local_1c = (local_1c & 0x3FFFFFFF) | 0x40000000
        local_10 = 0
    elif sw != 0:
        raise _EarlyReturn((((-(1 if (_r32(mem, pcVar2 + 0x11C) & 0x10000000) != 0 else 0))
                             & 0x20B) + 0xC0000030) & 0xFFFFFFFF)

    # === switch(*param_1) disposition =================================
    local_8 |= 0x80
    sw = _pi(param_1, 0)
    if sw == 0 or sw == 1:
        uVar11 = _r32(mem, pcVar2 + 0x118) | 0x800
    elif sw == 2:
        uVar11 = _r32(mem, pcVar2 + 0x118) | 0x1000
    elif sw == 3:
        if (_r32(mem, pcVar2 + 0x118) & 2) != 0:
            raise _EarlyReturn(0xC000002E)
        uVar11 = _r32(mem, pcVar2 + 0x118) | 0xC00
    elif sw == 4:
        uVar11 = _r32(mem, pcVar2 + 0x118) | 0x2000
    else:
        raise _EarlyReturn((((-(1 if (_r32(mem, pcVar2 + 0x11C) & 0x10000000) != 0 else 0))
                             & 0x20C) + 0xC0000030) & 0xFFFFFFFF)
    _w32(mem, pcVar2 + 0x118, uVar11)

    # === switch(param_1[0x15]) action =================================
    sw = _pi(param_1, 0x15)
    if sw == 0:
        if ((_r32(mem, pcVar2 + 0x11C) & 0x8000000) != 0
                and _strcmpi(_S_USER_00489DF8, _L150, mem) == 0):
            _w32(mem, pcVar2 + 0x118, _r32(mem, pcVar2 + 0x118) | 0x20)
        sw = 4                              # native case-0 fall-through
    if sw == 4:
        if (((_r32(mem, pcVar2 + 0x118) & 2) == 0
             or (_r32(mem, pcVar2 + 0x11C) & 0x8000000) != 0)
                and (_r32(mem, pcVar2 + 0x11C) & 0x400000) == 0):
            local_c |= 4                    # LAB_0045e02a
        else:
            _w32(mem, pcVar2 + 0x118, _r32(mem, pcVar2 + 0x118) | 8)
            local_c |= 3
    elif sw == 1:
        local_c |= 3
        _w32(mem, pcVar2 + 0x118, _r32(mem, pcVar2 + 0x118) | 8)
    elif sw == 2:
        if (_r32(mem, pcVar2 + 0x118) & 2) != 0:
            raise _EarlyReturn(0xC000002E)
        if ((_r32(mem, pcVar2 + 0x118) & 0x400) != 0
                and (_r32(mem, pcVar2 + 0x11C) & 0x8000000) == 0):
            raise _EarlyReturn(0xC000002E)
        local_c |= 1
    elif sw == 3:
        uVar11 = _r32(mem, pcVar2 + 0x118)
        if (uVar11 & 2) != 0:
            raise _EarlyReturn(0xC000002E)
        if ((uVar11 & 0x400) != 0
                and (_r32(mem, pcVar2 + 0x11C) & 0x8000000) == 0):
            raise _EarlyReturn(0xC000002E)
        local_c |= 2
        local_8 = uVar4 | 0x4000082
        _w32(mem, pcVar2 + 0x118, uVar11 | 0x10)
    elif sw == 5:
        if (_r32(mem, pcVar2 + 0x118) & 2) != 0:
            raise _EarlyReturn(0xC000002E)
        if ((_r32(mem, pcVar2 + 0x118) & 0x400) != 0
                and (_r32(mem, pcVar2 + 0x11C) & 0x8000000) == 0):
            raise _EarlyReturn(0xC000002E)
        local_c |= 4                        # goto LAB_0045e02a
    else:
        raise _EarlyReturn((((-(1 if (_r32(mem, pcVar2 + 0x11C) & 0x10000000) != 0 else 0))
                             & 0x20A) + 0xC0000030) & 0xFFFFFFFF)

    # === switch(param_1[10]) formatted I/O direction ==================
    sw = _pi(param_1, 10)
    if sw == 1:
        if (mem[pcVar2 + 0x118] & 0x10) != 0:
            raise _EarlyReturn(0xC000002E)
    elif sw == 3:
        uVar4 = _r32(mem, pcVar2 + 0x118)
        if (uVar4 & 0x10) != 0:
            raise _EarlyReturn(0xC000002E)
        _w32(mem, pcVar2 + 0x118, uVar4 | 0x40)     # LAB_0045e098
    elif sw == 4:
        uVar4 = _r32(mem, pcVar2 + 0x118)
        if (uVar4 & 0x10) != 0:
            raise _EarlyReturn(0xC000002E)
        _w32(mem, pcVar2 + 0x118, uVar4 | 0x80)     # LAB_0045e0a1
    elif sw in (2, 5, 6):
        if (mem[pcVar2 + 0x118] & 0x10) != 0:
            raise _EarlyReturn(0xC000002E)
        if (_r32(mem, pcVar2 + 0x118) & 2) != 0:
            raise _EarlyReturn(0xC000002E)
        uVar4 = _r32(mem, pcVar2 + 0x118) | 0x20
        if sw == 5:
            uVar4 |= 0x40                   # LAB_0045e098
        elif sw == 6:
            uVar4 |= 0x80                   # LAB_0045e0a1
        _w32(mem, pcVar2 + 0x118, uVar4)
    elif sw != 0:
        raise _EarlyReturn(0xC0000030)      # switchD_0045e041_default

    # === switch(param_1[0xd]) record advancement ======================
    sw = _pi(param_1, 0xD)
    if sw == 0:
        uVar4 = _r32(mem, pcVar2 + 0x118)
        if (uVar4 & 0x3000) == 0:
            _w32(mem, pcVar2 + 0x118, uVar4 | 0x100)
        elif (_r32(mem, pcVar2 + 0x120) & 0x2000) != 0:
            _w32(mem, pcVar2 + 0x11C, _r32(mem, pcVar2 + 0x11C) | 0x20000000)
        else:
            _w32(mem, pcVar2 + 0x118, uVar4 | 0x200)
    elif sw == 1:
        _w32(mem, pcVar2 + 0x118, _r32(mem, pcVar2 + 0x118) | 0x100)
    elif sw == 2:
        if (_r32(mem, pcVar2 + 0x120) & 0x2000) != 0:
            _w32(mem, pcVar2 + 0x11C, _r32(mem, pcVar2 + 0x11C) | 0x20000000)
        else:
            _w32(mem, pcVar2 + 0x118, _r32(mem, pcVar2 + 0x118) | 0x200)
    elif sw in (3, 4):
        _w32(mem, pcVar2 + 0x11C, _r32(mem, pcVar2 + 0x11C) | 0x40000000)
    else:
        raise _EarlyReturn((((-(1 if (_r32(mem, pcVar2 + 0x11C) & 0x10000000) != 0 else 0))
                             & 0x20E) + 0xC0000030) & 0xFFFFFFFF)

    # === access mode byte and switch(param_1[0x13]) ===================
    mem[pcVar2 + 0x10C] = _pi(param_1, 0x13) & 0xFF
    sw = _pi(param_1, 0x13)
    if sw == 2:
        mem[pcVar2 + 0x10C] = 4
    elif sw in (3, 4):
        if (_r32(mem, pcVar2 + 0x118) & 0x3100) != 0:
            raise _EarlyReturn(0xC000002E)
    elif sw not in (0, 1, 5, 6, 7):
        raise _EarlyReturn(0xC0000030)      # switchD_0045e041_default

    # === switch(param_1[6]) buffer count ==============================
    mem[pcVar2 + 0x10E] = _pi(param_1, 6) & 0xFF
    iVar3 = _pi(param_1, 6)
    if iVar3 == 0:
        if ((_r32(mem, pcVar2 + 0x11C) & 0x8000000) == 0
            or (_r32(mem, pcVar2 + 0x118) & 0x1000) == 0
                or (_r32(mem, pcVar2 + 0x118) & 0x100) == 0):
            if (mem[pcVar2 + 0x10C] in (1, 4)
                or (_r32(mem, pcVar2 + 0x118) & 0x200) != 0
                    or (_r32(mem, pcVar2 + 0x11C) & 0x60000000) != 0):
                mem[pcVar2 + 0x10E] = 3
        else:
            mem[pcVar2 + 0x10E] = 2
    elif iVar3 < 1 or 3 < iVar3:
        raise _EarlyReturn((((-(1 if (_r32(mem, pcVar2 + 0x11C) & 0x10000000) != 0 else 0))
                             & 0x2C2) + 0xC0000030) & 0xFFFFFFFF)

    # === switch(param_1[0x10]) record type ============================
    sw = _pi(param_1, 0x10)
    if sw == 0:
        uVar4 = _r32(mem, pcVar2 + 0x118)
        if (uVar4 & 0x2000) != 0:
            mem[pcVar2 + 0x10D] = 3         # LAB_0045e2a9
        else:
            mem[pcVar2 + 0x10D] = 1         # LAB_0045e23b
    elif sw == 1:
        uVar4 = _r32(mem, pcVar2 + 0x118)
        if ((uVar4 & 0x1000) != 0 and mem[pcVar2 + 0x10C] != 1
                and mem[pcVar2 + 0x10C] != 0):
            raise _EarlyReturn(0xC000002E)
        if (uVar4 & 0x2000) != 0:
            raise _EarlyReturn(0xC000002E)
        mem[pcVar2 + 0x10D] = 1             # LAB_0045e23b
    elif sw == 2:
        uVar4 = _r32(mem, pcVar2 + 0x118)
        if (uVar4 & 0x2000) != 0:
            raise _EarlyReturn(0xC000002E)
        mem[pcVar2 + 0x10D] = 2
    elif sw == 3:
        uVar4 = _r32(mem, pcVar2 + 0x118)
        if (uVar4 & 0x1400) != 0:
            raise _EarlyReturn(0xC000002E)
        mem[pcVar2 + 0x10D] = 3             # LAB_0045e2a9
    else:
        raise _EarlyReturn(0xC0000030)      # switchD_0045e041_default

    cVar13 = mem[pcVar2 + 0x10D]
    if cVar13 == 2 or (uVar4 & 0x1000) != 0:
        local_8 |= 0x10000000
    if _pi(param_1, 0x13) == 0:
        if cVar13 in (2, 3) or (uVar4 & 0x3000) != 0:
            mem[pcVar2 + 0x10C] = 1
        elif (_r32(mem, pcVar2 + 0x11C) & 0x60000000) == 0:
            if (uVar4 & 0x200) == 0:
                mem[pcVar2 + 0x10C] = (1 if mem[pcVar2 + 0x10E] != 3 else 0) + 5   # native SETNE (asm 0x45e2f3-0x45e300): op = 5 + (0x10E != 3)
            else:
                mem[pcVar2 + 0x10C] = 4
        else:
            mem[pcVar2 + 0x10C] = 5
    if (cVar13 in (2, 3) or (uVar4 & 0x3000) != 0) and mem[pcVar2 + 0x10C] != 1:
        raise _EarlyReturn(0xC000002E)
    uVar11 = _r32(mem, pcVar2 + 0x11C)
    if ((uVar11 & 0x20000000) != 0 and (uVar4 & 0xC00) != 0
            and mem[pcVar2 + 0x10C] != 5):
        raise _EarlyReturn(0xC000002E)
    cVar13 = mem[pcVar2 + 0x10C]
    if cVar13 == 4 and mem[pcVar2 + 0x10E] != 3:
        raise _EarlyReturn(0xC000002E)
    if _pi(param_1, 0x14) != 0 or (uVar11 & 0x8000000) != 0:
        _w32(mem, pcVar2 + 0x118, uVar4 | 4)
        _w32(mem, pcVar2 + 0x120, _r32(mem, pcVar2 + 0x120) & 0xFFFFFFFE)
        local_18 |= 3
    else:
        local_18 |= 1

    # === switch(param_1[3]) blank treatment ===========================
    iVar3 = _pi(param_1, 3)
    if iVar3 == 0:
        uVar11 = _r32(mem, pcVar2 + 0x118)
        _w32(mem, pcVar2 + 0x118,
             ((~uVar11 >> 8) & 0x4000) | (uVar11 & 0xFFFFBFFF))
    elif iVar3 == 2:
        _w32(mem, pcVar2 + 0x118, _r32(mem, pcVar2 + 0x118) | 0x4000)
    elif iVar3 != 1:
        raise _EarlyReturn((((-(1 if (uVar11 & 0x10000000) != 0 else 0))
                             & 0x20D) + 0xC0000030) & 0xFFFFFFFF)

    # === record length switch on param_1[0x12] ========================
    uVar4 = _pi(param_1, 0x12)
    if uVar4 == 0:
        uVar4 = _r32(mem, pcVar2 + 0x118)
        if cVar13 == 1 or (uVar4 & 0x1000) != 0:
            raise _EarlyReturn((((-(1 if (uVar11 & 0x10000000) != 0 else 0))
                                 & 0x21C) + 0xC0000025) & 0xFFFFFFFF)
        if (uVar11 & 0x20000000) == 0 and (uVar11 & 0x40000000) == 0:
            if (uVar11 & 0x8000000) == 0 or (uVar4 & 0x100) == 0:
                if (uVar4 & 0x200) == 0:
                    _w32(mem, pcVar2 + 0xB0, 0x00000085)   # native 0x85 (asm 0x45e49e)
                    _w32(mem, pcVar2 + 0xB4, 0x00000084)   # native 0x84 (asm 0x45e4a8)
                else:
                    _w32(mem, pcVar2 + 0xB0, 0x00000800)
                    _w32(mem, pcVar2 + 0xB4, 0x000001FE)   # native -2
                _w32(mem, pcVar2 + 0x118, uVar4 | 0x8000)
            else:
                _w32(mem, pcVar2 + 0xB0, 0x00000400)
                _w32(mem, pcVar2 + 0xB4, 0x00000400)
                _w32(mem, pcVar2 + 0x118, uVar4 | 0x8000)
        else:
            _w32(mem, pcVar2 + 0xB0, 0x00000400)
            _w32(mem, pcVar2 + 0xB4, 0x00010000)
            _w32(mem, pcVar2 + 0x118, uVar4 | 0x8000)
    else:
        if (uVar11 & 0x8000000) != 0 and (_i32(uVar4) < 1 or 0xFFFFFFFA < uVar4):
            raise _EarlyReturn(0xC0000245)          # native -0x3ffffdbb
        if _i32(uVar4) < 1:
            raise _EarlyReturn(0xC0000225)          # native -0x3fffffdb
        uVar12 = _r32(mem, pcVar2 + 0x118)
        _w32(mem, pcVar2 + 0xB4, uVar4)
        if ((uVar12 & 0x200) != 0 and (uVar12 & 0x1000000) == 0
                and _pi(param_1, 0x1E) == 0):
            uVar4 = (uVar4 << 2) & 0xFFFFFFFF
        if cVar13 == 1:
            pass
        elif cVar13 in (2, 4):
            uVar4 = (uVar4 + 8) & 0xFFFFFFFF
        elif cVar13 == 3:
            uVar4 = (uVar4 + 4) & 0xFFFFFFFF
        elif cVar13 == 5:
            if (uVar11 & 0x40000000) != 0:
                uVar4 = 0x400
                _w32(mem, pcVar2 + 0xB4, 0x00010000)
                _w32(mem, pcVar2 + 0x118, uVar12 | 0x8000)
        elif cVar13 in (6, 7):
            if mem[pcVar2 + 0x10E] == 3:
                uVar4 = (uVar4 + 1) & 0xFFFFFFFF
        else:
            FUN_00456760(0xC0000008, 2, _S_NT_OPEN_00489E00, 0x5C8)
        _w32(mem, pcVar2 + 0xB0, uVar4)

    # === misc fields, sign mode, key mode =============================
    if _pi(param_1, 1) != 0:
        _w32(mem, pcVar2 + 0x44, _pi(param_1, 1))
        mem[pcVar2 + 0x10F] = _pi(param_1, 2) & 0xFF
    _w32(mem, pcVar2 + 0x94, _pi(param_1, 0xF))
    if _pi(param_1, 0x1B) != 0 and (_r32(mem, pcVar2 + 0x118) & 0x100) == 0:
        raise _EarlyReturn((((-(1 if (_r32(mem, pcVar2 + 0x11C) & 0x10000000) != 0 else 0))
                             & 0x2C0) + 0xC000002E) & 0xFFFFFFFF)
    sw = _pi(param_1, 0x1B)
    if sw in (0, 2):
        mem[pcVar2 + 0x111] = 0
    elif sw == 1:
        mem[pcVar2 + 0x111] = 0x27          # '\''
    elif sw == 3:
        mem[pcVar2 + 0x111] = 0x22          # '\"'
    else:
        raise _EarlyReturn((((-(1 if (_r32(mem, pcVar2 + 0x11C) & 0x10000000) != 0 else 0))
                             & 0x2BF) + 0xC0000030) & 0xFFFFFFFF)
    iVar3 = _pi(param_1, 0x1C)
    if iVar3 != 0 and (_r32(mem, pcVar2 + 0x118) & 0x100) == 0:
        raise _EarlyReturn((((-(1 if (_r32(mem, pcVar2 + 0x11C) & 0x10000000) != 0 else 0))
                             & 0x2C2) + 0xC000002E) & 0xFFFFFFFF)
    if iVar3 == 0:
        uVar11 = _r32(mem, pcVar2 + 0x11C)
        _w32(mem, pcVar2 + 0x11C, ((uVar11 >> 1) & 0x80) | (uVar11 & 0xFFFFFF7F))
    elif iVar3 == 1:
        _w32(mem, pcVar2 + 0x11C, _r32(mem, pcVar2 + 0x11C) & 0xFFFFFF7F)
    elif iVar3 != 2:
        raise _EarlyReturn((((-(1 if (_r32(mem, pcVar2 + 0x11C) & 0x10000000) != 0 else 0))
                             & 0x2C1) + 0xC0000030) & 0xFFFFFFFF)
    iVar3 = _pi(param_1, 0x1D)
    if iVar3 != 0:
        if iVar3 < 1 or 3 < iVar3:
            raise _EarlyReturn((((-(1 if (_r32(mem, pcVar2 + 0x11C) & 0x10000000) != 0 else 0))
                                 & 700) + 0xC0000030) & 0xFFFFFFFF)
        if (_r32(mem, pcVar2 + 0x118) & 0x3000) != 0:
            raise _EarlyReturn(0xC000002E)

    # === switch(param_1[0x23]) position mode ==========================
    sw = _pi(param_1, 0x23)
    if sw == 0:
        if _pi(param_1, 0x14) == 0 and (_r32(mem, pcVar2 + 0x11C) & 0x8000000) == 0:
            uVar4 = (_r32(mem, pcVar2 + 0x120) & 0xFFFFFFF8) | 8   # LAB_0045e7c2
            _w32(mem, pcVar2 + 0x120, uVar4)
        else:
            uVar4 = _r32(mem, pcVar2 + 0x120) | 1
            _w32(mem, pcVar2 + 0x118, _r32(mem, pcVar2 + 0x118) | 4)
            _w32(mem, pcVar2 + 0x120, uVar4)
    elif sw in (1, 2):
        local_18 |= 2
        _w32(mem, pcVar2 + 0x118, _r32(mem, pcVar2 + 0x118) | 4)
        uVar4 = (_r32(mem, pcVar2 + 0x120) & 0xFFFFFFF1) | 1
        _w32(mem, pcVar2 + 0x120, uVar4)
        uVar4 = _r32(mem, pcVar2 + 0x118)   # LAB_0045e7e0
    elif sw == 3:
        local_18 = (local_18 & 0xFFFFFFFE) | 2
        _w32(mem, pcVar2 + 0x118, _r32(mem, pcVar2 + 0x118) & 0xFFFFFFFB)
        uVar4 = (_r32(mem, pcVar2 + 0x120) & 0xFFFFFFF2) | 2
        _w32(mem, pcVar2 + 0x120, uVar4)
    elif sw == 4:
        local_18 &= 0xFFFFFFFC
        _w32(mem, pcVar2 + 0x118, _r32(mem, pcVar2 + 0x118) & 0xFFFFFFFB)
        uVar4 = (_r32(mem, pcVar2 + 0x120) & 0xFFFFFFF4) | 4
        _w32(mem, pcVar2 + 0x120, uVar4)
        uVar4 = _r32(mem, pcVar2 + 0x118)   # LAB_0045e7e0
    elif sw == 5:
        local_18 &= 0xFFFFFFFD
        uVar4 = (_r32(mem, pcVar2 + 0x120) & 0xFFFFFFF8) | 8     # LAB_0045e7c2
        _w32(mem, pcVar2 + 0x120, uVar4)
    else:
        raise _EarlyReturn((((-(1 if (_r32(mem, pcVar2 + 0x11C) & 0x10000000) != 0 else 0))
                             & 0x20F) + 0xC0000030) & 0xFFFFFFFF)

    # === pad character selection (LAB_0045e7e0 tree) ==================
    uVar4 = _r32(mem, pcVar2 + 0x118)
    if (uVar4 & 0x100) == 0:
        if (uVar4 & 0x200) == 0 and (_r32(mem, pcVar2 + 0x11C) & 0x20000000) == 0:
            if (_r32(mem, pcVar2 + 0x11C) & 0x40000000) != 0:
                if (uVar4 & 0xC00) == 0:
                    if (uVar4 & 0x1000) == 0:
                        if (uVar4 & 0x2000) != 0:
                            _w32(mem, pcVar2 + 0xF4, 0x0A)
                    else:
                        _w32(mem, pcVar2 + 0xF4, 4)
                else:
                    _w32(mem, pcVar2 + 0xF4, 5)
        elif (uVar4 & 0xC00) == 0:
            if (uVar4 & 0x1000) == 0:
                if (uVar4 & 0x2000) != 0:
                    _w32(mem, pcVar2 + 0xF4, 9)
            else:
                _w32(mem, pcVar2 + 0xF4, 6)
        elif (_r32(mem, pcVar2 + 0x11C) & 0x20000000) == 0:
            _w32(mem, pcVar2 + 0xF4, 0x0B)
        else:
            _w32(mem, pcVar2 + 0xF4, 7)
    elif (uVar4 & 0xC00) == 0:
        if (uVar4 & 0x1000) == 0:
            if (uVar4 & 0x2000) != 0:
                _w32(mem, pcVar2 + 0xF4, 8)
        else:
            _w32(mem, pcVar2 + 0xF4, 2)
    else:
        _w32(mem, pcVar2 + 0xF4, 3)

    # === console / useropen pre-checks ================================
    if _pi(param_1, 0x20) != 0 and _r32(mem, _IO_PENDING_FLAG) == 0:
        raise _EarlyReturn(0xC0000232)          # native -0x3ffffdce
    if _pi(param_1, 0x24) != 0:
        if _r32(mem, _IO_PENDING_FLAG) == 0:
            raise _EarlyReturn(0xC0000234)      # native -0x3ffffdcc
        local_14 = _pi(param_1, 0x25)
    sVar17 = local_14
    if _r32(mem, _IO_PENDING_FLAG) == 0:
        if _strcmpi(_S_USER_00489E24, _L150, mem) == 0:
            _copy_bytes(mem, _r32(mem, pcVar2 + 0x50), _PTR_S_CON_00489E2C, 4)
            _w32(mem, pcVar2 + 0x10A, 3)
            sVar17 = local_14

    # === switch(param_1[0x26]) file-extend mode =======================
    def _extend_probe() -> int:
        """LAB_0045e98a: probe via FUN_0044bc10, else keep the extend bit."""
        if (_r32(mem, pcVar2 + 0x118) & 0x1000) != 0:
            return _r32(mem, pcVar2 + 0x120) & 0xFFFEFFFF   # LAB_0045e9bd
        if FUN_0044bc10(pcVar2, _L150, mem) != 0xFFFFFFFF:
            return _r32(mem, pcVar2 + 0x120) & 0xFFFEFFFF   # LAB_0045e9bd
        return _r32(mem, pcVar2 + 0x120) | 0x10000

    iVar3 = _pi(param_1, 0x26)
    if iVar3 == 0:
        uVar4 = _r32(mem, pcVar2 + 0x120)
        if (uVar4 & 0x8000) != 0:
            uVar4 = _extend_probe()
        else:
            uVar4 &= 0xFFFEFFFF                   # LAB_0045e9bd
    elif iVar3 == 1:
        uVar4 = _r32(mem, pcVar2 + 0x120) & 0xFFFEFFFF    # LAB_0045e9bd
    elif iVar3 == 2:
        uVar4 = _extend_probe()
    else:
        raise _EarlyReturn(0xC0000030)            # switchD_0045e041_default
    _w32(mem, pcVar2 + 0x120, uVar4)

    # === device probe ==================================================
    local_38 = FUN_0044bc10(pcVar2, _L150, mem)
    if local_38 != 0xFFFFFFFF:
        if _r32(mem, pcVar2 + 0xF4) == 3:
            _w32(mem, pcVar2 + 0xF4, 1)
        elif _r32(mem, pcVar2 + 0xF4) != 5:
            if (_r32(mem, pcVar2 + 0x11C) & 0x8000000) != 0:
                raise _EarlyReturn((((-(1 if (_r32(mem, pcVar2 + 0x11C) & 0x10000000) != 0 else 0))
                                     & 0x1F6) + 0xC0000033) & 0xFFFFFFFF)
            # else goto LAB_0045ea44
        if (_r32(mem, pcVar2 + 0x11C) & 0x8000000) != 0:
            local_c = 3
            _w32(mem, pcVar2 + 0x118, _r32(mem, pcVar2 + 0x118) | 8)

    # === the io_pending_flag console/device branch tree ===============
    if _r32(mem, _IO_PENDING_FLAG) == 0:
        if local_38 == 0xFFFFFFFA:                # -6
            local_38 = 1
            if _r32(mem, pcVar2 + 0xF4) == 1 and local_38 in (0, 1, 2):
                uVar4 = _r32(mem, pcVar2 + 0x120)
                _w32(mem, pcVar2 + 0x120,
                     ((_r32(mem, _IO_PENDING_FLAG) & 1) << 6) | (uVar4 & 0xFFFFFFBF))
    else:
        if local_38 != 0xFFFFFFFA:
            if local_38 != 1 and sVar17 != 0:
                raise _EarlyReturn(0xC0000234)    # native -0x3ffffdcc
            if local_38 != 1 and _pi(param_1, 0x20) != 0:
                raise _EarlyReturn(0xC0000232)    # native -0x3ffffdce
        if local_38 == 0xFFFFFFFC:                # -4
            if _i32(_r32(mem, pcVar2 + 0x10A)) < 4:
                iVar3 = free_shim(_r32(mem, pcVar2 + 0x50))
                if iVar3 != 0:
                    raise _EarlyReturn(iVar3 & 0xFFFFFFFF)
                iVar3 = _alloc(mem, 5, pcVar2 + 0x50)
                if iVar3 != 0:
                    raise _EarlyReturn(iVar3 & 0xFFFFFFFF)
            # local_150 = "COM1" byte-pair build (0x45eaf9-0x45eb1c)
            mem[_L150] = mem[_S_COM1_00489E30]
            mem[_L150 + 1] = mem[_S_COM1_00489E30 + 1]
            mem[_L150 + 2] = mem[_S_COM1_00489E30 + 2]
            mem[_L150 + 3] = mem[_S_COM1_00489E30 + 3]
            mem[_L150 + 4] = mem[_S_COM1_TAIL_00489E34]
            _copy_bytes(mem, _r32(mem, pcVar2 + 0x50), _L150, 5)
            _w32(mem, pcVar2 + 0x10A, 4)
            sVar17 = local_14
        elif 0xFFFFFFFF < local_38:               # signed -1 < local_38
            if _r32(mem, pcVar2 + 0xF4) == 1 and local_38 in (0, 1, 2):
                uVar4 = _r32(mem, pcVar2 + 0x120)
                _w32(mem, pcVar2 + 0x120,
                     ((_r32(mem, _IO_PENDING_FLAG) & 1) << 6) | (uVar4 & 0xFFFFFFBF))
        if _r32(mem, _IO_PENDING_FLAG) != 0 and local_38 == 0xFFFFFFFA:
            uVar4 = _r32(mem, pcVar2 + 0x120)
            local_34 = 0
            _w32(mem, pcVar2 + 0x120, uVar4 | 0x40)
            if _pi(param_1, 0x20) == 0 or _pi(param_1, 0x21) != 0:
                uVar4 |= 0xC0
            else:
                uVar4 = (uVar4 & 0xFFFFFF7F) | 0x40
            _w32(mem, pcVar2 + 0x120, uVar4)
            if sVar17 == 0:
                sVar17 = 0x100
            cell = [0]
            # heap_alloc out-cell bridged to an integer address (tuple
            # cursor from the polished allocator -> synthetic address).
            from pansym.native.heap import heap_alloc_addr
            iVar3 = heap_alloc_addr((sVar17 + 1) & 0xFFFFFFFF, 0, cell)
            local_30 = cell[0]
            if iVar3 != 0:
                raise _EarlyReturn(iVar3 & 0xFFFFFFFF)
            if _pi(param_1, 0x25) == 0:
                FUN_0046ec3d(local_30, _S_UNIT_I_00489E38,
                             _r32(mem, pcVar2 + 0xB8), mem)
            else:
                _native_strncpy(local_30, _pi(param_1, 0x24), sVar17, mem)
                mem[(local_30 + sVar17) & 0xFFFFFFFF] = 0
            iVar3 = FUN_00478970(local_30)
            _w32(mem, pcVar2 + 0xA4, iVar3 & 0xFFFFFFFF)
            if iVar3 == 0xFFFFFFFF:
                DVar6 = GetLastError()
                _w32(mem, pcVar2 + 0xA8, DVar6)
                raise _EarlyReturn(0xC000001E)    # caseD_5/6 mapping
            if (mem[pcVar2 + 0x120] & 0x80) != 0:
                FUN_00478970(iVar3)
                iVar3 = FUN_00478970(_r32(mem, pcVar2 + 0xA4))
                if iVar3 == 0:
                    raise _EarlyReturn(0xC000028E)    # native -0x3ffffd72
            iVar3 = free_shim(local_30)
            if iVar3 != 0:
                raise _EarlyReturn(iVar3 & 0xFFFFFFFF)

    # === CreateFileA / USEROPEN ========================================
    if local_34 != 0:
        if _pi(param_1, 0x19) == 0:
            pvVar5 = CreateFileA(_L150, local_1c, local_18, 0, local_c,
                                 local_8, 0)
        else:
            local_20 = _r32(mem, pcVar2 + 0xB8)
            local_14 = 0
            _w32(mem, pcVar2 + 0x118, _r32(mem, pcVar2 + 0x118) | 0x20000)
            handler = _pi(param_1, 0x19)
            # UNRESOLVED indirect USEROPEN call; native arg order kept:
            # (&local_150, &local_1c, &local_18, &local_14, &local_c,
            #  &local_8, &local_14, &local_20, strlen)
            pvVar5 = handler(_L150, _L4C - 0x14, _L4C - 0x18, _L14,
                             _L4C - 0x10, _L4C - 0xC, _L14, _L4C + 0x10,
                             (_strlen(mem, _L150) - 1) & 0xFFFFFFFF)
        _w32(mem, pcVar2 + 0xA4, pvVar5 & 0xFFFFFFFF)

    # === read-only retry escalation ====================================
    if (_r32(mem, pcVar2 + 0xA4) == 0xFFFFFFFF
        and (_r32(mem, pcVar2 + 0x118) & 0x400000) == 0
        and (_r32(mem, pcVar2 + 0x118) & 2) == 0
        and (mem[pcVar2 + 0x11C] & 0x40) == 0
            and local_10 != 0):
        DVar6 = GetLastError()
        if (DVar6 == 5 or DVar6 == 0x13
                or (_r32(mem, pcVar2 + 0x11C) & 0x8000000) != 0):
            local_1c = (local_1c & 0x3FFFFFFF) | 0x80000000
            pvVar5 = CreateFileA(_L150, local_1c, local_18, 0, local_c,
                                 local_8, 0)
            _w32(mem, pcVar2 + 0xA4, pvVar5 & 0xFFFFFFFF)
            if pvVar5 == 0xFFFFFFFF and (_r32(mem, pcVar2 + 0x11C) & 0x8000000) != 0:
                local_1c = (local_1c & 0x3FFFFFFF) | 0x40000000
                pvVar5 = CreateFileA(_L150, local_1c, local_18, 0, local_c,
                                     local_8, 0)
                _w32(mem, pcVar2 + 0xA4, pvVar5 & 0xFFFFFFFF)
                uVar4 = _r32(mem, pcVar2 + 0x11C) | 0x40
            else:
                uVar4 = _r32(mem, pcVar2 + 0x11C) | 0x400000
                _w32(mem, pcVar2 + 0x118, _r32(mem, pcVar2 + 0x118) | 2)
            _w32(mem, pcVar2 + 0x11C, uVar4)

    # === open-failure status mapping ====================================
    if _r32(mem, pcVar2 + 0xA4) == 0xFFFFFFFF:
        DVar6 = GetLastError()
        if DVar6 in (2, 3):
            raise _EarlyReturn((((-(1 if (_r32(mem, pcVar2 + 0x11C) & 0x10000000) != 0 else 0))
                                 & 0x23D) + 0xC000001D) & 0xFFFFFFFF)
        if DVar6 == 4:
            raise _EarlyReturn((((-(1 if (_r32(mem, pcVar2 + 0x11C) & 0x10000000) != 0 else 0))
                                 & 0x23D) + 0xC000001E) & 0xFFFFFFFF)
        if DVar6 in (5, 0x13):
            raise _EarlyReturn((((-(1 if (_r32(mem, pcVar2 + 0x11C) & 0x10000000) != 0 else 0))
                                 & 0x24F) + 0xC0000009) & 0xFFFFFFFF)
        if DVar6 in (0xF, 0x14):
            raise _EarlyReturn(0xC000002A)        # native -0x3fffffd6
        if DVar6 in (0x50, 0xB7):
            raise _EarlyReturn((((-(1 if (_r32(mem, pcVar2 + 0x11C) & 0x10000000) != 0 else 0))
                                 & 0x24F) + 0xC000000A) & 0xFFFFFFFF)
        if DVar6 in (0x7B, 0xA1, 0xCE):
            raise _EarlyReturn(0xC000002B)        # native -0x3fffffd5
        _w32(mem, pcVar2 + 0xA8, DVar6)
        raise _EarlyReturn(0xC000001E)            # switchD_0045ee58_caseD_6

    # === file type / access-mode interaction ============================
    if (_r32(mem, _IO_PENDING_FLAG) == 0
        or (local_38 != 1 and local_38 != 0 and local_38 != 2
            and local_38 != 0xFFFFFFFA)):
        DVar6 = GetFileType(_r32(mem, pcVar2 + 0xA4))
    else:
        DVar6 = 2

    goto_efdb = False
    if mem[pcVar2 + 0x10E] == 0:
        if mem[pcVar2 + 0x10C] == 1:
            if ((_r32(mem, pcVar2 + 0x11C) & 0x8000000) == 0
                or (_r32(mem, pcVar2 + 0x118) & 0x1000) == 0
                    or (_r32(mem, pcVar2 + 0x118) & 0x100) == 0):
                mem[pcVar2 + 0x10E] = 3           # LAB_0045ef3b
                goto_efdb = True
        else:
            iVar3 = _r32(mem, pcVar2 + 0xB8)
            if ((_r32(mem, pcVar2 + 0x120) & 0x600000) == 0
                    or (iVar3 != 6 and iVar3 != 0xFFFFFFFF
                        and iVar3 != 0xFFFFFFFE)):
                if (_r32(mem, pcVar2 + 0x11C) & 0x8000000) == 0:
                    if ((_r32(mem, pcVar2 + 0x118) & 0x100) != 0
                        and DVar6 == 2
                            and (_r32(mem, pcVar2 + 0x118) & 0x400000) != 0):
                        mem[pcVar2 + 0x10E] = 1
                        goto_efdb = True
                else:
                    if (_r32(mem, pcVar2 + 0xF4) == 1
                        or ((_r32(mem, pcVar2 + 0x118) & 0x100) != 0
                            and DVar6 == 2)):
                        mem[pcVar2 + 0x10E] = 1   # LAB_0045efaa
                        goto_efdb = True
            else:
                uVar4 = (_r32(mem, pcVar2 + 0x120) >> 0x15) & 3
                if uVar4 == 1:
                    mem[pcVar2 + 0x10E] = 1       # LAB_0045efaa
                    goto_efdb = True
                elif uVar4 == 2:
                    pass
                elif uVar4 == 3:
                    mem[pcVar2 + 0x10E] = 3       # LAB_0045ef3b
                    goto_efdb = True
                else:
                    raise _EarlyReturn(0xC0000030)    # native -0x3fffffd0
        if not goto_efdb:
            mem[pcVar2 + 0x10E] = 2

    # === LAB_0045efdb tail: slop, name-cb hook, read-from-write =======
    if mem[pcVar2 + 0x10E] != 3 and mem[pcVar2 + 0x10C] != 1:
        _w32(mem, pcVar2 + 0xB0, (_r32(mem, pcVar2 + 0xB0) + 1) & 0xFFFFFFFF)
    if mem[pcVar2 + 0x10E] == 1 and mem[pcVar2 + 0x10C] != 1:
        _w32(mem, pcVar2 + 0xB0, (_r32(mem, pcVar2 + 0xB0) + 5) & 0xFFFFFFFF)
    uVar4 = _r32(mem, pcVar2 + 0x118)
    if ((uVar4 & 0x400000) != 0 and (uVar4 & 0x1000) != 0
            and mem[pcVar2 + 0x10D] == 2):
        _w32(mem, pcVar2 + 0xB0, (_r32(mem, pcVar2 + 0xB0) + 1) & 0xFFFFFFFF)
    if ((_r32(mem, pcVar2 + 0x11C) & 0x8000000) != 0
        and (uVar4 & 0x1000) != 0
            and (uVar4 & 0x100) != 0):
        _w32(mem, pcVar2 + 0xB0, (_r32(mem, pcVar2 + 0xB0) + 2) & 0xFFFFFFFF)
    if DVar6 == 1:
        uVar4 |= 0x800000
    else:
        uVar4 &= 0xFF7FFFFF
    _w32(mem, pcVar2 + 0x118, uVar4)
    if (uVar4 & 0x100) != 0:
        iVar3 = unit_name_control_block_acquire(pcVar2, mem)
        if iVar3 != 0:
            raise _EarlyReturn(iVar3 & 0xFFFFFFFF)
        iVar3 = _r32(mem, pcVar2 + 0x7C)
        if iVar3 != 0 and mem[(iVar3 + 0x1E) & 0xFFFFFFFF] != 0:
            iVar3 = _r32(mem, (iVar3 + 0xC) & 0xFFFFFFFF)
            if ((mem[(iVar3 + 0x11C) & 0xFFFFFFFF] & 4) != 0
                    and mem[(iVar3 + 0x10E) & 0xFFFFFFFF] == 1):
                iVar7 = _r32(mem, (iVar3 + 0x28) & 0xFFFFFFFF)
                if mem[(iVar7 + 5) & 0xFFFFFFFF] == 0x20:      # ' '
                    mem[(iVar7 + 5) & 0xFFFFFFFF] = 0x24       # '$'
                elif mem[(iVar7 + 5) & 0xFFFFFFFF] == 0x2B:    # '+'
                    mem[(iVar7 + 5) & 0xFFFFFFFF] = 0
                _w32(mem, (iVar3 + 0x11C) & 0xFFFFFFFF,
                     _r32(mem, (iVar3 + 0x11C) & 0xFFFFFFFF) & 0xFFFFFFFB)
            iVar7 = FUN_004544c0(iVar3, mem)
            if _r32(mem, pcVar2 + 0x7C) != 0:
                mem[(_r32(mem, pcVar2 + 0x7C) + 0x1E) & 0xFFFFFFFF] = 0
            if iVar7 != 0:
                raise _EarlyReturn(FUN_00456790(1, iVar7, iVar7, iVar3)
                                   & 0xFFFFFFFF)
            _w32(mem, (iVar3 + 0x90) & 0xFFFFFFFF,
                 (_r32(mem, (iVar3 + 0x90) & 0xFFFFFFFF) + 1) & 0xFFFFFFFF)
            _w32(mem, (iVar3 + 0x11C) & 0xFFFFFFFF,
                 _r32(mem, (iVar3 + 0x11C) & 0xFFFFFFFF) & 0xFFF7FFFF)
    if ((_r32(mem, pcVar2 + 0x118) & 0x1000) != 0
            and (_r32(mem, pcVar2 + 0x118) & 0x800000) == 0):
        raise _EarlyReturn(0xC0000033)        # native -0x3fffffcd

    # === SetEndOfFile block and switch(param_1[0x1d]) =================
    if local_34 != 0:
        if _pi(param_1, 0x15) == 5:
            iVar3 = 0
            BVar8 = SetEndOfFile(_r32(mem, pcVar2 + 0xA4))
            if BVar8 == 0:
                DVar6 = GetLastError()
                _w32(mem, pcVar2 + 0xA8, DVar6)
                iVar3 = 0xC0000026              # native -0x3fffffda
            _w32(mem, pcVar2 + 0x118, _r32(mem, pcVar2 + 0x118) & 0x7FFFFFFF)
            if iVar3 != 0:
                raise _EarlyReturn(iVar3 & 0xFFFFFFFF)
        sw = _pi(param_1, 0x1D)
        if sw in (0, 2):
            _w32(mem, pcVar2 + 0x11C, _r32(mem, pcVar2 + 0x11C) | 0x80000)
        elif sw == 1:
            if _pi(param_1, 0x15) != 5:
                if (_r32(mem, pcVar2 + 0x118) & 0x800000) != 0:
                    DVar6 = SetFilePointer(_r32(mem, pcVar2 + 0xA4), 0, 0, 2)
                    if DVar6 == 0xFFFFFFFF:
                        DVar6 = SetFilePointer(_r32(mem, pcVar2 + 0xA4), 0, 0, 1)
                        if DVar6 == 0:
                            pass                # default
                        else:
                            DVar6 = GetLastError()
                            _w32(mem, pcVar2 + 0xA8, DVar6)
                            raise _EarlyReturn(0xC0000078)   # LAB_0045f236
                    else:
                        _w32(mem, pcVar2 + 0x118,
                             _r32(mem, pcVar2 + 0x118) & 0xFFFFFBFF)
                        cVar13 = mem[pcVar2 + 0x10C]
                        _w32(mem, pcVar2 + 0x11C,
                             _r32(mem, pcVar2 + 0x11C) & 0xFFF7FFFF)
                        _w32(mem, pcVar2 + 0x90, 0xFFFFFF80)
                        iVar3 = _seekback_probe(param_1, pcVar2, mem,
                                                local_c, local_8, cVar13)
                        pvVar5 = iVar3
                        DVar6 = SetFilePointer(pvVar5, 0, 0, 2)
                        if DVar6 == 0xFFFFFFFF:
                            DVar6 = GetLastError()
                            _w32(mem, pcVar2 + 0xA8, DVar6)
                            raise _EarlyReturn(0xC0000078)
                        uVar4 = _r32(mem, pcVar2 + 0x11C)
                        uVar11 = _r32(mem, pcVar2 + 0x118)
                        _w32(mem, pcVar2 + 0x90, 0xFFFFFF80)
                        _w32(mem, pcVar2 + 0x11C, uVar4 & 0xFFF7FFFF)
                        _w32(mem, pcVar2 + 0x118, uVar11 & 0xFFFFFBFF)
            else:
                _w32(mem, pcVar2 + 0x90, 0xFFFFFF80)
        elif sw == 3:
            uVar4 = _r32(mem, pcVar2 + 0x118)
            _w32(mem, pcVar2 + 0x90, 1)
            _w32(mem, pcVar2 + 0x118, uVar4 & 0xFFFFFBFF)
        _w32(mem, pcVar2 + 0x11C, _r32(mem, pcVar2 + 0x11C) & 0xFFF7FFFF)

    # === switchD_0045f1a7_default: finish =============================
    return _finish_open(param_1, pcVar2, mem, local_14, local_38, local_34)


def _seekback_probe(param_1, pcVar2: int, mem, local_c: int,
                    local_8: int, cVar13: int) -> int:
    """Inner switch(cVar13) of the extend-mode seek-back probe.

    0x45f1b6-0x45f358.  Returns the handle to seek-to-end (pvVar5).
    Raises _EarlyReturn on the native early exits.
    """
    if cVar13 == 1:
        local_20 = 1
        DVar6 = SetFilePointer(_r32(mem, pcVar2 + 0xA4), 0, 0, 1)
        DVar9 = SetFilePointer(_r32(mem, pcVar2 + 0xA4),
                               (-_i32(_r32(mem, pcVar2 + 0xB0))) & 0xFFFFFFFF,
                               0, 1)
        if (DVar6 - DVar9) & 0xFFFFFFFF == _r32(mem, pcVar2 + 0xB0):
            cell = [0]
            iVar3 = _heap_alloc_addr(_r32(mem, pcVar2 + 0xB0), 0, cell)
            local_10 = cell[0]
            if iVar3 != 0:
                raise _EarlyReturn(iVar3 & 0xFFFFFFFF)
            if (mem[pcVar2 + 0x11C] & 0x40) == 0 or _pi(param_1, 0x19) != 0:
                out = [0]
                sVar17 = ReadFile(_r32(mem, pcVar2 + 0xA4), local_10,
                                  _r32(mem, pcVar2 + 0xB0), out, 0)
                param_2_v = out[0]
            else:
                pvVar5 = CreateFileA(_L150, 0x80000000, 3, 0, local_c,
                                     local_8, 0)
                SetFilePointer(pvVar5,
                               (-_i32(_r32(mem, pcVar2 + 0xB0))) & 0xFFFFFFFF,
                               0, 2)
                out = [0]
                local_14 = ReadFile(pvVar5, local_10, _r32(mem, pcVar2 + 0xB0),
                                    out, 0)
                param_2_v = out[0]
                CloseHandle(pvVar5)
                SetFilePointer(_r32(mem, pcVar2 + 0xA4), 0, 0, 2)
                sVar17 = local_14
            if sVar17 != 0:
                if param_2_v != _r32(mem, pcVar2 + 0xB0):
                    DVar6 = SetFilePointer(_r32(mem, pcVar2 + 0xA4), 0, 0, 2)
                    if DVar6 == 0xFFFFFFFF:
                        DVar6 = GetLastError()
                        _w32(mem, pcVar2 + 0xA8, DVar6)
                        raise _EarlyReturn(0xC0000078)
                    uVar4 = _r32(mem, pcVar2 + 0x11C)
                    uVar11 = _r32(mem, pcVar2 + 0x118)
                    _w32(mem, pcVar2 + 0x90, 0xFFFFFF80)
                    _w32(mem, pcVar2 + 0x11C, uVar4 & 0xFFF7FFFF)
                    _w32(mem, pcVar2 + 0x118, uVar11 & 0xFFFFFBFF)
                    iVar3 = free_shim(local_10)
                    if iVar3 != 0:
                        raise _EarlyReturn(iVar3 & 0xFFFFFFFF)
                    return _r32(mem, pcVar2 + 0xA4)
                if ((_r32(mem, pcVar2 + 0x118) & 0x200) == 0
                        and (_r32(mem, pcVar2 + 0x11C) & 0x60000000) == 0):
                    pad = 0x20
                else:
                    pad = 0
                iVar3 = 0
                if mem[local_10] == 0x1A:
                    pcVar1 = local_10
                    while True:
                        pcVar1 = (pcVar1 + 1) & 0xFFFFFFFF
                        if ((_r32(mem, pcVar2 + 0xB0) + local_10)
                                & 0xFFFFFFFF) <= pcVar1:
                            iVar3 = local_20
                            break
                        if mem[pcVar1] != pad:
                            break
                iVar7 = free_shim(local_10)
                if iVar7 != 0:
                    raise _EarlyReturn(iVar7 & 0xFFFFFFFF)
                if iVar3 != 0:
                    iVar3 = (-_i32(_r32(mem, pcVar2 + 0xB0))) & 0xFFFFFFFF
                    DVar6 = SetFilePointer(_r32(mem, pcVar2 + 0xA4), iVar3,
                                           0, 1)
                    if DVar6 != 0xFFFFFFFF:
                        return _r32(mem, pcVar2 + 0xA4)
                    DVar6 = GetLastError()
                    _w32(mem, pcVar2 + 0xA8, DVar6)
                    raise _EarlyReturn(0xC000001E)   # LAB_0045f358
            else:
                DVar6 = GetLastError()
                _w32(mem, pcVar2 + 0xA8, DVar6)
                raise _EarlyReturn(0xC000001E)       # LAB_0045f358
        return _r32(mem, pcVar2 + 0xA4)

    if cVar13 in (2, 4):
        DVar6 = SetFilePointer(_r32(mem, pcVar2 + 0xA4), 0, 0, 1)
        DVar9 = SetFilePointer(_r32(mem, pcVar2 + 0xA4), (-9) & 0xFFFFFFFF,
                               0, 1)
        if (DVar6 - DVar9) & 0xFFFFFFFF != 9:
            return _r32(mem, pcVar2 + 0xA4)
        sVar17, param_2_v = _readback_9(param_1, pcVar2, mem, local_c, local_8)
        if sVar17 == 0:
            DVar6 = GetLastError()
            _w32(mem, pcVar2 + 0xA8, DVar6)
            raise _EarlyReturn(0xC000001E)           # LAB_0045f358
        if param_2_v == 9:
            raw = bytes(mem[_L2C + 5:_L2C + 9])
            if (mem[pcVar2 + 0x11C] & 2) == 0:
                uVar4 = int.from_bytes(raw, "little")
            else:
                uVar4 = int.from_bytes(raw, "big")
            if uVar4 != 1 or mem[_L2C + 2] != 0x1A:
                return _r32(mem, pcVar2 + 0xA4)
            DVar6 = SetFilePointer(_r32(mem, pcVar2 + 0xA4),
                                   (-9) & 0xFFFFFFFF, 0, 1)
            if DVar6 != 0xFFFFFFFF:
                return _r32(mem, pcVar2 + 0xA4)
            DVar6 = GetLastError()
            _w32(mem, pcVar2 + 0xA8, DVar6)
            raise _EarlyReturn(0xC000001E)           # joined -> f358
        return _r32(mem, pcVar2 + 0xA4)

    if cVar13 == 3:
        DVar6 = SetFilePointer(_r32(mem, pcVar2 + 0xA4), 0, 0, 1)
        DVar9 = SetFilePointer(_r32(mem, pcVar2 + 0xA4), (-4) & 0xFFFFFFFF,
                               0, 1)
        if (DVar6 - DVar9) & 0xFFFFFFFF != 4:
            return _r32(mem, pcVar2 + 0xA4)
        sVar17, param_2_v = _readback_4(param_1, pcVar2, mem, local_c, local_8)
        if sVar17 == 0:
            DVar6 = GetLastError()
            _w32(mem, pcVar2 + 0xA8, DVar6)
            raise _EarlyReturn(0xC000001E)           # LAB_0045f358
        if param_2_v != 4:
            return _r32(mem, pcVar2 + 0xA4)
        if _r32(mem, _L2C) != 1 or mem[_L2C + 2] != 0x1A:
            return _r32(mem, pcVar2 + 0xA4)
        DVar6 = SetFilePointer(_r32(mem, pcVar2 + 0xA4), (-4) & 0xFFFFFFFF,
                               0, 1)
        if DVar6 != 0xFFFFFFFF:
            return _r32(mem, pcVar2 + 0xA4)
        DVar6 = GetLastError()
        _w32(mem, pcVar2 + 0xA8, DVar6)
        raise _EarlyReturn(0xC000001E)               # joined -> f358

    if cVar13 in (5, 6, 7):
        local_10_v = 3
        if cVar13 == 7 and mem[pcVar2 + 0x10E] == 3:
            local_10_v = 2                          # LAB_0045f449
        elif cVar13 == 5:
            if mem[pcVar2 + 0x10E] == 3:
                local_10_v = 1
            if mem[pcVar2 + 0x10E] == 2:
                local_10_v = 2                      # LAB_0045f449
        DVar6 = SetFilePointer(_r32(mem, pcVar2 + 0xA4), 0, 0, 1)
        local_20 = (-local_10_v) & 0xFFFFFFFF
        DVar9 = SetFilePointer(_r32(mem, pcVar2 + 0xA4), local_20, 0, 1)
        if (DVar6 - DVar9) & 0xFFFFFFFF != local_10_v:
            return _r32(mem, pcVar2 + 0xA4)
        sVar17, param_2_v = _readback_n(param_1, pcVar2, mem, local_c,
                                        local_8, local_10_v)
        if sVar17 == 0:
            DVar6 = GetLastError()
            _w32(mem, pcVar2 + 0xA8, DVar6)
            raise _EarlyReturn(0xC000001E)           # LAB_0045f358
        if param_2_v != local_10_v:
            return _r32(mem, pcVar2 + 0xA4)
        if mem[_L2C] != 0x1A:
            return _r32(mem, pcVar2 + 0xA4)
        DVar6 = SetFilePointer(_r32(mem, pcVar2 + 0xA4), local_20, 0, 1)
        if DVar6 != 0xFFFFFFFF:
            return _r32(mem, pcVar2 + 0xA4)
        DVar6 = GetLastError()
        _w32(mem, pcVar2 + 0xA8, DVar6)
        raise _EarlyReturn(0xC000001E)               # LAB_0045f861 -> f358

    from pansym.runtime.forrtl.error_report_basic import FUN_00456760  # native 0x456760 (message shim; other slice)
    FUN_00456760(0xC0000008, 2, _S_NT_OPEN_00489E40, 0xC33)
    return _r32(mem, pcVar2 + 0xA4)


def _readback_9(param_1, pcVar2: int, mem, local_c: int, local_8: int):
    """case 2/4: 9-byte read-back (0x45f288-0x45f2c1)."""
    if (mem[pcVar2 + 0x11C] & 0x40) == 0 or _pi(param_1, 0x19) != 0:
        out = [0]
        sVar17 = ReadFile(_r32(mem, pcVar2 + 0xA4), _L2C, 9, out, 0)
        return sVar17, out[0]
    pvVar5 = CreateFileA(_L150, 0x80000000, 3, 0, local_c, local_8, 0)
    SetFilePointer(pvVar5, (-9) & 0xFFFFFFFF, 0, 2)
    out = [0]
    local_14 = ReadFile(pvVar5, _L2C, 9, out, 0)
    param_2_v = out[0]
    CloseHandle(pvVar5)
    SetFilePointer(_r32(mem, pcVar2 + 0xA4), 0, 0, 2)
    return local_14, param_2_v


def _readback_4(param_1, pcVar2: int, mem, local_c: int, local_8: int):
    """case 3: 4-byte read-back (0x45f31e-0x45f358)."""
    if (mem[pcVar2 + 0x11C] & 0x40) == 0 or _pi(param_1, 0x19) != 0:
        out = [0]
        sVar17 = ReadFile(_r32(mem, pcVar2 + 0xA4), _L2C, 4, out, 0)
        return sVar17, out[0]
    pvVar5 = CreateFileA(_L150, 0x80000000, 3, 0, local_c, local_8, 0)
    SetFilePointer(pvVar5, (-4) & 0xFFFFFFFF, 0, 1)
    out = [0]
    local_14 = ReadFile(pvVar5, _L2C, 4, out, 0)
    param_2_v = out[0]
    CloseHandle(pvVar5)
    SetFilePointer(_r32(mem, pcVar2 + 0xA4), 0, 0, 2)
    return local_14, param_2_v


def _readback_n(param_1, pcVar2: int, mem, local_c: int, local_8: int, n: int):
    """cases 5/6/7: short read-back (0x45f3cf-0x45f408)."""
    if (mem[pcVar2 + 0x11C] & 0x40) == 0 or _pi(param_1, 0x19) != 0:
        out = [0]
        sVar17 = ReadFile(_r32(mem, pcVar2 + 0xA4), _L2C, n, out, 0)
        return sVar17, out[0]
    pvVar5 = CreateFileA(_L150, 0x80000000, 3, 0, local_c, local_8, 0)
    SetFilePointer(pvVar5, (-n) & 0xFFFFFFFF, 0, 2)
    out = [0]
    local_14 = ReadFile(pvVar5, _L2C, n, out, 0)
    param_2_v = out[0]
    CloseHandle(pvVar5)
    SetFilePointer(_r32(mem, pcVar2 + 0xA4), 0, 0, 2)
    return local_14, param_2_v


def _finish_open(param_1, pcVar2: int, mem, local_14: int,
                 local_38: int, local_34: int) -> int:
    """switchD_0045f1a7_default..end: buffer sizing, allocation, finish.

    0x45f43f-0x45fc3d.
    """
    from pansym.runtime.forrtl.open_convert_specifier_apply import FUN_0044b660  # native 0x44b660 (other slice)
    from pansym.runtime.forrtl.error_semantics_dispatch import FUN_00456790  # native 0x456790 (other slice)

    # 0x45f43f-0x45f4a3: append-mode seek-to-end
    if ((_r32(mem, pcVar2 + 0x118) & 0x400) != 0
            and (_r32(mem, pcVar2 + 0x118) & 0x800000) != 0):
        _w32(mem, _L14, 0)
        DVar6 = SetFilePointer(_r32(mem, pcVar2 + 0xA4), 0, _L14, 2)
        if DVar6 == 0xFFFFFFFF:
            DVar6 = GetLastError()
            _w32(mem, pcVar2 + 0xA8, DVar6)
            if DVar6 != 0:
                return 0xC0000078             # native -0x3fffff88
        if _r32(mem, pcVar2 + 0xF4) == 7:
            _w32(mem, _L14, 0xFFFFFFFF)
            DVar6 = SetFilePointer(_r32(mem, pcVar2 + 0xA4), 0xFFFFFFFF,
                                   _L14, 1)
            if DVar6 == 0xFFFFFFFF:
                DVar6 = GetLastError()
                _w32(mem, pcVar2 + 0xA8, DVar6)
                if DVar6 != 0:
                    return 0xC0000078
        uVar4 = _r32(mem, pcVar2 + 0x11C)
        _w32(mem, pcVar2 + 0x90, 0xFFFFFF80)
        _w32(mem, pcVar2 + 0x11C, uVar4 & 0xFFF7FFFF)
    # 0x45f4a3-0x45f4cf: keepopen flag
    uVar4 = _r32(mem, pcVar2 + 0x118)
    if ((uVar4 & 0x400) == 0 and (uVar4 & 0x800000) != 0
        and ((_r32(mem, pcVar2 + 0x11C) & 0x8000000) == 0
             or (uVar4 & 0x1000) == 0)):
        _w32(mem, pcVar2 + 0x118, uVar4 | 0x80000000)
    # 0x45f4d2-0x45f51e: buffer type tag at +0x108
    if (_r32(mem, pcVar2 + 0x118) & 0x8000) == 0:
        _w32(mem, pcVar2 + 0x108, _r32(mem, pcVar2 + 0xB0) & 0xFFFF)
    elif mem[pcVar2 + 0x10E] == 1:
        if (_r32(mem, pcVar2 + 0x11C) & 0x8000000) == 0:
            tag = 0x51                      # 'Q'
        else:
            tag = 0x50                      # 'P'
        if mem[pcVar2 + 0x10C] != 1:
            tag = (tag + 4) & 0xFFFF
        _w32(mem, pcVar2 + 0x108, tag)
    elif (_r32(mem, pcVar2 + 0x11C) & 0x8000000) == 0:
        _w32(mem, pcVar2 + 0x108, 0x50)     # 'P'
    else:
        _w32(mem, pcVar2 + 0x108, 0x4F)     # 'O'
    # 0x45f521-0x45f593: buffer count/size rounding
    if _pi(param_1, 5) == 0:
        _si(param_1, 5, 1)
    if ((_r32(mem, pcVar2 + 0x11C) & 0x8000000) != 0
            and 0x7FFFFE00 < _i32(_pi(param_1, 4))):
        _si(param_1, 4, 0x7FFFFE00)
    if _pi(param_1, 4) == 0:
        _si(param_1, 4,
            ((-(1 if (_r32(mem, pcVar2 + 0x11C) & 0x8000000) != 0 else 0))
             & 0xFFFFE400) + 0x2000)
    else:
        iVar3 = (_pi(param_1, 4) + 0x1FF) & 0xFFFFFFFF
        _si(param_1, 4,
            ((_i32((iVar3 + ((iVar3 >> 0x1F) & 0x1FF)) & 0xFFFFFFFF) >> 9)
             << 9) & 0xFFFFFFFF)
    uVar4 = (_pi(param_1, 5) * _pi(param_1, 4)) & 0xFFFFFFFF
    if uVar4 < _r32(mem, pcVar2 + 0xB0):
        uVar4 = _r32(mem, pcVar2 + 0xB0)
    _w32(mem, pcVar2 + 0xAC, uVar4)
    _w32(mem, pcVar2 + 0xF8, _pi(param_1, 4))
    # 0x45f596-0x45f5cd: the 0x54-byte auxiliary block
    if (_r32(mem, pcVar2 + 0x118) & 0x100) != 0:
        cell = [0]
        iVar3 = _heap_alloc_addr(0x54, 0, cell)
        if iVar3 != 0:
            return FUN_00456790(1, iVar3, iVar3, pcVar2) & 0xFFFFFFFF
        block = cell[0]
        _w32(mem, pcVar2 + 0x48, block)
        _w32(mem, pcVar2 + 0x4C, block)
        _w32(mem, block, pcVar2)
    # 0x45f5d0-0x45f5f0: format buffer setup
    if ((_r32(mem, pcVar2 + 0x118) & 0x200) != 0
            or (_r32(mem, pcVar2 + 0x11C) & 0x60000000) != 0):
        iVar3 = FUN_0044b660(pcVar2, param_1, mem)
        if iVar3 != 0:
            return iVar3 & 0xFFFFFFFF
    # 0x45f5f3-0x45f5fd: record buffer allocation
    cell = [0]
    iVar3 = _heap_alloc_addr(_r32(mem, pcVar2 + 0xAC), 0, cell)
    _w32(mem, pcVar2 + 0x28, cell[0])
    if iVar3 != 0:
        return iVar3 & 0xFFFFFFFF
    # 0x45f60c-0x45f637: cursors and device check
    iVar3 = _r32(mem, pcVar2 + 0x28)
    _w32(mem, pcVar2 + 0x2C, iVar3)
    _w32(mem, pcVar2 + 0x34,
         (iVar3 + _r32(mem, pcVar2 + 0xB0)) & 0xFFFFFFFF)
    _w32(mem, pcVar2 + 0xFC, local_38 & 0xFFFFFFFF)
    if (local_34 != 0 and _r32(mem, pcVar2 + 0xF4) == 7
            and SetFilePointer(_r32(mem, pcVar2 + 0xA4), 0, 0, 1) == 0):
        _w32(mem, pcVar2 + 0x120, _r32(mem, pcVar2 + 0x120) | 0x20)
    _w32(mem, pcVar2 + 0x118, _r32(mem, pcVar2 + 0x118) | 1)
    _w32(mem, _EXIT_HANDLER_GATE, 1)
    return 0


# Backward-compatible native alias.
FUN_0045dc00 = unit_open_driver
