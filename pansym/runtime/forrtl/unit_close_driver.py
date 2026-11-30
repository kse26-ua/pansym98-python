"""unit_close_driver (FUN_004613b0) — FORRTL unit-close driver
(Pansym98.exe).

Native address range: 0x4613b0 .. 0x461788 (exclusive end), 984 addresses,
104 basic blocks (Ghidra 12.2).
Native signature:  int FUN_004613b0(int *param_1, int param_2)   [cdecl]
Frame:            PUSH EBP; MOV EBP,ESP; SUB ESP,0xc? (locals local_c,
                  local_5 byte = 10)
Globals touched:  DAT_0060795c (0x60795c, registered name
                  g_user_exit_hook_present; here: console/GUI routing
                  flag), DAT_00607724 (0x607724, exit-in-progress flag),
                  string literal "\"Unknown\"" at 0x47bb78 (read verbatim
                  from the PE image, written into cb+0x50 on free success)
Calls:            FUN_004525b0 (0x4525b0, write-flush reposition; object
                  model), FUN_004554f0 (0x4554f0, low-level write; object
                  model), unit_control_block_release (FUN_0045d190; this
                  slice, address-based — bridged), FUN_004617b0
                  (close_print_delete_driver; this slice), FUN_00478970 /
                  FUN_00478980 (0x478970 / 0x478980, pipe helpers;
                  pending this slice), FUN_00459a00 (0x459a00,
                  free_notify_callback), GetLastError (EXTERNAL:0x2),
                  SetFilePointer (EXTERNAL:0x10), GetStdHandle
                  (EXTERNAL:0x13), CloseHandle (EXTERNAL:0x14)
Callers:          0x44ebd0, 0x44ecf0, 0x45c250

What it does (literal):
  Unit-close driver.  disposition_cell is the close-disposition cell
  (native `int *param_1`; only *disposition_cell is read); cb is the unit
  control block.  Per the FUN_0045c250 call-site convention (previous
  batch), cb is the _UnitCB OBJECT (FUN_004467f0 field model); dword
  fields go through get32/set32, byte fields through the f<hex> attributes
  (f10c/f10e are byte-sized slots in the shared model).
  - BRIDGE (UNRESOLVED): unit_control_block_release is address-based in
    this slice (unit_control_block_release(addr, mem)); for an object cb
    its address is taken from `cb.addr` when the integration layer
    provides one, else 0 (the call is flagged).  The mem-based and
    _UnitCB-object conventions coexist project-wide; the bridge point is
    this call site.
  - The local_5 byte (10) is the one-byte write payload for the pending
    flush; modelled as ("PTR", bytearray([10]), 0) per the FUN_004554f0
    cursor convention.
  - Structure (literal): pending-write flush (FUN_004525b0 when +0x120
    bit 0x1000); the +0x10e == 1 two-byte flush via the +0x7c object
    (bytes +0x1c/+0x1d, FUN_004554f0(iVar4, &local_5, 1), failure
    0xc000001c); +0x118 bit 0x100 -> unit_control_block_release;
    disposition switch (*disposition_cell: 0 console keep, 1/3/4 flag
    sets, 2 caseD_2 chain, 5/6 pass-through, default 0xc0000030); the
    DAT_0060795c/+0x120-bit-0x40 pipe close (FUN_00478980/FUN_00478970
    pair, bit 0x20 clear on -1); the stdin/stdout/stderr handle special
    case with the +0x8c back-seek; FUN_004554f0(cb, 0, 0) + CloseHandle
    for real files (failure 0xc000001c); close_print_delete_driver tail;
    frees of +0x50 / +0x28 / +0x48 with the "Unknown" rename on success;
    the +0x11c bit-3 early return; and the final 0x44-dword cb wipe
    preserving +0x18/+0x1c.
  - KERNEL32 stubs are module-local placeholders (FUN_00459020 convention).


Moved from the flat ``port_sync/FUN_004613b0.py`` to
``pansym/runtime/forrtl/unit_close_driver.py`` (deep-refactor step 11,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_004613b0.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations

from pansym.runtime.forrtl.free_notify_callback import FUN_00459a00  # native 0x459a00 (free_notify_callback)

_IO_MODE_FLAG = 0x60795C     # DAT_0060795c (registered g_user_exit_hook_present)
_EXIT_IN_PROGRESS = 0x607724  # DAT_00607724
_S_UNKNOWN = 0x47BB78        # "\"Unknown\""


def _g32(cb, off: int) -> int:
    """Dword field read (object model)."""
    if hasattr(cb, "get32"):
        return cb.get32(off) & 0xFFFFFFFF
    return getattr(cb, "f{:x}".format(off), 0) & 0xFFFFFFFF


def _s32(cb, off: int, val: int) -> None:
    """Dword field write (object model)."""
    if hasattr(cb, "set32"):
        cb.set32(off, val & 0xFFFFFFFF)
    else:
        setattr(cb, "f{:x}".format(off), val & 0xFFFFFFFF)


def _g8(cb, off: int) -> int:
    """Byte field read (object model; byte-sized f<hex> slots)."""
    return getattr(cb, "f{:x}".format(off), 0) & 0xFF


def _addr_of(cb) -> int:
    """UNRESOLVED bridge: native address of an object control block."""
    return getattr(cb, "addr", 0)


# KERNEL32 stubs (FUN_00459020 convention; integration hooks).
_KERNEL32_RESULT = {"GetLastError": 0, "SetFilePointer": 0,
                    "GetStdHandle": 0}


def GetLastError() -> int:
    """UNRESOLVED EXTERNAL: KERNEL32!GetLastError.  Configurable stub."""
    return _KERNEL32_RESULT["GetLastError"]


def SetFilePointer(handle: int, dist: int, disthigh, method: int) -> int:
    """UNRESOLVED EXTERNAL: KERNEL32!SetFilePointer.  Configurable stub."""
    return _KERNEL32_RESULT["SetFilePointer"]


def GetStdHandle(n: int) -> int:
    """UNRESOLVED EXTERNAL: KERNEL32!GetStdHandle.  Configurable stub."""
    return _KERNEL32_RESULT["GetStdHandle"]


def CloseHandle(handle: int) -> int:
    """UNRESOLVED EXTERNAL: KERNEL32!CloseHandle.  Default no-op."""
    return 1


def unit_close_driver(disposition_cell, cb, mem=None) -> int:
    """Mirror of 0x4613b0..0x461787 (unit-close driver).

    disposition_cell: one-element cell holding the close disposition
    (native *param_1); cb: the unit control block (_UnitCB object per the
    FUN_0045c250 convention; mem is required by the
    unit_control_block_release bridge and the global reads).
    """
    from pansym.runtime.forrtl.wseq_seq_record_prologue import FUN_004525b0  # native 0x4525b0 (wseq_seq_record_prologue; other slice)
    from pansym.runtime.forrtl.write import FUN_004554f0  # native 0x4554f0 (record_write_funnel; other slice)
    from pansym.runtime.forrtl.units import FUN_0045d190  # native 0x45d190 (unit_control_block_release; this slice)
    from pansym.runtime.forrtl.close_print_delete_driver import FUN_004617b0  # native 0x4617b0 (close_print_delete_driver; this slice)
    from pansym.native.report_error_ret0 import FUN_00478970  # native 0x478970 (pending this slice)
    from pansym.native.report_error_ret_minus1 import FUN_00478980  # native 0x478980 (pending this slice)

    local_c = 0
    local_5 = 10                                # the [EBP-5] byte payload
    if mem is None:
        # FUN_0045c250 UNRESOLVED bridge: no raw-memory mapping for the
        # close; the global/address reads below cannot run — model the
        # close as a no-op success.
        return 0
    # 0x4613c1: cb+0x11c &= 0xffffff7f
    _s32(cb, 0x11C, _g32(cb, 0x11C) & 0xFFFFFF7F)
    # 0x4613d0-0x4613e9: pending-write flush
    if (_g32(cb, 0x120) & 0x1000) != 0:
        status = FUN_004525b0(cb)
        if status != 0:
            local_c = status & 0xFFFFFFFF
        _s32(cb, 0x120, _g32(cb, 0x120) & 0xFFFFEFFF)
    # 0x4613ec-0x461445: the +0x10e == 1 two-byte flush
    aux = _g32(cb, 0x7C)
    if (_g8(cb, 0x10E) == 1 and aux != 0
        and (_g8(aux, 0x1C) != 0
             or (aux != 0 and _g8(aux, 0x1D) != 0))):
        target = _g32(aux, 0x10)
        if _g32(aux, 0x10) == 0:
            target = cb
        byte_slot = bytearray([local_5])
        status = FUN_004554f0(target, ("PTR", byte_slot, 0), 1)
        if status == 0xFFFFFFFF:
            err = GetLastError()
            _s32(cb, 0xA8, err)
            local_c = 0xC000001C              # native -0x3fffffe4
        if _g32(cb, 0x7C) != 0:
            _byte_clear(cb, 0x7C, 0x1C)
        if _g32(cb, 0x7C) != 0:
            _byte_clear(cb, 0x7C, 0x1D)
    # 0x46144a-0x46146f: +0x118 bit 0x100 -> unit_control_block_release
    if (_g32(cb, 0x118) & 0x100) != 0:
        if _g32(cb, 0x7C) != 0:
            _byte_clear(cb, 0x7C, 0x1E)
        if _g32(cb, 0x7C) != 0:
            _byte_clear(cb, 0x7C, 0x1F)
        status = FUN_0045d190(_addr_of(cb), mem)   # UNRESOLVED bridge
        if status != 0:
            local_c = status & 0xFFFFFFFF
    # 0x461472-0x46147f: disposition pre-clear
    if disposition_cell[0] != 0:
        _s32(cb, 0x118, _g32(cb, 0x118) & 0xFFFFFF1F)
    # === switch(*disposition_cell) ====================================
    sw = disposition_cell[0]
    ran_case_2 = False
    if sw == 0:
        if _r32g(mem, _IO_MODE_FLAG) != 0:
            if (_g8(cb, 0x120) & 0x40) != 0 and \
                    _r32g(mem, _EXIT_IN_PROGRESS) == 0:
                new_flags = _g32(cb, 0x118) | 0x20
                _s32(cb, 0x118, new_flags)          # LAB_00461590
            # LAB_00461596 either way
        else:
            pass                                      # LAB_00461615
        if _r32g(mem, _IO_MODE_FLAG) == 0:
            return _lab_00461615(cb, local_c, mem)
        return _lab_00461596(cb, local_c, mem)
    elif sw == 1:
        if (_g8(cb, 0x118) & 0x10) != 0:
            local_c = 0xC000002E                    # native -0x3fffffd2
        return _lab_00461596(cb, local_c, mem)
    elif sw == 2:
        ran_case_2 = True
    elif sw == 3:
        if (_g32(cb, 0x118) & 0x10) != 0:
            local_c = 0xC000002E
        new_flags = _g32(cb, 0x118) | 0x40
        _s32(cb, 0x118, new_flags)                # LAB_00461590
        return _lab_00461596(cb, local_c, mem)
    elif sw == 4:
        new_flags = _g32(cb, 0x118)
        if (new_flags & 0x10) != 0:
            local_c = 0xC000002E
        new_flags |= 0x80                         # LAB_0046158e
        _s32(cb, 0x118, new_flags)                # LAB_00461590
        return _lab_00461596(cb, local_c, mem)
    elif sw in (5, 6):
        pass
    else:
        return 0xC0000030                         # native -0x3fffffd0

    if not ran_case_2:
        if (_g8(cb, 0x118) & 0x10) != 0:
            local_c = 0xC000002E
    # switchD_004614c6_caseD_2:
    new_flags = _g32(cb, 0x118)
    _s32(cb, 0x118, new_flags | 0x20)
    if (_g32(cb, 0x11C) & 0x400000) != 0:
        local_c = 0xC000002E
        _s32(cb, 0x118, new_flags & 0xFFFFFFDF)
    if disposition_cell[0] == 5:
        new_flags = _g32(cb, 0x118) | 0x40
        _s32(cb, 0x118, new_flags)                # LAB_00461590
    elif disposition_cell[0] == 6:
        new_flags = _g32(cb, 0x118) | 0x80        # LAB_0046158e
        _s32(cb, 0x118, new_flags)                # LAB_00461590
    return _lab_00461596(cb, local_c, mem)


def _byte_clear(cb, obj_off: int, byte_off: int) -> None:
    """Clear a byte on the object at cb[obj_off] (native *(obj+byte)=0)."""
    obj = _g32(cb, obj_off)
    if obj == 0 or isinstance(obj, int):
        # raw-address model seam: the pointed-to block lives outside the
        # object model; native would poke the byte in place (no-op here).
        return
    setattr(obj, "f{:x}".format(byte_off), 0)


def _lab_00461596(cb, local_c, mem):
    """LAB_00461596: the DAT_0060795c pipe-close branch."""
    from pansym.native.report_error_ret0 import FUN_00478970  # native 0x478970 (pending this slice)
    from pansym.native.report_error_ret_minus1 import FUN_00478980  # native 0x478980 (pending this slice)

    if _r32g(mem, _IO_MODE_FLAG) != 0 and (_g8(cb, 0x120) & 0x40) != 0:
        if _r32g(mem, _EXIT_IN_PROGRESS) == 0:
            slot = _g32(cb, 0xFC)
            if slot in (0, 1, 2):
                if (_g32(cb, 0x120) & 0x100) != 0:
                    return _lab_00461674(cb, local_c, mem)
                uVar10 = (~_g32(cb, 0x118) >> 5) & 1
                pipe_arg = FUN_00478980(uVar10)
            else:
                pipe_arg = _g32(cb, 0xA4)
                uVar10 = (~_g32(cb, 0x118) >> 5) & 1
            status = FUN_00478970(pipe_arg, uVar10)
            if status == 0xFFFFFFFF:
                _s32(cb, 0x118, _g32(cb, 0x118) & 0xFFFFFFDF)
        return _lab_00461674(cb, local_c, mem)
    return _lab_00461615(cb, local_c, mem)


def _lab_00461615(cb, local_c, mem):
    """LAB_00461615: std-handle special case / real-file close."""
    from pansym.runtime.forrtl.write import FUN_004554f0  # native 0x4554f0 (record_write_funnel; other slice)

    std_handle = GetStdHandle(0xFFFFFFF6)
    if _g32(cb, 0xA4) == std_handle:
        is_std = True
    else:
        std_handle = GetStdHandle(0xFFFFFFF5)
        if _g32(cb, 0xA4) == std_handle:
            is_std = True
        else:
            std_handle = GetStdHandle(0xFFFFFFF4)
            is_std = _g32(cb, 0xA4) == std_handle
    if is_std:
        if _g32(cb, 0x8C) == 0:
            return _lab_00461674(cb, local_c, mem)
        cb_handle = _g32(cb, 0xA4)
        stdin_handle = GetStdHandle(0xFFFFFFF6)
        if cb_handle != stdin_handle:
            return _lab_00461674(cb, local_c, mem)
        result = SetFilePointer(cb_handle, (-_i32(_g32(cb, 0x8C)))
                                & 0xFFFFFFFF, 0, 1)
        if result != 0xFFFFFFFF:
            _s32(cb, 0x8C, 0)
            return _lab_00461674(cb, local_c, mem)
    else:
        FUN_004554f0(cb, 0, 0)
        close_ok = CloseHandle(_g32(cb, 0xA4))
        if close_ok != 0:
            return _lab_00461674(cb, local_c, mem)
    err = GetLastError()
    _s32(cb, 0xA8, err)
    local_c = 0xC000001C                          # native -0x3fffffe4
    return _lab_00461674(cb, local_c, mem)


def _lab_00461674(cb, local_c, mem):
    """LAB_00461674: close_print_delete_driver tail, frees, cb wipe."""
    from pansym.runtime.forrtl.close_print_delete_driver import FUN_004617b0  # native 0x4617b0 (close_print_delete_driver; this slice)

    if (_r32g(mem, _IO_MODE_FLAG) == 0 or (_g8(cb, 0x120) & 0x40) == 0):
        status = FUN_004617b0(cb, mem)
        if status != 0:
            local_c = status & 0xFFFFFFFF
    status = FUN_00459a00(_g32(cb, 0x50))
    if status == 0:
        # *(char **)(cb + 0x50) = "\"Unknown\""; *(short *)(cb+0x10a) = 9
        _s32(cb, 0x50, _S_UNKNOWN)
        _s32(cb, 0x10A, 9)
    else:
        local_c = status & 0xFFFFFFFF
    status = FUN_00459a00(_g32(cb, 0x28))
    if status != 0:
        local_c = status & 0xFFFFFFFF
    if (_g32(cb, 0x118) & 0x100) != 0:
        status = FUN_00459a00(_g32(cb, 0x48))
        if status != 0:
            local_c = status & 0xFFFFFFFF
    if (_g8(cb, 0x11C) & 8) != 0:
        _s32(cb, 0x118, _g32(cb, 0x118) & 0xFFFFFFFE)
        return local_c
    saved_1c = _g32(cb, 0x1C)
    saved_18 = _g32(cb, 0x18)
    for off in range(0x18, 0x18 + 0x44 * 4, 4):
        _s32(cb, off, 0)
    _s32(cb, 0x1C, saved_1c)
    _s32(cb, 0x18, saved_18)
    return local_c


def _r32g(mem, addr: int) -> int:
    """Dword load (little-endian) for the globals."""
    return (mem[addr] | (mem[addr + 1] << 8) | (mem[addr + 2] << 16)
            | (mem[addr + 3] << 24)) & 0xFFFFFFFF


def _i32(x: int) -> int:
    """Wrap to signed 32-bit, modelling x86 32-bit register arithmetic."""
    x &= 0xFFFFFFFF
    return x - 0x100000000 if x & 0x80000000 else x


FUN_004613b0 = unit_close_driver
