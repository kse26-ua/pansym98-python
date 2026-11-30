"""unit_control_block_release (FUN_00459230) — FORRTL unit detach / cb
release (for_lub_mgt.c): unit numbers < -5 only raise the
0xc0000008/line-0x4b8 report via error_report_basic and FALL THROUGH,
matching the listing.  Unit -5 unlinks the head of the internal-unit
chain (0x483ad0) and frees the cb plus its 0x54-byte side block; units
-4..100 index the fixed 0x26c6e60 table; larger units resolve through
unit_hash_chain_lookup.  In all ordinary paths cb+0x58 is read into the
back-pointer cell and cleared, the table flag dword is cleared, and when
param_2 != 0 the slot cb pointer / chain link is also cleared and the cb
is freed; the caller's param_3 back-pointer block gets dword +4 cleared
when non-null (Pansym98.exe).

Native address range: 0x459230 .. 0x459370 (exclusive end), 320 addresses,
32 basic blocks (Ghidra 12.2).
Native signature:  int FUN_00459230(undefined4 *param_1,int param_2)
                    [cdecl]
Frame:             PUSH EBP; MOV EBP,ESP; SUB ESP,0x8 (locals
                   [EBP-4]=local_8 unit index, [EBP-8]=local_c); PUSH ESI/EDI
Globals touched:   g_internal_unit_chain_head (0x483ad0 internal-unit
                   chain head), unit table 0x26c6e60/0x26c6e64 (0x69 slots
                   of {flag dword, cb pointer} pairs, 8 bytes per slot),
                   string literal at 0x489ac4
                   ("E:\\forrtl\\build\\for_lub_mgt.c")
Calls:             FUN_00459a00 (0x459a00, free, pending polish);
                   error_report_basic (0x456760);
                   unit_hash_chain_lookup (0x458fd0)
Callers:           0x459370, 0x459210 (unit_detach_forwarder)

Translation notes (facts preserved from the literal translation):
- Unit detach / cb release.  param_1 is the unit number (values < -5 only
  raise the 0xc0000008/line-0x4b8 report via error_report_basic and FALL
  THROUGH, matching the listing).  Unit -5 (0xfffffffb) unlinks the head
  of the g_internal_unit_chain_head internal-unit chain; ordinary units
  -4..100 index the fixed 0x26c6e60 table; larger units resolve through
  unit_hash_chain_lookup (which yields local_8 table index, param_1 the
  cb, local_c the table link).  In all ordinary paths the cb's +0x58
  dword is read into the back-pointer cell and cleared, and (table path)
  the slot flag dword is cleared; when param_2 != 0 the slot cb pointer /
  chain link is also cleared and the cb is released via FUN_00459a00.  The
  large-unit path additionally clears cb dword 0.  Finally the
  back-pointer (the param_3 stored at cb+0x58 by
  unit_control_block_acquire) gets dword +4 cleared when non-null.
- Unit -5 specifics per listing 0x459288..0x4592a5: the side block at
  cb+0x48 (the unit_control_block_create ("PTR", bytearray, 0)+list pair)
  has its dword +0x4c tested for bit 0x2000000; when set the dword-+4
  entry is freed first, then the side block itself, then the cb.
- The unit table and the internal-unit chain are the module-level cells
  defined by unit_control_block_acquire (_unit_table_flags /
  _unit_table_cbs / g_internal_unit_chain_head); they are imported
  lazily because unit_control_block_acquire -> unit_detach_forwarder ->
  this module is a module-level import cycle (unit_control_block_create
  convention).  cb fields use the bytearray-backed _UCB get32/set32
  accessor convention of unit_control_block_acquire.
- unit_hash_chain_lookup and FUN_00459a00 are also lazy imports:
  unit_hash_chain_lookup may be owned by another slice and its module
  may import this one.
- String literal read verbatim from the PE image (file offset == VA -
  0x400000 in .rdata).


Moved from the flat ``port_sync/FUN_00459230.py`` to
``pansym/runtime/forrtl/unit_control_block_release.py`` (deep-refactor step 11,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_00459230.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations

from pansym.runtime.forrtl.error_report_basic import error_report_basic  # native 0x456760


class _Ref:
    """Opaque native address marker (string literal in .rdata)."""

    __slots__ = ("addr", "note")

    def __init__(self, addr: int, note: str = ""):
        self.addr = addr
        self.note = note

    def __repr__(self):
        return f"_Ref(0x{self.addr:08x})"


def _u32(x: int) -> int:
    """Unsigned 32-bit view of a value."""
    return x & 0xFFFFFFFF


# String literal (read verbatim from the PE image).
S_FORRTL_LUB_MGT_00489AC4 = _Ref(0x489AC4, "E:\\forrtl\\build\\for_lub_mgt.c")


def unit_control_block_release(param_1: int, param_2: int) -> int:
    """Mirror of 0x459230..0x45936f (see docstring)."""
    from pansym.runtime.forrtl.unit_control_block_acquire import (_UCB, g_internal_unit_chain_head,
                              _unit_table_cbs, _unit_table_flags)
    from pansym.runtime.forrtl.units import unit_hash_chain_lookup  # native 0x458fd0
    from pansym.runtime.forrtl.free_notify_callback import FUN_00459a00  # native 0x459a00 (free; pending polish)

    unit_number = param_1
    if param_1 < -5:
        # native reports and FALLS THROUGH (no return)
        error_report_basic(0xC0000008, 2, S_FORRTL_LUB_MGT_00489AC4, 0x4B8)
    chain_head = g_internal_unit_chain_head[0]
    if unit_number == -5:  # native 0xfffffffb
        cb = g_internal_unit_chain_head[0]
        # native chain_head = cb[6]; back_ptr = cb[0x16]; cb[0x16] = 0
        g_internal_unit_chain_head[0] = cb.get_ptr(0x18)
        back_ptr = cb.get_ptr(0x58)
        cb.set_ptr(0x58, 0)
        # 0x459288-0x4592a5: side block at cb+0x48
        side = cb.get_ptr(0x48)  # ("PTR", bytearray, 0), blk pair
        blk = side[1]
        if (_u32(blk[0x4C // 4]) & 0x2000000) != 0:
            FUN_00459a00(blk[4 // 4])
        FUN_00459a00(side)
        FUN_00459a00(cb)
    else:
        unit_index = unit_number + 5
        if unit_index < 0x69:
            cb = _unit_table_cbs[unit_index]
            if cb is None or cb == 0:
                return 0
            if param_2 != 0:
                _unit_table_cbs[unit_index] = 0
            back_ptr = cb.get_ptr(0x58)
            cb.set_ptr(0x58, 0)
            _unit_table_flags[unit_index] = 0
        else:
            # native unit_hash_chain_lookup(unit_number, &local_8, &param_1,
            #                               &local_c)
            out_index = [0]
            out_cb = [None]
            out_link = [None]
            status = unit_hash_chain_lookup(unit_number, out_index, out_cb,
                                            out_link)
            unit_index = out_index[0]
            cb = out_cb[0]
            table_link = out_link[0]
            if status != 0:
                return status
            if cb is None or cb == 0:
                return 0
            if cb.get32(0xB8) != unit_number:
                return 0
            if param_2 != 0:
                if table_link == 0:
                    _unit_table_cbs[unit_index] = cb.get_ptr(0x18)
                else:
                    # native *(local_c + 0x18) = cb[6]
                    table_link.set_ptr(0x18, cb.get_ptr(0x18))
            back_ptr = cb.get_ptr(0x58)
            cb.set_ptr(0x58, 0)
            cb.set32(0x0, 0)
        if param_2 != 0:
            FUN_00459a00(cb)
    if back_ptr != 0:
        # native *(back_ptr + 4) = 0 (param_3 back-pointer block)
        if isinstance(back_ptr, tuple) and len(back_ptr) >= 3:
            # ("PTR", backing, off) cursor form of the linked block:
            # object references live in the FUN_00458cb0 side table.
            from pansym.runtime.forrtl.unit_control_block_acquire import _LINK_SIDE
            _LINK_SIDE.pop((id(back_ptr[1]), int(back_ptr[2]) + 4), None)
        elif isinstance(back_ptr, (bytearray, bytes)):
            # native stack region (for_stop local_30 convention): clear
            # the side-table entry and the dword slot.
            from pansym.runtime.forrtl.unit_control_block_acquire import _LINK_SIDE
            _LINK_SIDE.pop((id(back_ptr), 4), None)
            back_ptr[4:8] = b"\x00\x00\x00\x00"
        elif isinstance(back_ptr, list):
            idx = 4 // 4
            if len(back_ptr) > idx:
                back_ptr[idx] = 0
        else:
            back_ptr.set32(0x4, 0)
    return 0


# Backward-compatible native aliases.
FUN_00459230 = unit_control_block_release
