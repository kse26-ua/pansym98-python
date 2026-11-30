"""unit_control_block_acquire (FUN_00458cb0) — FORRTL logical-unit control
block (cb) acquire/attach routine (for_lub_mgt.c).  param_1 is the unit
number; on success *param_2 receives the cb, param_3 (when nonzero) gets
the cb stored at +4 and is itself stored at cb+0x58, and cb+0x113 receives
param_4.  Unit -5 creates a detached internal unit chained at
g_internal_unit_chain_head (0x483ad0); units -4..100 use the fixed
0x26c6e60 table; units >= 101 resolve through a hash chain (Pansym98.exe).

Native address range: 0x458cb0 .. 0x458f11 (exclusive end), 609 addresses,
54 basic blocks (Ghidra 12.2).
Native signature:  uint FUN_00458cb0(int *param_1,undefined4 *param_2,
                    int param_3,int param_4)   [cdecl]
Frame:             PUSH EBP; MOV EBP,ESP; SUB ESP,0xc (locals
                   [EBP-4]=local_8 cb, [EBP-8]=local_c unit index,
                   [EBP-0xc]=local_10); PUSH EBX/ESI/EDI
Globals touched:   g_unit_mgmt_init_done (0x603ffc one-time init flag),
                   g_internal_unit_chain_head (0x483ad0 internal-unit
                   chain head), unit table 0x26c6e60/0x26c6e64 (0x69 slots
                   of {flag dword, cb pointer} pairs, 8 bytes per slot)
Calls:             FUN_00448e20 (0x448e20, unit-mgmt init, pending
                   polish); unit_control_block_create (0x458f20);
                   unit_hash_chain_lookup (0x458fd0);
                   unit_aux_record_maintain (0x459020);
                   unit_detach_forwarder (0x459210)
Callers:           0x44f4c0, 0x450ae0, 0x452960, 0x44bd90, 0x449050,
                   0x44a820, 0x459370, 0x44c790, 0x44ebd0, 0x456790,
                   0x45bef0, 0x444f80, 0x44ee30, 0x4609c0, 0x4467f0

Translation notes (facts preserved from the literal translation):
- Unit control block (cb) acquire/attach routine.  param_1 is the unit
  number (as an int; negative units below -5 are rejected with
  0xc0000020).  On success *param_2 receives the cb, param_3 (when
  nonzero) gets the cb stored at +4 and is itself stored at cb+0x58
  (dword index 0x16), and cb+0x113 receives param_4.
- Special unit -5 creates a detached internal unit via
  unit_control_block_create and links it into the g_internal_unit_chain_head
  chain via cb+0x18 (dword index 6), skipping the unit table and the
  +0x120 flag update entirely.
- Units -4..100 (param_1+5 < 0x69) use the fixed table at 0x26c6e60: an
  8-byte slot per unit {flag dword at +0, cb pointer at +4}.  The flag
  dword implements the busy test with the native NEG/SBB/AND idiom
  (already-flagged -> internal 0xc0000098 -> status 0xc0000028; the flag
  is cleared again when unit_control_block_create fails).
- Units >= 101 go through unit_hash_chain_lookup (hash/list lookup yielding
  local_c table index, local_8 related cb, local_10 table link); a fresh
  cb is created with unit_control_block_create and threaded via
  param_1[6] (cb+0x18), the table slot +4 or the local_10+0x18 link, and
  the busy flag lives at cb+0x0.
- Tail (all non-(-5) paths): param_4 == 8 sets cb+0x120 bit 0x100000,
  param_4 == 10 leaves cb+0x120 untouched, anything else clears the bit;
  cb+0x113 always receives param_4.  When the cb was reused (cb_reused)
  and unit_aux_record_maintain(local_8, param_4) returns nonzero,
  unit_detach_forwarder(original unit number) runs, *param_2 is cleared,
  and the status is returned.
- The cb model is a bytearray-backed _UCB (0x128 bytes, the
  unit_control_block_allocator ("PTR", bytearray, 0) allocator convention
  of 0x459990); the canonical cb construction happens in
  unit_control_block_create (0x458f20) and the cb is consumed by
  unit_aux_record_maintain / unit_detach_forwarder.  The 0x26c6e60 table
  is modelled by two parallel module-level lists (_unit_table_flags /
  _unit_table_cbs) of 0x69 slots.
- Status codes: 0xc0000020 (unit < -5), 0xc0000028 (unit busy),
  0xc0000098 internal (-(uint)(status_internal != 0) & 0xc0000028 idiom,
  asm NEG/SBB/AND at 0x458d54..0x458d6a and 0x458e8e..0x458e9d).


Moved from the flat ``port_sync/FUN_00458cb0.py`` to
``pansym/runtime/forrtl/unit_control_block_acquire.py`` (deep-refactor step 11,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_00458cb0.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations

from pansym.runtime.forrtl.unit_mgmt_once_init import FUN_00448e20  # native 0x448e20 (pending polish)
from pansym.runtime.forrtl.units import unit_control_block_create  # native 0x458f20
from pansym.runtime.forrtl.units import unit_hash_chain_lookup  # native 0x458fd0
from pansym.runtime.forrtl.unit_aux_record_maintain import unit_aux_record_maintain  # native 0x459020
from pansym.runtime.forrtl.unit_detach_forwarder import unit_detach_forwarder  # native 0x459210


def _u32(x: int) -> int:
    """Unsigned 32-bit view of a value."""
    return x & 0xFFFFFFFF


def _i32(x: int) -> int:
    """Signed 32-bit view of a value (native int compares)."""
    x &= 0xFFFFFFFF
    return x - 0x100000000 if x & 0x80000000 else x


class _UCB:
    """Unit control block, bytearray-backed (0x128 bytes native).

    Wraps the ("PTR", bytearray(0x128), 0) cursor produced by the
    0x459990 allocator convention.  Dword/byte accessors operate on
    the bytearray; `ptrs` holds native pointer-valued slots (offsets
    whose native content is an address, e.g. cb+0x48 / cb+0x4c) as
    Python object references.
    """

    __slots__ = ("buf", "ptrs")

    def __init__(self, buf: bytearray | None = None):
        self.buf = buf if buf is not None else bytearray(0x128)
        self.ptrs = {}

    # -- raw f<hex>-attribute interop (the _UnitCB/_CbSnap convention) --
    # Sibling polished modules access cb fields as attributes named
    # f<hexoffset>; dword fields read/write the bytearray, pointer-holding
    # slots (objects such as ("PTR", buf, off) cursors) live in `ptrs`.
    _F_PTR_OFFSETS = (0x28, 0x2c, 0x30, 0x34, 0x38, 0x3c, 0x40, 0x50,
                      0x80, 0xa4)

    @staticmethod
    def _f_offset(name: str):
        if name.startswith("f"):
            try:
                return int(name[1:], 16)
            except ValueError:
                pass
        return None

    def __getattr__(self, name: str):
        off = self._f_offset(name)
        if off is None:
            raise AttributeError(name)
        if off in self.ptrs:
            return self.ptrs[off]
        if off == 0x7C:
            # aux record: native guarantees a valid block whenever the
            # cb+0x7c pointer is non-null; materialise the object model on
            # first access (UNRESOLVED seam: the block's native bytes at
            # the flat address are not synced, fields default to 0).
            if self.get32(0x7C) == 0:
                return None
            from pansym.runtime.forrtl.int_to_string import _AuxRec7C
            rec = _AuxRec7C()
            self.ptrs[0x7C] = rec
            return rec
        # Unmaterialised pointer-valued slot: expose the stored dword
        # itself (the native pointer value; consumers treat it as an
        # address/int or wrap it in _Ref as needed).
        return self.get32(off)

    def __setattr__(self, name: str, value) -> None:
        off = self._f_offset(name)
        if off is None:
            object.__setattr__(self, name, value)
            return
        if isinstance(value, int):
            if off in self.ptrs:
                del self.ptrs[off]
            self.set32(off, value)
        else:
            self.ptrs[off] = value

    def get32(self, off: int) -> int:
        v = int.from_bytes(self.buf[off:off + 4], "little")
        return v - 0x100000000 if v & 0x80000000 else v

    def set32(self, off: int, val: int) -> None:
        self.buf[off:off + 4] = (val & 0xFFFFFFFF).to_bytes(4, "little")

    def get8(self, off: int) -> int:
        return self.buf[off]

    def set8(self, off: int, val: int) -> None:
        self.buf[off] = val & 0xFF

    def set_ptr(self, off: int, obj) -> None:
        self.ptrs[off] = obj

    def refresh_buffer_cursors(self) -> None:
        """Re-anchor ("PTR", ...) cursor slots (cb+0x2c/0x34/0x38/0x3c)
        after the record buffer (cb+0x28) was reallocated: native cursor
        dwords moved with the buffer base, so re-derive view offsets."""
        arena = self.ptrs.get("__arena__")
        if arena is None:
            return
        base = self.get32(0x28) & 0xFFFFFFFF
        if not base:
            return
        from pansym.runtime.forrtl.open_parameter_record_dispatch import _ArenaView
        view = _ArenaView(arena, base)
        for off in (0x2C, 0x34, 0x38, 0x3C):
            cur = self.ptrs.get(off)
            if isinstance(cur, tuple) and len(cur) >= 3:
                ptr = self.get32(off) & 0xFFFFFFFF
                self.ptrs[off] = ("PTR", view,
                                  (ptr - base) & 0xFFFFFFFF
                                  if ptr >= base else 0)

    def get_ptr(self, off: int):
        return self.ptrs.get(off)

    # dword-cell subscript interop (read-path modules address the cb as a
    # dword list, native int*param_2 convention): index i <-> dword at
    # byte offset i*4.  Pointer-valued slots yield their object model
    # (None when the native pointer is null), mirroring __getattr__.
    def __getitem__(self, idx: int):
        off = idx * 4
        if off in self.ptrs:
            p = self.ptrs[off]
            if (off == 0x48 and isinstance(p, tuple)
                    and len(p) == 2 and isinstance(p[1], list)):
                return p[1]           # ("side-blk", table) convention
            return p
        if off == 0x48:
            from pansym.runtime.forrtl.int_to_string import _table21
            return _table21(self)
        if off == 0x7C:
            return self.__getattr__("f7c")   # None or materialised aux rec
        if off in (0x28, 0x2c, 0x30, 0x34, 0x38, 0x3c, 0x40, 0x50, 0x68,
                   0x80, 0xa4):
            if self.get32(off) == 0:
                return None
        return self.get32(off)

    def __setitem__(self, idx: int, value) -> None:
        off = idx * 4
        if isinstance(value, int):
            if off in self.ptrs:
                del self.ptrs[off]
            self.set32(off, value)
        else:
            self.ptrs[off] = value


# ---------------------------------------------------------------------------
# Raw-memory view bridge: raw-mem-model callees (format_interpreter_loop
# et al.) take (cb NATIVE ADDRESS, mem mapping).  The cb's attached arena
# (registered at unit_open_driver bridge time under the '__arena__' ptrs
# key) provides the address space; the cb image is materialised at
# _CB_RAW_BASE before the call and copied back by the returned closer.
# ---------------------------------------------------------------------------
_CB_RAW_BASE = 0x1E000100     # same synthetic region as FUN_0044adf0


def cb_raw_view(cb):
    """Materialise a _UCB into its attached arena for raw-mem callees.

    Returns (cb_addr, mem, close) — call close() after the callee returns
    to copy the (possibly mutated) cb image back into cb.buf.
    """
    from pansym.native.arena import image_arena
    arena = cb.ptrs.get("__arena__")
    if arena is None:
        arena = image_arena()
        cb.ptrs["__arena__"] = arena
    base = _CB_RAW_BASE
    buf = cb.buf
    for i in range(min(len(buf), 0x128)):
        arena[base + i] = buf[i]
    # pointer-valued slots keep their arena addresses (already dwords in
    # the image); object references in ptrs are opaque to the raw view.

    def close():
        for i in range(min(len(buf), 0x128)):
            buf[i] = arena.get(base + i, 0)

    return base, arena, close


# 0x603ffc: one-time unit-management init flag.
g_unit_mgmt_init_done = [0]


class _Ref:
    """Opaque native address marker (the _CbSnap convention for
    pointer-valued cb slots exposed as attributes)."""

    __slots__ = ("addr",)

    def __init__(self, addr: int = 0):
        self.addr = addr & 0xFFFFFFFF

    def __repr__(self):
        return f"_Ref(0x{self.addr:08x})"
# 0x483ad0: internal-unit chain head.
g_internal_unit_chain_head = [None]
# Unit table at 0x26c6e60: 0x69 slots; slot +0 flag dword, slot +4 cb ptr.
_unit_table_flags = [0] * 0x69
_unit_table_cbs = [None] * 0x69


def unit_control_block_acquire(param_1: int, param_2: list, param_3,
                               param_4: int) -> int:
    """Mirror of 0x458cb0..0x458f10 (see docstring)."""
    if g_unit_mgmt_init_done[0] == 0:
        FUN_00448e20()
    original_unit = param_1
    # Native param_1 is a signed `int`; callers may hand in the raw dword
    # (e.g. 0xFFFFFFFF for unit -1) -- the range compares and the table
    # index use the signed view, storage keeps the raw dword.
    p1s = _i32(param_1)
    if -5 > p1s:
        return 0xC0000020
    if p1s == -5:
        out = [None]
        status = unit_control_block_create(-5, out)
        cb = out[0]
        if status != 0:
            param_2[0] = 0
            return status
        cb.set_ptr(0x18, g_internal_unit_chain_head[0])  # native cb[6]
        g_internal_unit_chain_head[0] = cb
        cb.set8(0x113, param_4)
        if param_3 != 0:
            # native *(param_3 + 4) = cb (param_3 is a cb-like block)
            _cb_set_link(param_3, 0x4, cb)
        cb.set_ptr(0x58, param_3)       # native cb[0x16]
        param_2[0] = cb
        return 0
    unit_index = p1s + 5
    cb_reused = False
    if unit_index < 0x69:
        if _unit_table_flags[unit_index] == 0:
            _unit_table_flags[unit_index] = 1
            status_internal = 0
        else:
            status_internal = -0x3FFFFF68  # native 0xc0000098
        status = -(1 if status_internal != 0 else 0) & 0xC0000028
        if status != 0:
            return status
        if _unit_table_cbs[unit_index] is None:
            cb_reused = False
            out = [None]
            status = unit_control_block_create(param_1, out)
            cb = out[0]
            if status != 0:
                _unit_table_flags[unit_index] = 0
                param_2[0] = 0
                return status
            _unit_table_cbs[unit_index] = cb
        else:
            cb_reused = True
            cb = _unit_table_cbs[unit_index]
    else:
        out_index = [0]
        out_cb = [None]
        out_link = [None]
        status = unit_hash_chain_lookup(param_1, out_index, out_cb, out_link)
        unit_index = out_index[0]
        cb = out_cb[0]
        table_link = out_link[0]
        if status != 0:
            param_2[0] = 0
            return status
        if cb is None or cb.get32(0xB8) != original_unit:
            cb_reused = False
            out1 = [param_1]
            status = unit_control_block_create(original_unit, out1)
            param_1 = out1[0]
            if status != 0:
                param_2[0] = 0
                return status
            param_1.set_ptr(0x18, cb)     # native param_1[6]
            if table_link == 0:
                _unit_table_cbs[unit_index] = param_1
            else:
                _cb_set_link(table_link, 0x18, param_1)
            cb = param_1
        else:
            cb_reused = True
        if cb.get32(0x0) == 0:
            cb.set32(0x0, 1)
            status_internal = 0
        else:
            status_internal = -0x3FFFFF68  # native 0xc0000098
        status = -(1 if status_internal != 0 else 0) & 0xC0000028
        if status != 0:
            param_2[0] = 0
            return status
    out_cell = param_2
    param_2[0] = cb
    if param_3 != 0:
        _cb_set_link(param_3, 0x4, cb)
    cb.set_ptr(0x58, param_3)           # native cb[0x16]
    if param_4 == 8:
        flags = _u32(cb.get32(0x120)) | 0x100000
        cb.set32(0x120, flags)
    elif param_4 == 10:
        pass  # native JZ 0x458ed1: skip the +0x120 flag update
    else:
        flags = _u32(cb.get32(0x120)) & 0xFFEFFFFF
        cb.set32(0x120, flags)
    cb.set8(0x113, param_4)
    if cb_reused:
        status = unit_aux_record_maintain(cb, param_4)
        if status != 0:
            unit_detach_forwarder(original_unit)
            out_cell[0] = 0
            return status
    return 0


def as_link_cell(p):
    """Normalise a caller link cell (native &unit-cell) to the list
    shape the io runtime uses ([unit, cb]).  Several caller families
    (e.g. FUN_00406af4/FUN_00404db8) model the &local cell with their
    own _Ptr(slot) object; a fresh 2-slot list matches the native
    &cell / *(cell+4) = cb convention for the duration of the call."""
    if isinstance(p, list):
        return p
    if hasattr(p, "slot"):
        slot = p.slot
        return [0 if slot is None else slot, None]
    return p


def _cb_set_link(cb, off: int, val) -> None:
    """Store a cb pointer at cb+off (native *(cb + off) = val).

    Pointer-valued slot: accepts a _UCB (via set_ptr) or a list (index
    off//4 slot).  A ("PTR", backing, off) cursor registers the object
    reference in the side table (native stores a pointer; object
    references cannot live in a byte buffer).
    """
    if isinstance(cb, _UCB):
        cb.set_ptr(off, val)
    elif isinstance(cb, list):
        idx = off // 4
        while len(cb) <= idx:
            cb.append(None)
        cb[idx] = val
    elif isinstance(cb, (bytearray, bytes)):
        # native stack region passed by address (e.g. for_stop local_30):
        # the dword store cannot hold an object reference, so the ref
        # lives in the side table and the buffer dword stays 0 (the
        # region is unread afterwards; release clears the side entry).
        _LINK_SIDE[(id(cb), off)] = val
        cb[off:off + 4] = b"\x00\x00\x00\x00"
    elif isinstance(cb, tuple) and len(cb) >= 3:
        _LINK_SIDE[(id(cb[1]), int(cb[2]) + off)] = val
    else:
        raise TypeError("UNRESOLVED: cb link target type %r" % type(cb))


# Object-reference side table for pointer stores through ("PTR", ...)
# cursors (see _cb_set_link); keyed by (id(backing), absolute offset).
_LINK_SIDE: dict = {}


# Backward-compatible native aliases.
FUN_00458cb0 = unit_control_block_acquire
# Module-level model cells under their raw translation names.
DAT_00603FFC = g_unit_mgmt_init_done
DAT_00483AD0 = g_internal_unit_chain_head
_UNIT_FLAGS = _unit_table_flags
_UNIT_CBS = _unit_table_cbs
