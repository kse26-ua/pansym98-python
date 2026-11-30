"""sequential_transfer_machine (FUN_004495b0) — readable translation of
Pansym98.exe code at 0x4495b0.

Native address range: 0x4495b0 .. 0x44a2e4 (exclusive end), 3380 addresses,
290 basic blocks (Ghidra 12.2).  Callers: 0x42558c, 0x433e96, 0x42e065,
0x42f99e, 0x433c84, 0x43fd18, 0x43aa85, 0x4018c8, 0x449050, 0x42b357,
0x432360, 0x427070.  Callees: FUN_00459990 (heap_block_allocate),
FUN_00459a00 (free_notify_callback), FUN_00459910
(descriptor_item_classify_forward), FUN_0045b8c0 (symtab_collision_bump),
FUN_0045a4d0 (input_edit_dispatch), FUN_00459880
(descriptor_item_classify), FUN_00456790 (error_semantics_dispatch),
FUN_0045d200 (record_read_driver), FUN_00459210 (unit_detach_forwarder),
FUN_00459540 (descriptor_item_parse), FUN_0045af20
(format_interpreter_loop).

Sequential-transfer (READ/WRITE/FORMAT) state machine over a unit control
block (UCB = param_block[1], i.e. *(int *)(param_block + 4)) and its file
control block (FCB = UCB[0x12], i.e. *(int **)(UCB + 0x48)).  The outer
`while True` is the native backward jump to switchD_00449703_caseD_10;
`continue` maps every native `goto switchD_00449703_caseD_10`,
LAB_00449b1f (rec-count bump + loop) is expanded inline at each of its 3
goto sites.

Model notes:
- UCB / FCB are dword lists;  byte offset /4 = index (0x118->0x46,
  0x11c->0x47, 0x120->0x48, 0x48->0x12, 0x7c->0x1f, 0x90->0x24, 0x38->0xe,
  0x2c->0xb, 0x34->0xd, 0xc0->0x30, 0xc4->0x31, 0x68->0x1a, 0xb8->0x2e,
  0x112-> dword 0x44 byte 2).
- Buffer cursors (native char*) are 2-element [char_list, index] pairs
  (FUN_00447d50 convention);  raw pointer bumps become index += n on the
  same buffer (documented per site);  cursor < cursor compares indices
  (same-buffer assumption, documented).
- item_cursor is a cursor over the format/item string;  *item_cursor =
  s[i].  fmt_value is a byte value;  both are passed to callees BY
  REFERENCE (cells).
- descriptor_item_parse arg3 = &local_24 is the base of the contiguous
  4-dword stack cluster {local_24@-0x20, local_20@-0x1c, local_1c@-0x18,
  local_18@-0x14} and arg4 = &local_c4 is the 3-dword cluster
  {local_c4@-0xc0, local_c0@-0xbc, local_bc@-0xb8} (frame offsets
  verified against the asm listing: LEA [EBP-0x20] / LEA [EBP-0xc0]
  pushes; reads at [EBP-0x1c]/[EBP-0x18]/[EBP-0x14]/[EBP+0xffffff44]/
  [EBP+0xffffff48]).
- local_24 is a computed STORE-ONLY pointer (never read back in-function):
  modelled as _P24 (buf, off);  raw addresses (local_bc + iVar5,
  +local_18 bumps) get buf=None and writes go to a module-level scratch
  dict keyed by the raw address (UNRESOLVED physical backing -- the value
  is never read).
- stack_fc/stack_e0/local_64 are 7-dword stack arrays;  local_b0 is a
  19-dword array walked in strides of 3 (asm: ADD ECX,0xc; reads
  [ECX-4]/[ECX] = walk[-1]/*walk;  base [EBP-0xa8]).
- Static .rdata tables read from the PE image (tools/read_pe_bytes.py):
  T_47B56D @0x47b56d (3-stride signed-byte triplets, 176 bytes dumped),
  T_47B4E3 @0x47b4e3, T_47B4F8 @0x47b4f8 (0xff == -1 sentinel at idx
  0x2b), T_47B538 @0x47b538 (LE int16 widths), T_47B68C @0x47b68c (dword
  ptr table; first 20 entries are 0/NULL in the image; entries beyond the
  dumped extent UNRESOLVED -- guard falls back to None).
- IDIV sites use C truncation toward zero (_idiv32).
- The RSEQ commit switch (native sites 0x44a234-0x44a26b and 0x44a0a8-
  0x44a0df) is factorised as _rseq_commit();  the two sites are textually
  identical except the shared default (return 0xc0000030).

Callee seams (integration discrepancies documented by the sibling
polished callers; the majority call shapes are kept verbatim):
- input_edit_dispatch and record_read_driver: on-disk modules expose
  mem-based signatures; the majority caller convention here is the raw
  3-arg / 1-arg shape (legacy aliases imported).
- descriptor_item_parse / descriptor_item_classify /
  descriptor_item_classify_forward: on-disk FUN_00459540-derived modules
  expose mem-based signatures; callers use the majority cell-list
  convention (FUN_0044cde0, FUN_004455e0).
- format_interpreter_loop: on-disk signature is (param_1, mem); the
  majority caller convention here is the 1-arg shape (FUN_004455e0).

Supersedes the narrower pre-alias `read_list_value` — the machine also
drives WRITE/FORMAT paths, not just READ values.


Moved from the flat ``port_sync/FUN_004495b0.py`` to
``pansym/runtime/forrtl/sequential_transfer_machine.py`` (deep-refactor step 13,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_004495b0.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations

M32 = 0xffffffff

# static tables read from the PE image (see header)
T_47B56D = [  # @ 0x47b56d, signed bytes, 3 per local_1c (0x19..0x34 -> idx*3)
    0x00, 0x21, 0x00, 0x21, 0x00, 0x21, 0x00, 0x21, 0x00, 0x21, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x41, 0x00, 0x81, 0x00, 0x41, 0x00, 0x41, 0x00, 0x41, 0x00,
    0x41, 0x00, 0x41, 0x00, 0x81, 0x00, 0x41, 0x00, 0x81, 0x00, 0x81, 0x00,
    0x81, 0x00, 0x81, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff,
    0xff, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x0f, 0x07, 0x02, 0x0f, 0x07, 0x02, 0x0f, 0x07, 0x02, 0x0f, 0x07,
    0x02, 0x0f, 0x07, 0x02, 0x0f, 0x07, 0x02, 0x0f, 0x07, 0x02, 0x0f, 0x07,
    0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x19, 0x10,
    0x02, 0x2a, 0x21, 0x03, 0x19, 0x10, 0x02, 0x19, 0x10, 0x02, 0x19, 0x10,
    0x02, 0x19, 0x10, 0x02, 0x19, 0x10, 0x02, 0x19, 0x10, 0x02, 0x19, 0x10,
    0x02, 0x19, 0x10, 0x02, 0x2a, 0x21, 0x03, 0x2a, 0x21, 0x03, 0x2a, 0x21,
    0x03, 0x2a, 0x21, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x1a, 0x1a, 0x30, 0x30, 0x00, 0x00, 0x00, 0x1a,
]
T_47B4E3 = [  # @ 0x47b4e3, signed bytes, indexed by local_1c (5..0x11 used)
    0x04, 0x31, 0x0a, 0x04, 0x32, 0x07, 0x07, 0x07, 0x07, 0x0c, 0x0c, 0x17,
    0x17, 0x0c, 0x07, 0x07, 0x0c, 0x17, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
]
T_47B4F8 = [  # @ 0x47b4f8, signed bytes; 0xff == -1 sentinel (idx 0x2b in image)
    0x07, 0x07, 0x07, 0x07, 0x0c, 0x0c, 0x17, 0x17, 0x0c, 0x07, 0x07, 0x0c,
    0x17, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x07, 0x07, 0x07,
    0x07, 0x07, 0x0c, 0x0c, 0x17, 0x17, 0x0c, 0x07, 0x07, 0x0c, 0x17, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x0c, 0x0c, 0x0c, 0x0c, 0x0c, 0x0c,
    0x0c, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x17, 0x2c, 0x17,
    0x17, 0x17, 0x17, 0x17, 0x2c, 0x17, 0x2c, 0x2c, 0x2c, 0x2c,
]
T_47B538 = [  # @ 0x47b538, LE int16 widths, indexed by local_1c
    0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000,
    0x0000, 0x0011, 0x0011, 0x0011, 0x0011, 0x0021, 0x0021, 0x0041, 0x0041,
    0x0021, 0x0011, 0x0011, 0x0021, 0x0041, 0x0000, 0x0000, 0x0000, 0x0000,
    0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0021, 0x0021, 0x0021, 0x0021,
    0x0021, 0x0021, 0x0021, 0x0000,
]
T_47B68C = [None] * 20  # @ 0x47b68c, dword ptr table; dumped image bytes all zero
# UNRESOLVED: entries beyond the 20 dumped dwords.

RAW24 = {}  # scratch backing for store-only raw addresses (see header)


class _P24:
    """Store-only pointer model for local_24 (see header)."""

    __slots__ = ("buf", "off")

    def __init__(self, buf, off: int):
        self.buf = buf     # None = raw (unresolved) address
        self.off = off

    def add(self, n: int):
        self.off = (self.off + n) & M32
        return self


def _sb(b: int) -> int:
    b &= 0xff
    return b - 0x100 if b >= 0x80 else b


def _s32(d: int) -> int:
    d &= M32
    return d - 0x100000000 if d >= 0x80000000 else d


def _idiv32(a: int, b: int) -> int:
    """C int division (truncation toward zero), native IDIV."""
    q = abs(a) // abs(b)
    return -q if (a < 0) != (b < 0) else q


def _store_byte(p24: _P24, v: int) -> None:
    v &= 0xff
    if p24.buf is None:
        RAW24[p24.off] = v
    else:
        p24.buf[p24.off] = (p24.buf[p24.off] & 0xffffff00) | v


def _store_word(p24: _P24, v: int) -> None:
    v &= 0xffff
    if p24.buf is None:
        RAW24[p24.off] = v
    else:
        p24.buf[p24.off] = (p24.buf[p24.off] & 0xffff0000) | v


def _store_dword(p24: _P24, v: int) -> None:
    v &= M32
    if p24.buf is None:
        RAW24[p24.off] = v
    else:
        p24.buf[p24.off] = v


def _rseq_commit(ucb) -> int | None:
    """Native RSEQ commit switch (two identical sites; default returns
    0xc0000030).  Returns None on success, or the 0xc0000030 error code."""
    ptr = ucb[0x68 // 4]              # *(int **)(iVar7 + 0x68)
    sel = (ucb[0x112 // 4] >> 16) & 0xff   # *(undefined1 *)(iVar7 + 0x112)
    if sel in (5, 6, 0xe):
        # **(undefined1 **)(iVar7 + 0x68) = *(undefined1 *)(iVar7 + 0xc4)
        ptr[0] = (ptr[0] & 0xffffff00) | (ucb[0xc4 // 4] & 0xff)
    elif sel in (7, 8, 0xf):
        # **(undefined2 **)(iVar7 + 0x68) = *(undefined2 *)(iVar7 + 0xc4)
        ptr[0] = (ptr[0] & 0xffff0000) | (ucb[0xc4 // 4] & 0xffff)
    elif sel in (9, 10, 0xd, 0x10):
        # **(undefined4 **)(iVar7 + 0x68) = *(undefined4 *)(iVar7 + 0xc4)
        ptr[0] = ucb[0xc4 // 4] & M32
    elif sel in (0xb, 0xc, 0x11):
        iVar10 = _s32(ucb[0xc4 // 4])
        piVar9 = ucb[0x68 // 4]
        piVar9[0] = iVar10 & M32
        piVar9[1] = iVar10 >> 0x1f
    else:
        return 0xc0000030               # switchD_0044a26d_default
    return None


def _lab_49f90(fcb, local_28, local_2c, local_40, ucb, param_block) -> int:
    """Native LAB_00449f90 (unit close/commit).  Always returns."""
    if (fcb[0x13] & 0x2000000) != 0:
        fcb[0x13] = fcb[0x13] & 0xfdffffff
        iVar7 = free_notify_callback(fcb[1])
        if iVar7 != 0:
            return error_semantics_dispatch(1, iVar7, iVar7, ucb)
    iVar7 = ucb
    ucb[0x118 // 4] = ucb[0x118 // 4] & 0xfdc6ffff
    ucb[0x11c // 4] = ucb[0x11c // 4] & 0xfffffddf
    iVar10 = unit_detach_forwarder(ucb[0xb8 // 4])
    if iVar10 != 0:
        return error_semantics_dispatch(0, iVar10, iVar10, iVar7)
    param_block[1] = 0                # *(undefined4 *)(param_block + 4) = 0
    if local_28 != 0:
        iVar10 = free_notify_callback(local_2c)
        if iVar10 != 0:
            return error_semantics_dispatch(0, iVar10, iVar10, iVar7)
    if ((ucb[0x7c // 4] is not None) and (ucb[0x7c // 4][0x1f] != 0)
            and ((ucb[0x11c // 4] & 0x2000) != 0)):
        r = _rseq_commit(ucb)
        if r is not None:
            return r
    if local_40 == 0:
        return 0
    # LAB_0044a286:
    return error_semantics_dispatch(1, 0xc000010c, 0xc000010c, iVar7)


from pansym.native.heap import heap_block_allocate  # native 0x459990 (polished)
from pansym.runtime.forrtl.free_notify_callback import free_notify_callback  # native 0x459a00 (polished)
from pansym.runtime.forrtl.descriptor_item_classify_forward import descriptor_item_classify_forward  # native 0x459910 (polished)
from pansym.runtime.forrtl.symtab_collision_bump import symtab_collision_bump  # native 0x45b8c0 (polished)
from pansym.runtime.forrtl.input_edit_dispatch import FUN_0045a4d0 as input_edit_dispatch  # native 0x45a4d0 (legacy alias: mem-arg seam, see header)
from pansym.runtime.forrtl.descriptor_item_classify import descriptor_item_classify  # native 0x459880 (polished)
from pansym.runtime.forrtl.error_semantics_dispatch import error_semantics_dispatch  # native 0x456790 (polished)
from pansym.runtime.forrtl.record_read_driver import FUN_0045d200 as record_read_driver  # native 0x45d200 (legacy alias: mem-arg seam, see header)
from pansym.runtime.forrtl.unit_detach_forwarder import unit_detach_forwarder  # native 0x459210 (polished)
from pansym.runtime.forrtl.descriptor_item_parse import descriptor_item_parse  # native 0x459540 (polished)
from pansym.runtime.forrtl.format_interpreter_loop import format_interpreter_loop  # native 0x45af20 (polished)


def _sync_fcb_to_arena(ucb, fcb):
    """Push the 21-dword fmt-state list into the unit's arena block (the
    raw interpreter reads/writes it there; same convention as the write
    path's _push_table_to_arena)."""
    from pansym.native.arena import image_arena
    arena = image_arena()
    base = ucb.get32(0x48) & 0xFFFFFFFF
    if not base:
        return None
    for i in range(0x15):
        v = fcb[i] if i < len(fcb) else 0
        if not isinstance(v, int):
            addr = getattr(v, "addr", None)
            if isinstance(addr, int):
                v = addr                      # _Ref cursors keep their address
            else:
                v = 0                         # object references: not staged
        v &= 0xFFFFFFFF
        for k in range(4):
            arena[(base + i * 4 + k) & 0xFFFFFFFF] = (v >> (8 * k)) & 0xFF
    return base


def _sync_fcb_from_arena(ucb, fcb, base):
    """Pull the interpreter-mutated fmt-state dwords back into the list."""
    if not base:
        return
    from pansym.native.arena import image_arena
    arena = image_arena()
    for i in range(0x15):
        v = 0
        for k in range(4):
            v |= (arena.get((base + i * 4 + k) & 0xFFFFFFFF, 0) & 0xFF) << (8 * k)
        fcb[i] = v


def _input_edit_dispatch_bridged(ucb, fcb, buf_cursor, value_cell) -> int:
    """input_edit_dispatch(fmt_desc, char_buf, value_desc, mem) bridge:
    the fmt-state list already lives in the unit's arena block (synced by
    the interpreter wrapper); the char buffer is an arena-backed ("PTR",
    view, off) cursor (passed as its flat address); the value descriptor
    is staged as a 4-dword block with write-back."""
    from pansym.native.arena import image_arena
    arena = image_arena()
    fmt_addr = ucb.get32(0x48) & 0xFFFFFFFF
    # ensure the latest fmt-state dwords are in the arena
    _sync_fcb_to_arena(ucb, fcb)
    if isinstance(buf_cursor, tuple) and len(buf_cursor) >= 3:
        view = buf_cursor[1]
        buf_addr = ((getattr(view, "base", 0) + int(buf_cursor[2]))
                    & 0xFFFFFFFF)
    elif isinstance(buf_cursor, list) and len(buf_cursor) == 2:
        # [buffer, index] char cell: stage the remaining bytes (capped —
        # native record buffers hold one record)
        _idx = int(buf_cursor[1])
        data = bytes((b if isinstance(b, int) else ord(b)) & 0xFF
                     for b in buf_cursor[0][_idx:_idx + 0x8000]) + bytes([0])
        buf_addr = 0x250F0000
        for k, b in enumerate(data):
            arena[(buf_addr + k) & 0xFFFFFFFF] = b
    else:
        buf_addr = 0
    val_addr = 0x250E0000
    for i in range(4):
        v = 0
        if i < len(value_cell):
            vi = value_cell[i]
            if isinstance(vi, int):
                v = vi
            elif hasattr(vi, "buf") and hasattr(vi, "off"):
                # _P24 store-only pointer: stage its flat address
                base = vi.buf if isinstance(vi.buf, int) else 0
                v = (base + vi.off) & 0xFFFFFFFF
            elif hasattr(vi, "addr") and isinstance(getattr(vi, "addr"), int):
                v = vi.addr & 0xFFFFFFFF
            elif isinstance(vi, list) and i < len(vi) and isinstance(vi[i], int):
                v = vi[i]
        v &= 0xFFFFFFFF
        for k in range(4):
            arena[(val_addr + i * 4 + k) & 0xFFFFFFFF] = (v >> (8 * k)) & 0xFF
    status = input_edit_dispatch(fmt_addr, buf_addr, val_addr, arena)
    from pansym import trace as _trace
    if _trace.enabled('PANSYM_EDIT_TRACE'):
        with open('stm_trace.log', 'a') as _f:
            _tag = arena.get((fmt_addr + 0x48) & 0xFFFFFFFF, 0)
            _w = (arena.get((fmt_addr+0x38)&0xFFFFFFFF,0)
                  | (arena.get((fmt_addr+0x39)&0xFFFFFFFF,0)<<8)
                  | (arena.get((fmt_addr+0x3a)&0xFFFFFFFF,0)<<16)
                  | (arena.get((fmt_addr+0x3b)&0xFFFFFFFF,0)<<24))
            _fl = (arena.get((fmt_addr+0x4c)&0xFFFFFFFF,0)
                   | (arena.get((fmt_addr+0x4d)&0xFFFFFFFF,0)<<8)
                   | (arena.get((fmt_addr+0x4e)&0xFFFFFFFF,0)<<16)
                   | (arena.get((fmt_addr+0x4f)&0xFFFFFFFF,0)<<24))
            _val = []
            for _i in range(4):
                _v = 0
                for _k in range(4):
                    _v |= (arena.get((val_addr + _i*4 + _k) & 0xFFFFFFFF, 0) & 0xFF) << (8*_k)
                _val.append(hex(_v & 0xFFFFFFFF))
            _txt = bytes(arena.get((buf_addr + _i) & 0xFFFFFFFF, 0) & 0xFF
                         for _i in range(16))
            _bi = '?'
            if isinstance(buf_cursor, list) and len(buf_cursor) == 2:
                _b0 = buf_cursor[0]
                if isinstance(_b0, (bytes, bytearray, list)):
                    _head = bytes(((_b0[_j] if isinstance(_b0[_j], int) else ord(_b0[_j])) & 0xFF) for _j in range(min(len(_b0), 24)))
                    _bi = 'idx=%s len=%s head=%r' % (buf_cursor[1], len(_b0), _head)
                else:
                    _bi = 'buf0=%r idx=%s' % (type(_b0).__name__, buf_cursor[1])
            elif isinstance(buf_cursor, tuple):
                _bi = 'tuple len=%s' % (len(buf_cursor),)
            _f.write(('ied: tag=0x%x width=0x%x flags=0x%x val=%r txt=%r %s st=0x%x' + chr(10)) % (
                _tag, _w, _fl, _val, _txt, _bi, status & 0xFFFFFFFF))
    # write back the (possibly updated) value descriptor dwords
    for i in range(min(4, len(value_cell))):
        v = 0
        for k in range(4):
            v |= (arena.get((val_addr + i * 4 + k) & 0xFFFFFFFF, 0) & 0xFF) << (8 * k)
        if isinstance(value_cell[i], int):
            value_cell[i] = v
    _sync_fcb_from_arena(ucb, fcb, fmt_addr)
    return status


def sequential_transfer_machine(param_block, item_cursor, fmt_value) -> int:
    """Mirror of 0x4495b0..0x44a2e3 (see header).

    param_block: caller block whose [1] dword holds the UCB pointer.
    item_cursor: [char_list, index] cursor over the format/item string,
    by reference.  fmt_value: by-reference byte cell.
    """
    # direct-call cursor interop (read_list_value et al. pass raw
    # _Ref/_Q cursors): normalise to the [buffer, index] cell shape.
    from pansym.runtime.forrtl.open_unit_setup import _cursor_cell
    if not (isinstance(item_cursor, list) and len(item_cursor) == 2):
        item_cursor = _cursor_cell(item_cursor)
    if not (isinstance(fmt_value, list) and len(fmt_value) == 2):
        fmt_value = _cursor_cell(fmt_value)
    local_8 = param_block[1]          # *(int *)(param_block + 4)
    import os as _os9  # kept: the FMT_DUMP_N counter write below stays raw
    from pansym import trace as _trace
    if _trace.enabled('PANSYM_FMT_DUMP'):
        _n = int(_trace.path('PANSYM_FMT_DUMP', '1'))
        _cntf = _trace.path('PANSYM_FMT_DUMP_N', '0')
        if int(_cntf) < _n:
            _os9.environ['PANSYM_FMT_DUMP_N'] = str(int(_cntf) + 1)
            with open('stm_trace.log', 'a') as _f:
                for _nm, _cur in (('item', item_cursor), ('fmt', fmt_value)):
                    if isinstance(_cur, list) and len(_cur) == 2 and isinstance(_cur[0], (bytes, bytearray, list)):
                        _b = bytes(((_cur[0][_j] if isinstance(_cur[0][_j], int) else ord(_cur[0][_j])) & 0xFF) for _j in range(min(len(_cur[0]), 160)))
                        _f.write(('FMTDUMP %s len=%d idx=%d data=%r' + chr(10)) % (_nm, len(_cur[0]), _cur[1], _b))
                    else:
                        _f.write(('FMTDUMP %s cur=%r' + chr(10)) % (_nm, _cur,))
    local_3c = 0
    local_c = 1
    local_38 = 0
    local_44 = 0
    local_10 = 0
    local_40 = 0
    local_28 = 0
    # one-time init of the parse-cluster locals (native: stale
    # stack, never re-zeroed inside the loop; the parse or the
    # element-advance arms maintain them across elements).
    stack_fc = [0] * 7
    stack_e0 = [0] * 7
    local_64 = [0] * 7
    local_b0 = [0] * 19
    local_c4 = 0
    local_c0 = 0
    local_bc = 0
    local_1c = 0
    local_20 = 0
    local_18 = 0
    local_24 = _P24(None, 0)
    if local_8 == 0:
        return 0
    ucb = local_8
    fcb = ucb[0x48 // 4]              # *(int **)(local_8 + 0x48)
    iVar7 = ucb
    local_2c = None

    # ---- switchD_00449703_caseD_10 (outer loop head) ----
    while True:
        iVar10 = fcb[3]
        from pansym import trace as _trace
        if _trace.enabled('PANSYM_DFLT_TRACE'):
            with open('head.log', 'a') as _f:
                _f.write(('HEAD lc=%d fcb3=%d l1c=%d' + chr(10)) % (local_c, fcb[3], local_1c))
        if _trace.enabled('PANSYM_STM_TRACE2'):
            with open('stm2_trace.log', 'a') as _f:
                _f.write(('HEAD fcb3=%d fcb2=%r tag=0x%x flags=0x%x c2c=%r' + chr(10)) % (
                    fcb[3], fcb[2], _sb(fcb[0x12]) & 0xFF, fcb[0x13] & 0xFFFFFFFF,
                    ucb[0x2c // 4][1] if isinstance(ucb[0x2c // 4], list) else -1))

        if iVar10 < 2:
            cVar1 = item_cursor[0][item_cursor[1]]          # *item_cursor
            if (cVar1 == 2) and (local_10 == 0) and (local_c < 2):
                fcb[0x13] = (fcb[0x13] | 0x20000000) & M32
                # LAB_004496ba:
                uVar4 = fcb[0x13] & 0xbfffffff
            else:
                uVar4 = fcb[0x13]
                fcb[0x13] = uVar4 & 0xdfffffff
                if (cVar1 != 1) or (local_10 != 0) or (1 < local_c):
                    # goto LAB_004496ba
                    uVar4 = fcb[0x13] & 0xbfffffff
                else:
                    uVar4 = (uVar4 & 0xdfffffff) | 0x40000000
            fcb[0x13] = uVar4 & M32
            _fs_base = _sync_fcb_to_arena(ucb, fcb)
            iVar5 = format_interpreter_loop(iVar7)
            _sync_fcb_from_arena(ucb, fcb, _fs_base)
            # The interpreter advances the raw record-cursor dword
            # (cb+0x2c, e.g. op 0x0b/0x0e positioning) in the raw-mem
            # view; cb_raw_view's close() copies it back into cb.buf,
            # but the [buffer, index] cursor cells in the ptrs map keep
            # their stale indices -- rebuild them so the dispatch scan
            # below observes the interpreter's cursor (native has a
            # single memory for both; without this the scan re-reads
            # the pre-positioning offset).
            from pansym.runtime.forrtl.open_unit_setup import _materialize_cursor_slots as _mcs_head
            _mcs_head(ucb)
            if iVar5 != 0:
                # LAB_00449fd1:
                return error_semantics_dispatch(1, iVar5, iVar5, iVar7)
            if ((fcb[0x13] & 0x10000000) != 0) and ((fcb[0x13] & 0x20000000) != 0):
                iVar7 = fcb[3]
                if iVar7 < 1:
                    return 0
                # LAB_00449ff9:
                fcb[3] = iVar7 + 1
                return 0
        else:
            uVar4 = fcb[0x13]
            fcb[3] = iVar10 + -1
            if ((uVar4 & 0x10000000) != 0) and ((uVar4 & 0x20000000) != 0):
                cVar1 = item_cursor[0][item_cursor[1]]      # *item_cursor
                if (cVar1 == 2) and (local_10 == 0) and (local_c < 2):
                    fcb[0x13] = (uVar4 | 0x20000000) & M32
                    # LAB_0044963d:
                    uVar4 = fcb[0x13] & 0xbfffffff
                else:
                    fcb[0x13] = uVar4 & 0xdfffffff
                    if (cVar1 != 1) or (local_10 != 0) or (1 < local_c):
                        # goto LAB_0044963d
                        uVar4 = fcb[0x13] & 0xbfffffff
                    else:
                        uVar4 = (uVar4 & 0xdfffffff) | 0x40000000
                fcb[0x13] = uVar4 & M32
                _fs_base = _sync_fcb_to_arena(ucb, fcb)
                iVar5 = format_interpreter_loop(iVar7)
                _sync_fcb_from_arena(ucb, fcb, _fs_base)
                # keep the cursor cells in sync with the interpreter's
                # cb+0x2c advances (see the fcb[3] < 2 head site above)
                from pansym.runtime.forrtl.open_unit_setup import _materialize_cursor_slots as _mcs_head2
                _mcs_head2(ucb)
                if iVar5 != 0:
                    # LAB_00449fd1:
                    return error_semantics_dispatch(1, iVar5, iVar5, iVar7)
                uVar4 = fcb[0x13]
                fcb[3] = iVar10 + -1
                if ((uVar4 & 0x10000000) != 0) and ((uVar4 & 0x20000000) != 0):
                    fcb[3] = iVar10
                    return 0
                fcb[0x13] = (uVar4 | 0x20000000) & M32

        iVar10 = local_c
        cVar1 = _sb(fcb[0x12])
        reached_bottom = False
        if cVar1 == 2:
            # ================= case '\x02' =================
            cVar1 = item_cursor[0][item_cursor[1]]
            if cVar1 == 1:
                # LAB_00449771:
                if local_c < 2:
                    return _lab_49f90(fcb, local_28, local_2c, local_40, ucb, param_block)
            else:
                if (cVar1 != 2) and ((fcb[0x13] & 0x200000) == 0):
                    p2c = [item_cursor]; p3c = [fmt_value]
                    l24c = [None]; c4c = [0]
                    cond = False
                    if (ucb[0x11c // 4] & 0x100) == 0:
                        cond = True
                    elif (fcb[0x13] & 0x80000000) == 0:
                        cond = True
                    else:
                        iVar5 = descriptor_item_classify_forward(p2c, p3c, l24c, c4c, local_c)
                        item_cursor = p2c[0]; fmt_value = p3c[0]
                        if iVar5 == 0:
                            cond = True
                    if cond:
                        return error_semantics_dispatch(1, 0xc000003c, 0xc000003c, iVar7)
                    if (item_cursor[0][item_cursor[1]] == 2) and (iVar10 < 2):
                        # LAB_0044a022:
                        fcb[3] = 2
                        return 0
                    return _lab_49f90(fcb, local_28, local_2c, local_40, ucb, param_block)
                if cVar1 == 1:                # dead in native (cVar1 != 1 in else)
                    # LAB_00449771:
                    if local_c < 2:
                        return _lab_49f90(fcb, local_28, local_2c, local_40, ucb, param_block)
            if (cVar1 == 2) and (local_c < 2):
                # LAB_0044a022:
                fcb[3] = 2
                return 0
            p2c = [item_cursor]; p3c = [fmt_value]
            iVar5 = descriptor_item_classify(p2c, p3c, local_c)
            item_cursor = p2c[0]; fmt_value = p3c[0]
            if iVar5 == 2:
                if iVar10 < 2:
                    # LAB_0044a022:
                    fcb[3] = 2
                    return 0
            elif iVar5 == 1:
                return _lab_49f90(fcb, local_28, local_2c, local_40, ucb, param_block)
            iVar5 = record_read_driver(iVar7)
            if iVar5 != 0:
                # LAB_00449fd1:
                return error_semantics_dispatch(1, iVar5, iVar5, iVar7)
            ucb[0x38 // 4] = ucb[0x2c // 4]
            # Rebuild the [buffer, index] cursor cells from the raw
            # dwords the read driver just advanced (cb+0x2c/0x34/0x38/
            # 0x3c); the _CursorCell indices are write-through only and
            # would otherwise stay stale across mid-statement record
            # reads (multi-record formatted reads then zero-pad).
            from pansym.runtime.forrtl.open_unit_setup import _materialize_cursor_slots
            _materialize_cursor_slots(ucb)
            reached_bottom = True
        elif cVar1 == 0x10:
            continue                          # goto switchD_00449703_caseD_10
        elif cVar1 == 0x11:
            # ================= case '\x11' =================
            if (item_cursor[0][item_cursor[1]] == 1) and (local_c < 2):
                return _lab_49f90(fcb, local_28, local_2c, local_40, ucb, param_block)
            if (item_cursor[0][item_cursor[1]] == 2) and (local_c < 2):
                # LAB_0044a022:
                fcb[3] = 2
                return 0
            p2c = [item_cursor]; p3c = [fmt_value]
            iVar5 = descriptor_item_classify(p2c, p3c, local_c)
            item_cursor = p2c[0]; fmt_value = p3c[0]
            if iVar5 != 2:
                # LAB_00449887:
                if iVar5 == 1:
                    return _lab_49f90(fcb, local_28, local_2c, local_40, ucb, param_block)
                continue                      # goto switchD_00449703_caseD_10
            if iVar10 < 2:
                # LAB_0044a022:
                fcb[3] = 2
                return 0
            continue                          # goto switchD_00449703_caseD_10
        elif cVar1 == 0x12:
            # ================= case '\x12' =================
            iVar5 = record_read_driver(iVar7)
            if iVar5 != 0:
                # LAB_00449fd1:
                return error_semantics_dispatch(1, iVar5, iVar5, iVar7)
            ucb[0x38 // 4] = ucb[0x2c // 4]
            # Rebuild the [buffer, index] cursor cells from the raw
            # dwords the read driver just advanced (cb+0x2c/0x34/0x38/
            # 0x3c); the _CursorCell indices are write-through only and
            # would otherwise stay stale across mid-statement record
            # reads (multi-record formatted reads then zero-pad).
            from pansym.runtime.forrtl.open_unit_setup import _materialize_cursor_slots
            _materialize_cursor_slots(ucb)
            reached_bottom = True
        elif cVar1 == 0x1c:
            # ================= case '\x1c' =================
            iVar10 = fcb[0xf]
            iVar5 = 0
            if 0 < fcb[0xe]:
                while True:
                    if ucb[0x2c // 4][1] < ucb[0x34 // 4][1]:
                        # *(undefined1 *)(iVar5 + iVar10) = **(undefined1 **)(local_8 + 0x2c)
                        iVar10[0][iVar10[1] + iVar5] = ucb[0x2c // 4][0][ucb[0x2c // 4][1]]
                        ucb[0x2c // 4][1] = ucb[0x2c // 4][1] + 1
                    else:
                        iVar10[0][iVar10[1] + iVar5] = 0x20
                    if (ucb[0x11c // 4] & 0x2000) != 0:
                        ucb[0xc4 // 4] = (ucb[0xc4 // 4] + 1) & M32
                    iVar5 = iVar5 + 1
                    if not (iVar5 < fcb[0xe]):
                        break
                iVar7 = ucb
            continue                          # goto switchD_00449703_caseD_10
        else:
            # ================= default (LAB_004498a4) =================
            if cVar1 == 0x0f:
                local_3c = 1
            goto_b1f = False
            goto_b0d = False
            from pansym import trace as _trace
            if _trace.enabled('PANSYM_DFLT_TRACE'):
                with open('dflt_trace.log', 'a') as _f:
                    _f.write(('DFLT lc=%d lc4=%d l10=%d l20=%r l24=%r tag=0x%x' + chr(10)) % (
                        local_c, local_c4, local_10, local_20,
                        (local_24.off if hasattr(local_24, 'off') else local_24),
                        _sb(fcb[0x12]) & 0xFF))
            if local_c < 2:
                p2c = [item_cursor]; p3c = [fmt_value]
                clusterA = [0, 0, 0, 0]       # {local_24, local_20, local_1c, local_18}
                clusterB = [0] * 9            # dims block: {local_c4, local_c0, local_bc, triples...}
                iVar5 = descriptor_item_parse(p2c, p3c, clusterA, clusterB)
                item_cursor = p2c[0]; fmt_value = p3c[0]
                local_24 = clusterA[0] if isinstance(clusterA[0], _P24) \
                    else _P24(clusterA[0], 0)
                local_20 = clusterA[1]
                local_1c = clusterA[2]
                local_18 = clusterA[3]
                local_c4 = clusterB[0]
                local_c0 = clusterB[1]
                local_bc = clusterB[2]
                from pansym import trace as _trace
                if _trace.enabled('PANSYM_DFLT_TRACE'):
                    with open('parse_arm.log', 'a') as _f:
                        _f.write(('PARSE lc4=%d l1c=%d l20=%r l18=%r lc0=%r ndim=%r cb2=0x%x cb4=%r cb5=%r' + chr(10)) % (
                            local_c4, local_1c, local_20, local_18, local_c0,
                            clusterB[1] if len(clusterB) > 1 else None,
                            clusterB[2] & 0xFFFFFFFF,
                            clusterB[4] if len(clusterB) > 4 else None,
                            clusterB[5] if len(clusterB) > 5 else None))
                iVar10 = local_c0
                if iVar5 != 0:
                    return error_semantics_dispatch(1, iVar5, iVar5, iVar7)
                if local_1c == 2:
                    iVar7 = fcb[3]
                    if iVar7 == 0:
                        fcb[3] = 2
                        return 0
                    # LAB_00449ff9:
                    fcb[3] = iVar7 + 1
                    return 0
                if local_1c == 1:
                    return _lab_49f90(fcb, local_28, local_2c, local_40, ucb, param_block)
                local_c = local_20
                if (local_c4 != 8) and (local_c4 != 7):
                    if (local_c4 == 5) or (local_c4 == 6):
                        if local_18 == 0:
                            if (ucb[0x11c // 4] & 0x100) == 0:
                                local_c = 0
                                local_38 = 1
                                goto_b1f = True
                        if not goto_b1f:
                            if local_18 == 0:
                                pass          # local_c already 0 via above? no:
                            else:
                                local_c = _idiv32(local_20, local_18)
                            if local_c == 0:
                                local_38 = 1
                                goto_b1f = True
                        if not goto_b1f:
                            goto_b0d = True
                    elif ((local_1c < 0x1c) or (0x2c < local_1c)) and (local_1c != 0x34):
                        local_c = 1
                        goto_b0d = True
                    else:
                        local_c = 2
                        local_10 = 1
                        goto_b0d = True
                else:
                    if local_18 == 0:
                        if (ucb[0x11c // 4] & 0x100) == 0:
                            local_c = 0
                            local_38 = 1
                            # falls into LAB_00449b1f below
                            goto_b1f = True
                    else:
                        local_c = _idiv32(local_20, local_18)
                        # falls into LAB_00449a4b below
                    if not goto_b1f:
                        # LAB_00449a4b:
                        if local_c != 0:
                            if ((local_1c < 0x1c) or (0x2c < local_1c)) and (local_1c != 0x34):
                                local_44 = 0
                            else:
                                local_44 = 1
                                local_10 = 1
                            iVar7 = 0
                            iVar10 = local_c0
                            if 0 < local_c0:
                                # native build (0x449a92): A[k] = dims[4+3k]
                                # (lo), B[k] = dims[4+3k] (lo), C[k] = dims[5+3k]
                                # (stride); the {hi, lo, stride} triples live at
                                # clusterB[3+3k .. 5+3k] (written by the parse).
                                while True:
                                    lo_k = clusterB[4 + 3 * iVar7]
                                    stack_fc[iVar7] = lo_k
                                    stack_e0[iVar7] = clusterB[5 + 3 * iVar7]
                                    local_64[iVar7] = lo_k
                                    iVar7 = iVar7 + 1
                                    if not (iVar7 < iVar10):
                                        break
                            iVar7 = 0
                            iVar5 = 0
                            if 0 < iVar10:
                                while True:
                                    iVar5 = iVar5 + (local_64[iVar7] - stack_fc[iVar7]) * stack_e0[iVar7]
                                    iVar7 = iVar7 + 1
                                    if not (iVar7 < iVar10):
                                        break
                            local_24 = _P24(None, (local_bc + iVar5) & M32)
                            # native param_3 = &desc {+4=bound(local_c0), +0xc=triples(local_b0)}
                            symtab_collision_bump(0, local_64, [0, local_c0, 0] + clusterB[3:])
                            goto_b0d = True
                        else:
                            local_38 = 1
                            goto_b1f = True
                if goto_b1f:
                    # LAB_00449b1f:
                    iVar7 = local_8
                    if fcb[3] == 0:
                        fcb[3] = 2
                    else:
                        fcb[3] = fcb[3] + 1
                    continue
            else:
                # ---- native LAB_004498a4 fall-through: local_c >= 2 ----
                # (the parse arms above JMP directly to LAB_00449b0d,
                # so this block runs on subsequent loop iterations)
                # 0x4499e5): the tag 1/2/3/4 arms JMP directly to
                # LAB_00449b0d -- the element-advance block below is
                # only reached via the dims loop of the 7/8 arm, so
                # it is skipped once an arm already set goto_b0d.
                # ---- local_c >= 2 ----
                if (local_c4 == 8) or (local_c4 == 7):
                    iVar7 = 0
                    if local_10 == 0:
                        if local_44 != 0:
                            local_10 = 1
                        iVar10 = 0
                        if 0 < local_c0:
                            while True:
                                iVar7 = iVar7 + (local_64[iVar10] - stack_fc[iVar10]) * stack_e0[iVar10]
                                iVar10 = iVar10 + 1
                                if not (iVar10 < local_c0):
                                    break
                            local_24 = _P24(None, (local_bc + iVar7) & M32)
                            # native param_3 = &desc {+4=bound(local_c0), +0xc=triples(local_b0)}
                            symtab_collision_bump(0, local_64, [0, local_c0, 0] + clusterB[3:])
                            # goto LAB_0044995f:
                            local_c = local_c + -1
                    else:
                        local_24 = local_24.add(local_18)
                        local_c = local_c + -1
                        local_10 = 0
                else:
                    local_24 = local_24.add(local_18)
                    if local_10 != 0:
                        local_10 = 0
                        local_c = local_c + -1
                    else:
                        # LAB_0044995f:
                        local_c = local_c + -1
                goto_b0d = True     # all local_c >= 2 arms reach LAB_00449b0d

            # ---- LAB_00449b0d ----
            if goto_b0d:
                if local_3c != 0:
                    local_3c = 0
                    if (local_1c < 5) or (0x11 < local_1c):
                        return error_semantics_dispatch(1, 0xc000003d, 0xc000003d, local_8)
                    # uVar4 = *(int *)(local_8 + 0x34) - *(int *)(local_8 + 0x2c)
                    # (pointer difference; cursor indices, same-buffer)
                    uVar4 = (ucb[0x34 // 4][1] - ucb[0x2c // 4][1]) & M32
                    uVar4 = (((1 if _s32(uVar4) < 0 else 0) - 1) & uVar4) & M32
                    iVar7 = local_8
                    if local_1c in (5, 6, 0xe):
                        _store_byte(local_24, uVar4)
                    elif local_1c in (7, 8, 0xf):
                        _store_word(local_24, uVar4)
                    elif local_1c in (9, 10, 0xd, 0x10):
                        _store_dword(local_24, uVar4)
                    elif local_1c in (0xb, 0xc, 0x11):
                        _store_dword(local_24, uVar4)
                        _store_dword(_P24(local_24.buf, (local_24.off + 4) & M32),
                                     _s32(uVar4) >> 0x1f)
                    else:
                        return 0xc0000030       # switchD_0044a26d_default
                    continue                    # goto switchD_00449703_caseD_10
                # local_3c == 0: fall through to the width/scan segment

            # ---- width/scan segment (native 0x449b24 onward) ----
            iVar7 = local_8
            if local_38 != 0:
                # goto LAB_00449b1f:
                if fcb[3] == 0:
                    fcb[3] = 2
                else:
                    fcb[3] = fcb[3] + 1
                continue
            local_30 = 0
            fcb[0x13] = fcb[0x13] & 0xf7ffffff
            if (ucb[0x11c // 4] & 0x10000) != 0:
                _idx = _sb(fcb[0x12])
                _tbl = T_47B68C[_idx] if 0 <= _idx < len(T_47B68C) else None
                if _tbl is not None:
                    iVar10 = _tbl[local_1c] if local_1c < len(_tbl) else 0
                    if isinstance(iVar10, str):
                        iVar10 = ord(iVar10)
                    if iVar10 != 0:
                        local_1c = iVar10
            cVar1 = _sb(fcb[0x12])
            if cVar1 in (0x14, 0x15, 0x16, 0x2e, 0x31):
                if (local_1c < 0x19) or (0x34 < local_1c):
                    # LAB_0044a056:
                    return error_semantics_dispatch(1, 0xc000003d, 0xc000003d, local_8)
                # LAB_00449c0e:
                iVar10 = local_1c * 3
                fcb[0xe] = _sb(T_47B56D[iVar10])
                # *(short *)(fcb + 0x10) = (short)(char)T_47B56D[iVar10+1]
                fcb[0x10] = (fcb[0x10] & 0xffff0000) | (_sb(T_47B56D[iVar10 + 1]) & 0xffff)
                # *(short *)((int)fcb + 0x42) = (short)(char)T_47B56D[iVar10+2]
                fcb[0x10] = (fcb[0x10] & 0x0000ffff) | ((_sb(T_47B56D[iVar10 + 2]) & 0xffff) << 16)
            elif cVar1 == 0x17:
                if (0x18 < local_1c) and (local_1c < 0x35):
                    # goto LAB_00449c0e:
                    iVar10 = local_1c * 3
                    fcb[0xe] = _sb(T_47B56D[iVar10])
                    fcb[0x10] = (fcb[0x10] & 0xffff0000) | (_sb(T_47B56D[iVar10 + 1]) & 0xffff)
                    fcb[0x10] = (fcb[0x10] & 0x0000ffff) | ((_sb(T_47B56D[iVar10 + 2]) & 0xffff) << 16)
                else:
                    if (local_1c < 5) or (0x11 < local_1c):
                        # LAB_0044a056:
                        return error_semantics_dispatch(1, 0xc000003d, 0xc000003d, local_8)
                    fcb[0xe] = _sb(T_47B4E3[local_1c])
                    fcb[0x10] = fcb[0x10] & 0xffff0000      # word @+0x42 = 0
                    fcb[0x10] = fcb[0x10] & 0x0000ffff      # word @+0x40 = 0
            elif cVar1 == 0x18:
                if (local_1c < 5) or (0x11 < local_1c):
                    # LAB_0044a056:
                    return error_semantics_dispatch(1, 0xc000003d, 0xc000003d, local_8)
                fcb[0xe] = _sb(T_47B4E3[local_1c])
                fcb[0x10] = fcb[0x10] & 0xffff0000
                fcb[0x10] = fcb[0x10] & 0x0000ffff
            elif cVar1 == 0x19:
                if (local_1c < 5) or (0x11 < local_1c):
                    # LAB_0044a056:
                    return error_semantics_dispatch(1, 0xc000003d, 0xc000003d, local_8)
                fcb[0xe] = 2
                fcb[0x10] = fcb[0x10] & 0xffff0000
                fcb[0x10] = fcb[0x10] & 0x0000ffff
            elif cVar1 in (0x1a, 0x1b):
                fcb[0xe] = _sb(T_47B4F8[local_1c]) if local_1c < len(T_47B4F8) else 0
                # UNRESOLVED: T_47B4F8 beyond the 64 dumped bytes
                fcb[0x10] = fcb[0x10] & 0xffff0000
                fcb[0x10] = fcb[0x10] & 0x0000ffff
                if fcb[0xe] == -1:
                    iVar10 = local_18 * 3
                    if iVar10 < 7:
                        iVar10 = 7
                    # LAB_00449cc6:
                    fcb[0xe] = iVar10
            elif cVar1 == 0x2b:  # '+'
                fcb[0xe] = T_47B538[local_1c] if local_1c < len(T_47B538) else 0
                # UNRESOLVED: T_47B538 beyond the 38 dumped shorts
                fcb[0x10] = fcb[0x10] & 0xffff0000
                fcb[0x10] = fcb[0x10] & 0x0000ffff
                if fcb[0xe] == -1:
                    iVar10 = local_18 * 8
                    if iVar10 < 0x11:
                        iVar10 = 0x11
                    # LAB_00449cc6:
                    fcb[0xe] = iVar10
            if cVar1 == 0x13:
                fcb[0xe] = local_18
            local_48 = ucb[0x2c // 4]         # *(char **)(local_8 + 0x2c)
            local_34 = 1
            if (cVar1 == 0x1d) or (cVar1 == 0x13):
                local_34 = 0
            iVar10 = fcb[0xe]
            uVar4 = 0
            local_14 = 0
            pcVar6 = [local_48[0], local_48[1]]
            entered_49e04 = False
            if 0 < iVar10:
                while True:                   # LAB_00449d05
                    local_14 = uVar4
                    if pcVar6[1] < ucb[0x34 // 4][1]:   # pcVar6 < end cursor
                        if (local_34 == 0) or (pcVar6[0][pcVar6[1]] != ','):
                            # LAB_00449d1a:
                            uVar4 = uVar4 + 1
                            pcVar6[1] = pcVar6[1] + 1
                            if iVar10 <= uVar4:
                                local_14 = uVar4
                                entered_49e04 = True
                                break     # code_r0x00449d20 -> LAB_00449e04
                            continue      # goto LAB_00449d05
                        local_30 = 1
                        entered_49e04 = True
                        break             # goto LAB_00449e04
                    # pcVar6 at/past end:
                    if (ucb[0x11c // 4] & 0x80) == 0:
                        if (ucb[0x11c // 4] & 0x100) == 0:
                            entered_49e04 = True
                            break         # goto LAB_00449ddf (-> 49e04)
                        if (ucb[0x7c // 4] is None) or (ucb[0x7c // 4][0x1f] == 0):
                            return error_semantics_dispatch(1, 0xc0000043, 0xc0000043, local_8)
                        # LAB_0044a286:
                        return error_semantics_dispatch(1, 0xc000010c, 0xc000010c, iVar7)
                    if ((ucb[0x7c // 4] is not None) and (ucb[0x7c // 4][0x1f] != 0)
                            and (uVar4 == 0)):
                        entered_49e04 = True
                        break             # goto LAB_00449ddf (-> 49e04)
                    local_28 = iVar10
                    l2c = [None]
                    iVar10 = heap_block_allocate(iVar10 + 1, 0, l2c)
                    local_2c = l2c[0]
                    _buf = local_2c[1]  # ("PTR", bytearray, 0) backing
                    if iVar10 == 0:
                        # copy local_14 chars from the FIELD START (the
                        # ucb+0x2c record cursor), pad to local_28,
                        # NUL-terminate.  Native 0x449d85 reloads the
                        # source from [ucb+0x2c] (MOVSD.REP ESI=[EAX+0x2c]):
                        # the scan-advanced pointer is NOT the copy source.
                        pcVar6[1] = local_48[1]
                        pcVar11 = 0
                        for _g in range(local_14 >> 2):
                            _buf[pcVar11] = pcVar6[0][pcVar6[1]]
                            _buf[pcVar11 + 1] = pcVar6[0][pcVar6[1] + 1]
                            _buf[pcVar11 + 2] = pcVar6[0][pcVar6[1] + 2]
                            _buf[pcVar11 + 3] = pcVar6[0][pcVar6[1] + 3]
                            pcVar6[1] = pcVar6[1] + 4
                            pcVar11 = pcVar11 + 4
                        for _g in range(local_14 & 3):
                            _buf[pcVar11] = pcVar6[0][pcVar6[1]]
                            pcVar6[1] = pcVar6[1] + 1
                            pcVar11 = pcVar11 + 1
                        for _g in range((local_28 - local_14) >> 2):
                            # builtin_strncpy(pcVar6, "    ", 4)
                            _buf[pcVar11] = 0x20
                            _buf[pcVar11 + 1] = 0x20
                            _buf[pcVar11 + 2] = 0x20
                            _buf[pcVar11 + 3] = 0x20
                            pcVar11 = pcVar11 + 4
                        for _g in range((local_28 - local_14) & 3):
                            _buf[pcVar11] = 0x20
                            pcVar11 = pcVar11 + 1
                        _buf[local_28] = 0
                        local_48 = [_buf, 0]
                        ucb[0xc0 // 4] = (ucb[0xc0 // 4] + (fcb[0xe] - local_14)) & M32
                        # LAB_00449ddf:
                        if (ucb[0x7c // 4] is not None) and (ucb[0x7c // 4][0x1f] != 0):
                            local_40 = 1
                        entered_49e04 = True
                        break                 # goto LAB_00449e04
                    # LAB_0044a173:
                    return error_semantics_dispatch(1, iVar10, iVar10, iVar7)
            else:
                entered_49e04 = True          # goto LAB_00449e04

            # ---- LAB_00449e04 ----
            if entered_49e04:
                from pansym import trace as _trace
                if _trace.enabled('PANSYM_SCAN_TRACE'):
                    with open('stm_trace.log', 'a') as _f:
                        _c2c = ucb[0x2c // 4]; _c34 = ucb[0x34 // 4]
                        if isinstance(local_48, list) and len(local_48) == 2 and isinstance(local_48[0], (bytes, bytearray, list)):
                            _b0 = local_48[0]
                            _head = bytes(((_b0[_j] if isinstance(_b0[_j], int) else ord(_b0[_j])) & 0xFF) for _j in range(min(len(_b0), 20)))
                            _bs = 'allocbuf len=%s head=%r' % (len(_b0), _head)
                        elif isinstance(local_48, list) and len(local_48) == 2:
                            _bs = 'cursor idx=%s b0=%s' % (local_48[1], type(local_48[0]).__name__)
                        else:
                            _bs = repr(type(local_48))
                        _f.write(('scan: tag=0x%x fe=%d l14=%d l30=%d l28=%r l40=%r c2c=%r c34=%r %s' + chr(10)) % (
                            _sb(fcb[0x12]) & 0xFF, fcb[0xe] if isinstance(fcb[0xe], int) else -1, local_14, local_30, local_28, local_40,
                            _c2c[1] if isinstance(_c2c, list) else _c2c,
                            _c34[1] if isinstance(_c34, list) else _c34, _bs))
                from pansym import trace as _trace
                if _trace.enabled('PANSYM_DFLT_TRACE'):
                    with open('e04.log', 'a') as _f:
                        _f.write(('E04 lc=%d lc4=%d l24off=%r tag=0x%x' + chr(10)) % (
                            local_c, local_c4,
                            (local_24.off if hasattr(local_24, 'off') else local_24),
                            _sb(fcb[0x12]) & 0xFF))
                iVar7 = local_8
                local_34 = fcb[0xe]
                if ucb[0xc0 // 4] == 0:
                    fcb[0xe] = local_14
                ucb[0xc4 // 4] = (ucb[0xc4 // 4] + local_30 + local_14) & M32
                # native &local_24: the 4-dword record {local_24,
                # local_20, local_1c, local_18} is contiguous on the stack
                l24c = [local_24, local_20, local_1c, local_18]
                iVar5 = _input_edit_dispatch_bridged(ucb, fcb, local_48, l24c)
                local_24 = l24c[0]
                local_20 = l24c[1]
                local_1c = l24c[2]
                local_18 = l24c[3]
                from pansym import trace as _trace
                if _trace.enabled("PANSYM_STM_TRACE"):
                    _c2c = ucb[0x2c // 4]; _c34 = ucb[0x34 // 4]
                    with open("stm_trace.log", "a") as _f:
                        _f.write("stm: tag=0x%x scanw=%d l14=%d l30=%d l18=%r c2c=%r c34=%r st=0x%x\n" % (
                            _sb(fcb[0x12]) & 0xFF, local_34, local_14, local_30, local_18,
                            _c2c[1] if isinstance(_c2c, list) else _c2c,
                            _c34[1] if isinstance(_c34, list) else _c34,
                            iVar5 & 0xFFFFFFFF))
                if iVar5 == 0:
                    if (((ucb[0x11c // 4] & 0x100) == 0) and (_sb(fcb[0x12]) == 0x13)
                            and (ucb[0x34 // 4][1] <= ucb[0x2c // 4][1] + local_18)):
                        ucb[0x2c // 4][1] = local_30 + ucb[0x2c // 4][1] + local_18
                    else:
                        ucb[0x2c // 4][1] = ucb[0x2c // 4][1] + local_30 + local_14
                    if ucb[0xc0 // 4] == 0:
                        fcb[0xe] = local_34
                    if local_28 != 0:
                        local_28 = 0
                        iVar10 = free_notify_callback(local_2c)
                        if iVar10 != 0:
                            # LAB_0044a173:
                            return error_semantics_dispatch(1, iVar10, iVar10, iVar7)
                    if local_40 != 0:
                        return _lab_49f90(fcb, local_28, local_2c, local_40, ucb, param_block)
                    iVar7 = local_8
                    continue                  # goto switchD_00449703_caseD_10
                # iVar5 != 0:
                if ((ucb[0x7c // 4] is not None) and (ucb[0x7c // 4][0x1f] != 0)
                        and ((ucb[0x11c // 4] & 0x2000) != 0)):
                    r = _rseq_commit(ucb)
                    if r is not None:
                        return r
                ucb[0x2c // 4][1] = ucb[0x2c // 4][1] + local_30 + local_14
                if local_28 != 0:
                    iVar10 = free_notify_callback(local_2c)
                    if iVar10 != 0:
                        return error_semantics_dispatch(1, iVar10, iVar10, iVar7)
                if (fcb[0x13] & 0x2000000) != 0:
                    fcb[0x13] = fcb[0x13] & 0xfdffffff
                    iVar10 = free_notify_callback(fcb[1])
                    if iVar10 != 0:
                        # LAB_0044a173:
                        return error_semantics_dispatch(1, iVar10, iVar10, iVar7)
                return error_semantics_dispatch(1, iVar5, iVar5, iVar7)

        if reached_bottom:
            # post-switch tail (native 0x4496f3/0x449738)
            ucb[0x90 // 4] = (ucb[0x90 // 4] + 1) & M32
            ucb[0x11c // 4] = ucb[0x11c // 4] & 0xfff7ffff
            continue


FUN_004495b0 = sequential_transfer_machine  # legacy native alias
