"""open_specifier_dispatch (FUN_0044b0f0) — readable translation of
Pansym98.exe code at 0x44b0f0.

Native address range: 0x44b0f0 .. 0x44b37c (exclusive end), 652 addresses,
63 basic blocks (Ghidra 12.2).  Caller: 0x44a820 (open_unit_control_
dispatch).  Callees: FUN_0044ae80 (open_keyword_matcher), FUN_00459840
(descriptor_item_signed_byte_step).

OPEN-specifier dispatch loop (for_open.c): repeatedly calls FUN_00459840(
&item_cursor,&fmt_cursor,item_rec,scratch,&out_cluster) to fetch the next
specifier; stops when local_14 == 1 (return status) or status != 0.  For
each specifier (keyword code = out_cluster[0], must be in [2,0x47] else
return -0x3fffffd0 = 0xc0000030): when local_14 == 0x38 (UNKNOWN keyword)
the value token is dispatched specially -- 0xd/0x2b store ptr+len at
spec_block[0xb]/[0xc], 10 at [8]/[9], 0x45 at [0x24]/[0x25], anything else
runs open_keyword_matcher and uses its code result; then the
switch(keyword code) stores *value_ptr (or the pointer itself for cases
5/0x39) into the corresponding spec_block slot.  Cases {0xa,0xd,0x2b,0x45}
additionally run a REPNE SCASB strlen of the token when local_14 != 0x38
and store ptr+length.

VERIFIED AGAINST CAPSTONE 5.0.7 + PE IMAGE BYTES:
- The dispatch switch was decoded from the image: 32-entry target table at
  0x44b37c (ends exactly where the 70-byte index table at 0x44b3fc begins);
  case set and every store offset match the Ghidra pseudo EXACTLY
  ({2,4,5,6,8,0xa,0xc,0xd,0xf,0x12,0x14,0x15,0x17,0x19,0x1a,0x2b,0x31,
  0x32,0x33,0x34,0x36,0x37,0x38,0x39,0x3a,0x3b,0x3c,0x3d,0x41,0x42,0x43,
  0x44,0x45,0x47}; default -> 0xc0000030; the {0xa,0xd,0x2b,0x45} block at
  0x44b1c4 is gated by `local_14 != 0x38`).
- The trailing re-call of FUN_00459840 and the local_14==1 loop exit match
  the native (0x44b33e..0x44b375).
- The loop guard `while (status == 0)` with the local_14!=1 outer condition
  matches (0x44b0fd jz / 0x44b123 test+jnz / 0x44b375 plain return).

Model notes:
- item_cursor/fmt_cursor are the parser cursor cells (1-element lists)
  advanced by the callee through their addresses.
- The native out-cluster at [EBP-4..-0x10] {local_8, local_c, local_10,
  local_14} aliases the tail of the 4-dword item_rec at [EBP-0x18]:
  item_rec[2] @+8 == local_14 == out_cluster[3], item_rec[3] @+0xc ==
  local_10 == out_cluster[2], and [EBP-8] == local_c, [EBP-4] == local_8
  (the callee's *param_5 store target).  This is preserved EXACTLY by the
  synthetic frame layout in _next_specifier below (the cell blocks cross
  the address+mem bridge as one aliased image, then copy back).
- token_blk (native &local_1c) is the 2-dword view of item_rec[0..1].
- scratch is the 96-dword buffer at [EBP-0x78] (native dims scratch).
- spec_block (native param_3) is the 39-dword OPEN-options block; stores
  of `(int)ptr` place the Python list object itself into the slot (native
  pointer value).
- *value_ptr is modelled by the _deref helper inside the function: for
  the direct cases value_ptr is the token list (its first element is the
  value dword/byte) or a raw arena pointer loaded from the arena; for the
  keyword-matcher path it is the local_c cell.

BRIDGE NOTE (UNRESOLVED, integration seam): the polished
descriptor_item_signed_byte_step consumes native addresses in a raw
mem mapping, while this module's callers pass Python cursor cells.  Each
call is bridged through a synthetic frame in `arena_mem` (a fresh dict
when the caller does not inject one) whose layout reproduces the native
stack frame (item_rec and the out-cluster as one aliased block).  The
cursor cells must hold integer raw pointers for the bridge to
materialize them; a non-integer cell content raises TypeError, the Python
analogue of the native fault when the descriptor arena is unpopulated
(same pointer-identity gap family documented in heap_block_allocate).
When an arena is injected it must also contain the descriptor data the
cursors point at; token pointers produced by the bridge are then valid
arena addresses, and the REPNE SCASB strlen below reads token bytes
through the arena (native-faithful) instead of sequence indexing.
On copy-back, object-valued token slots are preserved (the arena dword
cannot recreate a native pointer's Python representation).


Moved from the flat ``port_sync/FUN_0044b0f0.py`` to
``pansym/runtime/forrtl/open_specifier_dispatch.py`` (deep-refactor step 11,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_0044b0f0.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations

from pansym.runtime.forrtl.descriptor_item_signed_byte_step import descriptor_item_signed_byte_step  # native 0x459840
from pansym.runtime.forrtl.units import open_keyword_matcher  # native 0x44ae80

# Synthetic bridge frame layout (native stack offsets relative to item_rec
# at [EBP-0x18]): the out-cluster aliases item_rec's tail, so one block
# serves both views, exactly as in the native frame.
_REC_BASE = 0x1E000000        # item_rec[0..3] + local_c + local_8
_DIM_BASE = 0x1E000080        # 96-dword scratch (native [EBP-0x78])
# cursor cells live ABOVE the 96-dword scratch span (0x1E000080..0x1E000200):
# the pre-call zero fill must not clobber them.
_P1_CELL = 0x1E000600         # item cursor cell (native &param_1)
_P2_CELL = 0x1E000604         # format cursor cell (native &param_2)


def _r32(mem: dict, addr: int) -> int:
    return (mem.get(addr, 0) | (mem.get(addr + 1, 0) << 8)
            | (mem.get(addr + 2, 0) << 16)
            | (mem.get(addr + 3, 0) << 24)) & 0xFFFFFFFF


def _w32(mem: dict, addr: int, val: int) -> None:
    val &= 0xFFFFFFFF
    mem[addr] = val & 0xFF
    mem[addr + 1] = (val >> 8) & 0xFF
    mem[addr + 2] = (val >> 16) & 0xFF
    mem[addr + 3] = (val >> 24) & 0xFF


def _r8(arena: dict, addr: int) -> int:
    return arena.get(addr, 0) & 0xFF


def open_specifier_dispatch(item_cursor_cell: list, fmt_cursor_cell: list,
                            spec_block: list, arena_mem: dict | None = None) -> int:
    """Mirror of 0x44b0f0..0x44b37b (see header for the verified details).

    item_cursor_cell / fmt_cursor_cell: 1-element parser cursor cells;
    spec_block: the 39-dword OPEN-options block (list) filled per
    specifier.  arena_mem: optional shared raw-memory arena for the
    descriptor bridge (fresh dict when omitted; see BRIDGE NOTE above).
    Returns 0 or a status dword (0xc0000030 on an out-of-range keyword
    code).
    """
    arena: dict = arena_mem if arena_mem is not None else {}
    scratch = [0] * 96                   # scratch buffer at [EBP-0x78]
    token_blk = [None, None]             # 2-dword out block at [EBP-0x18]
    out_cluster = [0, 0, 0, 0]           # {local_8, local_c, local_10, local_14}

    def _deref(value_ptr):
        """Native *value_ptr dword load.

        value_ptr is a Python list in the object model (its first element
        is the value dword) or a raw arena pointer (int) after the bridge;
        the latter is loaded from the arena, which is the faithful byte
        image of the native dereference.
        """
        if isinstance(value_ptr, int):
            return _r32(arena, value_ptr)
        return value_ptr[0]

    def _next_specifier() -> int:
        """Bridge one native FUN_00459840 call through the synthetic frame.

        Lays out {item_rec/out_cluster, scratch, cursor cells} in the
        arena image, invokes the address-model callee, then copies the
        cells back into the Python lists (cursor advance + record fields).
        """
        # cursor cells hold raw pointers; non-int content raises TypeError
        # (native-fault analogue) when materialized.
        _w32(arena, _P1_CELL, item_cursor_cell[0])
        _w32(arena, _P2_CELL, fmt_cursor_cell[0])
        _w32(arena, _REC_BASE + 0x00, token_blk[0] if isinstance(token_blk[0], int) else 0)
        _w32(arena, _REC_BASE + 0x04, token_blk[1] if isinstance(token_blk[1], int) else 0)
        _w32(arena, _REC_BASE + 0x08, out_cluster[3])   # item_rec[2] == local_14
        _w32(arena, _REC_BASE + 0x0c, out_cluster[2])   # item_rec[3] == local_10
        _w32(arena, _REC_BASE + 0x10, out_cluster[1])   # local_c
        _w32(arena, _REC_BASE + 0x14, out_cluster[0])   # local_8 (callee *param_5)
        for i in range(96):
            _w32(arena, _DIM_BASE + 4 * i, scratch[i] if isinstance(scratch[i], int) else 0)
        status = descriptor_item_signed_byte_step(
            _P1_CELL, _P2_CELL, _REC_BASE, _DIM_BASE, _REC_BASE + 0x14, arena)
        item_cursor_cell[0] = _r32(arena, _P1_CELL)
        fmt_cursor_cell[0] = _r32(arena, _P2_CELL)
        # Object-valued token slots represent native pointers; the arena
        # dword cannot recreate them, so a non-None object is preserved on
        # copy-back (same pointer-identity policy as the spec_block bridges
        # in FUN_0044a820).  None (empty slot) and int slots take the
        # arena value, so a callee-written pointer is honoured.
        for idx, off in ((0, 0x00), (1, 0x04)):
            old = token_blk[idx]
            new = _r32(arena, _REC_BASE + off)
            if old is None or isinstance(old, int):
                token_blk[idx] = new
        out_cluster[3] = _r32(arena, _REC_BASE + 0x08)
        out_cluster[2] = _r32(arena, _REC_BASE + 0x0c)
        out_cluster[1] = _r32(arena, _REC_BASE + 0x10)
        out_cluster[0] = _r32(arena, _REC_BASE + 0x14)
        for i in range(96):
            scratch[i] = _r32(arena, _DIM_BASE + 4 * i)
        return status

    status = _next_specifier()
    if out_cluster[3] != 1:              # local_14 != 1
        while status == 0:
            keyword_code = out_cluster[0]
            if keyword_code < 2 or 0x47 < keyword_code:
                return -0x3fffffd0       # LAB_0044b375: mov eax,0xc0000030
            value_ptr = token_blk[0]     # default value pointer
            if out_cluster[3] == 0x38:   # local_14 == 0x38 (UNKNOWN keyword)
                if keyword_code == 0xd or keyword_code == 0x2b:
                    spec_block[0xb] = token_blk[0]
                    spec_block[0xc] = out_cluster[2]     # local_10
                elif keyword_code == 10:
                    spec_block[8] = token_blk[0]
                    spec_block[9] = out_cluster[2]
                elif keyword_code == 0x45:
                    spec_block[0x24] = token_blk[0]
                    spec_block[0x25] = out_cluster[2]
                else:
                    value_cell = [0]     # &local_c cell for open_keyword_matcher
                    status = open_keyword_matcher(token_blk[0], out_cluster[2],
                                                  keyword_code, value_cell)
                    if status != 0:
                        return status
                    value_ptr = value_cell
            # ---- switch(keyword_code) (jump-table case set verified) ----
            if keyword_code == 2:
                spec_block[0] = _deref(value_ptr)
            elif keyword_code == 4:
                spec_block[1] = _deref(value_ptr)
                spec_block[2] = out_cluster[3]           # local_14
            elif keyword_code == 5:
                spec_block[1] = value_ptr                # (int)pointer
                spec_block[2] = out_cluster[3]
            elif keyword_code == 6:
                spec_block[3] = _deref(value_ptr)
            elif keyword_code == 8:
                spec_block[6] = _deref(value_ptr)
            elif keyword_code in (10, 0xd, 0x2b, 0x45):
                if out_cluster[3] != 0x38:
                    token = token_blk[0]
                    remaining = 0xffffffff
                    token_idx = 0
                    while True:      # REPNE SCASB strlen(token)
                        if remaining == 0:
                            break
                        remaining = remaining - 1
                        if isinstance(token, int):
                            # token is a raw arena pointer: read through
                            # the arena (native-faithful byte load).
                            status = _r8(arena, token + token_idx)
                        else:
                            status = token[token_idx]
                        token_idx = token_idx + 1
                        if (status & 0xff) == 0:
                            break
                    status = (~remaining & 0xffffffff) - 1  # uint NOT; DEC (native)
                    if keyword_code == 10:
                        spec_block[8] = token_blk[0]
                        spec_block[9] = status
                    elif keyword_code == 0x45:
                        spec_block[0x24] = token_blk[0]
                        spec_block[0x25] = status
                    else:
                        spec_block[0xb] = token_blk[0]
                        spec_block[0xc] = status
            elif keyword_code == 0xc:
                spec_block[10] = _deref(value_ptr)
            elif keyword_code == 0xf:
                spec_block[0xd] = _deref(value_ptr)
            elif keyword_code == 0x12:
                spec_block[0x10] = _deref(value_ptr)
            elif keyword_code == 0x14:
                spec_block[0x11] = _deref(value_ptr)
            elif keyword_code == 0x15:
                spec_block[0x12] = _deref(value_ptr)
            elif keyword_code == 0x17:
                spec_block[0x13] = _deref(value_ptr)
            elif keyword_code == 0x19:
                spec_block[0x14] = _deref(value_ptr)
            elif keyword_code == 0x1a:
                spec_block[0x15] = _deref(value_ptr)
            elif keyword_code == 0x31:
                spec_block[0xf] = _deref(value_ptr)
            elif keyword_code == 0x32:
                spec_block[4] = _deref(value_ptr)
            elif keyword_code == 0x33:
                spec_block[5] = _deref(value_ptr)
            elif keyword_code == 0x34:
                if _deref(value_ptr) == 0:
                    spec_block[7] = 9
                else:
                    spec_block[7] = _deref(value_ptr)
            elif keyword_code == 0x36:
                spec_block[0x16] = _deref(value_ptr)
            elif keyword_code == 0x37:
                spec_block[0x17] = _deref(value_ptr)
            elif keyword_code == 0x38:
                spec_block[0x18] = _deref(value_ptr)
            elif keyword_code == 0x39:
                spec_block[0x19] = value_ptr              # (int)pointer
            elif keyword_code == 0x3a:
                spec_block[0x1a] = _deref(value_ptr)
            elif keyword_code == 0x3b:
                spec_block[0x1b] = _deref(value_ptr)
            elif keyword_code == 0x3c:
                spec_block[0x1c] = _deref(value_ptr)
            elif keyword_code == 0x3d:
                spec_block[0x1d] = _deref(value_ptr)
            elif keyword_code == 0x41:
                status = _deref(value_ptr)
                spec_block[0x1e] = 1
                spec_block[0x12] = status
            elif keyword_code == 0x42:
                spec_block[0x20] = 1
                spec_block[0x21] = _deref(value_ptr)
            elif keyword_code == 0x43:
                spec_block[0x22] = _deref(value_ptr)
            elif keyword_code == 0x44:
                spec_block[0x23] = _deref(value_ptr)
            elif keyword_code == 0x47:
                spec_block[0x26] = _deref(value_ptr)
            else:
                return -0x3fffffd0         # LAB_0044b375 (default arm)
            status = _next_specifier()
            if out_cluster[3] == 1:        # local_14 == 1 -> done
                return status
    return status


FUN_0044b0f0 = open_specifier_dispatch  # legacy native alias
