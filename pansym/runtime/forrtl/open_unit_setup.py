"""open_unit_setup (FUN_00449050) — readable translation of Pansym98.exe
code at 0x449050.

Native address range: 0x449050 .. 0x44956e (exclusive end), 1310 addresses,
61 basic blocks (Ghidra 12.2).  Callers: 0x42558c, 0x433e96, 0x42e065,
0x42f99e, 0x433c84, 0x43fd18, 0x43aa85, 0x4018c8, 0x42b357, 0x432360,
0x427070.  Callees: FUN_00458cb0 (unit_control_block_acquire), FUN_00456760
(error_report_basic), FUN_00456790 (error_semantics_dispatch), FUN_0044a400
(parse_yes_no_keyword), FUN_0045d200 (record_read_driver), FUN_004495b0
(sequential_transfer_machine), FUN_0044adf0 (pending polish), FUN_00455780
(format_statement_compiler).

OPEN-style unit control block (UCB) setup.  ucb is the UCB, modelled as a
dword list (byte offsets in the pseudo / 4 = indices; named below).  flags
(param_3) is the OPEN flag word (uint).  All dword bit-twiddles are masked
to 32 bits.

Verified against the asm listing:
- unit_control_block_acquire args pushed (right-to-left): ucb, &ucb,
  unit_ref, 7 (asm lines 13-21);  on error returns status & 0xffff when
  flags & 1.
- parse_yes_no_keyword's 4th argument is the 3-dword stack cluster
  [EBP-0xc..-0x4] = {rseq_yes, rseq_var_ptr, rseq_switch} (LEA EAX,[EBP-
  0xc] before PUSH ESI; cluster zeroed before the call);  Ghidra's arg
  order shows a 5th push ((&item_cursor, &fmt_cursor, flags32, &cluster,
  derived_flags)) -- the native callee is stdcall and has no 5th
  parameter, so the extra pushed dword never reaches it and is not
  modelled (it only affects the caller's ESP, which the model does not
  track).
- RSEQ range gate:  JL 0x5 / JLE 0x11 signed-byte compare (asm CMP AL,0x5
  JL / CMP AL,0x11 JLE) -> report iff (char)rseq_switch < 5 ||
  0x11 < (char)rseq_switch.
- Sub-dword stores through rseq_var_ptr modelled as masked dword writes
  (byte store clears bits 0-7, word store bits 0-15) -- native stores are
  byte/word granular; comment at each site.

Callee seams (kept verbatim as integration discrepancies documented by the
sibling polished callers):
- unit_control_block_acquire: on-disk module uses the bytearray+ptrs _UCB
  model; this module and the majority of callers use the dword-list model
  and the 4-arg (value, out_cell, unit_ref, code) shape (see FUN_0044c790).
- record_read_driver: on-disk signature is (param_1, mem); the majority
  caller convention here is the 1-arg shape.
- FUN_0044adf0 is pending polish; imported lazily so this module stays
  importable (see FUN_00444f80).


Moved from the flat ``port_sync/FUN_00449050.py`` to
``pansym/runtime/forrtl/open_unit_setup.py`` (deep-refactor step 13,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_00449050.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations

M32 = 0xffffffff

S_UNKNOWN_00483B54 = "UNKNOWN_00483b54"   # @ 0x483b54 (rdata, content unknown)
S_FORRTL_RSEQ_FMT_C_00483B5C = "E__forrtl_build_for_rseq_fmt_c"  # @ 0x483b5c

# UCB dword indices (native byte offset // 4).
UCB_FCB = 0x48 // 4          # 0x12: file control block pointer
UCB_RECSPEC = 0x7c // 4      # 0x1f: related-unit record specifier pointer
UCB_RECNUM = 0x90 // 4       # 0x24: record number
UCB_POS_CUR = 0x38 // 4      # 0x0e: current position
UCB_POS_BASE = 0x2c // 4     # 0x0b: base position
UCB_RSEQVAR = 0x68 // 4      # 0x1a: RSEQ user-variable pointer
UCB_RSEQVAL = 0xc4 // 4      # 0x31: RSEQ pending value
UCB_STATE1 = 0x118 // 4      # 0x46: open-state flags dword
UCB_STATE2 = 0x11c // 4      # 0x47: open-state flags dword
UCB_STATE3 = 0x120 // 4      # 0x48: open-state flags dword
UCB_RSELSW = 0x112 // 4      # 0x44: RSEQ switch byte (offset 0x112 = byte 2)

from pansym.runtime.forrtl.unit_control_block_acquire import FUN_00458cb0 as unit_control_block_acquire  # native 0x458cb0 (legacy alias: _UCB model seam, see header)
from pansym.runtime.forrtl.error_report_basic import error_report_basic  # native 0x456760
from pansym.runtime.forrtl.error_semantics_dispatch import error_semantics_dispatch  # native 0x456790
from pansym.runtime.forrtl.format_statement_compiler import format_statement_compiler  # native 0x455780
from pansym.runtime.forrtl.units import parse_yes_no_keyword  # native 0x44a400
from pansym.runtime.forrtl.record_read_driver import FUN_0045d200 as record_read_driver  # native 0x45d200 (legacy alias: mem-arg seam, see header)
from pansym.runtime.forrtl.sequential_transfer_machine import sequential_transfer_machine  # native 0x4495b0


class _CursorCell(list):
    """[buffer, index] cursor cell with write-through: index stores also
    update the owning cb dword (base+index), so the raw record machinery
    (record_read_driver's pending-record gate) observes consumption."""

    def __init__(self, ucb, off: int, chars, idx: int):
        super().__init__([chars, idx])
        self._ucb = ucb
        self._off = off

    def __setitem__(self, i, v):
        super().__setitem__(i, v)
        if i == 1:
            base = self._ucb.get32(0x28) & 0xFFFFFFFF
            self._ucb.set32(self._off, (base + int(v)) & 0xFFFFFFFF)


class _ArenaChars:
    """Live char view over the shared arena (record buffer): reads track
    the arena so buffer refills are visible (the [buffer, index] cell
    convention of the read path)."""

    def __init__(self, arena, base: int, size: int = 0x40000):
        self.arena = arena
        self.base = base & 0xFFFFFFFF
        self.size = size

    def __getitem__(self, i):
        if isinstance(i, slice):
            return [self.arena.get((self.base + k) & 0xFFFFFFFF, 0) & 0xFF
                    for k in range(*i.indices(self.size))]
        if i < 0:
            i += self.size
        return self.arena.get((self.base + i) & 0xFFFFFFFF, 0) & 0xFF

    def __len__(self):
        return self.size


def _materialize_cursor_slots(ucb) -> None:
    """Convert the raw driver's flat record-buffer cursor dwords into
    [buffer, index] cells for the read path (cb+0x2c/0x34/0x38/0x3c as
    offsets relative to the cb+0x28 buffer base; refreshed on every read
    so record-buffer refills stay visible; UNRESOLVED seam: a cursor
    below the base clamps at offset 0)."""
    base = ucb.get32(0x28) & 0xFFFFFFFF
    if not base or not hasattr(ucb, "ptrs"):
        return
    from pansym.native.arena import image_arena
    chars = _ArenaChars(image_arena(), base)
    for off in (0x2C, 0x34, 0x38, 0x3C):
        v = ucb.get32(off) & 0xFFFFFFFF
        ucb.ptrs[off] = _CursorCell(ucb, off, chars,
                                    (v - base) if v >= base else 0)


def _cursor_cell(v):
    """Normalise a caller cursor model to the [buffer, index] cell shape
    sequential_transfer_machine consumes.  _Ref/int cursors address the
    shared image arena (materialised as a char list; the native advance
    only lives in the callee's stack-slot copy, so no write-back)."""
    if isinstance(v, list):
        return v
    from pansym.native.arena import image_arena
    addr = getattr(v, "addr", None)
    if not isinstance(addr, int):
        addr = v if isinstance(v, int) else None
    if not isinstance(addr, int):
        return [v, 0]
    arena = image_arena()
    chars = []
    for i in range(0x10000):
        b = arena.get((addr + i) & 0xFFFFFFFF, 0) & 0xFF
        chars.append(b)
        if b == 0:
            break
    return [chars, 0]


def _sb(b: int) -> int:
    """signed byte value (native (char) cast)."""
    b &= 0xff
    return b - 0x100 if b >= 0x80 else b


def open_unit_setup(unit_ref, ucb, flags: int, item_cursor, fmt_cursor,
                    file_spec, extra_flags: int = 0) -> int:
    """Mirror of 0x449050..0x44956d (see header).

    unit_ref: native param_1 (unit number forwarded to
    unit_control_block_acquire).  ucb: the unit control block dword list,
    by reference (native &param_2 write-back).  item_cursor / fmt_cursor:
    by-reference cursor cells (native &param_4 / &param_5).
    file_spec: native param_6 (dstring; conditionally re-written by
    format_statement_compiler).  extra_flags: native param_7 (masked by the
    sign-extension of flags).
    """
    # Native receives &param_4 / &param_5 stack slots; _Ref markers model
    # the slot — clone per call so the shared static cursors are never
    # mutated across calls (the caller re-materialises the original).
    if hasattr(item_cursor, "addr") and isinstance(getattr(item_cursor, "addr"), int):
        item_cursor = type(item_cursor)(item_cursor.addr)
    if hasattr(fmt_cursor, "addr") and isinstance(getattr(fmt_cursor, "addr"), int):
        fmt_cursor = type(fmt_cursor)(fmt_cursor.addr)
    elif isinstance(fmt_cursor, list):
        # native &param_5 slot: the callee advances its pointer into the
        # iolist, but the caller re-initialises the slot to the iolist base
        # at each call — clone so the shared iolist is never consumed.
        fmt_cursor = list(fmt_cursor)
    _unit_no = ucb if isinstance(ucb, int) else 0   # native unit number
    rc = ucb                        # native iVar2: value passed to acquire
    ucb_cell = [ucb]
    acquire_status = unit_control_block_acquire(rc, ucb_cell, unit_ref, 7)
    ucb = ucb_cell[0]
    flags32 = flags & M32
    if acquire_status != 0:
        if (flags & 1) != 0:
            return acquire_status & 0xffff
        error_report_basic(acquire_status, 2, rc, S_UNKNOWN_00483B54)
    ucb[UCB_STATE1] = (((flags32 & 1) << 0x13) | (ucb[UCB_STATE1] & 0xfff7ffff)) & M32
    ucb[UCB_STATE1] = (((flags32 & 2) << 0x13) | (ucb[UCB_STATE1] & 0xffefffff)) & M32
    ucb[UCB_STATE2] = ((flags32 >> 9) & 0x1000 | (ucb[UCB_STATE2] & 0xffffefff)) & M32
    ucb[UCB_STATE2] = (ucb[UCB_STATE2] ^ ((ucb[UCB_STATE2] ^ (flags32 >> 8)) & 0xc000)) & M32
    ucb[UCB_STATE2] = (ucb[UCB_STATE2] ^ ((ucb[UCB_STATE2] ^ (flags32 >> 8)) & 0x10000)) & M32
    derived_flags = (M32 if (flags32 & 0x80000000) != 0 else 0) & extra_flags
    if ucb[UCB_STATE1] & 1 == 0:
        ucb[UCB_STATE1] = (((flags32 & 0x80) << 0xf) | (ucb[UCB_STATE1] & 0xffbfffff)) & M32
        ucb[UCB_STATE2] = ((flags32 >> 10) & 0x100 | (ucb[UCB_STATE2] & 0xfffffeff)) & M32
        ucb[UCB_STATE2] = ((((ucb[UCB_STATE2] ^ flags32) & 0x8000000)) ^ ucb[UCB_STATE2]) & M32
        ucb[UCB_STATE2] = ((flags32 >> 5) & 0x200000 | (ucb[UCB_STATE2] & 0xffdfffff)) & M32
        ucb[UCB_STATE2] = (((flags32 & 0x8000000) << 1) | (ucb[UCB_STATE2] & 0xefffffff)) & M32
        ucb[UCB_STATE3] = ((flags32 >> 0x13) & 0x200 | (ucb[UCB_STATE3] & 0xfffffdff)) & M32
        ucb[UCB_STATE3] = ((flags32 >> 0x11) & 0x400 | (ucb[UCB_STATE3] & 0xfffffbff)) & M32
        ucb[UCB_STATE3] = ((flags32 >> 0x12) & 0x800 | (ucb[UCB_STATE3] & 0xfffff7ff)) & M32
        ucb[UCB_STATE3] = ((flags32 >> 0x10) & 0x2000 | (ucb[UCB_STATE3] & 0xffffdfff)) & M32
        ucb[UCB_STATE3] = (((derived_flags & 1) << 0x12) | (ucb[UCB_STATE3] & 0xfffbffff)) & M32
        ucb[UCB_STATE3] = (((derived_flags & 2) << 0xe) | (ucb[UCB_STATE3] & 0xffff7fff)) & M32
        ucb[UCB_STATE3] = (((derived_flags & 0xc) << 0x13) | (ucb[UCB_STATE3] & 0xff9fffff)) & M32
        from pansym.runtime.forrtl.open_parameter_record_dispatch import FUN_0044adf0  # native 0x44adf0 (pending polish in a later batch; lazy so this module stays importable)
        rc = FUN_0044adf0(ucb, 1, 1, 1)
        if rc != 0:
            return error_semantics_dispatch(2, rc, rc, ucb)
    if ((ucb[UCB_STATE1] & 0x1000) != 0) and ((ucb[UCB_STATE2] & 0x8000000) == 0):
        return error_semantics_dispatch(1, 0xc0000103, 0xc000001f, ucb)
    if (ucb[UCB_STATE1] & 0x100) == 0:
        return error_semantics_dispatch(1, 0xc0000101, 0xc000001f, ucb)
    fcb = ucb[UCB_FCB]              # param_3 = *(int **)(ucb + 0x48)
    walk = fcb
    for rc in range(0x15):
        walk[rc] = 0
    fcb[0] = ucb                    # *fcb = ucb
    if (flags32 & 8) == 0:
        fcb[2] = file_spec
    else:
        file_cell = [file_spec]
        rc = format_statement_compiler(file_spec, file_cell)
        file_spec = file_cell[0]
        if rc != 0:
            return error_semantics_dispatch(1, rc, rc, ucb)
        fcb[2] = file_spec
        fcb[0x13] = (fcb[0x13] | 0x2000000) & M32
    if (ucb[UCB_STATE1] & 0x4000) == 0:
        fcb_state = (fcb[0x13] | 2) & M32
    else:
        fcb_state = (fcb[0x13] | 1) & M32
    fcb[0x13] = fcb_state
    ucb[UCB_STATE2] = ucb[UCB_STATE2] & 0xffffdfff
    rseq_yes = 0
    rseq_var_ptr = None
    rseq_switch = 0
    if ((ucb[UCB_STATE2] & 0x100) != 0) and ((flags32 & 0x80000) != 0):
        item_cell = [item_cursor]
        # native passes param_5 by value: the callee's desc-cursor
        # advance stays local to it, so clone the caller's iolist/
        # value-slot record to keep the write-back from consuming it.
        if isinstance(fmt_cursor, list):
            fmt_pass = list(fmt_cursor)
        elif hasattr(fmt_cursor, "lo") and hasattr(fmt_cursor, "hi"):
            fmt_pass = type(fmt_cursor)(fmt_cursor.lo, fmt_cursor.hi)
        else:
            fmt_pass = fmt_cursor
        fmt_cell = [fmt_pass]
        # 3-dword stack cluster at &rseq_yes: {rseq_yes, rseq_var_ptr,
        # rseq_switch} (native [EBP-0xc..-0x4], zeroed before the call)
        cluster = [rseq_yes, rseq_var_ptr, rseq_switch]
        rc = parse_yes_no_keyword(item_cell, fmt_cell, flags32, cluster)
        item_cursor = item_cell[0]
        # fmt_cursor: native callee advanced only its own copy -> unchanged
        rseq_yes, rseq_var_ptr, rseq_switch = cluster[0], cluster[1], cluster[2]
        if rc != 0:
            return error_semantics_dispatch(1, rc, rc, ucb)
        if (rseq_var_ptr is not None) and (_sb(rseq_switch) < 5
                                           or 0x11 < _sb(rseq_switch)):
            error_report_basic(0xc0000008, 2,
                               S_FORRTL_RSEQ_FMT_C_00483B5C, 0x1ed)
    recspec = ucb[UCB_RECSPEC]
    if recspec is None or recspec[0x1f] == 0:
        # *(char *)(*(int *)(ucb + 0x7c) + 0x1f) == '\x00' (byte read)
        # Native calls the read driver as-is: the record cursor (cb+0x2c)
        # keeps its position (the STM advanced it past the consumed
        # record); the op-5 fast path serves the remaining buffer.
        rc = record_read_driver(ucb)
        if rc != 0:
            if rc == 0xC0000018:
                # EOF on a READ with END=/IOSTAT= specifiers: the native
                # error longjmp machinery delivers -1 to the caller (the
                # title loop exits on EAX == -1; asm 0x402042 CMP EAX,-1).
                from pansym.runtime.forrtl.unit_detach_forwarder import unit_detach_forwarder
                unit_detach_forwarder(_unit_no)
                return -1
            return error_semantics_dispatch(1, rc, rc, ucb)
        ucb[UCB_RECNUM] = (ucb[UCB_RECNUM] + 1) & M32
        ucb[UCB_STATE2] = ucb[UCB_STATE2] & 0xfff7ffff
    ucb[UCB_POS_CUR] = ucb[UCB_POS_BASE]
    ucb[UCB_STATE2] = (((ucb[UCB_STATE2] & 0x80) << 2)
                       | (ucb[UCB_STATE2] & 0xfffffdff)) & M32
    if (ucb[UCB_STATE2] & 0x100) != 0:
        if (flags32 & 0x80000) == 0:
            recspec = ucb[UCB_RECSPEC]
        else:
            recspec = ucb[UCB_RECSPEC]
            if rseq_yes == 0:
                # *(undefined1 *)(recspec + 0x1f) = 1  (byte store)
                recspec[0x1f] = 1
                if rseq_var_ptr is not None:
                    sw = _sb(rseq_switch)
                    if sw in (5, 6, 0xe):
                        # *(undefined1 *)rseq_var_ptr = 0  (byte store: bits 0-7)
                        rseq_var_ptr[0] = rseq_var_ptr[0] & 0xffffff00
                    elif sw in (7, 8, 0xf):
                        # *(undefined2 *)rseq_var_ptr = 0  (word store: bits 0-15)
                        rseq_var_ptr[0] = rseq_var_ptr[0] & 0xffff0000
                    elif sw in (9, 0xa, 0xd, 0x10):
                        rseq_var_ptr[0] = 0
                    elif sw in (0xb, 0xc, 0x11):
                        rseq_var_ptr[0] = 0
                        rseq_var_ptr[1] = 0
                    else:
                        return 0xc0000030
                    ucb[UCB_RSEQVAL] = 0
                    ucb[UCB_STATE2] = (ucb[UCB_STATE2] | 0x2000) & M32
                    # *(char *)(ucb + 0x112) = (char)rseq_switch
                    # byte 0x112 = dword 0x44 byte 2 (offset 0x110 + 2)
                    ucb[UCB_RSELSW] = ((ucb[UCB_RSELSW] & 0xff00ffff)
                                       | ((rseq_switch & 0xff) << 16)) & M32
                    ucb[UCB_RSEQVAR] = rseq_var_ptr
                # goto LAB_004494ce:
                rc = sequential_transfer_machine(unit_ref,
                                                 _cursor_cell(item_cursor),
                                                 _cursor_cell(fmt_cursor))
                from pansym.runtime.forrtl.unit_detach_forwarder import unit_detach_forwarder
                unit_detach_forwarder(_unit_no)
                return rc
        if recspec != 0:
            # *(undefined1 *)(recspec + 0x1f) = 0  (byte store)
            # NOTE: kept verbatim from the raw translation (`!= 0` only);
            # if UCB[0x7c] is modelled as None this arm is taken and the
            # store raises, matching the raw model's behaviour.
            recspec[0x1f] = 0
    # LAB_004494ce:
    _materialize_cursor_slots(ucb)
    rc = sequential_transfer_machine(unit_ref,
                                     _cursor_cell(item_cursor),
                                     _cursor_cell(fmt_cursor))
    # the io statement completes: release the unit's busy flag (native
    # unit_control_block_release in the read epilogue) so the next
    # acquire (e.g. REWIND) does not hit 0xc0000028.
    from pansym.runtime.forrtl.unit_detach_forwarder import unit_detach_forwarder
    unit_detach_forwarder(_unit_no)
    return rc


FUN_00449050 = open_unit_setup  # legacy native alias
