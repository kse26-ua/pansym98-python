"""open_unit_control_dispatch (FUN_0044a820) — readable translation of
Pansym98.exe code at 0x44a820.

Native address range: 0x44a820 .. 0x44ade4 (exclusive end), 1476
addresses, 42 basic blocks (Ghidra 12.2).  Caller: 0x4018c8.  Callees:
FUN_00458cb0 (unit_control_block_acquire), FUN_00456760
(error_report_basic), FUN_00456790 (error_semantics_dispatch),
FUN_0044b0f0 (open_specifier_dispatch), FUN_0045dc00 (unit_open_driver),
FUN_00460490 (open_statement_preprocessor), FUN_0044b450
(open_specifier_validate), FUN_00459210 (unit_detach_forwarder).

OPEN-control dispatch (forrtl): status = unit_control_block_acquire(
unit_no, &cb, caller_block, 6) validates the unit; nonzero -> if
(flags & 1) return status & 0xffff else report
error_report_basic(status, 2, unit_no, 'unknown' @0x483b84).  Then a fixed
14-step sequence derives flag bits from flags/aux and patches the control
block dwords at cb+0x118/+0x11c/+0x120 (plus the +0x11c bit0 char-enable
pair at +0x110).  If control-block dword +0x118 bit24 is set the function
returns error_semantics_dispatch(1, 0xc0000015, 0xc0000015, cb).
Otherwise a 39-dword local block (zero-stacked, STOSD.REP 0x27) is filled
by open_specifier_dispatch(spec_cursor_1, spec_cursor_2, block); nonzero
-> report(1, status, status, cb).  If control-block byte +0x118 bit0 is
set: open_statement_preprocessor(block, cb); on 0,
open_specifier_validate(block, cb) and, on success, the flag bits are
re-cleared ([0x118] &= 0xfff7ffff then &= 0xfDc6ffff net, [0x11c] &=
0xfffffddf) and unit_detach_forwarder(cb[0xb8]) decides the final
report/0 return.  open_statement_preprocessor == -1 is the keep-flags
path: it stores unit_no into +0xb8 and RE-APPLIES the same flag sequence.
Otherwise (or after) unit_open_driver(block, cb) reports on failure, then
the same clear+detach tail.

VERIFIED AGAINST CAPSTONE 5.0.7: the Ghidra asm.txt block listing has
offset drift; the native CFG resolves it -- open_specifier_dispatch's
nonzero result jumps DIRECTLY to the report(1, status, status, cb) block
(0x44aae5 jne 0x44abaa) with NO -1 check, while open_statement_
preprocessor's nonzero result goes to the CMP EAX,-1 gate (0x44ab0d jne
0x44aba5) selecting the -1 restore block or the same report.  The Ghidra
pseudocode's LAB_0044abaa placement matches this exactly.  All flag-bit
derivations, the char-enable pair (flags bit 0x10000 or (char)(flags>>8)
stored at +0x110 when nonzero and not 0xff), the double-AND net mask
0xfDc6ffff at 0x44ab5c/0x44ab64, and both flag-application copies were
verified instruction-for-instruction.  The two inline flag-application
copies (initial 0x44a9e0..0x44aa88 and the -1-restore 0x44ac1e..0x44acc6)
are identical and share _apply_open_flag_bits below.

REGISTER NOTE: the acquire call forwards &param_1 (a pointer to the
param_1 stack slot) as its arg 2 -- modelled as the 1-element cb_cell
list (the callee writes the acquired cb object into it, and the native
reloads [EBP+8] after the call).

Model notes:
- cb is the shared _UCB object model (FUN_00458cb0): dword fields via
  get32/set32, byte fields via get8/set8, over a 0x128-byte bytearray.
- spec_block is the 39-dword OPEN-options block (list) shared with
  open_specifier_dispatch / open_specifier_validate / the two bridges.
- aux = -(uint)((flags & 0x80000000) != 0) & aux_flags is the native
  NEG/SBB idiom (0x44a9c9-0x44a9d2).
- S_UNKNOWN @0x483b84 verified from image bytes = b'unknown'.

BRIDGE NOTES (UNRESOLVED, integration seams):
- open_statement_preprocessor and unit_open_driver consume native
  addresses in a raw mem mapping; both calls are bridged by
  materializing the spec_block dwords and the cb bytearray into the
  shared arena (opts image at _OPTS_BASE, cb image at _CB_BASE) and
  copying back afterwards (cb bytes always; spec_block int slots).
  Pointer-valued spec_block slots (Python objects) are not materializable
  as dwords: they are stored as 0 in the image (native pointer-identity
  gap, same family as heap_block_allocate) and left untouched on
  copy-back.  The synthetic cb base is not the cb's native address.
- open_specifier_validate (FUN_0044b450) is pending polish; imported
  lazily and invoked with this module's (spec_block, cb) convention --
  the future polished module is expected to adopt the same _UCB model
  (its only caller is this function).
- Callers that pushed extra stack dwords (native cdecl ignores them) are
  absorbed by *extra_stack_args; aux_flags defaults to 0 when the caller
  pushed only 5 arguments (the native reads an indeterminate stack dword
  in that case).


Moved from the flat ``port_sync/FUN_0044a820.py`` to
``pansym/runtime/forrtl/open_unit_control_dispatch.py`` (deep-refactor step 11,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_0044a820.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations

from pansym.runtime.forrtl.unit_control_block_acquire import unit_control_block_acquire  # native 0x458cb0
from pansym.runtime.forrtl.error_report_basic import error_report_basic  # native 0x456760
from pansym.runtime.forrtl.error_semantics_dispatch import error_semantics_dispatch  # native 0x456790
from pansym.runtime.forrtl.open_specifier_dispatch import open_specifier_dispatch  # native 0x44b0f0
from pansym.runtime.forrtl.unit_open_driver import unit_open_driver  # native 0x45dc00
from pansym.runtime.forrtl.open_statement_preprocessor import open_statement_preprocessor  # native 0x460490
from pansym.runtime.forrtl.unit_detach_forwarder import unit_detach_forwarder  # native 0x459210

S_UNKNOWN = b"unknown"               # @ 0x483b84

# Synthetic bridge frame (shared arena; the specifier-dispatch frame lives
# at 0x1E000000..0x1E000188 and unit_open_driver's own locals at
# 0x1F0001xx, so these never collide with a live frame).
_OPTS_BASE = 0x1E000300              # 39-dword OPEN-options image
_CB_BASE = 0x1E000400                # 0x128-byte control-block image


class _OpenParamBlock:
    """Dword-list open-parameter block (unit_open_driver's param_1 model)."""

    def __init__(self, dwords: list):
        self.a = list(dwords)


def _u32(x: int) -> int:
    return x & 0xFFFFFFFF


def _fresh_arena() -> dict:
    """Shared image-backed arena for the specifier/unit-open bridges."""
    from pansym.native.arena import image_arena
    return image_arena()


def _cell_dword(v) -> int:
    """Current dword content of a caller cursor slot model."""
    if isinstance(v, int):
        return v & 0xFFFFFFFF
    addr = getattr(v, "addr", None)
    if isinstance(addr, int):
        return addr & 0xFFFFFFFF
    lo = getattr(v, "lo", None)
    if isinstance(lo, int):
        return lo & 0xFFFFFFFF
    return 0


def _write_back_cell(orig, cell) -> None:
    """Propagate an advanced cursor dword into the caller's slot model.

    _Ref markers are NOT advanced: native re-passes the original static
    address at each call site (lea ecx,[imm]); the advance lives only in
    the callee's stack-slot copy.
    """
    if isinstance(orig, list):
        return                        # the callee already mutated the cell
    if hasattr(orig, "lo"):
        orig.lo = cell[0] & 0xFFFFFFFF


def _r32(arena: dict, addr: int) -> int:
    return (arena.get(addr, 0) | (arena.get(addr + 1, 0) << 8)
            | (arena.get(addr + 2, 0) << 16)
            | (arena.get(addr + 3, 0) << 24)) & 0xFFFFFFFF


def _w32(arena: dict, addr: int, val: int) -> None:
    val &= 0xFFFFFFFF
    arena[addr] = val & 0xFF
    arena[addr + 1] = (val >> 8) & 0xFF
    arena[addr + 2] = (val >> 16) & 0xFF
    arena[addr + 3] = (val >> 24) & 0xFF


def _g32(cb, off: int) -> int:
    return cb.get32(off)


def _s32(cb, off: int, val: int) -> None:
    cb.set32(off, val)


def _g8(cb, off: int) -> int:
    return cb.get8(off)


def _s8(cb, off: int, val: int) -> None:
    cb.set8(off, val)


def _apply_open_flag_bits(cb, flags: int, aux: int) -> None:
    """The 14-step OPEN flag-bit patch sequence.

    The native has two identical inline copies (initial application
    0x44a9e0..0x44aa88 and the -1 keep-flags restore 0x44ac1e..0x44acc6),
    verified instruction-for-instruction identical; the store order below
    is the native order.
    """
    # 0x44a9e0: cb[0x118] bit19 <- flags bit0
    _s32(cb, 0x118, (_g32(cb, 0x118) & 0xFFF7FFFF) | ((flags & 1) << 0x13))
    # 0x44a9f0: cb[0x118] bit22 <- flags bit7
    _s32(cb, 0x118, (_g32(cb, 0x118) & 0xFFBFFFFF) | ((flags & 0x80) << 0xF))
    # 0x44aa00: cb[0x11c] bit8 <- flags bit10
    _s32(cb, 0x11C, (_g32(cb, 0x11C) & 0xFFFFFEFF) | ((flags >> 10) & 0x100))
    # 0x44aa10: cb[0x11c] bit27 <- flags bit27 (XOR-merge idiom)
    _s32(cb, 0x11C, (((_g32(cb, 0x11C) ^ flags) & 0x8000000) ^ _g32(cb, 0x11C)))
    # 0x44aa20: cb[0x11c] bit21 <- flags bit5
    _s32(cb, 0x11C, (_g32(cb, 0x11C) & 0xFFDFFFFF) | ((flags >> 5) & 0x200000))
    # 0x44aa30: cb[0x11c] bit28 <- flags bit27
    _s32(cb, 0x11C, (_g32(cb, 0x11C) & 0xEFFFFFFF) | ((flags & 0x8000000) * 2))
    # 0x44aa40: cb[0x120] bit9 <- flags bit13
    _s32(cb, 0x120, (_g32(cb, 0x120) & 0xFFFFFDFF) | ((flags >> 0x13) & 0x200))
    # 0x44aa50: cb[0x120] bit10 <- flags bit11
    _s32(cb, 0x120, (_g32(cb, 0x120) & 0xFFFFFBFF) | ((flags >> 0x11) & 0x400))
    # 0x44aa5a: cb[0x120] bit11 <- flags bit12
    _s32(cb, 0x120, (_g32(cb, 0x120) & 0xFFFFF7FF) | ((flags >> 0x12) & 0x800))
    # 0x44aa64: cb[0x120] bit13 <- flags bit16
    _s32(cb, 0x120, (_g32(cb, 0x120) & 0xFFFFDFFF) | ((flags >> 0x10) & 0x2000))
    # 0x44aa6e: cb[0x120] bit18 <- aux bit0
    _s32(cb, 0x120, (_g32(cb, 0x120) & 0xFFFBFFFF) | ((aux & 1) << 0x12))
    # 0x44aa78: cb[0x120] bit15 <- aux bit1
    _s32(cb, 0x120, (_g32(cb, 0x120) & 0xFFFF7FFF) | ((aux & 2) << 0xE))
    # 0x44aa82: cb[0x120] bits24-25 <- aux bits2-3
    _s32(cb, 0x120, (_g32(cb, 0x120) & 0xFF9FFFFF) | ((aux & 0xC) << 0x13))
    # 0x44aa8c: cb[0x11c] bit1 <- flags bit15
    _s32(cb, 0x11C, (_g32(cb, 0x11C) & 0xFFFFFFFD) | ((flags >> 0xF) & 2))


def _apply_char_enable(cb, flags: int) -> None:
    """Char-enable pair (native 0x44aa8c..0x44aab6 and the -1-restore copy):
    when flags bit 0x10000 is set, or the char (flags>>8)&0xff is nonzero
    and not 0xff, set cb+0x11c bit0 and store the char byte at cb+0x110."""
    enable_char = (flags >> 8) & 0xff
    if (flags & 0x10000) != 0 or (enable_char != 0 and enable_char != 0xff):
        _s32(cb, 0x11C, _g32(cb, 0x11C) | 1)
        _s8(cb, 0x110, enable_char)


def _clear_reopen_flags(cb) -> None:
    """Flag re-clear tail (native 0x44ab6a-0x44ab74 and 0x44ad72-0x44ad7c).

    NOTE the second store reuses the ORIGINAL +0x118 value (the net mask
    0xfDc6ffff == 0xfff7ffff & 0xfDc6ffff); both stores kept verbatim."""
    saved = _g32(cb, 0x118)
    _s32(cb, 0x118, saved & 0xFFF7FFFF)      # 0x44ab6a / 0x44ad72 store
    _s32(cb, 0x118, saved & 0xFDC6FFFF)      # 0x44ab6c / 0x44ad74 net store
    _s32(cb, 0x11C, _g32(cb, 0x11C) & 0xFFFFFDDF)


def _materialize_cb(arena: dict, cb) -> None:
    buf = getattr(cb, "buf", None)
    if isinstance(buf, (bytearray, bytes)):
        for i, b in enumerate(bytes(buf)):
            arena[_CB_BASE + i] = b


def _copy_back_cb(arena: dict, cb) -> None:
    buf = getattr(cb, "buf", None)
    if isinstance(buf, bytearray) and len(buf) >= 0x128:
        for i in range(0x128):
            buf[i] = arena.get(_CB_BASE + i, 0)


def _bridge_preprocessor(spec_block: list, cb, arena: dict) -> int:
    """open_statement_preprocessor(opts_addr, cb_addr, mem) bridge."""
    for i, v in enumerate(spec_block):
        _w32(arena, _OPTS_BASE + 4 * i,
             v if isinstance(v, int) else 0)   # pointer slots: see BRIDGE NOTE
    _materialize_cb(arena, cb)
    status = open_statement_preprocessor(_OPTS_BASE, _CB_BASE, arena)
    for i, v in enumerate(spec_block):
        if isinstance(v, int):
            spec_block[i] = _r32(arena, _OPTS_BASE + 4 * i)
    _copy_back_cb(arena, cb)
    return status


def _bridge_open_driver(spec_block: list, cb, arena: dict) -> int:
    """unit_open_driver(block, cb_addr, mem) bridge."""
    block = _OpenParamBlock(
        [v if isinstance(v, int) else 0 for v in spec_block])
    _materialize_cb(arena, cb)
    status = unit_open_driver(block, _CB_BASE, arena)
    _copy_back_cb(arena, cb)
    if status == 0:
        # Materialise the record-buffer pointer slots for the ("PTR", ...)
        # cursor model (same convention as FUN_0044adf0): the raw driver
        # staged flat arena addresses into cb+0x28/+0x30.
        from pansym.runtime.forrtl.open_parameter_record_dispatch import _ArenaView
        buf = getattr(cb, "buf", None)
        if isinstance(buf, (bytearray, bytes)) and hasattr(cb, "ptrs"):
            for off in (0x28, 0x30):
                base = int.from_bytes(buf[off:off + 4], "little")
                if base:
                    cb.ptrs[off] = ("PTR", _ArenaView(arena, base), 0)
            cb.ptrs["__arena__"] = arena
    return status


def open_unit_control_dispatch(caller_block, unit_no: int, flags: int,
                               spec_cursor_1, spec_cursor_2,
                               aux_flags=0, *extra_stack_args,
                               arena_mem: dict | None = None) -> int:
    """Mirror of 0x44a820..0x44ade3 (see header for the verified details).

    caller_block: opaque caller cell block forwarded to the acquire call;
    unit_no: unit number; flags: OPEN-flags dword; spec_cursor_1 /
    spec_cursor_2: parser cursor cells for the specifier loop; aux_flags:
    second flags dword (NEG/SBB idiom source).  arena_mem: optional shared
    raw-memory arena for the bridges (fresh dict when omitted).  Returns 0
    or a status/report code.
    """
    arena: dict = arena_mem if arena_mem is not None else _fresh_arena()
    flags = _u32(flags)
    cb_cell = [caller_block]             # native &param_1 (stack slot)
    status = unit_control_block_acquire(unit_no, cb_cell, caller_block, 6)
    cb = cb_cell[0]                      # native reloads [EBP+8] after the call
    if status != 0:
        if (flags & 1) != 0:
            return status & 0xffff
        error_report_basic(status, 2, unit_no, S_UNKNOWN)
    # aux = -(uint)((flags & 0x80000000) != 0) & aux_flags (NEG/SBB idiom)
    aux = (-1 if (flags & 0x80000000) != 0 else 0) & _u32(
        aux_flags if isinstance(aux_flags, int) else 0)
    _apply_open_flag_bits(cb, flags, aux)
    _apply_char_enable(cb, flags)
    if (_g32(cb, 0x118) & 0x1000000) != 0:
        return error_semantics_dispatch(1, 0xC0000015, 0xC0000015, cb)
    spec_block = [0] * 39                # STOSD.REP 0x27 zero fill (0x44aacd)
    # The specifier loop consumes &cursor stack slots: wrap non-list cursor
    # models (_Ref address markers, _Q 8-byte slots, raw ints) in 1-element
    # cells and propagate the advanced dword back afterwards.
    cell1 = spec_cursor_1 if isinstance(spec_cursor_1, list) else [_cell_dword(spec_cursor_1)]
    cell2 = spec_cursor_2 if isinstance(spec_cursor_2, list) else [_cell_dword(spec_cursor_2)]
    status = open_specifier_dispatch(cell1, cell2, spec_block, arena)
    _write_back_cell(spec_cursor_1, cell1)
    _write_back_cell(spec_cursor_2, cell2)
    if status != 0:
        # LAB_0044abaa report block (no -1 gate on this path; asm-verified)
        return error_semantics_dispatch(1, status, status, cb)
    if (_g8(cb, 0x118) & 1) != 0:
        status = _bridge_preprocessor(spec_block, cb, arena)
        if status == 0:
            from pansym.runtime.forrtl.open_specifier_validate import FUN_0044b450  # native 0x44b450 (pending polish; lazy so this module stays importable)
            status = FUN_0044b450(spec_block, cb)
            if status != 0:
                return error_semantics_dispatch(2, status, status, cb)
            _clear_reopen_flags(cb)
            detach_status = unit_detach_forwarder(_g32(cb, 0xB8))
            if detach_status == 0:
                return 0
            return error_semantics_dispatch(0, detach_status, detach_status, cb)
        if status != -1:
            # LAB_0044abaa report block via the CMP EAX,-1 gate
            return error_semantics_dispatch(1, status, status, cb)
        # -1: keep flags, store unit_no into +0xb8, re-apply flag sequence
        _s32(cb, 0xB8, unit_no)
        _apply_open_flag_bits(cb, flags, aux)
        _apply_char_enable(cb, flags)
    status = _bridge_open_driver(spec_block, cb, arena)
    if status != 0:
        return error_semantics_dispatch(2, status, status, cb)
    _clear_reopen_flags(cb)
    detach_status = unit_detach_forwarder(_g32(cb, 0xB8))
    if detach_status == 0:
        return 0
    return error_semantics_dispatch(0, detach_status, detach_status, cb)


FUN_0044a820 = open_unit_control_dispatch  # legacy native alias
