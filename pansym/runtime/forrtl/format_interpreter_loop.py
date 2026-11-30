"""format_interpreter_loop (FUN_0045af20) — FORRTL format-interpreter
control loop (for_intrp_fmt.c): classifies each compiled-format opcode,
loads scale/edit-descriptor fields, resolves scale factors and executes
the interpreter opcodes 0x01..0x33.

Native address range: 0x45af20 .. 0x45b5ba (exclusive end), 1690 addresses,
127 basic blocks (Ghidra 12.2).
Native signature:  undefined4 FUN_0045af20(int param_1)   [cdecl]
Frame:             PUSH EBP; MOV EBP,ESP; SUB ESP,0xc; PUSH EBX/ESI/EDI;
                   locals: [EBP-4]=exit_loop (loop-exit flag),
                   [EBP-8]=class_entry (pointer into the 3-byte-per-opcode
                   class table at 0x47b3bc), [EBP-0xc]=scale_latch (scale-flag
                   latch); the incoming param_1 slot [EBP+8] is reused as
                   the per-opcode step-length variable
Globals touched:   3-byte opcode class table at 0x47b3bc (entry i at
                   0x47b3bc+i*3: byte0 = class 1..10 for the first
                   switch, byte1 = MOVSX step length, byte2 = opcode byte
                   stored to [fmt_state+0x48] and used for the second
                   switch), string literal at 0x489b24
                   ("E:\\forrtl\\build\\for_intrp_fmt.c"), switch jump
                   tables at 0x45b5bc (first switch, index = class-1,
                   range 0..9), 0x45b5e4 (scale-rescan of the second
                   switch, index 0x45b5ec, range 0x13..0x33), 0x45b610
                   (second switch, index 0x45b658, range 0x01..0x33)
Calls:             FUN_0045b690 (0x45b690, scale factor resolver),
                   error_report_basic (0x456760, error shim),
                   error_semantics_dispatch (0x456790, error propagation),
                   FUN_0045b710 (0x45b710, record-growth helper)
Callers:           0x446c90, 0x4495b0, 0x4455e0

Translation notes (facts preserved from the literal translation):
- param_1 is the native address of the unit control block; fmt_state =
  *(int*)(param_1 + 0x48) is the format state block; cursor is the
  format-cursor (a native address into the compiled-format opcode stream,
  dwords + trailing byte operands).  Every memory access goes through the
  caller-provided raw-memory mapping `mem` (address -> byte), same
  convention as descriptor_item_parse / output_edit_dispatch
  (FUN_00459540 / FUN_00459a20).
- Each iteration classifies the opcode dword's low byte (MOVSX) through
  the 0x47b3bc table, stores the table's byte2 at [fmt_state+0x48], seeds
  the step variable from byte1 (MOVSX) and runs the class switch (1..10,
  default reports error_report_basic(0xc0000008, 2, str@0x489b24, 0x50b)).
  Classes 1..5 also zero the scale fields [fmt_state+0xc/0x38/0x40/0x42];
  when the opcode dword has bits 0xf00 set, scale_latch latches and bit
  0x10000000 of [fmt_state+0x4c] is set (returning 0 early if 0x20000000
  was already set, unless the opcode byte is in the 0x13..0x33 rescan
  set), then the scale fields are loaded from the opcode operand bytes and
  up to four scale factors resolved through FUN_0045b690(*(void**)(unit_cb
  + 0x58), (short)word, (char)byte, (char)byte) with range checks:
  field 1 range [0,0x7fff] for opcodes 0x0b/0x0d/0x0e else [1,0x7fffffff];
  field 2 stores (char) into [fmt_state+0x44] for opcode 0x0a with range
  [-0x80,0x7f], else [0,0x7fff]; fields 3/4 stored as words with ranges
  [0,0x7fff] and [0,0xff].  A failed range check returns 0xc0000044 unless
  [fmt_state+0x4c] bit 0x40000000 is set.  All compare widths verified
  against the asm (16-bit TEST AX for fields 3/4, 8-bit CMP AL for the
  0x0a char case).
- The second switch on the stored opcode byte (range 0x01..0x33, default
  0xc000003e) implements the interpreter opcodes; 0x0f-0x12 jump to the
  shared caseD_f (verified at 0x45b23b: MOV [EBP-4],1 only — the OR
  0x200000 at 0x45b234 belongs to the 0x13..0x33 group), the 0x13..0x33
  group ORs 0x200000 into [fmt_state+0x4c] first; both set exit_loop and
  fall into the loop tail which advances the cursor by the step and exits
  the loop when exit_loop is set.  Verified against the PE image.
- Cursor arithmetic in case 0x03/0x04 uses native 16-bit ops on DI; the
  stored words are the low 16 bits of (param_1 + sVar7), exact under
  modular arithmetic; case 0x04 rebuilds the cursor as
  (uint)*(ushort*)(fmt_state+0x26+cVar14*2) + *(int*)(fmt_state+4).
- Record-position opcodes 0x0b/0x0e and 0x0c/0x0d update [iVar6+0x2c] /
  [iVar6+0xc0] with unsigned carry compares (JC/JNC), the 0x200 flag of
  [iVar6+0x11c] selecting the split-record path (LAB_0045b4a9 clamp);
  opcode 0x0b/0x0e may call FUN_0045b710(iVar6, max(iVar10,0x200)) and
  return error_semantics_dispatch(1,0xc0000042,0xc0000042,iVar6) on
  failure.
- Epilogues verified against the PE image: 0x45b56f -> 0xc0000044,
  0x45b597 -> 0xc000003e, 0x45b5b1 -> 0, and 0x45b5a3 (if !scale_latch
  clear bit 0x20000000 of [fmt_state+0x4c]) -> 0.


Moved from the flat ``port_sync/FUN_0045af20.py`` to
``pansym/runtime/forrtl/format_interpreter_loop.py`` (deep-refactor step 14,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_0045af20.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations

from pansym.runtime.forrtl.error_report_basic import error_report_basic  # native 0x456760 (error shim)


def _i32(x: int) -> int:
    """Wrap to signed 32-bit, modelling x86 32-bit register arithmetic."""
    x &= 0xFFFFFFFF
    return x - 0x100000000 if x & 0x80000000 else x


def _i16(x: int) -> int:
    """Wrap to signed 16-bit, modelling x86 16-bit register arithmetic."""
    x &= 0xFFFF
    return x - 0x10000 if x & 0x8000 else x


def _r32(mem, addr: int) -> int:
    """Dword load (little-endian)."""
    return (mem[addr] | (mem[addr + 1] << 8) | (mem[addr + 2] << 16)
            | (mem[addr + 3] << 24)) & 0xFFFFFFFF


def _r16(mem, addr: int) -> int:
    """Word load (zero-extended), native MOV r16,[mem]."""
    return (mem[addr] | (mem[addr + 1] << 8)) & 0xFFFF


def _w32(mem, addr: int, val: int) -> None:
    """Dword store (little-endian)."""
    val &= 0xFFFFFFFF
    mem[addr] = val & 0xFF
    mem[addr + 1] = (val >> 8) & 0xFF
    mem[addr + 2] = (val >> 16) & 0xFF
    mem[addr + 3] = (val >> 24) & 0xFF


def _w16(mem, addr: int, val: int) -> None:
    """Word store (little-endian)."""
    val &= 0xFFFF
    mem[addr] = val & 0xFF
    mem[addr + 1] = (val >> 8) & 0xFF


class _Ref:
    """Opaque native address marker (string literal in .rdata)."""

    __slots__ = ("addr", "note")

    def __init__(self, addr: int, note: str = ""):
        self.addr = addr
        self.note = note

    def __repr__(self):
        return f"_Ref(0x{self.addr:08x})"


# String literal (read verbatim from the PE image).
S_FORRTL_INTRP_FMT_00489B24 = _Ref(0x489B24,
                                   "E:\\forrtl\\build\\for_intrp_fmt.c")

# Opcode class table base: 3 bytes per opcode
# (0x47b3bc + i*3: class byte, step byte, opcode byte).
_TAB_0047B3BC = 0x47B3BC


def format_interpreter_loop(param_1, mem=None) -> int:
    """Mirror of 0x45af20..0x45b5b9 (see docstring).

    param_1: native address of the unit control block (int), or a _UCB
             object from unit_control_block_acquire — in the latter case
             it is materialised into its attached arena (cb_raw_view
             bridge) since this body speaks the raw-mem model.
    mem: raw memory mapping (address -> byte).  Returns 0 or an error
         status.
    """
    _close = None
    if not isinstance(param_1, int):
        from pansym.runtime.forrtl.unit_control_block_acquire import cb_raw_view
        param_1, mem, _close = cb_raw_view(param_1)
    try:
        return _format_interpreter_loop(param_1, mem)
    finally:
        if _close is not None:
            _close()


def _format_interpreter_loop(param_1: int, mem) -> int:
    from pansym.runtime.forrtl.error_semantics_dispatch import FUN_00456790  # native 0x456790 (error prop.)
    from pansym.runtime.forrtl.resolve_scale_factor import FUN_0045b690  # native 0x45b690
    from pansym.runtime.forrtl.write import FUN_0045b710  # native 0x45b710

    unit_cb = param_1                       # native EBX
    fmt_state = _r32(mem, param_1 + 0x48)   # native ESI
    exit_loop = False                       # [EBP-4]
    cursor = _r32(mem, fmt_state + 8)       # native EDI

    while True:
        b0 = mem[cursor] & 0xFF
        from pansym import trace as _trace
        if _trace.enabled('PANSYM_FMT_TRACE2'):
            with open('fmt2_trace.log', 'a') as _f:
                _f.write(('IN  cur=0x%x c0c=%d c4c=0x%x lvl=0x%x t14=%d t16=%d t18=%d t26=%d t28=%d t2a=%d t2c=%d o45=0x%x o46=0x%x' + chr(10)) % (
                    cursor & 0xFFFFFFFF, _r32(mem, fmt_state+0x0c), _r32(mem, fmt_state+0x4c),
                    mem[fmt_state+0x45] & 0xFF,
                    _r16(mem, fmt_state+0x14), _r16(mem, fmt_state+0x16), _r16(mem, fmt_state+0x18),
                    _r16(mem, fmt_state+0x26), _r16(mem, fmt_state+0x28), _r16(mem, fmt_state+0x2a), _r16(mem, fmt_state+0x2c),
                    mem[fmt_state+0x45] & 0xFF, _r16(mem, fmt_state+0x46)))

        op_index = b0 - 0x100 if b0 & 0x80 else b0   # (int)(char)*cursor
        class_entry = _TAB_0047B3BC + op_index * 3   # &PTR_DAT_0047b3be + i*3
        scale_latch = False                          # [EBP-0xc]
        from pansym import trace as _trace
        if _trace.enabled('PANSYM_FMT_TRACE'):
            _oi = mem[cursor] & 0xFF
            if _oi & 0x80: _oi -= 0x100
            _ce = _TAB_0047B3BC + _oi * 3
            _st = mem[_ce + 1] & 0xFF
            if _st & 0x80: _st -= 0x100
            with open('fmt_trace.log', 'a') as _f:
                _f.write(('op cur=0x%x op=0x%x cls=%d step=%d' + chr(10)) % (cursor & 0xFFFFFFFF, mem[cursor] & 0xFF, mem[_ce] & 0xFF, _st))
        mem[fmt_state + 0x48] = mem[class_entry + 2] & 0xFF  # *(fmt_state+0x48)
        b = mem[_TAB_0047B3BC + 1 + op_index * 3]    # (&DAT_0047b3bd)[i*3]
        param_1 = b - 0x100 if b & 0x80 else b       # MOVSX step -> [EBP+8]
        cls = mem[_TAB_0047B3BC + op_index * 3] & 0xFF   # class byte
        # ---- first switch on the class byte (native DEC EAX; CMP 9; JA
        #      jumps around the table; default -> report) ----
        if cls in (1, 2, 3, 4, 5):
            _w32(mem, fmt_state + 0x0C, 0)
            _w32(mem, fmt_state + 0x38, 0)
            _w16(mem, fmt_state + 0x40, 0)
            _w16(mem, fmt_state + 0x42, 0)
            if (_r32(mem, cursor) & 0xF00) != 0:      # native TEST AH,0xf
                state_flags = _r32(mem, fmt_state + 0x4C)
                scale_latch = True
                if (state_flags & 0x10000000) == 0:
                    _w32(mem, fmt_state + 0x4C, state_flags | 0x10000000)
                    if (state_flags & 0x20000000) != 0:
                        return 0                      # native JNZ 0x45b5b1
                elif (state_flags & 0x20000000) != 0:
                    # rescan of the second-switch opcode set 0x13..0x33:
                    # table hit -> switchD_0045afcc_caseD_13 -> return 0
                    op = mem[class_entry + 2] & 0xFF
                    if 0x13 <= op <= 0x33:
                        # native table 0x45b5e4 dispatch; every listed
                        # entry lands on the shared return-0 epilogue
                        if op in (0x13, 0x14, 0x15, 0x16, 0x17, 0x18,
                                  0x19, 0x1A, 0x1B, 0x1D, 0x1E, 0x1F,
                                  0x20, 0x21, 0x22, 0x23, 0x24, 0x25,
                                  0x26, 0x27, 0x28, 0x29, 0x2A, 0x2B,
                                  0x2C, 0x2D, 0x2E, 0x2F, 0x30, 0x31,
                                  0x32, 0x33):
                            return 0
            _w32(mem, fmt_state + 0x0C, _r32(mem, cursor + 4))   # cursor[1]
            _w32(mem, fmt_state + 0x38, _r32(mem, cursor + 8))   # cursor[2]
            _w16(mem, fmt_state + 0x40, mem[cursor + 3] & 0xFF)
            _w16(mem, fmt_state + 0x42, mem[cursor + 2] & 0xFF)
            if scale_latch:
                param_1 = 0x1C
                if (_r32(mem, cursor) & 0x100) != 0:  # native TEST AH,1
                    scale_result = FUN_0045b690(
                        _r32(mem, unit_cb + 0x58),
                        _i16(_r16(mem, cursor + 0x0C)),
                        mem[cursor + 0x0E] & 0xFF,
                        mem[cursor + 0x0F] & 0xFF, mem)
                    _w32(mem, fmt_state + 0x0C, scale_result)
                    op_byte = mem[class_entry + 2] & 0xFF
                    if op_byte in (0x0B, 0x0D, 0x0E):
                        if scale_result < 0 or 0x7FFF < scale_result:
                            state_flags = _r32(mem, fmt_state + 0x4C)
                            if (state_flags & 0x40000000) == 0:
                                return 0xC0000044
                    elif scale_result < 1 or 0x7FFFFFFF < scale_result:
                        state_flags = _r32(mem, fmt_state + 0x4C)
                        if (state_flags & 0x40000000) == 0:
                            return 0xC0000044
                if (_r32(mem, cursor) & 0x200) != 0:  # native TEST AH,2
                    scale_result = FUN_0045b690(
                        _r32(mem, unit_cb + 0x58),
                        _i16(_r16(mem, cursor + 0x10)),
                        mem[cursor + 0x12] & 0xFF,
                        mem[cursor + 0x13] & 0xFF, mem)
                    _w32(mem, fmt_state + 0x38, scale_result)
                    if (mem[class_entry + 2] & 0xFF) == 0x0A:
                        cVar14 = _i32(scale_result & 0xFF) - 0x100 \
                            if scale_result & 0x80 else scale_result & 0xFF
                        mem[fmt_state + 0x44] = cVar14 & 0xFF
                        if cVar14 < -0x80 or 0x7F < cVar14:
                            state_flags = _r32(mem, fmt_state + 0x4C)
                            if (state_flags & 0x40000000) == 0:
                                return 0xC0000044
                    elif scale_result < 0 or 0x7FFF < scale_result:
                        state_flags = _r32(mem, fmt_state + 0x4C)
                        if (state_flags & 0x40000000) == 0:
                            return 0xC0000044
                if (_r32(mem, cursor) & 0x400) != 0:  # native TEST AH,4
                    sVar7 = _i16(FUN_0045b690(
                        _r32(mem, unit_cb + 0x58),
                        _i16(_r16(mem, cursor + 0x14)),
                        mem[cursor + 0x16] & 0xFF,
                        mem[cursor + 0x17] & 0xFF, mem))
                    _w16(mem, fmt_state + 0x40, sVar7 & 0xFFFF)
                    if ((sVar7 < 0 or 0x7FFF < sVar7)
                            and (_r32(mem, fmt_state + 0x4C) & 0x40000000) == 0):
                        return 0xC0000044
                if (_r32(mem, cursor) & 0x800) != 0:  # native TEST AH,8
                    sVar7 = _i16(FUN_0045b690(
                        _r32(mem, unit_cb + 0x58),
                        _i16(_r16(mem, cursor + 0x18)),
                        mem[cursor + 0x1A] & 0xFF,
                        mem[cursor + 0x1B] & 0xFF, mem))
                    _w16(mem, fmt_state + 0x42, sVar7 & 0xFFFF)
                    if ((sVar7 < 0 or 0xFF < sVar7)
                            and (_r32(mem, fmt_state + 0x4C) & 0x40000000) == 0):
                        return 0xC0000044
        elif cls == 6:
            _w32(mem, fmt_state + 0x0C, 0)
            _w32(mem, fmt_state + 0x38, 0)
            _w16(mem, fmt_state + 0x40, 0)
            _w16(mem, fmt_state + 0x42, 0)
        elif cls == 7:
            uVar2 = _r16(mem, cursor + 2)
            _w32(mem, fmt_state + 0x38, 0)
            _w32(mem, fmt_state + 0x0C, uVar2)
            _w16(mem, fmt_state + 0x40, 0)
            _w16(mem, fmt_state + 0x42, 0)
        elif cls == 8:
            uVar2 = _r16(mem, cursor + 2)
            _w32(mem, fmt_state + 0x0C, 0)
            _w32(mem, fmt_state + 0x38, uVar2)
            _w16(mem, fmt_state + 0x40, 0)
            _w16(mem, fmt_state + 0x42, 0)
        elif cls == 9:
            _w32(mem, fmt_state + 0x0C, mem[cursor + 1] & 0xFF)
            _w32(mem, fmt_state + 0x38, _r16(mem, cursor + 2))
            _w16(mem, fmt_state + 0x40, 0)
            _w16(mem, fmt_state + 0x42, 0)
        elif cls == 10:
            _w32(mem, fmt_state + 0x0C, mem[cursor + 1] & 0xFF)
            _w32(mem, fmt_state + 0x38, mem[cursor + 2] & 0xFF)
            _w16(mem, fmt_state + 0x40, mem[cursor + 3] & 0xFF)  # native MOVZX
            _w16(mem, fmt_state + 0x42, 0)
        else:
            error_report_basic(0xC0000008, 2, S_FORRTL_INTRP_FMT_00489B24,
                               0x50B)

        # ---- second switch on the stored opcode byte (*class_entry) ----
        op = mem[class_entry + 2] & 0xFF
        if op == 0x01:
            state_flags = _r32(mem, fmt_state + 0x4C) & 0xFFDFFFFF
            _w16(mem, fmt_state + 0x46, 0)
            _w32(mem, fmt_state + 0x4C, state_flags)
            _w32(mem, fmt_state + 4, cursor)
            nxt = _r32(mem, _r32(mem, fmt_state + 8) + param_1) & 0xFF
            if (mem[_TAB_0047B3BC + 2 + nxt * 3] & 0xFF) == 2:
                _w32(mem, fmt_state + 0x4C, state_flags | 0x80000000)
        elif op == 0x02:
            mem[fmt_state + 0x45] = 0
            param_1 = 0
            _w32(mem, fmt_state + 8,
                 _i16(_r16(mem, fmt_state + 0x46)) + _r32(mem, fmt_state + 4))
            exit_loop = True                      # switchD_0045b22d_caseD_f
        elif op == 0x03:
            sVar7 = _i16((cursor & 0xFFFF) - _r16(mem, fmt_state + 4))
            b = mem[fmt_state + 0x45] & 0xFF
            cVar14 = b + 1
            mem[fmt_state + 0x45] = cVar14 & 0xFF
            if cVar14 == 1:
                _w16(mem, fmt_state + 0x46, sVar7 & 0xFFFF)
            _w16(mem, fmt_state + 0x26 + cVar14 * 2,
                 (param_1 + sVar7) & 0xFFFF)     # (short)param_1 + sVar7
            c = mem[fmt_state + 0x45] & 0xFF
            if c & 0x80:
                c -= 0x100
            _w16(mem, fmt_state + 0x14 + c * 2, _r16(mem, fmt_state + 0x0C))
        elif op == 0x04:
            b = mem[fmt_state + 0x45] & 0xFF
            if b & 0x80:
                b -= 0x100
            cVar14 = b
            sVar7 = _i16(_r16(mem, fmt_state + 0x14 + cVar14 * 2))
            if sVar7 == 1:
                mem[fmt_state + 0x45] = (cVar14 - 1) & 0xFF
            else:
                param_1 = 0
                _w16(mem, fmt_state + 0x14 + cVar14 * 2, (sVar7 - 1) & 0xFFFF)
                _w32(mem, fmt_state + 8,
                     _r16(mem, fmt_state + 0x26 + cVar14 * 2)
                     + _r32(mem, fmt_state + 4))
        elif op == 0x05:
            _w32(mem, fmt_state + 0x4C,
                 (_r32(mem, fmt_state + 0x4C) & 0xFFFFFFFD) | 1)
        elif op == 0x06:
            _w32(mem, fmt_state + 0x4C,
                 (_r32(mem, fmt_state + 0x4C) & 0xFFFFFFFE) | 2)
        elif op == 0x07:
            _w32(mem, fmt_state + 0x4C,
                 (_r32(mem, fmt_state + 0x4C) & 0xFFFFFFE7) | 4)
        elif op == 0x08:
            _w32(mem, fmt_state + 0x4C,
                 (_r32(mem, fmt_state + 0x4C) & 0xFFFFFFEB) | 8)
        elif op == 0x09:
            _w32(mem, fmt_state + 0x4C,
                 (_r32(mem, fmt_state + 0x4C) & 0xFFFFFFF3) | 0x10)
        elif op == 0x0A:
            c = mem[fmt_state + 0x38] & 0xFF
            if c & 0x80:
                c -= 0x100
            mem[fmt_state + 0x44] = c & 0xFF
            if c < -0x80:
                from pansym import trace as _trace
                if _trace.enabled("PANSYM_FATAL_TRACE"):
                    import traceback
                    traceback.print_stack()
                    print("token fn: op=0x0A reject c=%r fmt38=0x%02X cursor=%r"
                          % (c, mem[fmt_state + 0x38] & 0xFF, cursor))
                return 0xC000003E
        elif op in (0x0B, 0x0E):
            if op == 0x0B:
                scale_result = _r32(mem, fmt_state + 0x0C)
            else:
                scale_result = _r32(mem, fmt_state + 0x38)
            if (_r32(mem, unit_cb + 0x11C) & 0x200) == 0:
                uVar9 = _i32(_r32(mem, unit_cb + 0x2C) + scale_result)
                if ((uVar9 < _r32(mem, unit_cb + 0x34))          # native JC
                        or _i32(_r32(mem, unit_cb + 0xB8)) < 0
                        or ((mem[unit_cb + 0x113] & 0xFF) != 2
                            and (mem[unit_cb + 0x113] & 0xFF) != 0x26)
                        or ((mem[unit_cb + 0x10C] & 0xFF) == 1
                            and uVar9 == _r32(mem, unit_cb + 0x34))):
                    _w32(mem, unit_cb + 0x2C, uVar9)
                else:
                    iVar10 = _i32(_r32(mem, fmt_state + 0x38))
                    if iVar10 < 0x201:
                        iVar10 = 0x200
                    iVar10 = FUN_0045b710(unit_cb, iVar10, mem)
                    if iVar10 != 0:
                        return FUN_00456790(1, 0xC0000042, 0xC0000042,
                                            unit_cb)
                    _w32(mem, unit_cb + 0x2C,
                         _i32(_r32(mem, unit_cb + 0x2C) + scale_result))
            elif _i32(_r32(mem, unit_cb + 0xC0)) == 0:
                uVar13 = _r32(mem, unit_cb + 0x34)
                uVar9 = _i32(_r32(mem, unit_cb + 0x2C) + scale_result)
                # LAB_0045b4a9
                if uVar13 < uVar9:
                    _w32(mem, unit_cb + 0x2C, uVar13)
                    _w32(mem, unit_cb + 0xC0, _i32(uVar9 - uVar13))
                else:
                    _w32(mem, unit_cb + 0x2C, uVar9)
            else:
                _w32(mem, unit_cb + 0xC0,
                     _i32(_r32(mem, unit_cb + 0xC0) + scale_result))
        elif op == 0x0C:
            uVar9 = _i32(_i32(_r32(mem, fmt_state + 0x38)) - 1
                         + _i32(_r32(mem, unit_cb + 0x38)))
            if (_r32(mem, unit_cb + 0x11C) & 0x200) == 0:
                _w32(mem, unit_cb + 0x2C, uVar9)
            else:
                uVar13 = _r32(mem, unit_cb + 0x34)
                if _i32(_r32(mem, unit_cb + 0xC0)) == 0:
                    # goto LAB_0045b4a9
                    if uVar13 < uVar9:
                        _w32(mem, unit_cb + 0x2C, uVar13)
                        _w32(mem, unit_cb + 0xC0, _i32(uVar9 - uVar13))
                    else:
                        _w32(mem, unit_cb + 0x2C, uVar9)
                elif uVar13 < uVar9:
                    _w32(mem, unit_cb + 0xC0, _i32(uVar9 - uVar13))
                else:
                    _w32(mem, unit_cb + 0x2C, uVar9)
                    _w32(mem, unit_cb + 0xC0, 0)
        elif op == 0x0D:
            if (_r32(mem, unit_cb + 0x11C) & 0x200) == 0:
                uVar9 = _i32(_r32(mem, unit_cb + 0x2C)
                             - _r32(mem, fmt_state + 0x38))
                _w32(mem, unit_cb + 0x2C, uVar9)
                if uVar9 < _r32(mem, unit_cb + 0x38):     # native JNC
                    _w32(mem, unit_cb + 0x2C, _r32(mem, unit_cb + 0x38))
            elif _i32(_r32(mem, unit_cb + 0xC0)) == 0:
                uVar9 = _i32(_r32(mem, unit_cb + 0x2C)
                             - _r32(mem, fmt_state + 0x38))
                _w32(mem, unit_cb + 0x2C, uVar9)
                if uVar9 < _r32(mem, unit_cb + 0x38):     # native JNC
                    _w32(mem, unit_cb + 0x2C, _r32(mem, unit_cb + 0x38))
            else:
                scale_result = _i32(_r32(mem, unit_cb + 0xC0)
                                    - _r32(mem, fmt_state + 0x38))
                if scale_result < 1:
                    uVar9 = _i32(scale_result + _r32(mem, unit_cb + 0x34))
                    _w32(mem, unit_cb + 0x2C, uVar9)
                    if uVar9 < _r32(mem, unit_cb + 0x38):  # native JNC
                        _w32(mem, unit_cb + 0x2C, _r32(mem, unit_cb + 0x38))
                    _w32(mem, unit_cb + 0xC0, 0)
                else:
                    _w32(mem, unit_cb + 0xC0, scale_result)
        elif op in (0x0F, 0x10, 0x11, 0x12):
            exit_loop = True                      # switchD_0045b22d_caseD_f
        elif op in (0x13, 0x14, 0x15, 0x16, 0x17, 0x1D, 0x1E, 0x1F,
                    0x20, 0x21, 0x22, 0x23, 0x25, 0x26, 0x28, 0x2A,
                    0x2D, 0x2E, 0x2F, 0x30, 0x31, 0x32, 0x33):
            _w32(mem, fmt_state + 0x4C, _r32(mem, fmt_state + 0x4C) | 0x200000)
            exit_loop = True                      # switchD_0045b22d_caseD_f
        elif op in (0x18, 0x19, 0x1A, 0x1B, 0x24, 0x27, 0x29, 0x2B,
                    0x2C):
            _w32(mem, fmt_state + 0x4C, _r32(mem, fmt_state + 0x4C) | 0x200000)
            _w16(mem, fmt_state + 0x40, 1)
            exit_loop = True
        elif op == 0x1C:
            uVar9 = _r32(mem, fmt_state + 0x38) & 0x80000003
            if _i32(uVar9) < 0:               # native JNS
                uVar9 = _i32((uVar9 - 1 | 0xFFFFFFFC) + 1)
            scale_result = 0
            if uVar9 != 0:
                scale_result = 4 - uVar9
            param_1 = _i32(param_1 + _r32(mem, fmt_state + 0x38)
                           + scale_result)
            _w32(mem, fmt_state + 0x3C, cursor + 4)
            exit_loop = True                      # switchD_0045b22d_caseD_f
        elif not (0x01 <= op <= 0x33):
            from pansym import trace as _trace
            if _trace.enabled("PANSYM_FATAL_TRACE"):
                import traceback
                traceback.print_stack()
                print("token fn: op=0x%02X out-of-range reject cursor=%r"
                      % (op, cursor))
            return 0xC000003E                     # native 0x45b597
        # else: op unhandled by the table -> native JA 0x45b597; the
        # Ghidra table has no other entries, so this is unreachable
        # via the image table; kept as the default above.

        # ---- loop tail (0x45b242): advance cursor, test exit_loop ----
        cursor = _i32(_r32(mem, fmt_state + 8) + param_1)
        _w32(mem, fmt_state + 8, cursor & 0xFFFFFFFF)
        if exit_loop:
            break

    # switchD_0045afcc_caseD_13 / loop exit
    if not scale_latch:
        _w32(mem, fmt_state + 0x4C, _r32(mem, fmt_state + 0x4C) & 0xDFFFFFFF)
    return 0


# Backward-compatible native aliases.
FUN_0045af20 = format_interpreter_loop
