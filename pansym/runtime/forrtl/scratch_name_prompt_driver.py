"""scratch_name_prompt_driver (FUN_004609c0) — FORRTL console scratch-file
naming / OPEN-prompt driver of for_nt_open_proc.c (Pansym98.exe).

Native address range: 0x4609c0 .. 0x46138c (exclusive end), 2508 addresses,
143 basic blocks (Ghidra 12.2).
Native signature:  int FUN_004609c0(int param_1, int *param_2, uint
                    *param_3)   [cdecl]
Frame:            EBP frame; locals: message buffer local_1c0 [128],
                  prompt buffer local_140 [80], FUN_00458cb0 out buffers
                  local_f0/local_d0 [32], open-parameter block local_b0
                  [0x27 dwords], local_84/local_80/local_7c/local_5c
                  (frame aliases of local_b0 fields, see notes),
                  local_14/local_10 (unit cb cells), local_c/local_8
                  (the two 0x128-byte control blocks)
Globals touched:  DAT_00489de4 (0x489de4, scratch-name table index),
                  DAT_026c8208 (0x26c8208, scratch-name table count),
                  DAT_026c820c (0x26c820c, scratch-name char* table),
                  DAT_0060795c (0x60795c, registered name
                  g_user_exit_hook_present; here: console/GUI routing flag),
                  literals: 0x489f18 ("%s%d"), 0x489efc ("Open: Select
                  File for Unit "), 0x489f30 ("A File Must be Selected\r
                  \rTerminate Program?"), 0x489f20 ("File Open Error"),
                  0x489f5c ("File name missing or blank - please enter
                  file name\r\nUNIT %d? "), 0x489f9c ("E:\\forrtl\\build
                  \\for_nt_open_proc.c"), PTR_DAT_00489de0 (-> "CONOUT$"),
                  PTR_DAT_00489ddc (-> "CONIN$") — verbatim from the PE
Calls:            FUN_0046ec3d (0x46ec3d, sprintf-style), FUN_00478970
                  (0x478970, dialog/pipe helper), FUN_0046e254 (0x46e254),
                  FUN_00458cb0 (0x458cb0, unit lookup; other slice),
                  FUN_00459990 (0x459990, heap alloc), FUN_0045dc00
                  (0x45dc00, unit open; this slice), FUN_0044ecf0
                  (0x44ecf0, close helper; other slice), FUN_00459210
                  (0x459210; other slice), FUN_00455430 (0x455430, write
                  shim; other slice), FUN_004544c0 (0x4544c0; other
                  slice), FUN_0045d200 (0x45d200, record read; this
                  slice), FUN_00456760 / FUN_00456790 (message shims)
Callers:          0x45fe50 (decode_open_filename)

What it does (literal):
  param_1 is the requesting unit control block NATIVE ADDRESS in `mem`;
  name_ptr_cell the address of a dword cell holding the name pointer;
  name_len_cell the address of a dword cell holding the name length.  Both
  cells are updated in place (decode_open_filename in this slice passes
  &_LC8 / &_LCC).
  - Scratch-name table path (0x4609dc-0x460a4e): when the table index
    DAT_00489de4 is within DAT_026c8208 entries, the next table name is
    copied to *name_ptr_cell with length *name_len_cell, trimmed; a
    non-empty trimmed name returns 0 immediately.
  - DAT_0060795c path (0x460a55-0x460af7): the GUI select-file loop via
    FUN_00478970 dialogs, terminated by answer 6 (FUN_00478970(1) /
    FUN_0046e254(1) follow), then *name_len_cell = strlen(*name_ptr_cell);
    returns 0.
  - Default path (0x460af7-0x46138c): prompt string built with
    FUN_0046ec3d ("%s%d" @0x489f18, "File name missing or blank..."
    @0x489f5c, unit number), units 6 and 5 opened on CONOUT$/CONIN$ via
    FUN_00458cb0 + FUN_0045dc00, two 0x128-byte control blocks allocated
    and zeroed (0x4a dwords each), the 0x27-dword open-parameter block
    zeroed with opb[0] = 1, then the prompt/response loop: FUN_00455430
    (prompt write), access-mode record switch (byte at cb + 0x10c)
    adjusting the prompt cursors, FUN_004544c0 (flush), FUN_0045d200
    (response read), response copied to *name_ptr_cell and trimmed; a
    non-empty response cleans up both units and returns 0; an empty
    response loops.
  - Frame-alias locals local_84/local_80/local_7c/local_5c are dword slots
    inside local_b0: local_84 == local_b0[0xb] (FILE name pointer),
    local_80 == local_b0[0xc] (FILE name length), local_7c == local_b0[0xd]
    (= 1), local_5c == local_b0[0x15] (= 4).  Modelled as writes into the
    open-parameter block, which FUN_0045dc00 takes as an _I32Buf-like
    object (its established convention).
  - Synthetic stack locals (mem addresses): local_1c0 @ 0x1F000A00 (128
    bytes), local_140 @ 0x1F000B00 (80 bytes), local_d0 @ 0x1F000C10
    (32 bytes), local_f0 @ 0x1F000C30 (32 bytes).
  - The bit-twiddle idiom `(x ^ y) & m ^ x` copies the m bits of y into x;
    translated literally as written.
  - Heap blocks are native addresses carved from a mem arena (FUN_0046e1b3
    contract, fixed later in this slice); FUN_00459990 out-cells use the
    one-element-list bridge.


Moved from the flat ``port_sync/FUN_004609c0.py`` to
``pansym/runtime/forrtl/scratch_name_prompt_driver.py`` (deep-refactor step 11,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_004609c0.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations

from pansym.native.heap import FUN_00459990  # native 0x459990 (heap_block_allocate)
from pansym.runtime.forrtl.free_notify_callback import FUN_00459a00  # native 0x459a00 (free_notify_callback)
from pansym.runtime.forrtl.unit_open_driver import FUN_0045dc00  # native 0x45dc00 (unit_open_driver)
from pansym.runtime.forrtl.record_read_driver import FUN_0045d200  # native 0x45d200 (record_read_driver)

_IO_MODE_FLAG = 0x60795C     # DAT_0060795c (registered g_user_exit_hook_present)
_SCRATCH_IDX = 0x489DE4      # DAT_00489de4: scratch-name table index
_SCRATCH_CNT = 0x26C8208     # DAT_026c8208: scratch-name table count
_SCRATCH_TAB = 0x26C820C     # DAT_026c820c: scratch-name char* table
_FMT_S_D = 0x489F18          # "%s%d"
_S_OPEN_SELECT = 0x489EFC    # "Open: Select File for Unit "
_S_FILE_MUST = 0x489F30      # "A File Must be Selected\r\rTerminate Program?"
_S_FILE_OPEN_ERR = 0x489F20  # "File Open Error"
_S_FNAME_MISSING = 0x489F5C  # "File name missing or blank..."
_S_NT_OPEN = 0x489F9C        # "E:\forrtl\build\for_nt_open_proc.c"
_PTR_S_CONOUT = 0x489DE0     # -> "CONOUT$"
_PTR_S_CONIN = 0x489DDC      # -> "CONIN$"

# Synthetic stack locals.
_L1C0 = 0x1F000A00           # message buffer (128 bytes)
_L140 = 0x1F000B00           # prompt buffer (80 bytes)
_LD0 = 0x1F000C10            # FUN_00458cb0 out buffer (32 bytes)
_LF0 = 0x1F000C30            # FUN_00458cb0 out buffer (32 bytes)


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


class _I32Buf:
    """Dword-list open-parameter block (unit_open_driver's param_1 model)."""

    def __init__(self, n: int = 0x27):
        self.a = [0] * n


def scratch_name_prompt_driver(cb_addr: int, name_ptr_cell: int,
                               name_len_cell: int, mem) -> int:
    """Mirror of 0x4609c0..0x46138b (scratch-name / OPEN-prompt driver).

    cb_addr: requesting unit control block native address; name_ptr_cell:
    address of the name-pointer dword cell; name_len_cell: address of the
    name-length dword cell; mem: raw memory mapping (address -> byte).
    """
    try:
        return _open_prompt_impl(cb_addr, name_ptr_cell, name_len_cell, mem)
    except _EarlyReturn as e:
        return e.value


def _open_prompt_impl(cb_addr, name_ptr_cell, name_len_cell, mem):
    from pansym.native.crt_sprintf1 import FUN_0046ec3d  # native 0x46ec3d (sprintf-style; other slice)
    from pansym.native.report_error_ret0 import FUN_00478970  # native 0x478970 (dialog/pipe helper)
    from pansym.native.crt import FUN_0046e254  # native 0x46e254
    from pansym.runtime.forrtl.unit_control_block_acquire import FUN_00458cb0  # native 0x458cb0 (unit_control_block_acquire; other slice)
    from pansym.runtime.forrtl.units import unit_close_finalize as FUN_0044ecf0  # native 0x44ecf0 (other slice)
    from pansym.runtime.forrtl.unit_detach_forwarder import FUN_00459210  # native 0x459210 (unit_detach_forwarder; other slice)
    from pansym.runtime.forrtl.record_backspace_reposition import FUN_00455430  # native 0x455430 (record_backspace_reposition; other slice)
    from pansym.runtime.forrtl.record_carriage_control_flush import FUN_004544c0  # native 0x4544c0 (record_carriage_control_flush; other slice)
    from pansym.runtime.forrtl.error_report_basic import FUN_00456760  # native 0x456760 (error_report_basic; other slice)
    from pansym.runtime.forrtl.error_semantics_dispatch import FUN_00456790  # native 0x456790 (error_semantics_dispatch; other slice)

    # === 0x4609dc-0x460a4e: scratch-name table ========================
    if _i32(_r32(mem, _SCRATCH_IDX)) <= _i32((_r32(mem, _SCRATCH_CNT) - 1)
                                             & 0xFFFFFFFF):
        name = _r32(mem, (_SCRATCH_TAB + _r32(mem, _SCRATCH_IDX) * 4)
                   & 0xFFFFFFFF)
        name_len = (_strlen(mem, name) - 1) & 0xFFFFFFFF
        _w32(mem, name_len_cell, name_len)
        _copy_bytes(mem, _r32(mem, name_ptr_cell), name, name_len)
        mem[(_r32(mem, name_ptr_cell) + _r32(mem, name_len_cell))
            & 0xFFFFFFFF] = 0
        _w32(mem, _SCRATCH_IDX, (_r32(mem, _SCRATCH_IDX) + 1) & 0xFFFFFFFF)
        # leading-space trim
        cursor = _r32(mem, name_ptr_cell)
        ch = mem[cursor] & 0xFF
        while ch == 0x20 and 0 < _i32(_r32(mem, name_len_cell)):
            _w32(mem, name_ptr_cell, (cursor + 1) & 0xFFFFFFFF)
            _w32(mem, name_len_cell, (_r32(mem, name_len_cell) - 1)
                 & 0xFFFFFFFF)
            cursor = _r32(mem, name_ptr_cell)
            ch = mem[cursor] & 0xFF
        # trailing-space trim
        name_len = _r32(mem, name_len_cell)
        if 0 < _i32(name_len):
            while True:
                ch = mem[(name_len - 1 + _r32(mem, name_ptr_cell))
                         & 0xFFFFFFFF] & 0xFF
                if ch != 0x20 and ch != 0:
                    break
                name_len = (_r32(mem, name_len_cell) - 1) & 0xFFFFFFFF
                _w32(mem, name_len_cell, name_len)
                if not (0 < _i32(name_len)):
                    break
        if _r32(mem, name_len_cell) != 0:
            return 0

    # === 0x460a55-0x460af7: GUI select-file loop ======================
    if _r32(mem, _IO_MODE_FLAG) != 0:
        FUN_0046ec3d(_L140, _FMT_S_D, _S_OPEN_SELECT,
                     _r32(mem, cb_addr + 0xB8), mem)
        while True:
            answer = FUN_00478970(_r32(mem, name_ptr_cell), 0x100, _L140)
            if answer != 0:
                answer = -1
                cursor = _r32(mem, name_ptr_cell)
                while True:
                    if answer == 0:
                        break
                    answer -= 1
                    ch = mem[cursor] & 0xFF
                    cursor += 1
                    if ch == 0:
                        break
                if answer != -2:
                    break                           # goto LAB_00460af7
            answer = FUN_00478970(_S_FILE_MUST,
                                  _S_FILE_OPEN_ERR, 0x2134)
            if answer != 6:
                continue
            FUN_00478970(1)
            FUN_0046e254(1)
            break
        # LAB_00460af7:
        _w32(mem, name_len_cell,
             (_strlen(mem, _r32(mem, name_ptr_cell)) - 1) & 0xFFFFFFFF)
        return 0

    # === 0x460af7-0x460b7c: prompt build, unit 6/5 lookup ==============
    FUN_0046ec3d(_L1C0, _FMT_S_D, _S_FNAME_MISSING,
                 _r32(mem, cb_addr + 0xB8), mem)
    prompt_len = (_strlen(mem, _L1C0) - 1) & 0xFFFFFFFF
    local_10 = 0
    local_14 = 0
    if (_r32(mem, cb_addr + 0xB8) != 6):
        cell = [0]
        status = FUN_00458cb0(6, cell, _LD0, 2, mem)
        local_10 = cell[0]
        if status != 0:
            return status & 0xFFFFFFFF
    if (_r32(mem, cb_addr + 0xB8) != 5):
        cell = [0]
        status = FUN_00458cb0(5, cell, _LF0, 7, mem)
        local_14 = cell[0]
        if status != 0:
            if _r32(mem, cb_addr + 0xB8) == 6:
                return status & 0xFFFFFFFF
            # LAB_00461308:
            FUN_00459210(_r32(mem, (local_10 + 0xB8) & 0xFFFFFFFF), mem)
            return status & 0xFFFFFFFF

    # === 0x460b7f-0x460bd0: allocate and zero the two control blocks ===
    cell8 = [0]
    status = FUN_00459990(0x128, 1, cell8)
    local_8 = cell8[0]
    if status != 0:
        return status & 0xFFFFFFFF
    cellc = [0]
    status = FUN_00459990(0x128, 1, cellc)
    local_c = cellc[0]
    if status != 0:
        return status & 0xFFFFFFFF
    for i in range(0x4A):
        _w32(mem, (local_8 + i * 4) & 0xFFFFFFFF, 0)
    for i in range(0x4A):
        _w32(mem, (local_c + i * 4) & 0xFFFFFFFF, 0)
    opb = _I32Buf(0x27)                        # local_b0 (dword list)

    # === 0x460c0a-0x460c91: open CONOUT$ on unit 6 (local_8) ==========
    _w32(mem, local_8 + 0xB8, 6)               # local_8[0x2e] = 6
    _flag_copy_into(mem, local_8, cb_addr)
    _si = opb.a.__setitem__
    _si(0, 1)                                  # local_b0[0] = 1
    _si(0x15, 4)                               # local_5c = 4
    _si(0xD, 1)                                # local_7c = 1
    conout = _r32(mem, _PTR_S_CONOUT)          # local_84 = PTR_DAT_00489de0
    _si(0xB, conout)
    _si(0xC, (_strlen(mem, conout) - 1) & 0xFFFFFFFF)  # local_80
    status = FUN_0045dc00(opb, local_8, mem)
    if status != 0:
        FUN_00459a00(local_8)
        FUN_00459a00(local_c)
        if _r32(mem, cb_addr + 0xB8) != 6:
            FUN_00459210(_r32(mem, (local_10 + 0xB8) & 0xFFFFFFFF), mem)
        if _r32(mem, cb_addr + 0xB8) == 5:
            return status & 0xFFFFFFFF
        FUN_00459210(_r32(mem, (local_14 + 0xB8) & 0xFFFFFFFF), mem)
        return status & 0xFFFFFFFF

    # === 0x460c98-0x460d1e: open CONIN$ on unit 5 (local_c) ===========
    _w32(mem, local_c + 0xB8, 5)               # local_c[0x2e] = 5
    _flag_copy_into(mem, local_c, cb_addr)
    conin = _r32(mem, _PTR_S_CONIN)            # local_84 = PTR_DAT_00489ddc
    _si(0xB, conin)
    _si(0xC, (_strlen(mem, conin) - 1) & 0xFFFFFFFF)   # local_80
    status = FUN_0045dc00(opb, local_c, mem)
    if status != 0:
        FUN_0044ecf0(local_8, 0, mem)
        FUN_00459a00(local_8)
        FUN_00459a00(local_c)
        if _r32(mem, cb_addr + 0xB8) != 6:
            FUN_00459210(_r32(mem, (local_10 + 0xB8) & 0xFFFFFFFF), mem)
        if _r32(mem, cb_addr + 0xB8) == 5:
            return status & 0xFFFFFFFF
        FUN_00459210(_r32(mem, (local_14 + 0xB8) & 0xFFFFFFFF), mem)
        return status & 0xFFFFFFFF

    # === 0x460d1e-0x460d3a: prompt mode fixups ========================
    mem[local_8 + 0x10E] = 3
    _w32(mem, local_8 + 0x11C, _r32(mem, local_8 + 0x11C) | 4)

    # === 0x460d3a-0x46136c: the prompt/response loop ===================
    response_len = _r32(mem, name_len_cell)
    puVar7 = local_8
    while True:
        local_8 = puVar7
        if response_len != 0:
            FUN_0044ecf0(local_8, 0, mem)
            FUN_0044ecf0(local_c, 0, mem)
            FUN_00459a00(local_8)
            FUN_00459a00(local_c)
            if _r32(mem, cb_addr + 0xB8) != 6:
                FUN_00459210(_r32(mem, (local_10 + 0xB8) & 0xFFFFFFFF), mem)
            if _r32(mem, cb_addr + 0xB8) != 5:
                FUN_00459210(_r32(mem, (local_14 + 0xB8) & 0xFFFFFFFF), mem)
            return 0
        status = FUN_00455430(puVar7, 0, mem)
        if status != 0:
            return FUN_00456790(1, 0xC0000026, 0xC0000026, puVar7) & 0xFFFFFFFF
        op = mem[(puVar7 + 0x10C) & 0xFFFFFFFF] & 0xFF
        skip_gate = False
        if op in (1, 5):
            if _r32(mem, puVar7 + 0x30) == 0:
                _w32(mem, puVar7 + 0x2C, _r32(mem, puVar7 + 0x28))
            else:
                _w32(mem, puVar7 + 0x2C, _r32(mem, puVar7 + 0x30))
            _w32(mem, puVar7 + 0x34,
                 (_r32(mem, puVar7 + 0x2C) + _r32(mem, puVar7 + 0xB0))
                 & 0xFFFFFFFF)
            if (_r32(mem, puVar7 + 0x11C) & 0x8000000) != 0:
                if ((_r32(mem, puVar7 + 0x118) & 0x100) != 0
                    and (_r32(mem, puVar7 + 0x118) & 0x1000) != 0
                        and op == 1):
                    _w32(mem, puVar7 + 0x34,
                         (_r32(mem, puVar7 + 0x2C) + _r32(mem, puVar7 + 0xB0)
                          - 2) & 0xFFFFFFFF)
                skip_gate = True                    # native break
            else:
                pass                                # goto LAB_00461103
        elif op in (2, 4):
            if _r32(mem, puVar7 + 0x30) == 0:
                _w32(mem, puVar7 + 0x2C,
                     (_r32(mem, puVar7 + 0x28) + 4) & 0xFFFFFFFF)
            else:
                _w32(mem, puVar7 + 0x2C,
                     (_r32(mem, puVar7 + 0x30) + 4) & 0xFFFFFFFF)
            _w32(mem, puVar7 + 0x34,
                 (_r32(mem, puVar7 + 0xB0) - 8 + _r32(mem, puVar7 + 0x2C))
                 & 0xFFFFFFFF)
        elif op == 3:
            return FUN_00456790(1, 0xC000002C, 0xC000002C, puVar7) & 0xFFFFFFFF
        elif op in (6, 7):
            field_end = _r32(mem, puVar7 + 0x30)
            if field_end == 0:
                field_end = _r32(mem, puVar7 + 0x28)
            _w32(mem, puVar7 + 0x2C, field_end)
            _w32(mem, puVar7 + 0x34,
                 (_r32(mem, puVar7 + 0xB0) - 1 + field_end) & 0xFFFFFFFF)
        else:
            FUN_00456760(0xC0000008, 2, _S_NT_OPEN, 0x13DD)
        # 0x4610c1-0x461103: the LAB_00461103 gate
        if not skip_gate and (
            (_r32(mem, puVar7 + 0x11C) & 0x8000000) == 0
            or (_r32(mem, puVar7 + 0x118) & 0x100) == 0
            or (_r32(mem, puVar7 + 0x118) & 0x1000) == 0
                or op != 1):
            _lab_00461103(mem, puVar7, op)
        _prompt_write_tail(cb_addr, name_ptr_cell, name_len_cell, mem, puVar7,
                           local_c, local_10, local_14, prompt_len)
        response_len = _tail_read(cb_addr, name_ptr_cell, name_len_cell, mem,
                                  local_8, local_c, local_10, local_14)


def _flag_copy_into(mem, blk, cb_addr):
    """The six+five flag bit copies into cb+0x118/0x11c/0x120 (verbatim).

    Idiom: blk = (blk ^ src) & mask ^ blk  (copies the mask bits of src
    into blk).  Offsets: index 0x46 -> +0x118, 0x47 -> +0x11c, 0x48 ->
    +0x120.
    """
    for idx, src, masks in (
            (0x46, cb_addr + 0x118, (0x400000,)),
            (0x47, cb_addr + 0x11C, (0x100, 0x8000000, 0x200000, 0x10000000)),
            (0x48, cb_addr + 0x120, (0x200, 0x400, 0x800, 0x2000, 0x4000))):
        addr = (blk + idx * 4) & 0xFFFFFFFF
        x = _r32(mem, addr)
        y = _r32(mem, src)
        for m in masks:
            x = ((x ^ y) & m) ^ x
        _w32(mem, addr, x)


def _lab_00461103(mem, puVar7, op):
    """LAB_00461103: record-end slop for the prompt write."""
    if mem[(puVar7 + 0x10E) & 0xFFFFFFFF] == 2:
        if op not in (7, 6):
            _w32(mem, puVar7 + 0x34,
                 (_r32(mem, puVar7 + 0x34) - 1) & 0xFFFFFFFF)
    elif mem[(puVar7 + 0x10E) & 0xFFFFFFFF] == 1:
        if op not in (7, 6):
            _w32(mem, puVar7 + 0x34,
                 (_r32(mem, puVar7 + 0x34) - 1) & 0xFFFFFFFF)
        _w32(mem, puVar7 + 0x2C,
             (_r32(mem, puVar7 + 0x2C) + 5) & 0xFFFFFFFF)


def _prompt_write_tail(cb_addr, name_ptr_cell, name_len_cell, mem, puVar7,
                       local_c, local_10, local_14, prompt_len):
    """0x461103-0x4611b1: prompt copy, flush (FUN_004544c0)."""
    from pansym.runtime.forrtl.units import unit_close_finalize as FUN_0044ecf0  # native 0x44ecf0 (other slice)
    from pansym.runtime.forrtl.unit_detach_forwarder import FUN_00459210  # native 0x459210 (unit_detach_forwarder; other slice)
    from pansym.runtime.forrtl.record_carriage_control_flush import FUN_004544c0  # native 0x4544c0 (record_carriage_control_flush; other slice)

    _w32(mem, puVar7 + 0x3C, 0)                # puVar7[0xf] = 0
    _w32(mem, puVar7 + 0x38, _r32(mem, puVar7 + 0x2C))   # puVar7[0xe] = [0xb]
    _copy_bytes(mem, _r32(mem, puVar7 + 0x2C), _L1C0, prompt_len)
    _w32(mem, puVar7 + 0x2C,
         (_r32(mem, puVar7 + 0x2C) + prompt_len) & 0xFFFFFFFF)
    local_8 = puVar7
    status = FUN_004544c0(local_8, mem)
    if status != 0:
        FUN_0044ecf0(local_8, 0, mem)
        FUN_0044ecf0(local_c, 0, mem)
        FUN_00459a00(local_8)
        FUN_00459a00(local_c)
        if _r32(mem, cb_addr + 0xB8) != 6:
            FUN_00459210(_r32(mem, (local_10 + 0xB8) & 0xFFFFFFFF), mem)
        if _r32(mem, cb_addr + 0xB8) == 5:
            raise _EarlyReturn(status & 0xFFFFFFFF)
        # local_10 = local_14; LAB_00461308:
        FUN_00459210(_r32(mem, (local_14 + 0xB8) & 0xFFFFFFFF), mem)
        raise _EarlyReturn(status & 0xFFFFFFFF)


def _tail_read(cb_addr, name_ptr_cell, name_len_cell, mem, local_8, local_c,
               local_10, local_14):
    """0x4611b1-0x46136c: response read, copy and trim; returns new response_len."""
    from pansym.runtime.forrtl.units import unit_close_finalize as FUN_0044ecf0  # native 0x44ecf0 (other slice)
    from pansym.runtime.forrtl.unit_detach_forwarder import FUN_00459210  # native 0x459210 (unit_detach_forwarder; other slice)

    status = FUN_0045d200(local_c, mem)
    if status != 0:
        FUN_0044ecf0(local_8, 0, mem)
        FUN_0044ecf0(local_c, 0, mem)
        FUN_00459a00(local_8)
        FUN_00459a00(local_c)
        if _r32(mem, cb_addr + 0xB8) != 6:
            FUN_00459210(_r32(mem, (local_10 + 0xB8) & 0xFFFFFFFF), mem)
        if _r32(mem, cb_addr + 0xB8) == 5:
            raise _EarlyReturn(status & 0xFFFFFFFF)
        FUN_00459210(_r32(mem, (local_14 + 0xB8) & 0xFFFFFFFF), mem)
        raise _EarlyReturn(status & 0xFFFFFFFF)
    response_len = (_r32(mem, local_c + 0x34) - _r32(mem, local_c + 0x2C)) \
        & 0xFFFFFFFF
    _copy_bytes(mem, _r32(mem, name_ptr_cell), _r32(mem, local_c + 0x2C),
                response_len)
    mem[(response_len + _r32(mem, name_ptr_cell)) & 0xFFFFFFFF] = 0
    _w32(mem, name_len_cell, response_len)
    # leading-space trim
    cursor = _r32(mem, name_ptr_cell)
    ch = mem[cursor] & 0xFF
    while ch == 0x20 and 0 < _i32(_r32(mem, name_len_cell)):
        _w32(mem, name_ptr_cell, (cursor + 1) & 0xFFFFFFFF)
        _w32(mem, name_len_cell, (_r32(mem, name_len_cell) - 1) & 0xFFFFFFFF)
        cursor = _r32(mem, name_ptr_cell)
        ch = mem[cursor] & 0xFF
    # trailing-space trim
    response_len = _r32(mem, name_len_cell)
    if 0 < _i32(response_len):
        while True:
            ch = mem[(response_len - 1 + _r32(mem, name_ptr_cell))
                     & 0xFFFFFFFF] & 0xFF
            if ch != 0x20 and ch != 0:
                break
            response_len = (_r32(mem, name_len_cell) - 1) & 0xFFFFFFFF
            _w32(mem, name_len_cell, response_len)
            if not (0 < _i32(response_len)):
                break
        response_len = _r32(mem, name_len_cell)
    return response_len


class _EarlyReturn(Exception):
    """Internal control flow mirroring the native multiple RET sites."""

    def __init__(self, value):
        super().__init__(value)
        self.value = value


FUN_004609c0 = scratch_name_prompt_driver
