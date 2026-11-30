"""record_read_driver (FUN_0045d200) — FORRTL record-read driver of
for_get.c (Pansym98.exe).

Native address range: 0x45d200 .. 0x45dad5 (exclusive end), 2261 addresses,
176 basic blocks (Ghidra 12.2).
Native signature:  int FUN_0045d200(int param_1)   [cdecl]
Frame:            PUSH EBP; MOV EBP,ESP; SUB ESP,0x20; PUSH EBX/ESI/EDI
                  locals: param_1 slot @ EBP+0x8 (reused as scratch int),
                  byte slot @ EBP+0xb (high byte of the param_1 slot),
                  local_8 cell @ EBP-4, local_c @ EBP-8, local_10 @ EBP-0xc,
                  local_14 @ EBP-0x10, saved-uVar14/bVar2 @ EBP-0x14,
                  local_1c / FUN_0045db00 result @ EBP-0x18,
                  case-6/7 bVar2 @ EBP-0x1c, scratch @ EBP-0x20
Globals touched:  none directly beyond the control block; string literal
                  s_E__forrtl_build_for_get_c_00489dbc ("E:\\forrtl\\build
                  \\for_get.c", read verbatim from the PE image)
Calls:            FUN_004525b0 (0x4525b0, write-flush reposition; other
                  slice, _UnitCB object model), FUN_004554f0 (0x4554f0,
                  low-level write; other slice, object model),
                  FUN_00456760 (0x456760, message shim), FUN_004599d0
                  (0x4599d0, heap realloc wrapper), console_pipe_read
                  (FUN_0045db00), GetLastError via IAT [0x47a004]
                  (EXTERNAL:0x2), Sleep via IAT [0x47a00c] (EXTERNAL:0x4),
                  GetStdHandle via IAT [0x47a048] (EXTERNAL:0x13),
                  GetFileType via IAT [0x47a0a0] (EXTERNAL:0x29)
Callers:          0x44f4c0, 0x44f9d0, 0x450220, 0x452960, 0x453f10,
                  0x4536e0, 0x4609c0, 0x4495b0, 0x449050

What it does (literal):
  param_1 is the native address of the unit control block; ALL fields are
  accessed through the caller-provided raw-memory mapping `mem` (address ->
  byte) — this slice's established dword-cell convention.  The param_1
  stack slot is reused as a scratch dword (record size 0/8/2/4/1, or the
  CONCAT13 rendering of a byte written at [EBP+0xb]).
  Structure (literal):
    preamble: pending-write flush (FUN_004525b0 when +0x120 bit 0x1000;
    FUN_004554f0 one-byte 0x0a write when +0x118 bit 0x100 and the +0x7c
    object byte +0x1c is set; failure -> 0xc0000026), then bytes +0x1d and
    +0x20 of the +0x7c object are cleared;
    switch (*(char *)(cb + 0x10c)) — native DEC/CMP 6/JA default plus jump
    table at 0x45dad8:
      1: record-size accumulation flags only (param_1=0, local_14=0,
         local_1c=0, bVar2 per the four-field buffer-empty test);
      2/4: param_1=8, local_14=4, local_1c=1;
      3: param_1=2, local_14=2, local_1c=0;
      5: direct device read into +0x28 .. +0x28+local_8, then
         LAB_0045da1a;
      6/7: terminator scan of the pending tail (cVar4 = ((op != 7) - 1 & 3)
         + 10, i.e. op 6 -> 0x0a, op 7 -> 0x0d); on hit, consume up to it
         and go LAB_0045da2d; otherwise looped console_pipe_read reads with
         CRLF append logic, buffer doubling via heap realloc, and the
         local_c retry counter; tail stores +0x2c/+0x34/+0x40 and
         iVar5 = (+0x28 - local_1c) + local_14 - 1 + uVar14 -> LAB_0045da14;
      default: FUN_00456760(0xc0000008, 2, str@0x489dbc, 0x3f0); when the
         param_1 slot != 0 go straight to LAB_0045da2d;
    common tail (LAB_0045d6ec): top-up read when +0x8c < local_14; record
      count extraction (local_14 == 4: endian per +0x11c bit 2; == 2:
      little-endian int16 with the 0x1a / mod-4 param_1 adjustments;
      else +0xb0); count-plus-scalar bounds test against +0x8c with the
      overflow read/realloc path; cursor/length stores;
    LAB_0045da14: +0x8c = iVar5;
    LAB_0045da1a: +0x118 |= 0x20000000 then falls into LAB_0045da2d;
    LAB_0045da2d epilogue: +0xc0 = 0; op-6 CR swallow; the 0x8000000 /
      0x100 / 0x1000 / op-1 two-byte rewind; the single-pending-0x1a
      record counter bump -> 0xc0000018.
  Error codes (all verbatim): 0xc0000026 (write flush), 0xc0000018 (EOF/
  empty), 0xc0000016 (alloc), 0xc0000027 (short read), 0xc0000008 report.
- KERNEL32 stubs are module-local placeholders; GetStdHandle(-10) returns
  the configured stdin sentinel.
- BRIDGE (UNRESOLVED): FUN_004525b0 / FUN_004554f0 belong to another
  slice and use the shared _UnitCB object model.  They are fed a
  `_CbSnap` view whose scalar dword fields read/write `mem` directly
  (written back after the call); pointer fields are exposed as raw
  address markers, so callees that operate on buffer objects may not
  round-trip faithfully — flagged at each call site.


Moved from the flat ``port_sync/FUN_0045d200.py`` to
``pansym/runtime/forrtl/record_read_driver.py`` (deep-refactor step 13,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_0045d200.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations

from pansym.native.heap import FUN_004599d0 as heap_realloc  # native 0x4599d0 (heap realloc wrapper)
from pansym.runtime.forrtl.console_pipe_read import console_pipe_read  # native 0x45db00 (console/pipe read shim; polished this batch)


_S_E_FORRTL_GET_00489DBC = 0x489DBC   # "E:\forrtl\build\for_get.c"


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


# KERNEL32 stubs reached through IAT slots 0x47a004 (GetLastError),
# 0x47a00c (Sleep), 0x47a048 (GetStdHandle), 0x47a0a0 (GetFileType).
_KERNEL32_RESULT = {"GetLastError": 0, "GetStdHandle": 0xFFFFFFF6}


def GetLastError() -> int:
    """UNRESOLVED EXTERNAL: KERNEL32!GetLastError.  Configurable stub."""
    return _KERNEL32_RESULT["GetLastError"]


def Sleep(ms: int) -> None:
    """UNRESOLVED EXTERNAL: KERNEL32!Sleep(ms).  Default no-op."""
    return None


def GetStdHandle(n: int) -> int:
    """UNRESOLVED EXTERNAL: KERNEL32!GetStdHandle(n).  Configurable stub."""
    return _KERNEL32_RESULT["GetStdHandle"]


def GetFileType(handle: int) -> int:
    """UNRESOLVED EXTERNAL: KERNEL32!GetFileType(handle).  Default 0."""
    return 0


class _Ref:
    """Opaque native address marker (heap/stack pointer as raw int)."""

    __slots__ = ("addr",)

    def __init__(self, addr: int):
        self.addr = addr

    def __repr__(self):
        return f"_Ref(0x{self.addr:08x})"


class _CbSnap:
    """_UnitCB-style view over a mem-backed control block (bridge).

    Scalar dword fields read/write `mem` at cb + offset.  Unknown `fXX`
    attributes also map to dwords (hex offset).  Pointer-holding fields
    in the foreign _UnitCB model are exposed here as raw address ints
    (UNRESOLVED: no buffer-object round trip).
    """

    __slots__ = ("cb", "mem", "_before")

    _SCALARS = (0x88, 0x90, 0x94, 0xb0, 0xb4, 0xb8, 0xe4, 0xec, 0xf4,
                0xfc, 0x118, 0x11c, 0x120, 0x10c, 0x10e)
    _PTRS = (0x28, 0x2c, 0x30, 0x34, 0x38, 0x3c, 0x40, 0x50, 0x80, 0xa4)

    def __init__(self, cb: int, mem):
        object.__setattr__(self, "cb", cb)
        object.__setattr__(self, "mem", mem)
        object.__setattr__(self, "_before", {})

    def __getattr__(self, name: str):
        if name.startswith("f"):
            try:
                off = int(name[1:], 16)
            except ValueError:
                raise AttributeError(name)
            if off in self._PTRS:
                return _Ref(_r32(self.mem, (self.cb + off) & 0xFFFFFFFF))
            return _r32(self.mem, (self.cb + off) & 0xFFFFFFFF)
        raise AttributeError(name)

    def __setattr__(self, name: str, value) -> None:
        if name.startswith("f"):
            off = int(name[1:], 16)
            if off in self._PTRS:
                # UNRESOLVED: buffer-object assignments are not written back
                object.__setattr__(self, "_" + name, value)
                return
            _w32(self.mem, (self.cb + off) & 0xFFFFFFFF,
                 value if isinstance(value, int) else 0)
            return
        object.__setattr__(self, name, value)

    def snapshot(self) -> None:
        """Capture scalar fields for the post-call diff write-back."""
        object.__setattr__(self, "_before",
                           {off: _r32(self.mem, (self.cb + off) & 0xFFFFFFFF)
                            for off in self._SCALARS})

    def write_back(self) -> None:
        """Write back scalar fields the foreign callee mutated."""
        for off in self._SCALARS:
            now = _r32(self.mem, (self.cb + off) & 0xFFFFFFFF)
            if self._before.get(off) != now:
                pass  # value already lives in mem; nothing to do
        # The view writes through mem directly, so write-back is a no-op;
        # the method documents the bridge contract for object-model callees.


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


def record_read_driver(param_1, mem=None) -> int:
    """Mirror of 0x45d200..0x45dad4 (record-read driver, for_get.c).

    param_1: native address of the unit control block, or a _UCB object
    (materialised into its attached arena by the cb_raw_view bridge when
    `mem` is omitted); mem: raw memory mapping (address -> byte).
    Returns 0 or a negative status dword (0xc00000xx family, modelled as
    unsigned 32-bit).
    """
    _close = None
    # 2026-11-25 cycle-7 FIX (cdb-verified): the raw-view close() copies
    # the mutated scalar dwords (cb+0x2c/+0x34/+0x38/+0x40 ...) back into
    # cb.buf, but the ("PTR", _ArenaView, off) cursor tuples in cb.ptrs
    # keep their stale offsets unless re-anchored — every record read then
    # transfers from the same frozen position (evidence: unit-2 cb+0x90
    # advanced 4,7,10,13 like native while the cb+0x2c tuple stayed at
    # view+0x3a80 across all 15 table-A converter calls; the converted
    # tables were stuck identical with the record-length prefix 0x3490
    # delivered as the first f32).  Mirror unit_buffer_grow's contract:
    # refresh the cursor slots after the bridge closes.
    _cb_obj = None if isinstance(param_1, int) else param_1
    if not isinstance(param_1, int):
        from pansym.runtime.forrtl.unit_control_block_acquire import cb_raw_view
        param_1, mem, _close = cb_raw_view(param_1)
    from pansym import trace as _trace
    _rseq = _trace.path("PANSYM_TRACE_RSEQ")
    if _rseq:
        with open(_rseq, "a") as _f:
            _f.write("rrd mem=%r id=%#x\n" % (type(mem).__name__, id(mem)))
    try:
        return _record_read_driver(param_1, mem)
    finally:
        if _close is not None:
            _close()
        if (_cb_obj is not None
                and hasattr(_cb_obj, "refresh_buffer_cursors")):
            _cb_obj.refresh_buffer_cursors()
        if _trace.enabled("PANSYM_RRD_TRACE"):
            def _r32t(a):
                return (mem.get(a,0)|mem.get(a+1,0)<<8|mem.get(a+2,0)<<16|mem.get(a+3,0)<<24)&0xFFFFFFFF
            c2c = _r32t(param_1+0x2c); c34 = _r32t(param_1+0x34)
            rec = bytes(mem.get((c2c+i)&0xFFFFFFFF, 0)&0xFF for i in range(min(max(c34-c2c,0), 90)))
            with open("stm_trace.log", "a") as _f:
                _f.write("rrd out: op=%d c28=0x%x c2c=0x%x c34=0x%x c40=0x%x c8c=%d rec=%r\n" % (
                    mem.get(param_1+0x10c,0)&0xFF, _r32t(param_1+0x28), c2c, c34,
                    _r32t(param_1+0x40), _r32t(param_1+0x8c), rec))


def _record_read_driver(param_1: int, mem) -> int:
    from pansym import trace as _trace
    _rrd_trace = _trace.path("PANSYM_RRD_TRACE")
    if _rrd_trace:
        def _r32t(a):
            return (mem.get(a,0)|mem.get(a+1,0)<<8|mem.get(a+2,0)<<16|mem.get(a+3,0)<<24)&0xFFFFFFFF
        def _state(tag):
            c2c = _r32t(param_1+0x2c); c34 = _r32t(param_1+0x34)
            rec = bytes(mem.get((c2c+i)&0xFFFFFFFF, 0)&0xFF for i in range(min(max(c34-c2c,0), 90)))
            with open("stm_trace.log", "a") as _f:
                _f.write("rrd %s: op=%d c28=0x%x c2c=0x%x c34=0x%x c40=0x%x c8c=%d rec=%r\n" % (
                    tag, mem.get(param_1+0x10c,0)&0xFF, _r32t(param_1+0x28), c2c, c34,
                    _r32t(param_1+0x40), _r32t(param_1+0x8c), rec))
        _state("in ")
    from pansym.runtime.forrtl.wseq_seq_record_prologue import FUN_004525b0  # native 0x4525b0 (other slice, object model)
    from pansym.runtime.forrtl.write import FUN_004554f0  # native 0x4554f0 (other slice, object model)
    from pansym.runtime.forrtl.error_report_basic import FUN_00456760  # native 0x456760 (message shim; other slice)

    iVar3 = param_1
    bVar2 = False
    # Synthetic stack slots (native EBP-frame locals; no runtime addresses).
    # local_14/local_1c are read by the common tail on paths that do not
    # set them natively (default with param_1 slot == 0); zero-init mirrors
    # a deterministic rendering of the native undefined stack.
    param_1_v = param_1 & 0xFFFFFFFF
    ch_byte = 0                       # the [EBP+0xb] byte slot
    local_14 = 0
    local_1c = 0
    local_10 = 0
    local_c = 0

    def read_db(handle: int, buf: int, length: int, out_cell):
        """The repeated console_pipe_read argument tuple (native push order)."""
        return console_pipe_read(
            handle, buf, length, out_cell,
            (_r32(mem, iVar3 + 0x120) >> 6) & 1,
            (_r32(mem, iVar3 + 0x120) >> 7) & 1,
            _r32(mem, iVar3 + 0xFC), mem)

    def err_985(DVar6: int) -> int:
        """LAB_0045d985: broken-pipe stdin special case, else 0xc0000027."""
        if DVar6 == 0x6D and GetStdHandle(0xFFFFFFF6) == _r32(mem, iVar3 + 0xA4):
            return 0xC0000018
        return 0xC0000027

    def epilogue() -> int:
        """LAB_0045da2d: returns the final status."""
        cVar4 = mem[iVar3 + 0x10C] & 0xFF
        _w32(mem, iVar3 + 0xC0, 0)
        if cVar4 == 6 and mem[(_r32(mem, iVar3 + 0x34) - 1) & 0xFFFFFFFF] == 0x0D:
            _w32(mem, iVar3 + 0x34, (_r32(mem, iVar3 + 0x34) - 1) & 0xFFFFFFFF)
        uVar14 = _r32(mem, iVar3 + 0x11C)
        if ((uVar14 & 0x8000000) != 0 and (_r32(mem, iVar3 + 0x118) & 0x100) != 0
                and (_r32(mem, iVar3 + 0x118) & 0x1000) != 0 and cVar4 == 1):
            _w32(mem, iVar3 + 0x34, (_r32(mem, iVar3 + 0x34) - 2) & 0xFFFFFFFF)
        if (_r32(mem, iVar3 + 0x34) - _r32(mem, iVar3 + 0x2C) == 1
                and (((_r32(mem, iVar3 + 0x118) & 0x100) != 0
                      and (_r32(mem, iVar3 + 0x118) & 0x40000) == 0)
                     or (((_r32(mem, iVar3 + 0x118) & 0x200) != 0
                          or (uVar14 & 0x60000000) != 0) and cVar4 == 4))
                and mem[_r32(mem, iVar3 + 0x2C)] == 0x1A):
            _w32(mem, iVar3 + 0x90, (_r32(mem, iVar3 + 0x90) + 1) & 0xFFFFFFFF)
            _w32(mem, iVar3 + 0x11C, uVar14 & 0xFFF7FFFF)
            return 0xC0000018
        return 0

    # --- preamble: pending-write flush -------------------------------
    # 0x45d205-0x45d23a: TEST AH,0x10 on +0x120; FUN_004525b0; clear bit
    if (_r32(mem, iVar3 + 0x120) & 0x1000) != 0:
        cb_snap = _CbSnap(iVar3, mem)
        cb_snap.snapshot()
        iVar5 = FUN_004525b0(cb_snap)
        cb_snap.write_back()
        if iVar5 != 0:
            return iVar5 & 0xFFFFFFFF
        _w32(mem, iVar3 + 0x120, _r32(mem, iVar3 + 0x120) & 0xFFFFEFFF)
    # 0x45d23c-0x45d28d: one-byte 0x0a flush via the +0x7c object
    iVar5 = _r32(mem, iVar3 + 0x7C)
    if ((_r32(mem, iVar3 + 0x118) & 0x100) != 0 and iVar5 != 0
            and mem[(iVar5 + 0x1C) & 0xFFFFFFFF] != 0):
        # 0x45d25a: MOV byte ptr [EBP+0xb], 0xa  (the CONCAT13(10, ...) idiom)
        ch_byte = 10
        param_1_v = (param_1 & 0x00FFFFFF) | (10 << 24)
        iVar9 = _r32(mem, (iVar5 + 0x10) & 0xFFFFFFFF)
        if iVar9 == 0:
            iVar9 = iVar3
        # 0x45d264-0x45d26d: FUN_004554f0(iVar9, &[EBP+0xb], 1)
        byte_slot = bytearray([ch_byte])
        iVar5 = FUN_004554f0(_CbSnap(iVar9, mem), ("PTR", byte_slot, 0), 1)
        if iVar5 == 0xFFFFFFFF:
            DVar6 = GetLastError()
            _w32(mem, iVar3 + 0xA8, DVar6)
            return 0xC0000026
        if _r32(mem, iVar3 + 0x7C) != 0:
            mem[(_r32(mem, iVar3 + 0x7C) + 0x1C) & 0xFFFFFFFF] = 0
    # 0x45d290-0x45d2b1: clear object bytes +0x1d / +0x20
    if _r32(mem, iVar3 + 0x7C) != 0:
        mem[(_r32(mem, iVar3 + 0x7C) + 0x1D) & 0xFFFFFFFF] = 0
    if _r32(mem, iVar3 + 0x7C) != 0:
        mem[(_r32(mem, iVar3 + 0x7C) + 0x20) & 0xFFFFFFFF] = 0

    # --- switch (*(char *)(cb + 0x10c)) ------------------------------
    op = mem[iVar3 + 0x10C] & 0xFF

    if op == 1:
        # 0x45d31b-0x45d33d: record-size accumulation flags
        param_1_v = 0
        local_14 = 0
        local_1c = 0
        if ((((_r32(mem, iVar3 + 0x118) & 0x200) != 0
               or (_r32(mem, iVar3 + 0x11C) & 0x60000000) != 0)
              and (_r32(mem, iVar3 + 0x11C) & 0x1000000) != 0)
             and (_r32(mem, iVar3 + 0x8C) == 0
                  and _r32(mem, iVar3 + 0xF0) == _r32(mem, iVar3 + 0xB0))
             and _r32(mem, iVar3 + 0xF0) == _r32(mem, iVar3 + 0xAC)):
            bVar2 = True

    elif op == 2 or op == 4:
        # 0x45d2f7-0x45d302: param_1 slot = 8; local_14 = 4; local_1c = 1
        param_1_v = 8
        local_14 = 4
        local_1c = 1

    elif op == 3:
        # 0x45d304-0x45d30f: param_1 slot = 2; local_14 = 2; local_1c = 0
        param_1_v = 2
        local_14 = 2
        local_1c = 0

    elif op == 5:
        # 0x45d62f-0x45d6c3: direct device read
        if ((_r32(mem, iVar3 + 0x118) & 0x20000000) != 0
                and _r32(mem, iVar3 + 0x2C) != _r32(mem, iVar3 + 0x34)):
            return epilogue()
        cell8 = [0]
        iVar5 = read_db(_r32(mem, iVar3 + 0xA4), _r32(mem, iVar3 + 0x28),
                        _r32(mem, iVar3 + 0xAC), cell8)
        DVar6 = GetLastError()
        if DVar6 == 0x3E3:
            Sleep(0)
        if iVar5 == 0:
            _w32(mem, iVar3 + 0xA8, DVar6)
            if DVar6 == 0x26:
                return 0xC0000018
            return err_985(DVar6)
        local_8 = cell8[0]
        if local_8 == 0:
            return 0xC0000018
        _w32(mem, iVar3 + 0x2C, _r32(mem, iVar3 + 0x28))
        _w32(mem, iVar3 + 0x34,
             (_r32(mem, iVar3 + 0x28) + local_8) & 0xFFFFFFFF)
        # LAB_0045da1a
        _w32(mem, iVar3 + 0x118, _r32(mem, iVar3 + 0x118) | 0x20000000)
        return epilogue()

    elif op == 6 or op == 7:
        # 0x45d33f-0x45d5fa: terminator-driven record read
        iVar5 = _r32(mem, iVar3 + 0x40)
        local_10 = _r32(mem, iVar3 + 0xAC)
        # cVar4 = ((op != 7) - 1 & 3) + 10  (32-bit arithmetic)
        cVar4 = (((0 if op == 7 else 1) - 1) & 3) + 10
        ch_byte = cVar4 & 0xFF
        param_1_v = (param_1 & 0x00FFFFFF) | ((cVar4 & 0xFF) << 24)
        if iVar5 != 0:
            uVar14 = _r32(mem, iVar3 + 0x8C)
            uVar13 = 0
            while uVar14 != 0 and uVar13 < uVar14:
                if mem[(iVar5 + uVar13) & 0xFFFFFFFF] == ch_byte:
                    iVar9 = (iVar5 + uVar13) & 0xFFFFFFFF
                    if iVar9 != 0:
                        _w32(mem, iVar3 + 0x2C, iVar5)
                        _w32(mem, iVar3 + 0x34, iVar9)
                        _w32(mem, iVar3 + 0x40, (iVar9 + 1) & 0xFFFFFFFF)
                        _w32(mem, iVar3 + 0x8C,
                             ((uVar14 - iVar9) - 1 + _r32(mem, iVar3 + 0x2C))
                             & 0xFFFFFFFF)
                        return epilogue()
                    break
                uVar13 += 1
        # terminator not in pending tail: read loop
        uVar14 = _r32(mem, iVar3 + 0x8C)
        pvVar10 = _r32(mem, iVar3 + 0xA4)
        local_c = 1
        bVar2 = False
        if (pvVar10 == GetStdHandle(0xFFFFFFF6)
                and GetFileType(pvVar10) != 2
                and (mem[iVar3 + 0x120] & 0x40) == 0):
            local_10 = 1
            bVar2 = True
        else:
            bVar2 = False
            local_10 = (local_10 - uVar14) & 0xFFFFFFFF
        if uVar14 != 0:
            _copy_bytes(mem, _r32(mem, iVar3 + 0x28),
                        _r32(mem, iVar3 + 0x40), uVar14)
        local_14 = 0
        iVar5 = (_r32(mem, iVar3 + 0x28) + uVar14) & 0xFFFFFFFF
        while True:
            cell8 = [0]
            iVar9 = read_db(_r32(mem, iVar3 + 0xA4), iVar5, local_10, cell8)
            DVar6 = GetLastError()
            if DVar6 == 0x3E3:
                Sleep(0)
            if iVar9 == 0:
                _w32(mem, iVar3 + 0xA8, DVar6)
                if DVar6 == 0x26:
                    return 0xC0000018
                return err_985(DVar6)
            local_8 = cell8[0]
            if local_8 == 0:
                return 0xC0000018
            if (local_8 < local_10
                    and mem[(local_8 - 1 + iVar5) & 0xFFFFFFFF] != ch_byte
                    and ((_r32(mem, iVar3 + 0x118) & 0x100) != 0
                         or _r32(mem, iVar3 + 0xF4) == 1)):
                mem[(local_8 + iVar5) & 0xFFFFFFFF] = ch_byte
                local_8 = (local_8 + 1) & 0xFFFFFFFF
            iVar9 = 0
            local_1c = 0
            if 0 < _i32(local_8):
                iVar12 = (_r32(mem, iVar3 + 0x28) + local_14 + uVar14) & 0xFFFFFFFF
                while iVar9 < local_8:
                    if mem[(iVar12 + iVar9) & 0xFFFFFFFF] == ch_byte:
                        local_1c = (iVar12 + iVar9) & 0xFFFFFFFF
                        local_c = 0xFFFFFFFF
                        break
                    iVar9 += 1
            local_14 = (local_14 + local_8) & 0xFFFFFFFF
            if local_1c == 0:
                iVar9 = _r32(mem, iVar3 + 0x28)
                if bVar2:
                    if local_c == 0:
                        local_c = 1
                    if _r32(mem, iVar3 + 0xAC) == local_14:
                        iVar12 = (_r32(mem, iVar3 + 0xAC) * 2) & 0xFFFFFFFF
                        cell = [_r32(mem, iVar3 + 0x28)]
                        iVar8 = heap_realloc(iVar12, cell)
                        if iVar8 != 0:
                            return 0xC0000016
                        _w32(mem, iVar3 + 0x28, cell[0])
                        _w32(mem, iVar3 + 0xB0, iVar12)
                        _w32(mem, iVar3 + 0xAC, iVar12)
                elif local_10 == local_8:
                    local_10 = (_r32(mem, iVar3 + 0xAC) * 2) & 0xFFFFFFFF
                    cell = [_r32(mem, iVar3 + 0x28)]
                    iVar12 = heap_realloc(local_10, cell)
                    if iVar12 != 0:
                        return 0xC0000016
                    _w32(mem, iVar3 + 0x28, cell[0])
                    iVar12 = _r32(mem, iVar3 + 0xAC)
                    _w32(mem, iVar3 + 0xB0, local_10)
                    _w32(mem, iVar3 + 0xAC, local_10)
                    local_10 = (local_10 - iVar12) & 0xFFFFFFFF
                    if local_c == 0:
                        local_c = 1
                else:
                    if local_c == 0:
                        return 0xC0000016
                    local_10 = (local_10 - local_8) & 0xFFFFFFFF
                iVar5 = (_r32(mem, iVar3 + 0x28) + (iVar5 - iVar9)
                         + local_8) & 0xFFFFFFFF
            bVar19 = 0 < _i32(local_c)
            local_c = (local_c - 1) & 0xFFFFFFFF
            if not bVar19:
                break
        _w32(mem, iVar3 + 0x2C, _r32(mem, iVar3 + 0x28))
        _w32(mem, iVar3 + 0x34, local_1c)
        _w32(mem, iVar3 + 0x40, (local_1c + 1) & 0xFFFFFFFF)
        iVar5 = ((_r32(mem, iVar3 + 0x28) - local_1c) + local_14 - 1
                 + uVar14) & 0xFFFFFFFF
        # LAB_0045da14
        _w32(mem, iVar3 + 0x8C, iVar5)
        # LAB_0045da1a
        _w32(mem, iVar3 + 0x118, _r32(mem, iVar3 + 0x118) | 0x20000000)
        return epilogue()

    else:
        # 0x45d6c5-0x45d6eb: default
        FUN_00456760(0xC0000008, 2, _S_E_FORRTL_GET_00489DBC, 0x3F0)
        if param_1_v != 0:
            return epilogue()
        # else fall into the common tail

    # --- common tail (LAB_0045d6ec) --------------------------------
    uVar14 = _r32(mem, iVar3 + 0x8C)
    if uVar14 < local_14:
        _copy_bytes(mem, _r32(mem, iVar3 + 0x28),
                    _r32(mem, iVar3 + 0x40), uVar14)
        cell8 = [0]
        iVar5 = read_db(_r32(mem, iVar3 + 0xA4),
                        (_r32(mem, iVar3 + 0x8C) + _r32(mem, iVar3 + 0x28))
                        & 0xFFFFFFFF,
                        (_r32(mem, iVar3 + 0xAC) - _r32(mem, iVar3 + 0x8C))
                        & 0xFFFFFFFF, cell8)
        DVar6 = GetLastError()
        if DVar6 == 0x3E3:
            Sleep(0)
        if iVar5 == 0:
            _w32(mem, iVar3 + 0xA8, DVar6)
            if DVar6 == 0x26:
                return 0xC0000018
            return err_985(DVar6)
        local_8 = cell8[0]
        if local_8 == 0:
            return 0xC0000018
        _w32(mem, iVar3 + 0x8C,
             (_r32(mem, iVar3 + 0x8C) + local_8) & 0xFFFFFFFF)
        _w32(mem, iVar3 + 0x40, _r32(mem, iVar3 + 0x28))
    uVar14 = _r32(mem, iVar3 + 0x8C)
    if uVar14 < local_14:
        return 0xC0000018
    if local_14 == 4:
        puVar1 = _r32(mem, iVar3 + 0x40)
        _rseq = _trace.path("PANSYM_TRACE_RSEQ")
        if _rseq:
            with open(_rseq, "a") as _f:
                _b = bytes(mem.get((puVar1 + k) & 0xFFFFFFFF, 0) & 0xFF
                           for k in range(8))
                _f.write("parse puVar1=0x%x raw=%r c28=0x%x c40=0x%x c8c=%d\n" % (
                    puVar1, _b, _r32(mem, iVar3 + 0x28),
                    _r32(mem, iVar3 + 0x40), _r32(mem, iVar3 + 0x8C)))
        if (mem[iVar3 + 0x11C] & 2) == 0:
            uVar13 = _r32(mem, puVar1)
        else:
            # native byte-reversed dword assemble (0x45d7e8-0x45d7fe)
            uVar13 = ((mem[puVar1] & 0xFF) << 24
                      | (mem[(puVar1 + 1) & 0xFFFFFFFF] & 0xFF) << 16
                      | (mem[(puVar1 + 2) & 0xFFFFFFFF] & 0xFF) << 8
                      | mem[(puVar1 + 3) & 0xFFFFFFFF] & 0xFF)
    elif local_14 == 2:
        puVar1 = _r32(mem, iVar3 + 0x40)
        uVar13 = (_i32(((mem[(puVar1 + 1) & 0xFFFFFFFF] & 0xFF) << 8)
                      | (mem[puVar1] & 0xFF))) & 0xFFFFFFFF
        if (uVar13 == 1
                and mem[(_r32(mem, iVar3 + 0x2C) + 2) & 0xFFFFFFFF] == 0x1A):
            _w32(mem, iVar3 + 0x90,
                 (_r32(mem, iVar3 + 0x90) + 1) & 0xFFFFFFFF)
            _w32(mem, iVar3 + 0x11C, _r32(mem, iVar3 + 0x11C) & 0xFFF7FFFF)
            return 0xC0000018
        uVar15 = uVar13 & 0x80000001
        bVar19 = uVar15 == 0
        if _i32(uVar15) < 0:
            bVar19 = ((uVar15 - 1) | 0xFFFFFFFE) == 0xFFFFFFFF
        if not bVar19:
            param_1_v = (param_1_v + 1) & 0xFFFFFFFF
    else:
        uVar13 = _r32(mem, iVar3 + 0xB0)
    uVar13 = (uVar13 + param_1_v) & 0xFFFFFFFF
    if uVar14 < uVar13:
        if bVar2:
            puVar16 = _r32(mem, iVar3 + 0x80)
        else:
            puVar16 = _r32(mem, iVar3 + 0x28)
        _copy_bytes(mem, puVar16, _r32(mem, iVar3 + 0x40), uVar14)
        if _r32(mem, iVar3 + 0xAC) < uVar13:
            if local_1c == 0:
                return 0xC0000016
            iVar5 = (uVar13 + 4) & 0xFFFFFFFF
            cell = [_r32(mem, iVar3 + 0x28)]
            iVar9 = heap_realloc(iVar5, cell)
            if iVar9 != 0:
                return 0xC0000016
            _w32(mem, iVar3 + 0x28, cell[0])
            puVar16 = _r32(mem, iVar3 + 0x28)
            _w32(mem, iVar3 + 0xB0, iVar5)
            _w32(mem, iVar3 + 0xAC, iVar5)
        cell8 = [0]
        iVar5 = read_db(_r32(mem, iVar3 + 0xA4),
                        (puVar16 + _r32(mem, iVar3 + 0x8C)) & 0xFFFFFFFF,
                        (_r32(mem, iVar3 + 0xAC) - _r32(mem, iVar3 + 0x8C))
                        & 0xFFFFFFFF, cell8)
        DVar6 = GetLastError()
        if DVar6 == 0x3E3:
            Sleep(0)
        if iVar5 == 0:
            _w32(mem, iVar3 + 0xA8, DVar6)
            if DVar6 == 0x26:
                return 0xC0000018
            # LAB_0045d985
            if DVar6 == 0x6D and GetStdHandle(0xFFFFFFF6) == _r32(mem, iVar3 + 0xA4):
                return 0xC0000018
            return 0xC0000027
        local_8 = cell8[0]
        if local_8 == 0:
            return 0xC0000018
        uVar14 = (_r32(mem, iVar3 + 0x8C) + local_8) & 0xFFFFFFFF
        _w32(mem, iVar3 + 0x8C, uVar14)
        _w32(mem, iVar3 + 0x40, _r32(mem, iVar3 + 0x28))
        if bVar2:
            _w32(mem, iVar3 + 0x11C, _r32(mem, iVar3 + 0x11C) | 0x2000000)
        if uVar14 < uVar13:
            return 0xC0000027
    p40 = _r32(mem, iVar3 + 0x40)
    _rseq = _trace.path("PANSYM_TRACE_RSEQ")
    if _rseq:
        with open(_rseq, "a") as _f:
            _f.write("rrd set win c2c=0x%x c34=0x%x len=%d\n" % (
                (p40 + local_14) & 0xFFFFFFFF,
                ((p40 + uVar13) + local_14 - param_1_v) & 0xFFFFFFFF,
                (uVar13 - param_1_v) & 0xFFFFFFFF))
    _w32(mem, iVar3 + 0x2C, (p40 + local_14) & 0xFFFFFFFF)
    iVar5 = (p40 + uVar13) & 0xFFFFFFFF
    _w32(mem, iVar3 + 0x40, iVar5)
    _w32(mem, iVar3 + 0x34,
         ((iVar5 - param_1_v) + local_14) & 0xFFFFFFFF)
    iVar5 = (_r32(mem, iVar3 + 0x8C) - uVar13) & 0xFFFFFFFF
    # LAB_0045da14
    _w32(mem, iVar3 + 0x8C, iVar5)
    # LAB_0045da1a
    _w32(mem, iVar3 + 0x118, _r32(mem, iVar3 + 0x118) | 0x20000000)
    return epilogue()


# Backward-compatible native alias.
FUN_0045d200 = record_read_driver
