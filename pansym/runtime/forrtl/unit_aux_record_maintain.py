"""unit_aux_record_maintain (FUN_00459020) — FORRTL unit-cb flag/aux-record
maintenance shim (for_lub_mgt.c): gated on cb[0x118] bit 0x100 and a live
aux record (cb[0x7c], byte +0x1e), dispatches on the unit action opcode
(param_2, range-checked to [1, 0x26]) — a break-only group, a default
error report, and a work group that patches the record buffer's
carriage-control byte, flushes the record via record_carriage_control_flush,
and bumps cb2[0x90]; a second gate on cb[0x120] bit 0x80000 wires the
standard-handle slots for console/print-type actions (Pansym98.exe).

Native address range: 0x459020 .. 0x459192 (exclusive end), 370 addresses,
34 basic blocks (Ghidra 12.2).
Native signature:  undefined4 FUN_00459020(int param_1,undefined4 param_2)
                    [cdecl]
Frame:             PUSH EBP; MOV EBP,ESP; PUSH ESI/EDI
Globals touched:   string literals at 0x489a84 / 0x489aa4
                   ("E:\\forrtl\\build\\for_lub_mgt.c"), switch jump tables
                   at 0x459194 (table) / 0x4591a4 (byte index) and
                   0x4591cc / 0x4591dc
Calls:             record_carriage_control_flush (0x4544c0);
                   error_semantics_dispatch (0x456790);
                   error_report_basic (0x456760);
                   KERNEL32.GetStdHandle via IAT [0x47a048]
Callers:           0x458cb0 (unit_control_block_acquire), 0x4593b0

Translation notes (facts preserved from the literal translation):
- Unit-cb flag/aux-record maintenance shim.  param_1 is a unit control
  block (shared 0x4467f0 _UnitCB field-per-offset model; cb+0xfc has
  no slot and is kept in the module-level side dict _CB_SIDE keyed by
  (id(cb), offset) per the 0x4541a0 convention).  param_2 is a small
  integer opcode (native range-checked to [1, 0x26] via the DEC/JA idiom
  before both jump-table switches).
- First gate (all three conditions per the listing): cb[0x118] bit 0x100
  (native TEST AH,0x1 on the dword at cb+0x118) AND cb[0x7c] non-null AND
  aux-record byte +0x1e non-zero.  The aux record is the shared 0x4555e0
  _Rec7C: byte +0x1e (f1e) and dword +0xc (fc, a cb pointer).
- First switch (jump table 0x459194): break-only cases {4, 0x16, 0x17,
  0x1a, 0x1b, 0x1d, 0x24}; default -> error_report_basic(0xc0000008, 2,
  "E:\\forrtl\\build\\for_lub_mgt.c" @0x489a84, 0x24b); case 0x26 falls
  through into the work group only when aux->fc != param_1.  Work group
  {1,2,3,6,7,8,9,10,0x13,0x14,0x15,0x18,0x19,0x1c,0x1e,0x1f,0x20,0x21,
  0x22,0x23,0x25}: cb2 = aux->fc; if cb2[0x11c] bit 0x4 AND cb2[0x10e]
  == 1, patch record-buffer byte 5 (' ' -> '$' (0x24), '+' -> NUL) and
  clear cb2[0x11c] bit 0x4; iVar2 = record_carriage_control_flush(cb2);
  aux byte +0x1e cleared when cb[0x7c] non-null; non-zero iVar2 -> early
  return error_semantics_dispatch(1, iVar2, iVar2, cb2); else cb2[0x90]++
  and cb2[0x11c] &= 0xfff7ffff.
- Second gate: cb[0x120] bit 0x80000.  Second switch (jump table
  0x4591cc): case 1 break; cases {2,3,0x16,0x1c,0x1e,0x22,0x26} ->
  cb[0xa4] = GetStdHandle(-0xb), cb[0xfc] = 1, return 0; cases {4,7} ->
  GetStdHandle(-0xa), cb[0xfc] = 0, return 0; default ->
  error_report_basic(0xc0000008, 2, str @0x489aa4, 0x278).  All paths end
  returning 0 (EAX XORed at each epilogue).
- KERNEL32 stubs follow the FUN_00476d28 convention: module-local
  _KERNEL32_* functions returning configured placeholder results.
- error_semantics_dispatch and record_carriage_control_flush are imported
  lazily inside the body: error_semantics_dispatch ->
  unit_control_block_acquire -> this module is a module-level import
  cycle (unit_control_block_create convention).
- String literals were read verbatim from the binary (PE image read;
  file offset == VA - 0x400000 in .rdata).


Moved from the flat ``port_sync/FUN_00459020.py`` to
``pansym/runtime/forrtl/unit_aux_record_maintain.py`` (deep-refactor step 11,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_00459020.py``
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


# String literals (read verbatim from the PE image).
S_FORRTL_LUB_MGT_00489A84 = _Ref(0x489A84, "E:\\forrtl\\build\\for_lub_mgt.c")
S_FORRTL_LUB_MGT_00489AA4 = _Ref(0x489AA4, "E:\\forrtl\\build\\for_lub_mgt.c")

# UNRESOLVED: side storage for cb dword fields with no _UnitCB slot
# (cb+0xfc), per the 0x4541a0 convention.
_CB_SIDE = {}

# ---------------------------------------------------------------------------
# KERNEL32 imports (external to the binary).  IAT slot:
#   [0x47a048] GetStdHandle
_KERNEL32_RESULT = {"GetStdHandle": 0}


def _KERNEL32_GetStdHandle(nStdHandle: int) -> int:
    """IAT 0x47a048: KERNEL32.GetStdHandle(nStdHandle) -> HANDLE (stub)."""
    return _KERNEL32_RESULT["GetStdHandle"]


def unit_aux_record_maintain(param_1, param_2: int) -> int:
    """Mirror of 0x459020..0x459191 (see docstring)."""
    # First gate: cb[0x118] bit 0x100 && cb[0x7c] != 0 && aux[+0x1e] != 0
    if (_u32(param_1.f118) & 0x100) != 0:
        aux = param_1.f7c
        if aux is not None and aux.f1e != 0:
            # First switch on param_2 (native jump table 0x459194;
            # DEC/JA range check maps out-of-range to default).
            if param_2 in (4, 0x16, 0x17, 0x1A, 0x1B, 0x1D, 0x24):
                pass  # break
            elif param_2 == 0x26:
                # native CMP dword [aux+0xc], param_1 (pointer compare)
                if aux.fc is param_1:
                    return _second_gate(param_1, param_2)  # native break
                _work_group(param_1, aux)
                if _RET[0] is not _MISS:
                    return _RET[0]
            elif param_2 in (1, 2, 3, 6, 7, 8, 9, 10, 0x13, 0x14, 0x15,
                             0x18, 0x19, 0x1C, 0x1E, 0x1F, 0x20, 0x21,
                             0x22, 0x23, 0x25):
                _work_group(param_1, aux)
                if _RET[0] is not _MISS:
                    return _RET[0]
            else:
                # default: 0x4590fa push sequence
                error_report_basic(0xC0000008, 2, S_FORRTL_LUB_MGT_00489A84,
                                   0x24B)
    return _second_gate(param_1, param_2)


def _second_gate(param_1, param_2: int) -> int:
    """Native 0x459113..0x459191: second gate + switch, returns 0."""
    if (_u32(param_1.f120) & 0x80000) != 0:
        # Second switch on param_2 (native jump table 0x4591cc).
        if param_2 == 1:
            pass  # break
        elif param_2 in (2, 3, 0x16, 0x1C, 0x1E, 0x22, 0x26):
            std_handle = _KERNEL32_GetStdHandle(-0xB)
            param_1.fa4 = std_handle
            _CB_SIDE[(id(param_1), 0xFC)] = 1
            return 0
        elif param_2 in (4, 7):
            std_handle = _KERNEL32_GetStdHandle(-0xA)
            param_1.fa4 = std_handle
            _CB_SIDE[(id(param_1), 0xFC)] = 0
            return 0
        else:
            error_report_basic(0xC0000008, 2, S_FORRTL_LUB_MGT_00489AA4,
                               0x278)
    return 0


def _work_group(param_1, aux) -> None:
    """Native 0x45903a..0x4590f8: shared body of the first-switch work
    cases.  The native early-return value (error_semantics_dispatch
    result) is stored in _RET[0]; _MISS means flow continues to the
    second gate."""
    from pansym.runtime.forrtl.record_carriage_control_flush import record_carriage_control_flush  # lazy: import cycle
    from pansym.runtime.forrtl.error_semantics_dispatch import error_semantics_dispatch  # lazy: imports FUN_00458cb0 -> us

    cb2 = aux.fc
    if (_u32(cb2.f11c) & 4) != 0 and cb2.f10e == 1:
        # 0x459075-0x4590a3: patch record-buffer byte 5, clear bit 0x4
        rec_buf = cb2.f28
        c = rec_buf[5]
        if c == 0x20:
            rec_buf[5] = 0x24
        elif c == 0x2B:
            rec_buf[5] = 0
        cb2.f11c = _u32(cb2.f11c) & 0xFFFFFFFB
    flush_status = record_carriage_control_flush(cb2)
    if param_1.f7c is not None:
        param_1.f7c.f1e = 0  # native *(cb[0x7c] + 0x1e) = 0
    if flush_status != 0:
        _RET[0] = error_semantics_dispatch(1, flush_status, flush_status,
                                           cb2)
        return
    cb2.f90 = cb2.f90 + 1
    cb2.f11c = _u32(cb2.f11c) & 0xFFF7FFFF
    _RET[0] = _MISS


_MISS = object()   # sentinel: native flow reaches the second gate (JMP 0x459113)
_RET = [_MISS]     # native EAX early-return slot for the error_semantics_dispatch path


# Backward-compatible native aliases.
FUN_00459020 = unit_aux_record_maintain
