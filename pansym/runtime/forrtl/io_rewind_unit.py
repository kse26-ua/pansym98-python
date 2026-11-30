"""io_rewind_unit (FUN_0044bd90) — unit rewind/position-to-start driver,
Pansym98.exe (FORRTL).

Native address range: 0x44bd90 .. 0x44bf93 (exclusive end), 515 addresses,
37 basic blocks (Ghidra 12.2).
Native signature:  undefined FUN_0044bd90(int param_1, undefined4 param_2,
                   uint param_3)   [cdecl]
Globals touched:   s_unknown_00483e60 (0x483e60, passed by address to
                   FUN_00456760); KERNEL32 IAT slots [0x47a03c]
                   (SetFilePointer) and [0x47a004] (GetLastError).
Calls:             unit_control_block_acquire (FUN_00458cb0);
                   error_report_basic (FUN_00456760);
                   record_write_funnel (FUN_004554f0);
                   record_backspace_reposition (FUN_00455430);
                   wseq_seq_record_prologue (FUN_004525b0);
                   error_semantics_dispatch (FUN_00456790);
                   unit_detach_forwarder (FUN_00459210);
                   KERNEL32.SetFilePointer / KERNEL32.GetLastError (IAT).
Callers:           0x408ab2, 0x406af4, 0x4018c8, 0x406104.

Verified semantics (preserved from the literal translation):
- First unit_control_block_acquire(param_2, &param_1, param_1, 8) resolves
  (and possibly REPLACES, via the &param_1 out-pointer) the unit control
  block; on status != 0 with param_3 bit0 the low word of the status is
  returned and with bit0 clear error_report_basic is invoked as an error
  reporter (arg3 = -5, matching 0xfffffffb in the native PUSH).
- cb dword fields +0x118/+0x11c/+0x120/+0x90/+0xa4 go through the cb
  accessor API (_UCB get32/set32) when available, else the f-prefixed
  duck-typed slots (f118/f11c/f120/f90/fa4).  +0xa8 and +0xf4 have no
  named slot -> module-local side dict _CB_SIDE keyed by (id(cb), off)
  per the FUN_00455430 convention.
- LAB_0044bf3c tail: the native listing stores [0x118] twice
  (AND 0xfff7ffff then AND 0xfdceffff on the already-masked value); the
  Ghidra pseudo folds this to a single store of (uVar5 & 0xfdc6ffff),
  which is the same value ((0xfff7ffff & 0xfdceffff) == 0xfdc6ffff).
  Both stores are rendered literally below.
- KERNEL32 stubs follow the FUN_00455430 convention: module-local
  _KERNEL32_* functions returning configured placeholder results.

Model notes: param_1 MAY BE REPLACED by the acquire out-pointer; after
the acquire it is the _UCB object.  param_2 is the unit number /
descriptor; param_3 is the uint control flags dword (bit0 tested
repeatedly; bit0x13 of cb+0x118 <- param_3 bit0).


Moved from the flat ``port_sync/FUN_0044bd90.py`` to
``pansym/runtime/forrtl/io_rewind_unit.py`` (deep-refactor step 11,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_0044bd90.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations

U32 = 0xFFFFFFFF


def _u32(x: int) -> int:
    """Unsigned 32-bit view of a value."""
    return x & U32


def _i32(x: int) -> int:
    """Wrap to signed 32-bit, modelling x86 32-bit register arithmetic."""
    x &= U32
    return x - 0x100000000 if x & 0x80000000 else x


class _Ref:
    """Address-of marker for unknown native data/globals."""

    def __init__(self, addr: int, note: str = ""):
        self.addr = addr
        self.note = note

    def __repr__(self):
        return "_Ref(0x%08x)" % self.addr


# s_unknown_00483e60 (0x483e60): unknown data block passed by address to
# error_report_basic as the error-context argument.
S_UNKNOWN_00483E60 = _Ref(0x483E60, "unknown")

# UNRESOLVED: side storage for cb dword fields with no named slot.
_CB_SIDE: dict = {}


def _cb_get32(cb, name: str, off: int) -> int:
    """Read a cb dword field (accessor API, f-prefixed slot, side dict)."""
    if hasattr(cb, "get32"):
        return cb.get32(off) & U32
    if hasattr(cb, name):
        return getattr(cb, name) & U32
    return _CB_SIDE.get((id(cb), off), 0)


def _cb_set32(cb, name: str, off: int, val: int) -> None:
    """Write a cb dword field (accessor API, f-prefixed slot, side dict)."""
    if hasattr(cb, "set32"):
        cb.set32(off, val)
    elif hasattr(cb, name):
        setattr(cb, name, val & U32)
    else:
        _CB_SIDE[(id(cb), off)] = val & U32


# ---------------------------------------------------------------------------
# KERNEL32 imports (external to the binary).  IAT slots:
#   dword [0x47a03c] -> SetFilePointer   dword [0x47a004] -> GetLastError
_KERNEL32_RESULT = {"GetLastError": 0, "SetFilePointer": 0xFFFFFFFF}


def _KERNEL32_GetLastError() -> int:
    """IAT 0x47a004: KERNEL32.GetLastError() -> DWORD (last error code)."""
    return _KERNEL32_RESULT["GetLastError"]


def _KERNEL32_SetFilePointer(hFile, lDistanceToMove, lpDistanceToMoveHigh,
                             dwMoveMethod):
    """IAT 0x47a03c: KERNEL32.SetFilePointer(hFile, lDistanceToMove,
    lpDistanceToMoveHigh, dwMoveMethod) -> DWORD (new file offset;
    0xffffffff on failure).

    Native semantics live in kernel32.dll; stub returns the configured
    result so the branch structure is exercised.
    """
    # Real-file rewind: delegate to kernel32_io's implementation (the
    # native call repositions the unit's file handle to the beginning).
    import pansym.native.kernel32 as kernel32_io
    return kernel32_io.SetFilePointer(hFile, lDistanceToMove,
                                      lpDistanceToMoveHigh, dwMoveMethod)


def io_rewind_unit(param_1, param_2, param_3) -> int:
    """Mirror of 0x44bd90..0x44bf92.

    param_1: unit control block (see header); MAY BE REPLACED by
             unit_control_block_acquire through the &param_1 out-pointer.
    param_2: unit number / descriptor passed to the acquire.
    param_3: uint control flags (bit0 tested repeatedly).
    Returns: uint status (EAX).
    """
    from pansym.runtime.forrtl.unit_control_block_acquire import unit_control_block_acquire  # native 0x458cb0
    from pansym.runtime.forrtl.error_report_basic import error_report_basic          # native 0x456760
    from pansym.runtime.forrtl.write import record_write_funnel         # native 0x4554f0
    from pansym.runtime.forrtl.record_backspace_reposition import record_backspace_reposition  # native 0x455430
    from pansym.runtime.forrtl.wseq_seq_record_prologue import wseq_seq_record_prologue    # native 0x4525b0
    from pansym.runtime.forrtl.error_semantics_dispatch import error_semantics_dispatch    # native 0x456790
    from pansym.runtime.forrtl.unit_detach_forwarder import unit_detach_forwarder       # native 0x459210

    # 0x44bd96-0x44bdb6: uVar1 = param_2; uVar2 = acquire(param_2,
    #                    &param_1, param_1, 8); uVar5 = param_3
    uVar1 = param_2
    from pansym.runtime.forrtl.unit_control_block_acquire import as_link_cell
    param_1 = as_link_cell(param_1)
    param_1_slot = [param_1]  # native &param_1 (LEA ECX,[EBP+0x8])
    uVar2 = unit_control_block_acquire(param_2, param_1_slot, param_1, 8)
    param_1 = param_1_slot[0]
    uVar5 = _u32(param_3)
    if uVar2 != 0:
        # 0x44bdba-0x44bdc0: TEST BL,0x1; JZ 0x44bdc0
        if (uVar5 & 1) != 0:
            # 0x44bdbc-0x44bdc2: AND EAX,0xffff; epilogue
            return uVar2 & 0xFFFF
        # 0x44bdc4-0x44bdce: PUSH s_unknown; PUSH -5; PUSH 2; PUSH EAX;
        #                    CALL error_report_basic
        error_report_basic(uVar2, 2, -5, S_UNKNOWN_00483E60)
    # 0x44bdd2-0x44bddc: record_write_funnel(param_1, 0, 0)
    record_write_funnel(param_1, 0, 0)
    # 0x44bddc-0x44bdf0: *(uint*)(param_1+0x118) =
    #   ((param_3 & 1) << 0x13) | (*(uint*)(param_1+0x118) & 0xfff7ffff)
    _cb_set32(param_1, "f118", 0x118,
              ((uVar5 & 1) << 0x13) | (_cb_get32(param_1, "f118", 0x118)
                                       & 0xFFF7FFFF))
    # 0x44bdf0-0x44bdf6: uVar5 = *(uint*)(param_1+0x118); TEST CL,0x1
    uVar5 = _cb_get32(param_1, "f118", 0x118)
    if (uVar5 & 1) == 0:
        # 0x44bdf6: JZ 0x44bf3c -> LAB_0044bf3c tail
        return _lab_0044bf3c(param_1, uVar1)
    # 0x44bdf8-0x44be2b: enter the reposition attempt only when
    #   (uVar5 & 0xc00) != 0  OR  ((uVar5 & 0x1000) != 0 AND
    #   (*(param_1+0x11c) & 0x8000000) != 0)
    if ((uVar5 & 0xC00) != 0
            or ((uVar5 & 0x1000) != 0
                and (_cb_get32(param_1, "f11c", 0x11C) & 0x8000000) != 0)):
        # 0x44be2e-0x44be3a: iVar3 = record_backspace_reposition(param_1, 0)
        iVar3 = record_backspace_reposition(param_1, 0)
        # 0x44be3c: TEST EAX,EAX; JNZ 0x44bea5 (skip to error tail)
        if iVar3 == 0:
            # 0x44be46-0x44be4c: if (*(param_1+0x120) & 0x1000) != 0
            if (_cb_get32(param_1, "f120", 0x120) & 0x1000) != 0:
                # 0x44be50-0x44be56: iVar3 = wseq_seq_record_prologue(param_1)
                iVar3 = wseq_seq_record_prologue(param_1)
                # 0x44be5c: TEST EAX,EAX; JZ 0x44be69
                if iVar3 != 0:
                    # 0x44be5e-0x44be6c: return error_semantics_dispatch(
                    #   1, iVar3, iVar3, param_1)
                    return error_semantics_dispatch(1, iVar3, iVar3, param_1)
                # 0x44be69-0x44be74: *(param_1+0x120) &= 0xffffefff
                _cb_set32(param_1, "f120", 0x120,
                          _cb_get32(param_1, "f120", 0x120) & 0xFFFFEFFF)
            # 0x44be7e-0x44be8b: DVar4 = SetFilePointer(
            #   *(HANDLE*)(param_1+0xa4), 0, 0, 0)
            DVar4 = _KERNEL32_SetFilePointer(
                _cb_get32(param_1, "fa4", 0xA4), 0, None, 0)
            # 0x44be91: CMP EAX,-0x1
            if _u32(DVar4) != 0xFFFFFFFF:
                # 0x44bec1-0x44bec6: *(undefined4*)(param_1+0x90) = 1
                _cb_set32(param_1, "f90", 0x90, 1)
                # 0x44bec6-0x44bed1: *(param_1+0x11c) &= 0xfff7ffff
                _cb_set32(param_1, "f11c", 0x11C,
                          _cb_get32(param_1, "f11c", 0x11C) & 0xFFF7FFFF)
                # 0x44bed1-0x44bedb: *(param_1+0x118) &= 0xfffffbff
                _cb_set32(param_1, "f118", 0x118,
                          _cb_get32(param_1, "f118", 0x118) & 0xFFFFFBFF)
                # 0x44bede-0x44beeb: if (*(int*)(param_1+0xf4) == 7)
                if _i32(_cb_get32(param_1, "fF4", 0xF4)) == 7:
                    # 0x44beeb-0x44bef6: *(param_1+0x120) |= 0x20
                    _cb_set32(param_1, "f120", 0x120,
                              _cb_get32(param_1, "f120", 0x120) | 0x20)
                # 0x44bef9-0x44bf13: if ((*(param_1+0x11c) & 0x8000000)
                #   == 0 || (*(param_1+0x118) & 0x1000) == 0)
                if ((_cb_get32(param_1, "f11c", 0x11C) & 0x8000000) == 0
                        or (_cb_get32(param_1, "f118", 0x118) & 0x1000) == 0):
                    # 0x44bf1f-0x44bf27: *(param_1+0x118) |= 0x80000000
                    _cb_set32(param_1, "f118", 0x118,
                              _cb_get32(param_1, "f118", 0x118) | 0x80000000)
                # goto LAB_0044bf3c
                return _lab_0044bf3c(param_1, uVar1)
            # 0x44be99-0x44bea5: DVar4 = GetLastError();
            #                   *(DWORD*)(param_1+0xa8) = DVar4
            DVar4 = _KERNEL32_GetLastError()
            _cb_set32(param_1, "fA8", 0xA8, DVar4)
    # 0x44bea5-0x44beb9 (error tail): return error_semantics_dispatch(
    #   1, 0xc0000014, 0xc0000014, param_1)
    return error_semantics_dispatch(1, 0xC0000014, 0xC0000014, param_1)


def _lab_0044bf3c(param_1, uVar1) -> int:
    """LAB_0044bf3c shared tail (0x44bf3c..0x44bf92)."""
    from pansym.runtime.forrtl.error_semantics_dispatch import error_semantics_dispatch  # native 0x456790
    from pansym.runtime.forrtl.unit_detach_forwarder import unit_detach_forwarder     # native 0x459210

    # 0x44bf3c-0x44bf4c: uVar5 = *(uint*)(param_1+0x118); two masked stores
    #   ([0x118] = uVar5 & 0xfff7ffff, then [0x118] = uVar5 & 0xfdc6ffff --
    #   the second store overwrites the first; the pseudo folds them, the
    #   value is identical).  Both stores kept verbatim.
    uVar5 = _cb_get32(param_1, "f118", 0x118)
    _cb_set32(param_1, "f118", 0x118, uVar5 & 0xFFF7FFFF)
    _cb_set32(param_1, "f118", 0x118, uVar5 & 0xFDC6FFFF)
    # 0x44bf4c-0x44bf54: *(param_1+0x11c) &= 0xfffffddf
    _cb_set32(param_1, "f11c", 0x11C,
              _cb_get32(param_1, "f11c", 0x11C) & 0xFFFFFDDF)
    # 0x44bf57-0x44bf5f: iVar3 = unit_detach_forwarder(uVar1)
    iVar3 = unit_detach_forwarder(uVar1)
    # 0x44bf64: TEST EAX,EAX; JZ 0x44bf8d
    if iVar3 == 0:
        # 0x44bf8d-0x44bf92: return 0
        return 0
    # 0x44bf66-0x44bf78: return error_semantics_dispatch(0, iVar3, iVar3,
    #                    param_1)
    return error_semantics_dispatch(0, iVar3, iVar3, param_1)


# Backward-compatible native alias (pre-aliased name; registry keeps both).
FUN_0044bd90 = io_rewind_unit
