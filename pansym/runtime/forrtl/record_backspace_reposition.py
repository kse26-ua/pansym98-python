"""record_backspace_reposition (FUN_00455430) — FORRTL record backspace /
reposition helper: computes the current record position and, when a
reposition is required, issues SetFilePointer relative to the current file
position and re-anchors the buffer cursors.

Native address range: 0x455430 .. 0x4554ed (exclusive end), 189 addresses,
14 basic blocks (Ghidra 12.2).
Native signature:  undefined4 FUN_00455430(int param_1,int param_2)   [cdecl]
Frame:             PUSH EBP; MOV EBP,ESP; PUSH ESI
Globals touched:   none
Calls:             KERNEL32.SetFilePointer via IAT [0x47a03c];
                   KERNEL32.GetLastError via IAT [0x47a004]
Callers:           0x44cde0 (wseq_lis_write_engine), 0x44e3b0
                   (wseq_lis_complex_item_emit), 0x444f80 (wseq_fmt
                   sibling), 0x450ae0 (wseq_transfer_entry), 0x451020
                   (wseq_transfer_driver), 0x44ee30
                   (for_stop_message_builder), 0x4609c0, 0x44bd90,
                   0x4455e0, 0x44c790 (wseq_lis_acquire), 0x4525b0
                   (wseq_seq_record_prologue).

Translation notes:
- Backspace/reposition helper: computes the current record position iVar4
  (cursor cb[0x34] minus cb[0x2c] offset difference for mode 5 with
  cb[0x118] bit 0x20000000 set; otherwise cb[0x8c]), and when a reposition
  is required (cb[0x118] bit 0x20000000 set or param_2 != 0) issues
  SetFilePointer(cb[0xa4], param_2 - iVar4, &high, FILE_CURRENT=1) when
  cb[0x118] bits 0x800000 are both set, then resets cb[0x40], cb[0x8c] and
  re-anchors cursors cb[0x34]/cb[0x2c] to cb[0x28].
- The 64-bit distance high dword is built as SETNS/DEC on the sign of the
  32-bit difference: 0 when non-negative, 0xffffffff when negative; the
  literal Python renders the same values.
- cb dword fields +0x40 and +0x8c have no slot in the shared _UnitCB model
  (FUN_004467f0); +0xa8 neither.  UNRESOLVED: kept in the module-level side
  dict _CB_SIDE keyed by (id(cb), offset) per the FUN_004541a0 convention.
- KERNEL32 stubs follow the FUN_00476d28 convention: module-local
  _KERNEL32_* functions returning configured placeholder results.


Moved from the flat ``port_sync/FUN_00455430.py`` to
``pansym/runtime/forrtl/record_backspace_reposition.py`` (deep-refactor step 12,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_00455430.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations


def _i32(x: int) -> int:
    """Wrap to signed 32-bit, modelling x86 32-bit register arithmetic."""
    x &= 0xFFFFFFFF
    return x - 0x100000000 if x & 0x80000000 else x


def _u32(x: int) -> int:
    """Unsigned 32-bit view of a value."""
    return x & 0xFFFFFFFF


def _buf_base(p):
    """Normalize a ("PTR", buf, off) tuple / raw bytearray to (buf, off).

    Accepts both the 3-tuple ("PTR", buf, off) cursor shape and the
    bare (buf, off) 2-tuple."""
    if isinstance(p, tuple):
        if len(p) >= 3 and p[0] == "PTR":
            return p[1], p[2]
        return p[0], p[1]
    return p, 0


# UNRESOLVED: side storage for cb dword fields with no _UnitCB slot.
_CB_SIDE = {}


def _get_cb(cb, name: str, off: int) -> int:
    """Read a cb dword field; falls back to the side dict when the shared
    _UnitCB model has no slot for it."""
    if hasattr(cb, name):
        return getattr(cb, name)
    return _CB_SIDE.get((id(cb), off), 0)


def _set_cb(cb, name: str, off: int, val: int) -> None:
    """Write a cb dword field; falls back to the side dict when the shared
    _UnitCB model has no slot for it."""
    if hasattr(cb, name):
        setattr(cb, name, val)
    else:
        _CB_SIDE[(id(cb), off)] = val


# ---------------------------------------------------------------------------
# KERNEL32 imports (external to the binary).  IAT slots:
#   dword [0x47a03c] -> SetFilePointer   dword [0x47a004] -> GetLastError
_KERNEL32_RESULT = {"GetLastError": 0, "SetFilePointer": 0xFFFFFFFF}


def _KERNEL32_GetLastError() -> int:
    """IAT 0x47a004: KERNEL32.GetLastError() -> DWORD (last error code)."""
    return _KERNEL32_RESULT["GetLastError"]


def _KERNEL32_SetFilePointer(hFile, lDistanceToMove, lpDistanceToMoveHigh,
                             dwMoveMethod) -> int:
    """IAT 0x47a03c: KERNEL32.SetFilePointer(hFile, lDistanceToMove,
    lpDistanceToMoveHigh, dwMoveMethod) -> DWORD (new file offset;
    0xffffffff on failure with *lpDistanceToMoveHigh = -1).

    Native semantics live in kernel32.dll; stub returns the configured
    result so the branch structure is exercised.
    """
    return _KERNEL32_RESULT["SetFilePointer"]


def record_backspace_reposition(cb, requested_pos: int) -> int:
    """Mirror of 0x455430..0x4554ec.

    cb: unit control block (see docstring).
    requested_pos: requested absolute record position (0 = none).
    Returns: 0 or 0xc0000026 (-0x3fffffda).
    """
    iVar2 = cb
    # 0x455437-0x455452: iVar4 = (mode==5 && cb[0x118] bit 0x20000000) ?
    #                    cb[0x34] - cb[0x2c] : cb[0x8c]
    if _i32(cb.f10c) == 5 and (_u32(cb.f118) & 0x20000000) != 0:
        iVar4 = _u32(_buf_base(cb.f34)[1]) - _u32(_buf_base(cb.f2c)[1])
    else:
        iVar4 = _i32(_get_cb(cb, "f8C", 0x8C))
    # 0x45545c-0x455468: reposition needed?
    if (_u32(cb.f118) & 0x20000000) != 0 or _i32(requested_pos) != 0:
        # 0x45546a-0x4554a0: SetFilePointer when bits 0x800000 both set
        if (_u32(cb.f118) & 0x800000) == 0x800000:
            # param_1 = (-1 < param_2 - iVar4) - 1  -> high dword of the
            # 64-bit distance: 0xffffffff when negative, 0 otherwise
            # (SETNS CL; DEC ECX in the listing).
            dist = _i32(_u32(requested_pos) - _u32(iVar4))
            hi = 0xFFFFFFFF if dist < 0 else 0
            DVar3 = _KERNEL32_SetFilePointer(cb.fa4, dist, [hi], 1)
            if _u32(DVar3) == 0xFFFFFFFF:
                DVar3 = _KERNEL32_GetLastError()
                _set_cb(iVar2, "fA8", 0xA8, DVar3)
                if _u32(DVar3) != 0:
                    return 0xC0000026
        # 0x4554a0-0x4554c7: reset position state and re-anchor cursors
        _set_cb(iVar2, "f40", 0x40, 0)
        _set_cb(iVar2, "f8C", 0x8C, 0)
        iVar2.f118 = _u32(iVar2.f118) & 0xDFFFFFFF
        iVar2.f34 = iVar2.f28
        iVar2.f2c = iVar2.f28
    # 0x4554e1: return 0
    return 0


# Backward-compat alias: earlier polished modules import the raw name.
FUN_00455430 = record_backspace_reposition
