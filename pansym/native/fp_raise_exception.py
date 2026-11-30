"""fp_raise_exception — fp-exception EXCEPTION_RECORD builder + RaiseException.
(Pansym98.exe @ 0x477d87; MSVCRT _except1-style helper).

Native address range: 0x477d87 .. 0x47803a (exclusive end), 691 addresses,
66 basic blocks (Ghidra 12.2).
Native signature:  undefined fp_raise_exception(uint *rec, uint *cw,
                      uint mask, uint op, undefined8 *arg1,
                      undefined8 *result)   [__cdecl: 6 stack args, plain
                      RET, caller cleans]
Frame:             PUSH EBP; MOV EBP,ESP; PUSH EBX/ESI/EDI ... POP; LEAVE;
                   RET
Globals touched:   IAT dword [0x0047a038] (KERNEL32.RaiseException import
                   thunk, called)
Calls:            FUN_00478277 (0x478277); FUN_00478285 (0x478285);
                  KERNEL32.RaiseException via CALL dword [0x47a038]
Caller:           0x476a70

What it does (literal):
  MSVCRT fp-exception report/raise helper (the RaiseException wrapper used
  by the fp filter).  `rec` is a 0x54-byte EXCEPTION_RECORD-style buffer:
  builds the exception code from the mask bits in `mask` (0x10->0xc000008f,
  2->0xc0000093, 1->0xc0000091, 4->0xc000008e, 8->0xc0000090, later tests
  overwrite — the LAST matching bit wins), mirrors the fp control word
  *cw and the x87 status word (FUN_00478277) into rec[1..3], packs `op`
  into bits 5..16 of rec[0], stores the two doubles *arg1 / *result into
  rec+0x10 / rec+0x40, clears x87 exceptions (FUN_00478285), then calls
      RaiseException(mask, 0, 1, &rec)      ; [0x47a038]
  On continuation it restores the fp control word *cw from the record
  (exception-enable bits, rounding-control bits, precision bits) and
  stores the double at rec+0x40 back through *result.

Translation notes:
- `rec` is the caller's 40-byte stack buffer (modelled by the caller as
  an object with a dword list `.a`); native writes reach bytes up to
  +0x53, i.e. beyond the 40 bytes, into the caller frame.  The _rec_*
  accessors below read beyond-end as 0 (uninitialized stack — UNRESOLVED)
  and grow the list on write, which models the native frame continuation.
- `cw` is the caller's 16-bit slot object (`.value`): the native slot is
  a full dword whose upper 16 bits are zero (the caller produced it with
  MOVZX), so _cw_get returns value zero-extended and _cw_set truncates to
  16 bits; every mask used here only manipulates bits 0..11.
- `arg1` / `result` are dword-view objects (`.buf.a` list, `.off` dword
  offset) provided by the caller; the native `double *` loads/stores map
  to pairs of dwords at [off], [off+1].  Beyond-end reads are modelled as
  0 (uninitialized stack, UNRESOLVED) and writes grow the list.
- RaiseException is an external import: modelled as a stub that records
  the call and RETURNS, so the post-raise continuation path (reachable
  natively only via EXCEPTION_CONTINUE_EXECUTION) is exercisable.  Native
  semantics live in kernel32.dll.
- The mask `rec[2] & 0x10 -> *cw &= ~1` chain and the two rounding-
  control switch blocks follow the asm block order exactly.
- POLISH NOTE: function renamed fp_raise_exception; FUN_00478277 /
  FUN_00478285 stay deferred raw imports (not yet polished); no
  behavioural change.


Moved from the flat ``port_sync/FUN_00477d87.py`` to
``pansym/native/fp_raise_exception.py`` (deep-refactor step 29k,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_00477d87.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations

import struct

from typing import Any


def _u32(x: int) -> int:
    """Wrap to unsigned 32-bit, modelling x86 32-bit register arithmetic."""
    return x & 0xFFFFFFFF


def _u16(x: int) -> int:
    """Wrap to unsigned 16-bit, modelling x86 16-bit register/memory ops."""
    return x & 0xFFFF


def _dbl(lo: int, hi: int) -> float:
    """Reinterpret (lo, hi) u32 halves as an IEEE-754 double."""
    return struct.unpack("<d", struct.pack("<II", lo & 0xFFFFFFFF, hi & 0xFFFFFFFF))[0]


def _rec_get32(rec: Any, idx: int) -> int:
    """Read dword idx of the `rec` buffer (native uint *rec).

    Reads beyond the caller's 40-byte buffer hit the caller frame;
    modelled as 0 (uninitialized stack) — UNRESOLVED.
    """
    a = rec.a
    return _u32(a[idx]) if idx < len(a) else 0


def _rec_set32(rec: Any, idx: int, v: int) -> None:
    """Write dword idx of the `rec` buffer, growing on overflow.

    Native writes beyond the 40-byte buffer land in the caller's frame;
    the growth models that continuation.
    """
    a = rec.a
    while len(a) <= idx:
        a.append(0)
    a[idx] = _u32(v)


def _rec_get64(rec: Any, idx: int) -> float:
    """Read the double at dword idx (native `undefined8 *` at rec+idx*4)."""
    return _dbl(_rec_get32(rec, idx), _rec_get32(rec, idx + 1))


def _rec_set64(rec: Any, idx: int, v: float) -> None:
    """Write the double at dword idx (native FSTP double)."""
    lo, hi = struct.unpack("<II", struct.pack("<d", float(v)))
    _rec_set32(rec, idx, lo)
    _rec_set32(rec, idx + 1, hi)


def _cw_get(cw: Any) -> int:
    """Read *cw as u32 (native uint *).

    The caller's slot holds a zero-extended 16-bit value (MOVZX in
    FUN_00476a70), so the upper 16 bits of the native dword are 0.
    """
    return _u32(cw.value)


def _cw_set(cw: Any, v: int) -> None:
    """Write *cw; the 16-bit model slot truncates (see _cw_get)."""
    cw.value = _u16(v)


def _cw_and(cw: Any, mask: int) -> None:
    _cw_set(cw, _cw_get(cw) & mask)


def _view_get64(view: Any) -> float:
    """Read the double through a dword view (native `double *`).

    view: object with `.buf.a` (dword list) and `.off` (dword offset), the
    `_I32Ptr` convention of the caller FUN_00476a70.py.
    """
    a = view.buf.a
    lo = _u32(a[view.off]) if view.off < len(a) else 0
    hi = _u32(a[view.off + 1]) if view.off + 1 < len(a) else 0
    # Beyond-end reads hit uninitialized stack (UNRESOLVED), modelled as 0.
    return _dbl(lo, hi)


def _view_set64(view: Any, v: float) -> None:
    """Write the double through a dword view (native FSTP double)."""
    lo, hi = struct.unpack("<II", struct.pack("<d", float(v)))
    a = view.buf.a
    while len(a) <= view.off + 1:
        a.append(0)
    a[view.off] = lo
    a[view.off + 1] = hi


# ---------------------------------------------------------------------------
# External import: KERNEL32.RaiseException via IAT dword [0x0047a038].
# Native semantics live in kernel32.dll (outside the binary).  The stub
# records the call and RETURNS so the post-raise continuation path (native:
# only reachable via EXCEPTION_CONTINUE_EXECUTION) is exercisable.
# ---------------------------------------------------------------------------
KERNEL32_CALLS = []   # log of (dwCode, dwFlags, nArgs, lpArgs) stub calls


def _KERNEL32_RaiseException(dwCode: int, dwFlags: int, nArgs: int, lpArgs: Any) -> None:
    """IAT 0x47a038: RaiseException(dwCode, dwFlags, nArgs, lpArgs)."""
    KERNEL32_CALLS.append((dwCode, dwFlags, nArgs, lpArgs))
    return None


def fp_raise_exception(rec: Any,
                       cw: Any,
                       mask: int,
                       op: int,
                       arg1: Any,
                       result: Any) -> None:
    """Mirror of 0x477d87..0x47803a (see docstring).

    rec:    dword-buffer object (`.a` list) — native `uint *rec`
            (EXCEPTION_RECORD-style buffer, >= 0x54 bytes native).
    cw:     16-bit slot object (`.value`) — native `uint *cw` (fp control
            word slot).
    mask:   int (u32) — native `uint mask` (exception mask; reassigned).
    op:     int (u32) — native `uint op` (packed into bits 5..16).
    arg1:   dword view — native `undefined8 *arg1` (double in).
    result: dword view — native `undefined8 *result` (double in/out).
    Returns: None (void).
    """
    import pansym.native.x87_status_word as _m1               # native 0x478277 (pending raw)
    import pansym.native.x87_status_word_clear as _m2               # native 0x478285 (pending raw)
    FUN_00478277 = getattr(_m1, "FUN_00478277", None)
    FUN_00478285 = getattr(_m2, "FUN_00478285", None)

    saved_mask = _u32(mask)        # 0x477d99: MOV CL,byte [EBP+0x10]

    # 0x477d9e-0x477db4: rec[1] = rec[2] = rec[3] = 0
    _rec_set32(rec, 1, 0)
    _rec_set32(rec, 2, 0)
    _rec_set32(rec, 3, 0)
    mask = _u32(mask)

    # 0x477db5-0x477dc1: TEST CL,0x10; JZ skip -> code 0xc000008f, bit 1
    if (mask & 0x10) != 0:
        mask = 0xC000008F
        _rec_set32(rec, 1, _rec_get32(rec, 1) | 1)
    # 0x477dc2-0x477dce: TEST CL,0x2 -> code 0xc0000093, bit 2
    if (saved_mask & 2) != 0:
        mask = 0xC0000093
        _rec_set32(rec, 1, _rec_get32(rec, 1) | 2)
    # 0x477dcf-0x477ddb: TEST BL,CL (bit 1) -> code 0xc0000091, bit 4
    if (saved_mask & 1) != 0:
        mask = 0xC0000091
        _rec_set32(rec, 1, _rec_get32(rec, 1) | 4)
    # 0x477ddc-0x477de8: TEST CL,0x4 -> code 0xc000008e, bit 8
    if (saved_mask & 4) != 0:
        mask = 0xC000008E
        _rec_set32(rec, 1, _rec_get32(rec, 1) | 8)
    # 0x477de9-0x477df5: TEST CL,0x8 -> code 0xc0000090, bit 0x10
    if (saved_mask & 8) != 0:
        mask = 0xC0000090
        _rec_set32(rec, 1, _rec_get32(rec, 1) | 0x10)

    # 0x477df6-0x477e60: rec[2] bitfield from ~*cw (five dword ops):
    cw_val = _cw_get(cw)
    _rec_set32(rec, 2, _u32(((~cw_val & 1) << 4) | (_rec_get32(rec, 2) & 0xFFFFFFEF)))
    _rec_set32(rec, 2, _u32(((~cw_val & 4) << 1) | (_rec_get32(rec, 2) & 0xFFFFFFF7)))
    _rec_set32(rec, 2, _u32(((~cw_val >> 1) & 4) | (_rec_get32(rec, 2) & 0xFFFFFFFB)))
    _rec_set32(rec, 2, _u32(((~cw_val >> 3) & 2) | (_rec_get32(rec, 2) & 0xFFFFFFFD)))
    _rec_set32(rec, 2, _u32(((~cw_val >> 5) & 1) | (_rec_get32(rec, 2) & 0xFFFFFFFE)))

    # 0x477e61: CALL 0x478277 (FSTSW); TEST BL,AL chain -> rec[3] bits
    status = FUN_00478277()
    result_view = result          # 0x477e66: puVar2 = result
    if (status & 1) != 0:
        _rec_set32(rec, 3, _rec_get32(rec, 3) | 0x10)
    if (status & 4) != 0:
        _rec_set32(rec, 3, _rec_get32(rec, 3) | 8)
    if (status & 8) != 0:
        _rec_set32(rec, 3, _rec_get32(rec, 3) | 4)
    if (status & 0x10) != 0:
        _rec_set32(rec, 3, _rec_get32(rec, 3) | 2)
    if (status & 0x20) != 0:
        _rec_set32(rec, 3, _rec_get32(rec, 3) | 1)

    # 0x477eb7-0x477ef2: rounding control (*cw & 0xc00) -> rec[0]
    rc = _cw_get(cw) & 0xC00
    if rc == 0:
        # 0x477ef6: AND dword [EAX],0xfffffffc
        _rec_set32(rec, 0, _rec_get32(rec, 0) & 0xFFFFFFFC)
    elif rc == 0x400:
        # 0x477ee8: ECX = *rec & 0xfffffffd | 1; store
        _rec_set32(rec, 0, _u32(_rec_get32(rec, 0) & 0xFFFFFFFD | 1))
    elif rc == 0x800:
        # 0x477edc: ECX = *rec & 0xfffffffe | 2; store
        _rec_set32(rec, 0, _u32(_rec_get32(rec, 0) & 0xFFFFFFFE | 2))
    elif rc == 0xC00:
        # 0x477ee2: OR dword [EAX],3
        _rec_set32(rec, 0, _rec_get32(rec, 0) | 3)
    # (rc is masked to 0xc00, so no other case exists; native falls
    #  through to LAB_00477efc for 0xc00 as well)

    # LAB_00477efc — 0x477efc-0x477f34: precision control (*cw & 0x300)
    pc = _cw_get(cw) & 0x300
    if pc == 0:
        # 0x477f27: ECX = *rec & 0xffffffeb | 8; store (LAB_00477f32)
        _rec_set32(rec, 0, _u32(_rec_get32(rec, 0) & 0xFFFFFFEB | 8))
    elif pc == 0x200:
        # 0x477f1a: ECX = *rec & 0xffffffe7 | 4; store
        _rec_set32(rec, 0, _u32(_rec_get32(rec, 0) & 0xFFFFFFE7 | 4))
    elif pc == 0x300:
        # 0x477f22: AND dword [EAX],0xffffffe3
        _rec_set32(rec, 0, _rec_get32(rec, 0) & 0xFFFFFFE3)
    # (pc == 0x100 and unmatched values: no store, native JNZ 0x477f34)

    # 0x477f34-0x477f3f: *rec = (op & 0xfff) << 5 | *rec & 0xfffe001f
    _rec_set32(rec, 0,
               _u32((op & 0xFFF) << 5 | (_rec_get32(rec, 0) & 0xFFFE001F)))

    # 0x477f40-0x477f4b: rec[8] |= 1; rec[8] = rec[8] & 0xffffffe3 | 2
    _rec_set32(rec, 8, _rec_get32(rec, 8) | 1)
    _rec_set32(rec, 8, _u32(_rec_get32(rec, 8) & 0xFFFFFFE3 | 2))
    # 0x477f4c-0x477f53: *(double*)(rec+4) = *arg1  (FLD [EAX]; FSTP [EAX+0x10])
    _rec_set64(rec, 4, _view_get64(arg1))
    # 0x477f54-0x477f6c: rec[0x14] |= 1; & 0xffffffe3 | 2; double store
    _rec_set32(rec, 0x14, _rec_get32(rec, 0x14) | 1)
    _rec_set32(rec, 0x14, _u32(_rec_get32(rec, 0x14) & 0xFFFFFFE3 | 2))
    _rec_set64(rec, 0x10, _view_get64(result))

    # 0x477f6d: CALL 0x478285 (FNSTSW + FNCLEX)
    FUN_00478285()
    # 0x477f72-0x477f82: LEA EAX,[EBP+8]; PUSH EAX; PUSH EBX(1); PUSH 0;
    #                   PUSH dword [EBP+0x10] (mask); CALL [0x47a038]
    _KERNEL32_RaiseException(mask, 0, 1, rec)   # lpArgs = &rec

    # --- post-raise continuation (native: only after CONTINUE_EXECUTION) ---
    # 0x477f88-0x477fd1: restore *cw exception-enable bits from rec[2]
    if (_rec_get32(rec, 2) & 0x10) != 0:
        _cw_and(cw, 0xFFFFFFFE)
    if (_rec_get32(rec, 2) & 8) != 0:
        _cw_and(cw, 0xFFFFFFFB)
    if (_rec_get32(rec, 2) & 4) != 0:
        _cw_and(cw, 0xFFFFFFF7)
    if (_rec_get32(rec, 2) & 2) != 0:
        _cw_and(cw, 0xFFFFFFEF)
    if (_rec_get32(rec, 2) & 1) != 0:
        _cw_and(cw, 0xFFFFFFDF)

    # 0x477fd2-0x478007: rounding control back into *cw (rec[0] & 3)
    rc = _rec_get32(rec, 0) & 3
    if rc == 0:
        _cw_and(cw, 0xFFFFF3FF)
    elif rc == 1:
        _cw_set(cw, _u32(_cw_get(cw) & 0xFFFFF7FF | 0x400))
    elif rc == 2:
        _cw_set(cw, _u32(_cw_get(cw) & 0xFFFFFBFF | 0x800))
    elif rc == 3:
        # 0x477ff9: OR byte [ESI+1],0xc  (byte at offset +1)
        _cw_set(cw,
                (_cw_get(cw) & 0xFF) | (((_cw_get(cw) >> 8) | 0xC) << 8))
    # (fall through to LAB_00478007 in all cases)

    # LAB_00478007 — 0x478007-0x478030: precision control back (*rec>>2 & 7)
    pc = (_rec_get32(rec, 0) >> 2) & 7
    if pc == 0:
        _cw_set(cw, _u32(_cw_get(cw) & 0xFFFFF3FF | 0x300))
    elif pc == 1:
        _cw_set(cw, _u32(_cw_get(cw) & 0xFFFFF3FF | 0x200))
    elif pc == 2:
        _cw_and(cw, 0xFFFFF3FF)
    # (values 3..7: no store — native JNZ 0x478030)

    # LAB_00478030 — 0x478030-0x478038: *result_view = *(double*)(rec+0x10)
    _view_set64(result_view, _rec_get64(rec, 0x10))
    return


# Backward-compatible alias: the raw translation used the FUN_ name.
FUN_00477d87 = fp_raise_exception
