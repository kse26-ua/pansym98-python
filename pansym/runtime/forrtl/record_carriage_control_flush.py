"""record_carriage_control_flush (FUN_004544c0) — FORRTL for_put.c record
terminator with carriage-control post-processing: pads / length-prefixes
the record per the cb[0x10c] access mode, applies the cb[0x10e] cc-mode
dispatch (none / Fortran cc character in buffer byte [5] / list-driven
LF), writes the record and post-processes (last-error slot, optional
SetEndOfFile).

Native address range: 0x4544c0 .. 0x4553c2 (exclusive end), 3842 addresses,
400 basic blocks (Ghidra 12.2).
Native signature:  int FUN_004544c0(int param_1)   [cdecl]
Frame:             PUSH EBP; MOV EBP,ESP; PUSH ECX ([EBP-4] slot); PUSH
                   EBX/ESI/EDI
Globals touched:   DAT_0060795c (0x60795c, registered
                   g_user_exit_hook_present; in this for_put.c path it is
                   the CRT/console-routing mode flag),
                   s_E__forrtl_build_for_put_c_0048416c (0x48416c,
                   for_put.c source-path string, kept as SRC ref).
Calls:             record_write_funnel (0x4554f0); FUN_00456790 (0x456790);
                   FUN_00456760 (0x456760); FUN_0045b710 (0x45b710);
                   KERNEL32.GetLastError via IAT [0x47a004];
                   KERNEL32.SetEndOfFile via IAT [0x47a040]
Callers:           0x44cde0 (wseq_lis_write_engine), 0x459020, 0x44e3b0
                   (wseq_lis_complex_item_emit), 0x44ee30
                   (for_stop_message_builder), 0x4609c0, 0x45dc00,
                   0x4455e0, 0x44c790 (wseq_lis_acquire).

Translation notes:
- Record terminator / carriage-control flush: computes the record length
  uVar9 as the offset of cursor cb[0x3c] (else cb[0x2c]) from the record
  base cb[0x30] (else cb[0x28]) — a raw-address subtraction in the native
  code, modelled as an offset difference; grows the buffer via FUN_0045b710
  when length +4 exceeds cb[0xac] (skipped for access mode 1); runs the
  access-mode switch on cb[0x10c] (space pad / length prefixes / CR LF /
  CR), then the carriage-control post-processing selected by cb[0x10e]
  (0 = none, 1 = Fortran cc character in buffer byte [5], 2 = list-driven
  LF), and finally writes the record through record_write_funnel with the
  usual cb[0x118] bit 0x4000000 clear, GetLastError into cb[0xa8] on a -1
  write (return 0xC0000026 = -0x3fffffda), and optional SetEndOfFile when
  cb[0x118] bit 0x80000000 was set.
- Mode 2/4 length prefixes use AL/AH/byte-slot juggling; _store32
  reproduces the exact little-endian (cb[0x11c] bit 0x2 clear) /
  big-endian (bit set) byte placement verified against the listing
  (0x45466d..0x454701, 0x454704..0x454742).
- The recurring flag tail  R  = (cb[0xf4] != 1 && (g_user_exit_hook_present == 0 ||
  (((cb[0x120] & 0x40) == 0 || cb[0xfc] != -6) && cb[0xfc] != 1 &&
    cb[0xfc] != 2)))  and  P  = ((cb[0x11c] & 0x100) == 0 || R)  are
  factored into _cond_r/_cond_p; every use site was checked against the
  listing jump targets.
- The aux record at cb[0x7c] is the shared FUN_004455e0 _Rec7C
  (slots f1e/f1f/fc only).  Fields +0x1c, +0x1d, +0x20 (bytes) and +0x10
  (dword, receives the cb pointer itself) have no slot: UNRESOLVED, kept
  in the module-level side dict _R7C_SIDE keyed by (id(rec), offset).
  Native stores without a preceding null check would fault on cb[0x7c]==0;
  the helpers no-op on None (Ghidra shows the runtime guarantees non-null
  on those paths) — noted per site.
- cb dword fields +0xa8, +0xac, +0xf4, +0xfc have no slot in the shared
  _UnitCB model (FUN_004467f0); kept in _CB_SIDE keyed by (id(cb), offset)
  per the FUN_004541a0 convention.
- KERNEL32 stubs follow the FUN_00476d28 convention: module-local
  _KERNEL32_* functions returning configured placeholder results.
- Inner-switch gotos (LAB_0045515e/0x455164, joined_r0x00455046,
  LAB_00455278, LAB_00455332) are modelled with the flags
  _to_55278 / _flush_direct.


Moved from the flat ``port_sync/FUN_004544c0.py`` to
``pansym/runtime/forrtl/record_carriage_control_flush.py`` (deep-refactor step 12,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_004544c0.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations

from pansym.runtime.forrtl.write import record_write_funnel  # native 0x4554f0 (this batch)
from pansym.runtime.forrtl.error_semantics_dispatch import FUN_00456790  # native 0x456790 (pending)
from pansym.runtime.forrtl.error_report_basic import FUN_00456760  # native 0x456760 (pending)
from pansym.runtime.forrtl.write import FUN_0045b710  # native 0x45b710 (pending)


class _Ref:
    """Opaque native address marker (string literal in .rdata)."""
    __slots__ = ("addr", "note")

    def __init__(self, addr: int, note: str = ""):
        self.addr = addr
        self.note = note

    def __repr__(self):
        return f"_Ref(0x{self.addr:08x})"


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


def _store32(buf, off: int, val: int, big: bool) -> None:
    """Native 4-byte store with AL/AH/byte-slot juggling: little-endian
    when big is False, big-endian when True (see FUN_004541a0)."""
    v = _u32(val)
    if big:
        buf[off] = (v >> 24) & 0xFF
        buf[off + 1] = (v >> 16) & 0xFF
        buf[off + 2] = (v >> 8) & 0xFF
        buf[off + 3] = v & 0xFF
    else:
        buf[off] = v & 0xFF
        buf[off + 1] = (v >> 8) & 0xFF
        buf[off + 2] = (v >> 16) & 0xFF
        buf[off + 3] = (v >> 24) & 0xFF


SRC_REF_FORRTL_FOR_PUT_C_0048416C = _Ref(0x48416C, "E:\\forrtl_build\\for_put.c")

# DAT_0060795c (0x60795c): int32 mode flag (module-level cell, native initial
# value not present in the export artifacts -> zero placeholder).
# Registered name g_user_exit_hook_present (for_stop.c role); here it gates
# the CRT/console routing paths of for_put.c.
g_user_exit_hook_present = [0]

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


# UNRESOLVED: side storage for _Rec7C byte/dword fields with no slot
# (+0x1c, +0x1d, +0x20 bytes; +0x10 dword).
_R7C_SIDE = {}


def _r7c_get(rec, off: int) -> int:
    """Read an aux-record field; no-op (returns 0) when rec is None, which
    the native code would fault on (runtime guarantees non-null)."""
    if rec is None:
        return 0
    if off == 0x1E and hasattr(rec, "f1e"):
        return rec.f1e
    if off == 0x1F and hasattr(rec, "f1f"):
        return rec.f1f
    if off == 0x0C and hasattr(rec, "fc"):
        return rec.fc
    return _R7C_SIDE.get((id(rec), off), 0)


def _r7c_set(rec, off: int, val) -> None:
    """Write an aux-record field; no-op when rec is None (native would
    fault; runtime guarantees non-null on unchecked stores)."""
    if rec is None:
        return
    if off == 0x1E and hasattr(rec, "f1e"):
        rec.f1e = val
        return
    if off == 0x1F and hasattr(rec, "f1f"):
        rec.f1f = val
        return
    _R7C_SIDE[(id(rec), off)] = val


def _cond_r(cb) -> bool:
    """Native recurring tail:
      (cb[0xf4] != 1) &&
      (g_user_exit_hook_present == 0 ||
       (((cb[0x120] & 0x40) == 0 || cb[0xfc] != -6) &&
        cb[0xfc] != 1 && cb[0xfc] != 2))"""
    if _i32(_get_cb(cb, "fF4", 0xF4)) == 1:
        return False
    if g_user_exit_hook_present[0] == 0:
        return True
    if (_u32(cb.f120) & 0x40) != 0 and _i32(_get_cb(cb, "fFC", 0xFC)) == -6:
        return False
    if _i32(_get_cb(cb, "fFC", 0xFC)) in (1, 2):
        return False
    return True


def _cond_p(cb) -> bool:
    """Native recurring head:  (cb[0x11c] & 0x100) == 0 || _cond_r(cb)."""
    return (_u32(cb.f11c) & 0x100) == 0 or _cond_r(cb)


# ---------------------------------------------------------------------------
# KERNEL32 imports (external to the binary).  IAT slots:
#   dword [0x47a004] -> GetLastError   dword [0x47a040] -> SetEndOfFile
_KERNEL32_RESULT = {"GetLastError": 0, "SetEndOfFile": 1}


def _KERNEL32_GetLastError() -> int:
    """IAT 0x47a004: KERNEL32.GetLastError() -> DWORD (last error code)."""
    return _KERNEL32_RESULT["GetLastError"]


def _KERNEL32_SetEndOfFile(hFile) -> int:
    """IAT 0x47a040: KERNEL32.SetEndOfFile(hFile) -> BOOL.

    Native semantics live in kernel32.dll; stub returns the configured
    result (nonzero = success) so the branch structure is exercised.
    """
    return _KERNEL32_RESULT["SetEndOfFile"]


def record_carriage_control_flush(cb) -> int:
    """Mirror of 0x4544c0..0x4553c1.

    cb: unit control block (see docstring).
    Returns: 0, an error status (0xC0000026 = -0x3fffffda), or the
    FUN_00456790 result on the grow-failure path.
    """
    iVar5 = cb
    # 0x4544cd-0x4544d6: puVar11 = cb[0x3c] ? cb[0x3c] : cb[0x2c]
    puVar11 = cb.f3c
    if puVar11 is None:
        puVar11 = cb.f2c
    # 0x4544d9-0x4544e2: iVar4 = cb[0x30] ? cb[0x30] : cb[0x28]
    iVar4 = cb.f30
    if _i32(iVar4 if iVar4 is not None else 0) == 0:
        iVar4 = cb.f28
    # 0x4544e2-0x4544ea: uVar9 = puVar11 - iVar4 (offset difference in the
    #                    ("PTR",buf,off) model); uVar10 = uVar9 + 4
    uVar9 = _u32(_buf_base(puVar11)[1]) - _u32(_buf_base(iVar4)[1])
    uVar10 = uVar9 + 4
    # 0x4544ea-0x45453a: grow check (CMP uVar10,cb[0xac]; JBE skip;
    #                    mode==1 skip; two FUN_0045b710 grows; error)
    if _u32(uVar10) > _u32(_get_cb(cb, "fAC", 0xAC)) and \
            (_i32(cb.f10c) & 0xFF) != 1:
        iVar4 = FUN_0045b710(cb, 0x200)
        if _i32(iVar4) != 0:
            iVar4 = FUN_0045b710(iVar5, 4)
            if _i32(iVar4) != 0:
                iVar5 = FUN_00456790(1, 0xC0000042, 0xC0000042, iVar5)
                return iVar5
    # 0x45453a-..: switch (cb[0x10c])  (MOVSX; DEC EAX; 7-entry table)
    m = _i32(cb.f10c) & 0xFF
    if m == 1:
        # 0x45455e-0x4545a8: pad with spaces up to cb[0xb0]
        if _u32(uVar9) < _u32(cb.fb0):
            uVar9 = _u32(cb.fb0) - uVar9
            wbuf, woff = _buf_base(puVar11)
            cnt = uVar9 >> 2
            while cnt != 0:
                wbuf[woff:woff + 4] = b"\x20\x20\x20\x20"
                woff += 4
                cnt -= 1
            cnt = uVar9 & 3
            while cnt != 0:
                wbuf[woff:woff + 1] = b"\x20"
                woff += 1
                cnt -= 1
            uVar9 = _u32(cb.fb0)
        # 0x4545a8-0x454632: optional CR LF before the end of the record
        if ((((_u32(cb.f11c) & 0x8000000) != 0 and
              (_u32(cb.f118) & 0x100) != 0 and
              (_u32(cb.f118) & 0x1000) != 0 and
              (_i32(cb.f10e) & 0xFF) != 1 and
              (_u32(cb.f11c) & 4) == 0)) and
                (cb.f7c is None or _r7c_get(cb.f7c, 0x1E) == 0
                 or _cond_r(cb))):
            if _i32(cb.f30 if cb.f30 is not None else 0) == 0:
                wbuf, woff = _buf_base(cb.f28)
            else:
                wbuf, woff = _buf_base(cb.f30)
            wbuf[woff + uVar9 - 2] = 0x0D
            wbuf[woff + uVar9 - 1] = 0x0A
    elif m == 2 or m == 4:
        # 0x454632-0x454742: two 4-byte length prefixes (header at the
        #                    record base, trailer at the cursor), endianness
        #                    from cb[0x11c] bit 0x2; uVar9 = uVar10
        big = (_u32(cb.f11c) & 2) != 0
        iVar4 = _i32(uVar9) - 4
        if _i32(cb.f30 if cb.f30 is not None else 0) == 0:
            hbuf, hoff = _buf_base(cb.f28)
        else:
            hbuf, hoff = _buf_base(cb.f30)
        _store32(hbuf, hoff, iVar4, big)
        wbuf, woff = _buf_base(cb.f2c)
        _store32(wbuf, woff, iVar4, big)
        uVar9 = uVar10
    elif m == 5:
        # 0x454748: break
        pass
    elif m == 6:
        # 0x45474e-0x4547a8: optional CR LF
        if ((_i32(cb.f10e) & 0xFF) != 1 and (_u32(cb.f11c) & 4) == 0 and
                (cb.f7c is None or _r7c_get(cb.f7c, 0x1E) == 0
                 or _cond_r(cb))):
            if _i32(cb.f30 if cb.f30 is not None else 0) == 0:
                wbuf, woff = _buf_base(cb.f28)
            else:
                wbuf, woff = _buf_base(cb.f30)
            wbuf[woff + uVar9] = 0x0D
            wbuf[woff + uVar9 + 1] = 0x0A
            uVar9 = _u32(uVar9) + 2
    elif m == 7:
        # 0x4547ae-0x4547f6: optional CR
        if ((_i32(cb.f10e) & 0xFF) != 1 and (_u32(cb.f11c) & 4) == 0 and
                (cb.f7c is None or _r7c_get(cb.f7c, 0x1E) == 0
                 or _cond_r(cb))):
            if _i32(cb.f30 if cb.f30 is not None else 0) == 0:
                wbuf, woff = _buf_base(cb.f28)
            else:
                wbuf, woff = _buf_base(cb.f30)
            wbuf[woff + uVar9] = 0x0D
            uVar9 = _u32(uVar9) + 1
    else:
        # 0x4547fc-0x45480d: FUN_00456760(0xc0000008, 2, s, 0x321)
        FUN_00456760(0xC0000008, 2, SRC_REF_FORRTL_FOR_PUT_C_0048416C, 0x321)
    # 0x45480d-0x454818: puVar14 = cb[0x30]; puVar13 = puVar14 ? : cb[0x28]
    puVar14 = cb.f30
    puVar13 = puVar14
    if puVar14 is None:
        puVar13 = cb.f28
    # Flags emulating the forward gotos out of the carriage-control block.
    _flush_direct = False    # goto LAB_00455332 (skip the +0x20 epilogue)
    _to_55278 = False        # goto LAB_00455278 (rec[0x20] = 1, then flush)
    if (_i32(cb.f10e) & 0xFF) == 1:
        # 0x45481e-0x45483d: uVar10 = uVar9==5 ? 6 : uVar9; puVar1 = base;
        #                    puVar13 = base+4; uVar9 = uVar10-4
        uVar10 = uVar9
        if _u32(uVar9) == 5:
            uVar10 = 6
        puVar1 = puVar14
        if puVar1 is None:
            puVar1 = cb.f28
        bbuf, boff = _buf_base(puVar1)
        puVar13 = (bbuf, boff + 4)
        uVar9 = _u32(uVar10) - 4
        if puVar14 is None:
            puVar14 = cb.f28
        # 0x454843-0x45484e: switch (base buffer byte [5])
        c = bbuf[boff + 5]
        if c == 0:
            # 0x4548d2-0x45492e
            if _cond_p(cb):
                puVar13 = (bbuf, boff + 6)
                uVar9 = _u32(uVar10) - 6
                rec = cb.f7c
                if rec is not None:
                    _r7c_set(rec, 0x1C, 0)
                _r7c_set(cb.f7c, 0x1D, 1)      # unchecked native store
                _r7c_set(cb.f7c, 0x10, cb)  # unchecked native store
                iVar4 = cb.f7c
            else:
                iVar4 = cb.f7c
                if iVar4 is not None and _r7c_get(iVar4, 0x1E) != 0:
                    # LAB_0045515e -> LAB_00455164
                    puVar13 = (bbuf, boff + 6)
                    uVar9 = _u32(uVar10) - 6
                    _r7c_set(iVar4, 0x1C, 0)
                    if cb.f7c is not None:
                        _r7c_set(cb.f7c, 0x1D, 0)
                    _r7c_set(cb.f7c, 0x20, 1)
                    _flush_direct = True
                else:
                    puVar13 = (bbuf, boff + 6)
                    uVar9 = _u32(uVar10) - 6
                    if iVar4 is not None:
                        _r7c_set(iVar4, 0x1C, 0)
                    _r7c_set(cb.f7c, 0x1D, 1)    # unchecked native store
                    _r7c_set(cb.f7c, 0x10, cb)  # unchecked native store
                    iVar4 = cb.f7c
        elif c == 0x24:
            # 0x454b78-0x454c4f  ('$')
            if _cond_p(cb):
                iVar4 = cb.f7c
                if iVar4 is None or (
                        _r7c_get(iVar4, 0x1C) == 0 and
                        (iVar4 is None or _r7c_get(iVar4, 0x1D) == 0)):
                    puVar13 = (bbuf, boff + 6)
                    uVar9 = _u32(uVar10) - 6
                else:
                    puVar13 = (bbuf, boff + 5)
                    uVar9 = _u32(uVar10) - 5
                    puVar13[0][puVar13[1]] = 10
                if cb.f7c is not None:
                    _r7c_set(cb.f7c, 0x1C, 0)
                _r7c_set(cb.f7c, 0x1D, 1)      # unchecked native store
                _r7c_set(cb.f7c, 0x10, cb)  # unchecked native store
                iVar4 = cb.f7c
            else:
                iVar4 = cb.f7c
                if iVar4 is None:
                    # LAB_00455082
                    puVar13 = (bbuf, boff + 6)
                    uVar9 = _u32(uVar10) - 6
                else:
                    if _r7c_get(iVar4, 0x1E) != 0:
                        if (_r7c_get(iVar4, 0x1C) == 0 and
                                _r7c_get(iVar4, 0x1D) == 0):
                            puVar13 = (bbuf, boff + 6)
                            uVar9 = _u32(uVar10) - 6
                        else:
                            puVar13 = (bbuf, boff + 5)
                            uVar9 = _u32(uVar10) - 5
                            puVar13[0][puVar13[1]] = 10
                        iVar4 = cb.f7c
                        # joined_r0x00455046
                        if iVar4 is not None:
                            _r7c_set(iVar4, 0x1C, 0)
                        if cb.f7c is not None:
                            _r7c_set(cb.f7c, 0x1D, 0)
                        iVar4 = cb.f7c
                        _to_55278 = True
                    else:
                        if _r7c_get(iVar4, 0x20) == 0:
                            if iVar4 is None or (
                                    _r7c_get(iVar4, 0x1C) == 0 and
                                    (iVar4 is None or
                                     _r7c_get(iVar4, 0x1D) == 0)):
                                # LAB_00455082
                                puVar13 = (bbuf, boff + 6)
                                uVar9 = _u32(uVar10) - 6
                            else:
                                puVar13 = (bbuf, boff + 5)
                                uVar9 = _u32(uVar10) - 5
                                puVar13[0][puVar13[1]] = 10
                        else:
                            puVar13 = (bbuf, boff + 6)
                            uVar9 = _u32(uVar10) - 6
                if not _to_55278:
                    if cb.f7c is not None:
                        _r7c_set(cb.f7c, 0x1C, 0)
                    _r7c_set(cb.f7c, 0x1D, 1)    # unchecked native store
                    _r7c_set(cb.f7c, 0x10, cb)  # unchecked native store
                    iVar4 = cb.f7c
        elif c == 0x2B:
            # 0x454c55-0x454d43  ('+')
            uVar2 = _u32(cb.f11c)
            if _cond_p(cb):
                bbuf[boff + uVar10] = 0x0D
                _r7c_set(cb.f7c, 0x1C, 1)      # unchecked native store
                _r7c_set(cb.f7c, 0x10, cb)  # unchecked native store
                if cb.f7c is not None:
                    _r7c_set(cb.f7c, 0x1D, 0)
                iVar4 = cb.f7c
                uVar9 = _u32(uVar10) - 5
                puVar13 = (bbuf, boff + 6)
            else:
                iVar4 = cb.f7c
                if iVar4 is not None and _r7c_get(iVar4, 0x1E) != 0:
                    if ((uVar2 & 0x8000000) == 0 or
                            _r7c_get(iVar4, 0x20) == 0):
                        # LAB_0045515e -> LAB_00455164
                        puVar13 = (bbuf, boff + 6)
                        uVar9 = _u32(uVar10) - 6
                        _r7c_set(iVar4, 0x1C, 0)
                        if cb.f7c is not None:
                            _r7c_set(cb.f7c, 0x1D, 0)
                        _r7c_set(cb.f7c, 0x20, 1)
                        _flush_direct = True
                    else:
                        puVar13 = (bbuf, boff + 5)
                        uVar9 = _u32(uVar10) - 5
                        # LAB_00455164
                        _r7c_set(iVar4, 0x1C, 0)
                        if cb.f7c is not None:
                            _r7c_set(cb.f7c, 0x1D, 0)
                        _r7c_set(cb.f7c, 0x20, 1)
                        _flush_direct = True
                else:
                    if ((uVar2 & 0x8000000) == 0 or iVar4 is None or
                            _r7c_get(iVar4, 0x20) == 0):
                        puVar13 = (bbuf, boff + 6)
                        uVar9 = _u32(uVar10) - 5
                    else:
                        puVar13 = (bbuf, boff + 5)
                    puVar13[0][puVar13[1] + uVar9 - 1] = 0x0D
                    _r7c_set(cb.f7c, 0x1C, 1)    # unchecked native store
                    _r7c_set(cb.f7c, 0x10, cb)  # unchecked native store
                    if cb.f7c is not None:
                        _r7c_set(cb.f7c, 0x1D, 0)
                    iVar4 = cb.f7c
        elif c == 0x30:
            # 0x454d49-0x454ef9  ('0')
            uVar2 = _u32(cb.f11c)
            if _cond_p(cb):
                iVar4 = cb.f7c
                if iVar4 is None or (
                        _r7c_get(iVar4, 0x1C) == 0 and
                        (iVar4 is None or _r7c_get(iVar4, 0x1D) == 0)):
                    if (uVar2 & 0x8000000) != 0:
                        puVar13[0][puVar13[1]] = 0x0D
                        # LAB_00454d95
                        bbuf[boff + 5] = 10
                        puVar14 = puVar13
                        puVar14[0][puVar14[1] + uVar9] = 0x0D
                        uVar9 = _u32(uVar9) + 1
                    else:
                        puVar14 = (bbuf, boff + 5)
                        puVar14[0][puVar14[1]] = 10
                        puVar13[0][puVar13[1] + uVar9] = 0x0D
                else:
                    if (uVar2 & 0x8000000) == 0:
                        puVar13[0][puVar13[1]] = 10
                        # LAB_00454d95
                        bbuf[boff + 5] = 10
                        puVar14 = puVar13
                    else:
                        puVar14 = (bbuf, boff + 3)
                        uVar9 = _u32(uVar10) - 3
                        puVar14[0][puVar14[1]] = 10
                        puVar13[0][puVar13[1]] = 0x0D
                        bbuf[boff + 5] = 10
                    puVar14[0][puVar14[1] + uVar9] = 0x0D
                    uVar9 = _u32(uVar9) + 1
                _r7c_set(cb.f7c, 0x1C, 1)      # unchecked native store
                _r7c_set(cb.f7c, 0x10, cb)  # unchecked native store
                if cb.f7c is not None:
                    _r7c_set(cb.f7c, 0x1D, 0)
                iVar4 = cb.f7c
                puVar13 = puVar14
            else:
                iVar4 = cb.f7c
                if iVar4 is None:
                    # LAB_00454ce3
                    if (uVar2 & 0x8000000) == 0:
                        puVar14 = (bbuf, boff + 5)
                        puVar14[0][puVar14[1]] = 10
                        puVar13[0][puVar13[1] + uVar9] = 0x0D
                    else:
                        puVar13[0][puVar13[1]] = 0x0D
                        # LAB_00454d15
                        bbuf[boff + 5] = 10
                        puVar14 = puVar13
                        # LAB_00454d19
                        puVar14[0][puVar14[1] + uVar9] = 0x0D
                        uVar9 = _u32(uVar9) + 1
                else:
                    if _r7c_get(iVar4, 0x1E) != 0:
                        if ((uVar2 & 0x8000000) == 0 or
                                _r7c_get(iVar4, 0x20) == 0):
                            if (_r7c_get(iVar4, 0x1C) == 0 and
                                    _r7c_get(iVar4, 0x1D) == 0):
                                uVar9 = _u32(uVar10) - 6
                                puVar13 = (bbuf, boff + 6)
                            elif (uVar2 & 0x8000000) == 0:
                                puVar13[0][puVar13[1]] = 10
                                bbuf[boff + 5] = 10
                            else:
                                uVar9 = _u32(uVar10) - 3
                                bbuf[boff + 3] = 10
                                puVar13[0][puVar13[1]] = 0x0D
                                bbuf[boff + 5] = 10
                                puVar13 = (bbuf, boff + 3)
                        else:
                            uVar9 = _u32(uVar10) - 5
                            puVar13 = (bbuf, boff + 5)
                        if cb.f7c is not None:
                            _r7c_set(cb.f7c, 0x1C, 0)
                        if cb.f7c is not None:
                            _r7c_set(cb.f7c, 0x1D, 0)
                        _r7c_set(cb.f7c, 0x20, 1)  # unchecked native store
                        _flush_direct = True
                    else:
                        if _r7c_get(iVar4, 0x20) == 0:
                            if iVar4 is None or (
                                    _r7c_get(iVar4, 0x1C) == 0 and
                                    (iVar4 is None or
                                     _r7c_get(iVar4, 0x1D) == 0)):
                                # LAB_00454ce3
                                if (uVar2 & 0x8000000) == 0:
                                    puVar14 = (bbuf, boff + 5)
                                    puVar14[0][puVar14[1]] = 10
                                    puVar13[0][puVar13[1] + uVar9] = 0x0D
                                else:
                                    puVar13[0][puVar13[1]] = 0x0D
                                    bbuf[boff + 5] = 10
                                    puVar14 = puVar13
                                    puVar14[0][puVar14[1] + uVar9] = 0x0D
                                    uVar9 = _u32(uVar9) + 1
                            else:
                                if (uVar2 & 0x8000000) == 0:
                                    puVar13[0][puVar13[1]] = 10
                                    # LAB_00454d15
                                    bbuf[boff + 5] = 10
                                    puVar14 = puVar13
                                    # LAB_00454d19
                                    puVar14[0][puVar14[1] + uVar9] = 0x0D
                                    uVar9 = _u32(uVar9) + 1
                                else:
                                    puVar14 = (bbuf, boff + 3)
                                    uVar9 = _u32(uVar10) - 3
                                    puVar14[0][puVar14[1]] = 10
                                    puVar13[0][puVar13[1]] = 0x0D
                                    bbuf[boff + 5] = 10
                                    # LAB_00454d19
                                    puVar14[0][puVar14[1] + uVar9] = 0x0D
                                    uVar9 = _u32(uVar9) + 1
                        else:
                            if (uVar2 & 0x8000000) == 0:
                                puVar14 = (bbuf, boff + 6)
                                uVar9 = _u32(uVar10) - 5
                                bbuf[boff + uVar10] = 0x0D
                            else:
                                puVar14 = (bbuf, boff + 5)
                                puVar13[0][puVar13[1] + uVar9] = 0x0D
                        _r7c_set(cb.f7c, 0x1C, 1)  # unchecked native store
                        _r7c_set(cb.f7c, 0x10, cb)  # unchecked native store
                        if cb.f7c is not None:
                            _r7c_set(cb.f7c, 0x1D, 0)
                        iVar4 = cb.f7c
                        puVar13 = puVar14
        elif c == 0x31:
            # 0x454eff-0x45515a  ('1')
            uVar2 = _u32(cb.f11c)
            if _cond_p(cb):
                iVar4 = cb.f7c
                puVar14 = (bbuf, boff + 5)
                if iVar4 is None or (
                        _r7c_get(iVar4, 0x1C) == 0 and
                        (iVar4 is None or _r7c_get(iVar4, 0x1D) == 0)):
                    if (uVar2 & 0x8000000) == 0:
                        # LAB_00454f9b
                        puVar14[0][puVar14[1]] = 0x0C
                        puVar13[0][puVar13[1] + uVar9] = 0x0D
                        uVar10 = uVar9
                        puVar13 = puVar14
                    else:
                        bbuf[boff + 2] = 0x0C
                        bbuf[boff + 3] = 0x0D
                        bbuf[boff + 4] = 0x20
                        puVar14[0][puVar14[1]] = 0x0D
                        bbuf[boff + uVar10] = 0x0D
                        uVar10 = _u32(uVar10) - 1
                        puVar13 = (bbuf, boff + 2)
                elif (uVar2 & 0x8000000) == 0:
                    # LAB_00454f9b
                    puVar14[0][puVar14[1]] = 0x0C
                    puVar13[0][puVar13[1] + uVar9] = 0x0D
                    uVar10 = uVar9
                    puVar13 = puVar14
                else:
                    puVar13 = (bbuf, boff + 1)
                    puVar13[0][puVar13[1]] = 10
                    bbuf[boff + 2] = 0x0C
                    bbuf[boff + 3] = 0x0D
                    bbuf[boff + 4] = 0x20
                    puVar14[0][puVar14[1]] = 0x0D
                    bbuf[boff + uVar10] = 0x0D
                _r7c_set(cb.f7c, 0x1C, 1)      # unchecked native store
                _r7c_set(cb.f7c, 0x10, cb)  # unchecked native store
                if cb.f7c is not None:
                    _r7c_set(cb.f7c, 0x1D, 0)
                iVar4 = cb.f7c
                uVar9 = uVar10
            else:
                iVar4 = cb.f7c
                puVar13 = (bbuf, boff + 5)
                puVar14 = puVar13
                if iVar4 is None:
                    # LAB_00454eb1
                    if (uVar2 & 0x8000000) == 0:
                        # LAB_00454eff
                        puVar13[0][puVar13[1]] = 0x0C
                        # LAB_00454f02
                        puVar14[0][puVar14[1] + uVar9 - 1] = 0x0D
                        uVar10 = uVar9
                    else:
                        puVar14 = (bbuf, boff + 2)
                        puVar14[0][puVar14[1]] = 0x0C
                        bbuf[boff + 3] = 0x0D
                        bbuf[boff + 4] = 0x20
                        puVar13[0][puVar13[1]] = 0x0D
                        bbuf[boff + uVar10] = 0x0D
                        uVar10 = _u32(uVar10) - 1
                else:
                    if _r7c_get(iVar4, 0x1E) != 0:
                        if ((uVar2 & 0x8000000) == 0 or
                                _r7c_get(iVar4, 0x20) == 0):
                            if (_r7c_get(iVar4, 0x1C) == 0 and
                                    _r7c_get(iVar4, 0x1D) == 0):
                                uVar9 = _u32(uVar10) - 6
                                puVar13 = (bbuf, boff + 6)
                            else:
                                if (uVar2 & 0x8000000) == 0:
                                    puVar13[0][puVar13[1]] = 0x0C
                                    # LAB_00454e6d
                                    uVar9 = _u32(uVar10) - 5
                                else:
                                    uVar9 = _u32(uVar10) - 1
                                    bbuf[boff + 1] = 10
                                    bbuf[boff + 2] = 0x0C
                                    bbuf[boff + 3] = 0x0D
                                    bbuf[boff + 4] = 0x20
                                    puVar13[0][puVar13[1]] = 0x0D
                                    puVar13 = (bbuf, boff + 1)
                        else:
                            # LAB_00454e6d
                            uVar9 = _u32(uVar10) - 5
                        iVar4 = cb.f7c
                        # joined_r0x00455046
                        if iVar4 is not None:
                            _r7c_set(iVar4, 0x1C, 0)
                        if cb.f7c is not None:
                            _r7c_set(cb.f7c, 0x1D, 0)
                        iVar4 = cb.f7c
                        _to_55278 = True
                    else:
                        if _r7c_get(iVar4, 0x20) != 0:
                            if (uVar2 & 0x8000000) == 0:
                                uVar9 = _u32(uVar10) - 5
                                puVar14 = (bbuf, boff + 6)
                            # LAB_00454f02
                            puVar14[0][puVar14[1] + uVar9 - 1] = 0x0D
                            uVar10 = uVar9
                        else:
                            if iVar4 is None or (
                                    _r7c_get(iVar4, 0x1C) == 0 and
                                    (iVar4 is None or
                                     _r7c_get(iVar4, 0x1D) == 0)):
                                # LAB_00454eb1
                                if (uVar2 & 0x8000000) == 0:
                                    # LAB_00454eff
                                    puVar13[0][puVar13[1]] = 0x0C
                                    # LAB_00454f02
                                    puVar14[0][puVar14[1] + uVar9 - 1] = 0x0D
                                    uVar10 = uVar9
                                else:
                                    puVar14 = (bbuf, boff + 2)
                                    puVar14[0][puVar14[1]] = 0x0C
                                    bbuf[boff + 3] = 0x0D
                                    bbuf[boff + 4] = 0x20
                                    puVar13[0][puVar13[1]] = 0x0D
                                    bbuf[boff + uVar10] = 0x0D
                                    uVar10 = _u32(uVar10) - 1
                            else:
                                if (uVar2 & 0x8000000) == 0:
                                    # LAB_00454eff
                                    puVar13[0][puVar13[1]] = 0x0C
                                    # LAB_00454f02
                                    puVar14[0][puVar14[1] + uVar9 - 1] = 0x0D
                                    uVar10 = uVar9
                                else:
                                    puVar14 = (bbuf, boff + 1)
                                    puVar14[0][puVar14[1]] = 10
                                    bbuf[boff + 2] = 0x0C
                                    bbuf[boff + 3] = 0x0D
                                    bbuf[boff + 4] = 0x20
                                    puVar13[0][puVar13[1]] = 0x0D
                                    bbuf[boff + uVar10] = 0x0D
                if not _to_55278:
                    _r7c_set(cb.f7c, 0x1C, 1)    # unchecked native store
                    _r7c_set(cb.f7c, 0x10, cb)  # unchecked native store
                    if cb.f7c is not None:
                        _r7c_set(cb.f7c, 0x1D, 0)
                    iVar4 = cb.f7c
                    uVar9 = uVar10
                    puVar13 = puVar14
        else:
            # 0x454850-0x454b72: default (buffer byte [5] not in
            #                    {0, '$', '+', '0', '1'})
            uVar2 = _u32(cb.f11c)
            if _cond_p(cb):
                iVar4 = cb.f7c
                puVar13 = (bbuf, boff + 5)
                if iVar4 is None or (
                        _r7c_get(iVar4, 0x1C) == 0 and
                        (iVar4 is None or _r7c_get(iVar4, 0x1D) == 0)):
                    puVar13 = (bbuf, boff + 6)
                    uVar9 = _u32(uVar10) - 5
                else:
                    puVar13[0][puVar13[1]] = 10
                puVar13[0][puVar13[1] + uVar9 - 1] = 0x0D
                _r7c_set(cb.f7c, 0x1C, 1)      # unchecked native store
                _r7c_set(cb.f7c, 0x10, cb)  # unchecked native store
                if cb.f7c is not None:
                    _r7c_set(cb.f7c, 0x1D, 0)
                iVar4 = cb.f7c
            else:
                iVar4 = cb.f7c
                puVar13 = (bbuf, boff + 5)
                if iVar4 is None:
                    # LAB_004552b6
                    puVar13 = (bbuf, boff + 6)
                    uVar9 = _u32(uVar10) - 5
                else:
                    if _r7c_get(iVar4, 0x1E) != 0:
                        if ((uVar2 & 0x8000000) == 0 or
                                _r7c_get(iVar4, 0x20) == 0):
                            if (_r7c_get(iVar4, 0x1C) != 0 or
                                    _r7c_get(iVar4, 0x1D) != 0):
                                puVar13[0][puVar13[1]] = 10
                                # LAB_0045525e
                                uVar9 = _u32(uVar10) - 5
                            else:
                                puVar13 = (bbuf, boff + 6)
                                uVar9 = _u32(uVar10) - 6
                        else:
                            # LAB_0045525e
                            uVar9 = _u32(uVar10) - 5
                        iVar4 = cb.f7c
                        # joined_r0x00455046
                        if iVar4 is not None:
                            _r7c_set(iVar4, 0x1C, 0)
                        if cb.f7c is not None:
                            _r7c_set(cb.f7c, 0x1D, 0)
                        iVar4 = cb.f7c
                        _to_55278 = True
                    else:
                        if _r7c_get(iVar4, 0x20) == 0:
                            if iVar4 is None or (
                                    _r7c_get(iVar4, 0x1C) == 0 and
                                    (iVar4 is None or
                                     _r7c_get(iVar4, 0x1D) == 0)):
                                # LAB_004552b6
                                puVar13 = (bbuf, boff + 6)
                                uVar9 = _u32(uVar10) - 5
                            else:
                                puVar13[0][puVar13[1]] = 10
                        elif (uVar2 & 0x8000000) == 0:
                            puVar13 = (bbuf, boff + 6)
                            uVar9 = _u32(uVar10) - 5
                if not _to_55278:
                    puVar13[0][puVar13[1] + uVar9 - 1] = 0x0D
                    _r7c_set(cb.f7c, 0x1C, 1)    # unchecked native store
                    _r7c_set(cb.f7c, 0x10, cb)  # unchecked native store
                    if cb.f7c is not None:
                        _r7c_set(cb.f7c, 0x1D, 0)
                    iVar4 = cb.f7c
        # 0x45515e-adjacent epilogue: if (iVar4 != 0) rec[0x20] = 0
        if not _flush_direct and not _to_55278:
            if iVar4 is not None:
                _r7c_set(iVar4, 0x20, 0)
    elif (_i32(cb.f10e) & 0xFF) == 2:
        # 0x454976-0x454a08: list-directed LF handling
        iVar4 = cb.f7c
        if (iVar4 is not None and
                (_r7c_get(iVar4, 0x1C) != 0 or
                 (iVar4 is not None and _r7c_get(iVar4, 0x1D) != 0)) and
                (_r7c_get(iVar4, 0x20) == 0 or _cond_r(cb))):
            # param_1 = CONCAT13(10, param_1 low 3 bytes); write that one
            # byte via record_write_funnel(iVar5, &param_1 + 3, 1)
            _tmp_lf = bytearray(b"\x0a")
            iVar4 = record_write_funnel(iVar5, ("PTR", _tmp_lf, 0), 1)
            if _i32(iVar4) == -1:
                # LAB_00455356: error exit
                DVar6 = _KERNEL32_GetLastError()
                _set_cb(cb, "fA8", 0xA8, DVar6)
                return 0xC0000026
        if cb.f7c is not None:
            _r7c_set(cb.f7c, 0x1C, 0)
        if (((_u32(cb.f11c) & 0x8000000) == 0 or
             (_u32(cb.f118) & 0x100) == 0 or
             (_u32(cb.f118) & 0x1000) == 0) and
                ((_i32(cb.f10c) & 0xFF) != 6 and
                 (_u32(cb.f11c) & 4) == 0) and
                (cb.f7c is None or _r7c_get(cb.f7c, 0x1E) == 0
                 or _cond_r(cb))):
            if _i32(cb.f30 if cb.f30 is not None else 0) == 0:
                wbuf, woff = _buf_base(cb.f28)
            else:
                wbuf, woff = _buf_base(cb.f30)
            wbuf[woff + uVar9] = 10
            uVar9 = _u32(uVar9) + 1
        # 0x454a08-0x454a0e: cb[0x11c] &= 0xfffffffb
        cb.f11c = _u32(cb.f11c) & 0xFFFFFFFB
        iVar4 = cb.f7c
        if (iVar4 is None or _r7c_get(iVar4, 0x1E) == 0 or _cond_r(cb)):
            if _i32(_get_cb(cb, "fF4", 0xF4)) != 1:
                if g_user_exit_hook_present[0] == 0:
                    _flush_direct = True
                else:
                    if ((_u32(cb.f120) & 0x40) == 0 or
                            _i32(_get_cb(cb, "fFC", 0xFC)) != -6):
                        iVar12 = _i32(_get_cb(cb, "fFC", 0xFC))
                        # joined_r0x00454aa0
                        if iVar12 != 1 and iVar12 != 2:
                            _flush_direct = True
                        else:
                            # LAB_004548f3
                            if iVar4 is not None:
                                _r7c_set(iVar4, 0x20, 0)
                            _flush_direct = True
                    else:
                        # LAB_004548f3
                        if iVar4 is not None:
                            _r7c_set(iVar4, 0x20, 0)
                        _flush_direct = True
            else:
                # LAB_004548f3
                if iVar4 is not None:
                    _r7c_set(iVar4, 0x20, 0)
                _flush_direct = True
        else:
            _to_55278 = True
    else:
        # 0x4548b7-0x4548f3: cb[0x10e] neither 1 nor 2
        iVar4 = cb.f7c
        if (iVar4 is None or _r7c_get(iVar4, 0x1E) == 0 or _cond_r(cb)):
            if _i32(_get_cb(cb, "fF4", 0xF4)) != 1:
                if g_user_exit_hook_present[0] == 0:
                    _flush_direct = True
                else:
                    if ((_u32(cb.f120) & 0x40) == 0 or
                            _i32(_get_cb(cb, "fFC", 0xFC)) != -6):
                        iVar12 = _i32(_get_cb(cb, "fFC", 0xFC))
                        # joined_r0x00454aa0
                        if iVar12 != 1 and iVar12 != 2:
                            _flush_direct = True
                        else:
                            # LAB_004548f3
                            if iVar4 is not None:
                                _r7c_set(iVar4, 0x20, 0)
                            _flush_direct = True
                    else:
                        # LAB_004548f3
                        if iVar4 is not None:
                            _r7c_set(iVar4, 0x20, 0)
                        _flush_direct = True
            else:
                # LAB_004548f3
                if iVar4 is not None:
                    _r7c_set(iVar4, 0x20, 0)
                _flush_direct = True
        else:
            _to_55278 = True
    # LAB_00455278: rec[0x20] = 1 (paths that fall out of the blocks above)
    if _to_55278 and iVar4 is not None:
        _r7c_set(iVar4, 0x20, 1)
    # LAB_00455332: write the record
    iVar4 = record_write_funnel(iVar5, puVar13, uVar9)
    uVar10 = _u32(cb.f118)
    cb.f118 = uVar10 & 0xFBFFFFFF
    if _i32(iVar4) != -1:
        if (uVar10 & 0x80000000) != 0:
            iVar4 = 0
            BVar7 = _KERNEL32_SetEndOfFile(cb.fa4)
            if BVar7 == 0:
                DVar6 = _KERNEL32_GetLastError()
                _set_cb(cb, "fA8", 0xA8, DVar6)
                iVar4 = 0xC0000026
            cb.f118 = _u32(cb.f118) & 0x7FFFFFFF
            if iVar4 != 0:
                return iVar4
        return 0
    # LAB_00455356: write failed
    DVar6 = _KERNEL32_GetLastError()
    _set_cb(cb, "fA8", 0xA8, DVar6)
    return 0xC0000026


# Backward-compat alias: earlier polished modules import the raw name.
FUN_004544c0 = record_carriage_control_flush
