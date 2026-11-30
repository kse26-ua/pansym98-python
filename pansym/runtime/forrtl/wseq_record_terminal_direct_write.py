"""wseq_record_terminal_direct_write (FUN_00451fb0) — FORRTL for_wseq.c
direct-write (buffer-flush) record-terminal helper, dispatched on the
cb[0x10c] layout mode; the common tail honours cb[0x118] bit 0x80000000 with
a SetEndOfFile call.

Native address range: 0x451fb0 .. 0x452259 (exclusive end), 681 addresses,
61 basic blocks (Ghidra 12.2).
Native signature:  int FUN_00451fb0(uint param_1)   [cdecl]
Frame:            PUSH EBP; MOV EBP,ESP; SUB ESP,0x8.
Globals touched:   s_E__forrtl_build_for_wseq_c_004840d8 (0x4840d8, .rdata).
Calls:             buffered_write_or_error, KERNEL32.GetLastError
                   (IAT [0x47a004]), KERNEL32.SetFilePointer
                   (IAT [0x47a03c]), error_report_basic,
                   KERNEL32.SetEndOfFile (IAT [0x47a040]).
Callers:           wseq_transfer_driver (0x451020).

Translation notes:
- cb[0x11c] bit 0x20000 set: direct-write (buffer-flush) record terminal
  helper, dispatched on cb[0x10c] (layout mode).  uVar9 = cb[0x2c] minus the
  cb[0x30]/cb[0x28] base (residual byte count); for modes other than 1/3 the
  residual is written first.  Case 1 zero-pads the record up to cb[0xb0];
  case 2 rewrites the leading length dword (value (cb[0xd4] + uVar9) - 4,
  little-endian when cb[0x11c] bit 2 clear, big-endian when set) then, when
  cb[0x11c] bit 0x40000 is clear, does the SetFilePointer save/seek-back /
  rewrite / restore dance (GetLastError -> cb[0xa8], 0xc0000026 on failure);
  case 3 patches the 16-bit length and maybe pads one 0 byte; cases 6/7
  append a 0x0d/0x0a (or 0x0d) trailer.  The common tail then honours
  cb[0x118] bit 0x80000000 with SetEndOfFile (0xc0000026 on failure).
- The case-2 length dword is stored into native local_8 (asm [EBP-4..-1]);
  the Ghidra CONCAT13/CONCAT12 rendering is byte order only, modelled with a
  plain 4-byte little/big-endian store.  The case-3 1-byte pad buffer is
  native [EBP+0xb] = 0 (asm authoritative, like wseq_record_terminal_flush).
  The native return 0xc0000026 is rendered as -0x3fffffda in the pseudocode
  (identical 32-bit value); 0xc0000026 is used here for consistency.  The
  pre-switch residual write passes the cb[0x30]/cb[0x28] base pointer; uVar9
  is a pointer difference (cb[0x2c] - base).
- KERNEL32 stubs follow the record_backspace_reposition convention:
  module-local _KERNEL32_* functions returning configured placeholder results.


Moved from the flat ``port_sync/FUN_00451fb0.py`` to
``pansym/runtime/forrtl/wseq_record_terminal_direct_write.py`` (deep-refactor step 12,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_00451fb0.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations

from pansym.runtime.forrtl.unit_control_block_acquire import _UCB  # native 0x458cb0 cb model
from pansym.runtime.forrtl.buffered_write_or_error import buffered_write_or_error  # native 0x451f70 (polished)
from pansym.runtime.forrtl.error_report_basic import error_report_basic  # native 0x456760 (polished)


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


def _g32(cb, off: int) -> int:
    return cb.get32(off)


def _s32(cb, off: int, val: int) -> None:
    cb.set32(off, val)


def _g8(cb, off: int) -> int:
    return cb.get8(off)


def _gptr(cb, off: int):
    """Pointer slot: ("PTR", bytearray, offset) tuple or object ref."""
    return cb.get_ptr(off)


def _buf_off(p):
    """Normalize a ("PTR", buf, off) tuple / raw bytearray to (buf, off)."""
    if isinstance(p, tuple) and len(p) == 3 and p[0] == "PTR":
        return p[1], p[2]
    if isinstance(p, (bytearray, bytes)):
        return p, 0
    raise TypeError(f"UNRESOLVED pointer model: {p!r}")


def _ptr_diff(a, b) -> int:
    if (isinstance(a, tuple) and isinstance(b, tuple)
            and a[0] == "PTR" and b[0] == "PTR" and a[1] is b[1]):
        return _i32(a[2] - b[2])
    if isinstance(a, int) and isinstance(b, int):
        return _i32(a - b)
    raise TypeError(f"UNRESOLVED pointer difference: {a!r} - {b!r}")


def _s8p(p, v: int) -> None:
    """Native *p byte store for a char* (PTR tuple / bytearray)."""
    buf, off = _buf_off(p)
    buf[off] = v & 0xFF


def _mem_zero(ptr, n: int) -> None:
    """Native rep stosd + rep stosb zero fill of n bytes."""
    buf, off = _buf_off(ptr)
    buf[off:off + n] = bytes(n)


def _ptr_add_n(p, n: int):
    """Native pointer + integer offset (keeps ("PTR", buf, off) shape)."""
    if isinstance(p, tuple) and len(p) == 3 and p[0] == "PTR":
        return ("PTR", p[1], p[2] + n)
    if isinstance(p, int):
        return _i32(p + n)
    raise TypeError(f"UNRESOLVED pointer arithmetic on: {p!r}")


# ---------------------------------------------------------------------------
# KERNEL32 imports (external to the binary).  IAT slots:
#   [0x47a004] GetLastError  [0x47a03c] SetFilePointer  [0x47a040] SetEndOfFile
_KERNEL32_RESULT = {"GetLastError": 0, "SetFilePointer": 0xFFFFFFFF,
                    "SetEndOfFile": 1}


def _KERNEL32_GetLastError() -> int:
    """IAT 0x47a004: KERNEL32.GetLastError() -> DWORD (last error code)."""
    return _KERNEL32_RESULT["GetLastError"]


def _KERNEL32_SetFilePointer(hFile, lDistanceToMove, lpDistanceToMoveHigh,
                             dwMoveMethod) -> int:
    """IAT 0x47a03c: KERNEL32.SetFilePointer(...) -> DWORD."""
    return _KERNEL32_RESULT["SetFilePointer"]


def _KERNEL32_SetEndOfFile(hFile) -> int:
    """IAT 0x47a040: KERNEL32.SetEndOfFile(hFile) -> BOOL."""
    return _KERNEL32_RESULT["SetEndOfFile"]


S_FORRTL_WSEQ_004840D8 = _Ref(0x4840D8, "E:\\forrtl_build\\for_wseq.c")


def wseq_record_terminal_direct_write(param_1) -> int:
    """Mirror of 0x451fb0..0x452258.

    param_1: unit control block (_UCB).  Returns: 0 or an error status.
    """
    uVar2 = param_1
    iVar4 = _gptr(param_1, 0x30)
    iVar1 = iVar4
    if iVar4 == 0:
        iVar1 = _gptr(param_1, 0x28)
    uVar9 = _ptr_diff(_gptr(param_1, 0x2C), iVar1)
    iVar1 = _i32(_g32(param_1, 0xD4))
    # 0x451fd9-0x452019: modes other than 1/3 flush the residual first
    if (_g8(param_1, 0x10C) != 1) and (_g8(param_1, 0x10C) != 3):
        if iVar4 == 0:
            iVar4 = _gptr(param_1, 0x28)
        iVar4 = buffered_write_or_error(param_1, iVar4, uVar9)
        _s32(param_1, 0x118, _g32(param_1, 0x118) & 0xFBFFFFFF)
        if iVar4 != 0:
            return iVar4
    target = "case5"  # switch tail flow
    puVar11 = 0
    uVar12 = 0
    kind = _g8(param_1, 0x10C)
    if kind == 1:
        if _u32(uVar9) < _u32(_g32(param_1, 0xB0)):
            pad = _i32(_g32(param_1, 0xB0)) - uVar9
            _mem_zero(_gptr(param_1, 0x2C), pad)
            uVar9 = _i32(_g32(param_1, 0xB0))
        iVar4 = _gptr(param_1, 0x30)
        if iVar4 == 0:
            iVar4 = _gptr(param_1, 0x28)
        iVar4 = buffered_write_or_error(uVar2, iVar4, uVar9)
        _s32(param_1, 0x118, _g32(param_1, 0x118) & 0xFBFFFFFF)
        target = "521dd"
        iVar4_out = iVar4
    elif kind in (2, 4):
        V = _u32((iVar1 + uVar9) - 4)
        local_8 = bytearray(4)
        if (_g8(param_1, 0x11C) & 2) == 0:
            local_8[0:4] = V.to_bytes(4, "little")
        else:
            local_8[0:4] = V.to_bytes(4, "big")
        iVar4 = buffered_write_or_error(uVar2, ("PTR", local_8, 0), 4)
        if iVar4 != 0:
            return iVar4
        if (_g32(param_1, 0x11C) & 0x40000) == 0:
            DVar7 = _KERNEL32_SetFilePointer(_g32(param_1, 0xA4), 0, None, 1)
            DVar5 = _KERNEL32_SetFilePointer(_g32(param_1, 0xA4), _g32(param_1, 0xD0), None, 0)
            if _u32(DVar5) != 0xFFFFFFFF:
                iVar4 = buffered_write_or_error(uVar2, ("PTR", local_8, 0), 4)
                if iVar4 != 0:
                    return iVar4
                DVar7 = _KERNEL32_SetFilePointer(_g32(param_1, 0xA4), DVar7, None, 0)
                if _u32(DVar7) != 0xFFFFFFFF:
                    target = "case5"
                    iVar4_out = 0
                else:
                    target = "err_c0000026"
            else:
                target = "err_c0000026"
        else:
            target = "case5"
            iVar4_out = 0
    elif kind == 3:
        uVar3 = _u32(uVar9 - 2) & 0xFF
        if _gptr(param_1, 0x30) == 0:
            _s8p(_gptr(param_1, 0x28), uVar3)
            iVar4 = _gptr(param_1, 0x28)
        else:
            _s8p(_gptr(param_1, 0x30), uVar3)
            iVar4 = _gptr(param_1, 0x30)
        _s8p(_ptr_add_n(iVar4, 1), (_u32(uVar9 - 2) >> 8) & 0xFF)
        iVar4 = _gptr(param_1, 0x30)
        if iVar4 == 0:
            iVar4 = _gptr(param_1, 0x28)
        iVar4 = buffered_write_or_error(uVar2, iVar4, uVar9)
        _s32(param_1, 0x118, _g32(param_1, 0x118) & 0xFBFFFFFF)
        if iVar4 != 0:
            return iVar4
        uVar9 = uVar9 & 0x80000001
        if _i32(uVar9) < 0:
            uVar9 = _u32((uVar9 - 1) | 0xFFFFFFFE) + 1
        if uVar9 == 0:
            target = "case5"
            iVar4_out = 0
        else:
            buf3 = bytearray(1)  # native [EBP+0xb] = 0 (asm-authoritative)
            puVar11 = ("PTR", buf3, 0)
            uVar12 = 1
            target = "common"
    elif kind == 5:
        target = "case5"
        iVar4_out = 0
    elif kind == 6:
        buf6 = bytearray([0xD, 0xA])  # native local_c = 0xd, local_b = 10
        puVar11 = ("PTR", buf6, 0)
        uVar12 = 2
        target = "common"
    elif kind == 7:
        buf7 = bytearray([0xD])  # native local_c = 0xd
        puVar11 = ("PTR", buf7, 0)
        uVar12 = 1
        target = "common"
    else:
        error_report_basic(0xC0000008, 2, S_FORRTL_WSEQ_004840D8, 0xC6C)
        target = "case5"
        iVar4_out = 0
    if target == "common":
        iVar4 = buffered_write_or_error(uVar2, puVar11, uVar12)
        target = "521dd"
        iVar4_out = iVar4
    if target == "521dd":
        if iVar4_out != 0:
            return iVar4_out
    if target == "err_c0000026":
        DVar7 = _KERNEL32_GetLastError()
        _s32(param_1, 0xA8, DVar7)
        return 0xC0000026
    # switchD_0045202a_caseD_5: SetEndOfFile tail
    if (_g32(param_1, 0x118) & 0x80000000) != 0:
        iVar4 = 0
        BVar6 = _KERNEL32_SetEndOfFile(_g32(param_1, 0xA4))
        if BVar6 == 0:
            DVar7 = _KERNEL32_GetLastError()
            _s32(param_1, 0xA8, DVar7)
            iVar4 = 0xC0000026
        _s32(param_1, 0x118, _g32(param_1, 0x118) & 0x7FFFFFFF)
        if iVar4 != 0:
            return iVar4
    return 0


# Backward-compatible native alias.
FUN_00451fb0 = wseq_record_terminal_direct_write
