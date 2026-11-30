"""wseq_record_terminal_flush (FUN_00452300) — FORRTL for_wseq.c
record-terminal flush "write rest" helper, dispatched on the cb[0x10c]
layout mode; the common tail honours cb[0x118] bit 0x80000000 with a
SetEndOfFile call.

Native address range: 0x452300 .. 0x452591 (exclusive end), 657 addresses,
47 basic blocks (Ghidra 12.2).
Native signature:  int FUN_00452300(uint param_1)   [cdecl]
Frame:            PUSH EBP; MOV EBP,ESP; SUB ESP,0x8.
Globals touched:   s_E__forrtl_build_for_wseq_c_004840f4 (0x4840f4, .rdata).
Calls:             buffered_write_or_error, KERNEL32.GetLastError
                   (IAT [0x47a004]), FUN_00456760,
                   KERNEL32.SetEndOfFile (IAT [0x47a040]).
Callers:           0x451020.

Translation notes:
- cb[0x11c] bit 0x2000000 set: record-terminal flush "write rest" helper,
  dispatched on cb[0x10c] (layout mode).  uVar9 = cb[0xf0] (residual byte
  count), iVar7 = cb[0xb0] (buffer size).  Every arm clears cb[0x118]
  0x04000000 and issues buffered_write_or_error writes of the cb[0x80]
  buffer; arm 1 (double-buffered) may first emit a 0x20 pad byte and
  zero-pad the record to cb[0xb0]; arms 2/4 rewrite the leading length
  dword; arm 3 patches the 16-bit length then maybe pads one 0 byte; arms
  6/7 append a 0x0d/0x0a (or 0x0d) trailer.  The common tail then honours
  cb[0x118] bit 0x80000000 with a SetEndOfFile call (GetLastError ->
  cb[0xa8], -0x3fffffda on failure).
- The arm-3 1-byte pad buffer is native [EBP+0xb] initialised to 0 (asm
  authoritative: `MOV byte ptr [EBP+0xb],0x0`); Ghidra's pseudocode shows
  `(uint *)((int)&param_1 + 3)` which is a decompiler artefact -- the byte
  written is a constant 0, modelled as a zeroed 1-byte bytearray.  The
  `& 0x80000001` + sign-adjust idiom is the native (uVar & 1) odd-length
  test rendered literally.  The dword+byte zero fills are modelled by
  _mem_zero (rep stosd + rep stosb with EAX = 0).
- KERNEL32 stubs follow the FUN_00455430 convention: module-local
  _KERNEL32_* functions returning configured placeholder results.


Moved from the flat ``port_sync/FUN_00452300.py`` to
``pansym/runtime/forrtl/wseq_record_terminal_flush.py`` (deep-refactor step 12,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_00452300.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations

from pansym.runtime.forrtl.unit_control_block_acquire import _UCB  # native 0x458cb0 cb model
from pansym.runtime.forrtl.buffered_write_or_error import buffered_write_or_error  # native 0x451f70 (polished)
from pansym.runtime.forrtl.error_report_basic import FUN_00456760  # native 0x456760 (pending)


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


def _s8p(p, v: int) -> None:
    """Native *p byte store for a char* (PTR tuple / bytearray)."""
    buf, off = _buf_off(p)
    buf[off] = v & 0xFF


def _mem_zero(ptr, n: int) -> None:
    """Native rep stosd + rep stosb zero fill of n bytes."""
    buf, off = _buf_off(ptr)
    buf[off:off + n] = bytes(n)


# ---------------------------------------------------------------------------
# KERNEL32 imports (external to the binary).  IAT slots:
#   dword [0x47a004] -> GetLastError   dword [0x47a040] -> SetEndOfFile
_KERNEL32_RESULT = {"GetLastError": 0, "SetEndOfFile": 1}


def _KERNEL32_GetLastError() -> int:
    """IAT 0x47a004: KERNEL32.GetLastError() -> DWORD (last error code)."""
    return _KERNEL32_RESULT["GetLastError"]


def _KERNEL32_SetEndOfFile(hFile) -> int:
    """IAT 0x47a040: KERNEL32.SetEndOfFile(hFile) -> BOOL."""
    return _KERNEL32_RESULT["SetEndOfFile"]


S_FORRTL_WSEQ_004840F4 = _Ref(0x4840F4, "E:\\forrtl_build\\for_wseq.c")


def wseq_record_terminal_flush(param_1) -> int:
    """Mirror of 0x452300..0x452590.

    param_1: unit control block (_UCB).  Returns: 0 or an error status.
    """
    uVar1 = param_1
    uVar9 = _g32(param_1, 0xF0)
    iVar7 = _i32(_g32(param_1, 0xB0))
    target = "lab_52539"  # where the switch tail flows
    puVar8 = 0
    iVar7_out = 0
    kind = _g8(param_1, 0x10C)
    if kind == 1:
        uVar5 = _g32(param_1, 0x118)
        _s32(param_1, 0x118, uVar5 & 0xFBFFFFFF)
        if ((uVar5 & 0x1000) != 0) and ((uVar5 & 0x400000) != 0) \
                and (_g8(param_1, 0x10D) == 2):
            local_8 = bytearray(4)
            _s8p(("PTR", local_8, 0), 0x20)  # native local_8._0_1_ = 0x20
            iVar7 = iVar7 - 1               # native DEC EBX
            iVar2 = buffered_write_or_error(param_1, ("PTR", local_8, 0), 1)
            if iVar2 != 0:
                return iVar2
        iVar2 = buffered_write_or_error(param_1, _gptr(param_1, 0x80), uVar9)
        if iVar2 != 0:
            return iVar2
        if iVar7 <= _i32(uVar9):
            target = "lab_52539"
        else:
            uVar9 = iVar7 - uVar9
            _mem_zero(_gptr(param_1, 0x28), uVar9)
            puVar8 = _gptr(param_1, 0x28)
            target = "common"
            iVar7_out = uVar9
    elif kind in (2, 4):
        _s32(param_1, 0x118, _g32(param_1, 0x118) & 0xFBFFFFFF)
        local_c = bytearray(4)
        local_c[0:4] = _u32(uVar9).to_bytes(4, "little")  # native local_c = uVar9
        iVar7 = buffered_write_or_error(param_1, ("PTR", local_c, 0), 4)
        if iVar7 != 0:
            return iVar7
        iVar7 = buffered_write_or_error(uVar1, _gptr(param_1, 0x80), uVar9)
        if iVar7 != 0:
            return iVar7
        puVar8 = ("PTR", local_c, 0)  # native &local_c
        uVar9 = 4
        target = "common"
        iVar7_out = uVar9
    elif kind == 3:
        recbuf, recoff = _buf_off(_gptr(param_1, 0x28))
        recbuf[recoff] = _u32(uVar9 + 2) & 0xFF          # (char)(uVar9 + 2)
        recbuf[recoff + 1] = (_u32(uVar9 + 2) >> 8) & 0xFF
        _s32(param_1, 0x118, _g32(param_1, 0x118) & 0xFBFFFFFF)
        iVar7 = buffered_write_or_error(param_1, _gptr(param_1, 0x28), 4)
        if iVar7 != 0:
            return iVar7
        iVar7 = buffered_write_or_error(uVar1, _gptr(param_1, 0x80), uVar9)
        if iVar7 != 0:
            return iVar7
        uVar9 = uVar9 & 0x80000001
        if _i32(uVar9) < 0:
            uVar9 = _u32((uVar9 - 1) | 0xFFFFFFFE) + 1
        if uVar9 == 0:
            target = "lab_52539"
        else:
            buf3 = bytearray(1)  # native [EBP+0xb] = 0 (asm-authoritative)
            puVar8 = ("PTR", buf3, 0)
            uVar9 = 1
            target = "common"
            iVar7_out = uVar9
    elif kind == 5:
        iVar7 = buffered_write_or_error(param_1, _gptr(param_1, 0x80), uVar9)
        _s32(param_1, 0x118, _g32(param_1, 0x118) & 0xFBFFFFFF)
        target = "lab_52515"
        iVar7_out = iVar7
    elif kind == 6:
        iVar7 = buffered_write_or_error(param_1, _gptr(param_1, 0x80), uVar9)
        _s32(param_1, 0x118, _g32(param_1, 0x118) & 0xFBFFFFFF)
        if iVar7 != 0:
            return iVar7
        local_8 = bytearray(4)
        _s8p(("PTR", local_8, 0), 0xD)      # native local_8._0_1_ = 0xd
        _s8p(("PTR", local_8, 1), 10)       # native local_8._1_1_ = 10
        puVar8 = ("PTR", local_8, 0)        # native &local_8
        uVar9 = 2
        target = "common"
        iVar7_out = uVar9
    elif kind == 7:
        iVar7 = buffered_write_or_error(param_1, _gptr(param_1, 0x80), uVar9)
        _s32(param_1, 0x118, _g32(param_1, 0x118) & 0xFBFFFFFF)
        if iVar7 != 0:
            return iVar7
        local_8 = bytearray(4)
        _s8p(("PTR", local_8, 0), 0xD)      # native local_8._0_1_ = 0xd
        puVar8 = ("PTR", local_8, 0)        # native &local_8
        uVar9 = 1
        target = "common"
        iVar7_out = uVar9
    else:
        FUN_00456760(0xC0000008, 2, S_FORRTL_WSEQ_004840F4, 0xF44)
        target = "lab_52539"
    if target == "common":
        iVar7 = buffered_write_or_error(uVar1, puVar8, iVar7_out)
        target = "lab_52515"
    if target == "lab_52515":
        if iVar7 != 0:
            return iVar7
    # LAB_00452539: SetEndOfFile tail
    if (_g32(param_1, 0x118) & 0x80000000) != 0:
        iVar7 = 0
        BVar3 = _KERNEL32_SetEndOfFile(_g32(param_1, 0xA4))
        if BVar3 == 0:
            DVar4 = _KERNEL32_GetLastError()
            _s32(param_1, 0xA8, DVar4)
            iVar7 = -0x3FFFFFDA
        _s32(param_1, 0x118, _g32(param_1, 0x118) & 0x7FFFFFFF)
        if iVar7 != 0:
            return iVar7
    return 0


# Legacy aliases added by the RUNNABLE stage (raw-name importers).
FUN_00452300 = wseq_record_terminal_flush  # legacy alias for raw importers
