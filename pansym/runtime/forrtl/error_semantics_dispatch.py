"""error_semantics_dispatch (FUN_00456790) — FORRTL error-semantics
dispatcher / unit cleanup funnel: pending-message routing, status
remapping, and the per-action cb teardown (Pansym98.exe).

Native address range: 0x456790 .. 0x456bc9 (exclusive end), 1081 addresses,
100 basic blocks (Ghidra 12.2).
Native signature:  int FUN_00456790(undefined4 param_1,int param_2,
                    int param_3,int param_4)   [cdecl]
Frame:             PUSH EBP; MOV EBP,ESP; SUB ESP,0x134 (locals
                   [EBP-0x134..]=local_138[264] buffer, [EBP-0x30]=local_30
                   [12], [EBP-0x24..]=local_24[4], [EBP-0x14]=local_14,
                   [EBP-0x10]=local_10, [EBP-0xc]=local_c, [EBP-8]=local_8);
                   PUSH EBX/ESI/EDI
Globals touched:   DAT_0060795c (0x60795c, registered
                   g_user_exit_hook_present; console/GUI routing mode flag),
                   DAT_00483ae0 (0x483ae0, 5-dword scratch block),
                   DAT_004850f4 (0x4850f4, 4-dword unit-number table),
                   s__Unknown__00488f48 (0x488f48), s_forrtl_00488f54
                   (0x488f54), s_forrtl_00488f5c (0x488f5c),
                   s_E__forrtl_build_for_diags_c_00488f64 (0x488f64)
Calls:             FUN_0046e330 (strncpy, 0x46e330); FUN_00458cb0
                   (0x458cb0); FUN_004554f0 (0x4554f0, record_write_funnel);
                   FUN_00456be0 (0x456be0, report_os_error_message);
                   FUN_00459210 (0x459210); FUN_00459a00 (0x459a00);
                   FUN_0044ecf0 (0x44ecf0, unit_close_finalize);
                   FUN_00456760 (0x456760, error_report_basic);
                   FUN_00478980 (0x478980);
                   KERNEL32.GetStdHandle via IAT [0x47a048];
                   KERNEL32.GetLastError via IAT [0x47a004];
                   KERNEL32.CloseHandle via IAT [0x47a04c]
Callers:           (29 sites, see index.json)

Translation notes:
- Error-semantics dispatcher / unit cleanup funnel.  Builds the message
  filename buffer (local_138, 264 bytes) from cb+0x50 (a C string; the
  shared _UnitCB model also stores _Ref tags in that slot for other
  runtime paths -- UNRESOLVED: a _Ref value is treated as an empty string
  here), clamped to the short at cb+0x10a via the native strlen/strncpy
  idiom; "(Unknown)" (Ghidra label s__Unknown__00488f48, 10 bytes copied
  as dword+dword+word) when cb+0x50 is null.  Copies aux_code / cb+0xa8 /
  0 / cb+0xb8 into the global scratch block g_error_param_scratch (the
  native loop copies 5 dwords; the fifth is uninitialised stack data --
  modelled as None).
- The unit-table loop walks the 4 dwords at g_unit_number_table (values
  read via a targeted REA spot-check: 6, -2, 0, -1) looking for a unit
  whose cb+0xb8 matches, calling FUN_00458cb0 otherwise; a match may emit
  a single LF byte (the native CONCAT13(10,...) stack byte) through
  record_write_funnel when cb[0x118] bit 0 is set with pending
  carriage-control state and the console handle matches.
- Status remapping: the big flag test on cb[0x118]/cb[0x11c] either runs
  the loop above (aux_code = 1), or clears cb[0xa8] and remaps status to
  -2 / -1 with cb[0x118] bit 0x2000000 recomputed, or clears cb[0xa8] and
  passes aux_code through.
- switch(action): 0 nothing; 1 FUN_00459210(cb+0xb8); 2 frees cb+0x48 /
  cb+0x28 / cb+0x50 (when the cb+0x10a short is nonzero), CloseHandle on
  cb+0xa4 (unless 0 or -1), saves and restores cb+0x18/cb+0x1c/cb+0xb8/
  cb+0x58 around a 0x44-dword zero fill from cb+0x18 (rendered by the
  _zero_cb helper over the slot/side-dict model), then FUN_00459210;
  3 unit_close_finalize(cb, 1); default error 0xc0000008 via
  error_report_basic.
- cb dword fields with no _UnitCB slot (+0xa8, +0xac, +0x10a, +0x18,
  +0x1c, +0x58, +0xb8 when not a slot) are kept in the side dict _CB_SIDE
  keyed by (id(cb), offset); the shared model's fB8 slot is used when
  present.
- `_match_cell` is a mutable cell (list) because FUN_00458cb0 receives its
  address; _match_cell[0] is the native param_4 value throughout.
- KERNEL32 stubs follow the FUN_00476d28 convention: module-local
  _KERNEL32_* functions returning configured placeholder results.


Moved from the flat ``port_sync/FUN_00456790.py`` to
``pansym/runtime/forrtl/error_semantics_dispatch.py`` (deep-refactor step 16,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_00456790.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations

from pansym.native.strncpy import _strncpy as crt_strncpy  # native 0x46e330 (CRT strncpy)
from pansym.runtime.forrtl.unit_control_block_acquire import FUN_00458cb0  # native 0x458cb0 (this slice, later batch)
from pansym.runtime.forrtl.write import record_write_funnel  # native 0x4554f0
from pansym.runtime.forrtl.report_os_error_message import report_os_error_message  # native 0x456be0
from pansym.runtime.forrtl.unit_detach_forwarder import FUN_00459210  # native 0x459210 (other slice)
from pansym.runtime.forrtl.free_notify_callback import FUN_00459a00  # native 0x459a00 (this slice, later batch)
from pansym.runtime.forrtl.units import unit_close_finalize  # native 0x44ecf0
from pansym.runtime.forrtl.error_report_basic import error_report_basic  # native 0x456760
from pansym.native.report_error_ret_minus1 import FUN_00478980  # native 0x478980 (this slice, later batch)


class _Ref:
    """Opaque native address marker (string literal in .rdata)."""
    __slots__ = ("addr", "note")

    def __init__(self, addr: int, note: str = "") -> None:
        self.addr = addr
        self.note = note

    def __repr__(self) -> str:
        return f"_Ref(0x{self.addr:08x})"


def _i32(x: int) -> int:
    """Wrap to signed 32-bit, modelling x86 32-bit register arithmetic."""
    x &= 0xFFFFFFFF
    return x - 0x100000000 if x & 0x80000000 else x


def _i16(x: int) -> int:
    """Wrap to signed 16-bit (native (short) casts)."""
    x &= 0xFFFF
    return x - 0x10000 if x & 0x8000 else x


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


def _strlen(cur) -> int:
    """Native SCASB strlen idiom (~uVar7 - 1 after the do-while)."""
    buf, off = _buf_base(cur)
    n = 0
    try:
        while buf[off + n] != 0:
            n += 1
    except IndexError:
        pass                            # unterminated/empty model buffer
    return n


# DAT_0060795c (0x60795c): int32 mode flag (module-level cell).  Registered
# name g_user_exit_hook_present; here it routes the console/GUI paths of
# for_diags.c.
g_user_exit_hook_present = [0]

# Global 5-dword scratch block at 0x483ae0 (written before dispatch).
g_error_param_scratch = [0, 0, 0, 0, None]  # [4] = uninitialised native stack dword

# Unit-number table at 0x4850f4 (4 dwords, read via targeted REA spot-check).
g_unit_number_table = [6, -2, 0, -1]

S_UNKNOWN = b"(Unknown)"  # Ghidra label s__Unknown__00488f48
S_MODULE_FORRTL = _Ref(0x488F54, "forrtl")
S_MODULE_FORRTL_2 = _Ref(0x488F5C, "forrtl")
SRC_REF_FORRTL_FOR_DIAGS_C = _Ref(0x488F64,
                                  "E:\\forrtl_build\\for_diags.c")

# UNRESOLVED: side storage for cb dword fields with no _UnitCB slot.
_CB_SIDE = {}

_CB_SLOT_OFFS = (0x28, 0x2c, 0x30, 0x34, 0x38, 0x3c, 0x50, 0x6c, 0x7c,
                 0x88, 0x90, 0x94, 0xa4, 0xb0, 0xb4, 0xb8, 0xe4, 0xec,
                 0x10c, 0x10e)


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


def _zero_cb(cb) -> None:
    """Native 0x44-dword zero fill from cb+0x18 (offsets 0x18..0x124),
    across the slot / table / side-dict model."""
    for off in range(0x18, 0x128, 4):
        if off == 0x48:
            # fmt-state block: zero the shared 21-dword table (the _UCB
            # carries it under the +0x48/+0x4c pointer slots).
            from pansym.runtime.forrtl.int_to_string import _table21
            t = _table21(cb)
            for i in range(len(t)):
                t[i] = 0
        elif off in _CB_SLOT_OFFS:
            name = "f" + format(off, "X")
            if hasattr(cb, name):
                cur = getattr(cb, name)
                setattr(cb, name, [0] * len(cur) if isinstance(cur, list)
                        else 0)
        else:
            _CB_SIDE[(id(cb), off)] = 0


# ---------------------------------------------------------------------------
# KERNEL32 imports (external to the binary).  IAT slots:
#   [0x47a048] GetStdHandle  [0x47a004] GetLastError  [0x47a04c] CloseHandle
_KERNEL32_RESULT = {"GetStdHandle": 0, "GetLastError": 0, "CloseHandle": 1}


def _KERNEL32_GetStdHandle(nStdHandle: int) -> int:
    """IAT 0x47a048: KERNEL32.GetStdHandle(nStdHandle) -> HANDLE."""
    return _KERNEL32_RESULT["GetStdHandle"]


def _KERNEL32_GetLastError() -> int:
    """IAT 0x47a004: KERNEL32.GetLastError() -> DWORD."""
    return _KERNEL32_RESULT["GetLastError"]


def _KERNEL32_CloseHandle(hObject) -> int:
    """IAT 0x47a04c: KERNEL32.CloseHandle(hObject) -> BOOL (stub)."""
    return _KERNEL32_RESULT["CloseHandle"]


def error_semantics_dispatch(action: int, status: int, aux_code: int,
                             cb) -> int:
    """Mirror of 0x456790..0x456bc8.

    cb: unit control block.  Returns (int)(short)status.
    """
    iVar5 = cb
    _Source = iVar5.f50
    local_10 = _get_cb(iVar5, "fB8", 0xB8)
    _match_cell = [0]  # native param_4 cell (FUN_00458cb0 takes its address)
    local_138 = bytearray(264)
    if _Source is None:
        # 0x4567fa-0x45680e: "(Unknown)" dword/dword/word fill
        local_138[0:10] = S_UNKNOWN[0:10]
    else:
        # UNRESOLVED: a _Ref tag (or raw address int) in the shared f50
        # slot cannot be dereferenced; treated as an empty C string.
        if isinstance(_Source, (_Ref, int)):
            _src = ("PTR", bytearray(), 0)
        else:
            _src = _Source
        _Count = _i16(_CB_SIDE.get((id(iVar5), 0x10A), 0))
        _slen = _strlen(_src)
        if _Count <= _slen:
            _Count = _slen
        crt_strncpy(("PTR", local_138, 0), _src, _Count)
        local_138[_Count] = 0
    # 0x45681f-0x456833: clear the aux-record cc bytes on bit 0x100
    if (_u32(iVar5.f118) & 0x100) != 0 and _i32(status) != -0x7FFFFFC1:
        if iVar5.f7c is not None:
            _r7c_set(iVar5.f7c, 0x1E, 0)
        if iVar5.f7c is not None:
            _r7c_set(iVar5.f7c, 0x1F, 0)
    # 0x456836-0x456857: scratch-block copy (5 dwords)
    _local24 = [aux_code, _get_cb(iVar5, "fA8", 0xA8), 0,
                _get_cb(iVar5, "fB8", 0xB8), None]
    for _i in range(5):
        g_error_param_scratch[_i] = _local24[_i]
    uVar7 = _u32(iVar5.f118)
    if (((uVar7 & 0x80000) == 0 or _i32(status) in
            (-0x3FFFFFE8, -0x3FFFFD9B, -0x3FFFFEF4, -0x3FFFFD0A)) and
            ((_u32(iVar5.f11c) & 0x100000) == 0 or
             _i32(status) != -0x7FFFFFC1)):
        if ((uVar7 & 0x100000) == 0 or _i32(status) not in
                (-0x3FFFFFE8, -0x3FFFFFE5, -0x3FFFFD9B)):
            if ((_u32(iVar5.f11c) & 0x1000) == 0 or
                    _i32(status) not in (-0x3FFFFEF4, -0x3FFFFD0A)):
                # 0x4568c3-0x456a6a: console-message unit loop
                # aux_code = CONCAT13(10, (undefined3)aux_code)
                _tmp_lf = bytearray(b"\x0a")
                if g_user_exit_hook_present[0] == 0:
                    local_c = _KERNEL32_GetStdHandle(-0xC)
                else:
                    local_c = FUN_00478980()
                local_30 = bytearray(12)
                local_8 = 0
                while True:
                    if _get_cb(iVar5, "fB8", 0xB8) == g_unit_number_table[local_8]:
                        bVar4 = False
                        _match_cell[0] = iVar5
                        _matched = True
                    else:
                        bVar4 = True
                        iVar8 = FUN_00458cb0(g_unit_number_table[local_8],
                                             _match_cell,
                                             ("PTR", local_30, 0), 4)
                        _matched = (iVar8 == 0)
                    if _matched:
                        # LAB_004569d3
                        _cb2 = _match_cell[0]
                        _rec = _cb2.f7c
                        if (((_u32(_cb2.f118) & 1) != 0 and
                             _rec is not None) and
                                (_r7c_get(_rec, 0x1C) != 0 or
                                 (_rec is not None and
                                  _r7c_get(_rec, 0x1D) != 0)) and
                                _cb2.fa4 == local_c):
                            iVar8 = record_write_funnel(_cb2,
                                                        ("PTR", _tmp_lf, 0), 1)
                            if _i32(iVar8) == -1:
                                DVar6 = _KERNEL32_GetLastError()
                                report_os_error_message(S_MODULE_FORRTL,
                                                        DVar6)
                            if _cb2.f7c is not None:
                                _r7c_set(_cb2.f7c, 0x1C, 0)
                            if _cb2.f7c is not None:
                                _r7c_set(_cb2.f7c, 0x1D, 0)
                            if bVar4:
                                FUN_00459210(
                                    _get_cb(_cb2, "fB8", 0xB8))
                            break
                        if bVar4:
                            FUN_00459210(_get_cb(_cb2, "fB8", 0xB8))
                    local_8 = local_8 + 1
                    if not (local_8 < 4):
                        break
                if _get_cb(iVar5, "fA8", 0xA8) != 0:
                    report_os_error_message(S_MODULE_FORRTL_2,
                                            _get_cb(iVar5, "fA8", 0xA8))
                _set_cb(iVar5, "fA8", 0xA8, 0)
                _match_cell[0] = 1
            else:
                iVar8 = 0
                _set_cb(iVar5, "fA8", 0xA8, 0)
                if (uVar7 & 0x4000000) != 0 or (uVar7 & 0x400000) == 0:
                    iVar8 = 1
                status = -2
                iVar5.f118 = _u32(iVar8 << 0x19) | _u32(uVar7) & 0xFDFFFFFF
        else:
            iVar8 = 0
            _set_cb(iVar5, "fA8", 0xA8, 0)
            if (uVar7 & 0x4000000) != 0 or (uVar7 & 0x400000) == 0:
                iVar8 = 1
            status = -1
            iVar5.f118 = _u32(iVar8 << 0x19) | _u32(uVar7) & 0xFDFFFFFF
    else:
        _set_cb(iVar5, "fA8", 0xA8, 0)
        status = aux_code
    # 0x456a6a-..: switch(action)
    if _i32(action) == 0:
        pass
    elif _i32(action) == 1:
        FUN_00459210(_get_cb(iVar5, "fB8", 0xB8))
    elif _i32(action) == 2:
        local_8 = _CB_SIDE.get((id(iVar5), 0x58), 0)
        uVar2 = _get_cb(iVar5, "fB8", 0xB8)
        if _CB_SIDE.get((id(iVar5), 0x48), 0) != 0:
            FUN_00459a00(_CB_SIDE[(id(iVar5), 0x48)])
        if iVar5.f28 is not None:
            FUN_00459a00(iVar5.f28)
        if iVar5.f50 is not None and \
                _i16(_CB_SIDE.get((id(iVar5), 0x10A), 0)) != 0:
            FUN_00459a00(iVar5.f50)
        hObject = iVar5.fa4
        if hObject is not None and hObject != -1:
            _KERNEL32_CloseHandle(hObject)
        _sv1c = _CB_SIDE.get((id(iVar5), 0x1C), 0)
        _sv18 = _CB_SIDE.get((id(iVar5), 0x18), 0)
        _zero_cb(iVar5)
        _CB_SIDE[(id(iVar5), 0x18)] = _sv18
        _CB_SIDE[(id(iVar5), 0x1C)] = _sv1c
        _set_cb(iVar5, "fB8", 0xB8, uVar2)
        _CB_SIDE[(id(iVar5), 0x58)] = local_8
        FUN_00459210(uVar2)
    elif _i32(action) == 3:
        unit_close_finalize(iVar5, 1)
    else:
        error_report_basic(0xC0000008, 2, SRC_REF_FORRTL_FOR_DIAGS_C, 0x990)
    if _match_cell[0] != 0:
        error_report_basic(status, 2, local_10, ("PTR", local_138, 0))
    return _i16(status)


# UNRESOLVED: side storage for _Rec7C byte fields with no slot (+0x1c,
# +0x1d; +0x1e/+0x1f use the shared f1e/f1f slots when present).
_R7C_SIDE = {}


def _r7c_get(rec, off: int) -> int:
    """Read an aux-record field; no-op (returns 0) when rec is None."""
    if rec is None:
        return 0
    if off == 0x1E and hasattr(rec, "f1e"):
        return rec.f1e
    if off == 0x1F and hasattr(rec, "f1f"):
        return rec.f1f
    return _R7C_SIDE.get((id(rec), off), 0)


def _r7c_set(rec, off: int, val: int) -> None:
    """Write an aux-record field; no-op when rec is None (native would
    fault; runtime guarantees non-null on these paths)."""
    if rec is None:
        return
    if off == 0x1E and hasattr(rec, "f1e"):
        rec.f1e = val
        return
    if off == 0x1F and hasattr(rec, "f1f"):
        rec.f1f = val
        return
    _R7C_SIDE[(id(rec), off)] = val


# Backward-compat alias: callers import the raw name.
FUN_00456790 = error_semantics_dispatch
