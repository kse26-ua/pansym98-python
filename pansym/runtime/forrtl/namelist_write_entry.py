"""namelist_write_entry (FUN_0044ebd0) — FORRTL NAMELIST-write entry
("wenfila"-family sibling).

Native address range: 0x44ebd0 .. 0x44eceb (exclusive end), 283 addresses,
23 basic blocks (Ghidra 12.2).
Native signature:  uint FUN_0044ebd0(int param_1, int param_2, uint param_3,
                   undefined4 param_4, undefined4 param_5)   [cdecl]
Globals touched:   cb dword fields +0x118/+0x11c; s_unknown_00483fe4
                   (0x483fe4, error context); param_1[1] (native
                   *(param_1 + 4)) cleared on the success tail.
Calls:             FUN_00458cb0, FUN_00456760, FUN_00459370, FUN_00456790,
                   FUN_0044ed80, FUN_004613b0.
Callers:           0x4018c8, 0x406104.

Translation notes:
- NAMELIST-write entry ("wenfila"-family sibling): FUN_00458cb0(param_2,
  &param_2, param_1, 1) resolves the unit control block (param_2 may be
  REPLACED through the out-pointer); on status != 0 with param_3 bit0 the
  low word is returned, else FUN_00456760 reports (arg3 = original unit
  number ESI).
- If cb[0x118] bit0 is clear (unit not connected for namelist write):
  iVar2 = FUN_00459370(unit number); 0 -> return 0; else return
  FUN_00456790(0, iVar2, iVar2, cb).
- Otherwise cb[0x118] = (param_3 & 1) << 0x13 | old & 0xfff7ffff; then
  iVar4 = namelist_group_name_read(param_4, param_5, &local_8); on success
  cb[0x11c] |= 8 and FUN_004613b0(&local_8, cb) runs; on its success
  FUN_00459370 decides the final status (0 -> param_1[1] = 0, return 0).
  Any failure is reported through FUN_00456790(1, code, code, cb).
- Control-block access uses the bytearray-backed _UCB model of
  FUN_00458cb0 (see wseq_lis_acquire).


Moved from the flat ``port_sync/FUN_0044ebd0.py`` to
``pansym/runtime/forrtl/namelist_write_entry.py`` (deep-refactor step 12,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_0044ebd0.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations

from pansym.runtime.forrtl.unit_control_block_acquire import FUN_00458cb0  # native 0x458cb0 (polished separately)
from pansym.runtime.forrtl.error_report_basic import FUN_00456760  # native 0x456760 (polished separately)
from pansym.runtime.forrtl.error_semantics_dispatch import FUN_00456790  # native 0x456790 (polished separately)
from pansym.runtime.forrtl.unit_close_detach import FUN_00459370  # native 0x459370 (polished separately)
from pansym.runtime.forrtl.read import namelist_group_name_read  # native 0x44ed80 (this batch)
from pansym.runtime.forrtl.unit_close_driver import FUN_004613b0  # native 0x4613b0 (polished separately)


def _u32(x: int) -> int:
    """Unsigned 32-bit view of a value."""
    return x & 0xFFFFFFFF


class _Ref:
    """Address-of marker for unknown native data/globals."""

    __slots__ = ("addr", "note")

    def __init__(self, addr: int, note: str = ""):
        self.addr = addr
        self.note = note

    def __repr__(self):
        return f"_Ref(0x{self.addr:08x})"


# s_unknown_00483fe4 (0x483fe4): error-context argument for FUN_00456760.
S_UNKNOWN_00483FE4 = _Ref(0x483FE4, "unknown")


def namelist_write_entry(param_1, param_2, param_3: int, param_4, param_5) -> int:
    """Mirror of 0x44ebd0..0x44ecea.

    param_1: iolist head list (param_1[1] = cb slot, cleared on success).
    param_2: int unit number on entry; REBOUND to the unit control block
             by FUN_00458cb0 (native &param_2 write).
    param_3: uint control flags (bit0 tested).
    param_4/5: namelist cursors handed to namelist_group_name_read.
    Returns: uint status (EAX).
    """
    # 0x44ebd6-0x44ebe6: iVar2 = param_2; uVar1 = FUN_00458cb0(param_2,
    #                    &param_2, param_1, 1)
    iVar2 = param_2
    p2out = [param_2]
    uVar1 = FUN_00458cb0(param_2, p2out, param_1, 1)
    param_2 = p2out[0]
    uVar3 = _u32(param_3)
    if uVar1 != 0:
        # 0x44ebf2-0x44ebf4: TEST BL,1; JZ 0x44ec03
        if (uVar3 & 1) != 0:
            # 0x44ebf6-0x44ebfc: AND EAX,0xffff; epilogue
            return uVar1 & 0xFFFF
        # 0x44ec03-0x44ec0d: PUSH s_unknown_00483fe4; PUSH ESI; PUSH 2;
        #                    PUSH EAX; CALL 0x456760
        FUN_00456760(uVar1, 2, iVar2, S_UNKNOWN_00483FE4)
    # 0x44ec0d-0x44ec14: MOV ECX,[EBP+0xc]; MOV EAX,[ECX+0x118]; TEST AL,1
    if (_u32(param_2.get32(0x118)) & 1) == 0:
        # 0x44ec14-0x44ec1a: iVar2 = FUN_00459370(iVar2)
        iVar2 = FUN_00459370(iVar2)
        if iVar2 == 0:
            return 0
        # 0x44ec23-0x44ec30: return FUN_00456790(0, iVar2, iVar2, param_2)
        uVar3 = FUN_00456790(0, iVar2, iVar2, param_2)
        return uVar3
    # 0x44ec48-0x44ec59: EBX = (uVar3 & 1) << 0x13;
    #                    cb[0x118] = EBX | (cb[0x118] & 0xfff7ffff)
    _s32 = param_2.set32
    _g32 = param_2.get32
    _s32(0x118, ((uVar3 & 1) << 0x13) | (_u32(_g32(0x118)) & 0xFFF7FFFF))
    # 0x44ec5e-0x44ec6e: local_8 = 0; iVar4 = FUN_0044ed80(param_4, param_5,
    #                    &local_8)
    local_8 = [0]
    iVar4 = namelist_group_name_read(param_4, param_5, local_8)
    if iVar4 == 0:
        # 0x44ec70-0x44ec7b: cb[0x11c] |= 8
        _s32(0x11C, _u32(_g32(0x11C)) | 8)
        # 0x44ec7d-0x44ec88: iVar4 = FUN_004613b0(&local_8, param_2)
        iVar4 = FUN_004613b0(local_8, param_2)
        if iVar4 == 0:
            # 0x44ecb6-0x44ecbc: iVar2 = FUN_00459370(iVar2)
            iVar2 = FUN_00459370(iVar2)
            if iVar2 == 0:
                # 0x44ecd9-0x44ece3: *(int*)(param_1 + 4) = 0; return 0
                param_1[1] = 0
                return 0
            # 0x44ecc1-0x44ecce: return FUN_00456790(1, iVar2, iVar2, ...)
            uVar3 = FUN_00456790(1, iVar2, iVar2, param_2)
            return uVar3
    # 0x44eca0-0x44ecad / 0x44ecd0-0x44ecdd: report iVar4
    uVar3 = FUN_00456790(1, iVar4, iVar4, param_2)
    return uVar3


# Legacy aliases added by the RUNNABLE stage (raw-name importers).
FUN_0044ebd0 = namelist_write_entry  # legacy alias for raw importers
