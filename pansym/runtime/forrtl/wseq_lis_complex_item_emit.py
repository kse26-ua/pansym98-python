"""wseq_lis_complex_item_emit (FUN_0044e3b0) — FORRTL list-directed
LOGICAL / complex item emitter for for_wseq_lis.c (emits "(first,second)").

Native address range: 0x44e3b0 .. 0x44eb6d (exclusive end), 1981 addresses,
170 basic blocks (Ghidra 12.2).
Native signature:  int FUN_0044e3b0(int param_1, int param_2, int param_3,
                   char *param_4)   [cdecl]
Globals touched:   unit control block fields +0x28/+0x2c/+0x30/+0x34/+0x38/
                   +0x3c/+0x90/+0x108 (ushort)/+0x10c/+0x10e/+0x11c/+0x120/
                   +0xe4/+0xe8/+0x4c (table ptr); table (param_3) dwords at
                   byte +0x4c (index 0x13) and +0x38 (index 0xe);
                   s_E__forrtl_build_for_wseq_lis_c_00483f84 (0x483f84),
                   _00483fa4 (0x483fa4), _00483fc4 (0x483fc4),
                   default-case error names per inline copy.
Calls:             FUN_00455430, FUN_00456790, FUN_00456760, FUN_00459a20,
                   FUN_004544c0.
Callers:           0x44cde0 (the wseq_lis engine).

Translation notes:
- List-directed LOGICAL / complex item emitter ("(first,second)" with the
  token separator logic).  param_1 is the unit control block (_UCB model,
  see wseq_lis_acquire); param_2 is the &local_30 stack-region cell list of
  the caller (native *(param_2 + 8) reads the local_28 item code cell,
  modelled as param_2[2]); param_3 is the caller's 21-dword table
  (local_ac); param_4 is the 64-byte shared scratch (local_1a0).
- The native code contains THREE more inline copies of the record-layout
  switch on cb[0x10c] (flush sites G/H/I); they are rendered through the
  shared helpers imported from wseq_lis_acquire / wseq_lis_write_engine
  (`record_layout_reset` via `_flush_and_rebind`).  Copy I is followed by
  the native `**cb[0x2c] = 0x20; cb[0x2c] += 1` space store instead of a
  width recompute (rendered in the body).
- Scratch fill: when (table[8] & 0x1000) == 0 the 64-byte scratch
  (param_4) is blanked to spaces and FUN_00459a20 formats into it;
  otherwise the private local_54 buffer is blanked/formatted and param_4
  keeps the PREVIOUS token (the complex-item continuation).
- Gotos: switchD_0044e99d_caseD_3 -> return FUN_00456790(1, 0xc000002c,
  0xc000002c, cb) (modelled _Case3C, raised inside _flush_and_rebind);
  LAB_0044e52d -> return FUN_00456790(1, 0xc0000026, 0xc0000026, cb)
  (modelled _CaseD12); joined_r0x0044e8ef is the shared "cVar2 = cb[0x10e];
  if (cVar2 == 1) iVar8 -= 1" tail of flush copies G/H.


Moved from the flat ``port_sync/FUN_0044e3b0.py`` to
``pansym/runtime/forrtl/wseq_lis_complex_item_emit.py`` (deep-refactor step 12,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_0044e3b0.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations

from pansym.runtime.forrtl.wseq_lis_acquire import (  # wseq_lis_acquire (same-slice sibling, owns the
    # shared helpers and the _UCB cell model)
    _g32, _s32, _g8, _s8, _g16, _gptr, _sptr,
    _ptr_off, _ptr_buf, _ptr_add,
    _u32, _i32, _Ref,
)
from pansym.runtime.forrtl.wseq_lis_write_engine import (  # native 0x44cde0; shares the flush helper set
    _flush_and_rebind, _recompute_width,
    _copy_bytes, _store_byte_at_ptr,
)
from pansym.runtime.forrtl.record_backspace_reposition import FUN_00455430  # native 0x455430 (polished separately)
from pansym.runtime.forrtl.error_semantics_dispatch import FUN_00456790  # native 0x456790 (polished separately)
from pansym.runtime.forrtl.error_report_basic import FUN_00456760  # native 0x456760 (polished separately)
from pansym.runtime.forrtl.write import FUN_00459a20  # native 0x459a20 (polished separately)
from pansym.runtime.forrtl.record_carriage_control_flush import FUN_004544c0  # native 0x4544c0 (polished separately)

# Error source names for the flush copies G/H/I of the record-layout switch.
S_LIS_00483F84 = _Ref(0x483F84, "E:\\forrtl_build\\for_wseq_lis.c (per symbol name)")
S_LIS_00483FA4 = _Ref(0x483FA4, "E:\\forrtl_build\\for_wseq_lis.c (per symbol name)")
S_LIS_00483FC4 = _Ref(0x483FC4, "E:\\forrtl_build\\for_wseq_lis.c (per symbol name)")


def wseq_lis_complex_item_emit(param_1, param_2, param_3, param_4) -> int:
    """Mirror of 0x44e3b0..0x44eb6c.

    param_1: unit control block (_UCB model).
    param_2: caller's &local_30 stack-region cell list; param_2[2] is the
             local_28 item code cell (native *(param_2 + 8)).
    param_3: caller's 21-dword table (local_ac).
    param_4: 64-byte shared scratch bytearray (local_1a0).
    Returns: int status (EAX); 0 or -0x7fffffc1 with the deferred error in
             the caller's table[5].
    """
    iVar4 = _gptr(param_1, 0x4C)          # native *(int*)(param_1 + 0x4c)
    # table[0x13] = table[0x13] & 0xffff7fff | 0x40
    param_3[0x13] = _u32(param_3[0x13]) & 0xFFFF7FFF | 0x40
    # width recompute (identical idiom to _recompute_width in the engine)
    uVar3 = _u32(_g32(param_1, 0x30))
    if uVar3 == 0:
        iVar8 = _ptr_off(_gptr(param_1, 0x28)) - _ptr_off(_gptr(param_1, 0x2C))
        uVar3 = _u32(_g16(param_1, 0x108))
    else:
        iVar8 = _u32(_g16(param_1, 0x108)) - _ptr_off(_gptr(param_1, 0x2C))
    iVar8 = _u32(iVar8 + uVar3)
    if _g8(param_1, 0x10E) == 1:
        iVar8 = _u32(iVar8 - 1)
    iVar5 = 0x10
    local_54 = bytearray(64)
    if (_u32(iVar4[8]) & 0x1000) == 0:
        # blank the shared scratch to spaces; format into it
        param_4[0:64] = b" " * 64
        pcVar10 = ("PTR", param_4, 0)
    else:
        # blank the private buffer; format into it (param_4 keeps the
        # previous token for the complex-item continuation)
        local_54[0:64] = b" " * 64
        pcVar10 = ("PTR", local_54, 0)
    # 0x44e478-0x44e47d: local_8 = FUN_00459a20(param_2, param_3, pcVar10)
    local_8 = FUN_00459a20(param_2, param_3, pcVar10)
    iVar5 = 0
    if local_8 != 0:
        if local_8 != -0x7FFFFFC1:
            return local_8
        if (_u32(_g32(param_1, 0x11C)) & 0x100000) == 0:
            iVar4[5] = 0x8000003F          # native *(int*)(iVar4 + 0x14)
        local_8 = 0
    if (_u32(iVar4[8]) & 0x1000) == 0:
        iVar4[8] = _u32(iVar4[8]) | 0x1000
        return 0
    # scan the first token of param_4 and of local_54 (first space index)
    iVar6 = 0
    local_10 = 0
    if param_4[0] != 0x20:
        while True:
            iVar6 += 1
            if param_4[iVar6] == 0x20:
                break
        local_10 = iVar6
    local_c = 0
    if local_54[0] != 0x20:
        while True:
            iVar5 += 1
            if local_54[iVar5] == 0x20:
                break
        local_c = iVar5
    iVar5 = local_c + 4 + local_10
    if (_u32(_g32(param_1, 0x120)) & 0x800) == 0:
        uVar3 = 1
    else:
        uVar3 = _u32((param_3[0xE] * 2 - iVar5) + 3)   # native param_3+0x38
    local_14 = _u32(uVar3 + 2 + local_10)
    uVar7 = _u32(_g16(param_1, 0x108))
    if _i32(uVar7) < iVar5:
        if (_i32(uVar7) < _i32(local_14)) \
                or (_i32(uVar7) < local_c + 1):
            return FUN_00456790(1, 0xC0000026, 0xC0000042, param_1)
        if _i32(iVar8) < _i32(local_14):
            # flush copy G (0x44e542..0x44e8f8, s 0x483f84 / line 0x8a2)
            _flush_and_rebind(param_1, iVar4, S_LIS_00483F84, 0x8A2)
            iVar8 = _recompute_width(param_1)
            cVar2 = _g8(param_1, 0x10E)
            # joined_r0x0044e8ef:
            if cVar2 == 1:
                iVar8 = _u32(iVar8 - 1)
    elif _i32(iVar8) < local_c + 1 + _i32(local_14):
        # flush copy H (0x44e901.., s 0x483fa4 / line 0x8ab)
        _flush_and_rebind(param_1, iVar4, S_LIS_00483FA4, 0x8AB)
        iVar8 = _recompute_width(param_1)
        cVar2 = _g8(param_1, 0x10E)
        # goto joined_r0x0044e8ef:
        if cVar2 == 1:
            iVar8 = _u32(iVar8 - 1)
    # ---- emit "(token,token)" (0x44e9b7..0x44ea8a) ----
    puVar11 = _gptr(param_1, 0x2C)
    buf, off = _ptr_buf(puVar11), _ptr_off(puVar11)
    for _ in range(uVar3 >> 2):
        buf[off:off + 4] = b"\x20\x20\x20\x20"
        off += 4
    for _ in range(uVar3 & 3):
        buf[off] = 0x20
        off += 1
    # puVar12 = cb[0x2c] + uVar3; cb[0x2c] = puVar12; *puVar12 = '('
    _sptr(param_1, 0x2C, _ptr_add(_gptr(param_1, 0x2C), uVar3))
    _store_byte_at_ptr(_gptr(param_1, 0x2C), 0x28)
    _sptr(param_1, 0x2C, _ptr_add(_gptr(param_1, 0x2C), 1))
    iVar5 = 0
    if 0 < local_10:
        while True:
            _w8s(param_1, iVar5, param_4[iVar5])
            iVar5 += 1
            if not (iVar5 < local_10):
                break
    _sptr(param_1, 0x2C, _ptr_add(_gptr(param_1, 0x2C), local_10))
    _store_byte_at_ptr(_gptr(param_1, 0x2C), 0x2C)      # ','
    _sptr(param_1, 0x2C, _ptr_add(_gptr(param_1, 0x2C), 1))
    if _i32(_u32(iVar8 - local_14)) < local_c + 1:
        # flush copy I (0x44ea95..0x44eb2d, s 0x483fc4 / line 0x8d0)
        _flush_and_rebind(param_1, iVar4, S_LIS_00483FC4, 0x8D0)
        _store_byte_at_ptr(_gptr(param_1, 0x2C), 0x20)
        _sptr(param_1, 0x2C, _ptr_add(_gptr(param_1, 0x2C), 1))
    iVar8 = 0
    if 0 < local_c:
        while True:
            _w8s(param_1, iVar8, local_54[iVar8])
            iVar8 += 1
            if not (iVar8 < local_c):
                break
    _sptr(param_1, 0x2C, _ptr_add(_gptr(param_1, 0x2C), local_c))
    _store_byte_at_ptr(_gptr(param_1, 0x2C), 0x29)      # ')'
    _sptr(param_1, 0x2C, _ptr_add(_gptr(param_1, 0x2C), 1))
    iVar4[8] = _u32(iVar4[8]) & 0xFFFFEFFF | 0x2000
    _s32(param_1, 0xE8, param_2[2])      # native *(param_2 + 8) = local_28
    iVar8 = -0x7FFFFFC1
    if iVar4[5] != -0x7FFFFFC1:
        iVar8 = local_8
    return iVar8


def _w8s(param_1, n: int, val: int) -> None:
    """Native *(char*)(n + *(int*)(param_1 + 0x2c)) = val."""
    p = _gptr(param_1, 0x2C)
    _ptr_buf(p)[_ptr_off(p) + n] = val & 0xFF


# Legacy aliases added by the RUNNABLE stage (raw-name importers).
FUN_0044e3b0 = wseq_lis_complex_item_emit  # legacy alias for raw importers
