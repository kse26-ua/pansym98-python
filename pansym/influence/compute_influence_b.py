"""compute_influence_b (FUN_0040d657) — literal Python translation of Pansym98.exe code at 0x40d657.

Native address range: 0x40d657 .. 0x40e012 (exclusive end), 2491 addresses,
30 basic blocks (Ghidra 12.2, body range 0x40d657-0x40e012).
Native signature:  void FUN_0040d657(double *param_1, undefined8 *param_2,
                   undefined8 *param_3, double *param_4, double *param_5,
                   double *param_6)   [stdcall, RET 0x18: callee cleans the
                   six 4-byte arguments]
Frame:             PUSH EBP; MOV EBP,ESP; SUB ESP,0x8c; PUSH EBX/ESI/EDI;
                   locals: EBP-0x8 outer counter (copy of DAT_026c5da0),
                   EBP-0x10 dVar1 (*param_1 spill), EBP-0x18 uVar2 (*param_2
                   spill), EBP-0x20 uVar3 (*param_3 spill), EBP-0x24 local_28
                   (&DAT_0265382c element pointer), EBP-0x28 local_2c (init
                   0x130, += 0x130 per outer), EBP-0x2c local_30 (init 0x960,
                   += 0x960 per outer), EBP-0x30 local_34 (init 0, += 1 per
                   innermost step, reset per outer), EBP-0x34 local_38 (=
                   *local_28), EBP-0x38 local_3c (= local_28[3]), EBP-0x3c
                   local_40 (flag, 1 per middle-loop entry), EBP-0x48..-0x88
                   double spills.
                   Epilogue: POP EDI/ESI/EBX; MOV ESP,EBP; POP EBP; RET 0x18.
Globals touched:   DAT_0047a730 (double constant 0.0 @ 0x47a730, read),
                   DAT_026c5da0 (int32 outer count @ 0x26c5da0),
                   _DAT_026735c0 (double multiplier @ 0x26735c0),
                   DAT_0265382c (int32 struct array @ 0x265382c, stride 4:
                   fields [0] middle count, [3] innermost count, [9] enable
                   flag), DAT_026537b0 (double array @ 0x26537b0, walked via
                   pdVar12 = base + local_2c, +1 element per middle step),
                   DAT_00d81038 (double array @ 0xd81038, walked via pdVar14,
                   element = local_30/8 + local_34), DAT_026584f8 (double
                   array @ 0x26584f8, walked via pdVar16, same index),
                   DAT_0047a758 (double constant @ 0x47a758, multiplier K),
                   DAT_01dc3ae0 / DAT_01dc3ae8 (int32 control cells @
                   0x1dc3ae0 / 0x1dc3ae8), DAT_024ea9dc (int32 step counter @
                   0x24ea9dc), DAT_024ea9d8 (int32 running index @ 0x24ea9d8),
                   _DAT_01dc3b00 .. _DAT_01dc3bd0 (double scratch block),
                   _DAT_024ea600..0x24ea628 (double inputs at 0x24ea600/608/
                   610/618/620/628), DAT_024ea640 / DAT_024ea770 / DAT_024ea8a0
                   (double arrays indexed by DAT_024ea9d8).
Calls:             FUN_00408b00 (0x408b00) — void(void); three times per
                   first innermost step (two) / every innermost step (one).
                   FUN_0044c058 (0x44c058) — sole argument on the x87 stack
                   (ST0), result in ST0; modelled as FUN_0044c058(arg).
Callers:           0x416c05, 0x40598f (from index.json).

Translation notes:
- All integer arithmetic is signed 32-bit (x86 register semantics); _i32 wraps.
- x87 modelling: float10 (80-bit) values/ops are modelled as Python floats
  (binary64). The difference/sum-of-squares chains and the t = x*K*r3/r4*r2/r1
  chains are evaluated in 80-bit on the x87; last-ulp differences vs binary64
  are possible (flagged at each site).
- UNRESOLVED: x87 register-stack idiom at the FUN_0044c058 call sites
  (0x40d7d2-0x40d7ea, 0x40d830-0x40d848, 0x40d8e0-0x40d8f8 and the pass-B
  twins 0x40daac-0x40dac4, 0x40db0a-0x40db22, 0x40dbba-0x40dbd2): the printed
  sequence FLD ST1 / FMULP ST2 / FLD ST0 / FMUL ST1 / FADD ST0,ST2 /
  FSTP ST1 / FLD ST2 / FMUL ST3 / FADD ST0,ST1 follows FSTP ST1/ST2/ST3
  stash operations; a strictly literal tag-based decode of FLD ST0 after the
  FMULP pop would read an empty x87 register (QNaN), which contradicts the
  Ghidra 12.2 decompiler dataflow (deterministic export, same bytes) that
  reads the call argument as fA*fA + fB*fB (sum of the two stashed squares).
  The decompiler reading is used below; the idiom is flagged for a targeted
  rea spot-check.
- pdVar16 element offsets verified against byte offsets in the assembly:
  e.g. 0x40d81e FLD [EDI+0xa8c0] == element k16 + 0x1518 == pdVar15[0x1519]
  because EDI (pdVar16) already includes the +1-element head start.
- DAT_024ea9d8 update: pass A (0x40d3d4-0x40d3e4 region, stores EDX only on
  the JNZ path) and pass B / tail (0x40da41-0x40da4a, 0x40de40-0x40de49,
  unconditional) both amount to DAT_024ea9d8 += DAT_024ea9dc per call site;
  written unconditionally below (adding 0 is identity).
- DAT_0047a758 initialised to 0.0: the export artifacts contain only reads;
  value not verified from the binary bytes (UNRESOLVED, same convention as
  DAT_0047a730 in python/FUN_0040b8dd.py).
- DAT_026537b0 / DAT_00d81038 / DAT_026584f8 / DAT_024ea640 / DAT_024ea770 /
  DAT_024ea8a0 modelled as sparse float64 arrays keyed by native element
  index; unwritten cells read 0.0 (BSS). UNRESOLVED: native extents unknown.
- pseudo `extraout_ST1` / ffree bookkeeping lines are x87 register-stack
  admin with no data effect; omitted except where noted.


Moved from the flat ``port_sync/FUN_0040d657.py`` to
``pansym/influence/compute_influence_b.py`` (deep-refactor step 25,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_0040d657.py``
is now a module-alias transition shim resolving to this
module object."""

import struct

from pansym.influence.panel_induction_kernel import FUN_00408b00 as panel_induction_kernel  # native 0x408b00 (exported separately)
from pansym.native.crtmath import FUN_0044c058 as x87_sqrt  # native 0x44c058 (exported separately)
from pansym.native.cells import SharedI32 as _SI32, SharedF64 as _SF64, SharedI32Arr as _SI32Arr, SharedF64Arr as _SF64Arr, SharedF32Arr as _SF32Arr  # VERIFY-stage shared native-cell store


def _i32(x):
    """Wrap to signed 32-bit, modelling x86 32-bit register arithmetic."""
    x &= 0xFFFFFFFF
    return x - 0x100000000 if x & 0x80000000 else x


class _I32:
    """One signed 32-bit slot; models a dword global."""
    __slots__ = ("value",)

    def __init__(self, value=0):
        self.value = _i32(value)

    # pointer-deref interop: callees modelled with the [0] cell
    # convention read/write *param through subscript.
    def __getitem__(self, idx):
        return self.value

    def __setitem__(self, idx, v):
        self.value = v
class _F64:
    """One double slot; models an 8-byte global."""
    __slots__ = ("value",)

    def __init__(self, value=0.0):
        self.value = float(value)

    # pointer-deref interop: callees modelled with the [0] cell
    # convention read/write *param through subscript.
    def __getitem__(self, idx):
        return self.value

    def __setitem__(self, idx, v):
        self.value = v
class _I32Arr:
    """Sparse int32 array; index 0 is the native base address."""
    __slots__ = ("name", "cells")

    def __init__(self, name):
        self.name = name
        self.cells = {}

    def get(self, idx):
        return self.cells.get(_i32(idx), 0)

    def set(self, idx, v):
        self.cells[_i32(idx)] = _i32(v)


class _F64Arr:
    """Sparse float64 array; index 0 is the native base address.

    Unwritten elements read as 0.0 (the binary zero-initialises its BSS).
    """

    __slots__ = ("name", "cells")

    def __init__(self, name):
        self.name = name
        self.cells = {}

    def get(self, idx):
        return self.cells.get(_i32(idx), 0.0)

    def set(self, idx, v):
        self.cells[_i32(idx)] = float(v)


# Globals at their native addresses.
DAT_0047a730 = _F64(0.0)   # @ 0x47a730 double constant 0.0
DAT_0047a758 = _F64(0.0)   # @ 0x47a758 double constant K (value UNRESOLVED)
group_count = _SI32(0x26C5DA0)      # @ 0x26c5da0 outer loop count (arena-backed: shared 0x26c5d block)
inv_beta_compressibility = _SF64(0x26735C0)      # @ 0x26735c0 double multiplier (c) (arena-backed: shared native cell)
element_records = _SI32Arr(0x265382C)   # @ 0x265382c int32 struct array (arena-backed: shared native array)
DAT_026537b0 = _SF64Arr(0x26537B0)   # @ 0x26537b0 double array (pdVar12) (arena-backed: shared native array)
DAT_00d81038 = _SF64Arr(0xD81038)   # @ 0xd81038 double array (pdVar14) (arena-backed: shared native array)
DAT_026584f8 = _SF64Arr(0x26584F8)   # @ 0x26584f8 double array (pdVar16) (arena-backed: shared native array)
DAT_01dc3ae0 = _SI32(0x1DC3AE0)      # @ 0x1dc3ae0 control cell (arena-backed: shared native cell)
DAT_01dc3ae8 = _SI32(0x1DC3AE8)      # @ 0x1dc3ae8 control cell (arena-backed: shared native cell)
step_flag = _SI32(0x24EA9DC)      # @ 0x24ea9dc step counter (arena-backed: shared native cell)
running_element_index = _SI32(0x24EA9D8)      # @ 0x24ea9d8 running element index (arena-backed: shared native cell)
# Scratch double block 0x1dc3b00 .. 0x1dc3bd0 (stride 8).
DAT_01dc3b00 = _SF64(0x1DC3B00)      # @ 0x1dc3b00 (arena-backed: shared native cell)
DAT_01dc3b08 = _SF64(0x1DC3B08)      # @ 0x1dc3b08 (arena-backed: shared native cell)
DAT_01dc3b10 = _SF64(0x1DC3B10)      # @ 0x1dc3b10 (arena-backed: shared native cell)
DAT_01dc3b18 = _SF64(0x1DC3B18)      # @ 0x1dc3b18 (arena-backed: shared native cell)
DAT_01dc3b20 = _SF64(0x1DC3B20)      # @ 0x1dc3b20 (arena-backed: shared native cell)
DAT_01dc3b28 = _SF64(0x1DC3B28)      # @ 0x1dc3b28 (arena-backed: shared native cell)
DAT_01dc3b30 = _SF64(0x1DC3B30)      # @ 0x1dc3b30 (arena-backed: shared native cell)
DAT_01dc3b38 = _SF64(0x1DC3B38)      # @ 0x1dc3b38 (arena-backed: shared native cell)
DAT_01dc3b40 = _SF64(0x1DC3B40)      # @ 0x1dc3b40 (arena-backed: shared native cell)
DAT_01dc3b48 = _SF64(0x1DC3B48)      # @ 0x1dc3b48 (arena-backed: shared native cell)
DAT_01dc3b50 = _SF64(0x1DC3B50)      # @ 0x1dc3b50 (arena-backed: shared native cell)
DAT_01dc3b58 = _SF64(0x1DC3B58)      # @ 0x1dc3b58 (arena-backed: shared native cell)
DAT_01dc3b60 = _SF64(0x1DC3B60)      # @ 0x1dc3b60 (arena-backed: shared native cell)
DAT_01dc3b68 = _SF64(0x1DC3B68)      # @ 0x1dc3b68 (arena-backed: shared native cell)
DAT_01dc3b70 = _SF64(0x1DC3B70)      # @ 0x1dc3b70 (arena-backed: shared native cell)
DAT_01dc3b78 = _SF64(0x1DC3B78)      # @ 0x1dc3b78 (written by panel_induction_kernel?) (arena-backed: shared native cell)
DAT_01dc3b80 = _SF64(0x1DC3B80)      # @ 0x1dc3b80 (arena-backed: shared native cell)
DAT_01dc3b88 = _SF64(0x1DC3B88)      # @ 0x1dc3b88 (arena-backed: shared native cell)
DAT_01dc3b90 = _SF64(0x1DC3B90)      # @ 0x1dc3b90 (arena-backed: shared native cell)
DAT_01dc3b98 = _SF64(0x1DC3B98)      # @ 0x1dc3b98 (arena-backed: shared native cell)
DAT_01dc3ba0 = _SF64(0x1DC3BA0)      # @ 0x1dc3ba0 (arena-backed: shared native cell)
DAT_01dc3ba8 = _SF64(0x1DC3BA8)      # @ 0x1dc3ba8 (arena-backed: shared native cell)
DAT_01dc3bb0 = _SF64(0x1DC3BB0)      # @ 0x1dc3bb0 (arena-backed: shared native cell)
DAT_01dc3bb8 = _SF64(0x1DC3BB8)      # @ 0x1dc3bb8 (arena-backed: shared native cell)
DAT_01dc3bc0 = _SF64(0x1DC3BC0)      # @ 0x1dc3bc0 (arena-backed: shared native cell)
DAT_01dc3bc8 = _SF64(0x1DC3BC8)      # @ 0x1dc3bc8 (arena-backed: shared native cell)
DAT_01dc3bd0 = _SF64(0x1DC3BD0)      # @ 0x1dc3bd0 (arena-backed: shared native cell)
DAT_024ea600 = _SF64(0x24EA600)      # @ 0x24ea600 (arena-backed: shared native cell)
DAT_024ea608 = _SF64(0x24EA608)      # @ 0x24ea608 (arena-backed: shared native cell)
DAT_024ea610 = _SF64(0x24EA610)      # @ 0x24ea610 (arena-backed: shared native cell)
DAT_024ea618 = _SF64(0x24EA618)      # @ 0x24ea618 (arena-backed: shared native cell)
DAT_024ea620 = _SF64(0x24EA620)      # @ 0x24ea620 (arena-backed: shared native cell)
DAT_024ea628 = _SF64(0x24EA628)      # @ 0x24ea628 (arena-backed: shared native cell)
DAT_024ea640 = _SF64Arr(0x24EA640)   # @ 0x24ea640 double array (arena-backed: shared native array)
DAT_024ea770 = _SF64Arr(0x24EA770)   # @ 0x24ea770 double array (arena-backed: shared native array)
DAT_024ea8a0 = _SF64Arr(0x24EA8A0)   # @ 0x24ea8a0 double array (arena-backed: shared native array)


def compute_influence_b(param_1, param_2, param_3, param_4, param_5, param_6) -> None:
    """Mirror of 0x40d657..0x40e00f.

    param_1/2/3: _F64 — native input value pointers.
    param_4/5/6: _F64 — native double* accumulators (in/out).
    """
    # 0x40d660-0x40d67b: *param_4 = *param_5 = *param_6 = double at 0x47a730
    param_4.value = DAT_0047a730.value
    param_5.value = DAT_0047a730.value
    param_6.value = DAT_0047a730.value
    # 0x40d67c-0x40d681: dVar1 (EBP-0x10) = *param_1;
    #                   local_c (EBP-0x8) = group_count
    dVar1 = param_1.value
    local_c = group_count.value
    # 0x40d682-0x40d6a8: _DAT_01dc3b60 = c * dVar1; uVar2 (EBP-0x18) =
    #   *param_2; uVar3 (EBP-0x20) = *param_3; spills to scratch block
    DAT_01dc3b60.value = inv_beta_compressibility.value * dVar1
    uVar2 = param_2.value
    uVar3 = param_3.value
    DAT_01dc3b68.value = uVar2
    DAT_01dc3b70.value = uVar3
    # 0x40d6a8: JLE 0x40dff3 — skip everything if local_c <= 0
    if 0 < local_c:
        # 0x40d6ae-0x40d6ba: local_28 = &element_records; local_2c = 0x130;
        #                   local_30 = 0x960
        local_28_idx = 0         # element index into element_records
        local_2c = 0x130
        local_30 = 0x960
        while True:  # outer loop head at 0x40d6df
            # 0x40d6bf-0x40d6c6: local_34 = 0; local_38 = *local_28
            local_34 = 0
            local_38 = element_records.get(local_28_idx)
            # 0x40d6c6: JLE 0x40dfc4 — skip middle loop if local_38 <= 0
            if 0 < local_38:
                # 0x40d6d0: pdVar12 = (double *)(local_2c + 0x26537b0)
                pdVar12_k = local_2c // 8
                while True:  # middle loop head at 0x40d6ff
                    # 0x40d6d5-0x40d6dc: local_40 = 1; local_3c = local_28[3]
                    local_40 = 1
                    local_3c = element_records.get(local_28_idx + 3)
                    # 0x40d6dc: JLE 0x40dfb2 — skip innermost if local_3c <= 0
                    if 0 < local_3c:
                        # 0x40d6e6-0x40d6f1: pdVar16/pdVar14 pointer setup:
                        #   EDI = 0x26584f8 + (local_34*8 + local_30) + 8
                        #   ESI = 0xd81038 + (local_34*8 + local_30) + 8
                        k16 = _i32(local_30 // 8 + local_34)  # pdVar16 elem
                        k14 = _i32(local_30 // 8 + local_34)  # pdVar14 elem
                        while True:  # innermost head at 0x40d735
                            # 0x40d735-0x40d73d: local_34 += 1; EDI += 8;
                            #   ESI += 8
                            local_34 = _i32(local_34 + 1)
                            k16 = _i32(k16 + 1)
                            k14 = _i32(k14 + 1)
                            # 0x40d745-0x40d74e: if (local_28[9] != 0 &&
                            #   local_40 == 1) first-step block
                            if (element_records.get(local_28_idx + 9) != 0
                                    and local_40 == 1):
                                # ==== pass A (0x40d74e+) ====
                                c = inv_beta_compressibility.value
                                K = DAT_0047a758.value
                                DAT_01dc3ae0.value = 1
                                DAT_01dc3ae8.value = -5
                                step_flag.value = 0
                                DAT_01dc3b00.value = c * DAT_026537b0.get(pdVar12_k)
                                DAT_01dc3b08.value = c * DAT_026537b0.get(pdVar12_k + 0x156)
                                DAT_01dc3b10.value = c * DAT_026537b0.get(pdVar12_k + 0x2ac)
                                DAT_01dc3b18.value = c * DAT_026537b0.get(pdVar12_k + 0x402)
                                DAT_01dc3b20.value = DAT_026537b0.get(pdVar12_k + 0x72)
                                DAT_01dc3b28.value = DAT_026537b0.get(pdVar12_k + 0x1c8)
                                DAT_01dc3b30.value = DAT_026537b0.get(pdVar12_k + 0x31e)
                                DAT_01dc3b38.value = DAT_026537b0.get(pdVar12_k + 0x474)
                                DAT_01dc3b40.value = DAT_026537b0.get(pdVar12_k + 0xe4)
                                DAT_01dc3b48.value = DAT_026537b0.get(pdVar12_k + 0x23a)
                                DAT_01dc3b50.value = DAT_026537b0.get(pdVar12_k + 0x390)
                                DAT_01dc3b58.value = DAT_026537b0.get(pdVar12_k + 0x4e6)
                                DAT_01dc3b60.value = c * dVar1
                                DAT_01dc3b68.value = uVar2
                                DAT_01dc3b70.value = uVar3
                                panel_induction_kernel()
                                # 0x40d7a0-0x40d7ca: index update + 3 stores
                                running_element_index.value = _i32(
                                    running_element_index.value + step_flag.value)
                                if step_flag.value != 0:
                                    DAT_024ea640.set(running_element_index.value,
                                        DAT_024ea600.value * DAT_00d81038.get(k14) * c)
                                    DAT_024ea770.set(running_element_index.value,
                                        DAT_024ea608.value * DAT_00d81038.get(k14))
                                    DAT_024ea8a0.set(running_element_index.value,
                                        DAT_024ea610.value * DAT_00d81038.get(k14))
                                # 0x40d7cc-0x40d7d0: differences (80-bit)
                                dVar4 = DAT_01dc3b10.value - DAT_01dc3b00.value
                                dVar5 = DAT_01dc3b30.value - DAT_01dc3b20.value
                                dVar6 = DAT_01dc3b50.value - DAT_01dc3b40.value
                                # 0x40d7d2-0x40d7ea: ssq; r1 = x87_sqrt(ssq)
                                ssq = dVar6 * dVar6 + (dVar5 * dVar5 + dVar4 * dVar4)
                                r1 = x87_sqrt(ssq)
                                # 0x40d7ec-0x40d80c: stashed f18/f19/z3;
                                #   r2 = x87_sqrt(f18^2 + f19^2)
                                #   (UNRESOLVED idiom — see docstring)
                                f18 = (DAT_01dc3b18.value + dVar4
                                       - DAT_01dc3b08.value) * K
                                f19 = (DAT_01dc3b38.value + dVar5
                                       - DAT_01dc3b28.value) * K
                                r2 = x87_sqrt(f18 * f18 + f19 * f19)
                                # 0x40d80e-0x40d829: pdVar16-based differences
                                d45 = DAT_026584f8.get(k16 + 0x1519) \
                                    - DAT_026584f8.get(k16)
                                d67 = DAT_026584f8.get(k16 + 0x189d) \
                                    - DAT_026584f8.get(k16 + 0x385)
                                d89 = DAT_026584f8.get(k16 + 0x1c21) \
                                    - DAT_026584f8.get(k16 + 0x709)
                                # 0x40d830-0x40d848: r3 = x87_sqrt(
                                #   (c*d45)^2 + (c*d67)^2)  (UNRESOLVED idiom)
                                r3 = x87_sqrt((c * d45) * (c * d45)
                                                  + (c * d67) * (c * d67))
                                # 0x40d84a-0x40d871: second squares triple
                                h1 = (d45 + DAT_026584f8.get(k16 + 0x1fa5)
                                      - DAT_026584f8.get(k16 + 0xa8d)) * K * c
                                h2 = (d67 + DAT_026584f8.get(k16 + 0x2329)
                                      - DAT_026584f8.get(k16 + 0xe11)) * K * c
                                # 0x40d8e0-0x40d8f8: r4 = x87_sqrt(
                                #   h1^2 + h2^2)  (UNRESOLVED idiom)
                                r4 = x87_sqrt(h1 * h1 + h2 * h2)
                                # 0x40d8fa-0x40d916: t chain (80-bit):
                                #   t = x*K*r3/r4*r2/r1
                                DAT_01dc3ae0.value = 1
                                DAT_01dc3ae8.value = -5
                                t = DAT_00d81038.get(k14) * K * r3 / r4 * r2 / r1
                                # 0x40d916-0x40d93d: *param_4/5/6 updates +
                                #   spills; step_flag = 0 interleaved
                                param_4.value = t * DAT_01dc3b78.value + param_4.value
                                spill48 = param_4.value      # @ EBP-0x48
                                step_flag.value = 0
                                param_5.value = t * DAT_01dc3b80.value + param_5.value
                                spill50 = param_5.value      # @ EBP-0x50
                                param_6.value = t * DAT_01dc3b88.value + param_6.value
                                spill58 = param_6.value      # @ EBP-0x58
                                # ==== pass B (0x40d93f+) ====
                                DAT_01dc3b00.value = c * DAT_026537b0.get(pdVar12_k + 0x558)
                                DAT_01dc3b08.value = c * DAT_026537b0.get(pdVar12_k + 0x6ae)
                                DAT_01dc3b10.value = c * DAT_026537b0.get(pdVar12_k + 0x804)
                                DAT_01dc3b18.value = c * DAT_026537b0.get(pdVar12_k + 0x95a)
                                DAT_01dc3b20.value = DAT_026537b0.get(pdVar12_k + 0x5ca)
                                DAT_01dc3b28.value = DAT_026537b0.get(pdVar12_k + 0x720)
                                DAT_01dc3b30.value = DAT_026537b0.get(pdVar12_k + 0x876)
                                DAT_01dc3b38.value = DAT_026537b0.get(pdVar12_k + 0x9cc)
                                DAT_01dc3b40.value = DAT_026537b0.get(pdVar12_k + 0x63c)
                                DAT_01dc3b48.value = DAT_026537b0.get(pdVar12_k + 0x792)
                                DAT_01dc3b50.value = DAT_026537b0.get(pdVar12_k + 0x8e8)
                                DAT_01dc3b58.value = DAT_026537b0.get(pdVar12_k + 0xa3e)
                                DAT_01dc3b60.value = c * dVar1
                                DAT_01dc3b68.value = uVar2
                                DAT_01dc3b70.value = uVar3
                                panel_induction_kernel()
                                # 0x40da41-0x40da6b: index update + 3 stores
                                iVar11 = _i32(running_element_index.value
                                              + step_flag.value)
                                running_element_index.value = iVar11
                                if step_flag.value != 0:
                                    DAT_024ea640.set(iVar11,
                                        DAT_024ea600.value * DAT_00d81038.get(k14) * c)
                                    DAT_024ea770.set(iVar11,
                                        DAT_024ea608.value * DAT_00d81038.get(k14))
                                    DAT_024ea8a0.set(iVar11,
                                        DAT_024ea610.value * DAT_00d81038.get(k14))
                                # 0x40da6d-0x40da71: differences
                                dVar4 = DAT_01dc3b10.value - DAT_01dc3b00.value
                                dVar5 = DAT_01dc3b30.value - DAT_01dc3b20.value
                                dVar6 = DAT_01dc3b50.value - DAT_01dc3b40.value
                                # 0x40da73-0x40da8b: r1b = x87_sqrt(ssq)
                                ssq = dVar6 * dVar6 + (dVar5 * dVar5 + dVar4 * dVar4)
                                r1b = x87_sqrt(ssq)
                                # 0x40da8d-0x40daad: r2b (UNRESOLVED idiom)
                                f21 = (DAT_01dc3b18.value + dVar4
                                       - DAT_01dc3b08.value) * K
                                f22 = (DAT_01dc3b38.value + dVar5
                                       - DAT_01dc3b28.value) * K
                                r2b = x87_sqrt(f21 * f21 + f22 * f22)
                                # 0x40daaf-0x40daca: pdVar16 differences
                                d45b = DAT_026584f8.get(k16 + 0x1519) \
                                    - DAT_026584f8.get(k16)
                                d67b = DAT_026584f8.get(k16 + 0x189d) \
                                    - DAT_026584f8.get(k16 + 0x385)
                                d89b = DAT_026584f8.get(k16 + 0x1c21) \
                                    - DAT_026584f8.get(k16 + 0x709)
                                # 0x40dacc-0x40dae4: r3b (UNRESOLVED idiom)
                                r3b = x87_sqrt((c * d45b) * (c * d45b)
                                                   + (c * d67b) * (c * d67b))
                                # 0x40dae6-0x40db0d: second squares triple
                                h1b = (d45b + DAT_026584f8.get(k16 + 0x1fa5)
                                       - DAT_026584f8.get(k16 + 0xa8d)) * K * c
                                h2b = (d67b + DAT_026584f8.get(k16 + 0x2329)
                                       - DAT_026584f8.get(k16 + 0xe11)) * K * c
                                # 0x40db0a-0x40db22: r4b (UNRESOLVED idiom)
                                r4b = x87_sqrt(h1b * h1b + h2b * h2b)
                                # 0x40db24-0x40db42: t2 chain (80-bit):
                                #   t2 = x*K*r3b/r4b*r2b/r1b
                                t2 = DAT_00d81038.get(k14) * K * r3b / r4b * r2b / r1b
                                # 0x40db44-0x40db6b: *param_4/5/6 from spills
                                param_4.value = t2 * DAT_01dc3b78.value + spill48
                                param_5.value = t2 * DAT_01dc3b80.value + spill50
                                param_6.value = t2 * DAT_01dc3b88.value + spill58
                            # ==== unconditional per-step tail (0x40dd9c+) ====
                            c = inv_beta_compressibility.value
                            DAT_01dc3ae0.value = 1
                            DAT_01dc3ae8.value = -5
                            step_flag.value = 0
                            DAT_01dc3b00.value = c * DAT_026584f8.get(k16)
                            DAT_01dc3b08.value = c * DAT_026584f8.get(k16 + 0xa8d)
                            DAT_01dc3b10.value = c * DAT_026584f8.get(k16 + 0x1519)
                            DAT_01dc3b18.value = c * DAT_026584f8.get(k16 + 0x1fa5)
                            DAT_01dc3b20.value = DAT_026584f8.get(k16 + 0x385)
                            DAT_01dc3b28.value = DAT_026584f8.get(k16 + 0xe11)
                            DAT_01dc3b30.value = DAT_026584f8.get(k16 + 0x189d)
                            DAT_01dc3b38.value = DAT_026584f8.get(k16 + 0x2329)
                            DAT_01dc3b40.value = DAT_026584f8.get(k16 + 0x709)
                            DAT_01dc3b48.value = DAT_026584f8.get(k16 + 0x1195)
                            DAT_01dc3b50.value = DAT_026584f8.get(k16 + 0x1c21)
                            DAT_01dc3b58.value = DAT_026584f8.get(k16 + 0x26ad)
                            DAT_01dc3b60.value = c * dVar1
                            DAT_01dc3b68.value = uVar2
                            DAT_01dc3b70.value = uVar3
                            panel_induction_kernel()
                            # 0x40de40-0x40de49: index update (unconditional)
                            iVar11 = _i32(running_element_index.value
                                          + step_flag.value)
                            running_element_index.value = iVar11
                            # 0x40de4b-0x40de9a: 3 conditional stores
                            if step_flag.value != 0:
                                DAT_024ea640.set(iVar11,
                                    (DAT_024ea600.value + DAT_024ea618.value)
                                    * DAT_00d81038.get(k14) * c)
                                DAT_024ea770.set(iVar11,
                                    (DAT_024ea608.value + DAT_024ea620.value)
                                    * DAT_00d81038.get(k14))
                                DAT_024ea8a0.set(iVar11,
                                    (DAT_024ea610.value + DAT_024ea628.value)
                                    * DAT_00d81038.get(k14))
                            # 0x40de9c-0x40ded8: *param_4 / *param_5
                            #   accumulations (80-bit chains). [ESI+0x3c30] =
                            #   element k14 + 0x786; [ESI+0x5850] = k14 + 0xb0a
                            x787 = DAT_00d81038.get(k14 + 0x786)
                            xb0b = DAT_00d81038.get(k14 + 0xB0A)
                            x = DAT_00d81038.get(k14)
                            param_4.value = DAT_01dc3ba8.value * x787 \
                                + ((DAT_01dc3b78.value + DAT_01dc3b90.value)
                                   * x + param_4.value) \
                                + DAT_01dc3bc0.value * xb0b
                            param_5.value = DAT_01dc3bb0.value * x787 \
                                + ((DAT_01dc3b80.value + DAT_01dc3b98.value)
                                   * x + param_5.value) \
                                + DAT_01dc3bc8.value * xb0b
                            # 0x40ded8-0x40def8: *param_6 accumulation;
                            #   local_40 += 1; local_3c -= 1
                            in_ST0 = (DAT_01dc3b88.value + DAT_01dc3ba0.value) \
                                * x + param_6.value + DAT_01dc3bb8.value * x787
                            param_6.value = DAT_01dc3bd0.value * xb0b + in_ST0
                            local_40 = _i32(local_40 + 1)
                            local_3c = _i32(local_3c - 1)
                            # 0x40def8: JG 0x40d735 — loop while 0 < local_3c
                            if not (0 < local_3c):
                                break
                    # LAB_0040dfb2 (middle step): 0x40dfb2-0x40dfc2
                    pdVar12_k = _i32(pdVar12_k + 1)
                    local_38 = _i32(local_38 - 1)
                    # 0x40dfc0: JG 0x40d6ff — loop while 0 < local_38
                    if not (0 < local_38):
                        break
            # LAB_0040dfc4 (outer step): 0x40dfc4-0x40dfde
            local_2c = _i32(local_2c + 0x130)
            local_30 = _i32(local_30 + 0x960)
            local_28_idx = _i32(local_28_idx + 1)
            local_c = _i32(local_c - 1)
            # 0x40dfdc: JG 0x40d6df — loop while 0 < local_c
            if not (0 < local_c):
                break

    # ---- tail (0x40dff3) ----
    # 0x40dff3-0x40e003: *param_4 = c * *param_4 (FLD c; FMUL [param_4];
    #   FSTP [param_4]); epilogue; RET 0x18
    param_4.value = inv_beta_compressibility.value * param_4.value
    return


# Native-name alias (registry keeps FUN_0040d657 canonical for address lookups).
FUN_0040d657 = compute_influence_b
