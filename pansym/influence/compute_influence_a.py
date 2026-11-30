"""compute_influence_a (FUN_0040d299) — literal Python translation of Pansym98.exe code at 0x40d299.

Native address range: 0x40d299 .. 0x40d657 (exclusive end), 958 addresses,
16 basic blocks (Ghidra 12.2, body range 0x40d299-0x40d657).
Native signature:  void FUN_0040d299(double *param_1, undefined8 *param_2,
                   undefined8 *param_3, double *param_4, double *param_5,
                   double *param_6)   [stdcall, RET 0x18: callee cleans the
                   six 4-byte arguments]
Frame:             PUSH EBP; MOV EBP,ESP; SUB ESP,0x2c; PUSH EBX/ESI/EDI;
                   locals: EBP-0x4 outer counter (copy of DAT_026c5da0),
                   EBP-0x8 current &DAT_02653820 element (local_c),
                   EBP-0xc running offset local_10 (init 0xab0, += 0xab0),
                   EBP-0x10 running offset local_14 (init 0x980, += 0x980),
                   EBP-0x14 inner counter local_18 (= local_c[3]),
                   EBP-0x18 local_1c = local_10 + 0x48, EBP-0x1c local_20 =
                   local_14 + 0x40, EBP-0x20 innermost counter local_24 =
                   local_c[9] - 1, EBP-0x24/-0x28 local_2c double (low dword at
                   -0x28), EBP-0x2c local_30 pointer.
                   Epilogue: POP EDI/ESI/EBX; MOV ESP,EBP; POP EBP; RET 0x18.
Globals touched:   DAT_0047a730/@0x47a734 (double constant pair, read into
                   *param_4/*param_5/*param_6 and local_2c),
                   DAT_026c5da0 (int32 outer loop count @ 0x26c5da0),
                   _DAT_026735c0 (double multiplier @ 0x26735c0),
                   DAT_02653820 (int32 struct array @ 0x2653820, stride 4:
                   fields [0] enable flag, [3] inner count, [9] innermost
                   count), DAT_025d4550 / DAT_025d4598 (double arrays @
                   0x25d4550 / 0x25d4598, walked at +8 per innermost step),
                   DAT_00d82fd0 (double array @ 0xd82fd0, walked via
                   pdVar3 = base + local_14), DAT_02603d50 (double array @
                   0x2603d50, walked via local_30 = base + local_14),
                   DAT_01dc3ae0 / DAT_01dc3ae8 (int32 control cells @
                   0x1dc3ae0 / 0x1dc3ae8, set to 1 / -5 per step),
                   DAT_024ea9dc (int32 step flag/counter @ 0x24ea9dc),
                   DAT_024ea9d8 (int32 running element index @ 0x24ea9d8),
                   _DAT_01dc3b00 .. _DAT_01dc3c00 (double scratch block
                   0x1dc3b00-0x1dc3c00, ten stride-8 stores per step),
                   _DAT_024ea600..0x24ea638 (double constants/inputs at
                   0x24ea600/608/610/618/620/628/630/638),
                   DAT_024ea640 / DAT_024ea770 / DAT_024ea8a0 (double
                   arrays @ 0x24ea640 / 0x24ea770 / 0x24ea8a0, indexed by
                   DAT_024ea9d8), DAT_00491910 / DAT_00491908 / DAT_00491900
                   (doubles @ 0x491910 / 0x491908 / 0x491900, written by the
                   callee and read back here).
Calls:             FUN_00408b00 (0x408b00) — void(void); called once per
                   innermost step after the scratch block is filled;
                   may set DAT_024ea9dc / scratch cells 0x1dc3b78..0x1dc3c00.
                   FUN_0041a2c5 (0x41a2c5) — tail call with (param_1, param_2,
                   param_3, &DAT_00491910, &DAT_00491908, &DAT_00491900).
Callers:           0x416c05, 0x40598f (from index.json).

Translation notes:
- All integer arithmetic is signed 32-bit (x86 register semantics); _i32 wraps.
- x87 modelling: float10 (80-bit) values and operations are modelled as
  Python floats (binary64). The per-step accumulation chains (products and
  sums of 3-4 terms) are evaluated on the x87 in 80-bit precision, so last-ulp
  differences vs this binary64 model are possible; flagged in comments.
- EAX holds the running index across the innermost loop: it is stored back to
  DAT_024ea9d8 at the top of every step (0x40d391: MOV [0x024ea9d8],EAX),
  reloaded, and incremented by DAT_024ea9dc (0x40d3c7: ADD EAX,EDX). Net
  effect per step: DAT_024ea9d8 += DAT_024ea9dc (Ghidra folds this into the
  global itself; kept as a plain Python local `eax_idx` for fidelity).
- The second TEST EDX,EDX / JZ 0x40d4d5 at 0x40d40f is redundant (EDX is not
  modified between the two tests); translated as a single condition.
- 0x40d3f4: FLD double ptr [0x024ea640] reads element 0 of the DAT_024ea640
  array (flat address), NOT the element just written at index EAX. Kept
  verbatim from the assembly (pseudo shows the same flat read).
- Pointer bases checked against the assembly: EDI = local_10 + 0x48 +
  0x25d4508 (= pdVar5 base 0x25d4550 + local_10), ESI = local_10 + 0x48 +
  0x25d4550 (= pdVar4 base 0x25d4598 + local_10), EBX = local_14 + 0x40 +
  0xd82f90 (= pdVar3 base 0xd82fd0 + local_14); the pdVar3[-0x786] load is
  [EBX - 0x3c30] (0x40d3cf).
- DAT_0047a730/@0x47a734 initialised to 0.0 following python/FUN_0040b8dd.py
  (which records this pair as the double constant 0.0); the export artifacts
  for this function contain only the reads.
- DAT_025d4550 / DAT_025d4598 / DAT_00d82fd0 / DAT_02603d50 / DAT_024ea640 /
  DAT_024ea770 / DAT_024ea8a0 are modelled as sparse float64 arrays keyed by
  native element index (base address = index 0); unwritten cells read 0.0
  (BSS). UNRESOLVED: native extents unknown.


Moved from the flat ``port_sync/FUN_0040d299.py`` to
``pansym/influence/compute_influence_a.py`` (deep-refactor step 25,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_0040d299.py``
is now a module-alias transition shim resolving to this
module object."""

import struct

from pansym.influence.panel_induction_kernel import FUN_00408b00 as panel_induction_kernel  # native 0x408b00 (exported separately)
from pansym.influence.influence_farfield_tail import FUN_0041a2c5 as influence_farfield_tail  # native 0x41a2c5 (exported separately)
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
DAT_0047a730 = _F64(0.0)   # @ 0x47a730 (+0x47a734) double constant 0.0
group_count = _SI32(0x26C5DA0)      # @ 0x26c5da0 outer loop count (arena-backed: shared 0x26c5d block)
inv_beta_compressibility = _SF64(0x26735C0)      # @ 0x26735c0 double multiplier (fVar7 source) (arena-backed: shared native cell)
element_config_records = _SI32Arr(0x2653820)   # @ 0x2653820 int32 struct array (arena-backed: shared native array)
DAT_025d4550 = _SF64Arr(0x25D4550)   # @ 0x25d4550 double array (pdVar5) (arena-backed: shared native array)
DAT_025d4598 = _SF64Arr(0x25D4598)   # @ 0x25d4598 double array (pdVar4) (arena-backed: shared native array)
DAT_00d82fd0 = _SF64Arr(0xD82FD0)   # @ 0xd82fd0 double array (pdVar3) (arena-backed: shared native array)
DAT_02603d50 = _SF64Arr(0x2603D50)   # @ 0x2603d50 double array (local_30) (arena-backed: shared native array)
DAT_01dc3ae0 = _SI32(0x1DC3AE0)      # @ 0x1dc3ae0 control cell (set to 1 per step) (arena-backed: shared native cell)
DAT_01dc3ae8 = _SI32(0x1DC3AE8)      # @ 0x1dc3ae8 control cell (set to -5 per step) (arena-backed: shared native cell)
step_flag = _SI32(0x24EA9DC)      # @ 0x24ea9dc step flag/counter (set by panel_induction_kernel?) (arena-backed: shared native cell)
running_element_index = _SI32(0x24EA9D8)      # @ 0x24ea9d8 running element index (arena-backed: shared native cell)
# Scratch double block 0x1dc3b00 .. 0x1dc3c00 (stride 8), one slot per store.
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
DAT_01dc3bd8 = _SF64(0x1DC3BD8)      # @ 0x1dc3bd8 (arena-backed: shared native cell)
DAT_01dc3be0 = _SF64(0x1DC3BE0)      # @ 0x1dc3be0 (arena-backed: shared native cell)
DAT_01dc3be8 = _SF64(0x1DC3BE8)      # @ 0x1dc3be8 (arena-backed: shared native cell)
DAT_01dc3bf0 = _SF64(0x1DC3BF0)      # @ 0x1dc3bf0 (arena-backed: shared native cell)
DAT_01dc3bf8 = _SF64(0x1DC3BF8)      # @ 0x1dc3bf8 (arena-backed: shared native cell)
DAT_01dc3c00 = _SF64(0x1DC3C00)      # @ 0x1dc3c00 (arena-backed: shared native cell)
DAT_024ea600 = _SF64(0x24EA600)      # @ 0x24ea600 (arena-backed: shared native cell)
DAT_024ea608 = _SF64(0x24EA608)      # @ 0x24ea608 (arena-backed: shared native cell)
DAT_024ea610 = _SF64(0x24EA610)      # @ 0x24ea610 (arena-backed: shared native cell)
DAT_024ea618 = _SF64(0x24EA618)      # @ 0x24ea618 (arena-backed: shared native cell)
DAT_024ea620 = _SF64(0x24EA620)      # @ 0x24ea620 (arena-backed: shared native cell)
DAT_024ea628 = _SF64(0x24EA628)      # @ 0x24ea628 (arena-backed: shared native cell)
DAT_024ea630 = _SF64(0x24EA630)      # @ 0x24ea630 (arena-backed: shared native cell)
DAT_024ea638 = _SF64(0x24EA638)      # @ 0x24ea638 (arena-backed: shared native cell)
DAT_024ea640 = _SF64Arr(0x24EA640)   # @ 0x24ea640 double array (arena-backed: shared native array)
DAT_024ea770 = _SF64Arr(0x24EA770)   # @ 0x24ea770 double array (arena-backed: shared native array)
DAT_024ea8a0 = _SF64Arr(0x24EA8A0)   # @ 0x24ea8a0 double array (arena-backed: shared native array)
DAT_00491910 = _SF64(0x491910)      # @ 0x491910 (written by influence_farfield_tail) (arena-backed: shared native cell)
DAT_00491908 = _SF64(0x491908)      # @ 0x491908 (arena-backed: shared native cell)
DAT_00491900 = _SF64(0x491900)      # @ 0x491900 (arena-backed: shared native cell)


def compute_influence_a(param_1, param_2, param_3, param_4, param_5, param_6) -> None:
    """Mirror of 0x40d299..0x40d654.

    param_1: _F64 — native `double *param_1` (input value).
    param_2: _F64 — native `undefined8 *param_2` (input value).
    param_3: _F64 — native `undefined8 *param_3` (input value).
    param_4/5/6: _F64 — native `double *` accumulators (in/out).
    """
    # 0x40d2a8-0x40d2bd: *param_4 = *param_5 = *param_6 = double at 0x47a730
    param_4.value = DAT_0047a730.value
    # 0x40d2b5: local_8 (EBP-0x4) = group_count
    local_8 = group_count.value
    param_5.value = DAT_0047a730.value
    param_6.value = DAT_0047a730.value
    # 0x40d2c5-0x40d2d4: fVar7 = inv_beta_compressibility (FLD, kept on the x87 stack);
    #                   _DAT_01dc3b60 = fVar7 * *param_1
    fVar7 = inv_beta_compressibility.value
    DAT_01dc3b60.value = fVar7 * param_1.value
    # 0x40d2d5-0x40d2de: _DAT_01dc3b68 = *param_2; _DAT_01dc3b70 = *param_3
    DAT_01dc3b68.value = param_2.value
    DAT_01dc3b70.value = param_3.value
    # 0x40d2d2: EAX = running_element_index (running index, kept in a register across
    #          the loops and written back at 0x40d636)
    eax_idx = running_element_index.value
    # 0x40d2da: JLE 0x40d5e7 — skip everything if local_8 <= 0
    if 0 < local_8:
        # 0x40d2ea-0x40d2f6: local_c = &element_config_records; local_10 = 0xab0;
        #                   local_14 = 0x980
        local_c_idx = 0          # element index into element_config_records
        local_10 = 0xAB0
        local_14 = 0x980
        while True:  # outer loop head at 0x40d31a
            # 0x40d2f9-0x40d2fb: if (*local_c == 0) next outer element
            if element_config_records.get(local_c_idx) != 0:
                # 0x40d305-0x40d30c: local_18 = local_c[3]; if <= 0 skip
                local_18 = element_config_records.get(local_c_idx + 3)
                if 0 < local_18:
                    while True:  # inner loop head at 0x40d346
                        # 0x40d34b-0x40d359: local_1c = local_10 + 0x48;
                        #                   local_20 = local_14 + 0x40
                        local_1c = _i32(local_10 + 0x48)
                        local_20 = _i32(local_14 + 0x40)
                        # 0x40d35e-0x40d365: local_2c = double at 0x47a730
                        local_2c = DAT_0047a730.value
                        # 0x40d36b-0x40d371: local_24 = local_c[9] - 1
                        local_24 = _i32(element_config_records.get(local_c_idx + 9) - 1)
                        # 0x40d377: JLE 0x40d596 — skip if local_24 <= 0
                        if 0 < local_24:
                            # 0x40d381-0x40d398: pointer setup
                            #   EDI = pdVar5 = 0x25d4550 + local_1c
                            #   ESI = pdVar4 = 0x25d4598 + local_1c
                            #   EBX = pdVar3 = 0xd82fd0 + local_20
                            #   [EBP-0x2c] = local_30 = 0x2603d50 + local_20
                            edi_k = local_1c // 8   # element index into
                                                    # DAT_025d4550 (local_1c
                                                    # is a multiple of 8)
                            esi_k = local_1c // 8   # element index into
                                                    # DAT_025d4598
                            ebx_k = local_20 // 8   # element index into
                                                    # DAT_00d82fd0
                            l30_k = local_20 // 8   # element index into
                                                    # DAT_02603d50
                            while True:  # innermost loop head at 0x40d391
                                # 0x40d39a-0x40d39e: running_element_index = EAX
                                running_element_index.value = eax_idx
                                # 0x40d3a1-0x40d3ab: control cells
                                DAT_01dc3ae0.value = 1
                                DAT_01dc3ae8.value = -5
                                step_flag.value = 0
                                # 0x40d3ad-0x40d3ca: scratch block fills
                                # (FLD ST0 duplicates of fVar7 on the x87;
                                # each FSTP pops back to fVar7)
                                DAT_01dc3b00.value = fVar7 * DAT_025d4550.get(edi_k)
                                DAT_01dc3b08.value = fVar7 * DAT_025d4598.get(esi_k)
                                DAT_01dc3b10.value = fVar7 * DAT_025d4550.get(edi_k + 1)
                                DAT_01dc3b18.value = fVar7 * DAT_025d4598.get(esi_k + 1)
                                DAT_01dc3b20.value = DAT_025d4550.get(edi_k + 0x402)
                                DAT_01dc3b28.value = DAT_025d4598.get(esi_k + 0x402)
                                DAT_01dc3b30.value = DAT_025d4550.get(edi_k + 0x403)
                                DAT_01dc3b38.value = DAT_025d4598.get(esi_k + 0x403)
                                DAT_01dc3b40.value = DAT_025d4550.get(edi_k + 0x804)
                                DAT_01dc3b48.value = DAT_025d4598.get(esi_k + 0x804)
                                DAT_01dc3b50.value = DAT_025d4550.get(edi_k + 0x805)
                                DAT_01dc3b58.value = DAT_025d4598.get(esi_k + 0x805)
                                # 0x40d3cf: ffree ST3/ST2/ST1/ST0 then
                                panel_induction_kernel()
                                # 0x40d3d1-0x40d3d7: in_ST1 = pdVar3[-0x786]
                                #   ([EBX - 0x3c30]); fVar7 reloaded to ST1
                                #   (FLD [0x026735c0]; FSTP ST1)
                                in_ST1 = DAT_00d82fd0.get(ebx_k - 0x786)
                                fVar7 = inv_beta_compressibility.value
                                # 0x40d3dc-0x40d3df: EDX = step_flag;
                                #   EAX = running_element_index; EAX += EDX
                                edx = step_flag.value
                                eax_idx = _i32(running_element_index.value + edx)
                                # 0x40d3e1-0x40d40d: if (EDX != 0) three
                                #   conditional stores (80-bit chains)
                                if edx != 0:
                                    # 0x40d3e7-0x40d3f2: ST3 = [0x24ea630]*pdVar3
                                    st3 = DAT_024ea630.value * DAT_00d82fd0.get(ebx_k)
                                    # 0x40d3f4-0x40d40b: store at
                                    #   [EAX*8 + 0x24ea640]; 80-bit chain:
                                    #   (([0x24ea600]+[0x24ea618]) * in_ST1 +
                                    #    ST3) * fVar7
                                    DAT_024ea640.set(eax_idx,
                                        ((DAT_024ea600.value + DAT_024ea618.value)
                                         * in_ST1 + st3) * fVar7)
                                    # 0x40d40d-0x40d422: store at
                                    #   [EAX*8 + 0x24ea770]
                                    st3 = DAT_024ea638.value * DAT_00d82fd0.get(ebx_k)
                                    DAT_024ea770.set(eax_idx,
                                        (DAT_024ea608.value + DAT_024ea620.value)
                                        * in_ST1 + st3)
                                    # 0x40d427-0x40d43c: store at
                                    #   [EAX*8 + 0x24ea8a0] (second TEST EDX
                                    #   at 0x40d40f is redundant — EDX
                                    #   unchanged; Ghidra's `if (bVar6)`)
                                    st3 = DAT_024ea640.get(0) * DAT_00d82fd0.get(ebx_k)
                                    DAT_024ea8a0.set(eax_idx,
                                        (DAT_024ea610.value + DAT_024ea628.value)
                                        * in_ST1 + st3)
                                # 0x40d43e-0x40d443: EDI += 8; ESI += 8;
                                #   EBX += 8 (pointer advances)
                                edi_k = _i32(edi_k + 1)
                                esi_k = _i32(esi_k + 1)
                                ebx_k = _i32(ebx_k + 1)
                                # 0x40d448-0x40d46f: *param_4 accumulation
                                #   (80-bit chain; local_2c * 0x1dc3bd8 +
                                #    ((0x1dc3b78+0x1dc3b90) * in_ST1 + *param_4)
                                #    + 0x1dc3bf0 * pdVar3[0])
                                st3 = DAT_01dc3bf0.value * DAT_00d82fd0.get(ebx_k - 1)
                                st4 = (DAT_01dc3b78.value + DAT_01dc3b90.value) \
                                    * in_ST1 + param_4.value
                                param_4.value = local_2c * DAT_01dc3bd8.value \
                                    + st4 + st3
                                # 0x40d471-0x40d498: *param_5 accumulation
                                st3 = DAT_01dc3bf8.value * DAT_00d82fd0.get(ebx_k - 1)
                                st4 = (DAT_01dc3b80.value + DAT_01dc3b98.value) \
                                    * in_ST1 + param_5.value
                                param_5.value = local_2c * DAT_01dc3be0.value \
                                    + st4 + st3
                                # 0x40d49a-0x40d4c1: *param_6 accumulation
                                st3 = DAT_01dc3c00.value * DAT_00d82fd0.get(ebx_k - 1)
                                st4 = (DAT_01dc3b88.value + DAT_01dc3ba0.value) \
                                    * in_ST1 + param_6.value
                                param_6.value = local_2c * DAT_01dc3be8.value \
                                    + st4 + st3
                                # 0x40d4c3-0x40d4c8: local_24 -= 1
                                local_24 = _i32(local_24 - 1)
                                # 0x40d4ca-0x40d4e0: local_2c = *local_30 *
                                #   in_ST1 + local_2c; local_30 += 8
                                local_2c = DAT_02603d50.get(l30_k) * in_ST1 \
                                    + local_2c
                                l30_k = _i32(l30_k + 1)
                                # 0x40d4e0: JG 0x40d391 (loop while 0 < local_24)
                                if not (0 < local_24):
                                    break
                        # LAB_0040d596 (inner loop step): 0x40d596-0x40d5ae
                        local_18 = _i32(local_18 - 1)
                        local_14 = local_20
                        local_10 = local_1c
                        # 0x40d5a8: JG 0x40d346 (loop while 0 < local_18)
                        if not (0 < local_18):
                            break
            # LAB_0040d5b7 (outer loop step): 0x40d5b7-0x40d5d6
            local_10 = _i32(local_10 + 0xAB0)
            local_c_idx = _i32(local_c_idx + 1)
            local_14 = _i32(local_14 + 0x980)
            local_8 = _i32(local_8 - 1)
            # 0x40d5d6: JG 0x40d31a (loop while 0 < local_8)
            if not (0 < local_8):
                break

    # ---- tail (0x40d5e7+) ----
    # 0x40d5ef-0x40d60d: influence_farfield_tail(param_1, param_2, param_3,
    #   &DAT_00491910, &DAT_00491908, &DAT_00491900)
    influence_farfield_tail(param_1, param_2, param_3,
                 DAT_00491910, DAT_00491908, DAT_00491900)
    # 0x40d60f: running_element_index = EAX (running index written back)
    running_element_index.value = eax_idx
    # 0x40d614-0x40d626: *param_4 = (_DAT_00491910 + *param_4) *
    #   _DAT_026735c0   (FLD/FADD/FMUL/FSTP double chain)
    param_4.value = (DAT_00491910.value + param_4.value) * inv_beta_compressibility.value
    # 0x40d628-0x40d634: *param_5 = _DAT_00491908 + *param_5
    param_5.value = DAT_00491908.value + param_5.value
    # 0x40d634-0x40d640: *param_6 = _DAT_00491900 + *param_6
    param_6.value = DAT_00491900.value + param_6.value
    # 0x40d643-0x40d654: epilogue; RET 0x18
    return


# Native-name alias (registry keeps FUN_0040d299 canonical for address lookups).
FUN_0040d299 = compute_influence_a
