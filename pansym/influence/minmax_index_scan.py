"""minmax_index_scan (FUN_00420ab5) — readable translation of Pansym98.exe
code at 0x420ab5.

Native address range: 0x420ab5 .. 0x420b41 (exclusive end), 140 addresses,
8 basic blocks (Ghidra 12.2).
Native signature:  void FUN_00420ab5(float *param_1, int *param_2,
                   int *param_3, float *param_4, int *param_5, float *param_6)
                   [cdecl, RET 0x18 — callee cleans 6 stack args]
Frame:             no EBP frame: SUB ESP,0xc; PUSH EBX/ESI/EDI/EBP
                   (args at ESP+0x20 .. ESP+0x34)
Globals touched:   DAT_0048d83c, DAT_0048d838, DAT_0048d834, DAT_0048d830 —
                   int32 out-cells at 0x48d83c/0x48d838/0x48d834/0x48d830
                   (this module owns them; spanwise_mirror_split /
                   FUN_0041a821 imports them under their raw names)
Calls:             -
Caller:            FUN_0041a821 (0x41a821, spanwise_mirror_split) — min/max
                   scan whose max-index result picks the spanwise pivot

Semantics: one pass over a float32 array; tracks the min and max values
*and* their 1-based indices. The four out-cells are raw 32-bit bit
containers: the index cells hold int32, the value cells hold float32 bits
(the binary stores raw patterns: MOV EBP,[EAX]; MOV [EBX],EBP), so the
cells are modelled as int32 bit containers and converted with
_bits_of_f32/_f32_of_bits at the float sites.

Translation notes:
- The caller passes an int array as param_1 (type pun, values copied from
  an int array in FUN_0041a821); param_1 is modelled as a float32 array
  whose .get() yields float32 values.
- NaN semantics (behavior-critical, kept verbatim): the min compare is
  FCOMP + AND AH,0x5 (C0|C2), so an UNORDERED (NaN) comparison also enters
  the min-update branch; the max compare is AND AH,0x41 + JNP, which enters
  the max-update branch on NaN. Modelled explicitly with math.isnan; plain
  `<` / `>` otherwise.
- Cell naming: the four 0x48d83x cells keep their raw DAT_ names because
  the polished caller imports them under those names. (0x48d83c is
  registered elsewhere as smoothing_ring_bias for its role in
  smooth_viscous_history; shared-cell, module-local-instance convention
  applies — each module owns its own instance.)


Moved from the flat ``port_sync/FUN_00420ab5.py`` to
``pansym/influence/minmax_index_scan.py`` (deep-refactor step 25,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_00420ab5.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations

import math
import struct


def _i32(x: int) -> int:
    """Wrap to signed 32-bit, modelling x86 32-bit register arithmetic."""
    x &= 0xFFFFFFFF
    return x - 0x100000000 if x & 0x80000000 else x


def _f32_of_bits(bits: int) -> float:
    """Reinterpret an int32 bit pattern as float32 (FCOMP float ptr)."""
    return struct.unpack("<f", struct.pack("<I", _i32(bits) & 0xFFFFFFFF))[0]


def _bits_of_f32(x: float) -> int:
    """Reinterpret a float32 value as int32 bit pattern (raw dword store)."""
    return _i32(struct.unpack("<I", struct.pack("<f", x))[0])


class _I32:
    """One int32 global slot (dword); also serves as a float32 bit container."""
    __slots__ = ("value",)

    def __init__(self, value: int = 0):
        self.value = _i32(value)

    # pointer-deref interop: callees modelled with the [0] cell
    # convention read/write *param through subscript.
    def __getitem__(self, idx):
        return self.value

    def __setitem__(self, idx, v):
        self.value = v
# Out-cells at their native addresses (owned here; the polished
# spanwise_mirror_split (FUN_0041a821) imports them under these raw names).
# Roles in this module: 0x48d83c = min-index out (param_3),
# 0x48d838 = min-value out as float32 bits (param_4), 0x48d834 = max-index
# out (param_5), 0x48d830 = max-value out as float32 bits (param_6).
DAT_0048d83c = _I32()      # @ 0x48d83c  min-index out (param_3)
DAT_0048d838 = _I32()      # @ 0x48d838  min-value out as float bits (param_4)
DAT_0048d834 = _I32()      # @ 0x48d834  max-index out (param_5)
DAT_0048d830 = _I32()      # @ 0x48d830  max-value out as float bits (param_6)


def minmax_index_scan(param_1, param_2: _I32, param_3: _I32, param_4: _I32,
                      param_5: _I32, param_6: _I32) -> None:
    """Mirror of 0x420ab5..0x420b40.

    param_1: float32 array (native `float *`, element stride 4).
    param_2: _I32 — count slot (native `int *`, read).
    param_3: _I32 — min-index out slot (native `int *`, written).
    param_4: _I32 — min-value out cell, float32 bits (native `float *`).
    param_5: _I32 — max-index out slot (native `int *`, written).
    param_6: _I32 — max-value out cell, float32 bits (native `float *`).
    Returns: None (void).
    """
    # 0x420ac9-0x420ad3: EBP = [param_1] (raw bits);
    #                   [param_4] = EBP; [param_6] = EBP  (raw dword copies)
    fVar1_bits = _bits_of_f32(param_1.get(0))
    param_4.value = fVar1_bits
    param_6.value = fVar1_bits
    # 0x420ad6-0x420ae6: iVar3 = [param_2] (count); [param_5] = 1; iVar4 = 1
    #                   ([ESP+0x10]); [param_3] = 1
    iVar3 = param_2.value
    param_5.value = 1
    iVar4 = 1
    param_3.value = 1
    if 0 < iVar3:
        k = 0                     # element index into param_1
        while True:               # loop head 0x420afd; JG back
            # 0x420b00-0x420b02: FLD float ptr [param_1]; FST ST1 (keep)
            fVar1 = param_1.get(k)
            in_ST0 = fVar1
            # 0x420b05-0x420b0c: FCOMP float ptr [param_4]; FNSTSW; AND
            #                   AH,0x5 (C0|C2); JZ 0x420b14 — NOTE: NaN
            #                   (unordered, either operand) enters the
            #                   update branch.
            _min = _f32_of_bits(param_4.value)
            if (in_ST0 < _min or math.isnan(in_ST0)
                    or math.isnan(_min)):
                # 0x420b0e-0x420b12: FST [param_4]; [param_3] = iVar4
                param_4.value = _bits_of_f32(fVar1)
                param_3.value = iVar4
            # 0x420b14-0x420b1b: FLD ST0; FCOMP float ptr [param_6];
            #                   AND AH,0x41 (C0|C3); JNP 0x420b2c — enters
            #                   on NaN or new > current max.
            fVar2 = _f32_of_bits(param_6.value)
            if (math.isnan(in_ST0) or math.isnan(fVar2)
                    or in_ST0 > fVar2):
                # 0x420b1e-0x420b24: FST [param_6]; [param_5] = iVar4
                param_6.value = _bits_of_f32(fVar1)
                param_5.value = iVar4
            # 0x420b27-0x420b30: INC ESI; ADD EBP,4; DEC EDX; JG loop head
            iVar4 = iVar4 + 1
            k = k + 1
            iVar3 = iVar3 + -1
            if not (0 < iVar3):
                break

    # 0x420b35-0x420b40: FFREE ST0; POP EBP/EDI/ESI/EBX; ADD ESP,0xc;
    #                   RET 0x18
    return


# Back-compat alias: polished caller FUN_0041a821.py imports the legacy
# name FUN_00420ab5.
FUN_00420ab5 = minmax_index_scan
