"""cubic_hermite_eval (FUN_004266b6) — readable translation of Pansym98.exe
code at 0x4266b6.

Native address range: 0x4266b6 .. 0x4267a4 (exclusive end), 238 addresses,
1 basic block (Ghidra 12.2).
Native signature:  void FUN_004266b6(double *param_1, double *param_2,
                   double *param_3, double *param_4, double *param_5)
                   [stdcall, RET 0x14]
Callers:           0x42608a (contour_row_march).
Callees:           none.
Constants:         none (pure arithmetic).
Semantics:         cubic Hermite evaluation: fits the cubic through the two
                   abscissae param_1[0]/param_1[1] with endpoint values
                   param_2[0]/param_2[1] and endpoint slopes param_3[0]/
                   param_3[1], evaluates it at *param_4 and stores the
                   result in *param_5.  Coefficient scratch lives in the
                   globals at 0x5f4648..0x5f4660.
Translation notes (preserved verbatim from the raw translation):
- Full x87 stack trace performed instruction by instruction (FSTP ST(k) =
  store ST0 to ST(k) then POP, exposing the just-written value at ST(k-1);
  FLD ST(k) pushes a copy).  Ghidra's pseudo matches the native data flow
  for cubic_coef_c3/cubic_coef_c2/cubic_coef_c1/cubic_coef_c0 (native
  0x5f4660/0x5f4658/0x5f4650/0x5f4648) and for the fVar5 partial sum.
- DIVERGENCE (translated per assembly): the final evaluation at
  0x426790-0x4267a0 is, per the dumped instructions,
      FLD [0x5f4660]      ; c3
      FMUL ST1  x3        ; c3 * t * t * t   (t = *param_4, kept at ST1)
      FADD ST0,ST1        ; c3*t^3 + t       <-- ST1 still holds t
      FSTP [ECX]          ; *param_5
  i.e. the native stores c3*t^3 + t, while Ghidra's pseudo line 39 renders
  c3*t^3 + fVar5 (which would require FADD ST0,ST2).  Every step of the
  stack trace was re-derived three times with identical results; the
  translation follows the disassembly and flags the rendering difference
  here for the completion audit.
- Parameter model: param_1/2/3 are 2-element views ([0]/[1] index adjacent
  doubles, matching the native param[k] loads); param_4/param_5 are
  single-double cells (.value).
- UNRESOLVED: none (the divergence above is documented, not unresolved).


Moved from the flat ``port_sync/FUN_004266b6.py`` to
``pansym/report/cubic_hermite_eval.py`` (deep-refactor step 29,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_004266b6.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations


class _F64:
    """One float64 slot; models a double global or stack cell."""
    __slots__ = ("value",)

    def __init__(self, value: float = 0.0):
        self.value = float(value)

    # pointer-deref interop: callees modelled with the [0] cell
    # convention read/write *param through subscript.
    def __getitem__(self, idx):
        return self.value

    def __setitem__(self, idx, v):
        self.value = v
def cubic_hermite_eval(param_1, param_2, param_3, param_4, param_5) -> None:
    """Mirror of 0x4266b6..0x4267a4 (stdcall RET 0x14; callee cleans its own
    5 stack args, modelled by the plain Python return).

    param_1/2/3: 2-element views ([0]/[1] adjacent doubles).
    param_4/5:   single-double cells (.value); *param_5 receives the result.
    """
    # 0x4266cd-0x4266d1: fVar1 = param_1[1]; fVar2 = *param_1 - fVar1.
    fVar1 = param_1[1]
    fVar2 = param_1[0] - fVar1
    # 0x4266d2-0x4266d6: fVar3 = (*param_2 - param_2[1]) / fVar2.
    fVar3 = (param_2[0] - param_2[1]) / fVar2
    # 0x4266d7-0x4266db: fVar4 = fVar1 + *param_1.
    fVar4 = fVar1 + param_1[0]
    # 0x4266e0-0x4266fe: cubic_coef_c3 =
    #   ((param_3[0] + param_3[1]) - fVar3 - fVar3) / (fVar2 * fVar2).
    cubic_coef_c3 = ((param_3[0] + param_3[1]) - fVar3 - fVar3) \
        / (fVar2 * fVar2)
    # 0x4266ff-0x42671f: cubic_coef_c2 =
    #   (fVar3 - param_3[1]) / fVar2 - (fVar4 + fVar1) * cubic_coef_c3.
    cubic_coef_c2 = (fVar3 - param_3[1]) / fVar2 \
        - (fVar4 + fVar1) * cubic_coef_c3
    # 0x426720: fVar2 = *param_1 (rebinding).
    fVar2 = param_1[0]
    # 0x426721-0x426744: cubic_coef_c1 =
    #   (fVar3 - fVar4 * cubic_coef_c2)
    #   - (fVar2*fVar2 + fVar4*fVar1) * cubic_coef_c3.
    cubic_coef_c1 = (fVar3 - fVar4 * cubic_coef_c2) \
        - (fVar2 * fVar2 + fVar4 * fVar1) * cubic_coef_c3
    # 0x426745-0x426766: cubic_coef_c0 =
    #   param_2[1] - ((fVar1 * cubic_coef_c3 + cubic_coef_c2) * fVar1
    #                 + cubic_coef_c1) * fVar1.
    cubic_coef_c0 = param_2[1] - ((fVar1 * cubic_coef_c3 + cubic_coef_c2)
                                  * fVar1 + cubic_coef_c1) * fVar1
    # 0x426767-0x42678e: fVar1 = *param_4;
    #   fVar5 = c1*t + c0 + c2*t^2 (evaluated but only stored via the
    #   divergence documented in the header).
    fVar1 = param_4.value
    fVar5 = cubic_coef_c1 * fVar1 + cubic_coef_c0 \
        + cubic_coef_c2 * fVar1 * fVar1
    # 0x426790-0x4267a0: per the native instructions (see module header):
    #   *param_5 = cubic_coef_c3 * fVar1^3 + fVar1
    # (Ghidra's pseudo renders the addend as fVar5; the FADD is ST0,ST1
    # with ST1 == fVar1 == *param_4.)
    param_5.value = cubic_coef_c3 * fVar1 * fVar1 * fVar1 + fVar1
    # 0x4267a1-0x4267a4: ffree / RET 0x14.
    return


FUN_004266b6 = cubic_hermite_eval  # legacy alias for callers
