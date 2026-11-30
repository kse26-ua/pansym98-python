"""point_distance (FUN_00412156) — readable translation of Pansym98.exe code at 0x412156.

Native address range: 0x412156 .. 0x41219b (exclusive end), 69 bytes,
2 basic blocks (Ghidra 12.2, body range 0x412156-0x41219b).
Native signature:  void FUN_00412156(double *param_1, double *param_2,
                   double *param_3, double *param_4, double *param_5,
                   double *param_6)   [stdcall, RET 0x18: callee cleans the
                   six 4-byte arguments]
Frame:            PUSH EBP; MOV EBP,ESP; SUB ESP,0x4; PUSH EBX; ... POP EBX;
                  MOV ESP,EBP; POP EBP; RET 0x18
Caller:           FUN_00419564 (0x419564, wake_network_influence)
Calls:            FUN_0044c058 (0x44c058)

Globals touched:  none (only stack parameters).

Translation notes:
- Computes s = (*param_6 - *param_3)^2 + (*param_4 - *param_1)^2 +
  (*param_5 - *param_2)^2 in the x87 float10 registers and calls
  FUN_0044c058 with s on ST0; the return is left in ST0 for the caller
  (native returns no stack value).
- Operand pairing verified against the listing (0x41215e-0x412184):
  EBX=[EBP+0x18]=param_5, EDX=[EBP+0xc]=param_2, ECX=[EBP+0x14]=param_4,
  EAX=[EBP+0x8]=param_1, reload EBX=[EBP+0x1c]=param_6,
  reload EDX=[EBP+0x10]=param_3.
  FLD [param_5]; FSUB [param_2]  -> (p5-p2)  [FSTP ST1; FMUL ST0 => square]
  FLD [param_4]; FSUB [param_1]  -> (p4-p1)  [FST ST2; FMUL ST2 => square]
  FLD [param_6]; FSUB [param_3]  -> (p6-p3)  [FST ST2; FMUL ST2 => square]
  Sum order on the FPU: t1^2 first, then +t2^2 (FADDP), then +t3^2
  (FADD ST0,ST1) — i.e. ((p5-p2)^2 + (p4-p1)^2) + (p6-p3)^2, matching the
  Ghidra pseudocode rendering. All arithmetic is float10 (80-bit); the
  squares and the two adds happen in 80-bit, so last-bit differences vs
  binary64 are possible (noted, not modelled).


Moved from the flat ``port_sync/FUN_00412156.py`` to
``pansym/influence/point_distance.py`` (deep-refactor step 25,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_00412156.py``
is now a module-alias transition shim resolving to this
module object."""

from pansym.native.crtmath import sqrt_wait_stub as x87_sqrt  # native 0x44c058


def point_distance(ax, ay, az, bx, by, bz) -> float:
    """Mirror of 0x412156..0x412198.

    ax/ay/az: object with a ``.value`` float attribute — point A
    (native ``double *`` stack params param_1..param_3).
    bx/by/bz: same for point B (native param_4..param_6).
    """
    # 0x41215e-0x412184: three squared differences and the FPU adds.
    t1 = float(by.value) - float(ay.value)   # FLD; FSUB  (p5-p2)
    t2 = float(bx.value) - float(ax.value)   # FLD; FSUB  (p4-p1)
    t3 = float(bz.value) - float(az.value)   # FLD; FSUB  (p6-p3)
    s = (t1 * t1 + t2 * t2) + t3 * t3
    # 0x412185: CALL 0x44c058 with s on ST0; result left in ST0.
    return x87_sqrt(s)


# Native-name alias (registry keeps FUN_00412156 canonical for address lookups).
FUN_00412156 = point_distance
