"""cross_product_and_norm (FUN_00419a04) — readable translation of Pansym98.exe code at 0x419a04.

Native address range: 0x419a04 .. 0x419a85 (exclusive end), 129 addresses,
2 basic blocks (Ghidra 12.2, body range 0x419a04-0x419a85).
Native signature:  undefined FUN_00419a04(double *param_1, double *param_2,
                   double *param_3, double *param_4, double *param_5,
                   double *param_6, double *param_7, double *param_8,
                   double *param_9, double *param_10)
                   [stdcall, RET 0x28: callee cleans the ten 4-byte args]
Frame:            PUSH EBP; MOV EBP,ESP; (no locals) ... POP EBP; RET 0x28.
Caller:           FUN_00419564 (0x419564, wake_network_influence)
Callees:          FUN_0044c058 (0x44c058, sqrt_wait_stub)

Globals touched:  none (stack parameters only).

Semantics: computes the 3x3 cross product of (p1,p2,p3) x (p4,p5,p6),
stores its three components through p7/p8/p9, and stores the Euclidean
norm sqrt(c1^2 + c2^2 + c3^2) through p10 (via the 0x44c058 x87 stub).

Translation notes:
- x87: float10 modelled as Python float (binary64); global rounding note.
- Computes the cross products and the norm:
    fVar3 = p2*p6 - p3*p5 ; *param_7 = fVar3
    fVar1 = p3*p4 - p1*p6 ; *param_8 = fVar1
    fVar2 = p1*p5 - p2*p4 ; *param_9 = fVar2
    *param_10 = FUN_0044c058(<sum of the three squares>)
- DISCREPANCY (noted, association per listing): the Ghidra ffree rendering
  shows only fVar3^2 + fVar1^2; the listing (0x419a53-0x419a63: FLD ST1;
  FMULP ST2 / FLD ST0; FMUL ST1; FADD ST0,ST2 / FSTP ST1 / FLD ST2; FMUL
  ST3; FADD ST0,ST1) forms THREE squares of the values live in ST0..ST2 and
  adds them as (third^2 + (first^2 + second^2)). The three live values are
  the three cross products computed just above, so the argument is modelled
  as fVar3^2 + fVar1^2 + fVar2^2; the exact first/second/third-to-variable
  slot mapping has no effect on the set of terms (addition would be
  re-associated only).


Moved from the flat ``port_sync/FUN_00419a04.py`` to
``pansym/influence/cross_product_and_norm.py`` (deep-refactor step 25,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_00419a04.py``
is now a module-alias transition shim resolving to this
module object."""

from pansym.native.crtmath import sqrt_wait_stub as x87_sqrt  # native 0x44c058


def cross_product_and_norm(param_1, param_2, param_3, param_4, param_5,
                           param_6, param_7, param_8, param_9,
                           param_10) -> None:
    """Mirror of 0x419a04..0x419a83.

    param_1..param_6: components of the two 3-vectors (u = p1,p2,p3;
    v = p4,p5,p6). param_7..param_9: out cells for u x v components.
    param_10: out cell for |u x v|. All are objects with a ``.value``
    float attribute (native ``double *`` stack arguments).
    """
    # 0x419a14-0x419a2d: cross_x = u_y*v_z - u_z*v_y; store *param_7.
    cross_x = (float(param_2.value) * float(param_6.value)
               - float(param_3.value) * float(param_5.value))
    param_7.value = float(cross_x)
    # 0x419a27-0x419a3a: cross_y = u_z*v_x - u_x*v_z; store *param_8.
    cross_y = (float(param_3.value) * float(param_4.value)
               - float(param_1.value) * float(param_6.value))
    param_8.value = float(cross_y)
    # 0x419a3a-0x419a46: cross_z = u_x*v_y - u_y*v_x; store *param_9.
    cross_z = (float(param_1.value) * float(param_5.value)
               - float(param_2.value) * float(param_4.value))
    param_9.value = float(cross_z)
    # 0x419a46-0x419a63: sum of the three squares; CALL 0x44c058.
    norm = x87_sqrt(cross_x * cross_x + cross_y * cross_y
                    + cross_z * cross_z)
    # 0x419a66: *param_10 = result.
    param_10.value = float(norm)
    return
