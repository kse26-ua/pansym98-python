"""x87_hw_bits_to_ctrl — readable translation of Pansym98.exe code at
0x46e6d0 (inverse of x87_ctrl_bits_to_hw: translate the internal HW-bit
representation back to the control-word-style bit mask).

Native address range: 0x46e6d0 .. 0x46e759 (exclusive end), 137 addresses,
26 basic blocks (Ghidra 12.2).
Native signature:  uint FUN_0046e6d0(uint param_1)  [unknown]
Callers:          x87_control_word_update (0x46e5f3)
Callees:          -

Translation notes:
- Inverse bit-remapping counterpart of FUN_0046e63e.  ASM tests BL
  (low byte) for the 0x10/0x8/0x4/0x2/0x1 bits and full EBX for
  0x80000 / 0x30000 / 0x40000; all test masks are inside the low 20 bits,
  so the pseudocode's full-dword tests are equivalent.
- 0x46e730: OR AH,0x4 == EAX |= 0x400 (0x100 case);
  0x46e72b: OR AH,0x8 == EAX |= 0x800 (0x200 case);
  0x46e723: OR AH,0xc == EAX |= 0xc00 (0x300 case).
- 0x46e745: OR EAX,ESI (ESI=0x200) for the 0x10000 case;
  0x46e749: OR EAX,EDX (EDX=0x300) for the zero case.
- 0x46e758: OR AH,0x10 == EAX |= 0x1000.


Moved from the flat ``port_sync/FUN_0046e6d0.py`` to
``pansym/native/x87_hw_bits_to_ctrl.py`` (deep-refactor step 29g,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_0046e6d0.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations

U32 = 0xFFFFFFFF


def x87_hw_bits_to_ctrl(hw_bits: int) -> int:
    """Mirror of 0x46e6d0..0x46e759 (inverse of 0x46e63e's remap).
    Returns the computed uint."""
    hw_bits &= U32
    # 0x46e6d5-0x46e6df: XOR EAX,EAX ; TEST BL,0x10 ; JZ skip ;
    #                    PUSH 0x1 ; POP EAX
    ctrl = 1 if (hw_bits & 0x10) != 0 else 0
    # 0x46e6e7: TEST BL,0x8 ; JZ skip ; OR AL,0x4
    if (hw_bits & 8) != 0:
        ctrl = ctrl | 4
    # 0x46e6ee: TEST BL,0x4 ; JZ skip ; OR AL,0x8
    if (hw_bits & 4) != 0:
        ctrl = ctrl | 8
    # 0x46e6f5: TEST BL,0x2 ; JZ skip ; OR AL,0x10
    if (hw_bits & 2) != 0:
        ctrl = ctrl | 0x10
    # 0x46e6fc: TEST BL,0x1 ; JZ skip ; OR AL,0x20
    if (hw_bits & 1) != 0:
        ctrl = ctrl | 0x20
    # 0x46e703: TEST EBX,0x80000 ; JZ skip ; OR AL,0x2
    if (hw_bits & 0x80000) != 0:
        ctrl = ctrl | 2
    # 0x46e70a-0x46e716: MOV ECX,EBX ; AND ECX,0x300 ; JZ 0x46e733
    rc_field = hw_bits & 0x300
    if rc_field != 0:
        # 0x46e71b-0x46e730: CMP ECX,0x100 -> |0x400 ; CMP ECX,0x200 -> |0x800 ;
        #                    CMP ECX,0x300 -> |0xc00
        if rc_field == 0x100:
            ctrl = ctrl | 0x400
        elif rc_field == 0x200:
            ctrl = ctrl | 0x800
        elif rc_field == 0x300:
            ctrl = ctrl | 0xC00
    # 0x46e733-0x46e749: AND ECX,0x30000 ; JZ -> |0x300 ;
    #                    CMP ECX,0x10000 ; JNZ done ; |0x200
    if (hw_bits & 0x30000) == 0:
        ctrl = ctrl | 0x300
    elif (hw_bits & 0x30000) == 0x10000:
        ctrl = ctrl | 0x200
    # 0x46e752-0x46e758: TEST EBX,0x40000 ; JZ ret ; OR AH,0x10 ; RET
    if (hw_bits & 0x40000) != 0:
        ctrl = ctrl | 0x1000
    return ctrl & U32


# Backward-compat alias for importers using the raw module/name
# ('from FUN_0046e6d0 import FUN_0046e6d0').
FUN_0046e6d0 = x87_hw_bits_to_ctrl
