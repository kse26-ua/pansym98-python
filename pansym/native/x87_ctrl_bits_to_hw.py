"""x87_ctrl_bits_to_hw — readable translation of Pansym98.exe code at
0x46e63e (translate a control-word-style bit mask into the internal HW-bit
representation used around the x87 control-word read-modify-write).

Native address range: 0x46e63e .. 0x46e6d0 (exclusive end), 146 addresses,
26 basic blocks (Ghidra 12.2).
Native signature:  uint FUN_0046e63e(uint param_1)  [unknown]
Callers:          x87_control_word_update (0x46e5f3)
Callees:          -

Translation notes:
- Bit-test ladder over param_1.  ASM operates on BL/BX/BH (low 16 bits:
  TEST BL,0x1 .. TEST BH,0x10); Ghidra's pseudocode widens the tests to
  the full dword, but every test mask used (0x1,0x2,0x4,0x8,0x10,0x20,
  0x300,0xc00,0x1000) lies inside the low 16 bits, so both formulations
  are equivalent here.
- The 0xc00 block in ASM is reached with ECX = MOVZX BX (zero-extended
  low word); identical to the pseudocode's param_1 & 0xc00 comparison
  chain (0x400 -> |0x100, 0x800 -> |0x200, 0xc00 -> |0x300).
- 0x46e6a6: OR EAX,EDI with EDI=0x300 implements the 0xc00 case;
  0x46e6aa: OR EAX,EBP with EBP=0x200 implements 0x800;
  0x46e6ad: OR AH,0x1 implements 0x400 (AH bit 0 == EAX bit 8 == 0x100).


Moved from the flat ``port_sync/FUN_0046e63e.py`` to
``pansym/native/x87_ctrl_bits_to_hw.py`` (deep-refactor step 29g,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_0046e63e.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations

U32 = 0xFFFFFFFF


def x87_ctrl_bits_to_hw(ctrl_bits: int) -> int:
    """Mirror of 0x46e63e..0x46e6d0 (control-word bits -> HW-bit mask).
    Returns the computed uint."""
    ctrl_bits &= U32
    # 0x46e64a-0x46e64e: XOR EAX,EAX ; TEST BL,0x1 ; JZ ...
    hw = 0
    # 0x46e64f: PUSH 0x10 ; POP EAX  (hw = 0x10)
    if (ctrl_bits & 1) != 0:
        hw = 0x10
    # 0x46e656: TEST BL,0x4 ; JZ ... ; OR AL,0x8
    if (ctrl_bits & 4) != 0:
        hw = hw | 8
    # 0x46e65d: TEST BL,0x8 ; JZ ... ; OR AL,0x4
    if (ctrl_bits & 8) != 0:
        hw = hw | 4
    # 0x46e664: TEST BL,0x10 ; JZ ... ; OR AL,0x2
    if (ctrl_bits & 0x10) != 0:
        hw = hw | 2
    # 0x46e66b: TEST BL,0x20 ; JZ ... ; OR AL,0x1
    if (ctrl_bits & 0x20) != 0:
        hw = hw | 1
    # 0x46e675: TEST BL,0x2 ; JZ ... ; OR EAX,0x80000
    if (ctrl_bits & 2) != 0:
        hw = hw | 0x80000
    # 0x46e67c-0x46e68f: MOVZX ECX,BX ; MOV EDX,ECX ; MOV ESI,0xc00 ;
    #                    MOV EDI,0x300 ; MOV EBP,0x200 ; AND EDX,ESI ; JZ 0x46e6ad
    rc_field = ctrl_bits & 0xC00
    if rc_field != 0:
        # 0x46e692-0x46e6a4: CMP EDX,0x400 -> |0x100 (via OR AH,0x1 at 0x46e6ad
        #                    target path); CMP EDX,0x800 -> |0x200;
        #                    CMP EDX,ESI (0xc00) -> |0x300
        if rc_field == 0x400:
            hw = hw | 0x100
        elif rc_field == 0x800:
            hw = hw | 0x200
        elif rc_field == 0xC00:
            hw = hw | 0x300
    # 0x46e6b1-0x46e6bd: AND ECX,0x300 ; JZ 0x46e6bd (fall to |0x20000) ;
    #                    CMP ECX,0x200 ; JNZ done ; |0x10000
    if (ctrl_bits & 0x300) == 0:
        hw = hw | 0x20000
    elif (ctrl_bits & 0x300) == 0x200:
        hw = hw | 0x10000
    # 0x46e6c6-0x46e6cf: TEST BH,0x10 ; JZ ret ; OR EAX,0x40000 ; RET
    if (ctrl_bits & 0x1000) != 0:
        hw = hw | 0x40000
    return hw & U32


# Backward-compat alias for importers using the raw module/name
# ('from FUN_0046e63e import FUN_0046e63e').
FUN_0046e63e = x87_ctrl_bits_to_hw
