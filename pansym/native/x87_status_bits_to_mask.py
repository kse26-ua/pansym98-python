"""x87_status_bits_to_mask — readable translation of Pansym98.exe code at
0x46e759 (translate an x87 status-word byte into a control-word-style bit
mask; prefix of 0x46e63e without the RC/precision field blocks).

Native address range: 0x46e759 .. 0x46e78e (exclusive end), 53 addresses,
13 basic blocks (Ghidra 12.2).
Native signature:  uint FUN_0046e759(byte param_1)  [unknown]
Callers:          x87_exception_clear (0x46e5df)
Callees:          -

Translation notes:
- ASM loads only the low byte of the stack argument (MOV CL,[ESP+0x4]);
  all test masks are byte-sized, so the Python masks param_1 with 0xFF to
  model the byte parameter.
- Prefix of FUN_0046e63e: same first six bit tests, without the 0xc00 /
  0x300 / 0x1000 blocks.


Moved from the flat ``port_sync/FUN_0046e759.py`` to
``pansym/native/x87_status_bits_to_mask.py`` (deep-refactor step 29g,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_0046e759.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations

U32 = 0xFFFFFFFF


def x87_status_bits_to_mask(status_byte: int) -> int:
    """Mirror of 0x46e759..0x46e78e (x87 status byte -> mask translation).
    Returns the computed uint."""
    status_byte = status_byte & 0xFF           # byte parameter
    # 0x46e75c-0x46e766: XOR EAX,EAX ; TEST CL,0x1 ; JZ skip ;
    #                    PUSH 0x10 ; POP EAX
    mask = 0
    if (status_byte & 1) != 0:
        mask = 0x10
    # 0x46e76e: TEST CL,0x4 ; JZ skip ; OR AL,0x8
    if (status_byte & 4) != 0:
        mask = mask | 8
    # 0x46e775: TEST CL,0x8 ; JZ skip ; OR AL,0x4
    if (status_byte & 8) != 0:
        mask = mask | 4
    # 0x46e77c: TEST CL,0x10 ; JZ skip ; OR AL,0x2
    if (status_byte & 0x10) != 0:
        mask = mask | 2
    # 0x46e783: TEST CL,0x20 ; JZ skip ; OR AL,0x1
    if (status_byte & 0x20) != 0:
        mask = mask | 1
    # 0x46e78d: TEST CL,0x2 ; JZ ret ; OR EAX,0x80000 ; RET
    if (status_byte & 2) != 0:
        mask = mask | 0x80000
    return mask & U32


# Backward-compat alias for importers using the raw module/name
# ('from FUN_0046e759 import FUN_0046e759').
FUN_0046e759 = x87_status_bits_to_mask
