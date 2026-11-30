"""__ftol — CRT x87 ST0 -> int64 conversion, truncating
(Pansym98.exe @ 0x46f6b0, Visual Studio CRT helper).

Native range: 0x46f6b0 .. 0x46f6d7 (exclusive end) — 39 addresses,
1 basic block (Ghidra 12.2).
Native signature: undefined __ftol() [unknown]; Ghidra body signature:
longlong __ftol(void)  (converts ST0 to int64).
Frame: EBP frame, 12 bytes locals.  Globals touched: -.  Calls: -.
Caller: 0x453b60.

Literal behaviour:
  FSTCW saves the x87 control word; OR AH,0xc sets RC (rounding control,
  bits 10-11) to 11b = round-toward-zero (truncate); FLDCW installs it;
  FISTP qword converts ST0 to a signed 64-bit integer with truncation;
  the original CW is restored and the qword is returned in EDX:EAX.

Translation notes:
- Modelled as returning the (EAX, EDX) register pair as u32 values, to
  preserve register-level literalism (same convention as __allshl).
- Python int() truncates toward zero, matching RC=11b.
- FISTP of an out-of-range / NaN value raises #IA natively yielding the
  x86 "indefinite" value 0x8000000000000000 — Python would raise
  OverflowError/ValueError instead: UNRESOLVED model limitation.


Moved from the flat ``port_sync/__ftol.py`` to
``pansym/native/__ftol.py`` (deep-refactor step 10,
docs/refactor/ARCHITECTURE.md); the flat module ``__ftol.py``
is now a module-alias transition shim resolving to this
module object."""

U32: int = 0xFFFFFFFF
U64: int = 0xFFFFFFFFFFFFFFFF


def __ftol(st0: float = 0.0) -> tuple[int, int]:
    """Mirror of 0x46f6b0..0x46f6d6.

    st0: x87 ST0 at entry (binary64 model of the 80-bit value).
    Returns: (eax, edx) u32 pair — the truncated int64 in EDX:EAX.
    """
    # 0x46f6b0-0x46f6b3: PUSH EBP ; MOV EBP,ESP ; ADD ESP,-0xc
    # 0x46f6b6-0x46f6b9: FSTCW word ptr [EBP + -0x2] ; WAIT
    saved_cw = 0x027F                        # word at [EBP-2]; runtime CW
    # UNRESOLVED: actual runtime control word.
    # 0x46f6bc-0x46f6c1: MOV AX,[EBP-2] ; OR AH,0xc ; MOV [EBP-4],AX
    new_cw = (saved_cw | 0x0C00) & 0xFFFF    # RC := 11b (truncate toward 0)
    # 0x46f6c4-0x46f6c7: FLDCW [EBP-4] ; FISTP qword [EBP-0xc]
    q = int(st0)                             # FISTP with RC=truncate;
                                             # binary64 model of 80-bit input
    q &= U64                                 # 64-bit storage width
    # 0x46f6c9-0x46f6cc: FLDCW [EBP-2]  (restore)
    # 0x46f6cf-0x46f6d2: MOV EAX,[EBP-0xc] ; MOV EDX,[EBP-0x8]
    eax = q & U32
    edx = (q >> 32) & U32
    # 0x46f6d3-0x46f6d6: LEAVE ; RET
    return eax, edx
