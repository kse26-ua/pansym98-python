"""crt_trandisp1 (__trandisp1) — CRT one-operand transcendental dispatcher
(Pansym98.exe @ 0x4728d0, VS 1998+).

Native range: 0x4728d0 .. 0x472937 (exclusive end) — 103 addresses,
4 basic blocks (Ghidra 12.2).
Native signature: undefined __trandisp1() [unknown]; body signature
void __fastcall __trandisp1(undefined4 param_1, int param_2).
Frame: operates on the CALLER's frame (unaff_EBP locals -0xa4 .. -0x70).
Globals touched: reads the XLAT table at 0x48ac0d (UNRESOLVED bytes);
reads/writes the caller-frame locals listed above.
Calls: indirect JMP dword ptr [param_2 + xlated + 0x10]
(jump table NOT recovered by Ghidra — see notes).
Callers: 0x473135, 0x472f8e.

What it does (literal):
  When *(char *)(param_2 + 0xe) == 5, builds a control word from the
  caller's saved CW ([EBP-0xa4]: BH |= 2 ; BH &= 0xfe ; BL = 0x3f);
  otherwise uses 0x133f.  Stores it at [EBP-0xa2] and FLDCW's it.
  EBX = 0x48ac0d ; FXAM ; [EBP-0x94] = param_2 ; FSTSW [EBP-0xa0] ;
  [EBP-0x90] = 0 ; WAIT ; CL = status byte 1 ([EBP-0x9f]); SHL CL,1 ;
  SAR CL,1 ; ROL CL,1 ; AL = CL & 0xf ; XLAT ; AND ECX,0x404 ;
  EBX = param_2 + MOVSX(XLAT byte) + 0x10 ; JMP dword ptr [EBX].

Translation notes:
- The pseudocode's status-word flag rendering (NAN/ST0 comparisons) is
  Ghidra's decompilation of the FSTSW word; the ASM instruction sequence
  is authoritative and followed literally.
- The XLAT table bytes at 0x48ac0d are UNRESOLVED (modelled as None ->
  lookup yields 0); the final JMP target is therefore also UNRESOLVED:
  the dispatch raises NotImplementedError with the computed target
  address, per the project placeholder convention, until the table is
  read and the per-operation branch bodies are translated.
- `frame` models the caller-frame locals as a dict (keys 'cw_saved',
  'status', 'desc', 'flag'); st0 models x87 ST0 (binary64 model).


Moved from the flat ``port_sync/__trandisp1.py`` to
``pansym/native/crt_trandisp1.py`` (deep-refactor step 23b,
docs/refactor/ARCHITECTURE.md); the flat module ``__trandisp1.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations

U32: int = 0xFFFFFFFF

# 0x48ac0d — XLAT class table (16 bytes).  UNRESOLVED: bytes not read
# from the image; a None table makes every lookup yield 0.
transcendental_xlat_table: bytes | None = None


def __trandisp1(param_1: int, param_2: int, st0: float = 0.0,
                frame: dict | None = None,
                mem: bytearray | None = None) -> None:
    """Mirror of 0x4728d0..0x472936.

    param_1: native ECX (unused by the body).
    param_2: native EDX, the operation descriptor pointer; byte at +0xe
             is tested against 5.  Modelled as an int; reads of
             [param_2+0xe] go through `mem` when supplied, else 0.
    st0:     x87 ST0 at entry (binary64 model).
    frame:   dict for the caller-frame locals (default {}).
    mem:     bytes-like for descriptor reads, or None.

    Always raises NotImplementedError with the computed (UNRESOLVED)
    jump-table target.
    """
    if frame is None:
        frame = {}
    # 0x4728d0-0x4728d2: CMP byte [EDX+0xe],5 ; JNZ default
    b = mem[param_2 + 0xE] if mem is not None else 0
    if b == 5:
        # 0x4728d5-0x4728e4: BX = [EBP-0xa4] ; OR BH,2 ; AND BH,0xfe ;
        #                    BL = 0x3f
        bx = frame.get('cw_saved', 0x027F)
        bx = (bx & 0x00FF) | (((((bx >> 8) & 0xFF) | 2) & 0xFE) << 8)
        bx = (bx & 0xFF00) | 0x3F
    else:
        # 0x4728e7: MOV BX,0x133f
        bx = 0x133F
    # 0x4728eb-0x4728f0: MOV [EBP-0xa2],BX ; FLDCW [EBP-0xa2]
    frame['cw'] = bx & 0xFFFF
    # 0x4728f1-0x4728f3: MOV EBX,0x48ac0d ; FXAM
    frame['status'] = _fxam(st0)             # FXAM -> FSTSW word
    # 0x4728f5-0x4728fb: MOV [EBP-0x94],EDX ; FSTSW [EBP-0xa0] ;
    #                    MOV byte [EBP-0x90],0 ; WAIT
    frame['desc'] = param_2
    frame['flag'] = 0
    # 0x4728ff-0x47290a: CL = [EBP-0x9f] (status byte 1) ; SHL CL,1 ;
    #                    SAR CL,1 ; ROL CL,1 ; MOV AL,CL ; AND AL,0xf
    cl = (frame['status'] >> 8) & 0xFF
    cl = (cl << 1) & 0xFF
    cl = _sar8(cl, 1)
    cl = _rol8(cl, 1)
    al = cl & 0xF
    # 0x47290b-0x47290d: XLAT EBX (table at 0x48ac0d)
    tbl = transcendental_xlat_table
    xlat = tbl[al] if tbl is not None else 0   # UNRESOLVED table bytes
    # 0x47290e-0x47290f: MOVSX EAX,AL ; AND ECX,0x404
    ecx = cl & 0x404
    frame['ecx_masked'] = ecx
    # 0x472912-0x472918: MOV EBX,EDX ; ADD EBX,EAX ; ADD EBX,0x10 ;
    #                    JMP dword [EBX]
    target = (param_2 + _s8(xlat) + 0x10) & U32
    raise NotImplementedError(
        'UNRESOLVED __trandisp1 jump table: target 0x%08X '
        '(XLAT byte 0x%02X, status 0x%04X)' % (target, xlat & 0xFF,
                                               frame['status']))


def _fxam(st0: float) -> int:
    """Model of FXAM;FSTSW: x87 status word for the ST0 class.

    UNRESOLVED model: the native status-word bit layout consumed by the
    dispatcher (byte [status+1] after SHL/SAR/ROL/AND 0xf feeding XLAT,
    plus the AND 0x404 mask) is only partially reproduced here; only the
    fields this dispatcher consumes are modelled as class codes.
    """
    import math
    if isinstance(st0, float):
        if math.isnan(st0):
            return 0x4100                    # NAN class (modelled)
        if st0 == 0.0:
            return 0x4000                    # zero class (modelled)
        return 0x0400                        # normal (modelled, sign in C1)
    return 0


def _sar8(x: int, n: int) -> int:
    x &= 0xFF
    if x >= 0x80:
        x -= 0x100
    return (x >> n) & 0xFF


def _rol8(x: int, n: int) -> int:
    x &= 0xFF
    return ((x << n) | (x >> (8 - n))) & 0xFF


def _s8(x: int) -> int:
    x &= 0xFF
    return x - 0x100 if x >= 0x80 else x
