"""crt_trandisp2 (__trandisp2) — CRT two-operand transcendental dispatcher
(Pansym98.exe @ 0x472937, VS 1998+).

Native range: 0x472937 .. 0x4729c3 (exclusive end) — 140 addresses,
4 basic blocks (Ghidra 12.2).
Native signature: undefined __trandisp2() [unknown]; body signature
void __fastcall __trandisp2(undefined4 param_1, int param_2).
Frame: operates on the CALLER's frame (unaff_EBP locals -0xa4 .. -0x70).
Globals touched: reads the XLAT table at 0x48ac0d (UNRESOLVED bytes).
Calls: indirect JMP dword ptr [param_2 + combined + 0x10]
(jump table NOT recovered by Ghidra — see notes).
Callers: 0x472f50, 0x472fc4.

What it does (literal):
  Same control-word preamble as __trandisp1 (0x133f or rebuilt from the
  caller's saved CW when [param_2+0xe] == 5).  Then FXAM on ST0 (FSTSW),
  FXCH, FXAM on ST1 (FSTSW), FXCH; the two status byte 1 values feed the
  XLAT lookups: CH (ST1 class) -> t1, CL (ST0 class) -> t0, combined as
  AL = t0 | (t1 << 2) (SHL AH,1 ; SHL AH,1 ; OR AL,AH); ECX &= 0x404;
  EBX = param_2 + MOVSX(AL) + 0x10 ; JMP dword ptr [EBX].

Translation notes:
- ASM followed; the pseudocode's duplicated status-word store at
  [EBP-0xa0] reflects the two FXAM/FSTSW rounds (the second overwrites
  the first — the model keeps 'status0' and 'status1' separately).
- XLAT table bytes and jump targets are UNRESOLVED exactly as in
  __trandisp1; the dispatch raises NotImplementedError with the computed
  target address.
- st0/st1 model x87 ST0/ST1 (binary64 models); frame is the caller-frame
  locals dict.


Moved from the flat ``port_sync/__trandisp2.py`` to
``pansym/native/crt_trandisp2.py`` (deep-refactor step 23b,
docs/refactor/ARCHITECTURE.md); the flat module ``__trandisp2.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations

U32: int = 0xFFFFFFFF

# 0x48ac0d — XLAT class table (16 bytes), shared with __trandisp1.
# UNRESOLVED: bytes not read from the image; a None table makes every
# lookup yield 0.
transcendental_xlat_table: bytes | None = None


def __trandisp2(param_1: int, param_2: int, st0: float = 0.0,
                st1: float = 0.0, frame: dict | None = None,
                mem: bytearray | None = None) -> None:
    """Mirror of 0x472937..0x4729c2.

    param_1: native ECX (unused by the body).
    param_2: native EDX, the operation descriptor pointer.
    st0/st1: x87 ST0/ST1 at entry (binary64 models).
    frame:   dict for the caller-frame locals (default {}).
    mem:     bytes-like for descriptor reads, or None.

    Always raises NotImplementedError with the computed (UNRESOLVED)
    jump-table target.
    """
    from pansym.native.crt_trandisp1 import _fxam, _sar8, _rol8, _s8
    if frame is None:
        frame = {}
    # 0x472937-0x472939: CMP byte [EDX+0xe],5 ; JNZ default
    b = mem[param_2 + 0xE] if mem is not None else 0
    if b == 5:
        # 0x47293c-0x47294b: BX = [EBP-0xa4] ; OR BH,2 ; AND BH,0xfe ;
        #                    BL = 0x3f
        bx = frame.get('cw_saved', 0x027F)
        bx = (bx & 0x00FF) | (((((bx >> 8) & 0xFF) | 2) & 0xFE) << 8)
        bx = (bx & 0xFF00) | 0x3F
    else:
        # 0x47294e: MOV BX,0x133f
        bx = 0x133F
    # 0x472952-0x472957: MOV [EBP-0xa2],BX ; FLDCW [EBP-0xa2]
    frame['cw'] = bx & 0xFFFF
    # 0x472958-0x47295a: MOV EBX,0x48ac0d ; FXAM (ST0)
    frame['status0'] = _fxam(st0)
    # 0x47295c-0x472963: MOV [EBP-0x94],EDX ; FSTSW [EBP-0xa0] ;
    #                    MOV byte [EBP-0x90],0
    frame['desc'] = param_2
    frame['flag'] = 0
    # 0x472966-0x472967: FXCH
    # 0x472968-0x472968: FXAM (ST1, now ST0 after FXCH)
    frame['status1'] = _fxam(st1)
    # 0x47296a-0x47296b: FSTSW [EBP-0xa0]
    # 0x47296d-0x47296d: FXCH
    # 0x47296f-0x47297a: CH = [EBP-0x9f] (ST1 status byte) ; SHL CH,1 ;
    #                    SAR CH,1 ; ROL CH,1 ; AL = CH & 0xf ; XLAT ;
    #                    MOV AH,AL
    ch = (frame['status1'] >> 8) & 0xFF
    ch = (ch << 1) & 0xFF
    ch = _sar8(ch, 1)
    ch = _rol8(ch, 1)
    tbl = transcendental_xlat_table
    ah = tbl[ch & 0xF] if tbl is not None else 0   # UNRESOLVED table
    # 0x47297b-0x472985: CL = [EBP-0x9f] (ST0 status byte) ; SHL CL,1 ;
    #                    SAR CL,1 ; ROL CL,1 ; AL = CL & 0xf ; XLAT
    cl = (frame['status0'] >> 8) & 0xFF
    cl = (cl << 1) & 0xFF
    cl = _sar8(cl, 1)
    cl = _rol8(cl, 1)
    al = tbl[cl & 0xF] if tbl is not None else 0   # UNRESOLVED table
    # 0x47298f-0x472997: SHL AH,1 ; SHL AH,1 ; OR AL,AH ; MOVSX EAX,AL
    combined = (al | ((ah << 2) & 0xFF)) & 0xFF
    # 0x472998-0x472999: AND ECX,0x404
    frame['ecx_masked'] = cl & 0x404
    # 0x47299c-0x4729a2: MOV EBX,EDX ; ADD EBX,EAX ; ADD EBX,0x10 ;
    #                    JMP dword [EBX]
    target = (param_2 + _s8(combined) + 0x10) & U32
    raise NotImplementedError(
        'UNRESOLVED __trandisp2 jump table: target 0x%08X '
        '(XLAT bytes 0x%02X|0x%02X<<2, status0 0x%04X status1 0x%04X)'
        % (target, al & 0xFF, ah & 0xFF, frame['status0'],
           frame['status1']))
