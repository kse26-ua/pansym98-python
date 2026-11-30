"""matherr_shared_report_tail — literal Python translation of Pansym98.exe
code at 0x473005 (CRT shared matherr/report tail for the transcendental and
intrinsic dispatchers, VS 1998+).

Native address range: 0x473005 .. 0x473135 (exclusive end), 304 addresses,
22 basic blocks (Ghidra 12.2).
Native signature:  undefined FUN_00473005()  [unknown]; executes on the
                  CALLER's frame (no prologue; `unaff_EBP` in Ghidra's
                  rendering).
Callers:          0x472f50 (__cintrindisp2), 0x472f8e (__cintrindisp1),
                  (fallthrough from clear_report_flag_tail, 0x472ffe)
Callees:          FUN_00476a70 (0x476a70; still raw in another slice — its
                  import is deferred to call time like
                  __startOneArgErrorHandling does)

Globals touched:
  0x00607780  (dword, read; matherr-enable flag — nonzero
               short-circuits straight to the epilogue)
  0x006078f8  (byte, read; 0 = stack-passed operands -> copy
               [EBP+8]/[EBP+0x10] into the report packet)
  0x006078f0  (double, write = (double)ST0 on entry)
  0x006078f6  (word, read = high word of the 0x6078f0 spill, i.e.
               sign + exponent bits 4..10 of the spilled double)
Frame locals (caller's EBP frame):
  [EBP-0xa4]  saved x87 control word (FSTCW by the dispatcher prologue)
  [EBP-0x94]  operation descriptor pointer (set by __trandisp1/2)
  [EBP-0x90]  error-code byte (set by __trandisp1/2; 0 / -1 / -2 / other)
  [EBP-0x8e]  report packet: dword code ([EBP-0x8e]), dword counter
              ([EBP-0x8a] = descriptor+1), double op1 ([EBP-0x86]), double
              op2 ([EBP-0x7e]), double st0save ([EBP-0x76])
  [EBP+8]     caller's first double argument (copy source)
  [EBP+0x10]  caller's second double argument (copy source)

What it does (literal):
  If matherr-enable flag != 0 -> epilogue (FLDCW [EBP-0xa4]; WAIT; RET).
  Spill (double)ST0 to 0x6078f0 and read the error byte [EBP-0x90]:
    - byte == 0            -> test saved CW bit 0x20, then live status
                              word bit 0x20 (FSTSW); report code 8 only
                              when CW bit clear and status bit set,
                              else epilogue.
    - byte == -1 or -2     -> inspect the spill's exponent
                              (word @0x6078f6 & 0x7ff0): zero -> code 4,
                              FSCALE by 1536.0, FMUL 0.0 when below
                              DBL_MIN; 0x7ff0 -> code 3, FSCALE by
                              -1536.0, FMUL +inf when above DBL_MAX;
                              otherwise the CW/status 0x20 test.
    - any other nonzero    -> report code = (int)byte.
  Report (0x4730d3): packet dword [EBP-0x8a] = descriptor+1; when
  the operand-source flag == 0 copy [EBP+8] -> packet op1, and (unless
  *(char*)(descriptor+0xc) == 1) [EBP+0x10] -> packet op2; save ST0 to
  [EBP-0x76]; call FUN_00476a70((int)*(char*)(descriptor+0xe),
  &[EBP-0x8e], &[EBP-0xa4]) (cdecl); restore ST0 from [EBP-0x76]; epilogue.

Translation notes:
- All branch targets and instruction order verified against a capstone
  disassembly of the body bytes (the Ghidra listing omits instruction
  addresses; both agree on the instruction sequence).
- The redundant `OR AL,AL ; JE 0x47305a` at 0x473026-0x473028 is kept:
  AL is known nonzero there (the 0x47301c JE would have left), matching
  the original CRT source pattern.
- FCOMP/FSTSW/SAHF flag tests: JAE after the DBL_MIN compare jumps when
  |ST0| >= DBL_MIN (CF=0); JBE after the DBL_MAX compare jumps when
  |ST0| <= DBL_MAX (CF|ZF).  The pseudocode's ABS comparisons match.
- FSCALE model: ST0 * 2^trunc(const); the constants are +/-1536.0 so this
  is ST0 * 2^+/-1536.  In binary64 this saturates to inf/0 where float10
  would stay finite — UNRESOLVED rounding/range difference, noted inline.
- FMUL [0x47d548] multiplies by +0.0; FMUL [0x47d540] by +inf (exact
  byte values verified: 0000000000000000 / 000000000000f07f).
- FSTSW AX reads the LIVE status word (fnstsw ax at 0x473046); modelled
  by the `fpu_status` parameter (UNRESOLVED runtime value).
- FUN_00476a70 is still raw in another slice; it is imported lazily at
  call time (same convention as the clean __startOneArgErrorHandling).
- Per-module model of the native globals (project convention: same-named
  flags are modelled independently in each module).


Moved from the flat ``port_sync/FUN_00473005.py`` to
``pansym/native/matherr_shared_report_tail.py`` (deep-refactor step 29i,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_00473005.py``
is now a module-alias transition shim resolving to this
module object."""

import struct

U32: int = 0xFFFFFFFF

# Globals at their native addresses (per-module cells; see note above).
matherr_enable_flag: int = 0        # @ 0x607780, dword matherr-enable flag
register_operands_flag: int = 0     # @ 0x6078f8, byte operand-source flag
                                    # (0 = stack-passed operands; cleaned by
                                    # clear_report_flag_tail @ 0x472ffe)
st0_spill_6078f0: float = 0.0       # @ 0x6078f0, double spill of ST0

# Byte-verified .rdata constants (little-endian doubles).
DBL_MAX_47D520: float = 1.7976931348623157e+308   # @ 0x47d520, ffff...ef7f
DBL_MIN_47D528: float = 2.2250738585072014e-308   # @ 0x47d528, ...00100000
FSCALE_DOWN_1536_47D530: float = -1536.0          # @ 0x47d530, ...98c0
FSCALE_UP_1536_47D538: float = 1536.0             # @ 0x47d538, ...9840
POS_INF_47D540: float = float('inf')              # @ 0x47d540, ...f07f
POS_ZERO_47D548: float = 0.0                      # @ 0x47d548, all zero


def _double_hi_word(f: float) -> int:
    """High 16 bits of the binary64 encoding of f (native [0x6078f6])."""
    bits = struct.unpack('<Q', struct.pack('<d', f))[0]
    return (bits >> 48) & 0xFFFF


def _fscale(st0: float, c: float) -> float:
    """x87 FSCALE: ST0 * 2^trunc(c).

    UNRESOLVED: native arithmetic is 80-bit float10; binary64 saturates
    (2^1536 overflows to inf, 2^-1536 underflows to 0) where float10
    stays finite.
    """
    import math
    try:
        return math.ldexp(st0, math.trunc(c))
    except OverflowError:
        return math.copysign(float('inf'), st0)


def matherr_shared_report_tail(frame: dict | None = None, st0: float = 0.0,
                               fpu_status: int = 0,
                               mem: bytes | bytearray | None = None) -> None:
    """Mirror of 0x473005..0x473134.

    frame:      dict for the shared caller frame's locals; keys used:
                'cw' (-0xa4 word), 'desc' (-0x94), 'flag90' (-0x90 byte),
                'code' (-0x8e), 'count' (-0x8a), 'op1' (-0x86 double),
                'op2' (-0x7e double), 'st0save' (-0x76 double),
                'arg1'/'arg2' (the caller's [EBP+8]/[EBP+0x10] doubles).
    st0:        x87 ST0 at entry (binary64 model of the 80-bit value).
    fpu_status: live x87 status word at entry (FSTSW AX source).
    mem:        bytes-like for descriptor reads ([desc+0xc], [desc+0xe]),
                or None (reads model as 0).
    """
    global st0_spill_6078f0
    if frame is None:
        frame = {}
    # 0x473005-0x47300c: CMP dword ptr [0x607780],0 ; JNE 0x47305a
    if matherr_enable_flag != 0:
        return None                     # epilogue only
    # 0x47300e-0x473013: FST double ptr [0x6078f0]
    st0_spill_6078f0 = float(st0)       # (double)in_ST0 spill
    # 0x473014-0x47301c: MOV AL,byte ptr [EBP-0x90] ; OR AL,AL ; JE 0x473038
    err_byte = frame.get('flag90', 0) & 0xFF
    err_byte = err_byte - 0x100 if err_byte & 0x80 else err_byte  # native char (signed)
    if err_byte != 0:
        # 0x47301e-0x473024: CMP AL,0xff ; JE 0x473062 ; CMP AL,0xfe ; JE 0x473062
        if err_byte in (-1, -2):
            # 0x473062-0x47306f: MOV AX,[0x6078f6] ; AND AX,0x7ff0 ; OR AX,AX
            #                    ; JE 0x473079
            # 0x473071-0x473077: CMP AX,0x7ff0 ; JE 0x4730a7 ; JMP 0x473038
            ax = _double_hi_word(st0_spill_6078f0) & 0x7FF0
            if ax == 0:
                # 0x473079-0x473083: MOV dword ptr [EBP-0x8e],4
                frame['code'] = 4
                # 0x473083-0x47308d: FLD [0x47d538](1536.0) ; FXCH ; FSCALE
                #                    ; FSTP ST1
                st0 = _fscale(st0, FSCALE_UP_1536_47D538)
                # 0x47308f-0x47309d: FLD ST0 ; FABS ; FCOMP [0x47d528] ;
                #                    FSTSW AX ; SAHF ; JAE 0x4730d3
                if not (abs(st0) >= DBL_MIN_47D528):
                    # 0x47309f-0x4730a5: FMUL [0x47d548](0.0) ; JMP 0x4730d3
                    st0 = st0 * POS_ZERO_47D548
                # fall to report
            elif ax == 0x7FF0:
                # 0x4730a7-0x4730b1: MOV dword ptr [EBP-0x8e],3
                frame['code'] = 3
                # 0x4730b1-0x4730bb: FLD [0x47d530](-1536.0) ; FXCH ;
                #                    FSCALE ; FSTP ST1
                st0 = _fscale(st0, FSCALE_DOWN_1536_47D530)
                # 0x4730bd-0x4730cb: FLD ST0 ; FABS ; FCOMP [0x47d520] ;
                #                    FSTSW AX ; SAHF ; JBE 0x4730d3
                if not (abs(st0) <= DBL_MAX_47D520):
                    # 0x4730cd-0x4730d3: FMUL [0x47d540](+inf)
                    st0 = st0 * POS_INF_47D540
                # fall to report
            else:
                st0 = _cw_status_gate(frame, st0, fpu_status)
                if st0 is None:
                    return None         # epilogue taken inside the gate
        else:
            # 0x473026-0x473028: OR AL,AL ; JE 0x47305a  (redundant: AL is
            #                    known nonzero here; kept for literalness)
            if err_byte == 0:
                return None             # epilogue (unreachable)
            # 0x47302a-0x473033: MOVSX EAX,AL ; MOV [EBP-0x8e],EAX ;
            #                    JMP 0x4730d3
            frame['code'] = err_byte
    else:
        st0 = _cw_status_gate(frame, st0, fpu_status)
        if st0 is None:
            return None                 # epilogue taken inside the gate
    # ---- report block (0x4730d3) ----
    # 0x4730d5-0x4730dc: MOV EBX,[EBP-0x94] ; INC EBX ; MOV [EBP-0x8a],EBX
    desc = frame.get('desc', 0)
    ebx = (desc + 1) & U32
    frame['count'] = ebx
    # 0x4730e2-0x4730e9: CMP byte ptr [0x6078f8],0 ; JNE 0x473105
    if register_operands_flag == 0:
        # 0x4730eb-0x4730f6: CLD ; LEA ESI,[EBP+8] ; LEA EDI,[EBP-0x86] ;
        #                    MOVSD ; MOVSD   (8-byte copy)
        frame['op1'] = frame.get('arg1', 0.0)
        # 0x4730f7-0x4730fb: CMP byte ptr [EBX+0xc],1 ; JE 0x473105
        b_c = mem[ebx + 0xC] if mem is not None else 0
        if b_c != 1:
            # 0x4730fd-0x473104: LEA ESI,[EBP+0x10] ; LEA EDI,[EBP-0x7e] ;
            #                    MOVSD ; MOVSD   (8-byte copy)
            frame['op2'] = frame.get('arg2', 0.0)
    # 0x473105-0x473107: FSTP double ptr [EBP-0x76]   (save ST0 around call)
    frame['st0save'] = st0
    # 0x473108-0x473128: LEA EAX,[EBP-0x8e] ; LEA EBX,[EBP-0xa4] ; PUSH EBX
    #                    ; PUSH EAX ; MOV EBX,[EBP-0x94] ; MOV AL,[EBX+0xe] ;
    #                    MOVSX EAX,AL ; PUSH EAX ; CALL 0x476a70 ; ADD ESP,0xc
    from pansym.native.fp_exception_dispatch import FUN_00476a70, _I32Buf, _U16  # native 0x476a70 (raw slice)
    packet = _I32Buf(10)                # report packet base = [EBP-0x8e]
    packet.a[0] = frame.get('code', 0) & U32
    packet.a[1] = frame.get('count', 0) & U32
    op1 = frame.get('op1', 0.0)
    op2 = frame.get('op2', 0.0)
    sv = frame.get('st0save', 0.0)
    op1b = struct.unpack('<II', struct.pack('<d', op1))
    op2b = struct.unpack('<II', struct.pack('<d', op2))
    svb = struct.unpack('<II', struct.pack('<d', sv))
    packet.a[2], packet.a[3] = op1b[0], op1b[1]
    packet.a[4], packet.a[5] = op2b[0], op2b[1]
    packet.a[6], packet.a[7] = svb[0], svb[1]
    desc2 = frame.get('desc', 0)
    b_e = mem[desc2 + 0xE] if mem is not None else 0
    if b_e & 0x80:
        b_e -= 0x100                    # MOVSX EAX,AL (signed char)
    FUN_00476a70(b_e, packet, _U16(frame.get('cw', 0x027F)))
    # 0x47312b-0x47312d: POP EDI ; POP ESI ; FLD double ptr [EBP-0x76]
    st0 = frame.get('st0save', 0.0)
    frame['st0_out'] = st0              # x87 ST0 after the tail
    # 0x473130-0x473134: JMP 0x47305a  (FLDCW [EBP-0xa4] ; WAIT ; RET)
    return None


def _cw_status_gate(frame: dict, st0: float, fpu_status: int):
    """0x473038 block: saved-CW bit 0x20 then live-status bit 0x20 gate.

    Returns st0 to continue to the report block, or None when the epilogue
    (0x47305a) is taken.
    """
    # 0x473038-0x473043: MOV AX,[EBP-0xa4] ; AND AX,0x20 ; JNE 0x47305a
    if (frame.get('cw', 0x027F) & 0x20) != 0:
        return None                     # epilogue
    # 0x473045-0x47304c: FSTSW AX ; AND AX,0x20 ; JE 0x47305a
    if (fpu_status & 0x20) == 0:
        return None                     # epilogue
    # 0x47304e-0x473058: MOV dword ptr [EBP-0x8e],8 ; JMP 0x4730d3
    frame['code'] = 8
    return st0


# Native-name alias (registry keeps FUN_00473005 canonical for address
# lookups; the polished clear_report_flag_tail @ 0x472ffe imports this
# spelling).
FUN_00473005 = matherr_shared_report_tail
