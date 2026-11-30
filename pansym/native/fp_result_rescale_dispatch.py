"""fp_result_rescale_dispatch — literal Python translation of Pansym98.exe
code at 0x472b89 (rescales denormal / inf-nan FP results, then dispatches
to the matherr error handlers).

Native address range: 0x472b89 .. 0x472c2c (exclusive end), 163 addresses,
17 basic blocks (Ghidra 12.2).
Native signature:  undefined FUN_00472b89()  [unknown]; body signature
                   void __fastcall FUN_00472b89(undefined4 param_1,
                                               int param_2)
                   [__fastcall: param_1=ECX, param_2=EDX]
Frame:            leaf (SUB ESP,0x8 spill of ST0; callee-owned stack for
                  the error handlers is set up by the CALLed functions)
Globals touched:  doubles at 0x47d4fc, 0x47d4ec, 0x47d50c (denormal
                  path) and 0x47d4f4, 0x47d4e4, 0x47d504 (inf/nan path)
                  — all UNRESOLVED values
Calls:            0x472c47 (__startOneArgErrorHandling; clean),
                  0x472c30 (start_one_arg_error_handling_ext; clean)
Callers:          0x46f4b2 (crt_fpow; JMP tail-call)

What it does (literal):
  EAX = high dword of ST0 (spilled to [ESP] and reloaded)
  if (EAX & 0x7ff00000) == 0          -> denormal path (0x472bda):
       ST0 = fscale(ST0, [0x47d4fc])  (re-bias)
       if |ST0| <  [0x47d4ec]: ST0 *= [0x47d50c]
       type = 4 (_UNDERFLOW)
  elif (EAX & 0x7ff00000) == 0x7ff00000 -> inf/nan path (0x472c03):
       ST0 = fscale(ST0, [0x47d4f4])
       if |ST0| >  [0x47d4e4]: ST0 *= [0x47d504]
       type = 3 (_OVERFLOW)
  else:  return-site flags word [ESP] == 0x27f -> FLDCW [ESP]; RET
         ([ESP] & 0x20) != 0 or FPU status & 0x20 -> plain RET
         else type = 8
  join (0x472bc2 — bytes NOT in the asm export, see notes):
         if EDX == 0x1d: CALL 0x472c30 ; POP EDX ; RET
         else:           CALL 0x472c47 ; POP EDX ; RET

Translation notes:
- Ghidra's asm listing export is truncated: the join block at 0x472bc2
  (target of both F-scale paths' JMP/JNC) is absent, as is the exact
  instruction between the FABS/FCOMP sequences and the "MOV EAX,0x8"
  block.  The pseudocode renders the join as the EDX==0x1d dispatch
  preserving the EAX=4/3 type codes, and that rendering is followed,
  flagged UNRESOLVED.  An exact-bytes recovery is a REA follow-up if
  ever needed.
- EAX=4 / EAX=3 are the VS CRT matherr type codes _UNDERFLOW/_OVERFLOW
  (the caller's descriptor convention; documented, not substituted).
- FCOMP+SAHF flag modelling: CF = C0 = (|ST0| < source) or unordered,
  ZF = C3 = (|ST0| == source).  JNC = jump when CF==0; JBE = jump when
  CF==1 or ZF==1.  Kept literal against the binary64 model.
- The deferred caller model crt_fpow invokes FUN_00472b89(edx, ecx) with
  native EDX first; the signature below matches that convention (Ghidra's
  __fastcall names param_1=ECX, param_2=EDX).
- All six data globals default to None; touching a path that needs one
  raises NotImplementedError(UNRESOLVED) per slice convention.
- Wiring: the two tail handlers are polished in this batch
  (start_one_arg_error_handling_ext 0x472c30) and in
  __startOneArgErrorHandling.py (FUN_00472C47 0x472c47) — both imported
  clean; the raw's deferred `FUN_00472c30` import is resolved here.


Moved from the flat ``port_sync/FUN_00472b89.py`` to
``pansym/native/fp_result_rescale_dispatch.py`` (deep-refactor step 29h,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_00472b89.py``
is now a module-alias transition shim resolving to this
module object."""

import math
import struct

U32: int = 0xFFFFFFFF

# Globals at their native addresses (all UNRESOLVED values this session).
DENORMAL_REBIAS_FACTOR_47D4FC: float | None = None   # @ 0x47d4fc (denormal fscale factor)
DENORMAL_ABS_THRESHOLD_47D4EC: float | None = None   # @ 0x47d4ec (denormal |x| threshold)
DENORMAL_SCALEUP_FACTOR_47D50C: float | None = None  # @ 0x47d50c (denormal scale-up factor)
INFNAN_REBIAS_FACTOR_47D4F4: float | None = None     # @ 0x47d4f4 (inf/nan fscale factor)
INFNAN_ABS_THRESHOLD_47D4E4: float | None = None     # @ 0x47d4e4 (inf/nan |x| threshold)
INFNAN_SCALE_FACTOR_47D504: float | None = None      # @ 0x47d504 (inf/nan scale factor)


def _need(val, name: str) -> float:
    """UNRESOLVED-global access: the six doubles above were not read this
    session; paths needing them raise per the slice placeholder
    convention."""
    if val is None:
        raise NotImplementedError('UNRESOLVED global %s' % name)
    return float(val)


def fp_result_rescale_dispatch(edx: int = 0, ecx: int = 0, st0: float = 0.0,
                               retaddr: int = 0x27F,
                               fpu_status: int = 0):
    """Mirror of 0x472b89..0x472c2b (join block per pseudocode, UNRESOLVED).

    edx/ecx:    native EDX (param_2: 0x1d selects the
                start_one_arg_error_handling_ext variant) and ECX (param_1,
                forwarded to the handlers).
    st0:        x87 ST0 at entry (binary64 model).
    retaddr:    native word at [ESP] (the pushed flags image).
    fpu_status: native FPU status word for the FSTSW test.
    Returns: None (control-word paths) or the tail-called handler's
             result; ST0 updates are modelled on the local value.
    """
    edx &= U32
    ecx &= U32
    # 0x472b89-0x472b8b: SUB ESP,0x8
    # 0x472b8c-0x472b8f: FST double ptr [ESP]
    # 0x472b90-0x472b93: MOV EAX,dword ptr [ESP + 0x4]
    # 0x472b94-0x472b95: ADD ESP,0x8
    _lo, hi = struct.unpack("<II", struct.pack("<d", float(st0)))
    eax = hi & U32
    # 0x472b97-0x472b9a: AND EAX,0x7ff00000
    eax = eax & 0x7FF00000
    # 0x472b9c-0x472b9d: JZ 0x472bda
    if eax == 0:
        # ---- denormal path at 0x472bda ----
        # 0x472bda-0x472bdf: FLD double ptr [0x0047d4fc]
        c1 = _need(DENORMAL_REBIAS_FACTOR_47D4FC, 'DENORMAL_REBIAS_FACTOR_47D4FC')
        # 0x472be2-0x472be3: FXCH  — ST0 = x, ST1 = c1
        # 0x472be5-0x472be6: FSCALE — ST0 = x * 2**trunc(c1)
        st0 = float(st0) * (2.0 ** math.trunc(c1))
        # 0x472be8-0x472be9: FSTP ST1
        # 0x472beb-0x472bec: FLD ST0
        # 0x472bee-0x472bef: FABS
        # 0x472bf1-0x472bf6: FCOMP double ptr [0x0047d4ec]
        c2 = _need(DENORMAL_ABS_THRESHOLD_47D4EC, 'DENORMAL_ABS_THRESHOLD_47D4EC')
        cf = abs(st0) < c2            # C0; equality -> CF=0
        # 0x472bf8-0x472bfa: FSTSW AX ; SAHF  (CF=C0)
        # 0x472bfc-0x472c01: MOV EAX,0x4 ; JNC 0x472bc2
        eax = 4
        if not cf:
            pass                      # JNC taken -> skip the FMUL
        else:
            # 0x472bc2-0x472bc7 (listing): FMUL double ptr [0x0047d50c]
            c3 = _need(DENORMAL_SCALEUP_FACTOR_47D50C, 'DENORMAL_SCALEUP_FACTOR_47D50C')
            st0 = st0 * c3
            # JMP 0x472bc2
    elif eax == 0x7FF00000:
        # ---- inf/nan path at 0x472c03 ----
        # 0x472c03-0x472c08: FLD double ptr [0x0047d4f4]
        c1 = _need(INFNAN_REBIAS_FACTOR_47D4F4, 'INFNAN_REBIAS_FACTOR_47D4F4')
        # 0x472c0b-0x472c0c: FXCH
        # 0x472c0e-0x472c0f: FSCALE
        st0 = float(st0) * (2.0 ** math.trunc(c1))
        # 0x472c11-0x472c12: FSTP ST1
        # 0x472c14-0x472c15: FLD ST0
        # 0x472c17-0x472c18: FABS
        # 0x472c1a-0x472c1f: FCOMP double ptr [0x0047d4e4]
        c2 = _need(INFNAN_ABS_THRESHOLD_47D4E4, 'INFNAN_ABS_THRESHOLD_47D4E4')
        cf = abs(st0) < c2
        zf = abs(st0) == c2           # C3
        # 0x472c21-0x472c23: FSTSW AX ; SAHF
        # 0x472c25-0x472c2a: MOV EAX,0x3 ; JBE 0x472bc2
        eax = 3
        if cf or zf:
            pass                      # JBE taken -> skip the FMUL
        else:
            # FMUL double ptr [0x0047d504]
            c3 = _need(INFNAN_SCALE_FACTOR_47D504, 'INFNAN_SCALE_FACTOR_47D504')
            st0 = st0 * c3
            # JMP 0x472bc2
    else:
        # ---- error-check path (middle block) ----
        # 0x472ba1-0x472ba4: MOV AX,word ptr [ESP]
        ax = retaddr & 0xFFFF
        # CMP AX,0x27f ; JZ 0x472bd8
        if ax == 0x27F:
            # 0x472bd8-0x472bd9: FLDCW word ptr [ESP]  (no Python effect)
            # POP EDX ; RET
            return None
        # AND AX,0x20 ; JNZ 0x472bd5
        if ax & 0x20:
            # 0x472bd5: POP EDX ; RET   (plain return, no FLDCW)
            return None
        # FSTSW AX ; AND AX,0x20 ; JZ 0x472bd5
        if (fpu_status & 0x20) == 0:
            return None
        # MOV EAX,0x8
        eax = 8

    # ---- join at 0x472bc2 ----
    # UNRESOLVED: Ghidra's asm listing export ends at the JMP 0x472bc2 of
    # the two F-scale paths; the join block's bytes are not on disk.  The
    # pseudocode renders the join as the EDX==0x1d dispatch below
    # (preserving the EAX=4/3 type codes, unlike the EAX=8 block above).
    if edx == 0x1D:
        from pansym.native.start_one_arg_error_handling_ext import start_one_arg_error_handling_ext  # native 0x472c30
        return start_one_arg_error_handling_ext(edx=edx, ecx=ecx, eax=eax, st0=st0)
    from pansym.native.crt_start_one_arg_error_handling import FUN_00472C47 as start_one_arg_error_handling  # 0x472c47
    return start_one_arg_error_handling(edx=edx, ecx=ecx, eax=eax, st0=st0)


# Native-name alias (registry keeps FUN_00472b89 canonical for address
# lookups; clean caller crt_fpow imports this spelling).
FUN_00472b89 = fp_result_rescale_dispatch
