"""math — CRT transcendental entry thunks + FORTRAN math-operation
dispatch (deep-refactor step 18 merge, docs/refactor/ARCHITECTURE.md
section 2.11).

The ST0-spill entry thunks (fcos/fsin/fsqrt/acos/log10/asin/atan/ln/tan/
pow at 0x46ed20..0x46f490), the two __cintrindisp descriptor thunks
(0x46f25a/0x46f2aa), the pow-exponent integrality probe (0x46f685) and
the reentrancy-guarded math-operation dispatch family
(exit_finalize_and_math_dispatch FUN_0045c490, math_operation_record
FUN_0045c910, math_operation_evaluate FUN_0045c990).  AST-verified
collision-free (no shared top-level names with differing definitions),
no intra-set top-level imports, collapsed-graph SCC clean.
math_operation_dispatch (FUN_0045c4d0, differing _r32p) and the ten CRT
transcendentals (per-module mutable ROUND/_X87_NEG_QNAN mirrors) moved
as individual package modules per the collision rule.  Each original
module docstring is kept verbatim as a bare string literal at the head
of its section; no statement was edited, reordered within a section, or
removed except the duplicated ``from __future__ import annotations``
lines (only one may head a module).  Every flat source module is now a
module-alias transition shim.
"""

from __future__ import annotations


# =====================================================================
# Section: FUN_0045c490.py (moved verbatim; original docstring below)
# =====================================================================

"""exit_finalize_and_math_dispatch (FUN_0045c490) — exit-path finalizer that
drains FORRTL exit handlers, forwards the pending-I/O dword, then falls
through into the math-operation dispatcher (Pansym98.exe).

Native address range: 0x45c490 .. 0x45c4d0 (exclusive end), 64 addresses,
12 basic blocks (Ghidra 12.2, per index.ghidra size_bytes=64).
Native signature:  int FUN_0045c490(undefined4 *param_1)   [cdecl]
                   (param_1 = dword at [EBP+8], loaded into ESI)
Frame:            PUSH EBP; MOV EBP,ESP; PUSH ESI
Globals touched:  DAT_0060795c (0x60795c, I/O pending flag, read)
Calls:            forrtl_exit_handler_drain (0x45c250, clean),
                  FUN_00478970 (0x478970, takes one dword argument),
                  FUN_0046e254 (0x46e254, takes one dword argument);
                  falls through into math_operation_dispatch (0x45c4d0)
Callers:          0x447f00 (per pseudocode header; index lists 0x448f40 too)

Translation notes:
- FUN_0045c490 has NO epilogue: after CALL FUN_0046e254 it executes seven
  NOPs (0x45c4c8..0x45c4ce) and falls through directly into
  FUN_0045c4d0.  Ghidra's decompiler therefore merged the whole
  FUN_0045c4d0 body into this function's pseudocode (rendering its frame
  slot as `uStack_c` and the caller frame as `unaff_EBP`).  The merged
  portion (state machine on DAT_00489bd0, the abs()-switch on
  DAT_00489c0c, the strncmp dispatch, LAB_0045c82d / LAB_0045c745, calls
  to FUN_00467f50 / FUN_0045ca10) is byte-identical to FUN_0045c4d0's
  own body and is OWNED by math_operation_dispatch (FUN_0045c4d0.py).
  This module translates ONLY the native 0x45c490..0x45c4cf instructions
  and then invokes the continuation as math_operation_dispatch(param_1,
  mem) — the register state at the fall-through point (ECX/EDX/ESI/EDI
  live-ins of 0x45c4d0) matches the FUN_0045c4d0 entry contract per its
  own translation.
- Own body, literal order:
    CALL forrtl_exit_handler_drain()
    if (dword)DAT_0060795c != 0:
        arg = 0 if param_1 == NULL else *param_1      (TEST ESI,ESI / JZ)
        FUN_00478970(arg)                              (PUSH EAX; CALL; ADD ESP,4)
    arg2 = 0 if param_1 == NULL else *param_1          (re-load; TEST ESI,ESI / JZ)
    FUN_0046e254(arg2)                                 (PUSH ESI; CALL)
    ; POP ESI never appears in the listing; ESI is popped by the
    ; continuation's own frame teardown.  Return value = whatever the
    ; math_operation_dispatch continuation returns.
- FUN_00478970 and FUN_0046e254 are pending later in this slice
  (export_order indices 583 and 513); both are imported lazily so this
  module stays importable out of order.  Each receives exactly one
  dword argument per the PUSH order in the listing.
- UNRESOLVED: none for the own body.  (The merged pseudocode's
  `unaff_EBP` references are the caller's frame of FUN_0045c490 and are
  fully covered by the math_operation_dispatch delegation.)
"""


from pansym.runtime.forrtl.init import forrtl_exit_handler_drain  # native 0x45c250 (clean)


def _r32p(buf, index: int) -> int:
    """Dword load from a dword-list buffer (native `int *` via ESI)."""
    return buf.a[index]


def exit_finalize_and_math_dispatch(param_1, mem) -> int:
    """Mirror of 0x45c490..0x45c4cf; continuation delegated to
    math_operation_dispatch.

    param_1: _I32Buf-like (native ``undefined4 *param_1``) or None;
             dereferenced only when non-NULL (native TEST ESI,ESI).
    mem:     raw memory mapping (address -> byte) covering the image data.
    Returns: int — return value of the math_operation_dispatch continuation.
    """
    from pansym.native.report_error_ret0 import FUN_00478970  # native 0x478970 (pending this slice)
    from pansym.native.crt import FUN_0046e254  # native 0x46e254 (pending this slice)
    from pansym.runtime.crt.math_operation_dispatch import math_operation_dispatch  # native 0x45c4d0 (fall-through continuation)

    # 0x45c490-0x45c495: PUSH EBP; MOV EBP,ESP; PUSH ESI  (frame setup)
    # 0x45c496: CALL FUN_0045c250  (exit-handler drain; no args)
    forrtl_exit_handler_drain(mem)

    # 0x45c49b-0x45c4a1: MOV EAX,[0x0060795c]; MOV ESI,[EBP+8]; TEST EAX,EAX
    dat_0060795c = (mem[0x60795C] | (mem[0x60795D] << 8)
                    | (mem[0x60795E] << 16) | (mem[0x60795F] << 24))
    esi = param_1

    # 0x45c4a3: JZ 0x45c4b8  (skip the FUN_00478970 call when flag is 0)
    if dat_0060795c != 0:
        # 0x45c4a5-0x45c4ad: TEST ESI,ESI; JZ -> EAX=0; else EAX = *ESI
        eax = 0 if esi is None else _r32p(esi, 0)
        # 0x45c4af-0x45c4b5: PUSH EAX; CALL 0x00478970; ADD ESP,0x4
        FUN_00478970(eax)

    # 0x45c4b8-0x45c4c0: TEST ESI,ESI; JZ -> ESI=0; else ESI = *ESI
    esi = 0 if esi is None else _r32p(esi, 0)
    # 0x45c4c2-0x45c4c6: PUSH ESI; CALL 0x0046e254
    FUN_0046e254(esi)
    # 0x45c4c8..0x45c4ce: NOP x7 — no RET; fall through into 0x45c4d0
    # (math_operation_dispatch's entry; its frame contract subsumes POP ESI
    # and the caller's EBP teardown of this frame).
    return math_operation_dispatch(param_1, mem)


# Backward-compatible native alias.
FUN_0045c490 = exit_finalize_and_math_dispatch


# =====================================================================
# Section: FUN_0045c910.py (moved verbatim; original docstring below)
# =====================================================================

"""math_operation_record (FUN_0045c910) — records the pending math
operation: toggles the "function vs. inverse" sign of the pending op code,
or stores the op code/mode and snapshots the x87 register stack into the
operand globals (Pansym98.exe).

Native address range: 0x45c910 .. 0x45c984 (exclusive end), 116 addresses,
11 basic blocks (Ghidra 12.2, body range 0x45c910-0x45c984).
Native signature:  void FUN_0045c910(int param_1, undefined4 param_2, int param_3)
Frame:            PUSH EBP; MOV EBP,ESP; ... POP EBP; RET
Callers:          0x44c2fc, 0x44c293, 0x44c4ee, 0x44c6d7, 0x44c3f8
Calls:            none (leaf; uses the x87 register stack)

What it does (literal):
  If DAT_00489c0c != 0, negate it in place and return (this toggles the
  "function vs. inverse" sign used by the evaluator).  Otherwise record the
  pending operation: DAT_00489c0c = param_2, DAT_00489bd4 = param_1, and for
  param_1 == 2 / == 4 snapshot the x87 register stack into the operand
  globals (param_3 == 2 selects how many stack slots are captured).

Translation notes:
- Shares the global state block owned by math_operation_dispatch
  (`_STATE` imported from it): writes DAT_00489c0c (0x489c0c), DAT_00489bd4
  (0x489bd4) and the double globals _DAT_00489bd8/_DAT_00489be8/_DAT_00489bf0.
- The x87 register stack is modelled as a Python list `x87` with x87[0]=ST0,
  x87[1]=ST1, ...; FST is a store (no pop), FXCH STn swaps x87[0] and x87[n].
  The translation performs the exact FST/FXCH sequence of the assembly; the
  net effect for param_1==4,param_3==2 is bd8=ST0, be8=ST2, bf0=ST3, and the
  stack is restored to its entry order (verified instruction by instruction).
- param_2 is stored verbatim to DAT_00489c0c (MOV [0x489c0c],EAX).  The
  pseudocode types it `undefined4`; treated as an opaque 32-bit value here.
- x87 values are Python floats (binary64); the native FST double rounds the
  80-bit register to binary64, so no further rounding is modelled.  [80-bit]
"""


from pansym.runtime.crt.math_operation_dispatch import _STATE, _off, _r32g, _w32g, _w64g, _i32


def math_operation_record(param_1: int, param_2: int, param_3: int,
                          x87: list) -> None:
    """Mirror of 0x45c910..0x45c984.

    param_1: int — operand mode selector (1/2/4).
    param_2: int — opaque 32-bit value stored into DAT_00489c0c.
    param_3: int — arity selector (== 2 captures an extra stack slot).
    x87:     list modelling the x87 register stack (x87[0] is ST0).
    Returns: None (void).
    """
    # 0x45c915-0x45c91d: MOV EAX,[0x489c0c]; TEST EAX,EAX; JZ 0x45c925
    if _r32g(0x489C0C) != 0:
        # 0x45c91b-0x45c921: NEG EAX; MOV [0x489c0c],EAX; return
        _w32g(0x489C0C, (-_i32(_r32g(0x489C0C))) & 0xFFFFFFFF)
        return

    # 0x45c925-0x45c931: MOV [0x489c0c],param_2; MOV [0x489bd4],param_1
    _w32g(0x489C0C, param_2 & 0xFFFFFFFF)
    _w32g(0x489BD4, param_1 & 0xFFFFFFFF)
    # 0x45c934: DEC EAX; JZ 0x45c982  (param_1 == 1 -> return)
    if param_1 == 1:
        return
    # 0x45c937: DEC EAX; JZ 0x45c96c  (param_1 == 2)
    if param_1 == 2:
        # 0x45c96c: FST double [0x489bd8]  (ST0 -> operand A)
        _w64g(0x489BD8, x87[0])
        # 0x45c970: CMP param_3,0x2; JNZ 0x45c982 (return)
        if param_3 == 2:
            # 0x45c976: FXCH; FST double [0x489be8]; FXCH  (ST1 -> operand B)
            x87[0], x87[1] = x87[1], x87[0]
            _w64g(0x489BE8, x87[0])
            x87[0], x87[1] = x87[1], x87[0]
        return
    # 0x45c93c: SUB EAX,0x2; JNZ 0x45c982 (param_1 != 4 -> return)
    if param_1 != 4:
        return
    # ---- param_1 == 4 (0x45c94b-0x45c96a) ----
    # 0x45c94b: FST double [0x489bd8]  (ST0 -> operand A)
    _w64g(0x489BD8, x87[0])
    # 0x45c94f: FXCH; 0x45c951: FST double [0x489bf0]  (ST1 -> result)
    x87[0], x87[1] = x87[1], x87[0]
    _w64g(0x489BF0, x87[0])
    # 0x45c955: FXCH  (restore ST0/ST1)
    x87[0], x87[1] = x87[1], x87[0]
    # 0x45c957: CMP param_3,0x2; JNZ 0x45c96a (return)
    if param_3 == 2:
        # 0x45c95d: FXCH ST2; FST double [0x489be8]  (ST2 -> operand B)
        x87[0], x87[2] = x87[2], x87[0]
        _w64g(0x489BE8, x87[0])
        # 0x45c963: FXCH ST3; FST double [0x489bf0]  (ST3 -> result)
        x87[0], x87[3] = x87[3], x87[0]
        _w64g(0x489BF0, x87[0])
        # 0x45c967: FXCH ST3; 0x45c969: FXCH ST2  (restore order)
        x87[0], x87[3] = x87[3], x87[0]
        x87[0], x87[2] = x87[2], x87[0]
    # 0x45c96a: POP EBP; RET
    return


# Backward-compatible native alias.
FUN_0045c910 = math_operation_record


# =====================================================================
# Section: FUN_0045c990.py (moved verbatim; original docstring below)
# =====================================================================

"""math_operation_evaluate (FUN_0045c990) — evaluates the pending math
operation through the evaluator FUN_00467f50 and returns the x87 ST0 result
per the operand mode (Pansym98.exe).

Native address range: 0x45c990 .. 0x45ca0f (exclusive end), 127 addresses,
12 basic blocks (Ghidra 12.2, body range 0x45c990-0x45ca0f).
Native signature:  float10 FUN_0045c990(int param_1)  [returns in x87 ST0]
Frame:            PUSH EBP; MOV EBP,ESP; ... POP EBP; RET
Callers:          0x44c2fc, 0x44c293, 0x44c4ee, 0x44c6d7, 0x44c3f8
Calls:            FUN_00467f50 (0x467f50, evaluator; pending);
                  math_error_report (0x45ca10, this slice)

What it does (literal):
  If DAT_00489c0c < 0 (inverse-function toggle active): if -param_1 !=
  DAT_00489c0c, return ST0 unchanged; else clear the toggle
  (DAT_00489c0c = -DAT_00489c0c).  Then fVar1 = FUN_00467f50(&name, len, &len,
  &type, &param_1); if (short)param_1 == 0, math_error_report() (error
  reporter — it leaves ST0 untouched, so fVar1 is unchanged).  Clear
  DAT_00489c0c and DAT_00489c10.  Finally, if DAT_00489bd4 == 2 return
  _DAT_00489bf8, if == 4 return _DAT_00489c00, else return fVar1.

Translation notes:
- Shares the global state block owned by math_operation_dispatch
  (`_STATE` imported from it).  The native result is returned in x87 ST0
  (float10); modelled as a Python float (binary64).  [80-bit]
- param_1 is a genuine in/out pointer: its address (LEA [EBP+8]) is passed to
  FUN_00467f50 as the 5th argument, and the low word is re-tested after the
  call.  Modelled as a 1-element list.
- The early `return ST0` path returns whatever x87[0] holds at entry (the
  caller's current top of stack); the caller must pass `x87` for that path.
  math_error_report() is void and performs no FLD/FST/FSTP, so it leaves ST0
  (and hence fVar1) unchanged — the pseudocode's
  `(float10)FUN_0045ca10()` is modelled as a side-effect-only call here.
- DAT_00489bd4 modes: 1 (or anything other than 2/4) -> fVar1; 2 -> the
  _DAT_00489bf8 double; 4 -> the _DAT_00489c00 double (the mode-4 block also
  does a redundant FLD of _DAT_00489bf8 first, which is then covered by the
  FLD of _DAT_00489c00; net ST0 = _DAT_00489c00).
"""


from pansym.runtime.crt.math_operation_dispatch import _r32g, _w32g, _r64g, _i32
from pansym.native.math_error_report import math_error_report  # native 0x45ca10 (this slice)


def _FUN_00467f50(*args):
    # native 0x467f50 (evaluator; on-disk module name is FUN_00467f50).
    # Lazy import: pending in another slice, kept lazy so this module stays
    # importable out of order.
    from pansym.native.math_evaluator_stub import FUN_00467f50
    return FUN_00467f50(*args)


def math_operation_evaluate(param_1: list, x87: list = None) -> float:
    """Mirror of 0x45c990..0x45ca0f.

    param_1: 1-element list (native ``int param_1``, passed by address to
             FUN_00467f50); param_1[0] is the current value.
    x87:     list modelling the x87 register stack (x87[0] is ST0); only used
             by the early "return ST0 unchanged" path.
    Returns: float — the native ST0 result (fVar1 / a shared-block double).
    """
    # 0x45c995-0x45c9a8: MOV EAX,[0x489c0c]; TEST EAX,EAX; JGE 0x45c9aa
    if _i32(_r32g(0x489C0C)) < 0:
        # 0x45c99d-0x45c9a3: if -param_1 != DAT_00489c0c -> return ST0
        if (-param_1[0]) != _i32(_r32g(0x489C0C)):
            return x87[0]
        # 0x45c9a5: MOV [0x489c0c],EAX  (EAX already negated) -> clear toggle
        _w32g(0x489C0C, (-_i32(_r32g(0x489C0C))) & 0xFFFFFFFF)

    # 0x45c9aa-0x45c9bd: fVar1 = FUN_00467f50(&name, len, &len, &type, &param_1)
    fVar1 = _FUN_00467f50(0x489C14, _r32g(0x489C08), 0x489C08, 0x489BD0, param_1)
    # 0x45c9bf: CMP word [EBP+8],0x0; JNZ 0x45c9d5
    if (param_1[0] & 0xFFFF) == 0:
        # 0x45c9c6: CALL 0x45ca10 — error report; ST0 unchanged, fVar1 kept.
        math_error_report()
    # 0x45c9d5-0x45c9dc: MOV [0x489c0c],0; MOV [0x489c10],0
    _w32g(0x489C0C, 0)
    _w32g(0x489C10, 0)
    # 0x45c9dd-0x45c9ef: dispatch on DAT_00489bd4 (DEC/DEC/SUB chain)
    mode = _i32(_r32g(0x489BD4))
    if mode == 2:
        # 0x45ca07: FLD double [0x489bf8] — return _DAT_00489bf8
        return _r64g(0x489BF8)
    if mode == 4:
        # 0x45c9f5-0x45ca01: FLD [0x489bf8]; FLD [0x489c00]; RET -> ST0 = c00
        return _r64g(0x489C00)
    # mode == 1 (or any other value): 0x45ca0d — return fVar1 (ST0 unchanged)
    return fVar1


# Backward-compatible native alias.
FUN_0045c990 = math_operation_evaluate


# =====================================================================
# Section: FUN_0046ed20.py (moved verbatim; original docstring below)
# =====================================================================

"""fcos_entry_thunk — ST0 spill + FCOS tail at 0x46ed20 (Pansym98.exe).

Native address range: 0x46ed20 .. 0x46ed34 (exclusive end), 20 addresses,
3 basic blocks (Ghidra 12.2).
Native signature:  void FUN_0046ed20(void)  [unknown]
Callers:          0x0044c3f8, 0x0044c007
Callees:          FUN_00472b28 (0x472b28), crt_fcos (0x46ed3d; polished
                  in this batch)

Translation notes (facts preserved from the literal translation):
- ASM: SUB ESP,0x8 ; FST double ptr [ESP] (stores x87 ST0 as a double
  into the 8-byte scratch slot) ; CALL 0x472b28 ; CALL 0x46ed3d ;
  ADD ESP,0x8 ; RET.  The x87 ST0 runtime value is UNRESOLVED; modelled
  as an explicit parameter defaulting to 0.0.
- FUN_00472b28 is not yet polished; its import is deferred to call time
  so this module loads standalone.
- UNRESOLVED: the tail wrapper consumes the caller's flags/EAX
  (FSTSW AX / SAHF after FST, and the FUN_00472b28 result).  Those are
  runtime register state not present in the model; the argument-less
  tail call preserves the raw call shape and requires the harness to
  inject state (see crt_fcos's parameters).
"""


def fcos_entry_thunk(st0: float = 0.0) -> None:
    """Mirror of 0x46ed20..0x46ed34 (spill ST0, call helper, FCOS tail).

    st0: model of the x87 ST0 register value (UNRESOLVED at translation
    time; defaults to 0.0).
    """
    # 0x46ed20-0x46ed21: SUB ESP,0x8
    # 0x46ed23-0x46ed24: FST double ptr [ESP]  (double spill of ST0)
    spilled = float(st0)                 # double at [ESP]
    lo, hi = __import__("struct").unpack(
        "<II", __import__("struct").pack("<d", spilled))
    # 0x46ed26-0x46ed28: CALL 0x472b28
    from pansym.native.fp_expfield_keep_inf_nan import FUN_00472b28  # native 0x472b28 (pending)
    FUN_00472b28(spilled)
    # 0x46ed2d-0x46ed2f: CALL 0x46ed3d
    from pansym.runtime.crt.crt_fcos import crt_fcos  # native 0x46ed3d (polished)
    # caller ZF / EAX are runtime register state (UNRESOLVED); modelled
    # as ZF clear with the spilled double dwords.
    crt_fcos(False, hi, lo, spilled)
    # 0x46ed31-0x46ed34: ADD ESP,0x8 ; RET
    return


# Legacy aliases added by the RUNNABLE stage (raw-name importers).
FUN_0046ed20 = fcos_entry_thunk  # legacy alias for raw importers


# =====================================================================
# Section: FUN_0046edd0.py (moved verbatim; original docstring below)
# =====================================================================

"""fsin_entry_thunk — ST0 spill + FSIN tail at 0x46edd0 (Pansym98.exe).

Native address range: 0x46edd0 .. 0x46ede4 (exclusive end), 20 addresses,
3 basic blocks (Ghidra 12.2).
Native signature:  undefined FUN_0046edd0(void)  [unknown]
Callers:          0x0044c3f8, 0x0044c022
Callees:          FUN_00472b28 (0x472b28, pending), crt_fsin (0x46eded;
                  polished in this batch)

Translation notes (facts preserved from the literal translation):
- ASM: SUB ESP,0x8 ; FST double ptr [ESP] (x87 ST0 spilled as double) ;
  CALL 0x472b28 ; CALL 0x46eded ; ADD ESP,0x8 ; RET.
- FUN_00472b28 is artifact-missing (later in this slice); both imports
  deferred to call time so this module loads standalone.
- x87 ST0 runtime value is UNRESOLVED; modelled as explicit parameter.
- UNRESOLVED: the tail wrapper consumes the caller's flags/EAX (runtime
  register state not present in the model); the argument-less tail call
  preserves the raw call shape and requires the harness to inject state
  (see crt_fsin's parameters).
"""


def fsin_entry_thunk(st0: float = 0.0) -> None:
    """Mirror of 0x46edd0..0x46ede4 (spill ST0, call helper, FSIN tail).

    st0: model of the x87 ST0 register value (UNRESOLVED at translation
    time; defaults to 0.0).
    """
    # 0x46edd0-0x46edd1: SUB ESP,0x8
    # 0x46edd3-0x46edd4: FST double ptr [ESP]  (double spill of ST0)
    spilled = float(st0)                 # double at [ESP]
    lo, hi = __import__("struct").unpack(
        "<II", __import__("struct").pack("<d", spilled))
    # 0x46edd6-0x46edd8: CALL 0x472b28
    from pansym.native.fp_expfield_keep_inf_nan import FUN_00472b28  # native 0x472b28 (pending)
    FUN_00472b28(spilled)
    # 0x46eddd-0x46eddf: CALL 0x46eded
    from pansym.runtime.crt.crt_fsin import crt_fsin  # native 0x46eded (polished)
    crt_fsin(False, hi, lo, spilled)
    # 0x46ede1-0x46ede4: ADD ESP,0x8 ; RET
    return


# Legacy aliases added by the RUNNABLE stage (raw-name importers).
FUN_0046edd0 = fsin_entry_thunk  # legacy alias for raw importers


# =====================================================================
# Section: FUN_0046ee80.py (moved verbatim; original docstring below)
# =====================================================================

"""fsqrt_entry_thunk — ST0 spill + FSQRT tail at 0x46ee80 (Pansym98.exe).

Native address range: 0x46ee80 .. 0x46ee94 (exclusive end), 20 addresses,
3 basic blocks (Ghidra 12.2).
Native signature:  undefined FUN_0046ee80(void)  [unknown]
Callers:          0x0044c4ee, 0x0044c6d7, 0x0044c058
Callees:          FUN_00472b28 (0x472b28, pending), crt_fsqrt (0x46ee9d;
                  polished in this batch)

Translation notes (facts preserved from the literal translation):
- ASM: SUB ESP,0x8 ; FST double ptr [ESP] (x87 ST0 spilled as double) ;
  CALL 0x472b28 ; CALL 0x46ee9d ; ADD ESP,0x8 ; RET.
- FUN_00472b28 is artifact-missing (later in this slice); both imports
  deferred to call time so this module loads standalone.
- x87 ST0 runtime value is UNRESOLVED; modelled as explicit parameter.
- UNRESOLVED: the tail wrapper consumes the caller's flags/EAX (runtime
  register state not present in the model); the argument-less tail call
  preserves the raw call shape and requires the harness to inject state
  (see crt_fsqrt's parameters).
"""


def fsqrt_entry_thunk(st0: float = 0.0) -> None:
    """Mirror of 0x46ee80..0x46ee94 (spill ST0, call helper, FSQRT tail).

    st0: model of the x87 ST0 register value (UNRESOLVED at translation
    time; defaults to 0.0).
    """
    # 0x46ee80-0x46ee81: SUB ESP,0x8
    # 0x46ee83-0x46ee84: FST double ptr [ESP]  (double spill of ST0)
    spilled = float(st0)                 # double at [ESP]
    lo, hi = __import__("struct").unpack(
        "<II", __import__("struct").pack("<d", spilled))
    # 0x46ee86-0x46ee88: CALL 0x472b28
    from pansym.native.fp_expfield_keep_inf_nan import FUN_00472b28  # native 0x472b28 (pending)
    FUN_00472b28(spilled)
    # 0x46ee8d-0x46ee8f: CALL 0x46ee9d
    from pansym.runtime.crt.crt_fsqrt import crt_fsqrt  # native 0x46ee9d (polished in this batch)
    # caller ZF / flags image are runtime register state (UNRESOLVED per
    # the header); modelled as ZF clear with the spilled double dwords.
    crt_fsqrt(False, lo, hi)
    # 0x46ee91-0x46ee94: ADD ESP,0x8 ; RET
    return


# Legacy aliases added by the RUNNABLE stage (raw-name importers).
FUN_0046ee80 = fsqrt_entry_thunk  # legacy alias for raw importers


# =====================================================================
# Section: FUN_0046ef40.py (moved verbatim; original docstring below)
# =====================================================================

"""acos_entry_thunk — ST0 spill + ACOS tail at 0x46ef40 (Pansym98.exe).

Native address range: 0x46ef40 .. 0x46ef54 (exclusive end), 20 addresses,
3 basic blocks (Ghidra 12.2).
Native signature:  undefined FUN_0046ef40(void)  [unknown]
Callers:          0x0044c0ac
Callees:          crt_facos (0x46ef5d; polished in this batch),
                  FUN_00472b28 (0x472b28, pending)

Translation notes (facts preserved from the literal translation):
- ASM: SUB ESP,0x8 ; FST double ptr [ESP] (x87 ST0 spilled as double) ;
  CALL 0x472b28 ; CALL 0x46ef5d ; ADD ESP,0x8 ; RET.  Identical spill/call
  pattern as fcos_entry_thunk (0x46ed20) / fsin_entry_thunk (0x46edd0) /
  fsqrt_entry_thunk (0x46ee80); the tail callee here is crt_facos.
- FUN_00472b28 is artifact-missing (later in this slice); both imports
  deferred to call time so this module loads standalone.
- x87 ST0 runtime value is UNRESOLVED; modelled as explicit parameter.
- UNRESOLVED: the tail wrapper consumes the caller's flags/EAX (runtime
  register state not present in the model); the argument-less tail call
  preserves the raw call shape and requires the harness to inject state
  (see crt_facos's parameters).
"""


def acos_entry_thunk(st0: float = 0.0) -> None:
    """Mirror of 0x46ef40..0x46ef54 (spill ST0, call helper, ACOS tail).

    st0: model of the x87 ST0 register value (UNRESOLVED at translation
    time; defaults to 0.0).
    """
    # 0x46ef40-0x46ef41: SUB ESP,0x8
    # 0x46ef43-0x46ef44: FST double ptr [ESP]  (double spill of ST0)
    spilled = float(st0)                 # double at [ESP]
    lo, hi = __import__("struct").unpack(
        "<II", __import__("struct").pack("<d", spilled))
    # 0x46ef46-0x46ef48: CALL 0x472b28
    from pansym.native.fp_expfield_keep_inf_nan import FUN_00472b28  # native 0x472b28 (pending)
    FUN_00472b28(spilled)
    # 0x46ef4d-0x46ef4f: CALL 0x46ef5d
    from pansym.runtime.crt.crt_facos import crt_facos  # native 0x46ef5d (polished in this batch)
    crt_facos(False, hi, lo, lo, spilled)
    # 0x46ef51-0x46ef54: ADD ESP,0x8 ; RET
    return


# Legacy aliases added by the RUNNABLE stage (raw-name importers).
FUN_0046ef40 = acos_entry_thunk  # legacy alias for raw importers


# =====================================================================
# Section: FUN_0046f010.py (moved verbatim; original docstring below)
# =====================================================================

"""log10_entry_thunk — ST0 spill + LOG10 tail at 0x46f010 (Pansym98.exe).

Native address range: 0x46f010 .. 0x46f024 (exclusive end), 20 addresses,
3 basic blocks (Ghidra 12.2).
Native signature:  undefined FUN_0046f010(void)  [unknown]
Callers:          0x0044c091
Callees:          FUN_00472b28 (0x472b28, pending), crt_log10 (0x46f02d;
                  polished in this batch)

Translation notes (facts preserved from the literal translation):
- ASM: SUB ESP,0x8 ; FST double ptr [ESP] (x87 ST0 spilled as double) ;
  CALL 0x472b28 ; CALL 0x46f02d ; ADD ESP,0x8 ; RET.  Identical spill/call
  pattern as fcos_entry_thunk (0x46ed20) / fsin_entry_thunk (0x46edd0) /
  fsqrt_entry_thunk (0x46ee80) / acos_entry_thunk (0x46ef40); the tail
  callee here is crt_log10.
- FUN_00472b28 is artifact-missing (later in this slice); both imports
  deferred to call time so this module loads standalone.
- x87 ST0 runtime value is UNRESOLVED; modelled as explicit parameter.
- UNRESOLVED: the tail wrapper consumes the caller's flags/EAX (runtime
  register state not present in the model); the argument-less tail call
  preserves the raw call shape and requires the harness to inject state
  (see crt_log10's parameters).
"""


def log10_entry_thunk(st0: float = 0.0) -> None:
    """Mirror of 0x46f010..0x46f024 (spill ST0, call helper, LOG10 tail).

    st0: model of the x87 ST0 register value (UNRESOLVED at translation
    time; defaults to 0.0).
    """
    # 0x46f010-0x46f011: SUB ESP,0x8
    # 0x46f013-0x46f014: FST double ptr [ESP]  (double spill of ST0)
    spilled = float(st0)                 # double at [ESP]
    # 0x46f016-0x46f018: CALL 0x472b28
    from pansym.native.fp_expfield_keep_inf_nan import FUN_00472b28  # native 0x472b28 (pending)
    FUN_00472b28(spilled)
    # 0x46f01d-0x46f01f: CALL 0x46f02d
    from pansym.runtime.crt.crt_log10 import crt_log10  # native 0x46f02d (polished in this batch)
    crt_log10()
    # 0x46f021-0x46f024: ADD ESP,0x8 ; RET
    return


# Legacy aliases added by the RUNNABLE stage (raw-name importers).
FUN_0046f010 = log10_entry_thunk  # legacy alias for raw importers


# =====================================================================
# Section: FUN_0046f0e0.py (moved verbatim; original docstring below)
# =====================================================================

"""asin_entry_thunk — ST0 spill + ASIN tail at 0x46f0e0 (Pansym98.exe).

Native address range: 0x46f0e0 .. 0x46f0f4 (exclusive end), 20 addresses,
3 basic blocks (Ghidra 12.2).
Native signature:  undefined FUN_0046f0e0(void)  [unknown]
Callers:           - (none listed)
Callees:           FUN_00472b28 (0x472b28, pending),
                   crt_fasin (0x46f0fd; polish pending — next in this
                   range)

Translation notes (facts preserved from the literal translation):
- ASM: SUB ESP,0x8 ; FST double ptr [ESP] (x87 ST0 spilled as double) ;
  CALL 0x472b28 ; CALL 0x46f0fd ; ADD ESP,0x8 ; RET.  Identical spill/call
  pattern as fcos_entry_thunk (0x46ed20) / fsin_entry_thunk (0x46edd0) /
  fsqrt_entry_thunk (0x46ee80) / acos_entry_thunk (0x46ef40) /
  log10_entry_thunk (0x46f010); the tail callee here is FUN_0046f0fd
  (the FPATAN-based asin wrapper — atan2(x, sqrt((1-x)(1+x))) operand
  order — polish pending, next in this range).
- FUN_00472b28 is artifact-missing (later in this slice); both imports
  deferred to call time so this module loads standalone.
- x87 ST0 runtime value is UNRESOLVED; modelled as explicit parameter.
- UNRESOLVED: the tail wrapper consumes the caller's flags/EAX (runtime
  register state not present in the model); the argument-less tail call
  preserves the raw call shape and requires the harness to inject state
  (see FUN_0046f0fd's parameters once polished).
"""


def asin_entry_thunk(st0: float = 0.0) -> None:
    """Mirror of 0x46f0e0..0x46f0f3 (spill ST0, call helper, ASIN tail).

    st0: model of the x87 ST0 register value (UNRESOLVED at translation
    time; defaults to 0.0).
    """
    # 0x46f0e0-0x46f0e1: SUB ESP,0x8
    # 0x46f0e3-0x46f0e4: FST double ptr [ESP]  (double spill of ST0)
    spilled = float(st0)                 # double at [ESP]
    # 0x46f0e6-0x46f0e8: CALL 0x472b28
    from pansym.native.fp_expfield_keep_inf_nan import FUN_00472b28  # native 0x472b28 (pending)
    FUN_00472b28(spilled)
    # 0x46f0ed-0x46f0ef: CALL 0x46f0fd
    from pansym.runtime.crt.crt_fasin import FUN_0046f0fd  # native 0x46f0fd (polish pending, next in range)
    FUN_0046f0fd()
    # 0x46f0f1-0x46f0f4: ADD ESP,0x8 ; RET
    return


# =====================================================================
# Section: FUN_0046f1b0.py (moved verbatim; original docstring below)
# =====================================================================

"""atan_entry_thunk — ST0 spill + ATAN tail at 0x46f1b0 (Pansym98.exe).

Native address range: 0x46f1b0 .. 0x46f1c4 (exclusive end), 20 addresses,
3 basic blocks (Ghidra 12.2).
Native signature:  undefined FUN_0046f1b0(void)  [unknown]
Callers:           - (none listed)
Callees:           FUN_00472b28 (0x472b28, pending),
                   crt_fatan (0x46f1cd; polished in this batch)

Translation notes (facts preserved from the literal translation):
- ASM: SUB ESP,0x8 ; FST double ptr [ESP] (x87 ST0 spilled as double) ;
  CALL 0x472b28 ; CALL 0x46f1cd ; ADD ESP,0x8 ; RET.  Identical spill/call
  pattern as fcos_entry_thunk (0x46ed20) / fsin_entry_thunk (0x46edd0) /
  fsqrt_entry_thunk (0x46ee80) / acos_entry_thunk (0x46ef40) /
  asin_entry_thunk (0x46f0e0); the tail callee here is crt_fatan
  (the FLD1/FPATAN wrapper — atan2(x, 1)).
- FUN_00472b28 is artifact-missing (later in this slice); both imports
  deferred to call time so this module loads standalone.
- x87 ST0 runtime value is UNRESOLVED; modelled as explicit parameter.
- UNRESOLVED: the tail wrapper consumes the caller's flags/EAX (runtime
  register state not present in the model); the argument-less tail call
  preserves the raw call shape and requires the harness to inject state
  (see crt_fatan's parameters).
"""


def atan_entry_thunk(st0: float = 0.0) -> None:
    """Mirror of 0x46f1b0..0x46f1c3 (spill ST0, call helper, ATAN tail).

    st0: model of the x87 ST0 register value (UNRESOLVED at translation
    time; defaults to 0.0).
    """
    # 0x46f1b0-0x46f1b1: SUB ESP,0x8
    # 0x46f1b3-0x46f1b4: FST double ptr [ESP]  (double spill of ST0)
    spilled = float(st0)                 # double at [ESP]
    lo, hi = __import__("struct").unpack(
        "<II", __import__("struct").pack("<d", spilled))
    # 0x46f1b6-0x46f1b8: CALL 0x472b28
    from pansym.native.fp_expfield_keep_inf_nan import FUN_00472b28  # native 0x472b28 (pending)
    FUN_00472b28(spilled)
    # 0x46f1bd-0x46f1bf: CALL 0x46f1cd
    from pansym.runtime.crt.crt_fatan import crt_fatan  # native 0x46f1cd (polished in this batch)
    crt_fatan(False, hi, lo, spilled)
    # 0x46f1c1-0x46f1c4: ADD ESP,0x8 ; RET
    return


# =====================================================================
# Section: FUN_0046f25a.py (moved verbatim; original docstring below)
# =====================================================================

"""crt_cintrindisp2_thunk — descriptor thunk to __cintrindisp2 at 0x46f25a (Pansym98.exe).

Native address range: 0x46f25a .. 0x46f264 (exclusive end), 10 addresses,
1 basic block (Ghidra 12.2).
Native signature:  undefined FUN_0046f25a(void)  [unknown]
Callers:           0x0044c133, 0x0044c3f8, 0x004507fc
Callees:           __cintrindisp2 (0x472f50; clean helper in this tree)

Translation notes (facts preserved from the literal translation):
- ASM: MOV EDX,0x48ac90 ; JMP 0x472f50.  One-block thunk: EDX is loaded
  with the address of a descriptor/name blob (0x48ac90) and control
  tails into the CRT __cintrindisp2-style dispatcher at 0x472f50.  The
  descriptor bytes at 0x48ac90 are UNRESOLVED (not in the exported
  artifacts).
- Tail JMP (not CALL): the dispatcher returns straight to this
  function's caller; modelled as `return __cintrindisp2(...)`.
- Any stack arguments present at the call sites are forwarded verbatim;
  modelled as *args.  The descriptor is passed to the dispatcher's `edx`
  parameter by keyword — the clean __cintrindisp2's docstring names
  edx as the descriptor register, matching the native MOV EDX.
- Callers pass the ST0 model positionally (see math_wait_stub_op20's
  FUN_0046f25a(st0) convention), so a one-element *args maps to the
  dispatcher's ecx register input; the dispatcher is a model and
  tolerates this.  Exact register-to-model mapping: UNRESOLVED.
"""


def crt_cintrindisp2_thunk(*args):
    """Mirror of 0x46f25a..0x46f263 (thunk to 0x472f50 with EDX=0x48ac90).

    *args: any stack arguments forwarded from the native call sites
    (UNRESOLVED at translation time).
    Returns the dispatcher's result (native EAX).
    """
    # 0x46f25a-0x46f25f: MOV EDX,0x48ac90
    descriptor_addr = 0x48AC90  # descriptor/name blob address (UNRESOLVED bytes)
    # 0x46f261-0x46f266: JMP 0x472f50  (tail call)
    from pansym.native.crt_cintrindisp2 import __cintrindisp2  # native 0x472f50 (clean helper)
    return __cintrindisp2(edx=descriptor_addr, *args)


# Legacy aliases added by the RUNNABLE stage (raw-name importers).
FUN_0046f25a = crt_cintrindisp2_thunk  # legacy alias for raw importers


# =====================================================================
# Section: FUN_0046f2aa.py (moved verbatim; original docstring below)
# =====================================================================

"""crt_cintrindisp1_thunk — descriptor thunk to __cintrindisp1 at 0x46f2aa (Pansym98.exe).

Native address range: 0x46f2aa .. 0x46f2b4 (exclusive end), 10 addresses,
1 basic block (Ghidra 12.2).
Native signature:  undefined FUN_0046f2aa(void)  [unknown]
Callers:           0x0044c3f8, 0x0044c1c9, 0x004507fc
Callees:           __cintrindisp1 (0x472f8e; clean helper in this tree)

Translation notes (facts preserved from the literal translation):
- ASM: MOV EDX,0x48ac64 ; JMP 0x472f8e.  One-block thunk: EDX is loaded
  with the address of a descriptor/name blob (0x48ac64) and control
  tails into the CRT __cintrindisp1-style dispatcher at 0x472f8e.  The
  descriptor bytes at 0x48ac64 are UNRESOLVED (not in the exported
  artifacts).
- Tail JMP (not CALL): the dispatcher returns straight to this
  function's caller; modelled as `return __cintrindisp1(...)`.
- Any stack arguments present at the call sites are forwarded verbatim;
  modelled as *args.  The descriptor is passed to the dispatcher's `edx`
  parameter by keyword — the clean __cintrindisp1's docstring names
  edx as the descriptor register, matching the native MOV EDX.
- Exact register-to-model mapping of the forwarded *args: UNRESOLVED
  (same convention as crt_cintrindisp2_thunk, 0x46f25a).
"""


def crt_cintrindisp1_thunk(*args):
    """Mirror of 0x46f2aa..0x46f2b3 (thunk to 0x472f8e with EDX=0x48ac64).

    *args: any stack arguments forwarded from the native call sites
    (UNRESOLVED at translation time).
    Returns the dispatcher's result (native EAX).
    """
    # 0x46f2aa-0x46f2af: MOV EDX,0x48ac64
    descriptor_addr = 0x48AC64  # descriptor/name blob address (UNRESOLVED bytes)
    # 0x46f2b1-0x46f2b6: JMP 0x472f8e  (tail call)
    from pansym.native.crt_cintrindisp1 import __cintrindisp1  # native 0x472f8e (clean helper)
    return __cintrindisp1(edx=descriptor_addr, *args)


# Legacy aliases added by the RUNNABLE stage (raw-name importers).
FUN_0046f2aa = crt_cintrindisp1_thunk  # legacy alias for raw importers


# =====================================================================
# Section: FUN_0046f300.py (moved verbatim; original docstring below)
# =====================================================================

"""log_entry_thunk — ST0 spill + LN tail at 0x46f300 (Pansym98.exe).

Native address range: 0x46f300 .. 0x46f314 (exclusive end), 20 addresses,
3 basic blocks (Ghidra 12.2).
Native signature:  undefined FUN_0046f300(void)  [unknown]
Callers:           0x0044c3f8, 0x004507fc, 0x0044c076
Callees:           FUN_00472b28 (0x472b28, pending),
                   crt_log (0x46f31d; polished in this batch)

Translation notes (facts preserved from the literal translation):
- ASM: SUB ESP,0x8 ; FST double ptr [ESP] (x87 ST0 spilled as double) ;
  CALL 0x472b28 ; CALL 0x46f31d ; ADD ESP,0x8 ; RET.  Identical spill/call
  pattern as fcos_entry_thunk (0x46ed20) / fsin_entry_thunk (0x46edd0) /
  fsqrt_entry_thunk (0x46ee80) / acos_entry_thunk (0x46ef40) /
  asin_entry_thunk (0x46f0e0) / atan_entry_thunk (0x46f1b0); the tail
  callee here is crt_log (the FLDLN2/FYL2X natural-log wrapper).
- FUN_00472b28 is artifact-missing (later in this slice); both imports
  deferred to call time so this module loads standalone.
- x87 ST0 runtime value is UNRESOLVED; modelled as explicit parameter.
- UNRESOLVED: the tail wrapper consumes the caller's flags/EAX (runtime
  register state not present in the model); the argument-less tail call
  preserves the raw call shape and requires the harness to inject state
  (see crt_log's parameters).
"""


def log_entry_thunk(st0: float = 0.0) -> None:
    """Mirror of 0x46f300..0x46f313 (spill ST0, call helper, LN tail).

    st0: model of the x87 ST0 register value (UNRESOLVED at translation
    time; defaults to 0.0).
    """
    # 0x46f300-0x46f301: SUB ESP,0x8
    # 0x46f303-0x46f304: FST double ptr [ESP]  (double spill of ST0)
    spilled = float(st0)                 # double at [ESP]
    # 0x46f306-0x46f308: CALL 0x472b28
    from pansym.native.fp_expfield_keep_inf_nan import FUN_00472b28  # native 0x472b28 (pending)
    FUN_00472b28(spilled)
    # 0x46f30d-0x46f30f: CALL 0x46f31d
    from pansym.runtime.crt.crt_log import crt_log  # native 0x46f31d (polished in this batch)
    crt_log()
    # 0x46f311-0x46f314: ADD ESP,0x8 ; RET
    return


# Legacy aliases added by the RUNNABLE stage (raw-name importers).
FUN_0046f300 = log_entry_thunk  # legacy alias for raw importers


# =====================================================================
# Section: FUN_0046f3d0.py (moved verbatim; original docstring below)
# =====================================================================

"""tan_entry_thunk — ST0 spill + TAN tail at 0x46f3d0 (Pansym98.exe).

Native address range: 0x46f3d0 .. 0x46f3e4 (exclusive end), 20 addresses,
3 basic blocks (Ghidra 12.2).
Native signature:  undefined FUN_0046f3d0(void)  [unknown]
Callers:          - (none exported)
Callees:          FUN_00472b28 (0x472b28, artifact-missing, later in slice),
                  crt_ftan (0x46f3ed; polish pending — next in this range)

Translation notes (facts preserved from the literal translation):
- Spill/call thunk: reserves 8 bytes on the stack, spills x87 ST0 to the
  stack as a double (FST double ptr [ESP]) and calls FUN_00472b28 with
  that spilled value, then calls crt_ftan (the FPTAN wrapper with
  FPREM1 argument-reduction loop) and returns.
- `st0` models x87 ST0 at entry (binary64 model of the 80-bit value);
  the native FST rounds 80-bit -> binary64 — UNRESOLVED rounding.
- FUN_00472b28 is artifact-missing; import deferred until it exists.
- crt_ftan's polish is next in this range; the tail import keeps the raw
  module/function name until then.
- UNRESOLVED: the tail wrapper consumes the caller's flags/EAX (runtime
  register state not present in the model); the argument-less tail call
  preserves the raw call shape and requires the harness to inject state.
"""


U32 = 0xFFFFFFFF


def tan_entry_thunk(st0: float = 0.0) -> None:
    """Mirror of 0x46f3d0..0x46f3e3 (spill ST0, call helper, TAN tail).

    st0: x87 ST0 at entry (binary64 model of the 80-bit value).
    """
    # 0x46f3d0-0x46f3d1: SUB ESP,0x8
    # 0x46f3d3-0x46f3d6: FST double ptr [ESP]
    spilled = float(st0)                    # FST rounds 80-bit -> binary64
    # 0x46f3d7-0x46f3dc: CALL 0x472b28
    from pansym.native.fp_expfield_keep_inf_nan import FUN_00472b28    # native 0x472b28 (pending)
    FUN_00472b28(spilled)
    # 0x46f3dd-0x46f3e2: CALL 0x46f3ed
    from pansym.runtime.crt.crt_ftan import FUN_0046f3ed    # native 0x46f3ed (polish pending, next in range)
    FUN_0046f3ed()
    # 0x46f3e3-0x46f3e3: ADD ESP,0x8 ; RET
    return


# =====================================================================
# Section: FUN_0046f490.py (moved verbatim; original docstring below)
# =====================================================================

"""pow_entry_thunk — x87 two-argument entry thunk at 0x46f490 (Pansym98.exe).

Native address range: 0x46f490 .. 0x46f4a9 (exclusive end), 25 addresses,
2 basic blocks (Ghidra 12.2).
Native signature:  undefined FUN_0046f490()  [unknown]
Callers:          0x004504ff
Callees:          crt_fpow (0x46f4b2, polished in this batch)

Translation notes (facts preserved from the literal translation):
- Spill/call thunk: swaps x87 ST0/ST1 (FXCH), spills both to the stack as
  doubles, loads the high dword of the second spilled double into EAX
  (MOV EAX,[ESP+0xc]) — the callee's wrappers consume EAX — and tail-calls
  crt_fpow((double)in_ST1, (double)in_ST0).
- `st0`/`st1` model x87 ST0/ST1 at entry (binary64 models of the 80-bit
  values); native FST rounds 80-bit -> binary64 — UNRESOLVED rounding.
- Polish cleanup over the literal translation: the dead `int.from_bytes`
  placeholder line was removed; the high-dword extraction is the single
  struct unpack (same operation as the literal's live line).
"""


import struct as _struct

U32: int = 0xFFFFFFFF


def pow_entry_thunk(st0: float = 0.0, st1: float = 0.0) -> None:
    """Mirror of 0x46f490..0x46f4a8.

    st0/st1: x87 ST0/ST1 at entry (binary64 models of the 80-bit values).
    """
    # 0x46f490-0x46f491: SUB ESP,0x10
    # 0x46f494-0x46f495: FXCH  (swap ST0/ST1)
    st0, st1 = st1, st0
    # 0x46f497-0x46f49b: FSTP double ptr [ESP]
    arg1 = float(st0)                       # was in_ST1; FST rounds to f64
    # 0x46f49d-0x46f4a1: FST double ptr [ESP + 0x8]
    arg2 = float(st1)                       # was in_ST0; FST rounds to f64
    # 0x46f4a3-0x46f4a6: MOV EAX,dword ptr [ESP + 0xc]
    # Literal model of MOV EAX,[ESP+0xc]: high dword of the binary64 arg2.
    eax = _struct.unpack('<II', _struct.pack('<d', arg2))[1]
    # 0x46f4a7-0x46f4ac: CALL 0x46f4b2 ; ADD ESP,0x10 ; RET
    # Callee-ESP layout: [ESP+8]=arg1.hi, [ESP+0xC]=arg2.lo,
    # [ESP+0x10]=arg2.hi ([ESP+0x14] is beyond the 0x10 spill -- uninit
    # stack, modelled 0).  crt_fpow's Ghidra params map onto those slots.
    from pansym.runtime.crt.crt_fpow import crt_fpow        # native 0x46f4b2
    _lo1, _hi1 = _struct.unpack('<II', _struct.pack('<d', arg1))
    _lo2, _hi2 = _struct.unpack('<II', _struct.pack('<d', arg2))
    crt_fpow(eax, _hi1, _lo2, _hi2, 0)
    return


# Legacy aliases added by the RUNNABLE stage (raw-name importers).
FUN_0046f490 = pow_entry_thunk  # legacy alias for raw importers


# =====================================================================
# Section: FUN_0046f685.py (moved verbatim; original docstring below)
# =====================================================================

"""pow_exponent_integrality_probe — FPU integrality classifier at 0x46f685
(Pansym98.exe).

Native address range: 0x46f685 .. 0x46f6ad (exclusive end), 40 addresses,
5 basic blocks (Ghidra 12.2).
Native signature:  undefined FUN_0046f685()  [unknown]
Callers:          crt_fpow (0x46f4b2, polished in this batch)
Callees:          - (none)

Globals touched:
  0x0048a7b0 (double constant 0.5, FMUL operand; bytes read via REA:
              000000000000e03f)

Naming note: sole caller is the two-argument power wrapper crt_fpow
(0x46f4b2), which consults this probe when the base is negative and when
the base is zero — the classic "is the exponent integral (and, after a
*0.5 rescale, even vs non-integral)" classification a pow implementation
needs for negative-base special cases.

Translation notes (facts preserved from the literal translation):
- FPU-introspection helper: FLD ST0 ; FRNDINT ; FCOMP compares ST0 with
  its rounded value.  Ghidra's pseudocode renders this as
  `if (ROUND(in_ST0) == in_ST0) return; return;` — kept literally.
- CL is the meaningful output: 0 when ST0 was already integral (path
  pops the rounded copy with FSTP ST0 at 0x46f6aa), 1 after the FMUL
  rescale when the rescaled value is still non-integral (RET at 0x46f6a9),
  2 when the rescaled value becomes integral (fallthrough INC CL; RET).
- The FMUL rescale by 0.5 mutates the FPU stack in the native
  code; the Python model returns (cl, st0) and leaves stack mutation
  to the caller's model — UNRESOLVED FPU-stack side effect.
"""


U32: int = 0xFFFFFFFF

_HALF: float = 0.5  # @ 0x48a7b0, double 0.5 (bytes 000000000000e03f, REA)


def pow_exponent_integrality_probe(st0: float = 0.0) -> tuple[int, float]:
    """Mirror of 0x46f685..0x46f6ac.

    st0: x87 ST0 at entry (binary64 model of the 80-bit value).
    Returns (cl, st0): CL per the native path (see module notes).
    """
    # 0x46f685-0x46f687: FLD ST0 ; FRNDINT
    rounded = round(st0)                    # FRNDINT (80-bit; binary64 model)
    # 0x46f688-0x46f689: FCOMP
    # 0x46f68a-0x46f68a: MOV CL,0x0
    cl = 0
    # 0x46f68c-0x46f68d: FSTSW AX ; SAHF
    # 0x46f68e-0x46f691: JNZ 0x46f6aa  (ST0 != round(ST0))
    if round(st0) == st0:
        # 0x46f6aa-0x46f6ac: FSTP ST0 ; RET  (pop the rounded copy)
        return cl, st0
    # 0x46f692-0x46f698: FMUL double ptr [0x48a7b0] ; INC CL
    st0 = st0 * _HALF
    cl = 1
    # 0x46f69b-0x46f69e: FLD ST0 ; FRNDINT ; FCOMPP
    # 0x46f6a0-0x46f6a1: FSTSW AX ; SAHF
    # 0x46f6a2-0x46f6a5: JNZ 0x46f6a9
    if round(st0) != st0:
        # 0x46f6a9-0x46f6aa: RET
        return cl, st0
    # 0x46f6a6-0x46f6a8: INC CL ; RET
    cl = 2
    return cl, st0
