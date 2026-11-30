"""fp_exception_dispatch — MSVCRT fp-exception dispatcher
(Pansym98.exe @ 0x476a70).

Native address range: 0x476a70 .. 0x476b40 (exclusive end), 208 addresses,
30 basic blocks (Ghidra 12.2).
Native signature:  undefined FUN_00476a70(int param_1, int *param_2,
                                              ushort *param_3)
                   [__cdecl: ADD ESP,0xc / 0x18 after the cdecl calls]
Frame:             PUSH EBP; MOV EBP,ESP; SUB ESP,0x58; PUSH EBX/ESI/EDI;
                   ... POP EDI/ESI/EBX; LEAVE; RET
Globals touched:   DAT_026c8448 (dword flag @ 0x26c8448, read; meaning
                   UNRESOLVED — read in the tail to force the
                   FUN_00478251 call)
Locals:            local_5c (40-byte buffer at EBP-0x58, the
                   EXCEPTION_RECORD-style record passed to FUN_00477d87);
                   local_34 (8-byte slot at EBP-0x30, x87 FLD/FSTP copy);
                   local_24 (dword at EBP-0x20, AND/OR then dead)
Calls:            FUN_0047803a (0x47803a, fp-exception test-and-raise
                   checker); FUN_00477d87 (0x477d87, RaiseException
                   record/raise wrapper); FUN_00478294 (0x478294,
                   _control87-shaped control-word masked update);
                   FUN_0045c4d0 (0x45c4d0, math_operation_dispatch, clean
                   in this slice); FUN_00478251 (0x478251, errno EDOM/
                   ERANGE storer)
Callers:          0x473005, 0x472c47

What it does (literal):
  Dereferences param_3 once (MOVZX word -> the slot is overwritten with the
  zero-extended value) and dispatches on *param_2 to choose the fp-exception
  mask bits uVar2 (1->8, 2->4, 3->0x11, 4->0x12, 5->8, 8->0x10; 7 stores 1
  back into *param_2 and skips to the tail; anything else skips to the
  tail).
  Otherwise it calls test_raise(uVar2, param_2+6, param_3val); if that
  returns 0, for param_1 in {0x10,0x16,0x1d} it copies the double at
  param_2+16 through the x87 into local_34 and sets bits 0-1|clears 2-4 of
  local_24, else it clears bit 0 of local_24, then calls
  raise_record(local_5c, &param_3slot, uVar2, param_1, param_2+2, param_2+6).
  The tail always calls control87_masked(param_3val, 0xffff) and then, when
  *param_2==8 or DAT_026c8448!=0 or math_operation_dispatch(param_2)==0,
  calls store_errno_for_code(*param_2).

Translation notes:
- param_2 is modelled as an _I32Buf of dwords; param_2+2 / param_2+6 are
  _I32Ptr views (native LEAs, byte offsets +8 and +24).
- param_3 is modelled as a _U16 slot; the native code overwrites the param_3
  stack slot with the dereferenced value (MOV dword [EBP+0x10],ECX), so the
  Python code rebinds param_3_val after the load.
- local_34/local_24 are dead stores in this frame (never read after being
  written, never passed to a callee); they are kept for literalness.  The
  native code reads local_24 before any write (uninitialized stack);
  modelled as 0 with an UNRESOLVED note.  Ghidra attributes reads/writes of
  the bytes beyond the 40-byte local_5c buffer to these locals because the
  callees receive &local_5c; the Python model keeps them as separate slots.
- The FLD/FSTP copy of the double at param_2+16 is exact (double -> extended
  -> double round trip), modelled as a plain copy of the two u32 halves.
- Callee wiring: FUN_0045c4d0 is clean in this slice (math_operation_dispatch).
  FUN_0047803a / FUN_00477d87 / FUN_00478294 / FUN_00478251 keep their
  Ghidra stems; they are polished later in this stream's range
  (files.txt indices 566/565/570/567) and the stem import contract is
  preserved.


Moved from the flat ``port_sync/FUN_00476a70.py`` to
``pansym/native/fp_exception_dispatch.py`` (deep-refactor step 29j,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_00476a70.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations

from typing import List, Optional


def _i32(x: int) -> int:
    """Wrap to signed 32-bit, modelling x86 32-bit register arithmetic."""
    x &= 0xFFFFFFFF
    return x - 0x100000000 if x & 0x80000000 else x


def _u32(x: int) -> int:
    """Wrap to unsigned 32-bit, modelling x86 32-bit register arithmetic."""
    return x & 0xFFFFFFFF


def _u16(x: int) -> int:
    """Wrap to unsigned 16-bit, modelling x86 16-bit register/memory ops."""
    return x & 0xFFFF


class _U16:
    """One unsigned 16-bit slot; models a `ushort *` target cell."""
    __slots__ = ("value",)

    def __init__(self, value: int = 0) -> None:
        self.value = _u16(value)


class _I32Buf:
    """Flat signed-dword buffer; index 0 is the native param_2 base."""
    __slots__ = ("a",)

    def __init__(self, n: int) -> None:
        self.a: List[int] = [0] * n


class _I32Ptr:
    """Pointer view into an _I32Buf at a dword offset (native LEA)."""
    __slots__ = ("buf", "off")

    def __init__(self, buf: _I32Buf, off: int) -> None:
        self.buf = buf
        self.off = off


class _Pair:
    """8-byte slot viewed as two u32 halves (the x87 FLD/FSTP copy)."""
    __slots__ = ("lo", "hi")

    def __init__(self, lo: int = 0, hi: int = 0) -> None:
        self.lo = lo
        self.hi = hi


# Global at its native address.
# UNRESOLVED: dword flag @ 0x26c8448 (read-only here) forces the
# FUN_00478251 call in the tail when non-zero; semantic identity not
# evidenced in the artifacts.
DAT_026C8448 = _I32Buf(1)   # @ 0x26c8448  (dword flag, read-only here)
DAT_026C8448.a[0] = 0


def fp_exception_dispatch(param_1: int, param_2: _I32Buf,
                          param_3: _U16) -> None:
    """Mirror of 0x476a70..0x476b40.

    param_1:  int — native `int param_1` (context code, tested against
              {0x10, 0x16, 0x1d}).
    param_2:  _I32Buf — native `int *param_2` (>= 7 dwords used; dword 0 is
              the fp-exception type code, overwritten to 1 on code 7).
    param_3:  _U16 — native `ushort *param_3` (fp control-word source;
              the value is dereferenced once up front).
    Returns:  None.
    """
    from pansym.native.fp_test_and_raise import FUN_0047803a as test_raise        # native 0x47803a (polish pending, files.txt idx 566)
    from pansym.native.fp_raise_exception import FUN_00477d87 as raise_record      # native 0x477d87 (polish pending, files.txt idx 565)
    from pansym.native.x87_control87 import FUN_00478294 as control87_masked  # native 0x478294 (polish pending, files.txt idx 570)
    from pansym.native.fp_exception_set_errno import FUN_00478251 as store_errno_for_code  # native 0x478251 (polish pending, files.txt idx 567)
    from pansym.runtime.crt.math_operation_dispatch import math_operation_dispatch           # native 0x45c4d0 (clean in this slice)

    # 0x476a70-0x476a82: MOV EAX,[EBP+0x10] (param_3); ESI=[EBP+0xc] (param_2)
    #                    MOVZX ECX,word [EAX]; EAX=[ESI]; DEC EAX chain
    # 0x476a80: MOV dword [EBP+0x10],ECX — stack slot overwritten with the
    #           dereferenced ushort (param_3 is now the VALUE, zero-extended)
    param_3_val = param_3.value

    type_code = param_2.a[0]
    exc_mask: Optional[int] = None  # EBX; only set on the paths reaching test_raise

    # Dispatch on *param_2 (DEC/JZ chain at 0x476a7d..0x476a98)
    if type_code == 1 or type_code == 5:
        exc_mask = 8            # 0x476ab5 (LAB for 1 and 5)
    elif type_code == 2:
        exc_mask = 4            # 0x476ab1
    elif type_code == 3:
        exc_mask = 0x11         # 0x476aad
    elif type_code == 4:
        exc_mask = 0x12         # 0x476aa9
    elif type_code == 7:
        # 0x476aa1: MOV dword [ESI],1; JMP tail
        param_2.a[0] = 1
        exc_mask = None
    elif type_code == 8:
        exc_mask = 0x10         # 0x476a9a
    else:
        exc_mask = None         # -> tail (0x476b0b)

    if exc_mask is not None:
        # 0x476ab7-0x476ac3: EDI=[ESI+0x18] (param_2+6); PUSH ECX(param_3val);
        #                    PUSH EDI; PUSH EBX(exc_mask); CALL 0x47803a; ADD ESP,0xc
        pending = test_raise(exc_mask, _I32Ptr(param_2, 6), param_3_val)
        # 0x476ac8: TEST EAX,EAX; JNZ tail
        if pending == 0:
            # 0x476aca-0x476adf: param_1 == 0x10 / 0x16 / 0x1d ?
            local_34 = _Pair()   # @ EBP-0x30 (8 bytes, x87 copy target)
            # UNRESOLVED: local_24 is read before any write on the native
            # stack (uninitialized); modelled as 0.  The computed value is
            # never read afterwards (dead store, kept for literalness).
            local_24 = 0         # @ EBP-0x20
            if param_1 == 0x10 or param_1 == 0x16 or param_1 == 0x1D:
                # 0x476ae2: FLD double [ESI+0x10]; FSTP [EBP-0x30]
                # exact double->extended->double copy of param_2 dwords 4,5
                local_34.lo = _u32(param_2.a[4])
                local_34.hi = _u32(param_2.a[5])
                # AND local_24,0xffffffe3; OR 3
                local_24 = _u32(local_24 & 0xFFFFFFE3) | 3
            else:
                # 0x476adf: AND dword [EBP-0x20],0xfffffffe
                local_24 = _u32(local_24 & 0xFFFFFFFE)
            # 0x476af4-0x476b06: PUSH EDI(param_2+6); PUSH ECX(param_2+2);
            #   PUSH EAX(param_1); PUSH EBX(exc_mask); LEA EAX,[EBP+0x10];
            #   PUSH EAX(&param_3 slot); LEA EAX,[EBP-0x58]; PUSH EAX(local_5c);
            #   CALL 0x477d87; ADD ESP,0x18
            exc_record = _I32Buf(10)        # 40-byte buffer at EBP-0x58
            _param3_slot = _U16(param_3_val)  # the overwritten stack slot
            raise_record(exc_record, _param3_slot, exc_mask, param_1,
                         _I32Ptr(param_2, 2), _I32Ptr(param_2, 6))

    # LAB_00476b0b (tail):
    # 0x476b0b-0x476b12: PUSH 0xffff; PUSH dword [EBP+0x10]; CALL 0x478294
    control87_masked(param_3_val, 0xFFFF)
    # 0x476b17-0x476b21: CMP dword [ESI],8; JZ call78251; CMP [0x26c8448],0;
    #                    JNZ call78251
    if param_2.a[0] == 8 or DAT_026C8448.a[0] != 0:
        store_errno_for_code(param_2.a[0])
        return
    # 0x476b28-0x476b2e: PUSH ESI; CALL 0x45c4d0; TEST EAX,EAX; JNZ done
    # (the clean callee takes the process-memory mapping as its 2nd arg;
    # the native call has only one argument — mem=None models "not wired").
    rc = math_operation_dispatch(param_2, mem=None)
    if rc == 0:
        # 0x476b33: PUSH dword [ESI]; CALL 0x478251; POP ECX
        store_errno_for_code(param_2.a[0])
    # 0x476b3b: POP EDI; POP ESI; POP EBX; LEAVE; RET
    return


# Import-contract alias: callers importing the Ghidra stem keep working.
FUN_00476a70 = fp_exception_dispatch
