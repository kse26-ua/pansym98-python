"""math_operation_dispatch (FUN_0045c4d0) — reentrancy-guarded math-operation
dispatcher: selects the intrinsic name from the pending op code (or the
caller name), converts operands, and runs the evaluator FUN_00467f50
(Pansym98.exe).

Native address range: 0x45c4d0 .. 0x45c8c4 (exclusive end), 1012 addresses,
47 basic blocks (Ghidra 12.2, body range 0x45c4d0-0x45c8c4).
Native signature:  int FUN_0045c4d0(int *param_1)  [cdecl, plain RET]
Frame:            PUSH ECX; PUSH EBX; PUSH ESI; PUSH EDI; ... POP EDI/ESI/EBX/
                  ECX; RET
Caller:           FUN_00476a70 (0x476a70)
Calls:            _strncmp (0x46fff0, clean);
                  FUN_00467f50 (0x467f50, the evaluator; pending);
                  math_error_report (0x45ca10, this slice)

SHARED GLOBAL STATE BLOCK (this module is its owner):
  The functions math_operation_dispatch / math_operation_record /
  math_operation_evaluate / math_error_report all read and write one
  contiguous .data block at 0x489bd0 .. 0x489cd0.  It is modelled here as
  the single raw little-endian bytearray `_STATE` so that the
  float(4-byte)/double(8-byte)/dword(4-byte) aliases the binary uses
  overlap exactly as in memory.  The other three functions import
  `_STATE` and the accessors from this module.

  Layout (native address : content):
    0x489bd0 DAT_00489bd0  int32  type/error code (init 0)
    0x489bd4 DAT_00489bd4  int32  operand mode (init 2)
    0x489bd8 _DAT_00489bd8  double operand A (8 bytes; low dword @0x489bd8,
             high dword @0x489bdc; also viewed as a 4-byte float @0x489bd8)
    0x489be0               double (8 bytes; @0x489be0, high @0x489be4)
    0x489be8 _DAT_00489be8  double operand B (low @0x489be8, high @0x489bec)
    0x489bf0 _DAT_00489bf0  double result  (8 bytes)
    0x489bf8 _DAT_00489bf8  double complex operand/result (8 bytes)
    0x489c00 _DAT_00489c00  double complex operand/result (8 bytes)
    0x489c08 DAT_00489c08  int32  name length (init 0)
    0x489c0c DAT_00489c0c  int32  pending op code (init 6)
    0x489c10 DAT_00489c10  int32  flag (init 0)
    0x489c14 DAT_00489c14  char[8] selected function name (init 8 spaces)
    0x489c20.. name-table constants ("cotan   ","sign    ","nint    ",
             "dim     ","cpow    ","cabs    ","ccos    ","csin    ",
             "cexp    ","clog    ","csqrt   "), strncmp literals
             "pow"(0x489ca4)/"fmod"(0x489cb4) and copy sources
             "**      "(0x489ca8)/"mod     "(0x489cbc), "COTAN: "(0x489cc8).

What it does (literal):
  Reentrancy guard + state machine (DAT_00489bd0 in {-0x6f,-0x70,other}) that
  selects a function name into DAT_00489c14 based on abs((int)DAT_00489c0c)
  (jump table at 0x45c8c4), or — for unknown op codes — copies the caller
  name (param_1[1]) with space padding; then (non-reentrant) converts the
  operands at param_1[2..5] per DAT_00489bd4 (mode 1: double->float; mode 2:
  raw dwords) into the operand globals and calls
  FUN_00467f50(&name, len, &len, &type, &local_4), finally copying the
  complex result globals back into param_1[6],[7].

Translation notes:
- DISCREPANCY (assembly is authoritative): the pseudocode hoists a common
  `DAT_00489bf8..c04 = param_1[6..7]` copy before the switch, but the
  assembly copies param_1[6],[7] ONLY on the DAT_00489bd0 == -0x70 path
  (0x45c53d-0x45c55b); the -0x6f and else paths JMP/fall straight into the
  switch (0x45c589) with NO copy.  This translation follows the ASSEMBLY, so
  on those paths the complex-result globals keep their previous values.
- The switch value is x = abs((int)DAT_00489c0c); valid table entries are
  x in {2,3,4,6,0xa,0xc,0xd,0xe,0xf,0x10,0x11}; every other x (<2, or
  5,7,8,9,0xb, or >0x11) takes the default arm (jump-table entries verified
  to point at 0x45c74d).
- Cases 6 and 0x10 copy their name then store DAT_00489c08 = 5 (via the
  shared block at 0x45c735); all other named cases store 4 (ESI), except
  case 4 which stores 3.
- local_4 is a genuine out-parameter of FUN_00467f50 (LEA [ESP+0xc]);
  modelled as a 1-element list.  sVar3 (ECX/CX) mirrors it but is a plain
  register value.
- param_1 is modelled as an _I32Buf-like object with a dword list `.a`
  (the same shape its caller FUN_00476a70 passes).  param_1[1] is a char*
  into process memory, so this function also takes the `mem` mapping to run
  the strncmp comparisons.
- The local `_strncmp` model below mirrors the native helper's use here
  (process-memory C string vs. `_STATE` constant); the clean `_strncmp`
  module (buffer/cursor interface) is alias-imported for the record.
- FUN_00467f50 is pending in another slice; it is imported lazily so this
  module stays importable out of order.


Moved from the flat ``port_sync/FUN_0045c4d0.py`` to
``pansym/runtime/crt/math_operation_dispatch.py`` (deep-refactor step 18,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_0045c4d0.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations

import struct

# native 0x46fff0 is Ghidra-named _strncmp (export_order idx 309); the real
# module is _strncmp.py (clean).  Alias-imported for the record; the local
# _strncmp model below is what the body actually calls.
from pansym.native.strncmp import _strncmp as FUN_0046fff0


def _FUN_00467f50(*args):
    # native 0x467f50 (evaluator; on-disk module name is FUN_00467f50).
    # Lazy import: pending in another slice, kept lazy so this module stays
    # importable out of order.
    from pansym.native.math_evaluator_stub import FUN_00467f50
    return FUN_00467f50(*args)


def _FUN_0045ca10(*args):
    # native 0x45ca10 (math_error_report; on-disk module name is
    # FUN_0045ca10).  Lazy import: math_error_report imports the
    # shared-state helpers (_r32g, _i32, _STATE, _STATE_BASE) FROM this
    # module, so a module-level import here would be circular
    # (partially-initialized module).
    from pansym.native.math_error_report import math_error_report
    return math_error_report(*args)


# ---------------------------------------------------------------------------
# Shared global state block (native 0x489bd0 .. 0x489cd0), single owner here.
# ---------------------------------------------------------------------------
_STATE_BASE = 0x489BD0
_STATE = bytearray(0x489CD0 - _STATE_BASE)


def _off(addr: int) -> int:
    return addr - _STATE_BASE


def _r32g(addr: int) -> int:
    return struct.unpack_from("<I", _STATE, _off(addr))[0]


def _w32g(addr: int, val: int) -> None:
    struct.pack_into("<I", _STATE, _off(addr), val & 0xFFFFFFFF)


def _w32f(addr: int, val: float) -> None:
    """FSTP float ptr — store a binary32 (4 bytes) at addr."""
    struct.pack_into("<f", _STATE, _off(addr), float(val))


def _r64g(addr: int) -> float:
    return struct.unpack_from("<d", _STATE, _off(addr))[0]


def _w64g(addr: int, val: float) -> None:
    """FST double ptr — store a binary64 (8 bytes) at addr."""
    struct.pack_into("<d", _STATE, _off(addr), float(val))


def _copy8(dst: int, src: int) -> None:
    """8-byte copy within _STATE (models the paired dword MOVs of a case)."""
    _STATE[_off(dst):_off(dst) + 8] = _STATE[_off(src):_off(src) + 8]


def _strncmp(a_addr: int, b_addr: int, n: int, mem) -> int:
    """Model of FUN_0046fff0 = strncmp(char* a, const char* b, size_t n).

    a is a C string in process memory (`mem`) at a_addr; b is a constant C
    string inside `_STATE` at b_addr.  Returns 0 iff equal, else the first
    differing byte difference (only == 0 is tested by the caller).
    """
    for i in range(n):
        ca = mem[a_addr + i] & 0xFF
        cb = _STATE[_off(b_addr) + i]
        if ca != cb:
            return ca - cb
        if ca == 0:
            return 0
    return 0


def _init_state() -> None:
    # Scalar initial .data values.
    _w32g(0x489BD4, 2)          # DAT_00489bd4 mode = 2
    _w32g(0x489C0C, 6)          # DAT_00489c0c op = 6
    # 8-byte name/selector constants (space-padded; verified against .data).
    for addr, s in (
        (0x489C14, b"        "),   # selected-name field starts as 8 spaces
        (0x489C20, b"cotan   "),   # case 6
        (0x489C2C, b"sign    "),   # case 3
        (0x489C38, b"nint    "),   # case 2
        (0x489C44, b"dim     "),   # case 4
        (0x489C50, b"cpow    "),   # case 0x11
        (0x489C5C, b"cabs    "),   # case 0xa
        (0x489C68, b"ccos    "),   # case 0xc
        (0x489C74, b"csin    "),   # case 0xd
        (0x489C80, b"cexp    "),   # case 0xe
        (0x489C8C, b"clog    "),   # case 0xf
        (0x489C98, b"csqrt   "),   # case 0x10
        (0x489CA4, b"pow"),        # strncmp literal (NUL at +3)
        (0x489CA8, b"**      "),   # copy source for "pow"
        (0x489CB4, b"fmod"),       # strncmp literal (NUL at +4)
        (0x489CBC, b"mod     "),   # copy source for "fmod"
        (0x489CC8, b"COTAN: "),    # math_error_report message prefix
    ):
        _STATE[_off(addr):_off(addr) + len(s)] = s


_init_state()


# Separate global OUTSIDE the 0x489bd0 block: the reentrancy flag read by
# this function (test-only here; native address 0x48a074).  Modelled as a
# 1-element cell so tests/integration can flip it.
DAT_0048a074 = [0]     # @ 0x48a074  reentrancy flag (nonzero == reentrant)


def _reentrant() -> int:
    return DAT_0048a074[0]


def _i32(x: int) -> int:
    x &= 0xFFFFFFFF
    return x - 0x100000000 if x & 0x80000000 else x


def _se16(x: int) -> int:
    """MOVSX EAX, r16 — sign-extend the low 16 bits to a signed 32-bit int."""
    x &= 0xFFFF
    return x - 0x10000 if x & 0x8000 else x


def _r32p(param_1, i: int) -> int:
    """param_1[i] as an unsigned dword (param_1 is an _I32Buf-like)."""
    return param_1.a[i] & 0xFFFFFFFF


def _r32mem(mem, addr: int) -> int:
    """Dword load (little-endian) from the process `mem` mapping."""
    return (mem[addr] | (mem[addr + 1] << 8) | (mem[addr + 2] << 16)
            | (mem[addr + 3] << 24)) & 0xFFFFFFFF


def _w32p(param_1, i: int, val: int) -> None:
    param_1.a[i] = val & 0xFFFFFFFF


def _pair_double(param_1, i: int) -> float:
    """double formed from native dword pair param_1[i] (lo), param_1[i+1] (hi)."""
    return struct.unpack("<d", struct.pack(
        "<II", param_1.a[i] & 0xFFFFFFFF, param_1.a[i + 1] & 0xFFFFFFFF))[0]


def _evaluate(param_1, local_4: list) -> int:
    """LAB_0045c82d tail: operand conversion + FUN_00467f50 + result copy-out.

    local_4 is the 1-element list out-param shared with the caller.
    Returns math_error_report()'s value, or (int)(short)local_4 with
    DAT_00489c10=0.
    """
    # 0x45c82d-0x45c85a: convert operands per DAT_00489bd4
    mode = _i32(_r32g(0x489BD4))
    if mode == 1:
        # 0x45c85c-0x45c86b: FLD double [EBX+8]; FSTP float [0x489bd8];
        #                   FLD double [EBX+0x10]; FSTP float [0x489be8]
        # (binary32 store = round to f32 THEN keep; see x87 fstps rule)
        _w32f(0x489BD8, _pair_double(param_1, 2))
        _w32f(0x489BE8, _pair_double(param_1, 4))
    elif mode == 2:
        # 0x45c843-0x45c859: raw dword copies into the operand globals
        _w32g(0x489BD8, _r32p(param_1, 2))
        _w32g(0x489BDC, _r32p(param_1, 3))
        _w32g(0x489BE8, _r32p(param_1, 4))
        _w32g(0x489BEC, _r32p(param_1, 5))
    # 0x45c86e-0x45c88c: FUN_00467f50(&name, len, &len, &type, &local_4)
    _FUN_00467f50(0x489C14, _r32g(0x489C08), 0x489C08, 0x489BD0, local_4)
    # 0x45c891-0x45c8a1: param_1[6] = DAT_00489bf8; param_1[7] = DAT_00489bfc
    _w32p(param_1, 6, _r32g(0x489BF8))
    _w32p(param_1, 7, _r32g(0x489BFC))
    # 0x45c8a5: TEST AX,AX; JNZ 0x45c8b2
    if (local_4[0] & 0xFFFF) == 0:
        # 0x45c8ae: CALL 0x45ca10; return its (incidental EAX) value
        return _FUN_0045ca10()
    # 0x45c8b2-0x45c8bc: MOV dword [0x489c10],0; return (int)(short)local_4
    _w32g(0x489C10, 0)
    return _se16(local_4[0])


def _dispatch(param_1, mem, sVar3: int, local_4: list) -> int:
    """The switch at 0x45c589 (reached by the -0x6f and else paths).

    Returns (int)sVar3 for named cases, or — for the default arm — either
    (int)(short)local_4 (reentrant) or the _evaluate tail result.
    """
    ESI = 4   # constant loaded once; stored to DAT_00489c08 by most cases
    # 0x45c589-0x45c597: x = abs((int)DAT_00489c0c)
    x = abs(_i32(_r32g(0x489C0C)))

    # --- named cases (jump table 0x45c8c4; default for all other x) ---
    if x == 2:                        # nint
        _copy8(0x489C14, 0x489C38); _w32g(0x489C08, ESI); return _se16(sVar3)
    if x == 3:                        # sign
        _copy8(0x489C14, 0x489C2C); _w32g(0x489C08, ESI); return _se16(sVar3)
    if x == 4:                        # dim
        _copy8(0x489C14, 0x489C44); _w32g(0x489C08, 3); return _se16(sVar3)
    if x == 6:                        # cotan -> shared 0x45c735
        _copy8(0x489C14, 0x489C20); _w32g(0x489C08, 5); return _se16(sVar3)
    if x == 0xA:                      # cabs
        _copy8(0x489C14, 0x489C5C); _w32g(0x489C08, ESI); return _se16(sVar3)
    if x == 0xC:                      # ccos
        _copy8(0x489C14, 0x489C68); _w32g(0x489C08, ESI); return _se16(sVar3)
    if x == 0xD:                      # csin
        _copy8(0x489C14, 0x489C74); _w32g(0x489C08, ESI); return _se16(sVar3)
    if x == 0xE:                      # cexp
        _copy8(0x489C14, 0x489C80); _w32g(0x489C08, ESI); return _se16(sVar3)
    if x == 0xF:                      # clog
        _copy8(0x489C14, 0x489C8C); _w32g(0x489C08, ESI); return _se16(sVar3)
    if x == 0x10:                     # csqrt -> shared 0x45c735
        _copy8(0x489C14, 0x489C98); _w32g(0x489C08, 5); return _se16(sVar3)
    if x == 0x11:                     # cpow
        _copy8(0x489C14, 0x489C50); _w32g(0x489C08, ESI); return _se16(sVar3)

    # --- default arm (0x45c74d): strncmp "pow"/"fmod", else copy caller name
    # 0x45c74d-0x45c75c: strncmp(param_1[1], "pow", 3)
    if _strncmp(param_1.a[1], 0x489CA4, 3, mem) == 0:
        # 0x45c75e-0x45c76e: name = "**      "; DAT_00489c08 = 2
        _copy8(0x489C14, 0x489CA8)
        _w32g(0x489C08, 2)
    elif _strncmp(param_1.a[1], 0x489CB4, 4, mem) == 0:
        # 0x45c78d-0x45c79d: name = "mod     "; DAT_00489c08 = 3
        _copy8(0x489C14, 0x489CBC)
        _w32g(0x489C08, 3)
    else:
        # 0x45c7c5-0x45c7f3: strlen(param_1[1]); copy `len` bytes into the
        # name field; then write `len` bytes of spaces at name+len.
        name_addr = param_1.a[1]
        length = 0
        while mem[name_addr + length] != 0:   # REPNE SCASB (scan for NUL)
            length += 1
        _w32g(0x489C08, length & 0xFFFFFFFF)  # DAT_00489c08 = strlen
        full = length >> 2
        rem = length & 3
        for k in range(full):                 # MOVSD.REP (dword copy)
            _w32g(0x489C14 + k * 4,
                  _r32mem(mem, name_addr + k * 4))
        for k in range(rem):                  # MOVSB.REP (byte copy)
            _STATE[_off(0x489C14) + full * 4 + k] = mem[name_addr + full * 4 + k] & 0xFF
        # space padding: STOSD.REP (0x20202020) then STOSB.REP (0x20)
        for k in range(full):
            _w32g(0x489C14 + length + k * 4, 0x20202020)
        for k in range(rem):
            _STATE[_off(0x489C14) + length + full * 4 + k] = 0x20

    # 0x45c80d-0x45c81e: if reentrant, finish here; else fall into _evaluate
    if _reentrant() != 0:
        # 0x45c816-0x45c823: if (short)local_4 == 0 call math_error_report();
        #   return (int)(short)local_4
        if (local_4[0] & 0xFFFF) == 0:
            _FUN_0045ca10()
        return _se16(local_4[0])
    return _evaluate(param_1, local_4)


def math_operation_dispatch(param_1, mem) -> int:
    """Mirror of 0x45c4d0..0x45c8c3.

    param_1: _I32Buf-like (native ``int *param_1``, >= 8 dwords) with a dword
             list `.a`; param_1[1] is a char* into process memory.
    mem:     raw memory mapping (address -> byte) for the param_1[1] string.
    Returns: int — (int)sVar3 / (int)(short)local_4 / math_error_report()
             result / 1.
    """
    # 0x45c4d6-0x45c4f1: EDX = DAT_0048a074; ECX = 1; [ESP+0xc] = 1;
    #                   DAT_00489c10 = 1; ESI = 4
    sVar3 = 1
    local_4 = [1]
    _w32g(0x489C10, 1)

    # 0x45c4f4: TEST EDX,EDX; JZ 0x45c51b
    if _reentrant() != 0:
        sVar3 = 0
        local_4[0] = 0
        # 0x45c4fd-0x45c50b: if *param_1 == 4 or *param_1 == 6
        if _r32p(param_1, 0) == 4 or _r32p(param_1, 0) == 6:
            _w32g(0x489C10, 0)
            return 1

    # 0x45c51b: state machine on DAT_00489bd0
    t = _i32(_r32g(0x489BD0))
    if t == -0x6F:
        # 0x45c525-0x45c52b: DAT_00489bd0 = -0x70; JMP 0x45c589 (switch)
        _w32g(0x489BD0, (-0x70) & 0xFFFFFFFF)
        return _dispatch(param_1, mem, sVar3, local_4)
    elif t == -0x70:
        # 0x45c536-0x45c55b: DAT_00489bd0 = *param_1; copy param_1[6],[7]
        _w32g(0x489BD0, _r32p(param_1, 0))
        _w32g(0x489BF8, _r32p(param_1, 6))
        _w32g(0x489BFC, _r32p(param_1, 7))
        _w32g(0x489C00, _r32p(param_1, 6))
        _w32g(0x489C04, _r32p(param_1, 7))
        # 0x45c559: TEST EDX,EDX; JZ 0x45c82d (non-reentrant -> evaluate)
        if _reentrant() != 0:
            # 0x45c567: TEST CX,CX; JNZ 0x45c745
            if sVar3 == 0:
                # 0x45c570: CALL 0x45ca10; return (int)(short)local_4
                _FUN_0045ca10()
                return _se16(local_4[0])
            # 0x45c745: return (int)sVar3
            return _se16(sVar3)
        return _evaluate(param_1, local_4)
    else:
        # 0x45c581-0x45c583: DAT_00489bd0 = *param_1; fall into switch
        _w32g(0x489BD0, _r32p(param_1, 0))
        return _dispatch(param_1, mem, sVar3, local_4)


# Backward-compatible native alias.
FUN_0045c4d0 = math_operation_dispatch
