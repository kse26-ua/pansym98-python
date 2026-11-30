"""ld12_to_decstr — 12-byte _LDOUBLE12 to decimal-string conversion.
(Pansym98.exe @ 0x477ac8; MS CRT __xcvt shape).

Native address range: 0x477ac8 .. 0x477d5b (exclusive end), 659 addresses,
66 basic blocks (Ghidra 12.2).
Native signature:  undefined4 ld12_to_decstr(int mant_lo, uint mant_hi,
                      uint exp_word, int ndigits, byte flags,
                      short *out)   [__cdecl: ADD ESP,0xc/0x14 after
                      internal calls]
Frame:             PUSH EBP; MOV EBP,ESP; SUB ESP,0x1c; PUSH EBX/ESI/EDI;
                   ... POP EDI/ESI/EBX; LEAVE; RET
Globals touched:   string literals "1#INF" @ 0x47d5b8, "1#IND" @ 0x47d5c0,
                   "1#QNAN" @ 0x47d5b0, "1#SNAN" @ 0x47d5c8 (read-only;
                   contents per the deterministic .pseudo artifacts)
Calls:            FUN_00478649 (0x478649); crt_strcpy_tramp (0x471790,
                  string copy); add_u96_carry (0x477477);
                  shift_u96_right1 (0x477503); FUN_00478869 (0x478869);
                  shift_u96_left1 (0x4774d5)
Caller:           0x47681e

What it does (literal):
  MS CRT __xcvt-style long-double-to-decimal-string conversion.  Input is
  the 12-byte _LDOUBLE12 (mant_lo: mantissa low dword, mant_hi: mantissa
  high dword, exp_word: exponent word with sign in bit 0x8000); output is
  written through `out`:
      +0..+1  decimal exponent word (short)
      +2     sign character (0x20 ' ' or 0x2d '-')
      +3     string length byte
      +4..   digit characters (NUL-terminated on the digit paths)
      +5     zeroed on the zero-result paths
  Returns 1 on success / zero result, 0 for INF/IND/QNAN/SNAN (those get
  "1#INF" / "1#IND" / "1#QNAN" / "1#SNAN" copied to +4 with length 5/6).
  The conversion: estimate decimal exponent dexp from the binary
  exponent (fixed-point *0x4d10 / *0x4d), scale the value with
  FUN_00478869 / FUN_00478649, emit min(ndigits [+ dexp if flags&1],
  0x15) + 1 digits by repeated *10 extraction, then round on the last
  digit ('5' carry propagation).

Translation notes:
- Frame layout at [EBP-0x10..-0x5] is the 12-byte working copy of the
  input value, modelled as one bytearray `ld`:
      +0..+1  zero (AND word [EBP-0x10],0)
      +2..+5  mant_lo (dword)     +6..+9  mant_hi (dword)
      +10..+11  exponent word (MOV word [EBP-0x6],DX)
  shift_u96_left1 / shift_u96_right1 / add_u96_carry / FUN_00478869 /
  FUN_00478649 receive dword-list views of it (dwords at +0/+4/+8); the
  emitted digit is the high byte at +11 (asm reads byte [EBP-0x5]) after
  each *10.
- scale_const..+11 is a 12-byte constant (10 x 0xcc, 0xfb, 0x3f) at
  [EBP-0x1c], modelled as a bytearray, passed to FUN_00478649.
- The dexp estimate uses 32-bit wrapping IMUL/LEA
  (LEA ESI,[ECX + EAX + 0xecbced0c]; 0xecbced0c == -0x134312f4 mod 2^32),
  SAR ESI,0x10, and dexp is used via MOVSX (signed 16-bit).
- The rounding carry loop scans from cursor-2 downward (asm DEC EAX x2
  at 0x477cf6-0x477cf8, authoritative over the pseudocode's psVar6); on
  all-'9' it bumps the exponent word and restarts the leading digit at
  base+4.  The length byte is (char)cursor - (char)out_base - 3 computed
  on pointer LOW BYTES (SUB AL,BL / SUB AL,3), modelled with byte-wrap
  arithmetic.
- `out` is modelled as a mutable byte sequence (bytearray); word stores
  land at +0.  crt_strcpy_tramp's destination (native `out`+4) is
  modelled as a zero-copy memoryview slice.
- String literal contents are taken from the deterministic .pseudo
  artifacts (the addresses are image data, not present in .asm).
- POLISH NOTE: function renamed ld12_to_decstr; clean callees wired to
  their polished names; FUN_00478649 / FUN_00478869 stay deferred raw
  imports (not yet polished).


Moved from the flat ``port_sync/FUN_00477ac8.py`` to
``pansym/native/ld12_to_decstr.py`` (deep-refactor step 29k,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_00477ac8.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations

from typing import MutableSequence

from pansym.native.shift_u96_left1 import shift_u96_left1       # native 0x4774d5 (clean)
from pansym.native.shift_u96_right1 import shift_u96_right1    # native 0x477503 (clean)
from pansym.native.crt_add_12 import add_u96_carry          # native 0x477477 (clean)
from pansym.native.crt_strcpy_tramp import crt_strcpy_tramp    # native 0x471790 (clean)


def _u32(x: int) -> int:
    """Wrap to unsigned 32-bit, modelling x86 32-bit register arithmetic."""
    return x & 0xFFFFFFFF


def _i32(x: int) -> int:
    """Wrap to signed 32-bit, modelling x86 32-bit register arithmetic."""
    x &= 0xFFFFFFFF
    return x - 0x100000000 if x & 0x80000000 else x


def _i16(x: int) -> int:
    """Wrap to signed 16-bit, modelling x86 16-bit register arithmetic."""
    x &= 0xFFFF
    return x - 0x10000 if x & 0x8000 else x


def _ld_get16(ld: bytearray, off: int) -> int:
    return ld[off] | (ld[off + 1] << 8)


def _ld_set16(ld: bytearray, off: int, v: int) -> None:
    v &= 0xFFFF
    ld[off] = v & 0xFF
    ld[off + 1] = (v >> 8) & 0xFF


def _ld_get32(ld: bytearray, off: int) -> int:
    return _u32(ld[off] | (ld[off + 1] << 8)
                | (ld[off + 2] << 16) | (ld[off + 3] << 24))


def _ld_set32(ld: bytearray, off: int, v: int) -> None:
    v = _u32(v)
    ld[off] = v & 0xFF
    ld[off + 1] = (v >> 8) & 0xFF
    ld[off + 2] = (v >> 16) & 0xFF
    ld[off + 3] = (v >> 24) & 0xFF


class _LDView:
    """Dword-list view of a 12-byte area (dwords at +0/+4/+8)."""

    __slots__ = ("ld",)

    def __init__(self, ld: bytearray):
        self.ld = ld

    def __getitem__(self, i: int) -> int:
        return _ld_get32(self.ld, i * 4)

    def __setitem__(self, i: int, v: int) -> None:
        _ld_set32(self.ld, i * 4, v)


# String literals at their native addresses (contents per .pseudo.txt).
_STR_INF = b"1#INF\x00"    # @ 0x47d5b8
_STR_IND = b"1#IND\x00"    # @ 0x47d5c0
_STR_QNAN = b"1#QNAN\x00"  # @ 0x47d5b0
_STR_SNAN = b"1#SNAN\x00"  # @ 0x47d5c8


def ld12_to_decstr(mant_lo: int,
                   mant_hi: int,
                   exp_word: int,
                   ndigits: int,
                   flags: int,
                   out: MutableSequence[int]) -> int:
    """Mirror of 0x477ac8..0x477d5b (see docstring).

    mant_lo:  int (u32) — mantissa low dword of the _LDOUBLE12.
    mant_hi:  int (u32) — mantissa high dword.
    exp_word: int (u32) — exponent word (sign in bit 0x8000).
    ndigits:  int (i32) — digit count request.
    flags:    int (u8)  — bit 0x1 adds dexp to the digit count.
    out:      mutable byte sequence (bytearray) — output area (>= 26
              bytes).
    Returns: int — 1 success/zero, 0 for INF/IND/QNAN/SNAN.
    """
    import pansym.native.ld12_multiply as _m1               # native 0x478649 (pending raw)
    import pansym.native.ld12_scale_pow10 as _m2               # native 0x478869 (pending raw)
    FUN_00478649 = getattr(_m1, "FUN_00478649", None)
    FUN_00478869 = getattr(_m2, "FUN_00478869", None)

    out_base = 0               # output base offset (native `out`)
    exp_clean = _u32(exp_word) & 0x7FFF
    retval = 1                 # [EBP-4]  return value

    # 0x477aea-0x477afd: scale_const = 12-byte constant @ [EBP-0x1c]
    scale_const = bytearray([0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC,
                             0xCC, 0xCC, 0xCC, 0xCC, 0xFB, 0x3F])

    # 0x477b03-0x477b2e: sign character
    if (_u32(exp_word) & 0x8000) == 0:
        out[2] = 0x20          # 0x477b2a: ' '
    else:
        out[2] = 0x2D          # 0x477b26: '-'

    # 0x477b30-0x477b52: zero input -> zero result
    if _i16(exp_clean) == 0 and _u32(mant_hi) == 0 and _u32(mant_lo) == 0:
        # LAB_00477b3f
        _ld_set16(out, 0, 0)        # AND word [EBX],0
        out[2] = 0x20
        out[3] = 1
        out[4] = 0x30               # '0'
        # 0x477d52 terminate block: AND byte [EBX+5],0; ret 1
        out[5] = 0
        return 1

    if _i16(exp_clean) == 0x7FFF:
        # 0x477b54-0x477bb4: INF / IND / QNAN / SNAN
        _ld_set16(out, 0, 1)        # MOV word [EBX],1
        if (_u32(mant_hi) == 0x80000000 and _u32(mant_lo) == 0) \
           or (_u32(mant_hi) & 0x40000000) != 0:
            if (_u32(exp_word) & 0x8000) == 0 or _u32(mant_hi) != 0xC0000000:
                if _u32(mant_hi) != 0x80000000 or _u32(mant_lo) != 0:
                    # LAB_00477bbd: QNAN, length 6
                    crt_strcpy_tramp(memoryview(out)[4:], _STR_QNAN)
                    out[3] = 6
                else:
                    # 0x477b7c: INF, length 5
                    crt_strcpy_tramp(memoryview(out)[4:], _STR_INF)
                    out[3] = 5
            else:
                if _u32(mant_lo) != 0:
                    # LAB_00477bbd: QNAN, length 6
                    crt_strcpy_tramp(memoryview(out)[4:], _STR_QNAN)
                    out[3] = 6
                else:
                    # 1#IND, length 5
                    crt_strcpy_tramp(memoryview(out)[4:], _STR_IND)
                    out[3] = 5
        else:
            # 1#SNAN, length 6
            crt_strcpy_tramp(memoryview(out)[4:], _STR_SNAN)
            out[3] = 6
        retval = 0             # AND dword [EBP-4],0
        return retval          # JMP 0x477d2b (epilogue, retval = 0)

    # 0x477bd3-: normal conversion
    # build the 12-byte working copy at [EBP-0x10..-0x5]
    ld = bytearray(12)
    _ld_set16(ld, 0, 0)                 # AND word [EBP-0x10],0
    _ld_set32(ld, 2, mant_lo)           # MOV dword [EBP-0xe],mant_lo
    _ld_set32(ld, 6, mant_hi)           # MOV dword [EBP-0xa],mant_hi
    _ld_set16(ld, 10, exp_clean)        # MOV word [EBP-0x6],DX

    # 0x477bd3-0x477c1a: decimal exponent estimate dexp
    #   EAX = exp; ECX = mant_hi >> 24; ESI = exp >> 8
    #   EAX = exp * 0x4d10; ECX = (ESI + ECX*2) * 0x4d
    #   ESI = (ECX + EAX + 0xecbced0c) SAR 0x10   (signed)
    eax = _u32(exp_clean * 0x4D10)
    ecx = _u32((_u32(exp_clean >> 8) + _u32(_u32(mant_hi) >> 24) * 2) * 0x4D)
    esi = _i32(ecx + eax + 0xECBCED0C) >> 0x10
    dexp = _i16(esi)                    # SAR ESI,0x10; used via MOVSX

    # FUN_00478869(&scale_tmp, -(int)dexp, 1)
    FUN_00478869(_LDView(ld), _i32(-_i32(dexp)), 1)

    # 0x477c24-0x477c34: if exp >= 0x3fff: dexp++, FUN_00478649(&ld,&const)
    if _ld_get16(ld, 10) >= 0x3FFF:     # CMP word [EBP-6],0x3fff; JC skip
        dexp = _i16(dexp + 1)           # INC ESI
        FUN_00478649(_LDView(ld), _LDView(scale_const))
    _ld_set16(out, 0, dexp & 0xFFFF)    # MOV word [EBX],SI

    # 0x477c3e-0x477c59: ndig = digit count
    if (_u32(flags) & 1) == 0:
        ndig = _i32(ndigits)            # 0x477c4e
    else:
        ndig = _i32(ndigits + _i32(dexp))
        if ndig < 1:
            # JMP 0x477b3f: zero result
            _ld_set16(out, 0, 0)
            out[2] = 0x20
            out[3] = 1
            out[4] = 0x30
            out[5] = 0
            return 1
    if ndig > 0x15:
        ndig = 0x15                     # PUSH 0x15; POP EDI

    # 0x477c59-0x477c99: normalize the working copy
    shift_count = _i32(_ld_get16(ld, 10) - 0x3FFE)  # MOVZX ESI,word[EBP-6]; SUB 0x3ffe
    _ld_set16(ld, 10, 0)                # AND word [EBP-0x6],0
    counter = 8                         # MOV dword [EBP+0x1c],8
    while True:
        shift_u96_left1(_LDView(ld))    # ld <<= 1
        counter -= 1
        if counter == 0:
            break
    if shift_count < 0:
        uVar4b = _u32(-shift_count) & 0xFF    # NEG ESI; AND ESI,0xff
        while uVar4b != 0:
            shift_u96_right1(_LDView(ld))     # ld >>= 1
            uVar4b -= 1

    # 0x477c99-0x477cf3: digit emission (acc = acc*10 + digit, per digit)
    ndigits = _i32(ndig + 1)            # LEA ECX,[EDI+1]
    digit_base = out_base + 4           # LEA EAX,[EBX+4]
    if ndigits > 0:
        cursor = digit_base             # MOV [EBP+0x1c],EAX
        remaining = ndigits             # MOV [EBP+0x14],ECX
        while True:
            # save = ld (12 bytes); ld = ((save*4)+save)*2 = save*10
            saved = [_ld_get32(ld, 0), _ld_get32(ld, 4), _ld_get32(ld, 8)]
            shift_u96_left1(_LDView(ld))
            shift_u96_left1(_LDView(ld))
            add_u96_carry(_LDView(ld), saved)
            shift_u96_left1(_LDView(ld))
            digit = ld[11]              # MOV AL,byte [EBP-0x5]
            ld[11] = 0                  # AND byte [EBP-0x5],0
            out[cursor] = (digit + 0x30) & 0xFF   # ADD AL,0x30; MOV [ECX],AL
            cursor += 1                 # INC [EBP+0x1c]
            remaining -= 1              # DEC [EBP+0x14]
            if remaining == 0:
                break
        digit_base = cursor

    # 0x477cf6-0x477d51: rounding / trimming
    eax = digit_base - 2                # MOV EAX,[EBP+0x1c]; DEC; DEC
    cl = out[digit_base - 1]            # MOV CL,byte [EAX-1] (last digit)
    ecx = out_base + 4                  # LEA ECX,[EBX+4] (base)
    if _i32(cl << 24) >> 24 >= 0x35:    # CMP CL,0x35; JL 0x477d33
        # round up: carry propagation from digit_base-2 downwards
        while True:
            if _u32(eax) < _u32(ecx):   # CMP EAX,ECX; JC 0x477d16
                # all '9's: INC EAX; exponent++; out[base] = '1'
                eax += 1
                _ld_set16(out, 0, (_ld_get16(out, 0) + 1) & 0xFFFF)
                out[eax] = (out[eax] + 1) & 0xFF
                break
            if out[eax] != 0x39:        # CMP byte [EAX],0x39; JNZ 0x477d12
                # 0x477d12: CMP EAX,ECX; JNC 0x477d1a
                if _u32(eax) >= _u32(ecx):
                    out[eax] = (out[eax] + 1) & 0xFF   # 0x477d1a
                else:
                    eax += 1
                    _ld_set16(out, 0, (_ld_get16(out, 0) + 1) & 0xFFFF)
                    out[eax] = (out[eax] + 1) & 0xFF
                break
            out[eax] = 0x30             # '0'; DEC EAX; loop
            eax -= 1
        # 0x477d1d: length = (char)cursor - (char)out_base - 3 (low bytes)
        length = ((eax & 0xFF) - (out_base & 0xFF) - 3) & 0xFF
        out[3] = length                 # MOV byte [EBX+3],AL
        length_i8 = _i32(length << 24) >> 24    # MOVSX EAX,AL
        out[4 + length_i8] = 0          # AND byte [EAX+EBX+4],0
        return retval                   # JMP 0x477d2e (epilogue)

    # 0x477d33: last digit < '5' — trim trailing zeros
    while True:
        if _u32(eax) < _u32(ecx):       # CMP EAX,ECX; JC 0x477d43
            # all zeros from base..cursor -> zero result
            _ld_set16(out, 0, 0)        # AND word [EBX],0
            out[2] = 0x20
            out[3] = 1
            out[ecx] = 0x30             # '0'
            out[5] = 0                  # AND byte [EBX+5],0
            return 1                    # PUSH 1; POP EAX; JMP 0x477d2e
        if out[eax] != 0x30:            # CMP byte [EAX],0x30; JNZ 0x477d3f
            break
        eax -= 1
    # 0x477d3f: non-'0' found
    if _u32(eax) >= _u32(ecx):          # CMP EAX,ECX; JNC 0x477d1c
        length = ((eax & 0xFF) - (out_base & 0xFF) - 3) & 0xFF
        out[3] = length
        length_i8 = _i32(length << 24) >> 24    # MOVSX EAX,AL
        out[4 + length_i8] = 0
        return retval
    # fall through: EAX < base with non-'0' -> zero result (0x477d43)
    _ld_set16(out, 0, 0)
    out[2] = 0x20
    out[3] = 1
    out[ecx] = 0x30
    out[5] = 0
    return 1


# Backward-compatible alias: the raw translation used the FUN_ name.
FUN_00477ac8 = ld12_to_decstr
