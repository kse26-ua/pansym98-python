"""str_to_ld12 — decimal floating-literal scanner into a 12-byte _LDOUBLE12.
(Pansym98.exe @ 0x4775f7; MS CRT __strgtold12 shape).

Native address range: 0x4775f7 .. 0x477a98 (exclusive end), 1185 addresses,
146 basic blocks (Ghidra 12.2).
Native signature:  undefined4 str_to_ld12(ushort *out, int *endptr,
                      byte *s, undefined4 mult10, int e_bias_noexp,
                      int e_bias_nodot, int allow_exp)   [__cdecl:
                      ADD ESP,0xc after internal calls, caller cleans]
Frame:             PUSH EBP; MOV EBP,ESP; SUB ESP,0x5c; PUSH EBX/ESI/EDI;
                   ... POP EDI/ESI/EBX; LEAVE; RET
Globals touched:   DAT_0048a630 (dword, read — locale ctype mode flag);
                   PTR_DAT_0048a424 (dword pointer, read — ctype table);
                   DAT_0048a634 (byte, read — decimal-point character)
Calls:            FUN_0046e78e (0x46e78e, isctype fallback);
                  decstr_to_fixed96 (0x477530, decimal digits -> 96-bit
                  fixed); FUN_00478869 (0x478869, fixed -> 12-byte long
                  double)
Callers:          0x47674d, 0x47677a

What it does (literal):
  Parses a decimal floating literal from s (after skipping leading
  ' ' / TAB / LF / CR) with a jump-table state machine (states 0..0xb),
  accumulates up to 25 significant digits into a frame buffer, tracks a
  decimal exponent adjustment (dec_exp), an explicit exponent (exp_val,
  clamped to +/-0x1451), sign (sign_word: 0 or 0x8000) and flags for
  digits seen (digits_seen), '.' (dot_seen), exponent digits (exp_seen).
  The 12-byte _LDOUBLE12 result is written to `out`:
      +0..+1  mantissa low word     (from EDX)
      +2..+5  mantissa dword       (from EBX)
      +6..+9  mantissa high dword  (from ESI)
      +0xa..  exponent word | sign (from EAX | sign_word)
  *endptr receives the end offset.  Return code (retcode):
      0 success, 1 underflow, 2 overflow, 4 no digits.
  e_bias_noexp / e_bias_nodot are exponent biases applied when the
  exponent part (exp_seen==0) / the '.' (dot_seen==0) is absent;
  allow_exp enables 'E'/'e' exponent handling.

Translation notes:
- Control flow follows the .asm exactly; the .pseudo agrees except for
  Ghidra's reconstruction of the end-pointer slot in states 6/0xb, where
  the asm is authoritative: state 6 stores LEA ECX,[EDI-2] and state 0xb
  stores LEA ECX,[EDI-1] into the [EBP+0x10] slot, and the fail tails
  reload it (LAB_004778df reads [EBP+0x10] directly; 0x4796d via ECX,
  same value at both call sites).
- Digit classification: `if DAT_0048a630 <= 1` -> word table
  PTR_DAT_0048a424[b*2] & 4 (asm JLE vs constant 1 == pseudocode "< 2"),
  else FUN_0046e78e(b, 4).
- UNRESOLVED: DAT_0048a630, PTR_DAT_0048a424 (256 word entries) and
  DAT_0048a634 (decimal point char) are image-initialised CRT/locale
  state not present in the artifacts.  Modelled: DAT_0048a630 = 0 (table
  path), ctype table zero-filled (classification always yields 0, so no
  digit is accepted in the model), DAT_0048a634 = 0.  Documented model
  behaviour, not a guess at runtime state.
- Frame buffer digits[23]+spill is modelled as a 25-byte bytearray:
  24 bytes at [EBP-0x5c..-0x45] plus one spill byte.  The 25th digit
  store (guard is digit_count < 0x19) writes one byte past local_49 into
  [EBP-0x44] (a dead stack slot; never read back — verified against the
  asm strip loop and the decstr_to_fixed96 call which both stay < 25
  bytes).
- The 14-byte long-double scratch at EBP-0x40 (Ghidra local_44 /
  uStack_42 / uStack_40 / local_3e / local_3a / local_36) is modelled as
  one bytearray `ld` with u16/u32 accessors at native offsets:
      mant_lo16 @ +0 (u16)   mant_mid @ +2 (u32)   mant_hi16 @ +6 (u16)
      decstr_to_fixed96 dwords @ +0/+4/+8 (its exponent word lands at
      +10); post-FUN_00478869 reads: u32 @+0, u32 @+2, u32 @+6, u16 @+12
  decstr_to_fixed96 / FUN_00478869 receive a dword-list view of these
  bytes (same convention as decstr_to_fixed96's out-param).
- Outputs are staged in the native registers EDX/EBX/ESI/EAX and stored
  at the end exactly as the asm does, including OR EAX,sign_word before
  the +0xa word store.
- s is modelled as a bytes-like sequence INCLUDING its C NUL terminator;
  reads past the end return 0 (the terminator).
- POLISH NOTE: function renamed str_to_ld12; decstr_to_fixed96 wired to
  its polished name; FUN_0046e78e / FUN_00478869 stay deferred raw
  imports (not yet polished).


Moved from the flat ``port_sync/FUN_004775f7.py`` to
``pansym/native/str_to_ld12.py`` (deep-refactor step 29k,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_004775f7.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations

from typing import MutableSequence, Sequence

from pansym.native.decstr_to_fixed96 import decstr_to_fixed96  # native 0x477530 (clean)


def _u32(x: int) -> int:
    """Wrap to unsigned 32-bit, modelling x86 32-bit register arithmetic."""
    return x & 0xFFFFFFFF


def _i32(x: int) -> int:
    """Wrap to signed 32-bit, modelling x86 32-bit register arithmetic."""
    x &= 0xFFFFFFFF
    return x - 0x100000000 if x & 0x80000000 else x


class _I32:
    """One signed 32-bit slot; models a native `int *` out-parameter."""
    __slots__ = ("value",)

    def __init__(self, value: int = 0):
        self.value = _i32(value)

    # pointer-deref interop: callees modelled with the [0] cell
    # convention read/write *param through subscript.
    def __getitem__(self, idx):
        return self.value

    def __setitem__(self, idx, v):
        self.value = v
# ---------------------------------------------------------------------------
# Globals at their native addresses.
# UNRESOLVED: image-initialised CRT/locale state, modelled zero-filled
# (see module docstring).  With _CTYPE_MODE modelled as 0 the table path
# is taken and the zero-filled table classifies nothing as a digit.
_CTYPE_MODE = _I32()             # @ 0x48a630, DAT_0048a630 locale mode flag
_CTYPE_TABLE = [0] * 256         # pointed to by PTR_DAT_0048a424 (words)
CTYPE_TABLE_PTR = _CTYPE_TABLE   # @ 0x48a424, dword pointer to table
DECIMAL_POINT = 0                # @ 0x48a634, decimal-point char (byte)


def _classify_digit4(b: int) -> int:
    """ctype(b) & 4 — the `is digit` test used by the scanner sites.

    Mirrors: CMP dword [0x48a630],1; JLE table-path; else FUN_0046e78e(b,4)
    (asm JLE vs 1 == pseudocode's `DAT_0048a630 < 2`).
    """
    if _CTYPE_MODE.value <= 1:
        # table path: word at PTR_DAT_0048a424[b*2], masked with 4
        return _u32(CTYPE_TABLE_PTR[b * 2]) & 4
    # function path
    import pansym.native.locale_ctype_probe as _m0              # native 0x46e78e (pending raw)
    FUN_0046e78e = getattr(_m0, "FUN_0046e78e", None)
    return _u32(FUN_0046e78e(b, 4))


# Views over the long-double scratch area (see docstring for the map).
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
    """Dword-list view of ld bytes +0..+11 (dwords at +0/+4/+8)."""

    __slots__ = ("ld",)

    def __init__(self, ld: bytearray):
        self.ld = ld

    def __getitem__(self, i: int) -> int:
        return _ld_get32(self.ld, i * 4)

    def __setitem__(self, i: int, v: int) -> None:
        _ld_set32(self.ld, i * 4, v)


def str_to_ld12(out: MutableSequence[int],
                endptr: _I32,
                s: Sequence[int],
                mult10: int,
                e_bias_noexp: int,
                e_bias_nodot: int,
                allow_exp: int) -> int:
    """Mirror of 0x4775f7..0x477a98 (see docstring).

    out:          12+ byte mutable sequence (bytearray) — native
                  `ushort *` receiving the _LDOUBLE12 result.
    endptr:       _I32 — native `int *endptr` receiving the end offset.
    s:            bytes-like (with C NUL terminator) — native `byte *s`.
    mult10:       opaque pass-through to FUN_00478869 (native
                  `undefined4`).
    e_bias_noexp: int (i32) — exponent bias when no exponent part
                  (exp_seen==0).
    e_bias_nodot: int (i32) — exponent bias when no '.' (dot_seen==0).
    allow_exp:    int (i32) — nonzero enables 'E'/'e' exponent handling.
    Returns: int — 0 success, 1 underflow, 2 overflow, 4 no digits.
    """
    import pansym.native.ld12_scale_pow10 as _m1               # native 0x478869 (pending raw)
    FUN_00478869 = getattr(_m1, "FUN_00478869", None)

    n = len(s)

    def readb(edi: int) -> int:
        # byte read at cursor; past-end reads yield 0 (C NUL terminator)
        return s[edi] if edi < n else 0

    # --- prologue locals (asm offsets in comments) -----------------------
    buf_cursor = 0               # [EBP-0xc]  digit-buffer write cursor
    digits = bytearray(25)       # local_60[23]@[EBP-0x5c] + local_49 + 1 spill byte
    sign_word = 0                # [EBP-0x28] sign word (0 / 0x8000)
    exp_sign = 1                 # [EBP-0x18] exponent sign (+1 / -1)
    digit_count = 0              # [EBP-4]    digit count
    digits_seen = 0              # [EBP-0x10] digits-seen flag
    dot_seen = 0                 # [EBP-0x24] fraction-digit flag
    exp_seen = 0                 # [EBP-0x20] exponent-digit flag
    overflow = 0                 # [EBP-0x2c] overflow flag
    underflow = 0                # [EBP-0x30] underflow flag
    exp_val = 0                  # [EBP-0x1c] explicit exponent
    dec_exp = 0                  # [EBP-8]    decimal exponent adjustment
    retcode = 0                  # [EBP-0x14] return code
    ld = bytearray(14)           # _LDOUBLE12 scratch @ [EBP-0x40]
    saved = 0                    # [EBP+0x10] saved pointer / endptr slot

    # --- 0x47632-0x4764b: skip leading whitespace ------------------------
    edi = 0
    while True:
        cl = readb(edi)
        # CMP CL,0x20 / 0x9 / 0xa / 0xd; JZ advance
        if cl == 0x20 or cl == 0x9 or cl == 0xA or cl == 0xD:
            edi += 1             # 0x47648: INC EDI; JMP 0x47632
            continue
        break

    state = 0
    # === main dispatch loop ============================================
    # 0x4764e: BL = [EDI]; INC EDI; CMP EAX,0xb; JA -> un-consume + store.
    # Handlers below implement the per-state asm; `edi` is the cursor
    # AFTER the char just read (post-inc), `b` that char, `bl` its signed
    # char value (MOVSX where the asm uses it).
    while True:
        b = readb(edi)
        edi += 1
        bl = _i32(b << 24) >> 24     # MOVSX BL

        # --- invalid state (> 0xb): DEC EDI, store ----------------------
        if state > 0x0B:
            edi -= 1                 # 0x478d1
            break

        # ----------------------------------------------------------------
        if state == 0:
            # 0x47666b: '1'..'9' -> state 3, reprocess
            if 0x31 <= bl <= 0x39:
                state = 3
                edi -= 1             # JMP 0x4788f
                continue
            if b == DECIMAL_POINT:
                state = 5            # 0x47677a via PUSH 5; JMP 0x478c7
                continue
            if b == 0x2B:            # '+': 0x476a7
                sign_word = 0
                state = 2
                continue
            if b == 0x2D:            # '-': 0x4769b
                sign_word = 0x8000
                state = 2
                continue
            if b != 0x30:
                edi -= 1             # LAB_0047796a: DEC EDI; store
                break
            state = 1                # 0x4772a: EAX=EDX(1); JMP 0x4764e
            continue

        # ----------------------------------------------------------------
        if state == 1:
            digits_seen = 1          # 0x476bd: MOV [EBP-0x10],EDX
            if 0x31 <= bl <= 0x39:
                state = 3            # 0x4766b
                edi -= 1
                continue
            if b == DECIMAL_POINT:
                state = 4            # 0x477785
                continue
            if b == 0x2B or b == 0x2D:
                edi -= 1             # 0x476ff: DEC EDI (reprocess in 0xb)
                state = 0x0B
                continue
            if b == 0x30:
                state = 1            # 0x4772a
                continue
            # 0x476d8: exponent-letter check (signed chars)
            if bl < 0x44 or (0x45 < bl and (bl < 0x64 or 0x65 < bl)):
                edi -= 1             # 0x4796a
                break
            state = 6                # PUSH 6; JMP 0x478c7 (advance)
            continue

        # ----------------------------------------------------------------
        if state == 2:
            if 0x31 <= bl <= 0x39:
                state = 3
                edi -= 1
                continue
            if b == DECIMAL_POINT:
                state = 5            # 0x4767a (advance)
                continue
            if b == 0x30:
                state = 1            # 0x4772a (advance)
                continue
            edi = saved              # LAB_004778df: EDI = [EBP+0x10]
            break

        # ----------------------------------------------------------------
        if state == 3:
            # 0x47734: integer-part digit run
            digits_seen = 1          # 0x47734: MOV [EBP-0x10],EDX
            while True:
                if _classify_digit4(b) == 0:
                    break            # 0x4777d -> 0x4777ec
                if digit_count < 0x19:
                    digit_count += 1
                    digits[buf_cursor] = (b - 0x30) & 0xFF
                    buf_cursor += 1
                else:
                    dec_exp += 1     # 0x47775: INC [EBP-8]
                b = readb(edi)
                edi += 1
            if b == DECIMAL_POINT:
                state = 4            # 0x47785 (advance)
                continue
            # fall into ec (0x477ec)

        # ----------------------------------------------------------------
        if state == 4:
            # 0x47798: fraction-part digit run
            digits_seen = 1          # MOV [EBP-0x10],EDX
            dot_seen = 1             # MOV [EBP-0x24],EDX
            if digit_count == 0:
                # 0x47798-0x477a2: skip leading zeros (dec_exp -= 1 each)
                while b == 0x30:
                    dec_exp -= 1     # DEC [EBP-8]
                    b = readb(edi)
                    edi += 1
            while True:
                if _classify_digit4(b) == 0:
                    break            # 0x477ec
                if digit_count < 0x19:
                    digit_count += 1
                    dec_exp -= 1     # DEC [EBP-8]
                    digits[buf_cursor] = (b - 0x30) & 0xFF
                    buf_cursor += 1
                b = readb(edi)
                edi += 1
            # fall into ec (0x477ec)

        # ----------------------------------------------------------------
        # LAB_004777ec: sign after mantissa, or exponent letter (0x476d8)
        if state == 3 or state == 4:
            if b == 0x2B or b == 0x2D:
                edi -= 1             # 0x476ff: DEC EDI
                state = 0x0B
                continue
            # 0x476d8
            if bl < 0x44 or (0x45 < bl and (bl < 0x64 or 0x65 < bl)):
                edi -= 1             # 0x4796a
                break
            state = 6                # PUSH 6; JMP 0x478c7 (advance)
            continue

        # ----------------------------------------------------------------
        if state == 5:
            # 0x477fe: char right after the decimal point
            dot_seen = 1             # MOV [EBP-0x24],EDX (both paths)
            if _classify_digit4(b) != 0:
                state = 4            # digit -> state 4, reprocess
                edi -= 1             # 0x47890
                continue
            edi = saved              # LAB_004778df: EDI = [EBP+0x10]
            break

        # ----------------------------------------------------------------
        if state == 6:
            # 0x4783c: 'E'/'e' consumed; save endptr candidate
            saved = edi - 2          # LEA ECX,[EDI-2]; MOV [EBP+0x10],ECX
            if 0x31 <= bl <= 0x39:
                state = 9            # 0x4788d: digit, reprocess
                edi -= 1
                continue
            if b == 0x2B:            # 0x478c5
                state = 7
                continue
            if b == 0x2D:            # 0x478b9
                exp_sign = -1        # OR [EBP-0x18],0xffffffff
                state = 7
                continue
            if b != 0x30:
                edi = saved          # 0x4796d: EDI = ECX (== saved)
                break
            state = 8                # 0x4785e (advance)
            continue

        # ----------------------------------------------------------------
        if state == 7:
            # 0x47849: first char of exponent digits
            if bl < 0x31 or bl > 0x39:
                if b == 0x30:
                    state = 8        # 0x4785e (advance)
                    continue
                edi = saved          # LAB_004778df
                break
            state = 9                # 0x4788d: digit, reprocess
            edi -= 1
            continue

        # ----------------------------------------------------------------
        if state == 8:
            # 0x47865: skip leading zeros of exponent
            while b == 0x30:
                b = readb(edi)
                edi += 1
            exp_seen = 1             # MOV [EBP-0x20],EDX
            if bl < 0x31 or bl > 0x39:
                edi -= 1             # 0x4796a
                break
            state = 9                # 0x4788d: reprocess
            edi -= 1
            continue

        # ----------------------------------------------------------------
        if state == 9:
            # 0x4788d: exponent digit run -> 0x478f0 accumulation
            exp_seen = 1             # MOV [EBP-0x20],EDX
            iVar3 = 0                # state was zeroed on the way in
            while True:
                if _classify_digit4(b) == 0:
                    break            # 0x47937
                bl = _i32(b << 24) >> 24     # MOVSX BL (current char)
                iVar3 = _i32(bl + iVar3 * 10 - 0x30)
                if iVar3 > 0x1450:
                    iVar3 = 0x1451   # 0x47932
                    break
                b = readb(edi)
                edi += 1
            exp_val = iVar3          # MOV [EBP-0x1c],ESI
            # 0x4793a: skip any remaining digits
            while _classify_digit4(b) != 0:
                b = readb(edi)
                edi += 1
            edi -= 1                 # 0x4796a: DEC EDI
            break

        # ----------------------------------------------------------------
        if state == 0x0B:
            # 0x478b2: sign expected (after E or mantissa)
            if allow_exp == 0:
                edi -= 1             # 0x478cd: PUSH 0xa; DEC EDI; store
                break
            saved = edi - 1          # LEA ECX,[EDI-1]; MOV [EBP+0x10],ECX
            if b == 0x2B:            # 0x478c5
                state = 7
                continue
            if b != 0x2D:
                edi = saved          # 0x4796d
                break
            exp_sign = -1            # 0x478b9
            state = 7
            continue

        # state == 0x0A: default/caseD_a — store without un-consume
        break

    # === LAB_0047796f: store end pointer =================================
    endptr.value = _i32(edi)

    if digits_seen == 0:
        # 0x47a57: no digits — zero result, return code 4
        mant_lo = mant_mid = mant_hi = exp_out = 0
        retcode = 4
    else:
        # 0x47968-0x4798f: digit-count/rounding prep
        if digit_count <= 0x18:
            eax = buf_cursor         # 0x4799b: MOV EAX,[EBP-0xc]
        else:
            # rounding: digits[23] signed-char compare vs 5
            if _i32(digits[23] << 24) >> 24 >= 5:
                digits[23] = (digits[23] + 1) & 0xFF   # INC byte [EBP-0x45]
            digit_count = 0x18
            dec_exp += 1             # INC [EBP-8]
            eax = buf_cursor - 1     # DEC EAX
        if digit_count == 0:
            # 0x47a4d: zero value (retcode stays 0)
            mant_lo = mant_mid = mant_hi = exp_out = 0
        else:
            # 0x479a8: strip trailing zero digits
            while True:
                eax -= 1             # DEC EAX
                if digits[eax] != 0:
                    break            # 0x479b6
                digit_count -= 1     # DEC [EBP-4]
                dec_exp += 1         # INC [EBP-8]
            # 0x479b6: decstr_to_fixed96(local_60, digit_count, &ld)
            decstr_to_fixed96(digits, digit_count, _LDView(ld))
            iVar3 = exp_val
            if exp_sign < 0:
                iVar3 = -exp_val     # NEG EAX
            iVar3 = _i32(iVar3 + dec_exp)
            if exp_seen == 0:
                iVar3 = _i32(iVar3 + e_bias_noexp)
            if dot_seen == 0:
                iVar3 = _i32(iVar3 - e_bias_nodot)
            # exponent range checks
            if iVar3 < 0x1451:
                if -0x1451 < iVar3:
                    # in range: 0x47a2f FUN_00478869(&ld, iVar3, mult10)
                    FUN_00478869(_LDView(ld), iVar3, mult10)
                    mant_lo = _ld_get32(ld, 0)    # MOV EDX,[EBP-0x40]
                    mant_mid = _ld_get32(ld, 2)   # MOV EBX,[EBP-0x3e]
                    mant_hi = _ld_get32(ld, 6)    # MOV ESI,[EBP-0x3a]
                    exp_out = _ld_get16(ld, 12)   # MOV EAX,[EBP-0x36]
                else:
                    underflow = 1
            else:
                overflow = 1         # overflow
            if overflow != 0 or underflow != 0:
                # 0x479f6: dummy loads from the saved-pointer slot
                mant_mid = mant_hi = exp_out = mant_lo = _u32(saved)
                if overflow != 0:
                    # overflow: 0x47a13
                    mant_mid = 0
                    exp_out = 0x7FFF
                    mant_hi = 0x80000000
                    mant_lo = 0
                    retcode = 2
                else:
                    # underflow: 0x47a02/0x47a68 zero result, retcode 1
                    mant_lo = mant_mid = mant_hi = exp_out = 0
                    retcode = 1

    # === 0x47a7d: write the 12-byte result ===============================
    exp_out = _u32(exp_out) | _u32(sign_word)   # OR EAX,[EBP-0x28] (sign)
    out[6] = mant_hi & 0xFF                      # MOV [ECX+6],ESI
    out[7] = (mant_hi >> 8) & 0xFF
    out[8] = (mant_hi >> 16) & 0xFF
    out[9] = (mant_hi >> 24) & 0xFF
    out[2] = mant_mid & 0xFF                     # MOV [ECX+2],EBX
    out[3] = (mant_mid >> 8) & 0xFF
    out[4] = (mant_mid >> 16) & 0xFF
    out[5] = (mant_mid >> 24) & 0xFF
    out[10] = exp_out & 0xFF                     # MOV word [ECX+0xa],AX
    out[11] = (exp_out >> 8) & 0xFF
    out[0] = mant_lo & 0xFF                      # MOV word [ECX],DX
    out[1] = (mant_lo >> 8) & 0xFF
    return retcode


# Backward-compatible alias: the raw translation used the FUN_ name.
FUN_004775f7 = str_to_ld12
