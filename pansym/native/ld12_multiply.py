"""ld12_multiply — polished from FUN_00478649 (Pansym98.exe @ 0x478649).

Native address range: 0x478649 .. 0x478869 (exclusive end), 544 addresses,
51 basic blocks (Ghidra 12.2).
Native signature:  undefined FUN_00478649()  [__cdecl: ADD ESP,0xc after
                   FUN_00477456 calls, caller cleans]
Frame:             PUSH EBP; MOV EBP,ESP; SUB ESP,0x24; PUSH EBX/ESI/EDI; ...
                   POP; LEAVE; RET
Globals touched:   -
Calls:            FUN_00477456 (0x477456); FUN_004774d5 (0x4774d5);
                  FUN_00477503 (0x477503)
Callers:          0x477ac8, 0x478869

What it does (literal):
  96-bit significand multiply of two 12-byte _LDOUBLE12 values:
      param_1 = param_1 * param_2   (result stored through param_1)
  Layout (per FUN_00477ac8): bytes 0..9 = 80-bit significand, bytes 10..11 =
  exponent word (bit 0x8000 = sign).  Exponent words are biased; the product
  exponent is uVar6 + uVar8 - 0x3fff + 2 == + 0xc002 after the leading
  guard-word adjustments.  The 5x5 word triangle of the significands is
  accumulated into a 12-byte scratch (add_u32_carry, carry bumps the next
  word), then normalized left (shift_u96_left1) while bit 7 of the top byte
  is clear, or right (shift_u96_right1, sticky in local_18) for a negative
  adjusted exponent; a round-to-nearest-up check (scratch word0 > 0x8000, or
  == 0x8000 with the next bit set) increments the 80-bit significand with
  carry into the exponent; overflow / INF-input paths store the INF pattern
  0x7fff8000 | sign<<31; the underflow and zero-operand paths store a full
  zero.

Translation notes:
- param_1 / param_2 are 12-byte views accessed as u32 dwords (the `_LDView`
  convention of FUN_00477ac8); byte-granular native stores are modelled as
  read-modify-write on the underlying dwords via _v_get16/_v_set16/
  _v_get32/_v_set32 (offsets in bytes).
- The 12-byte scratch at [EBP-0x24..-0x19] is modelled as a bytearray `acc`
  with word/dword helpers; its dword view `accv` feeds shift_u96_left1 /
  shift_u96_right1 (the 3-dword shift helpers).
- During normalization the running exponent lives in param_1's low word on
  the native stack (Ghidra: `param_1._0_2_`); the model keeps it in the
  local `w` (signed 16-bit), documented at the point of use.  The final
  store rewrites the mantissa words first, then the exponent word.
- The multiply nest follows the asm exactly (cursor in bytes from acc+4,
  five outer rows with inner counts 5,4,3,2,1; add_u32_carry's out-slot is
  the dword at cursor-4 and its carry increments the word at cursor).
- The rounding condition is the asm's: `CMP word [EBP-0x24],0x8000; JA` OR
  `(dword at acc+0) & 0x1ffff == 0x18000` (round-half-up with the sticky
  bit in word 1 bit 0).
- Pseudocode note: `(short)(ushort)param_1` is the signed view of the low
  word kept in `w`; all compares (JLE/JG/JGE) are signed 16-bit.
- POLISH NOTE: function renamed ld12_multiply (MSVCRT _LDOUBLE12 significand
  multiply); callees wired to their clean names add_u32_carry (0x477456),
  shift_u96_left1 (0x4774d5), shift_u96_right1 (0x477503).  No behavioural
  change.


Moved from the flat ``port_sync/FUN_00478649.py`` to
``pansym/native/ld12_multiply.py`` (deep-refactor step 29k,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_00478649.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations

from pansym.native.add_u32_carry import add_u32_carry, _U32   # native 0x477456 (clean)
from pansym.native.shift_u96_left1 import shift_u96_left1       # native 0x4774d5 (clean)
from pansym.native.shift_u96_right1 import shift_u96_right1      # native 0x477503 (clean)


def _u32(x: int) -> int:
    """Wrap to unsigned 32-bit, modelling x86 32-bit register arithmetic."""
    return x & 0xFFFFFFFF


def _u16(x: int) -> int:
    """Wrap to unsigned 16-bit, modelling x86 16-bit register/memory ops."""
    return x & 0xFFFF


def _i16(x: int) -> int:
    """Wrap to signed 16-bit, modelling x86 16-bit register arithmetic."""
    x &= 0xFFFF
    return x - 0x10000 if x & 0x8000 else x


# ---------------------------------------------------------------------------
# Byte-granular accessors on 12-byte dword views (offsets in BYTES).
# The views support __getitem__/__setitem__ of u32 dwords (the _LDView
# convention); native word/dword stores map to read-modify-write.
# ---------------------------------------------------------------------------

def _v_get16(v, off: int) -> int:
    """Native word load at byte offset off (even, 0..10)."""
    d = v[off >> 2]
    return (d >> ((off & 2) * 8)) & 0xFFFF


def _v_set16(v, off: int, x: int) -> None:
    """Native word store at byte offset off (even, 0..10)."""
    i = off >> 2
    sh = (off & 2) * 8
    v[i] = _u32((v[i] & ~(0xFFFF << sh)) | ((x & 0xFFFF) << sh))


def _v_get32(v, off: int) -> int:
    """Native dword load at byte offset off (even, 0..8; may span dwords)."""
    i = off >> 2
    sh = (off & 3) * 8
    lo = v[i]
    if sh == 0:
        return _u32(lo)
    return _u32((lo >> sh) | (v[i + 1] << (32 - sh)))


def _v_set32(v, off: int, x: int) -> None:
    """Native dword store at byte offset off (even, 0..8; may span dwords)."""
    i = off >> 2
    sh = (off & 3) * 8
    x = _u32(x)
    if sh == 0:
        v[i] = x
    else:
        v[i] = _u32((v[i] & ((1 << sh) - 1)) | (x << sh))
        v[i + 1] = _u32((v[i + 1] & (0xFFFFFFFF << (32 - sh))) | (x >> sh))


# ---------------------------------------------------------------------------
# Accessors on the 12-byte scratch `acc` (bytearray at [EBP-0x24..-0x19]).
# Layout: bytes 0..1  local_28/uStack_27 (word0)     bytes 2..3  uStack_26
#         bytes 4..5  local_24 (word2)               bytes 6..7  uStack_22
#         bytes 8..9  local_20 (word4)               bytes 10    uStack_1e
#         bytes 11    bStack_1d
# ---------------------------------------------------------------------------

def _w_get(b: bytearray, off: int) -> int:
    """Word at byte offset off in the scratch."""
    return b[off] | (b[off + 1] << 8)


def _w_set(b: bytearray, off: int, x: int) -> None:
    x &= 0xFFFF
    b[off] = x & 0xFF
    b[off + 1] = (x >> 8) & 0xFF


def _d_get(b: bytearray, off: int) -> int:
    """Dword at byte offset off in the scratch."""
    return _u32(b[off] | (b[off + 1] << 8) | (b[off + 2] << 16) | (b[off + 3] << 24))


def _d_set(b: bytearray, off: int, x: int) -> None:
    x = _u32(x)
    b[off] = x & 0xFF
    b[off + 1] = (x >> 8) & 0xFF
    b[off + 2] = (x >> 16) & 0xFF
    b[off + 3] = (x >> 24) & 0xFF


class _View3:
    """Dword view over a 12-byte bytearray (3 dwords), for the shift helpers."""

    __slots__ = ("b",)

    def __init__(self, b: bytearray) -> None:
        self.b = b

    def __getitem__(self, i: int) -> int:
        return _d_get(self.b, i * 4)

    def __setitem__(self, i: int, v: int) -> None:
        _d_set(self.b, i * 4, v)


def ld12_multiply(param_1, param_2) -> None:
    """Mirror of 0x478649..0x478869.

    param_1: 12-byte dword view (in/out) — native `int *param_1` (_LDOUBLE12).
    param_2: 12-byte dword view (read-only) — native `int *param_2`.
    Returns: None (void).
    """
    piVar5 = param_2
    piVar4 = param_1

    # 0x478655-0x47866a: local_18 ([EBP-0x14]) = 0; scratch 12 bytes zeroed
    #                    (dwords at [EBP-0x24], [EBP-0x20], [EBP-0x1c])
    # The scratch is allocated with 2 extra bytes: the multiply's 5th-row
    # carry (INC word [cursor] at cursor == acc+12) lands on the native
    # local_1c dword ([EBP-0x18], dead), which the model absorbs as acc
    # bytes 12..13.  The shift helpers and the rounding code only touch
    # bytes 0..11.
    local_18 = 0
    acc = bytearray(14)
    accv = _View3(acc)

    # 0x478655-0x47867a: exponent/sign extraction
    uVar6 = _v_get16(param_1, 10) & 0x7FFF      # AX
    uVar8 = _v_get16(param_2, 10) & 0x7FFF      # CX
    uVar9 = (_v_get16(param_2, 10) ^ _v_get16(param_1, 10)) & 0x8000   # EDI
    uVar3 = _u32(uVar8 + uVar6)                 # DX = exponent sum

    # 0x47867c-0x47868c: JNC/JA overflow guards:
    #   uVar6 >= 0x7fff or uVar8 >= 0x7fff or uVar3 > 0xbffd -> LAB_00478849
    #   uVar3 <= 0x3fbf (i.e. < 0x3fc0)                        -> zero result
    if (uVar6 < 0x7FFF) and (uVar8 < 0x7FFF) and (uVar3 < 0xBFFE):
        if uVar3 < 0x3FC0:
            # LAB_004786ec — 0x4786ec-0x4786f4: zero result (12 bytes)
            _v_set32(param_1, 8, 0)
            _v_set32(param_1, 4, 0)
            _v_set32(param_1, 0, 0)
            return

        # 0x4786b2-0x4786d6: enter-multiply test with comma side effects:
        #   uVar6 != 0                                  -> enter
        #   else uVar3++; dword2(param_1) & 0x7fffffff  -> enter
        #   else uVar6 = 0; dword1 != 0 or dword0 != 0  -> enter
        #   else -> exponent-only zero store (0x478843)
        enter = False
        if uVar6 != 0:
            enter = True
        else:
            uVar3 = _u32(uVar3 + 1)                       # INC dword [EBP+8]
            if (_v_get32(param_1, 8) & 0x7FFFFFFF) != 0:
                enter = True
            else:
                uVar6 = 0                                 # comma clobber
                if _v_get32(param_1, 4) != 0 or _v_get32(param_1, 0) != 0:
                    enter = True

        if enter:
            # 0x4786d4-0x4786f7: param_2 all-zero test (same shape):
            #   uVar8 != 0                                  -> multiply
            #   else uVar3++; dword2(param_2) & 0x7fffffff  -> multiply
            #   else dword1 == 0 and dword0 == 0            -> LAB_004786ec zero
            zero2 = False
            if uVar8 == 0:
                uVar3 = _u32(uVar3 + 1)                   # INC dword [EBP+8]
                if (_v_get32(param_2, 8) & 0x7FFFFFFF) == 0 \
                        and _v_get32(param_2, 4) == 0 \
                        and _v_get32(param_2, 0) == 0:
                    zero2 = True
            if zero2:
                _v_set32(param_1, 8, 0)
                _v_set32(param_1, 4, 0)
                _v_set32(param_1, 0, 0)
                return

            # 0x4786f9-0x478762: 5x5 word triangle multiply.
            #   local_14 (EBP-0x10) = row 0
            #   local_8  (EBP-4)    = &acc[4] (word cursor, advanced by 2)
            #   outer count         = 5,4,3,2,1
            #   inner: local_c walks param_1 words from row*2 bytes upward,
            #          local_10 walks param_2 words from byte 8 downward;
            #          add_u32_carry(dword at cursor-4, w1*w2, &dword cursor-4);
            #          carry -> word at cursor += 1
            local_14 = 0
            cursor = 4                 # &local_24 == acc byte 4
            outer = 5
            while True:                # do { ... } while (0 < outer)
                if outer > 0:          # native guard (always true on entry)
                    local_c = local_14 * 2        # byte offset into param_1
                    local_10 = 8                  # byte offset into param_2 (piVar5 + 2 dwords)
                    inner = outer
                    while True:
                        cell = _U32(_d_get(acc, cursor - 4))
                        iVar7 = add_u32_carry(
                            _d_get(acc, cursor - 4),
                            _u32(_v_get16(param_1, local_c)
                                 * _v_get16(param_2, local_10)),
                            cell)
                        _d_set(acc, cursor - 4, cell.value)
                        if iVar7 != 0:
                            _w_set(acc, cursor, _w_get(acc, cursor) + 1)
                        local_c += 2
                        local_10 -= 2
                        inner -= 1
                        if inner == 0:
                            break
                cursor += 2
                local_14 += 1
                outer -= 1
                if outer <= 0:
                    break

            # 0x478765-0x478771: running exponent into param_1's low word
            #   (modelled by `w`; native: param_1._0_2_ = uVar3 + 0xc002)
            w = _i16(_u32(uVar3 + 0xC002))

            # 0x478771-0x4787a0: left-normalize while top bit (byte 11 bit 7)
            #   is clear; JLE 0x4787a0 when w <= 0
            if w > 0:
                while True:
                    # 0x478777-0x47877d: TEST byte [EBP-0x19],0x80; JNZ 0x478799
                    if (acc[11] & 0x80) != 0:
                        break
                    # 0x47877f-0x478798: PUSH &acc; CALL 0x4774d5 (acc <<= 1);
                    #                   ADD dword [EBP+8],0xffff (w--)
                    shift_u96_left1(accv)
                    w = _i16(w - 1)
                    if w <= 0:         # CMP word [EBP+8],0; JG loop
                        break
            # 0x478799: CMP word [EBP+8],0; JG 0x4787d9 (skip when w > 0)
            if w <= 0:
                # LAB_004787a0 — 0x4787a0-0x4787d9
                w = _i16(w - 1)                # ADD dword [EBP+8],0xffff
                if w < 0:                      # CMP word [EBP+8],0; JGE 0x4787d9
                    iVar7 = -w                 # MOVSX EAX,word; NEG EAX
                    w = _i16(w + iVar7)        # ADD dword [EBP+8],EAX  (w = 0)
                    while iVar7 != 0:
                        # 0x4787b9-0x4787d4: sticky right shifts
                        if (acc[0] & 1) != 0:
                            local_18 += 1      # INC dword [EBP-0x14]
                        shift_u96_right1(accv)     # PUSH &acc; CALL 0x477503
                        iVar7 -= 1             # DEC EBX; JNZ loop
                    if local_18 != 0:
                        acc[0] |= 1            # OR byte [EBP-0x24],1

            # 0x4787d9-0x478825: round-to-nearest-up.
            #   sVar1 = word at acc+10; iVar2 = dword at acc+6;
            #   iVar7 = dword at acc+2;  w0    = word at acc+0
            sVar1 = _w_get(acc, 10)
            iVar2 = _d_get(acc, 6)
            iVar7 = _d_get(acc, 2)
            w0 = _w_get(acc, 0)
            #   condition: w0 > 0x8000 (unsigned)  OR
            #              (dword at acc+0) & 0x1ffff == 0x18000
            if (0x8000 < w0) or ((_d_get(acc, 0) & 0x1FFFF) == 0x18000):
                if iVar7 == 0xFFFFFFFF:
                    iVar7 = 0
                    if iVar2 == 0xFFFFFFFF:
                        if sVar1 == 0xFFFF:
                            # carry out of the 80-bit significand:
                            # exponent++, significand = 0x8000...
                            w = _i16(w + 1)          # INC dword [EBP+8]
                            sVar1 = 0x8000           # MOV word [EBP-0x1a],0x8000
                            iVar2 = 0
                            iVar7 = 0
                        else:
                            sVar1 = _u16(sVar1 + 1)  # INC word [EBP-0x1a]
                            iVar2 = 0
                            iVar7 = 0
                    else:
                        sVar1 = _w_get(acc, 10)      # unchanged (pseudocode)
                        iVar2 = _u32(iVar2 + 1)      # INC dword [EBP-0x1e]
                else:
                    iVar7 = _u32(iVar7 + 1)          # INC dword [EBP-0x22]
                    sVar1 = _w_get(acc, 10)          # unchanged
                    iVar2 = _d_get(acc, 6)           # unchanged
            # 0x4787f0+ store-back of the (possibly incremented) fields:
            #   local_24 = (short)((uint)iVar7 >> 0x10); uStack_26 = iVar7
            #   local_20 = iVar2 >> 0x10;               uStack_22 = iVar2
            #   bStack_1d = (byte)(sVar1 >> 8);          uStack_1e = sVar1
            _w_set(acc, 4, (iVar7 >> 16) & 0xFFFF)     # local_24  (acc bytes 4..5)
            _w_set(acc, 2, iVar7 & 0xFFFF)             # uStack_26 (acc bytes 2..3)
            _w_set(acc, 8, (iVar2 >> 16) & 0xFFFF)     # local_20  (acc bytes 8..9)
            _w_set(acc, 6, iVar2 & 0xFFFF)             # uStack_22 (acc bytes 6..7)
            acc[11] = (sVar1 >> 8) & 0xFF              # bStack_1d
            acc[10] = sVar1 & 0xFF                     # uStack_1e

            # 0x478825-0x47882c: CMP AX,0x7fff; JNC 0x478849 (w >= 0x7fff -> INF)
            if _u16(w) > 0x7FFE:
                # LAB_00478849 — INF store
                _v_set32(param_1, 4, 0)              # AND dword [ESI+4],0
                _v_set32(param_1, 0, 0)              # AND dword [ESI],0
                _v_set32(param_1, 8,
                         _u32((-(uVar9 != 0) & 0x80000000) + 0x7FFF8000))
                return
            # 0x47882e-0x478843: store the product
            uVar6 = _u16(_u16(w) | uVar9)            # exponent | sign
            _v_set16(param_1, 0, _w_get(acc, 2))          # *(word*)piVar4 = uStack_26
            _v_set32(param_1, 2, ((_w_get(acc, 6) << 16) | _w_get(acc, 4)))
            #   ^ CONCAT22(uStack_22, local_24)
            _v_set32(param_1, 6, ((acc[11] << 24) | (acc[10] << 16) | _w_get(acc, 8)))
            #   ^ CONCAT13(bStack_1d, CONCAT12(uStack_1e, local_20))
            _v_set16(param_1, 10, uVar6)
            return

        # 0x478843: exponent-only store (param_1 mantissa was all zero;
        #           uVar6 was clobbered to 0 by the comma expression)
        _v_set16(param_1, 10, uVar6)
        return

    # LAB_00478849 — INF/zero-input result:
    #   piVar4[1] = 0; *piVar4 = 0;
    #   piVar4[2] = (-(uint)(uVar9 != 0) & 0x80000000) + 0x7fff8000
    _v_set32(param_1, 4, 0)
    _v_set32(param_1, 0, 0)
    _v_set32(param_1, 8, _u32((-(uVar9 != 0) & 0x80000000) + 0x7FFF8000))
    return


# Backward-compatible alias: the raw translation used the Ghidra name.
FUN_00478649 = ld12_multiply
