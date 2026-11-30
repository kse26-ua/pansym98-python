"""ld12_scale_pow10 — polished from FUN_00478869 (Pansym98.exe @ 0x478869).

Native address range: 0x478869 .. 0x4788e5 (exclusive end), 124 addresses,
15 basic blocks (Ghidra 12.2).
Native signature:  undefined FUN_00478869()  [__cdecl: ADD ESP,0xc after
                   internal calls, caller cleans]
Frame:             PUSH EBP; MOV EBP,ESP; SUB ESP,0xc; PUSH EBX(/ESI/EDI) ...
                   POP; LEAVE; RET
Globals touched:   power tables at 0x0048b220 (positive) and 0x0048b380
                   (negative): 12-byte _LDOUBLE12 entries, row stride 0x54,
                   digit stride 0xc.  UNRESOLVED: table contents are image
                   data not present in the decompiled artifacts.
Calls:            ld12_multiply (0x478649)
Callers:          0x4775f7, 0x477ac8

What it does (literal):
  Scales the 12-byte _LDOUBLE12 accumulator *param_1 by 10^param_2 using the
  power tables (the __ld10pow-style scaling loop behind the decimal
  conversion):
      base = 0x48b220 (param_2 >= 0) or 0x48b380 (param_2 < 0, |param_2|)
      if param_3 == 0: *param_1 (word at bytes 0..1) = 0
      while param_2 != 0:
          base_row += 0x54
          digit = param_2 & 7;  param_2 = (int)param_2 >> 3   (SAR)
          if digit != 0:
              entry = table + row*0x54 + digit*0xc  (12 bytes)
              if entry word at bytes 0..1 > 0x7fff (unsigned):
                  copy the 12 bytes to a scratch local and decrement the
                  dword at scratch bytes 2..5 (DEC dword [EBP-0xa])
                  (pseudocode: local_e = CONCAT22(...) + -1)
                  use the scratch copy
              ld12_multiply(param_1, entry)

Translation notes:
- The table addresses: EBX = 0x48b280 - 0x60 = 0x48b220 (param_2 >= 0);
  EBX = 0x48b3e0 - 0x60 = 0x48b380 (param_2 < 0).  Both confirmed in the asm.
- Table contents are UNRESOLVED (image data not in the artifacts); the
  module-level _TAB_0048b220 / _TAB_0048b380 slots are None and _tab_entry
  raises UnresolvedDataError on access.  Supplying flat 12-byte-entry byte
  images at run time makes the loop fully exercisable.
- The scratch copy/decrement (asm 0x4788ce-0x4788d7: three MOVSD copies,
  DEC dword [EBP-0xa]) is modelled on a bytearray copy; the decrement hits
  bytes 2..5 of the copy (dword at +2), matching both artifacts.
- param_1 is a 12-byte dword view (the _LDView convention of 0x477ac8);
  `*param_1 = 0` is a WORD store at bytes 0..1.
- The SAR (arithmetic) shift on param_2 is kept: _i32(param_2) >> 3.  For
  param_2 == 0x80000000 the native loop does not terminate; the model
  reproduces that arithmetic (no special-casing).
- The initial row offset: the asm adds 0x54 to EBX INSIDE the loop before
  indexing, so the first row used is base + 0x54; the model's `row` starts
  at 0 and is pre-incremented, giving the same offsets.


Moved from the flat ``port_sync/FUN_00478869.py`` to
``pansym/native/ld12_scale_pow10.py`` (deep-refactor step 29k,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_00478869.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations

from pansym.native.ld12_multiply import ld12_multiply, _v_get16, _v_set16   # native 0x478649


def _u32(x: int) -> int:
    """Wrap to unsigned 32-bit, modelling x86 32-bit register arithmetic."""
    return x & 0xFFFFFFFF


def _i32(x: int) -> int:
    """Wrap to signed 32-bit, modelling x86 32-bit register arithmetic."""
    x &= 0xFFFFFFFF
    return x - 0x100000000 if x & 0x80000000 else x


class UnresolvedDataError(Exception):
    """Raised when a translation touches image data absent from the artifacts."""


class _V12:
    """Dword view over a flat byte image at a byte offset (12-byte window)."""

    __slots__ = ("img", "off")

    def __init__(self, img, off):
        self.img = img
        self.off = off

    def __getitem__(self, i):
        b = self.img
        o = self.off + i * 4
        return _u32(b[o] | (b[o + 1] << 8) | (b[o + 2] << 16) | (b[o + 3] << 24))

    def __setitem__(self, i, v):
        b = self.img
        o = self.off + i * 4
        v = _u32(v)
        b[o] = v & 0xFF
        b[o + 1] = (v >> 8) & 0xFF
        b[o + 2] = (v >> 16) & 0xFF
        b[o + 3] = (v >> 24) & 0xFF


class _Scratch12:
    """Dword view over a standalone 12-byte scratch bytearray (the MOVSD copy)."""

    __slots__ = ("b",)

    def __init__(self, b):
        self.b = b

    def __getitem__(self, i):
        o = i * 4
        b = self.b
        return _u32(b[o] | (b[o + 1] << 8) | (b[o + 2] << 16) | (b[o + 3] << 24))

    def __setitem__(self, i, v):
        o = i * 4
        b = self.b
        v = _u32(v)
        b[o] = v & 0xFF
        b[o + 1] = (v >> 8) & 0xFF
        b[o + 2] = (v >> 16) & 0xFF
        b[o + 3] = (v >> 24) & 0xFF


# Power tables at their native base addresses.
# UNRESOLVED: image data not present in the decompiled artifacts.  To make
# the loop exercisable, supply a flat bytearray image (all rows/entries
# concatenated); _tab_entry indexes it at row*0x54 + digit*0xc.
_TAB_0048b220 = None   # @ 0x48b220 (param_2 >= 0)
_TAB_0048b380 = None   # @ 0x48b380 (param_2 < 0)


def _tab_entry(neg: bool, row: int, digit: int) -> _V12:
    """12-byte table entry view at base + row*0x54 + digit*0xc.

    row is 1-based in loop terms (the row counter is incremented before
    use); the offset arithmetic is kept verbatim from the asm.
    """
    tab = _TAB_0048b380 if neg else _TAB_0048b220
    if tab is None:
        raise UnresolvedDataError(
            "power table @ 0x48b380/0x48b220 is image data not present in "
            "the decompiled artifacts (UNRESOLVED)")
    off = row * 0x54 + digit * 0xC
    return _V12(tab, off)


def ld12_scale_pow10(param_1, param_2: int, param_3: int) -> None:
    """Mirror of 0x478869..0x4788e5.

    param_1: 12-byte dword view (in/out) — native `undefined2 *param_1`
             (_LDOUBLE12 accumulator).
    param_2: int (u32) — native `uint param_2` (decimal exponent; negated
             when negative).
    param_3: int — native `int param_3` (zero-init flag for *param_1).
    Returns: None (void).
    """
    # 0x478872-0x478877: EBX = 0x48b280 - 0x60 (0x48b220); ECX = 0
    neg = False
    if _u32(param_2) != 0:
        # 0x478879-0x478891: JGE 0x478891 (signed >= 0 skips the negation)
        if _i32(param_2) < 0:
            # 0x47887b-0x478887: EAX = -param_2; [EBP+0xc] = EAX;
            #                    EBX = 0x48b3e0 - 0x60 (0x48b380)
            param_2 = _u32(-_i32(param_2))
            neg = True
        # 0x478891-0x478897: CMP dword [EBP+0x10],ECX; JNZ 0x47889c
        if param_3 == 0:
            # 0x478891-0x478897: MOV EAX,[EBP+8]; MOV word [EAX],CX
            # (*param_1 = 0 — word store at bytes 0..1)
            _v_set16(param_1, 0, 0)
        # 0x47889c-0x4788a3: CMP dword [EBP+0xc],ECX; JZ 0x4788e2 (loop guard)
        row = 0
        while True:
            # do { ... } while (param_2 != 0)
            # 0x4788a8-0x4788b3: ADD EBX,0x54; MOV EAX,[EBP+0xc];
            #                   SAR dword [EBP+0xc],0x3; AND EAX,7
            row += 1
            eax = _u32(param_2)
            param_2 = _u32(_i32(param_2) >> 3)     # SAR
            uVar2 = eax & 7
            # 0x4788b7-0x4788ce: CMP EAX,ECX; JZ 0x4788db (digit == 0)
            if uVar2 != 0:
                puVar4 = _tab_entry(neg, row, uVar2)
                # 0x4788bd-0x4788c2: CMP word [EBX+EAX*4],0x8000; JC 0x4788ce
                # (unsigned below 0x8000 -> use the table entry directly)
                if 0x7FFF < _v_get16(puVar4, 0):
                    # 0x4788c4-0x4788d7: copy 12 bytes to [EBP-0xc] (three
                    # MOVSD); DEC dword [EBP-0xa] — the dword at copy bytes
                    # 2..5 (pseudocode: local_e = CONCAT22(...) + -1)
                    local = bytearray()
                    for i in range(3):
                        local += puVar4[i].to_bytes(4, "little")
                    d2 = _u32(int.from_bytes(local[2:6], "little") - 1)
                    local[2:6] = d2.to_bytes(4, "little")
                    puVar4 = _Scratch12(local)
                # 0x4788ce-0x4788d9: PUSH ESI; PUSH dword [EBP+8];
                #                   CALL 0x478649; ADD ESP,0xc
                ld12_multiply(param_1, puVar4)
            # 0x4788db-0x4788e0: CMP dword [EBP+0xc],ECX; JNZ loop
            if param_2 == 0:
                break
    # 0x4788e2-0x4788e5: POP EBX; LEAVE; RET
    return
