"""convert_values — FORRTL typed-value conversion support
(deep-refactor step 17b merge, docs/refactor/ARCHITECTURE.md section
2.10).

The unaligned load/store trio (load_word_unaligned FUN_0045bc30,
store_word_unaligned FUN_0045bc80, store_dword_unaligned FUN_0045bcf0)
and convert_source_value_check (FUN_0045bd50, conversion-availability
check).  This module merges the collision-free subset of the
convert_source family (AST-verified: no shared top-level names with
differing definitions, no per-module cell mirrors, no intra-set
top-level imports, no import cycles in the collapsed top-level import
graph).  The colliding siblings convert_source_value_inplace
(FUN_0045b910) and convert_source_to_dest (FUN_0045ba60) moved as
individual package modules per the collision rule.  Each original module
docstring is kept verbatim as a bare string literal at the head of its
section; no statement was edited, reordered within a section, or removed
except the duplicated ``from __future__ import annotations`` lines (only
one may head a module).  Every flat source module is now a module-alias
transition shim.
"""

from __future__ import annotations


# =====================================================================
# Section: FUN_0045bc30.py (moved verbatim; original docstring below)
# =====================================================================

"""load_word_unaligned (FUN_0045bc30) — 16-bit word load from a possibly
unaligned native address in Pansym98.exe.

Native address range: 0x45bc30 .. 0x45bc79 (exclusive end), 73 addresses,
3 basic blocks (Ghidra 12.2, body range 0x45bc30-0x45bc79).
Native signature:  uint FUN_0045bc30(uint param_1)   [cdecl, plain RET —
                   Ghidra's ``__fastcall(undefined4, undefined4, uint)``
                   rendering is an artifact: the listing reads exactly one
                   stack argument at [EBP+0x8] and the caller
                   convert_source_to_dest pushes a single dword]
Frame:            PUSH EBP; MOV EBP,ESP; PUSH ESI; ... POP ESI; POP EBP; RET
Caller:           convert_source_to_dest (0x45ba60)
Calls:            none (leaf)

Globals touched:  none (one raw-memory read through the argument).

Translation notes:
- 0x45bc35-0x45bc3f: EAX = param_1 & 0xfffffffe; ECX = param_1 & 1.
  Even input: EAX's upper half is (param_1 & ~1) >> 16, preserved by the
  16-bit MOV AX load at 0x45bc66; result = CONCAT22(EAX_hi, word) =
  the full aligned dword (Ghidra's CONCAT22(uVar2,*puVar1) rendering).
- Odd input: DX = word [EAX+2]; DX <<= (2-1)*8 = 8 (16-bit SHL — the
  shifted word stays in bits 0..15, upper EDX is untouched by 16-bit ops);
  AX = word [EAX]; AX >>= 1*8; EAX |= EDX. EDX's upper half at OR time is
  the function's entry EDX, which the caller (convert_source_to_dest)
  leaves holding the same address value — that is the ``param_2`` Ghidra's
  pseudocode shows in CONCAT22((short)(param_2 >> 0x10), ...). Net result:
  (param_1 & 0xFFFF0000) | ((word[base+2] << 8) & 0xFFFF) | (word[base]
  >> 8). UNRESOLVED (rendering): this EDX-inheritance is caller-state
  dependent in general; the translation follows the listing plus the
  observed caller.
- UNRESOLVED: raw memory access through an explicit mapping `mem`.
"""


def _r16(mem, addr: int) -> int:
    """Word load (little-endian)."""
    return (mem[addr] | (mem[addr + 1] << 8)) & 0xFFFF


def load_word_unaligned(param_1: int, mem) -> int:
    """Mirror of 0x45bc30..0x45bc78.

    param_1: unsigned dword (native ``uint``; a raw memory address whose
             low bit selects the aligned/unaligned path).
    mem: raw memory mapping (address -> byte).
    """
    # 0x45bc35-0x45bc3f: AND AL,0xfe; AND ECX,0x1.
    base = param_1 & 0xFFFFFFFE
    odd = param_1 & 1
    eax_hi = (base >> 16) & 0xFFFF       # EAX upper half kept by 16-bit ops
    if odd == 0:
        # 0x45bc65-0x45bc72: AX = word [base]; SHR by 0; OR 0.
        return (eax_hi << 16) | _r16(mem, base)
    # 0x45bc47-0x45bc62: DX = word [base+2]; DX <<= (2-odd)*8 (16-bit SHL);
    # AX = word [base]; AX >>= odd*8; EAX |= EDX. EDX's upper half is the
    # entry EDX = caller's copy of this same address (see notes above).
    dx = _r16(mem, base + 2)
    dx_shifted = (dx << ((2 - odd) * 8 & 0x1F)) & 0xFFFF
    ax = _r16(mem, base) >> ((odd << 3) & 0x1F)
    edx = ((param_1 >> 16) << 16) | dx_shifted
    return ((eax_hi << 16) | ax) | edx


# Backward-compat alias: callers import the raw name.
FUN_0045bc30 = load_word_unaligned


# =====================================================================
# Section: FUN_0045bc80.py (moved verbatim; original docstring below)
# =====================================================================

"""store_word_unaligned (FUN_0045bc80) — 16-bit word store to a possibly
unaligned native address in Pansym98.exe.

Native address range: 0x45bc80 .. 0x45bce3 (exclusive end), 99 addresses,
3 basic blocks (Ghidra 12.2, body range 0x45bc80-0x45bce3).
Native signature:  undefined4 FUN_0045bc80(uint param_1,int param_2)
                   [cdecl, plain RET — caller cleans]
Frame:            PUSH EBP; MOV EBP,ESP; PUSH ESI; PUSH EDI; PUSH EBX (odd
                  path only); ... POP EBP; RET
Caller:           convert_source_to_dest (0x45ba60)
Calls:            none (leaf)

Translation notes:
- param_1 is a raw memory address whose low bit says whether the store is
  aligned; access is through the caller-provided mapping `mem`
  (address -> byte), same convention as load_word_unaligned.py.
- Even param_1 (0x45bcc2 path): the word at (param_1 & ~1) receives the low
  word of param_2; the native 16-bit store writes only bits 0..15.  Return
  value is param_2 verbatim (EAX = ESI after the OR).
- Odd param_1: a misaligned 16-bit store is assembled from two 16-bit
  pieces — bits 8..15 of param_2 (SHR by 0x10 - shift*8) go into the high
  byte of word[base+2] (whose low byte is kept via the 0xffffff00-built
  mask), and bits 0..7 of param_2 (param_2 << shift*8) go into the low
  byte of word[base] (whose high byte is kept).  Net effect: the low WORD
  of param_2 lands at bytes base+1..base+2, matching load_word_unaligned
  which reads a word from a possibly-unaligned address.  The shift count is
  param_1&1 times 8 (the binary only ever passes 0 or 1; the general form
  is kept below).
- Return value: native EAX after `MOV AX,SI` — bits 0..15 = low word of
  param_2, bits 16..31 = bits 8..23 of (param_2 << shift).
"""


def _r16(mem, addr: int) -> int:
    """Word load (little-endian)."""
    return (mem[addr] | (mem[addr + 1] << 8)) & 0xFFFF


def _w16(mem, addr: int, val: int) -> None:
    """Word store (little-endian) — mirrors ``MOV word ptr [..],r16``."""
    mem[addr] = val & 0xFF
    mem[addr + 1] = (val >> 8) & 0xFF


def store_word_unaligned(param_1: int, param_2: int, mem) -> int:
    """Mirror of 0x45bc80..0x45bce2.

    param_1: raw memory address (native ``uint``; low bit selects the
             aligned/unaligned store path).
    param_2: dword value to store (native ``int param_2``).
    mem: raw memory mapping (address -> byte).
    Returns: native EAX (see notes above).
    """
    # 0x45bc8e-0x45bc98: EDX = param_1 & 0xfffffffe; EAX = param_1 & 1;
    #                    JZ 0x45bcc2 (even path)
    base = param_1 & 0xFFFFFFFE
    shift_bit = param_1 & 1
    param_2 &= 0xFFFFFFFF

    if shift_bit != 0:
        # ---- odd path (0x45bc9a-0x45bcc0) ----
        # 0x45bc9a-0x45bca2: CX = 0x10 - (shift_bit*8)  [shift count for SHR]
        shr_count = (0x10 - (shift_bit * 8)) & 0xFFFF
        # 0x45bca4-0x45bca6: DI = (ushort)param_2 >> shr_count (16-bit SHR)
        di = (param_2 & 0xFFFF) >> (shr_count & 0x1F)
        # 0x45bcac-0x45bcb0: EBX = 0xffffffff << (shift_bit*8); BX &=
        #                    word[base+2]  (keeps the untouched high byte)
        ebx = (0xFFFFFFFF << ((shift_bit * 8) & 0x1F)) & 0xFFFFFFFF
        ebx = (ebx & 0xFFFF0000) | (ebx & 0xFF00 & _r16(mem, base + 2))
        # 0x45bcb2-0x45bcb3: DI |= EBX (16-bit-relevant bits only)
        di = di | (ebx & 0xFFFF)
        # 0x45bcb7: word[base+2] = DI
        _w16(mem, base + 2, di)
        # 0x45bcb9-0x45bcc0: AX = word[base] & ~(0xffff << shift*8);
        #                    AX |= (param_2 << shift*8)  (16-bit ops)
        ecx = (shift_bit * 8) & 0x1F
        eax = (0xFFFFFFFF << ecx) & 0xFFFFFFFF
        eax = ~eax & 0xFFFFFFFF
        eax = (eax & 0xFFFF0000) | (eax & 0xFFFF & _r16(mem, base))
        edi = (param_2 << ecx) & 0xFFFFFFFF
        eax = eax | edi
        # 0x45bcc0: word[base] = AX
        _w16(mem, base, eax)
        # return: EAX = ((param_2 << shift*8) & 0xFFFF0000) | (param_2 & 0xFFFF)
        return ((param_2 << ecx) & 0xFFFF0000) | (param_2 & 0xFFFF)

    # ---- even path (0x45bcc2-0x45bce1) ----
    # CX = 0: EAX = ~(0xffffffff << 0) = 0; AX &= word[base] -> 0;
    # EAX |= param_2 << 0; word[base] = AX (low word of param_2)
    _w16(mem, base, param_2 & 0xFFFF)
    # 0x45bce0-0x45bce2: MOV AX,SI — return value is param_2 verbatim
    return param_2


# Backward-compat alias: callers import the raw name.
FUN_0045bc80 = store_word_unaligned


# =====================================================================
# Section: FUN_0045bcf0.py (moved verbatim; original docstring below)
# =====================================================================

"""store_dword_unaligned (FUN_0045bcf0) — 32-bit dword store to a possibly
unaligned native address in Pansym98.exe.

Native address range: 0x45bcf0 .. 0x45bd50 (exclusive end), 96 addresses,
3 basic blocks (Ghidra 12.2, body range 0x45bcf0-0x45bd50).
Native signature:  uint FUN_0045bcf0(uint param_1, uint param_2)
                   [cdecl, plain RET — caller cleans]
Frame:            PUSH EBP; MOV EBP,ESP; PUSH ESI; PUSH EDI; PUSH EBX (odd
                  path only); ... POP EBP; RET
Caller:           convert_source_to_dest (0x45ba60)
Calls:            none (leaf)

Translation notes:
- 32-bit (dword) analogue of store_word_unaligned (which does the 16-bit
  store).  param_1 is a raw memory address; its low two bits give the byte
  offset of a possibly-unaligned dword store.  Access is through the
  caller-provided mapping `mem` (address -> byte), same convention as
  store_word_unaligned.py.
- Aligned (param_1 & 3 == 0): the single instruction block at the JZ target
  0x45bd30 stores the whole dword param_2 at (param_1 & ~3).  NOTE: that
  aligned block is NOT present in the deterministic .asm.txt export (the
  listing stops at the odd path's RET); its semantics are fully fixed by the
  authoritative pseudocode, where shift==0 reduces the store expression to
  `*puVar2 = param_2` and the return to `param_2`.
- Unaligned path: the low (4 - (param_1&3)) bytes of param_2 are merged into
  dword[base] and the high (param_1&3) bytes into dword[base+4], exactly like
  store_word_unaligned but at dword width.  Return value is param_2 verbatim
  (EAX = EDI after the final OR).
"""


def _r32(mem, addr: int) -> int:
    """Dword load (little-endian)."""
    return (mem[addr] | (mem[addr + 1] << 8) | (mem[addr + 2] << 16)
            | (mem[addr + 3] << 24)) & 0xFFFFFFFF


def _w32(mem, addr: int, val: int) -> None:
    """Dword store (little-endian) — mirrors ``MOV dword ptr [..],r32``."""
    val &= 0xFFFFFFFF
    mem[addr] = val & 0xFF
    mem[addr + 1] = (val >> 8) & 0xFF
    mem[addr + 2] = (val >> 16) & 0xFF
    mem[addr + 3] = (val >> 24) & 0xFF


def store_dword_unaligned(param_1: int, param_2: int, mem) -> int:
    """Mirror of 0x45bcf0..0x45bd4f.

    param_1: raw memory address (native ``uint``; low two bits select the
             aligned/unaligned store path and the byte offset).
    param_2: dword value to store (native ``uint param_2``).
    mem:     raw memory mapping (address -> byte).
    Returns: native EAX = param_2 verbatim.
    """
    # 0x45bcfd-0x45bd03: EDX = param_1 & 0xfffffffc; EAX = param_1 & 3;
    #                    JZ 0x45bd30 (aligned path)
    base = param_1 & 0xFFFFFFFC
    off = param_1 & 3
    param_2 &= 0xFFFFFFFF

    if off != 0:
        # ---- unaligned path (0x45bd05-0x45bd2e) ----
        # 0x45bd05-0x45bd0c: ESI = off*8  (bit shift); ECX = 0x20 - ESI
        shift = (off * 8) & 0x1F
        shr_count = (0x20 - shift) & 0x1F
        # 0x45bd0e-0x45bd12: EBX = param_2 >> (0x20 - shift)  (high part)
        high = (param_2 >> shr_count) & 0xFFFFFFFF
        # 0x45bd14-0x45bd16: EBX = 0xffffffff << shift  (keep-mask for next dword)
        keep_next = (0xFFFFFFFF << shift) & 0xFFFFFFFF
        # 0x45bd18-0x45bd1d: EBX = keep_mask & dword[base+4]; ECX = high | that
        nxt = _r32(mem, base + 4)
        merged_next = high | (keep_next & nxt)
        # 0x45bd1d: dword[base+4] = merged_next
        _w32(mem, base + 4, merged_next)
        # 0x45bd1f-0x45bd2c: EAX = ~(0xffffffff<<shift) & dword[base];
        #                   EAX |= param_2 << shift
        cur = _r32(mem, base)
        keep_low = (~(0xFFFFFFFF << shift)) & 0xFFFFFFFF
        merged_low = (keep_low & cur) | ((param_2 << shift) & 0xFFFFFFFF)
        # 0x45bd2c: dword[base] = merged_low
        _w32(mem, base, merged_low)
        # 0x45bd2e: MOV EAX,EDI — return param_2
        return param_2

    # ---- aligned path (0x45bd30): shift==0 → dword[base] = param_2 ----
    _w32(mem, base, param_2)
    # return EAX = param_2
    return param_2


# Backward-compat alias: callers import the raw name.
FUN_0045bcf0 = store_dword_unaligned


# =====================================================================
# Section: FUN_0045bd50.py (moved verbatim; original docstring below)
# =====================================================================

"""convert_source_value_check (FUN_0045bd50) — FORRTL conversion-availability
predicate for a typed source value, in Pansym98.exe.

Native address range: 0x45bd50 .. 0x45bdd5 (exclusive end), 133 addresses,
16 basic blocks (Ghidra 12.2, body range 0x45bd50-0x45bdd5).
Native signature:  undefined4 FUN_0045bd50(int param_1, int param_2)
                   [cdecl, plain RET — caller cleans]
Frame:            PUSH EBP; MOV EBP,ESP; ... POP EBP; RET
Callers:          0x44f9d0, 0x451020
Calls:            none (leaf)

Globals touched (read-only lookups):
  DAT_0047b7b8  — int32 table, index iVar1 (at + iVar1*4); entry -1 is a
                  sentinel meaning "no mapping".
  PTR_FUN_0047b8f4 — table of code pointers, linear index
                  (table_value + sign_extend(byte@(param_2+0x110)) * 6);
                  entry 0 (NULL) is tested.

Returns: 1 (conversion permitted), 0 (not permitted), or 0xffffffff
(error: NULL descriptor / required flag bit 0x4000 clear).

Translation notes:
- iVar1 = *(int*)(param_1 + 8) is a SIGNED dword; the range test in the asm
  is signed (JL/JG on 5 / 0x11).  Modelled with _i32.
- The `(4 < iVar1) && (iVar1 < 0x12)` gate and the `(uint)(param_2+0x120) &
  0x4000` bit test follow the assembly exactly; the TEST AH,0x40 at
  0x45bd8f/0x45bdba/0x45bdd0 is the single bit 0x4000 of the dword at
  param_2+0x120.
- When the descriptor byte +0x11c has bit 2 set, the type-range/table
  probe is skipped entirely and control falls straight to the shared tail
  (native JNZ 0x45bd8f) — i.e. descriptor flag 0x2 means "no per-type
  dispatch required".
- All memory (param_1 struct, param_2 struct, the two tables) is read
  through the caller-provided `mem` mapping (address -> byte); nothing is
  hardcoded.
"""


def _i32(x: int) -> int:
    """Wrap to signed 32-bit, modelling x86 32-bit register arithmetic."""
    x &= 0xFFFFFFFF
    return x - 0x100000000 if x & 0x80000000 else x


def _r8(mem, addr: int) -> int:
    return mem[addr] & 0xFF


def _r32(mem, addr: int) -> int:
    """Dword load (little-endian)."""
    return (mem[addr] | (mem[addr + 1] << 8) | (mem[addr + 2] << 16)
            | (mem[addr + 3] << 24)) & 0xFFFFFFFF


def convert_source_value_check(param_1: int, param_2: int, mem) -> int:
    """Mirror of 0x45bd50..0x45bdd4.

    param_1: int address of a descriptor struct (native ``int param_1``);
             dword at +8 is the type index.
    param_2: int address of a descriptor struct (native ``int param_2``),
             or 0 (NULL).
    mem:     raw memory mapping (address -> byte).
    Returns: 0, 1, or 0xffffffff per the branch structure below.
    """
    # 0x45bd5a-0x45bd5c: EAX = *(int*)(param_1 + 8)
    type_index = _i32(_r32(mem, param_1 + 8))
    # 0x45bd5d: CMP EAX,0x38; JNZ 0x45bd62
    if type_index == 0x38:
        # 0x45bd5f: XOR EAX,EAX — return 0
        return 0

    # 0x45bd62-0x45bd66: EDX = param_2; TEST byte [EDX+0x11c],0x2; JNZ 0x45bd8f
    if (_r8(mem, param_2 + 0x11C) & 0x2) == 0:
        # 0x45bd6c-0x45bd74: if (5 <= type_index <= 0x11) return 0
        if 0x5 <= type_index <= 0x11:
            # 0x45bd76: XOR EAX,EAX — return 0
            return 0
        # 0x45bd7c: EAX = DAT_0047b7b8[type_index]
        tbl_val = _i32(_r32(mem, 0x47B7B8 + type_index * 4))
        # 0x45bd81: MOVSX ECX, byte [EDX+0x110]  (ECX = sign-extended index byte)
        _b = _r8(mem, param_2 + 0x110)
        ecx = _b - 0x100 if (_b & 0x80) else _b     # MOVSX byte -> int32
        # 0x45bd86: CMP EAX,-1; JNZ 0x45bda5
        if tbl_val != -1:
            # 0x45bda5-0x45bdaf: ECX = ecx*3; EAX = tbl_val + ecx*3*2;
            #   ECX = PTR_FUN_0047b8f4[EAX]; TEST ECX,ECX; JNZ 0x45bdba
            idx = tbl_val + ecx * 6
            fnptr = _r32(mem, 0x47B8F4 + idx * 4)
            if fnptr == 0:
                # 0x45bdb4: XOR EAX,EAX — return 0
                return 0
            # 0x45bdba-0x45bdc3: fall through to the shared tail (return 1)

    # 0x45bd8f / 0x45bdba shared tail:
    #   TEST EDX,EDX; JZ -> return -1 ; TEST byte[EDX+0x120],0x40; JZ -> -1 ;
    #   else return 1
    if param_2 == 0:
        # 0x45bdd0: OR EAX,0xffffffff — return -1
        return 0xFFFFFFFF
    if (_r32(mem, param_2 + 0x120) & 0x4000) == 0:
        # 0x45bdd0: OR EAX,0xffffffff — return -1
        return 0xFFFFFFFF
    # 0x45bd8d / 0x45bdc8: MOV EAX,0x1 — return 1
    return 1


# Backward-compatible native alias.
FUN_0045bd50 = convert_source_value_check
