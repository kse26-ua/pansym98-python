"""crt_memset (_memset) — CRT memset (Pansym98.exe @ 0x476940).

Native range: 0x476940 .. 0x476998 (exclusive end) — 88 addresses,
10 basic blocks (Ghidra 12.2).
Native signature: void *__cdecl _memset(void *_Dst, int _Val, size_t _Size)
                  [__cdecl: plain RET, caller cleans]
Frame: none (leaf; PUSH EDI around the STOSD.REP)
Globals touched: none
Calls: -
Callers: 0x471f7a, 0x471d41, 0x475205, 0x47830d

Literal behaviour: classic CRT memset.  Head-aligns to a 4-byte boundary
with byte stores, fills the bulk with REP STOSD of the byte replicated to
0x01010101 (built in EAX by SHL 8 / ADD / SHL 16 / ADD — kept verbatim),
then writes the 0..3 tail bytes.  Returns _Dst.

Translation notes:
- The destination is modelled as a Python bytearray (little-endian x86
  memory).  Dword stores use struct.pack_into('<I', ...); byte stores use
  plain indexing — this maps STOSD.REP / MOV byte ptr directly.
- _Size is size_t (unsigned 32-bit on this binary); all count arithmetic
  is kept as native unsigned compares (JC/JA/JBE in the asm).
- The byte-loop tail (`do { ... } while (_Size != 0)`) matches the asm
  byte loop at 0x476987; the dword fill maps to STOSD.REP with ECX as the
  repeat count.


Moved from the flat ``port_sync/_memset.py`` to
``pansym/native/crt_memset.py`` (deep-refactor step 23b,
docs/refactor/ARCHITECTURE.md); the flat module ``_memset.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations

import struct


def _u32(x: int) -> int:
    """Wrap to unsigned 32-bit, modelling x86 32-bit register arithmetic."""
    return x & 0xFFFFFFFF


def _memset(_Dst: bytearray, _Val: int, _Size: int) -> bytearray:
    """Mirror of 0x476940..0x476997 (see docstring).

    _Dst:  mutable byte container — native ``void *_Dst``.
    _Val:  int — native ``int _Val``; only its low byte is used.
    _Size: int (u32) — native ``size_t _Size``.
    Returns: _Dst (native EAX = dword [ESP+0x4]).
    """
    _Size = _u32(_Size)

    # 0x476940-0x476946: MOV EDX,[ESP+0xc] (_Size); MOV ECX,[ESP+4] (_Dst)
    # 0x476948: TEST EDX,EDX; JZ -> return _Dst immediately
    if _Size == 0:
        # 0x47698d path: EAX = [ESP+0x4] (_Dst)
        return _Dst

    # 0x47694a-0x476950: EAX=0; AL=byte [ESP+8] (_Val & 0xff); EDI=ECX (_Dst)
    fill_byte = _Val & 0xFF
    off = 0  # EDI cursor, byte offset from the start of _Dst

    # 0x476957: CMP EDX,0x4; JC 0x476987 (skip to byte loop if _Size < 4)
    if _Size > 3:
        # 0x47695b-0x47695e: NEG ECX; AND ECX,3 — head count = (-_Dst) & 3,
        # i.e. the number of bytes until the native pointer is 4-aligned.
        # The Python model has no raw pointer; the buffer base is modelled
        # as 4-aligned (native callers pass malloc/static storage, which the
        # CRT contract also documents as the supported case).  The head loop
        # below is therefore kept verbatim but executes zero iterations;
        # the observable memory effect (all _Size bytes set to _Val & 0xff)
        # is identical either way.
        _dst_addr = 0                          # modelled aligned base of _Dst
        head_count = _u32(-_dst_addr) & 3      # native: (-_Dst) & 3
        size_remaining = _Size
        if head_count != 0:
            # 0x476964: SUB EDX,ECX; 0x476968 byte loop:
            #   MOV byte [EDI],AL; INC EDI; DEC ECX; JNZ
            size_remaining = _u32(_Size - head_count)
            while True:
                _Dst[off] = fill_byte & 0xFF
                off += 1
                head_count = _u32(head_count - 1)
                if head_count == 0:
                    break
        # 0x476969-0x476972: ECX=EAX; SHL EAX,8; ADD EAX,ECX; repeat with
        #   SHL EAX,0x10 — builds fill_byte = _Val_byte * 0x01010101
        fill_byte = _u32(fill_byte * 0x01010101)
        # 0x476973-0x476978: ECX=EDX(size_remaining); EDX&=3 (_Size tail);
        #                    ECX>>=2
        _Size = size_remaining & 3
        dword_count = size_remaining >> 2
        if dword_count != 0:
            # 0x47697c: STOSD.REP ES:EDI — dword_count dword stores
            for _ in range(dword_count):
                struct.pack_into("<I", _Dst, off, fill_byte)
                off += 4
            # 0x47697f: TEST EDX,EDX; JZ -> return _Dst
            if _Size == 0:
                return _Dst

    # 0x476987 byte loop: MOV byte [EDI],AL; INC EDI; DEC EDX; JNZ
    while True:
        _Dst[off] = fill_byte & 0xFF
        off += 1
        _Size = _u32(_Size - 1)
        if _Size == 0:
            break
    # 0x476993: EAX = [ESP+0x8] (_Dst after the saved-EDI pop);
    # 0x476996: POP EDI; RET
    return _Dst
