"""strncpy (_strncpy) — CRT strncpy (Pansym98.exe @ 0x46e330).

Native range: 0x46e330 .. 0x46e42e (exclusive end) — 254 addresses,
35 basic blocks (Ghidra 12.2).
Native signature: char *__cdecl _strncpy(char *_Dest, char *_Source,
                                        size_t _Count)
Frame: none (leaf; PUSH EDI/ESI/EBX register saves)
Globals touched: none
Calls: -
Callers: 0x456790, 0x474c6d, 0x45dc00, 0x47072c, 0x44bc10

Literal behaviour: VS CRT strncpy.  Copies up to _Count bytes from _Source
to _Dest, stopping after the terminating '\0' (which it copies) and
zero-filling the remainder of _Count.  Returns _Dest.
  - unaligned-source prologue copies byte-wise until _Source is 4-aligned
  - the aligned main loop copies dword-wise using the classic
    (u ^ 0xffffffff ^ (u + 0x7efefeff)) & 0x81010100 zero-byte detector,
    writing a full/partial final dword then REP-style zero dwords
  - 0..3 tail bytes copied byte-wise with the same zero-fill rule

Translation notes:
- _Dest is modelled as a mutable bytearray; _Source as a readable
  bytes-like object; both cursors are integer byte offsets (same
  convention as _memset).
- Pointer alignment: the native code branches on (_Source & 3) and
  (dst cursor & 3).  The Python model has no raw addresses; both bases
  are modelled as 4-aligned (base address 0), which is the CRT-documented
  supported case.  The alignment branches are kept verbatim but the
  unaligned prologue executes zero iterations; the observable buffer
  content is identical on every path.
- detector_dword/store_dword are two separate dword loads in the
  pseudocode/asm (one for the zero-detector, one for the store) — kept as
  two loads.


Moved from the flat ``port_sync/_strncpy.py`` to
``pansym/native/strncpy.py`` (deep-refactor step 23b,
docs/refactor/ARCHITECTURE.md); the flat module ``_strncpy.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations

import struct
from typing import Optional, Sequence, Tuple

U32 = 0xFFFFFFFF


def _u32(x: int) -> int:
    """Wrap to unsigned 32-bit, modelling x86 32-bit register arithmetic."""
    return x & 0xFFFFFFFF


def _load_dword(buf: Sequence[int], off: int) -> int:
    """Dword load with zero padding past the end of `buf`.

    The native code issues unconditional dword loads; buffers are
    page-backed so no fault occurs.  UNRESOLVED model limitation: bytes
    past the Python buffer end are modelled as 0 (matches page-zero /
    calloc'd storage, the common CRT case).
    """
    chunk = bytes(buf[off:off + 4])
    return struct.unpack('<I', chunk.ljust(4, b'\x00'))[0]


def _zero_tail_dwords(_Dest: bytearray, off: int, dword_count: int,
                      enter_at_419: bool) -> int:
    """joined_r0x0046e415 / LAB_0046e419 dword zero-fill.

    Pseudocode: while (true) { dword_count = dword_count - 1;
    puVar5 = puVar5 + 1; if (dword_count == 0) break;
    LAB_0046e419: *puVar5 = 0; }
    enter_at_419 models the `goto LAB_0046e419` entry (store first, then
    the decrement/advance loop).
    Returns the advanced cursor.
    """
    if enter_at_419:
        struct.pack_into('<I', _Dest, off, 0)
    while True:
        dword_count = _u32(dword_count - 1)
        off += 4
        if dword_count == 0:
            break
        struct.pack_into('<I', _Dest, off, 0)
    return off


def _zero_fill_bytes(_Dest: bytearray, off: int, _Count: int,
                     fill: int) -> int:
    """LAB_0046e3ab byte zero-fill.

    Pseudocode: while (_Count = _Count - 1, _Count != 0) {
    *(char *)puVar5 = fill; puVar5 = puVar5 + 1; } return _Dest.
    """
    while True:
        _Count = _u32(_Count - 1)
        if _Count == 0:
            break
        _Dest[off] = fill & 0xFF
        off += 1
    return off


def _strncpy(_Dest: bytearray, _Source: Sequence[int],
             _Count: int) -> bytearray:
    """Mirror of 0x46e330..0x46e42d (see docstring).

    _Dest:  bytearray — native char *_Dest (mutable).
    _Source: bytes-like — native char *_Source (readable).
    _Count: int (u32) — native size_t _Count.
    Returns: _Dest.
    """
    _Count = _u32(_Count)

    # 0x46e330-0x46e335: MOV ECX,[ESP+0xc] (_Count); PUSH EDI ; TEST ECX,ECX
    # 0x46e339: JZ 0x46e3b3 (empty count -> return _Dest)
    if _Count == 0:
        return _Dest

    # 0x46e33b-0x46e345: PUSH ESI ; PUSH EBX ; MOV EBX,ECX ;
    #                    MOV ESI,[ESP+0x14] (_Source) ; TEST ESI,0x3 ;
    #                    MOV EDI,[ESP+0x10] (_Dest) ; JNZ 0x46e354
    src_off = 0
    dst_off = 0
    _src_addr = 0            # modelled base alignment (see module notes)
    _dst_addr = 0

    if (_src_addr & 3) != 0:
        # ---- unaligned-source prologue (0x46e354 byte loop) ----
        while True:
            # 0x46e354-0x46e359: MOV AL,[ESI] ; INC ESI ; MOV [EDI],AL ;
            #                    INC EDI ; DEC ECX
            dword = _load_dword(_Source, src_off)
            src_off += 1
            _Dest[dst_off] = dword & 0xFF
            dst_off += 1
            _Count = _u32(_Count - 1)
            # 0x46e35c: JZ 0x46e382 (count exhausted -> return _Dest)
            if _Count == 0:
                return _Dest
            # 0x46e35e-0x46e360: TEST AL,AL ; JZ 0x46e38a (zero found)
            if (dword & 0xFF) == 0:
                break
            # 0x46e362-0x46e367: TEST ESI,0x3 ; JNZ 0x46e354 ;
            #                    MOV EBX,ECX ; SHR ECX,0x2 ; JNZ 0x46e3c1
            if (_src_addr + src_off) & 3 == 0:
                # pseudocode: dword_count = _Count >> 2 ;
                # goto joined_r0x0046e36e (enters the do-while condition of
                # the dword loop)
                dword_count = _Count >> 2
                if dword_count != 0:
                    result = _dword_loop(_Dest, _Source, src_off, dst_off,
                                         dword_count, _Count)
                    if result is None:
                        return _Dest
                    src_off, dst_off, _Count = result
                else:
                    _Count &= 3
                    if _Count == 0:
                        return _Dest
                return _byte_tail(_Dest, _Source, src_off, dst_off, _Count)
        # zero byte found in the prologue: 0x46e38a region
        # do { if ((puVar5 & 3) == 0) { dword_count = _Count >> 2; fill=0;
        #   if (dword_count == 0) -> LAB_0046e3ab; goto LAB_0046e419; }
        #   *(char*)puVar5 = 0; puVar5++; _Count--; } while (_Count != 0)
        while True:
            if (_dst_addr + dst_off) & 3 == 0:
                dword_count = _Count >> 2
                fill = 0
                if dword_count == 0:
                    _zero_fill_bytes(_Dest, dst_off, _Count, fill)
                    return _Dest
                dst_off = _zero_tail_dwords(_Dest, dst_off, dword_count,
                                            enter_at_419=True)
                fill = 0
                _Count &= 3
                if _Count != 0:
                    _zero_fill_bytes(_Dest, dst_off, _Count, fill)
                return _Dest
            _Dest[dst_off] = 0
            dst_off += 1
            _Count = _u32(_Count - 1)
            if _Count == 0:
                return _Dest

    # ---- aligned source: 0x46e34c region ----
    # 0x46e349-0x46e34e: SHR ECX,0x2 ; JNZ 0x46e3c1 ; JMP 0x46e375
    dword_count = _Count >> 2
    if dword_count != 0:
        result = _dword_loop(_Dest, _Source, src_off, dst_off,
                             dword_count, _Count)
        if result is not None:
            src_off, dst_off, _Count = result
        else:
            return _Dest
    # 0x46e375 byte tail loop (also the JMP target when dword_count == 0)
    return _byte_tail(_Dest, _Source, src_off, dst_off, _Count)


def _dword_loop(_Dest: bytearray, _Source: Sequence[int], src_off: int,
                dst_off: int, dword_count: int,
                _Count: int) -> Optional[Tuple[int, int, int]]:
    """Aligned dword copy loop (0x46e3b9 region).

    ASM: MOV [EDI],EDX ; ADD EDI,4 ; DEC ECX ; JZ 0x46e370 ;
    MOV EDX,0x7efefeff ; MOV EAX,[ESI] ; ADD EDX,EAX ; XOR EAX,-1 ;
    XOR EAX,EDX ; MOV EDX,[ESI] ; ADD ESI,4 ; TEST EAX,0x81010100 ;
    JZ 0x46e3b9 (next dword) ; TEST DL,DL ; JZ 0x46e40b ;
    TEST DH,DH ; JZ 0x46e401 ; TEST EDX,0xff0000 ; JZ 0x46e3f7 ;
    TEST EDX,0xff000000 ; JNZ 0x46e3b9 ; MOV [EDI],EDX ;
    JMP 0x46e40f ; AND EDX,0xffff ; MOV [EDI],EDX ; JMP 0x46e40f ;
    AND EDX,0xff ; MOV [EDI],EDX ; JMP 0x46e40f ; XOR EDX,EDX ;
    MOV [EDI],EDX ; ADD EDI,4 ; then the joined zero-dword tail.
    Returns (src_off, dst_off, _Count) to continue with the byte tail,
    or None when the copy is complete (returns _Dest).
    """
    while True:
        # 0x46e3b9: MOV dword [EDI],EDX — first iteration loads below;
        # Ghidra's listing starts mid-loop; see pseudocode.
        # 0x46e3bd-0x46e3c6: MOV EDX,0x7efefeff ; MOV EAX,[ESI] ;
        #                    ADD EDX,EAX ; XOR EAX,-1 ; XOR EAX,EDX ;
        #                    MOV EDX,[ESI] ; ADD ESI,4
        detector_dword = _load_dword(_Source, src_off)
        store_dword = _load_dword(_Source, src_off)
        src_off += 4
        # 0x46e3cb: TEST EAX,0x81010100 ; JZ 0x46e3b9 (no zero byte -> store)
        if ((detector_dword ^ 0xFFFFFFFF
                ^ _u32(detector_dword + 0x7EFEFEFF)) & 0x81010100):
            # 0x46e3d4: TEST DL,DL ; JZ 0x46e40b
            if (store_dword & 0xFF) == 0:
                # 0x46e40b: XOR EDX,EDX ; MOV [EDI],EDX ; ADD EDI,4
                struct.pack_into('<I', _Dest, dst_off, 0)
                dst_off = _zero_tail_dwords(_Dest, dst_off, dword_count,
                                            enter_at_419=False)
                # joined continuation: fill = 0; _Count &= 3;
                # if != 0 -> LAB_0046e3ab; return _Dest
                _Count &= 3
                if _Count != 0:
                    _zero_fill_bytes(_Dest, dst_off, _Count, 0)
                return None
            # 0x46e3da: TEST DH,DH ; JZ 0x46e401
            if (store_dword & 0xFF00) == 0:
                # 0x46e401: AND EDX,0xff ; MOV [EDI],EDX ; JMP 0x46e40f
                struct.pack_into('<I', _Dest, dst_off, store_dword & 0xFF)
                dst_off = _zero_tail_dwords(_Dest, dst_off, dword_count,
                                            enter_at_419=False)
                _Count &= 3
                if _Count != 0:
                    _zero_fill_bytes(_Dest, dst_off, _Count, 0)
                return None
            # 0x46e3e0: TEST EDX,0xff0000 ; JZ 0x46e3f7
            if (store_dword & 0xFF0000) == 0:
                # 0x46e3f7: AND EDX,0xffff ; MOV [EDI],EDX ; JMP 0x46e40f
                struct.pack_into('<I', _Dest, dst_off, store_dword & 0xFFFF)
                dst_off = _zero_tail_dwords(_Dest, dst_off, dword_count,
                                            enter_at_419=False)
                _Count &= 3
                if _Count != 0:
                    _zero_fill_bytes(_Dest, dst_off, _Count, 0)
                return None
            # 0x46e3e6: TEST EDX,0xff000000 ; JNZ 0x46e3b9
            if (store_dword & 0xFF000000) == 0:
                # 0x46e3ee: MOV [EDI],EDX ; JMP 0x46e40f
                struct.pack_into('<I', _Dest, dst_off, store_dword)
                dst_off = _zero_tail_dwords(_Dest, dst_off, dword_count,
                                            enter_at_419=False)
                _Count &= 3
                if _Count != 0:
                    _zero_fill_bytes(_Dest, dst_off, _Count, 0)
                return None
        # 0x46e3b9: MOV dword [EDI],EDX ; ADD EDI,4 ; DEC ECX ; JZ 0x46e370
        struct.pack_into('<I', _Dest, dst_off, store_dword)
        dst_off += 4
        dword_count = _u32(dword_count - 1)
        if dword_count == 0:
            break
    # 0x46e370: _Count = _Count & 3 ; JZ 0x46e382 (return _Dest)
    _Count &= 3
    if _Count == 0:
        return None
    return src_off, dst_off, _Count


def _byte_tail(_Dest: bytearray, _Source: Sequence[int], src_off: int,
               dst_off: int, _Count: int) -> bytearray:
    """Byte tail loop at 0x46e375 (and 0x46e3b3 empty-count return).

    Pseudocode: do { cVar3 = (char)*(uint *)_Source; _Source++;
    *(char *)puVar5 = cVar3; puVar5++; if (cVar3 == '\0') {
    zero-fill while --_Count != 0; return _Dest; } _Count--; }
    while (_Count != 0); return _Dest.
    """
    while True:
        cVar3 = _load_dword(_Source, src_off) & 0xFF
        src_off += 1
        _Dest[dst_off] = cVar3
        dst_off += 1
        if cVar3 == 0:
            _zero_fill_bytes(_Dest, dst_off, _Count, cVar3)
            return _Dest
        _Count = _u32(_Count - 1)
        if _Count == 0:
            return _Dest
