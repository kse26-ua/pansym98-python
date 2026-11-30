"""descriptor_item_parse (FUN_00459540) — FORRTL descriptor-item parser
(for_desc_item.c): all four parameters are native addresses of dword
cells; every access goes through the caller-provided raw-memory mapping
`mem` (address -> byte), same convention as FUN_00459840 / FUN_0045ba60.
param_1 addresses a cell holding a char* cursor (advanced by 2 per item);
param_2 addresses a cell holding an int* cursor over the descriptor dwords
(advanced per the item format); param_3 addresses a 4-dword record
(param_3[0] = data pointer, [1] = byte count, [2] = item code, [3] = item
size or dim count); param_4 addresses a dword array receiving dim triples
for item types 7/8 (Pansym98.exe).

Native address range: 0x459540 .. 0x45980d (exclusive end), 717 addresses,
34 basic blocks (Ghidra 12.2).
Native signature:  undefined4 FUN_00459540(int *param_1,int *param_2,
                    int *param_3,int *param_4)   [cdecl]
Frame:             PUSH EBP; MOV EBP,ESP; SUB ESP,0x8 (locals
                   [EBP-4]=local_c, [EBP-8]=saved iVar2); PUSH EBX/ESI/EDI
Globals touched:   DAT_0047b33c (0x47b33c, 0x40 2-byte {size,skip} item
                   descriptor pairs; MOVSX-signed bytes, embedded verbatim
                   from the PE image), string literals at 0x489ae4 /
                   0x489b04 ("E:\\forrtl\\build\\for_desc_item.c"), switch
                   jump table at 0x459810
Calls:             error_report_basic (0x456760)
Callers:           0x451020, 0x446c90, 0x4466a0, 0x44a400, 0x452cd0,
                   0x44cde0, 0x459910, 0x459880, 0x44f9d0, 0x4467f0,
                   0x4495b0, 0x4455e0, 0x459840

Translation notes (facts preserved from the literal translation):
- First byte = item code (MOVSX), second byte = format tag (MOVSX).
  Out-of-range code (< 0 or > 0x3f, native JG/JL signed compares) returns
  0xc0000030 (-0x3fffffd0).
- item_size = MOVSX byte DAT_0047b33c[item_code*2] (negative = special).
  0 -> plain return; -3 -> error_report_basic(0xc0000008, 2, str
  @0x489ae4, 0x249) and FALL THROUGH (listing 0x45958c..0x459595);
  -4 -> optional extra dwords for code 0x3c, advance, return 0.
  Otherwise param_3[3] = item_size, halved (native CDQ/SUB/SAR idiom,
  truncation toward zero) when 0x1c <= item_code <= 0x2c or
  item_code == 0x34 (signed compares per listing).
- Format-tag switch (jump table 0x459810, native LEA EAX,[tag-1];
  CMP EAX,9; JA -> the 0xc0000030 epilogue, so only tags 1..10 are
  handled): 1 -> count from table byte +1, data pointer = cursor, skip
  count*4; 2/9 -> report 0x2a1 and consume; 3/10 -> data pointer read
  through cursor, skip 4; 4 -> pointer+size read as two dwords; 5 ->
  size then pointer; 6 -> size, pointer, dim count (three dwords);
  7/8 -> dim walk: param_4[1] = ndim, param_4[2] = flags, then ndim
  triples {extent, lower, upper} written at param_4[4+3k], param_4[3+3k],
  param_4[5+3k]; extent dwords come from the piVar5 stream (initially the
  dword after the header, +4 more for tag 8), bound pairs from the
  param_2 cursor; the running product = ((upper-lower)+1)*product starts
  at 1 (native reuses the EAX tag register — modelled with a separate
  variable); param_3[1] = max(item_size,1)*product.  Every case ends
  *param_1 += 2; return 0.
- DAT_0047b33c contents were read verbatim from the PE image (file
  offset == VA - 0x400000) and are embedded below as a 128-byte table.


Moved from the flat ``port_sync/FUN_00459540.py`` to
``pansym/runtime/forrtl/descriptor_item_parse.py`` (deep-refactor step 17b,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_00459540.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations

from pansym.runtime.forrtl.error_report_basic import error_report_basic  # native 0x456760


class _Ref:
    """Opaque native address marker (string literal in .rdata)."""

    __slots__ = ("addr", "note")

    def __init__(self, addr: int, note: str = ""):
        self.addr = addr
        self.note = note

    def __repr__(self):
        return f"_Ref(0x{self.addr:08x})"


def _i32(x: int) -> int:
    """Wrap to signed 32-bit, modelling x86 32-bit register arithmetic."""
    x &= 0xFFFFFFFF
    return x - 0x100000000 if x & 0x80000000 else x


def _r32(mem, addr: int) -> int:
    """Dword load (little-endian)."""
    return (mem[addr] | (mem[addr + 1] << 8) | (mem[addr + 2] << 16)
            | (mem[addr + 3] << 24)) & 0xFFFFFFFF


def _r8sx(mem, addr: int) -> int:
    """Byte load with MOVSX (sign extension) to a signed 32-bit value."""
    b = mem[addr] & 0xFF
    return b - 0x100 if b & 0x80 else b


def _w32(mem, addr: int, val: int) -> None:
    """Dword store (little-endian)."""
    val &= 0xFFFFFFFF
    mem[addr] = val & 0xFF
    mem[addr + 1] = (val >> 8) & 0xFF
    mem[addr + 2] = (val >> 16) & 0xFF
    mem[addr + 3] = (val >> 24) & 0xFF


# DAT_0047b33c (0x47b33c): 0x40 pairs of MOVSX-signed bytes
# {item_size, skip_dwords*?} - read from the PE image at runtime so the
# parser always uses the binary's own table (an earlier embedded copy was
# a garbled transcription: image byte [0x1A*2] == 0x04, not 0xfd; with the
# wrong byte, item code 0x1A (tag 7) took the -3 error branch instead of
# the real 4-byte dim-walk row transfer).
_EMBEDDED_FALLBACK = bytes([
    0xfd, 0x00, 0x00, 0x00, 0x00, 0x00, 0xfd, 0x00, 0xfd, 0x00, 0x01, 0x01, 0x01, 0x01, 0x02, 0x01,
    0x02, 0x01, 0x04, 0x01, 0x04, 0x01, 0x08, 0x02, 0x08, 0x02, 0x04, 0x01, 0x01, 0x01, 0x02, 0x01,
    0x04, 0x01, 0x08, 0x02, 0xfd, 0x00, 0xfd, 0x00, 0xfd, 0x00, 0xfd, 0x00, 0xfd, 0x00, 0xfd, 0x00,
    0xfd, 0x00, 0x04, 0x01, 0x04, 0x01, 0xfd, 0x00, 0x08, 0x02, 0x08, 0x02, 0xfd, 0x00, 0x08, 0x02,
    0xfd, 0x00, 0xfd, 0x00, 0xfd, 0x00, 0xfd, 0x00, 0xfd, 0x00, 0xfd, 0x00, 0xfd, 0x00, 0xfd, 0x00,
    0x10, 0x04, 0xfd, 0x00, 0x10, 0x04, 0x10, 0x04, 0x10, 0x04, 0x08, 0x02, 0x08, 0x02, 0xfd, 0x00,
    0x08, 0x02, 0xfd, 0x00, 0x10, 0x04, 0xfd, 0x00, 0x20, 0x08, 0xfd, 0x00, 0xfd, 0x00, 0xfd, 0x00,
    0xff, 0x00, 0xfd, 0x00, 0xfd, 0x00, 0xfd, 0x00, 0xfc, 0x01, 0xfc, 0x00, 0xfe, 0x00, 0x00, 0x00,
])

_TABLE = None


def _tab_s8(idx: int) -> int:
    """MOVSX byte from DAT_0047b33c, served from the PE image (fallback:
    the embedded copy for the no-image case)."""
    global _TABLE
    if _TABLE is None:
        try:
            from pansym.native.arena import read_va
            raw = read_va(0x47B33C, 128)
            _TABLE = raw if raw is not None and len(raw) >= 128 else _EMBEDDED_FALLBACK
        except Exception:
            _TABLE = _EMBEDDED_FALLBACK
    b = _TABLE[idx & 0x7F]
    return b - 0x100 if b & 0x80 else b


# String literals (read verbatim from the PE image).
S_FORRTL_DESC_ITEM_00489AE4 = _Ref(0x489AE4, "E:\\forrtl\\build\\for_desc_item.c")
S_FORRTL_DESC_ITEM_00489B04 = _Ref(0x489B04, "E:\\forrtl\\build\\for_desc_item.c")


def descriptor_item_parse(cursor_addr, desc_cursor_addr, item_rec_addr,
                          dims_addr, mem=None) -> int:
    """Mirror of 0x459540..0x45980c (see docstring).

    cursor_addr/desc_cursor_addr/item_rec_addr/dims_addr: native addresses
    of dword cells; mem: raw memory mapping (address -> byte).

    Integration bridge: when `mem` is omitted, the arguments may be
    object-model values (_Cur cursors, _Ref markers, one-element output
    lists); they are staged into an image-backed arena for the raw body.
    """
    if mem is None:
        from pansym.native.views import bridge_descriptor_cells
        return bridge_descriptor_cells(
            _descriptor_item_parse_impl, cursor_addr, desc_cursor_addr,
            item_rec_addr, dims_addr)
    return _descriptor_item_parse_impl(cursor_addr, desc_cursor_addr,
                                       item_rec_addr, dims_addr, mem)


def _descriptor_item_parse_impl(cursor_addr: int, desc_cursor_addr: int,
                                item_rec_addr: int, dims_addr: int, mem) -> int:
    item_code = _r8sx(mem, _r32(mem, cursor_addr))          # MOVSX first byte
    format_tag = _r8sx(mem, _r32(mem, cursor_addr) + 1)     # MOVSX second byte
    if 0 <= item_code <= 0x3F:
        item_size = _tab_s8(item_code * 2)                  # MOVSX table byte
        _w32(mem, item_rec_addr + 8, item_code)             # item_rec[2]
        _w32(mem, dims_addr, format_tag)                    # *dims_addr
        if item_size == 0:
            return 0
        if item_size == -3:
            # native reports and FALLS THROUGH
            error_report_basic(0xC0000008, 2,
                               S_FORRTL_DESC_ITEM_00489AE4, 0x249)
        elif item_size == -4:
            if item_code == 0x3C:
                p = _r32(mem, desc_cursor_addr)
                _w32(mem, item_rec_addr + 4, _r32(mem, p))      # item_rec[1]
                _w32(mem, desc_cursor_addr, p + 4)
                _w32(mem, item_rec_addr + 0xC, _r32(mem, p + 4))  # item_rec[3]
                _w32(mem, desc_cursor_addr, _r32(mem, desc_cursor_addr) + 4)
            _w32(mem, cursor_addr, _i32(_r32(mem, cursor_addr) + 2))
            return 0
        _w32(mem, item_rec_addr + 0xC, item_size)           # item_rec[3]
        if (0x1B < item_code < 0x2D) or item_code == 0x34:
            # native CDQ; SUB EAX,EDX; SAR EAX,1 (truncate toward zero)
            _w32(mem, item_rec_addr + 0xC,
                 _i32((item_size - (item_size >> 31)) >> 1))
        if format_tag == 1:
            _dp = _r32(mem, desc_cursor_addr)
            _w32(mem, item_rec_addr + 4, item_size)         # item_rec[1]
            _w32(mem, item_rec_addr, _dp)  # data ptr
            _w32(mem, desc_cursor_addr,
                 _i32(_r32(mem, desc_cursor_addr)
                      + _tab_s8(item_code * 2 + 1) * 4))
            _w32(mem, cursor_addr, _i32(_r32(mem, cursor_addr) + 2))
            return 0
        if format_tag in (2, 9):
            error_report_basic(0xC0000008, 2,
                               S_FORRTL_DESC_ITEM_00489B04, 0x2A1)
            _w32(mem, cursor_addr, _i32(_r32(mem, cursor_addr) + 2))
            return 0
        if format_tag in (3, 10):
            _w32(mem, item_rec_addr + 4, item_size)
            _w32(mem, item_rec_addr, _r32(mem, _r32(mem, desc_cursor_addr)))
            _w32(mem, desc_cursor_addr, _i32(_r32(mem, desc_cursor_addr) + 4))
            _w32(mem, cursor_addr, _i32(_r32(mem, cursor_addr) + 2))
            return 0
        if format_tag == 4:
            p = _r32(mem, desc_cursor_addr)
            _w32(mem, item_rec_addr + 0xC, _r32(mem, p))
            _w32(mem, item_rec_addr + 4, _r32(mem, p))  # native reads [p] twice
            _w32(mem, desc_cursor_addr, p + 4)
            _w32(mem, item_rec_addr, _r32(mem, p + 4))
            _w32(mem, desc_cursor_addr, p + 8)
            _w32(mem, cursor_addr, _i32(_r32(mem, cursor_addr) + 2))
            return 0
        if format_tag == 5:
            p = _r32(mem, desc_cursor_addr)
            _w32(mem, item_rec_addr + 4, _r32(mem, p))
            _w32(mem, desc_cursor_addr, p + 4)
            _w32(mem, item_rec_addr, _r32(mem, p + 4))
            _w32(mem, desc_cursor_addr, p + 8)
            _w32(mem, cursor_addr, _i32(_r32(mem, cursor_addr) + 2))
            return 0
        if format_tag == 6:
            p = _r32(mem, desc_cursor_addr)
            _w32(mem, item_rec_addr + 4, _r32(mem, p))
            _w32(mem, desc_cursor_addr, p + 4)
            _w32(mem, item_rec_addr, _r32(mem, p + 4))
            _w32(mem, desc_cursor_addr, p + 8)
            _w32(mem, item_rec_addr + 0xC, _r32(mem, p + 8))
            _w32(mem, desc_cursor_addr, p + 0xC)
            _w32(mem, cursor_addr, _i32(_r32(mem, cursor_addr) + 2))
            return 0
        if format_tag in (7, 8):
            p = _r32(mem, desc_cursor_addr)
            _w32(mem, dims_addr + 4, _r32(mem, p))          # dims[1] = ndim
            _w32(mem, desc_cursor_addr, p + 4)
            _w32(mem, dims_addr + 8, _r32(mem, p + 4))      # dims[2] = flags
            _w32(mem, item_rec_addr, _r32(mem, p + 4))      # data ptr
            extent_cursor = p + 8                           # native piVar5
            _w32(mem, desc_cursor_addr, p + 8)
            if format_tag == 8:
                item_size = _r32(mem, extent_cursor)
                _w32(mem, item_rec_addr + 0xC, item_size)   # item_rec[3]
                extent_cursor = extent_cursor + 4
                _w32(mem, desc_cursor_addr, _i32(extent_cursor))
            # native reuses EAX (the tag) for the running product
            product = 1
            ndim = _r32(mem, dims_addr + 4)
            counter = 0                            # native param_2 reuse
            dims_walk = dims_addr
            if 0 < ndim:
                while True:
                    triple_mid = dims_walk + 0xC    # native piVar4 + 3 dwords
                    _w32(mem, dims_walk + 0x10,
                         _r32(mem, extent_cursor))          # dims_walk[4]
                    c = _r32(mem, desc_cursor_addr)
                    _w32(mem, desc_cursor_addr, c + 4)
                    _w32(mem, triple_mid, _r32(mem, c + 4))
                    c = _r32(mem, desc_cursor_addr)
                    _w32(mem, desc_cursor_addr, c + 4)
                    _w32(mem, dims_walk + 0x14, _r32(mem, c + 4))  # [5]
                    extent_cursor = _r32(mem, desc_cursor_addr) + 4
                    _w32(mem, desc_cursor_addr, _i32(extent_cursor))
                    product = _i32((_r32(mem, triple_mid)
                                    - _r32(mem, dims_walk + 0x10) + 1)
                                   * product)
                    counter = counter + 1
                    dims_walk = triple_mid
                    if not (counter < ndim):
                        break
            if item_size < 2:
                item_size = 1
            _w32(mem, item_rec_addr + 4, _i32(item_size * product))
            _w32(mem, cursor_addr, _i32(_r32(mem, cursor_addr) + 2))
            return 0
        # switch default (tag outside 1..10): native JA 0x459801
        return -0x3FFFFFD0  # native 0xc0000030
    return -0x3FFFFFD0      # native 0xc0000030


# Backward-compatible native aliases.
FUN_00459540 = descriptor_item_parse
