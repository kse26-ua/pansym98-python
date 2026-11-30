"""read — FORRTL read path (deep-refactor step 13 merge,
docs/refactor/ARCHITECTURE.md sections 2.2 and 2.10).

Record read support, input-editing dispatch helpers and the
input-edit converter family.  This module merges the collision-free
subset of the read family (AST-verified: the only shared top-level
names are the identical pure helpers _i32/_r32/_w16/_w32/_sbyte — no
per-module cell mirrors, no mutable state, no import cycles in the
collapsed top-level import graph).  Each original module docstring is
kept verbatim as a bare string literal at the head of its section; no
statement was edited, reordered within a section, or removed except
the duplicated ``from __future__ import annotations`` lines (only one
may head a module).

The colliding siblings moved as individual package modules under
``pansym/runtime/forrtl/`` per the collision rule (PROGRESS.md open
questions): record_read_driver (FUN_0045d200), unformatted block read
(FUN_00450220), open_unit_setup (FUN_00449050), input_edit_dispatch
(FUN_0045a4d0) and sequential_transfer_machine (FUN_004495b0) carry
per-module helper/cell copies that a merge would unify (_r32/_s32/_sb/
_w16 defs with differing bodies, _KERNEL32_RESULT) — and
sequential_transfer_machine would additionally close an import cycle
through FUN_0045a4d0 in the collapsed top-level import graph.
console_pipe_read (FUN_0045db00) carries its own _KERNEL32_RESULT.
Every flat source module is now a module-alias transition shim.
"""

from __future__ import annotations


# =====================================================================
# Section: FUN_0044ed80.py (moved verbatim; original docstring below)
# =====================================================================

"""namelist_group_name_read (FUN_0044ed80) — FORRTL NAMELIST group-name
reader (decodes items until the terminator code).

Native address range: 0x44ed80 .. 0x44ee22 (exclusive end), 162 addresses,
16 basic blocks (Ghidra 12.2).
Native signature:  int FUN_0044ed80(undefined1 param_1, undefined1 param_2,
                   undefined4 *param_3)   [cdecl]
Globals touched:   none (stack locals only).
Calls:             FUN_0044ae80 (0x44ae80), FUN_00459840 (0x459840).
Callers:           0x44ebd0 (namelist_write_entry).

Translation notes:
- NAMELIST group-name reader: repeatedly decodes one namelist item with
  FUN_00459840(&param_1, &param_2, local_1c, local_7c, &local_8) until the
  terminator item code (local_14 == 1).  Between terminator and first
  item, each entry must have 2 <= local_8 <= 0x47 and length 0xc; the
  0x38 (quoted) entries are unescaped through FUN_0044ae80 into local_c
  and stored from there, the others from *local_1c[0] (native stores
  *puVar3 -- local_1c[0] is a POINTER and is dereferenced; modelled by
  _deref32, UNRESOLVED callee-side shape).
- Stack-region cells: native local_1c[2] at EBP-0x18 is adjacent to
  local_14 (EBP-0x10) and local_10 (EBP-0xc); FUN_00459840's third
  argument (&local_1c) covers the whole region, so one flat 4-cell list
  `c1c` is used (c1c[0..1] = local_1c, c1c[2] = local_14, c1c[3] =
  local_10).  param_1/param_2 are native pass-by-reference cursor bytes;
  modelled as 1-element cells per the &param_1 / &param_2 semantics
  (FUN_00459840's on-disk signature carries an extra trailing mem
  argument -- integration discrepancy; the majority caller convention
  passes 5 arguments).
- The -0x3fffffd0 result is native 0xc0000030 (both compares are JLE /
  JGE on local_8: <= 1 or >= 0x48, matching the pseudocode's
  "< 2 || 0x47 <" test).
"""


from pansym.runtime.forrtl.units import FUN_0044ae80  # native 0x44ae80 (polished separately)
from pansym.runtime.forrtl.descriptor_item_signed_byte_step import FUN_00459840  # native 0x459840 (polished separately)
from pansym.runtime.forrtl.descriptor_item_signed_byte_step import _r32 as _sbb_r32, _w32 as _sbb_w32  # shared raw-mem cells


# --- raw-mem bridge for descriptor_item_signed_byte_step -------------------
# FUN_00459840 speaks the raw-mem model (every param is a native address,
# with a trailing `mem` mapping); this module's callers hold object-model
# cells.  Same bridging convention as the sibling FUN_0044b0f0
# (open-specifier dispatch): stage the cells into the image-backed arena,
# invoke the address-model callee, copy the mutations back.
from pansym.native.arena import image_arena as _image_arena
_SBB_ARENA = None
_P1_CELL = 0x25001000
_P2_CELL = 0x25001100
_REC_BASE = 0x25001200        # local_1c region: {ptr, ?, local_14, local_10}
_OUT_CELL = 0x25001300        # &local_8
_DIM_BASE = 0x25002000        # local_7c[96]
_P1_BLOCK = 0x25201000        # staged p1 iolist-block content (when a list)
_P2_BLOCK = 0x25201100        # staged p2 iolist-block content (when a list)


def _stage_cell(arena, cell: int, block_base: int, value) -> None:
    """Stage one cursor-cell content into `cell`.

    _Ref/int content is the raw pointer (image-served).  A list is a
    native iolist block passed by address (e.g. the CLOSE {6, &"DELETE",
    0} record): its dwords are staged at `block_base` and the cell
    receives the block address, matching the native &slot convention."""
    if isinstance(value, list):
        for i, v in enumerate(value):
            a = getattr(v, "addr", None)
            if isinstance(a, int):
                w = a & 0xFFFFFFFF
            elif isinstance(v, int):
                w = v & 0xFFFFFFFF
            else:
                w = 0
            _sbb_w32(arena, block_base + 4 * i, w)
        _sbb_w32(arena, cell, block_base)
    else:
        _sbb_w32(arena, cell, _cur_addr(value))


def _cur_addr(v) -> int:
    """Cursor cell content -> raw staged pointer (_Ref/int; else 0)."""
    a = getattr(v, "addr", None)
    if isinstance(a, int):
        return a & 0xFFFFFFFF
    if isinstance(v, int):
        return v & 0xFFFFFFFF
    return 0


def _signed_byte_step(p1, p2, c1c, local_7c, len8) -> int:
    """Bridge one native FUN_00459840 call through the arena image."""
    global _SBB_ARENA
    if _SBB_ARENA is None:
        _SBB_ARENA = _image_arena()
    arena = _SBB_ARENA
    _stage_cell(arena, _P1_CELL, _P1_BLOCK, p1[0])
    _stage_cell(arena, _P2_CELL, _P2_BLOCK, p2[0])
    for i in range(4):
        v = c1c[i]
        _sbb_w32(arena, _REC_BASE + 4 * i, v if isinstance(v, int) else 0)
    for i in range(96):
        v = local_7c[i]
        _sbb_w32(arena, _DIM_BASE + 4 * i, v if isinstance(v, int) else 0)
    status = FUN_00459840(_P1_CELL, _P2_CELL, _REC_BASE, _DIM_BASE,
                          _OUT_CELL, arena)
    p1[0] = _sbb_r32(arena, _P1_CELL)
    p2[0] = _sbb_r32(arena, _P2_CELL)
    # Object-valued token slots cannot be recreated from arena dwords;
    # preserve non-int content on copy-back (FUN_0044b0f0 policy).
    for i in range(4):
        if isinstance(c1c[i], int) or c1c[i] is None:
            c1c[i] = _sbb_r32(arena, _REC_BASE + 4 * i)
    for i in range(96):
        if isinstance(local_7c[i], int) or local_7c[i] is None:
            local_7c[i] = _sbb_r32(arena, _DIM_BASE + 4 * i)
    len8[0] = _sbb_r32(arena, _OUT_CELL)
    return status


def _deref32(v):
    """Native *puVar3 where puVar3 is a pointer cell written by
    FUN_00459840.  ("PTR", bytearray, offset) tuples are dereferenced as a
    little-endian dword; plain ints pass through (UNRESOLVED callee-side
    output shape; reconciled with the FUN_00459840 model)."""
    if isinstance(v, tuple) and len(v) == 3 and v[0] == "PTR":
        buf, off = v[1], v[2]
        return int.from_bytes(buf[off:off + 4], "little")
    return v


def namelist_group_name_read(param_1, param_2, param_3) -> int:
    """Mirror of 0x44ed80..0x44ee21.

    param_1/2: namelist cursor bytes (native pass-by-reference).
    param_3: 1-element out cell receiving the group-name dword
             (native *param_3 = *puVar3).
    Returns: int status (EAX); 0xc0000030 (-0x3fffffd0) on a malformed
             entry.
    """
    p1 = [param_1]
    p2 = [param_2]
    c1c = [0] * 4                 # local_1c[0..1], local_14, local_10
    local_7c = bytearray(96)      # native local_7c [96]
    len8 = [0]                    # native &local_8
    # 0x44ed8d-0x44edb1: iVar2 = FUN_00459840(&param_1, &param_2, local_1c,
    #                    local_7c, &local_8)
    iVar2 = _signed_byte_step(p1, p2, c1c, local_7c, len8)
    param_1 = p1[0]
    param_2 = p2[0]
    local_8 = len8[0]
    puVar1 = param_3
    if c1c[2] != 1:
        while iVar2 == 0:
            # 0x44edb8-0x44edc5: CMP local_8,1; JLE -> 0xc0000030;
            #                    CMP local_8,0x48; JGE -> 0xc0000030
            if (local_8 < 2) or (0x47 < local_8):
                return -0x3FFFFFD0
            puVar3 = c1c[0]
            if c1c[2] == 0x38:
                # 0x44edc7-0x44edd6: iVar2 = FUN_0044ae80(local_1c[0],
                #                    local_10, local_8, &local_c)
                outc = [0]
                iVar2 = FUN_0044ae80(c1c[0], c1c[3], local_8, outc)
                if iVar2 != 0:
                    return iVar2
                local_c = outc[0]
                puVar3 = ("VAL", local_c)
            # 0x44ede3-0x44ede8: CMP local_8,0xc; JNZ -> 0xc0000030
            if local_8 != 0xC:
                return -0x3FFFFFD0
            # 0x44edf4-0x44edf7: *puVar1 = *puVar3
            puVar1[0] = puVar3[1] if isinstance(puVar3, tuple) \
                and puVar3[0] == "VAL" else _deref32(puVar3)
            # 0x44edf7-0x44ee0b: iVar2 = FUN_00459840(...); if local_14==1
            #                    return iVar2
            iVar2 = _signed_byte_step(p1, p2, c1c, local_7c, len8)
            param_1 = p1[0]
            param_2 = p2[0]
            local_8 = len8[0]
            if c1c[2] == 1:
                return iVar2
    # 0x44ee1d: return iVar2
    return iVar2


# =====================================================================
# Section: FUN_0045ae50.py (moved verbatim; original docstring below)
# =====================================================================

"""checked_store_i8 (FUN_0045ae50) — FORRTL checked byte store (signed
range): if the status cell holds 0, verify `value` is the sign-extension
of its own low byte (native MOVSX(CL) == ECX view); on success store the
low byte at `byte_cell`, else zero the cell and set status 8.

Native address range: 0x45ae50 .. 0x45ae7a (exclusive end), 42 addresses,
5 basic blocks (Ghidra 12.2, body range 0x45ae50-0x45ae7a).
Native signature:  void FUN_0045ae50(int param_1,char *param_2,int *param_3)
                   [cdecl, plain RET — caller cleans]
Frame:            PUSH EBP; MOV EBP,ESP; ... POP EBP; RET
Caller:           input_edit_dispatch (0x45a4d0)
Calls:            none (leaf)

Translation notes (facts preserved from the literal translation):
- Pointers are modelled as native addresses (ints) into the caller-provided
  raw-memory mapping `mem` (address -> byte).
- 0x45ae5a-0x45ae60: guard is `*param_3 == 0` (JNZ to epilogue otherwise).
- 0x45ae62-0x45ae68: ECX = param_1; EDX = MOVSX(CL) — the low BYTE of
  param_1 sign-extended; the error block runs iff EDX != ECX, i.e. iff
  param_1 is not the sign-extension of its own low byte (native int32 view).
- Error block: *param_2 = 0 (byte store), *param_3 = 8, return.
- Success block: *param_2 = CL — the low byte of param_1, stored raw.
"""


import struct


def _i32(x: int) -> int:
    """Wrap to signed 32-bit, modelling x86 32-bit register arithmetic."""
    x &= 0xFFFFFFFF
    return x - 0x100000000 if x & 0x80000000 else x


def _r32(mem, addr: int) -> int:
    """Dword load (little-endian)."""
    return struct.unpack_from("<I", mem, addr)[0]


def _w32(mem, addr: int, val: int) -> None:
    """Dword store (little-endian)."""
    struct.pack_into("<I", mem, addr, val & 0xFFFFFFFF)


def checked_store_i8(value: int, byte_cell: int, status_cell: int, mem) -> None:
    """Mirror of 0x45ae50..0x45ae78.

    value: signed dword value (native ``int param_1``).
    byte_cell: native address of a byte cell (native ``char *param_2``).
    status_cell: native address of a dword status cell (native ``int *param_3``).
    mem: raw memory mapping (address -> byte).
    """
    value = _i32(value)

    # 0x45ae5a-0x45ae5c: MOV EAX,[EBP+0x10]; CMP dword [EAX],0;
    #                    JNZ 0x45ae78 (epilogue)
    if _r32(mem, status_cell) == 0:
        # 0x45ae62-0x45ae68: ECX = value; EDX = MOVSX(CL);
        #                    CMP EDX,ECX; JZ 0x45ae73 (store block)
        edx = _i32(value & 0xFF)
        edx = edx - 0x100 if edx & 0x80 else edx   # MOVSX of the low byte
        if edx != value:
            # 0x45ae6a-0x45ae71: *byte_cell = 0; *status_cell = 8; return
            mem[byte_cell] = 0
            _w32(mem, status_cell, 8)
            return
        # 0x45ae73-0x45ae76: *byte_cell = CL (low byte of value)
        mem[byte_cell] = value & 0xFF

    # 0x45ae78-0x45ae79: POP EBP; RET
    return


# Backward-compatible native aliases.
FUN_0045ae50 = checked_store_i8


# =====================================================================
# Section: FUN_0045ae80.py (moved verbatim; original docstring below)
# =====================================================================

"""checked_store_u8 (FUN_0045ae80) — FORRTL checked byte store (unsigned
range): if the status cell holds 0, verify `value` has no bits set outside
its low byte (native ECX == ECX & 0xff view); on success store the low
byte at `byte_cell`, else zero the cell and set status 8.

Native address range: 0x45ae80 .. 0x45aeaf (exclusive end), 47 addresses,
5 basic blocks (Ghidra 12.2, body range 0x45ae80-0x45aeaf).
Native signature:  void FUN_0045ae80(uint param_1,undefined1 *param_2,
                   int *param_3)   [cdecl, plain RET — caller cleans]
Frame:            PUSH EBP; MOV EBP,ESP; ... POP EBP; RET
Caller:           input_edit_dispatch (0x45a4d0)
Calls:            none (leaf)

Translation notes (facts preserved from the literal translation):
- Pointers are modelled as native addresses (ints) into the caller-provided
  raw-memory mapping `mem` (address -> byte).
- 0x45ae8a-0x45ae90: guard is `*param_3 == 0`.
- 0x45ae92-0x45ae99: EDX = ECX & 0xff (ZERO-extended low byte); the error
  block runs iff EDX != ECX, i.e. iff param_1 has any bit set outside the
  low byte (unsigned 32-bit view).
- Error block: *param_2 = 0, *param_3 = 8, return.
- Success block: *param_2 = CL — the low byte of param_1, stored raw.
"""


import struct


def _r32(mem, addr: int) -> int:
    """Dword load (little-endian)."""
    return struct.unpack_from("<I", mem, addr)[0]


def _w32(mem, addr: int, val: int) -> None:
    """Dword store (little-endian)."""
    struct.pack_into("<I", mem, addr, val & 0xFFFFFFFF)


def checked_store_u8(value: int, byte_cell: int, status_cell: int, mem) -> None:
    """Mirror of 0x45ae80..0x45aead.

    value: unsigned dword value (native ``uint param_1``).
    byte_cell: native address of a byte cell (native ``undefined1 *param_2``).
    status_cell: native address of a dword status cell (native ``int *param_3``).
    mem: raw memory mapping (address -> byte).
    """
    value &= 0xFFFFFFFF

    # 0x45ae8a-0x45ae8c: CMP dword [status_cell],0; JNZ 0x45aead (epilogue)
    if _r32(mem, status_cell) == 0:
        # 0x45ae92-0x45ae99: EDX = value & 0xff; CMP EDX,ECX;
        #                    JZ 0x45aea8 (store block)
        if (value & 0xFF) != value:
            # 0x45ae9b-0x45aea2: *byte_cell = 0; *status_cell = 8; return
            mem[byte_cell] = 0
            _w32(mem, status_cell, 8)
            return
        # 0x45aea8-0x45aeab: *byte_cell = CL (low byte of value)
        mem[byte_cell] = value & 0xFF

    # 0x45aead-0x45aeae: POP EBP; RET
    return


# Backward-compatible native aliases.
FUN_0045ae80 = checked_store_u8


# =====================================================================
# Section: FUN_0045aeb0.py (moved verbatim; original docstring below)
# =====================================================================

"""checked_store_i16 (FUN_0045aeb0) — FORRTL checked word store (signed
range): if the status cell holds 0, verify `value` is the sign-extension
of its own low word (native MOVSX(CX) == ECX view); on success store the
low word at `word_cell`, else zero the cell and set status 8.

Native address range: 0x45aeb0 .. 0x45aedd (exclusive end), 45 addresses,
5 basic blocks (Ghidra 12.2, body range 0x45aeb0-0x45aedd).
Native signature:  void FUN_0045aeb0(int param_1,short *param_2,int *param_3)
                   [cdecl, plain RET — caller cleans]
Frame:            PUSH EBP; MOV EBP,ESP; ... POP EBP; RET
Caller:           input_edit_dispatch (0x45a4d0)
Calls:            none (leaf)

Translation notes (facts preserved from the literal translation):
- Pointers are modelled as native addresses (ints) into the caller-provided
  raw-memory mapping `mem` (address -> byte).
- 0x45aeba-0x45aec0: guard is `*param_3 == 0`.
- 0x45aeC2-0x45aec8: ECX = param_1; EDX = MOVSX(CX) — the low WORD
  sign-extended; the error block runs iff EDX != ECX, i.e. iff param_1 is
  not the sign-extension of its own low word (native int32 view).
- Error block: *param_2 = 0 (word store), *param_3 = 8, return.
- Success block: *param_2 = CX — the low word of param_1, stored raw
  (native ``MOV word ptr [EDX],CX``; Ghidra renders the store as a short).
"""


import struct


def _i32(x: int) -> int:
    """Wrap to signed 32-bit, modelling x86 32-bit register arithmetic."""
    x &= 0xFFFFFFFF
    return x - 0x100000000 if x & 0x80000000 else x


def _r32(mem, addr: int) -> int:
    """Dword load (little-endian)."""
    return struct.unpack_from("<I", mem, addr)[0]


def _w32(mem, addr: int, val: int) -> None:
    """Dword store (little-endian)."""
    struct.pack_into("<I", mem, addr, val & 0xFFFFFFFF)


def _w16(mem, addr: int, val: int) -> None:
    """Word store (little-endian)."""
    struct.pack_into("<H", mem, addr, val & 0xFFFF)


def checked_store_i16(value: int, word_cell: int, status_cell: int, mem) -> None:
    """Mirror of 0x45aeb0..0x45aedb.

    value: signed dword value (native ``int param_1``).
    word_cell: native address of a word cell (native ``short *param_2``).
    status_cell: native address of a dword status cell (native ``int *param_3``).
    mem: raw memory mapping (address -> byte).
    """
    value = _i32(value)

    # 0x45aeba-0x45aebc: CMP dword [status_cell],0; JNZ 0x45aedb (epilogue)
    if _r32(mem, status_cell) == 0:
        # 0x45aec2-0x45aec8: ECX = value; EDX = MOVSX(CX);
        #                    CMP EDX,ECX; JZ 0x45aed5 (store block)
        edx = _i32(value & 0xFFFF)
        edx = edx - 0x10000 if edx & 0x8000 else edx   # MOVSX of the low word
        if edx != value:
            # 0x45aeca-0x45aed1: *word_cell = 0; *status_cell = 8; return
            _w16(mem, word_cell, 0)
            _w32(mem, status_cell, 8)
            return
        # 0x45aed5-0x45aed8: *word_cell = CX (low word of value)
        _w16(mem, word_cell, value & 0xFFFF)

    # 0x45aedb-0x45aedc: POP EBP; RET
    return


# Backward-compatible native aliases.
FUN_0045aeb0 = checked_store_i16


# =====================================================================
# Section: FUN_0045aee0.py (moved verbatim; original docstring below)
# =====================================================================

"""checked_store_u16 (FUN_0045aee0) — FORRTL checked word store (unsigned
range): if the status cell holds 0, verify `value` has no bits set outside
its low word (native ECX == ECX & 0xffff view); on success store the low
word at `word_cell`, else zero the cell and set status 8.

Native address range: 0x45aee0 .. 0x45af12 (exclusive end), 50 addresses,
5 basic blocks (Ghidra 12.2, body range 0x45aee0-0x45af12).
Native signature:  void FUN_0045aee0(uint param_1,undefined2 *param_2,
                   int *param_3)   [cdecl, plain RET — caller cleans]
Frame:            PUSH EBP; MOV EBP,ESP; ... POP EBP; RET
Caller:           input_edit_dispatch (0x45a4d0)
Calls:            none (leaf)

Translation notes (facts preserved from the literal translation):
- Pointers are modelled as native addresses (ints) into the caller-provided
  raw-memory mapping `mem` (address -> byte).
- 0x45aeea-0x45aef0: guard is `*param_3 == 0`.
- 0x45aef2-0x45aefa: EDX = ECX & 0xffff (ZERO-extended low word); the error
  block runs iff EDX != ECX, i.e. iff param_1 has any bit set outside the
  low word (unsigned 32-bit view).
- Error block: *param_2 = 0, *param_3 = 8, return.
- Success block: *param_2 = CX — the low word of param_1, stored raw.
"""


import struct


def _r32(mem, addr: int) -> int:
    """Dword load (little-endian)."""
    return struct.unpack_from("<I", mem, addr)[0]


def _w32(mem, addr: int, val: int) -> None:
    """Dword store (little-endian)."""
    struct.pack_into("<I", mem, addr, val & 0xFFFFFFFF)


def _w16(mem, addr: int, val: int) -> None:
    """Word store (little-endian)."""
    struct.pack_into("<H", mem, addr, val & 0xFFFF)


def checked_store_u16(value: int, word_cell: int, status_cell: int, mem) -> None:
    """Mirror of 0x45aee0..0x45af10.

    value: unsigned dword value (native ``uint param_1``).
    word_cell: native address of a word cell (native ``undefined2 *param_2``).
    status_cell: native address of a dword status cell (native ``int *param_3``).
    mem: raw memory mapping (address -> byte).
    """
    value &= 0xFFFFFFFF

    # 0x45aeea-0x45aeec: CMP dword [status_cell],0; JNZ 0x45af10 (epilogue)
    if _r32(mem, status_cell) == 0:
        # 0x45aef2-0x45aefa: EDX = value & 0xffff; CMP EDX,ECX;
        #                    JZ 0x45af0a (store block)
        if (value & 0xFFFF) != value:
            # 0x45aefc-0x45af03: *word_cell = 0; *status_cell = 8; return
            _w16(mem, word_cell, 0)
            _w32(mem, status_cell, 8)
            return
        # 0x45af0a-0x45af0d: *word_cell = CX (low word of value)
        _w16(mem, word_cell, value & 0xFFFF)

    # 0x45af10-0x45af11: POP EBP; RET
    return


# Backward-compatible native aliases.
FUN_0045aee0 = checked_store_u16


# =====================================================================
# Section: FUN_00462ee0.py (moved verbatim; original docstring below)
# =====================================================================

"""input_edit_to_double (FUN_00462ee0) — FORRTL input-edit wrapper that
converts a field to a double via the numeric-conversion engine
FUN_0046a250 (Pansym98.exe).

Native range: 0x00462ee0..0x00462f38.
Native signature (Ghidra):
    undefined4 FUN_00462ee0(undefined4 param_1, int param_2,
                            undefined4 param_3, undefined4 param_4,
                            uint param_5, double *param_6)
Callers: 0x0045a4d0 (input_edit_dispatch)
Callees: 0x0046a250 (FUN_0046a250, numeric-conversion engine; other slice)
Globals touched: none
UNRESOLVED: none
"""


import pansym.runtime.forrtl.parse_decimal_string_to_double as FUN_0046a250  # noqa: F401  (callee 0x0046a250)


def input_edit_to_double(param_1: int, param_2: int, param_3: int,
                         param_4: int, param_5: int, out_cell,
                         mem=None) -> int:
    """Mirror of 0x462ee0..0x462f37.

    If param_2 == 0 the 8-byte double slot `out_cell` is zeroed and 0 is
    returned.  Otherwise FUN_0046a250 is invoked with flags
    (param_5 | 0x400A0E0); its x87 result is stored to `out_cell` as a
    binary64 double (FSTP rounds the 80-bit intermediate once).  Returns 1
    if the callee overwrote the param_2 slot with a nonzero value, else 0.

    out_cell is a 1-element cell in the object model, or a native int
    address when the caller also passes `mem` (raw-memory form).
    """
    def _store(value: float) -> None:
        if mem is not None and isinstance(out_cell, int):
            import struct as _s
            for i, b in enumerate(_s.pack("<d", float(value))):
                mem[(out_cell + i) & 0xFFFFFFFF] = b
        else:
            out_cell[0] = float(value)

    # param_2 == 0  ->  JZ 0x00462f24
    if param_2 == 0:
        # *(undefined4 *)param_6 = 0; *((int)param_6 + 4) = 0;
        # zero the 8-byte double slot pointed to by param_6
        _store(0.0)
    else:
        # LEA ECX,[EBP+0xc]; LEA EDX,[EBP+0x10] : callee receives the
        # ADDRESSES of the param_2 / param_3 stack slots, so the call may
        # overwrite param_2 and param_3. Emulate pass-by-reference with a
        # mutable cell.
        cell3 = {"value": param_3}  # &param_3 : EBP+0x10 slot
        cell2 = {"value": param_2}  # &param_2 : EBP+0xc slot
        # stage the raw char buffer when the caller passed a native
        # address (the callee indexes buf like a char list)
        buf = param_1
        if isinstance(param_1, int) and mem is not None:
            n = param_2 if isinstance(param_2, int) and param_2 > 0 else 0
            buf = [mem.get((param_1 + i) & 0xFFFFFFFF, 0) & 0xFF
                   for i in range(n + 16)]
        # OR ECX,0x400a0e0 on param_5
        fVar1 = FUN_0046a250.FUN_0046a250(
            buf,
            param_2,
            (param_5 | 0x400A0E0) & 0xFFFFFFFF,  # uint OR with 0x400a0e0
            param_4,
            cell3["value"],
            cell3,          # &param_3 (UNRESOLVED alias: callee writes into these slots)
            cell2,          # &param_2
        )
        param_2 = cell2["value"]  # re-read slot after call (TEST EAX,EAX at 0x00462f2e)
        # FSTP double ptr [EAX] : store x87 80-bit result as double (binary64 rounding)
        _store(float(fVar1))
        if param_2 != 0:
            return 1
    return 0


FUN_00462ee0 = input_edit_to_double


# =====================================================================
# Section: FUN_00463aa0.py (moved verbatim; original docstring below)
# =====================================================================

"""input_edit_to_float (FUN_00463aa0) — FORRTL input-edit wrapper that
converts a field to a float via the numeric-conversion engine
FUN_0046d4c0 (Pansym98.exe).

Native range: 0x00463aa0..0x00463af1.
Native signature (Ghidra):
    undefined4 FUN_00463aa0(undefined4 param_1, int param_2,
                            undefined4 param_3, undefined4 param_4,
                            uint param_5, float *param_6)
Callers: 0x0045a4d0 (input_edit_dispatch)
Callees: 0x0046d4c0 (FUN_0046d4c0, numeric-conversion engine; other slice)
Globals touched: none
UNRESOLVED: none
"""


import pansym.runtime.forrtl.parse_decimal_string_to_float32 as FUN_0046d4c0  # noqa: F401  (callee 0x0046d4c0)


class _MemView:
    """Char view over the raw-memory form: the native param_1 is a byte
    pointer into `mem`; the callee indexes it from 0."""

    __slots__ = ("_mem", "_base")

    def __init__(self, mem, base: int):
        self._mem = mem
        self._base = base & 0xFFFFFFFF

    def __getitem__(self, i: int) -> int:
        return self._mem[(self._base + i) & 0xFFFFFFFF]


class _MemView:
    """Char view over the raw-memory form: the native param_1 is a byte
    pointer into `mem`; the callee indexes it from 0."""

    __slots__ = ("_mem", "_base")

    def __init__(self, mem, base: int):
        self._mem = mem
        self._base = base & 0xFFFFFFFF

    def __getitem__(self, i: int) -> int:
        return self._mem[(self._base + i) & 0xFFFFFFFF]


def input_edit_to_float(param_1: int, param_2: int, param_3: int,
                        param_4: int, param_5: int, out_cell,
                        mem=None) -> int:
    """Mirror of 0x463aa0..0x463af0.

    If param_2 == 0 the 4-byte float slot `out_cell` is zeroed and 0 is
    returned.  Otherwise FUN_0046d4c0 is invoked with flags
    (param_5 | 0x400A0E0); its x87 result is stored to `out_cell` as a
    binary32 float (FSTP rounds the 80-bit intermediate once).  Returns 1
    if the callee overwrote the param_2 slot with a nonzero value, else 0.

    out_cell is a 1-element cell in the object model, or a native int
    address when the caller also passes `mem` (raw-memory form).
    """
    def _store(value: float) -> None:
        if mem is not None and isinstance(out_cell, int):
            import struct as _s
            for i, b in enumerate(_s.pack("<f", float(value))):
                mem[(out_cell + i) & 0xFFFFFFFF] = b
        else:
            out_cell[0] = float(value)

    # param_2 == 0  ->  JZ 0x00463ae4
    if param_2 == 0:
        # *param_6 = 0.0 (float slot zeroed, 4 bytes)
        _store(0.0)
    else:
        # LEA ECX,[EBP+0xc]; LEA EDX,[EBP+0x10] : callee receives the
        # ADDRESSES of the param_2 / param_3 stack slots, so the call may
        # overwrite param_2 and param_3. Emulate pass-by-reference with a
        # mutable cell.
        cell3 = {"value": param_3}  # &param_3 : EBP+0x10 slot
        cell2 = {"value": param_2}  # &param_2 : EBP+0xc slot
        # OR ECX,0x400a0e0 on param_5
        buf = param_1
        if mem is not None and isinstance(param_1, int):
            buf = _MemView(mem, param_1)   # raw-memory form: byte* into mem
        fVar1 = FUN_0046d4c0.FUN_0046d4c0(
            buf,
            param_2,
            (param_5 | 0x400A0E0) & 0xFFFFFFFF,  # uint OR with 0x400a0e0
            param_4,
            cell3["value"],
            cell3,          # &param_3 (callee may write into this slot)
            cell2,          # &param_2
            0,              # param_8 decimal-point override: native reads
                            # stack residue; unreachable here because the
                            # OR'd flags (0x400A0E0) never set bit 0x10000
        )
        param_2 = cell2["value"]  # re-read slot after call (TEST EAX,EAX at 0x00463ae7)
        # FSTP float ptr [EAX] : store x87 80-bit result as float (binary32 rounding)
        _store(fVar1)  # float32 store; 80-bit -> binary32 rounding
        if param_2 != 0:
            return 1
    return 0


FUN_00463aa0 = input_edit_to_float


# =====================================================================
# Section: FUN_004642b0.py (moved verbatim; original docstring below)
# =====================================================================

"""validate_input_edit_flags (FUN_004642b0) — FORRTL input-edit flag validator:
argument-range check plus flag-mask probe (Pansym98.exe).

Native range: 0x004642b0..0x004642d2.
Native signature (Ghidra):
    byte FUN_004642b0(int param_1, uint param_2)
Callers: 0x004640a0 (parse_based_uint64), 0x00463fc0 (parse_decimal_int64)
Callees: -
Globals touched: none
UNRESOLVED: none

Semantics (exact, from asm: JGE 6; AND EAX,0xffffdfac; NEG EAX; SBB EAX,EAX;
AND EAX,0x4): returns 6 if flags_and_len < 0; otherwise 4 if
(flags & 0xFFFFDFAC) != 0 (NEG/SBB/AND idiom), else 0.  Note the mask test is
an AND (bits INSIDE 0xFFFFDFAC set -> 4), not a complement test.
"""


def validate_input_edit_flags(flags_and_len: int, flags: int) -> int:
    """Mirror of 0x4642b0..0x4642d1."""
    if flags_and_len < 0:
        return 6
    # AND EAX,0xffffdfac; NEG EAX; SBB EAX,EAX; AND EAX,0x4
    # -> 4 if (flags & 0xffffdfac) != 0, else 0
    return (-1 if (flags & 0xFFFFDFAC) != 0 else 0) & 4


FUN_004642b0 = validate_input_edit_flags


# =====================================================================
# Section: FUN_004642e0.py (moved verbatim; original docstring below)
# =====================================================================

"""skip_leading_blanks (FUN_004642e0) — FORRTL input-edit blank skipper:
advances the cursor past spaces (always) and tabs (only when flag bit 0 set)
(Pansym98.exe).

Native range: 0x004642e0..0x00464343.
Native signature (Ghidra):
    undefined4 FUN_004642e0(undefined4 *param_1, int *param_2, byte param_3)
Callers: 0x004640a0 (parse_based_uint64), 0x00463fc0 (parse_decimal_int64)
Callees: -
Globals touched: none
UNRESOLVED: none

Semantics: spaces are always skipped; a tab causes return 3 (with updated
*param_1 / *param_2) unless (param_3 & 1) is set, in which case tabs are
skipped too.

Modelling: param_1 / param_2 are by-address slots. Callers pass a mutable
cell dict {"value": ...}. *param_1 is a byte buffer; advancing the native
pointer is modelled by slicing the buffer (callers only read afterwards),
*param_2 by storing the new length.
"""


def skip_leading_blanks(buf_cell: dict, len_cell: dict, flags: int) -> int:
    """Mirror of 0x4642e0..0x464343 (see docstring).

    buf_cell/len_cell: mutable {"value": ...} cells for the by-address
    buffer pointer and length.  Returns 0 when the skip finished normally,
    3 when a tab was hit with flag bit 0 clear.
    """
    buf = buf_cell["value"]
    off = 0                       # pcVar2 = (char *)*param_1
    iVar1 = len_cell["value"]     # iVar1 = *param_2
    goto_done = False
    if 0 < iVar1:
        # outer: while ((*pcVar2 == ' ' || (*pcVar2 == '\t')))
        while buf[off] == 0x20 or buf[off] == 0x09:
            # inner space loop
            while buf[off] == 0x20:
                off += 1            # pcVar2 = pcVar2 + 1
                iVar1 = iVar1 - 1
                if iVar1 < 1:
                    goto_done = True
                    break
            if goto_done:
                break
            while True:
                if iVar1 < 1:
                    goto_done = True
                    break
                if buf[off] != 0x09:  # '\t'
                    break
                if (flags & 1) == 0:
                    # *param_1 = pcVar2; *param_2 = iVar1; return 3
                    buf_cell["value"] = buf[off:]
                    len_cell["value"] = iVar1
                    return 3
                off += 1
                iVar1 = iVar1 - 1
            if goto_done:
                break
            if iVar1 < 1:
                break
    # LAB_0046432a:
    buf_cell["value"] = buf[off:]
    len_cell["value"] = iVar1
    return 0


FUN_004642e0 = skip_leading_blanks


# =====================================================================
# Section: FUN_00464350.py (moved verbatim; original docstring below)
# =====================================================================

"""narrow_int64_to_int32 (FUN_00464350) — FORRTL signed 64->32 bit range
check and narrowing store (Pansym98.exe).

Native range: 0x00464350..0x0046437b.
Native signature (Ghidra):
    undefined4 FUN_00464350(int param_1, int param_2, int *param_3)
Callers: 0x00463f20 (input_edit_to_int32)
Callees: -
Globals touched: none
UNRESOLVED: none

Semantics: if the sign-extension high dword (param_1 >> 0x1f, i.e. the CDQ
result) equals param_2, the 64-bit value fits in 32 bits and the low dword
is stored; otherwise *param_3 = 0 and 8 is returned.
"""


def narrow_int64_to_int32(low_dword: int, high_dword: int, out_cell) -> int:
    """Mirror of 0x464350..0x46437a.

    out_cell: mutable 1-element sequence receiving the narrowed int32.
    Returns 0 on success, 8 on range overflow.
    """
    # asm: MOV ECX,param_1; MOV EAX,ECX; CDQ (EDX = sign extension of EAX:
    #      0xFFFFFFFF when the top bit is set, else 0);
    #      CMP EAX,ECX (always equal); CMP EDX,param_2; JZ store
    edx = 0xFFFFFFFF if (low_dword & 0x80000000) else 0   # CDQ result
    if edx == (high_dword & 0xFFFFFFFF):
        out_cell[0] = low_dword & 0xFFFFFFFF  # low dword store (int32 semantics)
        return 0
    out_cell[0] = 0
    return 8


FUN_00464350 = narrow_int64_to_int32


# =====================================================================
# Section: FUN_00464380.py (moved verbatim; original docstring below)
# =====================================================================

"""narrow_uint64_to_uint32 (FUN_00464380) — FORRTL unsigned 64->32 bit range
check and narrowing store (Pansym98.exe).

Native range: 0x00464380..0x004643aa.
Native signature (Ghidra):
    undefined4 FUN_00464380(undefined4 param_1, int param_2, undefined4 *param_3)
Callers: 0x00463f70 (input_edit_to_uint32)
Callees: -
Globals touched: none
UNRESOLVED: none

Semantics: if the high dword param_2 is 0, the low dword param_1 is stored;
otherwise *param_3 = 0, return 8.
(asm: XOR ECX,ECX; CMP EAX,EAX (always equal); CMP ECX,param_2; JZ store.)
"""


def narrow_uint64_to_uint32(low_dword: int, high_dword: int, out_cell) -> int:
    """Mirror of 0x464380..0x4643a9.

    out_cell: mutable 1-element sequence receiving the narrowed uint32.
    Returns 0 on success, 8 on range overflow.
    """
    if high_dword == 0:
        out_cell[0] = low_dword
        return 0
    out_cell[0] = 0
    return 8


FUN_00464380 = narrow_uint64_to_uint32


# =====================================================================
# Section: FUN_004643b0.py (moved verbatim; original docstring below)
# =====================================================================

"""input_edit_to_logical32 (FUN_004643b0) — FORRTL input-edit LOGICAL literal
parser, 32-bit result slot (Pansym98.exe).

Native range: 0x004643b0..0x004644af.
Native signature (Ghidra):
    undefined4 FUN_004643b0(int param_1, int param_2, uint param_3,
                            undefined4 *param_4)
Callers: 0x0045a4d0 (input_edit_dispatch)
Callees: -
Globals touched:
    0x004644b0: jump table (switch dispatch, dwords)
    0x004644c4: byte table (switch class per char), used via
                JMP dword ptr [EDX*4 + 0x4644b0] with
                DL = byte ptr [ECX + 0x4644c4]
UNRESOLVED: none

Parses a Fortran LOGICAL literal from param_1[0..param_2):
- param_3 == 0: optional blanks then '0'/'1' ('0' -> *param_4=1,
  '1' -> *param_4=0); anything else -> *param_4=0, return 1.
- param_3 & 0x6000000: T/t/.T/.t -> *param_4 = 0xffffffff; F/f/.F/.f ->
  *param_4 = 0; blanks skipped; other content -> *param_4=0, return 1.
Return codes: 0 ok, 1 bad literal, 4 bad flag, 6 bad length.
param_1 is modelled as a byte sequence; chars are read SIGNED (MOVSX).
Sibling: input_edit_to_logical64 (0x464520) for the 64-bit slot variant.
"""


def _sbyte(b: int) -> int:
    """Interpret a byte as a signed char (MOVSX)."""
    return b - 0x100 if b & 0x80 else b


def input_edit_to_logical32(buf, length: int, flags: int, out: list) -> int:
    """Mirror of 0x4643b0..0x4644af (see docstring).

    buf: byte sequence; length: field length; flags: edit flag word;
    out: 1-element mutable slot for the parsed logical value.
    """
    out[0] = 0
    if length != 0:
        if length < 0:
            return 6
        if flags < 0:  # (int)param_3 < 0
            return 4
        if flags == 0:
            i = 0
            if 0 < length:
                while True:
                    c = _sbyte(buf[i])
                    if c != 0x20:  # ' '
                        if c == 0x30:  # '0'
                            out[0] = 1
                            return 0
                        out[0] = 0
                        if c == 0x31:  # '1'
                            return 0
                        return 1
                    i = i + 1
                    if not (i < length):
                        break
            # switchD_00464453_caseD_21 (all blanks / no digits):
            out[0] = 0
            return 1
        if (flags & 0x6000000) != 0:
            i = 0
            if 0 < length:
                while True:  # LAB_0046443f switch loop
                    c = _sbyte(buf[i])
                    if c == 0x20:  # ' ' -> switchD_00464453_caseD_20
                        i = i + 1
                        if length <= i:
                            out[0] = 0
                            return 0
                        continue  # goto LAB_0046443f
                    elif c == 0x2E:  # '.'
                        if i == length + -1:
                            out[0] = 0  # caseD_21
                            return 1
                        c1 = _sbyte(buf[i + 1])
                        if (c1 != 0x54) and (c1 != 0x74):  # 'T' 't'
                            if (c1 == 0x46) or (c1 == 0x66):  # 'F' 'f'
                                break  # case 0x46/0x66: break
                            out[0] = 0  # caseD_21
                            return 1
                        out[0] = 0xFFFFFFFF  # case 0x54/0x74
                        return 0
                    elif c == 0x54 or c == 0x74:  # 'T' 't'
                        out[0] = 0xFFFFFFFF
                        return 0
                    elif c == 0x46 or c == 0x66:  # 'F' 'f'
                        break
                    else:  # default: caseD_21
                        out[0] = 0
                        return 1
            out[0] = 0
    return 0


FUN_004643b0 = input_edit_to_logical32


# =====================================================================
# Section: FUN_004640a0.py (moved verbatim; original docstring below)
# =====================================================================

"""parse_based_uint64 (FUN_004640a0) — FORRTL unsigned integer parser for an
arbitrary radix (2..16) with separator-class flag handling and 64-bit
overflow detection (Pansym98.exe).

Native range: 0x004640a0..0x00464227.
Native signature (Ghidra):
    int FUN_004640a0(int param_1, int param_2, int param_3, uint param_4,
                     ulonglong *param_5)
Callers: 0x0045a4d0 (input_edit_dispatch), 0x00463fc0 (parse_decimal_int64),
         0x00463f70 (input_edit_to_uint32)
Callees: 0x004700a0 (__allmul), 0x00470030 (__aulldiv),
         0x004642b0 (validate_input_edit_flags),
         0x004642e0 (skip_leading_blanks)
Globals touched:
    0x0047bbc0: DAT_0047bbc0 = 0xffffffff (low dword of 0xffffffffffffffff)
    0x0047bbc4: DAT_0047bbc4 = 0xffffffff (high dword of 0xffffffffffffffff)
UNRESOLVED: none

Notes:
- 64-bit values (accumulator, per-digit limit) are modelled as single Python
  ints masked to 64 bits; this is bit-exact for __aulldiv/__allmul/unsigned
  compares (ADD/ADC, SUB/SBB, CMP/JA/JC chains in the asm).
- param_5 is a 64-bit out slot (two dwords); modelled as a 2-element list
  [low_dword, high_dword], consistent with parse_decimal_int64 /
  input_edit_to_int32 / input_edit_to_uint32.
- skip_leading_blanks receives &param_1 / &param_2 (stack slots); modelled
  with mutable cell dicts.
- param_1 is modelled as a byte sequence; chars are read as SIGNED bytes
  (MOVSX in the asm).
- param_3 is the radix (2..16); param_4 carries the separator-class flag
  bits: 0x1 tabs allowed, 0x2 blanks-as-'0' allowed, 0x10 '_' allowed,
  0x40 blanks treated as digit '0'.
"""


from pansym.runtime.forrtl.read import validate_input_edit_flags  # native 0x4642b0
from pansym.runtime.forrtl.read import skip_leading_blanks        # native 0x4642e0

M64 = 0xFFFFFFFFFFFFFFFF  # 64-bit mask (CONCAT44(DAT_0047bbc4, DAT_0047bbc0))

DAT_0047BBC0 = 0xFFFFFFFF  # 0x0047bbc0
DAT_0047BBC4 = 0xFFFFFFFF  # 0x0047bbc4


def _sbyte(b: int) -> int:
    """Interpret a byte as a signed char (MOVSX)."""
    return b - 0x100 if b & 0x80 else b


def _aulldiv(a: int, b: int) -> int:
    """Unsigned 64-bit division (callee 0x00470030 __aulldiv)."""
    return (a & M64) // (b & M64)


def _allmul(a: int, b: int) -> int:
    """Signed 64x64 -> 64 multiply (callee 0x004700a0 __allmul);
    low 64 bits identical to unsigned multiply."""
    return (a * b) & M64


def parse_based_uint64(text, text_len: int, radix: int, flags: int,
                       out_cell) -> int:
    """Mirror of 0x4640a0..0x464226.

    text: byte sequence; text_len: its length; radix: 2..16; flags:
    separator-class bits (see module docstring); out_cell: 2-element
    [low_dword, high_dword] list receiving the parsed u64.
    Returns 0 on success; 3 on bad character, 5 on bad radix,
    6 on negative length, 8 on overflow; other codes from the callee chain.
    """
    iVar2 = radix
    iVar5 = radix >> 0x1F  # CDQ: sign extension of radix
    # uVar9 = __aulldiv(DAT_0047bbc0, DAT_0047bbc4, radix, iVar5)
    #   = 0xffffffffffffffff /u (int64)radix  : max representable quotient
    uVar9 = _aulldiv((DAT_0047BBC4 << 32) | DAT_0047BBC0,
                     ((iVar5 & 0xFFFFFFFF) << 32) | (iVar2 & 0xFFFFFFFF))
    uVar7 = flags
    # *(undefined4 *)param_5 = 0; *((int)param_5 + 4) = 0;
    out_cell[0] = 0
    out_cell[1] = 0
    iVar4 = validate_input_edit_flags(text_len, flags)
    if iVar4 == 0:
        if (iVar2 < 2) or (0x10 < iVar2):
            iVar4 = 5
        else:
            # skip_leading_blanks(&param_1, &param_2, uVar7) -- by-address slots
            cell1 = {"value": text}       # &param_1
            cell2 = {"value": text_len}   # &param_2
            iVar4 = skip_leading_blanks(cell1, cell2, uVar7)
            text = cell1["value"]
            text_len = cell2["value"]
            if iVar4 == 0:
                if text_len == 0:
                    return 0
                uVar10 = 0                 # 64-bit accumulator
                iVar4 = 0                  # read cursor
                uVar1 = 0                  # final value register
                if 0 < text_len:
                    while True:
                        iVar6 = iVar4 + 1
                        cVar3 = _sbyte(text[iVar4])
                        digit = None  # set when a digit value is produced
                        if cVar3 == 0x09:  # case '\t'
                            uVar7 = flags & 1
                        elif cVar3 == 0x20:  # case ' '
                            if (flags & 0x40) != 0:
                                cVar3 = ord('0')  # cVar3 = '0'
                                digit = (cVar3 - 0x30) & 0xFF  # -> LAB_00464198
                            else:
                                uVar7 = flags & 2
                        elif ord('0') <= cVar3 <= ord('9'):
                            digit = (cVar3 - 0x30) & 0xFF  # -> LAB_00464198
                        elif ord('A') <= cVar3 <= ord('F'):
                            digit = (cVar3 - 0x37) & 0xFF  # -> LAB_00464198
                        elif cVar3 == 0x5F:  # case '_'
                            uVar7 = flags & 0x10
                        elif ord('a') <= cVar3 <= ord('f'):
                            digit = (cVar3 - 0x57) & 0xFF  # -> LAB_00464198
                        else:  # default: goto switchD_00464160_caseD_a
                            return 3
                        if digit is None:
                            # separator classes: continue only if flag bit set
                            if uVar7 == 0:
                                return 3  # switchD_00464160_caseD_a
                            # goto LAB_004641e9
                        else:
                            # LAB_00464198: digit processing
                            cVar3 = _sbyte(digit)
                            uVar7 = cVar3 & 0xFFFFFFFF  # (uint)cVar3 (sign-extended char)
                            if iVar2 <= cVar3:  # CMP ESI,ECX / JGE (signed)
                                return 3
                            if cVar3 < 0:  # TEST AL,AL / JL
                                return 3
                            if uVar9 < uVar10:  # unsigned 64 compare
                                return 8
                            # uVar10 = __allmul(radix, iVar5, uVar10)
                            uVar10 = _allmul(
                                ((iVar5 & 0xFFFFFFFF) << 32) | (iVar2 & 0xFFFFFFFF),
                                uVar10)
                            # limit64 = 0xffffffffffffffff - (longlong)(int)uVar7
                            #   (SUB ESI,EAX / SBB ECX,EDX with CDQ of digit)
                            sext64 = uVar7 if uVar7 < 0x80000000 else uVar7 - 0x100000000
                            limit64 = (M64 - sext64) & M64
                            if limit64 < uVar10:  # unsigned 64 compare
                                return 8
                            # uVar10 = uVar10 + (longlong)(int)uVar7  (ADD/ADC)
                            uVar10 = (uVar10 + sext64) & M64
                        # LAB_004641e9:
                        iVar4 = iVar6
                        if not (iVar6 < text_len):
                            break
                    # puVar8 = param_5; uVar1 = uVar10;
                    uVar1 = uVar10
                # *puVar8 = uVar1  (64-bit store as two dwords)
                out_cell[0] = uVar1 & 0xFFFFFFFF
                out_cell[1] = (uVar1 >> 32) & 0xFFFFFFFF
                return 0
    return iVar4


FUN_004640a0 = parse_based_uint64


# =====================================================================
# Section: FUN_00463f70.py (moved verbatim; original docstring below)
# =====================================================================

"""input_edit_to_uint32 (FUN_00463f70) — FORRTL input-edit wrapper that parses
an unsigned base-N field into a 32-bit integer (Pansym98.exe).

Native range: 0x00463f70..0x00463fbb.
Native signature (Ghidra):
    void FUN_00463f70(undefined4 param_1, undefined4 param_2,
                      undefined4 param_3, undefined4 param_4,
                      undefined4 *param_5)
Callers: 0x0045a4d0 (input_edit_dispatch)
Callees: 0x004640a0 (parse_based_uint64),
         0x00464380 (narrow_uint64_to_uint32)
Globals touched: none
UNRESOLVED: none
"""


from pansym.runtime.forrtl.read import parse_based_uint64     # native 0x4640a0
from pansym.runtime.forrtl.read import narrow_uint64_to_uint32  # native 0x464380


def input_edit_to_uint32(param_1: int, param_2: int, param_3: int,
                         param_4: int, out_cell) -> None:
    """Mirror of 0x463f70..0x463fba.

    out_cell: mutable 1-element sequence receiving the narrowed uint32.
    On a parse error out_cell[0] is zeroed (native stores *param_5 = 0).
    """
    # local_c at EBP-0x8 (8-byte slot: local_c, local_8), passed by address.
    # Modelled as a 2-element list [low_dword, high_dword].
    parsed = [0, 0]
    status = parse_based_uint64(param_1, param_2, param_3, param_4, parsed)
    if status == 0:
        narrow_uint64_to_uint32(parsed[0], parsed[1], out_cell)
        return
    # *param_5 = 0
    out_cell[0] = 0
    return


FUN_00463f70 = input_edit_to_uint32


# =====================================================================
# Section: FUN_00463fc0.py (moved verbatim; original docstring below)
# =====================================================================

"""parse_decimal_int64 (FUN_00463fc0) — FORRTL signed decimal (radix-10)
integer parser with optional sign, the -2^63 corner case, and overflow
detection (Pansym98.exe).

Native range: 0x00463fc0..0x0046409f.
Native signature (Ghidra):
    int FUN_00463fc0(char *param_1, int param_2, undefined4 param_3, int *param_4)
Callers: 0x0045a4d0 (input_edit_dispatch), 0x00463f20 (input_edit_to_int32)
Callees: 0x004640a0 (parse_based_uint64),
         0x004642b0 (validate_input_edit_flags),
         0x004642e0 (skip_leading_blanks)
Globals touched:
    0x0047bbb8: DAT_0047bbb8 = 0xffffffff (low dword of INT64_MAX constant)
    0x0047bbbc: DAT_0047bbbc = 0x7fffffff (high dword of INT64_MAX constant)
UNRESOLVED: none

Notes:
- out_cell points to a 64-bit result stored as two dwords (out_cell[0] low,
  out_cell[1] high); modelled as a 2-element list.
- skip_leading_blanks receives &param_1 and &param_2 (stack slots); it may
  update them. Modelled with mutable cell dicts.
"""


from pansym.runtime.forrtl.read import parse_based_uint64          # native 0x4640a0
from pansym.runtime.forrtl.read import validate_input_edit_flags   # native 0x4642b0
from pansym.runtime.forrtl.read import skip_leading_blanks         # native 0x4642e0

DAT_0047BBB8 = 0xFFFFFFFF  # 0x0047bbb8
DAT_0047BBBC = 0x7FFFFFFF  # 0x0047bbbc


def parse_decimal_int64(text, text_len: int, flags: int, out_cell) -> int:
    """Mirror of 0x463fc0..0x46409e.

    text: byte sequence; text_len: its length; flags: separator-class bits
    forwarded to parse_based_uint64; out_cell: 2-element
    [low_dword, high_dword] list receiving the parsed signed int64.
    Returns 0 on success; 8 on overflow (out_cell zeroed);
    other codes from the callee chain.
    """
    uVar3 = flags
    bVar2 = False                     # sign flag: text carried a '-'
    # *out_cell = 0; out_cell[1] = 0;
    out_cell[0] = 0
    out_cell[1] = 0
    iVar5 = validate_input_edit_flags(text_len, flags)
    if iVar5 == 0:
        # skip_leading_blanks(&param_1, &param_2, uVar3) -- by-address slots
        cell1 = {"value": text}       # &param_1
        cell2 = {"value": text_len}   # &param_2
        iVar5 = skip_leading_blanks(cell1, cell2, uVar3)
        text = cell1["value"]
        text_len = cell2["value"]
        if iVar5 == 0:
            if text_len != 0:
                if text[0] == 0x2B:  # '+'
                    text = text[1:]
                    text_len = text_len - 1
                elif text[0] == 0x2D:  # '-'
                    text = text[1:]
                    text_len = text_len - 1
                    bVar2 = True
                iVar5 = parse_based_uint64(text, text_len, 10, uVar3, out_cell)
                if iVar5 != 0:
                    return iVar5
                iVar5 = out_cell[1]   # high dword
                iVar1 = out_cell[0]   # low dword
                if iVar5 < 0:  # (iVar5 < 1) && (iVar5 < 0) ; high dword negative
                    # ADD EDX,0x1 / ADC EDI,0x0 on the INT64_MAX constant
                    # (0x7fffffffffffffff + 1 == -2^63 as unsigned 64)
                    edx = (DAT_0047BBB8 + 1) & 0xFFFFFFFF
                    edi = (DAT_0047BBBC + (1 if DAT_0047BBB8 != 0 else 0)) & 0xFFFFFFFF
                    # carry chain: (uint)(0xfffffffe < DAT_0047bbb8) == 1 here
                    if ((not bVar2)
                            or (iVar1 != edx)
                            or (iVar5 != edi)):
                        out_cell[0] = 0
                        out_cell[1] = 0
                        return 8
                elif bVar2:
                    # NEG EAX; ADC ECX,0x0; NEG ECX  (64-bit negate)
                    out_cell[0] = (-iVar1) & 0xFFFFFFFF
                    out_cell[1] = (-(iVar5 + (1 if iVar1 != 0 else 0))) & 0xFFFFFFFF
            iVar5 = 0
    return iVar5


FUN_00463fc0 = parse_decimal_int64


# =====================================================================
# Section: FUN_00463f20.py (moved verbatim; original docstring below)
# =====================================================================

"""input_edit_to_int32 (FUN_00463f20) — FORRTL input-edit wrapper that parses
a signed decimal field into a 32-bit integer (Pansym98.exe).

Native range: 0x00463f20..0x00463f67.
Native signature (Ghidra):
    void FUN_00463f20(undefined4 param_1, undefined4 param_2,
                      undefined4 param_3, undefined4 *param_4)
Callers: 0x0045a4d0 (input_edit_dispatch)
Callees: 0x00463fc0 (parse_decimal_int64), 0x00464350 (narrow_int64_to_int32)
Globals touched: none
UNRESOLVED: none
"""


from pansym.runtime.forrtl.read import parse_decimal_int64   # native 0x463fc0
from pansym.runtime.forrtl.read import narrow_int64_to_int32  # native 0x464350


def input_edit_to_int32(param_1: int, param_2: int, param_3: int,
                        out_cell) -> None:
    """Mirror of 0x463f20..0x463f66.

    out_cell: mutable 1-element sequence receiving the narrowed int32.
    On a parse error out_cell[0] is zeroed (native stores *param_4 = 0).
    """
    # local_c at EBP-0x8 (8-byte slot: local_c, local_8), passed by address.
    # Modelled as a 2-element list [low_dword, high_dword].
    parsed = [0, 0]
    status = parse_decimal_int64(param_1, param_2, param_3, parsed)
    if status == 0:
        narrow_int64_to_int32(parsed[0], parsed[1], out_cell)
        return 0        # native EAX: 0x464350 narrows and returns 0
    # *param_4 = 0
    out_cell[0] = 0
    return status       # native EAX: the 0x463fc0 status


FUN_00463f20 = input_edit_to_int32
