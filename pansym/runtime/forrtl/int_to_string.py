"""int_to_string (FUN_004467f0) — Fortran internal-formatted-write
(ENCODE) entry: fetches the unit control block for unit -5 (0xfffffffb),
packs the flag word into cb+0x118/0x11c/0x120, builds the iolist record,
converts the decode source, and calls the ENCODE format executor
encode_write_engine (FUN_00446c90).

Native address range: 0x4467f0 .. 0x446c90 (exclusive end), 1184 addresses,
37 basic blocks (Ghidra 12.2).
Native signature:  uint FUN_004467f0(undefined4 param_1, uint param_2,
                   undefined4 param_3, undefined4 param_4, int param_5,
                   uint param_6)   [cdecl, 6 args]
Frame:             PUSH EBP; MOV EBP,ESP; SUB ESP,0x74; PUSH EBX/ESI/EDI
                   locals: local_78[24] @ EBP-0x74, local_18 @ EBP-0x14,
                   local_14 @ EBP-0x10, local_10 @ EBP-0xc, local_c @ EBP-0x8,
                   local_8 @ EBP-0x4 (control-block pointer, Ghidra names)
Globals touched:   s_unknown_004839e0 (0x4839e0), s_..._004839e8 (0x4839e8),
                   s_ENCODE_00483a0c (0x483a0c), s_..._00483a14 (0x483a14)
                   — string addresses stored into the unit control block
Calls:             unit_control_block_acquire (0x458cb0); error_report_basic
                   (0x456760); error_semantics_dispatch (0x456790);
                   format_statement_compiler (0x455780);
                   descriptor_item_parse (0x459540); heap_block_allocate
                   (0x459990); encode_write_engine (0x446c90, this batch)
Caller:            FUN_004014c7 (dxf_write_3dface_coords, polished — it
                   imports this module's FUN_004467f0 as int_to_string and
                   _Ref as the shared address-marker model)

Translation notes (facts preserved from the literal translation):
- Registry-canonical name int_to_string (DXF group-code writer homonym);
  the native body is the forrtl ENCODE entry described above.
- Control-block convention: the cb is the _UCB produced by
  unit_control_block_acquire (FUN_00458cb0, bytearray + ptrs dict);
  dword/byte fields are accessed through the shared helpers imported
  from wseq_lis_acquire (FUN_0044c790); pointer fields hold
  ("PTR", bytearray, offset) 3-tuples.
- The 21-dword side table at cb+0x48 (aliased at cb+0x4c) is modelled by
  `_table21` below: unit_control_block_create stores a
  ("side-blk cursor", dword-list) 2-tuple at both slots for unit -5, and
  the wseq sibling stores the bare list at +0x4c; `_table21` unwraps
  either shape and creates a zeroed table when the slot is empty
  (native allocates it during unit setup; UNRESOLVED for units whose
  creator is outside this slice).
- cb+0x7c aux record: `_AuxRec7C` (bytes +0x1e/+0x1f as f1e/f1f flags,
  dword +0x0c as the related-unit cb pointer fc) — attribute shape
  matching the duck-typed access in record_carriage_control_flush
  (FUN_004544c0) and unit_aux_record_maintain (FUN_00459020).
- All the cb bit inserts are 32-bit ops; shifts/masks mirrored literally
  from the listing (SHR is logical on the uint param_2; NEG/SBB builds
  -(uint)(param_2 < 0) & param_6).
- The local_14 / local_c at 0x446af1-0x446b08 are clamped to 0 when
  negative (TEST/JGE, XOR self).
- local_14 / local_c uses CDQ;IDIV (signed, truncate toward zero) —
  modelled with _idiv32; native INT_MIN/-1 would trap, noted.
- The 8/6 datatype branches are identical in the native code (two separate
  basic-block copies at 0x446bf0 and 0x446c24); kept as two literal blocks.
- descriptor_item_parse is called with the majority 4-arg cell-list
  convention (cursor cell, desc-cursor cell, item-rec cell list, dims
  area list); the on-disk module exposes a 5-arg mem-based signature —
  integration discrepancy, same note as FUN_0044cde0.


Moved from the flat ``port_sync/FUN_004467f0.py`` to
``pansym/runtime/forrtl/int_to_string.py`` (deep-refactor step 17b,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_004467f0.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations

from pansym.runtime.forrtl.wseq_lis_acquire import (  # same-slice sibling (owns the shared helpers)
    _g32, _s32, _g8, _s8, _gptr, _sptr,
    _ptr_off, _ptr_buf, _ptr_add,
    _u32, _i32, _Ref,
)
# unit_control_block_acquire is imported lazily inside int_to_string:
# FUN_00458cb0 transitively needs FUN_00448e20 (pending polish in a later
# batch), same lazy convention as wseq_lis_acquire (FUN_0044c790).
from pansym.runtime.forrtl.error_report_basic import error_report_basic  # native 0x456760
from pansym.runtime.forrtl.error_semantics_dispatch import error_semantics_dispatch  # native 0x456790
from pansym.runtime.forrtl.format_statement_compiler import format_statement_compiler  # native 0x455780
from pansym.runtime.forrtl.descriptor_item_parse import descriptor_item_parse  # native 0x459540
from pansym.native.heap import heap_block_allocate  # native 0x459990
from pansym.runtime.forrtl.encode_write_engine import encode_write_engine  # native 0x446c90 (this batch)


class _Ref:
    """Opaque native address marker (string literal in .rdata) — the
    shared address-marker model exported for raw importers
    (FUN_00401000 / FUN_004014c7)."""

    __slots__ = ("addr", "note")

    def __init__(self, addr, note=""):
        self.addr = addr
        self.note = note

    def __repr__(self):
        return f"_Ref(0x{self.addr:08x})"


def _idiv32(a: int, b: int) -> int:
    """x86 IDIV: signed 32-bit division truncated toward zero.

    (Native would raise #DE on INT_MIN/-1 or /0; the call site is
    guarded by a TEST ECX,ECX / JZ in the native code.)
    """
    q = abs(a) // abs(b)
    if (a < 0) != (b < 0):
        q = -q
    return q


class _AuxRec7C:
    """Aux record reached via cb+0x7c.

    Native layout: byte +0x1e (pending-write flag), byte +0x1f
    (postponement flag), dword +0x0c (related-unit cb pointer).
    Attribute shape shared with the FUN_004544c0 / FUN_00459020
    duck-typed access.
    """

    __slots__ = ("f1e", "f1f", "fc")

    def __init__(self):
        self.f1e = 0
        self.f1f = 0
        self.fc = None

    # byte-offset subscript interop (read-path modules address the aux
    # record through the raw cb+0x7c pointer, native *(rec+off)).
    def __getitem__(self, off: int):
        if off == 0x1E:
            return self.f1e
        if off == 0x1F:
            return self.f1f
        if off == 0x0C:
            return self.fc if self.fc is not None else 0
        return 0

    def __setitem__(self, off: int, val) -> None:
        if off == 0x1E:
            self.f1e = val
        elif off == 0x1F:
            self.f1f = val
        elif off == 0x0C:
            self.fc = val

    # _UCB-style accessors (raw-mem modules reach the aux record through
    # cb+0x7c with get8/set8/get32 calls; same offset map as subscripts).
    def get8(self, off: int) -> int:
        return int(self[off]) & 0xFF

    def set8(self, off: int, val) -> None:
        self[off] = val

    def get32(self, off: int) -> int:
        return self[off] if isinstance(self[off], int) else 0

    def set32(self, off: int, val) -> None:
        self[off] = val


def _table21(cb) -> list:
    """The 21-dword side table at cb+0x48 (aliased at cb+0x4c).

    unit_control_block_create stores ("side-blk cursor", dword-list) at
    both slots for unit -5; the wseq sibling stores the bare list at
    +0x4c.  Unwrap either shape; create a zeroed table when absent.
    """
    p = _gptr(cb, 0x48)
    if p is None:
        p = _gptr(cb, 0x4C)
    if p is None:
        blk = [0] * 0x15
        _sptr(cb, 0x48, (None, blk))
        return blk
    if isinstance(p, tuple) and len(p) == 2 and isinstance(p[1], list):
        return p[1]
    return p


# String literals stored into the control block (contents per Ghidra names).
S_UNKNOWN_004839E0 = _Ref(0x4839E0, "unknown")
S_INT_ENCO_004839E8 = _Ref(0x4839E8, "Internal Formatted Write or ENCODE")
S_ENCODE_00483A0C = _Ref(0x483A0C, "ENCODE")
S_INT_FW_00483A14 = _Ref(0x483A14, "Internal Formatted Write")


def int_to_string(param_1, param_2: int, param_3, param_4, param_5,
                  param_6: int) -> int:
    """Mirror of 0x4467f0..0x446c8f.

    param_1:   iolist head (opaque; passed through).
    param_2:   uint control flags (native `uint`).
    param_3/4: decode-source descriptors for descriptor_item_parse.
    param_5:   value-record pointer (native `int`).
    param_6:   uint, only used when param_2 bit31 is set.
    Returns: uint status (EAX).
    """
    # 0x4467f6-0x446806: unit_control_block_acquire(-5, &cb, param_1, 2)
    from pansym.runtime.forrtl.unit_control_block_acquire import unit_control_block_acquire  # lazy: its chain needs FUN_00448e20 (pending polish)
    local_8_out = [None]
    uVar2 = unit_control_block_acquire(-5, local_8_out, param_1, 2)
    cb = local_8_out[0]
    # 0x44680b: MOV EBX,[EBP+0xc] (param_2)
    uVar3 = _u32(param_2)
    # 0x446812-0x446813: TEST EAX,EAX; JZ 0x446837
    if uVar2 != 0:
        # 0x446815-0x446817: TEST BL,1; JZ 0x446825
        if uVar3 & 1:
            # 0x446819-0x44681e: AND EAX,0xffff; epilogue
            return uVar2 & 0xFFFF
        # 0x446825-0x44682f: error_report_basic(EAX, 2, -5, s_unknown)
        error_report_basic(uVar2, 2, -5, S_UNKNOWN_004839E0)

    # ---- pack param_2 flags into cb+0x118 (0x446837..0x446851) ----
    _s32(cb, 0x118, ((uVar3 & 1) << 0x13) | (_u32(_g32(cb, 0x118)) & 0xFFF7FFFF))
    _s32(cb, 0x118, ((uVar3 & 2) << 0x13) | (_u32(_g32(cb, 0x118)) & 0xFFEFFFFF))
    _s32(cb, 0x118, ((uVar3 & 0x80) << 0xF) | (_u32(_g32(cb, 0x118)) & 0xFFBFFFFF))
    # ---- cb+0x11c (0x446851..0x4468e5) ----
    _s32(cb, 0x11C, (uVar3 >> 10 & 0x100) | (_u32(_g32(cb, 0x11C)) & 0xFFFFFEFF))
    f11c = _u32(_g32(cb, 0x11C))
    _s32(cb, 0x11C, f11c ^ ((f11c ^ (uVar3 >> 8)) & 0xC000))
    f11c = _u32(_g32(cb, 0x11C))
    _s32(cb, 0x11C, f11c ^ ((f11c ^ (uVar3 >> 8)) & 0x10000))
    f11c = _u32(_g32(cb, 0x11C))
    _s32(cb, 0x11C, f11c ^ ((f11c ^ (uVar3 >> 5)) & 0x100000))
    f11c = _u32(_g32(cb, 0x11C))
    _s32(cb, 0x11C, ((f11c ^ uVar3) & 0x8000000) ^ f11c)
    # 0x4468b0-0x4468b8: NEG/SBB mask -> uVar2 = (param_2 bit31 ? param_6 : 0)
    uVar2 = (0xFFFFFFFF if (uVar3 & 0x80000000) != 0 else 0) & _u32(param_6)
    f11c = _u32(_g32(cb, 0x11C))
    _s32(cb, 0x11C, f11c ^ ((f11c ^ (uVar3 >> 5)) & 0x200000))
    _s32(cb, 0x11C, ((uVar3 & 0x8000000) << 1) | (_u32(_g32(cb, 0x11C)) & 0xEFFFFFFF))
    # ---- cb+0x120 (0x4468e5..0x44693d) ----
    _s32(cb, 0x120, (uVar3 >> 0x13 & 0x200) | (_u32(_g32(cb, 0x120)) & 0xFFFFFDFF))
    _s32(cb, 0x120, (uVar3 >> 0x11 & 0x400) | (_u32(_g32(cb, 0x120)) & 0xFFFFFBFF))
    _s32(cb, 0x120, (uVar3 >> 0x12 & 0x800) | (_u32(_g32(cb, 0x120)) & 0xFFFFF7FF))
    _s32(cb, 0x120, (uVar3 >> 0x10 & 0x2000) | (_u32(_g32(cb, 0x120)) & 0xFFFFDFFF))
    _s32(cb, 0x120, (uVar2 & 1) << 0x12 | (_u32(_g32(cb, 0x120)) & 0xFFFBFFFF))
    _s32(cb, 0x120, (uVar2 & 2) << 0xE | (_u32(_g32(cb, 0x120)) & 0xFFFF7FFF))
    _s32(cb, 0x120, (uVar2 & 0xC) << 0x13 | (_u32(_g32(cb, 0x120)) & 0xFF9FFFFF))

    # 0x44693d-0x44693f: cb[0x50] = s_Internal_Formatted_Write_or_ENCO
    _sptr(cb, 0x50, S_INT_ENCO_004839E8)

    # 0x446940-0x446952: table = cb+0x48; STOSD.REP 0x15 dwords = 0;
    #                    table[0] = cb (the cb itself)
    piVar1 = _table21(cb)
    for i in range(0x15):
        piVar1[i] = 0
    piVar1[0] = cb

    # 0x446953-0x446955: TEST BL,8; JZ 0x446ace
    if (uVar3 & 8) == 0:
        # 0x446ace-0x446ad1: table[2] = param_5  ([ESI+0x8])
        piVar1[2] = param_5
    else:
        # 0x446957-0x446963: format_statement_compiler(param_5, &param_2)
        p2_out = [uVar3]
        iVar4 = format_statement_compiler(param_5, p2_out)
        uVar3 = _u32(p2_out[0])
        # 0x446968-0x446969: TEST EAX,EAX; JZ 0x446abb
        if iVar4 != 0:
            # 0x44696e-0x44697a: error_semantics_dispatch(1, EAX, EAX, cb)
            return error_semantics_dispatch(1, iVar4, iVar4, cb)
        # 0x446abb-0x446ac5: table[2] = new param_2; table[0x13] |= 0x2000000
        piVar1[2] = uVar3
        piVar1[0x13] = _u32(piVar1[0x13]) | 0x2000000

    # 0x446ad4-0x446ae6: descriptor_item_parse(param_3, param_4, &local_18,
    #                    local_78) — 4-arg cell-list convention (see
    #                    module docstring)
    decode_area = [0] * 24           # @ EBP-0x74  (Ghidra local_78[24])
    local_18 = 0                     # @ EBP-0x14
    local_14 = 0                     # @ EBP-0x10
    local_10 = 0                     # @ EBP-0xc
    local_c = 0                      # @ EBP-0x8
    out_18 = [0]
    iVar4 = descriptor_item_parse(param_3, param_4, out_18, decode_area)
    local_18 = out_18[0]
    # 0x446aeb-0x446aec: TEST EAX,EAX; JNZ 0x446b67
    if iVar4 == 0:
        # 0x446af1-0x446af7: local_14 clamp at 0 (TEST; JGE skip)
        if local_14 < 0:
            local_14 = 0
        # 0x446af9-0x446aff: local_c clamp at 0
        if local_c < 0:
            local_c = 0
        # 0x446b01-0x446b04: CMP [EBP-0xc],5; JNZ 0x446b23
        if local_10 == 5:
            # 0x446b0a-0x446b16: cb[0xb0] = local_14; cb[0x50] = s_ENCODE
            _s32(cb, 0xB0, local_14)
            _sptr(cb, 0x50, S_ENCODE_00483A0C)
        else:
            # 0x446b1f-0x446b2b: cb[0xb0] = local_c; cb[0x50] = s_Int_Fmt_Wr
            _s32(cb, 0xB0, local_c)
            _sptr(cb, 0x50, S_INT_FW_00483A14)
        # 0x446b2e-0x446b39: cb[0x6c] = local_18; cb[0x88] = local_14
        _sptr(cb, 0x6C, local_18)
        _s32(cb, 0x88, local_14)
        # 0x446b3e-0x446b4c: heap_block_allocate(cb[0x88], 0, &cb+0x28)
        out28 = [None]
        iVar4 = heap_block_allocate(_g32(cb, 0x88), 0, out28)
        # 0x446b51-0x446b52: TEST EAX,EAX; JZ 0x446b7e
        if iVar4 == 0:
            # native wrote the fresh ("PTR", bytearray, 0) cursor into the
            # cb+0x28 slot
            _sptr(cb, 0x28, out28[0])
            # 0x446b7e-0x446b9b: memcpy cb[0x28] <- cb[0x6c], count cb[0x88]
            n = _u32(_g32(cb, 0x88))
            src = _gptr(cb, 0x6C)
            dst = _gptr(cb, 0x28)
            sbuf, soff = _ptr_buf(src), _ptr_off(src)
            dbuf, doff = _ptr_buf(dst), _ptr_off(dst)
            for _ in range(n >> 2):
                dbuf[doff:doff + 4] = sbuf[soff:soff + 4]
                doff += 4
                soff += 4
            for _ in range(n & 3):
                dbuf[doff:doff + 1] = sbuf[soff:soff + 1]
                doff += 1
                soff += 1
            # 0x446b9c-0x446ba5: cb[0x2c] = cb[0x28] (pointer copy)
            _sptr(cb, 0x2C, _gptr(cb, 0x28))
            # 0x446ba6-0x446bb2: cb[0x34] = cb[0xb0] + cb[0x2c]
            _sptr(cb, 0x34, _ptr_add(_gptr(cb, 0x2C), _i32(_g32(cb, 0xB0))))
            # 0x446bb3-0x446bb6: cb[0x38] = cb[0x2c] (pointer copy)
            _sptr(cb, 0x38, _gptr(cb, 0x2C))
            # 0x446bb7-0x446bd1: fill cb[0xb0] bytes at cb[0x2c] with 0x20
            fill_buf, fill_off = _ptr_buf(_gptr(cb, 0x2C)), _ptr_off(_gptr(cb, 0x2C))
            n = _u32(_g32(cb, 0xB0))
            for _ in range(n >> 2):
                fill_buf[fill_off:fill_off + 4] = b"\x20\x20\x20\x20"
                fill_off += 4
            for _ in range(n & 3):
                fill_buf[fill_off:fill_off + 1] = b"\x20"
                fill_off += 1
            # 0x446bd1-0x446c24: if local_78[0] == 8 -> 0x446c0e block
            if decode_area[0] == 8:
                # 0x446c0e-0x446c22: TEST local_c; JZ zero-block
                if local_c == 0:
                    # 0x446c09: cb[0x94] = 0; cb[0xb4] = 0
                    _s32(cb, 0x94, 0)
                    _s32(cb, 0xB4, 0)
                else:
                    # 0x446bf0-0x446c07: CDQ; IDIV local_c
                    _s32(cb, 0x94, _idiv32(local_14, local_c))
                    _s32(cb, 0xB4, local_c)
            elif decode_area[0] == 6:
                # 0x446c24-0x446c68 (identical second copy in the native code)
                if local_c == 0:
                    _s32(cb, 0x94, 0)
                    _s32(cb, 0xB4, 0)
                else:
                    _s32(cb, 0x94, _idiv32(local_14, local_c))
                    _s32(cb, 0xB4, local_c)
            else:
                # 0x446c68-0x446c6f: cb[0x94] = 1
                _s32(cb, 0x94, 1)
            # 0x446c70-0x446c82: encode_write_engine(param_1, param_3, param_4)
            uVar3 = encode_write_engine(param_1, param_3, param_4)
            return uVar3

    # 0x446b67-0x446b73 (error fall-through): error_semantics_dispatch(
    #                    1, EAX, EAX, cb)
    uVar3 = error_semantics_dispatch(1, iVar4, iVar4, cb)
    return uVar3


# Backward-compatible native alias (FUN_004014c7 imports FUN_004467f0).
FUN_004467f0 = int_to_string
