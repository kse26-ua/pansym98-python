"""format_token_serialize (FUN_004565c0) — FORRTL FORMAT-compiler token
serializer: state-table remapping, then fixed 12-byte or variable-length
token record emission into a growable work area (Pansym98.exe).

Native address range: 0x4565c0 .. 0x456760 (exclusive end), 416 addresses,
27 basic blocks (Ghidra 12.2).
Native signature:  int FUN_004565c0(int *param_1)   [cdecl]
Frame:             PUSH EBP; MOV EBP,ESP; PUSH ECX ([EBP-4] slot); PUSH
                   EBX/ESI/EDI
Globals touched:   DAT_0047b224 (0x47b224, signed-byte pair table:
                   [2i] max sub-state, [2i+1] next token code)
Calls:             FUN_004599d0 (0x4599d0, work-area grow realloc)
Callers:           0x455780 (format_statement_compiler)

Translation notes:
- Format-token serializer used by the FORMAT compiler
  format_statement_compiler.  `state` is the 9-dword state block:
    [0] write cursor ("PTR", buf, off)
    [1] capacity in 0x200-byte blocks
    [2] bytes used
    [3] token code (local_3c in the caller)
    [4] sub-state (local_38)
    [5] source dword (local_34; an int or a ("PTR", ...) cursor)
    [6] length / value (local_30)
    [7] flag (local_2c)
    [8] field byte (local_28)
- State-table step: when (char)g_token_state_pair_table[state[3]*2] <
  state[4], state[3] = (char)g_token_state_pair_table[state[3]*2+1]; the
  special pair (state[4] == 2 && state[7] == 1) maps sub-state 2 to 3; the
  token is rejected (return 0xC000003E = -0x3fffffc2) when the (possibly
  remapped) code is 0 or its table pair no longer matches state[4].
- The 0x47b224 byte-pair table was read from the binary via a targeted REA
  spot-check (evidence ev_2ac9f39b...): 62 bytes at 0x47b224 (pairs for
  token codes 0..0x1d; two spare bytes).
- Token 0x1c emits a variable-length record: byte0 = token code, byte1 =
  0, word at +2 = (short)state[6], then state[6] payload bytes copied from
  the state[5] source; the record size rounds state[6] (via the native
  & 0x80000003 signed-modulo-4 idiom) up to a multiple of 4 plus 4.  All
  other tokens emit a fixed 12-byte record: dword0 = (old & 0xffff0000) ^
  (code & 0xff), then field byte state[8] at bits 16..23, flag state[7] at
  bits 24..31, dword1 = state[5], dword2 = state[6].
- Growth: while capacity (blocks * 0x200) < used + needed, FUN_004599d0
  reallocs to (blocks + 1) * 0x200, preserving the used bytes; on its
  failure the error status is returned.


Moved from the flat ``port_sync/FUN_004565c0.py`` to
``pansym/runtime/forrtl/format_token_serialize.py`` (deep-refactor step 14,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_004565c0.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations

from pansym.native.heap import FUN_004599d0  # native 0x4599d0 (work-area grow)


def _i32(x: int) -> int:
    """Wrap to signed 32-bit, modelling x86 32-bit register arithmetic."""
    x &= 0xFFFFFFFF
    return x - 0x100000000 if x & 0x80000000 else x


def _u32(x: int) -> int:
    """Unsigned 32-bit view of a value."""
    return x & 0xFFFFFFFF


def _i8(x: int) -> int:
    """Wrap to signed 8-bit (MOVSX of a byte)."""
    x &= 0xFF
    return x - 0x100 if x & 0x80 else x


def _buf_base(p):
    """Normalize a ("PTR", buf, off) tuple / raw bytearray to (buf, off).

    Accepts both the 3-tuple ("PTR", buf, off) cursor shape and the
    bare (buf, off) 2-tuple."""
    if isinstance(p, tuple):
        if len(p) >= 3 and p[0] == "PTR":
            return p[1], p[2]
        return p[0], p[1]
    return p, 0


# State-transition byte-pair table at 0x47b224 (62 bytes observed; pairs
# for token codes 0..0x1d).  Read via targeted REA spot-check.
g_token_state_pair_table = bytearray((
    0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x02, 0x00, 0x01, 0x00, 0x02, 0x00, 0x02, 0x00, 0x02, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x1d, 0x01, 0x1e, 0x01,
    0x1f, 0x01, 0x21, 0x01, 0x22, 0x01, 0x25, 0x01, 0x26, 0x01, 0x28, 0x01,
    0x2a, 0x02, 0x00, 0x02, 0x00, 0x03, 0x00, 0x03, 0x20,
))


def format_token_serialize(state) -> int:
    """Mirror of 0x4565c0..0x45675f.

    state: 9-element list, the compile-state block (see docstring).
    Returns: 0, 0xC000003E (-0x3fffffc2) on a token-state mismatch, or the
    FUN_004599d0 realloc error.
    """
    # 0x4565d0-0x4565e7: state-table remapping
    if _i8(g_token_state_pair_table[state[3] * 2]) < state[4]:
        state[3] = _i8(g_token_state_pair_table[state[3] * 2 + 1])
    # 0x4565e7-0x4565f9: (sub-state 2 with flag 1) -> sub-state 3
    if state[4] == 2 and state[7] == 1:
        state[4] = 3
    rec_size = state[3]
    if rec_size == 0 or _i8(g_token_state_pair_table[rec_size * 2]) != state[4]:
        return -0x3FFFFFC2
    # 0x456603-0x456641: record size
    if rec_size == 0x1C:
        uVar4 = _u32(state[6]) & 0x80000003
        if _i32(uVar4) < 0:
            uVar4 = _u32(_u32(uVar4 - 1) | 0xFFFFFFFC) + 1
        rec_size = 0
        if uVar4 != 0:
            rec_size = 4 - uVar4
        rec_size = _u32(state[6]) + 4 + rec_size
    else:
        rec_size = 0xC
    # 0x456641-0x456694: grow the work area while it does not fit
    capacity = state[1]
    used = state[2]
    if capacity * 0x200 < used + rec_size:
        while True:
            _b0, _o0 = _buf_base(state[0])
            _pp = [("PTR", _b0, _u32(_o0) - _u32(used))]
            state[1] = capacity + 1
            capacity = FUN_004599d0((capacity + 1) * 0x200, _pp)
            if capacity != 0:
                return capacity
            used = state[2]
            _nb, _no = _buf_base(_pp[0])
            state[0] = ("PTR", _nb, _u32(_no) + _u32(used))
            capacity = state[1]
            if not (capacity * 0x200 < used + rec_size):
                break
    if state[3] != 0x1C:
        # 0x456694-0x4566ff: fixed 12-byte token record
        wbuf, woff = _buf_base(state[0])
        uVar8 = _u32(_ld32(wbuf, woff)) & 0xFFFF0000 ^ _u32(state[3]) & 0xFF
        _st32(wbuf, woff, uVar8)
        uVar4 = (_u32(state[8]) & 0xFF) << 0x10
        _st32(wbuf, woff, _u32(uVar4) | _u32(uVar8) & 0xFF00FFFF)
        _st32(wbuf, woff, _u32(state[7]) << 0x18 | uVar4 |
              _u32(uVar8) & 0xFFFF)
        _st32(wbuf, woff + 4, state[5])
        _st32(wbuf, woff + 8, state[6])
        _b, _o = _buf_base(state[0])
        state[0] = ("PTR", _b, _o + 0xC)
        state[2] = state[2] + 0xC
        state[3] = 0
        return 0
    # 0x4566ff-0x456759: variable-length token 0x1c record
    wbuf, woff = _buf_base(state[0])
    wbuf[woff] = _u32(state[3]) & 0xFF
    _st16(wbuf, woff + 2, state[6])
    wbuf[woff + 1] = 0
    puVar6 = woff + 4
    iVar5 = 0
    if 0 < state[6]:
        sbuf, soff = _buf_base(state[5])
        iVar9 = soff - puVar6
        while True:
            iVar5 = iVar5 + 1
            wbuf[puVar6] = wbuf[puVar6 + iVar9]
            puVar6 = puVar6 + 1
            if not (iVar5 < state[6]):
                break
    state[3] = 0
    _b, _o = _buf_base(state[0])
    state[0] = ("PTR", _b, _o + rec_size)
    state[2] = state[2] + rec_size
    return 0


def _ld32(buf, off: int) -> int:
    """Little-endian dword load."""
    return (buf[off] | (buf[off + 1] << 8) | (buf[off + 2] << 16) |
            (buf[off + 3] << 24))


def _st32(buf, off: int, val: int) -> None:
    """Little-endian dword store."""
    v = _u32(val)
    buf[off] = v & 0xFF
    buf[off + 1] = (v >> 8) & 0xFF
    buf[off + 2] = (v >> 16) & 0xFF
    buf[off + 3] = (v >> 24) & 0xFF


def _st16(buf, off: int, val: int) -> None:
    """Little-endian word store."""
    v = _u32(val)
    buf[off] = v & 0xFF
    buf[off + 1] = (v >> 8) & 0xFF


# Backward-compat alias: callers import the raw name.
FUN_004565c0 = format_token_serialize
