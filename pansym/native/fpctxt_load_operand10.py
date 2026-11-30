"""fpctxt_load_operand10 — polished from FUN_00479322 (Pansym98.exe @
0x479322).

Native address range: 0x479322 .. 0x47935a (exclusive end), 56 addresses,
5 basic blocks (Ghidra 12.2).
Native signature:  void FUN_00479322(undefined4 *param_1, int param_2,
                   int param_3)   [caller cleans 12 bytes of arguments]
Frame:             none (PUSH ESI / PUSH EDI only; args read off the stack)
Globals touched:   DAT_00607968 (10-byte struct, read-only fallback source)
Calls:             none
Callers:           fpieee_fill_operand (0x478fb6), fpieee_flt_filter
                   (0x478a80)

Translation notes:
- ESI = [ESP+0xc] after one push = param_2 (the record base pointer);
  [ESP+0x14] after two pushes = param_3; [ESP+0xc] after two pushes =
  param_1 (destination).  This matches Ghidra's decompiled param order.
- param_3 is recomputed as ((*(uint*)(param_2+4) >> 11) & 7) + param_3
  (SHR is a LOGICAL shift on the dword at param_2+4; the ADD wraps mod
  2**32 and JS tests the sign of the wrapped sum).
- The bounds test is signed: JS (param_3 < 0) or CMP EAX,8 / JGE
  (param_3 >= 8, i.e. 7 < param_3) selects the global fallback
  DAT_00607968; otherwise the source is param_2 + 0x62 - param_3*10
  (LEA EAX,[EAX+EAX*4]; SHL EAX,1 = *10; SUB ESI,EAX; ADD ESI,0x62).
- The copy is exactly 10 bytes: two MOVSD (dwords at +0,+4) plus one
  MOVSW (word at +8).  Both record and destination are modeled as P
  pointers (byte buffer + offset).
- DAT_00607968 is a process-global 10-byte record.  Per the per-module
  global convention it is modelled locally here; its native initial
  bytes are not present in the export artifacts -> UNRESOLVED initial
  content (a zero-filled placeholder is used; reconciled at
  integration).
- Interface note: the Ghidra pseudocode treats the destination fill as a
  value-producing helper, so this translation returns a P to the filled
  10 bytes (the destination, or DAT_00607968 on the fallback path) for
  the caller's _copy10 step.


Moved from the flat ``port_sync/FUN_00479322.py`` to
``pansym/native/fpctxt_load_operand10.py`` (deep-refactor step 29k,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_00479322.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations

import struct

_PTRS = {}                      # (id(buf), off) -> P : dword slot holding a ptr


class P:
    """Native pointer: (emulated buffer, byte offset)."""
    __slots__ = ("buf", "off")

    def __init__(self, buf, off=0):
        self.buf = buf
        self.off = off

    def __add__(self, n: int) -> "P":
        return P(self.buf, self.off + n)


def _i32(x: int) -> int:
    """Wrap to signed 32-bit, modelling x86 32-bit register arithmetic."""
    x &= 0xFFFFFFFF
    return x - 0x100000000 if x & 0x80000000 else x


def _ld32(p: P) -> int:
    """Dword read through a P; numeric (this record slot is never a ptr)."""
    v = _PTRS.get((id(p.buf), p.off))
    if v is not None:
        return v
    return struct.unpack_from('<i', p.buf, p.off)[0]


# Global at its native address.  10-byte fallback record; native initial
# content not available in the deterministic export -> UNRESOLVED: initial
# bytes of DAT_00607968 (placeholder zeros; see docstring).
DAT_00607968 = bytearray(10)   # @ 0x607968  10-byte fallback record


def fpctxt_load_operand10(dest: P, record_base: P, idx_adj: int) -> P:
    """Mirror of 0x479322..0x479359.

    dest:        P — destination (>= 10 bytes) — native `undefined4 *`.
    record_base: P — record base (>= 0x6c bytes for idx_adj == 0); the
                 source record family and the control dword at +4.
    idx_adj:     int32 index adjustment (native `int param_3`).
    Returns: P to the filled 10 bytes (always `dest`; on the fallback path
             the global's bytes are copied into dest first).
    """
    # 0x479327-0x479336: MOV EAX,[ESI+0x4]; SHR EAX,0xb; AND EAX,0x7;
    #                    ADD EAX,[ESP+0x14]   (param_3 recomputed)
    control = struct.unpack_from('<I', record_base.buf, record_base.off + 4)[0]
    idx = _i32(((control >> 11) & 7) + idx_adj)

    # 0x479337: JS 0x479348  (signed: idx < 0)
    # 0x479339-0x47933b: CMP EAX,0x8; JGE 0x479348  (idx >= 8)
    if idx < 0 or idx >= 8:
        # 0x479348: MOV ESI,0x607968   (fallback global source)
        src = P(DAT_00607968, 0)
    else:
        # 0x47933d-0x479345: LEA EAX,[EAX+EAX*4]; SHL EAX,0x1 (=*10);
        #                    SUB ESI,EAX; ADD ESI,0x62
        src = record_base + (0x62 - idx * 10)

    # 0x47934a-0x47934c: MOV EAX,[ESP+0xc] (param_1); MOV EDI,EAX
    # 0x47934d-0x479352: MOVSD x2 — copy dwords at +0 and +4
    dest.buf[dest.off:dest.off + 4] = src.buf[src.off:src.off + 4]
    dest.buf[dest.off + 4:dest.off + 8] = src.buf[src.off + 4:src.off + 8]
    # 0x479353: MOVSW — copy word at +8 (total copied: 10 bytes)
    dest.buf[dest.off + 8:dest.off + 10] = src.buf[src.off + 8:src.off + 10]

    # 0x479354-0x479358: POP EDI; POP ESI; RET
    return dest
