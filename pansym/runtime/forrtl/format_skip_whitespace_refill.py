"""format_skip_whitespace_refill (FUN_00453f10) — FORRTL format-buffer
whitespace skipper: qword-at-a-time scan over ' '/'\\t'/'\\n' with buffer
refill through FUN_0045d200 and the comma-peek pre-refill dance.

Native address range: 0x453f10 .. 0x45411b (exclusive end), 523 addresses,
41 basic blocks (Ghidra 12.2).
Native signature:  int FUN_00453f10(int param_1,int param_2)   [cdecl]
Frame:             PUSH EBP; MOV EBP,ESP; SUB ESP,0x8 (local_4 = status,
                   [EBP-8] = saved bound); PUSH EBX/ESI/EDI.
Globals touched:   none.
Calls:             format_cursor_backscan (0x453df0), FUN_0045d200,
                   FUN_0046f6e0 (__aullshr).
Callers:           0x4533a0 (format_token_dispatch), 0x453e10
                   (wseq_scale_factor_skip).

Translation notes:
- Format-buffer whitespace skipper: param_1 is the unit cb (_UCB of
  FUN_00458cb0); param_2 the iVar2 dword table block.  cb[0x11c] bit
  0x4000000 is cleared on entry.  When cb+0x2c (cursor) has reached
  cb+0x34 (bound) the buffer is refilled through FUN_0045d200 — preceded
  by the comma-peek dance (when cb[0x11c] bit 0x4000000: table flags
  |= 0x4000000 and, unless flag 0x10000, *format_cursor_backscan(cursor)
  == ',' sets flag 0x10000).  A refill error is stored to *(param_2+0x14)
  and returned; otherwise cb[0x90]++, cb[0x11c] &= 0xfff7ffff and table
  flags |= 0x100000.
- The scan itself is a qword-at-a-time loop (native: aligned load of 8
  bytes at cursor & ~7, FUN_0046f6e0/__aullshr pre-shifts by (cursor&7)*8
  then by 8 per step, counting 8-(cursor&7) chars in the first qword):
  bytes 0x20/0x09/0x0a are skipped; any other byte lands at LAB_00454066
  path — cursor = qword_base + (8 - remaining), and when that position
  is below the bound the function sets cb[0x11c] |= 0x4000000 and
  returns 0 (LAB_00454100), otherwise it refills and restarts the scan.
  Running past the bound without finding a non-whitespace byte also
  refills and restarts.
- The Ghidra pseudocode for this function is mangled (unresolved
  __aullshr() calls, removed unreachable blocks); this translation
  follows the assembly listing block-by-block as reconstructed from the
  jump targets.


Moved from the flat ``port_sync/FUN_00453f10.py`` to
``pansym/runtime/forrtl/format_skip_whitespace_refill.py`` (deep-refactor step 14,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_00453f10.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations

from pansym.runtime.forrtl.format_cursor_backscan import format_cursor_backscan  # native 0x453df0 (this batch)
from pansym.runtime.forrtl.record_read_driver import FUN_0045d200  # native 0x45d200 (pending)


def _u32(x: int) -> int:
    return x & 0xFFFFFFFF


def _i32(x: int) -> int:
    x &= 0xFFFFFFFF
    return x - 0x100000000 if x & 0x80000000 else x


def _ptr_add(p, n: int):
    if isinstance(p, tuple) and len(p) == 3 and p[0] == "PTR":
        return ("PTR", p[1], p[2] + n)
    raise TypeError(f"UNRESOLVED pointer arithmetic on: {p!r}")


def _byte_at(p) -> int:
    if isinstance(p, tuple) and len(p) == 3 and p[0] == "PTR":
        return p[1][p[2]]
    raise TypeError(f"UNRESOLVED byte read on: {p!r}")


def _ptr_lt(a, b) -> bool:
    if (isinstance(a, tuple) and isinstance(b, tuple)
            and a[0] == "PTR" and b[0] == "PTR" and a[1] is b[1]):
        return a[2] < b[2]
    raise TypeError(f"UNRESOLVED pointer comparison: {a!r} < {b!r}")


def _tg32(tab, off: int) -> int:
    return _u32(tab[off >> 2])


def _ts32(tab, off: int, val: int) -> None:
    tab[off >> 2] = _u32(val)


def _mk_ptr(cur, off: int):
    """Rebase a ("PTR", buf, _) cursor to an absolute buffer offset."""
    return ("PTR", cur[1], off)


def _load_qword(cur, aligned_off: int) -> int:
    """Native qword load [cursor_buf + aligned_off] as a Python int."""
    buf = cur[1]
    return int.from_bytes(buf[aligned_off:aligned_off + 8], "little")


def _aullshr(v: int, n: int) -> int:
    """FUN_0046f6e0 / __aullshr: 64-bit logical shift right (native
    value in EDX:EAX, count in CL, result back in EAX low dword)."""
    return (v & 0xFFFFFFFFFFFFFFFF) >> (n & 0x3F)


def _refill(cb, tab):
    """Native refill blocks 0x453f5e/0x454066: comma-peek + FUN_0045d200.

    Returns the FUN_0045d200 status (stored to *(tab+0x14) by the
    caller on error)."""
    if (cb.get32(0x11C) & 0x4000000) != 0:
        f = _tg32(tab, 0x20) | 0x4000000
        _ts32(tab, 0x20, f)
        if (f & 0x10000) == 0:
            pc = format_cursor_backscan(cb.get_ptr(0x2C))
            if _byte_at(pc) == 0x2C:                # native ','
                _ts32(tab, 0x20, _tg32(tab, 0x20) | 0x10000)
    status = FUN_0045d200(cb)
    if status != 0:
        _ts32(tab, 0x14, status)
        return status
    cb.set32(0x90, _i32(cb.get32(0x90)) + 1)
    cb.set32(0x11C, _u32(cb.get32(0x11C)) & 0xFFF7FFFF)
    _ts32(tab, 0x20, _tg32(tab, 0x20) | 0x100000)
    return 0


_WS = (0x20, 0x09, 0x0A)


def format_skip_whitespace_refill(cb, tab) -> int:
    """Mirror of 0x453f10..0x45411a.

    cb: unit cb (_UCB).  tab: iVar2 dword table block.  Returns 0 or
    a FUN_0045d200 error status.
    """
    status_out = 0                             # native [EBP-4] = local_4
    cb.set32(0x11C, _u32(cb.get32(0x11C)) & 0xFBFFFFFF)
    cur0 = cb.get_ptr(0x2C)
    bound0 = cb.get_ptr(0x34)
    if not _ptr_lt(cur0, bound0):
        # 0x453f3e: initial refill
        status_out = _refill(cb, tab)
        if status_out != 0:
            return status_out
    while True:
        # 0x453fb8: (re)start the qword scan
        cur = cb.get_ptr(0x2C)
        uVar6 = cur[2] & 7                 # native cursor & 7
        base = cur[2] - uVar6              # native aligned qword base
        q = _aullshr(_load_qword(cur, base), uVar6 * 8)
        iVar3 = 8 - uVar6                  # native ESI = 8 - EDI
        found = False
        if iVar3 > 0:
            # 0x453fe0: first (partial) qword
            while True:
                c = q & 0xFF
                if c not in _WS:
                    found = True           # -> 0x454063
                    break
                q = _aullshr(q, 8)         # native __aullshr count 8
                iVar3 = iVar3 - 1
                if iVar3 <= 0:
                    break                  # -> 0x454014
        if not found:
            # 0x454014: advance to the next aligned qword
            base = base + 8
            if _ptr_lt(_mk_ptr(cur, base), cb.get_ptr(0x34)):
                # 0x454024 / 0x45402e: full-qword loop
                while True:
                    q = _load_qword(cur, base)
                    iVar3 = 8
                    hit = False
                    while True:
                        c = q & 0xFF
                        if c not in _WS:
                            hit = True       # -> 0x454063
                            break
                        q = _aullshr(q, 8)
                        iVar3 = iVar3 - 1
                        if iVar3 <= 0:
                            break
                    if hit:
                        found = True
                        break
                    base = base + 8
                    if not _ptr_lt(_mk_ptr(cur, base), cb.get_ptr(0x34)):
                        break                # -> 0x454066 (refill)
        if found:
            # 0x454063: cursor = base + (8 - remaining)
            new_off = base + (8 - iVar3)
            cb.set_ptr(0x2C, _mk_ptr(cur, new_off))
            if _ptr_lt(_mk_ptr(cur, new_off), cb.get_ptr(0x34)):
                # 0x454100: cb[0x11c] |= 0x4000000; return status_out (0)
                cb.set32(0x11C, _u32(cb.get32(0x11C)) | 0x4000000)
                return status_out
        # 0x454066: refill and restart the scan
        status_out = _refill(cb, tab)
        if status_out != 0:
            return status_out


# Backward-compat alias: earlier polished modules import the raw name.
FUN_00453f10 = format_skip_whitespace_refill
