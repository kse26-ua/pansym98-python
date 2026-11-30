"""format_token_dispatch (FUN_004533a0) — FORRTL format-cursor token
dispatcher (namelist/format semantic scan) over the cb[0x2c]/cb[0x34]
cursor/bound pair.

Native address range: 0x4533a0 .. 0x453642 (exclusive end), 674 addresses,
68 basic blocks (Ghidra 12.2).
Native signature:  void FUN_004533a0(int param_1,int param_2)   [cdecl]
Frame:             PUSH EBP; MOV EBP,ESP; PUSH EBX/ESI/EDI.
Globals touched:   none.
Calls:             FUN_00453f10, FUN_00453df0, format_value_scan.
Callers:           0x4536e0, 0x452cd0.

Translation notes:
- Format-cursor token dispatcher (namelist/format semantic scan):
  param_1 is the unit cb (_UCB of FUN_00458cb0); param_2 the record kind.
  iVar2 = cb[0x4c] dword table block (tab[off>>2]); pcVar7 is a char*
  cursor OVER the format buffer — modelled as ("PTR", bytearray, off);
  cb+0x2c (current cursor) and cb+0x34 (scan bound) are pointer slots via
  cb.get_ptr/cb.set_ptr; native `*(cb+0x2c) +/- 1` is cursor advance/
  retreat, `pcVar7[-1]`/`pcVar7[1]` are _byte_at reads at offset -1/+1.
- Loop: iVar5 = FUN_00453f10(cb, iVar2); 0xc0000018 (-0x3fffffe8) ->
  table flags |= 1 and return.  Otherwise switch on *pcVar7 ('\\n', '"',
  '\\'', '(', ')', ',', '.', '/', 'T'/'F'/'t'/'f', default joins the
  caseD_b group).  '(' / '.' / T/F with cb[0x11c] bit 0x100 and
  param_2 == 0x38 divert to caseD_b; '(' also errors 0xc000003b when
  flags hold 0x1000 or 0x10.  ')' chains into caseD_b per the flag word.
- caseD_b: without the namelist pair (cb[0x11c]&0x100, param_2==0x38)
  it just sets flag bit 8; with it, digits are scanned forward to the
  bound cb[0x34], and a '*' other than at the very first position falls
  back to the bit-8 path, otherwise flags |= 0x2004020 and the cursor
  retreats one (native reads *pcVar7 even at the bound — an over-read
  preserved as-is).
- ',' handles repeat/scale-factor syntax with the pcVar7[-1] == ','/'*'
  lookahead and the FUN_00453df0 backward-whitespace re-scan (its EAX
  return is the decremented cursor, per its asm).
- Loop tail: while table flag 0x20000 is set it is cleared, the cursor
  advances one and FUN_00453f10 re-fills; on exit with flag bit 1 clear
  format_value_scan(param_1) runs before returning.


Moved from the flat ``port_sync/FUN_004533a0.py`` to
``pansym/runtime/forrtl/format_token_dispatch.py`` (deep-refactor step 14,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_004533a0.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations

from pansym.runtime.forrtl.format_skip_whitespace_refill import FUN_00453f10  # native 0x453f10 (pending)
from pansym.runtime.forrtl.format_cursor_backscan import FUN_00453df0  # native 0x453df0 (pending)
from pansym.runtime.forrtl.format_value_scan import format_value_scan  # native 0x4536e0 (this batch)


def _u32(x: int) -> int:
    """Unsigned 32-bit view of a value."""
    return x & 0xFFFFFFFF


def _i32(x: int) -> int:
    """Wrap to signed 32-bit, modelling x86 32-bit register arithmetic."""
    x &= 0xFFFFFFFF
    return x - 0x100000000 if x & 0x80000000 else x


def _ptr_add(p, n: int):
    """Native pointer + integer offset (keeps ("PTR", buf, off) shape)."""
    if isinstance(p, tuple) and len(p) == 3 and p[0] == "PTR":
        return ("PTR", p[1], p[2] + n)
    if isinstance(p, int):
        return _i32(p + n)
    raise TypeError(f"UNRESOLVED pointer arithmetic on: {p!r}")


def _byte_at(p) -> int:
    """Native *p for the char* cursor cell (first byte)."""
    if isinstance(p, tuple) and len(p) == 3 and p[0] == "PTR":
        return p[1][p[2]]
    if isinstance(p, (bytearray, bytes)):
        return p[0]
    raise TypeError(f"UNRESOLVED byte read on: {p!r}")


def _ptr_lt(a, b) -> bool:
    """Native cursor comparison pcVar7 < bound (same buffer)."""
    if (isinstance(a, tuple) and isinstance(b, tuple)
            and a[0] == "PTR" and b[0] == "PTR" and a[1] is b[1]):
        return a[2] < b[2]
    raise TypeError(f"UNRESOLVED pointer comparison: {a!r} < {b!r}")


def _tg32(tab, off: int) -> int:
    return _u32(tab[off >> 2])


def _ts32(tab, off: int, val: int) -> None:
    tab[off >> 2] = _u32(val)


def format_token_dispatch(param_1, param_2: int) -> None:
    """Mirror of 0x4533a0..0x453641.

    param_1: unit cb (_UCB).  param_2: record kind (int).  Returns None
    (native void); all effects are on cb fields and the table block.
    """
    iVar2 = param_1.get_ptr(0x4C)          # native *(int*)(param_1 + 0x4c)
    iVar5 = FUN_00453f10(param_1, iVar2)
    while True:                            # do { ... } while (true)
        if iVar5 == -0x3FFFFFE8:           # native 0xc0000018
            _ts32(iVar2, 0x20, _tg32(iVar2, 0x20) | 1)
            return
        pcVar7 = param_1.get_ptr(0x2C)     # native *(char**)(param_1 + 0x2c)
        c = _byte_at(pcVar7)
        uVar6 = None
        if c == 0x0A:                      # native '\n'
            if _i32(iVar2[0x10 >> 2]) < 1:
                uVar6 = _tg32(iVar2, 0x20) | 0x20000
            else:
                _ts32(iVar2, 0x20, _tg32(iVar2, 0x20) | 1)
                # goto LAB_004535d6
                uVar6 = "535d6"
        elif c == 0x22:                    # native '"'
            uVar6 = _tg32(iVar2, 0x20) | 0x804020
        elif c == 0x27:                    # native '\''
            uVar6 = _tg32(iVar2, 0x20) | 0x4020
        elif c == 0x28:                    # native '('
            if ((param_1.get32(0x11C) & 0x100) != 0) and (param_2 == 0x38):
                uVar6 = _case_d_b(param_1, param_2, iVar2, pcVar7)
            else:
                uVar6 = _tg32(iVar2, 0x20)
                if ((uVar6 & 0x1000) != 0) or ((uVar6 & 0x10) != 0):
                    _ts32(iVar2, 0x14, 0xC000003B)   # LAB_00453614
                    return
                uVar6 = (uVar6 & 0xFFFEFFFF) | 0x21010
        elif c == 0x29:                    # native ')'
            uVar6 = _case_close_paren(param_1, param_2, iVar2, pcVar7)
        elif c == 0x2C:                    # native ','
            uVar6 = _case_comma(param_1, iVar2, pcVar7)
        elif c == 0x2E:                    # native '.'
            if ((param_1.get32(0x11C) & 0x100) != 0) and (param_2 == 0x38):
                uVar6 = _case_d_b(param_1, param_2, iVar2, pcVar7)
            else:
                cVar1 = _byte_at(_ptr_add(pcVar7, 1))   # native pcVar7[1]
                if cVar1 in (0x54, 0x74, 0x46, 0x66):  # T t F f
                    _ts32(iVar2, 0x20, _tg32(iVar2, 0x20) | 2)
                    param_1.set_ptr(0x2C, _ptr_add(pcVar7, 1))
                    uVar6 = "535d6"
                else:
                    uVar6 = _lab_004535ce(iVar2)
        elif c == 0x2F:                    # native '/'
            _ts32(iVar2, 0x20, _tg32(iVar2, 0x20) | 0x200)
            return
        elif c in (0x46, 0x54, 0x66, 0x74):  # F T f t
            if ((param_1.get32(0x11C) & 0x100) != 0) and (param_2 == 0x38):
                uVar6 = _case_d_b(param_1, param_2, iVar2, pcVar7)
            else:
                uVar6 = _tg32(iVar2, 0x20) | 2
        else:
            uVar6 = _case_d_b(param_1, param_2, iVar2, pcVar7)
        if uVar6 == "535d6":
            pass                           # goto LAB_004535d6
        elif uVar6 == "ret":
            return
        else:
            _ts32(iVar2, 0x20, uVar6)      # native *(iVar2+0x20) = uVar6
        # LAB_004535d6
        if (_tg32(iVar2, 0x20) & 0x20000) == 0:
            if (_tg32(iVar2, 0x20) & 1) == 0:
                format_value_scan(param_1)
            return
        _ts32(iVar2, 0x20, _tg32(iVar2, 0x20) & 0xFFFDFFFF)
        iVar2 = param_1.get_ptr(0x4C)
        param_1.set_ptr(0x2C, _ptr_add(param_1.get_ptr(0x2C), 1))
        iVar5 = FUN_00453f10(param_1, iVar2)


def _lab_004535ce(iVar2) -> int:
    """Native LAB_004535ce: uVar6 = flags | 8 (stored by the caller)."""
    return _tg32(iVar2, 0x20) | 8


def _case_d_b(param_1, param_2: int, iVar2, pcVar7):
    """Native switchD_004533db_caseD_b group (reached by ')' / default /
    and the namelist diversions of '(', '.', T/F).  Returns the uVar6
    store value, "535d6" (goto LAB_004535d6) or "ret"."""
    if ((param_1.get32(0x11C) & 0x100) == 0) or (param_2 != 0x38):
        return _lab_004535ce(iVar2)
    bVar4 = False
    while _ptr_lt(pcVar7, param_1.get_ptr(0x34)) and (not bVar4):
        ch = _byte_at(pcVar7)
        if (ch < 0x30) or (0x39 < ch):
            bVar4 = True
        else:
            pcVar7 = _ptr_add(pcVar7, 1)
            bVar4 = False
    if (_byte_at(pcVar7) == 0x2A) and (pcVar7 != param_1.get_ptr(0x2C)):
        return _lab_004535ce(iVar2)
    _ts32(iVar2, 0x20, _tg32(iVar2, 0x20) | 0x2004020)
    param_1.set_ptr(0x2C, _ptr_add(param_1.get_ptr(0x2C), -1))
    return "535d6"


def _case_close_paren(param_1, param_2: int, iVar2, pcVar7):
    """Native ')' case.  Returns uVar6 / "535d6" / "ret"."""
    f = _tg32(iVar2, 0x20)
    if (((param_1.get32(0x11C) & 0x100) == 0) or (param_2 != 0x38)
            or ((f & 0x10) != 0) or ((f & 0x80000) != 0)):
        if ((f & 0x10) == 0) or ((f & 0x80000) == 0):
            _ts32(iVar2, 0x14, 0xC000003B)             # LAB_00453614
            return "ret"
        _ts32(iVar2, 0x20, 0x20000)
        return "535d6"
    return _case_d_b(param_1, param_2, iVar2, pcVar7)


def _case_comma(param_1, iVar2, pcVar7):
    """Native ',' case.  Returns uVar6 / "535d6" / "ret"."""
    uVar3 = _tg32(iVar2, 0x20)
    if (uVar3 & 0x100000) == 0:
        uVar6 = uVar3
        if (((uVar3 & 0x10000) != 0)
                or (_byte_at(_ptr_add(pcVar7, -1)) == 0x2C)   # pcVar7[-1] ','
                or (_byte_at(_ptr_add(pcVar7, -1)) == 0x2A)):  # pcVar7[-1] '*'
            return _lab_00453555(param_1, iVar2, uVar6)
        pcVar7 = FUN_00453df0(param_1.get_ptr(0x2C))
        if _byte_at(pcVar7) == 0x2C:                # native *pcVar7 == ','
            _ts32(iVar2, 0x20, _tg32(iVar2, 0x20) | 1)
            param_1.set_ptr(0x2C, _ptr_add(param_1.get_ptr(0x2C), 1))
            return "535d6"
        uVar6 = (_tg32(iVar2, 0x20) & 0xFEFFFFFF) | 0x30000
        return uVar6
    uVar6 = uVar3 & 0xFFEFFFFF
    _ts32(iVar2, 0x20, uVar6)
    if ((uVar3 & 0x4000000) == 0) or ((uVar3 & 0x10000) != 0):
        return _lab_00453555(param_1, iVar2, uVar6)
    return uVar6 | 0x20000


def _lab_00453555(param_1, iVar2, uVar6):
    """Native LAB_00453555: flags = uVar6 | 1; cursor advance; 535d6."""
    _ts32(iVar2, 0x20, uVar6 | 1)
    param_1.set_ptr(0x2C, _ptr_add(param_1.get_ptr(0x2C), 1))
    return "535d6"
