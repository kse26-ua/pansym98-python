"""format_value_scan (FUN_004536e0) — FORRTL format-token value scanner:
whitespace run, quoted/unquoted token capture, numeric field scan and the
star-suffix scan of the captured token.

Native address range: 0x4536e0 .. 0x453a96 (exclusive end), 950 addresses,
91 basic blocks (Ghidra 12.2).
Native signature:  void FUN_004536e0(int param_1)   [cdecl]
Frame:             PUSH EBP; MOV EBP,ESP; SUB ESP,0x7c; PUSH EBX/ESI/EDI.
Globals touched:   DAT_0047ba7c / DAT_0047b980 (0x47ba7c/0x47b980, format
                   tables shared with FUN_00452cd0, bytes embedded from
                   the PE image).
Calls:             FUN_0045d200, FUN_0045a4d0, format_token_dispatch.
Callers:           0x4533a0.

Translation notes:
- Format-token value scanner: param_1 is the unit cb (_UCB of
  FUN_00458cb0); iVar1 = cb[0x4c] dword table block (tab[off>>2]);
  cb+0x2c/+0x34 are char* cursor/bound pointer slots; iVar1[1] (table
  dword +4) is the 0x802-byte token buffer ("PTR", bytearray, off).
- Order: save cursor into table +0x1c; optional 0xc000003b when flags
  hold 0x10 without 0x1000; flag-2 whitespace run (bounded by cursor <
  cb+0x34, advance only while table +0x18 < 0x801, then +0x18 = 1);
  flag-0x20 token capture — quoted run (quote char '\'' or '"' per flag
  0x800000, with FUN_0045d200 refill at the bound, doubled quotes kept
  as one literal, >0x800 chars -> 0xc000003b) or unquoted run (stops at
  0/9/10/0x20/0x2c/0x2f); both set flag 0x400, end with flag 0x8000 and
  table +0x18 = length, +0x1c = buffer base.
- Flag-8 numeric scan (sign / '.' / digits / D/E/Q / '*' state machine):
  ASM-AUTHORITATIVE CORRECTION — the Ghidra pseudocode swaps the bodies
  of the '.' case and the D/E/Q case (jump table at 0x453ad0 decodes
  '.' -> 0x4538ef -> the block testing/storing [EBP-0xc] WITHOUT the
  flags update; D/E/Q -> 0x4538d4 -> the block testing/storing [EBP-8]
  WITH `flags = flags & 0xfffffffb | 0x1000000`).  With Ghidra's own
  local mapping ([EBP-8] == local_c, [EBP-0xc] == local_10) that means:
  '.' errors when local_10 != 0 or bVar3 and then sets local_10 = 1;
  D/E/Q errors when local_c != 0 or bVar3, sets local_c = 1 and patches
  the flags.  Terminators {'\\t',' ',')','*',',','/'} join
  LAB_00453927 ('*' bumps iVar7 and sets local_14); default char ->
  error + LAB_00453927; sign/local_c/local_10 violations -> LAB_00453963
  (error and RETURN).  At LAB_00453927: local_c == 0 && local_10 == 0
  -> flag 4; store iVar7/cursor; bVar3 -> error + return; local_14 == 0
  -> return.
- Star-suffix scan over the captured token ([iVar1+0x1c], length
  [iVar1+0x18]): pcVar8 walks to '*'; not found -> plain return; found
  at/behind the start -> 0xc000003b; else byte-zero the flags, length =
  pcVar8 - pcVar9, and FUN_0045a4d0(local_80, token base, local_2c)
  with local_2c = {("TAB", iVar1, 0x10), 4, 9, 4} — on 0 the cursor
  moves past the star, whitespace/',' consumes one more char, anything
  else (cursor < bound) re-dispatches via format_token_dispatch(iVar1, 0)
  after clearing +0x18 and setting flag 0x200000.  Tail LAB_00453a86:
  table +0x10 decremented when flag 0x10 is clear.
- mem-based FUN_0045a4d0 is invoked with its native (mem-dropped)
  arity, per the FUN_00451020 sibling convention.
- UNRESOLVED: local_84 (native undefined1 frame slice [EBP-0x80] handed
  to FUN_0045a4d0 as the output descriptor frame) is referenced on the
  star-suffix path but never initialised in the raw module; the same
  frame is initialised as bytearray(0x80) in the FUN_00452cd0 sibling.
  Kept verbatim for operation fidelity — a runtime NameError on that
  path until the frame model is unified.


Moved from the flat ``port_sync/FUN_004536e0.py`` to
``pansym/runtime/forrtl/format_value_scan.py`` (deep-refactor step 14,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_004536e0.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations

from pansym.runtime.forrtl.record_read_driver import FUN_0045d200  # native 0x45d200 (pending)
from pansym.runtime.forrtl.input_edit_dispatch import FUN_0045a4d0  # native 0x45a4d0 (pending)
# format_token_dispatch is imported lazily inside the body: this module
# and FUN_004533a0 call each other (native 0x4536e0 -> 0x4533a0 and back),
# so a module-level import would be circular.

# Format tables (bytes verbatim from the PE image; identical literals to
# FUN_00452cd0).
DAT_0047BA7C = bytes.fromhex(
    "00000000000000000000000000000000000000000c0000240c0000240c000024"
    "0c0000240c0000240c0000241600002416000024020000260200002602000026"
    "0200002602000026000000000000000000000000000000000000000000000000"
    "000000000f070223100602230f0702230e070223100602230e0702230e070223"
    "0000000000000000000000000000000000000000000000000000000000000000"
    "190f03232a21042317100223170f03231710032318100223180f03232b210423"
    "190f03232b2104232b2104232b2104232a210423000000000000000000000000"
    "ff00001d")
DAT_0047B980 = bytes.fromhex(
    "0000000000000000000000000000000000000000050000240500002407000024"
    "070000240c0000240c0000241600002416000024020000260200002602000026"
    "0200002602000026000000000000000000000000000000000000000000000000"
    "000000000f0702230f0702230f0702230e0702230e0702230e0702230e070223"
    "0000000000000000000000000000000000000000000000000000000000000000"
    "170f03232a21042317100223170f03231710032318100223180f03232b210423"
    "180f03232b2104232b2104232b2104232a210423000000000000000000000000"
    "ff00001d")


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
    """Native cursor comparison a < b (same buffer)."""
    if (isinstance(a, tuple) and isinstance(b, tuple)
            and a[0] == "PTR" and b[0] == "PTR" and a[1] is b[1]):
        return a[2] < b[2]
    raise TypeError(f"UNRESOLVED pointer comparison: {a!r} < {b!r}")


def _ptr_le(a, b) -> bool:
    """Native cursor comparison a <= b (same buffer)."""
    if (isinstance(a, tuple) and isinstance(b, tuple)
            and a[0] == "PTR" and b[0] == "PTR" and a[1] is b[1]):
        return a[2] <= b[2]
    raise TypeError(f"UNRESOLVED pointer comparison: {a!r} <= {b!r}")


def _ptr_diff(a, b) -> int:
    """Native (int)(a - b) for two pointers into the same buffer."""
    if (isinstance(a, tuple) and isinstance(b, tuple)
            and a[0] == "PTR" and b[0] == "PTR" and a[1] is b[1]):
        return _i32(a[2] - b[2])
    raise TypeError(f"UNRESOLVED pointer difference: {a!r} - {b!r}")


def _tg32(tab, off: int) -> int:
    return _u32(tab[off >> 2])


def _ts32(tab, off: int, val: int) -> None:
    tab[off >> 2] = _u32(val)


def _tg8(tab, off: int) -> int:
    return (tab[off >> 2] >> ((off & 3) * 8)) & 0xFF


def _ts8(tab, off: int, val: int) -> None:
    i = off >> 2
    sh = (off & 3) * 8
    tab[i] = (tab[i] & ~(0xFF << sh) & 0xFFFFFFFF) | ((val & 0xFF) << sh)


def _store_buf(buf_ptr, idx: int, ch: int) -> None:
    """native *(char*)(buffer + idx) = ch for a ("PTR", bytearray, off)."""
    if isinstance(buf_ptr, tuple) and len(buf_ptr) == 3 and buf_ptr[0] == "PTR":
        buf_ptr[1][buf_ptr[2] + idx] = ch & 0xFF
        return
    raise TypeError(f"UNRESOLVED buffer store on: {buf_ptr!r}")


def _sx8(v: int) -> int:
    """(short)(char) byte sign extension."""
    return v - 0x100 if v & 0x80 else v


def format_value_scan(param_1) -> None:
    """Mirror of 0x4536e0..0x453a95.

    param_1: unit cb (_UCB).  Returns None (native void); all effects on
    cb fields, the table block and the token buffer.
    """
    iVar4 = param_1
    local_18 = DAT_0047BA7C                # native &DAT_0047ba7c
    iVar1 = param_1.get_ptr(0x4C)          # native *(int*)(param_1 + 0x4c)
    _ts32(iVar1, 0x1C, 0)                  # placeholder; overwritten below
    # native *(iVar1+0x1c) = *(undefined4*)(param_1+0x2c) (pointer slot copy)
    iVar1[0x1C >> 2] = param_1.get_ptr(0x2C)
    if (param_1.get32(0x120) & 0x800) == 0:
        local_18 = DAT_0047B980            # native &DAT_0047b980
    uVar2 = _tg32(iVar1, 0x20)
    if ((uVar2 & 0x10) != 0) and ((uVar2 & 0x1000) == 0):
        _ts32(iVar1, 0x14, 0xC000003B)
    uVar2 = _tg32(iVar1, 0x20)
    if uVar2 & 2 != 0:
        # 0x453725-0x453764: whitespace run while flag 2 set
        pcVar9 = param_1.get_ptr(0x2C)
        cVar5 = _byte_at(pcVar9)
        while (((cVar5 != 0x20) and (cVar5 != 0x09) and (cVar5 != 0x0A))
               and ((cVar5 != 0x2C) and (cVar5 != 0x2F)
                    and ((cVar5 != 0x29) and _ptr_lt(pcVar9, param_1.get_ptr(0x34))))):
            if _i32(iVar1[0x18 >> 2]) < 0x801:
                param_1.set_ptr(0x2C, _ptr_add(pcVar9, 1))
            pcVar9 = param_1.get_ptr(0x2C)
            cVar5 = _byte_at(pcVar9)
        _ts32(iVar1, 0x18, 1)
    uVar2 = _tg32(iVar1, 0x20)
    if (uVar2 & 0x20) != 0:
        if (uVar2 & 0x2000000) == 0:
            # 0x4537bf-0x453858: quoted token capture
            quote = 0x27                       # native '\''
            if (uVar2 & 0x800000) != 0:
                quote = 0x22                   # native '"'
            iVar7 = 0
            err_53846 = False
            _ts32(iVar1, 0x20, uVar2 | 0x400)
            while True:
                # 0x4537ce: *(cb+0x2c) += 1 (outer)
                param_1.set_ptr(0x2C, _ptr_add(param_1.get_ptr(0x2C), 1))
                while True:
                    # 0x4537d9: bound check with refill
                    pcVar9 = iVar4.get_ptr(0x2C)
                    cVar5 = _byte_at(pcVar9)
                    if _ptr_lt(pcVar9, iVar4.get_ptr(0x34)):
                        break
                    FUN_0045d200(iVar4)
                    _ts32(param_1, 0x90, _i32(param_1.get32(0x90)) + 1)
                    _ts32(param_1, 0x11C, _u32(param_1.get32(0x11C)) & 0xFFF7FFFF)
                    _ts32(iVar1, 0x20, _tg32(iVar1, 0x20) | 0x100000)
                # 0x45381a: quote handling
                if cVar5 == quote:
                    pcVar9 = _ptr_add(pcVar9, 1)
                    iVar4.set_ptr(0x2C, pcVar9)
                    if _ptr_le(iVar4.get_ptr(0x34), pcVar9):
                        break                      # switchD_004537a2_caseD_0
                    cVar5 = _byte_at(pcVar9)
                    if cVar5 != quote:
                        break                      # switchD_004537a2_caseD_0
                    # doubled quote -> one literal quote char
                    if 0x800 < iVar7:
                        err_53846 = True
                        break
                    iVar7 = iVar7 + 1
                    _store_buf(iVar1[0x4 >> 2], iVar7 - 1, cVar5)
                    continue
                if 0x800 < iVar7:
                    err_53846 = True             # native JG 0x00453846
                    break
                iVar7 = iVar7 + 1
                _store_buf(iVar1[0x4 >> 2], iVar7 - 1, cVar5)
            if err_53846:
                _ts32(iVar1, 0x14, 0xC000003B)     # LAB_00453846
            # switchD_004537a2_caseD_0
            _ts32(iVar1, 0x20, _tg32(iVar1, 0x20) | 0x8000)
        else:
            # 0x4537bf-alt (0x45377e): unquoted token capture
            iVar7 = 0
            _ts32(iVar1, 0x20, uVar2 | 0x400)
            while True:
                puVar6 = _ptr_add(param_1.get_ptr(0x2C), 1)
                param_1.set_ptr(0x2C, puVar6)
                if _ptr_le(param_1.get_ptr(0x34), puVar6):
                    break                      # switchD_004537a2_caseD_0
                ch = _byte_at(puVar6)
                if ch in (0, 9, 10, 0x20, 0x2C, 0x2F):
                    break                      # switchD_004537a2_caseD_0
                if 0x800 < iVar7:
                    _ts32(iVar1, 0x14, 0xC000003B)   # LAB_00453846
                    break
                iVar7 = iVar7 + 1
                _store_buf(iVar1[0x4 >> 2], iVar7 - 1, ch)
            # switchD_004537a2_caseD_0
            _ts32(iVar1, 0x20, _tg32(iVar1, 0x20) | 0x8000)
        _ts32(iVar1, 0x18, iVar7)
        iVar1[0x1C >> 2] = iVar1[0x4 >> 2]     # native *(iVar1+0x1c) = *(iVar1+4)
    if (_tg8(iVar1, 0x20) & 8) != 0:
        # 0x453861-0x453977: numeric field scan
        pcVar9 = iVar4.get_ptr(0x2C)
        local_1c = iVar4.get_ptr(0x34)
        local_c = 0
        local_10 = 0
        local_8 = 0
        local_14 = 0
        iVar7 = _i32(iVar1[0x18 >> 2])
        bVar3 = True
        if _ptr_lt(pcVar9, local_1c):
            while True:
                c = _byte_at(pcVar9)
                done = False
                if c in (0x09, 0x20, 0x29, 0x2A, 0x2C, 0x2F):
                    # {'\\t',' ',')','*',',','/'} -> LAB_00453927
                    if c == 0x2A:              # '*'
                        iVar7 = iVar7 + 1
                        local_14 = 1
                    done = "53927"
                elif c == 0x2B or c == 0x2D:   # '+','-'
                    if local_8 != 0:
                        _ts32(iVar1, 0x18, iVar7)
                        iVar4.set_ptr(0x2C, pcVar9)
                        _ts32(iVar1, 0x14, 0xC000003B)   # LAB_00453963
                        return
                    local_8 = 1
                    bVar3 = True
                elif c == 0x2E:                # '.'
                    # asm-authoritative: tests/stores [EBP-0xc] == local_10
                    if local_10 != 0:
                        _ts32(iVar1, 0x18, iVar7)
                        iVar4.set_ptr(0x2C, pcVar9)
                        _ts32(iVar1, 0x14, 0xC000003B)   # LAB_00453963
                        return
                    if bVar3:
                        _ts32(iVar1, 0x18, iVar7)
                        iVar4.set_ptr(0x2C, pcVar9)
                        _ts32(iVar1, 0x14, 0xC000003B)   # LAB_00453963
                        return
                    local_10 = 1
                elif 0x30 <= c <= 0x39:        # '0'-'9'
                    local_8 = 0
                    bVar3 = False
                elif c in (0x44, 0x45, 0x51, 0x64, 0x65, 0x71):  # D E Q d e q
                    # asm-authoritative: tests/stores [EBP-8] == local_c
                    if local_c != 0:
                        _ts32(iVar1, 0x18, iVar7)
                        iVar4.set_ptr(0x2C, pcVar9)
                        _ts32(iVar1, 0x14, 0xC000003B)   # LAB_00453963
                        return
                    if bVar3:
                        _ts32(iVar1, 0x18, iVar7)
                        iVar4.set_ptr(0x2C, pcVar9)
                        _ts32(iVar1, 0x14, 0xC000003B)   # LAB_00453963
                        return
                    local_c = 1
                    _ts32(iVar1, 0x20, (_tg32(iVar1, 0x20) & 0xFFFFFFFB) | 0x1000000)
                else:
                    # default: error, then LAB_00453927
                    _ts32(iVar1, 0x18, iVar7)
                    iVar4.set_ptr(0x2C, pcVar9)
                    _ts32(iVar1, 0x14, 0xC000003B)
                    done = "53927"
                if done == "53927":
                    break
                iVar7 = iVar7 + 1
                pcVar9 = _ptr_add(pcVar9, 1)
                if not _ptr_lt(pcVar9, local_1c):
                    break
            # LAB_00453927
            if (local_c == 0) and (local_10 == 0):
                _ts32(iVar1, 0x20, _tg32(iVar1, 0x20) | 4)   # LAB_00453935
            _ts32(iVar1, 0x18, iVar7)
            iVar4.set_ptr(0x2C, pcVar9)
            if bVar3:
                _ts32(iVar1, 0x14, 0xC000003B)
                return
            if local_14 == 0:
                return
        else:
            # LAB_00453935
            _ts32(iVar1, 0x20, _tg32(iVar1, 0x20) | 4)
            _ts32(iVar1, 0x18, iVar7)
            iVar4.set_ptr(0x2C, pcVar9)
            if bVar3:
                _ts32(iVar1, 0x14, 0xC000003B)
                return
            if local_14 == 0:
                return
    if _i32(iVar1[0x14 >> 2]) != 0:
        return
    if (_tg8(iVar1, 0x20) & 0x20) != 0:
        return
    # 0x45398f-0x453a86: star-suffix scan of the captured token
    pcVar9 = iVar1[0x1C >> 2]              # native *(char**)(iVar1 + 0x1c)
    cVar5 = _byte_at(pcVar9)
    pcVar8 = pcVar9
    if cVar5 != 0x2A:                      # '*'
        while True:
            pcVar8 = _ptr_add(pcVar8, 1)
            if _ptr_le(_ptr_add(pcVar9, _i32(iVar1[0x18 >> 2])), pcVar8):
                if cVar5 != 0x2A:
                    return
                break
            cVar5 = _byte_at(pcVar8)
            if cVar5 == 0x2A:
                break
    if _ptr_lt(pcVar9, pcVar8):
        _ts8(iVar1, 0x20, 0)               # native *(undefined1*)(iVar1+0x20) = 0
        _ts32(iVar1, 0x18, _ptr_diff(pcVar8, pcVar9))
        local_34 = 0
        local_30 = 0
        local_48 = _i32(iVar1[0x18 >> 2])  # native local_48 (dead store)
        local_3c = 0
        local_38 = local_18[0x27]
        local_2c = [("TAB", iVar1, 0x10), 4, 9, 4]
        b1 = local_18[0x25]
        b2 = local_18[0x26]
        local_40 = _sx8(b1)                # (short)(char)local_18[0x25]
        local_3e = _sx8(b2)                # (short)(char)local_18[0x26]
        iVar7 = FUN_0045a4d0(local_84, iVar1[0x1C >> 2], local_2c)
        if iVar7 != 0:
            _ts32(iVar1, 0x14, iVar7)
            return
        pcVar9 = _ptr_add(pcVar8, 1)
        iVar4.set_ptr(0x2C, pcVar9)
        cVar5 = _byte_at(pcVar9)
        if (cVar5 == 0x20) or (cVar5 == 0x09) or (cVar5 == 0x2C):
            if _ptr_lt(pcVar9, iVar4.get_ptr(0x34)):
                iVar4.set_ptr(0x2C, _ptr_add(pcVar8, 2))
        elif _ptr_lt(pcVar9, iVar4.get_ptr(0x34)):
            _ts32(iVar1, 0x18, 0)
            from pansym.runtime.forrtl.format_token_dispatch import format_token_dispatch  # lazy (circular pair)
            format_token_dispatch(iVar4, 0)
            _ts32(iVar1, 0x20, _tg32(iVar1, 0x20) | 0x200000)
            # goto LAB_00453a86
            if (_tg8(iVar1, 0x10) & 0x10) == 0:
                _ts32(iVar1, 0x10, _i32(iVar1[0x10 >> 2]) - 1)
            return
        _ts32(iVar1, 0x20, _tg32(iVar1, 0x20) | 1)
    else:
        _ts32(iVar1, 0x14, 0xC000003B)
    # LAB_00453a86
    if (_tg8(iVar1, 0x20) & 0x10) == 0:
        _ts32(iVar1, 0x10, _i32(iVar1[0x10 >> 2]) - 1)
    return
