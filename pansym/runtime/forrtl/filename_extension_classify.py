"""filename_extension_classify (FUN_0044bc10) — file-name extension
classifier for OPEN device/file probing, Pansym98.exe.

Native address range: 0x44bc10 .. 0x44bd2b (exclusive end), 283 addresses,
26 basic blocks (Ghidra 12.2).
Native signature:  int FUN_0044bc10(int param_1, char *param_2)
                   [cdecl frame: PUSH EBP/MOV EBP,ESP/SUB ESP,0x10,
                   PUSH EBX/ESI/EDI ... MOV ESP,EBP/POP EBP/RET]
Frame:             PUSH EBP; MOV EBP,ESP; SUB ESP,0x10; PUSH EBX/ESI/EDI
Globals touched:   PTR_DAT_0047ace8 (0x47ace8, string-pointer table, 17
                   entries x 0x10 bytes), DAT_0047acf2 (return-byte table),
                   DAT_0047acf4 (flags dword table), s_CONOUT__00483e50,
                   s_CONIN__00483e58, dispatch byte tables 0x44bd2c /
                   0x44bd38
Calls:             FUN_0046e330 (0x46e330, crt_strncpy);
                   FUN_0046ec90 (0x46ec90, __strcmpi)
Callers:           0x45fe50 (decode_open_filename), 0x45dc00
                   (unit_open_driver), 0x460490 (open_statement_preprocessor)

Verified semantics (preserved from the literal translation):
- Finds the last '.' in param_2 (backwards from strlen-2), and if its
  index-1 is 2, 3, 5 or 6 copies the prefix (iVar5+1 bytes) into a 12-byte
  stack buffer and case-insensitively compares it against a 17-entry
  keyword table.  On a match the extension is cut off (param_2[iVar5+1]
  = 0 -- only when the found '.' is not the last character, i.e. local_8
  != 0 and the first char is not C/c/E/L/U), cb+0x120 bit 0x13 is loaded
  from the entry flags, and the entry's return byte is returned; -1
  otherwise.  local_8 is set when the found dot index iVar5 < strlen-3.
- The first-character switch (C/c/E/L/U/e/l/u) only runs when local_8 is
  set; C/c additionally rejects "CONOUT$" / "CONIN$" with -1; E/L/U/e/l/u
  always reject with -1.

UNRESOLVED data: the keyword string pointers (PTR_DAT_0047ace8), the
return bytes (DAT_0047acf2) and the flags dwords (DAT_0047acf4) are not
present in the deterministic export; zero-filled placeholders are used.
With the placeholders every __strcmpi walk misses (an empty keyword
string never equals a 3..7-byte prefix), so the classifier returns -1;
both CONOUT$/CONIN$ guards are likewise inert until the .rdata bytes are
read.  Structural semantics preserved; reconciled when the rdata is read.

Model notes: three caller shapes are served -- (a) cb object + name
buffer, (b) native cb address + native name address + flat memory arena
`mem`, (c) native cb address + (arena, base) name pointer without mem
(open_statement_preprocessor).  The __strcmpi callee binds addresses in a
flat byte arena, so the prefix buffer and the (placeholder) keyword
strings are materialised in the module-local arena _T_MEM at synthetic
addresses.


Moved from the flat ``port_sync/FUN_0044bc10.py`` to
``pansym/runtime/forrtl/filename_extension_classify.py`` (deep-refactor step 11,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_0044bc10.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations

from pansym.native.strncpy import _strncpy as crt_strncpy  # native 0x46e330
from pansym.native.strcmpi import __strcmpi               # native 0x46ec90

U32 = 0xFFFFFFFF


def _i8(x: int) -> int:
    """Sign-extend a byte to int32 (MOVSX)."""
    x &= 0xFF
    return x - 0x100 if x & 0x80 else x


def _r32(mem, addr: int) -> int:
    """Little-endian dword read from a flat byte arena."""
    return (mem[addr] | (mem[addr + 1] << 8) | (mem[addr + 2] << 16)
            | (mem[addr + 3] << 24)) & U32


def _w32(mem, addr: int, val: int) -> None:
    """Little-endian dword store into a flat byte arena."""
    val &= U32
    mem[addr] = val & 0xFF
    mem[addr + 1] = (val >> 8) & 0xFF
    mem[addr + 2] = (val >> 16) & 0xFF
    mem[addr + 3] = (val >> 24) & 0xFF


class _Ref:
    """Opaque native address marker (string literal in .rdata)."""
    __slots__ = ("addr", "note")

    def __init__(self, addr: int, note: str = ""):
        self.addr = addr
        self.note = note

    def __repr__(self):
        return "_Ref(0x%08x)" % self.addr


# Tables at their native addresses (17 entries, stride 0x10).
# UNRESOLVED: contents not present in the export -- zero-filled placeholders.
PTR_DAT_0047ACE8 = [bytearray() for _ in range(17)]   # @ 0x47ace8  strings
DAT_0047ACF2 = bytearray(17 * 0x10)                   # @ 0x47acf2  ret bytes
DAT_0047ACF4 = [0] * (17 * 4)                         # @ 0x47acf4  flags

S_CONOUT__00483E50 = _Ref(0x483E50, "CONOUT$")
S_CONIN__00483E58 = _Ref(0x483E58, "CONIN$")

# Module-local arena binding the stack prefix buffer and the keyword
# strings for __strcmpi (which reads both through a flat byte arena).
_T_MEM = bytearray(17 * 0x10 + 0x40)
_P_BASE = 0x00                 # 12-byte prefix buffer (local_14 @ EBP-0x10)
_T_BASE = 0x40                 # 17 keyword records, stride 0x10
_CONOUT_BASE = 0x200           # "CONOUT$" placeholder
_CONIN_BASE = 0x220            # "CONIN$" placeholder


def _name_rw(param_2, mem):
    """(read(i) -> byte, write(i, v)) pair for the NUL-terminated name."""
    if isinstance(param_2, tuple):
        arena, base = param_2
        return (lambda i: arena.get(base + i, 0) & 0xFF,
                lambda i, v: arena.__setitem__(base + i, v & 0xFF))
    if isinstance(param_2, int):
        return (lambda i: mem[param_2 + i] & 0xFF,
                lambda i, v: mem.__setitem__(param_2 + i, v & 0xFF))
    return (lambda i: param_2[i] & 0xFF,
            lambda i, v: param_2.__setitem__(i, v & 0xFF))


def _cb_set_f120(param_1, mem, val: int) -> None:
    """Store dword cb+0x120 (_UCB set32, f120 attr, or native address)."""
    if hasattr(param_1, "set32"):
        param_1.set32(0x120, val)
    elif isinstance(param_1, int):
        _w32(mem, param_1 + 0x120, val)
    else:
        param_1.f120 = val


def _cb_get_f120(param_1, mem) -> int:
    """Dword cb+0x120."""
    if hasattr(param_1, "get32"):
        return param_1.get32(0x120) & U32
    if isinstance(param_1, int):
        return _r32(mem, param_1 + 0x120)
    return param_1.f120 & U32


def filename_extension_classify(param_1, param_2, mem=None) -> int:
    """Mirror of 0x44bc10..0x44bd2a.

    param_1: unit control block (dword cb+0x120 written) or its native
             address (with `mem`).
    param_2: NUL-terminated file name; the extension may be cut off in
             place on a match.  Buffer, native address (with `mem`), or
             (arena, base) pointer.
    Returns: the entry's classification byte, or -1.
    """
    rd, wr = _name_rw(param_2, mem)
    # 0x44bc19-0x44bc25: uVar3 = strlen(param_2) (SCASB.REPNE; the native
    # -1-based counter idiom reduces to the plain NUL scan below)
    strlen = 0
    while rd(strlen) != 0:
        strlen += 1
    local_8 = 0
    iVar6 = 0
    # 0x44bc2a-0x44bc4c: backwards scan for the last '.'
    # (found exit 0x44bc40: iVar5 = dot index - 1 and local_8 is set when
    #  iVar5 < strlen-3; not-found exit 0x44bc4e: iVar5 = -1, local_8 = 0)
    iVar2 = strlen - 2             # _u32(~uVar3) - 2
    found = False
    while True:
        if iVar2 < 0:
            # not-found exit
            iVar5 = -1
            break
        cVar1 = _i8(rd(iVar2))
        iVar5 = iVar2 - 1
        iVar2 = iVar5
        if cVar1 == 0x2E:                  # '.'
            found = True
            break
    if found and (iVar5 < strlen - 3):
        local_8 = 1
    # 0x44bc4e-0x44bc98: only prefixes of length 3/4/6/7 (iVar5 2/3/5/6)
    if iVar5 in (2, 3, 5, 6):
        local_14 = bytearray(12)         # @ EBP-0x10
        # 0x44bc62-0x44bc6d: strncpy(local_14, param_2, iVar5+1);
        #                    local_14[iVar5+1] = 0
        # (the prefix region holds no NUL, so a count-byte copy is the
        #  identical strncpy result)
        crt_strncpy(local_14, [rd(k) for k in range(iVar5 + 1)], iVar5 + 1)
        local_14[iVar5 + 1] = 0
        # materialise the prefix for the __strcmpi arena binding
        _T_MEM[_P_BASE:_P_BASE + 12] = bytes(local_14)
        # 0x44bc7b-0x44bc98: walk the 17-entry keyword table
        while iVar6 < 17:
            # UNRESOLVED keyword strings: zero-filled placeholders at
            # _T_BASE + i*0x10 (empty C strings until .rdata is read).
            iVar2 = __strcmpi(_P_BASE, _T_BASE + iVar6 * 0x10, _T_MEM)
            if iVar2 == 0:
                if local_8 != 0:
                    # 0x44bca2-0x44bce6: switch (*param_2)
                    c0 = _i8(rd(0))
                    if c0 in (0x43, 0x63):           # 'C', 'c'
                        # UNRESOLVED: "CONOUT$" / "CONIN$" placeholders are
                        # empty strings -- the guards are inert (never
                        # equal to a 3..7-byte prefix) until .rdata is read.
                        iVar2 = __strcmpi(_P_BASE, _CONOUT_BASE, _T_MEM)
                        if iVar2 == 0:
                            return -1
                        iVar2 = __strcmpi(_P_BASE, _CONIN_BASE, _T_MEM)
                        if iVar2 == 0:
                            return -1
                    elif c0 in (0x45, 0x4C, 0x55, 0x65, 0x6C, 0x75):
                        # 'E','L','U','e','l','u' -> caseD_45: return -1
                        return -1
                # 0x44bcf0-0x44bd0a: cut the extension, pack cb+0x120
                wr(iVar5 + 1, 0)
                _cb_set_f120(
                    param_1, mem,
                    ((DAT_0047ACF4[iVar6 * 4] & 1) << 0x13)
                    | (_cb_get_f120(param_1, mem) & 0xFFF7FFFF))
                return _i8(DAT_0047ACF2[iVar6 * 0x10])
            iVar6 = iVar6 + 1
    # switchD_0044bcbf_caseD_45 / no match
    return -1


# Backward-compatible native alias.
FUN_0044bc10 = filename_extension_classify
