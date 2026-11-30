"""converter_keyword_apply (FUN_0044b8f0) — charset/converter keyword
matcher for the OPEN CONVERT= specifier, Pansym98.exe.

Native address range: 0x44b8f0 .. 0x44bc09 (exclusive end), 793 addresses,
90 basic blocks (Ghidra 12.2).
Native signature:  undefined4 FUN_0044b8f0(int param_1, char *param_2)
                   [cdecl frame: PUSH EBP/MOV EBP,ESP/SUB ESP,0x14,
                   PUSH EBX/ESI/EDI ... MOV ESP,EBP/POP EBP/RET]
Frame:             PUSH EBP; MOV EBP,ESP; SUB ESP,0x14; PUSH EBX/ESI/EDI
Globals touched:   s_NATIVE_00483e08 (0x483e08), s_BIG_ENDIAN_00483e10
                   (0x483e10), DAT_00483e1c, DAT_00483e24, DAT_00483e2c,
                   DAT_00483e30, s_LITTLE_ENDIAN_00483e34 (0x483e34),
                   DAT_00483e44, DAT_00483e48 (keyword strings)
Calls:             FUN_0046e0b8 (0x46e0b8, locale_toupper)
Callers:           0x44b660 (open_convert_specifier_apply)

Verified semantics (preserved from the literal translation):
- Upper-cases (via locale_toupper) up to min(strlen(param_2), 0x14) bytes
  of param_2 into a 20-byte stack buffer and strcmp's it (native
  unsigned-byte two-at-a-time loop, modelled by _strcmp_uz with identical
  0/+1/-1 semantics) against nine keyword strings; each match sets cb flag
  bits (cb+0x11c dword, cb+0x110 byte) and returns 0; no match returns
  0xc000002e.
- Entry: cb[0x11c] = (cb[0x11c] & 0xfffffffd) | 1; cb[0x110] = 0.
- NATIVE -> clear cb[0x11c] bit 0; BIG_ENDIAN -> cb[0x11c] |= 2;
  DAT_00483e1c -> cb+0x110 = 2; DAT_00483e24 -> cb+0x110 = 1;
  DAT_00483e2c -> cb+0x110 = 5; DAT_00483e30 -> cb+0x110 = 6;
  LITTLE_ENDIAN -> clear cb[0x11c] bit 0; DAT_00483e44 -> cb[0x11c] |= 2
  and cb+0x110 = 3; DAT_00483e48 -> cb[0x11c] |= 2 and cb+0x110 = 4.

UNRESOLVED data: the keyword string CONTENTS are not present in the
deterministic export; zero-filled placeholders are used (structural
semantics preserved; reconciled when the .rdata bytes are read from the
binary).  cb+0x110 has no named slot in older duck-typed cb models; it is
kept in the module-level side dict _CB_F110 keyed by id(cb) (a cb object
with an f110 attribute uses it directly) until the control-block model is
extended.

Model notes: param_2 is a NUL-terminated string (bytes/bytearray/list of
byte-ints) or a native address (int) into `mem` (the caller's flat memory
arena).  cb dword fields go through get32/set32 when available (_UCB), the
raw dword-list model, or f-prefixed attributes.


Moved from the flat ``port_sync/FUN_0044b8f0.py`` to
``pansym/runtime/forrtl/converter_keyword_apply.py`` (deep-refactor step 11,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_0044b8f0.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations

from pansym.native.locale_toupper import locale_toupper  # native 0x46e0b8

U32 = 0xFFFFFFFF


def _i8(x: int) -> int:
    """Sign-extend a byte to int32 (MOVSX)."""
    x &= 0xFF
    return x - 0x100 if x & 0x80 else x


def _g32(cb, off: int) -> int:
    """Dword at cb+off (_UCB get32 API, raw dword list, or f<hex> attr)."""
    if hasattr(cb, "get32"):
        return cb.get32(off) & U32
    if isinstance(cb, list):
        return cb[off >> 2] & U32
    return getattr(cb, "f%03x" % off, 0) & U32


def _s32(cb, off: int, val: int) -> None:
    """Store dword at cb+off."""
    if hasattr(cb, "set32"):
        cb.set32(off, val)
    elif isinstance(cb, list):
        cb[off >> 2] = val & U32
    else:
        setattr(cb, "f%03x" % off, val & U32)


def _strcmp_uz(s, t) -> int:
    """Native unsigned-byte strcmp loop (two-bytes-per-iteration CMPSB
    pattern): returns 0 on equality, -1 if s < t, +1 if s > t, deciding
    on the first differing unsigned byte (NUL terminates)."""
    i = 0
    while True:
        bs = s[i] & 0xFF
        bt = t[i] & 0xFF
        if bs != bt:
            return -1 if bs < bt else 1
        if bs == 0:
            return 0
        i += 1


# Keyword strings at their native addresses.
# UNRESOLVED: contents not present in the export -- zero-filled placeholders.
S_NATIVE_00483E08 = bytearray(8)          # @ 0x483e08  "NATIVE" (per Ghidra)
S_BIG_ENDIAN_00483E10 = bytearray(12)     # @ 0x483e10  "BIG_ENDIAN"
DAT_00483E1C = bytearray(8)               # @ 0x483e1c
DAT_00483E24 = bytearray(8)               # @ 0x483e24
DAT_00483E2C = bytearray(8)               # @ 0x483e2c
DAT_00483E30 = bytearray(8)               # @ 0x483e30
S_LITTLE_ENDIAN_00483E34 = bytearray(14)  # @ 0x483e34 "LITTLE_ENDIAN"
DAT_00483E44 = bytearray(4)               # @ 0x483e44
DAT_00483E48 = bytearray(4)               # @ 0x483e48

# UNRESOLVED: side storage for cb byte field +0x110 (no named slot in the
# older duck-typed cb models; merged when the control-block model grows it).
_CB_F110: dict = {}


def _set_cb_f110(cb, val: int) -> None:
    if hasattr(cb, "f110"):
        cb.f110 = val
    else:
        _CB_F110[id(cb)] = val & 0xFF


def converter_keyword_apply(param_1, param_2, mem=None) -> int:
    """Mirror of 0x44b8f0..0x44bc08.

    param_1: unit control block (cb+0x11c dword / cb+0x110 byte written).
    param_2: NUL-terminated keyword string (buffer) or native address
             (int, read from `mem` up to and including the NUL).
    Returns: 0 on a recognised keyword, 0xc000002e otherwise.
    """
    if isinstance(param_2, int):
        if mem is None:
            raise ValueError(
                "UNRESOLVED: converter_keyword_apply needs `mem` to read "
                "the keyword string at 0x%x" % (param_2 & U32,))
        end = param_2
        while mem[end] != 0:
            end += 1
        param_2 = bytes(mem[param_2:end + 1])

    # 0x44b8ff-0x44b91b: cb[0x11c] = (cb[0x11c] & 0xfffffffd) | 1;
    #                    cb[0x110] = 0
    _s32(param_1, 0x11C, (_g32(param_1, 0x11C) & 0xFFFFFFFD) | 1)
    _set_cb_f110(param_1, 0)
    # 0x44b91b-0x44b927: uVar5 = strlen(param_2) (SCASB.REPNE; -1 based)
    uVar5 = 0xFFFFFFFF
    pcVar3 = 0
    while True:
        if uVar5 == 0:
            break
        uVar5 = uVar5 - 1
        cVar1 = _i8(param_2[pcVar3])
        pcVar3 = pcVar3 + 1
        if cVar1 == 0:
            break
    # 0x44b928-0x44b93a: iVar6 = min(strlen, 0x14) (unsigned compare)
    if (uVar5 ^ U32) - 1 < 0x14:  # _u32(~uVar5) - 1
        uVar5 = 0xFFFFFFFF
        pcVar3 = 0
        while True:
            if uVar5 == 0:
                break
            uVar5 = uVar5 - 1
            cVar1 = _i8(param_2[pcVar3])
            pcVar3 = pcVar3 + 1
            if cVar1 == 0:
                break
        iVar6 = (uVar5 ^ U32) - 1
    else:
        iVar6 = 0x14
    # 0x44b93a-0x44b962: fold each byte through locale_toupper into local_18
    local_18 = bytearray(20)             # @ EBP-0x14
    iVar7 = 0
    if 0 < iVar6:
        while True:
            bVar2 = locale_toupper(_i8(param_2[iVar7]))
            local_18[iVar7] = bVar2 & 0xFF
            iVar7 = iVar7 + 1
            if not (iVar7 < iVar6):
                break
    local_18[iVar7] = 0

    # 0x44b962-0x44b9ae: strcmp(local_18, "NATIVE") -> clear cb[0x11c] bit 0
    if _strcmp_uz(S_NATIVE_00483E08, local_18) == 0:
        _s32(param_1, 0x11C, _g32(param_1, 0x11C) & 0xFFFFFFFE)
        return 0
    # 0x44b9b3-0x44b9ff: strcmp(local_18, "BIG_ENDIAN") -> cb[0x11c] |= 2
    if _strcmp_uz(S_BIG_ENDIAN_00483E10, local_18) == 0:
        _s32(param_1, 0x11C, _g32(param_1, 0x11C) | 2)
        return 0
    # 0x44ba07..: successive keyword matches set cb+0x110
    if _strcmp_uz(DAT_00483E1C, local_18) == 0:
        _set_cb_f110(param_1, 2)
        return 0
    if _strcmp_uz(DAT_00483E24, local_18) == 0:
        _set_cb_f110(param_1, 1)
        return 0
    if _strcmp_uz(DAT_00483E2C, local_18) == 0:
        _set_cb_f110(param_1, 5)
        return 0
    if _strcmp_uz(DAT_00483E30, local_18) == 0:
        _set_cb_f110(param_1, 6)
        return 0
    # 0x44bb13-0x44bb57: strcmp(local_18, "LITTLE_ENDIAN") -> clear bit 1
    if _strcmp_uz(S_LITTLE_ENDIAN_00483E34, local_18) == 0:
        _s32(param_1, 0x11C, _g32(param_1, 0x11C) & 0xFFFFFFFE)
        return 0
    # 0x44bb5f..: cb[0x11c] |= 2 and cb+0x110 values 3 / 4
    if _strcmp_uz(DAT_00483E44, local_18) == 0:
        _s32(param_1, 0x11C, _g32(param_1, 0x11C) | 2)
        _set_cb_f110(param_1, 3)
        return 0
    if _strcmp_uz(DAT_00483E48, local_18) == 0:
        _s32(param_1, 0x11C, _g32(param_1, 0x11C) | 2)
        _set_cb_f110(param_1, 4)
        return 0
    # 0x44bbfd: no keyword matched
    return 0xC000002E


# Backward-compatible native alias.
FUN_0044b8f0 = converter_keyword_apply
