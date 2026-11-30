"""open_statement_preprocessor (FUN_00460490) — FORRTL OPEN-statement
pre-processor of for_nt_open_proc.c (Pansym98.exe).

Native address range: 0x460490 .. 0x460997 (exclusive end), 1287 addresses,
121 basic blocks (Ghidra 12.2, body range 0x460490-0x460997).
Native signature:  int FUN_00460490(int *param_1, int param_2)
                   [cdecl, plain RET]
Frame:            PUSH EBP; MOV EBP,ESP; SUB ESP,0x190; PUSH EBX/ESI/EDI;
                  epilogue: POP EDI/ESI/EBX; MOV ESP,EBP; POP EBP; RET
Caller:           0x44a820
Calls:            FUN_004554f0 (0x4554f0); decode_open_filename
                  (FUN_0045fe50); FUN_0046ec90 (0x46ec90, __strcmpi);
                  FUN_0044bc10 (0x44bc10); unit_close_finalize
                  (FUN_0044ecf0); KERNEL32.CreateFileA via IAT dword
                  [0x47a070]; KERNEL32.GetFileInformationByHandle via IAT
                  dword [0x47a094]; KERNEL32.CloseHandle via IAT dword
                  [0x47a04c]

What it does (literal):
  OPEN-statement pre-processor.  FUN_004554f0(opts_addr, 0, 0); copies five
  dwords out of opts_addr (+0x54,+0x2c,+0x30,+0x20,+0x24) into a local
  block; decode_open_filename(cb_addr, &local_28, &local_194, &cb_addr)
  resolves the file name into the local_194 buffer.  Two nested switches —
  the outer on *opts_addr (0..4, default returns a flag-derived
  0xc0000030-based code), the inner on opts_addr[0xd] — select a small-int
  action code action (0..0xb or opts_addr itself).  Then a chain of checks
  against the file-state flags (cb_addr+0x11c/+0x120/+0x118/+0x58/+0x50/
  +0xa4/+0xf4), the global DAT_0060795c, and case-insensitive name
  comparisons (__strcmpi) decides between: direct return codes
  (0xc0000230/232/234, flag-derived 0xc0000030/33 codes), a same-file
  identity check via CreateFileA + GetFileInformationByHandle
  (dwVolumeSerialNumber / nFileIndexHigh / nFileIndexLow) around
  LAB_004607f1, and a close-and-retry block at LAB_00460894
  (unit_close_finalize(cb_addr, 0) between flag 0x100 set/clear with
  conditional +0x118 bit 0x20 updates, restoring +0x58).

Globals touched:
  DAT_0060795c  (0x60795c): int32 mode flag (module-level cell below;
                 registered name g_user_exit_hook_present).
  String/pointer constants at 0x489eb4..0x489ef7 (see _DATA layout below).

Translation notes:
- Pointers are native int addresses into the caller-provided mapping `mem`.
  Locals live in one frame bytearray; addresses handed to callees are
  (frame, offset) pairs (house convention, cf. FUN_0045d140(param, mem)).
- String constants verified byte-for-byte (rea read_bytes @0x489eb4):
    0x489eb4 "USER"   0x489ebc dword 0x00434f4e (ptr->"CON"; raw bytes "NOC")
    0x489ec0 "COM1"   0x489ec8 dword 0x00434f4e   0x489ecc "USER"
    0x489ed4 "CONOUT$" 0x489edc "USER"  0x489ee4 "CONOUT$"
    0x489eec dword 0x00434f4e   0x489ef0 dword 0x00434f4e   0x489ef4 "CON"
  NOTE (quirks kept literally): where the pseudocode says
  `(char *)&PTR_DAT_00489ec8` / `&PTR_DAT_00489eec` / `&PTR_DAT_00489ef0`
  the native operand is the ADDRESS of the pointer slot, i.e. the raw 4
  bytes "NOC\0" — NOT the pointed-to "CON".  Likewise `local_194 =
  PTR_DAT_00489ebc` stores the dword 0x00434f4e into the buffer, whose
  little-endian bytes read as the string "NOC".  These are translated
  as-is.
- FUN_0046ec90 (__strcmpi) is not translated yet (another stream); it is
  imported lazily.  Operands: bytes objects stand for NUL-terminated
  string literals; (frame, off) pairs stand for &local_194; raw ints stand
  for char* values loaded out of `mem` (e.g. *(char**)(cb_addr+0x50)).
  UNRESOLVED: the callee must accept these operand representations.
- External KERNEL32 entry points are stubs keyed by their IAT slot (house
  convention, cf. FUN_00476d28.py); native semantics live in kernel32.dll.
  _BY_HANDLE_FILE_INFORMATION is modelled as its raw 0x34 bytes; the three
  compared fields sit at +0x1c (dwVolumeSerialNumber), +0x2c
  (nFileIndexHigh), +0x30 (nFileIndexLow) — matching the asm reads
  [EBP-0x3c/-0x2c/-0x28] (local_5c) and [EBP-0x70/-0x60/-0x5c] (local_90).
- Return values are native EAX (uint32); the pseudocode's negative forms
  are the same bits (e.g. -0x3ffffdce == 0xc0000232).


Moved from the flat ``port_sync/FUN_00460490.py`` to
``pansym/runtime/forrtl/open_statement_preprocessor.py`` (deep-refactor step 11,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_00460490.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations

import struct

# Callees (lazily imported where the house style does so).
from pansym.runtime.forrtl.write import FUN_004554f0  # native 0x4554f0 (record_write_funnel)
from pansym.runtime.forrtl.decode_open_filename import FUN_0045fe50  # native 0x45fe50 (decode_open_filename)
from pansym.runtime.forrtl.filename_extension_classify import FUN_0044bc10  # native 0x44bc10 (other slice)
from pansym.runtime.forrtl.units import unit_close_finalize as FUN_0044ecf0  # native 0x44ecf0


def _r32(mem, addr: int) -> int:
    """Dword load (little-endian), unsigned value."""
    return struct.unpack_from("<I", mem, addr)[0]


def _w32(mem, addr: int, val: int) -> None:
    """Dword store (little-endian)."""
    struct.pack_into("<I", mem, addr, val & 0xFFFFFFFF)


def _negmask(cond: bool) -> int:
    """Mirror of the NEG/SBB idiom: 0xffffffff if cond else 0."""
    return 0xFFFFFFFF if cond else 0


# ---------------------------------------------------------------------------
# Globals
# ---------------------------------------------------------------------------
# DAT_0060795c (0x60795c): int32 mode flag (native initial value not in the
# code artifacts; injectable cell).  Registered name g_user_exit_hook_present.
g_user_exit_hook_present = [0]


# ---------------------------------------------------------------------------
# KERNEL32 imports (external to the binary), via IAT dwords:
#   [0x47a070] CreateFileA  [0x47a094] GetFileInformationByHandle
#   [0x47a04c] CloseHandle
# ---------------------------------------------------------------------------
KERNEL32_RESULT = {"CreateFileA": 0xFFFFFFFF, "GetFileInformationByHandle": 0,
                   "CloseHandle": 1}
KERNEL32_CALLS = []  # log of stub calls: (name, args)


def _KERNEL32_CreateFileA(lpFileName, dwDesiredAccess, dwShareMode,
                          lpSecurityAttributes, dwCreationDisposition,
                          dwFlagsAndAttributes, hTemplateFile) -> int:
    """IAT 0x47a070: CreateFileA(...) -> HANDLE (0xffffffff = INVALID_HANDLE)."""
    KERNEL32_CALLS.append(("CreateFileA", (lpFileName, dwDesiredAccess,
                                           dwShareMode, lpSecurityAttributes,
                                           dwCreationDisposition,
                                           dwFlagsAndAttributes,
                                           hTemplateFile)))
    return KERNEL32_RESULT["CreateFileA"]


def _KERNEL32_GetFileInformationByHandle(hFile, lpFileInformation) -> int:
    """IAT 0x47a094: GetFileInformationByHandle(hFile, lpFI) -> BOOL.

    lpFileInformation is (frame, off); the stub leaves the 0x34-byte struct
    untouched (native semantics live in kernel32.dll).
    """
    KERNEL32_CALLS.append(("GetFileInformationByHandle",
                           (hFile, lpFileInformation)))
    return KERNEL32_RESULT["GetFileInformationByHandle"]


def _KERNEL32_CloseHandle(hObject) -> int:
    """IAT 0x47a04c: CloseHandle(hObject) -> BOOL."""
    KERNEL32_CALLS.append(("CloseHandle", (hObject,)))
    return KERNEL32_RESULT["CloseHandle"]


def _strcmpi(a, b) -> int:
    """Thunk for FUN_0046ec90 (__strcmpi, native 0x46ec90).

    a / b: bytes (NUL-terminated literal), (frame, off) pair, or int address
    into `mem` — representations are passed through unresolved (see module
    notes).
    """
    from pansym.native.strcmpi import __strcmpi as FUN_0046ec90
    return FUN_0046ec90(a, b)


# Frame layout (one bytearray standing in for EBP-0x190 .. EBP):
F_SIZE = 0x190
L_BUF = 0x000   # local_194   @ EBP-0x190 (file-name buffer, up to 0x100)
L_INFO2 = 0x104  # local_90    @ EBP-0x8c  (_BY_HANDLE_FILE_INFORMATION, 0x34)
L_INFO1 = 0x138  # local_5c    @ EBP-0x58  (_BY_HANDLE_FILE_INFORMATION, 0x34)
L_BLK = 0x16c    # local_28..  @ EBP-0x24  (5 dwords: +0x54/+0x2c/+0x30/+0x20/+0x24)
L_14 = 0x17c     # local_14    @ EBP-0x10
L_10 = 0x180     # local_10    @ EBP-0xc
L_C = 0x184      # local_c     @ EBP-0x8
L_8 = 0x188      # local_8     @ EBP-0x4

# .data string/pointer constants (bytes verified against the binary; see
# module docstring).  Raw 4-byte groups are the pointer slots used AS
# strings by this function ("NOC" byte pattern).
S_USER = b"USER\x00"        # 0x489eb4 / 0x489ecc / 0x489edc
S_COM1 = b"COM1\x00"        # 0x489ec0 (dword+byte stores)
PTRCON_RAW = b"NOC\x00"     # raw bytes of dword 0x00434f4e at 0x489ec8/0x489eec/0x489ef0
S_CONOUT = b"CONOUT$\x00"   # 0x489ed4 / 0x489ee4
S_CON = b"CON\x00"          # 0x489ef4
PTR_DAT_00489EBC = 0x00434F4E  # 0x489ebc: pointer value stored into local_194


def open_statement_preprocessor(opts_addr: int, cb_addr: int, mem) -> int:
    """Mirror of 0x460490..0x460996.

    opts_addr: int address of the OPEN-options struct (dwords at
               +0x00,+0x20,+0x24,+0x2c,+0x30,+0x34,+0x54,+0x80,+0x84,+0x90,
               +0x94).
    cb_addr:   int address of the file-state struct (+0x50,+0x58,+0xa4,
               +0xf4,+0x118,+0x11c,+0x120).
    mem:       raw memory mapping (address -> byte) covering both structs.
    Returns:   int (u32) — 0, -1 (0xffffffff), or a 0xc0000xxx status code.
    """
    from pansym.native.strcmpi import __strcmpi as FUN_0046ec90  # noqa: F401  (native 0x46ec90; export index name __strcmpi)

    frame = bytearray(F_SIZE)
    iVar4 = cb_addr
    bVar3 = False
    # 0x46049c-0x4604a7: zero the four flag locals
    _w32(frame, L_14, 0)   # local_14 = 0
    _w32(frame, L_10, 0)   # local_10 = 0
    _w32(frame, L_8, 0)    # local_8 = 0
    _w32(frame, L_C, 0)    # local_c = 0
    # 0x4604a8-0x4604ad: FUN_004554f0(cb_addr, 0, 0)
    FUN_004554f0(cb_addr, 0, 0)
    # 0x4604ae-0x4604ce: copy the five opts_addr dwords into the local block
    _w32(frame, L_BLK + 0x00, _r32(mem, opts_addr + 0x54))   # local_28 = opts_addr[0x15]
    _w32(frame, L_BLK + 0x04, _r32(mem, opts_addr + 0x2C))   # local_24 = opts_addr[0xb]
    _w32(frame, L_BLK + 0x08, _r32(mem, opts_addr + 0x30))   # local_20 = opts_addr[0xc]
    _w32(frame, L_BLK + 0x0C, _r32(mem, opts_addr + 0x20))   # local_1c = opts_addr[8]
    _w32(frame, L_BLK + 0x10, _r32(mem, opts_addr + 0x24))   # local_18 = opts_addr[9]
    # 0x4604cf-0x4604dd: FUN_0045fe50(iVar4, &local_28, &local_194, &cb_addr)
    cb_addr_out = [cb_addr]  # &cb_addr (LEA [EBP+0xc]) in/out slot
    iVar5 = FUN_0045fe50(iVar4, (frame, L_BLK), (frame, L_BUF), cb_addr_out)
    cb_addr = cb_addr_out[0]
    # 0x4604e0: TEST EAX,EAX; JNZ 0x460990 -> return iVar5
    if iVar5 != 0:
        return iVar5 & 0xFFFFFFFF
    iVar5 = _r32(frame, L_C)  # iVar5 = local_c

    # ---- outer switch (*opts_addr), jump table @0x460998 ------------------
    outer = _r32(mem, opts_addr + 0x00)
    iVar6 = 0
    if outer == 0 or outer == 1:
        bVar3 = True
        iVar6 = _r32(frame, L_10)          # iVar6 = local_10
    elif outer == 2:
        iVar6 = 1                          # goto LAB_00460530 directly
    elif outer == 3:
        iVar5 = 1
        iVar6 = _r32(frame, L_10)
    elif outer == 4:
        _w32(frame, L_8, 1)                # local_8 = 1
        iVar6 = _r32(frame, L_10)
    else:
        # default: flag-derived status
        fl = _r32(mem, iVar4 + 0x11C)
        return (_negmask((fl & 0x10000000) != 0) & 0x20C) + 0xC0000030

    local_8 = _r32(frame, L_8)

    # ---- inner switch (opts_addr[0xd]), jump table @0x4609ac --------------
    # action: small-int code, or the address `opts_addr` (LAB_004605d7).
    action = None
    goto_d7 = False        # LAB_004605d7: action = opts_addr
    goto_60894 = False     # LAB_00460894 (flush/retry block)
    goto_607f1 = False     # LAB_004607f1 (name accepted)
    inner = _r32(mem, opts_addr + 0x34)  # opts_addr[0xd]
    if inner == 0:
        # case 0: if (iVar6 || local_8) goto caseD_2
        if iVar6 != 0 or local_8 != 0:
            inner = 2  # fall into case 2 arm below
        else:
            inner = 1  # fall through into case 1 arm
    if inner == 1:
        if bVar3 or iVar5 != 0:
            action = 3
        elif iVar6 == 0:
            if local_8 == 0:
                goto_d7 = True
            else:
                action = 8
        else:
            action = 2
    elif inner == 2:
        if bVar3 or iVar5 != 0:
            fl = _r32(mem, iVar4 + 0x11C)
            action = (_negmask((fl & 0x20000000) != 0) & 0xFFFFFFFC) + 0xB
        elif iVar6 == 0:
            if local_8 == 0:
                goto_d7 = True
            else:
                action = 9
        else:
            action = 6
    elif inner == 3 or inner == 4:
        if bVar3 or iVar5 != 0:
            action = 5
        elif iVar6 != 0:
            action = 4
        elif local_8 != 0:
            action = 0xA
        else:
            goto_d7 = True
    else:
        # default
        fl = _r32(mem, iVar4 + 0x11C)
        return (_negmask((fl & 0x10000000) != 0) & 0x20E) + 0xC0000030
    if goto_d7:
        action = opts_addr

    # 0x4605da: action selected
    # ---- checks on opts_addr[0x20]/[0x24]/[0x25] vs DAT_0060795c ----------
    if _r32(mem, opts_addr + 0x80) != 0 and g_user_exit_hook_present[0] == 0:
        return 0xC0000232  # -0x3ffffdce
    local_14 = _r32(frame, L_14)
    if _r32(mem, opts_addr + 0x90) != 0:
        if g_user_exit_hook_present[0] == 0:
            return 0xC0000234  # -0x3ffffdcc
        local_14 = _r32(mem, opts_addr + 0x94)  # local_14 = opts_addr[0x25]
        _w32(frame, L_14, local_14)
    if g_user_exit_hook_present[0] == 0:
        # 0x460644: __strcmpi(&local_194, "USER")
        if FUN_0046ec90((frame, L_BUF), S_USER) == 0:
            # local_194 = PTR_DAT_00489ebc (dword 0x00434f4e -> bytes "NOC\0")
            _w32(frame, L_BUF, PTR_DAT_00489EBC)
    # 0x460644-0x46064e: iVar5 = FUN_0044bc10(iVar4, &local_194)
    iVar5 = FUN_0044bc10(iVar4, (frame, L_BUF))
    if iVar5 != 0xFFFFFFFF:
        if action == 3:
            action = 1
        elif action != 5 and (_r32(mem, iVar4 + 0x11C) & 0x8000000) != 0:
            fl = _r32(mem, iVar4 + 0x11C)
            return (_negmask((fl & 0x10000000) != 0) & 0x1F6) + 0xC0000033

    # ---- the -4/-1 handling block (LAB_004606e5 region) ----------------
    enter_606e5 = False
    if g_user_exit_hook_present[0] == 0:
        if iVar5 != 0xFFFFFFFA:  # -6
            enter_606e5 = True
        else:
            pass                 # iVar5 == -6: skip to the strcmpi chain
    else:
        if iVar5 != 0xFFFFFFFA:
            if iVar5 != 1 and local_14 != 0:
                return 0xC0000234
            if iVar5 != 0xFFFFFFFA and iVar5 != 1 and \
                    _r32(mem, opts_addr + 0x80) != 0:
                return 0xC0000232
        enter_606e5 = True
    if enter_606e5:
        if iVar5 == 0xFFFFFFFC:  # -4
            # local_194 = "COM1" (dword [0x489ec0] + byte [0x489ec4])
            _w32(frame, L_BUF, 0x4D4F4341)   # "COM1"
            frame[L_BUF + 4] = 0x00
        elif iVar5 == 0xFFFFFFFF:  # -1
            # 0x46082c: CreateFileA(&local_194, 0, 3, 0, 3, 0, 0)
            hFile = _KERNEL32_CreateFileA((frame, L_BUF), 0, 3, 0, 3, 0, 0)
            if hFile != 0xFFFFFFFF:
                _KERNEL32_GetFileInformationByHandle(hFile, (frame, L_INFO1))
                _KERNEL32_GetFileInformationByHandle(_r32(mem, iVar4 + 0xA4),
                                                     (frame, L_INFO2))
                _KERNEL32_CloseHandle(hFile)
                # local_5c @L_INFO1: vol@+0x1c idxHi@+0x2c idxLo@+0x30
                # local_90 @L_INFO2: same offsets
                if ((_r32(frame, L_INFO1 + 0x1C) != _r32(frame, L_INFO2 + 0x1C) or
                     _r32(frame, L_INFO1 + 0x2C) != _r32(frame, L_INFO2 + 0x2C)) or
                        _r32(frame, L_INFO1 + 0x30) != _r32(frame, L_INFO2 + 0x30)):
                    goto_60894 = True
                else:
                    goto_607f1 = True
            else:
                goto_60894 = True

    # ---- __strcmpi chain (LAB_00460777 region) --------------------------
    if not goto_60894 and not goto_607f1:
        file_name = _r32(mem, iVar4 + 0x50)  # *(char **)(iVar4 + 0x50)
        if g_user_exit_hook_present[0] != 0:
            # 0x4606ee-0x460715: two (file,name) match pairs -> LAB_004607f1
            if (FUN_0046ec90(file_name, PTRCON_RAW) == 0 and
                    FUN_0046ec90((frame, L_BUF), S_USER) == 0):
                goto_607f1 = True
            elif (FUN_0046ec90(file_name, S_CONOUT) == 0 and
                    FUN_0046ec90((frame, L_BUF), S_USER) == 0):
                goto_607f1 = True
        if not goto_607f1:
            # 0x460729-0x46077c: the "reopen needed" test
            m = FUN_0046ec90(file_name, S_CONOUT)          # vs "CONOUT$" (0x489ee4)
            if m != 0 or FUN_0046ec90((frame, L_BUF), PTRCON_RAW) != 0:
                m2 = FUN_0046ec90(file_name, PTRCON_RAW)   # vs "NOC" (0x489ef0)
                if m2 != 0 or FUN_0046ec90((frame, L_BUF), S_CON) != 0:
                    if FUN_0046ec90((frame, L_BUF), file_name) != 0:
                        goto_60894 = True
                # else -> LAB_004607f1
            # else -> LAB_004607f1

    # ---- LAB_00460894: set 0x100, unit_close_finalize(cb_addr, 0), clear ------
    if goto_60894:
        uVar2 = _r32(mem, iVar4 + 0x120)
        uVar1 = _r32(mem, iVar4 + 0x58)
        _w32(mem, iVar4 + 0x120, uVar2 | 0x100)
        if g_user_exit_hook_present[0] != 0 and (uVar2 & 0x40) != 0:
            _w32(mem, iVar4 + 0x118, _r32(mem, iVar4 + 0x118) | 0x20)
        iVar5 = FUN_0044ecf0(iVar4, 0)
        uVar2 = _r32(mem, iVar4 + 0x120)
        _w32(mem, iVar4 + 0x120, uVar2 & 0xFFFFFEFF)
        if g_user_exit_hook_present[0] != 0 and (uVar2 & 0x40) != 0:
            _w32(mem, iVar4 + 0x118, _r32(mem, iVar4 + 0x118) & 0xFFFFFFDF)
        _w32(mem, iVar4 + 0x58, uVar1)
        if iVar5 == 0:
            return 0xFFFFFFFF  # -1
        return iVar5 & 0xFFFFFFFF

    # ---- LAB_004607f1 ----------------------------------------------------
    if (_r32(mem, iVar4 + 0x11C) & 0x8000000) != 0 and \
            _r32(mem, iVar4 + 0xF4) != action and \
            (_r32(mem, opts_addr + 0x34) != 0 or _r32(mem, opts_addr + 0x00) != 0):
        return 0xC0000230  # -0x3ffffdd0
    if g_user_exit_hook_present[0] != 0:
        uVar2 = _r32(mem, iVar4 + 0x120)
        if (uVar2 & 0x40) != 0 and _r32(mem, opts_addr + 0x80) != 0:
            if _r32(mem, opts_addr + 0x84) != 0:
                _w32(mem, iVar4 + 0x120, uVar2 | 0x80)
                return 0
            _w32(mem, iVar4 + 0x120, uVar2 & 0xFFFFFF7F)
    return 0


FUN_00460490 = open_statement_preprocessor
