"""crt_sopen — CRT _sopen-style low-level file open
(Pansym98.exe @ 0x476d7f; MSVCRT _sopen shape).

Native address range: 0x476d7f .. 0x477038 (exclusive end), 697
addresses, 87 basic blocks (Ghidra 12.2).
Native signature:  uint crt_sopen(LPCSTR param_1, uint param_2,
                   uint param_3, uint param_4)   [cdecl]
Frame:            PUSH EBP; SUB ESP,0x1c; the SECURITY_ATTRIBUTES
                  local_20 at [EBP-0x1c] (nLength/-0x1c,
                  lpSecurityDescriptor/-0x18, bInheritHandle/-0x14),
                  local_14/-0x10 (share mode), local_10/-0xc (access),
                  local_c/-8 (creation disposition), local_5/-1 (the
                  flags byte); the param_3 slot is reused for the
                  0x1a probe
Globals touched:  DAT_00607950 (0x607950, the default share mode;
                  image 0), DAT_0060773c (0x60773c, the umask-ish
                  mask; image 0), the fd table 0x26c8480 (limit
                  DAT_026c8580), _DAT_00607734 (0x607734),
                  DAT_00607738 (0x607738), DAT_0048a0bc (0x48a0bc,
                  image 1)
Calls:            CreateFileA via [0x47a070] (EXTERNAL:0x1d),
                  GetFileType via [0x47a0a0] (EXTERNAL:0x29),
                  CloseHandle via [0x47a04c] (EXTERNAL:0x14),
                  GetLastError via [0x47a004] (EXTERNAL:0x2),
                  crt_alloc_fd (0x477038; this slice), crt_set_fd_handle
                  (0x4770cd; this slice), crt_lseek (0x4745dc; this
                  slice), FUN_00478453 (0x478453; this slice),
                  FUN_0047830d (0x47830d; this slice), crt_close
                  (0x474d75; this slice), __dosmaperr (0x4769a1;
                  other slice)
Caller:           0x47446c (crt_fopen)

Translation notes:
- CRT sopen-ish: builds the access mask (0/1/2 -> 0x80000000/
  0x40000000/0xc0000000, else errno 0x16), the share mode (0x10/20/
  30/40 -> 0..3, else errno 0x16), the disposition (0x400/0 -> 3,
  0x100 -> 4, 0x200/0x600 -> 5, 0x300 -> 2, 0x500/0x700 -> 1, else
  errno 0x16), and the flags byte (0x10 when 0x80 set, plus 0x80 for
  the no-inherit/no-truncate cases).  The 0x100-overwrite flag, the
  0x40 (with the 0x10000 access bit via CONCAT13), the 0x1000, and the
  0x10/0x20 append modes fold into the CreateFileA attributes.  After
  the fd claim (crt_alloc_fd) and CreateFileA, the file-type bits
  (0x40 pipe / 0x08 device) are recorded in the fd-table byte (| 1),
  the std-handle wiring runs via crt_set_fd_handle when
  DAT_0048a0bc == 1, and the text-mode append probe (crt_lseek + the
  0x1a read probe FUN_00478453/FUN_0047830d) handles the append-mode
  seek.  Errors map through __dosmaperr / errno 0x18.
- POLISH NOTE: function renamed crt_sopen; callees wired to their
  polished names where clean modules exist (crt_alloc_fd, crt_set_fd_
  handle, crt_lseek, crt_close, __dosmaperr); FUN_00478453 /
  FUN_0047830d stay deferred raw imports (not yet polished).


Moved from the flat ``port_sync/FUN_00476d7f.py`` to
``pansym/native/crt_sopen.py`` (deep-refactor step 29j,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_00476d7f.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations

from typing import MutableMapping, Optional

from pansym.native.crt_lseek import crt_lseek          # native 0x4745dc
from pansym.native.crt_close import crt_close          # native 0x474d75
from pansym.native.crt_alloc_fd import crt_alloc_fd       # native 0x477038
from pansym.native.crt_set_fd_handle import crt_set_fd_handle  # native 0x4770cd

_default_share_mode = 0    # @ 0x607950, DAT_00607950 (image 0)
_umask_mask = 0            # @ 0x60773c, DAT_0060773C
_crt_psh_flag = 1          # @ 0x48a0bc, DAT_0048A0BC (PE image value)
_FD_TABLE = 0x26C8480
_nhandle = 0               # @ 0x26c8580, DAT_026C8580
_errno = 0                 # @ 0x607734, _DAT_00607734
_doserrno = 0              # @ 0x607738, DAT_00607738


def CreateFileA(name, access, sharemode, sa, creation, flags, template):
    """UNRESOLVED EXTERNAL: KERNEL32!CreateFileA ([0x47a070] IAT)."""
    return 0xFFFFFFFF


def GetFileType(hFile):
    """UNRESOLVED EXTERNAL: KERNEL32!GetFileType ([0x47a0a0] IAT)."""
    return 1


def CloseHandle(hObject):
    """UNRESOLVED EXTERNAL: KERNEL32!CloseHandle ([0x47a04c] IAT)."""
    return 1


def GetLastError():
    """UNRESOLVED EXTERNAL: KERNEL32!GetLastError ([0x47a004] IAT)."""
    return 0


def _r32(mem: MutableMapping[int, int], a: int) -> int:
    a &= 0xFFFFFFFF
    return (mem[a] | (mem[a + 1] << 8) | (mem[a + 2] << 16)
            | (mem[a + 3] << 24)) & 0xFFFFFFFF


def _w32(mem: MutableMapping[int, int], a: int, v: int) -> None:
    a &= 0xFFFFFFFF
    v &= 0xFFFFFFFF
    mem[a] = v & 0xFF
    mem[a + 1] = (v >> 8) & 0xFF
    mem[a + 2] = (v >> 16) & 0xFF
    mem[a + 3] = (v >> 24) & 0xFF


def _i32(x: int) -> int:
    x &= 0xFFFFFFFF
    return x - 0x100000000 if x & 0x80000000 else x


def crt_sopen(param_1: int, param_2: int, param_3: int, param_4: int,
              mem: Optional[MutableMapping[int, int]] = None) -> int:
    """Mirror of 0x476d7f..0x477037 (see docstring).

    Returns the claimed fd, or 0xFFFFFFFF on failure.
    """
    global _errno, _doserrno
    import pansym.native.__dosmaperr as _m1                 # native 0x4769a1 (__dosmaperr)
    import pansym.native.crt_chsize as _m2                 # native 0x47830d (this slice)
    import pansym.native.crt_lowlevel_read as _m3                 # native 0x478453 (this slice)
    __dosmaperr = getattr(_m1, "__dosmaperr",
                          getattr(_m1, "FUN_004769a1", None))
    FUN_0047830d = getattr(_m2, "FUN_0047830d",
                           getattr(_m2, "FUN_0047830d".upper(), None))
    FUN_00478453 = getattr(_m3, "FUN_00478453",
                           getattr(_m3, "FUN_00478453".upper(), None))

    if mem is None:
        raise ValueError("UNRESOLVED: crt_sopen needs `mem` for the "
                         "fd table")
    param_1 = param_1 & 0xFFFFFFFF
    param_2 = param_2 & 0xFFFFFFFF
    param_3 = param_3 & 0xFFFFFFFF
    # 0x476d8e-0x476dcc: the SECURITY_ATTRIBUTES + flags byte
    inherit_ok = (param_2 & 0x80) == 0          # bVar7
    sa_nlength = 0xC
    sa_sd = 0
    flags_byte = 0 if inherit_ok else 0x10      # local_5
    sa_inherit = 1 if inherit_ok else 0
    if (param_2 & 0x8000) == 0 and ((param_2 & 0x4000) != 0
                                    or _default_share_mode != 0x8000):
        flags_byte |= 0x80
    # 0x476dd2-0x476e09: the access mode
    oflag_access = param_2 & 3                  # uVar2
    if oflag_access == 0:
        desired_access = 0x80000000             # GENERIC_READ
    elif oflag_access == 1:
        desired_access = 0x40000000             # GENERIC_WRITE
    elif oflag_access == 2:
        desired_access = 0xC0000000             # GENERIC_READ|GENERIC_WRITE
    else:
        _errno = 0x16                           # EINVAL
        _doserrno = 0
        return 0xFFFFFFFF
    # 0x476e0c-0x476e3d: the share mode
    if param_3 == 0x10:
        share_mode = 0                          # local_14
    elif param_3 == 0x20:
        share_mode = 1
    elif param_3 == 0x30:
        share_mode = 2
    elif param_3 == 0x40:
        share_mode = 3
    else:
        _errno = 0x16
        _doserrno = 0
        return 0xFFFFFFFF
    # 0x476e3d-0x476ead: the disposition
    oflag_dispo = param_2 & 0x700
    if oflag_dispo <= 0x400:
        if oflag_dispo == 0x400 or oflag_dispo == 0:
            creation_disposition = 3            # OPEN_EXISTING
        elif oflag_dispo == 0x100:
            creation_disposition = 4            # OPEN_ALWAYS
        elif oflag_dispo == 0x200:
            creation_disposition = 5            # TRUNCATE_EXISTING
        elif oflag_dispo == 0x300:
            creation_disposition = 2            # CREATE_ALWAYS
        else:
            _errno = 0x16
            _doserrno = 0
            return 0xFFFFFFFF
    else:
        if oflag_dispo == 0x600:
            creation_disposition = 5
        elif oflag_dispo == 0x500 or oflag_dispo == 0x700:
            creation_disposition = 1            # CREATE_NEW
        else:
            _errno = 0x16
            _doserrno = 0
            return 0xFFFFFFFF
    # 0x476ead-0x476ef7: the attribute fold
    file_attrs = 0x80                           # uVar2, FILE_ATTRIBUTE_NORMAL
    if (param_2 & 0x100) != 0 and ((~_umask_mask & param_4 & 0x80) == 0):
        file_attrs = 1                          # FILE_ATTRIBUTE_READONLY
    if (param_2 & 0x40) != 0:                   # _O_NOINHERIT-ish / 0x40
        file_attrs |= 0x4000000                 # FILE_ATTRIBUTE_TEMPORARY-ish
        desired_access |= 0x10000               # the CONCAT13 access bit
    if (param_2 & 0x1000) != 0:
        file_attrs |= 0x100                     # FILE_ATTRIBUTE_TEMPORARY
    if (param_2 & 0x20) == 0:
        if (param_2 & 0x10) != 0:
            file_attrs |= 0x10000000            # append-ish attribute
    else:
        file_attrs |= 0x8000000
    # 0x476ef7-0x477037: the fd claim + CreateFileA
    fd = crt_alloc_fd(mem)
    if fd == 0xFFFFFFFF:
        _doserrno = 0
        _errno = 0x18                           # EMFILE
    else:
        hFile = CreateFileA(param_1, desired_access, share_mode,
                            (sa_nlength, sa_sd, sa_inherit),
                            creation_disposition, file_attrs, 0)
        if hFile != 0xFFFFFFFF:
            file_type = GetFileType(hFile)
            if file_type != 0:
                if file_type == 2:
                    flags_byte |= 0x40          # pipe
                elif file_type == 3:
                    flags_byte |= 8             # device
                crt_set_fd_handle(fd, hFile, mem)
                entry_off = (fd & 0x1F) * 8
                tbl = _r32(mem, _FD_TABLE + (fd >> 5) * 4)
                append_bits = (flags_byte & 0x48)
                mem[(tbl + 4 + entry_off) & 0xFFFFFFFF] = \
                    (flags_byte | 1) & 0xFF
                if append_bits == 0 and (flags_byte & 0x80) != 0 and \
                        (param_2 & 2) != 0:
                    pos = crt_lseek(fd, 0xFFFFFFFF, 2, mem)
                    if pos == 0xFFFFFFFF:
                        if _doserrno != 0x83:
                            crt_close(fd, mem)
                            return 0xFFFFFFFF
                    else:
                        # the 0x1a append probe: one byte into the
                        # synthetic (int)&param_3 + 3 slot
                        got = FUN_00478453(fd, 0x1F001B00, 1, mem)
                        if ((got == 0 and mem[0x1F001B00] == 0x1A
                             and FUN_0047830d(fd, pos, mem)
                             == 0xFFFFFFFF)
                                or crt_lseek(fd, 0, 0, mem)
                                == 0xFFFFFFFF):
                            crt_close(fd, mem)
                            return 0xFFFFFFFF
                if append_bits == 0 and (param_2 & 8) != 0:
                    mem[(tbl + 4 + entry_off) & 0xFFFFFFFF] |= 0x20
                return fd
            CloseHandle(hFile)
        last_err = GetLastError()
        __dosmaperr(last_err, mem)
    return 0xFFFFFFFF


FUN_00476d7f = crt_sopen
