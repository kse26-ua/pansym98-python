"""crt_fopen — CRT fopen stream opener
(Pansym98.exe @ 0x47446c; MSVCRT fopen shape).

Native address range: 0x47446c .. 0x4745dc (exclusive end), 368 addresses,
44 basic blocks (Ghidra 12.2).
Native signature:  undefined4 *FUN_0047446c(undefined4 param_1,
                   char *param_2, undefined4 param_3, undefined4
                   *param_4)   [cdecl]
Frame:            PUSH EBP; PUSH EBX/ESI/EDI
Globals touched:  DAT_00607948 (0x607948, the default open flags;
                  image 0), _DAT_006077a0 (0x6077a0, lock counter)
Calls:            FUN_00476d7f (0x476d7f, the low-level open; other slice)
Callers:          0x46f7ea, 0x46fd8f

Translation notes:
- fopen mode-string parser: 'a' -> uVar6 0x109, 'r' -> 0 with
  uVar7 = DAT_00607948|1, 'w' -> 0x301 with DAT_00607948|2 (anything
  else -> 0).  The modifier loop consumes 'T' (0x1000, once), '+'
  (0x02, clear 0x01, uVar7 = uVar7&0xfffffffc|0x80), 'D' (0x40, once),
  'R'/'S' (0x10/0x20, once each via bVar3), 'b' (0x8000 when no 0xc000),
  'c' (uVar7|0x4000, once via bVar4), 'n' (uVar7&0xffffbfff, once),
  't' (0x4000 when no 0xc000); any second occurrence or unknown char
  sets bVar2 = false (parse stops, mode accepted).  At the end (NUL or
  !bVar2) opens via FUN_00476d7f(param_1, uVar6, param_3, 0x1a4) and,
  on success, initializes the FILE struct (flags uVar7, fd, zeroed
  cursor/count/base/tmpfname) returning param_4.
- param_2 is a native string in `mem` (optional trailing arg);
  param_4 is the FILE native address.
- POLISH NOTE: function renamed crt_fopen; FUN_00476d7f stays a
  deferred raw import; no behavioural change.


Moved from the flat ``port_sync/FUN_0047446c.py`` to
``pansym/native/crt_fopen.py`` (deep-refactor step 29i,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_0047446c.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations

from typing import MutableMapping, Optional

# Globals at their native addresses (image-initial values).
# UNRESOLVED: runtime-initialised CRT state, modelled zero-filled.
_default_open_flags = 0     # @ 0x607948, DAT_00607948
_stream_lock_count = 0      # @ 0x6077a0, _DAT_006077a0


def _rd8(mem: MutableMapping[int, int], a: int) -> int:
    return mem[a & 0xFFFFFFFF]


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


def crt_fopen(param_1: int, param_2: int, param_3: int, param_4: int,
              mem: Optional[MutableMapping[int, int]] = None) -> int:
    """Mirror of 0x47446c..0x4745db (see docstring).

    param_2: native address of the mode string inside `mem`.
    param_4: native address of the FILE struct to initialise.
    Returns: param_4 on success, 0 on failure.
    """
    import pansym.native.crt_sopen as _m1                 # native 0x476d7f (other slice)
    crt_lowlevel_open = getattr(_m1, "FUN_00476d7f",
                                getattr(_m1, "FUN_00476d7f".upper(), None))

    global _stream_lock_count
    if mem is None:
        raise ValueError("UNRESOLVED: crt_fopen needs `mem` for the "
                         "mode string")
    param_2 = param_2 & 0xFFFFFFFF
    param_4 = param_4 & 0xFFFFFFFF
    seen_c_or_n = False                       # bVar4: 'c'/'n' consumed once
    seen_r_or_s = False                       # bVar3: 'R'/'S' consumed once
    c = _rd8(mem, param_2)
    # 0x474489-0x4744ad: the mode class
    if c == 0x61:                             # 'a'
        open_mode = 0x109
        file_flags = (_default_open_flags | 2) & 0xFFFFFFFF
    else:
        if c == 0x72:                         # 'r'
            open_mode = 0
            file_flags = (_default_open_flags | 1) & 0xFFFFFFFF
        elif c != 0x77:                       # 'w'
            return 0
        else:
            open_mode = 0x301
            file_flags = (_default_open_flags | 2) & 0xFFFFFFFF
    parse_ok = True                           # bVar2
    # 0x4744b0-0x474595: the modifier loop
    while True:
        c = _rd8(mem, (param_2 + 1) & 0xFFFFFFFF)
        param_2 = (param_2 + 1) & 0xFFFFFFFF
        if c == 0 or not parse_ok:
            fd = crt_lowlevel_open(param_1, open_mode, param_3, 0x1A4, mem)
            if _i32(fd) < 0:
                return 0
            _stream_lock_count = (_stream_lock_count + 1) & 0xFFFFFFFF
            _w32(mem, param_4 + 0xC, file_flags)   # param_4[3]
            _w32(mem, param_4 + 4, 0)              # [1]
            _w32(mem, param_4, 0)                  # [0]
            _w32(mem, param_4 + 8, 0)              # [2]
            _w32(mem, param_4 + 0x1C, 0)           # [7]
            _w32(mem, param_4 + 0x10, fd)          # [4]
            return param_4
        if c < 0x55:
            if c == 0x54:                         # 'T'
                if (open_mode & 0x1000) == 0:
                    open_mode |= 0x1000
                    continue
            elif c == 0x2B:                       # '+'
                if (open_mode & 2) == 0:
                    open_mode = (open_mode & 0xFFFFFFFE) | 2
                    file_flags = (file_flags & 0xFFFFFFFC) | 0x80
                    continue
            elif c == 0x44:                       # 'D'
                if (open_mode & 0x40) == 0:
                    open_mode |= 0x40
                    continue
            elif c == 0x52:                       # 'R'
                if not seen_r_or_s:
                    seen_r_or_s = True
                    open_mode |= 0x10
                    continue
            elif c == 0x53 and not seen_r_or_s:   # 'S'
                seen_r_or_s = True
                open_mode |= 0x20
                continue
        else:
            if c == 0x62:                         # 'b'
                if (open_mode & 0xC000) != 0:
                    parse_ok = False
                    continue
                open_mode |= 0x8000
                continue
            if c == 0x63:                         # 'c'
                if not seen_c_or_n:
                    seen_c_or_n = True
                    file_flags |= 0x4000
                    continue
            else:
                if c != 0x6E:
                    if c != 0x74 or (open_mode & 0xC000) != 0:
                        parse_ok = False
                        continue
                    open_mode |= 0x4000
                    continue
                if not seen_c_or_n:               # 'n'
                    seen_c_or_n = True
                    file_flags &= 0xFFFFBFFF
                    continue
        parse_ok = False                        # LAB_00474590


# Import-contract aliases: callers importing the Ghidra stem keep working.
FUN_0047446c = crt_fopen
