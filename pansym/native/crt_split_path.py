"""crt_split_path — readable translation of Pansym98.exe code at
0x46fb6c.

Native address range: 0x46fb6c .. 0x46fcb3 (exclusive end), 327 addresses,
47 basic blocks (Ghidra 12.2).
Native signature:  void FUN_0046fb6c(byte *param_1, byte *param_2,
                   undefined1 *param_3, int param_4, undefined1 *param_5)
                   [cdecl]
Frame:            PUSH EBP; PUSH ECX (local_8 @ [EBP-4]); PUSH EBX/ESI/EDI;
                  the param_1/param_2 stack slots are reused for the
                  cursor / last-separator
Globals touched:  the byte class table at 0x26c8340 (read as
                  [0x26c8341 + c] & 4 — DBCS lead-byte style skip)
Calls:            _strlen (0x4716a0; clean helper), FUN_00474c6d
                  (0x474c6d, strncpy-like; other slice)
Caller:           0x457f20

Semantics:
- Path splitter (splitdrive/splitpath): copies a leading "X:" drive
  prefix (when present) to param_2, the directory part to param_3, the
  basename to param_4 and the extension (including the dot) to
  param_5, each capped at 0xff bytes with NUL termination.  The last
  '/' or '\\' marks the directory end; the last '.' at or after the
  directory start marks the extension.  Characters with the class bit
  0x04 set (table byte [0x26c8341 + c] & 4) are skipped pairwise
  (DBCS trail handling).
- The 0xff caps are unsigned compares in the asm (JC/JNC against ESI =
  0xff): strictly-less keeps, otherwise clamp to 0xff.
- All addresses native; `mem` optional trailing argument (see
  FUN_0046ec3d).


Moved from the flat ``port_sync/FUN_0046fb6c.py`` to
``pansym/native/crt_split_path.py`` (deep-refactor step 29g,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_0046fb6c.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations

U32 = 0xFFFFFFFF
_CLASS_TABLE = 0x26C8340     # read as [0x26c8341 + c] & 4


def crt_split_path(param_1: int, param_2: int, param_3: int,
                   param_4: int, param_5: int, mem=None) -> None:
    """Mirror of 0x46fb6c..0x46fcb2 (see docstring).

    param_1: full-path string address; param_2..param_5: destination
    string addresses (drive, dir, base name, extension).  `mem` is the
    flat byte-addressable memory.
    """
    from pansym.native.strlen import _strlen                # native 0x4716a0 (clean helper)
    from pansym.native.crt_mbsnbcpy import FUN_00474c6d      # native 0x474c6d (other slice)

    if mem is None:
        raise ValueError("UNRESOLVED: crt_split_path needs `mem` for the "
                         "path strings")
    last_dot = 0                              # last '.' position
    param_1 = param_1 & U32
    param_2 = param_2 & U32
    param_3 = param_3 & U32
    param_4 = param_4 & U32
    param_5 = param_5 & U32

    def _strncpy(dst: int, src: int, n: int) -> None:
        FUN_00474c6d(dst, src, n, mem)

    # 0x46fb7e-0x46fba7: drive prefix
    sVar2 = _strlen(param_1, mem)
    if sVar2 == 0 or mem[(param_1 + 1) & U32] != 0x3A:
        cursor = param_1
        if param_2 != 0:
            mem[param_2] = 0
    else:
        if param_2 != 0:
            _strncpy(param_2, param_1, 2)
            mem[(param_2 + 2) & U32] = 0
        cursor = (param_1 + 2) & U32
    # 0x46fba9-0x46fc31: separator / extension scan
    dir_end = 0                               # last separator (+1) cursor
    param_1 = cursor
    if mem[cursor] != 0:
        while True:
            b = mem[param_1]
            if (mem[(_CLASS_TABLE + 1 + b) & U32] & 4) == 0:
                if b == 0x2F or b == 0x5C:
                    dir_end = (param_1 + 1) & U32
                elif b == 0x2E:
                    last_dot = param_1
            else:
                param_1 = (param_1 + 1) & U32
            param_1 = (param_1 + 1) & U32
            if mem[param_1] == 0:
                break
        if dir_end != 0:
            if param_3 != 0:
                uVar4 = (dir_end - cursor) & U32
                if 0xFE < uVar4:
                    uVar4 = 0xFF
                _strncpy(param_3, cursor, uVar4)
                mem[(uVar4 + param_3) & U32] = 0
            cursor = dir_end
            # goto LAB_0046fc33 (fall through)
        else:
            if param_3 != 0:
                mem[param_3] = 0
    else:
        if param_3 != 0:
            mem[param_3] = 0
    # LAB_0046fc33: base name / extension split
    if last_dot == 0 or last_dot < cursor:
        if param_4 != 0:
            uVar4 = 0xFF
            if (param_1 - cursor) & U32 < 0xFF:
                uVar4 = (param_1 - cursor) & U32
            _strncpy(param_4, cursor, uVar4)
            mem[(uVar4 + param_4) & U32] = 0
        if param_5 != 0:
            mem[param_5] = 0
    else:
        if param_4 != 0:
            uVar4 = (last_dot - cursor) & U32
            if 0xFE < uVar4:
                uVar4 = 0xFF
            _strncpy(param_4, cursor, uVar4)
            mem[(uVar4 + param_4) & U32] = 0
        if param_5 != 0:
            uVar4 = 0xFF
            if (param_1 - last_dot) & U32 < 0xFF:
                uVar4 = (param_1 - last_dot) & U32
            _strncpy(param_5, last_dot, uVar4)
            mem[(uVar4 + param_5) & U32] = 0
    return
