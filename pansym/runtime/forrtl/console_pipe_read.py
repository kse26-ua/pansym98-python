"""console_pipe_read (FUN_0045db00) — console/pipe read shim with CRLF
translation (Pansym98.exe).

Native address range: 0x45db00 .. 0x45dbfb (exclusive end), 251 addresses,
26 basic blocks (Ghidra 12.2).
Native signature:  BOOL FUN_0045db00(HANDLE param_1, LPVOID param_2,
                    DWORD param_3, DWORD *param_4, int param_5, int
                    param_6, DWORD param_7)   [cdecl]
Frame:            PUSH EBP; MOV EBP,ESP; PUSH EBX/ESI/EDI
Globals touched:  io_pending_flag (DAT_0060795c, 0x60795c, I/O pending
                  flag), crlf_literal (DAT_00489dd8, 0x489dd8, 2-byte
                  CRLF literal "\r\n", read verbatim from the PE image)
Calls:            pipe_translate helpers FUN_00478970 (0x478970) /
                  FUN_00478980 (0x478980), SetLastError via IAT [0x47a030]
                  (EXTERNAL:0xd), ReadFile via IAT [0x47a084]
                  (EXTERNAL:0x22)
Callers:          record_read_driver (0x45d200)

What it does (literal order):
    if io_pending_flag != 0:
        if param_7 == 1 or param_7 == 2: return -1     (native OR
                                                         EAX,0xffffffff)
        if param_5 == 0 or param_7 != 0xfffffffa:
            if param_7 == 0: bVar1 = true; pvVar2 = FUN_00478980()
            else:            pvVar2 = param_2
        else:
            bVar1 = true; pvVar2 = param_1
        if io_pending_flag != 0 and param_5 != 0 and param_6 != 0:
            FUN_00478970(pvVar2); FUN_00478980(pvVar2)  (native PUSH EBX
                before each; cdecl clean-up ADD ESP,8 covers both)
        if bVar1:
            DVar3 = FUN_00478970(param_2, param_3, pvVar2)
            *param_4 = DVar3
            if DVar3 == 0xffffffff: return 0
            FUN_00478970(&crlf_literal, 2, pvVar2, 0)
            *(param_2 + DVar3) = 10
            *param_4 += 1
            return 1
    SetLastError(0)                        ; IAT [0x47a030]
    *param_4 = 0
    BVar4 = ReadFile(param_1, param_2, param_3, &slot, NULL)
                                         ; IAT [0x47a084]; the native code
                                         ; reuses the param_7 stack slot
                                         ; (LEA EAX,[EBP+0x20]) as the
                                         ; bytes-read out-parameter
    *param_4 = slot
    return BVar4
- FUN_00478970 / FUN_00478980 use a varargs-style native usage (1, 3 and 4
  pushed args) which is forwarded verbatim.
- Address-based in the caller-provided raw-memory mapping `mem`
  (address -> byte): param_2 and pvVar2 are native buffer addresses; the
  CRLF write and the terminator store go through mem.
- KERNEL32 stubs: module-local SetLastError/ReadFile placeholders; the
  ReadFile stub writes the configured byte count into the out-slot
  (default 0 bytes, BOOL 1).


Moved from the flat ``port_sync/FUN_0045db00.py`` to
``pansym/runtime/forrtl/console_pipe_read.py`` (deep-refactor step 13,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_0045db00.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations


_IO_PENDING_FLAG = 0x60795C            # DAT_0060795c: I/O pending flag
_CRLF_LITERAL = 0x489DD8               # DAT_00489dd8: "\r\n" (2 bytes)


def _w32(mem, addr: int, val: int) -> None:
    """Dword store (little-endian)."""
    val &= 0xFFFFFFFF
    mem[addr] = val & 0xFF
    mem[addr + 1] = (val >> 8) & 0xFF
    mem[addr + 2] = (val >> 16) & 0xFF
    mem[addr + 3] = (val >> 24) & 0xFF


# KERNEL32 stubs reached through IAT slots 0x47a030 (SetLastError) and
# 0x47a084 (ReadFile).  Integration hooks: replaced by the environment
# providing the real calls.
_KERNEL32_RESULT = {"ReadFile": (1, 0)}   # (BOOL, bytes read)


def SetLastError(err: int) -> None:
    """UNRESOLVED EXTERNAL: KERNEL32!SetLastError(err).  Default no-op."""
    return None


def ReadFile(handle: int, buf: int, count: int, out_cell, overlapped: int) -> int:
    """UNRESOLVED EXTERNAL: KERNEL32!ReadFile(...).

    Default stub reports success with 0 bytes read (keeps the native
    branch structure exercisable).
    """
    bret, nbytes = _KERNEL32_RESULT["ReadFile"]
    out_cell[0] = nbytes & 0xFFFFFFFF
    return bret


def console_pipe_read(param_1: int, param_2: int, param_3: int, param_4,
                      param_5: int, param_6: int, param_7: int, mem) -> int:
    """Mirror of 0x45db00..0x45dbfa (console/pipe read shim).

    param_1: handle; param_2: buffer address; param_3: byte count;
    param_4: one-element out cell (bytes read); param_5/param_6: mode
    flags; param_7: pipe mode selector; mem: raw memory mapping
    (address -> byte).
    Returns: 1 with CRLF append, 0 on FUN_00478970 failure, -1 for pipe
    modes 1/2, or the ReadFile BOOL.
    """
    from pansym.native.report_error_ret0 import FUN_00478970 as pipe_translate  # native 0x478970 (pipe/write helper)
    from pansym.native.report_error_ret_minus1 import FUN_00478980 as pipe_buffer  # native 0x478980 (pipe helper)

    # 0x45db0a-0x45db16: EAX = io_pending_flag; ESI = 0; TEST; JZ -> ReadFile
    bVar1 = False
    dat = (mem[_IO_PENDING_FLAG] | (mem[_IO_PENDING_FLAG + 1] << 8)
           | (mem[_IO_PENDING_FLAG + 2] << 16) | (mem[_IO_PENDING_FLAG + 3] << 24))
    if dat != 0:
        # 0x45db1c-0x45db26: CMP param_7,1 / CMP param_7,2 -> return -1
        if param_7 == 1 or param_7 == 2:
            return -1
        # 0x45db28-0x45db4a: select the pipe buffer
        if param_5 == 0 or param_7 != 0xFFFFFFFA:
            if param_7 == 0:
                # 0x45db38-0x45db3f: bVar1 = true; pvVar2 = pipe_buffer()
                bVar1 = True
                pvVar2 = pipe_buffer()
            else:
                pvVar2 = param_2
        else:
            bVar1 = True
            pvVar2 = param_1
        # 0x45db4d-0x45db62: io_pending_flag && param_5 && param_6 ->
        #                   pipe_translate(pvVar2); pipe_buffer(pvVar2)
        if dat != 0 and param_5 != 0 and param_6 != 0:
            pipe_translate(pvVar2)
            pipe_buffer(pvVar2)
        # 0x45db66-0x45dbb7: the translating read
        if bVar1:
            # 0x45db6e-0x45db76: DVar3 = pipe_translate(param_2,param_3,pvVar2)
            DVar3 = pipe_translate(param_2, param_3, pvVar2)
            param_4[0] = DVar3 & 0xFFFFFFFF
            if DVar3 == 0xFFFFFFFF:
                return 0
            # 0x45dba0-0x45dbac: pipe_translate(&crlf_literal, 2, pvVar2, 0)
            pipe_translate(_CRLF_LITERAL, 2, pvVar2, 0)
            # 0x45dbac-0x45dbb7: *(param_2 + DVar3) = 10; *param_4 += 1
            mem[(param_2 + DVar3) & 0xFFFFFFFF] = 10
            param_4[0] = (param_4[0] + 1) & 0xFFFFFFFF
            return 1
    # 0x45dbc8-0x45dbf5: plain ReadFile path
    SetLastError(0)
    param_4[0] = 0
    slot = [0]
    BVar4 = ReadFile(param_1, param_2, param_3, slot, 0)
    param_4[0] = slot[0]
    return BVar4


# Backward-compatible native alias.
FUN_0045db00 = console_pipe_read
