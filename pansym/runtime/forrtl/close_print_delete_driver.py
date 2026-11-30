"""close_print_delete_driver (FUN_004617b0) — FORRTL print-on-close /
delete-on-close driver (Pansym98.exe).

Native address range: 0x4617b0 .. 0x4619f8 (exclusive end), 584 addresses,
50 basic blocks (Ghidra 12.2).
Native signature:  undefined4 FUN_004617b0(int param_1)   [cdecl]
Frame:            EBP frame; locals: command buffer local_3f8 [780],
                  _OSVERSIONINFOA local_ec (0x94 bytes), _STARTUPINFOA
                  local_58 (0x44 bytes, cb = 0x44), _PROCESS_INFORMATION
                  local_14
Globals touched:  none directly; literals: 0x489fc0 ("%s && DEL %s"),
                  0x489fd0 ("FOR_DEFAULT_PRINT_DEVICE"), PTR_DAT_00489fec
                  (fallback device pointer -> ""), 0x489ff0 ("Command.com
                  /C COPY \"%s\" %s"), 0x48a00c ("Cmd.exe /C COPY \"%s\"
                  %s") — read verbatim from the PE image
Calls:            FUN_0046ec3d (0x46ec3d, sprintf-style), FUN_0046e42e
                  (0x46e42e, environment lookup), CreateProcessA
                  (EXTERNAL:0x2a), SetThreadPriority (EXTERNAL:0x1),
                  CloseHandle (EXTERNAL:0x14), WaitForSingleObject
                  (EXTERNAL:0x28), DeleteFileA (EXTERNAL:0x27),
                  GetVersionExA (EXTERNAL:0x6), GetLastError
                  (EXTERNAL:0x2)
Callers:          0x4613b0 (unit_close_driver)

What it does (literal):
  Print-on-close / delete-on-close driver.  cb is the unit control block,
  passed as the _UnitCB OBJECT by unit_close_driver (this slice); dword
  fields via get32/set32, the byte test at +0x118 via the f118 slot.
  - local_3f8 zeroed (0xc3 dword iterations) and local_58 zeroed (0x11
    dword iterations) with local_58.cb = 0x44;
  - when +0x118 bit 0x80 is set the print command is built
    (FUN_0046ec3d, either single-arg form or "%s && DEL %s" with the file
    name twice when bit 0x20 is set — the bit is then cleared) and
    CreateProcessA runs (failure -> 0xc000001c), followed by
    SetThreadPriority(hThread, -1) (failure -> 0xc000001c) and
    CloseHandle(hProcess);
  - when the +0x118 BYTE bit 0x40 is set the COPY command is built via
    FOR_DEFAULT_PRINT_DEVICE (FUN_0046e42e, fallback PTR_DAT_00489fec),
    platform-selected by GetVersionExA dwPlatformId == 1
    (Command.com /C COPY "%s" %s vs Cmd.exe /C COPY "%s" %s),
    CreateProcessA + CloseHandle(hThread) + WaitForSingleObject(hProcess,
    0xffffffff) + CloseHandle(hProcess) with 0xc000001c on each failure,
    and the (+0x118 & 0x20 with +0xa4... native: *(int *)(param_1 + 0xa8)
    != 0) residual-error mapping to 0x40000005 with bit 0x20 cleared;
  - finally when (+0x118 & 0x20) && !(+0x118 & 0x10) the file is removed
    with DeleteFileA(*(LPCSTR *)(param_1 + 0x50)) (failure returns
    0xc000001c immediately).
  - The synthetic structs live at fixed mem addresses (FUN_0045c250
    OSVERSIONINFOA convention): local_3f8 @ 0x1F000D00 (780 bytes),
    local_ec @ 0x1F001000 (0x94 bytes), local_58 @ 0x1F001100 (0x44
    bytes), local_14 @ 0x1F001148 (0x10 bytes).
  - KERNEL32 stubs are module-local placeholders (FUN_00459020 convention);
    the GetVersionExA stub writes the configured dwPlatformId into the
    struct (FUN_0045c250 convention).
  - FUN_0046ec3d is varargs in the binary (1-, 3- and 4-arg call sites
    here); its pending translation decides the final bridge — calls are
    forwarded with mem appended (UNRESOLVED interface note).


Moved from the flat ``port_sync/FUN_004617b0.py`` to
``pansym/runtime/forrtl/close_print_delete_driver.py`` (deep-refactor step 11,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_004617b0.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations

_S_DEL = 0x489FC0            # "%s && DEL %s"
_S_FOR_DEF_PRINT = 0x489FD0  # "FOR_DEFAULT_PRINT_DEVICE"
_PTR_FALLBACK_DEV = 0x489FEC  # fallback device pointer (-> "")
_S_COMMAND_COM = 0x489FF0    # "Command.com /C COPY \"%s\" %s"
_S_CMD_EXE = 0x48A00C        # "Cmd.exe /C COPY \"%s\" %s"

# Synthetic stack locals.
_L3F8 = 0x1F000D00           # command buffer (780 bytes)
_LEC = 0x1F001000            # OSVERSIONINFOA (0x94 bytes)
_L58 = 0x1F001100            # STARTUPINFOA (0x44 bytes)
_L14 = 0x1F001148            # PROCESS_INFORMATION (0x10 bytes)


def _g32(cb, off: int) -> int:
    """Dword field read (object model)."""
    if hasattr(cb, "get32"):
        return cb.get32(off) & 0xFFFFFFFF
    return getattr(cb, "f{:x}".format(off), 0) & 0xFFFFFFFF


def _s32(cb, off: int, val: int) -> None:
    """Dword field write (object model)."""
    if hasattr(cb, "set32"):
        cb.set32(off, val & 0xFFFFFFFF)
    else:
        setattr(cb, "f{:x}".format(off), val & 0xFFFFFFFF)


def _g8(cb, off: int) -> int:
    """Byte field read (object model; byte-sized f<hex> slots)."""
    return getattr(cb, "f{:x}".format(off), 0) & 0xFF


def _w32m(mem, addr: int, val: int) -> None:
    """Dword store (little-endian)."""
    val &= 0xFFFFFFFF
    mem[addr] = val & 0xFF
    mem[addr + 1] = (val >> 8) & 0xFF
    mem[addr + 2] = (val >> 16) & 0xFF
    mem[addr + 3] = (val >> 24) & 0xFF


# KERNEL32 stubs (FUN_00459020 convention; integration hooks).
_KERNEL32_RESULT = {"GetLastError": 0, "GetVersionExA": (1, {0x10: 0})}


def GetLastError() -> int:
    """UNRESOLVED EXTERNAL: KERNEL32!GetLastError.  Configurable stub."""
    return _KERNEL32_RESULT["GetLastError"]


def CreateProcessA(app, cmd, pa, ta, inherit, flags, env, cwd, si, pi) -> int:
    """UNRESOLVED EXTERNAL: KERNEL32!CreateProcessA.  Default failure."""
    return 0


def SetThreadPriority(thread, prio) -> int:
    """UNRESOLVED EXTERNAL: KERNEL32!SetThreadPriority.  Default success."""
    return 1


def CloseHandle(handle) -> int:
    """UNRESOLVED EXTERNAL: KERNEL32!CloseHandle.  Default no-op."""
    return 1


def WaitForSingleObject(handle, ms) -> int:
    """UNRESOLVED EXTERNAL: KERNEL32!WaitForSingleObject.  Default 0."""
    return 0


def DeleteFileA(name) -> int:
    """UNRESOLVED EXTERNAL: KERNEL32!DeleteFileA.  Default success."""
    return 1


def GetVersionExA(mem, lpVersionInfo) -> int:
    """IAT stub (FUN_0045c250 convention): writes configured fields."""
    ret, fields = _KERNEL32_RESULT["GetVersionExA"]
    for off, val in fields.items():
        _w32m(mem, (lpVersionInfo + off) & 0xFFFFFFFF, val)
    return ret


def close_print_delete_driver(cb, mem=None) -> int:
    """Mirror of 0x4617b0..0x4619f7 (print/delete-on-close driver).

    cb: the unit control block (_UnitCB object per the unit_close_driver
    convention); mem: raw memory mapping (struct staging).
    """
    from pansym.native.crt_sprintf1 import FUN_0046ec3d  # native 0x46ec3d (crt_sprintf1; other slice)
    from pansym.native.crt_getenv import FUN_0046e42e  # native 0x46e42e (env lookup; other slice)

    status = 0
    # 0x4617d5-0x4617f4: zero local_3f8 (0xc3 dwords) and local_58
    for off in range(0, 0xC3 * 4, 4):
        _w32m(mem, (_L3F8 + off) & 0xFFFFFFFF, 0)
    for off in range(0, 0x11 * 4, 4):
        _w32m(mem, (_L58 + off) & 0xFFFFFFFF, 0)
    _w32m(mem, _L58, 0x44)                      # local_58.cb = 0x44

    # === 0x4617f7-0x46186c: print branch (+0x118 bit 0x80) ============
    if (_g32(cb, 0x118) & 0x80) != 0:
        if (_g32(cb, 0x118) & 0x20) == 0:
            FUN_0046ec3d(_L3F8, mem)            # single-arg native call
        else:
            FUN_0046ec3d(_L3F8, _S_DEL,
                         _g32(cb, 0x50), _g32(cb, 0x50), mem)
            _s32(cb, 0x118, _g32(cb, 0x118) & 0xFFFFFFDF)
        proc_ok = CreateProcessA(0, _L3F8, 0, 0, 1, 0x4000000, 0, 0,
                                 _L58, _L14)
        if proc_ok == 0:
            err = GetLastError()
            _s32(cb, 0xA8, err)
            status = 0xC000001C
        hThread = _r32m(mem, _L14 + 4)          # local_14.hThread
        prio_ok = SetThreadPriority(hThread, 0xFFFFFFFF)
        if prio_ok == 0:
            err = GetLastError()
            _s32(cb, 0xA8, err)
            status = 0xC000001C
        hProcess = _r32m(mem, _L14)             # local_14.hProcess
        CloseHandle(hProcess)

    # === 0x46186f-0x46196a: COPY branch (+0x118 byte bit 0x40) =========
    if (_g8(cb, 0x118) & 0x40) != 0:
        print_device = FUN_0046e42e(_S_FOR_DEF_PRINT, mem)
        if print_device == 0:
            print_device = _r32m(mem, _PTR_FALLBACK_DEV)
        _w32m(mem, _LEC, 0x94)                  # local_ec.dwOSVersionInfoSize
        GetVersionExA(mem, _LEC)
        if _r32m(mem, _LEC + 0x10) == 1:        # dwPlatformId == Win32s/9x
            file_name = _g32(cb, 0x50)
            copy_cmd = _S_COMMAND_COM
        else:
            file_name = _g32(cb, 0x50)
            copy_cmd = _S_CMD_EXE
        FUN_0046ec3d(_L3F8, copy_cmd, file_name, print_device, mem)
        proc_ok = CreateProcessA(0, _L3F8, 0, 0, 1, 0x4000000, 0, 0,
                                 _L58, _L14)
        if proc_ok == 0:
            err = GetLastError()
            _s32(cb, 0xA8, err)
            status = 0xC000001C
        else:
            hThread = _r32m(mem, _L14 + 4)
            close_ok = CloseHandle(hThread)
            if close_ok == 0:
                err = GetLastError()
                _s32(cb, 0xA8, err)
                status = 0xC000001C
            hProcess = _r32m(mem, _L14)
            wait_result = WaitForSingleObject(hProcess, 0xFFFFFFFF)
            if wait_result == 0xFFFFFFFF:
                err = GetLastError()
                _s32(cb, 0xA8, err)
                status = 0xC000001C
            close_ok = CloseHandle(hProcess)
            if close_ok == 0:
                err = GetLastError()
                _s32(cb, 0xA8, err)
                status = 0xC000001C
            if ((_g32(cb, 0x118) & 0x20) != 0
                    and _g32(cb, 0xA8) != 0):
                status = 0x40000005
                _s32(cb, 0x118, _g32(cb, 0x118) & 0xFFFFFFDF)

    # === 0x46196d-0x46198f: delete branch ==============================
    if ((_g32(cb, 0x118) & 0x20) != 0
            and (_g32(cb, 0x118) & 0x10) == 0):
        delete_ok = DeleteFileA(_g32(cb, 0x50))
        if delete_ok == 0:
            err = GetLastError()
            _s32(cb, 0xA8, err)
            return 0xC000001C
    return status


def _r32m(mem, addr: int) -> int:
    """Dword load (little-endian)."""
    return (mem[addr] | (mem[addr + 1] << 8) | (mem[addr + 2] << 16)
            | (mem[addr + 3] << 24)) & 0xFFFFFFFF


FUN_004617b0 = close_print_delete_driver
