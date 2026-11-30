"""decode_open_filename (FUN_0045fe50) — FORRTL open-filename decoder of
for_nt_open_proc.c (Pansym98.exe).

Native address range: 0x45fe50 .. 0x46045f (exclusive end), 1551 addresses,
138 basic blocks (Ghidra 12.2).
Native signature:  int FUN_0045fe50(int param_1, int *param_2, char
                    *param_3, int *param_4)   [cdecl]
Frame:            EBP frame, large locals: local_428/local_426 (temp file
                  buffer), local_324 (temp path), local_220 (path build),
                  local_11c (sprintf build); local_18/local_14/local_10/
                  local_c/local_8 scalars
Globals touched:  DAT_0060795c (0x60795c, registered name
                  g_user_exit_hook_present; here: console/GUI I/O routing
                  mode flag), GetStdHandle_exref (IAT thunk pointer, called
                  indirectly), literals at 0x489ea4 ("SCRATCH"),
                  0x489e64 ("FOR_READ"), 0x489e70 ("FOR_ACCEPT"),
                  0x489e7c ("FOR_TYPE"), 0x489e88 ("FOR_PRINT"),
                  0x489e94 ("FORT%d"), 0x489e9c ("fort.%d"),
                  PTR_DAT_00489eb0 ("FOR"), DAT_00489eac ('\\'),
                  PTR_DAT_00489ddc (pointer to "CONIN$"), PTR_DAT_00489de0
                  (pointer to "CONOUT$") — read verbatim from the PE image
Calls:            FUN_0046e42e (0x46e42e, environment lookup; other slice),
                  FUN_0046ec3d (0x46ec3d, sprintf-style), FUN_0044bc10
                  (0x44bc10, device probe; other slice),
                  scratch_name_prompt_driver (FUN_004609c0, scratch-name
                  helper; this slice), GetStdHandle via the
                  GetStdHandle_exref thunk (EXTERNAL:0x13),
                  GetTempFileNameA (EXTERNAL:0x23), GetTempPathA
                  (EXTERNAL:0x24), GetFullPathNameA (EXTERNAL:0x25)
Callers:          0x45dc00 (unit_open_driver), 0x460490
                  (open_statement_preprocessor)

What it does (literal):
  Open-filename decoder.  cb_addr is the unit control block NATIVE
  ADDRESS in `mem`; open_params_addr the open-parameter slice (5 dwords:
  [0]=action, [1]=FILE name pointer, [2]=name length, [3]=PATH pointer,
  [4]=path length); out_name_addr the output filename buffer (native
  address); out_cell_addr a dword out-cell (native address).

  - The switch on *(cb + 0xb8) walks preconnected unit numbers
    (0xfffffffc = FOR_READ, 0xfffffffd = FOR_ACCEPT, 0xfffffffe = FOR_TYPE,
    0xffffffff = FOR_PRINT) with environment lookups (FUN_0046e42e) for
    the FOR_xx names; the fall-through chains per the +0x120/+0x118 flag
    tests are kept literal.  The default arm builds "FORT%d" / "fort.%d"
    names, resolves the default handles via GetStdHandle (through the
    GetStdHandle_exref IAT thunk, modelled as the module stub), runs the
    device probe (FUN_0044bc10) and assembles path + name.
  - Synthetic stack locals (FUN_0045c250 OSVERSIONINFOA convention):
        local_8 / local_c   : 0x1F0000F8 / 0x1F0000FC (kept IN mem
                              because &local_8 / &local_c are passed to
                              scratch_name_prompt_driver)
        temp buffers        : local_428/426 @ 0x1F000200 (260 bytes),
                              local_324 @ 0x1F000400 (260 bytes),
                              local_220 @ 0x1F000600 (260 bytes),
                              local_11c @ 0x1F000800 (260 bytes)
  - The condition `&uStack00000000 != (undefined1 *)0x220` is a Ghidra
    overlapping-stack-variable artifact and is always true; the space-trim
    loops it guards execute unconditionally (documented inline).
  - KERNEL32 stubs are module-local placeholders (FUN_00459020 convention).
  - All string buffers live in `mem` at their native or synthetic
    addresses; scratch_name_prompt_driver in this slice takes
    (cb_addr, &local_8, &local_c, mem) and updates both cells in place.


Moved from the flat ``port_sync/FUN_0045fe50.py`` to
``pansym/runtime/forrtl/decode_open_filename.py`` (deep-refactor step 11,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_0045fe50.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations

_IO_MODE_FLAG = 0x60795C     # DAT_0060795c (registered g_user_exit_hook_present)
_S_SCRATCH = 0x489EA4        # "SCRATCH"
_S_FOR_READ = 0x489E64       # "FOR_READ"
_S_FOR_ACCEPT = 0x489E70     # "FOR_ACCEPT"
_S_FOR_TYPE = 0x489E7C       # "FOR_TYPE"
_S_FOR_PRINT = 0x489E88      # "FOR_PRINT"
_S_FORT_D = 0x489E94         # "FORT%d"
_S_fort_d = 0x489E9C         # "fort.%d"
_PTR_S_FOR = 0x489EB0        # "FOR"
_CH_BACKSLASH = 0x489EAC     # '\\'
_PTR_S_CONIN = 0x489DDC      # -> "CONIN$"
_PTR_S_CONOUT = 0x489DE0     # -> "CONOUT$"

# Synthetic stack frame addresses (see docstring).
_LC8 = 0x1F0000F8            # local_8 (kept in mem; its address is passed)
_LCC = 0x1F0000FC            # local_c (ditto)
_L428 = 0x1F000200           # temp file name buffer (260 bytes)
_L324 = 0x1F000400           # temp path buffer (260 bytes)
_L220 = 0x1F000600           # path build buffer (260 bytes)
_L11C = 0x1F000800           # sprintf build buffer (260 bytes)


def _r32(mem, addr: int) -> int:
    """Dword load (little-endian)."""
    return (mem[addr] | (mem[addr + 1] << 8) | (mem[addr + 2] << 16)
            | (mem[addr + 3] << 24)) & 0xFFFFFFFF


def _w32(mem, addr: int, val: int) -> None:
    """Dword store (little-endian)."""
    val &= 0xFFFFFFFF
    mem[addr] = val & 0xFF
    mem[addr + 1] = (val >> 8) & 0xFF
    mem[addr + 2] = (val >> 16) & 0xFF
    mem[addr + 3] = (val >> 24) & 0xFF


def _i32(x: int) -> int:
    """Wrap to signed 32-bit, modelling x86 32-bit register arithmetic."""
    x &= 0xFFFFFFFF
    return x - 0x100000000 if x & 0x80000000 else x


def _copy_bytes(mem, dst: int, src: int, n: int) -> None:
    """Native MOVSD.REP/MOVSB.REP block copy (dword chunks then bytes)."""
    n &= 0xFFFFFFFF
    for _ in range(n >> 2):
        _w32(mem, dst, _r32(mem, src))
        src = (src + 4) & 0xFFFFFFFF
        dst = (dst + 4) & 0xFFFFFFFF
    for _ in range(n & 3):
        mem[dst] = mem[src] & 0xFF
        src = (src + 1) & 0xFFFFFFFF
        dst = (dst + 1) & 0xFFFFFFFF


def _strlen(mem, addr: int) -> int:
    """The native SCASB-style strlen idioms used throughout (NUL count)."""
    n = 0xFFFFFFFF
    off = addr
    while True:
        if n == 0:
            break
        n = (n - 1) & 0xFFFFFFFF
        if mem[off] & 0xFF == 0:
            break
        off += 1
    return (~n) & 0xFFFFFFFF


# KERNEL32 stubs (FUN_00459020 convention; integration hooks).
_KERNEL32_RESULT = {"GetStdHandle": 0, "GetTempPathA": 0,
                    "GetTempFileNameA": 0, "GetFullPathNameA": 0}


def GetStdHandle(n: int) -> int:
    """UNRESOLVED EXTERNAL: KERNEL32!GetStdHandle(n) via the _exref thunk."""
    return _KERNEL32_RESULT["GetStdHandle"]


def GetTempPathA(len_: int, buf: int) -> int:
    """UNRESOLVED EXTERNAL: KERNEL32!GetTempPathA.  Default 0."""
    return _KERNEL32_RESULT["GetTempPathA"]


def GetTempFileNameA(path: int, prefix: int, unique: int, out: int) -> int:
    """UNRESOLVED EXTERNAL: KERNEL32!GetTempFileNameA.  Default 0."""
    return _KERNEL32_RESULT["GetTempFileNameA"]


def GetFullPathNameA(name: int, len_: int, out: int, filepart: int) -> int:
    """UNRESOLVED EXTERNAL: KERNEL32!GetFullPathNameA.  Default 0."""
    return _KERNEL32_RESULT["GetFullPathNameA"]


def decode_open_filename(cb_addr: int, open_params_addr: int,
                         out_name_addr: int, out_cell_addr: int, mem) -> int:
    """Mirror of 0x45fe50..0x46045e (open-filename decoder).

    cb_addr: unit control block native address; open_params_addr: address
    of the 5-dword open-parameter slice; out_name_addr: output filename
    buffer address; out_cell_addr: dword out-cell address; mem: raw
    memory mapping.  Returns 0 or a status dword.
    """
    from pansym.native.crt_getenv import FUN_0046e42e  # native 0x46e42e (env lookup; other slice)
    from pansym.native.crt_sprintf1 import FUN_0046ec3d  # native 0x46ec3d (sprintf-style; other slice)
    from pansym.runtime.forrtl.scratch_name_prompt_driver import FUN_004609c0  # native 0x4609c0 (this slice)

    _w32(mem, _LC8, 0)                      # local_8 (lives in mem)
    _w32(mem, _LCC, 0)                      # local_c (lives in mem)
    local_10 = 1
    local_14 = 0
    st = {"local_10": local_10, "local_14": local_14}

    # === 0x45fe92-0x45fea4: scratch open short-circuit =================
    if _r32(mem, open_params_addr) == 3 and (mem[cb_addr + 0x118] & 1) == 0:
        _w32(mem, _LC8, _S_SCRATCH)        # local_8 = "SCRATCH"
        _w32(mem, _LCC, 7)                 # local_c = 7
        return _probe_and_assemble(cb_addr, open_params_addr, out_name_addr,
                                   out_cell_addr, mem, st)

    # === switch(*(undefined4 *)(cb_addr + 0xb8)) =======================
    unit_state = _r32(mem, cb_addr + 0xB8)
    name_ptr = 0
    if unit_state == 0xFFFFFFFC:
        if ((_r32(mem, cb_addr + 0x120) & 0x200) != 0
                and (_r32(mem, cb_addr + 0x118) & 0x400000) == 0):
            name_ptr = _S_FOR_ACCEPT       # case -3 fall-through
        else:
            name_ptr = _S_FOR_READ
    elif unit_state == 0xFFFFFFFD:
        if ((_r32(mem, cb_addr + 0x120) & 0x200) != 0
                and (_r32(mem, cb_addr + 0x118) & 0x400000) == 0):
            name_ptr = _S_FOR_TYPE         # case -2 fall-through
        else:
            name_ptr = _S_FOR_ACCEPT
    elif unit_state == 0xFFFFFFFE:
        if ((_r32(mem, cb_addr + 0x120) & 0x200) != 0
                and (_r32(mem, cb_addr + 0x118) & 0x400000) == 0):
            name_ptr = _S_FOR_PRINT        # case -1 fall-through
        else:
            name_ptr = _S_FOR_TYPE
    elif unit_state == 0xFFFFFFFF:
        if ((_r32(mem, cb_addr + 0x120) & 0x200) != 0
                and (_r32(mem, cb_addr + 0x118) & 0x400000) == 0):
            name_ptr = 0                   # default fall-through
        else:
            name_ptr = _S_FOR_PRINT
    else:
        name_ptr = 0                       # default

    if name_ptr != 0:
        # LAB_0045ff42: environment lookup for the preconnected units
        _w32(mem, _LC8, FUN_0046e42e(name_ptr, mem))
        if _r32(mem, _LC8) == 0:
            handle = GetStdHandle(0xFFFFFFF5)    # STD_OUTPUT_HANDLE
            _w32(mem, cb_addr + 0xA4, handle & 0xFFFFFFFF)
            _w32(mem, _LC8, _r32(mem, _PTR_S_CONOUT))   # "CONOUT$"
            # LAB_0045ff63
            st["local_10"] = 0
        # LAB_0045ff6d
        _w32(mem, _LCC, (_strlen(mem, _r32(mem, _LC8)) - 1) & 0xFFFFFFFF)
        return _trim_and_finish(cb_addr, open_params_addr, out_name_addr,
                                out_cell_addr, mem, st)

    # === default arm: named file =======================================
    if _r32(mem, open_params_addr + 0x4) == 0:
        FUN_0046ec3d(_L11C, _S_FORT_D, _r32(mem, cb_addr + 0xB8), mem)
        _w32(mem, _LC8, FUN_0046e42e(_L11C, mem))
        if _r32(mem, _LC8) != 0:
            _w32(mem, _LCC, (_strlen(mem, _r32(mem, _LC8)) - 1) & 0xFFFFFFFF)
            return _trim_and_finish(cb_addr, open_params_addr, out_name_addr,
                                    out_cell_addr, mem, st)
        # === 0x460025: default handle selection =======================
        if unit_state == 0:
            std_handle = 0xFFFFFFF4               # STD_ERROR_HANDLE
        elif unit_state in (0xFFFFFFFC, 0xFFFFFFFD, 5):
            handle = GetStdHandle(0xFFFFFFF6)     # STD_INPUT_HANDLE
            _w32(mem, cb_addr + 0xA4, handle & 0xFFFFFFFF)
            _w32(mem, _LC8, _r32(mem, _PTR_S_CONIN))   # "CONIN$"
            st["local_10"] = 0
            # LAB_00460052
            if _r32(mem, _LC8) == 0:
                return _fort_fallback_name(cb_addr, open_params_addr,
                                           out_name_addr, out_cell_addr,
                                           mem, st)
            _w32(mem, _LCC, (_strlen(mem, _r32(mem, _LC8)) - 1) & 0xFFFFFFFF)
            return _trim_and_finish(cb_addr, open_params_addr, out_name_addr,
                                    out_cell_addr, mem, st)
        elif unit_state in (0xFFFFFFFE, 0xFFFFFFFF, 6):
            std_handle = 0xFFFFFFF5               # STD_OUTPUT_HANDLE
        else:
            return _fort_fallback_name(cb_addr, open_params_addr,
                                       out_name_addr, out_cell_addr,
                                       mem, st)
        handle = GetStdHandle(std_handle)
        _w32(mem, cb_addr + 0xA4, handle & 0xFFFFFFFF)
        _w32(mem, _LC8, _r32(mem, _PTR_S_CONOUT))       # "CONOUT$"
        # LAB_00460052
        st["local_10"] = 0
        if _r32(mem, _LC8) == 0:
            return _fort_fallback_name(cb_addr, open_params_addr,
                                       out_name_addr, out_cell_addr,
                                       mem, st)
        _w32(mem, _LCC, (_strlen(mem, _r32(mem, _LC8)) - 1) & 0xFFFFFFFF)
        return _trim_and_finish(cb_addr, open_params_addr, out_name_addr,
                                out_cell_addr, mem, st)

    # === explicit FILE= parameter copy (0x4601b3-0x4601d3) ============
    name_len = _r32(mem, open_params_addr + 0x8)
    if 0x100 < _i32(name_len):
        name_len = 0x100
    _w32(mem, _LCC, name_len)
    _w32(mem, _LC8, _L11C)
    _copy_bytes(mem, _L11C, _r32(mem, open_params_addr + 0x4), name_len)
    mem[(_r32(mem, _LC8) + _r32(mem, _LCC)) & 0xFFFFFFFF] = 0
    return _trim_and_finish(cb_addr, open_params_addr, out_name_addr,
                            out_cell_addr, mem, st)


def _fort_fallback_name(cb_addr, open_params_addr, out_name_addr,
                        out_cell_addr, mem, st):
    """switchD_00460025_caseD_1: fort.%d fallback naming."""
    from pansym.native.crt_sprintf1 import FUN_0046ec3d  # native 0x46ec3d (other slice)

    if (_r32(mem, cb_addr + 0x120) & 0x200) == 0:
        if (mem[cb_addr + 0x118] & 1) == 0:
            FUN_0046ec3d(_L11C, _S_fort_d, _r32(mem, cb_addr + 0xB8), mem)
            _w32(mem, _LCC, (_strlen(mem, _L11C) - 1) & 0xFFFFFFFF)
            _w32(mem, _LC8, _L11C)
        else:
            _w32(mem, _LC8, _r32(mem, cb_addr + 0x50))
            _w32(mem, _LCC, (_strlen(mem, _r32(mem, _LC8)) - 1) & 0xFFFFFFFF)
            if _r32(mem, open_params_addr) != 0:
                _w32(mem, open_params_addr, 0)
        # goto LAB_004600f5
        return _trim_and_finish(cb_addr, open_params_addr, out_name_addr,
                                out_cell_addr, mem, st)
    mem[_L11C] = 0
    _w32(mem, _LC8, _L11C)
    _w32(mem, _LCC, 0)
    return _trim_and_finish(cb_addr, open_params_addr, out_name_addr,
                            out_cell_addr, mem, st)


def _trim_and_finish(cb_addr, open_params_addr, out_name_addr, out_cell_addr,
                     mem, st):
    """LAB_004600f2/LAB_004600f5: trim, scratch hook, then dispatch.

    0x4600f2-0x460436.
    """
    from pansym.runtime.forrtl.scratch_name_prompt_driver import FUN_004609c0  # native 0x4609c0 (this slice)

    local_8 = _r32(mem, _LC8)
    local_c = _r32(mem, _LCC)

    # 0x4600f5-0x46012b: leading/trailing space trim
    is_empty = local_c == 0
    ch = mem[local_8] & 0xFF
    while ch == 0x20:                      # ' '
        is_empty = local_c == 0
        if _i32(local_c) < 1:
            break
        local_8 = (local_8 + 1) & 0xFFFFFFFF
        local_c = (local_c - 1) & 0xFFFFFFFF
        ch = mem[local_8] & 0xFF
    else:
        is_empty = local_c == 0
        if 0 < _i32(local_c):
            while True:
                ch = mem[(local_8 + local_c - 1) & 0xFFFFFFFF] & 0xFF
                if ch != 0x20 and ch != 0:
                    break
                local_c = (local_c - 1) & 0xFFFFFFFF
                if not (0 < _i32(local_c)):
                    break
            is_empty = local_c == 0
    _w32(mem, _LC8, local_8)
    _w32(mem, _LCC, local_c)

    # 0x46012b-0x46014d: empty-name scratch fallback
    if is_empty and (_r32(mem, cb_addr + 0x120) & 0x200) != 0:
        status = FUN_004609c0(cb_addr, _LC8, _LCC, mem)
        if status != 0:
            return status & 0xFFFFFFFF
    if st["local_10"] == 0:
        return _copy_name_finish(cb_addr, open_params_addr, out_name_addr,
                                 out_cell_addr, mem, st)
    return _probe_and_assemble(cb_addr, open_params_addr, out_name_addr,
                               out_cell_addr, mem, st)


def _copy_name_finish(cb_addr, open_params_addr, out_name_addr, out_cell_addr,
                      mem, st):
    """LAB_004601a5: copy the final name to out_name_addr and wrap up.

    0x4601a5-0x4601d6.
    """
    name_len = _strlen(mem, _r32(mem, _LC8))
    # native 0x4601a5: SCASB from the start pointer gives strlen+1 (NUL
    # included); SUB EDI,ECX lands back on the start pointer, and the
    # MOVSD/MOVSB copy copies strlen+1 bytes from there.
    _copy_bytes(mem, out_name_addr, _r32(mem, _LC8) & 0xFFFFFFFF, name_len)
    return _epilogue(cb_addr, open_params_addr, out_name_addr, out_cell_addr,
                     mem, st)


def _probe_and_assemble(cb_addr, open_params_addr, out_name_addr,
                        out_cell_addr, mem, st):
    """LAB_00460161: device probe / path assembly.

    0x460161-0x460436.
    """
    from pansym.runtime.forrtl.filename_extension_classify import FUN_0044bc10  # native 0x44bc10 (other slice)

    local_8 = _r32(mem, _LC8)
    local_c = _r32(mem, _LCC)

    mem[(local_8 + local_c) & 0xFFFFFFFF] = 0
    probe = FUN_0044bc10(cb_addr, local_8, mem)
    if probe != 0xFFFFFFFF:
        st["local_10"] = 0
        if ((_r32(mem, _IO_MODE_FLAG) == 0 and probe == 0xFFFFFFFA)
                or probe == 1):
            std_handle = 0xFFFFFFF5           # STD_OUTPUT_HANDLE
        elif probe == 0:
            std_handle = 0xFFFFFFF6           # STD_INPUT_HANDLE
        elif probe == 2:
            std_handle = 0xFFFFFFF4           # STD_ERROR_HANDLE
        else:
            st["local_14"] = 1
            return _copy_name_finish(cb_addr, open_params_addr, out_name_addr,
                                     out_cell_addr, mem, st)
        handle = GetStdHandle(std_handle)     # native (*pcVar8)(std_handle)
        _w32(mem, cb_addr + 0xA4, handle & 0xFFFFFFFF)
        return _copy_name_finish(cb_addr, open_params_addr, out_name_addr,
                                 out_cell_addr, mem, st)
    if st["local_10"] == 0 or (
        ((_r32(mem, cb_addr + 0x120) & 0x400) != 0
         and _r32(mem, open_params_addr + 0xC) == 0
         and (_r32(mem, open_params_addr) != 3
              or (mem[cb_addr + 0x118] & 1) != 0))):
        return _copy_name_finish(cb_addr, open_params_addr, out_name_addr,
                                 out_cell_addr, mem, st)
    # === 0x460245-0x460301: PATH= handling =============================
    if _r32(mem, open_params_addr + 0xC) == 0:
        full_len = GetFullPathNameA(local_8, 0x101, _L220, _L220 + 0x104)
        if full_len != 0 and full_len < 0x101:
            _w32(mem, _LCC, full_len)
            _w32(mem, _LC8, _L220)
            local_8 = _L220
            local_c = full_len
        lpPathName = 0
        path_len = 0
        need_sep = 0
    else:
        path_len = _r32(mem, open_params_addr + 0x10)
        if 0x100 < _i32((path_len + 1) & 0xFFFFFFFF):
            return 0xC000002B                 # native -0x3fffffd5
        _copy_bytes(mem, _L220, _r32(mem, open_params_addr + 0xC), path_len)
        mem[(_L220 + path_len) & 0xFFFFFFFF] = 0
        lpPathName = _L220
        # Ghidra frame-overlap artifact: &uStack00000000 != 0x220 is always
        # true; the trim loops execute unconditionally.
        if True:
            while mem[_L220] == 0x20:         # ' '
                if _i32(path_len) < 1:
                    break                     # goto LAB_00460301
                lpPathName = (lpPathName + 1) & 0xFFFFFFFF
                path_len = (path_len - 1) & 0xFFFFFFFF
                mem[_L220] = mem[lpPathName]
            else:
                while (0 < _i32(path_len)
                       and mem[(lpPathName + path_len - 1) & 0xFFFFFFFF]
                       in (0x20, 0)):
                    path_len = (path_len - 1) & 0xFFFFFFFF
        if _i32(path_len) < 1:
            need_sep = 0
        else:
            need_sep = 1 if mem[(lpPathName + path_len) & 0xFFFFFFFF] != 0x5C else 0
    # === 0x460311-0x4603b7: scratch / path assembly ====================
    if _r32(mem, open_params_addr) == 3 and (mem[cb_addr + 0x118] & 1) == 0:
        if _r32(mem, open_params_addr + 0xC) == 0:
            if (_r32(mem, cb_addr + 0x120) & 0x400) == 0:
                temp_len = GetTempPathA(0x100, _L324)
                lpPathName = (-(1 if temp_len != 0 else 0) & _L324) & 0xFFFFFFFF
            else:
                mem[_L324] = 0x2E             # '.'
                mem[_L324 + 1] = 0
                lpPathName = _L324
        GetTempFileNameA(lpPathName, _PTR_S_FOR, 0, _L428)
        _w32(mem, _LC8, _L428 + 2)            # local_8 = local_426
        if (_r32(mem, cb_addr + 0x120) & 0x400) == 0:
            _w32(mem, _LC8, _L428)
        return _copy_name_finish(cb_addr, open_params_addr, out_name_addr,
                                 out_cell_addr, mem, st)
    local_c = _r32(mem, _LCC)
    if 0x100 < _i32((local_c + path_len + need_sep) & 0xFFFFFFFF):
        return 0xC000002B                     # native -0x3fffffd5
    _copy_bytes(mem, out_name_addr, lpPathName, path_len)
    if need_sep != 0:
        mem[(out_name_addr + path_len) & 0xFFFFFFFF] = mem[_CH_BACKSLASH]  # '\\'
    _copy_bytes(mem, (out_name_addr + path_len + need_sep) & 0xFFFFFFFF,
                _r32(mem, _LC8), local_c)
    mem[(out_name_addr + path_len + local_c + need_sep) & 0xFFFFFFFF] = 0
    return _epilogue(cb_addr, open_params_addr, out_name_addr, out_cell_addr,
                     mem, st)


def _epilogue(cb_addr, open_params_addr, out_name_addr, out_cell_addr,
              mem, st):
    """0x460436-0x46045e: final handle/out-cell fixups."""
    local_10 = st["local_10"]
    local_14 = st["local_14"]
    if _r32(mem, _IO_MODE_FLAG) == 0:
        if local_10 != 0:
            pass                              # LAB_00460438
        else:
            return _final_fixups(cb_addr, out_cell_addr, mem, local_10,
                                 local_14)
    else:
        if local_10 != 0 or _r32(mem, cb_addr + 0xA4) != 0xFFFFFFFF:
            pass                              # LAB_00460438
        else:
            if local_14 == 0:
                _w32(mem, cb_addr + 0xA4, 0)
            return _final_fixups(cb_addr, out_cell_addr, mem, local_10,
                                 local_14)
    # LAB_00460438
    if local_14 == 0:
        _w32(mem, out_cell_addr, local_10)
        return 0
    _w32(mem, out_cell_addr, 1)
    return 0


def _final_fixups(cb_addr, out_cell_addr, mem, local_10, local_14):
    """The *(cb + 0xa4) == -1 test before LAB_00460438."""
    if _r32(mem, cb_addr + 0xA4) == 0xFFFFFFFF:
        _w32(mem, out_cell_addr, 1)
        return 0
    if local_14 == 0:
        _w32(mem, out_cell_addr, local_10)
        return 0
    _w32(mem, out_cell_addr, 1)
    return 0


FUN_0045fe50 = decode_open_filename
