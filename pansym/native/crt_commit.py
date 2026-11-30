"""crt_commit — CRT `_commit`: flush file buffers for a file descriptor
(Pansym98.exe @ 0x476d28).

Native address range: 0x476d28 .. 0x476d7f (exclusive end), 87 addresses,
12 basic blocks (Ghidra 12.2).
Native signature:  undefined4 FUN_00476d28(uint param_1)
                   [__cdecl: caller cleans the arg to the internal call;
                   the KERNEL32 imports are stdcall and clean their own]
Frame:             none (uses [ESP+4] directly)
Globals touched:   _PIOINFO @ 0x26c8480 (CRT fd-block pointer table, read);
                   _nhandle   @ 0x26c8580 (fd count, read);
                   crt_doserrno @ 0x607738 (written = GetLastError());
                   crt_errno    @ 0x607734 (written = 9 == EBADF)
Calls:            FUN_004771be (0x4771be, the _get_osfhandle-style fd ->
                  HANDLE lookup);
                  KERNEL32.FlushFileBuffers via IAT dword [0x47a080];
                  KERNEL32.GetLastError    via IAT dword [0x47a004]
Caller:           0x47435f

What it does (literal):
  CRT _commit for fd param_1: if the fd table says the handle is open
  (FOPEN flag bit 0 of the fd block), calls FUN_004771be(param_1) to fetch
  the HANDLE, calls FlushFileBuffers on it, and maps failure to the error
  globals (crt_doserrno = GetLastError(), crt_errno = 9).  Returns 0 on
  success, 0xffffffff on failure (fd invalid/unopen or flush failed).

Translation notes:
- Same CRT fd-table modelling as FUN_004771be: _PIOINFO blocks and
  _nhandle are runtime-initialised state not present in the artifacts
  (UNRESOLVED), modelled zero-filled; in the model the open-test never
  passes, so the flush path is unreachable in the model.  Documented
  model behaviour, not a guess.
- The two KERNEL32 imports are modelled as stubs:
  _KERNEL32_FlushFileBuffers / _KERNEL32_GetLastError.  Their native
  semantics live in kernel32.dll (outside the binary); the stubs return a
  configurable result so the branch structure is exercised.
- Control flow follows the asm exactly: FlushFileBuffers result 0 ->
  DVar2 = GetLastError(); nonzero -> DVar2 = 0; DVar2 == 0 -> return 0;
  else crt_doserrno = DVar2, fall into the shared error tail.


Moved from the flat ``port_sync/FUN_00476d28.py`` to
``pansym/native/crt_commit.py`` (deep-refactor step 29j,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_00476d28.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations
from pansym.native.cells import SharedI32 as _SI32, SharedF64 as _SF64, SharedI32Arr as _SI32Arr, SharedF64Arr as _SF64Arr, SharedF32Arr as _SF32Arr  # VERIFY-stage shared native-cell store


def _u32(x: int) -> int:
    """Wrap to unsigned 32-bit, modelling x86 32-bit register arithmetic."""
    return x & 0xFFFFFFFF


def _i32(x: int) -> int:
    """Wrap to signed 32-bit, modelling x86 32-bit register arithmetic."""
    x &= 0xFFFFFFFF
    return x - 0x100000000 if x & 0x80000000 else x


class _I32:
    """One signed 32-bit global slot; models a dword-ptr CRT global."""
    __slots__ = ("value",)

    def __init__(self, value: int = 0) -> None:
        self.value = _i32(value)

    # pointer-deref interop: callees modelled with the [0] cell
    # convention read/write *param through subscript.
    def __getitem__(self, idx):
        return self.value

    def __setitem__(self, idx, v):
        self.value = v
class _FdBlock:
    """One CRT fd block: 32 entries x 8 bytes {handle dword, flags byte}."""

    __slots__ = ("handle", "flags")

    def __init__(self) -> None:
        self.handle = [0] * 32    # dwords at block + i*8
        self.flags = [0] * 32     # bytes  at block + i*8 + 4


# ---------------------------------------------------------------------------
# CRT globals at their native addresses.
# UNRESOLVED: runtime-initialised CRT state, modelled zero-filled (see
# module docstring).  64 pointer slots cover fd indices 0..2047 at the
# native stride (32 fds per block).
_PIOINFO = [_FdBlock() for _ in range(64)]   # @ 0x26c8480, CRT __pioinfo
                                              # ptr array
_nhandle = _SI32(0x26C8580)       # @ 0x26c8580, fd count (modelled 0) (arena-backed: shared native cell)
crt_doserrno = _SI32(0x607738)   # @ 0x607738, MSVCRT _doserrno (last error value) (arena-backed: shared native cell)
crt_errno = _SI32(0x607734)      # @ 0x607734, MSVCRT errno (error class code) (arena-backed: shared native cell)


# ---------------------------------------------------------------------------
# KERNEL32 imports (external to the binary).  IAT slots:
#   dword [0x47a080] -> FlushFileBuffers   dword [0x47a004] -> GetLastError
_KERNEL32_RESULT = {"FlushFileBuffers": 1, "GetLastError": 0}


def _KERNEL32_FlushFileBuffers(hFile: int) -> int:
    """IAT 0x47a080: KERNEL32.FlushFileBuffers(hFile) -> BOOL.

    Native semantics live in kernel32.dll; stub returns the configured
    result (nonzero = success) so the branch structure is exercised.
    """
    return _KERNEL32_RESULT["FlushFileBuffers"]


def _KERNEL32_GetLastError() -> int:
    """IAT 0x47a004: KERNEL32.GetLastError() -> DWORD (last error code)."""
    return _KERNEL32_RESULT["GetLastError"]


# ---------------------------------------------------------------------------
def crt_commit(fd: int) -> int:
    """Mirror of 0x476d28..0x476d7f (CRT _commit).

    fd: int (u32) — native `uint param_1` (CRT file descriptor).
    Returns: int (u32) — 0 on success, 0xffffffff on failure.
    """
    from pansym.native.crt_fd_to_handle import FUN_004771be as get_osfhandle  # native 0x4771be (polish pending, files.txt idx 554)

    fd = _u32(fd)

    # 0x476d28-0x476d30: MOV EAX,[ESP+4]; CMP EAX,[0x26c8580]; JNC 0x476d71
    if fd < _u32(_nhandle.value):
        # 0x476d32-0x476d3d: MOV ECX,EAX; MOV EDX,EAX; SAR ECX,0x5;
        #                   AND EDX,0x1f; MOV ECX,[ECX*4 + 0x26c8480]
        block_index = _i32(fd) >> 5        # native SAR ECX,0x5
        slot = _u32(fd & 0x1F)
        block = _PIOINFO[block_index]
        # 0x476d40-0x476d44: TEST byte [ECX + EDX*8 + 4],0x1; JZ 0x476d71
        if (block.flags[slot] & 0x1) != 0:
            # 0x476d46-0x476d48: PUSH EAX; CALL 0x4771be; POP ECX
            hFile = get_osfhandle(fd)
            # 0x476d4d-0x476d50: PUSH EAX; CALL dword [0x47a080]
            #                   (FlushFileBuffers)
            flush_ok = _KERNEL32_FlushFileBuffers(hFile)
            # 0x476d56-0x476d5b: TEST EAX,EAX; JNZ 0x476d66
            if _u32(flush_ok) == 0:
                # 0x476d5d-0x476d60: CALL dword [0x47a004] (GetLastError)
                last_err = _KERNEL32_GetLastError()
                # 0x476d62: JMP 0x476d68
            else:
                # 0x476d66: XOR EAX,EAX  (last_err = 0)
                last_err = 0
            # 0x476d68-0x476d6b: TEST EAX,EAX; JZ 0x476d7e
            if _u32(last_err) == 0:
                # 0x476d7e: XOR EAX,EAX; RET  (success)
                return 0
            # 0x476d6d: MOV [0x607738],EAX
            crt_doserrno.value = _i32(last_err)

    # 0x476d71-0x476d7c: MOV dword [0x607734],0x9; OR EAX,0xffffffff; RET
    crt_errno.value = 9
    return 0xFFFFFFFF


# Import-contract alias: callers importing the Ghidra stem keep working.
FUN_00476d28 = crt_commit
