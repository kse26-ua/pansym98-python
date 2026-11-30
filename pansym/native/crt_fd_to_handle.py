"""crt_fd_to_handle — CRT fd -> OS handle lookup (_get_osfhandle shape)
(Pansym98.exe @ 0x4771be).

Native address range: 0x4771be .. 0x4771fb (exclusive end), 61
addresses, 4 basic blocks (Ghidra 12.2).
Native signature:  undefined4 crt_fd_to_handle(uint param_1)
                   [__cdecl: plain RET, caller cleans]
Frame:             none (leaf)
Globals touched:   DAT_026c8480 (dword-pointer table, read; CRT fd-block
                   pointer array, index = param_1 >> 5);
                   DAT_026c8580 (dword, read; fd count limit);
                   DAT_00607738 (dword, written = 0 on failure);
                   _DAT_00607734 (dword, written = 9 on failure)
Calls:            -
Callers:          0x474d75 (crt_close), 0x476d28 (crt_commit),
                  0x4745dc (crt_lseek), 0x47830d

What it does (literal):
  Looks up CRT file-handle table entry for fd param_1 and, if the entry's
  flags byte (at +4) has bit 0 set, returns the handle dword stored at +0.
  Otherwise stores 0 into DAT_00607738, 9 into _DAT_00607734 and returns
  0xffffffff.
    - bounds check is UNSIGNED:  JNC on CMP EAX,[0x26c8580]
    - table index is SIGNED:     SAR ECX,0x5 on the raw param value

Translation notes:
- The table at 0x26c8480 is an array of dword pointers (stride 4), each
  pointing to a block of 8-byte-per-fd entries {handle dword at +i*8,
  flags byte at +i*8+4}.  Both the pointer array and the blocks are
  runtime-initialised CRT state; their image contents are NOT present in
  the .pseudo/.asm artifacts.
- UNRESOLVED: _PIOINFO fd blocks (0x26c8480) and the fd count
  DAT_026c8580 are runtime-initialised CRT state not present in the
  artifacts; modelled zero-filled (all flags 0, count 0).  Consequently
  the open-test bit is always 0 (and the bounds check always fails) in
  the model, so the function always takes the failure path.  This is
  documented model behaviour, not a guess at runtime state.
- POLISH NOTE: function renamed crt_fd_to_handle; no behavioural
  change.


Moved from the flat ``port_sync/FUN_004771be.py`` to
``pansym/native/crt_fd_to_handle.py`` (deep-refactor step 29j,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_004771be.py``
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
    """One signed 32-bit global slot; models a dword-ptr global."""
    __slots__ = ("value",)

    def __init__(self, value: int = 0):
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

    def __init__(self):
        self.handle = [0] * 32    # dwords at block + i*8
        self.flags = [0] * 32     # bytes  at block + i*8 + 4


# Globals at their native addresses.
# UNRESOLVED: runtime-initialised CRT state, modelled zero-filled (see
# module docstring).  64 pointer slots cover fd indices 0..2047 at the
# native stride (32 fds per block).
_PIOINFO = [_FdBlock() for _ in range(64)]   # @ 0x26c8480, ptr array
_nhandle = _SI32(0x26C8580)          # @ 0x26c8580, DAT_026c8580 fd count (modelled 0) (arena-backed: shared native cell)
_doserrno = _SI32(0x607738)         # @ 0x607738, DAT_00607738 last error value (arena-backed: shared native cell)
_errno = _SI32(0x607734)            # @ 0x607734, _DAT_00607734 error class code (arena-backed: shared native cell)


def crt_fd_to_handle(param_1: int) -> int:
    """Mirror of 0x4771be..0x4771fb.

    param_1: int (u32) — native `uint param_1` (CRT file descriptor).
    Returns: int (u32) — handle dword, or 0xffffffff on failure.
    """
    param_1 = _u32(param_1)

    # 0x4771be-0x4771c1: MOV EAX,[ESP+4]; CMP EAX,[0x26c8580]; JNC 0x4771e6
    if param_1 < _u32(_nhandle.value):
        # 0x4771c3-0x4771ce: MOV ECX,EAX; AND EAX,0x1f; SAR ECX,0x5;
        #                   MOV ECX,[ECX*4 + 0x26c8480]
        entry_index = _u32(param_1 & 0x1F)
        block_index = _i32(param_1) >> 5    # native SAR ECX,0x5 (signed)
        block = _PIOINFO[block_index]
        # 0x4771d1-0x4771d5: TEST byte [ECX + EAX*8 + 4],0x1;
        #                   LEA EAX,[ECX + EAX*8]; JZ 0x4771e6
        if (block.flags[entry_index] & 0x1) != 0:
            # 0x4771d7-0x4771d8: MOV EAX,[EAX] (handle dword at +i*8); RET
            return _u32(block.handle[entry_index])

    # 0x4771e6-0x4771f1: AND dword [0x607738],0; MOV dword [0x607734],9;
    #                   OR EAX,0xffffffff; RET
    _doserrno.value = 0
    _errno.value = 9
    return 0xFFFFFFFF


FUN_004771be = crt_fd_to_handle
