"""crt_fd_lockop — polished from FUN_004788e5 (Pansym98.exe @ 0x4788e5).

Native address range: 0x4788e5 .. 0x47895b (exclusive end), 118 bytes,
10 basic blocks (Ghidra 12.2).
Native signature:  int FUN_004788e5(uint param_1, int param_2)   [cdecl: RET
                   with no immediate; PUSH ESI/POP ESI frame]
Frame:             PUSH ESI; ...; POP ESI; RET
Globals touched:   DAT_026c8580 (dword @ 0x26c8580) — handle-table bound,
                   unsigned compare (JNC);
                   DAT_026c8480 (pointer table @ 0x26c8480) — array of page
                   pointers; entry byte addressed at
                   page + 4 + (param_1 & 0x1f) * 8;
                   _DAT_00607734 (dword @ 0x607734) — last-error store.
Caller:            FUN_0047830d (0x47830d).  Callees: none.

What it does (literal):
  One-byte lock-flag operation on a CRT fd-table entry: validates the fd
  against the table bound, requires the entry's open bit (byte +4 bit 0),
  then for the op selector param_2:
      param_2 == 0x8000  -> clear the lock bit (byte & 0x7f)
      param_2 == 0x4000  -> set the lock bit   (byte | 0x80)
      anything else      -> errno 0x16 (EINVAL), return -1
  The return value is kept verbatim from the asm idiom (NEG EAX; SBB EAX,EAX;
  AND AX,0xc000; ADD EAX,0x8000): 0x4000 if the lock bit was previously set,
  else 0x8000 — i.e. the PRE-op lock state encoded so the caller can pass it
  back to unlock.  Bounds/open failures store errno 9 and return -1.

Translation notes:
- Page table model: DAT_026c8480 is modeled as a Python list of page objects
  (bytearray(4 + 32*8) = 260 bytes: a 4-byte header followed by 32 slots of
  8 bytes each). UNRESOLVED: the true page allocation/layout is only visible
  through the addressing expression
  (&DAT_026c8480)[param_1 >> 5] + 4 + (param_1 & 0x1f) * 8; the 260-byte
  page size is the minimal layout consistent with that expression.
- (int)param_1 >> 5 is an arithmetic shift, but the JNC gate guarantees
  param_1 < DAT_026c8580, so param_1 is a small non-negative index here.
- The return expression is kept verbatim from the asm:
  NEG EAX; SBB EAX,EAX  =>  EAX = 0xffffffff iff (bVar1 & 0x80), else 0;
  AND AX,0xc000; ADD EAX,0x8000  =>  0x4000 or 0x8000 after u32 wrap.
- POLISH NOTE: function renamed crt_fd_lockop (CRT per-fd lock flag set/clear
  used by crt_chsize).  No behavioural change.


Moved from the flat ``port_sync/FUN_004788e5.py`` to
``pansym/native/crt_fd_lockop.py`` (deep-refactor step 29k,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_004788e5.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations

_FD_COUNT = [0]             # dword @ 0x26c8580 — page-table bound
_FD_PAGES = []              # dword-pointer array @ 0x26c8480 (pages)


class _Page(bytearray):
    """One handle page: 4-byte header + 32 8-byte slots (layout inferred
    from the addressing expression only — see UNRESOLVED note above)."""

    def __init__(self) -> None:
        super().__init__(4 + 32 * 8)


class _I32:
    """One signed 32-bit global slot; models a dword-ptr global."""

    __slots__ = ("value",)

    def __init__(self, value: int = 0) -> None:
        self.value = value & 0xFFFFFFFF
        if self.value & 0x80000000:
            self.value -= 0x100000000

    # pointer-deref interop: callees modelled with the [0] cell
    # convention read/write *param through subscript.
    def __getitem__(self, idx):
        return self.value

    def __setitem__(self, idx, v):
        self.value = v
_crt_errno = _I32()         # dword @ 0x607734 — last-error store


def _i32(x: int) -> int:
    """Wrap to signed 32-bit, modelling x86 32-bit register arithmetic."""
    x &= 0xFFFFFFFF
    return x - 0x100000000 if x & 0x80000000 else x


def crt_fd_lockop(param_1: int, param_2: int) -> int:
    """Mirror of 0x4788e5..0x47895a.

    param_1: unsigned 32-bit fd index.  param_2: signed 32-bit operation
    selector (0x8000 clear-flag op, 0x4000 set-flag op).
    Returns: int — encoded pre-op lock state (0x4000/0x8000), or -1 on
    failure.
    """
    # 0x4788e5-0x4788f4: MOV EAX,[ESP+4]; CMP EAX,[0x26c8580]; JNC fail
    if param_1 < _FD_COUNT[0]:
        # 0x4788f6-0x478902: ECX=EAX; AND EAX,0x1f; SAR ECX,5;
        #                    ECX=[ECX*4 + 0x26c8480]; EDX=ECX+EAX*8+4;
        #                    CL=[ECX+EAX*8+4]
        page = _FD_PAGES[param_1 >> 5]
        off = 4 + (param_1 & 0x1F) * 8
        bVar1 = page[off]
        # 0x478905: TEST CL,1; JZ fail
        if (bVar1 & 1) != 0:
            # 0x47890b-0x478912: ESI=0x8000; EAX=CL&0x80;
            #                    CMP [ESP+0xc],ESI (param_2)
            if param_2 == 0x8000:
                # 0x478925: AND CL,0x7f
                bVar2 = bVar1 & 0x7F
            else:
                # 0x478927-0x478940: CMP [ESP+0xc],0x4000; JNZ error_0x16
                if param_2 != 0x4000:
                    _crt_errno.value = 0x16
                    return -1
                # 0x47892d: OR CL,0x80
                bVar2 = bVar1 | 0x80
            # 0x47892f-0x478938: [EDX]=CL; NEG EAX; SBB EAX,EAX;
            #                    AND AX,0xc000; ADD EAX,ESI
            page[off] = bVar2
            neg = -(1 if (bVar1 & 0x80) != 0 else 0)   # NEG/SBB idiom
            ret = ((neg & 0xFFFFC000) + 0x8000) & 0xFFFFFFFF
            return _i32(ret)
    # 0x47894c-0x478956: fail path — _DAT_00607734 = 9; return -1
    _crt_errno.value = 9
    return -1


# Backward-compatible alias: the raw translation used the Ghidra name.
FUN_004788e5 = crt_fd_lockop
