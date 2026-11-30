"""crt_flsbuf — readable translation of Pansym98.exe code at 0x46f886.

Native address range: 0x46f886 .. 0x46f99b (exclusive end), 277 addresses,
31 basic blocks (Ghidra 12.2).
Native signature:  uint FUN_0046f886(uint param_1, int *param_2)
                   [cdecl]
Frame:            PUSH EBP; PUSH EBX/ESI (+PUSH EDI in the buffered arm);
                  the param_2 stack slot is reused for the write-result
Globals touched:  DAT_026c8464 (0x26c8464, process heap; image 0),
                  the fd table at 0x26c8480 (dword pointer cells),
                  DAT_0048ab10 (0x48ab10, the fd == -1 table entry),
                  DAT_0048a7e0 / DAT_0048a800 (0x48a7e0/0x48a800, the
                  stdin/stdout FILE structs compared by address)
Calls:            FUN_00474676 (0x474676, low-level write; other slice),
                  FUN_00474867 (0x474867, stream-kind probe; other
                  slice), FUN_00474823 (0x474823, flush; other slice),
                  FUN_004745dc (0x4745dc, lseek-ish; other slice)
Callers:          0x46ec3d, 0x457710, 0x472804, 0x46f835

Semantics:
- CRT low-level single-character stream write (_flsbuf core).  FILE
  fields (dwords): +0x00 cursor, +0x04 count, +0x08 buffer base,
  +0x0c flags (the low byte decides), +0x10 file descriptor,
  +0x18 buffer size.  param_2 is the FILE native address inside the
  caller's `mem` (optional trailing argument; the FUN_0046ec3d abort
  path passes a char** cell that is never dereferenced natively either
  since the guard never trips).
- Flag gate: (flags & 0x82) == 0 or (flags & 0x40) -> set 0x20 (error),
  return 0xffffffff.  The 0x10 (unbuffered/direct) bit test uses the
  WORD at +0xc (native TEST word [ESI+0xc],0x108 / TEST AX,0x10c).
- The stdin/stdout address compares are against the raw FILE pointers
  (0x48a7e0 / 0x48a800); the flush is skipped for those streams unless
  FUN_00474867(fd) reports 0.
- The buffered arm writes the pending buffer first (count = cursor -
  buffer) when positive, then stores the single byte at the buffer
  base; success compares the write result against the pending count
  (1 for the direct arm).  The fd-table byte read for the empty-buffer
  case goes through the 0x26c8480 pointer table (dword cells), falling
  back to the static entry at 0x48ab10 for fd == -1.
- Callees belong to other slices; imported lazily under their raw
  names (none polished yet in the port tree).


Moved from the flat ``port_sync/FUN_0046f886.py`` to
``pansym/native/crt_flsbuf.py`` (deep-refactor step 29g,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_0046f886.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations

_PROCESS_HEAP = 0            # 0x26c8464, image-initial value
_FD_TABLE = 0x26C8480        # (&DAT_026c8480)[fd >> 5] dword cells
_FD_MINUS1_ENTRY = 0x48AB10
_STDIN_FILE = 0x48A7E0
_STDOUT_FILE = 0x48A800

U32 = 0xFFFFFFFF


def _r32m(mem, addr: int) -> int:
    return (mem[addr] | (mem[addr + 1] << 8) | (mem[addr + 2] << 16)
            | (mem[addr + 3] << 24)) & U32


def _w32m(mem, addr: int, val: int) -> None:
    val &= U32
    mem[addr] = val & 0xFF
    mem[addr + 1] = (val >> 8) & 0xFF
    mem[addr + 2] = (val >> 16) & 0xFF
    mem[addr + 3] = (val >> 24) & 0xFF


def _i32(x: int) -> int:
    x &= U32
    return x - 0x100000000 if x & 0x80000000 else x


def crt_flsbuf(param_1: int, param_2: int, mem=None) -> int:
    """Mirror of 0x46f886..0x46f99a (CRT _flsbuf core).

    param_1: the byte to write; param_2: FILE native address.  Returns
    the byte (param_1 & 0xff) or 0xffffffff.
    """
    import pansym.native.crt_lseek as _m1                 # native 0x4745dc (other slice)
    import pansym.native.crt_lowlevel_write as _m2                 # native 0x474676 (other slice)
    import pansym.native.crt_getbuf as _m3                 # native 0x474823 (other slice)
    import pansym.native.crt_fd_is_device as _m4                 # native 0x474867 (other slice)

    # On-disk def spellings vary between streams; resolve both cases.
    FUN_004745dc = getattr(_m1, "FUN_004745dc",
                           getattr(_m1, "FUN_004745dc", None))
    FUN_00474676 = getattr(_m2, "FUN_00474676",
                           getattr(_m2, "FUN_00474676".upper(), None))
    FUN_00474823 = getattr(_m3, "FUN_00474823",
                           getattr(_m3, "FUN_00474823".upper(), None))
    FUN_00474867 = getattr(_m4, "FUN_00474867",
                           getattr(_m4, "FUN_00474867".upper(), None))

    if mem is None:
        raise ValueError("UNRESOLVED: crt_flsbuf needs `mem` for the "
                         "FILE struct at 0x%x" % (param_2,))
    file_addr = param_2 & U32
    flag = _r32m(mem, file_addr + 0xC)        # _flag
    fd = _r32m(mem, file_addr + 0x10)         # _file
    # 0x46f899-0x46f8a3: the error gate
    if (flag & 0x82) == 0 or (flag & 0x40) != 0:
        _w32m(mem, file_addr + 0xC, flag | 0x20)    # LAB_0046f98f
        return 0xFFFFFFFF
    # 0x46f8a6-0x46f8bd: the read/translate leftover handling
    if (flag & 1) != 0:
        _w32m(mem, file_addr + 4, 0)          # param_2[1] = 0
        if (flag & 0x10) == 0:
            _w32m(mem, file_addr + 0xC, flag | 0x20)
            return 0xFFFFFFFF
        _w32m(mem, file_addr, _r32m(mem, file_addr + 8))  # *param_2 = param_2[2]
        _w32m(mem, file_addr + 0xC, flag & 0xFFFFFFFE)
    flag = _r32m(mem, file_addr + 0xC)
    _w32m(mem, file_addr + 4, 0)              # param_2[1] = 0
    res = 0                                   # the [EBP+0xc] slot reuse
    _w32m(mem, file_addr + 0xC, (flag & 0xFFFFFFEF) | 2)
    # 0x46f8c6-0x46f8f5: the flush decision (TEST AX,0x10c)
    if ((flag & 0x10C) == 0
            and ((file_addr != _STDIN_FILE and file_addr != _STDOUT_FILE)
                 or FUN_00474867(fd, mem) == 0)):
        FUN_00474823(file_addr, mem)
    # 0x46f8f5-0x46f979: the write itself (TEST word [ESI+0xc],0x108)
    if (_r32m(mem, file_addr + 0xC) & 0x108) == 0:
        pending = 1
        arg_cell = [param_1 & 0xFF]           # native &param_1
        res = FUN_00474676(fd, arg_cell, 1, mem)
    else:
        buf_base = _r32m(mem, file_addr + 8)  # buffer base
        pending = (_r32m(mem, file_addr) - buf_base) & U32
        _w32m(mem, file_addr, (buf_base + 1) & U32)
        _w32m(mem, file_addr + 4,
              (_r32m(mem, file_addr + 0x18) - 1) & U32)
        if _i32(pending) < 1:
            if fd == 0xFFFFFFFF:
                entry = _FD_MINUS1_ENTRY
            else:
                # native: MOV EAX,[EAX*4 + 0x26c8480] (EAX = fd >> 5);
                #         LEA EAX,[EAX + ECX*8] (ECX = fd & 0x1f)
                entry = (_r32m(mem, _FD_TABLE + (fd >> 5) * 4)
                         + (fd & 0x1F) * 8) & U32
            if (mem[(entry + 4) & U32] & 0x20) != 0:
                FUN_004745dc(fd, 0, 2, mem)
        else:
            res = FUN_00474676(fd, buf_base, pending, mem)
        mem[_r32m(mem, file_addr + 8) & U32] = param_1 & 0xFF
    # 0x46f979-0x46f997: result compare and error flag
    if res == pending:
        return param_1 & 0xFF
    _w32m(mem, file_addr + 0xC, _r32m(mem, file_addr + 0xC) | 0x20)
    return 0xFFFFFFFF
