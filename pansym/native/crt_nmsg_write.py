"""crt_nmsg_write — readable translation of Pansym98.exe code at 0x47072c
(CRT fatal-message writer, NMSG_WRITE).

Native address range: 0x47072c .. 0x47087f (exclusive end), 339 addresses,
27 basic blocks (Ghidra 12.2).
Native signature:  void FUN_0047072c(DWORD param_1)   [cdecl]
Frame:            PUSH EBP; SUB ESP,0x1a4; locals: local_1a8 (260-byte
                  module-name buffer @ EBP-0x5c), local_a4 (160-byte
                  message buffer @ EBP-0xa0), EDI = local_1a8 alias
Globals touched:  the message table at 0x48ab20 (18 x 8-byte
                  {number, string} pairs, end 0x48abb0; strings read
                  verbatim from the PE image), 0x607730 (0x607730),
                  0x48a0bc (image value 1), string literals 0x47d368
                  ("Microsoft Visual C++ Runtime Library"), 0x47d390/0x47d394
                  ("\n\n" / "Runtime Error!\n\nProgram: "), 0x47d3b0 ("..."),
                  0x47d3b4 ("<program name unknown>")
Calls:            GetModuleFileNameA via [0x47a060] (EXTERNAL:0x19),
                  GetStdHandle via [0x47a048] (EXTERNAL:0x13),
                  WriteFile via [0x47a044] (EXTERNAL:0x12),
                  _strlen (0x4716a0; clean helper), FUN_00471790
                  (0x471790, crt_strcpy_tramp; clean helper), FUN_004717a0
                  (0x4717a0, crt_strcat; clean helper), FUN_0046e330
                  (0x46e330, strncpy-like; pending raw), FUN_00475cb6
                  (0x475cb6, MessageBoxA wrapper; pending raw)
Callers:          0x46f81e (crt_abort), 0x46e094 (crt_init_2), 0x46e06f
                  (__amsg_exit), 0x4706f3 (crt_fatal_banner)

Semantics:
  Scans the 0x48ab20 message table for param_1 (8-byte stride, while
  cursor < 0x48abb0); on a match: console mode (0x607730 == 1, or 0 with
  0x48a0bc == 1) writes the message to STDERR via
  GetStdHandle(-12)/WriteFile with the param_1 stack slot reused as the
  byte-count cell; otherwise (unless param_1 == 0xfc) the GUI MessageBox
  path builds "Runtime Error!\n\nProgram: <name>\n\n<message>" (truncating
  the module name with "..." when longer than 0x3b) and calls the
  MessageBoxA wrapper with style 0x12010.

Translation notes:
- The message table bytes below are the verbatim PE-image strings.
- The buffers are synthetic stack locals (0x1F000E00 / 0x1F000F20); the
  strings/addresses flow through `mem` (optional trailing arg) in
  integration; the message-string bytes are served from _IMG_STRINGS when
  `mem` does not cover the image range.
- The WriteFile argument block is built by interleaved pushes (the
  GetStdHandle argument doubles as the WriteFile stack tail); the
  translation issues the two calls with the plain arg lists.
- MODEL FIXES relative to the raw translation (documented, observable
  behaviour unchanged):
  * _strlen is wired to the clean helper _strlen.py which takes the
    bytes-like string itself; the raw call passed (addr, mem) which does
    not match that helper's signature.  The bytes come from _rd_str.
  * crt_strcpy_tramp / crt_strcat are wired to the polished helpers
    FUN_00471790.py / FUN_004717a0.py, which model buffers as bytearray +
    integer offset.  The two stack buffers live in the flat `mem` model
    at their synthetic addresses, so the calls go through _strcpy_at /
    _strcat_at window adapters (read window -> clean helper -> write
    back); the observable mem contents are identical.
  * FUN_0046e330 (strncpy) and FUN_00475cb6 (MessageBoxA wrapper) are
    still pending raw slices; their calls keep the raw address-based
    argument convention.  NOTE: the raw module calls
    FUN_00475cb6(0, text, caption, 0x12010, mem) with 5 args while the
    raw FUN_00475cb6 export takes 3 params — inherited discrepancy, kept
    verbatim for the pending-callee polish to reconcile.


Moved from the flat ``port_sync/FUN_0047072c.py`` to
``pansym/native/crt_nmsg_write.py`` (deep-refactor step 29h,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_0047072c.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations

# PE-image message table at 0x48ab20: (number, string address) pairs.
_MESSAGE_TABLE = [
    (0x2, 0x47D340), (0x8, 0x47D314), (0x9, 0x47D2E8), (0xA, 0x47D2C4),
    (0x10, 0x47D298), (0x11, 0x47D268), (0x12, 0x47D244), (0x13, 0x47D218),
    (0x18, 0x47D1E0), (0x19, 0x47D1B8), (0x1A, 0x47D180), (0x1B, 0x47D148),
    (0x1C, 0x47D120), (0x78, 0x47D110), (0x79, 0x47D100), (0x7A, 0x47D0F0),
    (0xFC, 0x47D0EC), (0xFF, 0x47D0DC),
]

_IMG_STRINGS = {
    0x47D340: b"R6002\r\n- floating point not loaded\r\n",
    0x47D314: b"R6008\r\n- not enough space for arguments\r\n",
    0x47D2E8: b"R6009\r\n- not enough space for environment\r\n",
    0x47D2C4: b"\r\nabnormal program termination\r\n",
    0x47D298: b"R6016\r\n- not enough space for thread data\r\n",
    0x47D268: b"R6017\r\n- unexpected multithread lock error\r\n",
    0x47D244: b"R6018\r\n- unexpected heap error\r\n",
    0x47D218: b"R6019\r\n- unable to open console device\r\n",
    0x47D1E0: b"R6024\r\n- not enough space for _onexit/atexit table\r\n",
    0x47D1B8: b"R6025\r\n- pure virtual function call\r\n",
    0x47D180: b"R6026\r\n- not enough space for stdio initialization\r\n",
    0x47D148: b"R6027\r\n- not enough space for lowio initialization\r\n",
    0x47D120: b"R6028\r\n- unable to initialize heap\r\n",
    0x47D110: b"DOMAIN error\r\n",
    0x47D100: b"SING error\r\n",
    0x47D0F0: b"TLOSS error\r\n",
    0x47D0EC: b"\r\n",
    0x47D0DC: b"runtime error ",
    0x47D3B0: b"...",
    0x47D3B4: b"<program name unknown>",
    0x47D368: b"Microsoft Visual C++ Runtime Library",
    0x47D390: b"\n\n",
    0x47D394: b"Runtime Error!\n\nProgram: ",
}

_S_PROG_UNKNOWN = 0x47D3B4    # "<program name unknown>"
_S_DOTS = 0x47D3B0            # "..."
_S_CAPTION = 0x47D368         # "Microsoft Visual C++ Runtime Library"
_S_NL2 = 0x47D390             # "\n\n"
_S_RUNERR = 0x47D394          # "Runtime Error!\n\nProgram: "

# Synthetic stack buffers.
_L1A8 = 0x1F000E00            # local_1a8 (260 bytes)
_L1A8_SIZE = 260
_LA4 = 0x1F000F20             # local_a4 (160 bytes)
_LA4_SIZE = 160

U32 = 0xFFFFFFFF

RUNTIME_ERROR_MODE = 0        # @ 0x607730, image-initial value
_APP_CONSOLE_TYPE = 1         # @ 0x48a0bc, PE image value


def GetStdHandle(n: int) -> int:
    """UNRESOLVED EXTERNAL: KERNEL32!GetStdHandle ([0x47a048] IAT)."""
    return 0xFFFFFFF4 if n == 0xFFFFFFF4 else 0


def WriteFile(hFile, buf_addr, n, written_cell, overlapped):
    """UNRESOLVED EXTERNAL: KERNEL32!WriteFile ([0x47a044] IAT).  Stub."""
    written_cell[0] = n & 0xFFFFFFFF
    return 1


def GetModuleFileNameA(hModule, buf_addr, size, mem):
    """UNRESOLVED EXTERNAL: KERNEL32!GetModuleFileNameA ([0x47a060] IAT).

    Configurable stub: writes nothing and returns 0 (the native code
    then substitutes "<program name unknown>").
    """
    return 0


def _rd_str(mem, addr: int) -> bytes:
    """Read a C string from `mem`, falling back to the image strings."""
    if 0x400000 <= addr < 0x400000 + len(mem):
        end = addr
        while mem[end] != 0:
            end += 1
        return bytes(mem[addr:end])
    s = _IMG_STRINGS.get(addr)
    if s is None:
        raise AssertionError("UNRESOLVED: no bytes for string at 0x%x"
                             % addr)
    return s.split(b"\x00")[0]


def _mem_window(mem, addr: int, size: int) -> bytearray:
    """`size`-byte mutable window over the flat `mem` model at `addr`.

    Slice-based when `mem` supports slicing at absolute addresses,
    per-byte otherwise (dict-style sparse mem).
    """
    try:
        return bytearray(mem[addr:addr + size])
    except TypeError:
        return bytearray(mem[addr + i] for i in range(size))


def _mem_write_back(mem, addr: int, buf: bytearray) -> None:
    """Write a window back into the flat `mem` model at `addr`."""
    try:
        mem[addr:addr + len(buf)] = bytes(buf)
    except TypeError:
        for i, b in enumerate(buf):
            mem[addr + i] = b


def _strcpy_at(mem, dest_addr: int, src_addr: int, size: int) -> None:
    """crt_strcpy_tramp adapter over the flat `mem` buffer model.

    Copies the image string at `src_addr` (NUL included) into the
    `size`-byte buffer at `dest_addr`.
    """
    from pansym.native.crt_strcpy_tramp import crt_strcpy_tramp    # native 0x471790 (clean)
    win = _mem_window(mem, dest_addr, size)
    crt_strcpy_tramp(win, _rd_str(mem, src_addr) + b"\x00")
    _mem_write_back(mem, dest_addr, win)


def _strcat_at(mem, dest_addr: int, src_addr: int, size: int) -> None:
    """crt_strcat adapter over the flat `mem` buffer model."""
    from pansym.native.crt_strcat import crt_strcat          # native 0x4717a0 (clean)
    win = _mem_window(mem, dest_addr, size)
    crt_strcat(win, _rd_str(mem, src_addr) + b"\x00")
    _mem_write_back(mem, dest_addr, win)


def crt_nmsg_write(param_1: int, mem=None) -> None:
    """Mirror of 0x47072c..0x47087e (see docstring).

    param_1: the message-table number (native [ESP+4]).
    mem: flat byte-addressable memory model for the message/buffer
         strings; required (the buffers live there).
    """
    from pansym.native.strlen import _strlen                  # native 0x4716a0 (clean)
    from pansym.native.crt_strncpy import FUN_0046e330        # native 0x46e330 (pending raw)
    from pansym.native.crt_message_box_lazy import FUN_00475cb6        # native 0x475cb6 (pending raw)

    if mem is None:
        # message buffers / argument strings resolve against the PE image
        from pansym.native.arena import image_arena
        mem = image_arena()

    # 0x470739-0x47074e: the table scan (8-byte stride to 0x48abb0)
    iVar5 = 0
    for i, (num, _sp) in enumerate(_MESSAGE_TABLE):
        if param_1 == num:
            iVar5 = i
            break
    else:
        iVar5 = len(_MESSAGE_TABLE)
    if iVar5 >= len(_MESSAGE_TABLE):
        return                             # not found: RET at 0x47087c
    msg_addr = _MESSAGE_TABLE[iVar5][1]
    # 0x470756-0x47085a: console vs GUI mode
    if RUNTIME_ERROR_MODE == 1 or (RUNTIME_ERROR_MODE == 0
                                   and _APP_CONSOLE_TYPE == 1):
        # WriteFile(GetStdHandle(-12), msg, strlen(msg), &written, 0)
        written = [0]
        hFile = GetStdHandle(0xFFFFFFF4)
        n = _strlen(_rd_str(mem, msg_addr) + b"\x00")
        WriteFile(hFile, msg_addr, n, written, 0)
        return
    if param_1 == 0xFC:
        return
    # 0x47075f-0x47087c: the GUI MessageBox path
    DVar3 = GetModuleFileNameA(0, _L1A8, 0x104, mem)
    if DVar3 == 0:
        _strcpy_at(mem, _L1A8, _S_PROG_UNKNOWN, _L1A8_SIZE)
    sVar4 = _strlen(_mem_window(mem, _L1A8, _L1A8_SIZE)) + 1
    if 0x3C < sVar4:
        sVar4 = _strlen(_mem_window(mem, _L1A8, _L1A8_SIZE))
        # native: strncpy(local_1a8 + sVar4 - 0x3b, "...", 3)
        FUN_0046e330((_L1A8 + sVar4 - 0x3B) & U32, _S_DOTS, 3, mem)
    _strcpy_at(mem, _LA4, _S_RUNERR, _LA4_SIZE)
    _strcat_at(mem, _LA4, _L1A8, _LA4_SIZE)
    _strcat_at(mem, _LA4, _S_NL2, _LA4_SIZE)
    _strcat_at(mem, _LA4, msg_addr, _LA4_SIZE)
    # MessageBoxA(0, text, caption, 0x12010) — the hWnd=0 push is
    # interleaved with the earlier cdecl cleanups in the asm (the
    # batched ADD ESP,0x2c covers it); the logical args are:
    FUN_00475cb6(0, _LA4, _S_CAPTION, 0x12010, mem)
    return


# Backward-compat alias: __amsg_exit.py and FUN_0046f81e.py import the raw
# module/name ('from FUN_0047072c import FUN_0047072c').
FUN_0047072c = crt_nmsg_write
