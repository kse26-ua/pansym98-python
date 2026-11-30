"""crt_arg_init — readable translation of Pansym98.exe code at 0x47018d
(MSVCRT __crtCommandLine-style argv/argc parse and allocate).

Native address range: 0x47018d .. 0x470226 (exclusive end), 153 addresses,
12 basic blocks (Ghidra 12.2).
Native signature:  undefined FUN_0047018d()  [unknown]; body signature
                   void FUN_0047018d(void)
Frame:             EBP frame; PUSH EBX/ESI/EDI saves
Globals touched:   0x026c95a8 (read), 0x006077a4 (module path buffer,
                   0x104 bytes), 0x0060776c (pointer to it), 0x026c95b4
                   (command line, read), 0x00607754 / 0x00607750 (argv
                   pointer / argc-1, written)
Calls:            FUN_00474c51 (0x474c51, pending raw), GetModuleFileNameA
                  (IAT 0x47a060, deferred import), FUN_00470226 (0x470226,
                  two-pass argv parser; clean crt_parse_cmdline), _malloc
                  (0x46e1b3, clean), __amsg_exit (0x46e06f, clean)
Caller:           entry (0x46df90)

What it does (literal):
  If DAT_026c95a8 == 0, calls FUN_00474c51() first.
  GetModuleFileNameA(0, &DAT_006077a4, 0x104); DAT_0060776c = &buffer;
  pcVar2 = (*DAT_026c95b4 != 0) ? DAT_026c95b4 : &DAT_006077a4.
  Two-pass crt_parse_cmdline: pass 1 (NULL, NULL) fills local_8 (count)
  and local_c (bytes); _malloc(local_c + local_8*4), __amsg_exit(8) on
  NULL.  Pass 2 fills the buffer; DAT_00607754 = buffer, DAT_00607750 =
  count-1.

Translation notes:
- pcVar2 is modelled as a Python bytes object (the command-line string or
  the module path); the native two-pass buffer is modelled by the return
  value of crt_parse_cmdline's second call (UNRESOLVED: raw heap addresses
  are not simulated).
- GetModuleFileNameA is an IAT import (CALL dword ptr [0x47a060]);
  modelled as a deferred import, overridable for testing.

Naming note: registry name `crt_arg_init` kept (name_registry.json
0x47018d).


Moved from the flat ``port_sync/FUN_0047018d.py`` to
``pansym/native/crt_arg_init.py`` (deep-refactor step 10,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_0047018d.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations

U32 = 0xFFFFFFFF

ARG_INIT_ONCE_FLAG = 0     # @ 0x26c95a8
COMMAND_LINE_PTR = 0       # @ 0x26c95b4 (native char *)
MODULE_PATH_BUF = bytearray(0x104)   # @ 0x6077a4
MODULE_PATH_PTR = 0        # @ 0x60776c
ARGV_PTR = 0               # @ 0x607754
ARGC_MINUS_1 = 0           # @ 0x607750


def crt_arg_init(getmodulefilenamea=None):
    """Mirror of 0x47018d..0x470225.

    getmodulefilenamea: callable(hmodule, n) -> bytes overriding the
                        deferred GetModuleFileNameA import.
    Returns (argv_bytes, argc_minus_1) — native DAT_00607754 / 0x607750.
    """
    global MODULE_PATH_PTR, ARGV_PTR, ARGC_MINUS_1
    global MODULE_PATH_BUF

    # 0x47018d-0x47019b: PUSH EBP ; MOV EBP,ESP ; PUSH ECX ; PUSH ECX ;
    #                    PUSH EBX ; XOR EBX,EBX ; CMP [0x26c95a8],EBX ;
    #                    PUSH ESI ; PUSH EDI ; JNZ 0x4701a4
    if ARG_INIT_ONCE_FLAG == 0:
        # 0x4701a1: CALL 0x474c51
        from pansym.native.crt_mbc_one_shot_init import FUN_00474c51   # native 0x474c51 (pending raw)
        from pansym.native.heap import process_mem        # shared flat-memory model
        FUN_00474c51(process_mem)
    # 0x4701a4-0x4701ad: MOV ESI,0x6077a4 ; PUSH 0x104 ; PUSH ESI ; PUSH EBX
    #                    ; CALL dword [0x47a060] (GetModuleFileNameA)
    if getmodulefilenamea is None:
        from pansym.native.k32.GetModuleFileNameA import GetModuleFileNameA  # deferred IAT
        getmodulefilenamea = GetModuleFileNameA
    path = getmodulefilenamea(0, 0x104)
    MODULE_PATH_BUF = bytearray(path.ljust(0x104, b'\x00'))
    # 0x4701ae-0x4701ba: MOV EAX,[0x26c95b4] ; MOV [0x60776c],ESI ;
    #                    MOV EDI,ESI ; CMP byte [EAX],BL ; JZ 0x4701c9
    MODULE_PATH_PTR = 0x6077A4
    cmdline = COMMAND_LINE_PTR
    # The native module-path buffer is a 0x104-byte NUL-padded slot and
    # the parser reads through the terminator, so the padding is kept
    # (splitting it off would walk the parser past the end).
    parse_source = (cmdline if cmdline
                    else bytes(MODULE_PATH_BUF))
    # 0x4701bb-0x4701c6 (JNZ fallthrough): MOV EDI,EAX (use command line)
    if cmdline:
        parse_source = cmdline
    # 0x4701c9-0x4701d7: LEA EAX,[EBP-8] ; PUSH EAX ; LEA EAX,[EBP-4] ;
    #                    PUSH EAX ; PUSH EBX ; PUSH EBX ; PUSH EDI ;
    #                    CALL 0x470226   (pass 1: sizes only)
    from pansym.native.crt_parse_cmdline import crt_parse_cmdline   # native 0x470226 (clean)
    _out, argc, nbytes = crt_parse_cmdline(parse_source)
    # 0x4701dc-0x4701e3: MOV EAX,[EBP-8] ; MOV ECX,[EBP-4] ;
    #                    LEA EAX,[EAX+ECX*4] ; PUSH EAX ; CALL 0x46e1b3
    from pansym.native.heap import _malloc                  # native 0x46e1b3 (clean)
    argv_alloc = _malloc(nbytes + argc * 4)
    # 0x4701ee-0x4701f5: ADD ESP,0x18 ; CMP ESI,EBX ; JNZ 0x4701f9
    if argv_alloc is None:
        # 0x4701f7-0x4701fe: PUSH 0x8 ; CALL 0x46e06f (__amsg_exit)
        from pansym.native.crt_amsg_exit import __amsg_exit      # native 0x46e06f (clean)
        __amsg_exit(8)
    # 0x4701f9-0x47020c: LEA EAX,[EBP-8] ; PUSH EAX ; LEA EAX,[EBP-4] ;
    #                    MOV EAX,[EBP-4] ; LEA EAX,[ESI+EAX*4] ; PUSH EAX ;
    #                    PUSH ESI ; PUSH EDI ; CALL 0x470226  (pass 2)
    filled, _argc2, _nbytes2 = crt_parse_cmdline(
        parse_source, bytearray(nbytes + argc * 4), [])
    # 0x470211-0x470220: MOV EAX,[EBP-4] ; ADD ESP,0x14 ; DEC EAX ;
    #                    MOV [0x607754],ESI ; MOV [0x607750],EAX ; pops
    ARGV_PTR = filled
    ARGC_MINUS_1 = argc - 1
    return filled, argc - 1


# Backward-compat alias for importers using the raw module/name
# ('from FUN_0047018d import FUN_0047018d' — clean consumer entry.py).
FUN_0047018d = crt_arg_init
