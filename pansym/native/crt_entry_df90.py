"""crt_entry_df90 (crt_entry) — readable translation of Pansym98.exe code at 0x46df90.

Native address range: 0x46df90 .. 0x46e06f (exclusive end), 223 addresses,
4 basic blocks (Ghidra 12.2; exported on demand via REA during stream-s2
batch 4 — missing from the original bulk export).
Native signature:  void entry(void)   [PE entry point / CRT startup]
Frame:            SEH frame: try-level dword [EBP-4] (local_8),
                  scopetable 0x47cd98 (puStack_c), handler 0x46fa94
                  (puStack_10 = LAB_0046fa94), prev-chain dword [EBP-0x10]
                  (pvStack_14); FS:[0] swap.
Callers:          - (PE entry point)
Callees:          IAT GetVersion (0x47a0a8), crt_init (FUN_004706b7,
                  0x4706b7), crt_init_2 (FUN_0046e094, 0x46e094),
                  IAT GetCommandLineA (0x47a034), crt_io_init
                  (FUN_0047050c, 0x47050c),
                  crt_get_environment_strings (FUN_004703da, 0x4703da),
                  crt_arg_init (FUN_0047018d, 0x47018d),
                  crt_setenvp (FUN_004700d4, 0x4700d4),
                  FUN_0046e227 (0x46e227, pending), seh_filter
                  (FUN_004789a0, 0x4789a0), FUN_0046e254 (0x46e254,
                  pending), crt_exception_filter (FUN_0046eab9, 0x46eab9).

Globals touched (module-level u32 slots, data section):
  0x0060774c _DAT_0060774c  = GetVersion() >> 8 & 0xff   (minor version)
  0x00607748 _DAT_00607748  = GetVersion() & 0xff         (major version)
  0x00607744 _DAT_00607744  = major*0x100 + minor         (packed version)
  0x00607740 _DAT_00607740  = GetVersion() >> 0x10        (build number)
  0x026c95b4 DAT_026c95b4   = GetCommandLineA() result (char *)
  0x00607728 DAT_00607728   = crt_get_environment_strings() result
  0x00607760 DAT_00607760   = copy of DAT_0060775c
  reads: 0x00607750, 0x00607754, 0x0060775c

Translation notes:
- SEH prologue/epilogue modelled with the module-level ExceptionList global
  (models FS:[0x0] chain head), same convention as seh_filter
  (FUN_004789a0).
- GetVersion / GetCommandLineA are kernel32 IAT calls; modelled as stubs
  with injectable results (_KERNEL32_RESULT), no native semantics inferred.
- GetVersion byte breakdown follows the ASM exactly (XOR EDX,EDX / MOV DL,AH
  -> (v >> 8) & 0xff; AND ECX,0xff; SHL ECX,8; ADD; SHR EAX,0x10).
- UNRESOLVED (1): the final call reads local_18 = dword at [EBP-0x14]
  (asm 0x46e05d: MOV EAX,[EBP-0x14]; MOV ECX,[EAX]; MOV ECX,[ECX]) and that
  slot is never explicitly initialised; the only nearby stack-pointer store
  is [EBP-0x18]=ESP (0x46df9d), which Ghidra's pseudocode eliminated as
  dead.  local_18's provenance is therefore ambiguous; it is modelled as a
  plain pointer-valued int and double-dereferenced through _r32 on a
  caller-provided byte-addressable memory mapping `mem` (address -> byte),
  exactly like the raw-memory convention of FUN_0045b910.
- local_8 is the SEH try level (-1 -> 0); modelled but with no Python
  effect (no unwinding in the translation).


Moved from the flat ``port_sync/FUN_0046DF90.py`` to
``pansym/native/crt_entry_df90.py`` (deep-refactor step 10,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_0046DF90.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations

ExceptionList = None            # models FS:[0x0] — SEH chain head

# Data-section globals (module-level u32 slots).
_DAT_0060774C = 0
_DAT_00607748 = 0
_DAT_00607744 = 0
_DAT_00607740 = 0
DAT_026C95B4 = 0                # char * result of GetCommandLineA
DAT_00607728 = 0
DAT_00607760 = 0
DAT_0060775C = 0                # read-only input to entry
DAT_00607750 = 0                # read-only input to seh_filter
DAT_00607754 = 0                # read-only input to seh_filter

# Injectable results for the kernel32 IAT stubs.
_KERNEL32_RESULT = {
    "GetVersion": 0x0A000004,           # e.g. Windows 4.10 build 0x0A00
    "GetCommandLineA": 0,               # char * — NULL unless configured
}


def GetVersion() -> int:
    """IAT stub for GetVersion (kernel32).  Native semantics live in
    kernel32.dll; stub returns the configured DWORD result so the branch
    structure is exercised."""
    return _KERNEL32_RESULT["GetVersion"] & 0xFFFFFFFF


def GetCommandLineA() -> int:
    """IAT stub for GetCommandLineA (kernel32).  Returns the configured
    char * result (native address as int)."""
    return _KERNEL32_RESULT["GetCommandLineA"] & 0xFFFFFFFF


def _r32(mem, addr: int) -> int:
    """Read a little-endian dword from the byte-addressable mapping `mem`
    (address -> byte), modelling `MOV EAX, [addr]`."""
    addr &= 0xFFFFFFFF
    return ((mem[addr] | (mem[addr + 1] << 8) |
             (mem[addr + 2] << 16) | (mem[addr + 3] << 24)) & 0xFFFFFFFF)


def crt_entry(mem=None) -> None:
    """Mirror of 0x46df90..0x46e06e (PE entry / CRT startup).

    mem: byte-addressable mapping (address -> int 0..255) covering the
    addresses local_18 can point at; required for the final
    crt_exception_filter call's double dereference.
    """
    global ExceptionList
    global _DAT_0060774C, _DAT_00607748, _DAT_00607744, _DAT_00607740
    global DAT_026C95B4, DAT_00607728, DAT_00607760

    # 0x46df90-0x46df9b: SEH prologue.
    #   PUSH EBP; MOV EBP,ESP; PUSH -1; PUSH 0x47cd98; PUSH 0x46fa94;
    #   EAX=FS:[0]; PUSH EAX; FS:[0]=ESP
    local_8 = 0xFFFFFFFF                    # try level [EBP-4]
    puStack_c = 0x47CD98                    # scopetable (DAT_0047cd98)
    puStack_10 = 0x46FA94                   # handler (LAB_0046fa94)
    pvStack_14 = ExceptionList              # saved chain head [EBP-0x10]
    ExceptionList = (pvStack_14, puStack_10, puStack_c)   # frame installed

    # 0x46df9d: MOV [EBP-0x18], ESP   (dead store in Ghidra's pseudocode;
    # see UNRESOLVED (1) in the module docstring)
    # 0x46df9f-0x46df9f: SUB ESP,0x10; PUSH EBX/ESI/EDI
    # 0x46df9d: MOV dword ptr [EBP + -0x18], ESP

    # 0x46df9f-0x46dfa1: CALL dword ptr [0x0047a0a8]  (GetVersion)
    DVar1 = GetVersion()                    # DWORD

    # 0x46dfa3-0x46dfaa: XOR EDX,EDX; MOV DL,AH; MOV [0x0060774c],EDX
    _DAT_0060774C = (DVar1 >> 8) & 0xFF
    # 0x46dfab-0x46dfb7: MOV ECX,EAX; AND ECX,0xff; MOV [0x00607748],ECX;
    #                    SHL ECX,8; ADD ECX,EDX; MOV [0x00607744],ECX
    _DAT_00607748 = DVar1 & 0xFF
    _DAT_00607744 = (_DAT_00607748 * 0x100 + _DAT_0060774C) & 0xFFFFFFFF
    # 0x46dfbe-0x46dfc3: SHR EAX,0x10; MOV [0x00607740],EAX
    _DAT_00607740 = DVar1 >> 0x10

    # 0x46dfc4-0x46dfce: PUSH 0; CALL 0x004706b7; POP ECX; TEST EAX,EAX;
    #                    JNZ 0x46dffb
    from pansym.native.crt_init import crt_init   # native 0x4706b7 (clean)
    iVar2 = crt_init(0)
    if iVar2 == 0:
        # 0x46dfd0-0x46dfd6: PUSH 0x1c; CALL 0x0046e094; POP ECX
        # (crt_init_2 does not return: ExitProcess)
        from pansym.native.crt_init_2 import crt_init_2   # native 0x46e094 (clean)
        crt_init_2(0x1C)

    # 0x46dffb: AND dword ptr [EBP + -0x4], 0x0   (local_8 = 0)
    local_8 = 0

    # 0x46e000: CALL 0x0047050c
    from pansym.native.crt_io_init import crt_io_init   # native 0x47050c (clean)
    crt_io_init()

    # 0x46e005-0x46e00b: CALL dword ptr [0x0047a034] (GetCommandLineA);
    #                    MOV [0x026c95b4],EAX
    DAT_026C95B4 = GetCommandLineA()

    # 0x46e011-0x46e017: CALL 0x004703da; MOV [0x00607728],EAX
    from pansym.native.crt_get_environment_strings import crt_get_environment_strings  # native 0x4703da (clean)
    DAT_00607728 = crt_get_environment_strings()

    # 0x46e018-0x46e01d: CALL 0x0047018d; CALL 0x004700d4; CALL 0x0046e227
    from pansym.native.crt_arg_init import crt_arg_init   # native 0x47018d (clean)
    crt_arg_init()
    from pansym.native.crt_setenvp import crt_setenvp   # native 0x4700d4 (clean)
    crt_setenvp()
    from pansym.native.crt import FUN_0046e227   # native 0x46e227 (pending)
    FUN_0046e227()

    # 0x46e02c-0x46e036: MOV EAX,[0x0060775c]; MOV [0x00607760],EAX
    DAT_00607760 = DAT_0060775C

    # 0x46e037-0x46e047: PUSH EAX; PUSH [0x00607754]; PUSH [0x00607750];
    #                    CALL 0x004789a0; ADD ESP,0xc
    from pansym.native.seh_filter import seh_filter   # native 0x4789a0 (clean)
    uVar3 = seh_filter(DAT_00607750, DAT_00607754, DAT_0060775C)

    # 0x46e04c-0x46e052: PUSH EAX; CALL 0x0046e254; POP ECX
    from pansym.native.crt import FUN_0046e254   # native 0x46e254 (pending)
    FUN_0046e254(uVar3)

    # 0x46e05d-0x46e06a: MOV EAX,[EBP-0x14]; MOV ECX,[EAX]; MOV ECX,[ECX];
    #                    PUSH EAX; PUSH ECX; CALL 0x0046eab9; POP ECX x2
    # Ghidra renders this as crt_exception_filter(*(undefined4 *)*local_18,
    # local_18).
    # UNRESOLVED (1): local_18 ([EBP-0x14]) has no visible initialiser in
    # the pseudocode; double-dereference is modelled through `mem`.
    local_18 = 0                            # UNRESOLVED: uninitialised slot
    ecx = _r32(mem, local_18) if mem is not None else 0
    ecx = _r32(mem, ecx) if mem is not None else 0
    from pansym.native.crt_exception_filter import crt_exception_filter   # native 0x46eab9 (clean)
    crt_exception_filter(ecx, local_18)

    # 0x46e06b: RET   (SEH epilogue / stack teardown not modelled;
    #                  ExceptionList restore is not present in the asm —
    #                  crt_exception_filter does not return, cf. CRT exit path)
    return


entry = crt_entry
