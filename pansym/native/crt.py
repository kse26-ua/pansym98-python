"""crt — CRT startup/exit/argv/env support (deep-refactor step 10
merge, docs/refactor/ARCHITECTURE.md section 2.12).

Moved from the flat modules ``entry.py`` (the canonical
translation of the PE entry 0x46df90 — the runnable battery
entry), ``FUN_0046e227.py`` (crt_thread_init), ``FUN_0046e254.py``
(crt_exit) and ``RtlUnwind.py``; each flat module is now a
module-alias transition shim resolving to this module object
(``entry.py`` is a thin runner instead — the battery entry point
``python entry.py input.in`` is unchanged).  This merge set is
collision-free (AST scan: no shared mutable top-level bindings);
the colliding CRT modules (per-module mirrors of DAT_00607750/54/
60, ExceptionList, _KERNEL32_RESULT, ARG_INIT_ONCE_FLAG, U32)
moved as individual package modules per the collision rule
(PROGRESS.md open questions).  Section order preserves the
original import-time semantics; each original module docstring is
kept verbatim as a bare string literal at the head of its
section.  No statement was edited, reordered within a section, or
removed except the duplicated ``from __future__ import
annotations`` lines (only one may head a module) and the
``entry.py`` ``__main__`` runner harness (its wiring lives on in
the thin flat ``entry.py`` runner).
"""

from __future__ import annotations


# =====================================================================
# Section: entry.py (moved verbatim; original docstring below)
# =====================================================================

"""crt_entry — PE entry / CRT startup (Pansym98.exe @ 0x46df90).

Native range: 0x46df90 .. 0x46e064 (exclusive end) — 212 addresses,
15 basic blocks (Ghidra 12.2).
Native signature: void entry(void)  (CRT startup: __crt0 / main entry
                  glue; Ghidra body signature)
Frame: EBP frame with SEH registration (FS:[0])
Globals touched: 0x00607740/0x00607744/0x00607748/0x0060774c (version
                  fields), 0x026c95b4 (command line), 0x00607728,
                  0x0060775c -> 0x00607760; reads IAT slots 0x47a0a8
                  (GetVersion) and 0x47a034 (GetCommandLineA)
Calls: GetVersion (IAT 0x47a0a8), crt_init (0x4706b7),
       crt_init_2 (0x46e094), crt_io_init (0x47050c),
       GetCommandLineA (IAT 0x47a034), crt_heap_init (0x4703da),
       crt_arg_init (0x47018d), crt_aulldiv_adapter (0x4700d4),
       crt_thread_init (0x46e227), seh_filter (0x4789a0),
       main_setup_a (0x46e254), main_setup_b (0x46eab9),
       main_setup_b's externals (EXTERNAL:0x2b, EXTERNAL:0xe are import
       slots recorded by Ghidra, no direct call site)
Callers: - (process entry)

Literal behaviour: __crt0 startup.  Registers the SEH frame, calls
GetVersion and splits the DWORD into the version globals, runs the CRT
init chain (heap / IO / argv / thread / fp), copies the command line,
then calls main_setup_a and finishes with the
main_setup_b(**(undefined4 **)*local_18, local_18) dispatch.

Translation notes:
- SEH prologue (PUSH -1 ; PUSH 0x47cd98 ; PUSH 0x46fa94 ; PUSH FS:[0] ;
  MOV FS:[0],ESP) modelled with the ExceptionList module global (same
  convention as __local_unwind2).
- local_8 = 0xffffffff is the [EBP-4] try-level slot; the
  `AND dword [EBP-4],0` at 0x46dff6 sets it to 0.
- local_18 ([EBP-0x18]) holds ESP after the register saves; the final
  main_setup_b(**(undefined4 **)*local_18, local_18) — asm:
  MOV EAX,[EBP-0x14] (pvStack_14, the SEH frame) ; MOV ECX,[EAX] ;
  MOV ECX,[ECX] ; PUSH EAX ; PUSH ECX ; CALL 0x46eab9 — modelled with a
  mem callback for the two pointer dereferences (UNRESOLVED global-address
  memory model).
- GetVersion/GetCommandLineA are imported via IAT pointers (CALL dword
  ptr [0x47a0a8] / [0x47a034]); modelled as injectable KERNEL32 stubs
  per the _KERNEL32_RESULT convention.
- Version field math kept literal:
  os_version_minor = (ver >> 8) & 0xff ; os_version_major = ver & 0xff ;
  os_version_major_minor = os_version_major * 0x100 + os_version_minor ;
  os_version_build = ver >> 0x10.
"""


from typing import Callable, Optional

U32 = 0xFFFFFFFF

# IAT stubs with injectable results (_KERNEL32_RESULT convention; the
# native thunks are CALL dword ptr [0x47a0a8] / [0x47a034]).
_KERNEL32_RESULT = {"GetVersion": 0, "GetCommandLineA": 0}


def GetVersion() -> int:
    """KERNEL32 IAT stub @ 0x47a0a8 (injectable via _KERNEL32_RESULT)."""
    return _KERNEL32_RESULT["GetVersion"] & U32


def GetCommandLineA() -> int:
    """KERNEL32 IAT stub @ 0x47a034 (injectable via _KERNEL32_RESULT)."""
    return _KERNEL32_RESULT["GetCommandLineA"]


# Globals at their native addresses (runtime state UNRESOLVED, modelled 0).
os_version_build: int = 0        # @ 0x607740, GetVersion high word (build)
os_version_major_minor: int = 0  # @ 0x607744, (major << 8) | minor
os_version_major: int = 0        # @ 0x607748, GetVersion low byte
os_version_minor: int = 0        # @ 0x60774c, (GetVersion >> 8) & 0xff
crt_heap_handle: int = 0         # @ 0x607728, crt_heap_init result
DAT_00607750 = 0                 # @ 0x607750 (UNRESOLVED CRT state)
DAT_00607754 = 0                 # @ 0x607754 (UNRESOLVED CRT state)
DAT_0060775c = 0                 # @ 0x60775c (UNRESOLVED CRT state)
DAT_00607760 = 0                 # @ 0x607760, copy of [0x60775c]
command_line_pointer: int = 0    # @ 0x26c95b4, GetCommandLineA result
ExceptionList = None             # FS:[0] — SEH chain head


def crt_entry(getversion: Optional[Callable[[], int]] = None,
              getcommandlinea: Optional[Callable[[], int]] = None,
              mem: Optional[Callable[..., int]] = None) -> None:
    """Mirror of 0x46df90..0x46e063 (CRT startup; see docstring).

    getversion: callable returning the GetVersion() DWORD (default: the
                module IAT stub).
    getcommandlinea: callable returning the GetCommandLineA() pointer.
    mem: callable(address, size=4) -> int — flat memory reader for the
         final main_setup_b argument dereferences.
    """
    global ExceptionList
    global os_version_build, os_version_major_minor
    global os_version_major, os_version_minor
    global crt_heap_handle, DAT_00607760, command_line_pointer

    # 0x46df90-0x46dfa5: PUSH EBP ; MOV EBP,ESP ; PUSH -0x1 ; PUSH 0x47cd98
    #                    ; PUSH 0x46fa94 ; MOV EAX,FS:[0] ; PUSH EAX ;
    #                    MOV FS:[0],ESP
    frame_prev = ExceptionList
    ExceptionList = (-1, 0x47CD98, 0x46FA94, frame_prev)
    # 0x46dfa8-0x46dfae: SUB ESP,0x10 ; PUSH EBX ; PUSH ESI ; PUSH EDI ;
    #                    MOV [EBP-0x18],ESP
    # 0x46dfb2: CALL dword ptr [0x47a0a8]  (GetVersion)
    if getversion is None:
        getversion = GetVersion
    version = getversion() & U32
    # 0x46dfb8-0x46dfbe: XOR EDX,EDX ; MOV DL,AH
    version_minor = (version >> 8) & 0xFF
    os_version_minor = version_minor
    # 0x46dfc0-0x46dfc5: MOV ECX,EAX ; AND ECX,0xff
    version_major = version & 0xFF
    os_version_major = version_major
    # 0x46dfc7-0x46dfcc: SHL ECX,0x8 ; ADD ECX,EDX
    os_version_major_minor = ((version_major << 8) + version_minor) & U32
    # 0x46dfce-0x46dfd3: SHR EAX,0x10 ; MOV [0x607740],EAX
    os_version_build = (version >> 0x10) & 0xFFFF
    # 0x46dfd6-0x46dfde: PUSH 0x0 ; CALL 0x4706b7 ; POP ECX
    from pansym.native.crt_init import FUN_004706b7 as crt_init          # 0x4706b7
    iVar2 = crt_init(0)
    # 0x46dfdf-0x46dfe3: TEST EAX,EAX ; JNZ 0x46dffb
    if iVar2 == 0:
        # 0x46dfe5-0x46dfec: PUSH 0x1c ; CALL 0x46e094 ; POP ECX
        from pansym.native.crt_init_2 import FUN_0046e094 as crt_init_2    # 0x46e094
        crt_init_2(0x1C)
    # 0x46dff6: AND dword [EBP-4],0   (local_8 = 0)
    # 0x46dff9: CALL 0x47050c
    from pansym.native.crt_io_init import FUN_0047050c as crt_io_init      # 0x47050c
    crt_io_init()
    # 0x46dffe-0x46e003: CALL dword [0x47a034] (GetCommandLineA) ;
    #                    MOV [0x26c95b4],EAX
    if getcommandlinea is None:
        getcommandlinea = GetCommandLineA
    command_line_pointer = getcommandlinea()
    # 0x46e008-0x46e00d: CALL 0x4703da ; MOV [0x607728],EAX
    from pansym.native.crt_get_environment_strings import FUN_004703da as crt_heap_init    # 0x4703da
    crt_heap_handle = crt_heap_init()
    # 0x46e012: CALL 0x47018d
    from pansym.native.crt_arg_init import FUN_0047018d as crt_arg_init    # 0x47018d
    crt_arg_init()
    # 0x46e017: CALL 0x4700d4
    # Native FUN_004700d4 (crt_setenvp) reads the environment block at
    # [0x607728] — the value crt_heap_init (crt_get_environment_strings)
    # just stored — so the block is passed as its model parameter.
    from pansym.native.crt_setenvp import FUN_004700d4 as crt_aulldiv_adapter  # 0x4700d4
    crt_aulldiv_adapter(crt_heap_handle)
    # 0x46e01c: CALL 0x46e227
    from pansym.native.crt import FUN_0046e227 as crt_thread_init  # 0x46e227
    crt_thread_init()
    # 0x46e021-0x46e027: MOV EAX,[0x60775c] ; MOV [0x607760],EAX
    DAT_00607760 = DAT_0060775c
    # 0x46e02c-0x46e037: PUSH EAX ; PUSH [0x607754] ; PUSH [0x607750] ;
    #                    CALL 0x4789a0 ; ADD ESP,0xc
    # Native params are the two dwords [0x607750]/[0x607754] (cdecl, 2
    # args; callee cleans 8) — the leading PUSH EAX is a caller spill
    # slot above param_2, not a parameter of FUN_004789a0.
    from pansym.native.seh_filter import FUN_004789a0 as seh_filter      # 0x4789a0
    seh_frame = seh_filter(DAT_00607750, DAT_00607754)
    # 0x46e03e-0x46e043: MOV [EBP-0x1c],EAX ; PUSH EAX ; CALL 0x46e254
    from pansym.native.crt import FUN_0046e254 as main_setup_a    # 0x46e254
    main_setup_a(seh_frame)
    # 0x46e048-0x46e058: MOV EAX,[EBP-0x14] ; MOV ECX,[EAX] ; MOV ECX,[ECX]
    #                    ; MOV [EBP-0x20],ECX ; PUSH EAX ; PUSH ECX ;
    #                    CALL 0x46eab9 ; POP ECX ; POP ECX ; RET
    # [EBP-0x14] is the SEH frame pointer; modelled with id() of the
    # previously registered frame object (a synthetic native address).
    frame_addr = id(frame_prev) if frame_prev is not None else 0
    if mem is not None:
        ecx = mem(mem(frame_addr))           # MOV ECX,[EAX] ; MOV ECX,[ECX]
    else:
        ecx = 0                              # UNRESOLVED: no memory model
    from pansym.native.crt_exception_filter import FUN_0046eab9 as main_setup_b    # 0x46eab9
    main_setup_b(ecx, frame_addr)
    return


# Import-contract alias: callers importing the Ghidra stem keep working.
entry = crt_entry


# =====================================================================
# Section: FUN_0046e227.py (moved verbatim; original docstring below)
# =====================================================================

"""crt_thread_init — readable translation of Pansym98.exe code at
0x46e227 (CRT startup function-table dispatch; registry-canonical name,
see the semantics note).

Native address range: 0x46e227 .. 0x46e254 (exclusive end), 45 addresses,
5 basic blocks (Ghidra 12.2).
Native signature:  void FUN_0046e227(void)
Callers:          crt_entry (FUN_0046DF90, 0x46df90)
Callees:          crt_initterm (FUN_0046e30f, 0x46e30f) x2

Globals touched:
  0x0048a418 PTR_FUN_0048a418  code pointer (indirect call target; NULL-skipped)

Semantics:
- CRT startup dispatch, run once from crt_entry between crt_setenvp and
  the main call: (1) an indirect call through PTR_FUN_0048a418 when
  non-NULL (an __onexit-style app hook; identity UNRESOLVED — data
  section contents are not part of the code export); (2) two
  crt_initterm walks over the (begin,end) function-pointer table pairs
  0x47e008..0x47e018 and 0x47e000..0x47e004 (address args passed
  literally as native addresses).

Translation notes:
- REGISTRY NAME NOTE: the canonical registry name is crt_thread_init
  ("CRT thread/data init"); despite the name there is no thread logic —
  the body is the startup function-pointer-table runner described above.
- Table CONTENTS are UNRESOLVED (data not part of the code export); the
  walker models dereferencing through a byte-addressable mapping `mem`
  and an injectable code-pointer registry, raising when neither is
  available (see crt_initterm).
"""


# Data-section code pointer.
PTR_FUN_0048A418 = None         # callable or None (0)


def crt_thread_init() -> None:
    """Mirror of 0x46e227..0x46e253 (CRT startup table dispatch)."""
    # 0x46e227-0x46e231: MOV EAX,[0x0048a418]; TEST EAX,EAX; JZ 0x46e232
    if PTR_FUN_0048A418 is not None:
        # 0x46e22d-0x46e230: CALL EAX
        PTR_FUN_0048A418()

    # 0x46e232-0x46e239: PUSH 0x47e018; PUSH 0x47e008; CALL 0x0046e30f
    from pansym.native.crt_initterm import crt_initterm      # native 0x46e30f (this slice)
    from pansym.native.heap import process_mem            # shared flat-memory model
    crt_initterm(0x47E008, 0x47E018, process_mem)

    # 0x46e23e-0x46e24e: PUSH 0x47e004; PUSH 0x47e000; CALL 0x0046e30f;
    #                    ADD ESP,0x10
    crt_initterm(0x47E000, 0x47E004, process_mem)

    # 0x46e24f: RET
    return


# Backward-compat alias for importers using the raw module/name
# ('from FUN_0046e227 import FUN_0046e227').
FUN_0046e227 = crt_thread_init


# =====================================================================
# Section: FUN_0046e254.py (moved verbatim; original docstring below)
# =====================================================================

"""crt_exit — readable translation of Pansym98.exe code at 0x46e254
(CRT exit() forwarder: run atexit tables, then terminate the process).

Native address range: 0x46e254 .. 0x46e265 (exclusive end), 17 addresses,
2 basic blocks (Ghidra 12.2).
Native signature:  void FUN_0046e254(undefined4 param_1)   [cdecl]
Frame:            none (PUSH args / CALL / ADD ESP,0xc / RET)
Calls:            crt_exit_common (FUN_0046e276, 0x46e276; this slice)
Callers:          0x46df90 (crt_entry), 0x44ee30 (for_stop_message_builder),
                  0x456d50 (forrtl_error_formatter), 0x4609c0, 0x45c490

Semantics:
- One-shot exit forwarder: crt_exit_common(param_1, 0, 0) — the
  "run the atexit tables, then ExitProcess" flavour of the exit core.
  Every caller passes an exit code (0/1/a status), consistent with the
  CRT exit() contract.

Translation notes:
- NAME NOTE: the main registry lists this address as main_setup_a
  ("main setup phase A"); that name is a misnomer — the asm-evidenced
  role is the exit() forwarder (all five callers are error/exit paths
  passing exit codes, and the sole callee is the exit core).  Renamed
  crt_exit; the override is recorded in
  knowledge/name_registry_new.s2.json.
"""


def crt_exit(param_1: int) -> None:
    """Mirror of 0x46e254..0x46e264 (see docstring).

    param_1: exit code.
    """
    from pansym.native.crt_exit_common import crt_exit_common    # native 0x46e276 (this slice)

    # 0x46e254-0x46e262: PUSH 0; PUSH 0; PUSH [ESP+0xc]; CALL 0x46e276
    crt_exit_common(param_1, 0, 0)
    return


# Backward-compat alias for importers using the raw module/name
# ('from FUN_0046e254 import FUN_0046e254').
FUN_0046e254 = crt_exit


# =====================================================================
# Section: RtlUnwind.py (moved verbatim; original docstring below)
# =====================================================================

"""RtlUnwind — polished from RtlUnwind (Pansym98.exe @ 0x478990).

Native address range: 0x478990 .. 0x478996 (exclusive end), 6 addresses,
1 basic block (Ghidra 12.2).
Native signature:  void RtlUnwind(PVOID TargetFrame, PVOID TargetIp,
                   PEXCEPTION_RECORD ExceptionRecord, PVOID ReturnValue)
                   [__stdcall]
Frame:            none (the body is a single indirect JMP through the
                  0x47a0c4 IAT cell, image value = EXTERNAL:0x32 =
                  KERNEL32.DLL::RtlUnwind)
Caller:           0x46f99c

Translation notes:
- Import forwarder: JMP dword ptr [0x47a0c4].  RtlUnwind is an
  EXTERNAL (KERNEL32): modelled as a module-local stub raising the
  UNRESOLVED integration marker (exception unwinding has no Python
  equivalent; the SEH frames translated elsewhere save/restore
  ExceptionList explicitly).
"""


_IAT_CELL = 0x47A0C4         # image value = EXTERNAL:0x32


def RtlUnwind(TargetFrame, TargetIp, ExceptionRecord, ReturnValue) -> None:
    """UNRESOLVED EXTERNAL: KERNEL32!RtlUnwind via [0x47a0c4] IAT.

    Structured-exception unwinding cannot be mirrored in Python; the
    integration layer handles this at the SEH-frame boundaries.
    """
    raise NotImplementedError(
        "UNRESOLVED: KERNEL32!RtlUnwind (IAT cell 0x47a0c4) has no "
        "Python mirror; SEH unwinding is an integration concern")
