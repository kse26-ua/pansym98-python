"""crt_get_environment_strings — readable translation of Pansym98.exe code
at 0x4703da (CRT environment-block copy, __crtGetEnvironmentStringsA-style).

Native address range: 0x4703da .. 0x47050c (exclusive end), 306 addresses,
41 basic blocks (Ghidra 12.2).
Native signature:  undefined FUN_004703da()  [unknown]; body signature
                   LPSTR FUN_004703da(void)
Frame:             PUSH EBX/EBP/ESI/EDI (+2 ECX scratch)
Globals touched:   0x006078a8 (once-flag: 0 = unknown, 1 = wide, 2 = ansi)
Calls:            GetEnvironmentStringsW (IAT 0x47a0dc),
                   GetEnvironmentStringsA (IAT 0x47a0d8),
                   WideCharToMultiByte (IAT 0x47a0d4),
                   FreeEnvironmentStringsW (IAT 0x47a0d0),
                   FreeEnvironmentStringsA (IAT 0x47a0cc),
                   _malloc (0x46e1b3; clean helper), FUN_0046e184 (0x46e184,
                   free; pending raw), FUN_00474ed0 (0x474ed0, memcpy-style
                   copy; pending raw)
Caller:           entry (0x46df90); entry.py aliases the raw import name to
                   'crt_heap_init' — that local name predates this polish and
                   is misleading (the result is the environment-block copy,
                   stored to 0x607728 = _aenvptr); not retro-edited per
                   stream policy.

Semantics:
  Returns a malloc'd copy of the process environment block, converting
  from wide to ansi when the wide API is available.  The once-flag at
  0x6078a8 (0/1/2) selects the path on re-entry.
  Wide path: scan the WCHAR block to its double-NUL end, size the
  conversion with WideCharToMultiByte(NULL), _malloc, convert; on
  conversion failure free and return NULL; FreeEnvironmentStringsW.
  Ansi path: scan the char block to its double-NUL end, _malloc(size),
  FUN_00474ed0 copy; FreeEnvironmentStringsA.

Translation notes (preserved from the raw translation):
- The environment blocks are modelled as Python bytes (wide blocks are
  UTF-16LE byte sequences, 2-byte units).  The scan loops walk units with
  zero padding past the end (UNRESOLVED model limitation, shared
  convention).
- The wide/ansi imports are IAT slots (CALL dword ptr / CALL EBP);
  modelled as deferred imports overridable via parameters.
- The native re-entrancy structure (LAB_00470431 reachable from both the
  first-call and flag==1 paths) is preserved with nested functions.
- NAME CONFLICT (recorded in knowledge/name_registry_new.s3.json):
  name_registry.json maps this address to 'crt_heap_init' with semantics
  'result -> 0x607728'; the module evidence (GetEnvironmentStringsW/A,
  WideCharToMultiByte, FreeEnvironmentStrings, once-flag 0x6078a8) shows
  this is the environment-strings copier, not heap init.  Evidence-based
  name used; the actual _heap_init-shaped function is 0x4706b7 (see
  FUN_004706b7.py, registry name crt_init kept there).


Moved from the flat ``port_sync/FUN_004703da.py`` to
``pansym/native/crt_get_environment_strings.py`` (deep-refactor step 10,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_004703da.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations

U32 = 0xFFFFFFFF

# Stable scratch address staging the OS-owned environment block bytes for
# the crt_memmove mem model (native role: the GetEnvironmentStringsA
# result pointer).
_ENV_BLOCK_SRC_ADDR = 0x30000000

ENV_STRINGS_KIND = 0         # @ 0x6078a8, once-flag: 0 unknown / 1 wide / 2 ansi


def _unit_at(block: bytes, off: int, unit: int) -> int:
    """Little-endian `unit`-byte load at `off`, zero-padded past the end."""
    return int.from_bytes(bytes(block[off:off + unit]).ljust(unit, b'\x00'),
                          'little')


def _scan_block(block: bytes, unit: int) -> int:
    """Native env-block scan (wide or ansi unit).

    Returns the end offset of the block (offset of the final empty
    string's first unit); the native conversion length is
    end // unit + 1.
    """
    pWVar4 = 0
    w = _unit_at(block, 0, unit)
    while w != 0:
        while True:
            pWVar3 = pWVar4
            pWVar4 = pWVar3 + unit
            if _unit_at(block, pWVar4, unit) == 0:
                break
        pWVar4 = pWVar3 + 2 * unit
        w = _unit_at(block, pWVar4, unit)
    return pWVar4


def crt_get_environment_strings(getenvironmentstringsw=None,
                                getenvironmentstringsa=None,
                                widechartomultibyte=None,
                                freeenvironmentstringsw=None,
                                freeenvironmentstringsa=None):
    """Mirror of 0x4703da..0x47050b.

    Import parameters override the deferred IAT imports (each receives /
    returns Python bytes for the block arguments).
    Returns the copied block as bytes, or None (native NULL).
    """
    global ENV_STRINGS_KIND

    if getenvironmentstringsw is None:
        from pansym.native.k32.GetEnvironmentStringsW import GetEnvironmentStringsW
        getenvironmentstringsw = GetEnvironmentStringsW
    if getenvironmentstringsa is None:
        from pansym.native.k32.GetEnvironmentStringsA import GetEnvironmentStringsA
        getenvironmentstringsa = GetEnvironmentStringsA
    if widechartomultibyte is None:
        from pansym.native.k32.WideCharToMultiByte import WideCharToMultiByte
        widechartomultibyte = WideCharToMultiByte
    if freeenvironmentstringsw is None:
        from pansym.native.k32.FreeEnvironmentStringsW import FreeEnvironmentStringsW
        freeenvironmentstringsw = FreeEnvironmentStringsW
    if freeenvironmentstringsa is None:
        from pansym.native.k32.FreeEnvironmentStringsA import FreeEnvironmentStringsA
        freeenvironmentstringsa = FreeEnvironmentStringsA

    # 0x4703da-0x4703ec: frame; EAX=[0x6078a8] ; EBX=ESI=EDI=0
    local_8 = None
    lpWideCharStr = None
    pCVar9 = None

    # 0x4703ee-0x4703ef: CMP EAX,EBX ; JNZ 0x470428
    if ENV_STRINGS_KIND == 0:
        # 0x4703f4-0x4703fb: CALL EBP (GetEnvironmentStringsW) ; ESI=EAX
        lpWideCharStr = getenvironmentstringsw()
        # 0x4703fd-0x4703fd: CMP ESI,EBX ; JZ 0x470409
        if lpWideCharStr is not None:
            # 0x470409 region: MOV [0x6078a8],1 ; JMP wide path
            ENV_STRINGS_KIND = 1
            return _wide_path(lpWideCharStr, widechartomultibyte,
                              freeenvironmentstringsw)
        # 0x470409-0x470410: CALL [0x47a0d8] (GetEnvironmentStringsA)
        pCVar9 = getenvironmentstringsa()
        # 0x470412: CMP EDI,EBX ; JZ 0x470503 (return NULL)
        if pCVar9 is None:
            return None
        # 0x47041a: MOV [0x6078a8],2 ; JMP ansi path
        ENV_STRINGS_KIND = 2
        return _ansi_path(pCVar9, freeenvironmentstringsa)

    # 0x470428: CMP EAX,1 ; JNZ 0x4704b2
    if ENV_STRINGS_KIND == 1:
        return _wide_path(lpWideCharStr, widechartomultibyte,
                          freeenvironmentstringsw)
    # 0x4704b2: CMP EAX,2 ; JNZ 0x470503
    if ENV_STRINGS_KIND != 2:
        return None
    return _ansi_path(pCVar9, freeenvironmentstringsa)


def _wide_path(lpWideCharStr, widechartomultibyte, freeenvironmentstringsw):
    """LAB_00470431 — wide-to-ansi conversion path."""
    from pansym.native.heap import _malloc                    # native 0x46e1b3 (clean)
    from pansym.native.crt_free import FUN_0046e184          # native 0x46e184 (pending raw)
    # 0x47042b-0x470433: CMP ESI,EBX ; JNZ scan ; CALL EBP
    # (GetEnvironmentStringsW again if not held)
    if lpWideCharStr is None:
        # native re-fetches here; modelled by the caller-supplied value
        return None                                # UNRESOLVED: re-fetch
    # 0x470441-0x470456: scan the block for its double-NUL end
    end = _scan_block(lpWideCharStr, 2)
    # 0x470456-0x47045c: SUB EAX,ESI ; SAR EAX,0x1 ; INC EAX
    iVar5 = (end // 2) + 1
    # 0x47045c-0x470477: size query WideCharToMultiByte(0,0,blk,len,0,0,0,0)
    _Size = widechartomultibyte(0, 0, lpWideCharStr, iVar5, None, 0, None,
                                None)
    pCVar6 = None
    # 0x47047c-0x470487: CMP EBP,EBX ; JZ free ; PUSH EBP ; CALL _malloc
    if _Size != 0:
        pCVar6 = _malloc(_Size)
        if pCVar6 is not None:
            # 0x470489-0x4704a3: convert; TEST EAX,EAX ; JNZ ok
            iVar5 = widechartomultibyte(0, 0, lpWideCharStr, iVar5, pCVar6,
                                        _Size, None, None)
            local_8 = pCVar6
            if iVar5 == 0:
                # 0x4704a3-0x4704ac: free; local_8 = 0
                FUN_0046e184(pCVar6)
                local_8 = None
            else:
                local_8 = pCVar6
        else:
            local_8 = None
    else:
        local_8 = None
    # 0x4704ae-0x4704b5: PUSH ESI ; CALL [0x47a0d0] (FreeEnvironmentStringsW)
    freeenvironmentstringsw(lpWideCharStr)
    return local_8


def _ansi_path(pCVar9, freeenvironmentstringsa):
    """0x4704b7 — ansi copy path."""
    from pansym.native.heap import _malloc                    # native 0x46e1b3 (clean)
    from pansym.native.crt_memmove import FUN_00474ed0          # native 0x474ed0 (pending raw)
    from pansym.native.heap import process_mem as _mem        # shared flat-memory model
    # 0x4704b7-0x4704c7 (JZ target held EDI): block re-fetch check
    if pCVar9 is None:
        return None                                # UNRESOLVED: re-fetch
    # 0x4704cd-0x4704d7: scan for the double-NUL end
    end = _scan_block(pCVar9, 1)
    # 0x4704d7-0x4704db: SUB EAX,EDI ; INC EAX ; MOV EBP,EAX
    size = end + 1
    # 0x4704dd-0x4704e4: PUSH EBP ; CALL 0x46e1b3 (_malloc)
    pCVar6 = _malloc(size)
    # 0x4704e7-0x4704ea: CMP ESI,EBX ; JNZ copy
    if pCVar6 is None:
        pCVar6 = None
    else:
        # 0x4704ed-0x4704f3: PUSH EBP ; PUSH EDI ; PUSH ESI ;
        #                    CALL 0x474ed0 ; ADD ESP,0xc
        # Source staging: the native src is the OS-owned block pointer;
        # the bytes are staged into the shared flat memory at a stable
        # scratch address so crt_memmove's mem model can copy them.
        src_addr = _ENV_BLOCK_SRC_ADDR
        for i, b in enumerate(pCVar9[:size]):
            _mem[src_addr + i] = b
        pCVar6 = FUN_00474ed0(pCVar6, src_addr, size, _mem)
        # Module contract: the copied block is returned as bytes
        # (consumer crt_setenvp models the block as a bytes object).
        block_bytes = bytes(_mem[pCVar6 + i] for i in range(size))
    # 0x4704f8-0x4704fd: PUSH EDI ; CALL [0x47a0cc] (FreeEnvironmentStringsA)
    freeenvironmentstringsa(pCVar9)
    if pCVar6 is None:
        return None
    return block_bytes


# Backward-compat alias: entry.py imports the raw module/name
# ('from FUN_004703da import FUN_004703da as crt_heap_init').
FUN_004703da = crt_get_environment_strings
