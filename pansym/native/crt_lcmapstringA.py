"""crt_lcmapstringA — readable translation of Pansym98.exe code at
0x47087f (__crtLCMapStringA hybrid).

Native address range: 0x47087f .. 0x470aa3 (exclusive end), 511 addresses,
43 basic blocks (Ghidra 12.2).
Native signature:  int FUN_0047087f(LCID param_1, DWORD param_2, LPCSTR
                   param_3, int param_4, LPWSTR param_5, int param_6,
                   UINT param_7, int param_8)   [cdecl]
Frame:            SEH prologue (ExceptionList save/restore around the
                  whole body); SUB ESP,0x1c; an alloca region for the
                  wide buffer (LEA EAX,[EBX+EBX+3]; AND AL,0xfc;
                  CALL FUN_00471630) whose base is ESP after the probe
Globals touched:  ExceptionList (FS:[0] head), 0x6078b0 (mapping-kind
                  cache: 0 unknown / 1 wide / 2 ansi; image 0), 0x6078cc
                  (default code page; image 0), literals 0x47d3cc (""),
                  0x47d3d0 (L"")
Calls:            LCMapStringW via [0x47a0f4] (EXTERNAL:0x3e),
                  LCMapStringA via [0x47a0f0] (EXTERNAL:0x3d),
                  MultiByteToWideChar via [0x47a0bc] (EXTERNAL:0x30),
                  WideCharToMultiByte via [0x47a0d4] (EXTERNAL:0x36),
                  FUN_004762f2 (0x4762f2, strnlen; pending raw),
                  FUN_00471630 (0x471630, _chkstk probe; clean helper)
Callers:          0x474acc, 0x46fee2, 0x46e0b8

Semantics:
  Probes the mapping kind once (LCMapStringW(0,0x100,L"",1,0,0), falling
  back to LCMapStringA with "", caching 1/2 at 0x6078b0).  Kind 2
  forwards to LCMapStringA verbatim.  Kind 1 converts param_3 to a wide
  alloca buffer (MultiByteToWideChar sizing pass with flags
  (-(param_8 != 0) & 8) + 1), maps with LCMapStringW (sizing pass, then
  in-place when LCMAP_SORTKEY (0x400) is clear, else directly into
  param_5 with the param_6 < iVar2 guard), and converts back with
  WideCharToMultiByte (flags 0x220) unless 0x400, where the wide result
  count is returned.  Returns 0 on any failure.

Translation notes:
- The alloca buffer is modelled as a bytearray of (2*iVar1 + 3) & ~3
  bytes; FUN_00471630 is called with that size like the native
  _chkstk probe.  The "&uStack00000000 == 0x3c" checks are
  stack-limit artifacts and are always false (documented inline).
- The SEH frame is modelled with the module-level ExceptionList cell
  (save/restore exactly where the asm moves FS:[0]).
- param_3 is the SOURCE BUFFER: here a (buf, off)-style object passed
  through to the engine calls; the wide/ansi KERNEL32 entry points are
  module-local stubs (FUN_00459020 convention).
- Wiring: FUN_00471630 is polished in this tree as crt_chkstk_probe
  (native 0x471630); FUN_004762f2 (strnlen) is still a pending raw
  slice and keeps the deferred raw import.


Moved from the flat ``port_sync/FUN_0047087f.py`` to
``pansym/native/crt_lcmapstringA.py`` (deep-refactor step 29h,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_0047087f.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations

LCMAP_KIND_CACHE = 0       # @ 0x6078b0, image-initial value (0/1/2)
DEFAULT_CODEPAGE = 0       # @ 0x6078cc

# FS:[0] thread-exception-list head (SEH model).
ExceptionList = [0]


def LCMapStringW(locale, flags, src, srclen, dst, dstlen):
    """UNRESOLVED EXTERNAL: KERNEL32!LCMapStringW ([0x47a0f4] IAT)."""
    return 0


def LCMapStringA(locale, flags, src, srclen, dst, dstlen):
    """UNRESOLVED EXTERNAL: KERNEL32!LCMapStringA ([0x47a0f0] IAT)."""
    return 0


def MultiByteToWideChar(cp, flags, src, srclen, dst, dstlen):
    """UNRESOLVED EXTERNAL: KERNEL32!MultiByteToWideChar ([0x47a0bc] IAT)."""
    return 0


def WideCharToMultiByte(cp, flags, src, srclen, dst, dstlen, defchar,
                        useddef):
    """UNRESOLVED EXTERNAL: KERNEL32!WideCharToMultiByte ([0x47a0d4] IAT)."""
    return 0


def crt_lcmapstringA(param_1: int, param_2: int, param_3, param_4: int,
                     param_5, param_6: int, param_7: int,
                     param_8: int) -> int:
    """Mirror of 0x47087f..0x470aa2 (see docstring).

    Returns the mapped length/count, or 0 on any failure (native EAX).
    """
    from pansym.native.crt_chkstk_probe import crt_chkstk_probe    # native 0x471630 (clean)
    from pansym.native.crt_strnlen import FUN_004762f2        # native 0x4762f2 (pending raw)

    # 0x47087f-0x4708a5: SEH prologue (ExceptionList frame)
    local_14 = ExceptionList[0]
    saved_handler = 0x46FA94                    # LAB_0046fa94 filter
    ExceptionList[0] = (saved_handler, local_14)
    local_8 = [0xFFFFFFFF]                      # the try-state dword
    # 0x4708ad-0x4708f0: the one-time mapping-kind probe
    if LCMAP_KIND_CACHE == 0:
        iVar1 = LCMapStringW(0, 0x100, 0x47D3D0, 1, 0, 0)
        if iVar1 == 0:
            iVar1 = LCMapStringA(0, 0x100, 0x47D3CC, 1, 0, 0)
            if iVar1 == 0:
                ExceptionList[0] = local_14
                return 0
            globals()["LCMAP_KIND_CACHE"] = 2
        else:
            globals()["LCMAP_KIND_CACHE"] = 1
    # 0x4708f0-0x470908: param_4 = strnlen(param_3, param_4) when > 0
    if 0 < _i32(param_4):
        param_4 = FUN_004762f2(param_3, param_4)
    if globals()["LCMAP_KIND_CACHE"] == 2:
        # 0x47090f-0x470924: the ANSI forward
        iVar1 = LCMapStringA(param_1, param_2, param_3, param_4,
                             param_5, param_6)
        ExceptionList[0] = local_14
        return iVar1
    if globals()["LCMAP_KIND_CACHE"] == 1:
        if param_7 == 0:
            param_7 = DEFAULT_CODEPAGE
        # 0x470947-0x470973: wide sizing pass
        iVar1 = MultiByteToWideChar(
            param_7, ((-(1 if param_8 != 0 else 0)) & 8) + 1,
            param_3, param_4, 0, 0)
        if iVar1 == 0:
            ExceptionList[0] = local_14
            return 0
        # 0x470973-0x4709a2: alloca(2*iVar1 + 3 rounded to 4)
        local_8[0] = 0
        alloca_size = ((iVar1 + iVar1 + 3) & 0xFC)
        crt_chkstk_probe(alloca_size)
        wide_buf = bytearray(alloca_size)       # the ESP alloca region
        local_8[0] = 0xFFFFFFFF
        # "&uStack00000000 == 0x3c" is a stack-limit artifact: always
        # false (documented)
        iVar2 = MultiByteToWideChar(param_7, 1, param_3, param_4,
                                    wide_buf, iVar1)
        if iVar2 == 0:
            ExceptionList[0] = local_14
            return 0
        iVar2 = LCMapStringW(param_1, param_2, wide_buf, iVar1, 0, 0)
        if iVar2 == 0:
            ExceptionList[0] = local_14
            return 0
        if (param_2 & 0x400) == 0:
            # 0x470a21-0x470a8f: in-place map + convert back
            local_8[0] = 1
            crt_chkstk_probe(alloca_size)
            local_8[0] = 0xFFFFFFFF
            iVar1 = LCMapStringW(param_1, param_2, wide_buf, iVar1,
                                 wide_buf, iVar2)
            if iVar1 == 0:
                ExceptionList[0] = local_14
                return 0
            if param_6 == 0:
                param_6 = 0
                param_5 = 0
            iVar2 = WideCharToMultiByte(param_7, 0x220, wide_buf, iVar2,
                                        param_5, param_6, 0, 0)
            iVar1 = iVar2
        else:
            # 0x470a9c arm: LCMAP_SORTKEY semantics
            if param_6 == 0:
                ExceptionList[0] = local_14
                return iVar2
            if _i32(param_6) < _i32(iVar2):
                ExceptionList[0] = local_14
                return 0
            iVar1 = LCMapStringW(param_1, param_2, wide_buf, iVar1,
                                 param_5, param_6)
        if iVar1 != 0:
            ExceptionList[0] = local_14
            return iVar2
    ExceptionList[0] = local_14
    return 0


def _i32(x: int) -> int:
    x &= 0xFFFFFFFF
    return x - 0x100000000 if x & 0x80000000 else x


# Backward-compat alias for importers using the raw module/name.
FUN_0047087f = crt_lcmapstringA
