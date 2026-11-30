"""crt_get_string_type — readable form of Pansym98.exe code at 0x471f7a
(native FUN_00471f7a; GetStringTypeA/W hybrid with one-time kind probe).

Native address range: 0x471f7a .. 0x4720c3 (exclusive end), 318 addresses,
28 basic blocks (Ghidra 12.2).
Native signature:  BOOL FUN_00471f7a(DWORD param_1, LPCSTR param_2,
                   int param_3, LPWORD param_4, UINT param_5, LCID
                   param_6, int param_7)   [cdecl]
Frame:            SEH prologue (ExceptionList frame, filter LAB_0046fa94,
                  scoping 0x47d450); SUB ESP,0x18; alloca for the wide
                  buffer via crt_chkstk_probe
Globals touched:  ExceptionList (FS:[0] head), 0x006078ec (kind cache
                  0/1/2; image 0), 0x006078bc (locale; image 0),
                  0x006078cc (code page; image 0), literals 0x47d3cc (""),
                  0x47d3d0 (L"")
Calls:            GetStringTypeW via [0x47a100] (KERNEL32 IAT),
                  GetStringTypeA via [0x47a0fc] (KERNEL32 IAT),
                  MultiByteToWideChar via [0x47a0bc] (KERNEL32 IAT),
                  crt_chkstk_probe (0x471630, clean),
                  _memset (0x476940, clean helper)
Callers:          0x474acc, 0x46e78e

Translation notes (from the raw module, kept verbatim):
- __crtGetStringTypeA/W hybrid: probes the kind once (GetStringTypeW
  (1, L"", 1, &word), falling back to GetStringTypeA(0, 1, "", 1,
  &word)), caches 1/2 at 0x6078ec.  Kind 2 forwards to GetStringTypeA
  (defaulting param_6 to 0x6078bc when 0); kind 1 converts to a wide
  alloca buffer (sizing with (-(param_7 != 0) & 8) + 1), zeroes it via
  _memset(dst, 0, n*2), converts, and calls
  GetStringTypeW(param_1, buf, n, param_4).  Returns 0 on any failure.
- The "&uStack00000000 != 0x38" check is a stack-limit artifact,
  always true (documented inline).
- The three KERNEL32 entry points stay module-level injectable stubs
  (IAT model); the harness supplies real results.


Moved from the flat ``port_sync/FUN_00471f7a.py`` to
``pansym/native/crt_get_string_type.py`` (deep-refactor step 29h,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_00471f7a.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations

# @ 0x6078ec, image-initial value; kind cache 0/1/2 (0 = unprobed)
string_type_kind_cache = 0
# @ 0x6078bc, image 0; default locale
default_locale_lcid = 0
# @ 0x6078cc, image 0; default code page
default_code_page = 0

# FS:[0] thread-exception-list head (SEH model).
ExceptionList = [0]


def GetStringTypeW(locale, flags, src, srclen, out):
    """UNRESOLVED EXTERNAL: KERNEL32!GetStringTypeW ([0x47a100] IAT)."""
    return 0


def GetStringTypeA(locale, flags, src, srclen, out):
    """UNRESOLVED EXTERNAL: KERNEL32!GetStringTypeA ([0x47a0fc] IAT)."""
    return 0


def MultiByteToWideChar(cp, flags, src, srclen, dst, dstlen):
    """UNRESOLVED EXTERNAL: KERNEL32!MultiByteToWideChar ([0x47a0bc])."""
    return 0


def crt_get_string_type(param_1, param_2, param_3, param_4, param_5,
                        param_6, param_7) -> int:
    """Mirror of 0x471f7a..0x4720c2 (see module docstring).

    param_1: DWORD info-type (native [EBP+8]).
    param_2: LPCSTR source string.
    param_3: int source length.
    param_4: LPWORD output array.
    param_5: UINT code page (0 -> 0x6078cc on the wide path).
    param_6: LCID locale (0 -> 0x6078bc on the ANSI path).
    param_7: int MB_ERR_INVALID_CHARS selector for the sizing call.
    Returns BOOL (native EAX).
    """
    from pansym.native.crt_chkstk_probe import crt_chkstk_probe  # native 0x471630 (clean)
    from pansym.native.crt_memset import _memset                # native 0x476940 (clean helper)

    # 0x471f7a-0x471fa0: SEH prologue
    local_14 = ExceptionList[0]
    ExceptionList[0] = (0x46FA94, local_14)
    local_8 = [0xFFFFFFFF]
    local_20 = [0]                            # the wide count cell
    # 0x471fa9-0x471ff3: the one-time kind probe
    if string_type_kind_cache == 0:
        word_cell = [0]
        BVar2 = GetStringTypeW(1, 0x47D3D0, 1, word_cell)
        if BVar2 == 0:
            BVar2 = GetStringTypeA(0, 1, 0x47D3CC, 1, word_cell)
            if BVar2 == 0:
                ExceptionList[0] = local_14
                return 0
            iVar3 = 2
        else:
            iVar3 = 1
        globals()["string_type_kind_cache"] = iVar3
    if globals()["string_type_kind_cache"] == 2:
        if param_6 == 0:
            param_6 = default_locale_lcid
        BVar2 = GetStringTypeA(param_6, param_1, param_2, param_3,
                               param_4)
        ExceptionList[0] = local_14
        return BVar2
    if globals()["string_type_kind_cache"] == 1:
        if param_5 == 0:
            param_5 = default_code_page
        iVar3 = MultiByteToWideChar(
            param_5, ((-(1 if param_7 != 0 else 0)) & 8) + 1,
            param_2, param_3, 0, 0)
        if iVar3 != 0:
            local_8[0] = 0
            alloca_size = ((iVar3 + iVar3 + 3) & 0xFC)
            crt_chkstk_probe(alloca_size)
            wide_buf = bytearray(alloca_size)
            _memset(wide_buf, 0, (iVar3 * 2) & 0xFFFFFFFF)
            local_8[0] = 0xFFFFFFFF
            # "&uStack00000000 != 0x38" is a stack-limit artifact:
            # always true (documented)
            iVar3 = MultiByteToWideChar(param_5, 1, param_2, param_3,
                                        wide_buf, iVar3)
            if iVar3 != 0:
                BVar2 = GetStringTypeW(param_1, wide_buf, iVar3, param_4)
                ExceptionList[0] = local_14
                return BVar2
    ExceptionList[0] = local_14
    return 0


# Backward-compat alias for importers using the raw module/name
FUN_00471f7a = crt_get_string_type
