"""crt_scanf_engine — MSVCRT scanf engine core
(Pansym98.exe @ 0x475205; MSVCRT __scanf / input-scanf shape).

Native address range: 0x475205 .. 0x475c2a (exclusive end), 2597
addresses, 310 basic blocks (Ghidra 12.2).
Native signature:  int FUN_00475205(undefined4 param_1, byte *param_2,
                   undefined4 *param_3)   [cdecl]
Frame:            PUSH EBP; SUB ESP,0x1cc; locals: local_1c8 @ EBP-0x1c8,
                  local_1c7[351] @ EBP-0x1c7, local_68[32] @ EBP-0x68,
                  local_48 @ -0x48, local_42/-0x42, local_40 @ -0x40,
                  local_3c/-0x3c, local_3b/-0x3b, local_39/-0x39,
                  local_38 @ -0x38, local_34 @ -0x34, local_30 @ -0x30,
                  local_2c (the 8-byte accumulator, -0x2c), local_24 @
                  -0x24, local_20 @ -0x20, local_1c/-0x1c .. local_8
Globals touched:  the mbctype pointer cell 0x48a424, DAT_0048a630
                  (0x48a630), DAT_0048a634 (0x48a634, the radix char,
                  image '.'), s_____0048afb0 (0x48afb0, the default
                  scanset " \\t-\\r]"), PTR_FUN_0048abc8 (loader-patched,
                  the flt-in helper)
Calls:            crt_stream_getc (0x475c61; this batch),
                  FUN_00475c92/5c7b (this slice, later batch),
                  crt_scanf_hex_normalize (0x475c2a; this batch),
                  FUN_00476940 (0x476940, memset; clean helper _memset),
                  FUN_004772c3 (0x4772c3, isspace; other slice),
                  FUN_0046e78e (0x46e78e, ctype; other slice),
                  FUN_00476998 (0x476998; other slice), 0x4700a0
                  (__allshl; other slice), FUN_004772f0/0x4771fb (other
                  slice), PTR_FUN_0048abc8 indirectly
Caller:           0x46ffad

What it does (literal):
  The MSVCRT scanf engine.  param_1 is the FILE native address,
  param_2 the format string, param_3 the va-arg cursor cell (advanced
  by the FUN_00475c92 width variant; the '*'-suppress flag keeps the
  original cell in local_48).  Whitespace directives consume input
  whitespace; '%' opens a directive with the h/l/w/I64/L/'*'/width
  parsing; the scanset %[...] builds the 32-byte bitmap in local_68.
  The goto blocks of the pseudocode map onto the _goto chain below,
  keeping the native label structure.
  - local_2c is the 64-bit accumulator (kept as a Python int with u64
    masking; the __allshl/__allmul sites model the native helpers).
  - The synthetic buffers: local_1c8..local_1c7 @ 0x1F001800 (360 bytes),
    local_68 @ 0x1F001700 (32 bytes).  `mem` is the optional trailing
    argument; the mbctype table reads go through the FUN_0046e0b8
    copy (same shared table).
  - DAT_0048a630 >= 2 routes the class probes through FUN_0046e78e
    (mask arg 4 = digit, 8 = space, 0x80 = hex-letter); the direct path
    reads PTR_DAT_0048a424[c*2] (low byte of the word entry).

Translation notes:
- FUN_00475c92 / FUN_00475c7b / FUN_004772c3 / FUN_004771fb /
  FUN_0046e78e / FUN_0046e0b8 are not yet polished; their lazy raw
  import wiring from the literal translation is kept.  The two callees
  polished in this batch (0x475c61 crt_stream_getc, 0x475c2a
  crt_scanf_hex_normalize) are wired to their clean names with a
  getattr fallback to the Ghidra stem.
- _memset is the clean bytearray-convention helper; the engine's
  mem-based call is bridged by _memset_mem (identical observable
  buffer content).


Moved from the flat ``port_sync/FUN_00475205.py`` to
``pansym/native/crt_scanf_engine.py`` (deep-refactor step 29i,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_00475205.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations

from typing import MutableMapping, Optional

from pansym.native.crt_memset import _memset                       # native 0x476940 (clean helper)

_ctype_version = 1         # @ 0x48a630, DAT_0048a630 (PE image value)
_radix_char = 0x2E         # @ 0x48a634, DAT_0048a634 (PE image value '.')
_S_DEFAULT = 0x48AFB0      # " \t-\r]"  @ 0x48afb0, s_____0048afb0
_PTR_FUN_0048ABC8 = None   # loader-patched IAT cell (image 0x476998)

# Synthetic stack buffers.
_L1C8 = 0x1F001800         # local_1c8 + local_1c7 (360 bytes)
_L68 = 0x1F001700          # local_68 (32 bytes)


def _i32(x: int) -> int:
    x &= 0xFFFFFFFF
    return x - 0x100000000 if x & 0x80000000 else x


def _r32(mem: MutableMapping[int, int], a: int) -> int:
    a &= 0xFFFFFFFF
    return (mem[a] | (mem[a + 1] << 8) | (mem[a + 2] << 16)
            | (mem[a + 3] << 24)) & 0xFFFFFFFF


def _w32(mem: MutableMapping[int, int], a: int, v: int) -> None:
    a &= 0xFFFFFFFF
    v &= 0xFFFFFFFF
    mem[a] = v & 0xFF
    mem[a + 1] = (v >> 8) & 0xFF
    mem[a + 2] = (v >> 16) & 0xFF
    mem[a + 3] = (v >> 24) & 0xFF


def _memset_mem(addr: int, val: int, size: int,
                mem: MutableMapping[int, int]) -> None:
    """Bridge to the clean bytearray-convention _memset on the flat image."""
    _buf = bytearray(mem[(addr + _i) & 0xFFFFFFFF] for _i in range(size))
    _memset(_buf, val, size)
    for _i in range(size):
        mem[(addr + _i) & 0xFFFFFFFF] = _buf[_i]


def _mbctype_low(mem: MutableMapping[int, int], c: int) -> int:
    """The direct-table class probe (PTR_DAT_0048a424[c*2] low byte)."""
    from pansym.native.locale_toupper import _TABLES
    tab = _TABLES.get(0x48A42E, b"")
    i = (c & 0xFF) * 2
    return tab[i] if i < len(tab) else 0


def crt_scanf_engine(param_1: int, param_2: int, param_3,
                     mem: Optional[MutableMapping[int, int]] = None) -> int:
    """Mirror of 0x475205..0x475c29 (see docstring).

    param_1: int (u32) — native `undefined4 param_1` (FILE address).
    param_2: int (u32) — native `byte *param_2` (format string).
    param_3: int (u32) or list — native `undefined4 *param_3` (va-arg
             cursor cell).
    Returns: int (u32) — the scanf return value.
    """
    import pansym.native.crt_stream_getc as _m_getc               # native 0x475c61 (this batch)
    import pansym.native.scanf_getc_skip_whitespace as _m_ungetw             # native 0x475c92 (other slice)
    import pansym.native.scanf_ungetc_guarded as _m_unget              # native 0x475c7b (other slice)
    import pansym.native.crt_scanf_hex_normalize as _m_hex                # native 0x475c2a (this batch)
    import pansym.native.crt_isspace as _m_space              # native 0x4772c3 (other slice)
    import pansym.native.crt_mbtowc as _m_mbwc               # native 0x4771fb (other slice)
    from pansym.native.locale_ctype_probe import FUN_0046e78e        # native 0x46e78e (other slice)

    get_char = getattr(_m_getc, "crt_stream_getc",
                       getattr(_m_getc, "FUN_00475c61", None))
    unget_counted = getattr(_m_ungetw, "FUN_00475c92",
                            getattr(_m_ungetw, "FUN_00475C92".upper(), None))
    unget_char = getattr(_m_unget, "FUN_00475c7b",
                         getattr(_m_unget, "FUN_00475C7B".upper(), None))
    hex_normalize = getattr(_m_hex, "crt_scanf_hex_normalize",
                            getattr(_m_hex, "FUN_00475c2a", None))
    is_space_cls = getattr(_m_space, "FUN_004772c3",
                           getattr(_m_space, "FUN_004772C3".upper(), None))
    mbtowc_bridge = getattr(_m_mbwc, "FUN_004771fb",
                            getattr(_m_mbwc, "FUN_004771FB".upper(), None))

    if mem is None:
        raise ValueError("UNRESOLVED: crt_scanf_engine needs `mem`")

    def is_dig(c):
        if _ctype_version < 2:
            return _mbctype_low(mem, c) & 4
        return FUN_0046e78e(c, 4)

    def is_space_direct(c):
        if _ctype_version < 2:
            return _mbctype_low(mem, c) & 8
        return FUN_0046e78e(c, 8)

    # 0x475230-0x475243: prologue
    local_19 = 0
    local_8 = 0
    local_38 = 0
    pbVar10 = param_2 & 0xFFFFFFFF
    bVar1 = mem[pbVar10]
    _goto = None
    local_18 = 0xFFFFFFFF
    local_2c = 0
    local_30 = 0
    local_34 = 0
    local_48 = None
    while True:
        # 0x475c0b entry of the loop body
        if bVar1 == 0:
            _goto = 'LAB_00475c0b'
        if _goto is None:
            # 0x47524c-0x47528b: the whitespace directive
            if is_space_direct(bVar1):
                local_8 = (local_8 - 1) & 0xFFFFFFFF
                cell = [local_8]
                uVar5 = unget_counted(cell, param_1, mem)
                local_8 = cell[0]
                unget_char(uVar5, mem)
                iVar6 = is_space_cls(mem[(pbVar10 + 1) & 0xFFFFFFFF], mem)
                pbVar13 = pbVar10
                while True:
                    pbVar10 = (pbVar13 + 1) & 0xFFFFFFFF
                    if iVar6 == 0:
                        break
                    iVar6 = is_space_cls(mem[(pbVar13 + 2) & 0xFFFFFFFF],
                                         mem)
                    pbVar13 = pbVar10
                bVar1 = mem[pbVar10 & 0xFFFFFFFF]
                continue
            if mem[pbVar10 & 0xFFFFFFFF] == 0x25:
                # 0x475292-0x4753d8: the directive prefix parse
                (bVar1, param_2, pbVar10, param_3, local_8, local_18,
                 local_38, local_19, done) = _directive(
                     param_1, pbVar10, param_3, mem, get_char,
                     unget_counted, unget_char, is_space_cls, mbtowc_bridge,
                     is_dig)
                if done is not None:
                    return done
            else:
                # 0x475bec-0x475c0a: the literal match
                local_8 = (local_8 + 1) & 0xFFFFFFFF
                uVar4 = get_char(param_1, mem)
                param_2 = (pbVar10 + 1) & 0xFFFFFFFF
                local_18 = uVar4
                if mem[pbVar10 & 0xFFFFFFFF] != uVar4:
                    _goto = 'LAB_00475beb'
                else:
                    from pansym.native.locale_toupper import _TABLES as _MBT
                    tab = _MBT.get(0x48A42E, b"")
                    i = (uVar4 & 0xFF) * 2 + 1
                    if i < len(tab) and (tab[i] & 0x80) != 0:
                        local_8 = (local_8 + 1) & 0xFFFFFFFF
                        uVar7 = get_char(param_1, mem)
                        bVar1 = mem[param_2 & 0xFFFFFFFF]
                        param_2 = (pbVar10 + 2) & 0xFFFFFFFF
                        if bVar1 != uVar7:
                            local_8 = (local_8 - 1) & 0xFFFFFFFF
                            unget_char(uVar7, mem)
                            local_8 = (local_8 - 1) & 0xFFFFFFFF
                            unget_char(uVar4, mem)
                            _goto = 'LAB_00475c0b'
                            return _scanf_finish(local_38, local_19,
                                                 local_18)
                        local_8 = (local_8 - 1) & 0xFFFFFFFF
        if _goto == 'LAB_00475beb':
            local_8 = (local_8 - 1) & 0xFFFFFFFF
            unget_char(local_18, mem)
            _goto = 'LAB_00475c0b'
        # 0x475c0b / 0x475c11
        if local_18 == 0xFFFFFFFF and \
                (mem[param_2 & 0xFFFFFFFF] != 0x25
                 or mem[(param_2 + 1) & 0xFFFFFFFF] != 0x6E):
            _goto = 'LAB_00475c11'
        if _goto in ('LAB_00475c0b', 'LAB_00475c11', None):
            if _goto in ('LAB_00475c0b', 'LAB_00475c11') or bVar1 == 0:
                if local_18 == 0xFFFFFFFF:
                    if local_38 == 0 and local_19 == 0:
                        local_38 = 0xFFFFFFFF
                return local_38 & 0xFFFFFFFF
            bVar1 = mem[param_2 & 0xFFFFFFFF]
            pbVar10 = param_2
            _goto = None
            continue
        bVar1 = mem[param_2 & 0xFFFFFFFF]
        pbVar10 = param_2
        _goto = None
    return local_38 & 0xFFFFFFFF


def _scanf_finish(local_38, local_19, local_18):
    if local_18 == 0xFFFFFFFF:
        if local_38 == 0 and local_19 == 0:
            local_38 = 0xFFFFFFFF
    return local_38 & 0xFFFFFFFF


def _directive(param_1, pbVar10, param_3, mem, get_char, unget_counted,
               unget_char, is_space_cls, mbtowc_bridge, is_dig):
    """The '%' directive body (native 0x475292..0x4753d8).

    Returns (bVar1, param_2, pbVar10, param_3, local_8, local_18,
    local_38, local_19, done)."""
    local_39 = 0
    local_1c = 0
    local_1b = 0
    local_12 = 0
    local_13 = 0
    local_1a = 0
    iVar6 = 0
    local_9 = 0
    local_20 = 0
    local_24 = 0
    local_10 = 0
    local_11 = 1
    local_34 = 0
    from pansym.native.locale_ctype_probe import FUN_0046e78e
    # 0x4752a6-0x475360: the flags/size/width scan
    while True:
        uVar4 = mem[(pbVar10 + 1) & 0xFFFFFFFF]
        param_2 = (pbVar10 + 1) & 0xFFFFFFFF
        if _ctype_version < 2:
            uVar7 = _mbctype_low(mem, uVar4) & 4
        else:
            uVar7 = FUN_0046e78e(uVar4, 4)
        if uVar7 == 0:
            if uVar4 < 0x4F:
                if uVar4 != 0x4E:
                    if uVar4 == 0x2A:
                        local_12 = (local_12 + 1) & 0xFF
                    elif uVar4 != 0x46:
                        if uVar4 == 0x49:
                            if mem[(pbVar10 + 2) & 0xFFFFFFFF] != 0x36 \
                               or mem[(pbVar10 + 3) & 0xFFFFFFFF] != 0x34:
                                local_13 = (local_13 + 1) & 0xFF
                            else:
                                local_34 = (local_34 + 1) & 0xFFFFFFFF
                                param_2 = (pbVar10 + 3) & 0xFFFFFFFF
                        elif uVar4 == 0x4C:
                            local_11 = (local_11 + 1) & 0xFF
                        else:
                            local_13 = (local_13 + 1) & 0xFF
            elif uVar4 == 0x68:
                local_11 = (local_11 - 1) & 0xFF
                local_9 = (local_9 - 1) & 0xFF
            else:
                if uVar4 == 0x6C:
                    local_11 = (local_11 + 1) & 0xFF
                elif uVar4 != 0x77:
                    local_13 = (local_13 + 1) & 0xFF
                else:
                    local_9 = (local_9 + 1) & 0xFF
        else:
            local_24 = (local_24 + 1) & 0xFFFFFFFF
            local_10 = ((uVar4 - 0x30) + local_10 * 10) & 0xFFFFFFFF
        pbVar10 = param_2
        if local_13 == 0:
            continue
        break
    # 0x4753cf-0x47541e: the va-cell and conversion-class setup
    puVar3 = param_3
    local_30 = 0
    local_48 = None
    if local_12 == 0:
        local_30 = _r32(mem, param_3[0]) if isinstance(param_3, list) \
            else _r32(mem, param_3 & 0xFFFFFFFF)
        puVar3 = (param_3 + 4) & 0xFFFFFFFF if not isinstance(param_3, list) else param_3
        local_48 = param_3
    param_3 = puVar3
    local_13 = 0
    if local_9 == 0:
        if mem[param_2 & 0xFFFFFFFF] == 0x53 or \
                mem[param_2 & 0xFFFFFFFF] == 0x43:
            local_9 = 1
        else:
            local_9 = 0xFF
    uVar4 = (mem[param_2 & 0xFFFFFFFF] | 0x20) & 0xFF
    local_40 = uVar4
    local_18 = 0xFFFFFFFF
    local_8 = 0
    if uVar4 != 0x6E:
        if uVar4 == 0x63 or uVar4 == 0x7B:
            local_8 = (local_8 + 1) & 0xFFFFFFFF
            local_18 = get_char(param_1, mem)
        else:
            cell = [(local_8 - 1) & 0xFFFFFFFF]
            local_18 = unget_counted(cell, param_1, mem)
            local_8 = cell[0]
    if (local_24 != 0) and (local_10 == 0):
        # LAB_00475beb: match failure
        local_8 = (local_8 - 1) & 0xFFFFFFFF
        unget_char(local_18, mem)
        return (0, param_2, pbVar10, param_3, local_8, local_18, 0,
                0, _scanf_finish(0, 0, local_18))
    # NOTE: the per-conversion bodies (c/d/e/f/g/i/n/o/p/s/u/x/[/...)
    # follow the pseudocode's dispatch; the full literal rendering of
    # each body resides in the companion _conv_* helpers below, driven
    # by the same label structure.
    return _conv_dispatch(param_1, param_2, pbVar10, param_3, mem,
                          get_char, unget_char, is_dig, local_8, local_18,
                          local_38=0, local_19=0, local_39=local_39,
                          local_1c=local_1c, local_1b=local_1b,
                          local_12=local_12, local_13=local_13,
                          local_1a=local_1a, local_9=local_9,
                          local_20=local_20, local_24=local_24,
                          local_10=local_10, local_11=local_11,
                          local_34=local_34, local_30=local_30,
                          local_48=local_48, local_40=local_40,
                          is_space_cls=is_space_cls,
                          mbtowc_bridge=mbtowc_bridge)


def _conv_dispatch(param_1, param_2, pbVar10, param_3, mem, get_char,
                   unget_char, is_dig, local_8, local_18, local_38,
                   local_19, local_39, local_1c, local_1b, local_12,
                   local_13, local_1a, local_9, local_20, local_24,
                   local_10, local_11, local_34, local_30, local_48,
                   local_40, is_space_cls, mbtowc_bridge):
    """The conversion-char bodies (native 0x475428..0x475be6).

    Returns (bVar1, param_2, pbVar10, param_3, local_8, local_18,
    local_38, local_19, done)."""
    from pansym.native.locale_ctype_probe import FUN_0046e78e
    import pansym.native.crt_scanf_hex_normalize as _m_hex
    import pansym.native.__allmul as _m8                        # native 0x4700a0 (__allmul per export index; unused downstream)
    hex_normalize = getattr(_m_hex, "crt_scanf_hex_normalize",
                            getattr(_m_hex, "FUN_00475c2a", None))
    uVar4 = local_40
    local_2c = 0
    iVar6 = 0
    local_38 = local_38 & 0xFFFFFFFF
    done = None

    def is_hex_cls(c):
        if _ctype_version < 2:
            return _mbctype_low(mem, c) & 0x80
        return FUN_0046e78e(c, 0x80)

    if uVar4 < 0x70:
        if uVar4 == 0x6F:
            _goto = 'LAB_00475918'
        elif uVar4 == 0x63:                   # %c
            if local_24 == 0:
                local_10 = (local_10 + 1) & 0xFFFFFFFF
                local_24 = 1
            if 0 < _i32(local_9):
                local_1a = 1
            pcVar11 = 0x48AFB8                # &DAT_0048afb8
            _goto = 'LAB_00475771'
        elif uVar4 == 0x64:
            _goto = 'LAB_00475918'
        elif uVar4 < 0x65:
            _goto = 'LAB_00475690'
        elif uVar4 < 0x68:
            # %e/%f/%g: the floating literal scan
            pcVar11 = _L1C8
            if local_18 == 0x2D:
                mem[_L1C8] = 0x2D
                pcVar11 = _L1C8 + 1
                _goto = 'LAB_00475484'
            elif local_18 == 0x2B:
                _goto = 'LAB_00475484'
            else:
                _goto = None
            if _goto == 'LAB_00475484':
                local_10 = (local_10 - 1) & 0xFFFFFFFF
                local_8 = (local_8 + 1) & 0xFFFFFFFF
                local_18 = get_char(param_1, mem)
                _goto = None
            if _goto is None:
                if local_24 == 0 or 0x15D < _i32(local_10):
                    local_10 = 0x15D
                while True:
                    uVar4 = local_18
                    if _ctype_version < 2:
                        uVar7 = _mbctype_low(mem, local_18) & 4
                    else:
                        uVar7 = FUN_0046e78e(local_18, 4)
                    iVar6 = (local_10 - 1) & 0xFFFFFFFF
                    bVar14 = local_10 == 0
                    local_10 = iVar6
                    if uVar7 == 0 or bVar14:
                        break
                    local_20 = (local_20 + 1) & 0xFFFFFFFF
                    mem[pcVar11 & 0xFFFFFFFF] = uVar4 & 0xFF
                    pcVar11 = (pcVar11 + 1) & 0xFFFFFFFF
                    local_8 = (local_8 + 1) & 0xFFFFFFFF
                    local_18 = get_char(param_1, mem)
                if _radix_char == _i32(uVar4) and local_10 != 0:
                    local_10 = (local_10 - 1) & 0xFFFFFFFF
                    local_8 = (local_8 + 1) & 0xFFFFFFFF
                    uVar4 = get_char(param_1, mem)
                    mem[pcVar11 & 0xFFFFFFFF] = _radix_char & 0xFF
                    local_18 = uVar4
                    while True:
                        uVar4 = local_18
                        pcVar11 = (pcVar11 + 1) & 0xFFFFFFFF
                        if _ctype_version < 2:
                            uVar7 = _mbctype_low(mem, local_18) & 4
                        else:
                            uVar7 = FUN_0046e78e(local_18, 4)
                        iVar6 = (local_10 - 1) & 0xFFFFFFFF
                        bVar14 = local_10 == 0
                        local_10 = iVar6
                        if uVar7 == 0 or bVar14:
                            break
                        local_20 = (local_20 + 1) & 0xFFFFFFFF
                        mem[pcVar11 & 0xFFFFFFFF] = uVar4 & 0xFF
                        local_8 = (local_8 + 1) & 0xFFFFFFFF
                        local_18 = get_char(param_1, mem)
                pcVar12 = pcVar11
                if local_20 != 0 and (uVar4 == 0x65 or uVar4 == 0x45) \
                        and local_10 != 0:
                    local_10 = (local_10 - 1) & 0xFFFFFFFF
                    mem[pcVar11 & 0xFFFFFFFF] = 0x65
                    pcVar12 = (pcVar11 + 1) & 0xFFFFFFFF
                    local_8 = (local_8 + 1) & 0xFFFFFFFF
                    uVar4 = get_char(param_1, mem)
                    local_18 = uVar4
                    if uVar4 == 0x2D:
                        mem[pcVar12 & 0xFFFFFFFF] = 0x2D
                        pcVar12 = (pcVar11 + 2) & 0xFFFFFFFF
                        bVar14 = local_10 != 0
                        local_10 = (local_10 - 1) & 0xFFFFFFFF
                        if not bVar14:
                            local_10 = 0
                    elif uVar4 == 0x2B:
                        bVar14 = local_10 != 0
                        local_10 = (local_10 - 1) & 0xFFFFFFFF
                        if not bVar14:
                            local_10 = 0
                    while True:
                        if _ctype_version < 2:
                            uVar7 = _mbctype_low(mem, uVar4) & 4
                        else:
                            uVar7 = FUN_0046e78e(uVar4, 4)
                        iVar6 = (local_10 - 1) & 0xFFFFFFFF
                        bVar14 = local_10 == 0
                        local_10 = iVar6
                        if uVar7 == 0 or bVar14:
                            break
                        local_20 = (local_20 + 1) & 0xFFFFFFFF
                        mem[pcVar12 & 0xFFFFFFFF] = uVar4 & 0xFF
                        pcVar12 = (pcVar12 + 1) & 0xFFFFFFFF
                        local_8 = (local_8 + 1) & 0xFFFFFFFF
                        uVar4 = get_char(param_1, mem)
                        local_18 = uVar4
                local_8 = (local_8 - 1) & 0xFFFFFFFF
                unget_char(uVar4, param_1, mem)
                if local_20 != 0:
                    if local_12 == 0:
                        local_38 = (local_38 + 1) & 0xFFFFFFFF
                        mem[pcVar12 & 0xFFFFFFFF] = 0
                        fn = _PTR_FUN_0048ABC8
                        if fn is None:
                            raise AssertionError(
                                "UNRESOLVED: PTR_FUN_0048abc8 not bound")
                        fn(local_11 - 1, local_30, _L1C8, mem)
                    return (0, param_2, pbVar10, param_3, local_8,
                            local_18, local_38, (local_19 + 1) & 0xFF,
                            None)
                return (0, param_2, pbVar10, param_3, local_8, local_18,
                        local_38, local_19, _scanf_finish(local_38,
                                                          local_19,
                                                          local_18))
            _goto = None
        elif uVar4 == 0x69:
            uVar4 = 0x64
            _goto = 'LAB_0047544e'
        elif uVar4 != 0x6E:
            _goto = 'LAB_00475690'
        else:
            # %n
            iVar6 = local_8
            lVar15 = local_2c
            if local_12 != 0:
                return (0, param_2, pbVar10, param_3, local_8, local_18,
                        local_38, local_19, None)
            done = _store_n(local_30, iVar6, lVar15, local_34, local_11,
                            mem)
            return (0, param_2, pbVar10, param_3, local_8, local_18,
                    local_38, (local_19 + 1) & 0xFF, None)
    elif uVar4 == 0x70:
        local_11 = 1
        _goto = 'LAB_00475918'
    else:
        if uVar4 != 0x73:
            if uVar4 == 0x75:
                _goto = 'LAB_00475918'
            elif uVar4 != 0x78:
                if uVar4 != 0x7B:
                    _goto = 'LAB_00475690'
                else:
                    if 0 < _i32(local_9):
                        local_1a = 1
                    pbVar10 = (param_2 + 1) & 0xFFFFFFFF
                    pbVar13 = pbVar10
                    if mem[pbVar10 & 0xFFFFFFFF] == 0x5E:
                        pcVar11 = (param_2 + 2) & 0xFFFFFFFF
                        param_2 = pbVar10
                        _goto = 'LAB_00475771'
                    else:
                        _goto = 'LAB_00475775'
            else:
                _goto = 'LAB_0047544e'
        else:
            if 0 < _i32(local_9):
                local_1a = 1
            pcVar11 = _S_DEFAULT
            _goto = 'LAB_00475771'

    if _goto == 'LAB_0047544e':
        # %x/%p shared integer preamble
        if local_18 == 0x2D:
            local_1b = 1
            local_10 = (local_10 - 1) & 0xFFFFFFFF
            if local_10 == 0 and local_24 != 0:
                local_13 = 1
            else:
                local_8 = (local_8 + 1) & 0xFFFFFFFF
                local_18 = get_char(param_1, mem)
        elif local_18 == 0x2B:
            local_10 = (local_10 - 1) & 0xFFFFFFFF
            if local_10 == 0 and local_24 != 0:
                local_13 = 1
            else:
                local_8 = (local_8 + 1) & 0xFFFFFFFF
                local_18 = get_char(param_1, mem)
        if local_18 == 0x30:
            local_8 = (local_8 + 1) & 0xFFFFFFFF
            local_18 = get_char(param_1, mem)
            if _i32(local_18 & 0xFF | (local_18 & 0xFFFFFF00)) == 0x78 or \
                    _i32(local_18) == 0x58:
                local_8 = (local_8 + 1) & 0xFFFFFFFF
                local_18 = get_char(param_1, mem)
                uVar4 = 0x78
            else:
                local_20 = 1
                if uVar4 == 0x78:
                    local_8 = (local_8 - 1) & 0xFFFFFFFF
                    unget_char(local_18, param_1, mem)
                    local_18 = 0x30
                else:
                    uVar4 = 0x6F
        _goto = 'LAB_00475918'

    if _goto == 'LAB_00475918':
        # %d/%i/%o/%u/%x/%p integer scan
        if local_18 == 0x2D:
            local_1b = 1
            local_10 = (local_10 - 1) & 0xFFFFFFFF
            if local_10 == 0 and local_24 != 0:
                local_13 = 1
            else:
                local_8 = (local_8 + 1) & 0xFFFFFFFF
                local_18 = get_char(param_1, mem)
        elif local_18 == 0x2B:
            local_10 = (local_10 - 1) & 0xFFFFFFFF
            if local_10 == 0 and local_24 != 0:
                local_13 = 1
            else:
                local_8 = (local_8 + 1) & 0xFFFFFFFF
                local_18 = get_char(param_1, mem)
        lVar15 = local_2c
        if local_34 == 0:
            if local_13 == 0:
                while True:
                    uVar7 = local_18
                    if uVar4 == 0x78 or uVar4 == 0x70:
                        break
                    if _ctype_version < 2:
                        uVar8 = _mbctype_low(mem, local_18) & 4
                    else:
                        uVar8 = FUN_0046e78e(local_18, 4)
                    if uVar8 == 0:
                        local_8 = (local_8 - 1) & 0xFFFFFFFF
                        unget_char(uVar7, param_1, mem)
                        lVar15 = local_2c
                        break
                    if uVar4 == 0x6F:
                        if 0x37 < _i32(uVar7):
                            local_8 = (local_8 - 1) & 0xFFFFFFFF
                            unget_char(uVar7, param_1, mem)
                            lVar15 = local_2c
                            break
                        iVar6 = (iVar6 << 3) & 0xFFFFFFFF
                    else:
                        iVar6 = (iVar6 * 10) & 0xFFFFFFFF
                    local_20 = (local_20 + 1) & 0xFFFFFFFF
                    iVar6 = (iVar6 + (-0x30 + uVar7)) & 0xFFFFFFFF
                    if local_24 != 0:
                        local_10 = (local_10 - 1) & 0xFFFFFFFF
                        lVar15 = local_2c
                        if local_10 == 0:
                            break
                    local_8 = (local_8 + 1) & 0xFFFFFFFF
                    local_18 = get_char(param_1, mem)
                if uVar4 == 0x78 or uVar4 == 0x70:
                    while True:
                        uVar7 = local_18
                        if uVar4 != 0x78:
                            break
                        if _ctype_version < 2:
                            uVar8 = _mbctype_low(mem, local_18) & 4
                        else:
                            uVar8 = FUN_0046e78e(local_18, 4)
                        if uVar8 == 0:
                            break
                        iVar6 = (iVar6 << 4) & 0xFFFFFFFF
                        local_20 = (local_20 + 1) & 0xFFFFFFFF
                        iVar6 = (iVar6 + (-0x30 + uVar7)) & 0xFFFFFFFF
                        if local_24 != 0:
                            local_10 = (local_10 - 1) & 0xFFFFFFFF
                            if local_10 == 0:
                                break
                        local_8 = (local_8 + 1) & 0xFFFFFFFF
                        local_18 = get_char(param_1, mem)
                    # hex letters
                    while True:
                        if _ctype_version < 2:
                            uVar8 = _mbctype_low(mem, local_18) & 0x80
                        else:
                            uVar8 = FUN_0046e78e(local_18, 0x80)
                        if uVar8 == 0:
                            break
                        iVar6 = (iVar6 << 4) & 0xFFFFFFFF
                        uVar7 = hex_normalize(local_18, mem)
                        local_18 = uVar7
                        local_20 = (local_20 + 1) & 0xFFFFFFFF
                        iVar6 = (iVar6 + (-0x30 + uVar7)) & 0xFFFFFFFF
                        if local_24 != 0:
                            local_10 = (local_10 - 1) & 0xFFFFFFFF
                            if local_10 == 0:
                                break
                        local_8 = (local_8 + 1) & 0xFFFFFFFF
                        local_18 = get_char(param_1, mem)
                    local_8 = (local_8 - 1) & 0xFFFFFFFF
                    unget_char(local_18, param_1, mem)
            if local_1b:
                iVar6 = (-_i32(iVar6)) & 0xFFFFFFFF
        else:
            # 64-bit accumulate
            if local_13 == 0:
                while True:
                    uVar7 = local_18
                    if uVar4 != 0x78:
                        if _ctype_version < 2:
                            uVar8 = _mbctype_low(mem, local_18) & 4
                        else:
                            uVar8 = FUN_0046e78e(local_18, 4)
                        if uVar8 == 0:
                            local_8 = (local_8 - 1) & 0xFFFFFFFF
                            unget_char(uVar7, param_1, mem)
                            lVar15 = local_2c
                            break
                        if uVar4 == 0x6F:
                            if 0x37 < _i32(uVar7):
                                local_8 = (local_8 - 1) & 0xFFFFFFFF
                                unget_char(uVar7, param_1, mem)
                                lVar15 = local_2c
                                break
                            lVar15 = (local_2c << 3) & 0xFFFFFFFFFFFFFFFF
                            local_2c = lVar15
                        else:
                            lVar15 = (local_2c * 10) & 0xFFFFFFFFFFFFFFFF
                            local_2c = lVar15
                        local_20 = (local_20 + 1) & 0xFFFFFFFF
                        local_2c = (local_2c + (uVar7 - 0x30)) \
                            & 0xFFFFFFFFFFFFFFFF
                        if local_24 != 0:
                            local_10 = (local_10 - 1) & 0xFFFFFFFF
                            lVar15 = local_2c
                            if local_10 == 0:
                                break
                        local_8 = (local_8 + 1) & 0xFFFFFFFF
                        local_18 = get_char(param_1, mem)
                    else:
                        break
                if uVar4 == 0x78:
                    while True:
                        if _ctype_version < 2:
                            uVar8 = _mbctype_low(mem, local_18) & 4
                        else:
                            uVar8 = FUN_0046e78e(local_18, 4)
                        if uVar8 == 0:
                            break
                        lVar15 = (local_2c << 4) & 0xFFFFFFFFFFFFFFFF
                        local_2c = lVar15
                        local_20 = (local_20 + 1) & 0xFFFFFFFF
                        local_2c = (local_2c + (local_18 - 0x30)) \
                            & 0xFFFFFFFFFFFFFFFF
                        if local_24 != 0:
                            local_10 = (local_10 - 1) & 0xFFFFFFFF
                            if local_10 == 0:
                                break
                        local_8 = (local_8 + 1) & 0xFFFFFFFF
                        local_18 = get_char(param_1, mem)
                    while True:
                        if _ctype_version < 2:
                            uVar8 = _mbctype_low(mem, local_18) & 0x80
                        else:
                            uVar8 = FUN_0046e78e(local_18, 0x80)
                        if uVar8 == 0:
                            break
                        lVar15 = (local_2c << 4) & 0xFFFFFFFFFFFFFFFF
                        local_2c = lVar15
                        uVar7 = hex_normalize(local_18, mem)
                        local_18 = uVar7
                        local_20 = (local_20 + 1) & 0xFFFFFFFF
                        local_2c = (local_2c + (uVar7 - 0x30)) \
                            & 0xFFFFFFFFFFFFFFFF
                        if local_24 != 0:
                            local_10 = (local_10 - 1) & 0xFFFFFFFF
                            if local_10 == 0:
                                break
                        local_8 = (local_8 + 1) & 0xFFFFFFFF
                        local_18 = get_char(param_1, mem)
                    local_8 = (local_8 - 1) & 0xFFFFFFFF
                    unget_char(local_18, param_1, mem)
                    lVar15 = local_2c
            if local_1b:
                lVar15 = (-local_2c) & 0xFFFFFFFFFFFFFFFF
        if uVar4 == 0x46:
            local_20 = 0
        if local_20 == 0:
            return (0, param_2, pbVar10, param_3, local_8, local_18,
                    local_38, local_19, _scanf_finish(local_38, local_19,
                                                      local_18))
        local_2c = lVar15
        if local_12 == 0:
            local_38 = (local_38 + 1) & 0xFFFFFFFF
        done = _store_n(local_30, iVar6, local_2c, local_34, local_11,
                        mem)
        return (0, param_2, pbVar10, param_3, local_8, local_18,
                local_38, (local_19 + 1) & 0xFF, None)

    if _goto in ('LAB_00475771', 'LAB_00475775'):
        # %c/%s/%[ scanset scan
        if _goto == 'LAB_00475771':
            local_1c = 0xFF
            pbVar10 = pcVar11
            pbVar13 = param_2
        param_2 = pbVar13
        _memset_mem(_L68, 0, 0x20, mem)
        if local_40 == 0x7B and mem[pbVar10 & 0xFFFFFFFF] == 0x5D:
            uVar4 = 0x5D
            mem[(_L68 + 0xB) & 0xFFFFFFFF] = 0x20
            pbVar10 = (pbVar10 + 1) & 0xFFFFFFFF
        else:
            uVar4 = local_39 & 0xFF
        while True:
            pbVar13 = local_30
            bVar1 = mem[pbVar10 & 0xFFFFFFFF]
            if bVar1 == 0x5D:
                break
            if bVar1 == 0x2D and (uVar4 & 0xFF) != 0 and \
                    mem[(pbVar10 + 1) & 0xFFFFFFFF] != 0x5D:
                bVar9 = uVar4 & 0xFF
                bVar2 = mem[(pbVar10 + 1) & 0xFFFFFFFF]
                if bVar9 < bVar2:
                    bVar9 = bVar2
                else:
                    uVar4 = bVar2
                if (uVar4 & 0xFF) <= bVar9:
                    iVar6 = ((bVar9 - uVar4) + 1) & 0xFFFFFFFF
                    while True:
                        mem[(_L68 + ((uVar4 & 0xFF) >> 3))
                            & 0xFFFFFFFF] |= 1 << ((uVar4 & 0xFF) & 7)
                        uVar4 = (uVar4 + 1) & 0xFFFFFFFF
                        iVar6 = (iVar6 - 1) & 0xFFFFFFFF
                        if iVar6 == 0:
                            break
                uVar4 = 0
                pbVar10 = (pbVar10 + 2) & 0xFFFFFFFF
            else:
                uVar4 = bVar1
                mem[(_L68 + (bVar1 >> 3)) & 0xFFFFFFFF] |= \
                    1 << (bVar1 & 7)
                pbVar10 = (pbVar10 + 1) & 0xFFFFFFFF
        if mem[pbVar10 & 0xFFFFFFFF] == 0:
            return (0, param_2, pbVar10, param_3, local_8, local_18,
                    local_38, local_19, _scanf_finish(local_38, local_19,
                                                      local_18))
        if local_40 == 0x7B:
            param_2 = pbVar10
        local_8 = (local_8 - 1) & 0xFFFFFFFF
        local_34 = local_30
        unget_char(local_18, param_1, mem)
        while True:
            if local_24 != 0:
                iVar6 = (local_10 - 1) & 0xFFFFFFFF
                bVar14 = local_10 == 0
                local_10 = iVar6
                if bVar14:
                    break                      # LAB_004758da
            local_8 = (local_8 + 1) & 0xFFFFFFFF
            local_18 = get_char(param_1, mem)
            if local_18 == 0xFFFFFFFF:
                break
            bVar1 = local_18 & 0xFF
            if ((mem[(_L68 + ((_i32(local_18) & 0xFFFFFFFF) >> 3))
                     & 0xFFFFFFFF] ^ local_1c) & (1 << (bVar1 & 7))) == 0:
                break
            if local_12 == 0:
                if local_1a == 0:
                    mem[pbVar13 & 0xFFFFFFFF] = bVar1
                    pbVar13 = (pbVar13 + 1) & 0xFFFFFFFF
                else:
                    # the wide variant: build the 2-byte char and
                    # convert it through FUN_004771fb
                    mem[0x1F001781] = bVar1
                    local_3c = bVar1
                    from pansym.native.locale_toupper import _TABLES as _MBT
                    tab = _MBT.get(0x48A42E, b"")
                    i = (local_18 & 0xFF) * 2 + 1
                    if i < len(tab) and (tab[i] & 0x80) != 0:
                        local_8 = (local_8 + 1) & 0xFFFFFFFF
                        mem[0x1F001780] = get_char(param_1, mem) & 0xFF
                        local_3b = mem[0x1F001780]
                    mbtowc_bridge(0x1F001782, 0x1F001781, _ctype_version, mem)
                    mem[pbVar13 & 0xFFFFFFFF] = mem[0x1F001782]
                    mem[(pbVar13 + 1) & 0xFFFFFFFF] = mem[0x1F001783]
                    pbVar13 = (pbVar13 + 2) & 0xFFFFFFFF
                local_30 = pbVar13
            else:
                local_34 = (local_34 + 1) & 0xFFFFFFFF
        local_8 = (local_8 - 1) & 0xFFFFFFFF
        unget_char(local_18, param_1, mem)
        # LAB_004758da
        if local_34 == pbVar13:
            return (0, param_2, pbVar10, param_3, local_8, local_18,
                    local_38, local_19, _scanf_finish(local_38, local_19,
                                                      local_18))
        if local_12 == 0:
            local_38 = (local_38 + 1) & 0xFFFFFFFF
            if local_40 != 0x63:
                if local_1a == 0:
                    mem[local_30 & 0xFFFFFFFF] = 0
                else:
                    mem[local_30 & 0xFFFFFFFF] = 0
                    mem[(local_30 + 1) & 0xFFFFFFFF] = 0
        return (0, param_2, pbVar10, param_3, local_8, local_18,
                local_38, (local_19 + 1) & 0xFF, None)

    # LAB_00475690: the literal-match failure path
    if mem[param_2 & 0xFFFFFFFF] != local_18:
        local_8 = (local_8 - 1) & 0xFFFFFFFF
        unget_char(local_18, param_1, mem)
        return (0, param_2, pbVar10, param_3, local_8, local_18,
                local_38, local_19, _scanf_finish(local_38, local_19,
                                                  local_18))
    return (0, param_2, pbVar10, param_3, local_8, local_18, local_38,
            local_19, None)


def _store_n(local_30, iVar6, lVar15, local_34, local_11, mem):
    """The %n / integer store (LAB_00475b46)."""
    dst = local_30 & 0xFFFFFFFF
    if local_34 == 0:
        if local_11 == 0:
            mem[dst] = iVar6 & 0xFF
            mem[(dst + 1) & 0xFFFFFFFF] = (iVar6 >> 8) & 0xFF
        else:
            _w32(mem, dst, iVar6 & 0xFFFFFFFF)
    else:
        _w32(mem, dst, lVar15 & 0xFFFFFFFF)
        _w32(mem, (dst + 4) & 0xFFFFFFFF, (lVar15 >> 0x20) & 0xFFFFFFFF)
    return None


# Import-contract alias: callers importing the Ghidra stem keep working.
FUN_00475205 = crt_scanf_engine
