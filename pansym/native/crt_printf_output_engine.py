"""crt_printf_output_engine — readable translation of Pansym98.exe code at
0x4720c3 (the MSVCRT printf-family output engine).

Native address range: 0x4720c3 .. 0x4727e4 (exclusive end), 1825
addresses, 212 basic blocks (Ghidra 12.2).
Native signature:  int FUN_004720c3(undefined4 param_1, byte *param_2,
                   undefined4 *param_3)   [cdecl]
Frame:            PUSH EBP; SUB ESP,0x248; locals: local_24c[511]
                  @ EBP-0x248, local_4d @ -0x49, local_4c @ -0x48,
                  local_48 @ -0x44, local_44 @ -0x40, local_40 @ -0x3c,
                  local_3c[4] @ -0x38, local_38 @ -0x34, local_34
                  (state) @ -0x30, local_30 @ -0x2c, local_2c @ -0x28,
                  local_28 @ -0x24, local_24 @ -0x20, local_20 @ -0x1c,
                  local_1a/-0x16, local_19/-0x15, local_18 (count) @
                  -0x14, local_14 (precision) @ -0x10, local_10 @ -0xc,
                  local_c @ -8, local_8 @ -4; the param_2 slot advances
                  through the format string
Globals touched:  the char-class table at 0x47d43c and the overlapping
                  state-transition table at 0x47d45c (both read from the
                  same image region, embedded verbatim below; the
                  overlap is a linker layout fact — the asm references
                  both addresses), the mbctype pointer cell 0x48a424,
                  the IAT cells 0x48abc0 (float formatter), 0x48abc4 /
                  0x48abcc (decimal-point adjusters; loader-patched at
                  runtime, image value 0x476998), 0x48abe8 ("(null)" @
                  0x47d4c8) and 0x48abec (L"(null)" @ 0x47d4b8)
Calls:            crt_stream_putc_locked (0x472804, this slice),
                  crt_emit_pad_chars (0x472839, this slice),
                  crt_emit_char_run (0x47286a, this slice),
                  va_arg_dword/va_arg_qword/va_arg_word
                  (0x4728a2/af/bf, this slice), FUN_00476a08
                  (0x476a08, wide->mbcs; other slice, still raw),
                  _strlen (0x4716a0; clean), FUN_00474d00 (0x474d00,
                  __aullrem; clean adapter), FUN_00470030 (0x470030,
                  __aulldiv; clean adapter), PTR_FUN_0048abc0/abc4/abcc
                  indirectly
Callers:          0x46ec3d (crt_sprintf1), 0x46f835 (crt_vsprintf),
                  0x46f6ff (crt_stream_locked_sprintf)

Semantics:
- The MSVCRT printf engine.  param_1 is the FILE native address,
  param_2 the format string address, param_3 the va-arg cursor cell (a
  one-element list holding the native address; the va_arg_* fetchers
  own the advancing convention).  The state machine: char
  class = table_47d43c[c] & 0xf (forced to 0 outside 0x20..0x78), new
  state = (sbyte)table_47d45c[class*8 + state] >> 4; states 0..7
  dispatch through the jump table at 0x4727e4.
- The locals live at synthetic stack addresses in `mem` where their
  ADDRESSES are taken natively (the count cell local_18 @ 0x1F0010D0,
  the digit buffer local_24c @ 0x1F001100 (512 bytes), the scratch
  local_3c @ 0x1F0010C0, the 8-byte float value @ 0x1F001080); plain
  Python variables model the register-only locals.  `mem` is the
  optional trailing argument.  The buffer/value addresses are handed to
  the indirect float formatter and the wide converter, which must
  resolve them against the same mem (UNRESOLVED cross-module).
- The float path loads two dwords from the va cursor (param_3 advances
  by 8) and calls PTR_FUN_0048ABC0(&value, buffer, ch, precision,
  capital); PTR_FUN_0048ABC4/ABCC post-process the buffer for %g / the
  '#' flag.  _IAT_PTRS is the integration registry for the three
  loader-patched cells.
- The integer digit loop uses __aullrem/__aulldiv with the sign-extended
  radix (radix_hi/radix_lo); the digit char is rem + 0x30 (+ hexcase_adj
  = 0x27 for x / 7 for X,p when > '9'), written BACKWARD from
  buffer+0x1ff.

Polish notes (s3):
- Local names: state, flags (native local_8), width (local_24),
  precision (local_14), prefix_len (local_20), is_wide (local_28),
  no_output (local_2c), hexcase_adj (local_30), capital (local_38),
  radix_len (local_10, reused: radix value in the integer body, text
  length in the emit tail), digit cursor etc.
- Callee imports are wired to the clean names in this tree; FUN_00476a08
  (wide->mbcs) is still raw in the port tree and keeps its raw name.
- The raw `FUN_004720c3` name remains as a module-level alias because
  already-polished callers (crt_sprintf1, crt_vsprintf,
  crt_stream_locked_sprintf) import it under that name.

UNRESOLVED (signed integer fetch, native 0x4725b3..0x472627):
- The raw module references `_i16` without defining it (latent
  NameError on the %hd path); `_i16` was added here as the obvious
  16-bit sign-extension helper so the module is executable at all.
- The raw fetch sign-extends the 32-bit dword (`_i32(x) & mask64`),
  after which the sign check `value64 < 0x100000000 and (int)value64 < 0`
  never fires; consequently negative %d/%i render as their 64-bit
  unsigned magnitudes (e.g. -7 -> "18446744073709551609").  The asm
  zero-extends instead (XOR EDX,EDX at 0x4725de) and its sign test
  (TEST EDX,EDX; JG/JL; TEST EAX,EAX) renders the final branch as JNC
  (always taken after TEST), so the listing itself is ambiguous for
  negative 32-bit values.  Raw behavior kept verbatim per the
  no-substitution policy.
- The %hd signed-short expression `(s - 0x10000 if s & 0x8000 else s)`
  is kept verbatim from the raw module; the asm (MOVSX EAX,AX; CDQ)
  suggests a plain 64-bit sign extension and a different result
  ("-1234" for -1234).  Flagged, not changed.


Moved from the flat ``port_sync/FUN_004720c3.py`` to
``pansym/native/crt_printf_output_engine.py`` (deep-refactor step 29h,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_004720c3.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations

# Verbatim PE image region [0x47d41c, 0x47d4e0): the char-class table at
# +0x20 (0x47d43c) and the state table at +0x40 (0x47d45c) overlap.
_IMG_BLOCK = bytes.fromhex(
    "4b45524e454c333200000000652b3030300000002e636f6d000000002e657865"
    "000000002e626174000000002e636d6400000000ffffffff7320470077204700"
    "0600000600010000100003060006021004454545050505050535300050000000"
    "0020283850580708003730305750070000202008000000000860686060606000"
    "0070707878787808070800000700080808000008000800070800000028006e00"
    "75006c006c00290000000000286e756c6c290000000000000000f03f7f0235c2"
    "6821a2da"
)
_BLOCK_LO = 0x47D41C
_CHAR_TABLE = 0x47D43C
_STATE_TABLE = 0x47D45C

_PTR_NULL_TEXT = 0x47D4C8        # "(null)"  (native cell 0x48abe8)
_PTR_NULL_TEXT_WIDE = 0x47D4B8   # L"(null)" (native cell 0x48abec)

# Loader-patched pointer cells (image value 0x476998).
_IAT_PTRS = {"PTR_FUN_0048ABC0": None, "PTR_FUN_0048ABC4": None,
             "PTR_FUN_0048ABCC": None}

# Synthetic stack locals (addresses taken natively).
_COUNT = 0x1F0010D0              # local_18, the count cell
_DIGIT_BUF = 0x1F001100          # local_24c, 512-byte digit buffer
_SCRATCH = 0x1F0010C0            # local_3c, 4-byte scratch
_FLOAT_VALUE = 0x1F001080        # the 8-byte float/int64 value
_PREFIX_SLOT = 0x1F0010E0        # local_1a/local_19, the 2-byte
                                 # sign/prefix slot


def _char_class(c: int) -> int:
    if c < 0x20 or c > 0x78:
        return 0
    return _IMG_BLOCK[(_CHAR_TABLE - _BLOCK_LO + c)] & 0xF


def _next_state(cls: int, st: int) -> int:
    b = _IMG_BLOCK[(_STATE_TABLE - _BLOCK_LO + cls * 8 + st)]
    b = b - 0x100 if b & 0x80 else b
    return b >> 4


def _i16(x: int) -> int:
    # 16-bit sign extension.  REPAIR: the raw module called `_i16`
    # without defining it (UNRESOLVED, see docstring).
    x &= 0xFFFF
    return x - 0x10000 if x & 0x8000 else x


def _i32(x: int) -> int:
    x &= 0xFFFFFFFF
    return x - 0x100000000 if x & 0x80000000 else x


def _r32(mem, a: int) -> int:
    a &= 0xFFFFFFFF
    return (mem[a] | (mem[a + 1] << 8) | (mem[a + 2] << 16)
            | (mem[a + 3] << 24)) & 0xFFFFFFFF


def _w32(mem, a: int, v: int) -> None:
    a &= 0xFFFFFFFF
    v &= 0xFFFFFFFF
    mem[a] = v & 0xFF
    mem[a + 1] = (v >> 8) & 0xFF
    mem[a + 2] = (v >> 16) & 0xFF
    mem[a + 3] = (v >> 24) & 0xFF


def _cstrlen(mem, addr: int) -> int:
    """_strlen over the NUL-terminated string at `addr` inside `mem`.

    The clean _strlen mirror takes a bytes-like starting at the string;
    the native engine hands it a raw address, so the remainder of `mem`
    is materialized as bytes first (readable adaptation, same scan).
    """
    from pansym.native.strlen import _strlen              # native 0x4716a0 (clean)
    return _strlen(bytes(mem[addr & 0xFFFFFFFF:]))


def _call_iat(name: str, *args):
    fn = _IAT_PTRS.get(name)
    if fn is None:
        raise AssertionError(
            "UNRESOLVED: no Python callable registered for %s" % name)
    return fn(*args)


def crt_printf_output_engine(param_1: int, param_2: int, param_3, mem=None):
    """Mirror of 0x4720c3..0x4727e3 (see docstring)."""
    from pansym.native.crt_stream_putc_locked import crt_stream_putc_locked   # native 0x472804
    from pansym.native.crt_emit_pad_chars import crt_emit_pad_chars       # native 0x472839
    from pansym.native.crt_emit_char_run import crt_emit_char_run        # native 0x47286a
    from pansym.native.va_arg_dword import va_arg_dword             # native 0x4728a2
    from pansym.native.va_arg_qword import va_arg_qword             # native 0x4728af
    from pansym.native.va_arg_word import va_arg_word              # native 0x4728bf
    from pansym.native.__wctomb import FUN_00476a08   # native 0x476a08 (other slice,
                                            # still raw: wide->mbcs)
    from pansym.native.aullrem_integration_adapter import FUN_00474d00   # native 0x474d00 __aullrem
                                            # (clean adapter)
    from pansym.native.aulldiv_integration_adapter import FUN_00470030   # native 0x470030 __aulldiv
                                            # (clean adapter)

    if mem is None:
        raise ValueError("UNRESOLVED: crt_printf_output_engine needs `mem`")

    # 0x4720c8-0x4720e1: prologue and first char
    state = 0
    capital = 0
    _w32(mem, _COUNT, 0)                      # the count cell
    fmt_ch = mem[param_2 & 0xFFFFFFFF]
    param_2 = (param_2 + 1) & 0xFFFFFFFF
    if fmt_ch == 0:
        return 0
    fmt_prev = (param_2 - 1) & 0xFFFFFFFF
    while True:
        # 0x4720ef: the count guard
        if _i32(_r32(mem, _COUNT)) < 0:
            return _r32(mem, _COUNT)
        # 0x4720f7-0x472212: class + state transition + switch
        cls = _char_class(fmt_ch)
        state = _next_state(cls, state)
        if state == 0:
            # literal char (DBCS lead-byte aware)
            is_wide = 0
            from pansym.native.locale_toupper import _TABLES as _MBT
            # native 0x46e0b8 (other slice, still raw): mbctype table
            tab = _MBT.get(0x48A42E, b"")
            if fmt_ch * 2 + 1 < len(tab) and (tab[fmt_ch * 2 + 1] & 0x80):
                crt_stream_putc_locked(fmt_ch, param_1, _COUNT, mem)
                fmt_ch = mem[param_2 & 0xFFFFFFFF]
                param_2 = (fmt_prev + 2) & 0xFFFFFFFF
            crt_stream_putc_locked(fmt_ch, param_1, _COUNT, mem)
        elif state == 1:
            # '%' seen: reset the per-conversion locals
            precision = 0xFFFFFFFF
            capital = 0
            no_output = 0
            width = 0
            prefix_len = 0
            flags = 0
            is_wide = 0
        elif state == 2:
            # flag characters
            if fmt_ch == 0x20:                # ' '
                flags |= 2
            elif fmt_ch == 0x23:              # '#'
                flags |= 0x80
            elif fmt_ch == 0x2B:              # '+'
                flags |= 1
            elif fmt_ch == 0x2D:              # '-'
                flags |= 4
            elif fmt_ch == 0x30:              # '0'
                flags |= 8
        elif state == 3:
            # width (digits or '*')
            if fmt_ch == 0x2A:                # '*'
                width = va_arg_dword(param_3, mem)
                if _i32(width) < 0:
                    flags |= 4
                    width = (-_i32(width)) & 0xFFFFFFFF
            else:
                width = (_i32(fmt_ch) - 0x30 + width * 10) & 0xFFFFFFFF
        elif state == 4:
            precision = 0                     # '.' seen
        elif state == 5:
            # precision digits (or '*')
            if fmt_ch == 0x2A:                # '*'
                precision = va_arg_dword(param_3, mem)
                if _i32(precision) < 0:
                    precision = 0xFFFFFFFF
            else:
                precision = (_i32(fmt_ch) - 0x30 + precision * 10) \
                    & 0xFFFFFFFF
        elif state == 6:
            # size modifiers
            if fmt_ch == 0x49:                # 'I'
                if mem[param_2 & 0xFFFFFFFF] != 0x36 or \
                        mem[(fmt_prev + 2) & 0xFFFFFFFF] != 0x34:
                    state = 0
                    crt_stream_putc_locked(fmt_ch, param_1, _COUNT, mem)
                else:
                    param_2 = (fmt_prev + 3) & 0xFFFFFFFF
                    flags |= 0x8000           # I64
            elif fmt_ch == 0x68:              # 'h'
                flags |= 0x20
            elif fmt_ch == 0x6C:              # 'l'
                flags |= 0x10
            elif fmt_ch == 0x77:              # 'w'
                flags |= 0x800
        else:
            # state == 7: the conversion-char dispatch.  Locals are
            # passed through a dict since this block both reads and
            # writes most of them.
            env = {
                "flags": flags, "capital": capital,
                "precision": precision, "width": width,
                "prefix_len": prefix_len, "is_wide": is_wide,
                "no_output": no_output, "hexcase_adj": 0,
            }
            r = _conversion_dispatch(
                param_1, fmt_ch, param_2, fmt_prev, param_3, mem, env,
                va_arg_dword, va_arg_qword, va_arg_word, FUN_00476a08,
                crt_stream_putc_locked, crt_emit_pad_chars,
                crt_emit_char_run, FUN_00474d00, FUN_00470030)
            (fmt_ch, param_2, fmt_prev) = r
            (flags, capital, precision, width, prefix_len, is_wide,
             no_output) = (
                env["flags"], env["capital"], env["precision"],
                env["width"], env["prefix_len"], env["is_wide"],
                env["no_output"])
        # 0x4727c6-0x4727dc: advance (also the %n break lands here)
        fmt_ch = mem[param_2 & 0xFFFFFFFF]
        if fmt_ch == 0:
            return _r32(mem, _COUNT)
        fmt_prev = param_2
        param_2 = (param_2 + 1) & 0xFFFFFFFF
    return _r32(mem, _COUNT)


def _conversion_dispatch(param_1, fmt_ch, param_2, fmt_prev, param_3, mem,
                         env, va_dword, va_qword, va_word, wide_to_mbcs,
                         write_char, write_pad, write_str, aullrem,
                         aulldiv):
    """The conversion-char dispatch (native 0x4721f2..0x4727c6).

    Returns (fmt_ch, param_2, fmt_prev) and updates `env` in place."""
    flags = env["flags"]
    capital = env["capital"]
    precision = env["precision"]
    width = env["width"]
    prefix_len = env["prefix_len"]
    is_wide = env["is_wide"]
    no_output = env["no_output"]
    hexcase_adj = env["hexcase_adj"]
    c = _i32(fmt_ch)
    if c < 0x68:                              # < 'h'
        if 0x64 < c:                          # 'e'..'g'
            # LAB_00472351: the floating path
            flags |= 0x40
            text = _DIGIT_BUF
            if _i32(precision) < 0:
                precision = 6
            elif precision == 0 and fmt_ch == 0x67:
                precision = 1
            _ = param_3[0]                    # native local_4c preload
            lo = va_dword(param_3, mem)
            hi = va_dword(param_3, mem)       # native param_3 += 8 total
            _w32(mem, _FLOAT_VALUE, lo & 0xFFFFFFFF)
            _w32(mem, (_FLOAT_VALUE + 4) & 0xFFFFFFFF, hi & 0xFFFFFFFF)
            _call_iat("PTR_FUN_0048ABC0", _FLOAT_VALUE, _DIGIT_BUF,
                      _i32(fmt_ch), precision, capital, mem)
            hash_flags = flags & 0x80
            if hash_flags != 0 and precision == 0:
                _call_iat("PTR_FUN_0048ABCC", _DIGIT_BUF, mem)
            if fmt_ch == 0x67 and hash_flags == 0:
                _call_iat("PTR_FUN_0048ABC4", _DIGIT_BUF, mem)
            if mem[_DIGIT_BUF] == 0x2D:       # '-'
                flags |= 0x100
                text = (_DIGIT_BUF + 1) & 0xFFFFFFFF
            # LAB_004724c3:
            text_len = _cstrlen(mem, text)
            _emit_field(param_1, mem, env, flags, width, prefix_len,
                        is_wide, no_output, text, text_len, write_char,
                        write_pad, write_str, wide_to_mbcs)
            env.update(flags=flags, capital=capital,
                       precision=precision, width=width,
                       prefix_len=prefix_len, is_wide=is_wide,
                       no_output=no_output)
            return (fmt_ch, param_2, fmt_prev)
        if c < 0x59:                          # < 'Y'
            if fmt_ch == 0x58:                # X
                hexcase_adj = 7
                _format_radix16(param_1, fmt_ch, param_2, fmt_prev,
                                param_3, mem, env, flags, precision, width,
                                prefix_len, is_wide, no_output, hexcase_adj,
                                capital, va_dword, va_qword, write_char,
                                write_pad, write_str, aullrem, aulldiv)
                return (fmt_ch, param_2, fmt_prev)
            if fmt_ch == 0x43:                # C
                if (flags & 0x830) == 0:
                    flags |= 0x800
                _format_char(env, param_1, param_3, mem, flags, precision,
                             is_wide, no_output, va_dword, va_word,
                             wide_to_mbcs, write_char, write_pad,
                             write_str)
                env.update(flags=flags, capital=capital,
                           precision=precision, width=width,
                           prefix_len=prefix_len, is_wide=is_wide,
                           no_output=no_output)
                return (fmt_ch, param_2, fmt_prev)
            if fmt_ch != 0x45 and fmt_ch != 0x47:   # E/G -> e/g
                if fmt_ch == 0x53:            # S
                    if (flags & 0x830) == 0:
                        flags |= 0x800
                    _format_string(env, param_1, param_3, mem, flags,
                                 precision, is_wide, no_output, va_dword,
                                 wide_to_mbcs, write_char, write_pad,
                                 write_str)
                    env.update(flags=flags, capital=capital,
                               precision=precision, width=width,
                               prefix_len=prefix_len, is_wide=is_wide,
                               no_output=no_output)
                    return (fmt_ch, param_2, fmt_prev)
                # default: LAB_004726cd (the shared emit tail with a
                # null text)
                _emit_field(param_1, mem, env, flags, width, prefix_len,
                            is_wide, no_output, 0, 0, write_char, write_pad,
                            write_str, wide_to_mbcs)
                env.update(flags=flags, capital=capital,
                           precision=precision, width=width,
                           prefix_len=prefix_len, is_wide=is_wide,
                           no_output=no_output)
                return (fmt_ch, param_2, fmt_prev)
            capital = 1
            fmt_ch = (fmt_ch + 0x20) & 0xFF
            # fall into the float path above (E->e, G->g)
            env["capital"] = capital
            return _conversion_dispatch(
                param_1, fmt_ch, param_2, fmt_prev, param_3, mem, env,
                va_dword, va_qword, va_word, wide_to_mbcs, write_char,
                write_pad, write_str, aullrem, aulldiv)
        if fmt_ch == 0x5A:                    # Z
            text = va_dword(param_3, mem)
            if text != 0 and _r32(mem, (text + 4) & 0xFFFFFFFF) != 0:
                text_len = _r32(mem, (text + 4) & 0xFFFFFFFF)
                if (flags & 0x800) == 0:
                    is_wide = 0
                    wide_len = _i32(
                        mem[text & 0xFFFFFFFF]
                        | (mem[(text + 1) & 0xFFFFFFFF] << 8))
                    _emit_field(param_1, mem, env, flags, width, prefix_len,
                                is_wide, no_output, text_len, wide_len,
                                write_char, write_pad, write_str,
                                wide_to_mbcs)
                else:
                    wide_count = (_i32(
                        mem[text & 0xFFFFFFFF]
                        | (mem[(text + 1) & 0xFFFFFFFF] << 8)) >> 1) \
                        & 0xFFFFFFFF
                    is_wide = 1
                    _emit_wide_run(env, param_1, text_len, wide_count, mem,
                                   flags, width, prefix_len, is_wide,
                                   no_output, wide_to_mbcs, write_char,
                                   write_pad, write_str)
                env.update(flags=flags, capital=capital,
                           precision=precision, width=width,
                           prefix_len=prefix_len, is_wide=is_wide,
                           no_output=no_output)
                return (fmt_ch, param_2, fmt_prev)
            text = _PTR_NULL_TEXT_WIDE
            text_len = _cstrlen(mem, text)
            _emit_field(param_1, mem, env, flags, width, prefix_len,
                        is_wide, no_output, text, text_len, write_char,
                        write_pad, write_str, wide_to_mbcs)
            env.update(flags=flags, capital=capital,
                       precision=precision, width=width,
                       prefix_len=prefix_len, is_wide=is_wide,
                       no_output=no_output)
            return (fmt_ch, param_2, fmt_prev)
        if fmt_ch == 0x63:                    # c
            _format_char(env, param_1, param_3, mem, flags, precision,
                         is_wide, no_output, va_dword, va_word,
                         wide_to_mbcs, write_char, write_pad, write_str)
            env.update(flags=flags, capital=capital,
                       precision=precision, width=width,
                       prefix_len=prefix_len, is_wide=is_wide,
                       no_output=no_output)
            return (fmt_ch, param_2, fmt_prev)
        if fmt_ch == 0x64:                    # d
            _format_integer(env, param_1, param_3, mem, flags, precision,
                            width, prefix_len, is_wide, no_output,
                            hexcase_adj, 0x40, 0xA, va_dword, va_qword,
                            write_char, write_pad, write_str, aullrem,
                            aulldiv)
            env.update(flags=flags, capital=capital,
                       precision=precision, width=width,
                       prefix_len=prefix_len, is_wide=is_wide,
                       no_output=no_output)
            return (fmt_ch, param_2, fmt_prev)
        # default of the <0x59 arm: the shared emit tail (null text)
        _emit_field(param_1, mem, env, flags, width, prefix_len, is_wide,
                    no_output, 0, 0, write_char, write_pad, write_str,
                    wide_to_mbcs)
        env.update(flags=flags, capital=capital, precision=precision,
                   width=width, prefix_len=prefix_len, is_wide=is_wide,
                   no_output=no_output)
        return (fmt_ch, param_2, fmt_prev)
    # c >= 'h'
    if fmt_ch == 0x69:                        # i
        _format_integer(env, param_1, param_3, mem, flags, precision,
                        width, prefix_len, is_wide, no_output, hexcase_adj,
                        0x40, 0xA, va_dword, va_qword, write_char,
                        write_pad, write_str, aullrem, aulldiv)
    elif fmt_ch == 0x6E:                      # n
        count_ptr = va_dword(param_3, mem)
        if (flags & 0x20) == 0:
            _w32(mem, count_ptr, _r32(mem, _COUNT))
        else:
            mem[count_ptr & 0xFFFFFFFF] = _r32(mem, _COUNT) & 0xFF
            mem[(count_ptr + 1) & 0xFFFFFFFF] = \
                (_r32(mem, _COUNT) >> 8) & 0xFF
        no_output = 1
        env["no_output"] = no_output
        # native: break out of the switch (skip the emit tail)
        env.update(flags=flags, capital=capital, precision=precision,
                   width=width, prefix_len=prefix_len, is_wide=is_wide)
        return (fmt_ch, param_2, fmt_prev)
    elif fmt_ch == 0x6F:                      # o
        radix_len = 8
        if (flags & 0x80) != 0:
            flags |= 0x200
        _format_integer(env, param_1, param_3, mem, flags, precision,
                        width, prefix_len, is_wide, no_output, hexcase_adj,
                        0, radix_len, va_dword, va_qword, write_char,
                        write_pad, write_str, aullrem, aulldiv)
    elif fmt_ch == 0x70:                      # p
        precision = 8
        _format_radix16(param_1, fmt_ch, param_2, fmt_prev, param_3, mem,
                        env, flags, precision, width, prefix_len, is_wide,
                        no_output, 7, capital, va_dword, va_qword,
                        write_char, write_pad, write_str, aullrem, aulldiv)
    elif fmt_ch == 0x73:                      # s
        _format_string(env, param_1, param_3, mem, flags, precision,
                       is_wide, no_output, va_dword, wide_to_mbcs,
                       write_char, write_pad, write_str)
    elif fmt_ch == 0x75:                      # u
        _format_integer(env, param_1, param_3, mem, flags, precision,
                        width, prefix_len, is_wide, no_output, hexcase_adj,
                        0, 0xA, va_dword, va_qword, write_char, write_pad,
                        write_str, aullrem, aulldiv)
    elif fmt_ch == 0x78:                      # x
        hexcase_adj = 0x27
        _format_radix16(param_1, fmt_ch, param_2, fmt_prev, param_3, mem,
                        env, flags, precision, width, prefix_len, is_wide,
                        no_output, hexcase_adj, capital, va_dword, va_qword,
                        write_char, write_pad, write_str, aullrem, aulldiv)
    else:
        # default: the shared emit tail (null text)
        _emit_field(param_1, mem, env, flags, width, prefix_len, is_wide,
                    no_output, 0, 0, write_char, write_pad, write_str,
                    wide_to_mbcs)
    env.update(flags=flags, capital=capital, precision=precision,
               width=width, prefix_len=prefix_len, is_wide=is_wide,
               no_output=no_output)
    return (fmt_ch, param_2, fmt_prev)


def _format_integer(env, param_1, param_3, mem, flags, precision, width,
                    prefix_len, is_wide, no_output, hexcase_adj,
                    force_signed, radix, va_dword, va_qword, write_char,
                    write_pad, write_str, aullrem, aulldiv):
    """The integer conversion bodies (d/i/o/u/x via LAB_004725ac/b3)."""
    if force_signed:
        flags |= 0x40
    radix_len = radix
    # the value fetch (LAB_004725b3)
    if (flags & 0x8000) == 0:                 # no I64
        if (flags & 0x20) == 0:               # no 'h'
            if (flags & 0x40) == 0:           # unsigned int
                value64 = va_dword(param_3, mem) & 0xFFFFFFFF
            else:                             # signed int
                value64 = _i32(va_dword(param_3, mem)) \
                    & 0xFFFFFFFFFFFFFFFF
        elif (flags & 0x40) == 0:             # unsigned short
            value64 = va_dword(param_3, mem) & 0xFFFF
        else:                                 # signed short
            sval = _i16(va_dword(param_3, mem) & 0xFFFF)
            value64 = (sval - 0x10000 if sval & 0x8000 else sval) \
                & 0xFFFFFFFF
    else:                                     # I64: qword fetch
        lo = va_dword(param_3, mem)
        hi = va_dword(param_3, mem)
        value64 = ((hi & 0xFFFFFFFF) << 32) | (lo & 0xFFFFFFFF)
    # LAB_00472606
    value_hi = (value64 >> 0x20) & 0xFFFFFFFF
    if (flags & 0x8000) == 0:
        value_hi = 0
    if ((flags & 0x40) != 0) and value64 < 0x100000000 and \
            _i32(value64 & 0xFFFFFFFF) < 0:
        value64 = (-value64) & 0xFFFFFFFFFFFFFFFF
        flags |= 0x100
    if _i32(precision) < 0:
        precision = 1
    else:
        flags &= 0xFFFFFFF7                  # clear '0' when precision given
    if (value64 & 0xFFFFFFFF) == 0 and value_hi == 0:
        prefix_len = 0
    digit_cursor = (_DIGIT_BUF + 0x1FF) & 0xFFFFFFFF
    while True:
        precision_m1 = (precision - 1) & 0xFFFFFFFF
        if not (0 < _i32(precision) or value64 != 0):
            break
        radix_hi = _i32(radix_len) >> 0x1F    # sign extension dword pair
        radix_lo = _i32(radix_len)
        precision = precision_m1
        digit = aullrem(value64, radix_len & 0xFFFFFFFF,
                        radix_hi & 0xFFFFFFFF)
        digit = (digit + 0x30) & 0xFFFFFFFF
        value64 = aulldiv(value64, radix_lo & 0xFFFFFFFF,
                          radix_hi & 0xFFFFFFFF)
        if 0x39 < digit:
            digit = (digit + hexcase_adj) & 0xFFFFFFFF
        mem[digit_cursor & 0xFFFFFFFF] = digit & 0xFF
        digit_cursor = (digit_cursor - 1) & 0xFFFFFFFF
    text_len = ((_DIGIT_BUF + 0x1FF) - digit_cursor) & 0xFFFFFFFF
    text = (digit_cursor + 1) & 0xFFFFFFFF
    precision = precision_m1
    if (flags & 0x200) == 0:
        _emit_field(param_1, mem, env, flags, width, prefix_len, is_wide,
                    no_output, text, text_len, write_char, write_pad,
                    write_str, None)
        env.update(flags=flags, precision=precision,
                   prefix_len=prefix_len)
        return
    if mem[text & 0xFFFFFFFF] == 0x30 and text_len != 0:
        _emit_field(param_1, mem, env, flags, width, prefix_len, is_wide,
                    no_output, text, text_len, write_char, write_pad,
                    write_str, None)
        env.update(flags=flags, precision=precision,
                   prefix_len=prefix_len)
        return
    wide_len = ((_DIGIT_BUF + 0x200) - digit_cursor) & 0xFFFFFFFF
    mem[digit_cursor & 0xFFFFFFFF] = 0x30
    _emit_field(param_1, mem, env, flags, width, prefix_len, is_wide,
                no_output, digit_cursor, wide_len, write_char, write_pad,
                write_str, None)
    env.update(flags=flags, precision=precision,
               prefix_len=prefix_len)


def _format_radix16(param_1, fmt_ch, param_2, fmt_prev, param_3, mem, env,
                    flags, precision, width, prefix_len, is_wide,
                    no_output, hexcase_adj, capital, va_dword, va_qword,
                    write_char, write_pad, write_str, aullrem, aulldiv):
    """The x/X/p shared prologue (LAB_00472542/49)."""
    radix_len = 0x10
    if (flags & 0x80) != 0:
        # the '#' prefix: prefix slot = '0', second byte hexcase_adj+'Q'
        # (native slots [EBP-0x16]/[EBP-0x15], modelled at _PREFIX_SLOT)
        mem[_PREFIX_SLOT] = 0x30
        mem[(_PREFIX_SLOT + 1) & 0xFFFFFFFF] = (hexcase_adj + 0x51) & 0xFF
        prefix_len = 2
    _format_integer(env, param_1, param_3, mem, flags, precision, width,
                    prefix_len, is_wide, no_output, hexcase_adj, 0,
                    radix_len, va_dword, va_qword, write_char, write_pad,
                    write_str, aullrem, aulldiv)


def _format_char(env, param_1, param_3, mem, flags, precision, is_wide,
                 no_output, va_dword, va_word, wide_to_mbcs, write_char,
                 write_pad, write_str):
    """The %c body (LAB_0047237e)."""
    if (flags & 0x810) == 0:
        mem[_DIGIT_BUF] = va_dword(param_3, mem) & 0xFF
        text_len = 1
    else:
        wide_ch = va_word(param_3, mem)
        text_len = wide_to_mbcs(_SCRATCH, wide_ch, mem)
        if _i32(text_len) < 0:
            no_output = 1
    text = _DIGIT_BUF
    _emit_field(param_1, mem, env, flags, env["width"], env["prefix_len"],
                is_wide, no_output, text, text_len, write_char, write_pad,
                write_str, None)
    env["no_output"] = no_output


def _format_string(env, param_1, param_3, mem, flags, precision, is_wide,
                   no_output, va_dword, wide_to_mbcs, write_char, write_pad,
                   write_str):
    """The %s body (LAB_004722f0)."""
    remain = precision
    if precision == 0xFFFFFFFF:
        remain = 0x7FFFFFFF
    text = va_dword(param_3, mem)
    if (flags & 0x810) == 0:
        if text == 0:
            text = _PTR_NULL_TEXT
        scan = text
        while remain != 0 and mem[scan & 0xFFFFFFFF] != 0:
            remain = (remain - 1) & 0xFFFFFFFF
            scan = (scan + 1) & 0xFFFFFFFF
        text_len = (scan - text) & 0xFFFFFFFF
    else:
        if text == 0:
            text = _PTR_NULL_TEXT_WIDE
        is_wide = 1
        scan = text
        while remain != 0 and \
                (mem[scan & 0xFFFFFFFF]
                 | (mem[(scan + 1) & 0xFFFFFFFF] << 8)) != 0:
            remain = (remain - 1) & 0xFFFFFFFF
            scan = (scan + 2) & 0xFFFFFFFF
        text_len = ((scan - text) & 0xFFFFFFFF) >> 1
    _emit_field(param_1, mem, env, flags, env["width"], env["prefix_len"],
                is_wide, no_output, text, text_len, write_char, write_pad,
                write_str, wide_to_mbcs)
    env["is_wide"] = is_wide


def _emit_wide_run(env, param_1, text, wide_count, mem, flags, width,
                   prefix_len, is_wide_flag, no_output, wide_to_mbcs,
                   write_char, write_pad, write_str):
    """The wide-string emit (LAB_004726cd with is_wide set)."""
    _emit_field(param_1, mem, env, flags, width, prefix_len, 1, no_output,
                text, wide_count, write_char, write_pad, write_str,
                wide_to_mbcs)
    env["is_wide"] = 1


def _emit_field(param_1, mem, env, flags, width, prefix_len, is_wide,
                no_output, text, text_len, write_char, write_pad, write_str,
                wide_to_mbcs):
    """LAB_004726cd: the shared field-emit tail."""
    saved_flags = flags
    if no_output == 0:
        sign_ch = 0
        wrote_sign = False
        if (flags & 0x40) != 0:
            if (flags & 0x100) == 0:
                if (flags & 1) == 0:
                    if (flags & 2) != 0:
                        sign_ch = 0x20          # ' '
                        prefix_len = 1
                        wrote_sign = True
                else:
                    sign_ch = 0x2B              # '+'
                    prefix_len = 1
                    wrote_sign = True
            else:
                sign_ch = 0x2D                  # '-'
                prefix_len = 1
                wrote_sign = True
        pad_count = ((width - prefix_len) - _i32(text_len)) & 0xFFFFFFFF
        if (flags & 0xC) == 0:
            write_pad(0x20, _i32(pad_count), param_1, _COUNT, mem)
        # the sign/prefix bytes live in the 2-byte prefix slot; written
        # only when the sign block fired — the '#' radix prefix may
        # already occupy the slot with prefix_len == 2
        if wrote_sign:
            mem[_PREFIX_SLOT] = sign_ch & 0xFF
            mem[(_PREFIX_SLOT + 1) & 0xFFFFFFFF] = 0
        if prefix_len != 0:
            write_str(_PREFIX_SLOT, prefix_len, param_1, _COUNT, mem)
        if (saved_flags & 8) != 0 and (saved_flags & 4) == 0:
            write_pad(0x30, _i32(pad_count), param_1, _COUNT, mem)
        if is_wide == 0 or _i32(text_len) < 1:
            write_str(text, _i32(text_len), param_1, _COUNT, mem)
        else:
            remain = text_len
            scan = text
            while True:
                remain = (remain - 1) & 0xFFFFFFFF
                wide_ch = (mem[scan & 0xFFFFFFFF]
                           | (mem[(scan + 1) & 0xFFFFFFFF] << 8))
                scan = (scan + 2) & 0xFFFFFFFF
                mb_len = wide_to_mbcs(_SCRATCH, wide_ch, mem)
                if _i32(mb_len) < 1:
                    break
                write_str(_SCRATCH, mb_len, param_1, _COUNT, mem)
                if remain == 0:
                    break
        if (flags & 4) != 0:
            write_pad(0x20, _i32(pad_count), param_1, _COUNT, mem)


# Backward-compatibility alias: already-polished callers (crt_sprintf1
# 0x46ec3d, crt_vsprintf 0x46f835, crt_stream_locked_sprintf 0x46f6ff)
# import the engine under its raw name.
FUN_004720c3 = crt_printf_output_engine
