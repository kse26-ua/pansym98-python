"""math_error_report (FUN_0045ca10) — CRT-style math error reporter
(classic _matherr shape): builds a message in a 40-byte stack buffer and
calls error_report_severe_shim(code, buffer, 0xf) (Pansym98.exe).

Native address range: 0x45ca10 .. 0x45cdb2 (exclusive end), 930 addresses,
28 basic blocks (Ghidra 12.2, body range 0x45ca10-0x45cdb2).
Native signature:  undefined FUN_0045ca10()  [cdecl, plain RET]
Frame:            SUB ESP,0x2c; PUSH EBX/ESI/EDI; ... POP EDI/ESI/EBX;
                  ADD ESP,0x2c; RET
Callers:          math_operation_evaluate (0x45c990), math_operation_dispatch
                  (0x45c4d0), fpe_signal_handler (0x45ceb0)
Calls:            error_report_severe_shim (0x4576d0, clean)

What it does (literal):
  Message prefix (by DAT_00489bd0 < 10 vs >= 10):
    - code < 10 and DAT_00489c0c == 6: prefix = "COTAN: " (8 bytes copied
      from s_COTAN__00489cc8, NUL included).
    - code < 10 and DAT_00489c0c != 6: prefix = the selected function name
      (DAT_00489c08 bytes copied dword-wise from DAT_00489c14) followed by
      the word at 0x489cd4 (": ") and the byte at 0x489cd6 (0x00).
    - code >= 10: prefix = "floating-point error: " (23 bytes copied from
      s_floating_point_error__00489cd8: 5 dword MOVSD + MOVSW + MOVSB).

  Then switch (DAT_00489bd0) appends an error word at the buffer's NUL
  position (REPNE SCASB strlen, EDI left on the NUL; the writes overwrite
  the NUL and its tail) and selects the report code local_2c:
    1 -> "DOMAIN"          0x1839      0x81 -> "invalid"         0x17d5
    2 -> "SING"            0x183a      0x82 -> "denormal"        0x17d6
    3 -> "OVERFLOW"        0x183b      0x83 -> "divide by zero"  0x17d7
    4 -> "UNDERFLOW"       0x183c      0x84 -> "overflow"        0x17d8
    5 -> "TLOSS"           0x183d      0x85 -> "underflow"       0x17d9
    6 -> "PLOSS"           0x183e      0x86 -> "inexact"         0x17da
    default -> no append               0x88 -> "square root"     0x17dc
                                       0x8a -> "stack overflow"  0x17de
                                       0x8b -> "stack underflow" 0x17df

  Finally, if DAT_00489bd0 < 10, " error" (6 bytes incl. NUL, from
  s_error_00489d98 which begins with a SPACE: " error") is appended at the
  (new) NUL position, and error_report_severe_shim(local_2c, local_28, 0xf)
  is called.

Translation notes:
- String literals below were verified byte-for-byte against the binary
  (rea read_bytes @0x489cc8 and @0x489d00): Ghidra's label
  s_floating_point_error_ is actually "floating-point error: " (hyphen),
  s_error_00489d98 is " error" (leading space), and the unlabeled globals
  DAT_00489d28/0x489d64/0x489d6c/0x489d88 spell "invalid", "inexact",
  "square root", "stack underflow" respectively.
- The dword/word/byte store granularity of each case mirrors the assembly
  exactly (e.g. case 0x83 stores dword+dword+dword+word+byte).
- Default arm: the native code loads local_2c from the UNINITIALIZED stack
  slot [ESP+0xc] (asm 0x45cd6c: MOV EDX,[ESP+0xc]); modelled as None and
  flagged UNRESOLVED.
- Jump table at 0x45cdb4 (11-bit index EBX-1, bound 0x8a) backs exactly the
  cases above; all other DAT_00489bd0 values take the default arm.
- error_report_severe_shim is clean (module FUN_004576d0); its model
  signature is (param_1, param_2, param_3, param_4) matching the native
  pushes (code, &buffer, 0xf) plus the byte-parameter slot the native
  forwards by reference (here the buffer object itself, per the raw
  translation's verbatim pass-through).


Moved from the flat ``port_sync/FUN_0045ca10.py`` to
``pansym/native/math_error_report.py`` (deep-refactor step 29f,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_0045ca10.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations

from pansym.runtime.crt.math_operation_dispatch import _r32g, _i32, _STATE, _STATE_BASE
from pansym.runtime.forrtl.error_report_severe_shim import error_report_severe_shim  # native 0x4576d0 (clean)

# --- .data string constants (native address : bytes) -----------------------
S_COTAN = b"COTAN: \x00"            # 0x489cc8 (8 bytes)
# 0x489cd4: word 0x203a -> b": "; 0x489cd6: byte 0x00 (name suffix)
_S_NAME_SUFFIX = b": \x00"          # 0x489cd4..0x489cd6 (3 bytes: word+byte)
S_FLOATING_POINT_ERROR = b"floating-point error: \x00"  # 0x489cd8 (23 bytes)
S_DOMAIN = b"DOMAIN\x00"            # 0x489cf0 (7 significant bytes)
S_SING = b"SING\x00"                # 0x489cf8
S_OVERFLOW = b"OVERFLOW\x00"        # 0x489d00
S_UNDERFLOW = b"UNDERFLOW\x00"      # 0x489d0c
S_TLOSS = b"TLOSS\x00"              # 0x489d18
S_PLOSS = b"PLOSS\x00"              # 0x489d20
S_INVALID = b"invalid\x00"          # 0x489d28 (dword "invali" + dword "d\0\0\0")
S_DENORMAL = b"denormal\x00"        # 0x489d30
S_DIVIDE_BY_ZERO = b"divide by zero\x00"  # 0x489d3c
S_OVERFLOW_L = b"overflow\x00"      # 0x489d4c
S_UNDERFLOW_L = b"underflow\x00"    # 0x489d58
S_INEXACT = b"inexact\x00"          # 0x489d64
S_SQUARE_ROOT = b"square root\x00"  # 0x489d6c
S_STACK_OVERFLOW = b"stack overflow\x00"   # 0x489d78
S_STACK_UNDERFLOW = b"stack underflow\x00" # 0x489d88
S_ERROR = b" error\x00"             # 0x489d98 (LEADING SPACE)


def _strlen0(buf: bytearray) -> int:
    """Mirror of the REPNE SCASB loop (AL=0, ECX=-1): index of first NUL."""
    try:
        return buf.index(0)
    except ValueError:
        return len(buf)


def _st(buf: bytearray, off: int, data: bytes) -> None:
    """One native store group: buf[off:off+len(data)] = data."""
    buf[off:off + len(data)] = data


def math_error_report() -> None:
    """Mirror of 0x45ca10..0x45cdb2.  Returns None (void native function)."""
    local_28 = bytearray(40)
    local_2c = None  # UNRESOLVED on the default arm (uninitialized [ESP+0xc])

    err = _i32(_r32g(0x489BD0))
    if err < 10:
        if _i32(_r32g(0x489C0C)) == 6:
            # 0x45ca1f-0x45ca28: two dword copies from 0x489cc8 ("COTAN: \0")
            _st(local_28, 0, S_COTAN)
        else:
            # 0x45ca2a-0x45ca4e: copy DAT_00489c08 bytes from &DAT_00489c14
            # (MOVSD.REP of (len>>2) dwords + MOVSB.REP of (len&3) bytes),
            # then append word [0x489cd4] and byte [0x489cd6] at offset len.
            n = _r32g(0x489C08)
            name = bytes(_STATE[0x489C14 - _STATE_BASE:0x489C14 - _STATE_BASE + n])
            _st(local_28, 0, name)
            _st(local_28, n, _S_NAME_SUFFIX)  # ": " + NUL (word+byte stores)
    else:
        # 0x45ca50-0x45ca63: 5x MOVSD + MOVSW + MOVSB from 0x489cd8 (23 bytes)
        _st(local_28, 0, S_FLOATING_POINT_ERROR)

    # 0x45ca65-0x45ca75: jump table dispatch on EBX-1 (bound 0x8a).
    # Each arm: strlen(local_28), then byte-group stores at the NUL index.
    if err == 1:
        p = _strlen0(local_28)
        _st(local_28, p, S_DOMAIN)          # dword "DOMA" + word "IN" + byte 0
        local_2c = 0x1839
    elif err == 2:
        p = _strlen0(local_28)
        _st(local_28, p, S_SING)            # dword "SING" + byte 0
        local_2c = 0x183a
    elif err == 3:
        p = _strlen0(local_28)
        _st(local_28, p, S_OVERFLOW)        # dword+dword+byte
        local_2c = 0x183b
    elif err == 4:
        p = _strlen0(local_28)
        _st(local_28, p, S_UNDERFLOW)       # dword+dword+word
        local_2c = 0x183c
    elif err == 5:
        p = _strlen0(local_28)
        _st(local_28, p, S_TLOSS)           # dword+word
        local_2c = 0x183d
    elif err == 6:
        p = _strlen0(local_28)
        _st(local_28, p, S_PLOSS)           # dword+word
        local_2c = 0x183e
    elif err == 0x81:
        p = _strlen0(local_28)
        _st(local_28, p, S_INVALID)         # dword "invali" + dword "d\0\0\0"
        local_2c = 0x17d5
    elif err == 0x82:
        p = _strlen0(local_28)
        _st(local_28, p, S_DENORMAL)        # dword+dword+byte
        local_2c = 0x17d6
    elif err == 0x83:
        p = _strlen0(local_28)
        _st(local_28, p, S_DIVIDE_BY_ZERO)  # dword x3 + word + byte
        local_2c = 0x17d7
    elif err == 0x84:
        p = _strlen0(local_28)
        _st(local_28, p, S_OVERFLOW_L)      # dword+dword+byte
        local_2c = 0x17d8
    elif err == 0x85:
        p = _strlen0(local_28)
        _st(local_28, p, S_UNDERFLOW_L)     # dword+dword+word
        local_2c = 0x17d9
    elif err == 0x86:
        p = _strlen0(local_28)
        _st(local_28, p, S_INEXACT)         # dword "inex" + dword "act\0"
        local_2c = 0x17da
    elif err == 0x88:
        p = _strlen0(local_28)
        _st(local_28, p, S_SQUARE_ROOT)     # dword x3
        local_2c = 0x17dc
    elif err == 0x8A:
        p = _strlen0(local_28)
        _st(local_28, p, S_STACK_OVERFLOW)  # dword x3 + word + byte
        local_2c = 0x17de
    elif err == 0x8B:
        p = _strlen0(local_28)
        _st(local_28, p, S_STACK_UNDERFLOW)  # dword x4
        local_2c = 0x17df
    # else: default arm (0x45cd6c): no append; local_2c stays UNRESOLVED
    # (native reads the uninitialized stack slot [ESP+0xc]).

    if err < 10:
        # 0x45cd70-0x45cd87: append " error" (dword " err" + word "or" +
        # byte 0) at the new NUL position.
        p = _strlen0(local_28)
        _st(local_28, p, S_ERROR)

    # 0x45cd89-0x45cd96: PUSH 0xf; PUSH &local_28; PUSH local_2c;
    # CALL 0x4576d0; ADD ESP,0xc
    # The clean shim's 4th formal (native &param_4 forwarded by reference)
    # has NO native push — its stack slot is uninitialized garbage.
    # UNRESOLVED: modelled as 0 (the shim only wraps it in a cell).
    error_report_severe_shim(local_2c, local_28, 0xF, 0)
    return None


# Backward-compatible native alias.
FUN_0045ca10 = math_error_report
