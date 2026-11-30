"""errors — FORRTL error reporting + stackwalk (deep-refactor step 16
merge, docs/refactor/ARCHITECTURE.md section 2.10).

This module merges the collision-free subset of the error/stackwalk
family (AST-verified: the only shared top-level name is the identical
pure helper _rd32 — no per-module cell mirrors, no mutable state, no
import cycles in the collapsed top-level import graph).  Each original
module docstring is kept verbatim as a bare string literal at the head
of its section; no statement was edited, reordered within a section,
or removed except the duplicated ``from __future__ import
annotations`` lines (only one may head a module).

The colliding siblings moved as individual package modules under
``pansym/runtime/forrtl/`` per the collision rule (PROGRESS.md open
questions): the central error formatter chain (FUN_00456760,
FUN_00456790, FUN_00456be0, FUN_00456d50, FUN_00457670, FUN_004576d0),
the imagehlp stackwalk family (FUN_00457710, FUN_00457b80,
FUN_00457c20, FUN_00457c80, FUN_00457d80, FUN_00457f20, FUN_00458570,
FUN_00458630), error_banner_dispatch (FUN_00458b30) and
forrtl_exception_filter (FUN_00447fb0) carry per-module mirrors that a
merge would unify (_KERNEL32_RESULT and KERNEL32 stub defs with
differing bodies, _ptr_add/_rd32 variants) or would close import
cycles through FUN_00456d50/FUN_00458630 in the collapsed top-level
import graph.  Every flat source module is now a module-alias
transition shim.
"""

from __future__ import annotations


# =====================================================================
# Section: FUN_00456cf0.py (moved verbatim; original docstring below)
# =====================================================================

"""stderr_stream_init_once (FUN_00456cf0) — FORRTL stderr-stream one-time
initialisation: guarded FORT0 environment lookup, wired into the stderr
FILE* cells (Pansym98.exe).

Native address range: 0x456cf0 .. 0x456d42 (exclusive end), 82 addresses,
8 basic blocks (Ghidra 12.2).
Native signature:  void FUN_00456cf0(void)   [cdecl]
Frame:             PUSH EBP; MOV EBP,ESP
Globals touched:   DAT_00607308 (0x607308), DAT_0060730c (0x60730c),
                   s_FORT0_00488fc4 (0x488fc4), DAT_00488fcc (0x488fcc),
                   DAT_0048a800 (0x48a800)
Calls:             FUN_0046e42e (0x46e42e, CRT getenv); FUN_0046f7ea
                   (0x46f7ea, crt_stderr_stream_wire)
Callers:           0x456be0 (report_os_error_message), 0x456d50
                   (forrtl_error_formatter)

Translation notes:
- Stderr-initialisation helper: one-time (g_stderr_init_done guard) FORT0
  getenv-style lookup through FUN_0046e42e; when set, crt_stderr_stream_wire
  wires it into g_stderr_config_cell / g_stderr_stream_ptr.  The reentrancy
  guard g_stderr_init_reentrancy is raised around the block and cleared on
  exit.
- g_stderr_stream_ptr is the stderr FILE* cell also used by
  report_os_error_message; it is module-level here and imported lazily by
  convention at runtime (the native storage is shared, not duplicated).
"""


from pansym.native.crt_getenv import FUN_0046e42e  # native 0x46e42e (CRT getenv)
from pansym.native.crt_stderr_stream_wire import crt_stderr_stream_wire  # native 0x46f7ea


class _Ref:
    """Opaque native address marker (string literal in .rdata)."""
    __slots__ = ("addr", "note")

    def __init__(self, addr: int, note: str = "") -> None:
        self.addr = addr
        self.note = note

    def __repr__(self) -> str:
        return f"_Ref(0x{self.addr:08x})"


# Module-level flag cells at their native addresses.
g_stderr_init_reentrancy = [0]   # DAT_00607308: raised around the init block
g_stderr_init_done = [0]         # DAT_0060730C: one-time init guard

S_FORT0 = _Ref(0x488FC4, "FORT0")
# stderr wiring cells (native data at 0x488fcc / 0x48a800).
g_stderr_config_cell = [None]    # DAT_00488FCC
g_stderr_stream_ptr = [None]     # DAT_0048A800


def stderr_stream_init_once() -> None:
    """Mirror of 0x456cf0..0x456d41."""
    if g_stderr_init_reentrancy[0] == 0:
        g_stderr_init_reentrancy[0] = 1
    if g_stderr_init_done[0] == 0:
        g_stderr_init_done[0] = 1
        iVar1 = FUN_0046e42e(S_FORT0)
        if iVar1 != 0:
            crt_stderr_stream_wire(iVar1, g_stderr_config_cell,
                                   g_stderr_stream_ptr)
    g_stderr_init_reentrancy[0] = 0
    return None


# Backward-compat alias: callers import the raw name.
FUN_00456cf0 = stderr_stream_init_once


# =====================================================================
# Section: FUN_00457e90.py (moved verbatim; original docstring below)
# =====================================================================

"""stackwalk_range_bsearch (FUN_00457e90) — binary search over a table of
{start, size} address-range records (0x10-byte stride) for the record whose
[start, start+size) range contains a given address; returns the record
pointer, or NULL when no record matches.

Native address range: 0x457e90 .. 0x457f1e (exclusive end), 142 addresses,
20 basic blocks (Ghidra 12.2).
Native signature:  uint * FUN_00457e90(uint param_1,uint *param_2,
                    uint param_3)   [cdecl, caller cleans]
Globals touched:   none.
Calls:             none.
Callers:           stackwalk_function_table_access (0x457c80).

Translation notes (facts preserved from the literal translation):
- Binary search over param_3 records of 0x10 bytes each laid out as
  {uint start; uint size;} at param_2, returning the record pointer whose
  [start, start+size) range contains param_1 (unsigned compares), or 0.
- Entry stride is 0x10 bytes (4 uints); _ptr_add/_ptr_sub take units of
  one uint (4 bytes), so native expressions like `puVar4 = puVar2 +
  uVar3 * 4` map verbatim to `_ptr_add(puVar2, uVar3 * 4)` and
  `puVar4 + -4` to `_ptr_sub(puVar4, 4)`.
- The redundant `if (param_1 < uVar3) goto LAB_00457edd;` after the
  inclusive-range hit test is dead (param_1 >= uVar3 already holds
  there) but kept for line-to-construct mapping; the asm confirms it
  (JNC 0x457eec / fallthrough ADD ECX,-0x10).
- The initial guard bVar1 is an unsigned compare (JA exit in asm):
  param_2 <= param_2 + param_3*0x10 - 0x10.
- Pointers are ("PTR", bytearray, off) cursors (module convention).
"""


def _ptr_add(p: tuple, n: int) -> tuple:
    """Advance an uint* cursor n elements (4 bytes each)."""
    if isinstance(p, tuple) and len(p) == 3 and p[0] == "PTR":
        return ("PTR", p[1], p[2] + n * 4)
    raise TypeError(f"UNRESOLVED pointer arithmetic on: {p!r}")


def _ptr_sub(p: tuple, n: int) -> tuple:
    if isinstance(p, tuple) and len(p) == 3 and p[0] == "PTR":
        return ("PTR", p[1], p[2] - n * 4)
    raise TypeError(f"UNRESOLVED pointer arithmetic on: {p!r}")


def _ptr_le(a: tuple, b: tuple) -> bool:
    # unsigned 32-bit compare (native CMP/JA on raw addresses)
    if isinstance(a, tuple) and isinstance(b, tuple):
        return (a[2] & 0xFFFFFFFF) <= (b[2] & 0xFFFFFFFF)
    raise TypeError(f"UNRESOLVED pointer compare: {a!r} {b!r}")


def _ptr_lt(a: tuple, b: tuple) -> bool:
    if isinstance(a, tuple) and isinstance(b, tuple):
        return (a[2] & 0xFFFFFFFF) < (b[2] & 0xFFFFFFFF)
    raise TypeError(f"UNRESOLVED pointer compare: {a!r} {b!r}")


def _rd32(p: tuple) -> int:
    if isinstance(p, tuple) and len(p) == 3 and p[0] == "PTR":
        return int.from_bytes(p[1][p[2]:p[2] + 4], "little")
    raise TypeError(f"UNRESOLVED dword read at: {p!r}")


# Canonical NULL pointer return value for this module (native 0x0).
NULL = ("PTR", (), 0)


def stackwalk_range_bsearch(param_1: int, param_2: tuple,
                            param_3: int) -> tuple:
    """Mirror of 0x457e90..0x457f1d.  Returns matching record ptr or NULL."""
    bVar1 = _ptr_le(param_2, _ptr_add(param_2, param_3 * 4 - 4))
    puVar2 = param_2
    param_2 = _ptr_add(param_2, param_3 * 4 - 4)
    if bVar1:
        while True:
            uVar5 = param_3 >> 1
            if uVar5 == 0:
                break
            uVar3 = uVar5
            if (param_3 & 1) == 0:
                uVar3 = uVar5 - 1
            puVar4 = _ptr_add(puVar2, uVar3 * 4)
            uVar3 = _rd32(puVar4)
            if param_1 < uVar3:
                # LAB_00457edd:
                param_2 = _ptr_sub(puVar4, 4)
                if (param_3 & 1) == 0:
                    uVar5 = uVar5 - 1
            else:
                if param_1 < _rd32(_ptr_add(puVar4, 1)) + uVar3:
                    return puVar4
                if param_1 < uVar3:
                    # LAB_00457edd (kept for construct mapping; dead)
                    param_2 = _ptr_sub(puVar4, 4)
                    if (param_3 & 1) == 0:
                        uVar5 = uVar5 - 1
                else:
                    puVar2 = _ptr_add(puVar4, 4)
            param_3 = uVar5
            if _ptr_lt(param_2, puVar2):
                return NULL
        if (param_3 != 0 and _rd32(puVar2) <= param_1
                and param_1 < _rd32(_ptr_add(puVar2, 1)) + _rd32(puVar2)):
            return puVar2
    return NULL


# Backward-compatible native aliases.
FUN_00457e90 = stackwalk_range_bsearch


# =====================================================================
# Section: FUN_00458290.py (moved verbatim; original docstring below)
# =====================================================================

"""exception_context_dump (FUN_00458290) — exception-record CONTEXT dumper:
appends the "Hex Dump Of Exception Record Context Information" banner to
the message buffer, then sprintf's one section per ContextFlags bit —
control/status registers (0x1), integer registers (0x2), segment registers
(0x4), floating-point control/status plus the eight 80-bit RegisterArea
pairs (0x8) — and terminates with a "\n" word over the final NUL
(Pansym98.exe FORRTL stack-trace support).

Native address range: 0x458290 .. 0x458563 (exclusive end), 723 addresses,
29 basic blocks (Ghidra 12.2).
Native signature:  undefined4 FUN_00458290(byte *param_1,char *param_2)
                    [cdecl]
Frame:             PUSH EBP; MOV EBP,ESP; PUSH EBX/ESI/EDI
Globals touched:   DAT_00489a0c (0x489a0c, word 0x000a final separator),
                   string literals at 0x489538..0x489a0b
Calls:             crt_sprintf1 (0x46ec3d, CRT sprintf)
Callers:           stack_trace_emit_imagehlp (0x457710)

Translation notes (facts preserved from the literal translation):
- Exception-record context dumper (CONTEXT record at param_1, message
  buffer at param_2).  Returns 0 immediately when the ContextFlags dword
  at param_1+0 is 0.
- Appends the 53-byte (0xd dwords + 1 byte) banner
  "\nHex Dump Of Exception Record Context Information:\n\n" at 0x489538 to
  the end of param_2, then dumps one sprintf section per ContextFlags bit:
  bit 0 (0x1) control/status registers, bit 1 (0x2) integer registers,
  bit 2 (0x4) segment registers, bit 3 (0x8) floating-point control/status
  and the eight 80-bit RegisterArea pairs (MOVSX word + two dwords each).
- After the last section the word 0x000a from 0x489a0c is written over the
  terminating NUL ("\n" + NUL); no separate terminator byte write exists.
- All string literals were read verbatim from the binary (PE section read;
  file offset == VA - 0x400000 in .data) and are embedded below.
- The cursor re-scans after each sprintf are the native while (*c) advance
  loops (asm 0x458348/0x4583bf/0x45841e/0x45853a blocks).
"""


from pansym.native.crt_sprintf1 import crt_sprintf1  # native 0x46ec3d (CRT sprintf)


def _i32(x: int) -> int:
    """Wrap to signed 32-bit, modelling x86 32-bit register arithmetic."""
    x &= 0xFFFFFFFF
    return x - 0x100000000 if x & 0x80000000 else x


def _u32(x: int) -> int:
    """Unsigned 32-bit view of a value."""
    return x & 0xFFFFFFFF


def _buf_base(p):
    """Normalize a ("PTR", buf, off) tuple / raw bytearray to (buf, off).

    Accepts both the 3-tuple ("PTR", buf, off) cursor shape and the
    bare (buf, off) 2-tuple."""
    if isinstance(p, tuple):
        if len(p) >= 3 and p[0] == "PTR":
            return p[1], p[2]
        return p[0], p[1]
    return p, 0


def _strlen(cur) -> int:
    """Native SCASB strlen idiom."""
    buf, off = _buf_base(cur)
    n = 0
    while buf[off + n] != 0:
        n += 1
    return n


def _g16s(buf: bytearray, off: int) -> int:
    """Sign-extended native word load (MOVSX)."""
    v = buf[off] | (buf[off + 1] << 8)
    return v - 0x10000 if v & 0x8000 else v


def _g32(buf: bytearray, off: int) -> int:
    return _i32(int.from_bytes(buf[off:off + 4], "little"))


def _p16(buf: bytearray, off: int, val: int) -> None:
    v = val & 0xFFFF
    buf[off] = v & 0xFF
    buf[off + 1] = (v >> 8) & 0xFF


# --- string literals (read verbatim from the binary).
S_HEXDUMP_00489538 = b"\nHex Dump Of Exception Record Context Information:\n\n\x00"
S_EBP_00489570 = b"  EBP:  \x00"
S_ESP_0048957C = b"  ESP:  \x00"
S_SS_00489588 = b"  SS:   \x00"
S_EIP_00489594 = b"  EIP:  \x00"
S_CS_004895A0 = b"CS:  \x00"
S_EFLAGS_004895A8 = b"EFlags:  \x00"
S_CTX_CONTROL_004895B4 = (
    b"Exception Context:  Processor Control and Status Registers.\x00"
)
S_FMT_CONTROL_004895F0 = (
    b"%s\n\n%s%8.8lX\n%s%8.8lX%s%8.8lX%s%8.8lX%s%8.8lX%s%8.8lX\n\n\x00"
)
S_EDI_00489628 = b"  EDI:  \x00"
S_ESI_00489634 = b"ESI: \x00"
S_EDX_0048963C = b"  EDX:  \x00"
S_ECX_00489648 = b"  ECX:  \x00"
S_EBX_00489654 = b"  EBX:  \x00"
S_EAX_00489660 = b"EAX: \x00"
S_CTX_INT_00489668 = b"Exception Context:  Processor Integer Registers.\x00"
S_FMT_INT_0048969C = (
    b"%s\n\n%s%8.8lX%s%8.8lX%s%8.8lX%s%8.8lX\n%s%8.8lX%s%8.8lX\n\n\x00"
)
S_GS_004896D4 = b"  GS:   \x00"
S_FS_004896E0 = b"  FS:   \x00"
S_ES_004896EC = b"  ES:   \x00"
S_DS_004896F8 = b"DS:  \x00"
S_CTX_SEG_00489700 = b"Exception Context:  Processor Segment Registers.\x00"
S_FMT_SEG_00489734 = b"%s\n\n%s%8.8lX%s%8.8lX%s%8.8lX%s%8.8lX\n\n\x00"
S_RA70_0048975C = b"  RegisterArea[70]:  \x00"
S_RA60_00489774 = b"RegisterArea[60]:  \x00"
S_RA50_00489788 = b"  RegisterArea[50]:  \x00"
S_RA40_004897A0 = b"RegisterArea[40]:  \x00"
S_RA30_004897B4 = b"  RegisterArea[30]:  \x00"
S_RA20_004897CC = b"RegisterArea[20]:  \x00"
S_RA10_004897E0 = b"  RegisterArea[10]:  \x00"
S_RA00_004897F8 = b"RegisterArea[00]:  \x00"
S_CTX_FPREG_0048980C = b"Exception Context:  Floating Point RegisterArea.\x00"
S_CR0_00489840 = b"  Cr0NpxState:    \x00"
S_TAGWORD_00489854 = b"TagWord:      \x00"
S_DATASEL_00489864 = b"  DataSelector:  \x00"
S_ERRORSEL_00489878 = b"  ErrorSelector:  \x00"
S_STATUSWORD_0048988C = b"StatusWord:   \x00"
S_DATAOFF_0048989C = b"  DataOffset:    \x00"
S_ERROROFF_004898B0 = b"  ErrorOffset:    \x00"
S_CONTROLWORD_004898C4 = b"ControlWord:  \x00"
S_CTX_FPCONTROL_004898D4 = (
    b"Exception Context:  Floating Point Control and Status Registers.\x00"
)
S_FMT_FLOAT_00489918 = (
    b"%s\n\n%s%8.8lX%s%8.8lX%s%8.8lX\n"
    b"%s%8.8lX%s%8.8lX%s%8.8lX\n"
    b"%s%8.8lX%s%8.8lX%s%8.8lX\n"
    b"%s%8.8lX%s%8.8lX%s%8.8lX\n\n"
    b"%s\n\n"
    b"%s%4.4hX%8.8lX%8.8lX%s%4.4hX%8.8lX%8.8lX\n"
    b"%s%4.4hX%8.8lX%8.8lX%s%4.4hX%8.8lX%8.8lX\n"
    b"%s%4.4hX%8.8lX%8.8lX%s%4.4hX%8.8lX%8.8lX\n"
    b"%s%4.4hX%8.8lX%8.8lX%s%4.4hX%8.8lX%8.8lX\n\x00"
)
# word at 0x489a0c = 0x000a
DAT_00489A0C_WORD = 0x000A


def exception_context_dump(param_1, param_2) -> int:
    """Mirror of 0x458290..0x458562 (see docstring)."""
    pbVar2 = param_1  # native EBX (context record base)
    cbuf, coff = _buf_base(param_1)
    if _g32(cbuf, coff) == 0:  # ContextFlags
        return 0
    pbuf, poff = _buf_base(param_2)
    param_1_cur = (pbuf, poff)
    if pbuf[poff] != 0:
        while True:
            param_1_cur = (pbuf, param_1_cur[1] + 1)
            if pbuf[param_1_cur[1]] == 0:
                break
    # append 0xd dwords + 1 byte from 0x489538 (53 bytes, NUL included)
    d = param_1_cur[1]
    for _i in range(0xD):
        pbuf[d:d + 4] = S_HEXDUMP_00489538[_i * 4:_i * 4 + 4]
        d += 4
    pbuf[d] = S_HEXDUMP_00489538[0x34]
    param_1_cur = (pbuf, d + 1)
    if pbuf[param_1_cur[1]] != 0:
        while True:
            param_1_cur = (pbuf, param_1_cur[1] + 1)
            if pbuf[param_1_cur[1]] == 0:
                break
    if (cbuf[coff] & 1) != 0:
        crt_sprintf1(
            param_1_cur, S_FMT_CONTROL_004895F0, S_CTX_CONTROL_004895B4,
            S_EFLAGS_004895A8, _g32(cbuf, coff + 0xC0), S_CS_004895A0,
            _g32(cbuf, coff + 0xBC), S_EIP_00489594, _g32(cbuf, coff + 0xB8),
            S_SS_00489588, _g32(cbuf, coff + 200), S_ESP_0048957C,
            _g32(cbuf, coff + 0xC4), S_EBP_00489570, _g32(cbuf, coff + 0xB4))
        while pbuf[param_1_cur[1]] != 0:
            param_1_cur = (pbuf, param_1_cur[1] + 1)
    if (cbuf[coff] & 2) != 0:
        crt_sprintf1(
            param_1_cur, S_FMT_INT_0048969C, S_CTX_INT_00489668,
            S_EAX_00489660, _g32(cbuf, coff + 0xB0), S_EBX_00489654,
            _g32(cbuf, coff + 0xA4), S_ECX_00489648, _g32(cbuf, coff + 0xAC),
            S_EDX_0048963C, _g32(cbuf, coff + 0xA8), S_ESI_00489634,
            _g32(cbuf, coff + 0xA0), S_EDI_00489628, _g32(cbuf, coff + 0x9C))
        while pbuf[param_1_cur[1]] != 0:
            param_1_cur = (pbuf, param_1_cur[1] + 1)
    if (cbuf[coff] & 4) != 0:
        crt_sprintf1(
            param_1_cur, S_FMT_SEG_00489734, S_CTX_SEG_00489700,
            S_DS_004896F8, _g32(cbuf, coff + 0x98), S_ES_004896EC,
            _g32(cbuf, coff + 0x94), S_FS_004896E0, _g32(cbuf, coff + 0x90),
            S_GS_004896D4, _g32(cbuf, coff + 0x8C))
        while pbuf[param_1_cur[1]] != 0:
            param_1_cur = (pbuf, param_1_cur[1] + 1)
    if (cbuf[coff] & 8) != 0:
        crt_sprintf1(
            param_1_cur, S_FMT_FLOAT_00489918, S_CTX_FPCONTROL_004898D4,
            S_CONTROLWORD_004898C4, _g32(cbuf, coff + 0x1C),
            S_ERROROFF_004898B0, _g32(cbuf, coff + 0x28),
            S_DATAOFF_0048989C, _g32(cbuf, coff + 0x30),
            S_STATUSWORD_0048988C, _g32(cbuf, coff + 0x20),
            S_ERRORSEL_00489878, _g32(cbuf, coff + 0x2C),
            S_DATASEL_00489864, _g32(cbuf, coff + 0x34),
            S_TAGWORD_00489854, _g32(cbuf, coff + 0x24),
            S_CR0_00489840, _g32(cbuf, coff + 0x88),
            S_CTX_FPREG_0048980C, S_RA00_004897F8, _g16s(cbuf, coff + 0x40),
            _g32(cbuf, coff + 0x3C), _g32(cbuf, coff + 0x38),
            S_RA10_004897E0, _g16s(cbuf, coff + 0x4A), _g32(cbuf, coff + 0x46),
            _g32(cbuf, coff + 0x42), S_RA20_004897CC, _g16s(cbuf, coff + 0x54),
            _g32(cbuf, coff + 0x50), _g32(cbuf, coff + 0x4C),
            S_RA30_004897B4, _g16s(cbuf, coff + 0x5E), _g32(cbuf, coff + 0x5A),
            _g32(cbuf, coff + 0x56), S_RA40_004897A0, _g16s(cbuf, coff + 0x68),
            _g32(cbuf, coff + 0x64), _g32(cbuf, coff + 0x60),
            S_RA50_00489788, _g16s(cbuf, coff + 0x72), _g32(cbuf, coff + 0x6E),
            _g32(cbuf, coff + 0x6A), S_RA60_00489774, _g16s(cbuf, coff + 0x7C),
            _g32(cbuf, coff + 0x78), _g32(cbuf, coff + 0x74),
            S_RA70_0048975C, _g16s(cbuf, coff + 0x86), _g32(cbuf, coff + 0x82),
            _g32(cbuf, coff + 0x7E))
        while pbuf[param_1_cur[1]] != 0:
            param_1_cur = (pbuf, param_1_cur[1] + 1)
    # write the word 0x000a from 0x489a0c over the terminating NUL
    _p16(pbuf, param_1_cur[1], DAT_00489A0C_WORD)
    return 0


# Backward-compatible native aliases.
FUN_00458290 = exception_context_dump


# =====================================================================
# Section: FUN_00458ad0.py (moved verbatim; original docstring below)
# =====================================================================

"""incremental_link_probe (FUN_00458ad0) — incrementally-linked-image probe:
reads the byte at dword[param_1+0xc] + param_2; when it is 0xcc (an
int3 pad byte), skips a bounded run of 0xcc bytes (at most dword[param_1+8]
bytes total, stopping at the first non-0xcc); returns true iff the run did
not hit the bound and the current byte is 0xe9 (a near jmp — the
incremental-link thunk marker).

Native address range: 0x458ad0 .. 0x458b13 (exclusive end), 67 addresses,
7 basic blocks (Ghidra 12.2).
Native signature:  bool FUN_00458ad0(int param_1,int param_2)
                   [cdecl, caller cleans]
Globals touched:   none.
Calls:             none.
Callers:           codeview_symbol_resolve (0x458630).

Translation notes (facts preserved from the literal translation):
- Byte probe at char*(dword[param_1+0xc] + param_2).  If the first byte
  is 0xcc (-0x34 signed char), a bounded run of 0xcc bytes is skipped:
  at most dword[param_1+8] bytes total, stopping at the first non-0xcc.
- After the (possible) skip, the result is true iff the run did not hit
  the bound and the current byte is 0xe9 (-0x17 signed char); otherwise
  false.  Signed-char comparisons are rendered masked to 8 bits.
- param_1 fields are read from a ("PTR", bytearray, off) cursor; the
  probed byte stream is a module-level flat memory dict keyed by
  absolute address.  Unmapped reads raise UNRESOLVED.
"""


# Flat memory model for byte reads at absolute addresses.
_MEM8: dict[int, int] = {}


def _rd8(addr: int) -> int:
    if addr not in _MEM8:
        raise KeyError(f"UNRESOLVED byte read at {addr:#x}")
    return _MEM8[addr]


def _rd32(p: tuple) -> int:
    if isinstance(p, tuple) and len(p) == 3 and p[0] == "PTR":
        return int.from_bytes(p[1][p[2]:p[2] + 4], "little")
    raise TypeError(f"UNRESOLVED dword read at: {p!r}")


def incremental_link_probe(param_1: tuple, param_2: int) -> bool:
    """Mirror of 0x458ad0..0x458b12.  Returns True/False."""
    uVar3 = 0
    pcVar2 = _rd32(("PTR", param_1[1], param_1[2] + 0xC)) + param_2
    if (_rd8(pcVar2) & 0xFF) == (-0x34 & 0xFF):
        while True:
            if (_rd32(("PTR", param_1[1], param_1[2] + 8))
                    & 0xFFFFFFFF) <= uVar3:
                break
            pcVar1 = pcVar2 + 1
            pcVar2 = pcVar2 + 1
            uVar3 = uVar3 + 1
            if (_rd8(pcVar1) & 0xFF) != (-0x34 & 0xFF):
                break
    if uVar3 < _rd32(("PTR", param_1[1], param_1[2] + 8)) & 0xFFFFFFFF:
        return (_rd8(pcVar2) & 0xFF) == (-0x17 & 0xFF)
    return False


# Backward-compatible native aliases.
FUN_00458ad0 = incremental_link_probe


# =====================================================================
# Section: FUN_00458b20.py (moved verbatim; original docstring below)
# =====================================================================

"""trace_stream_locate_stub (FUN_00458b20) — stubbed-out .trace stream
locator: native body is XOR EAX,EAX; RET — always returns 0, so the
caller (codeview_symbol_resolve) falls to its "Unknown" symbol fill.

Native address range: 0x458b20 .. 0x458b23 (exclusive end), 3 addresses,
1 basic block (Ghidra 12.2).
Native signature:  undefined4 FUN_00458b20(void)   [cdecl, RET 0]
Globals touched:   none.
Calls:             none.
Callers:           codeview_symbol_resolve (0x458630).

Translation notes (facts preserved from the literal translation):
- Stub: XOR EAX,EAX; RET — returns 0.
"""


def trace_stream_locate_stub(_ignored_cell=None) -> int:
    """Mirror of 0x458b20..0x458b22.  Returns 0.

    The native signature is FUN_00458b20(void); the optional
    _ignored_cell parameter only absorbs the caller-side (&local_8)
    cursor cell of the literal translation, which the native stub
    never receives.
    """
    return 0


# Backward-compatible native aliases.
FUN_00458b20 = trace_stream_locate_stub


# =====================================================================
# Section: FUN_00458c60.py (moved verbatim; original docstring below)
# =====================================================================

"""pe_subsystem_query (FUN_00458c60) — PE image subsystem probe: reads the
Subsystem word (PE+0x44) of the Pansym98.exe image header when the
optional-header magic at PE+0x18 is 0x10b (PE32); returns 0xffffffff
otherwise.  The result discriminates GUI (2) from console (3) runs; the
sole caller is error_banner_dispatch (0x458b30), which shows a MessageBoxA
banner only when this returns 2 (Pansym98.exe FORRTL diagnostics).

Native address range: 0x458c60 .. 0x458c85 (exclusive end), 37 addresses,
4 basic blocks (Ghidra 12.2).
Native signature:  uint FUN_00458c60(void)   [cdecl]
Frame:             none (leaf; args to callee pushed on caller frame)
Globals touched:   module image header of Pansym98.exe itself
                   (e_lfanew dword at image+0x3c, optional-header magic
                   word at PE+0x18, Subsystem word at PE+0x44)
Calls:             KERNEL32.GetModuleHandleA via IAT [0x47a074]
Callers:           0x458b30 (error_banner_dispatch)

Translation notes (facts preserved from the literal translation):
- Returns the PE Subsystem word (PE+0x44) when the optional-header magic
  at PE+0x18 is 0x10b (PE32); returns 0xffffffff otherwise.  The Ghidra
  pseudocode renders the same addressing through HMODULE array
  arithmetic; the disassembly ([hmod+0x3c] -> PE header, word [pe+0x18],
  word [pe+0x44]) is followed.
- GetModuleHandleA(0) returns the image base of Pansym98.exe itself
  (0x400000), so the header fields are static facts of this binary and
  were read verbatim from the file (e_lfanew = 0xd8, magic = 0x10b,
  Subsystem = 0) and embedded below.
- KERNEL32 stub follows the FUN_00476d28 convention: GetModuleHandleA
  returns a configured placeholder (0x400000 here so the header path is
  exercised); set it to 0 to model a failure run.
"""


_KERNEL32_RESULT = {"GetModuleHandleA": 0x400000}


def _KERNEL32_GetModuleHandleA(lpModuleName: int) -> int:
    """KERNEL32.GetModuleHandleA via IAT [0x47a074]; placeholder stub."""
    return _KERNEL32_RESULT["GetModuleHandleA"]


# Pansym98.exe image header values (read verbatim from the file):
# e_lfanew at image+0x3c, optional-header magic at PE+0x18, Subsystem at
# PE+0x44.
_IMAGE_BASE = 0x400000
_E_LFANEW = 0xD8          # dword at image+0x3c
_OPT_MAGIC = 0x010B       # word at PE+0x18
_SUBSYSTEM = 0x0          # word at PE+0x44


def pe_subsystem_query() -> int:
    """Mirror of 0x458c60..0x458c84 (see docstring)."""
    hmod = _KERNEL32_GetModuleHandleA(0)
    if hmod == 0:
        # native would deref a null handle; modelled as the not-PE path
        return 0xFFFFFFFF
    pe = _E_LFANEW if hmod == _IMAGE_BASE else None
    if pe is None:
        raise NotImplementedError(
            "UNRESOLVED: GetModuleHandleA returned an unmodelled image base"
        )
    if _OPT_MAGIC == 0x10B:
        return _SUBSYSTEM
    return 0xFFFFFFFF


# Backward-compatible native aliases.
FUN_00458c60 = pe_subsystem_query


# =====================================================================
# Section: FUN_00458c90.py (moved verbatim; original docstring below)
# =====================================================================

"""self_return_address_probe (FUN_00458c90) — stack-introspection leaf:
returns its own return address (the dword above the saved EBP on the
stack).  Used by stack-walk callers as an address-within-self anchor
(Pansym98.exe FORRTL support).

Native address range: 0x458c90 .. 0x458ca7 (exclusive end), 23 addresses,
1 basic block (Ghidra 12.2).
Native signature:  undefined4 FUN_00458c90(void)   [cdecl]
Globals touched:   none.
Calls:             none.
Callers:           0x457710.

Translation notes (facts preserved from the literal translation):
- Frame prologue saves EBP into [EBP-4]; EAX = [[EBP-4]] = saved EBP;
  EAX = dword[EAX+4] = the caller's return address (dword above the
  saved EBP on the stack).  The function therefore returns its own
  return address.  Ghidra renders this as `return unaff_retaddr;`.
- The actual return address is caller/stack-state dependent and is not
  recoverable statically; the symbolic sentinel below is returned
  instead (UNRESOLVED-by-construction).
"""


# Symbolic stand-in for the native return address this function yields.
UNAFF_RETADDR = ("UNRESOLVED_RETURN_ADDRESS",)


def self_return_address_probe():
    """Mirror of 0x458c90..0x458ca6.  Returns its own return address."""
    saved_ebp_cell = "EBP"    # MOV dword ptr [EBP + -0x4],EBP
    eax = saved_ebp_cell      # MOV EAX,dword ptr [EBP + -0x4]
    unaff_retaddr = eax       # MOV EAX,dword ptr [EAX + 0x4] (stack read)
    return UNAFF_RETADDR      # native: caller's return address (UNRESOLVED)


# Backward-compatible native aliases.
FUN_00458c90 = self_return_address_probe
