"""init — FORRTL runtime init/exit support (deep-refactor step 16
merge, docs/refactor/ARCHITECTURE.md sections 2.1 and 2.12).

One-time-init guards, runtime message fetch, the exit-handler drain
and the condition-message emitter.  This module merges the
collision-free subset of the init/exit family (AST-verified: the only
shared top-level name is the identical pure helper _r32 — no
per-module cell mirrors, no mutable state, no import cycles in the
collapsed top-level import graph).  Each original module docstring is
kept verbatim as a bare string literal at the head of its section; no
statement was edited, reordered within a section, or removed except
the duplicated ``from __future__ import annotations`` lines (only one
may head a module).

The colliding siblings moved as individual package modules under
``pansym/runtime/forrtl/`` per the collision rule (PROGRESS.md open
questions): forrtl_runtime_init (FUN_00447ba0) and
command_line_to_argv (FUN_00447d50) share the DAT_026C8208 mutable
mirror; console_control_handler (FUN_00447f00),
check_pentium_fdiv_flaw (FUN_00448d90), unit_mgmt_once_init
(FUN_00448e20), exit_handlers_once_init (FUN_00448ee0) and
once_guard_run (FUN_00448f40) would close import cycles through
FUN_0045c490/FUN_00456d50 in the collapsed top-level import graph.
Every flat source module is now a module-alias transition shim.
"""

from __future__ import annotations


# =====================================================================
# Section: FUN_00448e00.py (moved verbatim; original docstring below)
# =====================================================================

"""save_flag_clear_unless_code3 (FUN_00448e00) — readable translation of
Pansym98.exe code at 0x448e00.

Native: 0x448e00 .. 0x448e1e (exclusive end), 30 addresses, 3 basic
blocks (Ghidra 12.2).  Caller: 0x4018c8 (startup init sequence).

Translation notes:
- Saves the dword global @ 0x603ff8 and clears it unless *param_1 == 3
  (asm verified: CMP dword [ECX],3 / JZ keep); returns the saved value.
- UNRESOLVED: the purpose of the 0x603ff8 flag (and of the magic value
  3) is not evidenced anywhere in the recovered modules; the structural
  behaviour above is asm-verified, nothing more is inferred.
"""


# @ 0x603ff8 — saved-and-conditionally-cleared runtime flag dword.
flag_603ff8 = [0]


def save_flag_clear_unless_code3(param_1) -> int:
    """Mirror of 0x448e00..0x448e1d.

    Returns the previous value of flag_603ff8; clears the flag unless
    *param_1 == 3.
    """
    saved = flag_603ff8[0]
    if param_1[0] != 3:
        flag_603ff8[0] = 0
    return saved


FUN_00448e00 = save_flag_clear_unless_code3  # legacy native alias


# =====================================================================
# Section: FUN_00448e80.py (moved verbatim; original docstring below)
# =====================================================================

"""clear_dword_slot (FUN_00448e80) — readable translation of
Pansym98.exe code at 0x448e80.

Native: 0x448e80 .. 0x448e8e (exclusive end), 14 addresses, 1 basic
block (Ghidra 12.2).  Callers: -.  Callees: -.

Single store: *param_1 = 0 (asm verified).  Exported code target; the
raw translation records no direct callers in the index.
"""


def clear_dword_slot(param_1) -> None:
    """Mirror of 0x448e80..0x448e8d: *param_1 = 0."""
    param_1[0] = 0
    return


FUN_00448e80 = clear_dword_slot  # legacy native alias


# =====================================================================
# Section: FUN_00448e90.py (moved verbatim; original docstring below)
# =====================================================================

"""walk_descriptor_table (FUN_00448e90) — readable translation of
Pansym98.exe code at 0x448e90.

Native: 0x448e90 .. 0x448eda (exclusive end), 74 addresses, 8 basic
blocks (Ghidra 12.2).  Callers: -.  Callees: - (indirect call through
param_3).

Descriptor-table walker: for each of param_2 records (stride 4 dwords,
first record at param_1+0xc i.e. dword index 3), calls param_3(iVar2)
exactly *record.count times, advancing iVar2 by record.step each call.
iVar2 starts at record.base_plus + record.base_minus
(= piVar3[-1] + piVar3[-3], asm verified).
"""


def walk_descriptor_table(param_1, param_2, param_3) -> None:
    """Mirror of 0x448e90..0x448ed9.

    param_1: dword list whose records start at dword index 3, each
             record 4 dwords wide [base_minus, step, base_plus, count].
    param_2: record count.
    param_3: one-argument callable invoked with the running cursor.
    """
    if 0 < param_2:
        rec = 3                      # dword index of param_1 + 0xc (first record)
        while True:
            cursor = param_1[rec - 1] + param_1[rec - 3]
            i = 0
            if 0 < param_1[rec]:
                while True:
                    param_3(cursor)
                    cursor = cursor + param_1[rec - 2]
                    i = i + 1
                    if not (i < param_1[rec]):
                        break
            rec = rec + 4
            param_2 = param_2 + -1
            if param_2 == 0:
                break
    return


FUN_00448e90 = walk_descriptor_table  # legacy native alias


# =====================================================================
# Section: FUN_00448f80.py (moved verbatim; original docstring below)
# =====================================================================

"""fetch_runtime_message (FUN_00448f80) — readable translation of
Pansym98.exe code at 0x448f80.

Native: 0x448f80 .. 0x449010 (exclusive end), 144 addresses, 13 basic
blocks (Ghidra 12.2).  Caller: 0x4018c8.  Callees: - (builtin_strncpy/
STOSD inlined).

Message-table lookup + copy: indexes the message table @ 0x26c820c (entry
count @ 0x26c8208) by *param_1, copies the message into param_2 (char
list, max param_3 chars, '\\0'-terminated source stops the copy with the
NUL stored but the running index NOT incremented — asm 0x448fb0-0x448fc0
verified), then pads the remainder with spaces (STOSD "    " groups of 4
+ STOSB singles).  *param_4 receives the source length (~(ushort)iVar4 - 1
idiom = strlen) or -1 on bad index.  Chars are modelled as 1-char
strings, buffers as lists.

Table globals: the cells 0x26c8208/0x26c820c are shared with the
command-line argv build (see command_line_to_argv, FUN_00447d50); the
scratch-name/message driver reuses the same cells later in startup, so
they are imported (not redefined) here to keep one shared state.
"""


from pansym.runtime.forrtl.command_line_to_argv import (  # shared cells @ 0x26c8208 / 0x26c820c
    g_scratch_name_count,
    g_scratch_name_table,
)


def fetch_runtime_message(param_1, param_2, param_3, param_4) -> None:
    """Mirror of 0x448f80..0x44900f.

    param_1: one-element list holding the message number.
    param_2: destination char list (at least param_3 elements).
    param_3: destination capacity in chars.
    param_4: one-element list receiving the source length, or -1 on a
             bad index (may be None).
    """
    iVar6 = 0
    sVar2 = param_1[0]
    if (sVar2 < 0) or (g_scratch_name_count[0] <= sVar2):
        if param_4 is not None:
            param_4[0] = -1
    else:
        entry = g_scratch_name_table[0][sVar2]
        # command_line_to_argv (FUN_00447d50) stores argv entries as
        # [char_list, start_index] cursor pairs into one shared buffer;
        # resolve the cursor to the NUL-terminated char view.
        if (isinstance(entry, list) and len(entry) == 2
                and isinstance(entry[0], list)
                and isinstance(entry[1], int)):
            pcVar7 = entry[0][entry[1]:]
        else:
            pcVar7 = entry
        if 0 < param_3:
            while True:
                cVar1 = pcVar7[iVar6]   # pcVar3[(int)pcVar7-(int)param_2]
                param_2[iVar6] = cVar1
                if cVar1 == '\0':
                    break
                iVar6 = iVar6 + 1
                if not (iVar6 < param_3):
                    break
        if param_4 is not None:
            iVar4 = -1
            idx = 0
            while True:
                if iVar4 == 0:
                    break
                iVar4 = iVar4 + -1
                cVar1 = pcVar7[idx]
                idx = idx + 1
                if cVar1 == '\0':
                    break
            param_4[0] = (~(iVar4 & 0xffff) & 0xffff) - 1
    if iVar6 < param_3:
        uVar5 = (param_3 - iVar6) >> 2
        pcVar7_idx = iVar6
        while uVar5 != 0:
            uVar5 = uVar5 - 1
            # builtin_strncpy(dst, "    ", 4) — one STOSD
            param_2[pcVar7_idx] = ' '
            param_2[pcVar7_idx + 1] = ' '
            param_2[pcVar7_idx + 2] = ' '
            param_2[pcVar7_idx + 3] = ' '
            pcVar7_idx = pcVar7_idx + 4
        uVar5 = (param_3 - iVar6) & 3
        while uVar5 != 0:
            uVar5 = uVar5 - 1
            param_2[pcVar7_idx] = ' '
            pcVar7_idx = pcVar7_idx + 1
    return


FUN_00448f80 = fetch_runtime_message  # legacy native alias


# =====================================================================
# Section: FUN_00449010.py (moved verbatim; original docstring below)
# =====================================================================

"""buffers_equal_with_fill (FUN_00449010) — readable translation of
Pansym98.exe code at 0x449010.

Native address range: 0x449010 .. 0x44904c (exclusive end), 60 addresses,
13 basic blocks (Ghidra 12.2).  Caller: 0x4018c8.  Callees: - (REPE CMPSB
/ LODSB inlined).

__thiscall counted-buffer compare helper:  ECX(this) = len_a = length of
buffer A (unaff_ESI), EAX = len_b = length of buffer B (unaff_EDI), stack
char = fill_char.  Compares min(len_a, len_b) bytes of A vs B (REPE CMPSB);
on prefix equality, the tail |len_a - len_b| bytes of the LONGER buffer
must all equal fill_char (LODSB loop).  Returns 1 on full match, 0
otherwise.  Verified against asm:  JA at entry picks min;  JC 0x449044
selects the len_a < len_b arm (ESI cursor kept);  the len_a >= len_b arm
does MOV ESI,EDI (0x449044) so the A-side tail is checked;  mismatch exits
via XOR EAX,EAX (return 0).  NOTE: Ghidra places the cursor-swap
(`unaff_EDI = unaff_ESI`) in the len_a > len_b arm, while the asm's
JC 0x449044 (len_a < len_b) arm holds the MOV ESI,EDI;  both renderings
check the tail of the LONGER buffer (asm reads [ESI] via LODSB),  which is
what is modelled here (tail_buf switch).

Supersedes the speculative pre-alias `io_open_unit` — the asm evidence
(buffer-compare loops, no unit control block access) contradicts it.
"""


def buffers_equal_with_fill(len_a: int, len_b: int, buf_a, buf_b,
                            fill_char: int) -> int:
    """Mirror of 0x449010..0x44904b.

    buf_a / buf_b: char sequences cursored by the native ESI / EDI
    registers.  fill_char: the byte the shorter buffer is conceptually
    padded with.  Returns 1 on full match, 0 otherwise.
    """
    cur_a = 0                         # native unaff_ESI cursor into buf_a
    cur_b = 0                         # native unaff_EDI cursor into buf_b
    remaining = len_a
    if len_b <= len_a:
        remaining = len_b             # JA at entry picks min (asm-verified)
    if remaining != 0:
        equal = True
        while True:                   # REPE CMPSB over min(len_a, len_b)
            if remaining == 0:
                break
            remaining = remaining - 1
            nxt_a = cur_a + 1
            nxt_b = cur_b + 1
            equal = buf_a[cur_a] == buf_b[cur_b]
            cur_a = nxt_a
            cur_b = nxt_b
            if not equal:
                break
        if not equal:
            return 0                  # native XOR EAX,EAX
    # Prefix equal:  the |len_a - len_b| tail bytes of the LONGER buffer
    # must all equal fill_char (LODSB loop).
    tail_idx = cur_b
    tail_buf = buf_b
    if len_a != len_b:
        if len_a < len_b:
            tail_len = len_b - len_a
        else:
            tail_len = len_a - len_b
            tail_idx = cur_a          # native MOV ESI,EDI (0x449044)
            tail_buf = buf_a          # cursor now walks buffer A
        while True:
            if tail_buf[tail_idx] != fill_char:
                return 0
            tail_len = tail_len + -1
            tail_idx = tail_idx + 1
            if tail_len == 0:
                break
    return 1


FUN_00449010 = buffers_equal_with_fill  # legacy native alias


# =====================================================================
# Section: FUN_0045c250.py (moved verbatim; original docstring below)
# =====================================================================

"""forrtl_exit_handler_drain (FUN_0045c250) — FORRTL exit-handler drain loop
(for_exit_handler.c), in Pansym98.exe.

Native address range: 0x45c250 .. 0x45c3f5 (exclusive end), 421 addresses,
33 basic blocks (Ghidra 12.2).
Native signature:  undefined4 FUN_0045c250(void)   [cdecl]
Frame:             PUSH EBP; MOV EBP,ESP; SUB ESP,0xa0; PUSH ESI; locals:
                   _OSVERSIONINFOA local_a4 @ EBP-0xa0 (dwOSVersionInfoSize
                   @ +0, dwPlatformId @ +0x10), local_10 @ EBP-0xc,
                   local_c @ EBP-8, local_8 @ EBP-4
Globals touched:   DAT_00607724 (0x607724, exit-in-progress flag set to
                   1), DAT_00604010 (0x604010, one-shot gate cleared
                   here), DAT_026c8210 (0x26c8210, atexit-style handler
                   list head), DAT_0060795c (0x60795c, I/O pending
                   flag), string literals at 0x489b88 / 0x489bac
                   ("E:\\forrtl\\build\\for_exit_handler.c", both read
                   verbatim from the PE image)
Calls:             FUN_0045c400 (0x45c400), GetVersionExA via IAT
                   [0x47a014] (EXTERNAL:6), FUN_00447a20 (0x447a20),
                   FUN_00447a00 (0x447a00), connected_unit_iterator
                   (0x4593b0, clean), free_notify_callback (0x459a00,
                   clean), FUN_00448ee0 (0x448ee0),
                   error_report_basic (0x456760, clean), FUN_004613b0
                   (0x4613b0), unit_close_detach (0x459370, clean)
Callers:           0x44ee30, 0x456d50, 0x45c490

Translation notes:
- Exit-handler drain loop (for_exit_handler.c).  One-shot via
  DAT_00604010 (cleared before processing); DAT_00607724 set to 1.
  GetVersionExA (IAT 0x47a014) fills the 0x94-byte OSVERSIONINFOA on the
  stack; dwPlatformId == 1 (VER_PLATFORM_WIN32_WINDOWS) selects an
  FUN_00447a20(0x61)/FUN_00447a00(0x61, uVar2 & 0xfffffffc) character
  flag fixup (native AND AL,0xfc; identical on the low byte pair).
- Unit iteration uses the established _UnitCB object convention of
  connected_unit_iterator: connected_unit_iterator(local_8_cell,
  local_c_cell, 1) walks connected units, writing the unit object into
  local_8_cell[0] and the unit index into local_c_cell[0] (seeded with
  -1; native CMP -1).  NOTE the argument order here is (cb, cursor, 1),
  the reverse of the (cursor, cb, 4) call sites elsewhere — kept verbatim.
- local_c == -1 drains the handler list at DAT_026c8210 through four
  free_notify_callback calls (two on dwords of *head read via `mem`, then
  *head itself, then the head pointer), zeroes the head and calls
  FUN_00448ee0, falling out to return 0.  Otherwise a non-zero iVar3
  continues the loop for 0xc0000028 or (0xc0000098 with DAT_0060795c
  set) and reports error_report_basic(0xc0000008, 2, str@0x489b88,
  0x128) for anything else; a zero iVar3 processes the unit:
  pending-error bit 1 of cb[0x118] sets bit 8 of cb[0x11c] (object
  set32/get32 per the FUN_004467f0 model), runs FUN_004613b0(&local_10,
  cb) (failure clears bit 1 of cb[0x118] and reports
  error_report_basic(iVar3, 2, uVar1, cb[0x50])), then
  unit_close_detach(uVar1) with uVar1 = cb[0xb8] (the unit number, per
  the connected_unit_iterator contract) and a 0x154 report on failure.
- The OSVERSIONINFOA struct and the globals are modelled in the
  caller-provided raw-memory mapping `mem` (address -> byte); the struct
  lives at a synthetic address (UNRESOLVED rendering: no native stack
  addresses exist at runtime).
- KERNEL32 stubs follow the FUN_00459020 convention: module-local
  _KERNEL32_* functions returning configured placeholder results; the
  GetVersionExA stub writes the configured OSVERSIONINFOA fields into
  `mem` at the given address (dwPlatformId @ +0x10) and returns the
  configured BOOL.
- FUN_004613b0 is pending later in this slice; it is imported lazily
  with the cell convention (param_1 = one-element cell mirroring the
  native &local_10 slot).  Other raw-name callees owned by other slices
  are also imported lazily so this module stays importable out of order.
"""


class _Ref:
    """Opaque native address marker (string literal in .rdata)."""

    __slots__ = ("addr", "note")

    def __init__(self, addr: int, note: str = ""):
        self.addr = addr
        self.note = note

    def __repr__(self) -> str:
        return f"_Ref(0x{self.addr:08x})"


def _r32(mem, addr: int) -> int:
    """Dword load (little-endian)."""
    return (mem[addr] | (mem[addr + 1] << 8) | (mem[addr + 2] << 16)
            | (mem[addr + 3] << 24)) & 0xFFFFFFFF


def _w32(mem, addr: int, val: int) -> None:
    """Dword store (little-endian)."""
    val &= 0xFFFFFFFF
    mem[addr] = val & 0xFF
    mem[addr + 1] = (val >> 8) & 0xFF
    mem[addr + 2] = (val >> 16) & 0xFF
    mem[addr + 3] = (val >> 24) & 0xFF


# String literals (read verbatim from the PE image; both slots hold the
# same for_exit_handler.c path).
S_FORRTL_EXIT_HANDLER_00489B88 = _Ref(0x489B88,
                                      "E:\\forrtl\\build\\for_exit_handler.c")
S_FORRTL_EXIT_HANDLER_00489BAC = _Ref(0x489BAC,
                                      "E:\\forrtl\\build\\for_exit_handler.c")

# Synthetic OSVERSIONINFOA frame (see docstring); only the two dwords the
# native code observes are modelled: size @ +0, dwPlatformId @ +0x10.
_STK = 0xE0000000
_L_A4 = _STK             # _OSVERSIONINFOA local_a4 (native EBP-0xa0)

# Globals (image addresses).
_DAT_00607724 = 0x607724
_DAT_00604010 = 0x604010
_DAT_026C8210 = 0x26C8210
_DAT_0060795C = 0x60795C

# KERNEL32 stub result store, FUN_00459020 convention.  "GetVersionExA"
# holds a (BOOL result, {struct offset: dword value}) pair.
_KERNEL32_RESULT = {"GetVersionExA": (1, {0x10: 0})}


def _KERNEL32_GetVersionExA(mem, lpVersionInfo: int) -> int:
    """IAT 0x47a014: KERNEL32.GetVersionExA(lpVersionInfo) -> BOOL (stub).

    Writes the configured placeholder dword fields into `mem` at
    lpVersionInfo and returns the configured result."""
    ret, fields = _KERNEL32_RESULT["GetVersionExA"]
    for off, val in fields.items():
        _w32(mem, lpVersionInfo + off, val)
    return ret


def forrtl_exit_handler_drain(mem=None) -> int:
    if mem is None:
        from pansym.native.arena import image_arena
        mem = image_arena()
    """Mirror of 0x45c250..0x45c3f4 (see docstring).

    mem: raw memory mapping (address -> byte) covering the image data/bss
    and the synthetic stack struct.  Always returns 0.
    """
    from pansym.util import FUN_00447a00  # native 0x447a00
    from pansym.util import FUN_00447a20  # native 0x447a20
    from pansym.runtime.forrtl.exit_handlers_once_init import FUN_00448ee0  # native 0x448ee0
    from pansym.runtime.forrtl.init import condition_message_emitter  # native 0x45c400 (clean)
    from pansym.runtime.forrtl.unit_close_driver import FUN_004613b0  # native 0x4613b0
    # native 0x456760 (clean).  Lazy: FUN_00456760 -> FUN_00456d50 ->
    # FUN_0045c250 forms an import cycle at module level (the wider cycle
    # also routes through FUN_00459370/FUN_00459230); all clean callees of
    # this module are therefore imported lazily inside the function.
    from pansym.runtime.forrtl.error_report_basic import error_report_basic
    from pansym.runtime.forrtl.unit_close_detach import unit_close_detach         # native 0x459370 (clean)
    from pansym.runtime.forrtl.units import connected_unit_iterator   # native 0x4593b0 (clean)
    from pansym.runtime.forrtl.free_notify_callback import free_notify_callback      # native 0x459a00 (clean)

    condition_message_emitter(mem)
    _w32(mem, _DAT_00607724, 1)
    if _r32(mem, _DAT_00604010) != 0:
        _w32(mem, _DAT_00604010, 0)
        _w32(mem, _L_A4, 0x94)                # dwOSVersionInfoSize
        _KERNEL32_GetVersionExA(mem, _L_A4)   # CALL dword [0x47a014]
        if _r32(mem, _L_A4 + 0x10) == 1:      # dwPlatformId
            uVar2 = FUN_00447a20(0x61)
            FUN_00447a00(0x61, uVar2 & 0xFFFFFFFC)
        local_10 = [0]                        # native local_10 (dword)
        local_c = [-1]                        # native local_c (cursor)
        local_8 = [None]                      # native local_8 (unit cb)
        while True:                           # LAB_0045c2c2
            iVar3 = connected_unit_iterator(local_8, local_c, 1)
            if local_c[0] != -1:
                if iVar3 == 0:
                    # LAB_0045c314: process the unit
                    cb = local_8[0]
                    uVar1 = cb.get32(0xB8)
                    if cb.get32(0x118) & 1 != 0:
                        cb.set32(0x11C, cb.get32(0x11C) | 8)
                        iVar3 = FUN_004613b0(local_10, cb)
                        if iVar3 != 0:
                            cb.set32(0x118, cb.get32(0x118) & 0xFFFFFFFE)
                            error_report_basic(iVar3, 2, uVar1, cb.get32(0x50))
                    iVar3 = unit_close_detach(uVar1)
                    if iVar3 != 0:
                        error_report_basic(0xC0000008, 2,
                                           S_FORRTL_EXIT_HANDLER_00489BAC, 0x154)
                elif iVar3 != 0xC0000028:
                    if (iVar3 != 0xC0000098
                            or _r32(mem, _DAT_0060795C) == 0):
                        error_report_basic(0xC0000008, 2,
                                           S_FORRTL_EXIT_HANDLER_00489B88, 0x128)
                continue                      # goto LAB_0045c2c2
            # local_c == -1: drain handler list and finish
            head = _r32(mem, _DAT_026C8210)
            if head != 0:
                free_notify_callback(_r32(mem, _r32(mem, _DAT_026C8210)))
                free_notify_callback(_r32(mem, _r32(mem, _DAT_026C8210) + 4))
                free_notify_callback(_r32(mem, _DAT_026C8210))
                free_notify_callback(head)
                _w32(mem, _DAT_026C8210, 0)
            FUN_00448ee0()
            break
    return 0


# Backward-compatible native alias.
FUN_0045c250 = forrtl_exit_handler_drain


# =====================================================================
# Section: FUN_0045c400.py (moved verbatim; original docstring below)
# =====================================================================

"""condition_message_emitter (FUN_0045c400) — one-shot condition-message
emitter over the DAT_00603fd4 condition-flag dword (Pansym98.exe).

Native address range: 0x45c400 .. 0x45c48d (exclusive end), 141 addresses,
17 basic blocks (Ghidra 12.2).
Native signature:  void FUN_0045c400(void)   [cdecl]
Frame:             none (leaf-ish, no EBP frame)
Globals touched:   DAT_00603fd4 (0x603fd4, condition flags dword: bit
                   0x200/0x100/0x400/0x800 gates), DAT_00603fd8 /
                   DAT_00603fdc / DAT_00603fe0 / DAT_00603fe4 (0x603fd8..,
                   message text pointers)
Calls:             error_report_basic (0x456760, clean)
Callers:           forrtl_exit_handler_drain (0x45c250)

Translation notes:
- One-shot condition-message emitter: for each of the four flag bits
  0x200/0x100/0x400/0x800 of DAT_00603fd4 (native TEST AH,2/1/4/8), when
  the paired text pointer DAT_00603fd8/DAT_00603fdc/DAT_00603fe0/
  DAT_00603fe4 is non-zero, calls error_report_basic(status, 1, text)
  with status 0x4000012c / 0x4000012a / 0x4000012b / 0x40000129
  respectively (push order verified against the listing).
- Global accesses go through the caller-provided raw-memory mapping
  `mem` (address -> byte); the text pointers are forwarded verbatim as
  dword values, matching the native register pass-through.
- error_report_basic is clean (module FUN_00456760); it is imported lazily
  inside the function (see the raw translation's out-of-order import
  convention).  Its model signature is (code, source_ref, param_3,
  *_ignored), so the native pushes map to code=status, source_ref=1,
  param_3=text pointer.
"""


def _r32(mem, addr: int) -> int:
    """Dword load (little-endian)."""
    return (mem[addr] | (mem[addr + 1] << 8) | (mem[addr + 2] << 16)
            | (mem[addr + 3] << 24)) & 0xFFFFFFFF


# Globals (image addresses).
_DAT_00603FD4 = 0x603FD4  # condition flags dword
_DAT_00603FD8 = 0x603FD8  # message text pointer, bit 0x200
_DAT_00603FDC = 0x603FDC  # message text pointer, bit 0x100
_DAT_00603FE0 = 0x603FE0  # message text pointer, bit 0x400
_DAT_00603FE4 = 0x603FE4  # message text pointer, bit 0x800


def condition_message_emitter(mem) -> None:
    """Mirror of 0x45c400..0x45c48c (see docstring).

    mem: raw memory mapping (address -> byte) covering the image data.
    """
    # native 0x456760 (clean).  Lazy: error_report_basic -> FUN_00456d50 ->
    # FUN_0045c250 and FUN_00459370/FUN_00459230 -> FUN_00456760 form
    # module-level import cycles; kept lazy so this module stays importable
    # out of order (same convention as the raw translation).
    from pansym.runtime.forrtl.error_report_basic import error_report_basic

    if (_r32(mem, _DAT_00603FD4) & 0x200) != 0:
        p = _r32(mem, _DAT_00603FD8)
        if p != 0:
            error_report_basic(0x4000012C, 1, p)
    if (_r32(mem, _DAT_00603FD4) & 0x100) != 0:
        p = _r32(mem, _DAT_00603FDC)
        if p != 0:
            error_report_basic(0x4000012A, 1, p)
    if (_r32(mem, _DAT_00603FD4) & 0x400) != 0:
        p = _r32(mem, _DAT_00603FE0)
        if p != 0:
            error_report_basic(0x4000012B, 1, p)
    if (_r32(mem, _DAT_00603FD4) & 0x800) != 0:
        p = _r32(mem, _DAT_00603FE4)
        if p != 0:
            error_report_basic(0x40000129, 1, p)
    return None


# Backward-compatible native alias.
FUN_0045c400 = condition_message_emitter


# =====================================================================
# Section: thunk_FUN_0045c250.py (moved verbatim; original docstring below)
# =====================================================================

"""thunk_forrtl_exit_handler_drain — polished from thunk_FUN_0045c250
(Pansym98.exe @ 0x447ef0).

Native address range: 0x447ef0 .. 0x447ef5 (exclusive end), 5 addresses,
1 basic block (Ghidra 12.2).
Native signature:  undefined4 thunk_FUN_0045c250(void)
Frame:            none (the body is a single JMP)
Calls:            forrtl_exit_handler_drain (0x45c250, the FORRTL
                  exit-handler drain loop) via the tail jump
Caller:           seh_filter (0x4789a0, as FUN_00447ef0)

Translation notes:
- Pure tail thunk: JMP 0x45c250.  The inlined pseudocode in the export
  artifact belongs to the TARGET (FUN_0045c250, polished separately as
  FUN_0045c250 / forrtl_exit_handler_drain); this module forwards
  verbatim with zero arguments, exactly as the native tail jump does.
- UNRESOLVED wiring note: the clean FUN_0045c250 module models the
  native `undefined4 FUN_0045c250(void)` with a leading `mem` parameter
  (its memory-model convention).  The tail call passes no arguments
  natively, so the forwarded call keeps zero arguments; resolving the
  `mem` argument at this boundary is an integration concern (the raw
  translation had the same mismatch).
"""


def thunk_forrtl_exit_handler_drain():
    """Mirror of 0x447ef0..0x447ef4 (see docstring)."""
    from pansym.runtime.forrtl.init import forrtl_exit_handler_drain   # native 0x45c250
    return forrtl_exit_handler_drain()


# Native-name alias: the clean seh_filter module (0x4789a0) imports this
# module's thunk under its export-index name.
thunk_FUN_0045c250 = thunk_forrtl_exit_handler_drain
