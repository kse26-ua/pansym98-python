"""command_line_to_argv (FUN_00447d50) — CRT command-line parser: splits
GetCommandLineA() into the argc/argv globals (Pansym98.exe).

Native: 0x447d50 .. 0x447eee (exclusive end), 414 addresses, 36 basic
blocks (Ghidra 12.2).  Callers: 0x447ba0 (forrtl_runtime_init).
Callees: heap_block_allocate (0x459990), locale_ctype_probe (0x46e78e),
heap_block_reallocate (0x4599d0).  External: GetCommandLineA.

Translation notes (facts preserved from the literal translation):
- Command line modelled as a list of 1-char strings (C char array);
  GetCommandLineA() returns the global command_line_chars list. pcVar5 is
  the cursor index; pcVar1 = len-2 (native: cmdline + (~uVar7 - 2) where
  ~uVar7 = strlen+1).
- local_8 models the native char* cursor: [buffer_list, index] into
  ONE shared allocation sized strlen+1 (heap_block_allocate(~uVar7,0,&local_8)
  at function entry). argv entries store the cursor snapshot
  [buffer, start_index] (native stores the char* into the argv block).
- Whitespace test: mb_cur_max_cell < 2 -> (byte)ctype_flags_table[c*2] & 8
  else locale_ctype_probe(c,8) (asm 42-55 boundary verified: CMP [0x48a630],1
  / JLE table path == pseudo `mb_cur_max_cell < 2`).
- Growth (asm 58-90): count > capacity -> first time capacity 0xb +
  alloc 0x2c bytes + buffer[0] = argv0_initial_slot; else capacity += 10 and
  heap_block_reallocate(cap*4, &buf); alloc failure returns the code.
- Quote/space inner loops translated literally from pseudo, verified
  against asm 0x447e5b-0x447ed0.
- g_scratch_name_count / g_scratch_name_table are the registry names of
  0x26c8208 / 0x26c820c (s2); at startup they hold the CRT-style argc /
  argv table built here (the scratch-name driver reuses the same cells
  later in the run).


Moved from the flat ``port_sync/FUN_00447d50.py`` to
``pansym/runtime/forrtl/command_line_to_argv.py`` (deep-refactor step 16,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_00447d50.py``
is now a module-alias transition shim resolving to this
module object."""

from pansym.native.heap import heap_block_allocate        # native 0x459990
from pansym.native.locale_ctype_probe import locale_ctype_probe         # native 0x46e78e
from pansym.native.heap import heap_block_reallocate      # native 0x4599d0


def _KERNEL32_GetCommandLineA():
    """IAT stub: GetCommandLineA -> the global command-line char list."""
    return command_line_chars


command_line_chars = []          # C char array (list of 1-char strings)
g_scratch_name_count = [0]       # @ 0x26c8208 (registry name; argv count role)
argv0_initial_slot = [0]         # @ 0x603fd0 (initial argv[0] dword slot)
g_scratch_name_table = [argv0_initial_slot]  # @ 0x26c820c (registry name; argv buffer)
mb_cur_max_cell = [0]            # @ 0x48a630 (_mb_cur_max / ctype selector)
ctype_flags_table = [None]       # @ 0x48a424 (mbctype flags table base)
cursor_cell = [None, 0]          # local_8 char* cursor [buffer, index]


def _load_ctype_flags():
    """Populate the mbctype flags table from the PE image: the cell at
    0x48a424 is a pointer to the 2-byte-stride flag table (UNRESOLVED
    data reconciliation, same convention as the embedded .rdata tables)."""
    try:
        import struct
        from pansym.native.arena import read_va
        ptr = read_va(0x48A424, 4)
        if ptr is None:
            return None
        base = struct.unpack("<I", ptr)[0]
        return read_va(base, 0x202)      # 257 entries * 2 bytes
    except Exception:
        return None


ctype_flags_table[0] = _load_ctype_flags()

# Legacy aliases for the raw global names.
DAT_026C8208 = g_scratch_name_count
DAT_00603FD0 = argv0_initial_slot
DAT_026C820C = g_scratch_name_table
DAT_0048A630 = mb_cur_max_cell
PTR_DAT_0048A424 = ctype_flags_table
LOCAL8 = cursor_cell


def _is_space(c: str) -> bool:
    if mb_cur_max_cell[0] < 2:
        table = ctype_flags_table[0]
        if table is not None:
            return (table[ord(c) * 2] & 8) != 0
        return False            # UNRESOLVED: ctype table not populated
    return locale_ctype_probe(ord(c), 8) != 0


def _is_space_raw(c: str) -> bool:
    table = ctype_flags_table[0]
    if table is not None:
        return (table[ord(c) * 2] & 8) != 0
    return False


def command_line_to_argv() -> int:
    """Mirror of 0x447d50..0x447eed (command-line -> argc/argv build)."""
    bVar3 = False
    local_c = 1
    g_scratch_name_count[0] = 0
    g_scratch_name_table[0] = argv0_initial_slot
    heap_block_allocate(len(command_line_chars) + 1, 0, cursor_cell)
    # Integration: the polished heap_block_allocate returns a
    # ("PTR", bytearray(size), 0) cursor; this module's char-cursor model
    # (inherited from the literal translation) needs a 1-char-string list
    # buffer -- reconciled here (discrepancy UNRESOLVED vs the on-disk
    # allocator convention; the native block content is undefined at this
    # point anyway, the parser overwrites it).
    if isinstance(cursor_cell[0], tuple):
        cursor_cell[0] = ['\0'] * (len(command_line_chars) + 1)
    cursor_cell[1] = 0           # local_8 is a fresh stack local (cursor at buffer start)
    pcVar5 = 0
    pcVar1 = len(command_line_chars) - 1   # native: cmdline + strlen - 1 (asm 0x447d9e-0x447d9f: DEC; LEA EDI,[ECX+ESI-1])
    if pcVar5 <= pcVar1:
        while pcVar5 <= pcVar1:
            while True:
                if mb_cur_max_cell[0] < 2:
                    uVar7 = 8 if _is_space_raw(command_line_chars[pcVar5]) else 0
                else:
                    uVar7 = locale_ctype_probe(ord(command_line_chars[pcVar5]), 8)
                if uVar7 != 0:
                    pcVar5 = pcVar5 + 1      # skip whitespace char (asm INC ESI)
                    break
                g_scratch_name_count[0] = g_scratch_name_count[0] + 1
                if local_c < g_scratch_name_count[0]:
                    if local_c == 1:
                        local_c = 0xb
                        iVar6 = heap_block_allocate(0x2c, 0, g_scratch_name_table)
                        if iVar6 != 0:
                            return iVar6
                        if isinstance(g_scratch_name_table[0], tuple):
                            # same cursor -> argv-table reconciliation
                            g_scratch_name_table[0] = [0] * 0xb
                        g_scratch_name_table[0][0] = argv0_initial_slot[0]
                    else:
                        local_c = local_c + 10
                        iVar6 = heap_block_reallocate(local_c * 4, g_scratch_name_table)
                        if iVar6 != 0:
                            return iVar6
                        if isinstance(g_scratch_name_table[0], tuple):
                            # same cursor -> argv-table reconciliation
                            g_scratch_name_table[0] = [0] * local_c
                if isinstance(g_scratch_name_table[0], tuple):
                    # same cursor -> argv-table reconciliation
                    g_scratch_name_table[0] = [0] * local_c
                buf, start = cursor_cell[0], cursor_cell[1]
                g_scratch_name_table[0][g_scratch_name_count[0] + -1] = [buf, start]
                while pcVar5 <= pcVar1:
                    cVar2 = command_line_chars[pcVar5]
                    pcVar4 = pcVar5
                    while cVar2 == '\"':
                        pcVar5 = pcVar4 + 1
                        if bVar3:
                            bVar3 = False
                            if command_line_chars[pcVar5] != '\"':
                                break       # pcVar5 stays pcVar4+1
                            if pcVar5 <= pcVar1:
                                cursor_cell[0][cursor_cell[1]] = '\"'
                                cursor_cell[1] = cursor_cell[1] + 1
                                pcVar5 = pcVar4 + 2
                        else:
                            bVar3 = True
                        pcVar4 = pcVar5
                        cVar2 = command_line_chars[pcVar5]
                    else:
                        pcVar5 = pcVar4    # normal exit (condition comma)
                    if not bVar3:
                        if _is_space(command_line_chars[pcVar5]):
                            break
                    cursor_cell[0][cursor_cell[1]] = command_line_chars[pcVar5]
                    cursor_cell[1] = cursor_cell[1] + 1
                    pcVar5 = pcVar5 + 1
                cursor_cell[0][cursor_cell[1]] = '\0'
                cursor_cell[1] = cursor_cell[1] + 1
                if pcVar1 < pcVar5:
                    _publish_scratch_table()
                    return 0
    _publish_scratch_table()
    return 0


_SCRATCH_BUF_BASE = 0x26D0000     # staged argv char buffer (arena)
_SCRATCH_TAB_ADDR = 0x26C820C     # DAT_026c820c: char* table (arena)
_SCRATCH_CNT_ADDR = 0x26C8208     # DAT_026c8208: entry count (arena)


def _publish_scratch_table() -> None:
    """Publish the argv/scratch-name table into the shared image arena so
    raw-mem consumers (FUN_004609c0 scratch-name path, FUN_00448f80 fetch)
    can read it: the char buffer at _SCRATCH_BUF_BASE, the pointer table
    at _SCRATCH_TAB_ADDR, and the count at _SCRATCH_CNT_ADDR (the same
    cells the native runtime fills in .data)."""
    from pansym.native.arena import image_arena
    arena = image_arena()
    buf = cursor_cell[0]
    if isinstance(buf, list):
        for k, ch in enumerate(buf):
            arena[(_SCRATCH_BUF_BASE + k) & 0xFFFFFFFF] = ord(ch) & 0xFF \
                if isinstance(ch, str) and len(ch) == 1 else 0
    table = g_scratch_name_table[0]
    if isinstance(table, list):
        for i, entry in enumerate(table):
            if (isinstance(entry, list) and len(entry) == 2
                    and isinstance(entry[0], list) and isinstance(entry[1], int)):
                ptr = (_SCRATCH_BUF_BASE + entry[1]) & 0xFFFFFFFF
            else:
                ptr = 0
            for k in range(4):
                arena[(_SCRATCH_TAB_ADDR + i * 4 + k) & 0xFFFFFFFF] = \
                    (ptr >> (8 * k)) & 0xFF
    cnt = g_scratch_name_count[0] & 0xFFFFFFFF
    for k in range(4):
        arena[(_SCRATCH_CNT_ADDR + k) & 0xFFFFFFFF] = (cnt >> (8 * k)) & 0xFF


# Backward-compatible native alias.
FUN_00447d50 = command_line_to_argv
