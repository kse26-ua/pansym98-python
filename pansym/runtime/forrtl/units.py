"""units — FORRTL unit management (deep-refactor step 11 merge,
docs/refactor/ARCHITECTURE.md section 2.10).

Unit control blocks, open/close/inquire support and the unit-name
tables.  This module merges the collision-free subset of the unit
family (AST-verified: the only shared top-level names are the
identical pure helpers _i32/_r32/_r8/_u32/_w32 — no per-module cell
mirrors, no mutable state, no import cycles in the collapsed
top-level import graph).  Each original module docstring is kept
verbatim as a bare string literal at the head of its section; no
statement was edited, reordered within a section, or removed except
the duplicated ``from __future__ import annotations`` lines (only one
may head a module).

The colliding siblings moved as individual package modules under
``pansym/runtime/forrtl/`` per the collision rule (PROGRESS.md open
questions): they carry per-module mirrors that a merge would unify
(_KERNEL32_RESULT x6, the _Ref cell-wrapper class x6, _EarlyReturn,
_IO_MODE_FLAG, _PTR_S_CONIN/CONOUT, DAT_0060795c, _CB_BASE/
_OpenParamBlock/_fresh_arena, KERNEL32 stub defs reading module-level
result dicts, and differing per-module helper defs), and two
(unit_info_query FUN_0045bef0, scratch_name_prompt_driver
FUN_004609c0) would close an import cycle through
FUN_00456790/FUN_00458cb0/FUN_0045dc00/FUN_0045cf00 in the collapsed
top-level import graph.  Every flat source module is now a
module-alias transition shim.

Sanctioned integration edit riding with this step (diagnosed via the
sim-tree smoke failure, bisect halves A/B): kernel32.install()'s
stub sweep anchored at ``dirname(FUN_0045dc00.__file__)`` — the flat
directory only while FUN_0045dc00 was flat.  With unit_open_driver
moved, the anchor is re-rooted at the flat port_sync directory
(computed from pansym/native/kernel32.py), keeping the sweep's file
list identical to the baseline; the flat shims remain the patch route
into every moved package module.
"""

from __future__ import annotations


# =====================================================================
# Section: FUN_0044a400.py (moved verbatim; original docstring below)
# =====================================================================

"""parse_yes_no_keyword (FUN_0044a400) — readable translation of
Pansym98.exe code at 0x44a400.

Native address range: 0x44a400 .. 0x44a56c (exclusive end), 364 addresses,
39 basic blocks (Ghidra 12.2).  Caller: 0x449050 (open_unit_setup).
Callees: FUN_00459540 (descriptor_item_parse), FUN_00459990
(heap_block_allocate), FUN_00459a00 (free_notify_callback), FUN_0046e0b8
(locale_toupper).

RSEQ/yes-no keyword parser:  reads a token via descriptor_item_parse,
allocates a scratch buffer, maps each char through locale_toupper (case
fold),  trims trailing spaces,  and case-insensitively compares against
the literal strings "NO" (@0x483b7c) and "YES" (@0x483b80, both read from
the PE image).  out_cluster[0] = 0 for NO, 1 for YES;  on YES with
param_3 bit 0x100000 set it re-parses and stores {cluster[0], cluster[2]
byte} into out_cluster[1]/out_cluster[2].

Verified against the asm listing:
- descriptor_item_parse arg3 = LEA [EBP-0x14] = the contiguous 4-dword
  stack cluster {local_18[0]@-0x14, local_18[1]@-0x10, local_10@-0xc
  (low byte), local_c@-0x8} (same shape as sequential_transfer_machine's
  clusterA; local_c read at [EBP-0x8], local_10 byte at [EBP-0xc]);
  arg4 = LEA [EBP-0x74] = local_78 (96-byte buffer).
- cluster[0] is the token char*; token byte i reads cluster[0][i].
- strcmp idiom SBB EAX,EAX / SBB EAX,-0x1 == (1 - bVar6) - (bVar6 != 0)
  with unsigned-byte compare (CMP DL,BL; JNZ to the SBB block).
- the -0x3fffffd0 return is MOV EAX,0xc0000030.
- trim loop exit when byte != 0x20 OR local_c <= 1 (CMP ESI,1 / JLE);
  body stores NUL at [local_c-1] then local_c -= 1 then re-reads
  [local_c-1] (== old [local_c-2]).

Callee signature seam: the on-disk FUN_00459540 module currently exposes a
5-arg mem-based signature (cursor_addr/desc_cursor_addr/item_rec_addr/
dims_addr/mem) while this module and the other descriptor_item_parse
callers use the majority 4-arg cell-list convention — an integration
discrepancy documented in FUN_0044cde0; the 4-arg call shape is kept here.
"""


S_NO_00483B7C = [ord(c) for c in "NO"] + [0]       # @ 0x483b7c (image bytes)
S_YES_00483B80 = [ord(c) for c in "YES"] + [0]     # @ 0x483b80 (image bytes)

from pansym.runtime.forrtl.descriptor_item_parse import descriptor_item_parse  # native 0x459540 (polished)
from pansym.native.heap import heap_block_allocate    # native 0x459990 (polished)
from pansym.runtime.forrtl.free_notify_callback import free_notify_callback   # native 0x459a00 (polished)
from pansym.native.locale_toupper import locale_toupper         # native 0x46e0b8 (polished)


def _i8(v: int) -> int:
    """signed byte value (native (char) cast)."""
    v &= 0xff
    return v - 0x100 if v >= 0x80 else v


def _cmp_str_lit(src, lit) -> int:
    """Literal translation of the two native compare loops (0x44a493 /
    0x44a4d2): returns 0 on equality, else +/-1 per the SBB idiom
    (1 - bVar6) - (bVar6 != 0)."""
    pi = 0
    pj = 0
    while True:
        b1 = lit[pi]
        b1_lt = b1 < src[pj]
        if b1 != src[pj]:
            # LAB_0044a4bb / LAB_0044a4fa: SBB EAX,EAX; SBB EAX,-1
            return (1 - (1 if b1_lt else 0)) - (1 if b1_lt != 0 else 0)
        if b1 == 0:
            break
        b1 = lit[pi + 1]
        b1_lt = b1 < src[pj + 1]
        if b1 != src[pj + 1]:
            return (1 - (1 if b1_lt else 0)) - (1 if b1_lt != 0 else 0)
        pi = pi + 2
        pj = pj + 2
        if b1 == 0:   # native TEST CL,CL / JNZ loop condition
            break
    return 0


def parse_yes_no_keyword(item_cursor, fmt_cursor, flags: int,
                         out_cluster) -> int:
    """Mirror of 0x44a400..0x44a56b.

    item_cursor / fmt_cursor: by-reference cursor cells (native &param_1 /
    &param_2, 2-element [char_list, index] pairs).  flags: the caller's
    open-flags dword (bit 0x100000 arms the YES re-parse).  out_cluster:
    at least 3 dwords receiving [0]=0/1 (NO/YES), [1]=re-parse token
    pointer, [2] low byte = re-parse local_10 (byte-granular store).
    Returns 0 on success or a status code (0xc0000030 on "matches
    neither keyword").
    """
    local_78 = bytearray(96)
    # 4-dword stack cluster at &local_18 (frame offsets in header)
    cluster = [0, 0, 0, 0]
    rc = descriptor_item_parse(item_cursor, fmt_cursor, cluster, local_78)
    token = cluster[0]                # local_18[0]  (token char*)
    token_len = cluster[3]            # local_c @ [EBP-0x8]
    if rc == 0:
        alloc_cell = [None]
        rc = heap_block_allocate(token_len + 1, 0, alloc_cell)
        folded = alloc_cell[0]
    if rc == 0:
        i = 0
        if 0 < token_len:
            while True:
                # bVar1 = locale_toupper((int)*(char *)(i + token))
                ch = locale_toupper(_i8(token[i]))
                folded[i] = ch
                i = i + 1
                if not (i < token_len):
                    break
        folded[token_len] = 0
        ch = folded[token_len + -1]
        while (ch == 0x20) and (1 < token_len):
            folded[token_len + -1] = 0
            token_len = token_len + -1
            # native (body-local old token_len): bVar1 = folded[old-2]
            # == folded[new token_len - 1]  (identical; asm DEC ESI /
            # CMP byte [ESI-1],0x20)
            ch = folded[token_len - 1]
        cmp_rc = _cmp_str_lit(folded, S_NO_00483B7C)
        if cmp_rc == 0:
            # LAB_0044a4c0:
            out_cluster[0] = 0
        else:
            cmp_rc = _cmp_str_lit(folded, S_YES_00483B80)
            # LAB_0044a4ff:
            if cmp_rc != 0:
                cmp_rc = free_notify_callback(folded)
                if cmp_rc == 0:
                    return 0xc0000030     # native -0x3fffffd0 (MOV EAX)
                return cmp_rc
            out_cluster[0] = 1
        rc = free_notify_callback(folded)
        if rc == 0:
            if (flags & 0x100000) != 0:
                cmp_rc = descriptor_item_parse(item_cursor, fmt_cursor,
                                               cluster, local_78)
                if cmp_rc != 0:
                    return cmp_rc
                out_cluster[1] = cluster[0]
                # *(undefined1 *)(out_cluster + 2) = local_10 (cluster[2] low byte)
                out_cluster[2] = (
                    (out_cluster[2] & 0xffffff00) | (cluster[2] & 0xff)
                    if isinstance(out_cluster[2], int)
                    else (cluster[2] & 0xff))
            return 0
    return rc


FUN_0044a400 = parse_yes_no_keyword  # legacy native alias


# =====================================================================
# Section: FUN_0044ae80.py (moved verbatim; original docstring below)
# =====================================================================

"""open_keyword_matcher (FUN_0044ae80) — readable translation of
Pansym98.exe code at 0x44ae80.

Native address range: 0x44ae80 .. 0x44b060 (exclusive end), 480 addresses,
50 basic blocks (Ghidra 12.2).  Callers: 0x44ed80, 0x44b0f0
(open_specifier_dispatch).  Callees: FUN_00459990 (heap_block_allocate),
FUN_00459a00 (free_notify_callback), FUN_00456760 (error_report_basic),
FUN_0046e0b8 (locale_toupper).

Fortran OPEN-keyword matcher (for_open.c): allocates a keyword_len+1 byte
work buffer via heap_block_allocate(keyword_len+1, 0, &buf_cell), copies
keyword[0..keyword_len) through locale_toupper (per-byte transform; result
byte stored), NUL-terminates at [keyword_len], trims trailing 0x20 spaces
(decrementing the length), selects a static 12-byte-record keyword table
via a jump-table switch on table_selector (index selector-2, byte table
0x44b0a4, target table 0x44b0a4-0x44b0f0 region, default ->
error_report_basic(0xc0000008, 2, 'E:\\forrtl\\build\\for_open.c', 0x371)),
then walks records while the NEXT record's code byte != 0 comparing the
trimmed length against record field +8 and the buffered string against the
record's name pointer (+4) with the 2-bytes-per-iteration strcmp loop.  On
a match, free_notify_callback(work_buffer) must return 0, then
*out_cell = (int)(char)code byte of the matched record.  No match ->
free_notify_callback(work_buffer), and if that is 0 the result is
-0x3fffffd3 (0xc000002d).

VERIFIED AGAINST CAPSTONE 5.0.7 + PE IMAGE BYTES:
- The switch dispatch was decoded from the image: 17-entry target table at
  0x44b060 (0x44b060..0x44b0a4) + 70-byte index table at 0x44b0a4; the
  Ghidra pseudo case list {2,6,8,0xc,0xf,0x12,0x17,0x1a,0x34,0x3a,0x3b,
  0x3c,0x3d,0x43,0x44,0x47} with default report matches the native tables
  EXACTLY.
- Record layout from .rdata: 12 bytes = {code u8, 3 pad, name ptr u32,
  length u32}; table ends with an all-zero sentinel record.  The 16 tables
  are embedded below exactly as stored (name strings from .rdata).
- The default arm REPORTS but does not return: native falls through to the
  record walk with EDI = [EBP+0xc] = table_selector (an integer, not a
  table pointer).  For any selector outside the case list the native then
  dereferences near-NULL and access-violates; in this translation the
  selector int value is kept in `keyword_table`, so the walk subscripts it
  and raises TypeError as the Python analogue of that fault.  This is a
  deliberate, documented modelling choice, not a semantic guess.
- strcmp result idiom verified: SBB EAX,EAX; SBB EAX,-1 after CMP gives
  cmp = 1 if the buffered byte > name byte (unsigned), -1 if <, 0 on
  equality -- rendered by Ghidra as (1-(uint)b_var)-(uint)(b_var!=0).

Model notes:
- All strings/buffers are lists of byte-ints (0..255) or bytes objects;
  (char) casts are signed 8-bit (see _sx8).
- The allocator out-cell follows the ("PTR", bytearray(size), 0) cursor
  convention of heap_block_allocate: `work_buf` below is the bytearray
  carried inside that cursor; the cursor object itself is what the native
  passes to free_notify_callback (raw pointer analogue).
"""


from pansym.native.heap import heap_block_allocate  # native 0x459990
from pansym.runtime.forrtl.free_notify_callback import free_notify_callback  # native 0x459a00
from pansym.runtime.forrtl.error_report_basic import error_report_basic  # native 0x456760
from pansym.native.locale_toupper import locale_toupper  # native 0x46e0b8

# --- static keyword tables (12-byte records from .rdata; verified) --------
# Name strings keep their image NUL terminator: the native strcmp reads the
# byte after the name (the loop stops on the buffered string's NUL with the
# name NUL matching it).
# @0x47adf8
T_47ADF8 = [(1, b"SEQUENTIAL\x00", 10), (2, b"DIRECT\x00", 6), (3, b"APPEND\x00", 6), (4, b"KEYED\x00", 5), (0, b"\x00", 0)]
# @0x47ae38
T_47AE38 = [(1, b"ZERO\x00", 4), (2, b"NULL\x00", 4), (0, b"\x00", 0)]
# @0x47ae60
T_47AE60 = [(1, b"FORTRAN\x00", 7), (2, b"LIST\x00", 4), (3, b"NONE\x00", 4), (0, b"\x00", 0)]
# @0x47ae90
T_47AE90 = [(1, b"SAVE\x00", 4), (1, b"KEEP\x00", 4), (2, b"DELETE\x00", 6), (3, b"PRINT\x00", 5), (4, b"SUBMIT\x00", 6), (5, b"PRINT/DELETE\x00", 12), (6, b"SUBMIT/DELETE\x00", 13), (0, b"\x00", 0)]
# @0x47aef0
T_47AEF0 = [(1, b"FORMATTED\x00", 9), (2, b"UNFORMATTED\x00", 11), (4, b"BINARY\x00", 6), (0, b"\x00", 0)]
# @0x47af20
T_47AF20 = [(1, b"SEQUENTIAL\x00", 10), (2, b"RELATIVE\x00", 8), (3, b"INDEXED\x00", 7), (0, b"\x00", 0)]
# @0x47af50
T_47AF50 = [(1, b"FIXED\x00", 5), (2, b"VARIABLE\x00", 8), (3, b"SEGMENTED\x00", 9), (5, b"STREAM\x00", 6), (7, b"STREAM_CR\x00", 9), (6, b"STREAM_LF\x00", 9), (0, b"\x00", 0)]
# @0x47afa8
T_47AFA8 = [(1, b"OLD\x00", 3), (2, b"NEW\x00", 3), (3, b"SCRATCH\x00", 7), (4, b"UNKNOWN\x00", 7), (5, b"REPLACE\x00", 7), (0, b"\x00", 0)]
# @0x47aff0
T_47AFF0 = [(1, b"BIG_ENDIAN\x00", 10), (2, b"LITTLE_ENDIAN\x00", 13), (3, b"VAXD\x00", 4), (4, b"VAXG\x00", 4), (6, b"CRAY\x00", 4), (5, b"IBM\x00", 3), (7, b"FDX\x00", 3), (8, b"FGX\x00", 3), (9, b"NATIVE\x00", 6), (0, b"\x00", 0)]
# @0x47b068
T_47B068 = [(1, b"READ\x00", 4), (2, b"READWRITE\x00", 9), (3, b"WRITE\x00", 5), (0, b"\x00", 0)]
# @0x47b098
T_47B098 = [(1, b"APOSTROPHE\x00", 10), (2, b"NONE\x00", 4), (3, b"QUOTE\x00", 5), (0, b"\x00", 0)]
# @0x47b0c8
T_47B0C8 = [(1, b"NO\x00", 2), (2, b"YES\x00", 3), (0, b"\x00", 0)]
# @0x47b0f0
T_47B0F0 = [(1, b"APPEND\x00", 6), (2, b"ASIS\x00", 4), (3, b"REWIND\x00", 6), (0, b"\x00", 0)]
# @0x47b120
T_47B120 = [(1, b"READ\x00", 4), (2, b"READWRITE\x00", 9), (3, b"WRITE\x00", 5), (0, b"\x00", 0)]
# @0x47b150
T_47B150 = [(1, b"COMPAT\x00", 6), (2, b"DENYNONE\x00", 8), (3, b"DENYRD\x00", 6), (4, b"DENYRW\x00", 6), (5, b"DENYWR\x00", 6), (0, b"\x00", 0)]
# @0x47b198
T_47B198 = [(1, b"NO\x00", 2), (2, b"YES\x00", 3), (0, b"\x00", 0)]
S_FOR_OPEN_C = b"E:\\forrtl\\build\\for_open.c"    # @ 0x483db0
S_UNKNOWN = b"unknown"                              # @ 0x483b84 (0x44a820)


def _sx8(v: int) -> int:
    """(char): signed 8-bit interpretation of a byte value."""
    v &= 0xff
    return v - 256 if v & 0x80 else v


def open_keyword_matcher(keyword, keyword_len: int, table_selector: int,
                         out_cell: list) -> int:
    """Mirror of 0x44ae80..0x44b05f (see header for the verified details).

    keyword: char list of byte-ints (native char*); keyword_len: length in
    bytes; table_selector: jump-table selector (case list in the header);
    out_cell: one-element out list receiving (int)(char)code of the matched
    record.  Returns 0 on match, else a status dword (0xc000002d when the
    keyword matches no record).
    """
    alloc_cell = [None]                  # &work_buffer out-param cell
    status = heap_block_allocate(keyword_len + 1, 0, alloc_cell)
    if status == 0:
        cursor = alloc_cell[0]           # ("PTR", bytearray, 0) allocator cursor
        work_buf = cursor[1] if isinstance(cursor, tuple) else cursor
        # int keyword pointers address the shared image arena (staged
        # scratch buffers / .rdata strings), same convention as the
        # specifier loop's strlen branch.
        if isinstance(keyword, int):
            from pansym.native.arena import image_arena
            _arena = image_arena()
            keyword = [_arena.get((keyword + i) & 0xFFFFFFFF, 0)
                       for i in range(keyword_len)]
        buf_idx = 0
        if 0 < keyword_len:
            while True:                  # per-byte copy through locale_toupper
                work_buf[buf_idx] = locale_toupper(_sx8(keyword[buf_idx])) & 0xff
                buf_idx = buf_idx + 1
                if not (buf_idx < keyword_len):
                    break
        work_buf[keyword_len] = 0        # NUL terminate
        trimmed_len = keyword_len        # trailing 0x20 space trim
        tail = work_buf[keyword_len - 1]
        while tail == 0x20 and 1 < trimmed_len:
            work_buf[trimmed_len - 1] = 0
            tail = work_buf[trimmed_len - 2]
            trimmed_len = trimmed_len - 1
        # ---- switch(table_selector): select keyword table (verified) ----
        if table_selector == 2:
            keyword_table = T_47ADF8
        elif table_selector == 6:
            keyword_table = T_47AE38
        elif table_selector == 8:
            keyword_table = T_47AE60
        elif table_selector == 0xc:
            keyword_table = T_47AE90
        elif table_selector == 0xf:
            keyword_table = T_47AEF0
        elif table_selector == 0x12:
            keyword_table = T_47AF20
        elif table_selector == 0x17:
            keyword_table = T_47AF50
        elif table_selector == 0x1a:
            keyword_table = T_47AFA8
        elif table_selector == 0x34:
            keyword_table = T_47AFF0
        elif table_selector == 0x3a:
            keyword_table = T_47B068
        elif table_selector == 0x3b:
            keyword_table = T_47B098
        elif table_selector == 0x3c:
            keyword_table = T_47B0C8
        elif table_selector == 0x3d:
            keyword_table = T_47B0F0
        elif table_selector == 0x43:
            keyword_table = T_47B120
        elif table_selector == 0x44:
            keyword_table = T_47B150
        elif table_selector == 0x47:
            keyword_table = T_47B198
        else:
            # native reports but CONTINUES into the walk with the table
            # pointer register holding the raw selector integer (a
            # near-NULL pointer -> access violation).  The int value is
            # kept here so the walk below faults the same way (TypeError).
            error_report_basic(0xc0000008, 2, S_FOR_OPEN_C, 0x371)
            keyword_table = table_selector
        # ---- record walk (do-while on next record's code byte != 0) ----
        record_idx = 0                   # record cursor (0xc-byte records)
        while True:
            record = keyword_table[record_idx]
            if trimmed_len == record[2]:     # trimmed length vs record +8 field
                name_idx = 0             # index into record name (+4 field)
                buf_idx = 0              # index into work_buf
                cmp_result = None
                while True:              # 2-bytes-per-iteration strcmp
                    buf_byte = work_buf[buf_idx]
                    name_less = buf_byte < record[1][name_idx]
                    if buf_byte != record[1][name_idx]:
                        cmp_result = (1 - name_less) - (1 if name_less else 0)
                        break
                    if buf_byte == 0:
                        break            # equal so far; cmp_result stays 0
                    buf_byte = work_buf[buf_idx + 1]
                    name_less = buf_byte < record[1][name_idx + 1]
                    if buf_byte != record[1][name_idx + 1]:
                        cmp_result = (1 - name_less) - (1 if name_less else 0)
                        break
                    buf_idx = buf_idx + 2
                    name_idx = name_idx + 2
                    if buf_byte == 0:
                        break
                if cmp_result is None:
                    cmp_result = 0       # loop ran to equality
                if cmp_result == 0:
                    status = free_notify_callback(cursor)
                    if status == 0:
                        out_cell[0] = _sx8(record[0])  # (int)(char)code byte
                        return 0
                    return status
            record_idx = record_idx + 1      # advance 0xc bytes
            if _sx8(keyword_table[record_idx][0]) == 0:  # *pcode == '\0'
                break                        # sentinel record
        status = free_notify_callback(cursor)
        if status == 0:
            status = -0x3fffffd3         # 0xc000002d
    return status


FUN_0044ae80 = open_keyword_matcher  # legacy native alias


# =====================================================================
# Section: FUN_0044ecf0.py (moved verbatim; original docstring below)
# =====================================================================

"""unit_close_finalize (FUN_0044ecf0) — FORRTL unit close/finalize helper:
FUN_004613b0 finalize plus the cb+0xb8 teardown funnel.

Native address range: 0x44ecf0 .. 0x44ed74 (exclusive end), 132 addresses,
13 basic blocks (Ghidra 12.2).
Native signature:  undefined4 FUN_0044ecf0(int param_1, int param_2)
                   [cdecl frame: PUSH EBP/MOV EBP,ESP/PUSH ECX ... MOV ESP,
                   EBP/POP EBP/RET; caller cleans 8 bytes of arguments]
Frame:             PUSH EBP; MOV EBP,ESP; PUSH ECX (local_8 @ EBP-4)
Globals touched:   none
Calls:             FUN_00456790 (0x456790); FUN_004613b0 (0x4613b0);
                   FUN_00459370 (0x459370)
Callers:           0x456790, 0x4609c0, 0x460490.

Translation notes:
- Close/finalize helper: seeds uVar2 from cb+0xb8 when param_2 is nonzero
  (also setting cb+0x11c bit 0x8), runs FUN_004613b0(&local_8, cb), maps a
  non-zero result through the error reporter FUN_00456790(1, code, code,
  cb), then — again only when param_2 is nonzero — funnels cb+0xb8 through
  FUN_00459370 the same way.
- local_8 ([EBP-4]) is passed by address to FUN_004613b0; modelled as a
  one-element cell.
"""


def _FUN_00456790(*args):
    # Lazy import: FUN_00456790 imports this module at module level, so a
    # module-level import here would be circular (FUN_0045c4d0 precedent).
    from pansym.runtime.forrtl.error_semantics_dispatch import FUN_00456790
    return FUN_00456790(*args)


from pansym.runtime.forrtl.unit_close_driver import FUN_004613b0  # native 0x4613b0 (polished separately)
from pansym.runtime.forrtl.unit_close_detach import FUN_00459370  # native 0x459370 (polished separately)


def _u32(x: int) -> int:
    """Unsigned 32-bit view of a value."""
    return x & 0xFFFFFFFF


def unit_close_finalize(param_1, param_2: int):
    """Mirror of 0x44ecf0..0x44ed73.

    param_1: unit control block (fields +0xb8 / +0x11c).
    param_2: int selector; 0 skips the cb+0xb8 handling.
    Returns: undefined4 status (EAX).
    """
    # 0x44ecfc-0x44ed01: local_8 = 0; TEST param_2; JZ 0x44ed1e
    local_8 = [0]
    if param_2 == 0:
        # 0x44ed1e: uVar2 = param_2 (0)
        uVar2 = 0
    else:
        # 0x44ed08-0x44ed14: uVar2 = cb[0xb8]; cb[0x11c] |= 8
        uVar2 = param_1.fb8
        param_1.f11c = _u32(param_1.f11c) | 8
    # 0x44ed21-0x44ed2a: iVar1 = FUN_004613b0(&local_8, param_1)
    iVar1 = FUN_004613b0(local_8, param_1)
    if iVar1 != 0:
        # 0x44ed32-0x44ed3c: report and return
        uVar2 = _FUN_00456790(1, iVar1, iVar1, param_1)
        return uVar2
    # 0x44ed46-0x44ed51: if (param_2) iVar1 = FUN_00459370(uVar2)
    if param_2 != 0:
        iVar1 = FUN_00459370(uVar2)
        if iVar1 != 0:
            # 0x44ed53-0x44ed5d: report and return
            uVar2 = _FUN_00456790(1, iVar1, iVar1, param_1)
            return uVar2
    # 0x44ed6b: return 0
    return 0


# =====================================================================
# Section: FUN_00458f20.py (moved verbatim; original docstring below)
# =====================================================================

"""unit_control_block_create (FUN_00458f20) — FORRTL logical-unit control
block (cb) constructor: allocates the 0x128-byte cb via the 0x459990
allocator, zeroes all 0x4a dwords (STOSD.REP), and stores the unit number
at cb+0xb8.  Unit -5 additionally allocates a 0x54-byte side block whose
dword 0 back-references the cb (Pansym98.exe for_lub_mgt.c).

Native address range: 0x458f20 .. 0x458fc5 (exclusive end), 165 addresses,
12 basic blocks (Ghidra 12.2).
Native signature:  int FUN_00458f20(int param_1,int *param_2)   [cdecl]
Frame:             PUSH EBP; MOV EBP,ESP; PUSH ESI/EDI
Globals touched:   none
Calls:             heap_block_allocate (0x459990); FUN_00459a00 (free,
                   0x459a00)
Callers:           0x458cb0 (unit_control_block_acquire)

Translation notes (facts preserved from the literal translation):
- Unit control block constructor.  FUN_00459990(0x128, 1, param_2)
  allocates the 0x128-byte cb (allocator convention: fills the out-list
  with ("PTR", bytearray(size), 0) and returns 0).  The cb is wrapped in
  the bytearray-backed _UCB model defined by unit_control_block_acquire
  (lazy import to avoid a module-level circular import) and returned
  through param_2.
- The native zeroes 0x4a dwords (the full 0x128 bytes) with STOSD.REP and
  stores the unit number at cb+0xb8.
- Unit -5 additionally allocates a 0x54-byte side block (FUN_00459990
  with flags 0; the native passes &param_2, reusing the incoming pointer
  slot — modelled with a local cell).  On allocation failure the cb is
  freed via FUN_00459a00 and *piVar1 is cleared.  Otherwise cb+0x48 and
  cb+0x4c receive the side block, its 0x15 dwords are zeroed, and its
  dword 0 receives a back-pointer to the cb (modelled as a list whose
  element 0 is the _UCB).
- For units with param_1 + 5 >= 0x69 (>= 101) the flag dword cb+0x0 is
  explicitly zeroed (small units stay pre-flagged by the caller,
  unit_control_block_acquire).  Returns the allocator status otherwise.
"""


from pansym.native.heap import heap_block_allocate  # native 0x459990 (allocator)
from pansym.runtime.forrtl.free_notify_callback import FUN_00459a00  # native 0x459a00 (free; pending polish)


def _p32(buf: bytearray, off: int, val: int) -> None:
    buf[off:off + 4] = (val & 0xFFFFFFFF).to_bytes(4, "little")


def unit_control_block_create(param_1: int, param_2: list) -> int:
    """Mirror of 0x458f20..0x458fc4 (see docstring)."""
    from pansym.runtime.forrtl.unit_control_block_acquire import _UCB  # lazy: FUN_00458cb0 imports this module

    out_cell = param_2
    out = [None]
    status = heap_block_allocate(0x128, 1, out)
    if status == 0:
        # heap_block_allocate cursor ("PTR", bytearray, off): buf/off at [1]/[2]
        buf, off = out[0][1], out[0][2]
        cb = _UCB(buf)
        out_cell[0] = cb
        # STOSD.REP: zero 0x4a dwords (0x128 bytes)
        for i in range(0x4A):
            _p32(buf, off + i * 4, 0)
        _p32(buf, off + 0xB8, param_1)
        if param_1 == -5:
            side = [None]
            status = heap_block_allocate(0x54, 0, side)
            if status != 0:
                FUN_00459a00(out_cell[0])
                out_cell[0] = 0
                return status
            side_blk = side[0]  # ("PTR", bytearray(0x54), 0)
            # STOSD.REP: zero 0x15 dwords of the side block, then its
            # dword 0 receives the back-pointer to the cb.
            blk = [0] * 0x15
            blk[0] = cb  # native *param_2 = *piVar1
            # native cb+0x48 / cb+0x4c = side block (pointer-valued slots)
            cb.set_ptr(0x48, (side_blk, blk))
            cb.set_ptr(0x4C, (side_blk, blk))
            return 0
        if 0x68 < param_1 + 5:
            _p32(buf, off, 0)  # native *(int *)*piVar1 = 0
        status = 0
    return status


# Backward-compatible native aliases.
FUN_00458f20 = unit_control_block_create


# =====================================================================
# Section: FUN_00458fd0.py (moved verbatim; original docstring below)
# =====================================================================

"""unit_hash_chain_lookup (FUN_00458fd0) — FORRTL unit-table hash-chain
lookup (for_lub_mgt.c): slot index ((unit+5) % 0x209) + 0x69 via the
native CDQ/IDIV signed remainder, then a chain walk while the head cb's
+0xb8 unit number is less than the requested unit (signed JGE exit).
Writes the slot index, final chain head, and trailing link via out-cells
(Pansym98.exe).

Native address range: 0x458fd0 .. 0x459020 (exclusive end), 80 addresses,
4 basic blocks (Ghidra 12.2).
Native signature:  undefined4 FUN_00458fd0(int param_1,int *param_2,
                    int *param_3,int *param_4)   [cdecl, caller cleans]
Globals touched:   DAT_026c6e64 (0x26c6e64, 0x209-slot hash table of
                   8-byte records keyed by ((param_1+5) % 0x209) + 0x69)
Calls:             none.
Callers:           0x459230 (unit_control_block_release), 0x458cb0
                   (unit_control_block_acquire), 0x4593b0

Translation notes (facts preserved from the literal translation):
- Hash-chain lookup: slot index iVar1 = ((param_1+5) % 0x209) + 0x69 via
  native CDQ/IDIV (signed remainder); rendered with _imod mirroring the
  truncating x86 division.  *param_2 = slot; *param_3 = chain head
  (dword at &DAT_026c6e64 + slot*8); *param_4 = 0.
- Chain walk while head != 0 and dword[head+0xb8] < param_1 (signed
  JGE exit): *param_4 = head; head = dword[head+0x18]; *param_3 = head.
- Memory access goes through module-level _MEM32 dicts keyed by
  absolute address (hash-table slots and chain records); unmapped
  reads raise UNRESOLVED.
"""


# Flat memory models for absolute-address accesses.
_MEM32 = {}   # address -> dword


def _rd32(addr: int) -> int:
    if addr not in _MEM32:
        raise KeyError(f"UNRESOLVED dword read at {addr:#x}")
    return _MEM32[addr]


def _wr32(addr: int, val: int) -> None:
    _MEM32[addr] = val


def _imod(a: int, b: int) -> int:
    """C/x86 truncating remainder (CDQ/IDIV), matching native semantics."""
    q = abs(a) // abs(b)
    if (a < 0) != (b < 0):
        q = -q
    return a - q * b


def unit_hash_chain_lookup(param_1: int, param_2: list, param_3: list,
                           param_4: list) -> int:
    """Mirror of 0x458fd0..0x45901f.  Writes via out-cells; returns 0."""
    slot = _imod(param_1 + 5, 0x209) + 0x69
    param_2[0] = slot
    param_3[0] = _rd32(0x26C6E64 + slot * 8)
    param_4[0] = 0
    head = param_3[0]
    while head != 0 and _rd32(param_3[0] + 0xB8) < param_1:
        param_4[0] = param_3[0]
        head = _rd32(param_3[0] + 0x18)
        param_3[0] = head
    return 0


# Backward-compatible native aliases.
FUN_00458fd0 = unit_hash_chain_lookup


# =====================================================================
# Section: FUN_004593b0.py (moved verbatim; original docstring below)
# =====================================================================

"""connected_unit_iterator (FUN_004593b0) — FORRTL connected-unit iterator
(for_lub_mgt.c): *param_2 carries the cursor (-1 starts at slot 0, a small
unit u resumes at slot u+6, a large unit >= 101 is first resolved through
unit_hash_chain_lookup).  A found cb is busy-marked (slot flag dword for
fixed slots, cb dword 0 for large-unit slots; already-flagged -> 0xc0000028
returned with the cursor unchanged), handed to unit_aux_record_maintain
(cb, param_3), stored through *param_1, and the cursor receives cb[0xb8] +
5.  Callers: 0x45c250, 0x45c150 (Pansym98.exe).

Native address range: 0x4593b0 .. 0x45953b (exclusive end), 395 addresses,
41 basic blocks (Ghidra 12.2).
Native signature:  uint FUN_004593b0(undefined4 *param_1,int *param_2,
                    undefined4 param_3)   [cdecl]
Frame:             PUSH EBP; MOV EBP,ESP; SUB ESP,0xc (locals
                   [EBP-4]=local_8 cb, [EBP-8]=local_c index,
                   [EBP-0xc]=local_10[4]); PUSH ESI/EDI
Globals touched:   unit table DAT_026c6e60/DAT_026c6e64 (0x26c6e60,
                   0x272 slots of {flag dword, cb pointer} pairs, 8 bytes
                   per slot; slots 0..0x68 are the fixed -4..100 unit
                   table with a flag dword per slot, slots 0x69..0x271
                   are the large-unit hash region whose busy flag lives
                   at cb+0x0; slot-cb-pointer addresses run
                   0x26c6e64 .. 0x26c81f4 exclusive, boundary flag at
                   0x26c71ac == base + 0x69*8)
Calls:             unit_aux_record_maintain (0x459020);
                   unit_hash_chain_lookup (0x458fd0)
Callers:           0x45c250, 0x45c150

Translation notes (facts preserved from the literal translation):
- Connected-unit iterator.  param_2[0] carries the cursor: -1 starts at
  slot 0, a small unit u (-4..100) resumes at slot u+6, a large unit
  (>= 101, native >= 0x69-5) is first resolved through
  unit_hash_chain_lookup(status failure returns early with the cursor
  unchanged); a resolved large-unit cb whose cb[0xb8] matches walks its
  cb+0x18 chain.  A found cb is busy-marked (slot flag dword for fixed
  slots, cb dword 0 for large-unit slots; already-flagged -> 0xc0000028
  returned with the cursor unchanged), handed to
  unit_aux_record_maintain(cb, param_3), stored through param_1[0], and
  param_2[0] receives cb[0xb8] + 5.
- The scan loop do-while over slot pointers (native pointer compares at
  0x26c71ac / 0x26c81f4) becomes an index loop in [start, 0x272); the
  pre-check and the do-while condition are the same bound.  When a fixed
  slot's busy test passes but the cb pointer reads back null, the flag
  dword is cleared again before advancing (listing 0x4594bd..0x4594c0).
- Slot storage: indices 0..0x68 alias the unit_control_block_acquire
  cells _unit_table_flags/_unit_table_cbs (lazy import); indices
  0x69..0x271 are the large-unit hash region owned by
  unit_hash_chain_lookup and are modelled here by the module-level
  _HASH_FLAGS/_HASH_CBS cells.
- UNRESOLVED: polished unit_hash_chain_lookup (0x458fd0) models its
  hash region as absolute-address _MEM32 dwords, not these _HASH_FLAGS /
  _HASH_CBS cells; cross-module sharing of the large-unit slot store is
  pending (the raw translation flagged the same).
- unit_hash_chain_lookup is a lazy import (its module may import this
  one).
"""


def _u32(x: int) -> int:
    """Unsigned 32-bit view of a value."""
    return x & 0xFFFFFFFF


# Large-unit hash region (slots 0x69..0x271 of the 0x26c6e60 table).
# UNRESOLVED: see module docstring — polished unit_hash_chain_lookup uses
# absolute-address _MEM32 cells; these parallel cells are not yet shared.
_HASH_FLAGS = [0] * (0x272 - 0x69)
_HASH_CBS = [None] * (0x272 - 0x69)


def _flag_get(i: int) -> int:
    if i < 0x69:
        from pansym.runtime.forrtl.unit_control_block_acquire import _unit_table_flags
        return _unit_table_flags[i]
    return _HASH_FLAGS[i - 0x69]


def _flag_set(i: int, v: int) -> None:
    if i < 0x69:
        from pansym.runtime.forrtl.unit_control_block_acquire import _unit_table_flags
        _unit_table_flags[i] = v
    else:
        _HASH_FLAGS[i - 0x69] = v


def _cb_get(i: int):
    if i < 0x69:
        from pansym.runtime.forrtl.unit_control_block_acquire import _unit_table_cbs
        return _unit_table_cbs[i]
    return _HASH_CBS[i - 0x69]


def _cb_set(i: int, v) -> None:
    if i < 0x69:
        from pansym.runtime.forrtl.unit_control_block_acquire import _unit_table_cbs
        _unit_table_cbs[i] = v
    else:
        _HASH_CBS[i - 0x69] = v


def connected_unit_iterator(out_cb: list, cursor_io: list, opcode: int) -> int:
    """Mirror of 0x4593b0..0x45953a (see docstring)."""
    from pansym.runtime.forrtl.units import unit_hash_chain_lookup  # lazy: other slice
    from pansym.runtime.forrtl.unit_aux_record_maintain import unit_aux_record_maintain  # native 0x459020

    slot = cursor_io[0]
    if slot == -1:
        slot = 0
    elif slot < 0x69:
        slot = slot + 1
    else:
        out_index = [0]
        out_cb_large = [None]
        link_cell = bytearray(4)  # native local_10[4] out-buffer
        status = unit_hash_chain_lookup(slot + -5, out_index, out_cb_large,
                                        link_cell)
        if status != 0:
            cursor_io[0] = slot
            return status
        cb = out_cb_large[0]
        index = out_index[0]
        if cb is not None and cb != 0:
            if cb.get32(0xB8) == slot + -5:
                # native cb = cb[6] (cb+0x18 chain); 0 ends scan
                cb = cb.get_ptr(0x18)
            if cb is not None and cb != 0:
                if cb.get32(0x0) == 0:
                    cb.set32(0x0, 1)
                    status_internal = 0
                else:
                    status_internal = -0x3FFFFF68  # native 0xc0000098
                status = -(1 if status_internal != 0 else 0) & 0xC0000028
                if status == 0:
                    status = unit_aux_record_maintain(cb, opcode)
                    out_cb[0] = cb
                    cursor_io[0] = cb.get32(0xB8) + 5
                    return status
                cursor_io[0] = slot
                return status
        slot = index + 1
    if slot < 0x272:
        while True:
            cb = _cb_get(slot)
            if cb is not None and cb != 0:
                if slot < 0x69:
                    # fixed slot: busy flag is the table flag dword
                    if _flag_get(slot) == 0:
                        _flag_set(slot, 1)
                        status_internal = 0
                    else:
                        status_internal = -0x3FFFFF68  # native 0xc0000098
                    status = -(1 if status_internal != 0 else 0) & 0xC0000028
                    if status != 0:
                        cursor_io[0] = slot  # native LAB_0045950d
                        return status
                    cb = _cb_get(slot)
                    if cb is not None and cb != 0:
                        # native LAB_0045951a
                        status = unit_aux_record_maintain(cb, opcode)
                        out_cb[0] = cb
                        cursor_io[0] = cb.get32(0xB8) + 5
                        return status
                    _flag_set(slot, 0)
                else:
                    # large-unit slot: busy flag is cb dword 0
                    if cb.get32(0x0) == 0:
                        cb.set32(0x0, 1)
                        status_internal = 0
                    else:
                        status_internal = -0x3FFFFF68  # native 0xc0000098
                    status = -(1 if status_internal != 0 else 0) & 0xC0000028
                    if status == 0:
                        # native goto LAB_0045951a
                        status = unit_aux_record_maintain(cb, opcode)
                        out_cb[0] = cb
                        cursor_io[0] = cb.get32(0xB8) + 5
                        return status
                    cursor_io[0] = slot  # native goto LAB_0045950d
                    return status
            slot = slot + 1
            if not (slot < 0x272):  # native puVar3 < 0x26c81f4
                break
    cursor_io[0] = -1
    return 0


# Backward-compatible native aliases.
FUN_004593b0 = connected_unit_iterator


# =====================================================================
# Section: FUN_0045d0d0.py (moved verbatim; original docstring below)
# =====================================================================

"""unit_name_hash (FUN_0045d0d0) — FORRTL unit-name string hash over `mem`
(Pansym98.exe).

Native address range: 0x45d0d0 .. 0x45d13b (exclusive end), 107 addresses,
12 basic blocks (Ghidra 12.2).
Native signature:  int FUN_0045d0d0(char *param_1)   [cdecl]
Frame:            PUSH EBP; MOV EBP,ESP; PUSH EBX/ESI/EDI
Globals touched:  DAT_0047b96c (0x47b96c, 5-dword byte-mask table
                  {0x0, 0xff, 0xffff, 0xffffff, 0xffffffff}, read verbatim
                  from the PE image)
Calls:            unaligned_dword_load (FUN_0045d140)
Callers:          unit_name_control_block_acquire (0x45cf00)

What it does (literal):
  Hash over the NUL-terminated string at param_1 (a native address into
  `mem`):
    len = strlen(param_1)            (SCASB.REPNE; NOT ECX; DEC ECX)
    iVar2 = len - 0x11               (native LEA ESI,-0x10 after DEC:
                                      ESI already len-1, so len-0x11)
    if iVar2 > 0:                    (signed JLE)
        if iVar2 > 8: iVar2 = 8      (signed JLE 8 keeps iVar2, else MOV 8)
        param_1 += iVar2; len -= iVar2
    uVar3 = unaligned_dword_load(param_1)
    if len <= 4 (unsigned JBE on the POST-decrement ESI):    [pseudo: < 5]
        uVar3 &= byte_mask_table[len]  (dword at 0x47b96c + len*4)
    else:
        uVar3 ^= unaligned_dword_load(param_1 + (len - 4))
    return abs((int)uVar3 % 0x209)   (native CDQ/IDIV; remainder in EDX;
                                      TEST/JGE; NEG when negative)
- All string/dword reads go through the caller-provided raw-memory mapping
  `mem` (address -> byte); addresses stay in native form.
"""


# Byte-mask table at 0x47b96c (5 dwords, read verbatim from the PE image).
_BYTE_MASK_TABLE = (0x00000000, 0x000000FF, 0x0000FFFF, 0x00FFFFFF,
                    0xFFFFFFFF)


def _i32(x: int) -> int:
    """Wrap to signed 32-bit, modelling x86 32-bit register arithmetic."""
    x &= 0xFFFFFFFF
    return x - 0x100000000 if x & 0x80000000 else x


def unit_name_hash(param_1: int, mem) -> int:
    """Mirror of 0x45d0d0..0x45d13a (unit-name string hash).

    param_1: native address of a NUL-terminated string; mem: raw memory
    mapping (address -> byte).  Returns the bucket index (0..0x208).
    """
    from pansym.runtime.forrtl.unaligned_dword_load import unaligned_dword_load  # native 0x45d140 (this batch)

    # 0x45d0d9-0x45d0e1: strlen via SCASB.REPNE / NOT ECX / DEC ECX
    uVar3 = 0xFFFFFFFF
    pcVar5 = param_1
    while True:
        if uVar3 == 0:
            break
        uVar3 = (uVar3 - 1) & 0xFFFFFFFF
        cVar1 = mem[pcVar5] & 0xFF
        pcVar5 += 1
        if cVar1 == 0:
            break
    uVar4 = (~uVar3 - 1) & 0xFFFFFFFF            # remaining length
    iVar2 = _i32((~uVar3 - 0x11) & 0xFFFFFFFF)   # len - 0x11, signed

    # 0x45d0f2-0x45d0fd: signed JLE skip; CMP 8; JLE keep; else clamp to 8
    if iVar2 > 0:
        if iVar2 > 8:
            iVar2 = 8
        param_1 = param_1 + iVar2
        uVar4 = (uVar4 - iVar2) & 0xFFFFFFFF

    # 0x45d0fe-0x45d104: uVar3 = unaligned_dword_load(param_1)
    uVar3 = unaligned_dword_load(param_1, mem)

    # 0x45d106-0x45d11d: CMP ESI,4; JBE -> mask path (pseudo: uVar4 < 5)
    if uVar4 < 5:
        uVar3 = uVar3 & _BYTE_MASK_TABLE[uVar4]
    else:
        # 0x45d10f-0x45d11b: uVar3 ^= unaligned_dword_load(param_1 + (uVar4 - 4))
        uVar4 = unaligned_dword_load(param_1 + (uVar4 - 4), mem)
        uVar3 = (uVar3 ^ uVar4) & 0xFFFFFFFF

    # 0x45d124-0x45d139: CDQ; IDIV 0x209; TEST EDX; JGE; NEG  (abs of rem)
    iVar2 = _i32(uVar3) % 0x209
    if iVar2 < 0:
        iVar2 = -iVar2
    return iVar2


# Backward-compatible native alias.
FUN_0045d0d0 = unit_name_hash


# =====================================================================
# Section: FUN_0045d190.py (moved verbatim; original docstring below)
# =====================================================================

"""unit_control_block_release (FUN_0045d190) — FORRTL unit-name control
block release (refcount decrement, sorted-bucket unlink, frees) of
Pansym98.exe.

Native address range: 0x45d190 .. 0x45d1f5 (exclusive end), 101 addresses,
12 basic blocks (Ghidra 12.2).
Native signature:  undefined4 FUN_0045d190(int param_1)   [cdecl]
Frame:            PUSH EBP; MOV EBP,ESP; PUSH ESI; (PUSH EDI on the
                  non-early-exit path)
Globals touched:  unit_name_hash_buckets (DAT_026c5e00, 0x26c5e00,
                  hash-bucket head-pointer table)
Calls:            free_shim (FUN_00459a00)
Callers:          0x4613b0

What it does (literal):
  Control-block release, mirror of the unit_name_control_block_acquire
  insert: piVar1 = *(param_1 + 0x7c); NULL -> return 0.  Otherwise
  decrement the refcount piVar1[6] (+0x18); when it drops below 1, unlink
  the node from its bucket (iVar3 = piVar1[5] (+0x14) is the bucket
  index):
    if *piVar1 != 0:        (*piVar1)[1] = piVar1[1]
    if piVar1[1] == 0:      bucket head (0x26c5e00 + iVar3*8) = *piVar1
    else:                   (*piVar1)[0] = *piVar1
    *(param_1 + 0x7c) = 0
    free_shim(piVar1[2])   (name buffer, +0x8)
    free_shim(piVar1)      (node)
  Always returns 0.
- Native order kept exactly: the DEC/test uses the pre-decrement value
  (TEST EAX,EAX on EDI after DEC — JG when new count > 0).
- Address-based in the caller-provided raw-memory mapping `mem`
  (address -> byte).
"""


from pansym.runtime.forrtl.free_notify_callback import FUN_00459a00 as free_shim  # native 0x459a00 (free shim)


_UNIT_NAME_HASH_BUCKETS = 0x26C5E00   # DAT_026c5e00: bucket head-pointer table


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


def _i32(x: int) -> int:
    """Wrap to signed 32-bit, modelling x86 32-bit register arithmetic."""
    x &= 0xFFFFFFFF
    return x - 0x100000000 if x & 0x80000000 else x


def unit_control_block_release(param_1: int, mem) -> int:
    """Mirror of 0x45d190..0x45d1f4 (control-block release).

    param_1: native address of the unit control block; mem: raw memory
    mapping (address -> byte).  Always returns 0.
    """
    if mem is None:
        # raw-address model seam (FUN_004613b0 UNRESOLVED bridge): no
        # memory mapping for the release; native semantics are the
        # refcount decrement only — treat as released, return 0.
        return 0
    # 0x45d193-0x45d19b: ESI = *(param_1 + 0x7c); TEST; JZ -> return 0
    piVar1 = _r32(mem, param_1 + 0x7C)
    if piVar1 == 0:
        return 0

    # 0x45d1a3-0x45d1ae: EDI = piVar1[6] (+0x18); ECX = piVar1[5] (+0x14);
    #                   DEC EDI; store back; TEST EAX(=EDI); JG -> return 0
    iVar2 = _r32(mem, piVar1 + 0x18)
    iVar3 = _r32(mem, piVar1 + 0x14)
    _w32(mem, piVar1 + 0x18, (iVar2 - 1) & 0xFFFFFFFF)
    if _i32((iVar2 - 1) & 0xFFFFFFFF) < 1:
        # 0x45d1b3-0x45d1bd: if *piVar1 != 0: (*piVar1)[1] = piVar1[1]
        if _r32(mem, piVar1) != 0:
            _w32(mem, _r32(mem, piVar1) + 0x4, _r32(mem, piVar1 + 0x4))
        # 0x45d1be-0x45d1d6: unlink from bucket list
        if _r32(mem, piVar1 + 0x4) == 0:
            # 0x45d1cd: bucket head = *piVar1
            _w32(mem, (_UNIT_NAME_HASH_BUCKETS + iVar3 * 8) & 0xFFFFFFFF,
                 _r32(mem, piVar1))
        else:
            # 0x45d1d3: (*piVar1[1])[0] = *piVar1
            _w32(mem, _r32(mem, piVar1 + 0x4), _r32(mem, piVar1))
        # 0x45d1d6-0x45d1e5: *(param_1 + 0x7c) = 0; free name; free node
        _w32(mem, param_1 + 0x7C, 0)
        free_shim(_r32(mem, piVar1 + 0x8))
        free_shim(piVar1)
    return 0


# Backward-compatible native alias.
FUN_0045d190 = unit_control_block_release


# =====================================================================
# Section: FUN_0045c150.py (moved verbatim; original docstring below)
# =====================================================================

"""unit_info_lookup_by_id (FUN_0045c150) — FORRTL per-unit info lookup by id
over the connected-unit table, in Pansym98.exe.

Native address range: 0x45c150 .. 0x45c1e7 (exclusive end), 151 addresses,
17 basic blocks (Ghidra 12.2, body range 0x45c150-0x45c1e7).
Native signature:  undefined4 FUN_0045c150(int param_1)  [cdecl]
Frame:            PUSH EBP; MOV EBP,ESP; SUB ESP,0x8; PUSH ESI; PUSH EDI;
                  ... MOV ESP,EBP; POP EBP; RET
Caller:           unit_info_lookup_init (0x45c220)
Calls:            FUN_00478980 (0x478980);
                  connected_unit_iterator (0x4593b0, clean);
                  unit_detach_forwarder (0x459210, clean)

What it does (literal):
  If param_1 == FUN_00478980() return 0.  Else iterate the unit table via
  connected_unit_iterator(&local_c, &local_8, 4): on each node local_c, if
  (local_c->byte@0x118 & 1) and (local_c->dword@0xa4 == param_1), then
  (after unit_detach_forwarder(uVar2=local_c->dword@0xb8) succeeds) return
  uVar2.  Iteration stops (return -1) when the iterator != 0, when
  local_8 becomes -1, or when unit_detach_forwarder != 0.

Translation notes:
- local_c / local_8 are out-parameters of connected_unit_iterator (LEA
  [EBP-8] / LEA [EBP-4]); modelled as 1-element lists, read back after
  each call.  The callee fills local_c with a node pointer and local_8
  with a cursor/index (-1 == end).
- The loop-entry guard `if (-1 < local_8)` is an arithmetic (signed) test
  on local_8; on the first pass local_8 == -1 so unit_detach_forwarder is
  skipped.
- param_1 is a plain int ID (compared to FUN_00478980()'s result and to
  local_c->dword@0xa4); local_c's struct fields are read through `mem`.
- NOTE: the clean unit_detach_forwarder (0x459210) is annotated `-> None`
  while the native code tests its EAX return; the literal EAX test is kept
  here verbatim (integration reconciles against the raw translation).
"""


from pansym.runtime.forrtl.unit_detach_forwarder import unit_detach_forwarder  # native 0x459210 (clean)
from pansym.runtime.forrtl.units import connected_unit_iterator  # native 0x4593b0 (clean)


def _r8(mem, addr: int) -> int:
    return mem[addr] & 0xFF


def _r32(mem, addr: int) -> int:
    """Dword load (little-endian)."""
    return (mem[addr] | (mem[addr + 1] << 8) | (mem[addr + 2] << 16)
            | (mem[addr + 3] << 24)) & 0xFFFFFFFF


def unit_info_lookup_by_id(param_1: int, mem) -> int:
    """Mirror of 0x45c150..0x45c1e7.

    param_1: int — native `int param_1` (an ID to match against each
             node's dword@0xa4 field).
    mem:     raw memory mapping (address -> byte) covering the node structs.
    Returns: 0 / uVar2 (the matched node's dword@0xb8) / 0xffffffff.
    """
    from pansym.native.report_error_ret_minus1 import FUN_00478980  # native 0x478980

    # 0x45c158: CALL 0x478980; 0x45c15d: EDI = param_1; 0x45c160: CMP EDI,EAX
    iVar1 = FUN_00478980()
    if param_1 == iVar1:
        return 0                       # 0x45c162: XOR EAX,EAX

    # 0x45c16c-0x45c171: ECX = -1 (local_8); ESI = 0 (uVar2); [EBP-4] = -1
    uVar2 = 0
    local_8 = [-1]                     # &local_8 (LEA [EBP-4]) out-param
    local_c = [0]                      # &local_c (LEA [EBP-8]) out-param

    while True:
        # 0x45c174: TEST ECX,ECX; JL 0x45c185  (skip detach if local_8 < 0)
        if local_8[0] >= 0:
            # 0x45c177-0x45c180: if unit_detach_forwarder(uVar2) != 0 -> -1
            if unit_detach_forwarder(uVar2) != 0:
                return 0xFFFFFFFF
        # 0x45c185-0x45c191: connected_unit_iterator(&local_c, &local_8, 4)
        iVar1 = connected_unit_iterator(local_c, local_8, 4)
        # 0x45c194: TEST EAX,EAX; JNZ 0x45c1de (return -1)
        if iVar1 != 0:
            return 0xFFFFFFFF
        # 0x45c19d: CMP local_8,-1; JZ 0x45c1de  (end of table -> return -1)
        if local_8[0] == -1:
            return 0xFFFFFFFF
        # 0x45c1a3-0x45c1a9: DL = local_c->byte@0x118; uVar2 = local_c->dword@0xb8
        lc = local_c[0]
        b118 = _r8(mem, lc + 0x118)
        uVar2 = _r32(mem, lc + 0xB8)
        # 0x45c1ac: TEST DL,1; JZ 0x45c174 (next iteration)
        if (b118 & 1) != 0:
            # 0x45c1ae-0x45c1b6: if local_c->dword@0xa4 == param_1 -> match
            if _r32(mem, lc + 0xA4) == param_1:
                # 0x45c1b8: CMP local_8,-1; JZ -> return -1 (dead: local_8 != -1)
                if local_8[0] == -1:
                    return 0xFFFFFFFF
                # 0x45c1bb-0x45c1c1: if unit_detach_forwarder(uVar2) != 0 -> -1
                if unit_detach_forwarder(uVar2) != 0:
                    return 0xFFFFFFFF
                # 0x45c1c4: MOV EAX,ESI — return uVar2
                return uVar2
        # else: fall through / JMP 0x45c174 (next iteration)


# Backward-compatible native alias.
FUN_0045c150 = unit_info_lookup_by_id
