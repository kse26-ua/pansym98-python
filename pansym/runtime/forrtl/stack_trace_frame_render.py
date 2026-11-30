"""stack_trace_frame_render (FUN_00457f20) — per-frame stack-trace line
formatter: renders the PC location, resolves CodeView symbol info, and
sprintf's either the verbose hex frame dump or the one-line symbolic
"Image PC Routine Line Source" entry into the caller's message buffer
(Pansym98.exe FORRTL stack trace support).

Native address range: 0x457f20 .. 0x458288 (exclusive end), 872 addresses,
29 basic blocks (Ghidra 12.2).
Native signature:  undefined4 FUN_00457f20(undefined4 *param_1,int param_2,
                    uint param_3,char *param_4,undefined4 *param_5)   [cdecl]
Frame:             PUSH EBP; MOV EBP,ESP; SUB ESP,0x71c (locals
                   local_720[516] @EBP-0x71c, local_51c[516] @EBP-0x51c,
                   local_318[260] @EBP-0x318, local_214[260] @EBP-0x214,
                   local_110[264] @EBP-0x10c); PUSH EBX/ESI/EDI
Globals touched:   g_symbol_info_record (0x606fa8, 0x8c-dword block zeroed
                   by STOSD.REP; fields used: +0x000 flag, +0x004 image
                   name (0x606fac), +0x108 module name (0x6070b0), +0x20c
                   source name (0x6071b4)), ADDR_MODE_NAME_TABLE (0x488ee8,
                   4-dword pointer table to AddrMode* strings)
Calls:             crt_sprintf1 (0x46ec3d, CRT sprintf);
                   FUN_0045bde0 (0x45bde0, env-flag probe, pending polish);
                   pc_module_name_resolve (0x458570);
                   crt_split_path (0x46fb6c);
                   codeview_symbol_resolve (0x458630)
Callers:           stack_trace_emit_imagehlp (0x457710)

Translation notes (facts preserved from the literal translation):
- param_1 is the StackWalk frame block (dwords at
  +0x00,+0x08,+0x0c,+0x14,+0x18,+0x20,+0x24,+0x34..+0x40; segment WORDS at
  +0x04,+0x10,+0x1c,+0x28); param_4 is the caller's 0x4000-byte message
  buffer cursor (param_2==0) or a header buffer.
- Header phase (param_3 == 0): when param_2 == 0 the "\n\n\0" separator
  (word 0x0a0a at 0x489264 + byte 0x00 at 0x489266) is written over the
  terminating NUL of param_4 and the 0xc-dword (48-byte) literal
  "Traceback symbolic or hex stack dump follows:\n\n" at 0x489268 is
  appended; when param_2 != 0 the column header line is sprintf'd with
  fmt 0x489238 and the "Image"/"PC"(0x48922c)/"Routine"/"Line"(0x48921c)/
  "Source" labels.
- pc_module_name_resolve(param_1, local_110) renders the PC location;
  codeview_symbol_resolve(&g_symbol_info_record, param_1) fills symbol
  info and sets the +0 flag to 1 for incrementally-linked images, which
  sets *param_5 = 1 (the caller then appends the "Incrementally linked
  image" note).
- Verbose path (param_2 == 0): length guard sums strlen of the five
  buffers (0x606fac, 0x6071b4, 0x6070b0, local_110, param_4) plus 0x20d
  and returns 0 when 0x3fff - strlen(param_4) < sum (asm 0x458112 block).
  NOTE: the Ghidra pseudocode's RHS (~uVar3+~uVar4+~uVar5+~uVar6+0x209)
  omits strlen(param_4) from the sum; the disassembly (LEA EDX,[EDX+ECX+
  0x20d] with ECX = strlen(param_4)) includes it — the disassembly is
  followed here.  Then "\n\n\0" (word 0x0a0a at 0x4892dc + byte 0x00 at
  0x4892de) is written at the end of param_4 and the frame dump is
  sprintf'd at end+2 with fmt 0x489434.
- Symbolic path (param_2 != 0): returns 0 when param_3 > 0x13; otherwise
  crt_split_path decodes the routine name (into local_720/local_318) and
  the module name (into local_51c/local_214), the decoded names are
  appended (NUL included) to the primary buffers, the source-file buffer
  is &g_symbol_info_record+0x108 or local_51c depending on
  FOR_FULL_SRC_FILE_SPEC (FUN_0045bde0 == 0 -> local_51c), and the line
  is sprintf'd with fmt 0x4892b0.
- All string literals and the 0x488ee8 pointer table were read verbatim
  from the binary (PE section read; file offset == VA - 0x400000 in the
  .data section) / via REA read_bytes and are embedded below.
- The copy loops render the native dword (uVar3 >> 2) + byte (uVar3 & 3)
  copy of strlen+1 bytes (NUL included).


Moved from the flat ``port_sync/FUN_00457f20.py`` to
``pansym/runtime/forrtl/stack_trace_frame_render.py`` (deep-refactor step 16,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_00457f20.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations

from pansym.native.crt_sprintf1 import crt_sprintf1  # native 0x46ec3d (CRT sprintf)
from pansym.runtime.forrtl.deref_logical_string_test import FUN_0045bde0  # native 0x45bde0 (pending polish)
from pansym.runtime.forrtl.pc_module_name_resolve import pc_module_name_resolve  # native 0x458570
from pansym.native.crt_split_path import crt_split_path  # native 0x46fb6c
from pansym.runtime.forrtl.codeview_symbol_resolve import codeview_symbol_resolve  # native 0x458630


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


def _g16(buf: bytearray, off: int) -> int:
    return buf[off] | (buf[off + 1] << 8)


def _g32(buf: bytearray, off: int) -> int:
    return _i32(int.from_bytes(buf[off:off + 4], "little"))


def _p16(buf: bytearray, off: int, val: int) -> None:
    v = val & 0xFFFF
    buf[off] = v & 0xFF
    buf[off + 1] = (v >> 8) & 0xFF


def _p32(buf: bytearray, off: int, val: int) -> None:
    buf[off:off + 4] = _u32(val).to_bytes(4, "little")


# --- string literals / tables (read verbatim from the binary).
# 4-dword pointer table at 0x488ee8 (native PTR_s_AddrMode*).
_S_ADDRMODE1616_004891D4 = b"AddrMode1616\x00"
_S_ADDRMODE1632_004891E4 = b"AddrMode1632\x00"
_S_ADDRMODEREAL_004891F4 = b"AddrModeReal\x00"
_S_ADDRMODEFLAT_00489204 = b"AddrModeFlat\x00"
ADDR_MODE_NAME_TABLE = [
    ("PTR", _S_ADDRMODE1616_004891D4, 0),
    ("PTR", _S_ADDRMODE1632_004891E4, 0),
    ("PTR", _S_ADDRMODEREAL_004891F4, 0),
    ("PTR", _S_ADDRMODEFLAT_00489204, 0),
]

S_SOURCE_00489214 = b"Source\x00\x00"
S_LINE_0048921C = b"Line\x00\x00\x00\x00"
S_ROUTINE_00489224 = b"Routine\x00"
S_PC_0048922C = b"PC\x00\x00"
S_IMAGE_00489230 = b"Image\x00\x00\x00"
S_FMT_HEADER_00489238 = b"%-19.19s%-10.10s%-19.19s%-12.12s%-19.19s\n\x00\x00\x00"
# word at 0x489264 = 0x0a0a, byte at 0x489266 = 0x00  -> "\n\n\0"
DAT_00489264_WORD = 0x0A0A
DAT_00489266_BYTE = 0x00
S_TRACEBACK_00489268 = (
    b"Traceback symbolic or hex stack dump follows:\n\n\x00"
)  # 48 bytes (0xc dwords)
S_FULLSRC_00489298 = b"FOR_FULL_SRC_FILE_SPEC\x00\x00"
S_FMT_LINE_004892B0 = b"%-17.17s  %8.8lX  %-17.17s  %10.10s  %s\n\x00\x00\x00\x00"
# word at 0x4892dc = 0x0a0a, byte at 0x4892de = 0x00  -> "\n\n\0"
DAT_004892DC_WORD = 0x0A0A
DAT_004892DE_BYTE = 0x00
S_PARAMS3_004892E0 = b"  Params[3]:   \x00"
S_PARAMS2_004892F0 = b"Params[2]:      \x00\x00\x00\x00"
S_PARAMS1_00489304 = b"  Params[1]:   \x00"
S_PARAMS0_00489314 = b"Params[0]:      \x00\x00\x00\x00"
S_STACKMODE_00489328 = b"  Stack.Mode:   \x00\x00\x00\x00"
S_STACKSEG_0048933C = b"  Stack.Segment:   \x00"
S_STACKOFF_00489350 = b"Stack.Offset:   \x00"
S_FRAMEMODE_00489364 = b"  Frame.Mode:   \x00\x00\x00\x00"
S_FRAMESEG_00489378 = b"  Frame.Segment:   \x00"
S_FRAMEOFF_0048938C = b"Frame.Offset:   \x00\x00\x00\x00"
S_RETURNMODE_004893A0 = b"  Return.Mode:  \x00\x00\x00\x00"
S_RETURNSEG_004893B4 = b"  Return.Segment:  \x00"
S_RETURNOFF_004893C8 = b"Return.Offset:  \x00\x00\x00\x00"
S_PCMODE_004893DC = b"  PC.Mode:      \x00\x00\x00\x00"
S_PCSEG_004893F0 = b"  PC.Segment:      \x00"
S_PCOFF_00489404 = b"PC.Offset:      \x00\x00\x00\x00"
S_INFO_00489418 = b"Info from StackFrame is:\n\n\x00\x00"
S_FMT_FRAME_00489434 = (
    b"--------- Frame # %u ---------------------------------------\n"
    b"\n"
    b"Image:         %s\n"
    b"Routine name:  %s\n"
    b"Source file:   %s\n"
    b"Line number:   %s\n"
    b"\n"
    b"%s%s%8.8lX%s%4.4lX%s%s\n"
    b"%s%s%8.8lX%s%4.4lX%s%s\n"
    b"%s%s%8.8lX%s%4.4lX%s%s\n"
    b"%s%s%8.8lX%s%4.4lX%s%s\n"
    b"\n"
    b"%s%8.8lX%s%8.8lX\n"
    b"%s%8.8lX%s%8.8lX\n"
    b"\n\x00\x00\x00"
)

# 0x8c-dword symbol-info record at 0x606fa8 zeroed on entry.
g_symbol_info_record = bytearray(0x8C * 4)


def stack_trace_frame_render(param_1, param_2: int, param_3: int,
                             param_4, param_5) -> int:
    """Mirror of 0x457f20..0x458287 (see docstring)."""
    pbuf, poff = _buf_base(param_4)
    local_8 = (pbuf, poff)  # [EBP-0x4] = param_4 cursor
    # STOSD.REP: zero 0x8c dwords at 0x606fa8
    for _i in range(0x8C):
        _p32(g_symbol_info_record, _i * 4, 0)
    if pbuf[poff] != 0:
        while True:
            pcVar9 = (local_8[0], local_8[1] + 1)
            local_8 = pcVar9
            if pcVar9[0][pcVar9[1]] == 0:
                break
    pcVar9 = local_8  # end of param_4 string
    if param_3 == 0:
        if param_2 == 0:
            # write word DAT_00489264 + byte DAT_00489266 over the NUL
            _p16(pbuf, pcVar9[1], DAT_00489264_WORD)
            pbuf[pcVar9[1] + 2] = DAT_00489266_BYTE
            # append 0xc dwords from 0x489268 at the old end (the MOVSD
            # destination is the old NUL position per DEC EDI, so the
            # "\n\n\0" just written is overwritten); native [EBP-0x4] is
            # NOT updated here — the re-scan below recomputes the end.
            for _i in range(0xC):
                _p32(pbuf, pcVar9[1] + _i * 4,
                     _g32(S_TRACEBACK_00489268, _i * 4))
        else:
            crt_sprintf1(
                local_8, S_FMT_HEADER_00489238, S_IMAGE_00489230,
                S_PC_0048922C, S_ROUTINE_00489224, S_LINE_0048921C,
                S_SOURCE_00489214)
            # native [EBP-0x4] update happens via the re-scan below
        if pcVar9[0][pcVar9[1]] != 0:
            while True:
                pcVar8 = (pcVar9[0], pcVar9[1] + 1)
                pcVar9 = pcVar8
                if pcVar8[0][pcVar8[1]] == 0:
                    break
            local_8 = pcVar9
    # zero local_110: 0x41 dwords + one word
    local_110 = bytearray(0x41 * 4 + 2)
    pc_module_name_resolve(param_1, local_110)
    codeview_symbol_resolve(g_symbol_info_record, param_1)
    if _g32(g_symbol_info_record, 0x00) == 1:
        param_5[0] = 1
    if param_2 == 0:
        uVar3 = _strlen(("PTR", g_symbol_info_record, 0x4))    # strlen(0x606fac)
        uVar4 = _strlen(("PTR", g_symbol_info_record, 0x20C))  # strlen(0x6071b4)
        uVar5 = _strlen(("PTR", g_symbol_info_record, 0x108))  # strlen(0x6070b0)
        uVar6 = _strlen(local_110)
        uVar7 = _strlen(param_4)
        # asm: EDX = uVar3+uVar4+uVar5+uVar6+uVar7+0x20d; EAX = 0x3fff-uVar7;
        # JGE continues, else return 0.  (Pseudocode omits uVar7 in the sum;
        # disassembly is followed.)
        if _i32(0x3FFF - uVar7) < _i32(uVar3 + uVar4 + uVar5 + uVar6 + uVar7 + 0x20D):
            return 0
        pb, po = pcVar9
        # write word DAT_004892dc + byte DAT_004892de at end of param_4
        _p16(pb, po, DAT_004892DC_WORD)
        pb[po + 2] = DAT_004892DE_BYTE
        m = _buf_base(param_1)
        crt_sprintf1(
            (pb, po + 2), S_FMT_FRAME_00489434, param_3, local_110,
            ("PTR", g_symbol_info_record, 0x4),
            ("PTR", g_symbol_info_record, 0x108),
            ("PTR", g_symbol_info_record, 0x20C), S_INFO_00489418,
            S_PCOFF_00489404, _g32(m[0], m[1] + 0x0), S_PCSEG_004893F0,
            _g16(m[0], m[1] + 0x4), S_PCMODE_004893DC,
            ADDR_MODE_NAME_TABLE[_g32(m[0], m[1] + 0x8)],
            S_RETURNOFF_004893C8, _g32(m[0], m[1] + 0xC),
            S_RETURNSEG_004893B4, _g16(m[0], m[1] + 0x10),
            S_RETURNMODE_004893A0,
            ADDR_MODE_NAME_TABLE[_g32(m[0], m[1] + 0x14)],
            S_FRAMEOFF_0048938C, _g32(m[0], m[1] + 0x18),
            S_FRAMESEG_00489378, _g16(m[0], m[1] + 0x1C),
            S_FRAMEMODE_00489364,
            ADDR_MODE_NAME_TABLE[_g32(m[0], m[1] + 0x20)],
            S_STACKOFF_00489350, _g32(m[0], m[1] + 0x24),
            S_STACKSEG_0048933C, _g16(m[0], m[1] + 0x28),
            S_STACKMODE_00489328,
            ADDR_MODE_NAME_TABLE[_g32(m[0], m[1] + 0x2C)],
            S_PARAMS0_00489314, _g32(m[0], m[1] + 0x34),
            S_PARAMS1_00489304, _g32(m[0], m[1] + 0x38),
            S_PARAMS2_004892F0, _g32(m[0], m[1] + 0x3C),
            S_PARAMS3_004892E0, _g32(m[0], m[1] + 0x40))
        return 1
    if 0x13 < param_3:
        return 0
    local_720 = bytearray(516)
    local_51c = bytearray(516)
    local_318 = bytearray(260)
    local_214 = bytearray(260)
    crt_split_path(local_110, 0, 0, local_720, local_318)
    _append_cstr(local_720, local_318)
    crt_split_path(("PTR", g_symbol_info_record, 0x108), 0, 0, local_51c,
                   local_214)
    _append_cstr(local_51c, local_214)
    iVar2 = FUN_0045bde0(S_FULLSRC_00489298)
    if iVar2 == 0:
        pcVar9b = ("PTR", local_51c, 0)
    else:
        pcVar9b = ("PTR", g_symbol_info_record, 0x108)
    crt_sprintf1(
        local_8, S_FMT_LINE_004892B0, local_720, _g32(*_buf_base(param_1)),
        ("PTR", g_symbol_info_record, 0x4),
        ("PTR", g_symbol_info_record, 0x20C), pcVar9b)
    return 1


def _append_cstr(dst_buf: bytearray, src_buf: bytearray) -> None:
    """Append strlen(src)+1 bytes (NUL included) at the end of dst_buf.

    Native idiom: strlen via SCASB (~uVar3 = len+1), dword copy
    (uVar3 >> 2) then byte copy (uVar3 & 3), destination = end of dst.
    """
    uVar3 = _strlen(src_buf) + 1
    d = _strlen(dst_buf)
    nd = uVar3 >> 2
    for _i in range(nd):
        dst_buf[d:d + 4] = src_buf[_i * 4:_i * 4 + 4]
        d += 4
    for _i in range(uVar3 & 3):
        dst_buf[d] = src_buf[nd * 4 + _i]
        d += 1


# Backward-compatible native aliases.
FUN_00457f20 = stack_trace_frame_render
