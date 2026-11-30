"""codeview_symbol_resolve (FUN_00458630) — CodeView debug-info resolver:
given the PC dword *param_2, fills the symbol-info record at param_1
(+0x000 flag dword — 1 = incrementally linked image, +0x004 image name,
+0x108 source-file name, +0x20c line number as decimal text) by walking
the PE section table (.trace/.text scan), the CodeView record stream and
the line-number byte-code program (Pansym98.exe FORRTL stack-trace
support).

Native address range: 0x458630 .. 0x458a9f (exclusive end), 1135 addresses,
69 basic blocks (Ghidra 12.2).
Native signature:  undefined4 FUN_00458630(byte *param_1,uint *param_2)
                    [cdecl]
Frame:             PUSH EBP; MOV EBP,ESP; SUB ESP,0x1c (locals
                   [EBP-4]=local_8 section cursor, [EBP-8]=.trace flag,
                   [EBP-0xc]=.text flag, [EBP-0x10]=module base / case-3
                   counter, [EBP-0x14]=local_18 filename ptr, [EBP-0x18]=
                   local_1c (.trace section hdr / case-3 length),
                   [EBP-0x1c]=local_20 (.text hdr / case-2 length));
                   PUSH EBX/ESI/EDI
Globals touched:   g_cv_query_mbi (0x606788, MEMORY_BASIC_INFORMATION
                   block, 0x1c bytes; +0x04 AllocationBase read as
                   0x60678c), s__trace_00489a10 (0x489a10, ".trace\0"
                   7-byte compare), DAT_00489a18 (0x489a18, ".text\0"
                   3-word compare), s_Unknown_0047b2e8 (0x47b2e8, "Unknown")
Calls:             KERNEL32.VirtualQuery via IAT [0x47a064];
                   trace_stream_locate_stub (0x458b20);
                   incremental_link_probe (0x458ad0);
                   crt_itoa_forwarder (0x46fd0f, itoa)
Callers:           stack_trace_frame_render (0x457f20)

Translation notes (facts preserved from the literal translation):
- All three string slots get the 7 bytes "Unknown" (no NUL write; the
  caller zeroed the record) on every failure path.
- The section-table scan compares each IMAGE_SECTION_HEADER name with
  ".trace\0" (7-byte CMPSB); after a .trace match it additionally looks
  for ".text\0" (3-word CMPSW) and remembers that header in local_20.
  With no sections (or no .trace) trace_stream_locate_stub(&local_8)
  locates the stream instead; a 0 result falls to the Unknown fill.
- incremental_link_probe(local_20, base) checks the stream format; a
  return of 1 means incrementally linked: the native stores only the flag
  dword *param_1 = 1 (asm 0x4586f0..0x4586ff); the pseudocode's extra
  param_1[1..3] = 0 stores do not exist in the listing — the
  disassembly is followed.  UNRESOLVED: local_20 ([EBP-0x1c]) is
  uninitialised when the ".text" CMPSW match never ran (".text" before
  ".trace" in the section table, or trace_stream_locate_stub path); it
  is passed to incremental_link_probe as-is (modelled as None).
- The record walk (asm 0x458768) advances a dword-sum accumulator by
  each record's +0xc length field and skips NUL padding, comparing the
  PC against the +4/+8 dword pair.  The found record's 24-bit dword at
  +1 seeds the line-number accumulator (param_2 variable), the filename
  table at +0x10 is walked to seed iVar8, and the CV byte-code loop
  (opcodes 0..9, 0x80/0xc0 families, switch via jump table 0x458aa0)
  walks to the PC.  Opcode 2 remembers a name blob (local_10/local_20),
  opcode 3 remembers a filename (local_18/local_1c); hitting the PC
  emits the line number then copies name/filename into the record.
- Module memory is modelled by _MODULE_IMAGE (a bytearray) plus
  _MODULE_BASE (the AllocationBase VA); _mg*/_mb helpers index it.  In a
  stub run VirtualQuery returns 0 and the Unknown fill path executes,
  matching the native short-circuit.  UNRESOLVED: no real module image
  bytes are available statically.
- KERNEL32 stubs follow the FUN_00476d28 convention.


Moved from the flat ``port_sync/FUN_00458630.py`` to
``pansym/runtime/forrtl/codeview_symbol_resolve.py`` (deep-refactor step 16,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_00458630.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations

from pansym.runtime.forrtl.errors import trace_stream_locate_stub  # native 0x458b20
from pansym.runtime.forrtl.errors import incremental_link_probe  # native 0x458ad0
from pansym.native.crt_itoa_forwarder import crt_itoa_forwarder  # native 0x46fd0f (itoa)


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


def _g16s(buf: bytearray, off: int) -> int:
    """Sign-extended native word load (MOVSX)."""
    v = _g16(buf, off)
    return v - 0x10000 if v & 0x8000 else v


def _g32(buf: bytearray, off: int) -> int:
    return _i32(int.from_bytes(buf[off:off + 4], "little"))


def _g24(buf: bytearray, off: int) -> int:
    """Native 24-bit load (uint3) used for the line-number seed."""
    return buf[off] | (buf[off + 1] << 8) | (buf[off + 2] << 16)


def _p32(buf: bytearray, off: int, val: int) -> None:
    buf[off:off + 4] = _u32(val).to_bytes(4, "little")


# MEMORY_BASIC_INFORMATION block at 0x606788.
g_cv_query_mbi = bytearray(0x1C)
# AllocationBase cell (native MBI+4 read, 0x60678c).
g_cv_allocation_base = [0]

# Module image model: byte image + base VA it is "loaded" at.
# UNRESOLVED: no real module bytes are available statically; a stub run
# never reads these because VirtualQuery returns 0.
_MODULE_IMAGE = bytearray(0x800000)
_MODULE_BASE = [0x400000]

S_TRACE_00489A10 = b".trace\x00\x00"
S_TEXT_00489A18 = b".text\x00\x00\x00"
S_UNKNOWN_0047B2E8 = b"Unknown\x00"


def _mg16(va: int) -> int:
    o = va - _MODULE_BASE[0]
    return _g16(_MODULE_IMAGE, o)


def _mg16s(va: int) -> int:
    o = va - _MODULE_BASE[0]
    return _g16s(_MODULE_IMAGE, o)


def _mg32(va: int) -> int:
    o = va - _MODULE_BASE[0]
    return _g32(_MODULE_IMAGE, o)


def _mg24(va: int) -> int:
    o = va - _MODULE_BASE[0]
    return _g24(_MODULE_IMAGE, o)


def _mb(va: int) -> int:
    return _MODULE_IMAGE[va - _MODULE_BASE[0]]


_KERNEL32_RESULT = {"VirtualQuery": 0}


def _KERNEL32_VirtualQuery(lpAddress: int, lpBuffer: bytearray,
                           dwLength: int) -> int:
    """KERNEL32.VirtualQuery via IAT [0x47a064]; placeholder stub."""
    return _KERNEL32_RESULT["VirtualQuery"]


def _fill_unknown(obuf: bytearray, ooff: int) -> None:
    """caseD_1 / LAB_00458a37 body: "Unknown" into +4, +0x108, +0x20c.

    Copies exactly strlen("Unknown") = 7 bytes per slot (no NUL write).
    """
    n = _strlen(S_UNKNOWN_0047B2E8)
    for slot in (0x4, 0x108, 0x20C):
        for _i in range(n):
            obuf[ooff + slot + _i] = S_UNKNOWN_0047B2E8[_i]


def codeview_symbol_resolve(param_1, param_2) -> int:
    """Mirror of 0x458630..0x458a9e (see docstring)."""
    obuf, ooff = _buf_base(param_1)
    SVar7 = _KERNEL32_VirtualQuery(_g32(*_buf_base(param_2)),
                                   g_cv_query_mbi, 0x1C)
    g_cv_allocation_base[0] = _g32(g_cv_query_mbi, 0x4)  # native MOV EAX,[0x60678c]
    psVar6 = g_cv_allocation_base[0]
    if (SVar7 != 0) and (_mg16(psVar6) == 0x5A4D):
        pe = psVar6 + _mg32(psVar6 + 0x3C)
        num_sections = _mg16(pe + 0x6)
        opt_size = _mg16(pe + 0x14)
        local_8 = pe + opt_size + 0x18  # first IMAGE_SECTION_HEADER
        bVar4 = False
        bVar5 = False
        uVar13 = 0
        bVar19 = False
        local_20 = None   # [EBP-0x1c] (.text header / opcode-2 length)
        local_1c = None   # [EBP-0x18] (.trace header / opcode-3 length)
        local_18 = None   # [EBP-0x14] opcode-3 filename pointer
        local_10 = None   # [EBP-0xc]  opcode-2 name pointer
        if num_sections != 0:
            while uVar13 < num_sections:
                bVar4 = bVar19
                if bVar4:
                    # LAB_004586b0 (already have .trace): look for .text
                    if not bVar5:
                        iVar10 = 3
                        match = True
                        psVar14 = local_8
                        for _k in range(3):
                            if _mg16(psVar14) != _g16(S_TEXT_00489A18, _k * 2):
                                match = False
                                break
                            psVar14 += 2
                        if match:
                            bVar5 = True
                            local_20 = local_8
                else:
                    # compare 7 bytes with ".trace\0"
                    match = True
                    psVar14 = local_8
                    for _k in range(7):
                        if _mb(psVar14 + _k) != S_TRACE_00489A10[_k]:
                            match = False
                            break
                    if not match:
                        pass  # goto LAB_004586b0 (no state change here)
                    else:
                        bVar4 = True
                        local_1c = local_8
                local_8 += 0x28
                uVar13 += 1
                bVar19 = bVar4
            if not bVar4:
                # LAB_004586fd: trace_stream_locate_stub locates the stream
                _cell = [local_8]
                iVar8 = trace_stream_locate_stub(_cell)
                local_8 = _cell[0]
                if iVar8 == 0:
                    _fill_unknown(obuf, ooff)
                    return 0
            else:
                local_8 = local_1c
        else:
            # LAB_004586fd (no sections)
            _cell = [local_8]
            iVar8 = trace_stream_locate_stub(_cell)
            local_8 = _cell[0]
            if iVar8 == 0:
                _fill_unknown(obuf, ooff)
                return 0
        iVar8 = incremental_link_probe(local_20, psVar6)
        if iVar8 == 1:
            # incremental image: native stores only *param_1 = 1
            _p32(obuf, ooff, 1)
            _fill_unknown(obuf, ooff)
            return 0
        vs = _mg32(local_8 + 0x8)  # IMAGE_SECTION_HEADER.VirtualSize
        if 0xF < vs:
            if bVar4:
                stream = _mg32(local_8 + 0xC) + psVar6   # VirtualAddress
            else:
                stream = _mg32(local_8 + 0x14) + psVar6  # PointerToRawData
            uVar9 = 0
            uVar12 = _u32(_g32(*_buf_base(param_2)))
            pcVar17 = stream
            _found = False
            while True:
                sum_rec = _u32(_mg32(pcVar17 + 0x8)) + _u32(_mg32(pcVar17 + 0x4))
                uVar9 = uVar9 + _mg32(pcVar17 + 0xC)
                if uVar12 < sum_rec:
                    break
                if uVar9 == vs:
                    _fill_unknown(obuf, ooff)
                    return 0
                pcVar17 = pcVar17 + _mg32(pcVar17 + 0xC)
                while _mb(pcVar17) == 0:
                    pcVar17 = pcVar17 + 1
                    uVar9 = uVar9 + 1
                    if uVar9 == vs:
                        _fill_unknown(obuf, ooff)
                        return 0
                if not (_u32(_mg32(pcVar17 + 0x8)) + _u32(_mg32(pcVar17 + 0x4)) <= uVar12):
                    break
            # parse the located record
            iVar8 = 0x10
            line_no = _mg24(pcVar17 + 1)          # native uint3 at +1
            if line_no != 0:
                puVar11 = pcVar17 + 0x10
                for _ in range(line_no):
                    iVar8 = iVar8 + 2 + _mg16(puVar11)
                    puVar11 = puVar11 + 2 + _mg16(puVar11)
            pbVar18 = pcVar17 + iVar8
            uVar13 = 0
            _hit = False
            while True:
                if iVar8 == _mg32(pcVar17 + 0xC):
                    _fill_unknown(obuf, ooff)
                    return 0
                uVar9 = _mb(pbVar18)
                if (uVar9 & 0xC0) == 0x80:
                    line_no = _u32(line_no) + 1
                    uVar13 = uVar13 + 1 + (uVar9 & 0x3F)
                    if uVar12 <= uVar13:
                        _hit = True
                        break
                    pbVar18 = pbVar18 + 1
                    iVar8 = pbVar18 - pcVar17
                    continue
                if (uVar9 & 0xC0) == 0xC0:
                    line_no = _u32(line_no) + _sg8(pbVar18 + 1)
                    uVar13 = uVar13 + 1 + (uVar9 & 0x3F)
                    if uVar13 < uVar12:
                        pbVar18 = pbVar18 + 2
                        iVar8 = pbVar18 - pcVar17
                        continue
                    _hit = True
                    break
                op = uVar9
                if op == 0:
                    pbVar18 = pbVar18 + 1
                    iVar8 = iVar8 + 1
                    continue
                if op == 2:
                    uVar13 = _mg32(pbVar18 + 4)
                    if uVar12 < _u32(uVar13):
                        _fill_unknown(obuf, ooff)
                        return 0
                    local_20 = _mg16(pbVar18 + 2)
                    if local_20 != 0:
                        local_10 = pbVar18 + 8
                    pbVar18 = pbVar18 + 8 + local_20
                    iVar8 = pbVar18 - pcVar17
                    continue
                if op == 3:
                    puVar11 = pcVar17 + 0x10
                    local_14 = _mg32(pbVar18 + 1) + 1
                    while True:
                        local_18 = puVar11 + 2
                        local_1c = _mg16(puVar11)
                        puVar11 = puVar11 + 2 + local_1c
                        local_14 = local_14 - 1
                        if local_14 == 0:
                            break
                    pbVar18 = pbVar18 + 5
                    iVar8 = pbVar18 - pcVar17
                    continue
                if op == 4:
                    line_no = _u32(line_no) + _sg8(pbVar18 + 1)
                    pbVar18 = pbVar18 + 2
                    iVar8 = pbVar18 - pcVar17
                    continue
                if op == 5:
                    line_no = _u32(line_no) + _mg16s(pbVar18 + 1)
                    pbVar18 = pbVar18 + 3
                    iVar8 = pbVar18 - pcVar17
                    continue
                if op == 6:
                    line_no = _u32(line_no) + _mg32(pbVar18 + 1)
                    pbVar18 = pbVar18 + 5
                    iVar8 = pbVar18 - pcVar17
                    continue
                if op == 7:
                    uVar13 = uVar13 + 1 + _mb(pbVar18 + 1)
                    if uVar13 < uVar12:
                        pbVar18 = pbVar18 + 2
                        iVar8 = pbVar18 - pcVar17
                        continue
                    _hit = True
                    break
                if op == 8:
                    uVar13 = uVar13 + 1 + _mg16(pbVar18 + 1)
                    if uVar13 < uVar12:
                        pbVar18 = pbVar18 + 3
                        iVar8 = pbVar18 - pcVar17
                        continue
                    _hit = True
                    break
                if op == 9:
                    uVar13 = uVar13 + 1 + _mg32(pbVar18 + 1)
                    if uVar13 < uVar12:
                        pbVar18 = pbVar18 + 5
                        iVar8 = pbVar18 - pcVar17
                        continue
                    _hit = True
                    break
                # default (opcode 1 or > 9)
                _fill_unknown(obuf, ooff)
                return 0
            # LAB_0045895d: emit line number and names
            crt_itoa_forwarder(line_no, ("PTR", obuf, ooff + 0x20C), 10)
            if local_10 is not None:
                _n = local_20
                for _i in range(_n):
                    obuf[ooff + 0x4 + _i] = _mb(local_10 + _i)
                obuf[ooff + 0x4 + _n] = 0  # native [EAX + EBX + 4] = 0
            else:
                _n = _strlen(S_UNKNOWN_0047B2E8)
                for _i in range(_n):
                    obuf[ooff + 0x4 + _i] = S_UNKNOWN_0047B2E8[_i]
            if local_18 is not None:
                _n = local_1c
                for _i in range(_n):
                    obuf[ooff + 0x108 + _i] = _mb(local_18 + _i)
                obuf[ooff + 0x108 + _n] = 0  # native [EAX + EBX + 0x108] = 0
            else:
                _n = _strlen(S_UNKNOWN_0047B2E8)
                for _i in range(_n):
                    obuf[ooff + 0x108 + _i] = S_UNKNOWN_0047B2E8[_i]
            return 0
    _fill_unknown(obuf, ooff)
    return 0


def _sg8(va: int) -> int:
    """Sign-extended byte load (MOVSX on a memory byte)."""
    b = _mb(va)
    return b - 0x100 if b & 0x80 else b


# Backward-compatible native aliases.
FUN_00458630 = codeview_symbol_resolve
