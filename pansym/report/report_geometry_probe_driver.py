"""report_geometry_probe_driver (block_copy_and_status_probe, FUN_00405c30) — literal Python translation of Pansym98.exe code at 0x405c30.

Native address range: 0x405c30 .. 0x406103 (exclusive end), 1236 bytes,
17 basic blocks (Ghidra 12.2, body range 0x405c30-0x406103).
Native signature:  undefined FUN_00405c30()   [cdecl, plain RET 0x0 at
                   0x406103: no stack arguments, caller cleans]
Frame:             PUSH EBP; MOV EBP,ESP; SUB ESP,0x24; PUSH EBX/ESI/EDI;
                   ... POP EDI/ESI/EBX; MOV ESP,EBP; POP EBP; RET
                   (8 dword stack slots at EBP-0x8 .. EBP-0x24)
Globals touched:   group_count (int32) @ 0x26c5da0 — outer loop count (read)
                   panel_count (int32) @ 0x26c58e0 — inner loop count (read)
                   probe_status (int32) @ 0x24e47f8 — status written/read
                   around the FUN_0044400f calls
                   CONST_100 (double) @ 0x47a8b0 — constant 100.0 (read)
                   probe_record (opaque record) @ 0x5f45ac — its address is
                   passed to both callees; layout owned by them
                   int array at 0x2653838 (read; pairs [p-0xc], [p], p += 4)
                   double block at 0x24ee218 (written; 12 interleaved columns,
                   adjacent columns 0x12c8 bytes apart)
                   double block at 0x2668220 (read; row base 0x2668220+off_1c,
                   off_1c walks by 0x960 per outer iteration)
                   int array at 0x24e2904 (written; stride 0x1f3c per outer
                   iteration; element [edx-0x1f3c] i.e. index -1999 cleared)
                   double triplets at 0x26a26a0 (read; stride 8, elements at
                   +0x0, +0x3e78 (=1999*8), +0x7cf0 (=0xf9e*8))
                   six double globals 0x24e4800/08/10/18/20/28 (written before
                   each FUN_0044400f call; Ghidra warns they overlap smaller
                   symbols at the same addresses)
Calls:             FUN_00443caf (0x443caf) — stdcall, callee cleans 8 bytes
                   (LEA ESI,[EBP-0x4]; LEA EDX,[0x5f45ac]; PUSH EDX; PUSH ESI;
                   CALL; no caller cleanup) — args (&copy_count, &record)
                   FUN_0044400f (0x44400f) — stdcall, callee cleans 4 bytes
                   (PUSH ECX / PUSH EAX; CALL; the paired SUB ESP,0x4 at
                   0x406015 / ADD ESP,0x4 at 0x40607c is alignment bookkeeping)
Caller:            FUN_004223f8 (0x4223f8)

Translation notes:
- All integer arithmetic is signed 32-bit (x86 register semantics); _i32 wraps.
- The copy loops move 12 doubles per element through one fixed offset table,
  transcribed verbatim from the FLD double ptr [EDI+off] / FSTP double ptr
  [ESI+off] pairs (scalar body 0x405eed..0x405f71).  The 4x-unrolled body
  (0x405ca5..0x405ecf) is the same table applied at +0x8/0x10/0x18 with
  ESI/EDI stepping 0x20 and the counter stepping 4.
- FLD/FSTP double copies are value-exact (64->80->64-bit round trip), so they
  are plain Python float loads/stores.
- FADD/FSUB double ptr [0x47a8b0] at 0x40600f/0x40606a compute in the x87
  80-bit register and FSTP rounds back to binary64; Python float is binary64
  throughout, so low-order bits can differ from the native 80-bit intermediate.
- Pseudocode casts like `(double)puVar4[0xf9e]` are Ghidra artifacts of the
  undefined8* typing; the assembly shows plain double loads.
- The pseudocode models *local_20 = row with a comma expression inside the
  condition; the assembly (0x406097) stores unconditionally on the EBX==2
  path before the flag tests — translated as written in the assembly.


Moved from the flat ``port_sync/FUN_00405c30.py`` to
``pansym/report/report_geometry_probe_driver.py`` (deep-refactor step 29,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_00405c30.py``
is now a module-alias transition shim resolving to this
module object."""

import struct
from pansym.geometry.block_candidate_pack_normals import FUN_00443caf  # native 0x443caf (exported separately)
from pansym.geometry.ray_block_intersect_scan import FUN_0044400f  # native 0x44400f (exported separately)
from pansym.native.cells import SharedI32 as _SI32, SharedF64 as _SF64, SharedI32Arr as _SI32Arr, SharedF64Arr as _SF64Arr, SharedF32Arr as _SF32Arr  # VERIFY-stage shared native-cell store


def _i32(x):
    """Wrap to signed 32-bit, modelling x86 32-bit register arithmetic."""
    x &= 0xFFFFFFFF
    return x - 0x100000000 if x & 0x80000000 else x


class _I32:
    """One signed 32-bit slot; models a dword global or stack local."""
    __slots__ = ("value",)

    def __init__(self, value=0):
        self.value = _i32(value)


class _F64:
    """One double slot; models an 8-byte double global."""
    __slots__ = ("value",)

    def __init__(self, value=0.0):
        self.value = float(value)


class _Opaque:
    """Opaque native record; only its address is passed to the callees."""
    __slots__ = ()


class _Mem:
    """Flat native-addressed memory for the array regions touched here.

    f64: native address -> float (8-byte double cell)
    i32: native address -> signed int (4-byte dword cell)
    Unwritten cells read as 0.0 / 0, modelling zero-initialised data.
    """
    __slots__ = ("f64", "i32")

    def __init__(self):
        self.f64 = {}
        self.i32 = {}

    # VERIFY FIX (multi-module aliasing, defect #1): route all cells
    # through the shared image arena.  The private dicts left every write
    # invisible to the arena consumers (FUN_00427070 report 3 read the
    # 0x26a26a0 / 0x24e4800 blocks as zeros -> KONTROLNIH rows 0.000).
    def ldf(self, addr):
        from pansym.native.arena import image_arena
        a = image_arena()
        b = bytes(a.get((addr + k) & 0xFFFFFFFF, 0) & 0xFF for k in range(8))
        return struct.unpack("<d", b)[0]

    def stf(self, addr, value):
        from pansym.native.arena import image_arena
        a = image_arena()
        for k, bb in enumerate(struct.pack("<d", float(value))):
            a[(addr + k) & 0xFFFFFFFF] = bb

    def ldi(self, addr):
        from pansym.native.arena import image_arena
        a = image_arena()
        v = 0
        for k in range(4):
            v |= (a.get((addr + k) & 0xFFFFFFFF, 0) & 0xFF) << (8 * k)
        return _i32(v)

    def sti(self, addr, value):
        from pansym.native.arena import image_arena
        a = image_arena()
        v = _i32(value) & 0xFFFFFFFF
        for k in range(4):
            a[(addr + k) & 0xFFFFFFFF] = (v >> (8 * k)) & 0xFF


_MEM = _Mem()

# Scalar globals at their native addresses.
group_count = _SI32(0x26C5DA0)          # @ 0x26c5da0  outer loop count (arena-backed: shared 0x26c5d block)
panel_count = _SI32(0x26C58E0)          # @ 0x26c58e0  inner loop count (arena-backed: shared native cell)
probe_status = _SI32(0x24E47F8)          # @ 0x24e47f8  FUN_0044400f status (arena-backed: shared native cell)
CONST_100 = _F64(100.0)     # @ 0x47a8b0  constant addend (100.0)
probe_record = _Opaque()       # @ 0x5f45ac  record passed to both callees

# The six overlapping double globals filled before each FUN_0044400f call.
# Ghidra warning: symbols starting with '_' overlap smaller symbols at the
# same addresses; the addresses below are what the assembly stores to.
DAT_024e4800 = 0x24e4800
DAT_024e4808 = 0x24e4808
DAT_024e4810 = 0x24e4810
DAT_024e4818 = 0x24e4818
DAT_024e4820 = 0x24e4820
DAT_024e4828 = 0x24e4828

# (dest byte offset from ESI, source byte offset from EDI) for each of the
# 12 columns, transcribed verbatim from the FLD/FSTP pairs of the scalar
# copy body at 0x405eed..0x405f71.
_COPY_COLS = (
    (0x8, 0x0),            # 0x405ef0/0x405eed
    (-0x12b8, -0x5460),    # 0x405ef9/0x405ef3   (puVar4[-0xa8c])
    (-0x2578, -0xa8c0),    # 0x405f05/0x405eff   (puVar4[-0x1518])
    (-0x3838, -0xfd20),    # 0x405f11/0x405f0b   (puVar4[-0x1fa4])
    (0x4b08, 0x1c20),      # 0x405f1d/0x405f17   (puVar4[900])
    (0x3848, -0x3840),     # 0x405f29/0x405f23   (puVar4[-0x708])
    (0x2588, -0x8ca0),     # 0x405f35/0x405f2f   (puVar4[-0x1194])
    (0x12c8, -0xe100),     # 0x405f41/0x405f3b   (puVar4[-0x1c20])
    (0x9608, 0x3840),      # 0x405f4d/0x405f47   (puVar4[0x708])
    (0x8348, -0x1c20),     # 0x405f59/0x405f53   (puVar4[-900])
    (0x7088, -0x7080),     # 0x405f65/0x405f5f   (puVar4[-0xe10])
    (0x5dc8, -0xc4e0),     # 0x405f71/0x405f6b   (puVar4[-0x189c])
)


def block_copy_and_status_probe() -> None:
    """Mirror of 0x405c30..0x406103 (body exclusive of the RET at 0x406103)."""
    # 0x405c39-0x405c46: MOV EAX,[0x26c5da0]; CMP [0x26c5da0],0; JZ 0x4060fd
    if group_count.value == 0:
        return  # -> 0x4060fd epilogue
    # 0x405c4c: MOV [EBP-0x8], EAX  — outer remaining count
    count = _i32(group_count.value)
    # 0x405c51: MOV [EBP-0xc], 0x1  — row index (local_10)
    row = 1
    # 0x405c58: JLE 0x4060fd
    if count <= 0:
        return  # -> 0x4060fd epilogue
    # 0x405c5e-0x405c6e: initial pointer/offset setup
    p_info = 0x2653838    # [EBP-0x10] &DAT_02653838, steps 4 per outer iteration
    off_20 = 0x1f3c       # [EBP-0x14] byte offset into the 0x24e2904 int block
    off_1c = 0x960        # [EBP-0x18] byte offset into the 0x2668220 double block
    while True:  # outer do-while; bottom test 0x4060f5: JG 0x405c75
        # 0x405c75-0x405c87: ECX=0; EDX=[p_info-0xc]; IMUL EDX,[p_info];
        #                    EAX=EDX; TEST; JLE 0x405f86
        ecx = 0
        n = _i32(_MEM.ldi(p_info - 0xc) * _MEM.ldi(p_info))
        if n > 0:
            # 0x405c8d-0x405c9f: ESI=0x24ee218; EDI=[EBP-0x18]+0x2668220;
            #                   CMP EDX,3; JLE 0x405eed (scalar body)
            esi = 0x24ee218
            edi = _i32(0x2668220 + off_1c)
            if n > 3:
                # 0x405ca5..0x405ecf — 4x-unrolled copy body (48 FLD/FSTP
                # pairs); same column table at +0x0/0x8/0x10/0x18, stepping
                # ESI/EDI by 0x20 and the counter by 4.
                while True:
                    # 0x405ca7: ADD ECX, 0x4
                    ecx = _i32(ecx + 4)
                    for k in range(4):  # the four unrolled rows (k = 0..3)
                        for d_off, s_off in _COPY_COLS:
                            _MEM.stf(esi + d_off + 8 * k,
                                     _MEM.ldf(edi + s_off + 8 * k))
                    # 0x405ecf-0x405ed5: ESI += 0x20; EDI += 0x20; EAX -= 4
                    esi = _i32(esi + 0x20)
                    edi = _i32(edi + 0x20)
                    n = _i32(n - 4)
                    # 0x405eda-0x405edf: CMP EAX,3; JG 0x405ca5
                    if n <= 3:
                        break
                # 0x405ee5-0x405ee7: TEST EAX,EAX; JLE 0x405f86
                if n > 0:
                    while True:  # scalar remainder, 0x405eed..0x405f80
                        # 0x405eef: INC ECX
                        ecx = _i32(ecx + 1)
                        for d_off, s_off in _COPY_COLS:
                            _MEM.stf(esi + d_off, _MEM.ldf(edi + s_off))
                        # 0x405f77-0x405f7d: ESI += 8; EDI += 8; EAX -= 1
                        esi = _i32(esi + 8)
                        edi = _i32(edi + 8)
                        n = _i32(n - 1)
                        # 0x405f7e-0x405f80: TEST EAX,EAX; JG 0x405eed
                        if n <= 0:
                            break
            else:
                while True:  # scalar copy body, 0x405eed..0x405f80
                    # 0x405eef: INC ECX
                    ecx = _i32(ecx + 1)
                    for d_off, s_off in _COPY_COLS:
                        _MEM.stf(esi + d_off, _MEM.ldf(edi + s_off))
                    # 0x405f77-0x405f7d: ESI += 8; EDI += 8; EAX -= 1
                    esi = _i32(esi + 8)
                    edi = _i32(edi + 8)
                    n = _i32(n - 1)
                    # 0x405f7e-0x405f80: TEST EAX,EAX; JG 0x405eed
                    if n <= 0:
                        break

        # LAB_00405f86 — 0x405f86..0x405f94:
        #   [EBP-0x4] = ECX; FUN_00443caf(&local_8, &probe_record)
        local_8 = _I32(ecx)
        FUN_00443caf(local_8, probe_record)

        # 0x405f99-0x405fa4: ESI = panel_count; TEST; JLE 0x4060c4
        m = _i32(panel_count.value)
        if m > 0:
            # 0x405faa-0x405fb6: EDX = [EBP-0x14] + 0x24e2904 ([EBP-0x1c]);
            #                    EDI = 0x26a26a0
            edx = _i32(off_20 + 0x24e2904)   # local_20
            edi = 0x26a26a0                  # puVar4
            # 0x405fbb-0x405fc5: flag = ([EBP-0x18] != 0x960) via SETNZ
            flag_ne_960 = 1 if off_1c != 0x960 else 0
            while True:  # inner do-while; bottom test 0x4060b9: JG 0x405fc8
                # 0x405fc8-0x406018: first FUN_0044400f call, +100.0 variant
                _MEM.stf(DAT_024e4818, _MEM.ldf(edi))          # 0x405fcf
                _MEM.stf(DAT_024e4820, _MEM.ldf(edi + 0x3e78))  # 0x405fe3
                _MEM.sti(edx, 0)                                # 0x405fe1
                _MEM.stf(DAT_024e4828, _MEM.ldf(edi + 0x7cf0))  # 0x405fef
                _MEM.stf(DAT_024e4800, _MEM.ldf(edi))          # 0x405ff7
                _MEM.stf(DAT_024e4808, _MEM.ldf(edi + 0x3e78))  # 0x406003
                # 0x406009-0x406018: FADD double ptr [0x47a8b0]; FSTP
                # [0x24e4810] — x87 80-bit add rounded to binary64 on store;
                # Python float is binary64 throughout (see module note).
                _MEM.stf(DAT_024e4810,
                         _MEM.ldf(edi + 0x7cf0) + CONST_100.value)
                # 0x40601e-0x40601f: CALL 0x44400f (&probe_record)
                FUN_0044400f(probe_record)
                # 0x40602c: EBX = probe_status
                ebx = _i32(probe_status.value)
                # 0x406032-0x406070: second call, -100.0 variant
                _MEM.stf(DAT_024e4818, _MEM.ldf(edi))          # 0x406032
                _MEM.stf(DAT_024e4820, _MEM.ldf(edi + 0x3e78))  # 0x40603e
                _MEM.stf(DAT_024e4828, _MEM.ldf(edi + 0x7cf0))  # 0x40604a
                _MEM.stf(DAT_024e4800, _MEM.ldf(edi))          # 0x406052
                _MEM.stf(DAT_024e4808, _MEM.ldf(edi + 0x3e78))  # 0x40605e
                # 0x406064-0x406070: FSUB double ptr [0x47a8b0]; FSTP
                # [0x24e4810] — same 80-bit-vs-binary64 note as the FADD.
                _MEM.stf(DAT_024e4810,
                         _MEM.ldf(edi + 0x7cf0) - CONST_100.value)
                # 0x406076-0x406077: CALL 0x44400f (&probe_record)
                FUN_0044400f(probe_record)
                # 0x40607f: EBX += probe_status
                ebx = _i32(ebx + probe_status.value)
                # 0x40608b-0x4060a9: if EBX == 2:
                #   *local_20 = row (0x406097, unconditional on this path);
                #   if flag_ne_960 != 0 and local_20[-1999] != 0:
                #       local_20[-1999] = 0   (0x4060a9, offset -0x1f3c)
                if ebx == 2:
                    _MEM.sti(edx, row)
                    if flag_ne_960 != 0 and _MEM.ldi(edx - 0x1f3c) != 0:
                        _MEM.sti(edx - 0x1f3c, 0)
                # 0x4060af-0x4060be: ESI -= 1; EDI += 8; EDX += 4; JG loop
                m = _i32(m - 1)
                edi = _i32(edi + 8)
                edx = _i32(edx + 4)
                if m > 0:
                    continue
                break

        # 0x4060c4-0x4060f7: advance outer loop
        row = _i32(row + 1)           # 0x4060ca INC ECX
        p_info = _i32(p_info + 4)     # 0x4060ce ADD EAX, 4
        off_20 = _i32(off_20 + 0x1f3c)  # 0x4060d6 ADD EDX, 0x1f3c
        off_1c = _i32(off_1c + 0x960)   # 0x4060df ADD EDI, 0x960
        count = _i32(count - 1)       # 0x4060e5 DEC EBX
        # 0x4060f5-0x4060f7: TEST EBX,EBX; JG 0x405c75
        if count > 0:
            continue
        break

    # 0x4060fd-0x406103: POP EDI/ESI/EBX; MOV ESP,EBP; POP EBP; RET
    return


# Native-name alias (registry keeps FUN_00405c30 canonical for address lookups).
FUN_00405c30 = block_copy_and_status_probe
