"""influence_column_average (FUN_0040598f) — literal Python translation of Pansym98.exe code at 0x40598f.

Native address range: 0x40598f .. 0x405c2f (exclusive end), 673 bytes,
10 basic blocks (Ghidra 12.2, body range 0x40598f-0x405c2f).
Native signature:  void FUN_0040598f(undefined4 *param_1, undefined4 *param_2,
                   undefined4 *param_3, double *param_4, double *param_5,
                   double *param_6, undefined4 param_7) — stdcall [RET 0x1c:
                   callee cleans 7 stack args = 0x1c bytes]
Frame:             PUSH EBP; MOV EBP,ESP; SUB ESP,0x64; PUSH EBX/ESI/EDI ...
                   POP EDI/ESI/EBX; MOV ESP,EBP; POP EBP; RET 0x1c.
                   Frame holds 12 doubles: 9 callee-output pairs (dA..dI),
                   3 input copies (dJ..dL); plus one dword temp at EBP-0x4.
Globals touched:   dbl_zero_pool (double, zero-init constant pool) — init source
                   for the 9 pair slots and for the 3 column accumulators;
                   enable_setup_flag (int32) — enable flag for the 3 setup calls;
                   column_count (int32) — element count, zeroed here;
                   column_block (2D double block; element (row r, col c) at
                   index r + c*0x26 — rows contiguous within a column, column
                   stride 0x26 doubles = 0x130 bytes; columns 0, 0x26, 0x4c) — column sums;
                   base_sum_a / base_sum_b / base_sum_c (doubles);
                   engine_out_c / engine_out_b / engine_out_a (doubles) —
                   filled via influence_engine, then read by FADD;
                   DAT_0047a800 (opaque buffer, address passed to influence_engine)
Calls:             compute_influence_a (0x40d299), compute_influence_b (0x40d657),
                   compute_influence_c (0x40e012), influence_engine (0x416e41)
Callers:           0x4018c8, 0x404db8, 0x406104

Translation notes:
- x87 FPU is modelled with Python float (binary64). On hardware every
  FADD/FADDP/FDIVR runs in 80-bit float10 and only FST/FSTP rounds to
  binary64; the long column sums here can therefore differ from the native
  result in the low bits. Deviation points are marked with [80-bit].
- The nine "undefined4 pair" locals are modelled as nine _F64 slots dA..dI.
  Assembly shows each pair is a naturally-ordered double whose dwords are
  loaded from dbl_zero_pool/DAT_0047a734 (both dwords zero-initialized, so
  each slot starts as 0.0; the Ghidra pseudocode renders the same inits as
  "= 0"). The FLD double ptr [EBP-0x8/-0x10/-0x18] operands fix the true
  pairing: dA@EBP-0x8 (Ghidra CONCAT44(uStack_8, local_c)), dB@EBP-0x10
  (uStack_10/local_14), dC@EBP-0x18 (uStack_18/local_1c), dD@EBP-0x20,
  dE@EBP-0x28, dF@EBP-0x30, dG@EBP-0x38, dH@EBP-0x40, dI@EBP-0x48.
  UNRESOLVED: none for the pairing; the pseudocode's CONCAT44 ordering is a
  decompiler artifact, the assembly is self-consistent.
- Register-stack bookkeeping (FST ST2/FST ST3 keeping copies of fVar6/fVar7,
  FSTP ST1, and the closing FFREE ST5..ST0) has no semantic effect and is
  noted in comments only.
- UNRESOLVED: pseudocode vs assembly disagree on which of fVar5/fVar6/fVar7
  is added to which column mean at 0x405bee-0x405c19. Raw bytes decode
  unambiguously: FDIVR ST0,ST4 / FADD ST0,ST1 / FSTP [param_4];
  FDIVR ST0,ST5 / FADD ST0,ST2 / FSTP [param_5]; FDIVR ST0,ST6 / FADD ST0,ST3
  / FSTP [param_6], with ST1=fVar7, ST2=fVar6, ST3=fVar5 after each FILD
  (depth-6 stack confirmed by the epilogue FFREE ST5..ST0). The translation
  follows the ASSEMBLY: *param_4 = col0_mean + fVar7, *param_5 = col1_mean
  + fVar6, *param_6 = col2_mean + fVar5. The pseudocode's diagonal pairing
  (in_ST3+fVar5, in_ST5+fVar7) is NOT what the CPU executes.


Moved from the flat ``port_sync/FUN_0040598f.py`` to
``pansym/influence/influence_column_average.py`` (deep-refactor step 25,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_0040598f.py``
is now a module-alias transition shim resolving to this
module object."""

import struct

from pansym.influence.compute_influence_a import FUN_0040d299 as compute_influence_a  # native 0x40d299 (exported separately)
from pansym.influence.compute_influence_b import FUN_0040d657 as compute_influence_b  # native 0x40d657 (exported separately)
from pansym.influence.compute_influence_c import FUN_0040e012 as compute_influence_c  # native 0x40e012 (exported separately)
from pansym.influence.influence_engine import FUN_00416e41 as influence_engine  # native 0x416e41 (exported separately)
from pansym.native.cells import SharedI32 as _SI32, SharedF64 as _SF64, SharedI32Arr as _SI32Arr, SharedF64Arr as _SF64Arr, SharedF32Arr as _SF32Arr  # VERIFY-stage shared native-cell store


def _i32(x):
    """Wrap to signed 32-bit, modelling x86 32-bit register arithmetic."""
    x &= 0xFFFFFFFF
    return x - 0x100000000 if x & 0x80000000 else x


class _I32:
    """One signed 32-bit global slot; models a dword-ptr global."""
    __slots__ = ("value",)

    def __init__(self, value=0):
        self.value = _i32(value)


class _F64:
    """One 64-bit double slot; models a stack double or a double global.

    Also stands in for an `undefined4 *` pair treated as one double: the
    callee receives the slot object itself as the pointer argument.
    """
    __slots__ = ("value",)

    def __init__(self, value=0.0):
        self.value = float(value)


class _U4X2:
    """Caller-owned storage of two dwords (8 bytes) behind an undefined4 *.

    This function reads param_1[0]/param_1[1] as the low/high dwords of one
    double (copied to dJ/dK/dL and passed on to influence_engine).
    """
    __slots__ = ("lo", "hi")

    def __init__(self, lo=0, hi=0):
        self.lo = _i32(lo)
        self.hi = _i32(hi)

    @property
    def value(self):
        return struct.unpack("<d", struct.pack(
            "<II", self.lo & 0xFFFFFFFF, self.hi & 0xFFFFFFFF))[0]


class _DBlock:
    """Double-addressable memory block; models column_block (2D double array).

    Indexed in double units: element (row, col) lives at index row + col*0x26
    (column stride 0x26 doubles = 0x130 bytes; rows contiguous within a
    column — confirmed by FLD [ESI-0x18] = row+1/col0 in the unrolled loop).
    Missing elements read as 0.0, matching zero-initialized .data storage.
    """
    __slots__ = ("data",)

    def __init__(self):
        self.data = {}

    def __getitem__(self, idx):
        return self.data.get(idx, 0.0)

    def __setitem__(self, idx, val):
        self.data[idx] = float(val)


class _Blob:
    """Opaque pointer target; models &DAT_0047a800 passed to influence_engine."""
    __slots__ = ()


# Globals at their native addresses (all zero-initialized .data storage).
dbl_zero_pool = _F64()      # @ 0x47a730  double zero-constant pool
enable_setup_flag = _SI32(0x26C5DAC)      # @ 0x26c5dac int32 enable flag (arena-backed: shared 0x26c5d block)
column_count = _SI32(0x24EA9D8)      # @ 0x24ea9d8 int32 element count (arena-backed: shared native cell)
column_block = _DBlock()   # @ 0x24ea648 2D double block, row stride 0x26
base_sum_a = _SF64(0x26734A8)     # @ 0x26734a8 double (arena-backed: shared native cell)
base_sum_b = _SF64(0x26734B0)     # @ 0x26734b0 double (arena-backed: shared native cell)
base_sum_c = _SF64(0x26734B8)     # @ 0x26734b8 double (arena-backed: shared native cell)
engine_out_a = _SF64(0x491960)      # @ 0x491960 double (influence_engine output) (arena-backed: shared native cell)
engine_out_b = _SF64(0x491968)      # @ 0x491968 double (influence_engine output) (arena-backed: shared native cell)
engine_out_c = _SF64(0x491970)      # @ 0x491970 double (influence_engine output) (arena-backed: shared native cell)
DAT_0047a800 = _Blob()     # @ 0x47a800 opaque buffer (influence_engine input)


def influence_column_average(param_1, param_2, param_3, param_4, param_5, param_6, param_7) -> None:
    """Mirror of 0x40598f..0x405c2d.

    param_1/2/3: _U4X2 — native `undefined4 *` pointing at 8 bytes read as
                 one double each.
    param_4/5/6: _F64 — native `double *` caller-owned outputs.
    param_7:     int (undefined4).
    stdcall RET 0x1c is modelled by the plain Python return (callee cleans
    the 7 stack args itself; nothing to do here).
    """
    # --- 0x405995-0x405a4f: frame init -----------------------------------
    # Each of the nine callee-output doubles is initialized from the two
    # dwords at dbl_zero_pool/DAT_0047a734 (both zero-initialized => 0.0),
    # in natural little-endian order (see FLD double ptr [EBP-0x8] etc.).
    dA = _F64(dbl_zero_pool.value)   # @ EBP-0x8  (pair uStack_8/local_c)
    dB = _F64(dbl_zero_pool.value)   # @ EBP-0x10 (pair uStack_10/local_14)
    dC = _F64(dbl_zero_pool.value)   # @ EBP-0x18 (pair uStack_18/local_1c)
    # 0x4059b8: MOV dword ptr [0x24ea9d8], EAX (EAX=0 from XOR at 0x405995)
    column_count.value = 0
    dD = _F64(dbl_zero_pool.value)   # @ EBP-0x20 (pair uStack_20/local_24)
    dE = _F64(dbl_zero_pool.value)   # @ EBP-0x28 (pair uStack_28/local_2c)
    dF = _F64(dbl_zero_pool.value)   # @ EBP-0x30 (pair uStack_30/local_34)
    dG = _F64(dbl_zero_pool.value)   # @ EBP-0x38 (pair uStack_38/local_3c)
    dH = _F64(dbl_zero_pool.value)   # @ EBP-0x40 (pair uStack_40/local_44)
    dI = _F64(dbl_zero_pool.value)   # @ EBP-0x48 (pair uStack_48/local_4c)

    # 0x405a42: CMP dword ptr [0x26c5dac], 0x0; 0x405a55: JZ 0x405a90
    if enable_setup_flag.value != 0:
        # 0x405a52-0x405a63: CALL 0x40d299  (LEA -0x18/-0x10/-0x8 = &dC/&dB/&dA)
        compute_influence_a(param_1, param_2, param_3, dA, dB, dC)
        # 0x405a68-0x405a77: CALL 0x40d657  (LEA -0x30/-0x28/-0x20 = &dF/&dE/&dD)
        compute_influence_b(param_1, param_2, param_3, dD, dE, dF)
        # 0x405a7c-0x405a8b: CALL 0x40e012  (LEA -0x48/-0x40/-0x38 = &dI/&dH/&dG)
        compute_influence_c(param_1, param_2, param_3, dG, dH, dI)

    # --- 0x405a90-0x405aba: copy the three input dword-pairs -------------
    dJ = _F64(param_1.value)   # @ EBP-0x50 ([-0x50]=*param_1, [-0x4c]=param_1[1])
    dK = _F64(param_2.value)   # @ EBP-0x58 ([-0x58]=*param_2, [-0x54]=param_2[1])
    dL = _F64(param_3.value)   # @ EBP-0x60 ([-0x60]=*param_3, [-0x5c]=param_3[1])

    # 0x405aab-0x405adc: CALL 0x416e41
    #   (&DAT_0047a800, &dJ, &dK, &dL, &engine_out_c, &engine_out_b,
    #    &engine_out_a, param_7)
    influence_engine(DAT_0047a800, dJ, dK, dL,
                 engine_out_c, engine_out_b, engine_out_a, param_7)

    # --- 0x405ae1-0x405b01: fVar5 = dA + 0x26734a8 + dD + dG + 0x491970 --
    # FLD [EBP-0x8]; FADD [0x26734a8]; FADD [EBP-0x20]; FADD [EBP-0x38];
    # FADD [0x491970]; FST [ESI]; FSTP ST1 (bookkeeping: 80-bit copy of
    # fVar5 stays in the register stack as ST1 for the final FADD below).
    # [80-bit]: hardware keeps fVar5 in float10; the value added back at
    # 0x405c02 is the 80-bit register copy, not this rounded memory store.
    fVar5 = (dA.value + base_sum_a.value + dD.value + dG.value
             + engine_out_c.value)                      # [80-bit]
    param_4.value = fVar5                               # 0x405aff: FST [ESI]

    # --- 0x405b03-0x405b1a: fVar6 = dB + 0x26734b0 + dE + dH + 0x491968 --
    # FLD [EBP-0x10]; FADD [0x26734b0]; FADD [EBP-0x28]; FADD [EBP-0x40];
    # FADD [0x491968]; FST ST2 (bookkeeping); FSTP [EBX]
    fVar6 = (dB.value + base_sum_b.value + dE.value + dH.value
             + engine_out_b.value)                      # [80-bit]
    param_5.value = fVar6                               # 0x405b1a: FSTP [EBX]

    # --- 0x405b1c-0x405b33: fVar7 = dC + 0x26734b8 + dF + dI + 0x491960 --
    # FLD [EBP-0x18]; FADD [0x26734b8]; FADD [EBP-0x30]; FADD [EBP-0x48];
    # FADD [0x491960]; FST ST3 (bookkeeping); FSTP [EDX]
    fVar7 = (dC.value + base_sum_c.value + dF.value + dI.value
             + engine_out_a.value)                      # [80-bit]
    param_6.value = fVar7                               # 0x405b33: FSTP [EDX]

    # --- 0x405b35-0x405b3d: count test -----------------------------------
    # 0x405b35: MOV EDX, [0x24ea9d8]; TEST EDX,EDX; JZ 0x405c1b
    count = column_count.value
    if count == 0:
        # 0x405c1b-0x405c2d: epilogue (POP EDI/ESI/EBX, FFREE ST5..ST0 —
        # register-stack bookkeeping with no semantic effect), RET 0x1c.
        return

    # --- 0x405b43-0x405b5d: column accumulators := dbl_zero_pool (0.0) ----
    # FLD [0x47a730]; FSTP ST4 / FLD [0x47a730]; FSTP ST5 /
    # FLD [0x47a730]; FSTP ST6  ->  st3/st4/st5 := 0.0
    st3 = dbl_zero_pool.value   # column 0 sum (element offset +0)
    st4 = dbl_zero_pool.value   # column 1 sum (element offset +0x26)
    st5 = dbl_zero_pool.value   # column 2 sum (element offset +0x4c)

    # 0x405b49: MOV ECX, EDX (iVar2 = count); 0x405b65: LEA ESI, [0x24ea648]
    iVar2 = count
    row = 0   # ESI, element offset (in doubles) relative to column_block

    # 0x405b5f: TEST EDX,EDX; JLE 0x405bee  (only count < 0 can reach here)
    goto_LAB_00405bee = False
    if count > 0:
        # 0x405b6b: CMP EDX, 0x3; 0x405b6e: JLE 0x405bd2 (skip unrolled part)
        if count > 3:
            # --- 0x405b70-0x405bcc: 4-row unrolled accumulation ---------
            # Per iteration (first-iteration native offsets shown; ESI is
            # advanced by 0x20 once, before the adds):
            #   0x405b70 FLD [ESI]          row+0, col0
            #   0x405b7d FLD [ESI+0x110]    row+0, col1
            #   0x405b85 FLD [ESI+0x240]    row+0, col2
            #   0x405b8d FLD [ESI-0x18]     row+1, col0
            #   0x405b92 FLD [ESI+0x118]    row+1, col1
            #   0x405b9a FLD [ESI+0x248]    row+1, col2
            #   0x405ba2 FLD [ESI-0x10]     row+2, col0
            #   0x405ba7 FLD [ESI+0x120]    row+2, col1
            #   0x405baf FLD [ESI+0x250]    row+2, col2
            #   0x405bb7 FLD [ESI-0x8]      row+3, col0
            #   0x405bbc FLD [ESI+0x128]    row+3, col1
            #   0x405bc4 FLD [ESI+0x258]    row+3, col2
            # each followed by FADDP ST4/ST5/ST6 resp. Order below is the
            # exact native FADDP order. [80-bit]: sums kept in float10.
            while True:                       # do { } while (3 < iVar2)
                iVar2 = _i32(iVar2 - 4)       # 0x405b72: SUB ECX, 0x4
                st3 = st3 + column_block[row]              # FADDP ST4
                st4 = st4 + column_block[row + 0x26]       # FADDP ST5
                st5 = st5 + column_block[row + 0x4c]       # FADDP ST6
                st3 = st3 + column_block[row + 1]
                st4 = st4 + column_block[row + 1 + 0x26]
                st5 = st5 + column_block[row + 1 + 0x4c]
                st3 = st3 + column_block[row + 2]
                st4 = st4 + column_block[row + 2 + 0x26]
                st5 = st5 + column_block[row + 2 + 0x4c]
                st3 = st3 + column_block[row + 3]
                st4 = st4 + column_block[row + 3 + 0x26]
                st5 = st5 + column_block[row + 3 + 0x4c]
                row = row + 4                 # 0x405b75: LEA ESI,[ESI+0x20]
                if not (iVar2 > 3):           # 0x405b7a/0x405bcc: CMP/JG
                    break
            # 0x405bce: TEST ECX,ECX; 0x405bd0: JLE 0x405bee
            if iVar2 <= 0:
                goto_LAB_00405bee = True
        if not goto_LAB_00405bee:
            # --- 0x405bd2-0x405bec: remainder loop (1 row/iteration) ----
            # FLD [ESI]; DEC ECX; LEA ESI,[ESI+8]; FADDP ST4;
            # FLD [ESI+0x128]; FADDP ST5; FLD [ESI+0x258]; FADDP ST6
            while True:                       # do { } while (0 < iVar2)
                iVar2 = _i32(iVar2 - 1)       # 0x405bd4: DEC ECX
                st3 = st3 + column_block[row]              # FADDP ST4
                st4 = st4 + column_block[row + 0x26]       # FADDP ST5
                st5 = st5 + column_block[row + 0x4c]       # FADDP ST6
                row = row + 1                 # 0x405bd5: LEA ESI,[ESI+8]
                if not (iVar2 > 0):           # 0x405bda/0x405bec: TEST/JG
                    break

    # --- LAB_00405bee (0x405bee-0x405c19): averages + base sums ----------
    # Register stack here (depth 6): ST0=fVar7, ST1=fVar6, ST2=fVar5,
    # ST3=st3 (col0 sum), ST4=st4 (col1 sum), ST5=st5 (col2 sum).
    # Each block: FILD count (push); FDIVR ST0, STn (ST0 = STn / count);
    # FADD ST0, STm (ST0 += fVar?); FSTP double ptr [out] (store + pop).
    # [80-bit]: FILD converts int32 exactly; the divide and add run in
    # float10; only the FSTP rounds to binary64.
    iVar1 = count   # pseudocode iVar1 = column_count (same live value)
    # 0x405bee-0x405c04: FDIVR ST0,ST4 (col0 mean); FADD ST0,ST1 (+ fVar7);
    #                    FSTP [EDI=param_4]
    # UNRESOLVED: pseudocode shows "+ fVar5" here; the raw bytes (D8 FC /
    # D8 C1) make it unambiguously + fVar7. Assembly is translated.
    param_4.value = st3 / count + fVar7               # [80-bit]
    # 0x405c06-0x405c10: FDIVR ST0,ST5 (col1 mean); FADD ST0,ST2 (+ fVar6);
    #                    FSTP [EAX=param_5]
    param_5.value = st4 / iVar1 + fVar6               # [80-bit]
    # 0x405c12-0x405c19: FDIVR ST0,ST6 (col2 mean); FADD ST0,ST3 (+ fVar5);
    #                    FSTP [ECX=param_6]
    # UNRESOLVED: pseudocode shows "+ fVar7" here; the raw bytes (D8 FE /
    # D8 C3) make it unambiguously + fVar5. Assembly is translated.
    param_6.value = st5 / iVar1 + fVar5               # [80-bit]

    # 0x405c1b-0x405c2d: POP EDI; POP ESI; FFREE ST5..ST0 (register-stack
    # bookkeeping, no semantic effect); POP EBX; MOV ESP,EBP; POP EBP;
    # RET 0x1c (callee cleans 7 args).
    return


# Native-name alias (registry keeps FUN_0040598f canonical for address lookups).
FUN_0040598f = influence_column_average
