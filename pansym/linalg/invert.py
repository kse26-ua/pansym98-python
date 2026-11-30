"""invert (invert_full_pivot, FUN_004122f1) — readable translation of Pansym98.exe code at 0x4122f1.

Native address range: 0x4122f1 .. 0x4127d8 (exclusive end), 1255 addresses,
51 basic blocks (Ghidra 12.2, body range 0x4122f1-0x4127d8).
Native signature:  void FUN_004122f1(int param_1, int *param_2, int *param_3)
                   [param_1 is a BYTE ADDRESS of the double matrix block;
                   param_2 points to the int row/col count n; param_3 points
                   to the int row stride (elements); cdecl-style stack args]
Frame:             none (leaf with calls; no EBP frame — see asm).
                   Epilogue RET 0xc (caller cleans three 4-byte args,
                   FUN_004122f1.asm.txt tail).
Globals touched:   pivot_col @ 0x4b3784 / pivot_row @ 0x4b3780 (int32),
                   FLAGS (int32 flag array @ 0x4b3788, n dwords zeroed per
                   call), perm_a @ 0x4b3370 / perm_b @ 0x4b3578 region (int32
                   permutation records: writes at 0x4b3370+4*it and
                   0x4b3578+4*it; restore reads the same ranges traversed in
                   reverse), matrix block at param_1 (doubles, addressed by
                   absolute byte address);
                   constants _DAT_0047a730 (0.0 @ 0x47a730, verified),
                   _DAT_0047a6a8 (1.0 @ 0x47a6a8, verified); opaque records
                   DAT_0047a698 / DAT_0047eec8 (passed to FUN_00444f80).
Calls:             FUN_00444f80 (0x444f80, cdecl) — singular-matrix report.
Callers:           0x40f664, 0x406af4 (from index.json).

Translation notes:
- The matrix is modelled as MAT, a sparse float64 dict keyed by ABSOLUTE
  element index (native byte address // 8); param_1 is the native byte
  address of the block end, and local_24 = param_1 - (stride*8 + 8) is the
  row-0/col-0 base. Element (row r, col c), 1-based, sits at byte address
  local_24 + r*(stride*8) + c*8.
- Pivot search condition "0.0 < |candidate| - |current|" (pseudo line 92)
  is kept verbatim (strict greater-than on the difference, not a direct
  magnitude compare — FCOMPP/FSUB decode verified against
  FUN_004122f1.asm.txt).
- The elimination update strides BOTH pointers by the row stride
  (pdVar8/pdVar13 walk COLUMNS, pseudo lines 196-222); translated exactly
  as printed, no transposition inferred.
- Flag word addressing: (&pivot_col)[k] == dword at 0x4b3784+4k; the
  flag array at 0x4b3788 is FLAGS[k-1] relative to that base. Modelled as
  FLAGS.get/.set(k) with base 0x4b3784; FLAGS.get(0) aliases
  pivot_col's address but is never accessed (zeroing covers 1..n).
- Restore pass reads the permutation arrays in reverse: at restore step j
  (0-based) it reads perm_a[n-1-j] (== piVar11[-0x82]) and perm_b[n-1-j]
  (== *piVar11); verified by address arithmetic (0x4b336c+4(n-j) and
  0x4b3574+4(n-j) vs write bases 0x4b3370 / 0x4b3578).
- The singular branch (pivot == 0.0) calls FUN_00444f80 and jumps to the
  function end, SKIPPING the restore pass (goto LAB_00412797); modelled
  with a singular flag + break.
- The 4x-unrolled loops are transcribed literally (unrolled body + tail).


Moved from the flat ``port_sync/FUN_004122f1.py`` to
``pansym/linalg/invert.py`` (deep-refactor step 26,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_004122f1.py``
is now a module-alias transition shim resolving to this
module object."""

from pansym.runtime.forrtl.formatted_write import FUN_00444f80  # native 0x444f80 (pending export)
from pansym.native.cells import SharedI32 as _SI32, SharedF64 as _SF64, SharedI32Arr as _SI32Arr, SharedF64Arr as _SF64Arr, SharedF32Arr as _SF32Arr  # VERIFY-stage shared native-cell store


def _i32(x):
    """Wrap to signed 32-bit, modelling x86 32-bit register arithmetic."""
    x &= 0xFFFFFFFF
    return x - 0x100000000 if x & 0x80000000 else x


class _I32:
    """One signed 32-bit slot; models a dword global."""
    __slots__ = ("value",)

    def __init__(self, value=0):
        self.value = _i32(value)

    # pointer-deref interop: callees modelled with the [0] cell
    # convention read/write *param through subscript.
    def __getitem__(self, idx):
        return self.value

    def __setitem__(self, idx, v):
        self.value = v
class _F64Arr:
    """Sparse float64 array keyed by ABSOLUTE element index (addr // 8),
    persisted in the shared image arena so it aliases the matrix storage
    the converters wrote (ARR_01dcb180 / 0x1dcb180 et al.)."""

    __slots__ = ("name",)

    def __init__(self, name):
        self.name = name

    @staticmethod
    def _arena():
        from pansym.native.arena import image_arena
        return image_arena()

    def get(self, idx):
        import struct as _st
        a = self._arena()
        off = ((_i32(idx) & 0xFFFFFFFF) * 8) & 0xFFFFFFFF
        b = bytes(a.get((off + k) & 0xFFFFFFFF, 0) & 0xFF for k in range(8))
        return _st.unpack("<d", b)[0]

    def set(self, idx, v):
        import struct as _st
        a = self._arena()
        off = ((_i32(idx) & 0xFFFFFFFF) * 8) & 0xFFFFFFFF
        for k, bb in enumerate(_st.pack("<d", float(v))):
            a[(off + k) & 0xFFFFFFFF] = bb


class _I32Arr:
    """Sparse int32 array; index 0 is the native base address."""
    __slots__ = ("name", "cells")

    def __init__(self, name):
        self.name = name
        self.cells = {}

    def get(self, idx):
        return self.cells.get(_i32(idx), 0)

    def set(self, idx, v):
        self.cells[_i32(idx)] = _i32(v)


# Globals at their native addresses.
pivot_col = _SI32(0x4B3784)                       # @ 0x4b3784 pivot column index (arena-backed: shared native cell)
pivot_row = _SI32(0x4B3780)                       # @ 0x4b3780 pivot row index (arena-backed: shared native cell)
FLAGS = _I32Arr("FLAGS")                 # base 0x4b3784; flags at [k]=0x4b3784+4k
perm_a = _I32Arr("perm_a")               # base 0x4b3370
perm_b = _I32Arr("perm_b")               # base 0x4b3578
MAT = _F64Arr("MAT")                     # matrix, absolute addr//8 keys

_ZERO = 0.0    # _DAT_0047a730 (verified)
_ONE = 1.0     # _DAT_0047a6a8 (verified)

# Opaque records passed by address (semantics UNRESOLVED — see docstring).
DAT_0047a698 = {"addr": 0x47a698}
DAT_0047eec8 = {"addr": 0x47eec8}


def invert_full_pivot(matrix_block_end_addr, n_cell, stride_cell) -> None:
    """Mirror of 0x4122f1..0x4127d4.

    matrix_block_end_addr: int — native byte address of the matrix block end.
    n_cell: _I32 (or int cell) — n (read only; never written).
    stride_cell: _I32 (or int cell) — row stride in elements (read only).
    """
    iVar12 = stride_cell.value        # row stride (elements)
    local_c = iVar12 * 8              # row stride (bytes)
    local_14 = n_cell.value           # n
    local_10 = local_c + 8
    local_18 = 1 if local_14 < 1 else 0
    if local_18 == 0:
        # zero n flag dwords at 0x4b3788.. (pseudo lines 53-70)
        iVar3 = local_14
        k = 1
        while 3 < iVar3:
            FLAGS.set(k, 0)
            FLAGS.set(k + 1, 0)
            FLAGS.set(k + 2, 0)
            FLAGS.set(k + 3, 0)
            k += 4
            iVar3 -= 4
        while 0 < iVar3:
            FLAGS.set(k, 0)
            k += 1
            iVar3 -= 1

    singular = False
    if local_18 == 0:
        local_24 = matrix_block_end_addr - local_10
        perm_idx = 0                  # local_20 walk into perm_a/perm_b
        local_28 = 1 if local_14 < 4 else 0
        local_1c = local_14
        while True:  # Gauss-Jordan outer step (0x41235c+)
            fVar16 = _ZERO
            local_8 = 1
            local_30 = 8              # byte col offset
            iVar3 = local_14
            # ---- full pivot search (0x412390+) ----
            while True:
                if FLAGS.get(local_8) != 1:
                    iVar7 = 1
                    p = (local_24 + local_30 + local_c) // 8
                    iVar14 = local_14
                    while True:
                        if FLAGS.get(iVar7) != 1:
                            in_ST1 = abs(MAT.get(p))
                            if _ZERO < in_ST1 - abs(fVar16):
                                fVar16 = MAT.get(p)
                                pivot_col.value = local_8
                                pivot_row.value = iVar7
                        iVar7 = _i32(iVar7 + 1)
                        p = _i32(p + iVar12)
                        iVar14 = _i32(iVar14 - 1)
                        if not (0 < iVar14):
                            break
                local_8 = _i32(local_8 + 1)
                local_30 = _i32(local_30 + 8)
                iVar3 = _i32(iVar3 - 1)
                if not (0 < iVar3):
                    break
            bVar15 = pivot_col.value != pivot_row.value
            FLAGS.set(pivot_row.value,
                      FLAGS.get(pivot_row.value) + 1)
            if bVar15:
                # swap matrix columns pivot_col and pivot_row down all rows
                # (pseudo lines 111-147; both pointers stride iVar12)
                pa = (local_24 + local_c + pivot_col.value * 8) // 8
                pb = (local_24 + local_c + pivot_row.value * 8) // 8
                iVar3 = local_14
                if local_28 == 0:
                    while 3 < iVar3:
                        t = MAT.get(pa)
                        MAT.set(pa, MAT.get(pb))
                        pa = _i32(pa + iVar12)
                        MAT.set(pb, t)
                        pb = _i32(pb + iVar12)
                        t = MAT.get(pa)
                        MAT.set(pa, MAT.get(pb))
                        pa = _i32(pa + iVar12)
                        MAT.set(pb, t)
                        pb = _i32(pb + iVar12)
                        t = MAT.get(pa)
                        MAT.set(pa, MAT.get(pb))
                        pa = _i32(pa + iVar12)
                        MAT.set(pb, t)
                        pb = _i32(pb + iVar12)
                        t = MAT.get(pa)
                        MAT.set(pa, MAT.get(pb))
                        pa = _i32(pa + iVar12)
                        MAT.set(pb, t)
                        pb = _i32(pb + iVar12)
                        iVar3 -= 4
                while 0 < iVar3:
                    t = MAT.get(pa)
                    MAT.set(pa, MAT.get(pb))
                    pa = _i32(pa + iVar12)
                    MAT.set(pb, t)
                    pb = _i32(pb + iVar12)
                    iVar3 -= 1
            # ---- pivot fetch / singular check (0x4124fa+) ----
            iVar7 = pivot_row.value * local_c
            perm_a.set(perm_idx, pivot_col.value)
            perm_b.set(perm_idx, pivot_row.value)
            piv_addr = local_24 + iVar7 + pivot_row.value * 8
            in_ST0 = MAT.get(piv_addr // 8)
            if in_ST0 == _ZERO:
                local_38 = [0]              # native &local_38 link cell
                FUN_00444f80(local_38, 0x42, 0x784ff00, DAT_0047a698, 0,
                             DAT_0047eec8)
                singular = True
                break  # goto LAB_00412797 (skips restore pass)
            MAT.set(piv_addr // 8, _ONE)
            # ---- normalise pivot column (pseudo lines 166-187) ----
            p = (local_24 + local_c + pivot_row.value * 8) // 8
            iVar3 = local_14
            if local_28 == 0:
                while True:
                    MAT.set(p, MAT.get(p) / in_ST0)
                    p = _i32(p + iVar12)
                    MAT.set(p, MAT.get(p) / in_ST0)
                    p = _i32(p + iVar12)
                    MAT.set(p, MAT.get(p) / in_ST0)
                    p = _i32(p + iVar12)
                    MAT.set(p, MAT.get(p) / in_ST0)
                    p = _i32(p + iVar12)
                    iVar3 = _i32(iVar3 - 4)
                    if iVar3 < 4:
                        break
                while 0 < iVar3:
                    MAT.set(p, MAT.get(p) / in_ST0)
                    p = _i32(p + iVar12)
                    iVar3 = _i32(iVar3 - 1)
            else:
                while 0 < iVar3:
                    MAT.set(p, MAT.get(p) / in_ST0)
                    p = _i32(p + iVar12)
                    iVar3 = _i32(iVar3 - 1)
            # ---- elimination sweep (pseudo lines 188-231) ----
            local_2c = 1
            row_piv = (local_24 + 8 + iVar7) // 8          # (r, 1) walk +1
            col_piv = (local_24 + local_c
                       + pivot_row.value * 8) // 8         # (1, r) walk +iVar12
            iVar3 = local_14
            while True:
                if local_2c != pivot_row.value:
                    in_ST0 = MAT.get(row_piv)
                    MAT.set(row_piv, _ZERO)
                    pdVar8 = (local_2c * 8 + local_24 + local_c) // 8
                    pdVar13 = col_piv
                    iVar14 = local_14
                    if local_28 == 0:
                        while 3 < iVar14:
                            MAT.set(pdVar8,
                                    MAT.get(pdVar8)
                                    - in_ST0 * MAT.get(pdVar13))
                            pdVar8 = _i32(pdVar8 + iVar12)
                            pdVar13 = _i32(pdVar13 + iVar12)
                            MAT.set(pdVar8,
                                    MAT.get(pdVar8)
                                    - in_ST0 * MAT.get(pdVar13))
                            pdVar8 = _i32(pdVar8 + iVar12)
                            pdVar13 = _i32(pdVar13 + iVar12)
                            MAT.set(pdVar8,
                                    MAT.get(pdVar8)
                                    - in_ST0 * MAT.get(pdVar13))
                            pdVar8 = _i32(pdVar8 + iVar12)
                            pdVar13 = _i32(pdVar13 + iVar12)
                            MAT.set(pdVar8,
                                    MAT.get(pdVar8)
                                    - in_ST0 * MAT.get(pdVar13))
                            pdVar8 = _i32(pdVar8 + iVar12)
                            pdVar13 = _i32(pdVar13 + iVar12)
                            iVar14 = _i32(iVar14 - 4)
                    while 0 < iVar14:
                        dVar2 = MAT.get(pdVar13)
                        pdVar13 = _i32(pdVar13 + iVar12)
                        MAT.set(pdVar8,
                                MAT.get(pdVar8) - in_ST0 * dVar2)
                        pdVar8 = _i32(pdVar8 + iVar12)
                        iVar14 = _i32(iVar14 - 1)
                local_2c = _i32(local_2c + 1)
                row_piv = _i32(row_piv + 1)
                iVar3 = _i32(iVar3 - 1)
                if not (0 < iVar3):
                    break
            perm_idx = _i32(perm_idx + 1)
            local_1c = _i32(local_1c - 1)
            if not (0 < local_1c):
                break

    # ---- restore pass (0x4126a1+; skipped when singular) ----
    if local_18 == 0 and not singular:
        k = _i32(local_14 - 1)            # reverse traversal
        iVar12 = local_14
        while True:
            if perm_a.get(k) != perm_b.get(k):
                pivot_col.value = perm_a.get(k)
                pivot_row.value = perm_b.get(k)
                base = matrix_block_end_addr - local_10
                pa = (base + 8 + pivot_col.value * local_c) // 8
                pb = (base + 8 + pivot_row.value * local_c) // 8
                iVar3 = local_14
                if 3 < local_14:
                    while 3 < iVar3:
                        dVar2 = MAT.get(pa)
                        iVar3 = _i32(iVar3 - 4)
                        MAT.set(pa, MAT.get(pb))
                        MAT.set(pb, dVar2)
                        dVar2 = MAT.get(pa + 1)
                        MAT.set(pa + 1, MAT.get(pb + 1))
                        MAT.set(pb + 1, dVar2)
                        dVar2 = MAT.get(pa + 2)
                        MAT.set(pa + 2, MAT.get(pb + 2))
                        MAT.set(pb + 2, dVar2)
                        dVar2 = MAT.get(pa + 3)
                        MAT.set(pa + 3, MAT.get(pb + 3))
                        MAT.set(pb + 3, dVar2)
                        pb = _i32(pb + 4)
                        pa = _i32(pa + 4)
                while 0 < iVar3:
                    dVar2 = MAT.get(pa)
                    MAT.set(pa, MAT.get(pb))
                    MAT.set(pb, dVar2)
                    pb = _i32(pb + 1)
                    pa = _i32(pa + 1)
                    iVar3 = _i32(iVar3 - 1)
            iVar12 = _i32(iVar12 - 1)
            k = _i32(k - 1)
            if not (0 < iVar12):
                break
    return


# Native-name alias (registry keeps FUN_004122f1 canonical for address lookups).
FUN_004122f1 = invert_full_pivot
