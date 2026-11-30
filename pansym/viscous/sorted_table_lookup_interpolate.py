"""sorted_table_lookup_interpolate (FUN_00421876) — readable translation of
Pansym98.exe code at 0x421876.

Native address range: 0x421876 .. 0x421941 (exclusive end), 204 bytes,
11 basic blocks (Ghidra 12.2).
Native signature:  void FUN_00421876(float *param_1, float *param_2,
                   int *param_3, float *param_4, float *param_5)
                   [stdcall, RET 0x14: callee cleans the five 4-byte args]
Frame:             SUB ESP,0xc; PUSH EBX/ESI/EDI/EBP; no EBP frame;
                   args at ESP+0x20..+0x34: param_1 @ +0x20, param_2 @
                   +0x24, param_3 @ +0x28, param_4 @ +0x2c, param_5 @ +0x30.
Semantics:         sorted-table lookup with linear interpolation.  Locates
                   *lookup_value_cell inside the sorted-ascending table
                   x_table (x_table[0 .. *count-1], parallel values in
                   y_table) and writes the linear interpolation into
                   *out_cell.  Below the table (*lookup < x_table[0], or
                   unordered) it writes y_table[0]; at/above the top it
                   writes y_table[*count-1].
Globals touched:   none (all data through parameters).
Calls:             none.
Callers:           0x41aede, 0x420f04, 0x41ef0e, 0x41c703, 0x420e49,
                   0x4214c2, 0x420b41 (from index.json).

Translation notes (preserved verbatim from the raw translation):
- Branch conditions were verified against the address-annotated
  disassembly (JP 0x4218fd targets the loop-continue block INC EBX..;
  JZ 0x421906 targets the interpolation block), confirming Ghidra's
  continue-condition (x_table[cursor+1] <= query || query < x_table[cursor]):
  the scan advances while query is outside the bracket
  [x_table[cursor], x_table[cursor+1]) and stops on the bracket (or when
  the counter remaining = *count - 1 runs out, in which case
  bracket_index = *count + 1 — a native out-of-table read).
- x87 modelling: float10 (80-bit) values are modelled as Python floats
  (binary64); single-operation differences of a few ulp vs native are
  possible (noted per previous convention).
- Unordered (NaN) compares: native x87 flag tests treat NaN as
  "continue scanning" in both loop tests (C2 set); this Python version
  relies on Python comparison semantics (NaN comparisons are False),
  which reproduces the native continue behaviour for the JP/JZ targets
  as verified above.


Moved from the flat ``port_sync/FUN_00421876.py`` to
``pansym/viscous/sorted_table_lookup_interpolate.py`` (deep-refactor step 28,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_00421876.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations


def _i32(x: int) -> int:
    """Wrap to signed 32-bit, modelling x86 32-bit register arithmetic."""
    x &= 0xFFFFFFFF
    return x - 0x100000000 if x & 0x80000000 else x


class _F32:
    """One float32 slot; models a dword global or *param cell."""
    __slots__ = ("value",)

    def __init__(self, value: float = 0.0):
        self.value = float(value)


class _I32:
    """One signed 32-bit slot; models an int32 global or *param cell."""
    __slots__ = ("value",)

    def __init__(self, value: int = 0):
        self.value = _i32(value)

    # pointer-deref interop: callees modelled with the [0] cell
    # convention read/write *param through subscript.
    def __getitem__(self, idx):
        return self.value

    def __setitem__(self, idx, v):
        self.value = v
class _F32Arr:
    """Sparse float32 array; index 0 is the native base address.

    Supports [int] indexing (negative indices address below the base,
    mirroring native table[-1] arithmetic).  Unwritten cells read 0.0.
    """
    __slots__ = ("name", "cells")

    def __init__(self, name: str, base_index: int = 0):
        self.name = name
        self.cells = {}

    def __getitem__(self, idx: int) -> float:
        return self.cells.get(_i32(idx), 0.0)

    def __setitem__(self, idx: int, v: float) -> None:
        self.cells[_i32(idx)] = float(v)


def sorted_table_lookup_interpolate(
    x_table,
    y_table,
    count_cell,
    lookup_value_cell,
    out_cell,
) -> None:
    """Mirror of 0x421876..0x42193c.

    x_table: _F32Arr-like, element 0 = native param_1[0] (x table).
    y_table: _F32Arr-like, element 0 = native param_2[0] (y table).
    count_cell: object with .value = int32 count.
    lookup_value_cell: object with .value = float lookup value.
    out_cell: object with .value = float out cell.
    """
    # 0x42188d: FLD float ptr [EAX]  (EAX = param_4)
    query = float(lookup_value_cell.value)   # kept in ST1 across the tests
    # 0x421898: FST ST1; 0x42189a: FCOMP float ptr [EDX]  (EDX = param_1)
    # 0x42189e: AND AH,0x5; 0x4218a1: JZ 0x4218ac
    # JZ iff AH&0x5 == 0 iff query >= *param_1 (ordered): search path.
    if not (query >= x_table[0]):
        # 0x4218a3-0x4218a7: *param_5 = *param_2
        out_cell.value = y_table[0]
        return
    # 0x4218ac-0x4218be: FLD ST0; FCOMP param_1[*count-1];
    # AND AH,0x5; JNP 0x4218ca  -> search iff query < x_table[*count-1]
    # (ordered; unordered falls into the copy, matching native C2 handling:
    # JNP is taken when C2=1).
    if query < x_table[_i32(count_cell.value - 1)]:
        # 0x4218ca-0x4218d6: remaining = *count - 1; bracket_index = 2;
        # if (remaining <= 0) skip scan (JLE 0x421906)
        remaining = _i32(count_cell.value - 1)
        bracket_index = 2
        cursor = 0                    # element index of the bracket probe
        if 0 < remaining:
            # 0x4218d8: EBP = param_1 + 1  (x_table[cursor+1] probe)
            while True:               # loop head 0x4218db
                # 0x4218db-0x4218ea: FCOMP x_table[cursor+1] vs query;
                # AND AH,0x5; JP 0x4218fd (CONTINUE block) iff query >=
                # x_table[cursor+1] (ordered; C2 -> fall to second test,
                # native also continues there).
                if query >= x_table[cursor + 1]:
                    pass                # JP 0x4218fd: continue scan
                elif not (query >= x_table[cursor]):
                    # 0x4218fb: JZ 0x421906 NOT taken (query <
                    # x_table[cursor] or unordered): continue scan via
                    # fall-through to the same block at 0x4218fd.
                    pass
                else:
                    break               # JZ 0x421906: bracket found
                # 0x4218fd-0x421904 (continue block): bracket_index++;
                # cursor++; remaining--; loop while 0 < remaining
                bracket_index = _i32(bracket_index + 1)
                cursor = _i32(cursor + 1)
                remaining = _i32(remaining - 1)
                if not (0 < remaining):
                    break
        # 0x421906-0x42192c: interpolation on
        #   [x_table[bracket_index-2], x_table[bracket_index-1]] /
        #   y_table same indices.
        y_lo = y_table[_i32(bracket_index - 2)]
        y_span = y_table[_i32(bracket_index - 1)] - y_lo
        x_lo = x_table[_i32(bracket_index - 2)]
        x_span = x_table[_i32(bracket_index - 1)] - x_lo
        # *out_cell = ((query - x_lo) * y_span) / x_span + y_lo
        out_cell.value = ((query - x_lo) * y_span) / x_span + y_lo
    else:
        # 0x4218c0-0x4218c8: *out_cell = y_table[*count-1]
        out_cell.value = y_table[_i32(count_cell.value - 1)]
    # 0x42192e-0x42193f: epilogue; RET 0x14
    return


FUN_00421876 = sorted_table_lookup_interpolate  # legacy alias for callers
