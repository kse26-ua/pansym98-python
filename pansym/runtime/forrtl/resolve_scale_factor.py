"""resolve_scale_factor (FUN_0045b690) — FORRTL format-interpreter scale-factor
resolver (for_intrp_fmt.c) in Pansym98.exe.

Native address range: 0x45b690 .. 0x45b709 (exclusive end), 121 addresses,
11 basic blocks (Ghidra 12.2).
Native signature:  int FUN_0045b690(int param_1,int param_2,int param_3,
                    int param_4)   [cdecl]
Frame:             PUSH EBP; MOV EBP,ESP; PUSH ESI
Globals touched:   string literals at 0x489b44 / 0x489b64
                   ("E:\\forrtl\\build\\for_intrp_fmt.c", both read
                   verbatim from the PE image)
Calls:             FUN_00464920 (0x464920, still raw in another slice),
                   error_report_basic (0x456760)
Callers:           format_interpreter_loop (0x45af20)

Translation notes:
- Scale-factor resolver (for_intrp_fmt.c).  iVar1 = *(int*)(param_1+8)
  is a pointer table; param_3 selects the interpretation of the index
  param_2: 3 -> double indirection **(int**)(iVar1 + param_2*4);
  10 -> FUN_00464920(*(iVar1 + param_2*4), *(iVar1 + 4 + param_2*4));
  anything else reports error_report_basic(0xc0000008, 2, str@0x489b44,
  0x7f7) and leaves param_2 unchanged.  param_4 != 9 reports
  error_report_basic(0xc0000008, 2, str@0x489b64, 0x7fa) and falls through.
  Returns the resolved param_2 either way.
- All pointer accesses go through the caller-provided raw-memory
  mapping `mem` (address -> byte), same convention as format_interpreter_loop.
- FUN_00464920 is owned by another slice and is imported lazily so this
  module stays importable out of order.


Moved from the flat ``port_sync/FUN_0045b690.py`` to
``pansym/runtime/forrtl/resolve_scale_factor.py`` (deep-refactor step 14,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_0045b690.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations


class _Ref:
    """Opaque native address marker (string literal in .rdata)."""

    __slots__ = ("addr", "note")

    def __init__(self, addr: int, note: str = "") -> None:
        self.addr = addr
        self.note = note

    def __repr__(self) -> str:
        return f"_Ref(0x{self.addr:08x})"


def _r32(mem, addr: int) -> int:
    """Dword load (little-endian)."""
    return (mem[addr] | (mem[addr + 1] << 8) | (mem[addr + 2] << 16)
            | (mem[addr + 3] << 24)) & 0xFFFFFFFF


# String literals (read verbatim from the PE image; both slots hold the
# same for_intrp_fmt.c path).
S_FORRTL_INTRP_FMT_00489B44 = _Ref(0x489B44,
                                   "E:\\forrtl\\build\\for_intrp_fmt.c")
S_FORRTL_INTRP_FMT_00489B64 = _Ref(0x489B64,
                                   "E:\\forrtl\\build\\for_intrp_fmt.c")


def resolve_scale_factor(param_1: int, param_2: int, param_3: int,
                         param_4: int, mem) -> int:
    """Mirror of 0x45b690..0x45b708 (see docstring).

    param_1: native address of a cell whose +8 dword is a pointer table;
    param_2: table index; param_3: interpretation selector; param_4:
    expected literal 9; mem: raw memory mapping (address -> byte).
    """
    from pansym.runtime.forrtl.indirect_call_thunk import FUN_00464920  # native 0x464920 (raw, other slice)
    from pansym.runtime.forrtl.error_report_basic import error_report_basic  # native 0x456760

    iVar1 = _r32(mem, param_1 + 8)
    if param_3 == 3:
        param_2 = _r32(mem, _r32(mem, iVar1 + param_2 * 4))
    elif param_3 == 10:
        param_2 = FUN_00464920(_r32(mem, iVar1 + param_2 * 4),
                               _r32(mem, iVar1 + 4 + param_2 * 4))
    else:
        error_report_basic(0xC0000008, 2, S_FORRTL_INTRP_FMT_00489B44, 0x7F7)
    if param_4 != 9:
        error_report_basic(0xC0000008, 2, S_FORRTL_INTRP_FMT_00489B64, 0x7FA)
    return param_2


# Backward-compat alias: callers import the raw name.
FUN_0045b690 = resolve_scale_factor
