"""dxf_write_3dface_coords — one 3DFACE record's coordinate groups
(Pansym98.exe @ 0x4014c7).

Native address range: 0x4014c7 .. 0x401804 (exclusive end), 829 addresses,
12 basic blocks (Ghidra 12.2).
Native signature:  void FUN_004014c7(undefined8 *param_1, ..., *param_12)
                   [stdcall, callee cleans 12 * 4 bytes: RET 0x30]
Frame:             PUSH EBP; MOV EBP,ESP; SUB ESP,0x44; PUSH EBX/ESI/EDI
                   locals: local_44 @ -0x40 (byte), local_43 @ -0x3f (word),
                   local_3c @ -0x38 (int), local_38 @ -0x34 (ptr),
                   local_34 @ -0x30 (8-byte slot), local_2c[8] @ -0x28,
                   local_c @ -0x8 (double*), local_8 @ -0x4 (int counter)
Globals touched:   workspace 0x48b758 .. 0x48b7b8 (12-double workspace +
                   scratch string buffer), 0x47a120, _0x47a128 (double scale),
                   0x47a130 (unit descriptor), 0x47a138 (prefix byte),
                   PTR_0x47a13c, format strings 0x47e100 .. 0x47e188
Calls:             int_to_string (0x4467f0); formatted_write (0x444f80)
Caller:            dxf_write_entities (0x401000)

Translation notes:
- The 12 params are double-array cursors, modelled as [list_of_float, idx]
  pairs (native pointers advanced by 8 bytes elsewhere; here only read).
- The workspace globals are modelled as a _Workspace object: twelve double
  slots (native addresses 0x48b758 + 8*k for group k) plus the scratch
  string buffer at 0x48b7b8 (written by int_to_string's int->string
  conversion; modelled as a bytearray(8)).
- Group-code chain: the native writes ONLY the low dword of the 8-byte
  local_34 slot with the int code (MOV [EBP-0x30], ESI) and int_to_string
  reads that dword as the integer. Rendered as rec[2] = code.
- x87 note: local_34 = *local_c * scale_0x47a128 is computed in 80-bit
  extended precision and rounded to binary64 by FSTP; Python's float
  multiply rounds to binary64 throughout, so results can differ by 1 ulp
  (flagged, not compensated — no formula substitution).
- UNRESOLVED data: 0x47a120/0x47a128/0x47a130/0x47a138/0x47a13c and the
  format strings 0x47e100..0x47e188 are not present in the export;
  placeholder values are used (0.0 for the double, 0 for the byte, _Ref
  markers for addresses) and marked UNRESOLVED.
- The {local_3c, local_38, local_34} records passed to int_to_string and
  the {local_3c, local_38} records passed to formatted_write are modelled
  as plain lists in the shape the callees' slices expect (see their modules).


Moved from the flat ``port_sync/FUN_004014c7.py`` to
``pansym/export/dxf_write_3dface_coords.py`` (deep-refactor step 17,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_004014c7.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations

from pansym.runtime.forrtl.int_to_string import _Ref  # shared address-marker model (native 0x4467f0)
from pansym.runtime.forrtl.int_to_string import FUN_004467f0 as int_to_string  # native 0x4467f0
from pansym.runtime.forrtl.formatted_write import FUN_00444f80 as formatted_write  # native 0x444f80


def _i32(x: int) -> int:
    """Wrap to signed 32-bit, modelling x86 32-bit register arithmetic."""
    x &= 0xFFFFFFFF
    return x - 0x100000000 if x & 0x80000000 else x


class _Workspace:
    """Workspace globals 0x48b758 .. 0x48b7bf.

    Twelve double slots (native 0x48b758 + 8k / +8k+... per group) plus the
    scratch buffer at 0x48b7b8.  Slot layout mirrors the native copies:
      group0: g798 (param_1), g758 (param_2), g778 (param_3)
      group1: g7a0 (param_4), g760 (param_5), g780 (param_6)
      group2: g7a8 (param_7), g768 (param_8), g788 (param_9)
      group3: g7b0 (param_10), g770 (param_11), g790 (param_12)
    """
    __slots__ = ("g758", "g760", "g768", "g770", "g778", "g780",
                 "g788", "g790", "g798", "g7a0", "g7a8", "g7b0", "scratch")

    def __init__(self) -> None:
        for name in ("g758", "g760", "g768", "g770", "g778", "g780",
                     "g788", "g790", "g798", "g7a0", "g7a8", "g7b0"):
            setattr(self, name, 0.0)
        self.scratch = bytearray(8)      # @ 0x48b7b8


# Globals at their native addresses.
# UNRESOLVED: native initial bytes/values not present in the export.
WS = _Workspace()                                  # 0x48b758 .. 0x48b7bf
FMT_0047E100 = _Ref(0x47E100, "format string")
COORD_SCALE = [0.0]                                # @ 0x47a128 double scale
UNIT_DESCRIPTOR = _Ref(0x47A130, "unit descriptor")
PREFIX_BYTE = [0]                                  # @ 0x47a138 byte (prefix char)
PTR_0047A13C = _Ref(0x47A13C, "pointer table entry")
FMT_0047E114 = _Ref(0x47E114, "format string")
FMT_0047E120 = _Ref(0x47E120, "format string")
FMT_0047E134 = _Ref(0x47E134, "format string")
FMT_0047E148 = _Ref(0x47E148, "format string")
FMT_0047E154 = _Ref(0x47E154, "format string")
FMT_0047E168 = _Ref(0x47E168, "format string")
FMT_0047E17C = _Ref(0x47E17C, "format string")
FMT_0047E188 = _Ref(0x47E188, "format string")
DOUBLE_FORMAT_DESCRIPTOR = _Ref(0x47A120, "double format descriptor")

# Workspace cursor order used by the loop (native local_c walk starting at
# 0x48b798, +8 per outer iteration; offsets given as attribute names).
_COORD_ATTRS = (("g798", "g758", "g778"),
                ("g7a0", "g760", "g780"),
                ("g7a8", "g768", "g788"),
                ("g7b0", "g770", "g790"))


def dxf_write_3dface_coords(param_1, param_2, param_3, param_4, param_5,
                            param_6, param_7, param_8, param_9, param_10,
                            param_11, param_12) -> None:
    """Mirror of 0x4014c7..0x401803.

    param_1..param_12: [list_of_float, idx] double-array cursors (native
                       `undefined8 *`; only dereferenced as doubles).
    Returns: None (void).
    """
    local_2c = [0] * 8               # @ -0x28  iolist head record

    # ---- 0x4014d4-0x40153a: copy the 12 doubles into the workspace ----
    # 0x48b798 = *param_1  (FLD [EAX]; FSTP [0x48b798])
    WS.g798 = param_1[0][param_1[1]]
    # 0x48b7a0 = *param_4
    WS.g7a0 = param_4[0][param_4[1]]
    # 0x48b7a8 = *param_10
    WS.g7a8 = param_10[0][param_10[1]]
    # 0x48b7b0 = *param_7
    WS.g7b0 = param_7[0][param_7[1]]
    # 0x48b758 = *param_2
    WS.g758 = param_2[0][param_2[1]]
    # 0x48b760 = *param_5
    WS.g760 = param_5[0][param_5[1]]
    # 0x48b768 = *param_11
    WS.g768 = param_11[0][param_11[1]]
    # 0x48b770 = *param_8
    WS.g770 = param_8[0][param_8[1]]
    # 0x48b778 = *param_3
    WS.g778 = param_3[0][param_3[1]]
    # 0x48b780 = *param_6
    WS.g780 = param_6[0][param_6[1]]
    # 0x48b788 = *param_12
    WS.g788 = param_12[0][param_12[1]]
    # 0x48b790 = *param_9
    WS.g790 = param_9[0][param_9[1]]

    # local_8 = 4 (0x40154a); local_c = &0x48b798 (EBX walk slot);
    # group_code (EBX) = 0x1e (first DXF group code written)
    local_8 = 4
    group_code = 0x1E

    while True:                      # do { ... } while (0 < local_8)
        coord = _COORD_ATTRS[4 - local_8]
        # ---------- group code (group_code - 0x14): int_to_string ----------
        # 0x401556-0x40157c (first-iteration shape; repeated per iter)
        local_2c[0] = 0
        rec = [2, WS.scratch, _i32(group_code - 0x14)]    # {local_3c, local_38, int}
        int_to_string(local_2c, 0x784FF00, PTR_0047A13C, rec, FMT_0047E100)
        # {local_3c = 3, local_38 = &local_44} string append
        local_2c[0] = 0
        local_44 = PREFIX_BYTE[0]                    # byte at 0x47a138
        local_43 = WS.scratch[0] | (WS.scratch[1] << 8)   # word at 0x48b7b8
        rec2 = [3, (local_44, local_43)]             # 3-byte string record
        formatted_write(local_2c, 0x22, 0x784FF00, UNIT_DESCRIPTOR, rec2, FMT_0047E114)
        # ---------- first coordinate double ----------
        # local_34 = *local_c * scale (x87 80-bit; see docstring)
        local_34 = getattr(WS, coord[0]) * COORD_SCALE[0]
        local_2c[0] = 0
        formatted_write(local_2c, 0x22, 0x784FF00, DOUBLE_FORMAT_DESCRIPTOR,
                        local_34, FMT_0047E120)
        # ---------- group code (group_code - 10) ----------
        local_2c[0] = 0
        rec = [2, WS.scratch, _i32(group_code - 10)]
        int_to_string(local_2c, 0x784FF00, PTR_0047A13C, rec, FMT_0047E134)
        local_2c[0] = 0
        local_44 = PREFIX_BYTE[0]
        local_43 = WS.scratch[0] | (WS.scratch[1] << 8)
        rec2 = [3, (local_44, local_43)]
        formatted_write(local_2c, 0x22, 0x784FF00, UNIT_DESCRIPTOR, rec2, FMT_0047E148)
        # ---------- second coordinate double ----------
        local_34 = getattr(WS, coord[1]) * COORD_SCALE[0]
        local_2c[0] = 0
        formatted_write(local_2c, 0x22, 0x784FF00, DOUBLE_FORMAT_DESCRIPTOR,
                        local_34, FMT_0047E154)
        # ---------- group code (group_code) ----------
        local_2c[0] = 0
        rec = [2, WS.scratch, _i32(group_code)]
        int_to_string(local_2c, 0x784FF00, PTR_0047A13C, rec, FMT_0047E168)
        local_2c[0] = 0
        local_44 = PREFIX_BYTE[0]
        local_43 = WS.scratch[0] | (WS.scratch[1] << 8)
        rec2 = [3, (local_44, local_43)]
        formatted_write(local_2c, 0x22, 0x784FF00, UNIT_DESCRIPTOR, rec2, FMT_0047E17C)
        # ---------- third coordinate double ----------
        local_34 = getattr(WS, coord[2]) * COORD_SCALE[0]
        local_2c[0] = 0
        formatted_write(local_2c, 0x22, 0x784FF00, DOUBLE_FORMAT_DESCRIPTOR,
                        local_34, FMT_0047E188)
        # ---------- loop tail: local_c += 8; group_code += 1; local_8 -= 1
        group_code = _i32(group_code + 1)
        local_8 -= 1
        if not (0 < local_8):
            break
    # epilogue: POP EDI/ESI/EBX; MOV ESP,EBP; POP EBP; RET 0x30
    return


# Native-name alias (registry keeps FUN_004014c7 canonical for address lookups).
FUN_004014c7 = dxf_write_3dface_coords
