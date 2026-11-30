"""dxf_write_entities — DXF ENTITIES-section writer (Pansym98.exe @ 0x401000).

Native address range: 0x401000 .. 0x4014c7 (exclusive end), 1223 addresses,
21 basic blocks (Ghidra 12.2).
Native signature:  void FUN_00401000(int param_1, ..., int *param_13)
                   [stdcall, callee cleans 13 * 4 bytes: RET 0x34]
Frame:             PUSH EBP; MOV EBP,ESP; SUB ESP,0x54; PUSH EBX/ESI/EDI
                   locals: local_54 @ -0x54 (loop len), local_50 @ -0x50
                   (loop string), local_4c..local_2c @ -0x4c..-0x28 (10
                   cursor slots), local_28 @ -0x24 (string ptr),
                   local_2c @ -0x28 (len), local_24[8] @ -0x20 (iolist head)
Globals touched:   unit descriptor @ 0x47a130 (passed to formatted_write),
                   string literals at 0x47a140..0x47a190 (.rdata),
                   format strings 0x47e040 .. 0x47e0f4 (contents UNRESOLVED)
Calls:             formatted_write (0x444f80); dxf_write_3dface_coords (0x4014c7)
Caller:            panel_aero_calc_main (0x4018c8)

Translation notes:
- This is the DXF ENTITIES-section writer: it emits the SECTION/ENTITIES
  header records, then one 3DFACE record per element (param_13 = count),
  then ENDSEC/EOF.
- Cursor convention: param_1 .. param_12 are double-array cursors modelled
  as [list_of_float, idx] pairs; the native advances each by 8 bytes per
  element (modelled as idx += 1).  local_28..local_4c hold copies of the
  param_3..param_12 cursors (same convention).
- param_13 is modelled as a 1-element list (native `int *param_13`).
- formatted_write item records are the native 2-dword {len, ptr} pairs built
  on the stack (arg5 = &len); modelled as [len, string] lists.  String
  contents are the Ghidra-recovered .rdata literals (deterministic export);
  format strings at 0x47e0xx keep _Ref markers (contents not in export).
- The fixed header records are emitted identically inside the loop
  ("  0"/"3DFACE"/"  8"/"0"/" 62"/"     200"/"  5"/"8") — kept as eight
  literal call sites, matching the basic blocks.


Moved from the flat ``port_sync/FUN_00401000.py`` to
``pansym/export/dxf_write_entities.py`` (deep-refactor step 17,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_00401000.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations

from pansym.runtime.forrtl.int_to_string import _Ref  # shared address-marker model (native 0x4467f0)
from pansym.runtime.forrtl.formatted_write import FUN_00444f80 as formatted_write  # native 0x444f80
from pansym.export.dxf_write_3dface_coords import dxf_write_3dface_coords  # native 0x4014c7


def _i32(x: int) -> int:
    """Wrap to signed 32-bit, modelling x86 32-bit register arithmetic."""
    x &= 0xFFFFFFFF
    return x - 0x100000000 if x & 0x80000000 else x


# Format strings at their native addresses.
# UNRESOLVED: contents not present in the export; opaque _Ref markers.
FMT_0047E040 = _Ref(0x47E040, "format string")
FMT_0047E04C = _Ref(0x47E04C, "format string")
FMT_0047E058 = _Ref(0x47E058, "format string")
FMT_0047E064 = _Ref(0x47E064, "format string")
FMT_0047E070 = _Ref(0x47E070, "format string")
FMT_0047E07C = _Ref(0x47E07C, "format string")
FMT_0047E088 = _Ref(0x47E088, "format string")
FMT_0047E094 = _Ref(0x47E094, "format string")
FMT_0047E0A0 = _Ref(0x47E0A0, "format string")
FMT_0047E0AC = _Ref(0x47E0AC, "format string")
FMT_0047E0B8 = _Ref(0x47E0B8, "format string")
FMT_0047E0C4 = _Ref(0x47E0C4, "format string")
FMT_0047E0D0 = _Ref(0x47E0D0, "format string")
FMT_0047E0DC = _Ref(0x47E0DC, "format string")
FMT_0047E0E8 = _Ref(0x47E0E8, "format string")
FMT_0047E0F4 = _Ref(0x47E0F4, "format string")

UNIT_DESCRIPTOR = _Ref(0x47A130, "unit descriptor")

# .rdata string literals (contents per the deterministic Ghidra export).
S_DXF_0_SP     = _Ref(0x47A190, "  0")
S_DXF_SECTION  = _Ref(0x47A188, "SECTION")
S_DXF_2_SP     = _Ref(0x47A184, "  2")
S_DXF_ENTITIES = _Ref(0x47A178, "ENTITIES")
S_DXF_3DFACE   = _Ref(0x47A170, "3DFACE")
S_DXF_8_SP     = _Ref(0x47A16C, "  8")
S_DXF_0        = _Ref(0x47A168, "0")
S_DXF_62       = _Ref(0x47A164, " 62")
S_DXF_200      = _Ref(0x47A158, "     200")
S_DXF_5_SP     = _Ref(0x47A154, "  5")
S_DXF_8        = _Ref(0x47A150, "8")
S_DXF_ENDSEC   = _Ref(0x47A148, "ENDSEC")
S_DXF_EOF      = _Ref(0x47A144, "EOF")


def _write_header_record(local_24: list, length: int, sref: _Ref, fmt: _Ref) -> None:
    """One fixed header record: local_24[0] = 0; formatted_write(...)."""
    local_24[0] = 0
    formatted_write(local_24, 0x22, 0x784FF00, UNIT_DESCRIPTOR, [length, sref], fmt)


def dxf_write_entities(param_1, param_2, param_3, param_4, param_5, param_6,
                       param_7, param_8, param_9, param_10, param_11, param_12,
                       param_13) -> None:
    """Mirror of 0x401000..0x4014c6.

    param_1/param_2:   [list_of_float, idx] cursors (passed to
                       dxf_write_3dface_coords).
    param_3..param_12: [list_of_float, idx] cursors (copied into locals).
    param_13:          1-element list (native `int *`; the element count).
    Returns: None (void).
    """
    local_24 = [0] * 8               # @ -0x20  iolist head record

    # ---- section header records (0x401011-0x401081) ----
    _write_header_record(local_24, 3, S_DXF_0_SP, FMT_0047E040)     # "  0"
    _write_header_record(local_24, 7, S_DXF_SECTION, FMT_0047E04C)  # "SECTION"
    _write_header_record(local_24, 3, S_DXF_2_SP, FMT_0047E058)     # "  2"
    _write_header_record(local_24, 8, S_DXF_ENTITIES, FMT_0047E064) # "ENTITIES"

    # 0x401082-0x4010ba: iVar1 = *param_13; if (0 < iVar1) { ... }
    iVar1 = _i32(param_13[0])
    if 0 < iVar1:
        # copy param_3..param_12 into local_28..local_4c (0x40108e..0x4010ba)
        local_28 = param_3
        local_2c = param_4
        local_30 = param_5
        local_34 = param_6
        local_38 = param_7
        local_3c = param_8
        local_40 = param_9
        local_44 = param_10
        local_48 = param_11
        local_4c = param_12
        # do { ... } while (0 < iVar1)
        while True:
            # eight fixed 3DFACE header records (loop body, 0x4010bb..0x4012xx)
            _write_header_record(local_24, 3, S_DXF_0_SP, FMT_0047E070)     # "  0"
            _write_header_record(local_24, 6, S_DXF_3DFACE, FMT_0047E07C)   # "3DFACE"
            _write_header_record(local_24, 3, S_DXF_8_SP, FMT_0047E088)     # "  8"
            _write_header_record(local_24, 1, S_DXF_0, FMT_0047E094)        # "0"
            _write_header_record(local_24, 3, S_DXF_62, FMT_0047E0A0)       # " 62"
            _write_header_record(local_24, 8, S_DXF_200, FMT_0047E0AC)      # "     200"
            _write_header_record(local_24, 3, S_DXF_5_SP, FMT_0047E0B8)     # "  5"
            _write_header_record(local_24, 1, S_DXF_8, FMT_0047E0C4)        # "8"
            # dxf_write_3dface_coords(param_1, param_2, local_28, ...,
            #                         local_4c)  (0x4012xx-0x40131d)
            dxf_write_3dface_coords(param_1, param_2,
                                    local_28, local_2c, local_30, local_34,
                                    local_38, local_3c, local_40, local_44,
                                    local_48, local_4c)
            # advance every cursor by one double (+8 bytes native)
            param_1 = [param_1[0], param_1[1] + 1]
            param_2 = [param_2[0], param_2[1] + 1]
            local_28 = [local_28[0], local_28[1] + 1]
            local_2c = [local_2c[0], local_2c[1] + 1]
            local_30 = [local_30[0], local_30[1] + 1]
            local_34 = [local_34[0], local_34[1] + 1]
            local_38 = [local_38[0], local_38[1] + 1]
            local_3c = [local_3c[0], local_3c[1] + 1]
            local_40 = [local_40[0], local_40[1] + 1]
            local_44 = [local_44[0], local_44[1] + 1]
            local_48 = [local_48[0], local_48[1] + 1]
            local_4c = [local_4c[0], local_4c[1] + 1]
            iVar1 = _i32(iVar1 - 1)
            if not (0 < iVar1):
                break

    # ---- trailer records (0x40131e-0x4014b8) ----
    _write_header_record(local_24, 3, S_DXF_0_SP, FMT_0047E0D0)     # "  0"
    _write_header_record(local_24, 6, S_DXF_ENDSEC, FMT_0047E0DC)   # "ENDSEC"
    _write_header_record(local_24, 3, S_DXF_0_SP, FMT_0047E0E8)     # "  0"
    _write_header_record(local_24, 3, S_DXF_EOF, FMT_0047E0F4)      # "EOF"
    return


# Native-name alias (registry keeps FUN_00401000 canonical for address lookups).
FUN_00401000 = dxf_write_entities
