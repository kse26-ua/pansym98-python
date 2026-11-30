"""stackwalk_function_table_access (FUN_00457c80) — imagehlp StackWalk
SymFunctionTableAccess callback: PE-image CodeView debug-directory walk.

Native address range: 0x457c80 .. 0x457d77 (exclusive end), 247 addresses,
23 basic blocks (Ghidra 12.2).
Native signature:  int FUN_00457c80(undefined4 param_1,int param_2)
                   [cdecl, RET 0x8 — callee cleans]
Globals touched:   g_imagehlp_pfn_function_table_access_cell (0x26c8204,
                   indirect call target pointer; the resolved FARPROC cell
                   shared with stack_trace_emit_imagehlp).
Calls:             (*g_imagehlp_pfn_function_table_access_cell)(param_1,param_2)
                   [indirect], stackwalk_module_base_probe (0x457c20),
                   stackwalk_map_debug_record (0x457d80), FUN_00457e90
                   (0x457e90, pending polish).
Callers:           stack_trace_emit_imagehlp (0x457710, StackWalk callback arg).

Translation notes:
- PE-image CodeView debug-directory walk.  iVar1 =
  stackwalk_module_base_probe(...) is the module handle; iVar6 = module +
  dword[module+0x3c] is the PE header.  Magic word at +0x18 must be 0x10b
  (PE32).  Data directory 6 (debug): RVA at +0xa8, size at +0xac; entry
  count = size / 0x1c (native magic-number divide, pseudocode already shows
  "/ 0x1c").
- The section scan (uVar5/puVar2 over section headers at
  pe + 0x18 + word[pe+0x14], 0x28-byte stride, word[pe+6] count)
  finds the section containing debug RVA uVar7; its results are not
  used afterwards — kept for line-to-construct mapping.
- Debug entries of dword[iVar6+0xc] == 3 (CODEVIEW) are resolved:
  raw pointer dword[iVar6+0x14], lazily via stackwalk_map_debug_record(entry,
  module) when zero, then FUN_00457e90(param_2 - module, ptr,
  dword[iVar6+0x10] >> 4); the first nonzero search result is returned.
- Memory access goes through module-level _MEM32/_MEM16 dicts keyed by
  absolute address; reads of unmapped addresses raise UNRESOLVED.


Moved from the flat ``port_sync/FUN_00457c80.py`` to
``pansym/runtime/forrtl/stackwalk_function_table_access.py`` (deep-refactor step 16,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_00457c80.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations

from pansym.runtime.forrtl.stackwalk_module_base_probe import stackwalk_module_base_probe  # native 0x457c20 (polished)
from pansym.runtime.forrtl.stackwalk_map_debug_record import stackwalk_map_debug_record  # native 0x457d80 (polished)
from pansym.runtime.forrtl.errors import FUN_00457e90  # native 0x457e90 (pending polish)

# Globals (module state).
# native 0x26c8204 FARPROC cell (SymFunctionTableAccess); the resolved
# address is shared with stack_trace_emit_imagehlp's
# g_imagehlp_pfn_function_table_access.
g_imagehlp_pfn_function_table_access_cell = [None]


# Flat memory models for absolute-address reads (PE headers / sections).
_MEM32 = {}   # address -> dword
_MEM16 = {}   # address -> word


def _rd32(addr: int) -> int:
    if addr not in _MEM32:
        raise KeyError(f"UNRESOLVED dword read at {addr:#x}")
    return _MEM32[addr]


def _rd16(addr: int) -> int:
    if addr not in _MEM16:
        raise KeyError(f"UNRESOLVED word read at {addr:#x}")
    return _MEM16[addr]


def stackwalk_function_table_access(param_1, param_2) -> int:
    """Mirror of 0x457c80..0x457d76.  Returns CodeView record pointer or 0."""
    if g_imagehlp_pfn_function_table_access_cell[0] is None:
        raise ValueError(
            "UNRESOLVED indirect call target g_imagehlp_pfn_function_table_access_cell")
    g_imagehlp_pfn_function_table_access_cell[0](param_1, param_2)
    iVar1 = stackwalk_module_base_probe(param_1, param_2)
    if iVar1 == 0:
        return 0
    iVar6 = _rd32(iVar1 + 0x3C) + iVar1
    if _rd16(iVar6 + 0x18) != 0x10B:
        return 0
    if _rd32(iVar6 + 0xAC) != 0:
        uVar7 = _rd32(iVar6 + 0xA8)
        uVar4 = _rd32(iVar6 + 0xAC) // 0x1C
        if uVar4 != 0:
            uVar5 = 0
            if _rd16(iVar6 + 6) != 0:
                puVar2 = _rd16(iVar6 + 0x14) + iVar6 + 0x24
                while True:
                    if _rd32(puVar2) <= uVar7 and \
                            uVar7 < _rd32(puVar2 + 4) + _rd32(puVar2):
                        break
                    puVar2 = puVar2 + 0x28
                    uVar5 = uVar5 + 1
                    if not (uVar5 < _rd16(iVar6 + 6)):
                        break
            iVar3 = 0
            iVar6 = uVar7 + iVar1
            uVar7 = 0
            if uVar4 != 0:
                while True:
                    if _rd32(iVar6 + 0xC) == 3:
                        iVar3 = _rd32(iVar6 + 0x14)
                        if iVar3 == 0:
                            iVar3 = stackwalk_map_debug_record(iVar6, iVar1)
                        iVar3 = FUN_00457e90(
                            param_2 - iVar1, iVar3, _rd32(iVar6 + 0x10) >> 4)
                        if iVar3 != 0:
                            return iVar3
                    iVar6 = iVar6 + 0x1C
                    uVar7 = uVar7 + 1
                    if not (uVar7 < uVar4):
                        break
            return iVar3
    return 0


# Backward-compatible native alias.
FUN_00457c80 = stackwalk_function_table_access
