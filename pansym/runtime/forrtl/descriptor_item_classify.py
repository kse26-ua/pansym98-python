"""descriptor_item_classify (FUN_00459880) — FORRTL descriptor-item
classification loop (for_desc_item.c family).  Pointers are native
addresses into the caller-provided raw-memory mapping `mem` (address ->
byte), same convention as descriptor_item_signed_byte_step /
descriptor_item_parse.  param_1/param_2 are addresses of dword cells
holding char*/int* cursors; the native copies *param_1 into local_8 and
*param_2 over its own param_1 stack slot, then loops
descriptor_item_parse(&local_8, &param_1_slot, &local_18, local_78)
(Pansym98.exe).

Native address range: 0x459880 .. 0x45990b (exclusive end), 139 addresses,
16 basic blocks (Ghidra 12.2).
Native signature:  bool FUN_00459880(undefined4 *param_1,undefined4 *param_2,
                    int param_3)   [cdecl]
Frame:             PUSH EBP; MOV EBP,ESP; SUB ESP,0x74; locals:
                   local_78[24] @ EBP-0x74, local_18[4] @ EBP-0x14,
                   local_14 @ EBP-0x10, local_10 @ EBP-0xc, local_8 @
                   EBP-4; the incoming param_1 stack slot [EBP+0x8] is
                   reused as the cursor cell handed to descriptor_item_parse
Globals touched:   none (all access through pointer args / stack)
Calls:             descriptor_item_parse (0x459540)
Callers:           0x446c90, 0x4495b0, 0x4455e0

Translation notes (facts preserved from the literal translation):
- Decisions read back the callee's record: local_10 == callee
  param_3[2] (item code) -> == 2 returns 2 (native EAX=2 "true"
  variant), == 1 returns (param_3 <= 1) via CMP ECX,1; SETLE (Ghidra
  renders `param_3 < 2`; identical).  Otherwise the loop continues only
  while local_78[0] (callee *param_4, the format tag) is 5, 6, 8, 9 or 7
  AND local_14 (callee param_3[1], the byte count) == 0; anything else
  falls out returning 0.
- Stack locals are modelled at synthetic addresses base 0xe0000000
  (UNRESOLVED rendering: no native stack addresses exist at runtime; the
  layout mirrors the EBP offsets: local_78 @ +0, local_18 @ +0x60,
  local_14 @ +0x64, local_10 @ +0x68, local_8 @ +0x6c, param_1 slot @
  +0x70).  `mem` must be sized/addressable to cover them.


Moved from the flat ``port_sync/FUN_00459880.py`` to
``pansym/runtime/forrtl/descriptor_item_classify.py`` (deep-refactor step 17b,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_00459880.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations

from pansym.runtime.forrtl.descriptor_item_parse import descriptor_item_parse  # native 0x459540


def _r32(mem, addr: int) -> int:
    """Dword load (little-endian)."""
    return (mem[addr] | (mem[addr + 1] << 8) | (mem[addr + 2] << 16)
            | (mem[addr + 3] << 24)) & 0xFFFFFFFF


def _w32(mem, addr: int, val: int) -> None:
    """Dword store (little-endian)."""
    val &= 0xFFFFFFFF
    mem[addr] = val & 0xFF
    mem[addr + 1] = (val >> 8) & 0xFF
    mem[addr + 2] = (val >> 16) & 0xFF
    mem[addr + 3] = (val >> 24) & 0xFF


# Synthetic stack frame (see docstring).
_STK = 0xE0000000
_L_LOCAL78 = _STK          # local_78[24]  @ EBP-0x74
_L_LOCAL18 = _STK + 0x60   # local_18[4]   @ EBP-0x14 (callee item record)
_L_LOCAL14 = _STK + 0x64   # local_14      @ EBP-0x10 (callee item_rec[1])
_L_LOCAL10 = _STK + 0x68   # local_10      @ EBP-0xc  (callee item_rec[2])
_L_LOCAL8 = _STK + 0x6C    # local_8       @ EBP-4    (callee cursor cell)
_L_P1SLOT = _STK + 0x70    # reused incoming param_1 stack slot [EBP+0x8]


def descriptor_item_classify(cursor_addr, desc_cursor_addr,
                               param_3=None, mem=None) -> int:
    """Mirror of 0x459880..0x45990a (see docstring).

    cursor_addr/desc_cursor_addr: addresses of dword cells holding cursors;
    param_3: int; mem: raw memory mapping.  Returns 0/1/2 (native bool
    EAX; 2 is the "true" item-2 variant).

    Integration bridge: when `mem` is omitted, the cursor arguments may
    be object-model cursors (_Cur-style / _Ref / int) and param_3 a
    plain int; they are staged into an image-backed arena (cursor
    advances propagated back).
    """
    if mem is None:
        from pansym.native.views import bridge_descriptor_cells
        return bridge_descriptor_cells(
            _descriptor_item_classify_impl, cursor_addr, desc_cursor_addr,
            None, None, extra=(0 if param_3 is None else param_3,))
    return _descriptor_item_classify_impl(cursor_addr, desc_cursor_addr,
                                          param_3, mem)


def _descriptor_item_classify_impl(cursor_addr: int, desc_cursor_addr: int,
                                   param_3: int, mem) -> int:
    # 0x45988f-0x459896: local_8 = *cursor_addr; param_1 slot = *desc_cursor
    _w32(mem, _L_LOCAL8, _r32(mem, cursor_addr))
    _w32(mem, _L_P1SLOT, _r32(mem, desc_cursor_addr))
    while True:
        # 0x4598a0-0x4598ab: CALL 0x459540(&local_8,&param_1,local_18,local_78)
        status = descriptor_item_parse(_L_LOCAL8, _L_P1SLOT, _L_LOCAL18,
                                       _L_LOCAL78, mem)
        # 0x4598b1-0x4598b3: TEST EAX,EAX; JNZ 0x4598e4 (return 1)
        if status != 0:
            return 1
        # 0x4598b5-0x4598c0: local_10 == 2 -> return 2; == 1 -> SETLE
        if _r32(mem, _L_LOCAL10) == 2:
            return 2
        if _r32(mem, _L_LOCAL10) == 1:
            return 1 if param_3 <= 1 else 0  # native CMP ECX,1; SETLE AL
        # 0x4598c2-0x4598da: continue only for tags 5,6,8,9,7 and
        #                   local_14 == 0
        if _r32(mem, _L_LOCAL78) not in (5, 6, 8, 9, 7):
            return 0
        if _r32(mem, _L_LOCAL14) != 0:
            return 0
        # 0x4598db-0x4598e2: JMP loop head


# Backward-compatible native aliases.
FUN_00459880 = descriptor_item_classify
