"""descriptor_item_classify_forward (FUN_00459910) — FORRTL descriptor-item
classification loop, argument-forwarding sibling of
descriptor_item_classify (FUN_00459880): descriptor_item_parse(param_1,
param_2, param_3, param_4) is called with all four pointer arguments
forwarded verbatim.  All pointers are native addresses into the
caller-provided raw-memory mapping `mem` (address -> byte), same
convention as descriptor_item_parse (Pansym98.exe).

Native address range: 0x459910 .. 0x459984 (exclusive end), 116 addresses,
15 basic blocks (Ghidra 12.2).
Native signature:  bool FUN_00459910(undefined4 param_1,undefined4 param_2,
                    int param_3,int *param_4,int param_5)   [cdecl]
Frame:             PUSH EBP; MOV EBP,ESP; PUSH EBX/ESI/EDI
                   (param_1..param_4 cached in EAX/EBX/ESI/EDI across the
                   loop)
Globals touched:   none (all access through pointer args)
Calls:             descriptor_item_parse (0x459540)
Callers:           0x446c90, 0x4495b0, 0x4455e0

Translation notes (facts preserved from the literal translation):
- Nonzero status or callee record item code *(param_3+8) == 2 -> return
  1; item code == 1 -> return (param_5 <= 1) via CMP ECX,1; SETLE
  (Ghidra renders `param_5 < 2`; identical).  The loop continues only
  while *param_4 (the format tag) is 5, 6, 7, 8 or 9 AND
  *(param_3+4) (the byte count) == 0; otherwise return 0.  Native
  do-while: the back edge re-enters at 0x45991f (the argument push
  sequence), so the loop body is unconditional on the first iteration.


Moved from the flat ``port_sync/FUN_00459910.py`` to
``pansym/runtime/forrtl/descriptor_item_classify_forward.py`` (deep-refactor step 17b,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_00459910.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations

from pansym.runtime.forrtl.descriptor_item_parse import descriptor_item_parse  # native 0x459540


def _r32(mem, addr: int) -> int:
    """Dword load (little-endian)."""
    return (mem[addr] | (mem[addr + 1] << 8) | (mem[addr + 2] << 16)
            | (mem[addr + 3] << 24)) & 0xFFFFFFFF


def descriptor_item_classify_forward(cursor_addr, desc_cursor_addr,
                                     item_rec_addr, dims_addr,
                                     param_5=None, mem=None) -> int:
    """Mirror of 0x459910..0x459983 (see docstring).

    cursor_addr/desc_cursor_addr/item_rec_addr/dims_addr: native addresses
    of dword cells; param_5: int; mem: raw memory mapping.  Returns 0/1
    (native bool EAX).

    Integration bridge: when `mem` is omitted, the address arguments may
    be object-model values (_Cur cursors, _Ref markers, one-element
    output lists) and param_5 the trailing int; they are staged into an
    image-backed arena for the raw body.
    """
    if mem is None:
        from pansym.native.views import bridge_descriptor_cells
        return bridge_descriptor_cells(
            _descriptor_item_classify_forward_impl, cursor_addr,
            desc_cursor_addr, item_rec_addr, dims_addr,
            extra=(0 if param_5 is None else param_5,))
    return _descriptor_item_classify_forward_impl(
        cursor_addr, desc_cursor_addr, item_rec_addr, dims_addr,
        param_5, mem)


def _descriptor_item_classify_forward_impl(cursor_addr: int,
                                           desc_cursor_addr: int,
                                           item_rec_addr: int,
                                           dims_addr: int,
                                           param_5: int, mem) -> int:
    while True:
        # 0x45991f-0x45992a: CALL 0x459540(param_1,param_2,param_3,param_4)
        status = descriptor_item_parse(cursor_addr, desc_cursor_addr,
                                       item_rec_addr, dims_addr, mem)
        # 0x459930-0x45993c: TEST EAX,EAX; JNZ ret1; [ESI+8]==2 -> ret1
        if status != 0 or _r32(mem, item_rec_addr + 8) == 2:
            return 1
        # 0x45993e-0x459942: [ESI+8]==1 -> SETLE(param_5 <= 1)
        if _r32(mem, item_rec_addr + 8) == 1:
            return 1 if param_5 <= 1 else 0
        # 0x459944-0x45995c: continue only for tags 5,6,7,8,9 and
        #                   [ESI+4] == 0
        format_tag = _r32(mem, dims_addr)
        if format_tag not in (5, 6, 7, 8, 9):
            return 0
        if _r32(mem, item_rec_addr + 4) != 0:
            return 0
        # 0x45995a-0x459962: JMP 0x45991f (loop head)


# Backward-compatible native aliases.
FUN_00459910 = descriptor_item_classify_forward
