"""open_parameter_record_dispatch (FUN_0044adf0) — readable translation of
Pansym98.exe code at 0x44adf0.

Native address range: 0x44adf0 .. 0x44ae71 (exclusive end), 129 addresses,
4 basic blocks (Ghidra 12.2).
Native signature:  void FUN_0044adf0(int param_1, int param_2,
                   undefined4 param_3, undefined4 param_4)   [cdecl]
Frame:             PUSH EBP; MOV EBP,ESP; SUB ESP,0x9c; PUSH EDI; POP EDI
Globals touched:   none (record built on the stack)
Calls:             FUN_0045dc00 (0x45dc00, unit_open_driver)
Callers:           0x44f4c0, 0x45bef0, 0x444f80, 0x450ae0, 0x452960,
                   0x44ee30, 0x449050, 0x44c790

Translation notes:
- Builds a 0x27-dword (39-dword) zero-initialized record on the stack
  (STOSD.REP from EBP-0x9c), fills selected slots from the unit control
  block (param_1, the _UCB of the FUN_00458cb0 model) and the arguments,
  and hands the record to unit_open_driver(record, cb_addr, mem).
- Record slot map (offset from EBP-0x9c, in dwords), from the asm:
    [0]  = param_2          ([EBP-0x9c])
    [1]  = cb dword +0x44   ([EBP-0x98])
    [2]  = MOVSX cb byte +0x10f ([EBP-0x94])
    [13] = param_4          ([EBP-0x68])
    [15] = cb dword +0x94   ([EBP-0x60])
    [18] = cb dword +0xb4   ([EBP-0x54])
    [21] = param_3          ([EBP-0x48])
    [31] = 1                ([EBP-0x20])
  The cb+0x94/cb+0xb4 pair is copied only when (cb dword +0x118) &
  0x1000000.
- cb access uses the shared _UCB accessor model (get32/get8 over the
  0x128-byte bytearray, FUN_00458cb0); the raw attribute-model UNRESOLVED
  note (cb+0x44/cb+0x10f having no slot in the old model) is resolved by
  that bytearray: unread fields are 0, matching the zero-initialized
  native control block.
- Native returns void; the callers read EAX afterwards, which after the
  CALL is unit_open_driver's return -- modelled here by returning the
  bridged driver status (callers' modelling choice, see FUN_00444f80.py).

BRIDGE NOTE (UNRESOLVED, integration seam): the polished unit_open_driver
consumes (open-param block with dword list `.a`, cb NATIVE ADDRESS, raw
mem mapping), while this module's callers hand over a _UCB object.  The
call is bridged by materializing the cb bytearray into a synthetic arena
region (cb image at _CB_BASE), invoking the driver with that image, and
copying the cb bytes back afterwards so status-field updates are visible
to the caller.  Two documented gaps, both the pointer-identity family
already noted in heap_block_allocate: (1) the synthetic cb base is not
the cb's native address, so address-identity consumers must reconcile at
integration; (2) _UCB pointer slots (cb.ptrs) do not cross the bridge.


Moved from the flat ``port_sync/FUN_0044adf0.py`` to
``pansym/runtime/forrtl/open_parameter_record_dispatch.py`` (deep-refactor step 11,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_0044adf0.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations

from pansym.runtime.forrtl.unit_open_driver import unit_open_driver  # native 0x45dc00

_CB_BASE = 0x1E000100       # synthetic arena region for the cb image
# (unit_open_driver's own synthetic locals live at 0x1F0001xx, so the two
# regions never collide even when a shared arena is injected)


class _OpenParamBlock:
    """Dword-list open-parameter block (unit_open_driver's param_1 model)."""

    def __init__(self, dwords: list):
        self.a = list(dwords)


# _ArenaView moved to pansym/native/views.py (deep-refactor
# step 8, docs/refactor/ARCHITECTURE.md); this re-import alias
# keeps FUN_0044adf0._ArenaView the SAME class object.
from pansym.native.views import _ArenaView


def _fresh_arena() -> dict:
    """Byte-arena for the driver bridge: runtime stores land in the dict;
    reads of addresses never written fall back to the PE image (data-
    section contents not part of the code export) and then to 0, per the
    package's UNRESOLVED zero-filled convention.  Serves both the strict
    mem[addr] accessors and tolerant .get(addr, 0) readers."""
    from pansym.native.arena import image_arena
    return image_arena()


def _r32(arena: dict, addr: int) -> int:
    return (arena.get(addr, 0) | (arena.get(addr + 1, 0) << 8)
            | (arena.get(addr + 2, 0) << 16)
            | (arena.get(addr + 3, 0) << 24)) & 0xFFFFFFFF


def _cb32(cb, off: int) -> int:
    """Dword field of the control block (raw 32-bit pattern)."""
    if hasattr(cb, "get32"):
        return cb.get32(off)
    return getattr(cb, "f%x" % off, 0)


def _cb8(cb, off: int) -> int:
    """Byte field of the control block."""
    if hasattr(cb, "get8"):
        return cb.get8(off)
    return getattr(cb, "f%x" % off, 0) & 0xFF


def _i8(x: int) -> int:
    """Sign-extend a byte to int32 (MOVSX)."""
    x &= 0xFF
    return x - 0x100 if x & 0x80 else x


def _u32(x: int) -> int:
    """Unsigned 32-bit view of a value."""
    return x & 0xFFFFFFFF


def open_parameter_record_dispatch(cb, record_code: int, aux_slot21,
                                   aux_slot13, arena_mem: dict | None = None):
    """Mirror of 0x44adf0..0x44ae70 (see header for the verified details).

    cb: unit control block (_UCB model; fields +0x118/+0x94/+0xb4/+0x44/
        +0x10f read).
    record_code / aux_slot21 / aux_slot13: record slots [0]/[21]/[13]
        (native semantics of the slots belong to unit_open_driver's
        open-parameter contract).
    arena_mem: optional shared raw-memory arena for the driver bridge
        (fresh dict when omitted; see BRIDGE NOTE above).
    Returns unit_open_driver's status (native EAX as seen by callers).
    """
    arena: dict = arena_mem if arena_mem is not None else _fresh_arena()
    # 0x44adfd-0x44ae04: ECX=0x27; EAX=0; EDI=EBP-0x9c; STOSD.REP (zero the
    #                    39-dword record)
    rec = [0] * 39
    # 0x44ae0c-0x44ae10: TEST cb[0x118],0x1000000; JZ 0x44ae41
    if (_u32(_cb32(cb, 0x118)) & 0x1000000) != 0:
        # 0x44ae16-0x44ae28: record[15] = cb[0x94]; record[18] = cb[0xb4]
        rec[15] = _cb32(cb, 0x94)
        rec[18] = _cb32(cb, 0xb4)
        # 0x44ae28-0x44ae3a: record[2] = MOVSX cb[0x10f];
        #                    record[1] = cb[0x44]
        rec[2] = _i8(_cb8(cb, 0x10f))
        rec[1] = _cb32(cb, 0x44)
    # 0x44ae41-0x44ae5f: record[21] = param_3; record[0] = param_2;
    #                    record[13] = param_4; record[31] = 1
    rec[21] = aux_slot21
    rec[0] = record_code
    rec[13] = aux_slot13
    rec[31] = 1
    # 0x44ae5a-0x44ae66: PUSH param_1; PUSH EBP-0x9c; CALL 0x45dc00 --
    # bridged to unit_open_driver's (block, cb_addr, mem) convention.
    block = _OpenParamBlock([v if isinstance(v, int) else 0 for v in rec])
    buf = getattr(cb, "buf", None)
    if isinstance(buf, (bytearray, bytes)):
        for i, b in enumerate(bytes(buf)):
            arena[_CB_BASE + i] = b
    status = unit_open_driver(block, _CB_BASE, arena)
    if isinstance(buf, bytearray) and len(buf) >= 0x128:
        for i in range(0x128):
            buf[i] = arena.get(_CB_BASE + i, 0)
        # Materialise the record-buffer pointer slots for the ("PTR", ...)
        # cursor model: cb+0x28/+0x30 hold arena addresses whose storage
        # lives in this arena's address space.
        for off in (0x28, 0x30):
            base = int.from_bytes(buf[off:off + 4], "little")
            if base and hasattr(cb, "ptrs"):
                cb.ptrs[off] = ("PTR", _ArenaView(arena, base), 0)
        # Attach the arena so later raw-mem callees (cb_raw_view) share
        # this address space (aux-block pointers at cb+0x48 etc. resolve).
        if hasattr(cb, "ptrs"):
            cb.ptrs["__arena__"] = arena
    return status


FUN_0044adf0 = open_parameter_record_dispatch  # legacy native alias
