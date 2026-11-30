"""write — FORRTL write path (deep-refactor step 12 merge,
docs/refactor/ARCHITECTURE.md section 2.10).

wseq write engine, record grow/flush and the output-edit dispatch.
This module merges the collision-free subset of the write family
(AST-verified: the only shared top-level names are the identical pure
helpers _i32/_r32/_u32/_w32 — no per-module cell mirrors, no mutable
state, no import cycles in the collapsed top-level import graph).
Each original module docstring is kept verbatim as a bare string
literal at the head of its section; no statement was edited, reordered
within a section, or removed except the duplicated ``from __future__
import annotations`` lines (only one may head a module).

The colliding siblings moved as individual package modules under
``pansym/runtime/forrtl/`` per the collision rule (PROGRESS.md open
questions): they carry per-module mirrors that a merge would unify
(_Ref cell-wrapper class, _KERNEL32_RESULT / _KERNEL32_GetLastError
stubs reading module-level state, UNK_0047B56E, GetFileType and _g32
defs with differing bodies), and wseq_record_emit_engine
(FUN_00452cd0) would close an import cycle through FUN_00456790 in
the collapsed top-level import graph.  Every flat source module is now
a module-alias transition shim.
"""

from __future__ import annotations


# =====================================================================
# Section: FUN_00452280.py (moved verbatim; original docstring below)
# =====================================================================

"""wseq_buffered_whole_record_pred (FUN_00452280) — FORRTL for_wseq.c
buffered-write predicate for the write-sequential engine.

Native address range: 0x452280 .. 0x4522d8 (exclusive end), 88 addresses,
9 basic blocks (Ghidra 12.2).
Native signature:  undefined4 FUN_00452280(int param_1, undefined4 param_2,
                   int param_3)   [cdecl]
Globals touched:   none.
Calls:             none.
Callers:           wseq_transfer_driver (0x451020).

Translation notes:
- Buffered-write predicate for the write-sequential engine: only layout
  mode (cb[0x10c]) == 1 can return 1, and only when cb[0x118] fails the
  (bit 0x1000 set AND bit 0x400000 set AND cb[0x10d] == 2) triple (i.e. the
  double-buffered read-modify-write case) AND param_3 equals cb[0xb0]
  (whole-buffer transfer).  Every other mode / condition falls to return 0.
- cb access uses the _UCB model of FUN_00458cb0 (get32/set32/get8/set8).
"""


from pansym.runtime.forrtl.unit_control_block_acquire import _UCB  # native 0x458cb0 cb model


def _i32(x: int) -> int:
    """Wrap to signed 32-bit, modelling x86 32-bit register arithmetic."""
    x &= 0xFFFFFFFF
    return x - 0x100000000 if x & 0x80000000 else x


def _g32(cb, off: int) -> int:
    return cb.get32(off)


def _g8(cb, off: int) -> int:
    return cb.get8(off)


def wseq_buffered_whole_record_pred(param_1, param_2, param_3) -> int:
    """Mirror of 0x452280..0x4522d7.

    param_1: unit control block (_UCB).  param_2: unused (native
    undefined4).  param_3: transfer byte count to compare against cb[0xb0].
    Returns: 1 (buffered whole-record write) or 0.
    """
    if _g8(param_1, 0x10C) == 1:
        # 0x452287-0x4522b9: double-buffer RMW triple + whole-buffer test
        if ((((_g32(param_1, 0x118) & 0x1000) == 0)
             or ((_g32(param_1, 0x118) & 0x400000) == 0)
             or (_g8(param_1, 0x10D) != 2))
                and (_i32(param_3) == _i32(_g32(param_1, 0xB0)))):
            return 1
    return 0


# Backward-compatible native alias.
FUN_00452280 = wseq_buffered_whole_record_pred


# =====================================================================
# Section: FUN_004554f0.py (moved verbatim; original docstring below)
# =====================================================================

"""record_write_funnel (FUN_004554f0) — FORRTL record write funnel: routes
a record payload to the console (CRT helpers or the OS handle), to the
buffered deferred-write window, or straight to WriteFile, draining any
stale partial record first.

Native address range: 0x4554f0 .. 0x455774 (exclusive end), 644 addresses,
58 basic blocks (Ghidra 12.2).
Native signature:  DWORD FUN_004554f0(HANDLE param_1,LPCVOID param_2,
                    DWORD param_3)   [cdecl]
Frame:             PUSH EBP; MOV EBP,ESP; SUB ESP,0x10 (locals at
                   [EBP-0x10]=local_14, [EBP-0xc]=local_10, [EBP-8]=local_c,
                   [EBP-4]=local_8); PUSH EBX/ESI/EDI
Globals touched:   DAT_0060795c (0x60795c, registered
                   g_user_exit_hook_present; here the CRT/console-routing
                   mode flag of for_put.c).
Calls:             FUN_00478970 (0x478970, varargs CRT write helper);
                   FUN_00478980 (0x478980, CRT handle helper);
                   KERNEL32.GetStdHandle via IAT [0x47a048];
                   KERNEL32.WriteFile via IAT [0x47a044]
Callers:           0x451f70 (buffered_write_or_error), 0x456790, 0x451020
                   (wseq_transfer_driver), 0x44bd90, 0x45d200, 0x4541a0
                   (record_grow_flush_write), 0x4613b0, 0x460490, 0x4544c0
                   (record_carriage_control_flush).

Translation notes:
- Record write funnel.  With a null handle the target is the console
  (GetStdHandle(-0xb) when g_user_exit_hook_present == 0, else
  FUN_00478980()), with local_8 = 1; with a unit control block the OS
  handle is cb[0xa4] and local_8 = cb[0xfc], uVar5 = (cb[0x120] >> 6) & 1,
  local_10 = (cb[0x120] >> 7) & 1.
- param_3 == 0 flushes a pending partial record only when cb[0x118] bit
  0x40000000 is set (writing cb[0x28]..cb[0x30] and resetting the buffer
  anchors); the default result is 1.
- param_3 != 0 first drains a stale partial record (when cb[0x30] is
  non-null and the payload does not start at cb[0x30]), then routes
  through the CRT console helpers when g_user_exit_hook_present != 0
  (local_8 == 0 -> 0xffffffff; local_8 == -6 with uVar5 -> write to the OS
  handle itself; local_8 in {1,2} -> write via a FUN_00478980() handle),
  optionally post-processing with FUN_00478970/FUN_00478980 when uVar5 &&
  local_10.
- Otherwise (or when the CRT branch falls through) the buffered-path test
  cb[0x120] bit 0x10000 with the payload anchored at cb[0x28]/cb[0x30] and
  room for two records defers the write: cb[0x118] |= 0x40000000,
  cb[0x30] = param_2 + param_3, cb[0x34] += cb[0xb0], result 1.
- Pointer arithmetic (cb[0x30] - cb[0x28], param_2 + param_3, cb[0x34] =
  cb[0xb0] + cb[0x28]) is modelled as ("PTR", buf, off) offset arithmetic
  on the shared _UnitCB field convention; cb[0x30] = 0 becomes None.
  UNRESOLVED: buffers are assumed to share one underlying bytearray
  (native raw-pointer semantics).
- cb dword fields +0xac have no slot in the shared _UnitCB model
  (FUN_004467f0); +0xfc neither.  Kept in the module-level side dict
  _CB_SIDE keyed by (id(cb), offset) per the FUN_004541a0 convention.
- KERNEL32 stubs follow the FUN_00476d28 convention: module-local
  _KERNEL32_* functions returning configured placeholder results.
"""


from pansym.native.report_error_ret0 import FUN_00478970  # native 0x478970 (pending)
from pansym.native.report_error_ret_minus1 import FUN_00478980  # native 0x478980 (pending)


def _i32(x: int) -> int:
    """Wrap to signed 32-bit, modelling x86 32-bit register arithmetic."""
    x &= 0xFFFFFFFF
    return x - 0x100000000 if x & 0x80000000 else x


def _u32(x: int) -> int:
    """Unsigned 32-bit view of a value."""
    return x & 0xFFFFFFFF


def _buf_base(p):
    """Normalize a ("PTR", buf, off) tuple / raw bytearray to (buf, off).

    Accepts both the 3-tuple ("PTR", buf, off) cursor shape and the
    bare (buf, off) 2-tuple."""
    if isinstance(p, tuple):
        if len(p) >= 3 and p[0] == "PTR":
            return p[1], p[2]
        return p[0], p[1]
    return p, 0


def _ptr_eq(a, b) -> bool:
    """Native pointer equality: normalized (buf, off) comparison."""
    if a is None or b is None:
        return a is b
    return _buf_base(a) == _buf_base(b)


# DAT_0060795c (0x60795c): int32 mode flag (module-level cell, native
# initial value not present in the export artifacts -> zero placeholder).
# Registered name g_user_exit_hook_present (for_stop.c role); here it gates
# the CRT/console routing paths of for_put.c.
g_user_exit_hook_present = [0]

# UNRESOLVED: side storage for cb dword fields with no _UnitCB slot.
_CB_SIDE = {}


def _get_cb(cb, name: str, off: int) -> int:
    """Read a cb dword field; falls back to the side dict when the shared
    _UnitCB model has no slot for it."""
    if hasattr(cb, name):
        return getattr(cb, name)
    return _CB_SIDE.get((id(cb), off), 0)


def _set_cb(cb, name: str, off: int, val: int) -> None:
    """Write a cb dword field; falls back to the side dict when the shared
    _UnitCB model has no slot for it."""
    if hasattr(cb, name):
        setattr(cb, name, val)
    else:
        _CB_SIDE[(id(cb), off)] = val


# ---------------------------------------------------------------------------
# KERNEL32 imports (external to the binary).  IAT slots:
#   dword [0x47a048] -> GetStdHandle   dword [0x47a044] -> WriteFile
_KERNEL32_RESULT = {"GetStdHandle": 0, "WriteFile": 1}


def _KERNEL32_GetStdHandle(nStdHandle) -> int:
    """IAT 0x47a048: KERNEL32.GetStdHandle(nStdHandle) -> HANDLE."""
    return _KERNEL32_RESULT["GetStdHandle"]


def _KERNEL32_WriteFile(hFile, lpBuffer, nNumberOfBytesToWrite,
                        lpNumberOfBytesWritten, lpOverlapped) -> int:
    """IAT 0x47a044: KERNEL32.WriteFile(...) -> BOOL.

    Native semantics live in kernel32.dll; stub records the requested byte
    count into lpNumberOfBytesWritten and returns the configured result.
    """
    if isinstance(lpNumberOfBytesWritten, list):
        lpNumberOfBytesWritten[0] = nNumberOfBytesToWrite
    return _KERNEL32_RESULT["WriteFile"]


def record_write_funnel(target, payload, count: int) -> int:
    """Mirror of 0x4554f0..0x455773.

    Despite the HANDLE prototype, callers pass the unit control block as
    `target` (see callers); `payload` is the payload cursor, `count` the
    byte count.  Returns bytes written, 1, or 0xffffffff on failure.
    """
    iVar1 = target
    local_c = 0
    if target is None:
        # 0x45550b-0x455533: console target
        if g_user_exit_hook_present[0] == 0:
            target = _KERNEL32_GetStdHandle(-0xB)
        else:
            target = FUN_00478980()
        local_10 = g_user_exit_hook_present[0]
        local_8 = 1
        uVar5 = g_user_exit_hook_present[0]
    else:
        # 0x455532-0x45555b: unit target
        local_8 = _i32(_get_cb(target, "fFC", 0xFC))
        uVar5 = (_u32(target.f120) >> 6) & 1
        local_10 = (_u32(target.f120) >> 7) & 1
        target = target.fa4
    if _u32(count) == 0:
        # 0x45555b-0x4555a0: deferred-record flush only
        DVar2 = 1
        if iVar1 is not None and (_u32(iVar1.f118) & 0x40000000) != 0:
            wbuf, woff = _buf_base(iVar1.f28)
            _b30 = _buf_base(iVar1.f30)
            local_14 = [0]
            DVar2 = _KERNEL32_WriteFile(
                target, ("PTR", wbuf, woff), _u32(_b30[1]) - _u32(woff),
                local_14, None)
            if DVar2 == 0:
                DVar2 = 0xFFFFFFFF
            iVar1.f30 = None
            _b28 = _buf_base(iVar1.f28)
            iVar1.f34 = ("PTR", _b28[0], _u32(_b28[1]) + _u32(iVar1.fb0))
            iVar1.f118 = _u32(iVar1.f118) & 0xBFFFFFFF
            return DVar2
    else:
        # 0x4555c7-0x4555fe: drain a stale partial record first
        if (iVar1 is not None and
                iVar1.f30 is not None and not _ptr_eq(payload, iVar1.f30)):
            wbuf, woff = _buf_base(iVar1.f28)
            _b30 = _buf_base(iVar1.f30)
            local_14 = [0]
            BVar3 = _KERNEL32_WriteFile(
                target, ("PTR", wbuf, woff), _u32(_b30[1]) - _u32(woff),
                local_14, None)
            if BVar3 == 0:
                return 0xFFFFFFFF
        # 0x45606-0x456a2: console (CRT) routing when g_user_exit_hook_present != 0
        if g_user_exit_hook_present[0] != 0:
            if _i32(local_8) == 0:
                return 0xFFFFFFFF
            if uVar5 == 0 or _i32(local_8) != -6:
                if _i32(local_8) == 1 or _i32(local_8) == 2:
                    local_c = 1
                    pvVar4 = FUN_00478980()
                else:
                    pvVar4 = payload
            else:
                local_c = 1
                pvVar4 = target
            if g_user_exit_hook_present[0] != 0 and uVar5 != 0 and local_10 != 0:
                FUN_00478970(pvVar4)
                FUN_00478980(pvVar4)
            if local_c != 0:
                DVar2 = FUN_00478970(payload, count, pvVar4, 0)
                if _u32(DVar2) == _u32(count):
                    return DVar2
                return 0xFFFFFFFF
        # 0x456a5-0x4570d: buffered (deferred) write test
        if iVar1 is not None:
            if (((_u32(iVar1.f120) & 0x10000) != 0 and
                 (_ptr_eq(payload, iVar1.f28) or
                  _ptr_eq(payload, iVar1.f30))) and
                    _u32(_u32(_buf_base(iVar1.f2c)[1]) +
                         _u32(iVar1.fb0) * 2) <
                    _u32(_u32(_get_cb(iVar1, "fAC", 0xAC)) +
                         _u32(_buf_base(iVar1.f28)[1]))):
                iVar1.f118 = _u32(iVar1.f118) | 0x40000000
                _b2 = _buf_base(payload)
                iVar1.f30 = ("PTR", _b2[0], _u32(_b2[1]) + _u32(count))
                _b34 = _buf_base(iVar1.f34)
                iVar1.f34 = ("PTR", _b34[0],
                             _u32(_b34[1]) + _u32(iVar1.fb0))
                return 1
            # 0x4570d-0x45726: payload anchored at the buffer end ->
            #                    rewrite as a full-buffer write
            if _ptr_eq(payload, iVar1.f30):
                _b30 = _buf_base(iVar1.f30)
                _b28 = _buf_base(iVar1.f28)
                payload = iVar1.f28
                count = _u32(_b30[1]) + (_u32(count) - _u32(_b28[1]))
        # 0x45726-0x45742: the actual WriteFile
        local_14 = [0]
        DVar2 = _KERNEL32_WriteFile(target, payload, count, local_14, None)
        if DVar2 == 0:
            DVar2 = 0xFFFFFFFF
        # 0x45742-0x4576d: reset buffer anchors on failure
        if iVar1 is not None:
            iVar1.f30 = None
            iVar1.f118 = _u32(iVar1.f118) & 0xBFFFFFFF
            _b28 = _buf_base(iVar1.f28)
            iVar1.f34 = ("PTR", _b28[0], _u32(_b28[1]) + _u32(iVar1.fb0))
    return DVar2


# Backward-compat alias: earlier polished modules import the raw name.
FUN_004554f0 = record_write_funnel


# =====================================================================
# Section: FUN_00459a20.py (moved verbatim; original docstring below)
# =====================================================================

"""output_edit_dispatch (FUN_00459a20) — FORRTL output-editing dispatch
driver over a parsed format descriptor (companion to the input-side
input_edit_dispatch at 0x45a4d0).

Native address range: 0x459a20 .. 0x45a26b (exclusive end), 2123 addresses,
162 basic blocks (Ghidra 12.2).
Native signature:  int FUN_00459a20(int *param_1,int *param_2,int param_3)
                    [cdecl]
Frame:             PUSH EBP; MOV EBP,ESP; SUB ESP,0x8; PUSH EBX/ESI/EDI;
                   locals: [EBP-8]=local_c (return status accumulator),
                   [EBP-4]=bVar2 (word-swap writeback flag); the incoming
                   param_1 slot [EBP+8] and param_2 slot [EBP+0xc] are
                   reused to save the descriptor words at +0x40/+0x42
                   across the swapped-pointer paths
Globals touched:   none (all access through pointer args); switch jump
                   tables at 0x45a26c (outer, tag byte), 0x45a300 /
                   0x45a350 / 0x45a3a0 (integer groups radix 2/8/0x10,
                   index tables 0x45a31c/0x45a36c/0x45a3bc), 0x45a3f0
                   (LAB_00459d84 inner), 0x45a414 (case 0x16 inner),
                   0x45a438 (caseD_18), 0x45a46c (caseD_19)
Calls:             FUN_004620f0, FUN_00461b60, FUN_00463d10, FUN_00461f60,
                   FUN_00463b00, FUN_00461e20, FUN_00462270, FUN_00461cc0,
                   FUN_00462f40, FUN_00461a00
Callers:           0x44cde0, 0x44e3b0, 0x446c90, 0x4455e0

Translation notes (facts preserved from the literal translation):
- param_1: native address of a dword cell block whose [0] is a pointer
  to the value buffer, [2] (dword @ +8) the item type code, [3] (@ +0xc)
  a size/count; param_2: native address of the descriptor record dwords
  ([0] unit CB pointer, [0xe] @ +0x38 field width, [0x10] @ +0x40 and
  +0x42 words, [0x11] byte @ +0x44, [0x12] tag byte @ +0x48, [0x13] @
  +0x4c flags); param_3: native address of the output buffer.  Every
  memory access goes through the caller-provided raw-memory mapping
  `mem` (address -> byte), same convention as descriptor_item_parse /
  descriptor_item_classify (0x459540 / 0x459880).  param_1/param_2 are
  modelled as plain 32-bit ints (native addresses or zero-extended word
  values after a swap).
- EBX = desc_orig = original param_2 for the whole body; ESI = flags_esi,
  EDI = flags_edi flag accumulators; cb_flags = *(uint*)(*param_2 + 0x120)
  captured up front (native saves it over the [EBP+0xc] slot).
- Outer switch on the MOVSX tag byte at param_2+0x48, values 0xf..0x33
  (native LEA EDX,[EAX-0xf]; CMP 0x24; JA -> return 0xc0000030,
  verified against the PE image at 0x45a25f: MOV EAX,0xc0000030; case
  0x0f -> return 0 at 0x45a253; all inner-switch defaults -> return
  0xc000003d at 0x45a24a).  All three return constants were verified
  byte-exact against the PE image.
- The three integer edit-descriptor groups (outer tags 0x2b-0x2d radix
  2, 0x1a/0x27/0x28 radix 8, 0x1b/0x29/0x2a radix 0x10) share one body
  each per index via jump tables 0x45a300/0x45a350/0x45a3a0; the bulk
  asm listing shows JA chain targets 0x459b42/0x459c36/0x459d3d which
  were verified against the PE image to be each group's own
  FUN_00461e20 default body (PUSH 2 / PUSH 8 / PUSH 0x10 respectively),
  i.e. three independent full switches exactly as Ghidra structured
  them.  Each group's default: status = FUN_00461e20(**param_1 deref,
  param_2[0xe], radix, (short)param_2[0x10], param_3).
- case_pad_copy (tags 0x13/0x1c/0x1d and the 0x38/0x39 swap path): space-pad
  to param_2[0xe] - param_1[3] bytes of 0x20, then copy
  min(param_2[0xe], param_1[3]) bytes from *param_1 (native MOVSD.REP /
  MOVSB.REP dword+remainder split), then straight to the writeback
  epilogue (no status accumulation).
- Word-swap paths (tag 0x17 with item types 5..0x11 or 0x38/0x39) save
  the descriptor words +0x40/+0x42 over the [EBP+8]/[EBP+0xc] slots,
  set swap_writeback, overwrite the descriptor words (with 1/0 for the
  5..0xc sub-range, 0/0 otherwise), and use the swapped word VALUES as
  the param_1/param_2 locals only for the final writeback
  (*(ushort*)(desc_orig+0x40) = param_1._0_2_, *(ushort*)(desc_orig+0x42) =
  param_2._0_2_); all data/descriptor reads in case_l_edit/case_a_edit go
  through the ORIGINAL value_orig/desc_orig (native EAX/EBX registers are
  not overwritten by the swap, only memory and stack slots are).
- Status epilogue (epilogue_status, native 0x45a1e2): status in {0, 0xa,
  0xc} leaves local_status = 0; otherwise native SUB EAX,8; NEG; SBB; AND
  0xbfffffff; ADD 0xc0000040, i.e. 0xc0000040 when status == 8 else
  0x8000003f (32-bit wrap of 0xbfffffff + 0xc0000040), modelled with
  _i32.
- case_numeric_flags (numeric/F/E/D edit flags): flags_edi |= 0x10 when byte
  [desc_orig+0x4c] & 4, then inner dispatch on param_1[2]: 0x1a-0x1e ->
  FUN_00462f40(*param_1, param_2[0xe], (char)param_2[0x11],
  (short)param_2[0x10], 0, (short)word@param_2+0x42, flags_edi, param_3,
  4, flags_esi); 0x28/0x29/0x2c/0x30/0x31 -> FUN_00462270 same; else
  return 0xc000003d.  The tag-0x17 variant of this call passes
  param_2[0xe] as the 5th argument and the +0x42 word as the 6th; the
  tag-0x16 variant passes param_2[0xe] twice with literal 0 as the 6th.
  All push orders verified against the asm listing.
"""


def _i32(x: int) -> int:
    """Wrap to signed 32-bit, modelling x86 32-bit register arithmetic."""
    x &= 0xFFFFFFFF
    return x - 0x100000000 if x & 0x80000000 else x


def _r32(mem, addr: int) -> int:
    """Dword load (little-endian)."""
    return (mem[addr] | (mem[addr + 1] << 8) | (mem[addr + 2] << 16)
            | (mem[addr + 3] << 24)) & 0xFFFFFFFF


def _r16(mem, addr: int) -> int:
    """Word load (zero-extended), native MOV r16,[mem]."""
    return (mem[addr] | (mem[addr + 1] << 8)) & 0xFFFF


def _r16sx(mem, addr: int) -> int:
    """Word load with MOVSX (sign extension) to a signed 32-bit value."""
    w = _r16(mem, addr)
    return w - 0x10000 if w & 0x8000 else w


def _r8sx(mem, addr: int) -> int:
    """Byte load with MOVSX (sign extension) to a signed 32-bit value."""
    b = mem[addr] & 0xFF
    return b - 0x100 if b & 0x80 else b


def _w32(mem, addr: int, val: int) -> None:
    """Dword store (little-endian)."""
    val &= 0xFFFFFFFF
    mem[addr] = val & 0xFF
    mem[addr + 1] = (val >> 8) & 0xFF
    mem[addr + 2] = (val >> 16) & 0xFF
    mem[addr + 3] = (val >> 24) & 0xFF


def _w16(mem, addr: int, val: int) -> None:
    """Word store (little-endian)."""
    val &= 0xFFFF
    mem[addr] = val & 0xFF
    mem[addr + 1] = (val >> 8) & 0xFF


def output_edit_dispatch(param_1, param_2, param_3, mem=None) -> int:
    if mem is None:
        from pansym.native.views import bridge_raw_call
        return bridge_raw_call(_output_edit_dispatch_impl,
                               (param_1, param_2, param_3))
    return _output_edit_dispatch_impl(param_1, param_2, param_3, mem)


def _output_edit_dispatch_impl(param_1: int, param_2: int, param_3: int, mem) -> int:
    """Mirror of 0x459a20..0x45a26a (see docstring).

    param_1/param_2: native addresses of the value/descriptor dword
    cells; param_3: native address of the output buffer; mem: raw
    memory mapping (address -> byte).  Returns 0, 0xc0000030, 0xc000003d
    or the accumulated status local_status.
    """
    from pansym.runtime.forrtl.format_logical_field import FUN_00461a00  # native 0x461a00
    from pansym.runtime.forrtl.format import FUN_00461b60  # native 0x461b60
    from pansym.runtime.forrtl.format import FUN_00461cc0  # native 0x461cc0
    from pansym.runtime.forrtl.format import FUN_00461e20  # native 0x461e20
    from pansym.runtime.forrtl.format_int64_field import FUN_00461f60  # native 0x461f60
    from pansym.runtime.forrtl.format_base_uint64_field import FUN_004620f0  # native 0x4620f0
    from pansym.runtime.forrtl.format_double_field import FUN_00462270  # native 0x462270
    from pansym.runtime.forrtl.format_float_field import FUN_00462f40  # native 0x462f40
    from pansym.runtime.forrtl.format import FUN_00463b00  # native 0x463b00
    from pansym.runtime.forrtl.format import FUN_00463d10  # native 0x463d10

    desc_orig = param_2                   # native EBX (never reloaded)
    value_orig = param_1                  # native EAX copy (piVar3)
    flags_esi = 0                         # native ESI
    flags_edi = 0                         # native EDI
    local_status = 0                      # [EBP-8]
    # Formatter destination adapters: the leaf formatters speak the house
    # (buf, off) convention; FUN_00463b00/63d10 take a mutable byte
    # sequence indexed from the buffer base.  Both views address the raw
    # output buffer at its native address (param_3).
    dest_pair = (mem, param_3)            # (buf, off) house convention

    class _SeqDest:
        __slots__ = ("mem", "base")

        def __init__(self, mem, base):
            self.mem = mem
            self.base = base

        def __getitem__(self, i):
            return self.mem[(self.base + i) & 0xFFFFFFFF]

        def __setitem__(self, i, v):
            self.mem[(self.base + i) & 0xFFFFFFFF] = v & 0xFF

    dest_seq = _SeqDest(mem, param_3)
    # 0x459a2c-0x459a48: cb_flags = *(uint*)(*param_2 + 0x120) saved over
    #                    the [EBP+0xc] slot; TEST 0x40000 -> flags_esi = 2
    cb_flags = _r32(mem, _r32(mem, param_2) + 0x120)
    swap_writeback = False                # [EBP-4]
    if (cb_flags & 0x40000) != 0:
        flags_esi = 2

    def _int_group(radix: int) -> int:
        """Shared integer edit-descriptor body (native jump tables
        0x45a300/0x45a350/0x45a3a0 over param_1[2] - 5, range 0..0x33,
        JA -> this group's own FUN_00461e20 default; the radix is the
        only difference between the three groups)."""
        item_type = _r32(mem, param_1 + 8)    # native reload MOV EAX,[EBP+8]
        if item_type in (5, 6, 0x0E):
            return FUN_00463b00(_r32(mem, param_1), _r32(mem, param_2 + 0x38),
                                1, radix, _r16sx(mem, param_2 + 0x40), dest_seq)
        if item_type in (7, 8, 0x0F):
            return FUN_00463b00(_r32(mem, param_1), _r32(mem, param_2 + 0x38),
                                2, radix, _r16sx(mem, param_2 + 0x40), dest_seq)
        if item_type in (9, 10, 0x10, 0x1A, 0x1B, 0x1C, 0x1D, 0x1E):
            return FUN_00463b00(_r32(mem, param_1), _r32(mem, param_2 + 0x38),
                                4, radix, _r16sx(mem, param_2 + 0x40), dest_seq)
        if item_type in (0x0B, 0x0C, 0x11):
            return FUN_00463d10(_r32(mem, param_1), _r32(mem, param_2 + 0x38),
                                8, radix, _r16sx(mem, param_2 + 0x40), dest_seq)
        if item_type in (0x28, 0x29, 0x2C, 0x30, 0x31):
            return FUN_00463b00(_r32(mem, param_1), _r32(mem, param_2 + 0x38),
                                8, radix, _r16sx(mem, param_2 + 0x40), dest_seq)
        if item_type == 0x38:
            # native LAB_00459d25: param_1[3] as the size argument
            return FUN_00463b00(_r32(mem, param_1), _r32(mem, param_2 + 0x38),
                                _r32(mem, param_1 + 0x0C), radix,
                                _r16sx(mem, param_2 + 0x40), dest_seq)
        # default (native JA -> this group's FUN_00461e20 body)
        return FUN_00461e20(_r32(mem, _r32(mem, param_1)),
                            _r32(mem, param_2 + 0x38), radix,
                            _r16sx(mem, param_2 + 0x40), dest_pair)

    status = 0   # set by the dispatch arms below (native EAX after calls)
    _goto = None

    # ---- outer switch on (char)param_2[0x12] (byte @ param_2+0x48) ----
    tag = _r8sx(mem, param_2 + 0x48)
    if tag == 0x0F:
        return 0                              # native 0x45a253 XOR EAX,EAX
    if not (0x0F <= tag <= 0x33):
        return 0xC0000030                     # native 0x45a25f (-0x3fffffd0)
    if tag in (0x13, 0x1C, 0x1D):
        _goto = 'case_pad_copy'
    elif tag in (0x14, 0x1E):
        flags_edi = 5
        _goto = 'case_numeric_flags'
    elif tag in (0x15, 0x1F):
        _goto = 'case_scale_1'
    elif tag in (0x16, 0x21):
        flags_edi = 2
        if (_r32(mem, desc_orig + 0x4C) & 4) != 0:
            flags_edi = 0x12
        if (_r32(mem, desc_orig + 0x4C) & 0x40) != 0:
            flags_edi = flags_edi | 0x100
        item_type = _r32(mem, param_1 + 8)    # param_1[2]
        if item_type in (0x1A, 0x1B, 0x1C, 0x1D, 0x1E):
            status = FUN_00462f40(
                _r32(mem, param_1), _r32(mem, desc_orig + 0x38),
                _r8sx(mem, desc_orig + 0x44), _r16sx(mem, desc_orig + 0x40),
                _r32(mem, desc_orig + 0x38), 0, flags_edi, dest_pair, 4, flags_esi, mem)
        elif item_type in (0x28, 0x29, 0x2C, 0x30, 0x31):
            status = FUN_00462270(
                _r32(mem, param_1), _r32(mem, desc_orig + 0x38),
                _r8sx(mem, desc_orig + 0x44), _r16sx(mem, desc_orig + 0x40),
                _r32(mem, desc_orig + 0x38), 0, flags_edi, dest_pair, 4, flags_esi, mem)
        else:
            return 0xC000003D                 # native 0x45a24a (-0x3fffffc3)
        _goto = 'epilogue_status'
    elif tag in (0x17, 0x22, 0x23):
        status = _r32(mem, param_1 + 8)       # param_1[2]
        if 4 < status < 0x0D:
            # native signed JL/JG; swap words, mark writeback
            param_2 = _r16(mem, desc_orig + 0x42)
            param_1 = _r16(mem, desc_orig + 0x40)
            swap_writeback = True
            _w16(mem, desc_orig + 0x40, 1)
            _w16(mem, desc_orig + 0x42, 0)
            cb_flags = param_2
            _goto = 'case_l_edit'
        elif 0x0C < status < 0x12:
            swap_writeback = True
            param_1 = _r16(mem, desc_orig + 0x40)
            param_2 = _r16(mem, desc_orig + 0x42)
            _w16(mem, desc_orig + 0x40, 0)
            _w16(mem, desc_orig + 0x42, 0)
            cb_flags = param_2
            _goto = 'case_a_edit'
        elif status < 0x38 or 0x39 < status:
            if tag == 0x23:                   # '#'
                flags_edi = 0x40
            if ((mem[_r32(mem, param_2) + 0x11D] & 1) != 0
                    and (_r32(mem, desc_orig + 0x4C) & 0x8000000) == 0):
                flags_edi = flags_edi | 0x100000
            if (cb_flags & 0x800) != 0:
                flags_esi = flags_esi | 1
            if (_r32(mem, desc_orig + 0x4C) & 4) != 0:
                flags_edi = flags_edi | 0x10
            if (_r32(mem, desc_orig + 0x4C) & 0x40) != 0:
                flags_edi = flags_edi | 0x100
            if status in (0x1A, 0x1B, 0x1C, 0x1D, 0x1E):
                status = FUN_00462f40(
                    _r32(mem, param_1), _r32(mem, desc_orig + 0x38),
                    _r8sx(mem, desc_orig + 0x44), _r16sx(mem, desc_orig + 0x40),
                    _r32(mem, desc_orig + 0x38), _r16sx(mem, desc_orig + 0x42),
                    flags_edi, dest_pair, 4, flags_esi, mem)
                _goto = 'epilogue_status'
            elif status in (0x28, 0x29, 0x2C, 0x30, 0x31):
                status = FUN_00462270(
                    _r32(mem, param_1), _r32(mem, desc_orig + 0x38),
                    _r8sx(mem, desc_orig + 0x44), _r16sx(mem, desc_orig + 0x40),
                    _r32(mem, desc_orig + 0x38), _r16sx(mem, desc_orig + 0x42),
                    flags_edi, dest_pair, 4, flags_esi, mem)
                _goto = 'epilogue_status'
            else:
                return 0xC000003D
        else:
            # item_type in {0x38, 0x39}: swap words then case_pad_copy
            param_1 = _r16(mem, desc_orig + 0x40)
            param_2 = _r16(mem, desc_orig + 0x42)
            swap_writeback = True
            _w16(mem, desc_orig + 0x40, 0)
            _w16(mem, desc_orig + 0x42, 0)
            cb_flags = param_2
            _goto = 'case_pad_copy'
    elif tag in (0x18, 0x24, 0x25):
        _goto = 'case_l_edit'
    elif tag in (0x19, 0x26):
        _goto = 'case_a_edit'
    elif tag in (0x1A, 0x27, 0x28):
        status = _int_group(8)                # jump table 0x45a350
        _goto = 'epilogue_status'
    elif tag in (0x1B, 0x29, 0x2A):
        status = _int_group(0x10)             # jump table 0x45a3a0
        _goto = 'epilogue_status'
    elif tag == 0x20:
        flags_edi = 0x40
        _goto = 'case_scale_1'
    elif tag in (0x2B, 0x2C, 0x2D):
        status = _int_group(2)                # jump table 0x45a300
        _goto = 'epilogue_status'
    elif tag in (0x2E, 0x2F):
        _goto = 'case_scale_200'
    elif tag == 0x30:
        flags_edi = 0x40
        _goto = 'case_scale_200'
    elif tag in (0x31, 0x32):
        _goto = 'case_scale_400'
    else:  # tag == 0x33
        flags_edi = 0x40
        _goto = 'case_scale_400'

    # ---- shared case_numeric_flags tail (case_scale_1 / case_scale_200 /
    #      case_scale_400 / direct tag 0x14/0x1e) ----
    if _goto in ('case_scale_1', 'case_scale_200', 'case_scale_400',
                 'case_numeric_flags'):
        if _goto == 'case_scale_1':
            flags_edi = flags_edi | 1         # native OR EDI,1
        elif _goto == 'case_scale_200':
            flags_edi = flags_edi | 0x200
        elif _goto == 'case_scale_400':
            flags_edi = flags_edi | 0x400
        # LAB_00459d84 (0x459d84)
        if (mem[desc_orig + 0x4C] & 4) != 0:  # TEST byte [EBX+0x4c],4
            flags_edi = flags_edi | 0x10
        item_type = _r32(mem, param_1 + 8)    # param_1[2] (slot reload)
        if item_type in (0x1A, 0x1B, 0x1C, 0x1D, 0x1E):
            status = FUN_00462f40(
                _r32(mem, param_1), _r32(mem, desc_orig + 0x38),
                _r8sx(mem, desc_orig + 0x44), _r16sx(mem, desc_orig + 0x40),
                0, _r16sx(mem, desc_orig + 0x42), flags_edi, dest_pair, 4,
                flags_esi)
        elif item_type in (0x28, 0x29, 0x2C, 0x30, 0x31):
            status = FUN_00462270(
                _r32(mem, param_1), _r32(mem, desc_orig + 0x38),
                _r8sx(mem, desc_orig + 0x44), _r16sx(mem, desc_orig + 0x40),
                0, _r16sx(mem, desc_orig + 0x42), flags_edi, dest_pair, 4,
                flags_esi, mem)
        else:
            return 0xC000003D
        _goto = 'epilogue_status'

    # ---- shared case_l_edit (L-type edit, tags 0x18/0x24/0x25 + swap) ----
    if _goto == 'case_l_edit':
        # all reads via ORIGINAL value_orig/desc_orig (native EAX/EBX regs)
        item_type = _r32(mem, value_orig + 8)     # value_orig[2]
        if item_type in (5, 0x0E):
            if (mem[desc_orig + 0x4C] & 4) != 0:
                flags_edi = 0x10                # native MOV EDI,0x10
            status = FUN_00461cc0(
                _r8sx(mem, _r32(mem, value_orig)), _r32(mem, desc_orig + 0x38),
                _r16sx(mem, desc_orig + 0x40), flags_edi, dest_pair)
        elif item_type == 6:
            uVar6 = mem[_r32(mem, value_orig)] & 0xFF   # native zero-ext byte
            status = FUN_00461e20(
                uVar6, _r32(mem, desc_orig + 0x38), 10,
                _r16sx(mem, desc_orig + 0x40), dest_pair)
        elif item_type in (7, 0x0F):
            if (mem[desc_orig + 0x4C] & 4) != 0:
                flags_edi = 0x10
            status = FUN_00461cc0(
                _r16sx(mem, _r32(mem, value_orig)), _r32(mem, desc_orig + 0x38),
                _r16sx(mem, desc_orig + 0x40), flags_edi, dest_pair)
        elif item_type == 8:
            uVar6 = _r16(mem, _r32(mem, value_orig))    # native MOV AX (zext)
            status = FUN_00461e20(
                uVar6, _r32(mem, desc_orig + 0x38), 10,
                _r16sx(mem, desc_orig + 0x40), dest_pair)
        elif item_type in (9, 0x0D, 0x10):
            if (mem[desc_orig + 0x4C] & 4) != 0:
                flags_edi = 0x10
            status = FUN_00461cc0(
                _r32(mem, _r32(mem, value_orig)), _r32(mem, desc_orig + 0x38),
                _r16sx(mem, desc_orig + 0x40), flags_edi, dest_pair)
        elif item_type == 0x0A:
            status = FUN_00461e20(
                _r32(mem, _r32(mem, value_orig)), _r32(mem, desc_orig + 0x38),
                10, _r16sx(mem, desc_orig + 0x40), dest_pair)
        elif item_type in (0x0B, 0x11):
            if (mem[desc_orig + 0x4C] & 4) != 0:
                flags_edi = 0x10
            status = FUN_00461f60(
                _r32(mem, _r32(mem, value_orig)),
                _r32(mem, _r32(mem, value_orig) + 4),
                _r32(mem, desc_orig + 0x38), _r16sx(mem, desc_orig + 0x40),
                flags_edi, dest_pair)
        elif item_type == 0x0C:
            status = FUN_004620f0(
                _r32(mem, _r32(mem, value_orig)),
                _r32(mem, _r32(mem, value_orig) + 4),
                _r32(mem, desc_orig + 0x38), 10, _r16sx(mem, desc_orig + 0x40),
                dest_pair)
        else:
            return 0xC000003D
        _goto = 'epilogue_status'

    # ---- shared case_a_edit (A-type edit, tags 0x19/0x26 + swap) ----
    if _goto == 'case_a_edit':
        if (_r32(mem, _r32(mem, desc_orig) + 0x120) & 0x4000) != 0:
            flags_esi = flags_esi | 1         # native OR ESI,1
        item_type = _r32(mem, value_orig + 8)     # value_orig[2]
        if item_type in (5, 6, 0x0E):
            status = FUN_00461a00(
                _r8sx(mem, _r32(mem, value_orig)), _r32(mem, desc_orig + 0x38),
                0x4000000, dest_pair, 4, flags_esi)
        elif item_type in (7, 8, 0x0F):
            status = FUN_00461a00(
                _r16sx(mem, _r32(mem, value_orig)), _r32(mem, desc_orig + 0x38),
                0x4000000, dest_pair, 4, flags_esi)
        elif item_type in (9, 0x0A, 0x0D, 0x10):
            status = FUN_00461a00(
                _r32(mem, _r32(mem, value_orig)), _r32(mem, desc_orig + 0x38),
                0x4000000, dest_pair, 4, flags_esi)
        elif item_type in (0x0B, 0x0C, 0x11):
            status = FUN_00461b60(
                _r32(mem, _r32(mem, value_orig)),
                _r32(mem, _r32(mem, value_orig) + 4),
                _r32(mem, desc_orig + 0x38), 0x4000000, dest_pair)
        else:
            return 0xC000003D
        _goto = 'epilogue_status'

    # ---- shared case_pad_copy (space pad + copy, tags 0x13/0x1c/0x1d) ----
    if _goto == 'case_pad_copy':
        status = 0
        # native signed JLE skip; loop body recomputes the difference
        while status < _i32(_r32(mem, desc_orig + 0x38)
                            - _r32(mem, value_orig + 0x0C)):
            mem[param_3 + status] = 0x20      # native MOV byte[..],0x20
            status = status + 1
        cb_flags = _r32(mem, desc_orig + 0x38)   # desc_orig[0xe]
        if _i32(_r32(mem, value_orig + 0x0C)) <= _i32(cb_flags):
            cb_flags = _r32(mem, value_orig + 0x0C)  # min(width,size),signed
        copy_src = _r32(mem, value_orig)      # *value_orig (copy source)
        copy_dst = param_3 + status           # dest after the padding
        copy_len = cb_flags >> 2              # native SHR ECX,2
        while copy_len != 0:                  # native MOVSD.REP
            _w32(mem, copy_dst, _r32(mem, copy_src))
            copy_src = copy_src + 4
            copy_dst = copy_dst + 4
            copy_len = copy_len - 1
        cb_flags = cb_flags & 3
        while cb_flags != 0:                  # native MOVSB.REP
            mem[copy_dst] = mem[copy_src] & 0xFF
            copy_src = copy_src + 1
            copy_dst = copy_dst + 1
            cb_flags = cb_flags - 1
        _goto = 'epilogue_writeback'          # straight to the writeback

    # ---- status epilogue epilogue_status (0x45a1e2) ----
    if _goto == 'epilogue_status':
        if status != 0 and status != 10 and status != 0x0C:
            # native: local_status = (-(uint)(status != 8) & 0xbfffffff)
            #                 + 0xc0000040   (32-bit wrap; 0xc0000040 iff
            #                 status == 8, else 0x8000003f)
            local_status = _i32((-(status != 8) & 0xBFFFFFFF) + 0xC0000040)

    # ---- writeback epilogue epilogue_writeback (0x45a211) ----
    if swap_writeback:
        _w16(mem, desc_orig + 0x40, param_1 & 0xFFFF)   # param_1._0_2_
        _w16(mem, desc_orig + 0x42, param_2 & 0xFFFF)   # param_2._0_2_
    return local_status


# Backward-compatible native aliases.
FUN_00459a20 = output_edit_dispatch


# =====================================================================
# Section: FUN_0045b710.py (moved verbatim; original docstring below)
# =====================================================================

"""unit_buffer_grow (FUN_0045b710) — record-growth / right-edge mover for the
FORRTL unit control block in Pansym98.exe.

Native address range: 0x45b710 .. 0x45b8b4 (exclusive end), 420 addresses,
29 basic blocks (Ghidra 12.2).
Native signature:  undefined4 FUN_0045b710(int param_1,uint param_2)
                    [cdecl]
Frame:             PUSH EBP; MOV EBP,ESP; SUB ESP,0xc; PUSH EBX/ESI/EDI;
                   locals: [EBP-4]=local_8 (gap size), [EBP-8]=uVar8
                   (projected end offset), [EBP-0xc]=(uVar5 - iVar1);
                   the incoming param_1 slot [EBP+8] is reused for uVar7
Globals touched:   none (all access through param_1)
Calls:             heap_block_reallocate (0x4599d0)
Callers:           0x451020, 0x4541a0, 0x4455e0, 0x4544c0, 0x45af20

Translation notes:
- Record-growth / right-edge mover for the unit control block.  All
  accesses are dword cells at fixed offsets of param_1 through the
  caller-provided raw-memory mapping `mem` (address -> byte), same
  convention as format_interpreter_loop.
- Gate: [param_1+0x118] bit 0x8000 set AND byte [param_1+0x10c] not in
  {1, 3} required, else return 0xc0000029 (verified 0x45b8a8 epilogue).
- uVar7 ([param_1+0x118] & 0x200) selects dword-aligned adjustment of
  the request: native AND 0x80000003 / JNS / DEC-OR-INC idiom computes
  the signed mod-4 residue; uVar4 = (param_2 - residue) + 4 when
  residue != 0, skipped entirely when [param_1+0x118] bit 0x1000000 set.
- The byte-count to dword-count conversions use the native CDQ; AND 3;
  ADD; SAR 2 idiom (truncate toward zero): uVar4 = (int)(uVar4 +
  ((int)uVar4 >> 0x1f & 3)) >> 2, modelled on the sign-extended value.
- Growth path: sizes [param_1+0x34]/[param_1+0xb0] advance by uVar4,
  the buffer is reallocated via heap_block_reallocate(new_total,
  &param_1[0x28]) (failure -> return 0xc0000029), then the cursor set
  [param_1+0x2c], [param_1+0x34], and (when non-null) [param_1+0x3c]/
  [param_1+0x38] are rebased by (new_base - old_base) deltas.
- heap_block_reallocate's on-disk translation takes a one-element Python
  cell for the cursor slot; the native call passes the address of the
  dword cell at param_1+0x28, so the call is bridged with a cell backed
  by mem (read before, written back after — the callee only stores on
  success, matching native *param_2 semantics).
- Tail: when [param_1+0x118] & 0x100 == 0x100, (param_2 + local_8)
  bytes of 0x20 are stored at *([param_1+0x2c]) via the native
  STOSD.REP/STOSB.REP split — the Ghidra rendering `param_2 + local_8
  >> 2` follows C precedence, but the asm (ADD ECX,EAX before SHR)
  confirms (param_2 + local_8) >> 2, which is what is translated.
"""


def _i32(x: int) -> int:
    """Wrap to signed 32-bit, modelling x86 32-bit register arithmetic."""
    x &= 0xFFFFFFFF
    return x - 0x100000000 if x & 0x80000000 else x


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


def _sync_view_cursors_to_dwords(cb) -> None:
    """Write the live ("PTR", _ArenaView, off) cursor tuples back into the
    cb dword slots (as absolute arena addresses) before a raw-mem callee
    reads them.  Only arena-backed 3-tuples are synced; any other slot
    shape keeps its dword untouched (same contract as
    _UCB.refresh_buffer_cursors in reverse)."""
    ptrs = getattr(cb, "ptrs", None)
    if not ptrs:
        return
    for off in (0x2C, 0x34, 0x38, 0x3C):
        cur = ptrs.get(off)
        if (isinstance(cur, tuple) and len(cur) >= 3
                and isinstance(cur[2], int)
                and hasattr(cur[1], "base")):
            cb.set32(off, (int(cur[1].base) + int(cur[2])) & 0xFFFFFFFF)


def unit_buffer_grow(param_1, param_2: int, mem=None) -> int:
    """Mirror of 0x45b710..0x45b8b3 (see docstring).

    param_1: native address of the unit control block (int), or a _UCB
             object (materialised into its attached arena by the
             cb_raw_view bridge when `mem` is omitted); param_2: byte
             count to grow by (uint); mem: raw memory mapping.
    Returns 0 or 0xc0000029.
    """
    _close = None
    _cb = param_1 if not isinstance(param_1, int) else None
    # env-gated cycle-8 evidence hook (inert without env): log every
    # buffer-grow request with the cb geometry, for native comparison at
    # the 0x45b710 entry.
    _grow_log = None
    if _cb is not None:
        from pansym import trace as _trace
        _grow_log = _trace.path("PANSYM_TRACE_GROW")
    if not isinstance(param_1, int):
        from pansym.runtime.forrtl.unit_control_block_acquire import cb_raw_view
        # 2026-11-25 cycle-8 FIX (cdb-verified at 0x45b710 on the example
        # case): the driver's ("PTR", _ArenaView, off) tuples are the live
        # state of the cb+0x2c/0x34/0x38/0x3c cursors, but the raw-mem
        # grow body reads/writes the materialized DWORDS (native has one
        # representation).  Feeding it stale dwords made the in-place
        # branch extend the OLD window end and left the post-close
        # refresh_buffer_cursors() re-derive cb+0x2c as offset 0, so each
        # unit-2 record restarted at buffer offset 0 and committed a
        # truncated length (2196/4756/2444/6896... vs native 13456).
        # Sync the tuple offsets into the dwords (absolute arena
        # addresses, matching the native cursor dwords) before opening
        # the view; refresh_buffer_cursors() after close() then re-derives
        # the tuples from the grow-updated dwords (native rebasing).
        _sync_view_cursors_to_dwords(_cb)
        param_1, mem, _close = cb_raw_view(param_1)
    if _grow_log:
        import json as _gjson
        _pre = {"param_2": param_2 & 0xFFFFFFFF}
        for _fo in (0x28, 0xB0, 0xAC, 0xB4, 0x118, 0x11C):
            _pre["cb_%03x_pre" % _fo] = _cb.get32(_fo)
        _base = _cb.get32(0x28) & 0xFFFFFFFF
        for _fo in (0x2C, 0x34, 0x38, 0x3C):
            _p = _cb.get_ptr(_fo)
            _dw = _cb.get32(_fo) & 0xFFFFFFFF
            _pre["cb_%03x_pre" % _fo] = (
                _p[2] if (isinstance(_p, tuple) and len(_p) >= 3
                          and isinstance(_p[2], int)) else repr(_p))
            _pre["cb_%03x_dw" % _fo] = _dw
            if (isinstance(_p, tuple) and len(_p) >= 3
                    and isinstance(_p[2], int)
                    and hasattr(_p[1], "base")):
                _pre["cb_%03x_abs" % _fo] = (
                    int(_p[1].base) + int(_p[2])) & 0xFFFFFFFF
                _pre["cb_%03x_baseok" % _fo] = (
                    (int(_p[1].base) & 0xFFFFFFFF) == _base)
        try:
            from pansym.runtime.forrtl.unit_control_block_acquire import _unit_table_cbs as _gtcs
            _pre["unit"] = next(
                (i for i, c in enumerate(_gtcs) if c is _cb), None)
        except Exception:
            pass
        with open(_grow_log, "a") as _gf:
            _gf.write(_gjson.dumps(_pre) + "\n")
    try:
        return _unit_buffer_grow_impl(param_1, param_2, mem)
    finally:
        if _close is not None:
            _close()
        # the grow may have reallocated the record buffer (cb+0x28):
        # re-anchor the ("PTR", ...) cursor slots to the new base.
        if _cb is not None and hasattr(_cb, "refresh_buffer_cursors"):
            _cb.refresh_buffer_cursors()
        if _grow_log:
            import json as _gjson
            _post = {}
            for _fo in (0x28, 0xB0, 0xAC, 0xB4, 0x11C):
                _post["cb_%03x_post" % _fo] = _cb.get32(_fo)
            for _fo in (0x2C, 0x34, 0x38, 0x3C):
                _p = _cb.get_ptr(_fo)
                _post["cb_%03x_post" % _fo] = (
                    _p[2] if (isinstance(_p, tuple) and len(_p) >= 3
                              and isinstance(_p[2], int)) else repr(_p))
            with open(_grow_log, "a") as _gf:
                _gf.write(_gjson.dumps(_post) + "\n")


def _unit_buffer_grow_impl(param_1: int, param_2: int, mem) -> int:
    from pansym.native.heap import heap_block_reallocate  # native 0x4599d0

    local_8 = 0
    uVar5 = _r32(mem, param_1 + 0x118)
    # native TEST CH,0x80; JZ, plus byte [param_1+0x10c] in {1,3} checks
    if (((uVar5 & 0x8000) == 0)
            or (mem[param_1 + 0x10C] & 0xFF) == 3
            or (mem[param_1 + 0x10C] & 0xFF) == 1):
        return 0xC0000029
    uVar7 = uVar5 & 0x200
    uVar4 = param_2
    if (uVar7 != 0) and ((uVar5 & 0x1000000) == 0):
        uVar5 = param_2 & 0x80000003
        if _i32(uVar5) < 0:                   # native JNS
            uVar5 = _i32((uVar5 - 1 | 0xFFFFFFFC) + 1)
        if uVar5 != 0:
            uVar4 = _i32((param_2 - uVar5) + 4)
    uVar5 = _r32(mem, param_1 + 0x2C)
    uVar8 = _r32(mem, param_1 + 0x34)
    if uVar5 <= uVar8:                        # native CMP/JA (unsigned)
        local_8 = _i32((uVar8 - uVar5) + 1)
    iVar1 = _i32(_r32(mem, param_1 + 0x28))
    uVar8 = _i32((_r32(mem, param_1 + 0x34) - iVar1) + uVar4)
    if uVar8 < _r32(mem, param_1 + 0xAC):     # native CMP/JNC (unsigned)
        _w32(mem, param_1 + 0x34, _r32(mem, param_1 + 0x34) + uVar4)
        _w32(mem, param_1 + 0xB0, _r32(mem, param_1 + 0xB0) + uVar4)
        if (uVar7 != 0) and ((_r32(mem, param_1 + 0x118) & 0x1000000) == 0):
            # native CDQ; AND EDX,3; ADD EAX,EDX; SAR EAX,2
            t = _i32(uVar4)
            uVar4 = _i32(_i32(t + ((t >> 31) & 3)) >> 2)
        _w32(mem, param_1 + 0xB4, _r32(mem, param_1 + 0xB4) + uVar4)
    else:
        iVar2 = _i32(_r32(mem, param_1 + 0x3C))
        iVar3 = _i32(_r32(mem, param_1 + 0x38))
        _w32(mem, param_1 + 0xB0, _r32(mem, param_1 + 0xB0) + uVar4)
        iVar6 = _i32(_r32(mem, param_1 + 0xAC) + uVar4)
        _w32(mem, param_1 + 0xAC, iVar6)
        if (uVar7 != 0) and ((_r32(mem, param_1 + 0x118) & 0x1000000) == 0):
            t = _i32(uVar4)
            uVar4 = _i32(_i32(t + ((t >> 31) & 3)) >> 2)
        _w32(mem, param_1 + 0xB4, _r32(mem, param_1 + 0xB4) + uVar4)
        # native CALL 0x4599d0(iVar6, &param_1[0x28]); bridged to the
        # on-disk cell convention of heap_block_reallocate
        cell = [_r32(mem, param_1 + 0x28)]
        status = heap_block_reallocate(iVar6, cell, mem)
        if status != 0:
            return 0xC0000029
        _w32(mem, param_1 + 0x28, cell[0])
        iVar6 = _i32(_r32(mem, param_1 + 0x28))
        _w32(mem, param_1 + 0x34, _i32(iVar6 + uVar8))
        _w32(mem, param_1 + 0x2C, _i32(iVar6 + (uVar5 - iVar1)))
        if _i32(_r32(mem, param_1 + 0x3C)) != 0:
            _w32(mem, param_1 + 0x3C, _i32(iVar6 + (iVar2 - iVar1)))
        if _i32(_r32(mem, param_1 + 0x38)) != 0:
            _w32(mem, param_1 + 0x38, _i32(iVar6 + (iVar3 - iVar1)))
    if (_r32(mem, param_1 + 0x118) & 0x100) == 0x100:
        puVar9 = _r32(mem, param_1 + 0x2C)
        uVar5 = ((param_2 + local_8) & 0xFFFFFFFF) >> 2  # native SHR
        # RUNNABLE-stage guard: an astronomically large grow request can
        # only come from a lost cursor in the sparse arena model (native
        # lazy-commit would absorb it, and the spaces would never be
        # observed).  Materialising the STOSD fill would exhaust the
        # dict-backed arena, so oversized fills are skipped (UNRESOLVED
        # divergence, flagged for the model seam).
        _fill_dwords = ((param_2 + local_8) & 0xFFFFFFFF) >> 2
        if _fill_dwords > 0x40000:
            return 0
        uVar5 = _fill_dwords
        while uVar5 != 0:                     # native STOSD.REP
            _w32(mem, puVar9, 0x20202020)
            puVar9 = puVar9 + 4
            uVar5 = uVar5 - 1
        uVar5 = (param_2 + local_8) & 3
        while uVar5 != 0:                     # native STOSB.REP
            mem[puVar9] = 0x20
            puVar9 = puVar9 + 1
            uVar5 = uVar5 - 1
    return 0


# Backward-compat alias: callers import the raw name.
FUN_0045b710 = unit_buffer_grow
