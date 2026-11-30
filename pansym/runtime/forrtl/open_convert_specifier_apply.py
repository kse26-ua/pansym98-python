"""open_convert_specifier_apply (FUN_0044b660) — OPEN CONVERT= specifier
application: FORT_CONVERT environment probe + converter keyword match,
Pansym98.exe (E:\\forrtl_build\\for_open.c).

Native address range: 0x44b660 .. 0x44b8c5 (exclusive end), 613 addresses,
41 basic blocks (Ghidra 12.2).
Native signature:  int FUN_0044b660(int param_1, int param_2)   [cdecl]
Frame:             PUSH EBP; MOV EBP,ESP; SUB ESP,0x14; PUSH EBX/ESI/EDI
Globals touched:   s_E__forrtl_build_for_open_c_00483dcc (0x483dcc),
                   s_FORT_CONVERT_00483de8 (0x483de8, 12-byte value),
                   s_FORT_CONVERT_d_00483df8 (0x483df8)
Calls:             FUN_0046ec3d (0x46ec3d, crt_sprintf1);
                   FUN_00459990 (0x459990, heap_block_allocate);
                   FUN_00459a00 (0x459a00, free_notify_callback);
                   FUN_0044b8f0 (0x44b8f0, converter_keyword_apply);
                   FUN_00456760 (0x456760, error_report_basic);
                   FUN_0046e42e (0x46e42e, crt_getenv)
Callers:           0x45dc00 (unit_open_driver), 0x44b450
                   (open_specifier_validate)

Verified semantics (preserved from the literal translation):
- param_2 on entry is a record whose dword at +0x1c selects the access
  mode; switch (0x44b8c8 jump table): 1 -> cb[0x11c] |= 3; 2 -> cb[0x110]
  = 0, cb[0x11c] &= 0xfffffffc; 3 -> cb[0x110] = 2, cb[0x11c] |= 1;
  4 -> cb[0x110] = 1, |= 1; 5 -> cb[0x110] = 3, |= 3; 6 -> cb[0x110] = 4,
  |= 3; 7 -> cb[0x110] = 5, |= 1; 8 -> cb[0x110] = 6, |= 1; 9 ->
  cb[0x11c] &= 0xfffffffe; default -> error_report_basic(0xc0000008, 2,
  s_for_open_c, 0x691).
- iVar2 = heap_block_allocate(cb[0x10a] + 0xd, 0, &param_2) -- the native
  &param_2 slot is local, so the CALLER'S record variable is untouched;
  modelled with the p2out out-cell.  On status 0: zero buf[0..cb[0x10a]
  +0xc]; reverse-scan the file name (cb+0x50) building the work buffer
  backwards from offset cb[0x10a]+0xb; on the last '.', lay "FORT_CONVERT"
  (the 12-byte 0x483de8 record) at buf[iVar2-0xc], the '.' at buf[iVar2],
  and crt_getenv the string at buf[iVar2-0xc] (it reads straight through
  into '.' + extension until the zeroed tail); on a getenv miss, retry
  with '_' over the '.'; a hit goes to converter_keyword_apply(cb, hit),
  whose nonzero status frees the buffer and returns.  The '.' at
  name[len-1] is skipped like a backslash (no store).
- Tail: free the work buffer (its status becomes the return); on 0,
  crt_sprintf1(local_18, s_FORT_CONVERT_d, cb[0xb8]); crt_getenv
  (local_18); a hit goes to converter_keyword_apply and a 0 result is
  normalised to 0.

UNRESOLVED (kept as explicit markers):
- cb+0x110 has no slot in the shared _UCB model; side dict _CB_F110 keyed
  by id(cb) (or the cb address when cb is passed as a native address).
- The 12 bytes at 0x483de8 and the format string at 0x483df8 are not in
  the export: zero-filled placeholders (the native getenv of an all-zero
  name scans the environ table and misses; the sprintf format being empty
  writes a lone NUL).
- crt_getenv's returned value address lives in whatever flat memory its
  caller binds; here the work-buffer and sprintf frames are materialised
  in the module-local arena _ENV_MEM at synthetic addresses, so a harness-
  injected environ hit is readable by converter_keyword_apply via the same
  arena (pass-through, no address-identity reconciliation).

Model notes: two caller shapes are served -- (a) the _UCB/duck-typed cb
object plus a flat dword-list record (open_specifier_validate), and
(b) a native cb ADDRESS plus an open-parameter block with a `.a` dword
list plus the caller's flat memory arena `mem` (unit_open_driver).  cb
fields: +0x11c dword, +0x110 byte (side dict), +0x10a short (MOVSX),
+0x50 file-name char* (bytes/bytearray or native address into `mem`),
+0xb8 passed opaquely to crt_sprintf1.


Moved from the flat ``port_sync/FUN_0044b660.py`` to
``pansym/runtime/forrtl/open_convert_specifier_apply.py`` (deep-refactor step 11,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_0044b660.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations

from pansym.native.heap import heap_block_allocate    # native 0x459990
from pansym.runtime.forrtl.free_notify_callback import free_notify_callback   # native 0x459a00
from pansym.runtime.forrtl.converter_keyword_apply import converter_keyword_apply  # native 0x44b8f0
from pansym.native.crt_getenv import crt_getenv             # native 0x46e42e
from pansym.native.crt_sprintf1 import crt_sprintf1           # native 0x46ec3d

U32 = 0xFFFFFFFF


class _Ref:
    """Opaque native address marker (string literal in .rdata)."""
    __slots__ = ("addr", "note")

    def __init__(self, addr: int, note: str = ""):
        self.addr = addr
        self.note = note

    def __repr__(self):
        return "_Ref(0x%08x)" % self.addr


def _i8(x: int) -> int:
    """Sign-extend a byte to int32 (MOVSX)."""
    x &= 0xFF
    return x - 0x100 if x & 0x80 else x


def _i16(x: int) -> int:
    """Wrap to signed 16-bit (native MOVSX word read)."""
    x &= 0xFFFF
    return x - 0x10000 if x & 0x8000 else x


def _i32(x: int) -> int:
    """Wrap to signed 32-bit, modelling x86 32-bit register arithmetic."""
    x &= U32
    return x - 0x100000000 if x & 0x80000000 else x


def _u32(x: int) -> int:
    """Unsigned 32-bit view of a value."""
    return x & U32


def _r32(mem, addr: int) -> int:
    """Little-endian dword read from a flat byte arena."""
    return (mem[addr] | (mem[addr + 1] << 8) | (mem[addr + 2] << 16)
            | (mem[addr + 3] << 24)) & U32


def _w32(mem, addr: int, val: int) -> None:
    """Little-endian dword store into a flat byte arena."""
    val &= U32
    mem[addr] = val & 0xFF
    mem[addr + 1] = (val >> 8) & 0xFF
    mem[addr + 2] = (val >> 16) & 0xFF
    mem[addr + 3] = (val >> 24) & 0xFF


class _MemCb:
    """cb view over (base_address, flat byte arena) -- implements the
    get32/set32/get8/set8 surface used throughout the polished tree."""
    __slots__ = ("base", "mem")

    def __init__(self, base: int, mem):
        self.base = base
        self.mem = mem

    def get32(self, off: int) -> int:
        return _r32(self.mem, self.base + off)

    def set32(self, off: int, val: int) -> None:
        _w32(self.mem, self.base + off, val)

    def get8(self, off: int) -> int:
        return self.mem[self.base + off]

    def set8(self, off: int, val: int) -> None:
        self.mem[self.base + off] = val & 0xFF


class _MemBytes:
    """char* view over (base_address, flat byte arena): name[i] reads."""
    __slots__ = ("mem", "base")

    def __init__(self, mem, base: int):
        self.mem = mem
        self.base = base

    def __getitem__(self, i: int) -> int:
        return self.mem[self.base + i]


def _g32(cb, off: int) -> int:
    """Dword at cb+off (_UCB get32 API, raw dword list, or f<hex> attr)."""
    if hasattr(cb, "get32"):
        return cb.get32(off) & U32
    if isinstance(cb, list):
        return cb[off >> 2] & U32
    return getattr(cb, "f%03x" % off, 0) & U32


def _s32(cb, off: int, val: int) -> None:
    """Store dword at cb+off."""
    if hasattr(cb, "set32"):
        cb.set32(off, val)
    elif isinstance(cb, list):
        cb[off >> 2] = val & U32
    else:
        setattr(cb, "f%03x" % off, val & U32)


def _cb_f10a(cb) -> int:
    """Native short at cb+0x10a (MOVSX read)."""
    if hasattr(cb, "get8"):
        return _i16(cb.get8(0x10A) | (cb.get8(0x10B) << 8))
    if isinstance(cb, list):
        cell = cb[0x10A >> 2]
        return _i16((cell >> ((0x10A & 3) * 8)) & 0xFFFF)
    return _i16(getattr(cb, "f10a", 0))


def _cb_name(cb):
    """File-name char* at cb+0x50 (buffer object or _MemBytes view)."""
    if hasattr(cb, "get_ptr"):
        p = cb.get_ptr(0x50)
        if p is not None:
            return p
    if isinstance(cb, _MemCb):
        return _MemBytes(cb.mem, _r32(cb.mem, cb.base + 0x50))
    return getattr(cb, "f50", None)


def _cb_fb8(cb) -> int:
    """Opaque dword at cb+0xb8 (crt_sprintf1 format argument)."""
    if hasattr(cb, "get32"):
        return cb.get32(0xB8) & U32
    if isinstance(cb, _MemCb):
        return _r32(cb.mem, cb.base + 0xB8)
    return getattr(cb, "fb8", 0) & U32


# String / data literals at their native addresses.
S_E_FORRTL_OPEN_00483DCC = _Ref(0x483DCC, "E:\\forrtl_build\\for_open.c")
# UNRESOLVED: 12-byte value at 0x483de8 ("FORT_CONVERT" record); contents
# not present in the export -- zero-filled placeholder.
S_FORT_CONVERT_00483DE8 = bytearray(12)
S_FORT_CONVERT_D_00483DF8 = _Ref(0x483DF8, "FORT_CONVERT=... format string")

# UNRESOLVED: side storage for cb byte field +0x110 (no _UCB slot).
_CB_F110: dict = {}


def _set_cb_f110(cb, val: int) -> None:
    if hasattr(cb, "f110"):
        cb.f110 = val
    elif isinstance(cb, (int, _MemCb)):
        # address-keyed when the cb arrived as a native address (stable key)
        _CB_F110[cb if isinstance(cb, int) else cb.base] = val & 0xFF
    else:
        _CB_F110[id(cb)] = val & 0xFF


class _SparseMem:
    """Sparse flat byte arena (addr -> byte, default 0): supports the
    integer indexing AND the slicing the CRT callees use, without backing
    the synthetic native addresses (e.g. the printf engine's count cell
    at 0x1F0010D0) with a giant bytearray."""
    __slots__ = ("d",)

    def __init__(self):
        self.d: dict = {}

    def __getitem__(self, i):
        if isinstance(i, slice):
            return bytes(self.d.get(k, 0) for k in range(i.start, i.stop))
        return self.d.get(i, 0)

    def __setitem__(self, i, v):
        if isinstance(i, slice):
            for k, b in enumerate(v):
                self.d[i.start + k] = b & 0xFF
        else:
            self.d[i] = v & 0xFF


# Module-local flat arena binding the native pointers of this function's
# stack/heap frames for the CRT callees (see header UNRESOLVED notes).
_ENV_MEM = _SparseMem()
_NAME_BASE = 0x40        # FORT_CONVERT work-buffer image (getenv name)
_L18_BASE = 0x1000       # 20-byte crt_sprintf1 output frame (EBP-0x14)
_FMT_BASE = 0x1100       # 0x483df8 format-string placeholder


def _env_getenv(buf: bytearray, off: int) -> int:
    """crt_getenv on the FORT_CONVERT name at buf[off:].

    Binds the native char* into this module's arena: the whole work
    buffer is copied to _NAME_BASE so the getenv scan reads the 12-byte
    record straight through '.' + extension into the zeroed tail, exactly
    like the native contiguous buffer."""
    _ENV_MEM[_NAME_BASE:_NAME_BASE + len(buf)] = bytes(buf)
    return crt_getenv(_NAME_BASE + off, _ENV_MEM)


def open_convert_specifier_apply(param_1, param_2, mem=None) -> int:
    """Mirror of 0x44b660..0x44b8c4.

    param_1: unit control block (_UCB-like object, duck-typed cb, or a
             native cb address with `mem`).  MAY BE REPLACED by
             unit_control_block_acquire-style out-cells upstream, but this
             function itself takes it by value.
    param_2: record whose dword at +0x1c selects the access mode (flat
             dword list, `.a`-carrying open-parameter block, or a native
             record address with `mem`); the local binding is replaced by
             the heap_block_allocate out-cell (caller's variable
             untouched, per the native &param_2 argument slot).
    mem: caller's flat memory arena (required when native addresses are
         passed).  Returns: int status (EAX).
    """
    if isinstance(param_1, int):
        param_1 = _MemCb(param_1, mem)
    # 0x44b668-0x44b6b3: switch (*(param_2 + 0x1c)) -- jump table 0x44b8c8
    if hasattr(param_2, "a"):
        sel = _u32(param_2.a[7])
    elif isinstance(param_2, int):
        sel = _r32(mem, param_2 + 0x1C)
    else:
        sel = _u32(param_2[7])
    if sel == 1:
        # 0x44b678: cb[0x11c] |= 3
        _s32(param_1, 0x11C, _g32(param_1, 0x11C) | 3)
    elif sel == 2:
        # 0x44b686: cb[0x110] = 0; cb[0x11c] &= 0xfffffffc
        _set_cb_f110(param_1, 0)
        _s32(param_1, 0x11C, _g32(param_1, 0x11C) & 0xFFFFFFFC)
    elif sel == 3:
        _set_cb_f110(param_1, 2)
        _s32(param_1, 0x11C, _g32(param_1, 0x11C) | 1)
    elif sel == 4:
        _set_cb_f110(param_1, 1)
        _s32(param_1, 0x11C, _g32(param_1, 0x11C) | 1)
    elif sel == 5:
        _set_cb_f110(param_1, 3)
        _s32(param_1, 0x11C, _g32(param_1, 0x11C) | 3)
    elif sel == 6:
        _set_cb_f110(param_1, 4)
        _s32(param_1, 0x11C, _g32(param_1, 0x11C) | 3)
    elif sel == 7:
        _set_cb_f110(param_1, 5)
        _s32(param_1, 0x11C, _g32(param_1, 0x11C) | 1)
    elif sel == 8:
        _set_cb_f110(param_1, 6)
        _s32(param_1, 0x11C, _g32(param_1, 0x11C) | 1)
    elif sel == 9:
        # 0x44b66f: cb[0x11c] &= 0xfffffffe
        _s32(param_1, 0x11C, _g32(param_1, 0x11C) & 0xFFFFFFFE)
    elif sel != 0:
        # default: error_report_basic(0xc0000008, 2, s, 0x691)
        from pansym.runtime.forrtl.error_report_basic import error_report_basic  # native 0x456760
        error_report_basic(0xC0000008, 2, S_E_FORRTL_OPEN_00483DCC, 0x691)
    # 0x44b770-0x44b787: iVar2 = heap_block_allocate(cb[0x10a] + 0xd, 0,
    #                    &param_2)  (native &param_2 = local slot)
    p2out = [param_2]
    iVar2 = heap_block_allocate(_cb_f10a(param_1) + 0xD, 0, p2out)
    param_2 = p2out[0]
    if iVar2 == 0:
        buf = param_2[1] if isinstance(param_2, tuple) else param_2
        # 0x44b792-0x44b7b4: zero buf[0..cb[0x10a]+0xc]
        iVar2 = 0
        if -1 < _cb_f10a(param_1) + 0xC:
            while True:
                iVar3 = iVar2 + 1
                buf[iVar2] = 0
                iVar2 = iVar3
                if not (iVar3 <= _cb_f10a(param_1) + 0xC):
                    break
        # 0x44b7b4-0x44b7df: reverse-scan the file name, building the work
        #                   buffer backwards from offset cb[0x10a]+0xb
        iVar3 = _cb_f10a(param_1)
        iVar2 = iVar3 + 0xB
        name = _cb_name(param_1)          # native char* at cb+0x50
        while True:
            iVar3 = iVar3 - 1
            if not (-1 < iVar3):
                break
            cVar1 = _i8(name[iVar3])
            if cVar1 == 0x2E:             # '.'
                if iVar3 != _cb_f10a(param_1) - 1:
                    # 0x44b7f5-0x44b854: extension handling
                    iVar4 = iVar2 - 0xC
                    buf[iVar2] = name[iVar3] & 0xFF
                    buf[iVar4:iVar4 + 12] = S_FORT_CONVERT_00483DE8
                    iVar3 = _env_getenv(buf, iVar4)
                    if iVar3 == 0:
                        buf[iVar2] = 0x5F      # '_'
                        iVar3 = _env_getenv(buf, iVar4)
                        if iVar3 == 0:
                            break
                    iVar2 = converter_keyword_apply(param_1, iVar3,
                                                    mem=_ENV_MEM)
                    if iVar2 != 0:
                        free_notify_callback(param_2)
                        return iVar2
                    break
                # '.' at name[len-1]: skipped like a backslash (no store)
            elif cVar1 != 0x5C:           # '\\'
                buf[iVar2] = cVar1 & 0xFF
            iVar2 = iVar2 - 1
        # 0x44b879-0x44b8bc: free the work buffer; final FORT_CONVERT check
        iVar2 = free_notify_callback(param_2)
        if iVar2 == 0:
            # local_18 @ EBP-0x14: 20-byte frame, bound into _ENV_MEM
            _ENV_MEM[_L18_BASE:_L18_BASE + 20] = bytes(20)
            # UNRESOLVED: format string bytes at 0x483df8 not in the export
            # -- zero-filled placeholder at _FMT_BASE in _ENV_MEM.
            iVar2 = crt_sprintf1(_L18_BASE, _FMT_BASE,
                                 _cb_fb8(param_1), _ENV_MEM)
            iVar2 = crt_getenv(_L18_BASE, _ENV_MEM)
            if iVar2 == 0:
                iVar2 = 0
            else:
                iVar2 = converter_keyword_apply(param_1, iVar2,
                                                mem=_ENV_MEM)
                if iVar2 == 0:
                    iVar2 = 0
    # 0x44b8be: return iVar2
    return iVar2


# Backward-compatible native alias.
FUN_0044b660 = open_convert_specifier_apply
