"""for_stop_message_builder (FUN_0044ee30) — FORRTL STOP/exit message
builder (for_stop.c family).

Native address range: 0x44ee30 .. 0x44f48a (exclusive end), 1626 addresses,
112 basic blocks (Ghidra 12.2).
Native signature:  uint FUN_0044ee30(char *param_1, int param_2, uint param_3,
                   uint param_4, int param_5, uint param_6)   [cdecl]
Globals touched:   g_for_stop_active (0x604018 int flag),
                   g_for_stop_reentered (0x60401c int flag),
                   g_user_exit_hook_present (0x60795c int mode flag);
                   strings at 0x483fec / 0x484008 / 0x484018 / 0x484020 /
                   0x48403c (.rdata).
Calls:             FUN_00456760, FUN_00456790, FUN_00455430, FUN_00478970,
                   FUN_0045c250, FUN_0046e254, FUN_00458cb0, FUN_0044adf0,
                   FUN_004541a0, FUN_00459210, FUN_004544c0.
Callers:           0x44191b, 0x4018c8, 0x441cfc.

Translation notes:
- STOP/exit-message builder ("for_stop.c" family): acquires the unit cb via
  FUN_00458cb0(local_8, &param_2, local_30, 0x22) (param_2 REPLACED through
  the out-pointer with a _UCB); on status with param_3 bit0 the low word is
  returned, else FUN_00456760 reports it.  cb[0x118] bit0 set skips the
  flag-decode block that otherwise distributes param_3 bits across cb
  +0x11c/+0x120 and runs FUN_0044adf0(param_2, 1, 4, 1) (whose failure is
  returned through FUN_00456790(2, iVar5, iVar5, cb)).
- The two layout switches are native jump tables (0x44f480, 0x44f49c), both
  preceded by FUN_00455430(param_2, 0) (any nonzero -> FUN_00456790(1,
  0xc0000026, 0xc0000026, cb)).  cb[0x118] bit0x100 CLEAR -> the table with
  case 3 byte-writes (cb[0x28]/cb[0x30] target bytes +2=1, +3=0) and
  default (0xc0000008, 2, "E:\\forrtl_build\\for_stop.c", 0x250); SET ->
  the table with case 3 returning 0xc000002c and default (... 0x24a),
  followed by the 0x44f22b -1/+5 adjustment tail, [0x3c]=0 / [0x38]=cb[0x2c],
  and the [0x10e]==1 space-prefix store.  Both fall into LAB_0044f39a.
- Message copy loops: param_3 bytes from local_c then param_1 bytes from
  local_10 are written at cb[0x2c] (+param_3 offset for the second loop);
  cb[0x2c] advances by param_1 + param_3.  The CONCAT31/cVar9 juggling is
  the native BL/BH byte-pair tracking (last byte in BL, predecessor in BH),
  modelled with _concat31/_c8 helpers, literal per pseudo.
- Epilogue: FUN_00459210(cb[0xb8]), FUN_0045c250(), flags cleared, and when
  g_user_exit_hook_present != 0 FUN_00478970(~-(param_5 != 1) & param_4);
  then FUN_0046e254(~-(param_5 != 1) & param_4).  The bytes after that call
  are unstructured garbage (MOV EDI,EDI / XCHG / INT1 per asm 0x44f47b..);
  the pseudo models them as swi(1) -> UNRESOLVED NotImplementedError tail
  (FUN_0046e254 presumably does not return).
- cb access uses the _UCB model of FUN_00458cb0 (get32/set32/get8/set8
  plus get_ptr/set_ptr for the pointer-valued +0x28/+0x30/+0x2c/+0x38
  slots).  Globals are per-module 1-element cells (native initial values
  not in the export artifacts -> zero placeholders, UNRESOLVED per-module
  convention, see FUN_0045c1f0).


Moved from the flat ``port_sync/FUN_0044ee30.py`` to
``pansym/runtime/forrtl/for_stop_message_builder.py`` (deep-refactor step 29e,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_0044ee30.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations

from pansym.runtime.forrtl.unit_control_block_acquire import _UCB  # native 0x458cb0 cb model
from pansym.runtime.forrtl.unit_control_block_acquire import FUN_00458cb0  # native 0x458cb0 (polished separately)
from pansym.runtime.forrtl.open_parameter_record_dispatch import FUN_0044adf0  # native 0x44adf0 (polished separately)
from pansym.runtime.forrtl.record_backspace_reposition import FUN_00455430  # native 0x455430 (polished separately)
from pansym.runtime.forrtl.error_report_basic import FUN_00456760  # native 0x456760 (polished separately)
from pansym.runtime.forrtl.error_semantics_dispatch import FUN_00456790  # native 0x456790 (polished separately)
from pansym.runtime.forrtl.record_grow_flush_write import FUN_004541a0  # native 0x4541a0 (polished separately)
from pansym.runtime.forrtl.record_carriage_control_flush import FUN_004544c0  # native 0x4544c0 (polished separately)
from pansym.runtime.forrtl.unit_detach_forwarder import FUN_00459210  # native 0x459210 (polished separately)
from pansym.runtime.forrtl.init import FUN_0045c250  # native 0x45c250 (polished separately)
from pansym.native.report_error_ret0 import FUN_00478970  # native 0x478970 (polished separately)
from pansym.native.crt import FUN_0046e254  # native 0x46e254 (polished separately)


class _Ref:
    """Opaque native address marker (string literal in .rdata)."""

    __slots__ = ("addr", "note")

    def __init__(self, addr: int, note: str = ""):
        self.addr = addr
        self.note = note

    def __repr__(self):
        return f"_Ref(0x{self.addr:08x})"


def _u32(x: int) -> int:
    """Unsigned 32-bit view of a value."""
    return x & 0xFFFFFFFF


def _i32(x: int) -> int:
    """Wrap to signed 32-bit, modelling x86 32-bit register arithmetic."""
    x &= 0xFFFFFFFF
    return x - 0x100000000 if x & 0x80000000 else x


def _c8(x: int) -> int:
    """Native (char) truncation: low 8 bits as a signed char."""
    x &= 0xFF
    return x - 0x100 if x & 0x80 else x


def _concat31(hi24: int, lo8: int) -> int:
    """Native CONCAT31((int3)(x >> 8), b): low byte replaced, top 24 kept."""
    return (_u32(hi24) & 0xFFFFFF00) | (lo8 & 0xFF)


def _g32(cb, off: int) -> int:
    return cb.get32(off)


def _s32(cb, off: int, val: int) -> None:
    cb.set32(off, val)


def _g8(cb, off: int) -> int:
    return cb.get8(off)


def _s8(cb, off: int, val: int) -> None:
    cb.set8(off, val)


def _gptr(cb, off: int):
    """Pointer slot: ("PTR", bytearray, offset) tuple or object ref."""
    return cb.get_ptr(off)


def _sptr(cb, off: int, obj) -> None:
    cb.set_ptr(off, obj)


def _buf_off(p):
    """Normalize a ("PTR", buf, off) tuple / raw bytearray to (buf, off)."""
    if isinstance(p, tuple) and len(p) == 3 and p[0] == "PTR":
        return p[1], p[2]
    if isinstance(p, (bytearray, bytes)):
        return p, 0
    raise TypeError(f"UNRESOLVED pointer model: {p!r}")


def _ptr_add(p, n: int):
    """Native pointer + integer offset (keeps ("PTR", buf, off) shape)."""
    if isinstance(p, tuple) and len(p) == 3 and p[0] == "PTR":
        return ("PTR", p[1], p[2] + n)
    if isinstance(p, int):
        return _i32(p + n)
    _a = getattr(p, "addr", None)
    if isinstance(_a, int):
        # _Ref into the PE image: model as an arena-backed cursor so
        # _rd8p/_s8p can walk it (native char* arithmetic on .rdata).
        from pansym.native.arena import image_arena
        from pansym.runtime.forrtl.open_parameter_record_dispatch import _ArenaView
        return ("PTR", _ArenaView(image_arena(), (_a + n) & 0xFFFFFFFF), 0)
    raise TypeError(f"UNRESOLVED pointer arithmetic on: {p!r}")


def _rd8p(p) -> int:
    """Native *p byte read for a char* cursor (PTR tuple / bytearray)."""
    buf, off = _buf_off(p)
    return buf[off]


def _s8p(p, v: int) -> None:
    """Native *p byte store for a char* cursor (PTR tuple / bytearray)."""
    buf, off = _buf_off(p)
    buf[off] = v & 0xFF


def _index(p, n: int):
    """Native p + n for char* walking (int stays int, PTR tuple offsets)."""
    if isinstance(p, int):
        return _i32(p + n)
    return _ptr_add(p, n)


# .rdata string literals (decoded from the Ghidra labels).
S_STOP_PROGRAM_TERMINATED_00483FEC = _Ref(0x483FEC, "Stop - Program terminated")
S_RETURN_CODE_00484008 = _Ref(0x484008, "Return code")
S_UNKNOWN_00484018 = _Ref(0x484018, "unknown")
S_FORRTL_STOP_00484020 = _Ref(0x484020, "E:\\forrtl_build\\for_stop.c")
S_FORRTL_STOP_0048403C = _Ref(0x48403C, "E:\\forrtl_build\\for_stop.c")

# Per-module global cells (native initial values not present in the export
# artifacts -> zero placeholders; UNRESOLVED per-module convention).
g_for_stop_active = [0]          # native DAT_00604018
g_for_stop_reentered = [0]       # native DAT_0060401c
g_user_exit_hook_present = [0]   # native DAT_0060795c


def for_stop_message_builder(param_1, param_2, param_3: int, param_4: int,
                             param_5: int, param_6: int = 0) -> int:
    """Mirror of 0x44ee30..0x44f489.

    param_1: message char * (also the original unit number at entry).
    param_2: unit number / cb out-pointer (REPLACED by FUN_00458cb0, _UCB).
    param_3: flag dword decoded into cb +0x11c/+0x120 fields.
    param_4, param_5: exit-code pair passed to FUN_00478970/FUN_0046e254
             (~-(param_5 != 1) & param_4).
    param_6: extra flag bits (param_3 bit31 gates & param_6 into +0x120).
    Returns: uint status (EAX).
    """
    pcVar1 = param_1                      # native save of incoming param_1
    local_8 = 0
    local_30 = bytearray(32)              # native local_30 [32]
    uVar4 = 1
    # 0x44ee3b-0x44ee43: if (g_for_stop_active == 0) g_for_stop_active = 1
    if g_for_stop_active[0] == 0:
        g_for_stop_active[0] = 1
    # 0x44ee45-0x44ee52: if (g_for_stop_reentered != 0) {
    #                    g_for_stop_active = 0; uVar4 = FUN_0046e254(0) }
    if g_for_stop_reentered[0] != 0:
        g_for_stop_active[0] = 0
        uVar4 = FUN_0046e254(0)
    uVar8 = _u32(param_3)
    iVar5 = param_2
    g_for_stop_reentered[0] = uVar4
    # 0x44ee66-0x44eea9: (param_2 == 0 && !(param_3 & 0x8000000)) ->
    #                    terminate-with-code preamble
    if (param_2 == 0) and ((param_3 & 0x8000000) == 0):
        FUN_0045c250()
        g_for_stop_active[0] = 0
        if g_user_exit_hook_present[0] != 0:
            # 0x44ee87-0x44ee93: ~-(uint)(param_5 != 1) & param_4
            FUN_00478970(_u32(~(-1 if param_5 != 1 else 0)) & param_4)
        iVar5 = FUN_0046e254(0)
    uVar10 = uVar8 & 0x8000000
    local_c = param_1
    local_10 = 0
    param_1 = 0
    param_3 = iVar5
    # 0x44eeaf-0x44eeda: stop/return-code message selection
    if uVar10 != 0:
        if iVar5 == 0:
            local_c = S_STOP_PROGRAM_TERMINATED_00483FEC
            param_3 = 0x1A
        if param_5 != 0:
            local_c = S_RETURN_CODE_00484008
            param_3 = 0xC
            local_10 = pcVar1
            param_1 = iVar5
    if uVar10 != 0:
        local_8 = 6
    # 0x44eefe-0x44ef1b: uVar6 = FUN_00458cb0(local_8, &param_2,
    #                    local_30, 0x22)
    p2 = [param_2]
    uVar6 = FUN_00458cb0(local_8, p2, local_30, 0x22)
    param_2 = p2[0]
    if uVar6 != 0:
        # 0x44ef24-0x44ef37: param_3 bit0 -> low word; else report
        if (uVar8 & 1) != 0:
            return uVar6 & 0xFFFF
        FUN_00456760(uVar6, 2, local_8, S_UNKNOWN_00484018)
    # 0x44ef3d-0x44f0f8: cb[0x118] bit0 clear -> distribute uVar8 into
    #                    cb +0x11c/+0x120 and run FUN_0044adf0
    if (_g8(param_2, 0x118) & 1) == 0:
        _s32(param_2, 0x11C, (_g32(param_2, 0x11C) & 0xFFFFFEFF) | ((uVar8 >> 10) & 0x100))
        _s32(param_2, 0x118, (_g32(param_2, 0x118) & 0xFFBFFFFF) | ((uVar8 & 0x80) << 0xF))
        _s32(param_2, 0x11C,
             ((_g32(param_2, 0x11C) ^ uVar8) & 0x8000000) ^ _g32(param_2, 0x11C))
        uVar6 = _u32(-1 if (uVar8 & 0x80000000) != 0 else 0) & param_6
        _s32(param_2, 0x11C, (_g32(param_2, 0x11C) & 0xFFDFFFFF) | ((uVar8 >> 5) & 0x200000))
        _s32(param_2, 0x11C, (_g32(param_2, 0x11C) & 0xEFFFFFFF) | (uVar10 * 2))
        _s32(param_2, 0x120, (_g32(param_2, 0x120) & 0xFFFFFDFF) | ((uVar8 >> 0x13) & 0x200))
        _s32(param_2, 0x120, (_g32(param_2, 0x120) & 0xFFFFFBFF) | ((uVar8 >> 0x11) & 0x400))
        _s32(param_2, 0x120, (_g32(param_2, 0x120) & 0xFFFFF7FF) | ((uVar8 >> 0x12) & 0x800))
        uVar8 = (_g32(param_2, 0x120) & 0xFFFFDFFF) | ((uVar8 >> 0x10) & 0x2000)
        _s32(param_2, 0x120, uVar8)
        _s32(param_2, 0x120, (_g32(param_2, 0x120) & 0xFFFBFFFF) | ((uVar6 & 1) << 0x12))
        _s32(param_2, 0x120, (_g32(param_2, 0x120) & 0xFFFF7FFF) | ((uVar6 & 2) << 0xE))
        _s32(param_2, 0x120, (_g32(param_2, 0x120) & 0xFF9FFFFF) | ((uVar6 & 0xC) << 0x13))
        iVar5 = FUN_0044adf0(param_2, 1, 4, 1)
        if iVar5 != 0:
            uVar8 = FUN_00456790(2, iVar5, iVar5, param_2)
            return uVar8
    iVar5 = param_2
    # cb +0x28/+0x30/+0x2c/+0x34/+0x38 are native pointer slots (gptr/sptr);
    # +0xb0 is a dword added to them (native LEA [EAX + ECX*0x1]).
    # 0x44f100-0x44f1eb: cb[0x118] bit0x100 CLEAR -> jump-table 0x44f49c
    #                    (case 3 byte-writes; default 0x250)
    if (_g32(param_2, 0x118) & 0x100) == 0:
        iVar7 = FUN_00455430(param_2, 0)
        if iVar7 != 0:
            # LAB_0044f29b
            uVar8 = FUN_00456790(1, 0xC0000026, 0xC0000026, iVar5)
            return uVar8
        kind = _g8(param_2, 0x10C)
        if kind in (1, 5):
            p30 = _gptr(param_2, 0x30)
            if not p30:   # native CMP EAX,0 (null _gptr -> None)
                p28 = _gptr(param_2, 0x28)
                _sptr(param_2, 0x2C, p28)
                _sptr(param_2, 0x34, _ptr_add(p28, _g32(param_2, 0xB0)))
            else:
                _sptr(param_2, 0x2C, p30)
                _sptr(param_2, 0x34, _ptr_add(p30, _g32(param_2, 0xB0)))
        elif kind in (2, 4):
            if not _gptr(param_2, 0x30):
                _sptr(param_2, 0x2C, _ptr_add(_gptr(param_2, 0x28), 4))
            else:
                _sptr(param_2, 0x2C, _ptr_add(_gptr(param_2, 0x30), 4))
            _sptr(param_2, 0x34,
                  _ptr_add(_gptr(param_2, 0x2C), _i32(_g32(param_2, 0xB0)) + -8))
        elif kind == 3:
            if not _gptr(param_2, 0x30):
                _s8p(_ptr_add(_gptr(param_2, 0x28), 2), 1)
                _s8p(_ptr_add(_gptr(param_2, 0x28), 3), 0)
                iVar7 = _gptr(param_2, 0x28)
            else:
                _s8p(_ptr_add(_gptr(param_2, 0x30), 2), 1)
                _s8p(_ptr_add(_gptr(param_2, 0x30), 3), 0)
                iVar7 = _gptr(param_2, 0x30)
            _sptr(param_2, 0x2C, _ptr_add(iVar7, 4))
            _sptr(param_2, 0x34, _ptr_add(_gptr(param_2, 0x2C),
                                          _i32(_g32(param_2, 0xB0)) + 4))
        elif kind in (6, 7):
            iVar7 = _gptr(param_2, 0x30)
            if not iVar7:
                iVar7 = _gptr(param_2, 0x28)
            _sptr(param_2, 0x2C, iVar7)
            _sptr(param_2, 0x34, _ptr_add(iVar7, _i32(_g32(param_2, 0xB0)) + -1))
        else:
            FUN_00456760(0xC0000008, 2, S_FORRTL_STOP_0048403C, 0x250)
        # LAB_0044f39a
    else:
        iVar7 = FUN_00455430(param_2, 0)
        if iVar7 != 0:
            # LAB_0044f29b
            uVar8 = FUN_00456790(1, 0xC0000026, 0xC0000026, iVar5)
            return uVar8
        # 0x44f11c-0x44f27f: jump-table 0x44f480 (case 3 -> 0xc000002c;
        #                    default 0x24a) + 0x44f22b adjustment tail
        kind = _c8(_g8(param_2, 0x10C))
        goto_22b = False
        if kind in (1, 5):
            if not _gptr(param_2, 0x30):
                _sptr(param_2, 0x2C, _gptr(param_2, 0x28))
            else:
                _sptr(param_2, 0x2C, _gptr(param_2, 0x30))
            iVar7 = _gptr(param_2, 0x2C)
            _sptr(param_2, 0x34, _ptr_add(iVar7, _g32(param_2, 0xB0)))
            if (_g32(param_2, 0x11C) & 0x8000000) != 0:
                if (((_g32(param_2, 0x118) & 0x100) != 0)
                        and ((_g32(param_2, 0x118) & 0x1000) != 0)
                        and (kind == 1)):
                    _sptr(param_2, 0x34, _ptr_add(_gptr(param_2, 0x34), -2))
            else:
                goto_22b = True
        elif kind in (2, 4):
            if not _gptr(param_2, 0x30):
                _sptr(param_2, 0x2C, _ptr_add(_gptr(param_2, 0x28), 4))
            else:
                _sptr(param_2, 0x2C, _ptr_add(_gptr(param_2, 0x30), 4))
            _sptr(param_2, 0x34,
                  _ptr_add(_gptr(param_2, 0x2C), _i32(_g32(param_2, 0xB0)) + -8))
        elif kind == 3:
            uVar8 = FUN_00456790(1, 0xC000002C, 0xC000002C, iVar5)
            return uVar8
        elif kind in (6, 7):
            iVar7 = _gptr(param_2, 0x30)
            if not iVar7:
                iVar7 = _gptr(param_2, 0x28)
            _sptr(param_2, 0x2C, iVar7)
            _sptr(param_2, 0x34, _ptr_add(iVar7, _i32(_g32(param_2, 0xB0)) + -1))
        else:
            FUN_00456760(0xC0000008, 2, S_FORRTL_STOP_00484020, 0x24A)
        # 0x44f281-0x44f22b guard around the adjustment tail
        if (not goto_22b
                and (((_g32(param_2, 0x11C) & 0x8000000) == 0)
                     or ((_g32(param_2, 0x118) & 0x100) == 0)
                     or ((_g32(param_2, 0x118) & 0x1000) == 0)
                     or (_c8(_g8(param_2, 0x10C)) != 1))):
            goto_22b = True
        if goto_22b:
            # LAB_0044f22b
            if _c8(_g8(param_2, 0x10E)) == 2:
                if (_c8(_g8(param_2, 0x10C)) != 7) and (_c8(_g8(param_2, 0x10C)) != 6):
                    _sptr(param_2, 0x34, _ptr_add(_gptr(param_2, 0x34), -1))
            elif _c8(_g8(param_2, 0x10E)) == 1:
                if (_c8(_g8(param_2, 0x10C)) != 7) and (_c8(_g8(param_2, 0x10C)) != 6):
                    _sptr(param_2, 0x34, _ptr_add(_gptr(param_2, 0x34), -1))
                _sptr(param_2, 0x2C, _ptr_add(_gptr(param_2, 0x2C), 5))
        # 0x44f25d-0x44f27f
        _s32(param_2, 0x3C, 0)
        _sptr(param_2, 0x38, _gptr(param_2, 0x2C))
        if _c8(_g8(param_2, 0x10E)) == 1:
            _s8p(_gptr(param_2, 0x2C), 0x20)
            _sptr(param_2, 0x2C, _ptr_add(_gptr(param_2, 0x2C), 1))
        # fall into LAB_0044f39a
    # LAB_0044f39a — message copy loops
    iVar5 = 0
    uVar8 = 0  # native EBX byte-pair accumulator (CONCAT31 juggling)
    if 0 < _i32(param_3):
        while True:
            pcVar1 = _index(local_c, iVar5)
            uVar8 = _concat31(uVar8 >> 8, _rd8p(pcVar1))
            iVar5 = iVar5 + 1
            _s8p(_ptr_add(_gptr(param_2, 0x2C), -1 + iVar5), uVar8 & 0xFF)
            if not (iVar5 < _i32(param_3)):
                break
    cVar9 = _c8(uVar8 >> 8)
    iVar5 = 0
    if 0 < _i32(param_1):
        while True:
            cVar2 = _rd8p(_index(local_10, iVar5))
            cVar9 = _c8(uVar8 >> 8)
            iVar7 = _index(_gptr(param_2, 0x2C), iVar5)
            iVar5 = iVar5 + 1
            _s8p(_index(iVar7, param_3), cVar2)
            uVar8 = _concat31(uVar8 >> 8, cVar2)
            if not (iVar5 < _i32(param_1)):
                break
    _sptr(param_2, 0x2C, _ptr_add(_gptr(param_2, 0x2C), _i32(param_1) + param_3))
    # 0x44f3f1-0x44f42b: emit via FUN_004541a0 (bit0x100 clear) or
    #                    FUN_004544c0 (set)
    if (_g32(param_2, 0x118) & 0x100) == 0:
        iVar5 = FUN_004541a0(param_2)
    else:
        # native 0x44f3f2-0x44f406: PUSH param_2 happens before the
        # branch, so both flush entries receive the cb (Ghidra's
        # decompiler renders the second call as FUN_004544c0()).
        iVar5 = FUN_004544c0(param_2)
    if iVar5 != 0:
        uVar8 = FUN_00456790(1, iVar5, iVar5, param_2)
        return uVar8
    # 0x44f42b-0x44f479: teardown
    FUN_00459210(_g32(param_2, 0xB8))
    FUN_0045c250()
    iVar5 = param_5
    uVar8 = param_4
    g_for_stop_active[0] = 0
    if g_user_exit_hook_present[0] != 0:
        FUN_00478970(_u32(~(-1 if param_5 != 1 else 0)) & param_4)
    uVar8 = _u32(~(-1 if iVar5 != 1 else 0)) & uVar8
    FUN_0046e254(uVar8)
    # 0x44f47b.. (asm): unstructured tail bytes (MOV EDI,EDI / XCHG /
    # INC ESP / ADD [ECX+ESI*8],BH / INT1); pseudo models swi(1):
    raise NotImplementedError(
        "UNRESOLVED: swi(1)/INT1 epilogue after FUN_0046e254 "
        "(native tail at 0x44f47b is dead code)")


# Legacy aliases added by the RUNNABLE stage (raw-name importers).
FUN_0044ee30 = for_stop_message_builder  # legacy alias for raw importers
