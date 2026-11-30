"""gunpack_config_init (FUN_0041219b) — readable translation of Pansym98.exe code at 0x41219b.

Native address range: 0x41219b .. 0x4122f1 (exclusive end), 342 addresses,
1 basic block (Ghidra 12.2, body range 0x41219b-0x4122f1).
Native signature:  void FUN_0041219b(void)   [no arguments, no frame]
Frame:             none (leaf; operates on globals only). RET (no stack args).
Globals touched:   mirror_sign_pattern[0..17] @ 0xd7f560 .. 0xd7f5f8 (init
                   block, stride 8, 18 doubles initialised),
                   line_segment_flags @ 0xd7f540 (int32 set to 1),
                   mirror_enable_a @ 0xd7f544 / mirror_enable_b @ 0xd7f548 /
                   mirror_enable_ab @ 0xd7f54c (uint32 flags),
                   mirror_plane_offset (double @ 0x2673538, read),
                   mirror_pass_selector_a / mirror_pass_selector_b
                   (int32 flags @ 0x26c5dc0 / 0x26c5dc4, read);
                   constants _DAT_0047a6a8 (double 1.0 @ 0x47a6a8,
                   verified), _DAT_0047a7e0 (double -1.0 @ 0x47a7e0,
                   verified), _DAT_0047a6b0 (double 2.0 @ 0x47a6b0,
                   verified), _DAT_0047a730 (double 0.0 @ 0x47a730,
                   verified).
Calls:             none.
Caller:            0x406af4 (apply_gunpack_transform, from index.json).

Translation notes:
- The flag words are written via SETG after CMP dword,0: value = 1 iff the
  signed int32 global is > 0 (pseudo's "(uint)(0 < X)" — verified against
  FUN_0041219b.asm.txt lines 15-17, 19, 56-70, including the AND of the two
  flags for mirror_enable_ab).
- fVar1 = |mirror_plane_offset| * 2.0 is stored twice (FST to both slots,
  asm lines 59-61).


Moved from the flat ``port_sync/FUN_0041219b.py`` to
``pansym/influence/gunpack_config_init.py`` (deep-refactor step 24,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_0041219b.py``
is now a module-alias transition shim resolving to this
module object."""
from pansym.native.cells import SharedI32 as _SI32, SharedF64 as _SF64, SharedI32Arr as _SI32Arr, SharedF64Arr as _SF64Arr, SharedF32Arr as _SF32Arr  # VERIFY-stage shared native-cell store

def _i32(x):
    """Wrap to signed 32-bit, modelling x86 32-bit register arithmetic."""
    x &= 0xFFFFFFFF
    return x - 0x100000000 if x & 0x80000000 else x


class _I32:
    """One signed 32-bit slot; models a dword global.

    When `addr` (a native address) is given the slot is arena-backed:
    the dword lives at `addr` in the image arena, so all modules holding
    this native cell observe the same value (same pattern as
    FUN_004018c8._I32 / FUN_00427070._I32)."""
    __slots__ = ("_value", "_addr")

    def __init__(self, value=0, addr=None):
        self._value = _i32(value)
        self._addr = addr

    @staticmethod
    def _arena():
        from pansym.native.arena import image_arena
        return image_arena()

    @property
    def value(self):
        if self._addr is not None:
            a = self._arena()
            off = self._addr & 0xFFFFFFFF
            v = 0
            for k in range(4):
                v |= (a.get((off + k) & 0xFFFFFFFF, 0) & 0xFF) << (8 * k)
            return _i32(v)
        return self._value

    @value.setter
    def value(self, v):
        v = _i32(v)
        if self._addr is not None:
            a = self._arena()
            off = self._addr & 0xFFFFFFFF
            v &= 0xFFFFFFFF
            for k in range(4):
                a[(off + k) & 0xFFFFFFFF] = (v >> (8 * k)) & 0xFF
            return
        self._value = v

    def __getitem__(self, idx):
        return self.value

    def __setitem__(self, idx, v):
        self.value = v


class _F64:
    """One double slot; models an 8-byte global."""
    __slots__ = ("value",)

    def __init__(self, value=0.0):
        self.value = float(value)

    # pointer-deref interop: callees modelled with the [0] cell
    # convention read/write *param through subscript.
    def __getitem__(self, idx):
        return self.value

    def __setitem__(self, idx, v):
        self.value = v
# Globals at their native addresses (constants verified from binary bytes).
mirror_plane_offset = _SF64(0x2673538)        # @ 0x2673538 (also owned by other modules) (arena-backed: shared native cell)
mirror_pass_selector_a = _I32(addr=0x26C5DC0)     # @ 0x26c5dc0 (arena-backed: shared native cell)
mirror_pass_selector_b = _I32(addr=0x26C5DC4)     # @ 0x26c5dc4 (arena-backed: shared native cell)

line_segment_flags = _I32(addr=0xD7F540)         # @ 0xd7f540 (arena-backed: shared native cell)
mirror_enable_a = _I32(addr=0xD7F544)            # @ 0xd7f544 flag (uint32 semantics) (arena-backed: shared native cell)
mirror_enable_b = _I32(addr=0xD7F548)            # @ 0xd7f548 flag (arena-backed: shared native cell)
mirror_enable_ab = _I32(addr=0xD7F54C)           # @ 0xd7f54c flag (arena-backed: shared native cell)

# Init block 0xd7f560 .. 0xd7f5f8, stride 8 (18 doubles): the +/-1
# mirror-sign pattern consumed by the gunpack transform path.
mirror_sign_pattern_00 = _SF64(0xD7F560)     # @ 0xd7f560 (arena-backed: shared native cell)
mirror_sign_pattern_01 = _SF64(0xD7F568)     # @ 0xd7f568 (arena-backed: shared native cell)
mirror_sign_pattern_02 = _SF64(0xD7F570)     # @ 0xd7f570 (arena-backed: shared native cell)
mirror_sign_pattern_03 = _SF64(0xD7F578)     # @ 0xd7f578 (arena-backed: shared native cell)
mirror_sign_pattern_04 = _SF64(0xD7F580)     # @ 0xd7f580 (arena-backed: shared native cell)
mirror_sign_pattern_05 = _SF64(0xD7F588)     # @ 0xd7f588 (arena-backed: shared native cell)
mirror_sign_pattern_06 = _SF64(0xD7F590)     # @ 0xd7f590 (arena-backed: shared native cell)
mirror_sign_pattern_07 = _SF64(0xD7F598)     # @ 0xd7f598 (arena-backed: shared native cell)
mirror_sign_pattern_08 = _SF64(0xD7F5A0)     # @ 0xd7f5a0 (arena-backed: shared native cell)
mirror_sign_pattern_09 = _SF64(0xD7F5A8)     # @ 0xd7f5a8 (arena-backed: shared native cell)
mirror_sign_pattern_10 = _SF64(0xD7F5B0)     # @ 0xd7f5b0 (arena-backed: shared native cell)
mirror_sign_pattern_11 = _SF64(0xD7F5B8)     # @ 0xd7f5b8 (arena-backed: shared native cell)
mirror_sign_pattern_12 = _SF64(0xD7F5C0)     # @ 0xd7f5c0  (== line_node_coords family) (arena-backed: shared native cell)
mirror_sign_pattern_13 = _SF64(0xD7F5C8)     # @ 0xd7f5c8 (arena-backed: shared native cell)
mirror_sign_pattern_14 = _SF64(0xD7F5D0)     # @ 0xd7f5d0 (arena-backed: shared native cell)
mirror_sign_pattern_15 = _SF64(0xD7F5D8)     # @ 0xd7f5d8 (arena-backed: shared native cell)
mirror_sign_pattern_16 = _SF64(0xD7F5E0)     # @ 0xd7f5e0 (arena-backed: shared native cell)
mirror_sign_pattern_17 = _SF64(0xD7F5E8)     # @ 0xd7f5e8 (arena-backed: shared native cell)

# Two slots just past the pattern block receiving the same FVar1 store.
mirror_span_pair_0 = _SF64(0xD7F5F0)         # @ 0xd7f5f0 (arena-backed: shared native cell)
mirror_span_pair_1 = _SF64(0xD7F5F8)         # @ 0xd7f5f8 (arena-backed: shared native cell)

_ONE = 1.0                 # _DAT_0047a6a8 (verified)
_MINUS_ONE = -1.0          # _DAT_0047a7e0 (verified)
_TWO = 2.0                 # _DAT_0047a6b0 (verified)
_ZERO = 0.0                # _DAT_0047a730 (verified)


def gunpack_config_init() -> None:
    """Mirror of 0x41219b..0x4122f0 (leaf init routine)."""
    # 0x41219b+: init block stores (asm lines 8-50), in program order.
    mirror_sign_pattern_00.value = _ONE
    mirror_sign_pattern_01.value = _MINUS_ONE
    mirror_sign_pattern_02.value = _ONE
    mirror_sign_pattern_03.value = _MINUS_ONE
    mirror_sign_pattern_04.value = _ONE
    mirror_sign_pattern_05.value = _ONE
    mirror_sign_pattern_06.value = _MINUS_ONE
    mirror_sign_pattern_07.value = _MINUS_ONE
    mirror_sign_pattern_08.value = _ONE
    mirror_sign_pattern_09.value = _ONE
    mirror_sign_pattern_10.value = _MINUS_ONE
    mirror_sign_pattern_11.value = _MINUS_ONE
    mirror_sign_pattern_12.value = _ONE
    mirror_sign_pattern_13.value = _MINUS_ONE
    mirror_sign_pattern_14.value = _ONE
    mirror_sign_pattern_15.value = _MINUS_ONE
    mirror_sign_pattern_16.value = _ZERO
    mirror_sign_pattern_17.value = _ZERO
    # 0x4121e3+: fVar1 = |mirror_plane_offset| * 2.0 (FABS / FMUL [0x47a6b0],
    # asm lines 51-53); stored twice via FST (asm lines 59-61).
    fVar1 = abs(mirror_plane_offset.value) * _TWO
    mirror_enable_a.value = 1 if 0 < mirror_pass_selector_a.value else 0   # SETG
    mirror_span_pair_0.value = fVar1      # @ 0xd7f5f0
    mirror_span_pair_1.value = fVar1      # @ 0xd7f5f8
    mirror_enable_b.value = 1 if 0 < mirror_pass_selector_b.value else 0   # SETG
    line_segment_flags.value = 1
    # mirror_enable_ab = (0 < mirror_pass_selector_b) && (0 < mirror_pass_selector_a)
    # (asm lines 57-70: SETG DL from [0x26c5dc0], SETG CL from [0x26c5dc4],
    # AND ECX,EDX)
    mirror_enable_ab.value = (1 if 0 < mirror_pass_selector_b.value else 0) \
        & (1 if 0 < mirror_pass_selector_a.value else 0)
    return


# Native-name alias (registry keeps FUN_0041219b canonical for address lookups).
FUN_0041219b = gunpack_config_init
