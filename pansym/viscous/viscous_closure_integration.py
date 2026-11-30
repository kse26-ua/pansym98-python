"""viscous_closure_integration (FUN_0040be11) — literal Python translation of Pansym98.exe code at 0x40be11.

Native address range: 0x40be11 .. 0x40d1eb (exclusive end), 5082 addresses,
171 basic blocks (Ghidra 12.2, body range 0x40be11-0x40d1eb).
Native signature:  void FUN_0040be11(int *param_1)   [stdcall, RET 0x4:
                   callee cleans one 4-byte argument]
Frame:             PUSH EBP; MOV EBP,ESP; SUB ESP,0x54; PUSH EBX/ESI/EDI;
                   ... POP EDI/ESI/EBX; MOV ESP,EBP; POP EBP; RET 0x4
Locals (EBP-relative, from the assembly):
  [EBP-0x38]  local_3c low dword  (float; forms the 8-byte double local_3c
              with [EBP-0x34], passed by reference to FUN_00444f80 /
              FUN_004455e0)
  [EBP-0x34]  local_3c high dword (float)
  [EBP-0x30]  local_34[0] (dword flag, zeroed before the FUN_00444f80 /
              FUN_004455e0 calls)
  [EBP-0x18]  local_1c (float) — first FUN_0044c091() result
  [EBP-0x14]  local_18 (dword) — (int)DAT_01dc3a08 <= 0
  [EBP-0x10]  local_14 (float bit-pattern copy of the element count)
  [EBP-0x0c]  local_10 (float) — running copy/compare result, init 0.0
  [EBP-0x08]  local_c (int)
  [EBP-0x04]  local_8 (int)
Calls:             FUN_0041a821 (0x41a821, cdecl 13 args), FUN_00419cb9
                   (0x419cb9, cdecl 5 args), FUN_00444f80 (0x444f80, cdecl
                   6 args), FUN_00419d24 (0x419d24, cdecl 15 args,
                   double return on x87 ST0), FUN_004504ff (0x4504ff, no-arg
                   double return), FUN_0044c058 (0x44c058, no-arg double
                   return), FUN_0044c091 (0x44c091, no-arg double return),
                   FUN_004455e0 (0x4455e0, cdecl 3 args, double return)
Caller:            0x40b433 (per export header)

Globals touched (all 4-byte float32 cells unless noted; native addresses
in comments). Sub-addresses of the DAT_00d88f20 block are modelled as
elements of that one array: DAT_00d88f1c = element -1, DAT_00d88f24 =
element 1, DAT_00d88f2c = element 3, DAT_00d88f30 = element 4,
DAT_00d88f34 = element 5 (all are direct memory operands in the asm).
  Scalars: DAT_01dc3a08 (int32 count @ 0x1dc3a08), DAT_01dc3990 (f32
  @ 0x1dc3990), _DAT_00d8cbe0/_DAT_00d8cbe8 (f32 @ 0xd8cbe0/0xd8cbe8),
  DAT_00d8cbdc, DAT_01dc3a4c, DAT_00d8cb90, DAT_0047a520, DAT_0047a530,
  _DAT_01dc3aa8, _DAT_01dc3aa4, _DAT_01dc3ab4, _DAT_01dc3aac,
  _DAT_01dc3ab0, _DAT_01dc3ab8, DAT_0047a538 (0.0f), DAT_01dc39e0,
  DAT_00d8cb8c, DAT_00d8cb88, DAT_01dc39cc (int32), DAT_01dc39d0 (int32),
  DAT_01dc3ac8 (int32), _DAT_01dc3910, DAT_026734d8 (int32),
  _DAT_026734e0, DAT_00d88ee8 (int32), DAT_00d8cb68, DAT_00d8cb98/9c/a0/a4,
  DAT_00d88ee0, DAT_00d8b7bc, _DAT_01dc3914, DAT_00d88ec0 (int32),
  DAT_00d88e88 (int32), DAT_00d88e84 (int32), DAT_01dc3940, DAT_01dc3944,
  DAT_01dc3948, DAT_01dc394c, DAT_0048ef2c (int32), DAT_0048ef28 (int32),
  DAT_0048ef34, DAT_0048ef38, DAT_0048ef30, DAT_0048ef24, DAT_0048ef20,
  DAT_0048ef1c, DAT_0048ef18, DAT_0048ef14, DAT_0048ef10, DAT_0048ef0c,
  DAT_0048ef08, DAT_01dc3980, DAT_0048ec80, DAT_026c5d80 (int32),
  DAT_00d88eb0 (int32), DAT_01dc3994, DAT_0047a780, DAT_0047a4b8,
  _DAT_0047a52c, DAT_0047a770, _DAT_0047a768, _DAT_0047a74c, DAT_0047a748
  (float32 constants/cells)
  Constant doubles read via FCOMP/FADD double ptr: _DAT_0047a788,
  _DAT_0047a778, _DAT_0047a6a8, _DAT_0047a760, _DAT_0047a6b0, _DAT_0047a758
  Arrays (element = 4 bytes = one dword/float32):
  DAT_01dc32a0 (@ 0x1dc32a0), DAT_0048dc0c (@ 0x48dc0c), DAT_0048de94
  (@ 0x48de94), DAT_0048e25c (@ 0x48e25c), DAT_0048e260 (@ 0x48e260),
  DAT_0048e3a4 (@ 0x48e3a4), DAT_0048e8b0 (@ 0x48e8b0), DAT_0048e8b4
  (@ 0x48e8b4), DAT_0048eb38 (@ 0x48eb38), DAT_0048e4e4 (@ 0x48e4e4),
  DAT_0048e3a0 (@ 0x48e3a0), DAT_0048e9f4 (@ 0x48e9f4), DAT_0048edc4
  (@ 0x48edc4), DAT_0048ec7c (@ 0x48ec7c), DAT_00d88f20 (@ 0xd88f20),
  DAT_00d8ab3c (@ 0xd8ab3c), DAT_00d8a9ac (@ 0xd8a9ac), DAT_0048e118
  (@ 0x48e118), DAT_0048e628 (@ 0x48e628)
  Address-only (address passed to callees, never dereferenced here):
  DAT_0048dd50, DAT_0048dac8, DAT_0048dfd8, DAT_0048e11c, DAT_0048e770,
  DAT_0048e62c, DAT_0048eb3c, DAT_0048e4e8, DAT_0048e9f8, DAT_0047a560,
  DAT_0047a568, DAT_0047a698, DAT_0047eda8, DAT_0047ed3c, DAT_0047ecd0

Translation notes:
- Every float32 load/store is modelled with the _f32 rounding helper; the
  native float/double compares run in x87 80-bit extended precision. Python
  compares the binary64 value of the float32 operand against the binary64
  constant, which matches the x87 semantics (float32 -> 80-bit and the
  double constants are exact loads). Arithmetic chains (FMUL/FDIV/FADD)
  natively keep 80-bit intermediates; Python rounds each step to binary64
  (ROUNDING comments mark the accumulation spots).
- The unrolled copy loops keep the pseudocode's four-at-a-time then
  one-at-a-time structure; the element index is tracked with an explicit
  `p` counter mirroring the native puVar4/puVar13/pfVar12 pointer advance.
- local_3c is one native 8-byte local: the code writes its low dword
  ([EBP-0x38]), sometimes its high dword ([EBP-0x34]), and passes its
  address into FUN_00444f80 / FUN_004455e0 as a double. Modelled as _Q
  (lo/hi dword pair with a double view).
- FUN_00444f80 call sites push (flag_ptr, 0x12, 0x784ff00, key_ptr,
  &local_3c | 0, msg_ptr); FUN_004455e0(flag_ptr, &DAT_0047a560,
  &local_3c). Both are cdecl (caller cleans 0x18 / 0x10 bytes).
- The two `if ((float10)X != (float10)0.0f)` compares after the
  FUN_00419cb9 calls are plain float inequality; the Ghidra NAN-guarded
  `max0(a, 0.0f)` idiom (`!NAN(a) && a < 0.0f != (a == 0.0f)`) is exactly
  `a < 0.0f` for non-NaN and keeps NaN; modelled literally.
- ffree() pseudocode statements and the extraout_ST1_* assignments are
  x87 stack-discipline no-ops in Python and are omitted (noted here once).
- The FUN_00444f80/FUN_004455e0/FUN_00419d24 callee contracts are not yet
  decompiled at the time of writing; the argument lists mirror the native
  push order exactly.


Moved from the flat ``port_sync/FUN_0040be11.py`` to
``pansym/viscous/viscous_closure_integration.py`` (deep-refactor step 28,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_0040be11.py``
is now a module-alias transition shim resolving to this
module object."""

import struct

from pansym.viscous.viscous_closure_chain import FUN_00419cb9 as line_influence  # native 0x419cb9
from pansym.viscous.smooth_viscous_history import FUN_00419d24 as smooth_viscous_history  # native 0x419d24
from pansym.influence.spanwise_mirror_split import FUN_0041a821  # native 0x41a821
from pansym.runtime.forrtl.formatted_write import FUN_00444f80 as formatted_write  # native 0x444f80
from pansym.runtime.forrtl.write_record_value import FUN_004455e0 as write_record_value  # native 0x4455e0
from pansym.native.crtmath import FUN_0044c058 as x87_sqrt  # native 0x44c058
from pansym.native.crtmath import FUN_0044c091  # native 0x44c091
from pansym.native.math_wait_stub_op24 import FUN_004504ff  # native 0x4504ff
from pansym.native.cells import SharedI32 as _SI32, SharedF64 as _SF64, SharedI32Arr as _SI32Arr, SharedF64Arr as _SF64Arr, SharedF32Arr as _SF32Arr  # VERIFY-stage shared native-cell store


def _i32(x):
    """Wrap to signed 32-bit, modelling x86 32-bit register arithmetic."""
    x &= 0xFFFFFFFF
    return x - 0x100000000 if x & 0x80000000 else x


def _u32(x):
    """Wrap to unsigned 32-bit (bit-pattern view of a dword)."""
    return x & 0xFFFFFFFF


def _f32(x):
    """Round a Python float to binary32, modelling an x87 float32 cell."""
    return struct.unpack("<f", struct.pack("<f", x))[0]


class _I32:
    """One int32 slot; models a dword global."""
    __slots__ = ("value",)

    def __init__(self, value=0):
        self.value = _i32(value)

    # pointer-deref interop: callees modelled with the [0] cell
    # convention read/write *param through subscript.
    def __getitem__(self, idx):
        return self.value

    def __setitem__(self, idx, v):
        self.value = v
class _F32:
    """One float32 global slot (dword accessed as float ptr)."""
    __slots__ = ("value",)

    def __init__(self, value=0.0):
        self.value = _f32(value)


class _F64:
    """One double global slot (qword / double ptr)."""
    __slots__ = ("value",)

    def __init__(self, value=0.0):
        self.value = float(value)

    # pointer-deref interop: callees modelled with the [0] cell
    # convention read/write *param through subscript.
    def __getitem__(self, idx):
        return self.value

    def __setitem__(self, idx, v):
        self.value = v
class _F32Arr:
    """Sparse float32 array; element index 0 is the native base address.

    Unwritten elements read as 0.0 (the binary zero-initialises its BSS).
    """
    __slots__ = ("name", "cells")

    def __init__(self, name):
        self.name = name
        self.cells = {}

    def get(self, idx):
        return self.cells.get(idx, 0.0)

    def set(self, idx, v):
        self.cells[idx] = _f32(v)


class _Q:
    """One 8-byte slot viewed either as a double or as two dwords.

    Models the EBP-0x38 local_3c that is filled either dword-wise
    (CONCAT44 assignments) or read as a double by the Fortran I/O runtime
    callees formatted_write / write_record_value.
    """
    __slots__ = ("lo", "hi")

    def __init__(self, lo=0, hi=0):
        self.lo = lo
        self.hi = hi

    @property
    def f(self):
        return struct.unpack("<d", struct.pack(
            "<II", _u32(int(self.lo)), _u32(int(self.hi))))[0]

    @f.setter
    def f(self, v):
        lo, hi = struct.unpack("<II", struct.pack("<d", float(v)))
        self.lo = lo
        self.hi = hi

    def set_i32(self, lo=None, hi=None):
        if lo is not None:
            self.lo = lo
        if hi is not None:
            self.hi = hi
        return self

    def lo_f(self):
        """Low dword reinterpreted as float32 (native (float)local_3c)."""
        return struct.unpack("<f", struct.pack("<I", _u32(int(self.lo))))[0]

    def hi_f(self):
        """High dword reinterpreted as float32 (native local_3c._4_4_)."""
        return struct.unpack("<f", struct.pack("<I", _u32(int(self.hi))))[0]


def _bits_f32(bits):
    """Reinterpret an int32 bit pattern as float32."""
    return struct.unpack("<f", struct.pack("<I", _u32(bits)))[0]


def _f32_bits(v):
    """Reinterpret a float32 value as an int32 bit pattern."""
    return _i32(struct.unpack("<I", struct.pack("<f", _f32(v)))[0])


# ---------------------------------------------------------------------------
# Globals at their native addresses.
# ---------------------------------------------------------------------------

closure_element_count = _SI32(0x1DC3A08)                     # @ 0x1dc3a08  int32 element count (arena-backed: shared native cell)
DAT_01dc3990 = _F32()                     # @ 0x1dc3990  float32
_DAT_00d8cbe0 = _F32()                    # @ 0xd8cbe0   float32 (ABS source)
_DAT_00d8cbe8 = _F32()                    # @ 0xd8cbe8   float32
DAT_00d8cbdc = _F32()                     # @ 0xd8cbdc   float32 = |e0|
DAT_01dc3a4c = _F32()                     # @ 0x1dc3a4c  float32
DAT_00d8cb90 = _F32()                     # @ 0xd8cb90   float32 = max(a4c,a520)
DAT_0047a520 = _F32()                     # @ 0x47a520   float32 constant
DAT_0047a530 = _F32()                     # @ 0x47a530   float32 constant
_DAT_01dc3aa8 = _F32()                    # @ 0x1dc3aa8  float32
_DAT_01dc3aa4 = _F32()                    # @ 0x1dc3aa4  float32
_DAT_01dc3ab4 = _F32()                    # @ 0x1dc3ab4  float32
_DAT_01dc3aac = _F32()                    # @ 0x1dc3aac  float32
_DAT_01dc3ab0 = _F32()                    # @ 0x1dc3ab0  float32
_DAT_01dc3ab8 = _F32()                    # @ 0x1dc3ab8  float32
DAT_0047a538 = _F32(0.0)                  # @ 0x47a538   float32 constant 0.0
DAT_01dc39e0 = _F32()                     # @ 0x1dc39e0  float32
DAT_00d8cb8c = _F32()                     # @ 0xd8cb8c   float32
DAT_00d8cb88 = _F32()                     # @ 0xd8cb88   float32
DAT_01dc39cc = _SI32(0x1DC39CC)                     # @ 0x1dc39cc  int32 (arena-backed: shared native cell)
DAT_01dc39d0 = _SI32(0x1DC39D0)                     # @ 0x1dc39d0  int32 (arena-backed: shared native cell)
DAT_01dc3ac8 = _SI32(0x1DC3AC8)                     # @ 0x1dc3ac8  int32 (arena-backed: shared native cell)
_DAT_01dc3910 = _F32()                    # @ 0x1dc3910  float32
DAT_026734d8 = _SI32(0x26734D8)                     # @ 0x26734d8  int32 (arena-backed: shared native cell)
_DAT_026734e0 = _F32()                    # @ 0x26734e0  float32
DAT_00d88ee8 = _SI32(0xD88EE8)                     # @ 0xd88ee8   int32 (arena-backed: shared native cell)
DAT_00d8cb68 = _F32()                     # @ 0xd8cb68   float32
DAT_00d8cb98 = _F32()                     # @ 0xd8cb98   float32
DAT_00d8cb9c = _F32()                     # @ 0xd8cb9c   float32
DAT_00d8cba0 = _F32()                     # @ 0xd8cba0   float32
DAT_00d8cba4 = _F32()                     # @ 0xd8cba4   float32
DAT_00d88ee0 = _SI32(0xD88EE0)                     # @ 0xd88ee0   int32 (arena-backed: shared native cell)
DAT_00d8b7bc = _F32()                     # @ 0xd8b7bc   float32
_DAT_01dc3914 = _F32()                    # @ 0x1dc3914  float32
viscous_path_flag = _SI32(0xD88EC0)                     # @ 0xd88ec0   int32 (arena-backed: shared native cell)
DAT_00d88e88 = _SI32(0xD88E88)                     # @ 0xd88e88   int32 (arena-backed: shared native cell)
DAT_00d88e84 = _SI32(0xD88E84)                     # @ 0xd88e84   int32 (arena-backed: shared native cell)
DAT_01dc3940 = _F32()                     # @ 0x1dc3940  float32
DAT_01dc3944 = _F32()                     # @ 0x1dc3944  float32
DAT_01dc3948 = _F32()                     # @ 0x1dc3948  float32
DAT_01dc394c = _F32()                     # @ 0x1dc394c  float32
DAT_01dc3980 = _F32()                     # @ 0x1dc3980  float32
DAT_01dc3994 = _F32()                     # @ 0x1dc3994  float32
trace_write_flag = _SI32(0x26C5D80)                     # @ 0x26c5d80  int32 (arena-backed: shared 0x26c5d block)
DAT_00d88eb0 = _SI32(0xD88EB0)                     # @ 0xd88eb0   int32 (arena-backed: shared native cell)
DAT_0048ef38 = _F32()                     # @ 0x48ef38   float32
DAT_0048ef34 = _F32()                     # @ 0x48ef34   float32
DAT_0048ef30 = _F32()                     # @ 0x48ef30   float32
DAT_0048ef2c = _I32()                     # @ 0x48ef2c   int32
DAT_0048ef28 = _I32()                     # @ 0x48ef28   int32
DAT_0048ef24 = _F32()                     # @ 0x48ef24   float32
DAT_0048ef20 = _F32()                     # @ 0x48ef20   float32
DAT_0048ef1c = _F32()                     # @ 0x48ef1c   float32
DAT_0048ef18 = _F32()                     # @ 0x48ef18   float32
DAT_0048ef14 = _F32()                     # @ 0x48ef14   float32
DAT_0048ef10 = _F32()                     # @ 0x48ef10   float32
DAT_0048ef0c = _F32()                     # @ 0x48ef0c   float32
DAT_0048ef08 = _F32()                     # @ 0x48ef08   float32
DAT_0048ec80 = _F32()                     # @ 0x48ec80   float32
_DAT_026734e4 = _F32()                    # @ 0x26734e4  float32
DAT_0047a780 = _F32()                     # @ 0x47a780   float32 constant
DAT_0047a4b8 = _F32()                     # @ 0x47a4b8   float32 constant
_DAT_0047a52c = _F32()                    # @ 0x47a52c   float32 constant
DAT_0047a770 = _F32()                     # @ 0x47a770   float32 constant
_DAT_0047a768 = _F32()                    # @ 0x47a768   float32 constant
_DAT_0047a74c = _F32()                    # @ 0x47a74c   float32 constant
DAT_0047a748 = _F32()                     # @ 0x47a748   float32 constant
_DAT_0047a6a8 = _F64()                    # @ 0x47a6a8   double constant
DAT_0047a740 = _F64()                     # @ 0x47a740   double constant
_DAT_0047a760 = _F64()                    # @ 0x47a760   double constant
_DAT_0047a6b0 = _F64()                    # @ 0x47a6b0   double constant
_DAT_0047a758 = _F64()                    # @ 0x47a758   double constant
_DAT_0047a788 = _F64()                    # @ 0x47a788   double constant (FCOMP)
_DAT_0047a778 = _F64()                    # @ 0x47a778   double constant (FCOMP)
DAT_00d88f1c = _F32()                     # @ 0xd88f1c   float32 (set 1.0f;
                                          #             = DAT_00d88f20 elem -1)

closure_float_array = _SF32Arr(0x1DC32A0)    # @ 0x1dc32a0  float32 array (arena-backed: shared native array)
DAT_0048dc0c = _F32Arr("DAT_0048dc0c")    # @ 0x48dc0c   float32 array
DAT_0048de94 = _F32Arr("DAT_0048de94")    # @ 0x48de94   float32 array
DAT_0048e25c = _F32Arr("DAT_0048e25c")    # @ 0x48e25c   float32 array base
DAT_0048e260 = _F32Arr("DAT_0048e260")    # @ 0x48e260   float32 array
DAT_0048e3a4 = _F32Arr("DAT_0048e3a4")    # @ 0x48e3a4   float32 array
DAT_0048e8b0 = _F32Arr("DAT_0048e8b0")    # @ 0x48e8b0   float32 array base
DAT_0048e8b4 = _F32Arr("DAT_0048e8b4")    # @ 0x48e8b4   float32 array
DAT_0048eb38 = _F32Arr("DAT_0048eb38")    # @ 0x48eb38   float32 array
DAT_0048e4e4 = _F32Arr("DAT_0048e4e4")    # @ 0x48e4e4   float32 array
DAT_0048e3a0 = _F32Arr("DAT_0048e3a0")    # @ 0x48e3a0   float32 array
DAT_0048e9f4 = _F32Arr("DAT_0048e9f4")    # @ 0x48e9f4   float32 array
DAT_0048edc4 = _F32Arr("DAT_0048edc4")    # @ 0x48edc4   float32 array
DAT_0048ec7c = _F32Arr("DAT_0048ec7c")    # @ 0x48ec7c   float32 array
DAT_00d88f20 = _SF32Arr(0xD88F20)    # @ 0xd88f20   float32 array; also (arena-backed: shared native array)
                                          #   elem 1 = DAT_00d88f24,
                                          #   elem 3 = DAT_00d88f2c,
                                          #   elem 4 = DAT_00d88f30,
                                          #   elem 5 = DAT_00d88f34
DAT_00d8ab3c = _SF32Arr(0xD8AB3C)    # @ 0xd8ab3c   float32 array (arena-backed: shared native array)
DAT_00d8a9ac = _SF32Arr(0xD8A9AC)    # @ 0xd8a9ac   float32 array (arena-backed: shared native array)
DAT_0048e118 = _F32Arr("DAT_0048e118")    # @ 0x48e118   float32 array
DAT_0048e628 = _F32Arr("DAT_0048e628")    # @ 0x48e628   float32 array

# Address-only globals (their addresses are passed into callees).
DAT_0048dd50 = object()                   # @ 0x48dd50  address-only
DAT_0048dac8 = object()                   # @ 0x48dac8  address-only
DAT_0048dfd8 = object()                   # @ 0x48dfd8  address-only
DAT_0048e11c = object()                   # @ 0x48e11c  address-only
DAT_0048e770 = object()                   # @ 0x48e770  address-only
DAT_0048e62c = object()                   # @ 0x48e62c  address-only
DAT_0048eb3c = object()                   # @ 0x48eb3c  address-only
DAT_0048e4e8 = object()                   # @ 0x48e4e8  address-only
DAT_0048e9f8 = object()                   # @ 0x48e9f8  address-only
DAT_0047a560 = object()                   # @ 0x47a560  address-only constant
DAT_0047a568 = object()                   # @ 0x47a568  address-only constant
DAT_0047a698 = object()                   # @ 0x47a698  address-only constant
DAT_0047eda8 = object()                   # @ 0x47eda8  address-only constant
DAT_0047ed3c = object()                   # @ 0x47ed3c  address-only constant
DAT_0047ecd0 = object()                   # @ 0x47ecd0  address-only constant


def viscous_closure_integration(param_1) -> None:
    """Mirror of 0x40be11..0x40d1ea.

    param_1: _Ptr32 — native `int *param_1` (0 -> FUN_0041a821 dispatch,
             1 -> inline default block).
    """
    local_3c = _Q()          # EBP-0x38 (lo) / EBP-0x34 (hi), double view .f
    local_34_0 = 0           # EBP-0x30  dword flag
    local_1c = 0.0           # EBP-0x18  float
    local_14 = 0.0           # EBP-0x10  float (count copy, bit pattern)
    local_10 = 0.0           # EBP-0x0c  float
    local_c = 0              # EBP-0x08  int
    local_8 = 0              # EBP-0x04  int

    # 0x40be11-0x40be2f: local_18 = (uint)((int)closure_element_count < 1);
    #                    _DAT_00d8cbe8 = DAT_01dc3990 = DAT_0047a538;
    #                    local_10 = 0.0; local_14 = (float)count (bit copy)
    local_18 = 1 if closure_element_count.value < 1 else 0
    _DAT_00d8cbe8.value = DAT_0047a538.value
    DAT_01dc3990.value = DAT_0047a538.value
    local_10 = 0.0
    local_14 = _bits_f32(closure_element_count.value)

    if local_18 == 0:
        # 0x40be3a-0x40bf79: copy closure_float_array -> DAT_0048dc0c three ways
        # ([p], [p-0xa2], [p-0x51] destinations), chaining local_10 through
        # compares against _DAT_0047a788. Four-at-a-time then tail.
        n = closure_element_count.value
        p = 0
        while n > 3:  # 0x40be4a JLE 0x40bf77
            f1 = closure_float_array.get(p + 0xca)
            DAT_0048dc0c.set(p + 0x0, closure_float_array.get(p + 0x0))
            DAT_0048dc0c.set(p - 0xa2, closure_float_array.get(p + 0x65))
            DAT_0048dc0c.set(p - 0x51, closure_float_array.get(p + 0xca))
            f11 = 1.0
            if _DAT_0047a788.value <= f1:
                f11 = local_10
            f1 = closure_float_array.get(p + 0xcb)
            DAT_0048dc0c.set(p + 0x1, closure_float_array.get(p + 0x1))
            DAT_0048dc0c.set(p - 0xa1, closure_float_array.get(p + 0x66))
            DAT_0048dc0c.set(p - 0x50, closure_float_array.get(p + 0xcb))
            iVar6 = 1
            if _DAT_0047a788.value <= f1:
                iVar6 = int(f11)
            f1 = closure_float_array.get(p + 0xcc)
            DAT_0048dc0c.set(p + 0x2, closure_float_array.get(p + 0x2))
            DAT_0048dc0c.set(p - 0x4f, closure_float_array.get(p + 0xcc))
            f11 = _DAT_0047a788.value
            DAT_0048dc0c.set(p - 0xa0, closure_float_array.get(p + 0x67))
            iVar8 = 1
            if f11 <= f1:
                iVar8 = iVar6
            f1 = closure_float_array.get(p + 0xcd)
            DAT_0048dc0c.set(p + 0x3, closure_float_array.get(p + 0x3))
            DAT_0048dc0c.set(p - 0x4e, closure_float_array.get(p + 0xcd))
            f11 = _DAT_0047a788.value
            DAT_0048dc0c.set(p - 0x9f, closure_float_array.get(p + 0x68))
            local_10 = 1.0
            if f11 <= f1:
                local_10 = float(iVar8)
            n -= 4
            p += 4
        while n > 0:  # 0x40bf77 tail
            f1 = closure_float_array.get(p + 0xca)
            uVar2 = closure_float_array.get(p + 0xca)
            DAT_0048dc0c.set(p + 0x0, closure_float_array.get(p + 0x0))
            DAT_0048dc0c.set(p - 0x51, uVar2)
            f11 = _DAT_0047a788.value
            DAT_0048dc0c.set(p - 0xa2, closure_float_array.get(p + 0x65))
            f9 = 1.0
            if f11 <= f1:
                f9 = local_10
            n -= 1
            p += 1
            local_10 = f9

    # LAB_0040bfc1 (0x40bfdb): DAT_00d8cbdc = ABS(_DAT_00d8cbe0)
    DAT_00d8cbdc.value = _f32(abs(_DAT_00d8cbe0.value))

    # 0x40bfec-0x40bffb: fVar16 = max((f80)DAT_01dc3a4c, (f80)DAT_0047a520)
    fVar16 = DAT_01dc3a4c.value
    if fVar16 < DAT_0047a520.value:
        fVar16 = DAT_0047a520.value
    DAT_00d8cb90.value = _f32(fVar16)

    # 0x40bffc-0x40c060: a-coefficient block (80-bit arithmetic, f32 stores).
    # ROUNDING: native keeps 80-bit intermediates across the whole chain;
    # Python rounds each binary operation to binary64.
    fVar16 = fVar16 * fVar16                       # FMUL ST0 (square)
    _DAT_01dc3aa4.value = _f32(
        DAT_0047a530.value / fVar16 + _DAT_01dc3aa8.value)
    _DAT_01dc3ab4.value = _f32(_DAT_01dc3aa8.value * fVar16)
    _DAT_01dc3aac.value = _f32(_DAT_01dc3ab4.value + DAT_0047a530.value)
    _DAT_01dc3ab0.value = _f32(
        DAT_0047a530.value / (_DAT_01dc3ab4.value * _DAT_01dc3ab8.value))
    DAT_00d8cb8c.value = _f32(DAT_01dc39e0.value * _DAT_01dc3aac.value)

    # 0x40c062-0x40c06a: local_1c = DAT_00d8cb88 = (f32)FUN_0044c091()
    fVar16 = FUN_0044c091()
    local_1c = _f32(fVar16)
    DAT_00d8cb88.value = local_1c

    # 0x40c06b-0x40c0a5: copy block 1 (entered only when both counters < 1
    # and local_18 == 0): [p] -> [p+0x46e], [p-0xa2] -> [p+0x41d].
    if DAT_01dc3ac8.value < 1 and DAT_01dc39cc.value < 1 and local_18 == 0:
        n = _i32(_f32_bits(local_14))
        p = 0
        while n > 3:
            DAT_0048dc0c.set(p + 0x46e, DAT_0048dc0c.get(p + 0x0))
            DAT_0048dc0c.set(p + 0x41d, DAT_0048dc0c.get(p - 0xa2))
            DAT_0048dc0c.set(p + 0x46f, DAT_0048dc0c.get(p + 0x1))
            DAT_0048dc0c.set(p + 0x41e, DAT_0048dc0c.get(p - 0xa1))
            n -= 4
            DAT_0048dc0c.set(p + 0x470, DAT_0048dc0c.get(p + 0x2))
            DAT_0048dc0c.set(p + 0x41f, DAT_0048dc0c.get(p - 0xa0))
            DAT_0048dc0c.set(p + 0x471, DAT_0048dc0c.get(p + 0x3))
            DAT_0048dc0c.set(p + 0x420, DAT_0048dc0c.get(p - 0x9f))
            p += 4
        while n > 0:
            n -= 1
            DAT_0048dc0c.set(p + 0x46e, DAT_0048dc0c.get(p + 0x0))
            DAT_0048dc0c.set(p + 0x41d, DAT_0048dc0c.get(p - 0xa2))
            p += 1

    # LAB_0040c132 (0x40c0aa): copy block 2 (local_18 == 0):
    # [p] -> [p+0xa2], [p-0xa2] -> [p+0x51].
    if local_18 == 0:
        n = _i32(_f32_bits(local_14))
        p = 0
        while n > 3:
            DAT_0048dc0c.set(p + 0xa2, DAT_0048dc0c.get(p + 0x0))
            DAT_0048dc0c.set(p + 0x51, DAT_0048dc0c.get(p - 0xa2))
            DAT_0048dc0c.set(p + 0xa3, DAT_0048dc0c.get(p + 0x1))
            DAT_0048dc0c.set(p + 0x52, DAT_0048dc0c.get(p - 0xa1))
            n -= 4
            DAT_0048dc0c.set(p + 0xa4, DAT_0048dc0c.get(p + 0x2))
            DAT_0048dc0c.set(p + 0x53, DAT_0048dc0c.get(p - 0xa0))
            DAT_0048dc0c.set(p + 0xa5, DAT_0048dc0c.get(p + 0x3))
            DAT_0048dc0c.set(p + 0x54, DAT_0048dc0c.get(p - 0x9f))
            p += 4
        while n > 0:
            n -= 1
            DAT_0048dc0c.set(p + 0xa2, DAT_0048dc0c.get(p + 0x0))
            DAT_0048dc0c.set(p + 0x51, DAT_0048dc0c.get(p - 0xa2))
            p += 1

    # LAB_0040c1c8 (0x40c137): *param_1 dispatch
    if param_1.value == 0:
        # 0x40c1c8-0x40c23c: thirteen-argument FUN_0041a821 call (cdecl).
        FUN_0041a821(closure_element_count, DAT_0048de94, DAT_0048dd50, DAT_0048dac8,
                     DAT_0048e260, DAT_0048dfd8, DAT_0048e11c, DAT_0048e8b4,
                     DAT_0048e770, DAT_0048e62c, DAT_0048ef38, DAT_0048ef34,
                     DAT_0048ef30)
    else:
        # 0x40c247-0x40c337: default block
        DAT_0048ef30.value = DAT_0048de94.get(0)
        DAT_0048ef34.value = 0.0
        DAT_0048ef38.value = local_14
        if local_18 == 0:
            n = _i32(_f32_bits(local_14))
            p = 0
            while n > 3:
                DAT_0048de94.set(p + 0xf3, DAT_0048de94.get(p + 0x0))
                DAT_0048de94.set(p + 0x51, DAT_0048de94.get(p - 0x51))
                DAT_0048de94.set(p + 0xa2, DAT_0048de94.get(p - 0xf3))
                DAT_0048de94.set(p + 0xf4, DAT_0048de94.get(p + 0x1))
                DAT_0048de94.set(p + 0x52, DAT_0048de94.get(p - 0x50))
                DAT_0048de94.set(p + 0xa3, DAT_0048de94.get(p - 0xf2))
                local_14 = _bits_f32(_i32(_f32_bits(local_14)) - 4)
                DAT_0048de94.set(p + 0xf5, DAT_0048de94.get(p + 0x2))
                DAT_0048de94.set(p + 0x53, DAT_0048de94.get(p - 0x4f))
                DAT_0048de94.set(p + 0xa4, DAT_0048de94.get(p - 0xf1))
                DAT_0048de94.set(p + 0xf6, DAT_0048de94.get(p + 0x3))
                DAT_0048de94.set(p + 0x54, DAT_0048de94.get(p - 0x4e))
                DAT_0048de94.set(p + 0xa5, DAT_0048de94.get(p - 0xf0))
                n -= 4
                p += 4
            while n > 0:
                local_14 = _bits_f32(_i32(_f32_bits(local_14)) - 1)
                n -= 1
                DAT_0048de94.set(p + 0xf3, DAT_0048de94.get(p + 0x0))
                DAT_0048de94.set(p + 0x51, DAT_0048de94.get(p - 0x51))
                DAT_0048de94.set(p + 0xa2, DAT_0048de94.get(p - 0xf3))
                p += 1

    # LAB_0040c337 (0x40c33c): DAT_00d8cb6c/64 from the DAT_0048e260 block
    DAT_00d8cb6c.value = DAT_0048e25c.get(_i32(_f32_bits(DAT_0048ef38.value)))
    DAT_00d8cb64.value = DAT_0048ef30.value
    if 0 < _i32(_f32_bits(DAT_0048ef38.value)):
        # 0x40c35a-0x40c413: gather DAT_0048e260 -> DAT_00d88f20
        n = _i32(_f32_bits(DAT_0048ef38.value))
        p = 0
        while n > 3:
            uVar2 = DAT_0048e260.get(p - 0xa2)
            DAT_00d88f20.set(p + 0x0, DAT_0048e260.get(p + 0x0))
            DAT_00d88f20.set(p + 100, uVar2)
            uVar2 = DAT_0048e260.get(p + 0x1)
            DAT_00d88f20.set(p + 200, DAT_0048e260.get(p - 0x51))
            DAT_00d88f20.set(p + 0x1, uVar2)
            uVar2 = DAT_0048e260.get(p - 0x50)
            DAT_00d88f20.set(p + 0x65, DAT_0048e260.get(p - 0xa1))
            DAT_00d88f20.set(p + 0xc9, uVar2)
            uVar2 = DAT_0048e260.get(p - 0xa0)
            DAT_00d88f20.set(p + 0x2, DAT_0048e260.get(p + 0x2))
            DAT_00d88f20.set(p + 0x66, uVar2)
            uVar2 = DAT_0048e260.get(p + 0x3)
            DAT_00d88f20.set(p + 0xca, DAT_0048e260.get(p - 0x4f))
            DAT_00d88f20.set(p + 0x3, uVar2)
            uVar2 = DAT_0048e260.get(p - 0x4e)
            n -= 4
            DAT_00d88f20.set(p + 0x67, DAT_0048e260.get(p - 0x9f))
            DAT_00d88f20.set(p + 0xcb, uVar2)
            p += 4
        while n > 0:
            uVar2 = DAT_0048e260.get(p - 0xa2)
            DAT_00d88f20.set(p + 0x0, DAT_0048e260.get(p + 0x0))
            uVar3 = DAT_0048e260.get(p - 0x51)
            n -= 1
            DAT_00d88f20.set(p + 100, uVar2)
            DAT_00d88f20.set(p + 200, uVar3)
            p += 1
        # LAB_0040c422

    # 0x40c422-0x40c4b6: _DAT_01dc3910 selection + DAT_00d88ee8 logic.
    # (The dead `fVar7` shuffling of ST0 at 0x40c447-0x40c469 is omitted:
    #  fVar7 is never consumed afterwards.)
    DAT_00d88ee8.value = 0
    local_14 = _bits_f32(1)            # 1.4013e-45f, bit pattern 1
    if DAT_026734d8.value == 0:
        _DAT_01dc3910.value = DAT_0047a780.value
        if _f32_bits(local_14) == 1:   # constant-true (bit pattern is 1)
            _DAT_01dc3910.value = DAT_00d88f20.get(1)   # DAT_00d88f24
    else:
        _DAT_01dc3910.value = _DAT_026734e0.value

    # LAB_0040c469
    if _DAT_01dc3910.value != DAT_0047a538.value:
        DAT_00d88ee8.value = 2
        DAT_00d8cb68.value = _DAT_01dc3910.value

    # 0x40c4b6-0x40c506: defaults + first line_influence call
    DAT_00d8cb98.value = DAT_0047a538.value
    DAT_00d8cb9c.value = DAT_0047a538.value
    DAT_00d8cba0.value = DAT_0047a538.value
    DAT_00d8cba4.value = DAT_0047a538.value
    DAT_00d88ee0.value = _i32(_f32_bits(DAT_0048ef38.value))
    local_14 = _bits_f32(1)
    line_influence(local_14, DAT_0048ef38, DAT_0048ef34, DAT_0048e11c,
                 DAT_0048e62c)

    fVar16 = _DAT_01dc3914.value       # FLD @ 0x40c508
    fVar17 = _DAT_01dc3910.value       # FLD @ 0x40c50d
    fVar18 = DAT_00d8cbdc.value        # FLD @ 0x40c513

    goto_tail = False                  # models the two LAB_0040d09f jumps
    if (viscous_path_flag.value & 1) == 0:
        # 0x40c51f-0x40ca6a: main (mode & 1) == 0 branch
        DAT_00d8cb88.value = local_1c
        _DAT_00d88f1c.value = 1.0
        # ROUNDING: FDIV/FADD in 80-bit.
        DAT_01dc3990.value = _f32(
            DAT_00d8b7bc.value / fVar18 + DAT_01dc3990.value)
        if (DAT_00d88eb0.value != 0 and trace_write_flag.value == 1
                and DAT_01dc39cc.value == DAT_01dc39d0.value - 1):
            local_3c.set_i32(lo=_f32_bits(DAT_01dc3990.value))
            local_34_0 = 0
            formatted_write(local_34_0, 0x12, 0x784ff00, DAT_0047a560,
                         local_3c, DAT_0047eda8)
            fVar16 = _DAT_01dc3914.value
            fVar17 = _DAT_01dc3910.value
            fVar18 = DAT_00d8cbdc.value
        iVar6 = DAT_00d88e88.value
        fVar7 = DAT_0048ef38.value
        local_10 = _bits_f32(_i32(_f32_bits(DAT_0048ef38.value)) + 1)
        local_8 = DAT_00d88e84.value
        # &DAT_00d88f1c + local_8*4 indexes DAT_00d88f20 element local_8-1
        if local_8 == 0:
            DAT_01dc3940.value = _f32(1.0)         # FLD1 branch @ 0x40c610
        else:
            DAT_01dc3940.value = _f32(
                DAT_00d88f20.get(local_8 - 1) / fVar18)
        if DAT_00d88e88.value == 0:
            fVar19 = 1.0
            fVar16 = fVar19
        else:
            fVar19 = DAT_00d88f20.get(DAT_00d88e88.value - 1) / fVar18
        DAT_01dc3944.value = _f32(fVar19)
        iVar8 = 1
        if 0 < _i32(_f32_bits(local_10)):
            # 0x40c633-0x40c676: per-element index select + two divide stores
            k = 0
            iVar14 = 2
            iVar5 = _i32(_f32_bits(local_10))
            while iVar5 > 0:
                iVar10 = iVar8
                if (DAT_0047a538.value < fVar17
                        and fVar17 <= DAT_0048e260.get(k)):
                    iVar10 = iVar14
                iVar8 += 1
                DAT_0048e260.set(k + 0x51, _f32(
                    DAT_00d8ab3c.get(iVar10) / fVar18))
                DAT_0048e260.set(k + 0xa2, _f32(
                    DAT_00d8a9ac.get(iVar10) / fVar18))
                k += 1
                iVar14 += 1
                iVar5 -= 1
        local_c = iVar6 - 1
        if fVar17 <= DAT_0047a538.value:
            local_c = iVar6
        if 0 < _i32(_f32_bits(fVar7)):
            # 0x40c6b0-0x40c6ce: pairwise-min pass over DAT_0048e3a4
            k = 0
            cnt = _i32(_f32_bits(fVar7))
            while cnt > 0:
                if DAT_0048e3a4.get(k + 1) <= DAT_0048e3a4.get(k):
                    DAT_0048e3a4.set(k + 1, DAT_0048e3a4.get(k))
                cnt -= 1
                k += 1
        if DAT_0048ef34.value != 0.0:
            # 0x40c6d3-0x40ca6a: second (negative-side) case block
            DAT_00d8cb64.value = _f32(-DAT_0048ef30.value)
            DAT_00d8cb6c.value = DAT_0048e8b0.get(
                _i32(_f32_bits(DAT_0048ef34.value)))
            if 0 < _i32(_f32_bits(DAT_0048ef34.value)):
                # 0x40c712-0x40c7cb: gather DAT_0048e8b4 -> DAT_00d88f20
                n = _i32(_f32_bits(DAT_0048ef34.value))
                p = 0
                while n > 3:
                    uVar2 = DAT_0048e8b4.get(p - 0xa2)
                    uVar3 = DAT_0048e8b4.get(p - 0x51)
                    DAT_00d88f20.set(p + 0x0, DAT_0048e8b4.get(p + 0x0))
                    DAT_00d88f20.set(p + 200, uVar2)
                    DAT_00d88f20.set(p + 100, uVar3)
                    uVar2 = DAT_0048e8b4.get(p - 0xa1)
                    uVar3 = DAT_0048e8b4.get(p - 0x50)
                    DAT_00d88f20.set(p + 0x1, DAT_0048e8b4.get(p + 0x1))
                    DAT_00d88f20.set(p + 0xc9, uVar2)
                    DAT_00d88f20.set(p + 0x65, uVar3)
                    uVar2 = DAT_0048e8b4.get(p - 0xa0)
                    uVar3 = DAT_0048e8b4.get(p - 0x4f)
                    DAT_00d88f20.set(p + 0x2, DAT_0048e8b4.get(p + 0x2))
                    DAT_00d88f20.set(p + 0xca, uVar2)
                    DAT_00d88f20.set(p + 0x66, uVar3)
                    uVar2 = DAT_0048e8b4.get(p - 0x9f)
                    uVar3 = DAT_0048e8b4.get(p - 0x4e)
                    n -= 4
                    DAT_00d88f20.set(p + 0x3, DAT_0048e8b4.get(p + 0x3))
                    DAT_00d88f20.set(p + 0xcb, uVar2)
                    DAT_00d88f20.set(p + 0x67, uVar3)
                    p += 4
                while n > 0:
                    uVar2 = DAT_0048e8b4.get(p - 0xa2)
                    uVar3 = DAT_0048e8b4.get(p - 0x51)
                    n -= 1
                    DAT_00d88f20.set(p + 0x0, DAT_0048e8b4.get(p + 0x0))
                    DAT_00d88f20.set(p + 200, uVar2)
                    DAT_00d88f20.set(p + 100, uVar3)
                    p += 1
            # LAB_0040c7d9
            DAT_00d88ee8.value = 0
            DAT_00d88ee0.value = _i32(_f32_bits(DAT_0048ef34.value))
            local_14 = _bits_f32(2)        # 2.8026e-45f, bit pattern 2
            _DAT_01dc3914.value = _DAT_026734e4.value
            if DAT_026734d8.value == 0:
                _DAT_01dc3914.value = DAT_0047a780.value
            if _DAT_01dc3914.value != DAT_0047a538.value:
                DAT_00d88ee8.value = 2
                DAT_00d8cb68.value = _DAT_01dc3914.value
            DAT_00d8cb98.value = DAT_0047a538.value
            DAT_00d8cb9c.value = DAT_0047a538.value
            DAT_00d8cba0.value = DAT_0047a538.value
            DAT_00d8cba4.value = DAT_0047a538.value
            line_influence(local_14, DAT_0048ef38, DAT_0048ef34, DAT_0048e11c,
                         DAT_0048e62c)
            fVar16 = _DAT_01dc3914.value
            fVar17 = _DAT_01dc3910.value
            fVar18 = DAT_00d8cbdc.value
            if (viscous_path_flag.value & 1) != 0:
                # LAB_0040d09f (second-pass error arm) -> common tail
                goto_tail = True
            else:
                DAT_0048ef2c.value = DAT_00d88e84.value
                iVar6 = _i32(_f32_bits(DAT_0048ef34.value)) + 1
                DAT_0048ef28.value = DAT_00d88e88.value
                DAT_00d8b7bc.value = _f32(DAT_00d8b7bc.value / fVar18)
                DAT_01dc3990.value = _f32(
                    DAT_01dc3990.value + DAT_00d8b7bc.value)
                DAT_01dc3948.value = _f32(
                    DAT_00d88f20.get(DAT_00d88e84.value - 1) / fVar18)
                if DAT_00d88e88.value == 0:
                    fVar19 = 1.0
                    fVar17 = fVar19
                else:
                    fVar19 = (DAT_00d88f20.get(DAT_00d88e88.value - 1)
                              / fVar18)
                DAT_01dc394c.value = _f32(fVar19)
                iVar8 = 1
                if 0 < iVar6:
                    # 0x40c94d-0x40c990: second per-element select + divides
                    k = 0
                    iVar5 = 2
                    while iVar6 > 0:
                        iVar14 = iVar8
                        if (DAT_0047a538.value < fVar16
                                and fVar16 <= DAT_0048e8b4.get(k)):
                            iVar14 = iVar5
                        iVar8 += 1
                        DAT_0048e8b4.set(k + 0x51, _f32(
                            DAT_00d8a9ac.get(iVar14) / fVar18))
                        DAT_0048e8b4.set(k + 0xa2, _f32(
                            DAT_00d8ab3c.get(iVar14) / fVar18))
                        k += 1
                        iVar5 += 1
                        iVar6 -= 1
                if DAT_00d88e88.value != 0:
                    iVar6 = DAT_0048ef28.value - 1
                    if fVar16 <= DAT_0047a538.value:
                        iVar6 = DAT_0048ef28.value
                    DAT_0048ef28.value = iVar6
                if 0 < closure_element_count.value:
                    # 0x40c9e4-0x40ca55: copy block over DAT_0048edc4
                    n = closure_element_count.value
                    p = 0
                    while n > 3:
                        DAT_0048edc4.set(p - 0x3cc, DAT_0048edc4.get(p + 0x0))
                        DAT_0048edc4.set(p - 0x41d,
                                         DAT_0048edc4.get(p - 0x51))
                        DAT_0048edc4.set(p - 0x3cb, DAT_0048edc4.get(p + 0x1))
                        DAT_0048edc4.set(p - 0x41c,
                                         DAT_0048edc4.get(p - 0x50))
                        n -= 4
                        DAT_0048edc4.set(p - 0x3ca, DAT_0048edc4.get(p + 0x2))
                        DAT_0048edc4.set(p - 0x41b,
                                         DAT_0048edc4.get(p - 0x4f))
                        DAT_0048edc4.set(p - 0x3c9, DAT_0048edc4.get(p + 0x3))
                        DAT_0048edc4.set(p - 0x41a,
                                         DAT_0048edc4.get(p - 0x4e))
                        p += 4
                    while n > 0:
                        n -= 1
                        DAT_0048edc4.set(p - 0x3cc,
                                         DAT_0048edc4.get(p + 0x0))
                        DAT_0048edc4.set(p - 0x41d,
                                         DAT_0048edc4.get(p - 0x51))
                        p += 1
                # falls into LAB_0040ca6a
        # else: DAT_0048ef34 == 0.0 -> straight to LAB_0040ca6a

        if not goto_tail:
            # LAB_0040ca6a: fifteen-arg smooth_viscous_history (double result on x87
            # ST0; result only kept for x87 stack discipline).
            smooth_viscous_history(closure_element_count, DAT_0048de94, DAT_0048dd50,
                         DAT_0048e3a4, DAT_0048eb3c, DAT_0048e11c,
                         DAT_0048e62c, DAT_0048e4e8, DAT_0048e9f8,
                         DAT_0048ef38, DAT_0048ef34, local_8, local_c,
                         DAT_0048ef2c, DAT_0048ef28)
            if -1 < DAT_01dc39cc.value:
                local_10 = DAT_0047a538.value
                if (DAT_0048ef34.value != 0.0
                        and DAT_0048ef38.value != 0.0):
                    local_14 = DAT_0048e4e4.get(
                        _i32(_f32_bits(DAT_0048ef38.value)))
                    if _DAT_0047a778.value <= abs(local_14):
                        fVar7 = DAT_0048e9f4.get(
                            _i32(_f32_bits(DAT_0048ef34.value)))
                        # local_3c = (double)((ulonglong)(uint)fVar7 << 0x20):
                        # high dword = fVar7 bits, low dword = 0
                        local_3c.set_i32(lo=0, hi=_f32_bits(fVar7))
                        if _DAT_0047a778.value <= abs(fVar7):
                            bVar15 = DAT_0048ef34.value != 0.0
                            # CONCAT44(fVar7, e3a0[ef38] / local_14)
                            local_3c.set_i32(
                                lo=_f32_bits(DAT_0048e3a0.get(
                                    _i32(_f32_bits(DAT_0048ef38.value)))
                                    / local_14),
                                hi=_f32_bits(fVar7))
                            if bVar15:
                                DAT_0048ef24.value = _f32(
                                    DAT_0048eb38.get(
                                        _i32(_f32_bits(DAT_0048ef34.value)))
                                    / fVar7)
                            fVar7 = DAT_0047a530.value / _DAT_01dc3ab8.value
                            fVar1 = DAT_0047a530.value / _DAT_01dc3aa8.value
                            fVar16 = FUN_004504ff()
                            if bVar15:
                                fVar17 = FUN_004504ff()
                                DAT_0048ef20.value = _f32(fVar17)
                            fVar7 = _DAT_01dc3aac.value / fVar16
                            fVar11 = _DAT_0047a6a8.value
                            x87_sqrt()
                            if bVar15:
                                DAT_0048ef1c.value = _f32(
                                    (_DAT_01dc3aac.value
                                     / DAT_0048ef20.value
                                     - _DAT_0047a6a8.value) * fVar1)
                                fVar16 = x87_sqrt()
                                DAT_0048ef18.value = _f32(fVar16)
                            fVar7 = ((fVar7 - fVar11) * fVar1
                                     * _DAT_01dc3aa8.value
                                     + DAT_0047a530.value)
                            if bVar15:
                                DAT_0048ef20.value = _f32(
                                    DAT_0048ef1c.value * _DAT_01dc3aa8.value
                                    + DAT_0047a530.value)
                            fVar1 = _DAT_01dc3aac.value / fVar7
                            if bVar15:
                                DAT_0048ef14.value = _f32(
                                    _DAT_01dc3aac.value
                                    / DAT_0048ef20.value)
                            fVar11 = (DAT_0047a530.value
                                      / _DAT_01dc3aac.value)
                            fVar7 = DAT_0047a530.value / fVar7
                            if bVar15:
                                DAT_0048ef10.value = _f32(
                                    _DAT_0047a6a8.value / (
                                        DAT_0048ef1c.value
                                        * _DAT_01dc3aa8.value
                                        + _DAT_0047a6a8.value))
                            fVar16 = FUN_004504ff()
                            if bVar15:
                                fVar17 = FUN_004504ff()
                                DAT_0048ef0c.value = _f32(fVar17)
                            x87_sqrt()
                            if bVar15:
                                fVar17 = x87_sqrt()
                                DAT_0048ef08.value = _f32(
                                    fVar17 * DAT_0048ef18.value
                                    / DAT_00d8cb90.value)
                            local_14 = _f32(local_14 * DAT_0047a4b8.value)
                            fVar9 = _f32(fVar16 * local_14)
                            fVar16 = FUN_004504ff()
                            DAT_00d88f20.set(0, _f32(fVar16 * fVar9))
                            DAT_00d88f20.set(3, DAT_0047a538.value)  # d88f2c
                            if bVar15:
                                fVar9 = _f32(local_3c.hi_f()
                                             * DAT_0047a4b8.value
                                             * DAT_0048ef0c.value)
                                fVar16 = FUN_004504ff()
                                DAT_00d88f20.set(3, _f32(fVar16 * fVar9))
                            local_14 = _f32(fVar1 * fVar1 * fVar1
                                            * local_14)
                            fVar16 = FUN_004504ff()
                            DAT_00d88f20.set(1, _f32(fVar16 * local_14))
                            DAT_00d88f20.set(4, DAT_0047a538.value)  # d88f30
                            if bVar15:
                                fVar1 = _f32(local_3c.hi_f()
                                             * DAT_0047a4b8.value)
                                fVar11 = _f32(DAT_0048ef14.value
                                              * DAT_0048ef14.value
                                              * DAT_0048ef14.value)
                                fVar16 = FUN_004504ff()
                                DAT_00d88f20.set(4, _f32(fVar16
                                                         * _f32(fVar11
                                                                * fVar1)))
                            fVar7 = ((local_3c.lo_f() + _DAT_0047a6a8.value)
                                     * _DAT_0047a758.value * fVar7
                                     + _DAT_0047a6b0.value)
                            fVar16 = fVar7
                            if bVar15:
                                fVar7 = ((DAT_0048ef24.value
                                          + _DAT_0047a6a8.value)
                                         * _DAT_0047a758.value
                                         * DAT_0048ef10.value
                                         + _DAT_0047a6b0.value)
                            local_3c.set_i32(lo=_f32_bits(fVar7))
                            fVar17 = FUN_004504ff()
                            DAT_00d88f20.set(0, _f32(fVar17 * local_14))
                            DAT_00d88f20.set(5, DAT_0047a538.value)  # d88f34
                            if bVar15:
                                local_14 = _f32(
                                    DAT_0048ef14.value
                                    * DAT_0048ef14.value
                                    * DAT_0048ef14.value
                                    * local_3c.hi_f()
                                    * DAT_0047a4b8.value)
                                fVar17 = FUN_004504ff()
                                DAT_00d88f20.set(5, _f32(fVar17
                                                         * local_14))
                            local_14 = DAT_01dc3980.value
                            if DAT_01dc3980.value < DAT_0047a538.value:
                                local_14 = DAT_0047a538.value
                            local_3c.set_i32(hi=_f32_bits(_f32(
                                DAT_0048ec80.value
                                - DAT_0048ec7c.get(closure_element_count.value))))
                            # Ghidra NAN-guarded max0: for non-NaN operands
                            # `a < 0.0f != (a == 0.0f)` is exactly a < 0.0f.
                            if local_3c.hi_f() == local_3c.hi_f():
                                if local_3c.hi_f() < DAT_0047a538.value:
                                    local_3c.set_i32(hi=_f32_bits(
                                        DAT_0047a538.value))
                            FUN_0044c091()
                            fVar17 = FUN_004504ff()
                            # ROUNDING: 80-bit numerator/denominator chain.
                            fVar19 = ((local_3c.hi_f() * local_3c.hi_f()
                                       * local_3c.hi_f())
                                      / ((DAT_00d88f20.get(0)
                                          + DAT_00d88f20.get(3))
                                         * fVar17 * _DAT_0047a74c.value
                                         + local_3c.hi_f()))
                            fVar17 = DAT_0047a538.value
                            if fVar19 == fVar19:        # not NaN
                                if fVar19 < fVar17:
                                    fVar19 = fVar17
                            local_3c.f = ((DAT_01dc3a4c.value
                                           * DAT_0047a748.value
                                           * DAT_01dc3a4c.value
                                           + _DAT_0047a6a8.value)
                                          * DAT_0047a740.value)
                            fVar17 = x87_sqrt()
                            local_10 = _f32(fVar17 * local_3c.f)
                            local_3c.set_i32(lo=0, hi=_f32_bits(local_10))
                            DAT_01dc3980.value = _f32(
                                DAT_00d88f20.get(0) + local_14
                                + DAT_00d88f20.get(3) + local_10)
                            _DAT_00d8cbe8.value = _f32(
                                DAT_00d88f20.get(0) + DAT_00d88f20.get(3)
                                + local_10)
                if (DAT_00d88eb0.value != 0 and trace_write_flag.value == 1
                        and DAT_01dc39cc.value
                        == DAT_01dc39d0.value - 1):
                    local_3c.set_i32(lo=_f32_bits(DAT_00d8b7bc.value))
                    local_34_0 = 0
                    formatted_write(local_34_0, 0x12, 0x784ff00, DAT_0047a568,
                                 local_3c, DAT_0047ed3c)
                    local_3c.set_i32(lo=_f32_bits(local_10))
                    write_record_value(local_34_0, DAT_0047a560, local_3c)
    else:
        # LAB_0040d09f (0x40d09f): error arm of the FIRST pass -> tail
        goto_tail = True
        DAT_01dc39cc.value = -1
        local_34_0 = 0
        formatted_write(local_34_0, 0x12, 0x784ff00, DAT_0047a698, None,
                     DAT_0047ecd0)

    # 0x40d0e2: common tail (ffree sequence; no Python effect)
    return


# Native-name alias (registry keeps FUN_0040be11 canonical for address lookups).
FUN_0040be11 = viscous_closure_integration
