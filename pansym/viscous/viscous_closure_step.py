"""viscous_closure_step (FUN_00419a85) — readable translation of Pansym98.exe code at 0x419a85.

Native address range: 0x419a85 .. 0x419cb9 (exclusive end), 564 addresses,
2 basic blocks (Ghidra 12.2, body range 0x419a85-0x419cb9).
Native signature:  undefined FUN_00419a85(undefined4 param_1)
                  [stdcall, RET 0x4: callee cleans the one 4-byte arg;
                  caller-side SUB/ADD ESP,0x4 is alignment only]
Frame:            PUSH EBP; MOV EBP,ESP; ... MOV ESP,EBP; POP EBP; RET 0x4
                  (no locals; the EAX = [ESP+0x8] read is param_1 fetched
                  before the frame is set up).
Caller:           FUN_0041062a (0x41062a, build_viscous_profile_factors)
Callee:           FUN_0040b433 (0x40b433, viscous_closure_coefficients)
                  — one int32 arg; tail-called at 0x419bcf-0x419bd8.

Semantics: one straight-line closure-stage initialisation block. It copies
.data constants into the runtime closure-config cells (0x1dc39xx / 0x1dc3axx
family), sets literal control flags (0xd88exx / 0x68caxx family), performs a
single float32 copy, then tail-calls viscous_closure_coefficients(param_1).

Globals touched (all int32 dword cells unless noted; native address):
  copied from .data constants (UNRESOLVED constant values; the copies are
  plain dword moves per the listing):
    _DAT_01dc39e4 = DAT_0047a4b0   @ 0x1dc39e4 <- 0x47a4b0
    _DAT_01dc39ec = DAT_0047a5d0   @ 0x1dc39ec <- 0x47a5d0
    _DAT_01dc39e0 = DAT_0047a7ac   @ 0x1dc39e0 <- 0x47a7ac
    _DAT_01dc39e8 = DAT_0047a7a8   @ 0x1dc39e8 <- 0x47a7a8
    DAT_00d8cb94  = DAT_0047a530   @ 0xd8cb94  <- 0x47a530
    DAT_00d8cb84  = DAT_0047a7a4   @ 0xd8cb84  <- 0x47a7a4
    _DAT_01dc3904 = DAT_0047a6d4   @ 0x1dc3904 <- 0x47a6d4
    _DAT_01dc3920 = DAT_0047a79c   @ 0x1dc3920 <- 0x47a79c
    _DAT_01dc390c = DAT_0047a73c   @ 0x1dc390c <- 0x47a73c
    DAT_01dc3918  = DAT_0047a7a0   @ 0x1dc3918 <- 0x47a7a0
    _DAT_01dc3908 = DAT_0047a798   @ 0x1dc3908 <- 0x47a798
    _DAT_01dc3a68 = DAT_0047a530   @ 0x1dc3a68 <- 0x47a530
    _DAT_01dc3ac4 = DAT_0047a518   @ 0x1dc3ac4 <- 0x47a518
    DAT_00d8cb90  = DAT_01dc3a4c   @ 0xd8cb90  <- 0x1dc3a4c
    DAT_01dc3abc  = DAT_0047a790   @ 0x1dc3abc <- 0x47a790
  float32 copy (FLD float / FST float, asm 0x419b02-0x419b18):
    _DAT_01dc3a40 = _DAT_0047a794  @ 0x1dc3a40 <- 0x47a794 (both F32)
  set to literal dwords:
    DAT_00d88ea4 = 0    DAT_00d88ea8 = 0    DAT_00d88ee4 = 0
    DAT_0068ca88 = 2    DAT_0068ca84 = 2    DAT_00d88ef4 = 0
    DAT_00d88ef8 = 0    DAT_00d88ea0 = 2    _DAT_00d88eac = 0x32
    DAT_00d88f08 = 0    DAT_00d88f10 = 0    DAT_00d88f18 = 0
    DAT_00d88f04 = 0    DAT_00d88f0c = 0    DAT_00d88f14 = 0
    _DAT_01dc39d4 = 0   _DAT_01dc3a28 = 0x52  _DAT_01dc3a20 = 2
    _DAT_01dc3a00 = 0x50 _DAT_01dc3a04 = 8   _DAT_01dc3a24 = 0x28
    _DAT_01dc3a14 = 1   _DAT_01dc3a18 = 1    _DAT_01dc3a38 = 200 (0xc8)
    DAT_00d88eb0 = 1    _DAT_00d88eb4 = 0x32 _DAT_01dc39c0 = 0x15
    DAT_00d88eec = 1    DAT_00d88ef0 = 1     DAT_00d88efc = 2
    DAT_00d88f00 = 1    DAT_0068ca80 = 1     DAT_01dc39c4 = 2
    _DAT_01dc39c8 = 0x10 DAT_01dc39d0 = 5

Translation notes:
- Every store is a plain dword move in the listing except the single
  float32 copy (_DAT_01dc3a40 <- _DAT_0047a794 via FLD/FST float), which is
  modelled with _f32 rounding. All .data source constants are UNRESOLVED
  (zero-initialised placeholders).
- The function is one straight-line init block ending in the
  viscous_closure_coefficients tail call. Store ORDER follows the listing
  (the Ghidra pseudocode order differs slightly from the interleaved MOV
  schedule; both are consistent, and the pseudo order is used with
  addresses noted).
- The closure-config cells keep their raw DAT_ names: the literal values
  are stored here but consumed by later closure stages, and there is no
  disassembly evidence yet for per-cell semantics.


Moved from the flat ``port_sync/FUN_00419a85.py`` to
``pansym/viscous/viscous_closure_step.py`` (deep-refactor step 28,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_00419a85.py``
is now a module-alias transition shim resolving to this
module object."""

import struct

from pansym.viscous.viscous_closure_coefficients import viscous_closure_coefficients  # native 0x40b433
from pansym.native.cells import SharedI32 as _SI32, SharedF64 as _SF64, SharedI32Arr as _SI32Arr, SharedF64Arr as _SF64Arr, SharedF32Arr as _SF32Arr  # VERIFY-stage shared native-cell store


def _i32(x: int) -> int:
    """Wrap to signed 32-bit, modelling x86 32-bit register arithmetic."""
    x &= 0xFFFFFFFF
    return x - 0x100000000 if x & 0x80000000 else x


def _f32(x: float) -> float:
    """Round a Python float to binary32, modelling an x87 float32 cell."""
    return struct.unpack("<f", struct.pack("<f", x))[0]


class _I32:
    """One int32 slot; models a dword global."""
    __slots__ = ("value",)

    def __init__(self, value: int = 0):
        self.value = _i32(value)

    # pointer-deref interop: callees modelled with the [0] cell
    # convention read/write *param through subscript.
    def __getitem__(self, idx):
        return self.value

    def __setitem__(self, idx, v):
        self.value = v
class _F32:
    """One float32 cell; models a dword-wide float global."""
    __slots__ = ("value",)

    def __init__(self, value: float = 0.0):
        self.value = _f32(value)


# --- runtime closure-config cells (int32, initialised below) -------------------
_DAT_01dc39e4 = _SI32(0x1DC39E4)   # @ 0x1dc39e4 (arena-backed: shared native cell)
_DAT_01dc39ec = _SI32(0x1DC39EC)   # @ 0x1dc39ec (arena-backed: shared native cell)
_DAT_01dc39e0 = _SI32(0x1DC39E0)   # @ 0x1dc39e0 (arena-backed: shared native cell)
_DAT_01dc39e8 = _SI32(0x1DC39E8)   # @ 0x1dc39e8 (arena-backed: shared native cell)
DAT_00d8cb94 = _SI32(0xD8CB94)    # @ 0xd8cb94 (arena-backed: shared native cell)
_DAT_01dc3904 = _SI32(0x1DC3904)   # @ 0x1dc3904 (arena-backed: shared native cell)
_DAT_01dc3920 = _SI32(0x1DC3920)   # @ 0x1dc3920 (arena-backed: shared native cell)
_DAT_01dc390c = _SI32(0x1DC390C)   # @ 0x1dc390c (arena-backed: shared native cell)
DAT_01dc3918 = _SI32(0x1DC3918)    # @ 0x1dc3918 (arena-backed: shared native cell)
_DAT_01dc3908 = _SI32(0x1DC3908)   # @ 0x1dc3908 (arena-backed: shared native cell)
_DAT_01dc39d4 = _SI32(0x1DC39D4)   # @ 0x1dc39d4 (arena-backed: shared native cell)
_DAT_01dc3a68 = _SI32(0x1DC3A68)   # @ 0x1dc3a68 (arena-backed: shared native cell)
_DAT_01dc3ac4 = _SI32(0x1DC3AC4)   # @ 0x1dc3ac4 (arena-backed: shared native cell)
_DAT_01dc3a28 = _SI32(0x1DC3A28)   # @ 0x1dc3a28  literal 0x52 (arena-backed: shared native cell)
_DAT_01dc3a20 = _SI32(0x1DC3A20)   # @ 0x1dc3a20  literal 2 (arena-backed: shared native cell)
_DAT_01dc3a00 = _SI32(0x1DC3A00)   # @ 0x1dc3a00  literal 0x50 (80) (arena-backed: shared native cell)
_DAT_01dc3a04 = _SI32(0x1DC3A04)   # @ 0x1dc3a04  literal 8 (arena-backed: shared native cell)
_DAT_01dc3a24 = _SI32(0x1DC3A24)   # @ 0x1dc3a24  literal 0x28 (arena-backed: shared native cell)
_DAT_01dc3a14 = _SI32(0x1DC3A14)   # @ 0x1dc3a14  literal 1 (arena-backed: shared native cell)
_DAT_01dc3a18 = _SI32(0x1DC3A18)   # @ 0x1dc3a18  literal 1 (arena-backed: shared native cell)
_DAT_01dc3a38 = _SI32(0x1DC3A38)   # @ 0x1dc3a38  literal 200 (0xc8) (arena-backed: shared native cell)
DAT_01dc3abc = _SI32(0x1DC3ABC)    # @ 0x1dc3abc (arena-backed: shared native cell)
_DAT_01dc39c0 = _SI32(0x1DC39C0)   # @ 0x1dc39c0  literal 0x15 (21) (arena-backed: shared native cell)
_DAT_01dc39c8 = _SI32(0x1DC39C8)   # @ 0x1dc39c8  literal 0x10 (arena-backed: shared native cell)
DAT_01dc39d0 = _SI32(0x1DC39D0)    # @ 0x1dc39d0  literal 5 (arena-backed: shared native cell)
_DAT_01dc3a40 = _F32()   # @ 0x1dc3a40  (float32, copied from 0x47a794)

# --- control flags (int32 literals) -------------------------------------------
DAT_00d88ea4 = _SI32(0xD88EA4)    # @ 0xd88ea4  literal 0 (arena-backed: shared native cell)
DAT_00d88ea8 = _SI32(0xD88EA8)    # @ 0xd88ea8  literal 0 (arena-backed: shared native cell)
DAT_00d88ee4 = _SI32(0xD88EE4)    # @ 0xd88ee4  literal 0 (arena-backed: shared native cell)
DAT_0068ca88 = _SI32(0x68CA88)    # @ 0x68ca88  literal 2 (arena-backed: shared native cell)
DAT_0068ca84 = _SI32(0x68CA84)    # @ 0x68ca84  literal 2 (arena-backed: shared native cell)
DAT_00d88ef4 = _SI32(0xD88EF4)    # @ 0xd88ef4  literal 0 (arena-backed: shared native cell)
DAT_00d88ef8 = _SI32(0xD88EF8)    # @ 0xd88ef8  literal 0 (arena-backed: shared native cell)
DAT_00d88ea0 = _SI32(0xD88EA0)    # @ 0xd88ea0  literal 2 (arena-backed: shared native cell)
_DAT_00d88eac = _SI32(0xD88EAC)   # @ 0xd88eac  literal 0x32 (50) (arena-backed: shared native cell)
DAT_00d88f08 = _SI32(0xD88F08)    # @ 0xd88f08  literal 0 (arena-backed: shared native cell)
DAT_00d88f10 = _SI32(0xD88F10)    # @ 0xd88f10  literal 0 (arena-backed: shared native cell)
DAT_00d88f18 = _SI32(0xD88F18)    # @ 0xd88f18  literal 0 (arena-backed: shared native cell)
DAT_00d88f04 = _SI32(0xD88F04)    # @ 0xd88f04  literal 0 (arena-backed: shared native cell)
DAT_00d88f0c = _SI32(0xD88F0C)    # @ 0xd88f0c  literal 0 (arena-backed: shared native cell)
DAT_00d88f14 = _SI32(0xD88F14)    # @ 0xd88f14  literal 0 (arena-backed: shared native cell)
DAT_00d8cb90 = _SI32(0xD8CB90)    # @ 0xd8cb90  <- 0x1dc3a4c (arena-backed: shared native cell)
DAT_00d8cb84 = _SI32(0xD8CB84)    # @ 0xd8cb84  <- 0x47a7a4 (arena-backed: shared native cell)
DAT_00d88eb0 = _SI32(0xD88EB0)    # @ 0xd88eb0  literal 1 (arena-backed: shared native cell)
_DAT_00d88eb4 = _SI32(0xD88EB4)   # @ 0xd88eb4  literal 0x32 (50) (arena-backed: shared native cell)
DAT_00d88eec = _SI32(0xD88EEC)    # @ 0xd88eec  literal 1 (arena-backed: shared native cell)
DAT_00d88ef0 = _SI32(0xD88EF0)    # @ 0xd88ef0  literal 1 (arena-backed: shared native cell)
DAT_00d88efc = _SI32(0xD88EFC)    # @ 0xd88efc  literal 2 (arena-backed: shared native cell)
DAT_00d88f00 = _SI32(0xD88F00)    # @ 0xd88f00  literal 1 (arena-backed: shared native cell)
DAT_0068ca80 = _SI32(0x68CA80)    # @ 0x68ca80  literal 1 (arena-backed: shared native cell)
DAT_01dc39c4 = _SI32(0x1DC39C4)    # @ 0x1dc39c4  literal 2 (arena-backed: shared native cell)

# --- .data source constants (UNRESOLVED values; zero placeholders) --------------
DAT_0047a4b0 = _I32()    # @ 0x47a4b0
DAT_0047a5d0 = _I32()    # @ 0x47a5d0
DAT_0047a7ac = _I32()    # @ 0x47a7ac
DAT_0047a7a8 = _I32()    # @ 0x47a7a8
DAT_0047a530 = _I32()    # @ 0x47a530
DAT_0047a7a4 = _I32()    # @ 0x47a7a4
_DAT_0047a794 = _F32()   # @ 0x47a794  (float32 constant)
DAT_0047a6d4 = _I32()    # @ 0x47a6d4
DAT_0047a79c = _I32()    # @ 0x47a79c
DAT_0047a73c = _I32()    # @ 0x47a73c
DAT_0047a7a0 = _I32()    # @ 0x47a7a0
DAT_0047a798 = _I32()    # @ 0x47a798
DAT_0047a518 = _I32()    # @ 0x47a518
DAT_01dc3a4c = _SI32(0x1DC3A4C)    # @ 0x1dc3a4c (arena-backed: shared native cell)
DAT_0047a790 = _I32()    # @ 0x47a790


def viscous_closure_step(param_1: int) -> None:
    """Mirror of 0x419a85..0x419cb6. param_1: int (native undefined4)."""
    # 0x419a8c-0x419b6d: straight-line initialisation block (order per
    # the Ghidra pseudocode; every store verified as a dword move in the
    # listing except the single float32 copy noted inline).
    _DAT_01dc39e4.value = DAT_0047a4b0.value      # 0x419a8c-0x419a92
    _DAT_01dc39ec.value = DAT_0047a5d0.value      # 0x419a95-0x419a9b
    _DAT_01dc39e0.value = DAT_0047a7ac.value      # 0x419a9e-0x419aa4
    _DAT_01dc39e8.value = DAT_0047a7a8.value      # 0x419aa7-0x419aad
    DAT_00d88ea4.value = 0                        # 0x419ab0-0x419ab3
    DAT_00d8cb94.value = DAT_0047a530.value       # 0x419ab6-0x419abc
    DAT_00d88ea8.value = 0                        # 0x419abf-0x419ac2
    DAT_00d8cb84.value = DAT_0047a7a4.value       # 0x419ac5-0x419acb
    DAT_00d88ee4.value = 0                        # 0x419ace-0x419ad1
    DAT_0068ca88.value = 2                        # 0x419ad1
    DAT_0068ca84.value = 2                        # 0x419ad1
    DAT_00d88ef4.value = 0                        # 0x419ad4-0x419ada
    DAT_00d88ef8.value = 0                        # 0x419ada-0x419ae0
    _DAT_01dc3a40.value = _f32(_DAT_0047a794.value)  # FLD/FST float 0x419ae0-0x419b18
    DAT_00d88ea0.value = 2                        # 0x419b1b
    _DAT_00d88eac.value = 0x32                    # 0x419b1b
    DAT_00d88f08.value = 0                        # 0x419b1e-0x419b27
    DAT_00d88f10.value = 0                        # 0x419b27-0x419b30
    DAT_00d88f18.value = 0                        # 0x419b30-0x419b36
    _DAT_01dc3904.value = DAT_0047a6d4.value      # 0x419b39-0x419b3f
    DAT_00d88f04.value = 0                        # 0x419b42-0x419b48
    DAT_00d88f0c.value = 0                        # 0x419b48-0x419b4e
    DAT_00d88f14.value = 0                        # 0x419b4e-0x419b54
    _DAT_01dc3920.value = DAT_0047a79c.value      # 0x419b57-0x419b5d
    _DAT_01dc390c.value = DAT_0047a73c.value      # 0x419b60-0x419b66
    DAT_01dc3918.value = DAT_0047a7a0.value       # 0x419b69-0x419b6f
    _DAT_01dc3908.value = DAT_0047a798.value      # 0x419b72-0x419b78
    _DAT_01dc39d4.value = 0                       # 0x419b7b-0x419b81
    _DAT_01dc3a68.value = DAT_0047a530.value      # 0x419b84-0x419b8a
    _DAT_01dc3ac4.value = DAT_0047a518.value      # 0x419b8d-0x419b93
    _DAT_01dc3a28.value = 0x52                    # 0x419b96
    _DAT_01dc3a20.value = 2                       # 0x419b96
    DAT_00d8cb90.value = DAT_01dc3a4c.value       # 0x419b99-0x419b9f
    _DAT_01dc3a00.value = 0x50                    # 0x419ba2
    _DAT_01dc3a04.value = 8                       # 0x419ba2
    _DAT_01dc3a24.value = 0x28                    # 0x419ba2
    _DAT_01dc3a14.value = 1                       # 0x419ba5
    _DAT_01dc3a18.value = 1                       # 0x419ba5
    _DAT_01dc3a38.value = 200                     # 0x419ba8 (MOV dword,0xc8)
    DAT_01dc3abc.value = DAT_0047a790.value       # 0x419bab-0x419bb1
    DAT_00d88eb0.value = 1                        # 0x419bb4
    _DAT_00d88eb4.value = 0x32                    # 0x419bb4
    _DAT_01dc39c0.value = 0x15                    # 0x419bb7
    DAT_00d88eec.value = 1                        # 0x419bba
    DAT_00d88ef0.value = 1                        # 0x419bba
    DAT_00d88efc.value = 2                        # 0x419bc0
    DAT_00d88f00.value = 1                        # 0x419bc0
    DAT_0068ca80.value = 1                        # 0x419bc3
    DAT_01dc39c4.value = 2                        # 0x419bc6
    _DAT_01dc39c8.value = 0x10                    # 0x419bc9
    DAT_01dc39d0.value = 5                        # 0x419bcc
    # 0x419bcf-0x419bd8: tail call viscous_closure_coefficients(param_1)
    # [cdecl: caller cleans; the SUB/ADD ESP,0x4 pair around it is alignment
    # only].
    viscous_closure_coefficients(param_1)
    return


# Backward-compatible alias: callers importing the raw export name keep working.
FUN_00419a85 = viscous_closure_step
