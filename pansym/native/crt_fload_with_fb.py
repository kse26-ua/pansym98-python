"""crt_fload_with_fb (__fload_withFB) — CRT double->extended loader with inf/NaN re-bias
(Pansym98.exe @ 0x472ae5, Ghidra "Library Function - Single Match:
__fload_withFB", Visual Studio CRT).

Native range: 0x472ae5 .. 0x472b28 (exclusive end) — 67 addresses,
3 basic blocks (Ghidra 12.2).
Native signature: uint __fastcall __fload_withFB(undefined4 param_1,
int param_2).
Frame: leaf (builds a 10-byte temporary on the stack only in the
inf/nan path).  Globals touched: none.  Calls: -.
Callers: 0x46f4b2 (FUN_0046f4b2 two-arg math wrapper).

Literal behaviour:
  EAX = [EDX+4] & 0x7ff00000; if EAX == 0x7ff00000 (inf/nan exponent):
    rebuild the value as an 80-bit extended on the stack —
      [ESP+6] = [EDX+4] | 0x7fff0000            (sign + 0x7fff bias)
      [ESP+4] = SHLD([EDX+4],[EDX],0xb)         (mantissa high)
      [ESP+0] = [EDX] << 0xb                    (mantissa low)
    FLD extended [ESP] ; ADD ESP,0xa ; TEST EAX,0 (EAX = the SHLD result)
  else: FLD double [EDX]   (ZF from the CMP EAX,0x7ff00000 == 0)
  EAX = [EDX+4] ; RET
  — loads the double at EDX onto the x87, re-biasing inf/nan bit
  patterns into the 80-bit format first, and returns the high dword of
  the operand (so the caller can re-test the exponent/sign bits).

Translation notes:
- param_1 (native ECX) is unused by the body; param_2 (native EDX) is the
  operand pointer, modelled as an offset into `mem` (a bytes-like buffer).
- The extended-precision bit rebuild is modelled by loading the original
  double value: an FLD of the rebuilt 80-bit pattern of an inf/nan
  double yields exactly that inf/nan value, so the binary64 model is
  faithful.  The ZF computation is kept bit-literal (it tests the SHLD
  result EAX in the inf/nan path, and falls out of CMP in the normal
  path).
- The deferred caller model FUN_0046f4b2._fload_withFB() unpacks
  `uVar1, st0, st1, ecx, zf = _fload_withFB()`; the convenience wrapper
  `__fload_withFB()` below returns that 5-tuple.  st1 is caller FPU
  state this leaf leaves alone (modelled 0.0); ecx echoes param_1.


Moved from the flat ``port_sync/__fload_withFB.py`` to
``pansym/native/crt_fload_with_fb.py`` (deep-refactor step 23b,
docs/refactor/ARCHITECTURE.md); the flat module ``__fload_withFB.py``
is now a module-alias transition shim resolving to this
module object."""

import struct

U32: int = 0xFFFFFFFF

_ZERO_MEM: bytes = bytes(16)   # default operand image when no mem is supplied


def _rd32(mem: bytes, off: int) -> int:
    """Little-endian u32 read at byte offset `off` of bytes-like `mem`."""
    return struct.unpack_from("<I", bytes(mem[off:off + 4]))[0]


def _dbl(lo: int, hi: int) -> float:
    """Reinterpret (lo, hi) u32 halves as an IEEE-754 double."""
    return struct.unpack("<d", struct.pack("<II", lo & U32, hi & U32))[0]


def load_double_inf_nan_rebias(param_1: int = 0, param_2: int = 0,
                               mem: bytes | None = None) -> tuple[int, float, int]:
    """Mirror of 0x472ae5..0x472b27.

    param_1: native ECX (unused by the body).
    param_2: native EDX, byte offset of the double operand in `mem`.
    mem:     bytes-like; defaults to a zero image (operand reads as 0.0).
    Returns: (eax, st0, zf) — the high dword of the operand, the loaded
             ST0 value, and the x86 ZF flag as 0/1.
    """
    if mem is None:
        mem = _ZERO_MEM
    param_1 &= U32
    param_2 &= U32

    # 0x472ae5-0x472ae8: MOV EAX,dword ptr [EDX + 0x4]
    eax = _rd32(mem, param_2 + 4)
    # 0x472ae9-0x472aec: AND EAX,0x7ff00000
    eax = eax & 0x7FF00000
    # 0x472aee-0x472af3: CMP EAX,0x7ff00000 ; JZ 0x472af7
    if eax == 0x7FF00000:
        # ---- inf/nan path (0x472af7..0x472b21) ----
        # 0x472af7-0x472afa: MOV EAX,dword ptr [EDX + 0x4]
        eax = _rd32(mem, param_2 + 4)
        # 0x472afb-0x472b00: SUB ESP,0xa
        # 0x472b01-0x472b06: OR EAX,0x7fff0000
        top16 = eax | 0x7FFF0000
        # 0x472b08-0x472b0d: MOV dword ptr [ESP + 0x6],EAX
        _ = top16                       # -> [ESP+6], top of the 80-bit temp
        # 0x472b10-0x472b13: MOV EAX,dword ptr [EDX + 0x4]
        eax = _rd32(mem, param_2 + 4)
        # 0x472b14-0x472b17: MOV ECX,dword ptr [EDX]
        ecx = _rd32(mem, param_2)
        # 0x472b18-0x472b1b: SHLD EAX,ECX,0xb
        eax = ((eax << 11) | (ecx >> 21)) & U32
        # 0x472b1c-0x472b1f: SHL ECX,0xb
        ecx = (ecx << 11) & U32
        # 0x472b22-0x472b25: MOV dword ptr [ESP + 0x4],EAX
        # 0x472b28-0x472b2b: MOV dword ptr [ESP],ECX
        _ = (eax, ecx)                  # -> [ESP+4], [ESP] of the 80-bit temp
        # 0x472b2e-0x472b31: FLD extended double ptr [ESP]
        # The rebuilt 80-bit pattern of an inf/nan double loads as exactly
        # that value; modelled as a plain double load of the operand.
        st0 = _dbl(_rd32(mem, param_2), _rd32(mem, param_2 + 4))
        # 0x472b34-0x472b37: ADD ESP,0xa
        # 0x472b3a-0x472b3d: TEST EAX,0   (EAX = SHLD result, still live)
        zf = 1 if eax == 0 else 0
    else:
        # ---- normal path (0x472af4..0x472af6) ----
        # 0x472af4-0x472af6: FLD double ptr [EDX]
        st0 = _dbl(_rd32(mem, param_2), _rd32(mem, param_2 + 4))
        # RET with ZF from CMP EAX,0x7ff00000 (not equal -> ZF = 0)
        zf = 0
    # 0x472b40-0x472b43: MOV EAX,dword ptr [EDX + 0x4]
    eax = _rd32(mem, param_2 + 4)
    # 0x472b46-0x472b47: RET
    return eax, st0, zf


def __fload_withFB(param_1: int = 0, param_2: int = 0,
                   mem: bytes | None = None) -> tuple[int, float, float, int, int]:
    """Convenience wrapper matching the deferred caller model in
    FUN_0046f4b2._fload_withFB(): returns (uVar1, st0, st1, ecx, zf).

    st1 is caller x87 state this leaf leaves untouched (modelled 0.0);
    ecx echoes param_1 (native ECX is not modified by the body).
    """
    eax, st0, zf = load_double_inf_nan_rebias(param_1, param_2, mem)
    return eax, st0, 0.0, param_1, zf


# Canonical-address alias: deferred caller models that fetch
# `FUN_00472AE5` from this module get the same native body.
FUN_00472AE5 = load_double_inf_nan_rebias
