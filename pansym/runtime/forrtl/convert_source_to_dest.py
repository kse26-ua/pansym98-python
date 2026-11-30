"""convert_source_to_dest (FUN_0045ba60) — FORRTL typed-value conversion and
copy from a source descriptor into a destination buffer, in Pansym98.exe.

Native address range: 0x45ba60 .. 0x45bc2b (exclusive end), 459 addresses,
45 basic blocks (Ghidra 12.2, body range 0x45ba60-0x45bc2b).
Native signature:  undefined4 FUN_0045ba60(uint *param_1,uint param_2,
                   int param_3,byte *param_4)   [cdecl, plain RET]
Frame:            PUSH EBP; MOV EBP,ESP; PUSH EBX,ESI,EDI;
                  epilogue: POP EDI,ESI,EBX; POP EBP; RET
Caller:           FUN_00451020 (0x451020)
Calls:            store_word_unaligned (0x45bc80), load_word_unaligned
                  (0x45bc30), store_dword_unaligned (0x45bcf0),
                  FUN_0045d140 (0x45d140, raw — translated later in this
                  slice), one indirect call through the pointer table at
                  0x47b8f4

Globals touched (data section, modelled as module-level tables):
  DAT_0047B7B8  (0x47b7b8): int32 table indexed by param_1[2]; -1 = invalid
  PTR_FUN_0047B8F4 (0x47b8f4): code-pointer table indexed by
                  (table[param_1[2]] + cVar3 * 6)

Translation notes:
- Pointers are modelled as native addresses (ints) into the caller-provided
  raw-memory mapping `mem` (address -> byte). param_1 is a descriptor:
  dword [param_1] = source pointer, dword [param_1+8] = type index;
  param_3 is a descriptor base (byte at +0x110, flags at +0x11c); param_4
  is the destination buffer; param_2 is the transfer size in bytes.
- The data-section tables are modelled as injectable module-level lists;
  UNRESOLVED: their contents are not part of the exported code artifacts.
- Top-level gate (0x45ba6d-0x45ba78): type-index path only when
  (int)param_1[2] < 5 or > 0x11 (signed); otherwise the raw-copy path.
- Raw-copy path: flag [param_3+0x11c]&2 selects plain copy vs. the
  symmetric XOR "swap-copy" that reads *param_1 and writes param_4 through
  the EDI offset trick (iVar10 = param_4 - source); the plain side handles
  param_2 == 1 (byte), == 2 (load_word_unaligned + store_word_unaligned
  unaligned word pair), == 4 (alignment-checked dword via FUN_0045d140 /
  store_dword_unaligned), and the general MOVSD.REP + MOVSB.REP block copy.
- Type-index path: dispatch only for 0x19..0x1f or 0x28..0x30 (else
  return 0); NULL table entry means a direct copy from *param_1 (param_2
  == 4 or 8); otherwise the indirect fn(*param_1, 0, param_4) must return
  1.  Afterwards, when (flags&2) && cVar3 == 0 && 0 < param_2/2, the
  symmetric XOR byte swap runs over param_4 (the destination).
- Callee FUN_0045d140 is translated later in this export slice;
  it is imported lazily so this module stays importable out of order.


Moved from the flat ``port_sync/FUN_0045ba60.py`` to
``pansym/runtime/forrtl/convert_source_to_dest.py`` (deep-refactor step 17b,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_0045ba60.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations

import struct

from pansym.runtime.forrtl.convert_values import load_word_unaligned  # native 0x45bc30

# Data-section tables (see notes above).
DAT_0047B7B8 = [-1] * 0x40            # int32 table at 0x47b7b8
PTR_FUN_0047B8F4 = [None] * 0x200     # code-pointer table at 0x47b8f4


def _i32(x: int) -> int:
    """Wrap to signed 32-bit, modelling x86 32-bit register arithmetic."""
    x &= 0xFFFFFFFF
    return x - 0x100000000 if x & 0x80000000 else x


def _u32(x: int) -> int:
    """Wrap to unsigned 32-bit."""
    return x & 0xFFFFFFFF


def _r32(mem, addr: int) -> int:
    """Dword load (little-endian), unsigned value."""
    return struct.unpack_from("<I", mem, addr)[0]


def _w32(mem, addr: int, val: int) -> None:
    """Dword store (little-endian)."""
    struct.pack_into("<I", mem, addr, val & 0xFFFFFFFF)


def _r8(mem, addr: int) -> int:
    """Byte load."""
    return mem[addr] & 0xFF


def _w8(mem, addr: int, val: int) -> None:
    """Byte store."""
    mem[addr] = val & 0xFF


def _half(x: int) -> int:
    """Native (CDQ;SUB;SAR 1) halving: truncation toward zero for int32."""
    x = _i32(x)
    return _i32((x - (1 if x < 0 else 0)) >> 1)


def convert_source_to_dest(param_1: int, param_2: int, param_3: int,
                           param_4: int, mem) -> int:
    """Mirror of 0x45ba60..0x45bc29.

    param_1: native address of the source descriptor (dword [param_1] =
             source pointer, dword [param_1+8] = type index).
    param_2: unsigned dword transfer size in bytes (native ``uint``).
    param_3: native address of the format descriptor (byte at +0x110,
             flags dword at +0x11c).
    param_4: native address of the destination buffer.
    mem: raw memory mapping (address -> byte).
    Returns: 0 or 0x4000005f.
    """
    param_2 = _u32(param_2)

    # 0x45ba69-0x45ba6d: EAX = param_1[2] (uVar7)
    uVar7 = _r32(mem, param_1 + 8)

    # 0x45ba6e-0x45ba78: if ((int)uVar7 < 5) || (0x11 < (int)uVar7)
    if _i32(uVar7) < 5 or _i32(uVar7) > 0x11:
        # ---- type-index path ----
        # 0x45bb66-0x45bb77: range gate 0x19..0x1f or 0x28..0x30
        if (0x19 <= _i32(uVar7) <= 0x1F) or (0x28 <= _i32(uVar7) <= 0x30):
            # 0x45bb82-0x45bb8e: EAX = DAT_0047b7b8[uVar7]; cVar3 =
            #                    MOVSX(byte [param_3+0x110])
            tab = DAT_0047B7B8[uVar7]
            b = _r8(mem, param_3 + 0x110)
            cVar3 = b - 0x100 if b & 0x80 else b
            # 0x45bb8f-0x45bb9a: CMP EAX,-1; JNZ -> dispatch; else error
            if tab == -1:
                return 0x4000005F
            # 0x45bba2-0x45bbb0: EAX = PTR_FUN[tab + cVar3*6]; TEST; JZ ->
            #                    direct copy (0x45bbd3)
            fn = PTR_FUN_0047B8F4[tab + cVar3 * 6]
            puVar4 = _r32(mem, param_1)   # 0x45bba2: ECX = *param_1
            if fn is None:
                # 0x45bbd3-0x45bbdc: if param_2 == 4: *(dword*)param_4 = *puVar4
                if param_2 == 4:
                    _w32(mem, param_4, _r32(mem, puVar4))
                # 0x45bbde-0x45bbeb: else if param_2 == 8: copy two dwords
                elif param_2 == 8:
                    _w32(mem, param_4, _r32(mem, puVar4))
                    _w32(mem, param_4 + 4, _r32(mem, puVar4 + 4))
            else:
                # 0x45bbb6-0x45bbc4: CALL fn(puVar4, 0, param_4)
                iVar5 = fn(puVar4, 0, param_4, mem)
                # 0x45bbc7-0x45bbd0: CMP EAX,1; JZ -> post block
                if iVar5 != 1:
                    return 0x4000005F
            # 0x45bbed-0x45bbf7: post-dispatch symmetric swap over param_4,
            #   only when (flags&2) && cVar3 == 0 && 0 < (int)param_2/2
            if (struct.unpack_from("<I", mem, param_3 + 0x11C)[0] & 2) \
                    and cVar3 == 0 and 0 < _half(param_2):
                pbVar9 = param_4 + (param_2 - 1)
                iVar5 = 0
                # do-while (0x45bc0c-0x45bc17)
                while True:
                    # 0x45bc0c-0x45bc17
                    cl = _r8(mem, iVar5 + param_4)
                    dl = cl
                    dl = dl ^ _r8(mem, pbVar9)
                    cl = cl ^ dl
                    _w8(mem, iVar5 + param_4, cl)
                    cl = _r8(mem, pbVar9)
                    cl = cl ^ dl
                    iVar5 = iVar5 + 1
                    _w8(mem, pbVar9, cl)
                    pbVar9 = pbVar9 - 1
                    if not (iVar5 < _half(param_2)):
                        break
        # 0x45bc24-0x45bc29: XOR EAX,EAX; epilogue; RET
        return 0

    # ---- raw-copy path ----
    # 0x45ba79-0x45ba7d: TEST byte [param_3+0x11c],2; JZ 0x45bada (plain)
    if (struct.unpack_from("<I", mem, param_3 + 0x11C)[0] & 2) == 0:
        # ---- plain copy ----
        # 0x45bada-0x45bae4: if param_2 == 1: *param_4 = *(byte*)*param_1
        if param_2 == 1:
            _w8(mem, param_4, _r8(mem, _r32(mem, param_1)))
            return 0
        # 0x45bae7-0x45baf6: DEC/SUB chain: 1 (done), 2 (-> 0x45bb3a),
        #                    4 (-> 0x45bb04), else block copy (0x45bb04
        #                    tail after the two REP loops)
        if param_2 == 2:
            # 0x45bb3a-0x45bb53: uVar6 = load_word_unaligned(*param_1);
            #                    store_word_unaligned(param_4, uVar6)
            from pansym.runtime.forrtl.convert_values import store_word_unaligned  # native 0x45bc80
            uVar6 = load_word_unaligned(_r32(mem, param_1), mem)
            store_word_unaligned(param_4, uVar6, mem)
            return 0
        if param_2 != 4:
            # 0x45bb04-0x45bb26: dword block copy then byte tail
            pbVar9 = _r32(mem, param_1)
            dst = param_4
            uVar7 = param_2 >> 2
            while uVar7 != 0:
                _w32(mem, dst, _r32(mem, pbVar9))
                pbVar9 = pbVar9 + 4
                dst = dst + 4
                uVar7 = uVar7 - 1
            rem = param_2 & 3
            while rem != 0:
                _w8(mem, dst, _r8(mem, pbVar9))
                pbVar9 = pbVar9 + 1
                dst = dst + 1
                rem = rem - 1
            return 0
        # 0x45bb04-0x45bb34: param_2 == 4, alignment-checked dword copy
        puVar4 = _r32(mem, param_1)
        if (puVar4 & 3) == 0:
            uVar6 = _r32(mem, puVar4)
        else:
            # UNRESOLVED-until-exported: callee 0x45d140 translated later
            # in this export slice; lazy import keeps this module loadable.
            from pansym.runtime.forrtl.unaligned_dword_load import FUN_0045d140  # native 0x45d140 (raw)
            uVar6 = FUN_0045d140(puVar4, mem)
        if (param_4 & 3) == 0:
            _w32(mem, param_4, uVar6)
            return 0
        from pansym.runtime.forrtl.convert_values import store_dword_unaligned  # native 0x45bcf0
        store_dword_unaligned(param_4, uVar6, mem)
        return 0

    # ---- flag-set raw-copy path (0x45ba7e+) ----
    # 0x45ba80-0x45ba84: ESI = *param_1 (pbVar9)
    pbVar9 = _r32(mem, param_1)
    # 0x45ba85-0x45ba96: if param_2 == 1: *param_4 = *pbVar9; return 0
    if param_2 == 1:
        _w8(mem, param_4, _r8(mem, pbVar9))
        return 0
    # 0x45baa2-0x45babc: symmetric XOR swap-copy from source to dest
    iVar5 = _half(param_2)
    if 0 < iVar5:
        pbVar8 = pbVar9 + (param_2 - 1)
        iVar10 = _i32(param_4 - pbVar9)   # EDI offset trick (SUB EDI,ESI)
        # do-while (0x45babc-0x45bad6)
        while True:
            # 0x45babc-0x45bac7
            bVar1 = _r8(mem, pbVar9)
            bVar2 = _r8(mem, pbVar8)
            cl = bVar2
            al = bVar1
            cl = cl ^ al          # CL = b2 ^ b1
            al = al ^ cl          # AL = b1 ^ (b2^b1) = b2
            _w8(mem, pbVar9 + iVar10, al)      # dest[lo] = b2
            al = _r8(mem, pbVar8)              # reload source high byte
            al = al ^ cl                       # AL = b2 ^ b2 ^ b1 = b1
            pbVar9 = pbVar9 + 1
            _w8(mem, pbVar8 + iVar10, al)      # dest[hi] = b1
            pbVar8 = pbVar8 - 1
            iVar5 = iVar5 - 1
            if iVar5 == 0:
                break
        return 0
    # 0x45bc24-0x45bc29: fallthrough return 0
    return 0


# Backward-compat alias: callers import the raw name.
FUN_0045ba60 = convert_source_to_dest
