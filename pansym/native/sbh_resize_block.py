"""sbh_resize_block — small-block-heap in-place resize (VS CRT
_sbh_resize_block-style, Pansym98.exe @ 0x4712ec).

Native address range: 0x4712ec .. 0x4715e2 (exclusive end), 758 addresses,
54 basic blocks (Ghidra 12.2).
Native signature:  undefined FUN_004712ec()  [unknown]; body signature:
                   undefined4 FUN_004712ec(uint *param_1,int param_2,
                                            int param_3)
Frame:             EBP frame, 0xc locals; PUSH EBX/ESI/EDI
Globals touched:   none (all state via param_1 / the heap arena)
Calls:            -
Caller:           0x46fdc2 (HeapReAlloc slice, raw-pending)

What it does (literal, preserved from the raw translation):
  Resizes the allocated block at param_2 (an arena offset) to the request
  param_3, in place only.  uVar11 = (param_3 + 0x17) & ~0xf is the new
  size; uVar9 = (param_2 - param_1[3]) >> 0xf selects the 0x204-byte
  region; iVar4 = uVar9*0x204 + 0x144 + param_1[4] is that region's
  free-list header.  param_3' = [param_2-4]-1 is the old size; uVar12 =
  [param_2-8] is the trailing block size word.
  - Shrink (param_3' < uVar11): refuse when the trailing block is in use
    (uVar12 & 1) or too small; otherwise unlink the trailing block from
    its bin (updating the +4 count byte, the region bitmaps at +0x44 /
    +0xc4 and the param_1[0]/param_1[1] group bitmaps), carve the
    remainder back as a new free block with bin reinsertion, and store
    the new sizes ([param_2-4] = uVar11+1, [param_2+uVar11-8] = uVar11+1).
  - Grow (uVar11 < param_3'): possible only when the trailing block is
    free (uVar12 & 1) == 0; consumes it (same unlink/bin logic), reinserts
    the combined remainder, and stores the new sizes.
  Returns 1 on success, 0 when the resize cannot be done in place.

Translation notes:
- All state is raw-arena: `mem` is a bytearray and every pointer is an
  integer offset (UNRESOLVED global-address model; caller supplies the
  arena containing param_1, the region headers and the blocks).
- The 32-bit shifts/masks (0x80000000 >> (bin & 0x1f), bin >= 0x20 using
  the +0xc4 bitmap and param_1[1]) and the +0x3f bin clamp are kept
  instruction-literal.
- The pseudocode is complete for all 54 blocks and is followed line by
  line; the asm listing cross-checks (SAR ECX,0x4 bin math, TEST BL,0x1
  in-use bit, JLE/JG signed size compares).

Moved from the flat ``port_sync/FUN_004712ec.py`` to
``pansym/native/sbh_resize_block.py`` (deep-refactor step 6,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_004712ec.py`` is
now a module-alias transition shim resolving to this module
object.  NOTE: this module deliberately keeps its OWN copies
of the SBH cell mirrors (0x26c8450..0x26c8464 family) — the
polished sbh modules each carry per-module mirrors, and
unifying those bindings is a semantic change deferred to a
later evidence-backed pass (see docs/refactor/PROGRESS.md
step 6 note).
"""

U32 = 0xFFFFFFFF


def _u32(x: int) -> int:
    return x & 0xFFFFFFFF


def _s32(x: int) -> int:
    x &= U32
    return x - 0x100000000 if x >= 0x80000000 else x


def _r32(mem, off: int) -> int:
    return int.from_bytes(bytes(mem[off:off + 4]).ljust(4, b'\x00'),
                          'little')


def _w32(mem, off: int, v: int) -> None:
    mem[off:off + 4] = _u32(v).to_bytes(4, 'little')


def _r8(mem, off: int) -> int:
    return mem[off] if 0 <= off < len(mem) else 0


def _w8(mem, off: int, v: int) -> None:
    mem[off] = v & 0xFF


def sbh_resize_block(mem, param_1: int, param_2: int, param_3: int) -> int:
    """Mirror of 0x4712ec..0x4715e1.

    mem:     bytearray — arena holding param_1, region headers, blocks.
    param_1: int — heap descriptor offset (5 dwords; [0]/[1] group
             bitmaps, [3] region-base subtractand, [4] arena base).
    param_2: int — block offset (user payload).
    param_3: int — requested new size.
    Returns 1 (resized in place) or 0 (refused).
    """
    # 0x4712ec-0x471235: prologue and derived values
    uVar6 = _r32(mem, param_1 + 0x10)             # MOV EAX,[ECX+0x10]
    uVar11 = _u32((param_3 + 0x17) & 0xFFFFFFF0)  # LEA ESI,[EAX+0x17] ; AND
    uVar9 = _u32(param_2 - _r32(mem, param_1 + 0xC)) >> 0xF   # SUB ; SHR
    iVar4 = _u32(uVar9 * 0x204 + 0x144 + uVar6)   # IMUL 0x204 ; LEA +0x144
    iVar7 = _r32(mem, param_2 - 4)                # MOV ECX,[EDI-4]
    param_3 = _s32(_u32(iVar7 - 1))               # DEC ECX
    uVar12 = _r32(mem, _u32(iVar7 - 5) + param_2)  # MOV EBX,[ECX+EDI-4]
    iVar7 = _u32(iVar7 - 5) + param_2             # LEA EDI,[ECX+EDI-4]

    if param_3 < _s32(uVar11):
        # ---- shrink path (0x4712b9 region) ----
        # TEST BL,0x1 ; JNZ fail ; ADD EBX,ECX ; CMP ESI,EBX ; JG fail
        if (uVar12 & 1) != 0 or _s32(uVar12 + param_3) < _s32(uVar11):
            return 0
        local_c = _s32(_s32(uVar12) >> 4) - 1
        if 0x3F < local_c:
            local_c = 0x3F
        if _r32(mem, iVar7 + 4) == _r32(mem, iVar7 + 8):
            if local_c < 0x20:
                pcVar1 = local_c + 4 + uVar6
                uVar10 = _u32(~(0x80000000 >> (local_c & 0x1F)))
                puVar8 = uVar6 + 0x44 + uVar9 * 4
                _w32(mem, puVar8, _r32(mem, puVar8) & uVar10)
                _w8(mem, pcVar1, (_r8(mem, pcVar1) - 1) & 0xFF)
                if _r8(mem, pcVar1) == 0:
                    _w32(mem, param_1, _r32(mem, param_1) & uVar10)
            else:
                pcVar1 = local_c + 4 + uVar6
                uVar10 = _u32(~(0x80000000 >> ((local_c - 0x20) & 0x1F)))
                puVar8 = uVar6 + 0xC4 + uVar9 * 4
                _w32(mem, puVar8, _r32(mem, puVar8) & uVar10)
                _w8(mem, pcVar1, (_r8(mem, pcVar1) - 1) & 0xFF)
                if _r8(mem, pcVar1) == 0:
                    _w32(mem, param_1 + 4, _r32(mem, param_1 + 4) & uVar10)
        # unlink trailing block
        _w32(mem, _r32(mem, iVar7 + 8) + 4, _r32(mem, iVar7 + 4))
        _w32(mem, _r32(mem, iVar7 + 4) + 8, _r32(mem, iVar7 + 8))
        iVar7 = uVar12 + (param_3 - uVar11)
        if 0 < iVar7:
            uVar12 = (iVar7 >> 4) - 1
            iVar2 = param_2 - 4 + uVar11
            if 0x3F < uVar12:
                uVar12 = 0x3F
            iVar4 += uVar12 * 8
            _w32(mem, iVar2 + 4, _r32(mem, iVar4 + 4))
            _w32(mem, iVar2 + 8, iVar4)
            _w32(mem, iVar4 + 4, iVar2)
            _w32(mem, _r32(mem, iVar2 + 4) + 8, iVar2)
            if _r32(mem, iVar2 + 4) == _r32(mem, iVar2 + 8):
                cVar5 = _r8(mem, uVar12 + 4 + uVar6)
                _w8(mem, uVar12 + 4 + uVar6, (cVar5 + 1) & 0xFF)
                if uVar12 < 0x20:
                    if cVar5 == 0:
                        _w32(mem, param_1, _r32(mem, param_1)
                             | (0x80000000 >> (uVar12 & 0x1F)))
                    puVar8 = uVar6 + 0x44 + uVar9 * 4
                else:
                    if cVar5 == 0:
                        _w32(mem, param_1 + 4, _r32(mem, param_1 + 4)
                             | (0x80000000 >> ((uVar12 - 0x20) & 0x1F)))
                    puVar8 = uVar6 + 0xC4 + uVar9 * 4
                    uVar12 -= 0x20
                _w32(mem, puVar8, _r32(mem, puVar8)
                     | (0x80000000 >> (uVar12 & 0x1F)))
            piVar3 = param_2 - 4 + uVar11
            _w32(mem, piVar3, iVar7)
            _w32(mem, iVar7 - 4 + piVar3, iVar7)
        _w32(mem, param_2 - 4, uVar11 + 1)
        _w32(mem, param_2 - 8 + uVar11, uVar11 + 1)
    elif _s32(uVar11) < param_3:
        # ---- grow path (0x47149a region) ----
        param_3 = param_3 - uVar11
        _w32(mem, param_2 - 4, uVar11 + 1)
        piVar3 = param_2 - 4 + uVar11
        uVar10 = (param_3 >> 4) - 1
        _w32(mem, piVar3 - 4, uVar11 + 1)
        if 0x3F < uVar10:
            uVar10 = 0x3F
        if (uVar12 & 1) == 0:
            uVar11 = _s32(_s32(uVar12) >> 4) - 1
            if 0x3F < uVar11:
                uVar11 = 0x3F
            if _r32(mem, iVar7 + 4) == _r32(mem, iVar7 + 8):
                if uVar11 < 0x20:
                    pcVar1 = uVar11 + 4 + uVar6
                    uVar11b = _u32(~(0x80000000 >> (uVar11 & 0x1F)))
                    puVar8 = uVar6 + 0x44 + uVar9 * 4
                    _w32(mem, puVar8, _r32(mem, puVar8) & uVar11b)
                    _w8(mem, pcVar1, (_r8(mem, pcVar1) - 1) & 0xFF)
                    if _r8(mem, pcVar1) == 0:
                        _w32(mem, param_1, _r32(mem, param_1) & uVar11b)
                else:
                    pcVar1 = uVar11 + 4 + uVar6
                    uVar11b = _u32(~(0x80000000 >> ((uVar11 - 0x20) & 0x1F)))
                    puVar8 = uVar6 + 0xC4 + uVar9 * 4
                    _w32(mem, puVar8, _r32(mem, puVar8) & uVar11b)
                    _w8(mem, pcVar1, (_r8(mem, pcVar1) - 1) & 0xFF)
                    if _r8(mem, pcVar1) == 0:
                        _w32(mem, param_1 + 4,
                             _r32(mem, param_1 + 4) & uVar11b)
            _w32(mem, _r32(mem, iVar7 + 8) + 4, _r32(mem, iVar7 + 4))
            _w32(mem, _r32(mem, iVar7 + 4) + 8, _r32(mem, iVar7 + 8))
            param_3 = param_3 + uVar12
            uVar10 = (param_3 >> 4) - 1
            if 0x3F < uVar10:
                uVar10 = 0x3F
        iVar7 = iVar4 + uVar10 * 8
        _w32(mem, piVar3 + 4, _r32(mem, iVar4 + 4 + uVar10 * 8))
        _w32(mem, piVar3 + 8, iVar7)
        _w32(mem, iVar7 + 4, piVar3)
        _w32(mem, _r32(mem, piVar3 + 4) + 8, piVar3)
        if _r32(mem, piVar3 + 4) == _r32(mem, piVar3 + 8):
            cVar5 = _r8(mem, uVar10 + 4 + uVar6)
            _w8(mem, uVar10 + 4 + uVar6, (cVar5 + 1) & 0xFF)
            if uVar10 < 0x20:
                if cVar5 == 0:
                    _w32(mem, param_1, _r32(mem, param_1)
                         | (0x80000000 >> (uVar10 & 0x1F)))
                puVar8 = uVar6 + 0x44 + uVar9 * 4
            else:
                if cVar5 == 0:
                    _w32(mem, param_1 + 4, _r32(mem, param_1 + 4)
                         | (0x80000000 >> ((uVar10 - 0x20) & 0x1F)))
                puVar8 = uVar6 + 0xC4 + uVar9 * 4
                uVar10 -= 0x20
            _w32(mem, puVar8, _r32(mem, puVar8)
                 | (0x80000000 >> (uVar10 & 0x1F)))
        _w32(mem, piVar3, param_3)
        _w32(mem, param_3 - 4 + piVar3, param_3)
    return 1
