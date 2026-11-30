"""crt_memmove — overlap-aware block copy
(Pansym98.exe @ 0x474ed0; MSVCRT memmove shape).

Native address range: 0x474ed0 .. 0x475205 (exclusive end), 664 addresses,
63 basic blocks (Ghidra 12.2).
Native signature:  undefined FUN_00474ed0()  [unknown]; Ghidra body
                   signature: undefined4 *FUN_00474ed0(undefined4 *param_1,
                   undefined4 *param_2,uint param_3)  [__cdecl]
Frame:            PUSH EBP; MOV EBP,ESP; PUSH EDI; PUSH ESI; ... POP ESI;
                  POP EDI; LEAVE; RET
Globals touched:  none (operates purely on the passed buffers)
Calls:            - (all control flow via switch jump tables:
                  forward tables 0x475018/0x474f30/0x475028/0x474fac,
                  backward tables 0x4751b0/0x4750b8/0x475160)
Callers:          0x46fdc2, 0x4703da

What it does (literal):
  Overlap-aware block copy (CRT memmove shape):
    - Backward (high-to-low) copy iff src < dest < src+count;
      the walking pointers start at base+count-4 (last dword) and move
      down.  Otherwise a forward (low-to-high) copy; walking pointers
      start at the buffer bases and move up.
    - Each direction aligns the destination with a 1..3 byte head copy
      (skipped when already aligned), then a MOVSD.REP dword loop for
      count >= 8, then Duff's-device switch tails: a 1..7 dword switch
      (fall-through chain 7..1) and a 0..3 byte tail switch.
  Returns dest (the destination pointer) in every path.

Translation notes:
  - The jump tables are modelled as the switch fall-through chains Ghidra
    recovered; entry index = the switch value, cases execute from the
    matched label down through case 1, then the shared advance.
  - Backward byte tails read/write at pointer+3,+2,+1 (end-relative); the
    dword loops copy first, then step the pointers (backward: -4;
    forward: +4), exactly matching MOVSD.REP with STD/CLD semantics.
  - dest/src are native addresses (u32); `mem` is the flat image.
  - The RET at 0x474f01/0x474f06 (forward byte-tail returns) and the
    corresponding backward returns all return [EBP+8] == original dest.
  - FUN_00475d40 (0x475d40) is the byte-identical twin of this function
    with relocated jump tables (0x475e88/0x475da0/0x475e98/0x475e1c fwd,
    0x476020/0x475fd0/0x475f28 bwd); its Python translation is the same
    code with the module name changed.


Moved from the flat ``port_sync/FUN_00474ed0.py`` to
``pansym/native/crt_memmove.py`` (deep-refactor step 29i,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_00474ed0.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations

from typing import MutableMapping, Optional


def _u32(x: int) -> int:
    """Wrap to unsigned 32-bit, modelling x86 32-bit register arithmetic."""
    return x & 0xFFFFFFFF


def _r32(mem: MutableMapping[int, int], a: int) -> int:
    a &= 0xFFFFFFFF
    return (mem[a] | (mem[a + 1] << 8) | (mem[a + 2] << 16)
            | (mem[a + 3] << 24)) & 0xFFFFFFFF


def _w32(mem: MutableMapping[int, int], a: int, v: int) -> None:
    v &= 0xFFFFFFFF
    mem[a] = v & 0xFF
    mem[a + 1] = (v >> 8) & 0xFF
    mem[a + 2] = (v >> 16) & 0xFF
    mem[a + 3] = (v >> 24) & 0xFF


def crt_memmove(dest: int, src: int, count: int,
                mem: Optional[MutableMapping[int, int]] = None) -> int:
    """Mirror of 0x474ed0..0x475204.

    dest:  int (u32) — native `undefined4 *param_1` (destination).
    src:   int (u32) — native `undefined4 *param_2` (source).
    count: int (u32) — native `uint param_3` (byte count).
    Returns: int (u32) — dest.
    """
    if mem is None:
        raise ValueError("UNRESOLVED: crt_memmove needs `mem` for the "
                         "source/destination buffers")
    dest = _u32(dest)
    src = _u32(src)
    count = _u32(count)

    # 0x474ed0-0x474ee3: ESI=src; ECX=count; EDI=dest;
    #                    EAX=ECX+ESI; CMP EDI,ESI; JBE 0x474ef0 (fwd);
    #                    CMP EDI,EAX; JC 0x475068 (bwd)
    if src < dest and dest < _u32(src + count):
        # ==================== BACKWARD COPY (0x475068) ====================
        # 0x475068-0x47506f: ESI=ECX+ESI-4; EDI=ECX+EDI-4 (last dwords)
        src = _u32(count - 4 + src)
        dst_cursor = _u32(count - 4 + dest)
        # 0x475071-0x475073: TEST EDI,3; JNZ 0x47509c (unaligned)
        if (dst_cursor & 3) == 0:
            # 0x475075-0x47507b: SHR ECX,2 (dword_count); AND EDX,3 (count);
            #                    CMP ECX,8; JC 0x475090 (dword tail)
            dword_count = count >> 2
            count = count & 3
            if dword_count > 7:
                # 0x475081-0x475083: STD ; MOVSD.REP ES:EDI,ESI ; CLD
                # (copy-first-then-step, pointers move down)
                while dword_count != 0:
                    _w32(mem, dst_cursor, _r32(mem, src))
                    src = _u32(src - 4)
                    dst_cursor = _u32(dst_cursor - 4)
                    dword_count = dword_count - 1
                # 0x475085: JMP dword [EDX*4 + 0x4751b0] (byte tail)
                if count == 0:
                    return dest
                # switchD_00475087_caseD_1/2/3 (backward byte tail)
                mem[(dst_cursor + 3) & 0xFFFFFFFF] = \
                    mem[(src + 3) & 0xFFFFFFFF]
                if count == 1:
                    return dest
                mem[(dst_cursor + 2) & 0xFFFFFFFF] = \
                    mem[(src + 2) & 0xFFFFFFFF]
                if count == 2:
                    return dest
                mem[(dst_cursor + 1) & 0xFFFFFFFF] = \
                    mem[(src + 1) & 0xFFFFFFFF]
                return dest
        else:
            # 0x47509c..: switch(count) 0..3 -> byte tail; default below
            if count < 4:
                # JMP dword [ECX*4 + 0x4751b0] with count 0..3
                if count == 0:
                    # switchD_00475087_caseD_0
                    return dest
                mem[(dst_cursor + 3) & 0xFFFFFFFF] = \
                    mem[(src + 3) & 0xFFFFFFFF]
                if count == 1:
                    return dest
                mem[(dst_cursor + 2) & 0xFFFFFFFF] = \
                    mem[(src + 2) & 0xFFFFFFFF]
                if count == 2:
                    return dest
                mem[(dst_cursor + 1) & 0xFFFFFFFF] = \
                    mem[(src + 1) & 0xFFFFFFFF]
                return dest
            # 0x4750a0-0x4750ab: EAX=EDI; EDX=3; CMP ECX,4; JC 0x4750b4
            #                    (count<4 handled above); AND EAX,3;
            #                    SUB ECX,EAX (dword_count = count-(EDI&3));
            #                    JMP dword [EAX*4 + 0x4750b8]
            dword_count = _u32(count - (dst_cursor & 3))
            dst_align = dst_cursor & 3
            if dst_align == 1:
                # 0x4750b8: AND EDX,ECX (count = dword_count & 3);
                #          byte [EDI+3] = [ESI+3]; ESI/EDI -= 1;
                #          SHR ECX,2 (dword_count >>= 2)
                count = dword_count & 3
                mem[(dst_cursor + 3) & 0xFFFFFFFF] = \
                    mem[(src + 3) & 0xFFFFFFFF]
                dword_count = dword_count >> 2
                src = _u32(src - 1)
                dst_cursor = _u32(dst_cursor - 1)
                if dword_count > 7:
                    while dword_count != 0:
                        _w32(mem, dst_cursor, _r32(mem, src))
                        src = _u32(src - 4)
                        dst_cursor = _u32(dst_cursor - 4)
                        dword_count = dword_count - 1
                    if count == 0:
                        return dest
                    mem[(dst_cursor + 3) & 0xFFFFFFFF] = \
                        mem[(src + 3) & 0xFFFFFFFF]
                    if count == 1:
                        return dest
                    mem[(dst_cursor + 2) & 0xFFFFFFFF] = \
                        mem[(src + 2) & 0xFFFFFFFF]
                    if count == 2:
                        return dest
                    mem[(dst_cursor + 1) & 0xFFFFFFFF] = \
                        mem[(src + 1) & 0xFFFFFFFF]
                    return dest
                # break -> shared backward dword tail below
            elif dst_align == 2:
                # 0x4750cc: bytes [EDI+3],[EDI+2] = [ESI+3],[ESI+2];
                #           ESI/EDI -= 2; SHR ECX,2
                count = dword_count & 3
                mem[(dst_cursor + 3) & 0xFFFFFFFF] = \
                    mem[(src + 3) & 0xFFFFFFFF]
                dword_count = dword_count >> 2
                mem[(dst_cursor + 2) & 0xFFFFFFFF] = \
                    mem[(src + 2) & 0xFFFFFFFF]
                src = _u32(src - 2)
                dst_cursor = _u32(dst_cursor - 2)
                if dword_count > 7:
                    while dword_count != 0:
                        _w32(mem, dst_cursor, _r32(mem, src))
                        src = _u32(src - 4)
                        dst_cursor = _u32(dst_cursor - 4)
                        dword_count = dword_count - 1
                    if count == 0:
                        return dest
                    mem[(dst_cursor + 3) & 0xFFFFFFFF] = \
                        mem[(src + 3) & 0xFFFFFFFF]
                    if count == 1:
                        return dest
                    mem[(dst_cursor + 2) & 0xFFFFFFFF] = \
                        mem[(src + 2) & 0xFFFFFFFF]
                    if count == 2:
                        return dest
                    mem[(dst_cursor + 1) & 0xFFFFFFFF] = \
                        mem[(src + 1) & 0xFFFFFFFF]
                    return dest
                # break -> shared backward dword tail below
            elif dst_align == 3:
                # 0x4750e0: bytes [EDI+3],[EDI+2],[EDI+1] = src likewise;
                #           ESI/EDI -= 3; SHR ECX,2; no break (last case)
                count = dword_count & 3
                mem[(dst_cursor + 3) & 0xFFFFFFFF] = \
                    mem[(src + 3) & 0xFFFFFFFF]
                mem[(dst_cursor + 2) & 0xFFFFFFFF] = \
                    mem[(src + 2) & 0xFFFFFFFF]
                dword_count = dword_count >> 2
                mem[(dst_cursor + 1) & 0xFFFFFFFF] = \
                    mem[(src + 1) & 0xFFFFFFFF]
                src = _u32(src - 3)
                dst_cursor = _u32(dst_cursor - 3)
                if dword_count > 7:
                    while dword_count != 0:
                        _w32(mem, dst_cursor, _r32(mem, src))
                        src = _u32(src - 4)
                        dst_cursor = _u32(dst_cursor - 4)
                        dword_count = dword_count - 1
                    if count == 0:
                        return dest
                    mem[(dst_cursor + 3) & 0xFFFFFFFF] = \
                        mem[(src + 3) & 0xFFFFFFFF]
                    if count == 1:
                        return dest
                    mem[(dst_cursor + 2) & 0xFFFFFFFF] = \
                        mem[(src + 2) & 0xFFFFFFFF]
                    if count == 2:
                        return dest
                    mem[(dst_cursor + 1) & 0xFFFFFFFF] = \
                        mem[(src + 1) & 0xFFFFFFFF]
                    return dest
                # fall out of inner switch -> shared backward dword tail
            # else dst_align == 0 unreachable: (dst_cursor & 3) != 0 here
        # ---- shared backward dword Duff tail (0x475090 via 0x475160) ----
        # switch(dword_count): cases 7..1 fall through; case m copies
        # dst_cursor[m - dword_count] = src[m - dword_count] (dword
        # indices), i.e. dwords at indices 0,-1,...,-(dword_count-1);
        # then both pointers -= dword_count
        if dword_count != 0:
            for _m in range(dword_count, 0, -1):
                _idx = (_m - dword_count) * 4
                _w32(mem, _u32(dst_cursor + _idx),
                     _r32(mem, _u32(src + _idx)))
            src = _u32(src - dword_count * 4)
            dst_cursor = _u32(dst_cursor - dword_count * 4)
        # ---- backward byte tail (0x4751b0 table on count) ----
        if count == 0:
            return dest
        mem[(dst_cursor + 3) & 0xFFFFFFFF] = mem[(src + 3) & 0xFFFFFFFF]
        if count == 1:
            return dest
        mem[(dst_cursor + 2) & 0xFFFFFFFF] = mem[(src + 2) & 0xFFFFFFFF]
        if count == 2:
            return dest
        mem[(dst_cursor + 1) & 0xFFFFFFFF] = mem[(src + 1) & 0xFFFFFFFF]
        return dest

    # ==================== FORWARD COPY (0x474ef0) ====================
    # 0x474ee5-0x474ef0: MOV EAX,[EBP+8] (dest); POP ESI; POP EDI;
    #                    (path fall-through into the forward entry)
    dst_cursor = dest
    # 0x474ef0-0x474ef5: TEST EDI,3; JNZ 0x474f0c (unaligned)
    if (dest & 3) == 0:
        # 0x474ef7-0x474efd: SHR ECX,2 (dword_count); AND EDX,3 (count);
        #                    CMP ECX,8; JC 0x474f2c (dword tail)
        dword_count = count >> 2
        count = count & 3
        if dword_count > 7:
            # 0x474eff-0x474f01: MOVSD.REP ES:EDI,ESI (upward, CLD)
            while dword_count != 0:
                _w32(mem, dst_cursor, _r32(mem, src))
                src = _u32(src + 4)
                dst_cursor = _u32(dst_cursor + 4)
                dword_count = dword_count - 1
            # 0x474f03: JMP dword [EDX*4 + 0x475018] (forward byte tail)
            if count == 0:
                return dest
            mem[dst_cursor] = mem[src]
            if count == 1:
                return dest
            mem[(dst_cursor + 1) & 0xFFFFFFFF] = mem[(src + 1) & 0xFFFFFFFF]
            if count == 2:
                return dest
            mem[(dst_cursor + 2) & 0xFFFFFFFF] = mem[(src + 2) & 0xFFFFFFFF]
            return dest
    else:
        # 0x474f0c..: switch(count) 0..3 -> byte tail; default below
        if count < 4:
            # JMP dword [ECX*4 + 0x475018] with count 0..3
            if count == 0:
                # switchD_00474f05_caseD_0
                return dest
            mem[dst_cursor] = mem[src]
            if count == 1:
                return dest
            mem[(dst_cursor + 1) & 0xFFFFFFFF] = mem[(src + 1) & 0xFFFFFFFF]
            if count == 2:
                return dest
            mem[(dst_cursor + 2) & 0xFFFFFFFF] = mem[(src + 2) & 0xFFFFFFFF]
            return dest
        # 0x474f0e-0x474f19: EAX=EDI; EDX=3; SUB ECX,4; JC 0x474f24
        #                    (count<4 handled above); AND EAX,3;
        #                    ADD ECX,EAX (dword_count = count-4+(dest&3));
        #                    JMP dword [EAX*4 + 0x474f30]
        dword_count = _u32((count - 4) + (dest & 3))
        dst_align = dest & 3
        if dst_align == 1:
            # 0x474f30: bytes [EDI],[EDI+1],[EDI+2] = [ESI],[ESI+1],[ESI+2];
            #           ESI/EDI += 3; AND EDX,ECX (count = dword_count & 3);
            #           SHR ECX,2
            count = dword_count & 3
            mem[dst_cursor] = mem[src]
            mem[(dst_cursor + 1) & 0xFFFFFFFF] = mem[(src + 1) & 0xFFFFFFFF]
            dword_count = dword_count >> 2
            mem[(dst_cursor + 2) & 0xFFFFFFFF] = mem[(src + 2) & 0xFFFFFFFF]
            src = _u32(src + 3)
            dst_cursor = _u32(dest + 3)
            if dword_count > 7:
                while dword_count != 0:
                    _w32(mem, dst_cursor, _r32(mem, src))
                    src = _u32(src + 4)
                    dst_cursor = _u32(dst_cursor + 4)
                    dword_count = dword_count - 1
                if count == 0:
                    return dest
                mem[dst_cursor] = mem[src]
                if count == 1:
                    return dest
                mem[(dst_cursor + 1) & 0xFFFFFFFF] = \
                    mem[(src + 1) & 0xFFFFFFFF]
                if count == 2:
                    return dest
                mem[(dst_cursor + 2) & 0xFFFFFFFF] = \
                    mem[(src + 2) & 0xFFFFFFFF]
                return dest
            # break -> shared forward dword tail below
        elif dst_align == 2:
            # 0x474f44: bytes [EDI],[EDI+1] = [ESI],[ESI+1]; ESI/EDI += 2;
            #           AND EDX,ECX; SHR ECX,2
            count = dword_count & 3
            mem[dst_cursor] = mem[src]
            dword_count = dword_count >> 2
            mem[(dst_cursor + 1) & 0xFFFFFFFF] = mem[(src + 1) & 0xFFFFFFFF]
            src = _u32(src + 2)
            dst_cursor = _u32(dest + 2)
            if dword_count > 7:
                while dword_count != 0:
                    _w32(mem, dst_cursor, _r32(mem, src))
                    src = _u32(src + 4)
                    dst_cursor = _u32(dst_cursor + 4)
                    dword_count = dword_count - 1
                if count == 0:
                    return dest
                mem[dst_cursor] = mem[src]
                if count == 1:
                    return dest
                mem[(dst_cursor + 1) & 0xFFFFFFFF] = \
                    mem[(src + 1) & 0xFFFFFFFF]
                if count == 2:
                    return dest
                mem[(dst_cursor + 2) & 0xFFFFFFFF] = \
                    mem[(src + 2) & 0xFFFFFFFF]
                return dest
            # break -> shared forward dword tail below
        elif dst_align == 3:
            # 0x474f58: byte [EDI] = [ESI]; ESI/EDI += 1; AND EDX,ECX;
            #           SHR ECX,2; no break (last case)
            count = dword_count & 3
            mem[dst_cursor] = mem[src]
            src = _u32(src + 1)
            dword_count = dword_count >> 2
            dst_cursor = _u32(dest + 1)
            if dword_count > 7:
                while dword_count != 0:
                    _w32(mem, dst_cursor, _r32(mem, src))
                    src = _u32(src + 4)
                    dst_cursor = _u32(dst_cursor + 4)
                    dword_count = dword_count - 1
                if count == 0:
                    return dest
                mem[dst_cursor] = mem[src]
                if count == 1:
                    return dest
                mem[(dst_cursor + 1) & 0xFFFFFFFF] = \
                    mem[(src + 1) & 0xFFFFFFFF]
                if count == 2:
                    return dest
                mem[(dst_cursor + 2) & 0xFFFFFFFF] = \
                    mem[(src + 2) & 0xFFFFFFFF]
                return dest
            # fall out of inner switch -> shared forward dword tail
        # else dst_align == 0 unreachable: (dest & 3) != 0 in this branch
    # ---- shared forward dword Duff tail (0x474f2c via 0x475028) ----
    # switch(dword_count): cases 7..1 fall through; case m copies
    # dst_cursor[dword_count - m] = src[dword_count - m] (dword indices),
    # i.e. dwords at indices 0..dword_count-1 ascending; then both
    # pointers += dword_count
    if dword_count != 0:
        for _m in range(dword_count, 0, -1):
            _idx = (dword_count - _m) * 4
            _w32(mem, _u32(dst_cursor + _idx), _r32(mem, _u32(src + _idx)))
        src = _u32(src + dword_count * 4)
        dst_cursor = _u32(dst_cursor + dword_count * 4)
    # ---- forward byte tail (0x475018 table on count) ----
    if count == 0:
        return dest
    mem[dst_cursor] = mem[src]
    if count == 1:
        return dest
    mem[(dst_cursor + 1) & 0xFFFFFFFF] = mem[(src + 1) & 0xFFFFFFFF]
    if count == 2:
        return dest
    mem[(dst_cursor + 2) & 0xFFFFFFFF] = mem[(src + 2) & 0xFFFFFFFF]
    return dest


# Import-contract alias: callers importing the Ghidra stem keep working.
FUN_00474ed0 = crt_memmove
