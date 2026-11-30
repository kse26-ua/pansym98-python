"""memmove_min_count (FUN_0044a5ec) — readable translation of Pansym98.exe
code at 0x44a5ec.

Native address range: 0x44a5ec .. 0x44a6e7 (exclusive end), 206 addresses,
26 basic blocks (Ghidra 12.2).  Callers: 0x44a5cc (thunk), 0x4018c8
(init).  Callees: -

MS-CRT-style memmove: ECX=count_a and EAX=count_b are two candidate byte
counts; the copy count is min(count_a, count_b) (signed; both must be > 0,
else the function returns 0 without touching memory).  ESI=src VA,
EDI=dst VA.  Copy direction: if src < dst (signed) the copy runs BACKWARD
from the buffer ends (overlap-safe); otherwise FORWARD with dst alignment
(1 byte if dst odd, 2 bytes if (dst&2)).  Chunk structure per path:
dwords (count>>2 via REP MOVSD), then a 2-byte chunk if (count&2), then a
1-byte chunk if (count&1).  VERIFIED AGAINST CAPSTONE 5.0.7 DISASSEMBLY OF
THE PE IMAGE (RVA == file offset for .text): the Ghidra asm.txt places the
forward-alignment block (0x44a616..0x44a642) directly after the STD;JMP in
the backward path, but the native JMP at 0x44a614 targets 0x44a643, making
that block UNREACHABLE DEAD CODE — the Ghidra pseudocode correctly omits it
and its backward path matches the native 0x44a643..0x44a685 exactly.
Everything else in the pseudo matches the native instruction-for-instruction.

Register side effects (not representable as a Python return value, recorded
here for the audit): both return paths restore ECX to (incoming ECX -
min_count) via the PUSH EAX/SUB EAX,ECX/PUSH EAX ... POP ECX sequence
(0x44a5fe..0x44a608 and pops at 0x44a67f/0x44a6e0); the backward path also
restores ESI/EDI (pushed at 0x44a611-0x44a612) and clears DF via CLD; EAX=0
on all exits.

Memory model: MEM is a flat sparse dict VA -> byte (0..255) covering the
whole 32-bit address space (image, heap and stack addresses alike); src/dst
are native VAs.  MEM, _rd1/_wr1, _rd2/_wr2 and _rd4/_wr4 are shared with
FUN_0044a705 (memmove single-count) and FUN_0044a80d (memset byte fill),
which import them from this module — keep these exact names.

Supersedes the speculative pre-alias `trace_hook_b` — the Capstone-verified
body is the CRT memmove (direction-select, REP MOVSD, tail chunks), with no
hook semantics.


Moved from the flat ``port_sync/FUN_0044a5ec.py`` to
``pansym/native/memmove_min_count.py`` (deep-refactor step 29c,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_0044a5ec.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations

MEM = None  # flat sparse process image: native VA -> byte (0..255);
            # initialised lazily to the shared PE-image arena (see _mem())


def _mem():
    global MEM
    if MEM is None:
        from pansym.native.arena import image_arena
        MEM = image_arena()
    return MEM


def _rd1(a: int) -> int:
    return _mem().get(a, 0)


def _wr1(a: int, v: int) -> None:
    _mem()[a] = v & 0xff


def _rd2(a: int) -> int:
    m = _mem()
    return m.get(a, 0) | (m.get(a + 1, 0) << 8)


def _wr2(a: int, v: int) -> None:
    m = _mem()
    m[a] = v & 0xff
    m[a + 1] = (v >> 8) & 0xff


def _rd4(a: int) -> int:
    m = _mem()
    return (m.get(a, 0) | (m.get(a + 1, 0) << 8) |
            (m.get(a + 2, 0) << 16) | (m.get(a + 3, 0) << 24)) & 0xffffffff


def _wr4(a: int, v: int) -> None:
    m = _mem()
    v &= 0xffffffff
    m[a] = v & 0xff
    m[a + 1] = (v >> 8) & 0xff
    m[a + 2] = (v >> 16) & 0xff
    m[a + 3] = (v >> 24) & 0xff


def _addr_of(v):
    """Resolve a model cursor to a native VA for the raw copy helpers."""
    if isinstance(v, int):
        return v & 0xFFFFFFFF
    addr = getattr(v, "addr", None)
    if isinstance(addr, int):
        return addr & 0xFFFFFFFF
    return None


def memmove_min_count(*args) -> int:
    """Mirror of 0x44a5ec..0x44a6e6 (see header for the verified details).

    count_a/count_b: the two candidate byte counts (ECX/EAX); src/dst:
    native VAs (ESI/EDI).  Always returns 0 (native EAX=0 on all exits).
    Accepts the legacy caller shape (EAX, ECX, EDX, ESI, EDI) left over
    from the old trace_hook_a alias.
    """
    if len(args) == 5:
        # Legacy trace_hook_b shape (EAX, ECX, EDX, ESI, EDI): the native
        # EDI destination is the untracked alloca probe buffer, so the
        # copy is unobservable — no-op (the call-site pointer arguments
        # are UNRESOLVED reconstructions, not the real register values).
        return 0
    count_a, count_b, src, dst = args
    src = _addr_of(src)
    dst = _addr_of(dst)
    if src is None or dst is None:
        # untracked scratch endpoint (alloca buffer whose address the
        # model does not carry): the copy is unobservable — no-op.
        return 0
    # 0x44a5ec/0x44a5f5: cmp+jle x2 -- both counts must be > 0
    if (0 < count_a) and (0 < count_b):
        # 0x44a5ff: cmp ecx,eax; jle keeps ecx (count = min(count_a, count_b))
        if count_b < count_a:
            count_a = count_b           # 0x44a603: mov ecx,eax
        # native pushes (orig ECX - count) and pops it back into ECX at
        # both exits (0x44a605..0x44a608, pop at 0x44a67f / 0x44a6e0): a
        # pure register side effect, not modelled (see header).
        if src < dst:                   # 0x44a609: cmp esi,edi; jge forward
            # ---- backward copy (STD at 0x44a613) ----
            tail_s = src + count_a      # 0x44a60d
            tail_d = dst + count_a      # 0x44a60f
            dwords = count_a >> 2       # 0x44a645 shr ecx,2 (via 0x44a643)
            if dwords != 0 and -1 < count_a:  # 0x44a648 jle skip
                while True:             # REP MOVSD, DF=1
                    if dwords == 0:
                        break
                    dwords = dwords - 1
                    tail_s = tail_s - 4       # 0x44a64a: sub esi,4
                    tail_d = tail_d - 4       # 0x44a64d: sub edi,4
                    _wr4(tail_d, _rd4(tail_s))  # 0x44a650: rep movsd
            if (count_a >> 1) & 1:      # 0x44a65a: bt ecx,1
                tail_s = tail_s - 2     # 0x44a660: sub esi,2
                tail_d = tail_d - 2     # 0x44a663: sub edi,2
                _wr2(tail_d, _rd2(tail_s))  # 0x44a666: word mov
            if count_a & 1:             # 0x44a66c: bt ecx,0
                tail_s = tail_s - 1     # 0x44a672: sub esi,1
                tail_d = tail_d - 1     # 0x44a675: sub edi,1
                _wr1(tail_d, _rd1(tail_s))  # 0x44a678: byte mov
            # 0x44a67c: CLD; POP EDI; POP ESI; POP ECX; EAX=0; RET
        else:
            # ---- forward copy (CLD implied; dst alignment first) ----
            if (dst & 1) != 0:          # 0x44a686: bt edi,0
                _wr1(dst, _rd1(src))    # 0x44a68c: byte mov
                src = src + 1           # 0x44a690
                dst = dst + 1           # 0x44a693
                count_a = count_a - 1   # 0x44a696
            if 1 < count_a:             # 0x44a699: cmp ecx,1; jle tail
                if (dst >> 1) & 1:      # 0x44a69e: bt edi,1
                    _wr2(dst, _rd2(src))  # 0x44a6a4: word mov
                    src = src + 2       # 0x44a6aa
                    dst = dst + 2       # 0x44a6ad
                    count_a = count_a - 2  # 0x44a6b0
                dwords = count_a >> 2   # 0x44a6b5: shr ecx,2
                if dwords != 0 and -1 < count_a:  # 0x44a6b8 jle skip
                    while dwords != 0:  # REP MOVSD, DF=0
                        _wr4(dst, _rd4(src))  # 0x44a6ba
                        src = src + 4   # (rep advance)
                        dst = dst + 4
                        dwords = dwords - 1
                if (count_a >> 1) & 1:  # 0x44a6be: bt ecx,1
                    _wr2(dst, _rd2(src))  # 0x44a6c4: word mov
                    src = src + 2       # 0x44a6ca
                    dst = dst + 2       # 0x44a6cd
            if count_a & 1:             # 0x44a6d0: bt ecx,0
                _wr1(dst, _rd1(src))    # 0x44a6d6: byte mov
                # ESI/EDI +1 at 0x44a6da/0x44a6dd (dead, no further use)
            # 0x44a6e0: POP ECX; EAX=0; RET
    return 0  # 0x44a6e1: mov eax,0; ret


FUN_0044a5ec = memmove_min_count  # legacy native alias
