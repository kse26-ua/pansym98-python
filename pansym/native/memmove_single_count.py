"""memmove_single_count (FUN_0044a705) — readable translation of
Pansym98.exe code at 0x44a705.

Native address range: 0x44a705 .. 0x44a7ed (exclusive end), 232 addresses,
26 basic blocks (Ghidra 12.2).  Callers: 0x44a6e8 (thunk), 0x4018c8
(init), 0x427070.  Callees: -

MS-CRT-style memmove with a SINGLE byte count: ECX=count (bytes),
ESI=src VA, EDI=dst VA.  No count is taken from EAX.  If count < 1 the
function returns 0 immediately.  Direction: src >= dst (signed) copies
FORWARD with dst alignment (1 byte if dst odd, then 2 bytes if (dst&2));
src < dst copies BACKWARD from the buffer ends, first aligning the END
pointer (dst+count) down by 1 byte if it is odd.  Chunk structure:
dwords (count>>2 via REP MOVSD), then a 2-byte chunk if (count&2), then a
1-byte chunk if (count&1).  All exits return EAX=0.

VERIFIED AGAINST CAPSTONE 5.0.7 DISASSEMBLY OF THE PE IMAGE: the Ghidra
asm.txt splits the backward exit into two blocks (CLD/POP/POP/RET and a
bare MOV EAX,0/RET); the native has a SINGLE backward exit at 0x44a784
(CLD; POP EDI; POP ESI; MOV EAX,0; RET) reached both by the count<=0 early
exit (0x44a72f jle) and by the 1-byte-tail skip (0x44a778 jae) — the
pseudocode's `return 0` renderings are behaviourally identical.  All other
pseudo constructs (align order, tail bit tests on the post-align count,
loop guards) match the native instruction-for-instruction.  ONE RAW
CORRECTION (asm-listing verified): the forward tail-word register
increments ADD ESI,2 / ADD EDI,2 at 0x44a7d1/0x44a7d4 are LIVE — the
byte tail at 0x44a7dd reads the advanced registers (the raw literal's
"dead, no further use" comment there is wrong; the sibling
memmove_min_count keeps the same +2 advance at 0x44a6ca/0x44a6cd).

Memory model: shares the flat sparse MEM dict and _rd/_wr helpers defined
in FUN_0044a5ec (memmove_min_count) — keep those exact names; the memset
byte fill (FUN_0044a80d) imports MEM from the same module.

Supersedes the speculative pre-alias `trace_hook_c` — the Capstone-verified
body is the CRT memmove (direction select, REP MOVSD, tail chunks), with
no hook semantics.  Alias FUN_0044a705 kept in the module.


Moved from the flat ``port_sync/FUN_0044a705.py`` to
``pansym/native/memmove_single_count.py`` (deep-refactor step 29c,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_0044a705.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations

from pansym.native.memmove_min_count import MEM, _rd1, _wr1, _rd2, _wr2, _rd4, _wr4, _addr_of


def memmove_single_count(*args) -> int:
    """Mirror of 0x44a705..0x44a7ec (see header for the verified details).

    count: byte count (ECX); src/dst: native VAs (ESI/EDI).  Returns 0 on
    all paths (native EAX=0).  Accepts the legacy caller shape
    (EAX, ECX, EDX, ESI, EDI) left over from the old trace_hook_c alias.
    """
    if len(args) == 5:
        # Legacy trace_hook_c shape (EAX, ECX, EDX, ESI, EDI): the native
        # endpoints are the untracked alloca probe buffers — the copy is
        # unobservable; no-op (call-site pointer args are UNRESOLVED
        # reconstructions, not the real register values).
        return 0
    count, src, dst = args
    src = _addr_of(src)
    dst = _addr_of(dst)
    if src is None or dst is None:
        # untracked scratch endpoint (alloca buffer whose address the
        # model does not carry): the copy is unobservable — no-op.
        return 0
    if count < 1:                        # 0x44a705: cmp ecx,0; jle
        return 0
    if dst <= src:                       # 0x44a70e: cmp esi,edi; jge forward
        # ---- forward copy (dst alignment first) ----
        if (dst & 1) != 0:               # 0x44a78d: bt edi,0
            _wr1(dst, _rd1(src))         # 0x44a793: byte mov
            src = src + 1                # 0x44a797
            dst = dst + 1                # 0x44a79a
            count = count - 1            # 0x44a79d
        if 1 < count:                    # 0x44a7a0: cmp ecx,1; jle tail
            if (dst >> 1) & 1:           # 0x44a7a5: bt edi,1
                _wr2(dst, _rd2(src))     # 0x44a7ab: word mov
                src = src + 2            # 0x44a7b1
                dst = dst + 2            # 0x44a7b4
                count = count - 2        # 0x44a7b7
            dwords = count >> 2          # 0x44a7bc: shr ecx,2
            if dwords != 0 and -1 < count:   # 0x44a7bf: jle skip
                while dwords != 0:       # REP MOVSD, DF=0
                    _wr4(dst, _rd4(src))     # 0x44a7c1
                    src = src + 4
                    dst = dst + 4
                    dwords = dwords - 1
            if (count >> 1) & 1:         # 0x44a7c5: bt ecx,1
                _wr2(dst, _rd2(src))     # 0x44a7cb: word mov
                src = src + 2            # 0x44a7d1: add esi,2 (LIVE: feeds
                dst = dst + 2            # 0x44a7d4: add edi,2  the byte tail)
        if count & 1:                    # 0x44a7d7: bt ecx,0
            _wr1(dst, _rd1(src))         # 0x44a7dd: byte mov (post +2 regs)
            # ESI/EDI +1 at 0x44a7e1/0x44a7e4 (dead, RET follows)
        # 0x44a7e7: mov eax,0; ret
    else:
        # ---- backward copy (STD at 0x44a718), align (dst+count) down ----
        tail_s = src + count             # 0x44a712
        tail_d = dst + count             # 0x44a714
        if (tail_d & 1) != 0:            # 0x44a719: bt edi,0
            tail_s = tail_s - 1          # 0x44a71f
            tail_d = tail_d - 1          # 0x44a722
            _wr1(tail_d, _rd1(tail_s))   # 0x44a725: byte mov
            count = count - 1            # 0x44a729
            if count < 1:                # 0x44a72c: jle -> 0x44a784 exit
                return 0
        if 1 < count:                    # 0x44a731: cmp ecx,1; jle 1-byte tail
            if (tail_d >> 1) & 1:        # 0x44a736: bt edi,1
                tail_s = tail_s - 2      # 0x44a73c
                tail_d = tail_d - 2      # 0x44a73f
                _wr2(tail_d, _rd2(tail_s))   # 0x44a742: word mov
                count = count - 2        # 0x44a748
            dwords = count >> 2          # 0x44a74d: shr ecx,2
            if dwords != 0 and -1 < count:   # 0x44a750: jle skip
                while True:              # REP MOVSD, DF=1
                    if dwords == 0:
                        break
                    dwords = dwords - 1
                    tail_s = tail_s - 4      # 0x44a752: sub esi,4
                    tail_d = tail_d - 4      # 0x44a755: sub edi,4
                    _wr4(tail_d, _rd4(tail_s))  # 0x44a758: rep movsd
            if (count >> 1) & 1:         # 0x44a762: bt ecx,1
                tail_s = tail_s - 2      # 0x44a768
                tail_d = tail_d - 2      # 0x44a76b
                _wr2(tail_d, _rd2(tail_s))   # 0x44a76e: word mov
        if count & 1:                    # 0x44a774: bt ecx,0
            tail_d = tail_d - 1          # 0x44a77a
            tail_s = tail_s - 1          # 0x44a77d
            _wr1(tail_d, _rd1(tail_s))   # 0x44a780: byte mov
        # 0x44a784: CLD; POP EDI; POP ESI; EAX=0; RET (single exit)
    return 0  # 0x44a7e7 / 0x44a78c: mov eax,0; ret


FUN_0044a705 = memmove_single_count  # legacy native alias
