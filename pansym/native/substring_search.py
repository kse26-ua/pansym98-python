"""substring_search (FUN_0044a58c) — readable translation of Pansym98.exe
code at 0x44a58c.

Native address range: 0x44a58c .. 0x44a5c9 (exclusive end), 61 addresses,
17 basic blocks (Ghidra 12.2).  Callers: 0x43fd18, 0x4018c8, 0x432360,
0x44a570.  Callees: -.

__fastcall substring search:  EAX = needle_len,  ECX = haystack_len,
ESI = haystack char*,  EDI = needle char*.  Returns the index of the
first needle occurrence in the haystack,  0 if needle_len < 1 (native
XOR EAX,EAX at 0x44a5c6),  -1 if not found or haystack shorter.

Verified against the asm listing:
- needle_len < 1 -> return 0;  haystack_len == 0 (JECXZ) -> -1;
  haystack_len < needle_len (CMP ECX,EAX / JL) -> -1.
- first-char loop:  DEC ECX after each mismatch;  return -1 when ECX
  hits 0 (0x44a5be:  POP EDI / POP ECX / MOV EAX,-1).
- full-match gate:  CMP ECX,EAX / JL -> -1 (remaining haystack shorter
  than needle).
- found:  SUB EAX,ECX after the push/pop restore == haystack_len -
  remaining (0x44a5b7-0x44a5bd).
- haystack/needle are modelled as char lists with explicit cursors
  (native ESI/EDI offsets).

Supersedes the speculative pre-alias `trace_hook_a` — the asm evidence
(first-char skip loop + full-match gate + index arithmetic) is a plain
substring search with no hook semantics.


Moved from the flat ``port_sync/FUN_0044a58c.py`` to
``pansym/native/substring_search.py`` (deep-refactor step 29c,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_0044a58c.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations


def substring_search(*args) -> int:
    """Mirror of 0x44a58c..0x44a5c8.  See module docstring for the
    verified branch semantics.  Returns match index, 0 or -1.

    Accepts the legacy caller shape (EAX, ECX, EDX, ESI, EDI) left over
    from the old trace_hook_a alias: (needle_len, haystack_len, _edx,
    haystack, needle).
    """
    if len(args) == 5:
        needle_len, haystack_len, _edx, haystack, needle = args
        args = (haystack_len, needle_len, haystack, needle)
    haystack_len, needle_len, haystack, needle = args
    # _Ref cursors address the shared image arena (staged runtime buffers
    # and .rdata strings; arena reads fall back to the PE image bytes).
    for which in ("needle", "haystack"):
        v = needle if which == "needle" else haystack
        if hasattr(v, "addr") and isinstance(getattr(v, "addr"), int):
            from pansym.native.arena import image_arena
            n = max(needle_len, 1) if which == "needle" else max(haystack_len, 1)
            arena = image_arena()
            chars = [chr(arena.get((v.addr + i) & 0xFFFFFFFF, 0) & 0xFF)
                     for i in range(n)]
            if which == "needle":
                needle = chars
            else:
                haystack = chars
    if needle_len < 1:
        return 0
    if (haystack_len != 0) and (needle_len <= haystack_len):
        remaining = haystack_len        # native ECX
        cur_h = 0                       # native unaff_ESI (haystack cursor)
        cur_n = 0                       # native unaff_EDI (needle cursor)
        while True:
            while True:                 # first-char skip loop
                next_h = cur_h + 1
                if haystack[cur_h] == needle[cur_n]:
                    break
                remaining = remaining + -1
                cur_h = next_h
                if remaining == 0:
                    return -1
            left = needle_len           # native EAX copy for the gate
            scan_h = next_h
            scan_n = cur_n
            if remaining < needle_len:
                return -1               # CMP ECX,EAX / JL
            while True:                 # full-match loop
                scan_n = scan_n + 1
                if left + -1 == 0:
                    return haystack_len - remaining
                c = haystack[scan_h]
                left = left + -1
                scan_h = scan_h + 1
                if c != needle[scan_n]:
                    break
            remaining = remaining + -1
            cur_h = next_h
            if remaining == 0:
                break
    return -1


FUN_0044a58c = substring_search  # legacy native alias
