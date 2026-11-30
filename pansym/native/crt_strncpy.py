"""crt_strncpy (FUN_0046e330) — strncpy helper.

The module was absent from the code export ("pending raw" in the
translations); several polished modules import it.  Native semantics:
copy up to `n` bytes from the NUL-terminated `src` to `dst`, padding
with NULs when src is shorter; returns dst.  Both buffer arguments are
native addresses in `mem` or ("PTR", backing, off) cursors.


Moved from the flat ``port_sync/FUN_0046e330.py`` to
``pansym/native/crt_strncpy.py`` (deep-refactor step 29g,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_0046e330.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations


def _buf_io(arg, mem):
    """Resolve (resolver, writer) callables for a buffer argument."""
    if isinstance(arg, tuple) and len(arg) >= 3 \
            and isinstance(arg[1], (bytearray, bytes)):
        backing, off = arg[1], int(arg[2])

        def rd(i):
            try:
                return backing[off + i]
            except IndexError:
                return 0

        def wr(i, v):
            if 0 <= off + i < len(backing):
                backing[off + i] = v & 0xFF

        return rd, wr
    base = arg & 0xFFFFFFFF

    def rd(i):
        if mem is None:
            return 0
        return mem.get((base + i) & 0xFFFFFFFF, 0)

    def wr(i, v):
        if mem is not None:
            mem[(base + i) & 0xFFFFFFFF] = v & 0xFF

    return rd, wr


def crt_strncpy(dst, src, n: int, mem=None):
    """Mirror of strncpy (0x46e330): NUL-padded bounded copy."""
    n &= 0xFFFFFFFF
    src_rd, _ = _buf_io(src, mem)
    _, dst_wr = _buf_io(dst, mem)
    i = 0
    pad = False
    while i < n:
        c = 0 if pad else (src_rd(i) & 0xFF)
        if c == 0:
            pad = True
        dst_wr(i, c)
        i += 1
    return dst


FUN_0046e330 = crt_strncpy  # legacy native alias
