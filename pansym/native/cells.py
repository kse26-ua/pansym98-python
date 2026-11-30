"""cells (shared_cells) — ONE shared store for native cells that multiple
FUN_* modules alias (multi-module aliasing fix, VERIFY stage).

Moved from the flat ``port_sync/shared_cells.py`` to
``pansym/native/cells.py`` (deep-refactor step 7,
docs/refactor/ARCHITECTURE.md); the flat module ``shared_cells.py``
is now a module-alias transition shim resolving to this module
object.  This is the shared-cell layer of ARCHITECTURE.md
section 4: one object per native address, created in exactly one
place; everyone else imports the shared object.

The 0x26c5d?? block (and any other native cell handed out here) is a single
stretch of shared memory in the native image.  Raw translations gave each
module its own private Python object for the same native address, so values
written through one alias (e.g. the FUN_004018c8 input-card reader staging
via the image arena, or the solver writing iteration state) were invisible
to the other aliases and downstream report sections printed zeros.

SharedI32 / SharedF64 keep the exact slot semantics of the local _I32 /
_F64 classes they replace (signed-int32 wrap on store; float64 bit view)
but persist the dword/qword in the pe_image shared image arena keyed by the
native address — the same store the six already-arena-backed modules use,
so every alias observes the same bytes.

Pure stdlib; identical behaviour from source and inside the PyInstaller
bundle (pe_image resolves the arena the same way in both).

Deep-refactor step 43 (Phase 5): this module is the canonical home of
the pure 32-bit wrap helpers ``_i32`` / ``_u32``.  The per-module copies
across the package (208 ``_i32`` + 135 ``_u32`` outside this module,
body-identical modulo parameter name, literal-vs-``U32`` spelling and
docstring) are KEPT verbatim: replacing them with re-exports from here
would unify the binding identities across ~343 module namespaces
(observable via identity checks / monkeypatching, and a change to the
module attribute surfaces kept verbatim since step 29e) and erase the
per-module transcription docstrings, so the call-site consolidation is
deliberately SKIPPED (decision recorded in docs/refactor/PROGRESS.md,
step 43).  New code imports the helpers from here.
"""

from __future__ import annotations

import struct

U32 = 0xFFFFFFFF


def _i32(v: int) -> int:
    v &= U32
    return v - 0x100000000 if v & 0x80000000 else v


def _u32(x: int) -> int:
    """Wrap to unsigned 32-bit, modelling x86 32-bit register arithmetic."""
    return x & U32


class SharedI32:
    """One signed 32-bit global slot persisted at a native address."""
    __slots__ = ("_addr",)

    def __init__(self, addr: int):
        self._addr = addr & U32

    @staticmethod
    def _arena():
        from pansym.native.arena import image_arena
        return image_arena()

    @property
    def value(self) -> int:
        a = self._arena()
        off = self._addr
        v = 0
        for k in range(4):
            v |= (a.get((off + k) & U32, 0) & 0xFF) << (8 * k)
        return _i32(v)

    @value.setter
    def value(self, v) -> None:
        v = _i32(v) & U32
        a = self._arena()
        off = self._addr
        for k in range(4):
            a[(off + k) & U32] = (v >> (8 * k)) & 0xFF

    # one-dword cell interop (list-cell [0] convention).
    def __getitem__(self, idx):
        return self.value

    def __setitem__(self, idx, v):
        self.value = v


class SharedI32Arr:
    """Sparse int32 array persisted at a native base address.

    Element i lives at base + i*4 in the shared image arena (index 0 is
    the native base address, the port-wide array convention), so every
    module holding this native table observes the same values.  Negative
    indices address below the base, matching the native flat dope-vector
    addressing.  Unwritten elements read as 0 (BSS zero-init)."""
    __slots__ = ("_base",)
    _ESZ = 4

    def __init__(self, addr: int):
        self._base = addr & U32

    @staticmethod
    def _arena():
        from pansym.native.arena import image_arena
        return image_arena()

    def __getitem__(self, idx) -> int:
        a = self._arena()
        off = (self._base + _i32(idx) * self._ESZ) & U32
        v = 0
        for k in range(4):
            v |= (a.get((off + k) & U32, 0) & 0xFF) << (8 * k)
        return _i32(v)

    def __setitem__(self, idx, v) -> None:
        a = self._arena()
        off = (self._base + _i32(idx) * self._ESZ) & U32
        v = int(v) & 0xFFFFFFFF
        for k in range(4):
            a[(off + k) & U32] = (v >> (8 * k)) & 0xFF

    def get(self, idx, default=None):
        return self[idx]

    def set(self, idx, v):
        self[idx] = v


class SharedF64Arr(SharedI32Arr):
    """Sparse float64 array persisted at a native base address
    (element i at base + i*8 in the shared image arena)."""
    _ESZ = 8

    def __getitem__(self, idx) -> float:
        a = self._arena()
        off = (self._base + _i32(idx) * 8) & U32
        b = bytes(a.get((off + k) & U32, 0) & 0xFF for k in range(8))
        return struct.unpack("<d", b)[0]

    def __setitem__(self, idx, v) -> None:
        a = self._arena()
        off = (self._base + _i32(idx) * 8) & U32
        for k, bb in enumerate(struct.pack("<d", float(v))):
            a[(off + k) & U32] = bb


class SharedF32Arr(SharedI32Arr):
    """Sparse float32 array persisted at a native base address
    (element i at base + i*4; writes are rounded to float32, matching
    the native FSTP dword store).  VERIFY FIX: __getitem__ must decode
    float32 — inheriting SharedI32Arr's dword read returned the raw
    bits as a signed int (e.g. -3e-05f read back as -1206794263)."""

    def __getitem__(self, idx) -> float:
        a = self._arena()
        off = (self._base + _i32(idx) * self._ESZ) & U32
        b = bytes(a.get((off + k) & U32, 0) & 0xFF for k in range(4))
        return struct.unpack("<f", b)[0]

    def __setitem__(self, idx, v) -> None:
        v = struct.unpack("<f", struct.pack("<f", float(v)))[0]
        a = self._arena()
        off = (self._base + _i32(idx) * 4) & U32
        for k, bb in enumerate(struct.pack("<f", v)):
            a[(off + k) & U32] = bb


class SharedF64:
    """One double global slot persisted at a native address."""
    __slots__ = ("_addr",)

    def __init__(self, addr: int):
        self._addr = addr & U32

    @staticmethod
    def _arena():
        from pansym.native.arena import image_arena
        return image_arena()

    @property
    def value(self) -> float:
        a = self._arena()
        off = self._addr
        b = bytes(a.get((off + k) & U32, 0) & 0xFF for k in range(8))
        return struct.unpack("<d", b)[0]

    @value.setter
    def value(self, v) -> None:
        a = self._arena()
        off = self._addr
        for k, bb in enumerate(struct.pack("<d", float(v))):
            a[(off + k) & U32] = bb

    def __getitem__(self, idx):
        return self.value

    def __setitem__(self, idx, v):
        self.value = v
