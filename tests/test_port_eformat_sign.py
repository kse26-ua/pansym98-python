"""Regression test: FUN_00462270 E-format leading-zero sign guard.

Cycle-32 evidence (validation/debug/yn_sign_20261127/):
- native cdb (native_efmt32.log): for the pinned IBLOCK1 row-30 Y cell
  (double -0.0014160956327088044, bit-identical in the port per
  port_pnrow32.jsonl) the native formatter entry at 0x462270 receives
  width=10 scale=0 frac=4 expw=0 expd=0 flags=0x100000 — the auto mode
  that funnels into the E-branch.
- native cdb (native_dash32.log): all 128 '-' stores at 0x462af9 carry
  cell_sign [ebp-0x14] = 0xFFFFFFFD (-3) and land at field offset 0.
- native disassembly (native_eemit_disasm.txt): the leading-'0' guard
  tests the sign kind code SIGNED (test eax,eax / jl at 0x462a9f-0x462aa4).

The pre-fix port compared the u32 kind code unwrapped
(`-1 < cell_sign[0]` — True for 0xFFFFFFFD), emitting a bogus leading
'0', bumping saved_width past width, and pushing the '-' store one byte
before the field: negative E-format values printed as positive
("0.1416E-02" for native "-.1416E-02", the 29+29-row Y/VN sign-flip
class plus the NBL summary sign flips).

These tests pin the native behaviour of format_double_field for the
captured argument shapes; they FAIL on the pre-fix transcription.
"""
import struct
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from pansym.runtime.forrtl.format_double_field import FUN_00462270
from pansym.native.arena import image_arena


class _FieldBuf:
    """Minimal byte sink with the (buf, base) house convention."""

    def __init__(self):
        self.d = {}

    def __setitem__(self, k, v):
        self.d[k & 0xFFFFFFFF] = v & 0xFF

    def __getitem__(self, k):
        return self.d.get(k & 0xFFFFFFFF, 0x20)


_BASE = 0x31000000


def _render(value: float, width: int, scale: int, frac: int, expw: int,
            expd: int, flags: int, mode: int = 0) -> str:
    arena = image_arena()
    va = 0x30012300
    for k, b in enumerate(struct.pack("<d", value)):
        arena[(va + k) & 0xFFFFFFFF] = b
    buf = _FieldBuf()
    st = FUN_00462270(va, width, scale, frac, expw, expd, flags,
                      (buf, _BASE), 4, mode, arena)
    assert st == 0
    return "".join(chr(buf[_BASE + i]) for i in range(width))


def test_e_format_negative_keeps_sign():
    # native cdb hit-2 argument shape (velocity-table Y/VN items)
    out = _render(-0.0014160956327088044, 10, 0, 4, 0, 0, 0x100000)
    assert out == "-.1416E-02", repr(out)


def test_e_format_positive_unchanged():
    out = _render(0.0014160956328794646, 10, 0, 4, 0, 0, 0x100000)
    assert out == "0.1416E-02", repr(out)


def test_f_format_negative_unchanged():
    # native cdb hit-1 argument shape (flags=2 F path, frac=3)
    out = _render(-0.0014160956327088044, 10, 0, 3, 10, 0, 2)
    assert out == "    -0.001", repr(out)


def test_e_format_negative_vn_shape():
    # the pinned VN value of the same row (port_pnrow32.jsonl blk1 pt30;
    # native prints "-.58927E-01", width-11 frac-5 VN descriptor)
    out = _render(-0.058927408662957315, 11, 0, 5, 0, 0, 0x100000)
    assert out == "-.58927E-01", repr(out)
