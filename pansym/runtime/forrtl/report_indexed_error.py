"""report_indexed_error (FUN_00457670) — indexed FORRTL error shim: range
check against the 220-entry severity table, then dispatch to the central
error formatter (Pansym98.exe).

Native address range: 0x457670 .. 0x4576c4 (exclusive end), 84 addresses,
7 basic blocks (Ghidra 12.2).
Native signature:  void FUN_00457670(int param_1,undefined4 param_2,
                    undefined1 param_3)   [cdecl]
Frame:             PUSH EBP; MOV EBP,ESP
Globals touched:   DAT_00484d3c (0x484d3c, 220-entry dword message table,
                   valid indices 0..0xdb)
Calls:             FUN_00456d50 (0x456d50, forrtl_error_formatter)
Callers:           0x45c220, 0x4528d0, 0x478970, 0x478980, 0x45c1f0,
                   0x454120

Translation notes:
- Range-check shim for the central error formatter: if param_1 is in
  [0, 0xdb], the severity dword is taken from the table at 0x484d3c (entry
  param_1) with +6000 (0x1770) added, and the code dword is
  param_1 + 0xc000021c (== param_1 - 0x3ffffde4 mod 2**32).  Otherwise the
  fixed code 0xc0000008 (== -0x3ffffff8) is used and the severity dword
  stays 0.
- The redundant-looking `index == -2` disjunct in the pseudocode matches
  the disassembly (JZ -2 taken before the signed JL), so it is kept
  literally even though `index < 0` already covers it.
- The callee's param_10 is the native &param_3 slot, modelled as a
  one-element list holding param_3.
- Table contents were read from the binary via a targeted REA spot-check
  (read_bytes at 0x484d3c, 880 bytes) and are embedded verbatim below as
  _g_error_severity_table.


Moved from the flat ``port_sync/FUN_00457670.py`` to
``pansym/runtime/forrtl/report_indexed_error.py`` (deep-refactor step 16,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_00457670.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations

from pansym.runtime.forrtl.forrtl_error_formatter import forrtl_error_formatter  # native 0x456d50


# Message/severity dword table at native 0x484d3c (220 dwords, read verbatim
# from the binary via REA read_bytes 0x484d3c..0x4850eb).
_g_error_severity_table = [
    96, 97, 98, 99, 100, 101, 102, 103, 104, 105, 106, 200, 201, 202,
    203, 204, 205, 206, 207, 208, 209, 210, 211, 212, 213, 214, 300, 301,
    302, 303, 304, 305, 306, 307, 308, 309, 310, 311, 312, 313, 314, 315,
    316, 317, 318, 319, 400, 401, 402, 403, 404, 405, 406, 407, 408, 409,
    410, 411, 412, 413, 414, 415, 416, 417, 418, 419, 420, 421, 422, 423,
    424, 425, 500, 501, 502, 503, 504, 505, 506, 507, 508, 509, 510, 511,
    512, 513, 514, 515, 516, 600, 601, 602, 700, 701, 970, 971, 972, 980,
    981, 982, 983, 984, 985, 986, 987, 988, 989, 990, 991, 992, 993, 994,
    995, 996, 997, 998, 999, 702, 703, 704, 705, 706, 707, 708, 709, 710,
    711, 712, 713, 714, 715, 716, 717, 718, 719, 720, 721, 722, 723, 724,
    725, 726, 727, 728, 729, 730, 731, 732, 733, 734, 735, 736, 737, 738,
    739, 740, 741, 742, 743, 744, 745, 746, 747, 748, 749, 750, 751, 752,
    753, 754, 755, 756, 757, 758, 759, 760, 761, 762, 763, 764, 765, 766,
    767, 768, 769, 770, 771, 772, 773, 774, 775, 776, 777, 778, 779, 780,
    781, 782, 783, 784, 785, 786, 787, 788, 789, 790, 791, 792, 793, 794,
    795, 796, 797, 798, 799, 800, 801, 802, 803, 804,
]


def report_indexed_error(index: int, source_ref, param_3) -> None:
    """Mirror of 0x457670..0x4576c3 (see docstring)."""
    _p3 = [param_3]  # native &param_3 (address of the third formal)
    severity = 0
    if ((index == -2) or (index < 0)) or (0xdb < index):
        code = -0x3FFFFFF8  # native MOV EDX,0xc0000008
    else:
        code = index + -0x3FFFFDE4  # native LEA EDX,[ECX+0xc000021c]
        severity = _g_error_severity_table[index] + 6000  # ADD EAX,0x1770
    forrtl_error_formatter(1, code, 0, severity, 0, source_ref, 0, 0, 1,
                           _p3, 1)
    return None


# Backward-compat alias: callers import the raw name.
FUN_00457670 = report_indexed_error
