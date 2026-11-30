"""forrtl_error_formatter (FUN_00456d50) — FORRTL central error formatter:
message lookup, severity/class decode, console/GUI text construction, and
the fatal (severity 4) teardown path (Pansym98.exe).

Native address range: 0x456d50 .. 0x45766a (exclusive end), 2330 addresses,
165 basic blocks (Ghidra 12.2).
Native signature:  void FUN_00456d50(uint param_1,uint param_2,uint param_3,
                    short param_4,char *param_5,int param_6,int param_7,
                    char *param_8,int param_9,undefined1 *param_10,
                    int param_11,undefined1 param_12)   [cdecl]
Frame:             PUSH EBP; MOV EBP,ESP; SUB ESP,0x358 (locals
                   [EBP-0x35c]=local_35c[396], [EBP-0x1d0]=local_1d0[396],
                   [EBP-0x44]=local_44 word, [EBP-0x42]=local_42,
                   [EBP-0x3e]=local_3e, [EBP-0x3a]=local_38[5]+local_33,
                   [EBP-0x18]=local_18, [EBP-0x14]=local_14,
                   [EBP-0x10]=local_10, [EBP-0xc]=local_c,
                   [EBP-8]=local_8); PUSH EBX/ESI/EDI
Globals touched:   DAT_00607314 (0x607314 word), DAT_0060795c (0x60795c,
                   registered g_user_exit_hook_present), DAT_026c8210
                   (0x26c8210 handler block), DAT_004841a8/DAT_004841ac
                   (0x4841a8: 0x172 message IDs), PTR message table at
                   0x484774 (0x172 pointers), PTR_s_forrtl_0047b2d4
                   (0x47b2d4, 5 severity strings), PTR_DAT_004850ac
                   (0x4850ac, 17 class strings), small format strings at
                   0x489008..0x48906e, s_FOR_DISABLE_STACK_TRACE_00488fdc
                   (0x488fdc), s_Message_not_found_00488ff4 (0x488ff4),
                   s_FOR_GENERATE_DEBUG_EXCEPTION_00489070 (0x489070),
                   s_FOR__IS_DEBUGGER_PRESENT_00489090 (0x489090),
                   s_f77_dump_flag_004890ac (0x4890ac),
                   s_decfort_dump_flag_004890bc (0x4890bc)
Calls:             FUN_0045bde0 (0x45bde0, env flag probe); FUN_00459990
                   (0x459990); FUN_00457710 (0x457710, handler callback);
                   FUN_0045c250 (0x45c250, handler teardown);
                   FUN_00459a00 (0x459a00); FUN_00458b30 (0x458b30, error
                   output sink); FUN_0046f81e (0x46f81e, exit helper);
                   FUN_00478970 (0x478970, console write);
                   FUN_0046e254 (0x46e254, dump helper);
                   FUN_00456cf0 (0x456cf0, stderr_stream_init_once);
                   FUN_0046f835 (0x46f835, vsprintf);
                   FUN_0046ec3d (0x46ec3d, crt_sprintf1);
                   KERNEL32.FormatMessageA via IAT [0x47a050];
                   KERNEL32.RaiseException via IAT [0x47a038];
                   KERNEL32.DebugBreak via IAT [0x47a054]
Callers:           0x4576d0, 0x456760 (error_report_basic), 0x457670
                   (report_indexed_error)

Translation notes:
- Central error formatter.  Message text comes from param_5 (caller
  override), the 0x172-entry message-ID table at 0x4841ac with string
  pointers at 0x484774 via FormatMessageA(0x600, ptr, 0, 0, local_35c,
  0x189, 0), or "Message not found"; the table data was read from the
  binary via targeted REA spot-checks (see _MSG_IDS_HEX/_MSG_PTRS_HEX).
- The many strlen/strcpy/strcat compiler idioms are rendered by _strlen,
  _cstr_copy and _cstr_cat; each call site notes the pseudocode region.
- Severity strings (0x47b28c..) and class strings (0x488e0c..) were read
  via targeted REA spot-checks and are embedded verbatim.
- Output routing: param_7 == 0 formats "forrtl: xxx (NN): message" into
  the 0x4000 scratch buffer or a malloc'd buffer (or a bare "%i" fallback
  into local_38); param_7 != 0 with g_user_exit_hook_present == 0 builds
  the "run-time error ..." console text (with the class-string table
  g_error_class_string_table indexed by min(param_6, 0x10)); the GUI path
  builds the "F"/"M" + number + class + $DEBUG text.  param_1 == 4 is the
  fatal path (RaiseException 0xc0000025, handler teardown via
  FUN_0045c250, DebugBreak, dump flags, FUN_0046e254, FUN_0046f81e).
- FUN_00459990 fills its out-list with a ("PTR", bytearray(size), 0)
  cursor; FUN_00459a00 frees it.
- param_10 is the native &arg slot (one-element list from
  error_report_basic); FUN_0046f835 consumes it as the vsprintf argument
  pointer.


Moved from the flat ``port_sync/FUN_00456d50.py`` to
``pansym/runtime/forrtl/forrtl_error_formatter.py`` (deep-refactor step 16,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_00456d50.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations

from pansym.runtime.forrtl.deref_logical_string_test import FUN_0045bde0  # native 0x45bde0 (env flag probe)
from pansym.native.heap import FUN_00459990  # native 0x459990 (this slice, later batch)
from pansym.runtime.forrtl.stack_trace_emit_imagehlp import FUN_00457710  # native 0x457710 (handler callback)
from pansym.runtime.forrtl.init import FUN_0045c250  # native 0x45c250 (handler teardown)
from pansym.runtime.forrtl.free_notify_callback import FUN_00459a00  # native 0x459a00 (this slice, later batch)
from pansym.runtime.forrtl.error_banner_dispatch import FUN_00458b30  # native 0x458b30 (error output sink)
from pansym.native.crt_abort import FUN_0046f81e  # native 0x46f81e (exit helper)
from pansym.native.report_error_ret0 import FUN_00478970  # native 0x478970 (console write)
from pansym.native.crt import FUN_0046e254  # native 0x46e254 (dump helper)
from pansym.runtime.forrtl.errors import stderr_stream_init_once  # native 0x456cf0
from pansym.native.crt_vsprintf import FUN_0046f835  # native 0x46f835 (vsprintf)
from pansym.native.crt_sprintf1 import crt_sprintf1  # native 0x46ec3d (CRT sprintf)


class _Ref:
    """Opaque native address marker (string literal in .rdata)."""
    __slots__ = ("addr", "note")

    def __init__(self, addr: int, note: str = "") -> None:
        self.addr = addr
        self.note = note

    def __repr__(self) -> str:
        return f"_Ref(0x{self.addr:08x})"


def _i32(x: int) -> int:
    """Wrap to signed 32-bit, modelling x86 32-bit register arithmetic."""
    x &= 0xFFFFFFFF
    return x - 0x100000000 if x & 0x80000000 else x


def _i16(x: int) -> int:
    """Wrap to signed 16-bit (native (short) casts)."""
    x &= 0xFFFF
    return x - 0x10000 if x & 0x8000 else x


def _u32(x: int) -> int:
    """Unsigned 32-bit view of a value."""
    return x & 0xFFFFFFFF


def _buf_base(p):
    """Normalize a ("PTR", buf, off) cursor / (buf, off) pair / raw
    bytearray to (buf, off)."""
    if isinstance(p, tuple):
        if len(p) == 3 and p[0] == "PTR":
            return p[1], p[2]
        return p[0], p[1]
    return p, 0


def _strlen(cur) -> int:
    """Native strlen idiom (SCASB / do-while, ~uVar - 1)."""
    buf, off = _buf_base(cur)
    n = 0
    while buf[off + n] != 0:
        n += 1
    return n


def _cstr_copy(dst, src) -> None:
    """Native strcpy idiom: strlen + dword/byte copy of len+1 bytes."""
    dbuf, doff = _buf_base(dst)
    sbuf, soff = _buf_base(src)
    n = _strlen(src) + 1
    dbuf[doff:doff + n] = sbuf[soff:soff + n]


def _cstr_cat(dst, src) -> None:
    """Native strcat idiom: position at dst NUL, then strcpy."""
    dbuf, doff = _buf_base(dst)
    end = doff + _strlen(dst)
    _cstr_copy(("PTR", dbuf, end), src)


def _dwords(hexstr: str) -> list[int]:
    """Decode a little-endian dword table from its observed hex bytes."""
    b = bytes.fromhex(hexstr)
    return [_i32(b[i] | (b[i + 1] << 8) | (b[i + 2] << 16) | (b[i + 3] << 24))
            for i in range(0, len(b) - 3, 4)]


# Module-level flag/data cells at their native addresses.
g_user_exit_hook_present = [0]   # DAT_0060795c (routing mode flag)
g_error_handler_block = [None]   # DAT_026C8210 (handler block cell)
# DAT_00607314 word (native initialised data; read via REA spot-check).
# UNRESOLVED: copied into local_44 and rendered as a 2-byte C string in the
# GUI path; its role beyond that is not established.
g_msg_tail_word = 0x0000


def _load_msg_ids() -> list[int]:
    return _dwords(_MSG_IDS_HEX)


def _load_msg_ptrs() -> list[int]:
    return _dwords(_MSG_PTRS_HEX)


# Observed binary bytes (targeted REA spot-checks; see docstring).
_MSG_IDS_HEX = (
    "00000000030000400400004005000040060000400b0000403a0000405f0000400b010040290100402a0100402b0100402c0100403f000080410000804500008048000080490000804a0000804b0000804c0000804e0000804f00008059000080c80000800a010080010000c0020000c0080000c0090000c00a0000c0110000c0120000c0130000c0140000c0150000c0160000c0170000c0180000c0190000c01a0000c01b0000c01c0000c01d0000c01e0000c01f0000c0200000c0210000c0220000c0230000c0240000c0250000c0260000c0270000c0280000c0290000c02a0000c02b0000c02c0000c02d0000c02e0000c02f0000c0300000c0310000c0320000c0330000c0340000c0350000c0360000c0370000c0380000c0390000c03b0000c03c0000c03d0000c03e0000c0400000c0420000c0430000c0440000c0460000c0470000c04d0000c0500000c0510000c0520000c0530000c0540000c0570000c0580000c05d0000c05e0000c06c0000c0780000c0820000c0830000c0850000c0860000c0870000c0880000c0890000c08a0000c08b0000c08c0000c08d0000c08e0000c08f0000c0900000c0910000c0920000c0930000c0940000c0950000c0960000c0970000c0980000c0990000c09a0000c09b0000c09c0000c09d0000c09e0000c09f0000c0a00000c0a10000c0a20000c0a30000c0a40000c0a50000c0a60000c0a70000c0a80000c0a90000c0aa0000c0ab0000c0ac0000c0ad0000c0ae0000c0c90000c0000100c0010100c0020100c0030100c0040100c0050100c0060100c0070100c0080100c0090100c00c0100c01c0200c01d0200c01e0200c01f0200c0200200c0210200c0220200c0230200c0240200c0250200c0260200c0270200c0280200c0290200c02a0200c02b0200c02c0200c02d0200c02e0200c02f0200c0300200c0310200c0320200c0330200c0340200c0350200c0360200c0370200c0380200c0390200c03a0200c03b0200c03c0200c03d0200c03e0200c03f0200c0400200c0410200c0420200c0430200c0440200c0450200c0460200c0470200c0480200c0490200c04a0200c04b0200c04c0200c04d0200c04e0200c04f0200c0500200c0510200c0520200c0530200c0540200c0550200c0560200c0570200c0580200c0590200c05a0200c05b0200c05c0200c05d0200c05e0200c05f0200c0600200c0610200c0620200c0630200c0640200c0650200c0660200c0670200c0680200c0690200c06a0200c06b0200c06c0200c06d0200c06e0200c06f0200c0700200c0710200c0720200c0730200c0740200c0750200c0760200c0770200c0780200c0790200c07a0200c07b0200c07c0200c07d0200c07e0200c07f0200c0800200c0810200c0820200c0830200c0840200c0850200c0860200c0870200c0880200c0890200c08a0200c08b0200c08c0200c08d0200c08e0200c08f0200c0900200c0910200c0920200c0930200c0940200c0950200c0960200c0970200c0980200c0990200c09a0200c09b0200c09c0200c09d0200c09e0200c09f0200c0a00200c0a10200c0a20200c0a30200c0a40200c0a50200c0a60200c0a70200c0a80200c0a90200c0aa0200c0ab0200c0ac0200c0ad0200c0ae0200c0af0200c0b00200c0b10200c0b20200c0b30200c0b40200c0b50200c0b60200c0b70200c0b80200c0b90200c0ba0200c0bb0200c0bc0200c0bd0200c0be0200c0bf0200c0c00200c0c10200c0c20200c0c30200c0c40200c0c50200c0c60200c0c70200c0c80200c0c90200c0ca0200c0cb0200c0cc0200c0cd0200c0ce0200c0cf0200c0d00200c0d10200c0d20200c0d30200c0d40200c0d50200c0d60200c0d70200c0d80200c0d90200c0da0200c0db0200c0dc0200c0dd0200c0de0200c0df0200c0e00200c0e10200c0e20200c0e30200c0e40200c0e50200c0e60200c0e70200c0e80200c0e90200c0ea0200c0eb0200c0ec0200c0ed0200c0ee0200c0ef0200c0f00200c0f10200c0f20200c0f30200c0f40200c0f50200c0f60200c0f70200c0"
)

_MSG_PTRS_HEX = (
    "0451480028514800485148007c514800c4514800045248001c52480044524800685248008c524800a8524800c8524800ec5248000c534800385348004c5348006c534800805348009c534800b4534800d0534800e4534800005448001c544800445448006854480088544800a8544800bc554800f45448002c5548006055480094554800d055480014564800385648006c56480098564800bc564800e856480018574800385748007057480090574800b4574800d857480004584800345848005858480080584800b4584800f05848002059480048594800705948009c594800bc594800e0594800145a4800445a4800805a4800b85a4800e45a4800145b4800445b4800845b4800b85b4800e45b48000c5c4800305c4800545c4800785c4800985c4800cc5c4800f85c48002c5d4800585d4800845d4800bc5d4800f85d4800345e4800485e4800645e4800805e48009c5e4800c05e4800dc5e4800045f4800245f4800485f48006c5f4800905f4800d45f4800fc5f4800306048004c6048006c60480098604800c8604800e86048000461480028614800506148008461480098614800ac614800c8614800dc614800f0614800046248001c62480030624800486248005c6248006c62480098624800d86248000863480024634800506348007063480098634800c4634800e86348000c64480038644800706448009c644800cc644800f4644800246548004865480074654800a4654800cc654800f86548002c6648007c6648008c664800cc6648001867480064674800a8674800f467480038684800546848008068480098684800dc6848002c6948005c69480094694800c4694800ec6948000c6a4800286a48003c6a4800706a4800806a4800986a4800c46a4800e46a4800186b4800506b4800806b4800b06b4800e46b4800106c4800446c4800706c48009c6c4800c86c4800f86c4800206d4800446d48006c6d4800906d4800b06d4800d46d4800f46d48000c6e4800246e48003c6e4800546e48006c6e4800846e48009c6e4800b86e4800d06e4800f46e48000c6f4800246f48003c6f4800586f4800786f4800986f4800b06f4800d86f4800fc6f480024704800487048006c70480098704800bc704800d87048000c71480034714800587148006c71480084714800b4714800cc714800e4714800f8714800107248002c72480058724800707248009c724800b8724800cc724800e072480014734800407348005c73480088734800a0734800bc734800d8734800fc734800207448005074480084744800b0744800cc744800ec744800107548003c7548006475480098754800b4754800d0754800f875480014764800387648006876480098764800c0764800e07648001077480038774800647748009c774800c0774800e0774800fc774800187848003c7848006c78480090784800ac784800cc784800007948002c7948005c79480070794800a4794800c0794800f0794800307a4800587a4800887a4800b07a4800e47a4800247b48006c7b4800a47b4800dc7b4800187c4800407c4800887c4800c07c4800007d4800107d4800587d4800987d4800d07d4800fc7d4800407e4800647e48008c7e4800b47e4800e47e48001c7f4800607f4800907f4800c07f4800f87f48003080480068804800a8804800dc804800248148005c814800a8814800f0814800148248003c82480070824800a8824800f08248002083480064834800a4834800d4834800008448002c8448005c84480080844800a8844800d0844800fc844800248548005c85480094854800c8854800148648004886480094864800c8864800f88648003887480074874800a8874800d8874800088848002c884800588848008c884800c4884800008948003489480080894800b0894800d4894800f88948001c8a48003c8a48005c8a4800788a4800a48a4800d08a4800ec8a48001c8b4800508b48009c8b4800e08b4800248c48005c8c4800788c4800908c4800c88c4800e08c4800188d48002c8d48004c8d48007c8d4800a08d4800c48d4800e08d4800"
)

g_message_table_count = 0x172                        # DAT_004841A8
g_message_id_table = _load_msg_ids()                 # 370 message IDs (observed bytes)
g_message_ptr_table = _load_msg_ptrs()               # 370 message string pointers

# Severity strings at 0x47b28c.. (observed bytes).
g_severity_prefix_table = [
    b"forrtl",
    b"forrtl: info",
    b"forrtl: warning",
    b"forrtl: error",
    b"forrtl: severe",
]

# Class strings at 0x488e0c.. (observed bytes).
g_error_class_string_table = [
    b": (", b": CLOSE(", b": WRITE(", b": ENDFILE(", b": INQUIRE(",
    b": LOCKING(", b": OPEN(", b": READ(", b": REWIND(", b": BACKSPACE(",
    b": EOF(", b": $DEBUG\r\n- ".replace(b"$", b"$"), b": ALLOCATE\r\n- ",
    b": DEALLOCATE\r\n- ", b": BEGINTHREAD\r\n- ", b": MATH\r\n- ",
    b"\r\n- ",
]

# Small format strings at 0x489008..0x48906e (observed bytes).
FMT_SEVERITY_LINE = b"%s (%i): %s"   # 0x489008 / 0x489018
FMT_PERCENT_I = b"%i"                # 0x489014 / 0x489044 / 0x489068
FMT_CRLF = b"\r\n"                   # 0x489024
FMT_S_PERCENT_I = b"%s%i"            # 0x489028
FMT_PAREN_DASH_SP = b")\r\n- "       # 0x489030 (dword + word " \0")
FMT_PAREN_CRLF = b")\r\n"            # 0x489038 (dword, NUL-filled)
FMT_S_CRLF = b"%s\r\n"               # 0x48903c / 0x489060
FMT_CRLF_SSS = b"\r\n%s%s%s"         # 0x489048
FMT_PAREN_DASH_SP_2 = b")\r\n- "     # 0x489054 (dword + word, 0x456cc9 site)
FMT_PAREN_CRLF_2 = b")\r\n"          # 0x48905c (dword)
FMT_CRLF_W = b"\r\n"                 # 0x48906c (word)

S_FOR_DISABLE_STACK_TRACE = _Ref(0x488FDC, "FOR_DISABLE_STACK_TRACE")
S_MESSAGE_NOT_FOUND = _Ref(0x488FF4, "Message not found")
S_FOR_GENERATE_DEBUG_EXCEPTION = _Ref(0x489070, "FOR_GENERATE_DEBUG_EXCEPTION")
S_FOR_IS_DEBUGGER_PRESENT = _Ref(0x489090, "FOR__IS_DEBUGGER_PRESENT")
S_F77_DUMP_FLAG = _Ref(0x4890AC, "f77_dump_flag")
S_DECFORT_DUMP_FLAG = _Ref(0x4890BC, "decfort_dump_flag")
S_RUN_TIME_ERROR = b"run-time error "


# ---------------------------------------------------------------------------
# KERNEL32 imports (external to the binary).  IAT slots:
#   [0x47a050] FormatMessageA  [0x47a038] RaiseException  [0x47a054] DebugBreak
_KERNEL32_RESULT = {"FormatMessageA": 0}


def _KERNEL32_FormatMessageA(dwFlags: int, lpSource, dwMessageId: int,
                             dwLanguageId: int, lpBuffer, nSize: int,
                             Arguments) -> int:
    """IAT 0x47a050: FormatMessageA -> DWORD (stub; 0 = failure path)."""
    return _KERNEL32_RESULT["FormatMessageA"]


def _KERNEL32_RaiseException(dwExceptionCode: int, dwExceptionFlags: int,
                             nNumberOfArguments: int, lpArguments) -> None:
    """IAT 0x47a038: RaiseException (stub)."""
    return None


def _KERNEL32_DebugBreak() -> None:
    """IAT 0x47a054: DebugBreak (stub)."""
    return None


def forrtl_error_formatter(param_1: int, param_2: int, param_3: int,
                           param_4: int, param_5, param_6: int,
                           param_7: int, param_8, param_9: int,
                           param_10, param_11: int,
                           param_12=None) -> None:
    """Mirror of 0x456d50..0x457669 (see docstring).

    The 12 positional parameters keep the native register-slot names; the
    per-caller meaning of each is documented at the call sites.
    """
    iVar5 = param_1
    local_42 = 0
    local_14 = 0
    local_44 = g_msg_tail_word
    local_3e = 0
    local_8 = None
    local_18 = 0
    local_35c = bytearray(396)
    local_1d0 = bytearray(396)
    local_38 = bytearray(5)
    local_33 = 0
    # 0x456d78-0x456d8c: stack-trace disable probe
    iVar2 = FUN_0045bde0(S_FOR_DISABLE_STACK_TRACE)
    if iVar2 != 0:
        local_18 = 1
    # 0x456d8c-0x456dd2: scratch buffer allocation
    _outc = [None]
    iVar2 = FUN_00459990(0x4000, 0, _outc)
    if iVar2 == 0:
        local_10 = 1
        local_c = _outc[0]
        _cb, _co = _buf_base(local_c)
        for _i in range(0x1000):
            _cb[_co + 4 * _i:_co + 4 * _i + 4] = b"\x00\x00\x00\x00"
    else:
        local_10 = 0
        local_c = None
    # 0x456dd2-0x456df4: severity-class decode
    if param_1 == 0:
        param_1 = param_2
        uVar3 = 0
    else:
        param_1 = _u32(param_2) >> 0x1E
        uVar3 = param_2
    sVar10 = _i16(uVar3)
    if param_3 != 0:
        sVar10 = _i16(param_4)
    if 1 < _i32(param_1):
        param_1 = param_1 + 1
    # 0x456e02-0x456e56: message text acquisition
    if iVar5 == 0:
        if param_5 is None:
            # LAB_00456e56
            param_5 = S_MESSAGE_NOT_FOUND
        # LAB_00456e61: strcpy(local_35c, param_5)
        if isinstance(param_5, _Ref):
            _cstr_copy(local_35c, ("PTR", _ref_bytes(param_5), 0))
        else:
            _cstr_copy(local_35c, param_5)
    else:
        uVar3 = 0
        if g_message_table_count != 0:
            while uVar3 < g_message_table_count:
                if g_message_id_table[uVar3] == _i32(param_2):
                    param_3 = uVar3
                    break
                uVar3 = uVar3 + 1
        if uVar3 == g_message_table_count or _KERNEL32_FormatMessageA(
                0x600, g_message_ptr_table[param_3], 0, 0,
                ("PTR", local_35c, 0), 0x189, None) == 0:
            param_5 = S_MESSAGE_NOT_FOUND
            _cstr_copy(local_35c, ("PTR", _ref_bytes(param_5), 0))
    # 0x456e56-0x456eab: copy/expand into local_1d0
    if _i32(param_11) < 1:
        _cstr_copy(local_1d0, ("PTR", local_35c, 0))
    else:
        if param_9 == 0:
            param_10 = [param_12]
        FUN_0046f835(("PTR", local_1d0, 0), ("PTR", local_35c, 0), param_10)
    stderr_stream_init_once()
    # 0x456eab-..: output routing
    if param_7 == 0:
        if local_10 == 0:
            # 0x456eb7-0x456f2b: malloc'd "forrtl:" line
            _sev = g_severity_prefix_table[_i32(param_1)]
            uVar3 = _strlen(("PTR", _sev, 0))
            uVar7 = _strlen(("PTR", local_1d0, 0))
            _out8 = [None]
            iVar5b = FUN_00459990((uVar3 + 1) + (uVar7 + 1) + 0x13, 0, _out8)
            if iVar5b == 0:
                local_14 = 1
                local_8 = _out8[0]
                crt_sprintf1(local_8, FMT_SEVERITY_LINE,
                             ("PTR", _sev, 0), _i32(sVar10),
                             ("PTR", local_1d0, 0))
                pcVar11 = local_8
            else:
                crt_sprintf1(("PTR", local_38, 0), FMT_PERCENT_I,
                             _i32(sVar10))
                local_8 = ("PTR", local_38, 0)
                pcVar11 = local_8
            # joined_r0x0045749d
            local_c = pcVar11
            if local_14 != 0:
                FUN_00459a00(local_8)
            _out_tail(local_10, local_c, local_8, local_14, local_18,
                      param_1, param_2, param_6, param_7)
            return
        crt_sprintf1(local_c, FMT_SEVERITY_LINE,
                     ("PTR", g_severity_prefix_table[_i32(param_1)], 0),
                     _i32(sVar10), ("PTR", local_1d0, 0))
    else:
        if g_user_exit_hook_present[0] == 0:
            if local_10 == 0:
                # 0x456f3e-0x4571a0: malloc'd console "run-time error" text
                local_38[0:1] = b"F"
                uVar3 = _strlen(("PTR", S_RUN_TIME_ERROR, 0))
                if param_6 == 0xF:
                    local_38[0:1] = b"M"
                crt_sprintf1(("PTR", local_38, 1), FMT_PERCENT_I,
                             _i32(sVar10))
                local_33 = 0
                uVar7 = _strlen(("PTR", local_38, 0))
                iVar5c = 0x10
                if _i32(param_6) < 0x12:
                    iVar5c = _i32(param_6)
                uVar8 = _strlen(("PTR", g_error_class_string_table[iVar5c], 0))
                iVar2 = ((uVar3 + 1) + (uVar7 + 1) + (uVar8 + 1)) - 1
                iVar9 = _strlen(("PTR", local_1d0, 0))
                if _i32(param_6) < 0xB:
                    if param_8 is not None:
                        iVar2 = iVar2 + _strlen(param_8)
                    if iVar9 == 0:
                        iVar2 = iVar2 + 3
                    else:
                        iVar2 = iVar2 + 5
                uVar3b = iVar2 + 3 + iVar9
                _out8 = [None]
                iVar2 = FUN_00459990(uVar3b, 0, _out8)
                if iVar2 != 0:
                    # LAB_0045743c
                    local_8 = ("PTR", local_38, 0)
                    _gui_tail(local_10, local_c, local_8, local_14,
                              local_18, param_1, param_2, param_6,
                              param_7)
                    return
                local_14 = 1
                local_8 = _out8[0]
                _l8b, _l8o = _buf_base(local_8)
                for _i in range(uVar3b):
                    _l8b[_l8o + _i] = 0
                crt_sprintf1(local_8, FMT_CRLF_SSS, S_RUN_TIME_ERROR,
                             ("PTR", local_38, 0),
                             ("PTR", g_error_class_string_table[iVar5c], 0))
                if _i32(param_6) < 0xB:
                    if param_8 is not None:
                        _cstr_cat(local_8, param_8)
                    if iVar9 == 0:
                        _cat_bytes(local_8, FMT_PAREN_CRLF_2)
                    else:
                        _cat_bytes(local_8, FMT_PAREN_DASH_SP_2)
                _cstr_cat(local_8, ("PTR", local_1d0, 0))
                _cat_bytes(local_8, FMT_CRLF_W)
            else:
                # 0x4571a0-0x45743c: fprintf-buffer console text
                crt_sprintf1(local_c, FMT_CRLF)
                _cstr_cat(local_c, ("PTR", S_RUN_TIME_ERROR, 0))
                local_38[0:1] = b"F"
                if param_6 == 0xF:
                    local_38[0:1] = b"M"
                local_38[1] = 0
                _lcb, _lco = _buf_base(local_c)
                crt_sprintf1(("PTR", _lcb, _lco + _strlen(local_c)),
                             FMT_S_PERCENT_I, ("PTR", local_38, 0),
                             _i32(sVar10))
                iVar5c = _i32(param_6)
                if 0x11 < _i32(param_6):
                    iVar5c = 0x10
                _cstr_cat(local_c,
                          ("PTR", g_error_class_string_table[iVar5c], 0))
                iVar5d = _strlen(("PTR", local_1d0, 0))
                if _i32(param_6) < 0xB:
                    if param_8 is not None:
                        _cstr_cat(local_c, param_8)
                    if iVar5d == 0:
                        _cat_bytes(local_c, FMT_PAREN_CRLF)
                    else:
                        _cat_bytes(local_c, FMT_PAREN_DASH_SP)
                _lcb, _lco = _buf_base(local_c)
                crt_sprintf1(("PTR", _lcb, _lco + _strlen(local_c)),
                             FMT_S_CRLF, ("PTR", local_1d0, 0))
        else:
            # 0x45743c-0x45749b: GUI "F"/"M" text
            local_38[0:1] = b"F"
            if param_6 == 0xF:
                local_38[0:1] = b"M"
            crt_sprintf1(("PTR", local_38, 1), FMT_PERCENT_I, _i32(sVar10))
            uVar3 = _strlen(("PTR", local_1d0, 0))
            local_33 = 0
            iVar5c = 0x10
            if _i32(param_6) < 0x12:
                iVar5c = _i32(param_6)
            uVar7 = _strlen(("PTR", g_error_class_string_table[iVar5c], 0))
            uVar8 = _strlen(("PTR", local_38, 0))
            iVar2 = ((uVar8 - 1) + (uVar3 + 1) + (uVar7 + 1))
            if _i32(param_6) < 0xC:
                if param_8 is not None:
                    iVar2 = iVar2 + _strlen(param_8)
                iVar2 = iVar2 + _strlen(_word_bytes(local_44)) + 6
            else:
                iVar2 = iVar2 + 5
            _out8 = [None]
            iVar2 = FUN_00459990(iVar2, 0, _out8)
            if iVar2 == 0:
                local_14 = 1
                local_8 = _out8[0]
                _l8b, _l8o = _buf_base(local_8)
                _l8b[_l8o] = 0
                _cstr_cat(local_8, ("PTR", local_38, 0))
                _cstr_cat(local_8,
                          ("PTR", g_error_class_string_table[iVar5c], 0))
                _cstr_cat(local_8, ("PTR", local_1d0, 0))
                _cat_bytes(local_8, FMT_CRLF_W)
                _l8b[_l8o + _strlen(local_8)] = 0
            else:
                # LAB_0045743c
                local_8 = ("PTR", local_38, 0)
    # 0x45749b-0x4574a8: common tail
    if g_user_exit_hook_present[0] == 0:
        pcVar11 = local_8
        if local_10 != 0:
            _out_tail(local_10, local_c, local_8, local_14, local_18,
                      param_1, param_2, param_6, param_7)
            return
    else:
        pcVar11 = local_8
        if local_10 != 0:
            _cstr_cat(local_c, local_8)
    # joined_r0x0045749d
    local_c = pcVar11
    if local_14 != 0:
        FUN_00459a00(local_8)
    _out_tail(local_10, local_c, local_8, local_14, local_18,
              param_1, param_2, param_6, param_7)
    return


def _word_bytes(w: int) -> bytes:
    """The native local_44 word read as a C string (best-effort render of
    the 2-byte field; UNRESOLVED native contents)."""
    return bytes((w & 0xFF, (w >> 8) & 0xFF))


def _cat_bytes(dst, blob) -> None:
    """Native dword/word append idiom at the dst NUL position."""
    dbuf, doff = _buf_base(dst)
    end = doff + _strlen(dst)
    dbuf[end:end + len(blob)] = blob


def _ref_bytes(ref) -> bytearray:
    """Placeholder buffer for a _Ref string literal (UNRESOLVED contents;
    renders as the empty string so the branch structure is exercised)."""
    return bytearray(b"\x00")


def _out_tail(local_10: int, local_c, local_8, local_14: int,
              local_18: int, param_1: int, param_2: int, param_6: int,
              param_7: int) -> None:
    """LAB_004574a8 onward: handler callback, output sink, frees, and the
    fatal (param_1 == 4) teardown path."""
    from pansym import trace as _trace
    if _trace.enabled("PANSYM_FATAL_TRACE") and _i32(param_1) == 4:
        import traceback
        traceback.print_stack()
        print("FATAL formatter: code=0x%08X param_6=%r param_7=%r" %
              (param_2 & 0xFFFFFFFF, param_6, param_7))
    if _i32(param_1) != 4:
        if (g_error_handler_block[0] is not None and local_18 == 0 and
                local_10 != 0 and g_error_handler_block[0][1] != 0):
            FUN_00457710(g_error_handler_block[0][0], local_c)
        FUN_00458b30(param_7, local_c)
        if local_10 != 0:
            FUN_00459a00(local_c)
            return
        if local_14 == 0:
            return
        FUN_00459a00(local_8)
        return
    iVar5 = FUN_0045bde0(S_FOR_GENERATE_DEBUG_EXCEPTION)
    if (iVar5 != 0 and _i32(param_2) != 0xC00000A9 and
            g_error_handler_block[0] is not None and
            g_error_handler_block[0][1] == 0):
        _KERNEL32_RaiseException(0xC0000025, 1, 0, None)
        return
    if (local_18 == 0 and g_error_handler_block[0] is not None and
            local_10 != 0):
        FUN_00457710(g_error_handler_block[0][0], local_c)
    FUN_00458b30(param_7, local_c)
    if local_10 == 0:
        if local_14 == 0:
            return
        pcVar11 = local_8
    else:
        pcVar11 = local_c
    FUN_00459a00(pcVar11)
    # LAB_004575ae
    if g_error_handler_block[0] is not None and \
            g_error_handler_block[0][1] != 0:
        return
    FUN_0045c250()
    if g_error_handler_block[0] is not None:
        FUN_00459a00(g_error_handler_block[0][0][0])
        FUN_00459a00(g_error_handler_block[0][0][1])
        FUN_00459a00(g_error_handler_block[0][0])
        FUN_00459a00(g_error_handler_block[0])
        g_error_handler_block[0] = None
    iVar5 = FUN_0045bde0(S_FOR_IS_DEBUGGER_PRESENT)
    if iVar5 != 0:
        _KERNEL32_DebugBreak()
    iVar5 = FUN_0045bde0(S_F77_DUMP_FLAG)
    if iVar5 == 0:
        iVar5 = FUN_0045bde0(S_DECFORT_DUMP_FLAG)
    if iVar5 == 0:
        if g_user_exit_hook_present[0] != 0:
            FUN_00478970(1)
        FUN_0046e254(param_2)
    FUN_0046f81e()
    return


def _gui_tail(local_10: int, local_c, local_8, local_14: int,
              local_18: int, param_1: int, param_2: int, param_6: int,
              param_7: int) -> None:
    """LAB_0045743c join for the console-app malloc-failure path."""
    if g_user_exit_hook_present[0] == 0:
        pcVar11 = local_8
        if local_10 != 0:
            _out_tail(local_10, local_c, local_8, local_14, local_18,
                      param_1, param_2, param_6, param_7)
            return
    else:
        pcVar11 = local_8
        if local_10 != 0:
            _cstr_cat(local_c, local_8)
    local_c = pcVar11
    if local_14 != 0:
        FUN_00459a00(local_8)
    _out_tail(local_10, local_c, local_8, local_14, local_18,
              param_1, param_2, param_6, param_7)
    return


# Backward-compat alias: callers import the raw name.
FUN_00456d50 = forrtl_error_formatter
