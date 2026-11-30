"""forrtl_exception_filter (FUN_00447fb0) — FORRTL exception filter /
dispatcher: copies the exception and context records into the
per-thread handler state block g_error_handler_block, then dispatches on
the exception code low word to error_report_basic message reports.

Native: 0x447fb0 .. 0x448b9a (exclusive end), 3050 addresses, 308 basic
blocks (Ghidra 12.2).  Caller: 0x478a50 (SEH filter registration).
Callees: deref_logical_string_test (0x45bde0), error_report_basic
(0x456760), crt_signal (0x46e803).

Model notes (verified against the capstone-disassembled PE image, RVA==file
offset for .text):
- param_2 is the two-dword record {exception_record_ptr, context_record_ptr};
  both are modelled as Python lists of dwords.  param_2[0] ("puVar8") element 0
  holds the exception code; param_2[1] ("puVar14") is the context record.
- g_error_handler_block (0x26c8210) is an int* to a 3-dword state object:
  [0] -> record REC, REC[0] -> 0x14-dword block (exception record copy),
  REC[1] -> 0xb3-dword block (context record copy); [1], [2] are flags.
  Modelled as g_error_handler_block = [REC, flag1, flag2] with
  REC = [BLK20, BLK179] (published by forrtl_runtime_init, 0x447ba0).
- Unaligned dword/word moves (native MOVSD.REP / MOVSW from EBX+0x42 to
  EBX+0x38, and the unaligned stores at +0x7e/+0x82/+0x86) are modelled with
  explicit unaligned read/write helpers on the dword list.
- VERIFIED DIVERGENCE from Ghidra pseudocode (translated per assembly,
  capstone addresses below): the post-gate condition cascade at 0x448818.
  Native:
    edi = uVar6 & 0x10000; ecx = math_op_code_slot; eax = exception_report_gate
    0x44882e jne 0x448869 (uVar1 body)        if edi != 0
    0x448832 jne 0x448838 (joined block B)    elif eax != 0
    0x448836 jne 0x448869 (uVar1 body)        elif ecx != 0
    fall -> block B (exception_report_counter += 1; flag=1; report; bVar4 = true)
  Block at 0x448869 re-tests the same three values:
    0x44886b jne body / 0x44886f jne body / 0x448873 je body
    fall -> fd8<3 tail (bVar4 = false; goto LAB_00448b24)
  Ghidra renders this as  outer=(edi!=0 || (eax==0 && ecx!=0))  {
  inner=(edi!=0||eax!=0||ecx==0) ? body : fd8-tail }, which mis-routes the
  cases (edi==0 && eax!=0) and (edi==0 && eax==0 && ecx==0) into the body.
  Native reachability partition:
    uVar13!=0                      -> uVar1 body
    uVar13==0 && a074!=0           -> joined block B
    uVar13==0 && a074==0 && c0c!=0 -> fd8<3 tail (bVar4=false)
    uVar13==0 && a074==0 && c0c==0 -> joined block B
- error_report_basic two-argument calls (native PUSH pairs, e.g.
  error_report_basic(0xc000009e, 0)): the on-disk model takes
  (code, source_ref, param_3, *_ignored) -- integration discrepancy
  UNRESOLVED (native cdecl; the third formal slot is unread stack
  garbage).  Call structure and arity are kept native via the legacy
  alias.
- All comma operators ((a, b) in C) are modelled as tuple-index [1] with the
  side-effect call evaluated (iteration-13 convention).


Moved from the flat ``port_sync/FUN_00447fb0.py`` to
``pansym/runtime/forrtl/forrtl_exception_filter.py`` (deep-refactor step 16,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_00447fb0.py``
is now a module-alias transition shim resolving to this
module object."""

# --- globals touched (native addresses) -------------------------------------
runtime_flag_word = [0]          # @ 0x603fd4  (uVar6: runtime flag word)
exception_report_counter = [0]   # @ 0x603fd8  (report counter)
dispatcher_flag_slot = [0]       # @ 0x489c10  (registry name, s2)
math_op_code_slot = [0]          # @ 0x489c0c  (registry name, s2)
exception_report_gate = [0]      # @ 0x48a074
g_error_handler_block = None     # @ 0x26c8210  handler state object (see header)

ENV_FOR_IGNORE_EXCEPTIONS = "FOR_IGNORE_EXCEPTIONS"        # @ 0x483a80
ENV_FOR_IS_DEBUGGER_PRESENT = "FOR__IS_DEBUGGER_PRESENT"   # @ 0x483a98

# Legacy aliases for the raw global names.
DAT_00603FD4 = runtime_flag_word
DAT_00603FD8 = exception_report_counter
DAT_00489C10 = dispatcher_flag_slot
DAT_00489C0C = math_op_code_slot
DAT_0048A074 = exception_report_gate
DAT_026C8210 = None              # raw module-level model (see header)
S_FOR_IGNORE_EXCEPTIONS = ENV_FOR_IGNORE_EXCEPTIONS
S_FOR__IS_DEBUGGER_PRESENT = ENV_FOR_IS_DEBUGGER_PRESENT

from pansym.runtime.forrtl.deref_logical_string_test import deref_logical_string_test  # native 0x45bde0
from pansym.runtime.forrtl.error_report_basic import FUN_00456760   # native 0x456760 (error_report_basic)
from pansym.native.crt_signal import crt_signal      # native 0x46e803


def _u32(x: int) -> int:
    return x & 0xffffffff


def _rd_dword_unaligned(buf, byteoff: int) -> int:
    """Unaligned dword read (native MOVSD source at non-dword-aligned addr)."""
    i = byteoff >> 2
    sh = (byteoff & 3) * 8
    if sh == 0:
        return buf[i] & 0xffffffff
    return ((buf[i] >> sh) | (buf[i + 1] << (32 - sh))) & 0xffffffff


def _wr_dword_unaligned(buf, byteoff: int, val: int) -> None:
    """Unaligned dword store; only the covered bytes change (native MOVSD)."""
    i = byteoff >> 2
    sh = (byteoff & 3) * 8
    val &= 0xffffffff
    if sh == 0:
        buf[i] = val
        return
    buf[i] = (buf[i] & ((1 << sh) - 1)) | ((val << sh) & 0xffffffff)
    buf[i + 1] = (buf[i + 1] & (0xffffffff << (32 - sh)) & 0xffffffff) | (val >> (32 - sh))


def _signal_continue(sig: int) -> bool:
    """Native crt_signal gate: continue iff result in {-1,0,1,3,4}.

    The second crt_signal(sig, iVar2) call is evaluated for its side
    effect (comma operator) before the value test.
    """
    iVar2 = crt_signal(sig, 0)
    return not (iVar2 != -1
                and (crt_signal(sig, iVar2), iVar2 != 0)[1]
                and iVar2 != 1 and iVar2 != 3 and iVar2 != 4)


def _clear_handler_state_copies() -> None:
    """LAB_00448b24 prologue: zero the handler-state record copies and flag."""
    if g_error_handler_block is not None:
        puVar14z = g_error_handler_block[0][0]
        for iVar7 in range(0x14):
            puVar14z[iVar7] = 0
        puVar14z = g_error_handler_block[0][1]
        for iVar7 in range(0xb3):
            puVar14z[iVar7] = 0
        g_error_handler_block[1] = 0


def forrtl_exception_filter(param_1, param_2) -> int:
    """Mirror of 0x447fb0..0x448b99 (FORRTL exception filter; see header)."""
    bVar5 = False
    iVar7 = deref_logical_string_test(ENV_FOR_IGNORE_EXCEPTIONS)
    uVar6 = runtime_flag_word[0]
    if iVar7 != 0:
        return 0
    puVar14 = param_2[1]
    puVar8 = param_2[0]
    puVar10 = puVar8[0] & 0xffff
    if puVar10 == 0xaa:
        param_2_sub = puVar8[5]
        # LAB_0044800c:
        if dispatcher_flag_slot[0] != 0:
            return 0xffffffff
        if param_1 is not None:
            sw = math_op_code_slot[0]
            if sw == 0x18:
                if (param_1[0] & 0x1ffe0) == 0xa0:
                    return 0xffffffff
            elif sw == 0x19:
                if (param_1[0] & 0x1ffe0) == 0x340:
                    return 0xffffffff
            elif sw == 0x1a:
                if (param_1[0] & 0x1ffe0) == 0x360:
                    return 0xffffffff
            elif sw == 0x1b:
                if (param_1[0] & 0x1ffe0) == 0x1a0:
                    return 0xffffffff
            elif sw == 0x1c:
                if (param_1[0] & 0x1ffe0) == 0x260:
                    return 0xffffffff
            elif sw == 0x1d:
                if (param_1[0] & 0x1ffe0) == 0x1c0:
                    return 0xffffffff
            elif sw == 0x1e:
                if (param_1[0] & 0x1ffe0) == 0x3e0:
                    return 0xffffffff
            elif sw == 0x22:
                if (param_1[0] & 0x1ffe0) == 0x280:
                    return 0xffffffff
            elif sw == 0x23:
                if (param_1[0] & 0x1ffe0) == 0x2c0:
                    return 0xffffffff
    elif puVar10 != 0x93:
        param_2_sub = None
        # LAB_0044800c (same guard block, no param_2 reassignment):
        if dispatcher_flag_slot[0] != 0:
            return 0xffffffff
        if param_1 is not None:
            sw = math_op_code_slot[0]
            if sw == 0x18:
                if (param_1[0] & 0x1ffe0) == 0xa0:
                    return 0xffffffff
            elif sw == 0x19:
                if (param_1[0] & 0x1ffe0) == 0x340:
                    return 0xffffffff
            elif sw == 0x1a:
                if (param_1[0] & 0x1ffe0) == 0x360:
                    return 0xffffffff
            elif sw == 0x1b:
                if (param_1[0] & 0x1ffe0) == 0x1a0:
                    return 0xffffffff
            elif sw == 0x1c:
                if (param_1[0] & 0x1ffe0) == 0x260:
                    return 0xffffffff
            elif sw == 0x1d:
                if (param_1[0] & 0x1ffe0) == 0x1c0:
                    return 0xffffffff
            elif sw == 0x1e:
                if (param_1[0] & 0x1ffe0) == 0x3e0:
                    return 0xffffffff
            elif sw == 0x22:
                if (param_1[0] & 0x1ffe0) == 0x280:
                    return 0xffffffff
            elif sw == 0x23:
                if (param_1[0] & 0x1ffe0) == 0x2c0:
                    return 0xffffffff
    else:
        param_2_sub = None

    if g_error_handler_block is not None:
        puVar11 = g_error_handler_block[0][0]
        for iVar7 in range(0x14):
            puVar11[iVar7] = puVar8[iVar7]
        puVar12 = g_error_handler_block[0][1]
        for iVar7 in range(0xb3):
            puVar12[iVar7] = puVar14[iVar7]

    bVar4 = False
    iVar7 = deref_logical_string_test(ENV_FOR_IS_DEBUGGER_PRESENT)
    if iVar7 != 0:
        bVar5 = True
        if g_error_handler_block is not None:
            g_error_handler_block[1] = 1

    goto_b24 = False   # models the native goto LAB_00448b24
    broke = False      # models `break` out of the dispatch switch

    if puVar10 == 0x2:
        FUN_00456760(0xc000009e, 0)
    elif puVar10 == 0x3:
        if bVar5:
            return 1
        FUN_00456760(0xc000009f, 0)
    elif puVar10 == 0x4:
        FUN_00456760(0xc00000a0, 0)
    elif puVar10 == 0x5:
        if not _signal_continue(0xb):
            return 0
        FUN_00456760(0xc000009d, 0)
    elif puVar10 == 0x6:
        FUN_00456760(0xc00000a7, 0)
    elif puVar10 == 0x1d:
        if not _signal_continue(4):
            return 0
        FUN_00456760(0xc00000a8, 0)
    elif puVar10 == 0x25:
        FUN_00456760(0xc00000a9, 0)
    elif puVar10 == 0x26:
        FUN_00456760(0xc00000ab, 0)
    elif puVar10 == 0x8c:
        FUN_00456760(0xc00000a1, 0)
    elif puVar10 == 0x8d:
        if not _signal_continue(8):
            return 0
        FUN_00456760(0xc00000a2, 0)
    elif puVar10 == 0x8e:
        if not _signal_continue(8):
            return 0
        if g_error_handler_block is not None:
            bVar4 = True
            if g_error_handler_block[2] == 1:
                goto_b24 = True
            else:
                g_error_handler_block[1] = 1
        if not goto_b24:
            FUN_00456760(0x80000049, 0)
    elif puVar10 == 0x90:
        if not _signal_continue(8):
            return 0
        if g_error_handler_block is not None:
            bVar4 = True
            if g_error_handler_block[2] == 1:
                goto_b24 = True
            else:
                g_error_handler_block[1] = 1
        if not goto_b24:
            FUN_00456760(0x80000041, 0)
    elif puVar10 == 0x91:
        if not _signal_continue(8):
            return 0
        if g_error_handler_block is not None:
            bVar4 = True
            if g_error_handler_block[2] == 1:
                goto_b24 = True
            else:
                g_error_handler_block[1] = 1
        if not goto_b24:
            FUN_00456760(0x80000048, 0)
    elif puVar10 == 0x92:
        FUN_00456760(0xc00000a3, 0)
    elif puVar10 == 0x93:
        if not _signal_continue(8):
            return 0
        if g_error_handler_block is not None:
            bVar4 = True
            if g_error_handler_block[2] == 1:
                goto_b24 = True
        if not goto_b24:
            uVar13 = uVar6 & 0x10000
            # native condition cascade at 0x448818 (see header; Ghidra's
            # nesting here is a VERIFIED DIVERGENCE, translated per assembly):
            if (uVar13 != 0
                    or (exception_report_gate[0] == 0
                        and math_op_code_slot[0] != 0)):
                # block at 0x448869: identical re-test of the three values
                if (uVar13 != 0 or exception_report_gate[0] != 0
                        or math_op_code_slot[0] == 0):
                    # uVar1 body (native 0x4488a4); reachable natively only
                    # when uVar13 != 0 (all other routes go to block B / tail).
                    bVar4 = False
                    uVar1 = puVar14[10][0] & 0xffff
                    bVar4 = False
                    if (uVar1 == 0xfdd9 or
                        (((uVar1 & 0xff) == 0xd9 or (uVar1 & 0xff) == 0xdd)
                         and ((uVar1 & 0x3800) == 0x1800))):
                        bVar4 = True
                    if param_1 is None:
                        if (uVar13 != 0) and bVar4:
                            if uVar1 == 0xfdd9:
                                puVar14[0xe] = 0
                                puVar14[0xf] = 0
                                # *(undefined2 *)(puVar14 + 0x10) = 0 (word store)
                                puVar14[0x10] = puVar14[0x10] & 0xffff0000
                                puVar14[8] = puVar14[8] & 0xffffffcf
                            else:
                                if (uVar1 & 0xff) == 0xd9:
                                    puVar14[0xc][0] = 0
                                else:
                                    puVar10_p = puVar14[0xc]
                                    puVar10_p[0] = 0
                                    puVar10_p[1] = 0
                                uVar15 = puVar14[0xe]
                                uVar3 = puVar14[0xf]
                                uVar2 = puVar14[0x10] & 0xffff
                                # native: ESI = EBX+0x42, EDI = EBX+0x38,
                                # MOVSD.REP x 0x11, MOVSW (unaligned slide)
                                for _k in range(0x11):
                                    _wr_dword_unaligned(puVar14, 0x38 + 4 * _k,
                                                        _rd_dword_unaligned(puVar14, 0x42 + 4 * _k))
                                # word copy at byte 0x38 + 0x44 = 0x7c:
                                _b7c = _rd_dword_unaligned(puVar14, 0x7e)
                                _wr_dword_unaligned(puVar14, 0x7c,
                                                    (puVar14[0x1f] & 0xffff0000) | (_b7c & 0xffff))
                                _wr_dword_unaligned(puVar14, 0x7e, uVar15)
                                _wr_dword_unaligned(puVar14, 0x82, uVar3)
                                # *(undefined2 *)(puVar14 + 0x86) = uVar2
                                _w86 = _rd_dword_unaligned(puVar14, 0x84)
                                _wr_dword_unaligned(puVar14, 0x84,
                                                    (_w86 & 0xffff0000) | (uVar2 & 0xffff))
                                puVar14[9] = puVar14[9] | (3 << ((puVar14[8] & 0x3800) >> 10))
                                puVar14[8] = (((puVar14[8] & 0x3800) + 0x800) & 0x3800
                                              | (puVar14[8] & 0xffffc7cf))
                    else:
                        if uVar13 != 0:
                            if bVar4:
                                if g_error_handler_block is not None:
                                    puVar14z = g_error_handler_block[0][0]
                                    for iVar7 in range(0x14):
                                        puVar14z[iVar7] = 0
                                    puVar14z = g_error_handler_block[0][1]
                                    for iVar7 in range(0xb3):
                                        puVar14z[iVar7] = 0
                                    g_error_handler_block[1] = 0
                                return 0
                            # native: `if (uVar13 != 0)` re-test at 0x448a02 is
                            # redundant inside this branch (uVar13 != 0 already)
                            param_1[0x10] = 0
                            param_1[0x11] = 0
                            param_1[0x12] = 0
                            param_1[0x13] = 0
                    # fd8<3 tail (native 0x448875; DEAD per assembly for the
                    # reachable uVar13!=0 route, kept for literal structure)
                    if (uVar6 & 0x200) != 0:
                        exception_report_counter[0] = exception_report_counter[0] + 1
                        if exception_report_counter[0] < 3:
                            if g_error_handler_block is not None:
                                g_error_handler_block[1] = 0
                            FUN_00456760(0x8000004a, 0)
                    bVar4 = False
                    goto_b24 = True
                else:
                    # fd8<3 tail via 0x448869 fall-through (uVar13==0 &&
                    # a074==0 && c0c!=0): bVar4 = false; goto LAB_00448b24
                    if (uVar6 & 0x200) != 0:
                        exception_report_counter[0] = exception_report_counter[0] + 1
                        if exception_report_counter[0] < 3:
                            if g_error_handler_block is not None:
                                g_error_handler_block[1] = 0
                            FUN_00456760(0x8000004a, 0)
                    bVar4 = False
                    goto_b24 = True
            else:
                # joined_r0x004482f0 block B (native 0x448838 fall-through)
                exception_report_counter[0] = exception_report_counter[0] + 1
                if g_error_handler_block is not None:
                    g_error_handler_block[1] = 1
                FUN_00456760(0x8000004a, 0)
                broke = True
    elif puVar10 == 0x94:
        FUN_00456760(0xc00000a4, 0)
    elif puVar10 == 0x95:
        FUN_00456760(0xc00000a5, 0)
    elif puVar10 == 0x96:
        FUN_00456760(0xc00000a6, 0)
    elif puVar10 == 0xaa:
        aa_sw = param_2_sub
        if aa_sw == 0xffffffe7:
            FUN_00456760(0xc000009b, 1, 7)
        elif aa_sw == 0xffffffe8:
            FUN_00456760(0xc000009b, 1, 6)
        elif aa_sw == 0xffffffe9:
            FUN_00456760(0xc000009b, 1, 5)
        elif aa_sw == 0xffffffea:
            FUN_00456760(0xc000009b, 1, 4)
        elif aa_sw == 0xffffffeb:
            FUN_00456760(0xc000009b, 1, 3)
        elif aa_sw == 0xffffffec:
            FUN_00456760(0xc000009b, 1, 2)
        elif aa_sw == 0xffffffed:
            FUN_00456760(0xc000009b, 1, 1)
        elif aa_sw == 0xffffffee:
            FUN_00456760(0xc000009a, 0)
        elif aa_sw == 0xffffffef:
            FUN_00456760(0xc0000096, 0)
        elif aa_sw == 0xfffffff0:
            FUN_00456760(0xc0000095, 0)
        elif aa_sw == 0xfffffff1:
            FUN_00456760(0xc0000094, 0)
        elif aa_sw == 0xfffffff2:
            FUN_00456760(0xc0000093, 0)
        elif aa_sw == 0xfffffff3:
            FUN_00456760(0xc0000092, 0)
        elif aa_sw == 0xfffffff4:
            FUN_00456760(0xc0000091, 0)
        elif aa_sw == 0xfffffff5:
            FUN_00456760(0xc0000090, 0)
        elif aa_sw == 0xfffffff6:
            FUN_00456760(0xc000008f, 0)
        elif aa_sw == 0xfffffff7:
            FUN_00456760(0xc000008e, 0)
        elif aa_sw == 0xfffffff8:
            FUN_00456760(0xc000008d, 0)
        elif aa_sw == 0xfffffff9:
            if not _signal_continue(8):
                return 0
            FUN_00456760(0xc000008c, 0)
        elif aa_sw == 0xfffffffa:
            if not _signal_continue(8):
                return 0
            if g_error_handler_block is not None:
                g_error_handler_block[1] = 1
            FUN_00456760(0x80000041, 0)
            goto_b24 = True
        elif aa_sw == 0xfffffffb:
            if not _signal_continue(8):
                return 0
            # goto joined_r0x004482f0:
            exception_report_counter[0] = exception_report_counter[0] + 1
            if g_error_handler_block is not None:
                g_error_handler_block[1] = 1
            FUN_00456760(0x8000004a, 0)
            broke = True
        elif aa_sw == 0xfffffffc:
            if not _signal_continue(8):
                return 0
            if g_error_handler_block is not None:
                g_error_handler_block[1] = 1
            FUN_00456760(0x80000049, 0)
            goto_b24 = True
        elif aa_sw == 0xfffffffd:
            if not _signal_continue(8):
                return 0
            if g_error_handler_block is not None:
                g_error_handler_block[1] = 1
            FUN_00456760(0x80000048, 0)
            goto_b24 = True
        elif aa_sw == 0xfffffffe:
            FUN_00456760(0xc0000047, 0)
        elif aa_sw == 0xffffffff:
            FUN_00456760(0xc0000046, 0)
        else:
            FUN_00456760(0xc000009c, 2, aa_sw, aa_sw)
    elif puVar10 == 0xfd:
        FUN_00456760(0xc00000aa, 0)
    else:
        # default: uVar15 = 0xc00000ac; LAB_00448b17
        FUN_00456760(0xc00000ac, 2, puVar10, puVar10)

    if not goto_b24:
        bVar4 = True
    # LAB_00448b24:
    _clear_handler_state_copies()
    if bVar4:
        if not bVar5:
            return 1
        if g_error_handler_block is not None and g_error_handler_block[2] == 0:
            g_error_handler_block[2] = 1
        return 0
    return 0xffffffff


# Backward-compatible native alias.
FUN_00447fb0 = forrtl_exception_filter
