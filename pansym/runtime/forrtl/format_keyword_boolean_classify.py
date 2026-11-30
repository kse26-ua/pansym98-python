"""format_keyword_boolean_classify (FUN_004466a0) — format-keyword decode
and two-way classification: builds a translated keyword buffer and
strcmp-matches it against two fixed .rdata strings, reporting 0/1.

Native address range: 0x4466a0 .. 0x4467e7 (exclusive end), 327 addresses,
34 basic blocks (Ghidra 12.2).
Native signature:  int FUN_004466a0(undefined4 param_1, byte *param_2,
                   undefined4 *param_3)   [cdecl, 3 args; plain RET]
Frame:             PUSH EBP; MOV EBP,ESP; SUB ESP,0x70; PUSH EBX/ESI/EDI
                   locals: local_74[96] @ EBP-0x70, local_14[3] @ EBP-0x10,
                   local_8 @ EBP-0x4 (names per Ghidra)
Globals touched:   DAT_004839d8, DAT_004839dc (read-only compare strings)
Calls:             descriptor_item_parse (0x459540); heap_block_allocate
                   (0x459990); locale_toupper (0x46e0b8);
                   free_notify_callback (0x459a00)
Caller:            formatted_write (FUN_00444f80, this batch) — the
                   cb+0x11c 0x80000-flag path that arms the related-unit
                   pending-write flag (cb+0x7c aux record +0x1e/+0x0c).

Translation notes (facts preserved from the literal translation):
- param_2 is modelled as a bytearray (native `byte *`; written and read).
- param_3 is a single int32 out-slot (native `undefined4 *`); modelled as a
  1-element list.
- local_14[0] receives a native char* into local_74 from
  descriptor_item_parse; it is modelled here as a byte OFFSET into
  local_74.  UNRESOLVED cross-module convention: absolute pointer vs.
  offset is fixed when the 0x459540 binding is reconciled; the read
  below is `local_74[local_14[0] + i]` under the offset convention
  (majority caller convention, same cell-list style as FUN_0044cde0).
- The 0x459990(esi+1, 0, &param_2) call REBINDS param_2 to a fresh
  esi+1-byte buffer natively (LEA ECX,[EBP+0xc] = &param_2 slot).
  Modelled with a private out-cell; the rebind is an UNRESOLVED
  cross-module seam (the caller's slot keeps its original buffer; the
  byte translation below runs on the original buffer contents).
- locale_toupper is fed the SIGN-EXTENDED char (MOVSX); its return (AL)
  is stored as one byte.
- The two string compares are the Watcom 2-bytes-per-iteration strcmp with
  the SBB/SBB sign idiom (result -1/0/+1, unsigned byte compare of the
  global string against param_2).  Mirrored literally via _watcom_strcmp,
  used at both call sites.
- DAT_004839d8 / DAT_004839dc contents are not present in the deterministic
  export artifacts -> UNRESOLVED: native bytes of both globals (placeholder
  empty strings; reconciled when their .rdata bytes are read from the
  binary).
- -0x3fffffd0 (pseudo) == 0xc0000030 (asm MOV EAX) — same int32; the
  module returns it as the "matches neither keyword" status.


Moved from the flat ``port_sync/FUN_004466a0.py`` to
``pansym/runtime/forrtl/format_keyword_boolean_classify.py`` (deep-refactor step 17b,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_004466a0.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations

from pansym.runtime.forrtl.descriptor_item_parse import descriptor_item_parse  # native 0x459540 (polished)
from pansym.native.heap import heap_block_allocate  # native 0x459990 (polished)
from pansym.native.locale_toupper import locale_toupper  # native 0x46e0b8 (polished)
from pansym.runtime.forrtl.free_notify_callback import free_notify_callback  # native 0x459a00 (polished)


def _i32(x: int) -> int:
    """Wrap to signed 32-bit, modelling x86 32-bit register arithmetic."""
    x &= 0xFFFFFFFF
    return x - 0x100000000 if x & 0x80000000 else x


def _i8(x: int) -> int:
    """Sign-extend a byte to int32 (MOVSX)."""
    x &= 0xFF
    return x - 0x100 if x & 0x80 else x


# Globals at their native addresses.
# UNRESOLVED: native .rdata bytes of DAT_004839d8 / DAT_004839dc (compare
# targets, 4 bytes apart).  Placeholders are empty C strings.
DAT_004839d8 = bytearray(b"\x00")        # @ 0x4839d8
DAT_004839dc = bytearray(b"\x00")        # @ 0x4839dc


def _watcom_strcmp(global_buf: bytearray, param_buf: bytearray) -> int:
    """Watcom 2-bytes-per-iteration strcmp (SBB/SBB sign idiom).

    Returns 0 on equality, -1 when the global byte < the param byte,
    +1 otherwise (unsigned byte compares, exactly the native idiom).
    """
    iVar2 = 0
    pb = 0          # byte index into both strings
    mismatch = False
    while True:
        dl = global_buf[pb]
        bl = param_buf[pb]
        if dl != bl:
            mismatch = True
            break   # -> 0x44675b-style sign idiom below
        if dl == 0:
            break   # equal, iVar2 stays 0
        dl = global_buf[pb + 1]
        bl = param_buf[pb + 1]
        if dl != bl:
            mismatch = True
            break
        pb += 2
        if dl == 0:
            break   # equal, iVar2 stays 0
    if mismatch:
        iVar2 = -1 if dl < bl else 1
    return iVar2


def format_keyword_boolean_classify(param_1, param_2: bytearray,
                                    param_3: list) -> int:
    """Mirror of 0x4466a0..0x4467e6.

    param_1:   opaque (passed through to descriptor_item_parse).
    param_2:   bytearray (native `byte *`).
    param_3:   1-element list (native `undefined4 *`; param_3[0] written:
               0 when the keyword matches DAT_004839d8, 1 on DAT_004839dc).
    Returns: int32 status (EAX; 0 or the callee status, else 0xc0000030).
    """
    # Stack locals.
    local_74 = bytearray(96)    # @ EBP-0x70  (Ghidra local_74[96])
    local_14 = [0, 0, 0]        # @ EBP-0x10  (Ghidra local_14[3])
    local_8 = 0                 # @ EBP-0x4   (Ghidra local_8)

    # 0x4466b5-0x4466cf: descriptor_item_parse(param_1, param_2,
    #                    &local_14[0], local_74)
    iVar2 = descriptor_item_parse(param_1, param_2, local_14, local_74)
    # 0x4466d5-0x4466d6: TEST EAX,EAX; JNZ 0x4467e0
    if iVar2 == 0:
        # 0x4466d8-0x4466d9: MOV ESI,[EBP-0x4] (local_8)
        esi = local_8
        # 0x4466db-0x4466dc: MOV EBX,[EBP-0x10] (local_14[0])
        ebx = local_14[0]
        # 0x4466dd-0x4466ea: 0x459990(esi+1, 0, &param_2) — native rebinds
        #                    param_2 to a fresh esi+1-byte buffer.
        # UNRESOLVED rebind: modelled with a private out-cell so the
        # polished allocator signature is honored; the caller's slot is
        # intentionally left unchanged (see module docstring).
        out_p2 = [param_2]
        iVar2 = heap_block_allocate(esi + 1, 0, out_p2)
        # 0x4466f0-0x4466f1: TEST EAX,EAX; JNZ 0x4467e0
        if iVar2 == 0:
            # 0x4466f3-0x4466f6: XOR EDI,EDI; TEST ESI,ESI; JLE 0x446706
            iVar2 = 0
            edi = 0
            if esi > 0:
                # 0x4466f8..0x446704: per-byte translate loop
                while True:
                    # 0x4466f8: MOVSX EAX,byte ptr [EDI+EBX]
                    # 0x4466fb-0x4466fd: locale_toupper(eax)
                    b = locale_toupper(_i8(local_74[ebx + edi]))
                    # 0x4466fe-0x446700: param_2[edi] = AL
                    param_2[edi] = b & 0xFF
                    # 0x446701-0x446704: INC EDI; CMP EDI,ESI; JL loop head
                    edi += 1
                    if edi >= esi:
                        break

            # 0x446706-0x446709: param_2[esi] = 0
            param_2[esi] = 0
            # 0x44670e-0x446716: CMP byte[EDI+ESI-1],0x20; JNZ 0x44672c;
            #                    CMP ESI,1; JLE 0x44672c   (space-trim loop)
            while param_2[esi - 1] == 0x20 and esi > 1:
                # 0x44671f: param_2[esi-1] = 0
                param_2[esi - 1] = 0
                # 0x446722-0x446726: DEC ESI; CMP byte[EDI+ESI-1],0x20;
                #                    JZ loop head (fall-through matches)
                esi -= 1
            local_8 = esi

            # ---- strcmp(param_2, DAT_004839d8) — 2 bytes/iteration ----
            # 0x44672c-0x446733: ESI = param_2; EAX = 0x4839d8
            iVar2 = _watcom_strcmp(DAT_004839d8, param_2)

            # 0x446760: TEST EAX,EAX; JNZ 0x44677d
            if iVar2 == 0:
                # 0x446762-0x44676d: param_3[0] = 0;
                #                    free_notify_callback(param_2)
                param_3[0] = 0
                iVar2 = free_notify_callback(param_2)
                return iVar2

            # ---- strcmp(param_2, DAT_004839dc) — 2 bytes/iteration ----
            # 0x44677d-0x446784: ESI = param_2; EAX = 0x4839dc
            iVar2 = _watcom_strcmp(DAT_004839dc, param_2)

            # 0x4467b1: TEST EAX,EAX; JNZ 0x4467ce
            if iVar2 == 0:
                # 0x4467b3-0x4467be: param_3[0] = 1;
                #                    free_notify_callback(param_2)
                param_3[0] = 1
                iVar2 = free_notify_callback(param_2)
                return iVar2

            # 0x4467ce-0x4467d8: free_notify_callback(param_2);
            #                    TEST EAX,EAX; JNZ 0x4467e0
            iVar2 = free_notify_callback(param_2)
            if iVar2 == 0:
                # 0x4467d8: MOV EAX,0xc0000030  (-0x3fffffd0)
                iVar2 = -0x3FFFFFD0

    # 0x4467e0: POP EDI; POP ESI; POP EBX; MOV ESP,EBP; POP EBP; RET
    return iVar2


# Backward-compatible native alias.
FUN_004466a0 = format_keyword_boolean_classify
