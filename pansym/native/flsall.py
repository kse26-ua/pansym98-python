"""flsall — CRT _flsall stream-flush-all (Pansym98.exe @ 0x4743ff).

Native range: 0x4743ff .. 0x47446c (exclusive end) — 109 addresses,
16 basic blocks (Ghidra 12.2).  Ghidra: Library Function - Single Match:
_flsall (Visual Studio 2003 Release).
Native signature: int __cdecl flsall(int param_1)
Frame: PUSH EBX/ESI/EDI; ... POP EDI/ESI/EBX; RET
Globals touched: crt_stream_count (int stream count @ 0x26c95a0),
                  crt_file_table (pointer to the FILE* array @ 0x26c8584)
                  — both image bss (UNRESOLVED runtime values, modelled
                  as 0).
Calls: flush_single_stream (0x47435f)
Caller: flush_single_stream (0x47435f)

Literal behaviour: iterates the FILE* table
(crt_file_table[0 .. crt_stream_count-1]) on `mem`:
  - skip NULL entries and entries whose dword at +0xc has
    (flags & 0x83) == 0;
  - param_1 == 1: count entries where flush_single_stream(f) != -1;
  - param_1 == 0 and (flags & 2): if flush_single_stream(f) == -1 then
    error_accum = error_accum | EAX (EAX is -1, so error_accum becomes
    -1);
Return count (EBX) when param_1 == 1, else error_accum (EDI).

Translation notes:
- ASM AUTHORITY on the error accumulator: the asm does OR EDI,EAX
  (EAX == -1 on the -1 path), so any single failure makes the
  accumulator -1; Ghidra's pseudocode prints `iVar4 = -1` which agrees
  on the result for the first failure but the OR form is the literal op.
- crt_stream_count / crt_file_table are zero-initialised bss; their
  runtime values are UNRESOLVED (no-guessing protocol: unrecovered
  runtime values are never approximated).


Moved from the flat ``port_sync/flsall.py`` to
``pansym/native/flsall.py`` (deep-refactor step 10,
docs/refactor/ARCHITECTURE.md); the flat module ``flsall.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations

from typing import MutableMapping, Optional

# Globals at their native addresses (image-initial values).
# UNRESOLVED: runtime-initialised CRT state, modelled zero-filled.
crt_stream_count: int = 0    # @ 0x26c95a0, FILE* table entry count
crt_file_table: int = 0      # @ 0x26c8584, FILE* table base pointer


def _i32(x: int) -> int:
    """Wrap to signed 32-bit, modelling x86 32-bit register arithmetic."""
    x &= 0xFFFFFFFF
    return x - 0x100000000 if x & 0x80000000 else x


def _r32(mem: MutableMapping[int, int], a: int) -> int:
    """Native dword read: mem[a] | mem[a+1]<<8 | ... (little-endian)."""
    a &= 0xFFFFFFFF
    return (mem[a] | (mem[a + 1] << 8) | (mem[a + 2] << 16)
            | (mem[a + 3] << 24)) & 0xFFFFFFFF


def flsall(param_1: int,
           mem: Optional[MutableMapping[int, int]] = None) -> int:
    """Mirror of 0x4743ff..0x47446b (see docstring).

    param_1: int — 1 = count-flushable mode, 0 = report-failure mode.
    mem: flat memory mapping (address -> byte) for the FILE* table.
    Returns: int — the count (param_1 == 1) or the OR-accumulated error
             value (param_1 == 0).
    """
    from pansym.native.crt_fflush import FUN_0047435f as flush_single_stream  # 0x47435f

    if mem is None:
        raise ValueError("UNRESOLVED: flsall needs `mem` for the FILE* "
                         "table")
    param_1 = _i32(param_1)

    # 0x4743ff-0x47440d: XOR ESI,ESI; XOR EBX,EBX; XOR EDI,EDI;
    #                    CMP [0x26c95a0],ESI; JLE 0x47445d
    index = 0                                # ESI
    count = 0                                # EBX
    error_accum = 0                          # EDI
    if _i32(crt_stream_count) > 0:
        # 0x474410-0x474417: loop head — EAX=[0x26c8584]; EAX=[EAX+ESI*4];
        #                   TEST EAX,EAX; JZ 0x474454
        while True:
            stream = _r32(mem, (crt_file_table + (index * 4 & 0xFFFFFFFF))
                          & 0xFFFFFFFF)
            if stream != 0:
                # 0x47441a-0x47441f: MOV ECX,[EAX+0xc]; TEST CL,0x83;
                #                   JZ 0x474454
                if (_r32(mem, stream + 0xC) & 0x83) != 0:
                    # 0x474421-0x474426: CMP [ESP+0x10],1; JNZ 0x47443a
                    if param_1 == 1:
                        # 0x474428-0x474430: PUSH EAX; CALL 0x47435f;
                        #                   CMP EAX,-1; JZ 0x474454
                        if flush_single_stream(stream, mem) != -1:
                            # 0x474432-0x474435: INC EBX; JMP 0x474454
                            count = _i32(count + 1)
                    else:
                        # 0x47443a-0x474441: CMP [ESP+0x10],0;
                        #                   JNZ 0x474454; TEST CL,0x2;
                        #                   JZ 0x474454
                        if param_1 == 0 and (_r32(mem, stream + 0xC) & 0x2):
                            # 0x474443-0x47444b: PUSH EAX; CALL 0x47435f;
                            #                   CMP EAX,-1; JNZ 0x474454
                            ret = flush_single_stream(stream, mem)
                            if ret == -1:
                                # 0x47444d: OR EDI,EAX  (EAX == -1)
                                error_accum = _i32(error_accum | _i32(ret))
            # 0x474454-0x474459: INC ESI; CMP ESI,[0x26c95a0];
            #                   JL 0x474410
            index = _i32(index + 1)
            if not (_i32(index) < _i32(crt_stream_count)):
                break
    # 0x47445d-0x474468: CMP [ESP+0x10],1; MOV EAX,EBX; JZ 0x474468;
    #                    MOV EAX,EDI
    if param_1 == 1:
        return count
    return error_accum


# Import-contract alias: callers importing the Ghidra stem keep working.
flush_all_streams = flsall
