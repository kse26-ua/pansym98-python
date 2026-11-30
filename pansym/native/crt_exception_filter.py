"""crt_exception_filter — CRT exception filter / signal router at 0x46eab9 (Pansym98.exe).

Native address range: 0x46eab9 .. 0x46ebfa (exclusive end), 321 addresses,
32 basic blocks (Ghidra 12.2).
Native signature:  LONG FUN_0046eab9(undefined4 param_1,
                                    _EXCEPTION_POINTERS *param_2)
Callers:          FUN_0046DF90 (0x46df90, crt_entry)
Callees:          signal_table_find_by_exception_code (0x46ebfa; polished
                  in this batch);
                  KERNEL32.UnhandledExceptionFilter via IAT dword [0x47a0c0]

Globals touched:
  0x0060779c (dword, read+written; current exception pointers)
  0x0048a6b8 (dword, read; table region start index)
  0x0048a6bc (dword, read; table region entry count)
  0x0048a6c4 (dword, read+written; transient fp-exception code — the same
              address that crt_signal_dispatch uses as the console mode)
  0x0048a648 + i*0xc  (signal-table slot 0 for region [b8, b8+bc), cleared)

NAME NOTE: the shared name_registry.json maps 0x46eab9 to "main_setup_b",
but the module evidence (caller crt_entry 0x46df90, the
UnhandledExceptionFilter IAT call and the NTSTATUS FP-code remap) shows
this address is the CRT exception filter / signal router.  The polished
name follows the evidence; the conflict is recorded in
knowledge/name_registry_new.s3.json.

Translation notes (facts preserved from the literal translation):
- Handler dispatch values: handler == 5 means SIG_DFL-with-clear (entry
  handler zeroed, return 1); handler == 1 means SIG_IGN (no call, fall
  through to the -1 return).  Other values are called through the
  injectable registry _CODE_PTRS (indirect CALL EBX); a handler address
  with no registry entry raises (no semantics inferred).
- The exception-code remap uses native NTSTATUS constants
  0xc000008e/0xc0000090/0xc0000091/0xc0000093/0xc000008d/0xc000008f/
  0xc0000092 -> 0x83/0x81/0x84/0x85/0x82/0x86/0x8a in the transient
  fp-exception code cell.  ASM compares the raw dword; the pseudocode
  shows the same values as negative ints (-0x3fffff72 == 0xc000008e
  mod 2^32).
- Region clear loop: signed compare (JGE skip at 0x46eb18), do-while with
  DEC EDX / JNZ; count == 0 is excluded by the guard.
- Entry words are modelled as address-keyed dword cells (the native ops
  are memory reads/writes at [entry+k]); the literal translation's
  list-index model and the pointer-arithmetic model of the 0x46e947
  caller were mutually inconsistent, so one cell model is used here.
  Cross-module backing of the same physical table stays UNRESOLVED.
- UNRESOLVED (pseudocode vs asm discrepancy): Ghidra's pseudocode places
  the restore of the saved exception-pointer cell AFTER the
  `if (handler != 0x1)` block, i.e. also for the handler == 1 (SIG_IGN)
  path.  The asm's JZ 0x46ebe9 at 0x46eaed appears to target the
  `OR EAX,0xffffffff` instruction, which would SKIP the restore store on
  the SIG_IGN path (cell untouched there).  The Python below follows the
  pseudocode (restore always); the asm-alternative is noted per line.


Moved from the flat ``port_sync/FUN_0046eab9.py`` to
``pansym/native/crt_exception_filter.py`` (deep-refactor step 10,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_0046eab9.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations

U32 = 0xFFFFFFFF


def _u32(x: int) -> int:
    """Wrap to unsigned 32-bit, modelling x86 32-bit register arithmetic."""
    return x & U32


def _i32(x: int) -> int:
    """Wrap to signed 32-bit, modelling x86 32-bit register arithmetic."""
    x &= U32
    return x - 0x100000000 if x & 0x80000000 else x


# ---------------------------------------------------------------------------
# Globals at their native addresses.  Runtime-initialised CRT state is not
# present in the artifacts (UNRESOLVED), modelled zero-filled.
current_exception_pointers = 0    # @ 0x60779c
handler_region_start = 0          # @ 0x48a6b8
handler_region_count = 0          # @ 0x48a6bc
transient_fp_code = 0             # @ 0x48a6c4

_SIGNAL_TABLE_BASE = 0x48A640
# Signal-table dword cells, keyed by native address (slot 0 of each
# 12-byte entry lives at 0x48a648 + i*0xc).
_TABLE_CELLS: dict[int, int] = {}


def _dword(addr: int) -> int:
    """Read a native dword cell (model of MOV r32,[addr])."""
    return _TABLE_CELLS.get(addr & U32, 0)


def _store_dword(addr: int, value: int) -> None:
    """Write a native dword cell (model of MOV [addr],r32)."""
    _TABLE_CELLS[addr & U32] = value & U32


# Code-pointer registry for indirect handler calls (CALL EBX).  Filled by
# harnesses; contents UNRESOLVED (data not part of the code export).
_CODE_PTRS: dict[int, object] = {}

_KERNEL32_RESULT = {"UnhandledExceptionFilter": 1}


def _unhandled_exception_filter(exception_info) -> int:
    """IAT 0x47a0c0: KERNEL32.UnhandledExceptionFilter(info) -> LONG.

    Native semantics live in kernel32.dll; stub returns the configured
    result so the branch structure is exercised.
    """
    return _KERNEL32_RESULT["UnhandledExceptionFilter"]


def _call_code_ptr(fnaddr: int, *args) -> object:
    """Indirect CALL EBX through a handler code pointer."""
    fn = _CODE_PTRS.get(fnaddr)
    if fn is None:
        raise NotImplementedError(
            "UNRESOLVED: indirect call through handler pointer 0x%08x "
            "(no registry entry)" % fnaddr)
    return fn(*args)


def crt_exception_filter(param_1, param_2) -> int:
    """Mirror of 0x46eab9..0x46ebfa (CRT exception filter / signal router).

    Returns LONG: 1 (handled, DFL-clear), -1 (handled/ignored), or the
    UnhandledExceptionFilter result.
    """
    global current_exception_pointers, transient_fp_code

    # 0x46eab9-0x46eac3: PUSH [EBP+0x8] ; CALL 0x46ebfa
    from pansym.native.signal_table_find_by_exception_code import signal_table_find_by_exception_code  # native 0x46ebfa
    entry_ptr = signal_table_find_by_exception_code(param_1)
    # 0x46eac6-0x46eacc: TEST EAX,EAX ; JZ unhandled
    if entry_ptr is None or entry_ptr == 0:
        # 0x46ebee-0x46ebf9: PUSH [EBP+0xc] ; CALL [0x47a0c0] ;
        #                    POP EBX ; POP EBP ; RET
        return _unhandled_exception_filter(param_2)

    # 0x46eace-0x46ead6: MOV EBX,[EAX+0x8] (handler = entry[2]) ;
    #                    TEST EBX,EBX ; JZ unhandled
    handler = _u32(_dword(entry_ptr + 8))
    if handler == 0:
        return _unhandled_exception_filter(param_2)

    # 0x46eadb-0x46eae7: CMP EBX,0x5 ; JNZ not-dfl ;
    #                    AND [EAX+0x8],0 ; return 1
    if handler == 5:
        _store_dword(entry_ptr + 8, 0)
        return 1

    # 0x46eaef-0x46eaf5: MOV ECX,[0x0060779c] ; MOV [EBP+0x8],ECX
    # (ASM saves only on the handler != 1 path; hoisted here per pseudocode —
    #  see UNRESOLVED note in the docstring)
    saved_pointers = current_exception_pointers

    # 0x46eaea-0x46eaec: CMP EBX,0x1 ; JZ 0x46ebe9 (skip handler call)
    if handler != 1:
        # 0x46eaf8-0x46eafb: MOV ECX,[EBP+0xc] ; MOV [0x0060779c],ECX
        current_exception_pointers = param_2
        # 0x46eafb-0x46eafe: MOV ECX,[EAX+0x4] ; CMP ECX,0x8
        if _i32(_dword(entry_ptr + 4)) == 8:
            # 0x46eb01-0x46eb39: clear region [b8, b8+bc) slot 0 at
            #                    0x48a648 + i*0xc (signed guard, do-while)
            start = _i32(handler_region_start)
            end = _i32(handler_region_count) + start
            if start < end:
                count = end - start
                i = start
                while True:
                    _store_dword(_SIGNAL_TABLE_BASE + 8 + i * 0xC, 0)
                    i += 1
                    count -= 1
                    if count == 0:
                        break
            # 0x46eb3b-0x46ebc4: remap exception code into 0x48a6c4
            saved_fp_code = transient_fp_code
            exception_code = _i32(_dword(entry_ptr))
            if exception_code == _i32(0xC000008E):
                transient_fp_code = 0x83
            elif exception_code == _i32(0xC0000090):
                transient_fp_code = 0x81
            elif exception_code == _i32(0xC0000091):
                transient_fp_code = 0x84
            elif exception_code == _i32(0xC0000093):
                transient_fp_code = 0x85
            elif exception_code == _i32(0xC000008D):
                transient_fp_code = 0x82
            elif exception_code == _i32(0xC000008F):
                transient_fp_code = 0x86
            elif exception_code == _i32(0xC0000092):
                transient_fp_code = 0x8A
            # 0x46ebc4-0x46ebc7: PUSH [0x0048a6c4] ; PUSH 0x8 ; CALL EBX
            _call_code_ptr(handler, 8, transient_fp_code)
            # 0x46ebc9-0x46ebcc: MOV [0x0048a6c4],ESI (restore)
            transient_fp_code = saved_fp_code
        else:
            # 0x46ebd9-0x46ebdf: AND [EAX+0x8],0 ; PUSH ECX (entry[1]) ;
            #                    CALL EBX
            _store_dword(entry_ptr + 8, 0)
            _call_code_ptr(handler, _u32(_dword(entry_ptr + 4)))

    # 0x46ebe1/0x46ebe9-0x46ebf3: MOV EAX,[EBP+0x8] (saved pointers) ;
    #                             MOV [0x0060779c],EAX ; OR EAX,0xffffffff
    result = -1
    current_exception_pointers = saved_pointers
    return result


# Legacy aliases added by the RUNNABLE stage (raw-name importers).
FUN_0046eab9 = crt_exception_filter  # legacy alias for raw importers
