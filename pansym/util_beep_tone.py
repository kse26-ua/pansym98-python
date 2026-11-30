"""util_beep_tone (beep_tone, FUN_00401804) — PC-speaker notification beep helper (Pansym98.exe @ 0x401804).

Native address range: 0x401804 .. 0x401861 (exclusive end), 94 bytes,
3 basic blocks (Ghidra 12.2, body range 0x401804-0x401861).
Native signature:  void FUN_00401804(int *param_1)   [stdcall, RET 0x4:
                   callee cleans the single 4-byte argument]
Frame:             PUSH EBP; MOV EBP,ESP; SUB ESP,0x1c; PUSH EBX
                   locals: local_8 @ EBP-0x4, local_14[3] @ EBP-0x10,
                   local_1c[2] @ EBP-0x18 (names per Ghidra)
Globals touched:   none (stack-local frame only)
Calls:             pc_beep (0x447a40) — stdcall, callee cleans 8 bytes
                   sleep_ms (0x4479e0) — Sleep(*param) via KERNEL32 IAT
Caller:            panel_aero_calc_main (0x4018c8)

Translation notes:
- All arithmetic is signed 32-bit (x86 register semantics); _i32 wraps.
- Callee semantics (from the 0x447a40/0x4479e0 modules): pc_beep(freq,
  duration_ms) drives the PC speaker (Beep/PIT port path); sleep_ms(&t)
  calls KERNEL32.Sleep(*t).  So the native body is:
      Beep(*param_1, 100);
      if (*param_1 >= 1000) { Sleep(100); Beep(2 * *param_1, 50); }
- Branch 0x401828 (JL after CMP [EBX],0x3e8) is a SIGNED compare against
  1000: the guarded body runs iff *param_1 >= 1000 (matches Ghidra's
  decompiled condition 999 < *param_1).
- 0x401833 re-reads *param_1 from [EBX] AFTER the sleep_ms call; the
  doubling at 0x401838 (ADD EBX,EBX) wraps mod 2**32.
- (local_8 + (local_8 < 0)) >> 1 with SAR is truncation toward zero of
  local_8/2 for every int32 value (including INT_MIN: bias+arithmetic
  shift == native idiv-style halving here).
- The SUB ESP,0x4 / ADD ESP,0x4 pair around CALL 0x4479e0 is stack
  realignment only; it has no semantic effect and is omitted.


Moved from the flat ``port_sync/FUN_00401804.py`` to
``pansym/util_beep_tone.py`` (deep-refactor step 17,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_00401804.py``
is now a module-alias transition shim resolving to this
module object."""

from pansym.util_pc_beep import FUN_00447a40 as pc_beep      # native 0x447a40
from pansym.util import FUN_004479e0 as sleep_ms     # native 0x4479e0


def _i32(x: int) -> int:
    """Wrap to signed 32-bit, modelling x86 32-bit register arithmetic."""
    x &= 0xFFFFFFFF
    return x - 0x100000000 if x & 0x80000000 else x


class _Ptr32:
    """Pointer to one int32 slot; models LEA of a stack local (&local_8)."""
    __slots__ = ("value",)

    def __init__(self, value: int = 0):
        self.value = _i32(value)

    # one-dword cell interop (callees modelled with the [0] list-cell
    # convention read/write *param through subscript).
    def __getitem__(self, idx):
        return self.value

    def __setitem__(self, idx, v):
        self.value = _i32(v)


def beep_tone(param_1: _Ptr32) -> None:
    """Mirror of 0x401804..0x40185f.

    param_1: _Ptr32 — native `int *param_1` (caller-owned storage holding
    the beep frequency in Hz; the native code reads *param_1 through it).
    """
    # Stack locals (EBP-relative addresses noted for cross-reference).
    local_8 = _Ptr32()          # @ EBP-0x4   beep duration slot (Ghidra local_8)
    local_14 = [0, 0, 0]        # @ EBP-0x10  second-beep frequency record
    local_1c = [0, 0]           # @ EBP-0x18  second-beep duration record

    # 0x401811: MOV dword ptr [EBP + -0x4], 0x64  (duration = 100 ms)
    local_8.value = 100

    # 0x401818-0x40181a: PUSH EAX (&local_8); PUSH EBX (param_1);
    #                    CALL 0x447a40  ->  Beep(*param_1, 100)
    pc_beep(param_1, local_8)

    # 0x40181f-0x401828: CMP dword ptr [EBX], 0x3e8; JL 0x40185b
    # (signed; skip the block when *param_1 < 1000)
    if not (_i32(param_1.value) < 1000):
        # 0x40182a-0x40182e: SUB ESP,0x4 (align); PUSH EAX (&local_8);
        #                    CALL 0x4479e0  ->  Sleep(100)
        sleep_ms(local_8)

        # 0x401833: MOV EBX, dword ptr [EBX]   (re-read *param_1 post-call)
        ebx = _i32(param_1.value)
        # 0x401838: ADD EBX, EBX               (*param_1 * 2, wraps 2**32)
        ebx = _i32(ebx + ebx)
        # 0x401844: MOV dword ptr [EBP + -0x10], EBX
        local_14[0] = ebx

        # 0x40183c: MOV EAX, dword ptr [EBP + -0x4]
        eax = local_8.value
        # 0x401842/0x401847: TEST EAX,EAX; SETL DL  -> DL = (local_8 < 0)
        edx = 1 if eax < 0 else 0
        # 0x40184a: ADD EAX, EDX
        eax = _i32(eax + edx)
        # 0x40184f: SAR EAX, 0x1   (arithmetic; Python >> on negative ints
        #                           matches SAR after the bias above)
        eax = eax >> 1
        # 0x401851: MOV dword ptr [EBP + -0x18], EAX
        local_1c[0] = eax

        # 0x401854-0x401856: PUSH ECX (local_1c); PUSH EDX (local_14);
        #                    CALL 0x447a40  ->  Beep(2 * *param_1, 50)
        pc_beep(local_14, local_1c)

    # 0x40185b-0x40185f: POP EBX; MOV ESP,EBP; POP EBP; RET 0x4
    return


# Native-name alias (registry keeps FUN_00401804 canonical for address lookups).
FUN_00401804 = beep_tone
