"""util_local_time_seconds (local_time_seconds, FUN_00401862) — total-seconds-of-day store (Pansym98.exe @ 0x401862).

Native address range: 0x401862 .. 0x4018c2 (exclusive end), 97 bytes,
1 basic block (Ghidra 12.2, body range 0x401862-0x4018c2).
Native signature:  void FUN_00401862(int *param_1)   [stdcall, RET 0x4:
                   callee cleans the single 4-byte argument]
Frame:             PUSH EBP; MOV EBP,ESP; MOV ESP,EBP; POP EBP; RET 0x4
                   (no stack locals)
Globals touched:   time_hour @ 0x48b750 (int16), time_minute @ 0x48b74c (int16),
                   time_second @ 0x48b748 (int16) — read after the callee
                   fills them; time_deciseconds @ 0x48b744 (int32) — address
                   passed to the callee but never read by this function
Calls:             get_local_time_fields (0x447b40) — GetLocalTime wrapper,
                   fills the four globals
Caller:            panel_aero_calc_main (0x4018c8)

Translation notes:
- All arithmetic is signed 32-bit (x86 register semantics); _i32 wraps.
- MOVSX loads sign-extend the 16-bit globals; the values stored by
  get_local_time_fields are small (SYSTEMTIME fields), but the wrap keeps
  native semantics for any int16 input.
- The expression computes total seconds from (hour, minute, second):
  ((hh*0x40 - hh*0x4 + mm) * 0x3c + ss  ==  (hh*60 + mm)*60 + ss).
  SHL 0x6 / SHL 0x2 with SUB is the native *60 idiom; kept verbatim.


Moved from the flat ``port_sync/FUN_00401862.py`` to
``pansym/util_local_time_seconds.py`` (deep-refactor step 17,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_00401862.py``
is now a module-alias transition shim resolving to this
module object."""

from pansym.util_get_local_time_fields import FUN_00447b40 as get_local_time_fields  # native 0x447b40


def _i32(x: int) -> int:
    """Wrap to signed 32-bit, modelling x86 32-bit register arithmetic."""
    x &= 0xFFFFFFFF
    return x - 0x100000000 if x & 0x80000000 else x


def _i16(x: int) -> int:
    """Wrap to signed 16-bit, modelling x86 16-bit memory arithmetic."""
    x &= 0xFFFF
    return x - 0x10000 if x & 0x8000 else x


class _I16:
    """One signed 16-bit global slot; models MOVSX word-ptr load/store."""
    __slots__ = ("value",)

    def __init__(self, value: int = 0):
        self.value = _i16(value)


class _I32:
    """One signed 32-bit global slot; models a dword-ptr global."""
    __slots__ = ("value",)

    def __init__(self, value: int = 0):
        self.value = _i32(value)

    # pointer-deref interop: callees modelled with the [0] cell
    # convention read/write *param through subscript.
    def __getitem__(self, idx):
        return self.value

    def __setitem__(self, idx, v):
        self.value = v
# Globals at their native addresses (filled by get_local_time_fields).
time_hour = _I16()          # @ 0x48b750  (wHour)
time_minute = _I16()        # @ 0x48b74c  (wMinute)
time_second = _I16()        # @ 0x48b748  (wSecond)
time_deciseconds = _I32()   # @ 0x48b744  (wMilliseconds/10; unused here)


class _Ptr:
    """Pointer to one slot; models LEA of a global (&global)."""
    __slots__ = ("slot",)

    def __init__(self, slot):
        self.slot = slot

    # one-slot cell interop (callees modelled with the [0] list-cell
    # convention read/write *param through subscript).
    def __getitem__(self, idx):
        return self.slot[0] if isinstance(self.slot, list) else self.slot

    def __setitem__(self, idx, v):
        if isinstance(self.slot, list):
            self.slot[0] = v
        else:
            self.slot = v


class _Ptr32:
    """Pointer to one int32 slot; models the caller's `int *param_1`."""
    __slots__ = ("value",)

    def __init__(self, value: int = 0):
        self.value = _i32(value)


def local_time_seconds(param_1: _Ptr32) -> None:
    """Mirror of 0x401862..0x4018c0.

    param_1: _Ptr32 — caller-owned storage that receives the total-seconds
    result (*param_1 = (hour*60 + minute)*60 + second).
    """
    # 0x401862-0x401880: PUSH EAX (&time_deciseconds); PUSH EDX (&time_second);
    #                    PUSH ECX (&time_minute); PUSH EAX (&time_hour)
    # 0x401881: CALL 0x447b40  (GetLocalTime wrapper)
    get_local_time_fields(_Ptr(time_hour), _Ptr(time_minute),
                          _Ptr(time_second), _Ptr(time_deciseconds))

    # 0x401886/0x40188d: MOVSX EAX / EDX, word ptr [time_hour]
    eax = _i32(time_hour.value)
    edx = _i32(time_hour.value)
    # 0x401894: MOVSX ECX, word ptr [time_minute]
    ecx = _i32(time_minute.value)
    # 0x40189b: SHL EAX, 0x6
    eax = _i32(eax << 6)
    # 0x40189e: SHL EDX, 0x2
    edx = _i32(edx << 2)
    # 0x4018a1: SUB EAX, EDX            (hour*64 - hour*4 == hour*60)
    eax = _i32(eax - edx)
    # 0x4018a3: ADD EAX, ECX            (+ minute)
    eax = _i32(eax + ecx)
    # 0x4018a5: MOV EDX, EAX
    edx = eax
    # 0x4018a7: SHL EDX, 0x6
    edx = _i32(edx << 6)
    # 0x4018aa: SHL EAX, 0x2
    eax = _i32(eax << 2)
    # 0x4018ad: MOVSX ECX, word ptr [time_second]
    ecx = _i32(time_second.value)
    # 0x4018b4: SUB EDX, EAX            (minutes*64 - minutes*4 == minutes*60)
    edx = _i32(edx - eax)
    # 0x4018b6: MOV EAX, dword ptr [EBP + 0x8]   (param_1)
    # 0x4018bb: ADD EDX, ECX            (+ second)
    edx = _i32(edx + ecx)
    # 0x4018be: MOV dword ptr [EAX], EDX
    param_1.value = edx

    # 0x4018c0: RET 0x4
    return


# Native-name alias (registry keeps FUN_00401862 canonical for address lookups).
FUN_00401862 = local_time_seconds
