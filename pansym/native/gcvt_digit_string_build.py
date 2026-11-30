"""gcvt_digit_string_build — CRT float->decimal digit-string builder
(Pansym98.exe @ 0x4767a7).

Native address range: 0x4767a7 .. 0x47681e (exclusive end), 119 addresses,
18 basic blocks (Ghidra 12.2).
Native signature:  undefined FUN_004767a7()  [unknown]; Ghidra body
                   signature: void FUN_004767a7(char *param_1,int param_2,
                   int param_3)  [__cdecl]
Frame:            PUSH EBP frame, EBX/ESI/EDI saved, LEAVE/RET
Globals touched:  none (record+0xc holds a char* read from `mem`;
                  record+4 is an int counter incremented in `mem`)
Calls:            _strlen (0x4716a0), crt_memmove_twin (0x475d40)
Callers:          0x471c3d, 0x471e1f, 0x471d41 (the _gcvt/__xcvt driver
                  family, same trio as double_to_decimal_string)

What it does (literal):
  Builds a digit string at out: writes '0', copies digit_count digits
  from the digit string whose pointer is stored at record+0xc (reading
  '0' when the source is exhausted, advancing the source pointer
  otherwise), NUL-terminates, and if digit_count >= 0 and the next
  source digit is >= '5', rounds up in place (propagating '9' -> '0'
  toward the front).  Finally, if the first output char became '1',
  increments the int at record+4; otherwise left-shifts the string over
  the leading '0' via _strlen + memmove(out, out+1, strlen+1).

Translation notes:
- Registers: EDX=record (reloaded at 0x4767da after serving as the
  char register inside the copy loop), EBX=digit_count (zeroed once the
  copy loop starts), ESI=out, EDI=out+1 (_Str), EAX=out_ptr, ECX=src_ptr.
- The rounding loop is a do-while: out_ptr decrements at least once.
- `mem` is the flat image for all pointer dereferences.


Moved from the flat ``port_sync/FUN_004767a7.py`` to
``pansym/native/gcvt_digit_string_build.py`` (deep-refactor step 29j,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_004767a7.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations

from typing import MutableMapping, Optional

from pansym.native.strlen import _strlen                                  # native 0x4716a0
from pansym.native.crt_memmove_twin import crt_memmove_twin                    # native 0x475d40


def _u32(x: int) -> int:
    """Wrap to unsigned 32-bit, modelling x86 32-bit register arithmetic."""
    return x & 0xFFFFFFFF


def _i32(x: int) -> int:
    """Interpret a u32 as a signed 32-bit value (two's complement)."""
    x &= 0xFFFFFFFF
    return x - 0x100000000 if x & 0x80000000 else x


def _r32(mem: MutableMapping[int, int], a: int) -> int:
    a &= 0xFFFFFFFF
    return (mem[a] | (mem[a + 1] << 8) | (mem[a + 2] << 16)
            | (mem[a + 3] << 24)) & 0xFFFFFFFF


def _w32(mem: MutableMapping[int, int], a: int, v: int) -> None:
    v &= 0xFFFFFFFF
    mem[a] = v & 0xFF
    mem[a + 1] = (v >> 8) & 0xFF
    mem[a + 2] = (v >> 16) & 0xFF
    mem[a + 3] = (v >> 24) & 0xFF


def gcvt_digit_string_build(out: int, digit_count: int, record: int,
                            mem: Optional[MutableMapping[int, int]] = None
                            ) -> None:
    """Mirror of 0x4767a7..0x47681d.

    out:         int (u32) — native `char *param_1` (output digit string).
    digit_count: int (i32) — native `int param_2` (digit count).
    record:      int (u32) — native `int param_3` (record; +4 int counter,
                 +0xc char* digit source).
    Returns: None.
    """
    if mem is None:
        raise ValueError("UNRESOLVED: gcvt_digit_string_build needs `mem` "
                         "for the string buffers")
    out = _u32(out)
    record = _u32(record)
    # 0x4767aa-0x4767b8: EDX=record; EBX=digit_count; ESI=out;
    #                   ECX = *(char**)(record+0xc) (src_ptr);
    #                   EDI = out+1 (_Str); *out = '0'
    src_ptr = _r32(mem, _u32(record + 0xc))
    out_base = out
    _str = _u32(out + 1)
    mem[out] = 0x30
    out_ptr = _str                            # EAX = EDI
    # 0x4767bb-0x4767bf: TEST EBX,EBX ; JLE 0x4767e4 (skip copy loop)
    if digit_count > 0:
        # 0x4767c1-0x4767c5: [EBP+8] = digit_count (loop counter); EBX = 0
        counter = _u32(digit_count)
        digit_count = 0                      # XOR EBX,EBX
        while True:
            # 0x4767ca-0x4767d6: DL = *src_ptr; if 0 -> EDX='0' (PUSH 0x30;
            #                   POP EDX) else MOVSX EDX,DL; src_ptr++
            dl = mem[src_ptr]
            if dl == 0:
                c = 0x30                     # '0'
            else:
                c = _i32(dl)                 # MOVSX
                src_ptr = _u32(src_ptr + 1)
            # 0x4767d9-0x4767e1: *out_ptr = c; out_ptr++; counter--
            mem[out_ptr] = c & 0xFF
            out_ptr = _u32(out_ptr + 1)
            counter = _u32(counter - 1)
            if counter == 0:
                break
    # 0x4767e4-0x4767e5: EDX = record (reload); *out_ptr = 0 (AND byte,0)
    mem[out_ptr] = 0
    # 0x4767e6-0x4767ec: TEST EBX,EBX ; JL 0x4767fd ; CMP byte[src_ptr],'5'
    #                   JL 0x4767fd  (signed byte compare; < '5' skips)
    if digit_count >= 0 and _i32(mem[src_ptr]) >= 0x35:
        # 0x4767ee-0x4767fb: do { out_ptr--; if *out_ptr != '9' break;
        #                    *out_ptr = '0'; } while (1); *out_ptr += 1
        while True:
            out_ptr = _u32(out_ptr - 1)      # DEC EAX
            if mem[out_ptr] != 0x39:
                break
            mem[out_ptr] = 0x30
        mem[out_ptr] = (mem[out_ptr] + 1) & 0xFF   # INC byte [EAX]
    # 0x4767fd-0x476805: CMP byte [ESI],'1' ; JNZ 0x476807
    if mem[out_base] == 0x31:
        # 0x4767fe-0x476804: *(int*)(record+4) += 1
        _w32(mem, _u32(record + 4), _u32(_r32(mem, _u32(record + 4)) + 1))
    else:
        # 0x476807-0x476815: EAX = _strlen(_Str); EAX++;
        #                   crt_memmove_twin(out_base, _Str, sVar3+1)
        # _strlen seam: clean _strlen takes a bytes-like (see _strlen.py).
        s_var3 = _strlen(bytes(mem[_str:mem.index(0, _str)]))
        crt_memmove_twin(out_base, _str, _u32(s_var3 + 1), mem)
    # 0x476816-0x47681d: POP EDI/ESI/EBX ; POP EBP ; RET
    return None


# Import-contract alias: callers importing the Ghidra stem keep working.
FUN_004767a7 = gcvt_digit_string_build
