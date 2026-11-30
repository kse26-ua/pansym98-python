"""mbcs_string_rotate — readable form of Pansym98.exe code at 0x471b3f
(native FUN_00471b3f; in-place string rotation with lead-byte skip).

Native address range: 0x471b3f .. 0x471b99 (exclusive end), 90 addresses,
10 basic blocks (Ghidra 12.2).
Native signature:  undefined FUN_00471b3f()  [unknown]; body signature
                   void FUN_00471b3f(char *param_1)
Frame:             PUSH ESI
Globals touched:   0x0048a630 (MBCS flag, read), 0x0048a634 (fill byte,
                   read), 0x0048a424 (class-table pointer, read)
Calls:            FUN_0046fee2 (0x46fee2, char-class lookup, pending raw),
                   FUN_0046e78e (0x46e78e, MBCS class test, pending raw)
Callers:          - (none exported)

What it does (literal):
  iVar3 = FUN_0046fee2(*param_1); when it is not 0x65, advances param_1
  past any class-4 lead bytes (table path when DAT_0048a630 < 2:
  PTR_DAT_0048a424[c*2] & 4, else FUN_0046e78e(c, 4)).  Then writes
  DAT_0048a634 over *param_1 and shifts the remaining bytes one position
  left (each byte receives its predecessor), stopping after copying the
  NUL.

Translation notes:
- param_1 is modelled as a mutable bytearray with an integer cursor
  (same convention as _memset).
- The class-table path reads PTR_DAT_0048a424 as a raw pointer; modelled
  as a module global holding a bytes-like table (UNRESOLVED initial
  content; FUN_0046e78e path is a deferred import).
- FUN_0046fee2 / FUN_0046e78e stay deferred raw imports (later in this
  slice); no behavioural substitution.


Moved from the flat ``port_sync/FUN_00471b3f.py`` to
``pansym/native/mbcs_string_rotate.py`` (deep-refactor step 29h,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_00471b3f.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations

U32 = 0xFFFFFFFF

# @ 0x48a630, MBCS enable flag (image 0)
mbcs_enabled_flag = 0
# @ 0x48a634, fill byte written over the rotated-out character
mbcs_fill_byte = 0
# @ 0x48a424, class-table pointer (bytes-like); UNRESOLVED initial content
mbcs_class_table_ptr = None


def mbcs_string_rotate(param_1: bytearray) -> None:
    """Mirror of 0x471b3f..0x471b98.

    param_1: bytearray — native char * (modified in place).
    """
    # 0x471b3f-0x471b49: PUSH ESI ; MOV ESI,[ESP+0x8] ; MOVSX EAX,[ESI] ;
    #                    PUSH EAX ; CALL 0x46fee2
    from pansym.native.crt_tolower import FUN_0046fee2        # native 0x46fee2 (pending raw)
    iVar3 = FUN_0046fee2(param_1[0])
    off = 0
    # 0x471b4e-0x471b51: CMP EAX,0x65 ; POP ECX ; JZ rotate
    if iVar3 != 0x65:
        # ---- lead-byte skip (0x471b53) ----
        while True:
            # 0x471b53-0x471b55: INC ESI ; CMP [0x48a630],1 ; JLE table
            off += 1
            c = param_1[off] if off < len(param_1) else 0
            if mbcs_enabled_flag < 2:
                # 0x471b6c-0x471b74: MOVSX EAX,[ESI] ; MOV ECX,[0x48a424]
                #                    MOV AL,[ECX+EAX*2] ; AND EAX,4
                tbl = mbcs_class_table_ptr
                uVar4 = (tbl[c * 2] & 4) if tbl is not None else 0
            else:
                # 0x471b5c-0x471b63: MOVSX EAX,[ESI] ; PUSH 4 ; PUSH EAX ;
                #                    CALL 0x46e78e
                from pansym.native.locale_ctype_probe import FUN_0046e78e  # native 0x46e78e (pending raw)
                uVar4 = FUN_0046e78e(c, 4)
            # 0x471b7b: TEST EAX,EAX ; JNZ loop
            if uVar4 == 0:
                break
    # ---- rotation (0x471b7f) ----
    # 0x471b7f-0x471b85: MOV CL,[0x48a634] ; MOV AL,[ESI] ; MOV [ESI],CL
    cVar2 = param_1[off] if off < len(param_1) else 0
    param_1[off] = mbcs_fill_byte & 0xFF
    # 0x471b87-0x471b95: INC ESI ; CL=[ESI] ; [ESI]=AL ; AL=CL ;
    #                    INC ESI ; TEST CL,CL ; JNZ loop
    while True:
        off += 1
        cVar1 = param_1[off] if off < len(param_1) else 0
        param_1[off] = cVar2 & 0xFF
        cVar2 = cVar1
        if (param_1[off] if off < len(param_1) else 0) == 0:
            break
    # 0x471b97-0x471b98: POP ESI ; RET
    return


# Backward-compat alias for importers using the raw module/name
FUN_00471b3f = mbcs_string_rotate
