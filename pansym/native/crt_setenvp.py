"""crt_setenvp — readable translation of Pansym98.exe code at 0x4700d4
(MSVCRT _setenvp-style environment-pointer table build from the
command-line-style environment block).

Native address range: 0x4700d4 .. 0x47018d (exclusive end), 185 addresses,
26 basic blocks (Ghidra 12.2).
Native signature:  undefined FUN_004700d4()  [unknown]; body signature
                   void FUN_004700d4(void)
Frame:             PUSH EBX/ESI/EDI (+EBP in the copy loop)
Globals touched:   0x026c95a8 (once-flag, read), 0x026c95a4 (done-flag,
                   set to 1), 0x00607728 (block pointer; consumed -> 0),
                   0x0060775c (built table pointer)
Calls:            FUN_00474c51 (0x474c51, pending raw), _strlen
                  (0x4716a0), _malloc (0x46e1b3, clean),
                  __amsg_exit (0x46e06f, clean), FUN_00471790 (0x471790,
                  string copy; clean crt_strcpy_tramp), FUN_0046e184
                  (0x46e184, block free; pending raw)
Caller:           entry (0x46df90)

What it does (literal):
  If DAT_026c95a8 == 0, calls FUN_00474c51() first.
  Pass 1: walk the double-NUL-separated block at DAT_00607728; count
  entries whose first byte is not '=' (EDI = count).
  Allocate (count*4 + 4) bytes via _malloc; DAT_0060775c = result;
  __amsg_exit(9) on NULL.
  Pass 2: for each entry not starting with '=', _malloc(_strlen+1),
  store the pointer into the table, FUN_00471790(copy) into it (amsg 9 on
  NULL), advance the table cursor; skip '=' entries.
  Finally FUN_0046e184(DAT_00607728) frees the block, DAT_00607728 = 0,
  the table is NUL-terminated, DAT_026c95a4 = 1.

Translation notes:
- The command-line block is modelled as a Python bytes object
  (DAT_00607728_blk); table/pointer storage is modelled as a list of
  byte-copies since raw pointers have no Python equivalent.  The native
  memory allocation/free calls are kept as deferred imports with their
  size arguments, but their return values are modelled (UNRESOLVED:
  real heap addresses are not simulated).
- The native uses _strlen then LEA ESI,[ESI+EAX+1] to hop between
  entries; the Python model scans for NUL directly (equivalent motion,
  same bytes consumed).

Naming note (polish stream s3): REGISTRY CONFLICT — name_registry.json
maps 0x4700d4 to `crt_aulldiv_adapter`, but the module evidence (this
function consumes the 0x607728 environment block produced by
crt_get_environment_strings at 0x4703da and is called right after
crt_arg_init in entry.py's startup sequence) shows the MSVCRT _setenvp
role.  Evidence-based name used; conflict recorded in
knowledge/name_registry_new.s3.json.  Clean consumer entry.py keeps its
local (misleading) alias `crt_aulldiv_adapter` — left un-retro-edited
per stream policy.


Moved from the flat ``port_sync/FUN_004700d4.py`` to
``pansym/native/crt_setenvp.py`` (deep-refactor step 10,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_004700d4.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations

U32 = 0xFFFFFFFF

ARG_INIT_ONCE_FLAG = 0     # @ 0x26c95a8
ENVP_BUILD_DONE = 0        # @ 0x26c95a4
ENV_BLOCK_PTR = 0          # @ 0x607728 (native holds a char *)
ENV_TABLE_PTR = 0          # @ 0x60775c (native holds a table pointer)


def _block_len(block, off):
    """Index of the NUL at or after `off` (native _strlen on the block)."""
    end = block.index(0, off)
    return end - off


def crt_setenvp(block):
    """Mirror of 0x4700d4..0x47018c.

    block: bytes — the double-NUL-separated environment block the native
           DAT_00607728 points at (model replaces the raw pointer).
    Returns the built table (list of entry bytes) — native side effect
    DAT_0060775c.
    """
    global ENVP_BUILD_DONE, ENV_BLOCK_PTR, ENV_TABLE_PTR

    # 0x4700d4-0x4700e1: PUSH EBX ; XOR EBX,EBX ; CMP [0x26c95a8],EBX ;
    #                    PUSH ESI ; PUSH EDI ; JNZ 0x4700e6
    if ARG_INIT_ONCE_FLAG == 0:
        # 0x4700e3: CALL 0x474c51
        from pansym.native.crt_mbc_one_shot_init import FUN_00474c51   # native 0x474c51 (pending raw)
        from pansym.native.heap import process_mem        # shared flat-memory model
        FUN_00474c51(process_mem)

    # ---- pass 1: count non-'=' entries (0x4700e6) ----
    # 0x4700e6-0x4700f6: MOV ESI,[0x607728] ; XOR EDI,EDI ; MOV AL,[ESI] ;
    #                    CMP AL,BL ; JZ 0x470106 ; CMP AL,0x3d ; JZ skip ;
    #                    INC EDI ; PUSH ESI ; CALL 0x4716a0 (_strlen) ;
    #                    POP ECX ; LEA ESI,[ESI+EAX+1] ; JMP 0x4700ee
    entry_count = 0
    off = 0
    while True:
        first_byte = block[off] if off < len(block) else 0
        if first_byte == 0:
            break
        if first_byte != 0x3D:                        # '='
            entry_count += 1
        entry_len = _block_len(block, off)
        off = off + entry_len + 1

    # 0x4700f9: LEA EAX,[EDI*4+4] ; PUSH EAX ; CALL 0x46e1b3 (_malloc)
    from pansym.native.heap import _malloc                  # native 0x46e1b3 (clean)
    table_alloc = _malloc(entry_count * 4 + 4)
    ENV_TABLE_PTR = table_alloc
    # 0x470105-0x47010a: CMP ESI,EBX ; MOV [0x60775c],ESI ; JNZ 0x470128
    if table_alloc is None:
        # 0x470110-0x470117: PUSH 0x9 ; CALL 0x46e06f (__amsg_exit) ; POP ECX
        from pansym.native.crt_amsg_exit import __amsg_exit      # native 0x46e06f (clean)
        __amsg_exit(9)

    # ---- pass 2: build the table (0x470128) ----
    table = []
    # 0x470119-0x470122: MOV EDI,[0x607728] ; CMP byte [EDI],BL ; JZ done
    off = 0
    first_byte = block[off] if off < len(block) else 0
    # 0x470128: PUSH EBP ; PUSH EDI ; CALL 0x4716a0 ; MOV EBP,EAX ; POP ECX
    while first_byte != 0:
        entry_len = _block_len(block, off)
        # 0x470133-0x470136: INC EBP ; CMP byte [EDI],0x3d ; JZ 0x470164
        if first_byte != 0x3D:
            # 0x47013b-0x470142: PUSH EBP ; CALL 0x46e1b3 (_malloc) ;
            #                    CMP EAX,EBX ; POP ECX ; MOV [ESI],EAX ;
            #                    JNZ 0x470157
            entry_alloc = _malloc(entry_len + 1)
            if entry_alloc is None:
                # 0x470149-0x470150: PUSH 0x9 ; CALL 0x46e06f
                from pansym.native.crt_amsg_exit import __amsg_exit
                __amsg_exit(9)
            # 0x470157-0x47015f: PUSH EDI ; PUSH [ESI] ; CALL 0x471790 ;
            #                    POP ECX ; ADD ESI,4 ; POP ECX
            from pansym.native.crt_strcpy_tramp import crt_strcpy_tramp  # 0x471790 (clean)
            # Native destination is the _malloc'd slot; crt_strcpy_tramp's
            # model writes through a bytearray (heap addresses are not
            # simulated), so the slot is modelled as one.
            dest_buf = bytearray(entry_len + 1)
            copied = crt_strcpy_tramp(dest_buf,
                                      block[off:off + entry_len + 1])
            table.append(copied if copied is not None
                         else block[off:off + entry_len])
        # 0x470164: ADD EDI,EBP ; CMP byte [EDI],BL ; JNZ 0x470133
        off = off + entry_len + 1
        first_byte = block[off] if off < len(block) else 0

    # 0x47016b-0x470173: PUSH [0x607728] ; CALL 0x46e184 ; POP ECX
    from pansym.native.crt_free import FUN_0046e184        # native 0x46e184 (pending raw)
    FUN_0046e184(ENV_BLOCK_PTR)
    # 0x470178-0x47017a: MOV [0x607728],EBX (0) ; MOV [ESI],EBX (NIL term)
    ENV_BLOCK_PTR = 0
    # 0x470185-0x47018a: MOV [0x26c95a4],0x1
    ENVP_BUILD_DONE = 1
    ENV_TABLE_PTR = table
    return table


# Backward-compat alias for importers using the raw module/name
# ('from FUN_004700d4 import FUN_004700d4' — clean consumer entry.py).
FUN_004700d4 = crt_setenvp
