"""crt_io_init — readable translation of Pansym98.exe code at 0x47050c
(CRT handle-table init, __ioinit-style).

Native address range: 0x47050c .. 0x4706b7 (exclusive end), 427 addresses,
47 basic blocks (Ghidra 12.2).
Native signature:  undefined FUN_0047050c()  [unknown]; body signature
                   void FUN_0047050c(void)
Frame:             SUB ESP,0x44 (_STARTUPINFOA local); PUSH EBX/EBP/ESI/EDI
Globals touched:   0x026c8480 (handle-table base pointer), 0x026c8484+
                   (extension block pointer table), 0x026c8580 (handle
                   count, starts 0x20, grows by 0x20)
Calls:            _malloc (0x46e1b3; clean helper), __amsg_exit (0x46e06f;
                   clean helper), GetStartupInfoA (IAT 0x47a0e4),
                   GetFileType (IAT 0x47a0a0), GetStdHandle (IAT 0x47a048),
                   SetHandleCount (IAT 0x47a0e0)
Caller:           entry (0x46df90)

Semantics:
  _mallocs the first 0x100-byte handle table (0x20 records of 8 bytes:
  HANDLE + flags byte, rest unused) and initializes every record to
  handle=-1 / flags=0 / byte[+5]=10.  GetStartupInfoA; when the startup
  info carries inherited handles (cbReserved2 != 0 && lpReserved2 != 0),
  extends the table in 0x20-record blocks until the inherited count
  (capped at 0x800) fits, then for each inherited handle whose flag byte
  has bit0 (and bit3 or a nonzero GetFileType) stores the handle and flag
  byte into the record.  Finally walks records 0..2: empty records get
  flags 0x81 and the matching GetStdHandle(-10/-11/-12); a usable std
  handle stores its file type (2=char -> flags|0x40, 3=pipe -> flags|0x8),
  failures OR 0x40; occupied records OR 0x80.  SetHandleCount(total).

Translation notes (preserved from the raw translation):
- The handle table is modelled as a module-level list of blocks; each
  block is a list of 0x20 [handle, flags] records (the native 8-byte
  records keep only these two live fields).  Extension block pointers
  (native 0x26c8484+ array) collapse into the blocks list index
  (uVar9 >> 5) — UNRESOLVED raw-pointer arithmetic, same observable
  layout.
- The startup info is modelled as a (cbReserved2, reserved2_block) pair;
  reserved2_block packs the native block as count(dword) + flags(count
  bytes) + handles(count dwords), matching
  pUVar7 = lpReserved2+4 / pbVar5 = lpReserved2+4+count.
- GetStartupInfoA/GetFileType/GetStdHandle/SetHandleCount are IAT imports;
  modelled as deferred imports overridable via parameters.
- The std-handle index math (DEC/NEG/SBB/ADD -> -10/-11/-12) is kept
  instruction-literal.
- Wiring: __amsg_exit imported from the polished helper __amsg_exit.py
  (raw name identical); _malloc from the polished helper _malloc.py.


Moved from the flat ``port_sync/FUN_0047050c.py`` to
``pansym/native/crt_io_init.py`` (deep-refactor step 10,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_0047050c.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations

U32 = 0xFFFFFFFF

CRT_HANDLE_COUNT = 0       # @ 0x26c8580, total handle count
_blocks = []               # model of the 0x26c8480 table: list of blocks


def _records():
    """Flattened [handle, flags] record list across all blocks."""
    return [rec for block in _blocks for rec in block]


def crt_io_init(startupinfo=None, getfiletype=None, getstdhandle=None,
                sethandlecount=None):
    """Mirror of 0x47050c..0x4706b6.

    startupinfo: (cbReserved2, reserved2_block) tuple overriding the
                 deferred GetStartupInfoA import; reserved2_block packs
                 count(dword LE) + flags(count bytes) + handles(count
                 dwords LE).
    Returns None (native void); the table is in the module global _blocks.
    """
    global CRT_HANDLE_COUNT, _blocks

    from pansym.native.heap import _malloc                    # native 0x46e1b3 (clean)
    from pansym.native.crt_amsg_exit import __amsg_exit            # native 0x46e06f (clean)

    # 0x47050c-0x470517: SUB ESP,0x44 ; saves ; PUSH 0x100 ; CALL 0x46e1b3
    puVar2 = _malloc(0x100)
    # 0x47051c-0x47051e: TEST ESI,ESI ; JNZ ok
    if puVar2 is None:
        # 0x470520-0x470527: PUSH 0x1b ; CALL 0x46e06f (__amsg_exit)
        __amsg_exit(0x1B)
    # 0x470528-0x470533: MOV [0x26c8480],ESI ; MOV [0x26c8580],0x20
    _blocks = [[[-1, 0] for _ in range(0x20)]]
    CRT_HANDLE_COUNT = 0x20
    # 0x47053a-0x47055d: init loop over the 0x20 records:
    #   AND byte [ESI+4],0 ; OR dword [ESI],-1 ; MOV byte [ESI+5],0xa
    for rec in _blocks[0]:
        rec[1] = 0
        rec[0] = -1
        # byte [+5] = 10: record field not modelled (unused by readers)

    # 0x470560-0x47056a: GetStartupInfoA(&local_44)
    if startupinfo is None:
        from pansym.native.k32.GetStartupInfoA import GetStartupInfoA  # deferred import
        startupinfo = GetStartupInfoA()
    cbReserved2, lpReserved2 = startupinfo
    # 0x47056c-0x470576: CMP word [ESP+0x42],0 ; JZ std-handles ;
    #                    MOV EAX,[ESP+0x44] ; TEST EAX,EAX ; JZ std-handles
    if cbReserved2 != 0 and lpReserved2 is not None:
        # 0x470578-0x470580: MOV ESI,[EAX] (UVar8 = count) ;
        #                    LEA EBP,[EAX+4] (flags) ; MOV EAX,0x800 ;
        #                    CMP ESI,EAX ; LEA EBX,[ESI+EBP] (handles)
        UVar8 = int.from_bytes(bytes(lpReserved2[0:4]).ljust(4, b'\x00'),
                               'little')
        flags_off = 4
        handles_off = 4 + UVar8
        # 0x470583-0x470585: JL keep ; MOV ESI,EAX  (cap at 0x800)
        if not (UVar8 < 0x800):
            UVar8 = 0x800
        # 0x470590-0x470592: CMP [0x26c8580],ESI ; JGE ingest
        if CRT_HANDLE_COUNT < UVar8:
            # 0x470598-0x4705c1: extension-block loop
            while CRT_HANDLE_COUNT < UVar8:
                # 0x4705a3-0x4705a8: PUSH 0x100 ; CALL _malloc ; TEST EAX,EAX
                puVar3 = _malloc(0x100)
                if puVar3 is None:
                    # 0x4705ea: MOV ESI,[0x26c8580] ; break
                    UVar8 = CRT_HANDLE_COUNT
                    break
                # 0x4705ad-0x4705d8: grow table; init the new block
                CRT_HANDLE_COUNT += 0x20
                new_block = [[-1, 0] for _ in range(0x20)]
                _blocks.append(new_block)
                for rec in new_block:
                    rec[1] = 0
                    rec[0] = -1
        # 0x4705f0-0x4705f4: ingest loop; XOR EDI,EDI ; TEST ESI,ESI ; JLE
        uVar9 = 0
        if 0 < UVar8:
            if getfiletype is None:
                from pansym.native.k32.GetFileType import GetFileType  # deferred import
                getfiletype = GetFileType
            while True:
                # 0x4705f6-0x470605: handle/flag extraction and tests
                h = int.from_bytes(
                    bytes(lpReserved2[handles_off + uVar9 * 4:
                                     handles_off + uVar9 * 4 + 4]
                          ).ljust(4, b'\x00'), 'little')
                f = lpReserved2[flags_off + uVar9]
                # CMP EAX,-1 ; JZ skip ; TEST CL,1 ; JZ skip ;
                # TEST CL,8 ; JNZ take ; GetFileType(handle) ; TEST ; JZ skip
                if h != -1 and (f & 1) != 0 and ((f & 8) != 0
                                                 or getfiletype(h) != 0):
                    # 0x470615-0x470629: record store
                    rec = _blocks[uVar9 >> 5][uVar9 & 0x1F]
                    rec[0] = h
                    rec[1] = f & 0xFF
                # 0x47062b-0x470634: INC EDI ; INC EBP ; ADD EBX,4 ;
                #                    CMP EDI,ESI ; JL loop
                uVar9 += 1
                if not (uVar9 < UVar8):
                    break

    # ---- std-handle defaulting (0x47063c) ----
    if getstdhandle is None:
        from pansym.native.k32.GetStdHandle import GetStdHandle      # deferred import
        getstdhandle = GetStdHandle
    if getfiletype is None:
        from pansym.native.k32.GetFileType import GetFileType
        getfiletype = GetFileType
    # 0x47063e-0x470645: XOR EBX,EBX ; MOV EAX,[0x26c8480]
    iVar6 = 0
    while True:
        # 0x470645-0x47064c: CMP [EAX+EBX*8],-1 ; LEA ESI,[EAX+EBX*8] ;
        #                    JNZ occupied
        rec = _blocks[0][iVar6]
        if rec[0] == -1:
            # 0x470653-0x47065e: flags=0x81 ; std handle constant
            rec[1] = 0x81
            # 0x470653-0x470660: std-handle constant.
            # asm: i==0 -> PUSH -0xa ; else
            #   MOV EAX,EBX ; DEC EAX ; NEG EAX ; SBB EAX,EAX ; ADD EAX,-0xb
            # SBB EAX,EAX computes EAX - EAX - CF = -CF, i.e. 0 or -1:
            #   EBX=1: DEC->0, NEG->0 (CF=0), SBB->0, ADD -> -11
            #   EBX=2: DEC->1, NEG->-1 (CF=1), SBB->-1, ADD -> -12
            # (matches the pseudocode 0xfffffff6 / 0xfffffff5-(i!=1))
            if iVar6 == 0:
                DVar4 = -10
            elif iVar6 == 1:
                DVar4 = -11
            else:
                DVar4 = -12
            # 0x470663-0x470666: PUSH EAX ; CALL [0x47a048] (GetStdHandle)
            hFile = getstdhandle(DVar4)
            # 0x47066b-0x47066e: CMP EDI,-1 ; JZ fail
            if hFile != -1:
                # 0x470670-0x470675: GetFileType ; TEST EAX,EAX ; JZ fail
                DVar4 = getfiletype(hFile)
                if DVar4 != 0:
                    # 0x470677-0x47067b: MOV [ESI],EDI (store handle)
                    rec[0] = hFile
                    # 0x47067d-0x470682: AND EAX,0xff ; CMP 2 ; JNZ notchar
                    if (DVar4 & 0xFF) == 2:
                        # 0x470684-0x470688: OR flags,0x40 ; JMP next
                        rec[1] |= 0x40
                    else:
                        # 0x47068e-0x470693: CMP 3 ; JNZ next
                        if (DVar4 & 0xFF) == 3:
                            rec[1] |= 0x8
                    # -> LAB_0047069d (next record)
                    iVar6 += 1
                    if iVar6 > 2:
                        break
                    continue
            # 0x470688 path: OR flags,0x40
            rec[1] |= 0x40
        else:
            # 0x470699: OR byte [ESI+4],0x80
            rec[1] |= 0x80
        # LAB_0047069d: INC EBX ; CMP EBX,3 ; JL loop
        iVar6 += 1
        if iVar6 > 2:
            break
    # 0x4706ae-0x4706b5: PUSH [0x26c8580] ; CALL [0x47a0e0] (SetHandleCount)
    if sethandlecount is None:
        from pansym.native.k32.SetHandleCount import SetHandleCount  # deferred import
        sethandlecount = SetHandleCount
    sethandlecount(CRT_HANDLE_COUNT)
    return


# Backward-compat alias: entry.py imports the raw module/name
# ('from FUN_0047050c import FUN_0047050c as crt_io_init').
FUN_0047050c = crt_io_init
