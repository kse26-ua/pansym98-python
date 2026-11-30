"""parse_decimal_string_to_float32 (FUN_0046d4c0, 0x0046d4c0..0x0046de69) -- literal Python translation.

Native signature (Ghidra):
    float10 FUN_0046d4c0(byte *param_1, int param_2, uint param_3, int param_4,
                        int param_5, int *param_6, uint *param_7, char param_8)
Callers: 0x00463aa0
Callees: -
Body: 2473 addresses, 214 basic blocks. strtof-class decimal string to
single-precision float parser with digit-group accumulation (9 digits per
uint32 group, 1e10 combine), 10**n scale tables, and a denormal/rounding
block that reuses the group array as a mantissa workspace.

Globals touched:
    0x0047bf34..0x0047cd38: constant tables (embedded verbatim below as
        _IMG, 3596 bytes read from the binary image):
        0x0047c980: double 10.0**n table (indexed by *8)
        0x0047c9c8: double 1e10 (digit-combine factor)
        0x0047cb00: double mul factors (indexed (& 0x1f) by *8)
        0x0047cb88: ushort ceil(log2)-style index table (indexed by *2)
        0x0047ccd0..0x0047cce4: float32 results: +0.0,-0.0,NaN,NaN,+inf,-inf
        0x0047cce8..0x0047cd0f: double +0.0,-0.0,-NaN,+inf,-inf
        0x0047cd20: double upper bound (result-range gate)
        0x0047cd28: double lower bound (normal-result gate)
        0x0047cd30: double denormal-block gate
    0x0048a0a8: "Infinity" (s_Infinity_0048a0a8, case-insensitive match)
    0x0048a0b4: "NaN"      (DAT_0048a0b4, case-insensitive match)
    (string bytes embedded as _IMG_STR, base 0x48a0a8; the bytes at
     0x48a088..0x48a0a7 are identical to FUN_0046a250's _IMG_STR and were
     re-read verbatim from the image for this file)

Modelling:
- param_1 is a byte buffer (bytes or list of ints); char pointers are integer
  indices into it, exactly as in FUN_0046a250.  Callers pass `buf`; index 0
  models the native param_1 pointer.
- param_6 / param_7 are one-element out-lists (or None), as in FUN_0046a250.
- puVar19 (phase 1) is an index into local_40 (Ghidra's uint* cursor).
- float10 (x87 80-bit) is modelled as Python float carrying a float32-
  representable value; every float32 store/round site is flagged with a
  comment (UNRESOLVED (1)).
- The two big char switches are translated as if/elif chains following the
  PSEUDOCODE case lists; the underlying jump tables were resolved by Ghidra
  and are not re-driven in Python (UNRESOLVED (3)).
- uint32 semantics: all dword arithmetic wraps via _u32; signed compares via
  _sint32; shifts mask the count & 0x1f (x86 behavior).

UNRESOLVED:
    (1) float10/float32 native rounding: Python binary64 is used for the
        float32-valued locals; float32 stores are modelled with a struct
        round-trip, so double-rounding differences are possible in the last
        ulp.
    (2) `param_2 = (int)pcVar12 - (int)param_1` and
        `param_2 = (int)pbVar14 - (int)param_1` (Infinity/NaN mismatch
        paths) are raw differences between offsets in DIFFERENT address
        spaces in the Python model (string-image offsets vs buf indices);
        kept literally per Ghidra.
    (3) The switch dispatches follow the PSEUDOCODE case lists (jump
        tables resolved by Ghidra, not re-driven).
    (4) `(double)(longlong)local_48` conversions are modelled with
        _trunc_i64 (Python int() truncation; x86 FIST indefinite value
        0x8000000000000000 on overflow).


Moved from the flat ``port_sync/FUN_0046d4c0.py`` to
``pansym/runtime/forrtl/parse_decimal_string_to_float32.py`` (deep-refactor step 15,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_0046d4c0.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations

import struct

_IMG = bytes.fromhex(
    "bbffbeffc1ffc5ffc8ffcbffcfffd2ffd5ffd9ffdcffdfffe3ffe6ffe9ffedff"
    "f0fff3fff7fffafffdff0000d504f2e332d332711cd223db32ee499099f6d36b"
    "5801a687bdc057daa582a6a2ccd2eaf2d4122549e42d36344f53aecefccfc3a1"
    "2381e32dde9fced2c804dda65cf9b7f26de5dacaa866304b9fd93dd5df65924d"
    "710433f570f810d5f8076a3a5526ba918c854e9635ecbe00d90db1ca95c925bb"
    "ce9f6b93aa536b757a07ed0f63be5a060ba5bcb484d511d7435640401dfac731"
    "7f3195ddf3de66251bbd120248bac0fdeff03bd4add8c2bf031f34919adf3def"
    "829319fe49e0d428cd53018abe2839ff36be1091b8128a1a9b2766fa03954097"
    "a1e44fde62cbbbf1865f03bef0e8927492e3468850ff9afee0fd29fd72fcc2fb"
    "15fb7dfac9f913f9a006a006a006a006a006a006a006810d810d810d810d810d"
    "810d810d8214821482148214821482148214631b631b631b631b631b631b631b"
    "4422442244224422442244224422e528e528e528e528e528e528662f662f662f"
    "662f662f662f662f273527352735273527352735e83be83be83be83be83be83b"
    "c942c942c942c942c942c942c942000000000000f95850bc545c65ccc6910ea6"
    "aea019e3ce508bf1283d0d65170c7581867576c952ce9a32ce284da7e45d3dc5"
    "5d3b8b9e924a4a803f154cc99a97208a025260c4a5064a0d941a27356dcf41f7"
    "e3b4f4ff6507e2cf504bcfd015d49f59f0464bbddeeea7343e8251aa55580d48"
    "b97bde25ee3b0480d623ec8a4bab0cd0b6be0325c8597f124a5e4db54462933b"
    "1f756a3d170ab0e76216dab823db4d507538ebb29ac6a3e34a79c2a9a23f3795"
    "72b9d86216fcacfa63f48bddce94da271f139d6aaf1af23ae462e2e12e68d2d4"
    "bd9c4278e4a644cc7590d5eb17cd4204705634a4e9e4fbea8d9b73f0b7006e01"
    "2502d80292031704ca0484053406ee06e006e006e006e006e006e006e006e006"
    "e006e006e006e006e006e006c10dc10dc10dc10dc10dc10dc10da214a214a214"
    "a214a214a214a214631b631b631b631b631b631b631b64226422642264226422"
    "6527652765276527652765276527262e262e262e262e262e262e262e27352735"
    "2735273527352735c83bc83bc83bc83bc83bc83bc83bc94200000000b071de9d"
    "681bd7e90e07ab6221712692d1c855bb690db0b6063b2b2ac4105ce4e3045b9a"
    "7a8ab98e1cc6f14019ed67b2a3372e915fe801dfc6e2bcba3b31618b781b6ca9"
    "8a7d39ae5622c753eddcc7d975755c5414ea1c88d3927369992424aa8877d0c3"
    "bf2dadd4b54a62da973cec8462ddfad0bd4b27a6ba943945ad1eb1cff5fc434b"
    "2cb3ce8132fc145ef75f42a23e3b9a35f5f7d2ca0eca0083f2b587fd487ee091"
    "b7d1749edb9d5876250612c651c5eed3ae8796f7533b7544cd14be9a278a9295"
    "009a6dc1b12cf7ba8000c9f1ef7bda7450a01d97eb1a11926408e5bca56195b6"
    "7d4a1eec075d1d928eee929349b4a43632aa77b85be14dc4be9495e6d9acb03a"
    "f77c1d900fd85c0935dc24b4130eb44b42132ee1cc88506f09ccbc8cffaa24cb"
    "0bffebafbfd5edbdcefee6db97a5b436415f7089fdce61841177ccabbc427ae5"
    "d594bfd6b6696caf05bd37862384471b47acc5a72c6519e25817b7d13bdf4f8d"
    "976e12830ad7a3703d0ad7a3cdcccccccccccccc000000000000008000000000"
    "000000a000000000000000c800000000000000fa000000000000409c00000000"
    "000050c300000000000024f40000000000809698000000000020bcbe00000000"
    "00286bee0000000000f902950000000040b743ba0000000010a5d4e800000000"
    "2ae7849100000080f420e6b5000000a031a95fe300000004bfc91b8e000000c5"
    "2ebca2b1000040763a6b0bde0000e8890423c78a000062acc5eb78ad00807a17"
    "b726d7d80090ac6e3278868700b4570a3f1668a900a1edccce1bc2d3a0841440"
    "61515984c8a51990b9a56fa53a0f20f4278fcbce840994f878393f81e50bb936"
    "d7078fa1df4e6704cdc9f2c996228145407c6ffc9eb5702ba8adc59d05e34c36"
    "121937c5c71be0c356df84f65c116c3a960b139ab31507c97bce97c020db48bb"
    "1ac2bdf0f4880db55099769631eb50e2a43f14bcfd25e51a8e4f19ebbe37cfd0"
    "b8d1ef92ae05030527c6abb719c743c6b0b796e5705cea7bce327e8f8cf3e41a"
    "82bf5db36f309ea1622f35e045de02a59d3d218c64ff68ff6bff6eff72ff75ff"
    "78ff7cff7fff82ff86ff89ff8cff90ff93ff96ff9aff9dffa0ffa3ffa7ffaaff"
    "adffb1ffb4ffb7ffbbffbeffc1ffc5ffc8ffcbffcfffd2ffd5ffd9ffdcffdfff"
    "e3ffe6ffe9ffedfff0fff3fff7fffafffdff0100040007000a000e0011001400"
    "18001b001e002200250028002c002f003200360039003c004000430046004a00"
    "4d005000540057005a005e006100640067006b006e007100750078007b007f00"
    "8200850089008c008f009300960099009d00000051c5eed3ae8796f7e065924d"
    "710433f5a3c241ab9067d5f2cbbbe31706da7ab7b880ffaaa8adb5b5d0ea4e64"
    "5023bdaf768c0619eeda8dd9ecbd4db5860853a8030b090b15545dfe22a9d715"
    "1914e9fb256f44d2d0e37af9772c6e250a4448f15ad63b92d653f4ee43ceea2e"
    "b33e1ae7b6e542a10e73dfe4adff50fff3fea7fe4afef7fd9dfd47fdfafc9dfc"
    "40fcedfb90fb3dfbe0fa00002003200320032003a106a106a106220a220a220a"
    "220a030d030d030d841084108410a513a513a5130617061706170617471a471a"
    "471a281d281d281da920a920a9202a242a242a242a244b274b274b27cc2acc2a"
    "cc2aed2ded2ded2d6e316e316e316e31000000003a0f20f4278fcbce6607e2cf"
    "504bcfd012d9faaf86fe15dde153f6c09b5e3ddf955e54d8c91d6ae1959ddf5f"
    "76499ce3cebee95453bfdcb70c1364701ceea2ed8f948affdc94f3ef737df563"
    "1fced4c1074fe8098135b8c376e3ccf2292f8481e640691ae4b0ea855a00b700"
    "00015d01ba0117027102c70224037e03db0328047b0400006003600360036003"
    "600360036003e106e106e106a209a209a209a209230d230d230da410a410a410"
    "a410251425142514861786178617c71ac71ac71ac71a481e481e481ea921a921"
    "a921a9212a252a250b280b280b280b282c2b0000cebb136de33a2d3661552c24"
    "ce446236b96a37ad01d6963667458518828bcc36614b534f31d70137391e28a3"
    "fd4c3637c725f20b3de06b379c577727266ca137832d55b12fc7d537e478aa9d"
    "fb380b388f8b8a429d034138722e2d93844475380f7af8b7a595aa38494cfb92"
    "879de0385c1fba77e9c4143933a7a8d523f6493980688965d6398039a0c2ebfe"
    "4b48b43947b3a6fe5e5ae939196050bef6b01f3a103cf2369ace533a14cbaec4"
    "40c2883ad97ddaf5d0f2be3aa78ea899c257f33a51b21240b32d283be65e1710"
    "20395e3b4f9b0e0ab4e3923b2342920ca19cc73bacd2b64fc983fd3bac43d2d1"
    "5d72323c97d44646f50e673cbc89d897b2d29c3c1656e79eaf03d23c9b2ba186"
    "9b84063d82764968c2253c3d11ea2d819997713d956479e17ffda53dbbbdd7d9"
    "df7cdb3d95d626e80b2e113e3a8c30e28e79453e48afbc9af2d77a3e8dedb5a0"
    "f7c6b03ef168e388b5f8e43e2d431cebe2361a3ffca9f1d24d62503f7b14ae47"
    "e17a843f9a9999999999b93f000000000000f03f000000000000244000000000"
    "000059400000000000408f40000000000088c34000000000006af84000000000"
    "80842e4100000000d01263410000000084d797410000000065cdcd4100000020"
    "5fa00242000000e876483742000000a2941a6d42000040e59c30a2420000901e"
    "c4bcd64200003426f56b0c430080e03779c3414300a0d8855734764300c84e67"
    "6dc1ab43003d9160e458e143408cb5781daf154450efe2d6e41a4b4492d54d06"
    "cff08044f64ae1c7022db544b49dd9794378ea449102282c2a8b2045350332b7"
    "f4ad54450284fee471d9894581121f2fe727c04521d7e6fae031f445ea8ca039"
    "593e294624b00888ef8d5f46176e05b5b5b893469cc94622e3a6c846037cd8ea"
    "9bd0fe46824dc77261423347e32079cff91268471b695743b8179e47b1a1162a"
    "d3ced2471d4a9cf487820748a55cc3f129633d48e7191a37fa5d724861a0e0c4"
    "78f5a64879c818f6d6b2dc484c7dcf59c6ef11499e5c43f0b76b4649c63354ec"
    "a5067c495ca0b4b32784b149e65e171020395e3bb96a37ad01d69636f2509510"
    "bff53a32a60bf4c7bcdd482e16c5f6dd447cb729c2deb7814554912575943f6a"
    "e72fca20c8ae829d53c9031c64983e3fd0d81b192d0a0e7d2baf29151309e74d"
    "dd124212cd12b27eeb4f7b0d5cd1ecfff1a2b4088e481a7a5c2fef03753525c5"
    "c5169c0091f750379e7866000dc6402c18fa3100c002c002c002a105a105a105"
    "420842084208a30aa30a640d640d640de50fe50fc612c612c612a715a715a715"
    "68176817c919c9198a1b8a1b6b1e6b1e6b1e4c214c214c212d242d242d242e26"
    "2e264f26702600000000000092d54d06cff0804479c818f6d6b2dc4872f88fe3"
    "c4626e4d7a35c1abdfbcc951cb10d29f26089156a33b2f949c8a565bedb7cb45"
    "57d51d6056e0bc665996af641473544ed3d84e650c56c842ae69146ae6e392bb"
    "16549c6de3d77ade3432c3712f4ec8eee5678976db973a35ebcf507b3374ac3c"
    "1f7bac7fc002c002c002c002c002c00261056105610522082208c30ac30ac30a"
    "a40da40da40d851085108510661366136613271688168816691969198a1b8a1b"
    "0b1e0b1e0b1eec20ec20ec20cd23cd23cd236e26010000000a00000064000000"
    "e803000010270000a086010040420f008096980000e1f50500ca9a3b00000000"
    "000000800000c0ff0000c0ff0000807f000080ff000000000000000000000000"
    "00000080000000000000f8ff000000000000f8ff000000000000f07f00000000"
    "0000f0ff000000000000a03cffffffefffffef47000000f0ffff0f3801000000"
    "000090360000000000000000"
)

# String-image area: 32 bytes at 0x48a0a8 ("Infinity", "NaN").
_IMG_STR = bytes.fromhex(
    "496e66696e697479000000004e614e0065e24600010000001c000d000d000a00"
)

_IMG_BASE = 0x47BF34
_STR_BASE = 0x48A0A8


def _u32(x: int) -> int:
    return x & 0xFFFFFFFF


def _sint32(x: int) -> int:
    x &= 0xFFFFFFFF
    return x - 0x100000000 if x & 0x80000000 else x


def _s8(x: int) -> int:
    x &= 0xFF
    return x - 0x100 if x & 0x80 else x


def _sar32(x: int, n: int) -> int:
    x &= 0xFFFFFFFF
    if x & 0x80000000:
        x -= 0x100000000
    return (x >> n) & 0xFFFFFFFF


def _shr32(x: int, n: int) -> int:
    return (x & 0xFFFFFFFF) >> (n & 0x1F)


def _u16(a: int) -> int:
    return struct.unpack_from('<H', _IMG, a - _IMG_BASE)[0]


def _f64(a: int) -> float:
    return struct.unpack_from('<d', _IMG, a - _IMG_BASE)[0]


def _f32(a: int) -> float:
    """float32 constant read from the image (DAT_0047ccd0-class slots)."""
    return struct.unpack_from('<f', _IMG, a - _IMG_BASE)[0]


def _sbyte(a: int) -> int:
    """Byte read from the string-image area (absolute address, base 0x48a0a8)."""
    return _IMG_STR[_u32(a) - _STR_BASE]


def _d_lo(f: float) -> int:
    """Low dword of a double's IEEE bit pattern ((uint)local_48)."""
    return struct.unpack('<2I', struct.pack('<d', f))[0]


def _d_hi(f: float) -> int:
    """High dword of a double's IEEE bit pattern (local_48._4_4_)."""
    return struct.unpack('<2I', struct.pack('<d', f))[1]


def _d_from_dwords(lo: int, hi: int) -> float:
    return struct.unpack('<d', struct.pack('<II', lo & 0xFFFFFFFF, hi & 0xFFFFFFFF))[0]


def _f32_bits(f: float) -> int:
    """(uint)local_74 — float32 bits of a Python float."""
    return struct.unpack('<I', struct.pack('<f', f))[0]


def _f32_from_bits(b: int) -> float:
    """(float)<bits> — IEEE float32 from a uint32 bit pattern."""
    return struct.unpack('<f', struct.pack('<I', b & 0xFFFFFFFF))[0]


def _f32round(f: float) -> float:
    """(float)<double> — round a binary64 to binary32 (UNRESOLVED (1))."""
    return struct.unpack('<f', struct.pack('<f', f))[0]


def _trunc_i64(f: float) -> int:
    """(longlong)double truncation; x86 FIST indefinite value on overflow."""
    try:
        return int(f)  # truncates toward zero
    except OverflowError:
        return -0x8000000000000000


def parse_decimal_string_to_float32(buf, param_2: int, param_3: int,
                                    param_4: int, param_5: int,
                                    param_6: list[int] | None,
                                    param_7: list[int] | None,
                                    param_8: int) -> float:
    """Literal translation of parse_decimal_string_to_float32 (FUN_0046d4c0).

    buf:     byte buffer for param_1 (byte*); indices model pointers.
    param_2: remaining length (int).
    param_3: uint control flags.
    param_4: int default scale (used when bVar4 == false).
    param_5: int exponent bias (subtract when param_3 & 0x400).
    param_6: int* end-pointer out (or None); receives the final param_1
             index as an int.
    param_7: uint* flags out (or None); receives local_78 >> 0x18.
    param_8: char decimal-point override.
    returns the float10 result (Python float; see UNRESOLVED (1)).
    """
    # stack-frame locals (Ghidra names kept)
    local_40 = [0] * 16            # uint local_40 [16]

    # 0x46d4f0-0x46d4fc: initialisation
    local_74 = 0.0                 # float result (float10)
    local_70 = 0                   # digit count
    local_6c = 0                   # leading-zero / scale counter
    local_68 = 0                   # current 9-digit group
    local_60 = 0                   # digit position within group
    local_64 = 0                   # saved group count
    bVar9 = False                  # sign flag
    local_79 = 0x2E                # '.'

    # 0x46d500-0x46d51b: decimal-point char selection (comma operator)
    if (param_3 & 0x8010000) != 0:
        local_79 = 0x2C            # ','
        if (param_3 & 0x10000) != 0:
            local_79 = param_8 & 0xFF

    param_1 = 0                    # byte* param_1 -> buf index

    # 0x46d521-0x46d53d: leading-whitespace skip (param_3 & 0x20 gate)
    if (param_3 & 0x20) != 0:
        bVar11 = buf[param_1]
        if 8 < _s8(bVar11):
            while _s8(bVar11) < 0x0E or bVar11 == 0x20:
                param_1 += 1
                param_2 = param_2 - 1
                if param_2 == 0:
                    break
                bVar11 = buf[param_1]
                if _s8(bVar11) < 9:
                    break

    # 0x46d53f-0x46d545: local_5c = param_1
    local_5c = param_1

    # 0x46d545-0x46d564: sign character
    if param_2 != 0:
        if buf[param_1] != 0x2B:           # '+'
            if buf[param_1] == 0x2D:       # '-'
                bVar9 = True
                param_2 = param_2 - 1
                param_1 += 1
            # else goto LAB_0046d57a (fall through)
        else:
            param_2 = param_2 - 1
            param_1 += 1

    # LAB_0046d57a: mantissa-phase state
    local_78 = 0
    bVar6 = False
    bVar4 = False                  # decimal point seen
    iVar13 = 0                     # integer-part digit count
    pbVar14 = param_1
    pbVar1 = param_1
    pi = 0                         # puVar19 -> local_40 index

    goto_d983 = False
    goto_d854_direct = False       # caseD_45 ('E') jumps past the d84d store
    if param_2 != 0:
        # 0x46d58c-0x46d848: do { switch (*param_1) } while (param_2 != 0)
        while True:
            iVar18 = _s8(buf[param_1])
            action = None          # None -> caseD_a; 'adv' -> LAB_0046d843;
                                   # 'd84d' -> LAB_0046d84d (pbVar14=param_1);
                                   # 'd854' -> direct LAB_0046d854 (pbVar14 set)
            # ---------------- switch(iVar18) ----------------
            if iVar18 == 9:                            # '\t'
                if (param_3 & 1) != 0:
                    action = 'adv'                     # joined_r0x0046d5c1
            elif iVar18 == 0x20:                       # ' '
                if (param_3 & 2) != 0:
                    action = 'adv'
                elif (param_3 & 0x40) != 0:
                    # iVar18 = 0x30; -> switchD_0046d5a9_caseD_30
                    if local_70 != 0:
                        # -> switchD_0046d5a9_caseD_31
                        local_70 = local_70 + 1
                        local_6c = local_6c + 1
                        bVar6 = True
                        if local_60 == 9:
                            if local_64 < 2:
                                local_64 = local_64 + 1
                                pi = pi + 1
                                local_40[pi] = local_68
                                local_60 = 1
                                local_68 = _u32(0x30 - 0x30)
                        else:
                            local_60 = local_60 + 1
                            local_68 = _u32(0x30 - 0x30 + local_68 * 10)
                        action = 'adv'
                    else:
                        local_6c = local_6c + (1 if bVar4 else 0)
                        iVar13 = iVar13 + (0 if bVar4 else 1)
                        bVar6 = True
                        action = 'adv'
                # else break -> caseD_a
            elif iVar18 == 0x2B or iVar18 == 0x2D:     # '+' '-'
                pbVar1 = param_1 - 1
                if (param_3 & 0x800) == 0:
                    action = 'd84d'
                # else break -> caseD_a
            elif iVar18 == 0x2C:                       # ','
                if (param_3 & 4) != 0:
                    action = 'adv'
                # else break -> caseD_a
            elif iVar18 == 0x2E:                       # '.'
                if (param_3 & 8) != 0:
                    action = 'adv'                     # joined_r0x0046d5c1
                # else break -> caseD_a
            elif iVar18 == 0x30:                       # '0'
                # switchD_0046d5a9_caseD_30
                if local_70 != 0:
                    # -> switchD_0046d5a9_caseD_31
                    local_70 = local_70 + 1
                    local_6c = local_6c + 1
                    bVar6 = True
                    if local_60 == 9:
                        if local_64 < 2:
                            local_64 = local_64 + 1
                            pi = pi + 1
                            local_40[pi] = local_68
                            local_60 = 1
                            local_68 = _u32(iVar18 - 0x30)
                    else:
                        local_60 = local_60 + 1
                        local_68 = _u32(iVar18 - 0x30 + local_68 * 10)
                    action = 'adv'
                else:
                    local_6c = local_6c + (1 if bVar4 else 0)
                    iVar13 = iVar13 + (0 if bVar4 else 1)
                    bVar6 = True
                    action = 'adv'
            elif 0x31 <= iVar18 <= 0x39:               # '1'-'9'
                # switchD_0046d5a9_caseD_31
                local_70 = local_70 + 1
                local_6c = local_6c + 1
                bVar6 = True
                if local_60 == 9:
                    if local_64 < 2:
                        local_64 = local_64 + 1
                        pi = pi + 1
                        local_40[pi] = local_68
                        local_60 = 1
                        local_68 = _u32(iVar18 - 0x30)
                else:
                    local_60 = local_60 + 1
                    local_68 = _u32(iVar18 - 0x30 + local_68 * 10)
                action = 'adv'
            elif iVar18 in (0x44, 0x51, 0x64, 0x71):   # 'D' 'Q' 'd' 'q'
                if (param_3 & 0x1000) == 0:
                    # -> switchD_0046d5a9_caseD_45
                    # (asm jumps DIRECTLY to 0x46d854, past the d84d
                    # pbVar14=param_1 store: pbVar14=param_1+1 survives)
                    param_2 = param_2 - 1
                    pbVar14 = param_1 + 1
                    pbVar1 = param_1
                    action = 'd854'
                # else break -> caseD_a
            elif iVar18 == 0x45 or iVar18 == 0x65:     # 'E' 'e'
                # switchD_0046d5a9_caseD_45 (direct to 0x46d854, see above)
                param_2 = param_2 - 1
                pbVar14 = param_1 + 1
                pbVar1 = param_1
                action = 'd854'
            elif iVar18 == 0x49 or iVar18 == 0x69:     # 'I' 'i'
                if (param_3 & 0x80) != 0:
                    if ((not bVar4) and iVar13 == 0) and local_70 == 0:
                        pcVar12 = 0x48A0A8             # s_Infinity_0048a0a8
                        pbVar14 = param_1
                        while ((param_2 != 0 and _sbyte(pcVar12) != 0)
                               and ((buf[pbVar14] | 0x20) ==
                                    (_sbyte(pcVar12) | 0x20))):
                            pcVar12 = pcVar12 + 1
                            param_2 = param_2 - 1
                            pbVar14 = pbVar14 + 1
                        if _sbyte(pcVar12) == 0 or _sbyte(pcVar12 - 1) == 0x66:
                            if bVar9:
                                local_74 = _f32(0x47CCE4)   # -inf
                            else:
                                local_74 = _f32(0x47CCE0)   # +inf
                            bVar9 = False
                            param_1 = pbVar14
                            local_5c = pbVar14
                            if (param_3 & 0x40000000) != 0:
                                local_78 = local_78 | 0xC000000
                                bVar9 = False
                        else:
                            # UNRESOLVED (2): image offset minus buf index
                            param_2 = pcVar12 - param_1
                # break -> caseD_a
            elif iVar18 == 0x4E or iVar18 == 0x6E:     # 'N' 'n'
                if (param_3 & 0x80) != 0:
                    if ((not bVar4) and iVar13 == 0) and local_70 == 0:
                        pbVar14 = 0x48A0B4             # DAT_0048a0b4 "NaN"
                        pbVar20 = param_1
                        nan_mismatch = False
                        while param_2 != 0:
                            bVar11 = _sbyte(pbVar14)
                            if bVar11 == 0:
                                break
                            pbVar14 = pbVar14 + 1
                            if (buf[pbVar20] | 0x20) != (bVar11 | 0x20):
                                param_1 = pbVar20
                                nan_mismatch = True
                                break                  # -> caseD_a
                            param_2 = param_2 - 1
                            pbVar20 = pbVar20 + 1
                        if not nan_mismatch:
                            local_5c = pbVar20
                            if _sbyte(pbVar14) == 0:
                                if bVar9:
                                    local_74 = _f32(0x47CCDC)   # NaN
                                else:
                                    local_74 = _f32(0x47CCD8)   # NaN
                                bVar9 = False
                                param_1 = pbVar20
                                if (param_3 & 0x40000000) != 0:
                                    local_78 = local_78 | 0xA000000
                                    bVar9 = False
                            else:
                                # UNRESOLVED (2): image offset minus buf index
                                param_2 = pbVar14 - param_1
                # break -> caseD_a
            elif iVar18 == 0x5F:                       # '_'
                if (param_3 & 0x10) != 0:
                    action = 'adv'                     # joined_r0x0046d5c1
                # else break -> caseD_a
            # ---------------- end switch ----------------

            if action == 'd854':
                goto_d854_direct = True
                break              # pbVar14 already = param_1+1; skip d84d
            if action == 'd84d':
                # LAB_0046d84d (loop exit and '+/-' paths): pbVar14 = param_1
                pbVar14 = param_1
                break
            if action is None:
                # switchD_0046d5a9_caseD_a
                bVar8 = False
                bVar7 = False
                bVar10 = False
                if iVar18 != local_79 or bVar4 != False:
                    puVar22 = pi
                    pbVar1 = param_1
                    goto_d983 = True
                    break
                local_6c = 0
                bVar4 = True
            # LAB_0046d843: advance cursor
            param_2 = param_2 - 1
            param_1 += 1
            if param_2 != 0:
                continue
            break
        # do-while exit -> LAB_0046d84d

    if not goto_d983:
        # LAB_0046d84d (pbVar14 = param_1) — reached by the loop-exit and
        # '+/-' paths only; the caseD_45 ('E') path jumps directly to d854.
        if not goto_d854_direct:
            pbVar14 = param_1

        # LAB_0046d854: exponent-phase state
        param_1 = pbVar14
        bVar8 = False
        bVar7 = False
        bVar5 = False
        bVar10 = False
        puVar19 = 0                    # exponent digit count (uint* -> int)
        puVar22 = 0                    # exponent value (uint* -> int)
        if param_2 != 0:
            while True:
                iVar13 = _s8(buf[param_1])
                advance2 = False       # -> loop tail
                to_default = False     # -> switchD_0046d882_default
                # ---------------- switch(iVar13) ----------------
                if (0x0A <= iVar13 <= 0x1F) or iVar13 == 0x21 or \
                        (0x22 <= iVar13 <= 0x2A) or iVar13 == 0x2F or \
                        (0x3A <= iVar13 <= 0x5E):
                    # -> switchD_0046d882_caseD_a
                    bVar8 = True
                    goto_d983 = True
                    break
                elif iVar13 == 0x20:                   # ' '
                    if (param_3 & 2) == 0:
                        if (param_3 & 0x40) != 0:
                            iVar13 = 0x30
                            # LAB_0046d912
                            if puVar19 != 0:
                                # LAB_0046d929
                                bVar7 = True
                                puVar19 = puVar19 + 1
                                puVar22 = iVar13 - 0x30 + puVar22 * 10
                            else:
                                bVar7 = True
                            advance2 = True
                        else:
                            to_default = True
                    else:
                        advance2 = True
                elif iVar13 == 0x2B:                   # '+'
                    # switchD_0046d882_caseD_2b
                    if bVar5 or puVar19 != 0:
                        bVar8 = True
                        goto_d983 = True
                        break
                    bVar5 = True
                    advance2 = True
                elif iVar13 == 0x2C:                   # ','
                    if (param_3 & 4) == 0:
                        to_default = True
                    else:
                        advance2 = True
                elif iVar13 == 0x2D:                   # '-'
                    bVar10 = True
                    # switchD_0046d882_caseD_2b
                    if bVar5 or puVar19 != 0:
                        bVar8 = True
                        goto_d983 = True
                        break
                    bVar5 = True
                    advance2 = True
                elif iVar13 == 0x2E:                   # '.'
                    if (param_3 & 8) == 0:
                        to_default = True
                    else:
                        advance2 = True
                elif iVar13 == 0x30:                   # '0'
                    # LAB_0046d912
                    if puVar19 != 0:
                        # LAB_0046d929
                        bVar7 = True
                        puVar19 = puVar19 + 1
                        puVar22 = iVar13 - 0x30 + puVar22 * 10
                    else:
                        bVar7 = True
                    advance2 = True
                elif 0x31 <= iVar13 <= 0x39:           # '1'-'9'
                    # LAB_0046d929
                    bVar7 = True
                    puVar19 = puVar19 + 1
                    puVar22 = iVar13 - 0x30 + puVar22 * 10
                    advance2 = True
                elif iVar13 == 0x5F:                   # '_'
                    if (param_3 & 0x10) == 0:
                        to_default = True
                    else:
                        advance2 = True
                else:
                    to_default = True
                # ---------------- end switch ----------------
                if to_default:
                    # switchD_0046d882_default
                    bVar8 = True
                    break
                # loop tail
                param_2 = param_2 - 1
                param_1 += 1
                if param_2 != 0:
                    continue
                break
            # do-while exit falls to LAB_0046d983

    # LAB_0046d983
    if bVar6:
        local_5c = pbVar1
    if bVar7:
        local_5c = param_1

    goto_de30 = False
    goto_ddd4 = False
    if param_2 != 0 and (param_3 & 0x8000) != 0:
        local_78 = local_78 | 0x3000000
        goto_de30 = True
    if not goto_de30 and local_70 == 0:
        if (param_3 & 0x28000) == 0x28000:
            local_78 = local_78 | 0x3000000
        goto_de30 = True

    if not goto_de30:
        do_da2f = False
        if bVar8:
            if puVar19 < 5:
                if bVar10:
                    puVar22 = -puVar22
                if (param_3 & 0x400) != 0:
                    puVar22 = puVar22 - param_5
                do_da2f = True
        else:
            puVar22 = -param_5
            do_da2f = True

        if do_da2f:
            # LAB_0046da2f
            if not bVar4:
                local_6c = param_4
            local_6c = puVar22 - local_6c
            if -0x2E < _sint32(local_6c + local_70) and \
                    _sint32(local_6c + local_70) < 0x28:
                # 0x46da80-0x46da8d: clamp scale adjustment
                if 0 < _sint32(local_70 - 0x1B):
                    local_6c = local_6c + (local_70 - 0x1B)
                # 0x46daa0-0x46db1f: assemble dVar3 from digit groups
                if local_70 < 10:
                    local_48 = float(local_68)            # (double)(ulonglong)
                    dVar3 = float(_trunc_i64(local_48))   # (double)(longlong)
                else:
                    local_48 = float(local_40[1])         # (double)(ulonglong)
                    local_48 = float(_trunc_i64(local_48))
                    if 1 < local_64:
                        pj = 2                            # puVar19 = local_40 + 2
                        iVar13 = local_64 - 1
                        while True:
                            local_50 = local_40[pj]       # (ulonglong)*puVar19
                            pj = pj + 1
                            iVar13 = iVar13 - 1
                            local_48 = float(local_50) + \
                                _f64(0x47C9C8) * local_48   # 1e10 combine
                            if iVar13 == 0:
                                break
                    local_50 = local_68
                    dVar3 = float(local_50) + \
                        _f64(0x47C980 + local_60 * 8) * local_48
                # 0x46db28-0x46db89: scale selection
                if local_6c < -0x2E:
                    iVar13 = -local_6c >> 3
                    if _sint32(_u16(0x47CB88 + iVar13 * 2) >> 5) < -local_6c:
                        iVar13 = iVar13 + 1
                    local_48 = _f64(0x47C980 + ((_u16(0x47CB88 + iVar13 * 2) >> 5)
                                                + local_6c) * 8) * \
                        _f64(0x47CB00 + (_u16(0x47CB88 + iVar13 * 2) & 0x1F) * 8)
                else:
                    local_48 = _f64(0x47C980 + local_6c * 8)
                # 0x46db8c: local_48 = local_48 * dVar3
                local_48 = local_48 * dVar3
                # 0x46dba5-0x46dbb3: FMA-mask clear (param_3 & 0x400000)
                if (param_3 & 0x400000) != 0:
                    local_48 = _d_from_dwords(
                        _d_lo(local_48),
                        _d_hi(local_48) & 0xEFFFFFFF)
                # 0x46dbb9-0x46dbc0: range gate
                if local_48 <= _f64(0x47CD20):
                    if _f64(0x47CD28) <= local_48:
                        # normal result
                        local_74 = _f32round(local_48)    # (float)local_48
                        if bVar9:
                            local_74 = -local_74
                        goto_de30 = True
                    elif (param_3 & 0x10000000) == 0 and \
                            _f64(0x47CD30) <= local_48:
                        # 0x46dc00-0x46dc82: denormal/rounding block
                        uVar21 = (_d_hi(local_48) >> 0x14) & 0x7FF
                        if uVar21 == 0:
                            if _d_hi(local_48) == 0:
                                local_40[2] = 0
                                iVar13 = 0
                                local_40[1] = _d_lo(local_48)
                                while _sint32(local_40[1]) > 0:
                                    iVar13 = iVar13 + 1
                                    local_40[1] = _u32(local_40[1] << 1)
                                uVar21 = _u32(-iVar13 - 0x14)
                            else:
                                iVar13 = 0
                                hi48 = _u32(_d_hi(local_48) << 0xC)
                                while _sint32(hi48) > 0:
                                    iVar13 = iVar13 + 1
                                    hi48 = _u32(hi48 << 1)
                                bVar11 = (iVar13 + 0xC) & 0xFF
                                uVar21 = _u32(-iVar13)
                                local_40[1] = _u32(hi48 | _shr32(
                                    _d_lo(local_48), (0x20 - bVar11) & 0x1F))
                                local_40[2] = _u32(_d_lo(local_48) <<
                                                   (bVar11 & 0x1F))
                                # local_48._4_4_ mutation write-back
                                local_48 = _d_from_dwords(
                                    _d_lo(local_48), hi48)
                        else:
                            local_40[1] = _u32(_u32(_d_hi(local_48) | 0xFFF00000)
                                               << 0xB | _shr32(_d_lo(local_48), 0x15))
                            local_40[2] = _u32(_d_lo(local_48) << 0xB)
                        iVar13 = _sint32(_u32(uVar21 - 0x3FE))
                        # 0x46dc85-0x46dd98: round-to-precision block
                        if (param_3 & 0x400000) == 0:
                            uVar15 = _u32(uVar21 - 0x369)
                            if _sint32(uVar15) < 0x19:
                                if _sint32(uVar15) < 0:
                                    goto_ddd4 = True
                            else:
                                uVar15 = 0x18
                            if not goto_ddd4:
                                uVar2 = 1 if (uVar15 & 0x1F) != 0 else 0
                                uVar16 = _sar32(uVar15, 5) + uVar2
                                if uVar16 <= (1 if local_40[2] != 0 else 0) + 1:
                                    if uVar2 == 0:
                                        uVar15 = 1 if _sint32(local_40[uVar16 + 1]) < 0 else 0
                                    else:
                                        uVar15 = _u32(1 << ((0x1F - (uVar15 & 0x1F)) & 0x1F))
                                    if uVar16 == 0:
                                        iVar13 = iVar13 + uVar15
                                        local_40[1] = _u32(uVar15 << 0x1F)
                                    else:
                                        uVar17 = _u32(local_40[uVar16] + uVar15)
                                        local_40[uVar16] = uVar17
                                        if uVar17 < uVar15:
                                            iVar18 = uVar16 - 1
                                            local_40[0] = 0
                                            uVar15 = local_40[iVar18]
                                            while uVar15 == 0xFFFFFFFF:
                                                iVar18 = iVar18 - 1
                                                uVar15 = local_40[iVar18]
                                            if iVar18 == 0:
                                                iVar13 = _sint32(_u32(uVar21 - 0x3FD))
                                                local_40[1] = 0x80000000
                                            else:
                                                local_40[iVar18] = _u32(local_40[iVar18] + 1)
                                        else:
                                            if uVar2 != 0:
                                                local_40[uVar16] = _u32(
                                                    _u32(~_u32(uVar15 * 2 - 1)) & uVar17)
                                            uVar21 = local_40[uVar16]
                                            while uVar21 == 0:
                                                uVar16 = uVar16 - 1
                                                uVar21 = local_40[uVar16]
                        # 0x46dd9b-0x46ddd1: float bit assembly
                        if not goto_ddd4 and iVar13 < 0x81:
                            if iVar13 < -0x7D:
                                if iVar13 < -0x94:
                                    goto_ddd4 = True
                                else:
                                    if (param_3 & 0x4000) != 0:
                                        local_78 = local_78 | 0x9000000
                                    local_74 = _f32_from_bits(
                                        _shr32(local_40[1], (0x8B - iVar13) & 0x1F))
                            else:
                                local_74 = _f32_from_bits(
                                    _u32(_u32(iVar13 + 0x7E) * 0x800000) |
                                    (_shr32(local_40[1], 8) & 0x7FFFFF))
                            if not goto_ddd4:
                                if bVar9:
                                    local_74 = _f32_from_bits(
                                        _f32_bits(local_74) | 0x80000000)
                                goto_de30 = True

    if not goto_de30:
        # LAB_0046ddd4: overflow/underflow result selection
        if bVar10:
            if bVar9:
                local_74 = _f32(0x47CCD4)          # DAT_0047ccd4 (float -0.0)
            else:
                local_74 = _f32(0x47CCD0)          # DAT_0047ccd0 (float +0.0)
            if (param_3 & 0x4000) != 0:
                local_78 = local_78 | 0x9000000
        else:
            if bVar9:
                local_74 = _f32(0x47CCE4)          # DAT_0047cce4 (float -inf)
            else:
                local_74 = _f32(0x47CCE0)          # DAT_0047cce0 (float +inf)
            if (param_3 & 0x2000) != 0:
                local_78 = local_78 | 0x8000000

    # LAB_0046de30: epilogue
    if param_6 is not None:
        if (param_3 & 0x40000) != 0:
            param_1 = local_5c
        # native MOV [param_6], param_1: polished callers pass
        # {"value": ...} pass-by-reference cells.
        if isinstance(param_6, dict):
            param_6["value"] = param_1
        else:
            param_6[0] = param_1
    if param_7 is not None:
        if isinstance(param_7, dict):
            param_7["value"] = _shr32(local_78, 0x18)
        else:
            param_7[0] = _shr32(local_78, 0x18)
    return local_74


FUN_0046d4c0 = parse_decimal_string_to_float32
