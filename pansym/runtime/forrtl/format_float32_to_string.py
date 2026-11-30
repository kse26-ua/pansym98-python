"""format_float32_to_string (0x0046b510..0x0046d4b9) -- literal Python translation.

Native signature (Ghidra):
    char * format_float32_to_string(uint param_1, uint param_2, int param_3, uint param_4,
                        char *param_5, int *param_6, int *param_7, int *param_8,
                        int *param_9, undefined4 *param_10)
Callers: 0x00462f40
Callees: -
Body: 8105 addresses, 455 basic blocks. float32 -> decimal string formatter
(ecvt/gcvt-class): estimates the decimal exponent, scales the float32 by
10**n (float multiply for the near range, multiprecision 64-bit-limb
multiply for the far range), generates digits, then rounds/propagates.

Globals touched:
    0x0047bf34..0x0047cab7: constant tables (embedded verbatim below as
        _IMG, 2956 bytes; the bytes 0x47bf34..0x47cc60 were cross-verified
        against FUN_00467f60's embedded image and a verbatim REA read):
        0x0047bf34/0x0047bf5e: small-magnitude double pairs + short table
        0x0047bfb4..0x0047c048: negative-side 16-byte records + short table
        0x0047c05c/0x0047c124/0x0047c12e: ushort index tables
        0x0047c13c..0x0047c1e6: positive-side 16-byte/8-byte records + tables
        0x0047c3ec: 8-byte power-of-ten records (indexed by *8)
        0x0047c5c6: short decimal-exponent table (indexed by *2)
        0x0047c62c/0x0047c6a0/0x0047c6c0: negative-side mul factors, shift
                              counts, ushort ceil(log2) table
        0x0047c72c/0x0047c790/0x0047c7ac/0x0047c7ae: positive-side tables
        0x0047c980: double 10.0**n table (indexed -47..+47 by *8; reads at
                    iVar7*-8 reach 0x47c868..0x47caa0, inside the blob)
    0x0048a088..0x0048a0a7: strings "Infinity", "NaN" (embedded as _IMG_STR):
        0x0048a098: "NaN"    (PTR_DAT_0048a098)
        0x0048a09c: "Infinity" (s_Infinity_0048a09c)

Modelling:
- param_5 is the output byte buffer (bytearray); all char pointers are
  integer indices into it with param_5's native address modelled as index 0
  (same convention as FUN_0046a250).  param_9 is the write cursor (index).
- param_6/param_7/param_8/param_10 are one-element out-lists (or None).
- fVar19/fVar15 are C float (binary32) values held as Python floats; every
  float32 arithmetic site is flagged (UNRESOLVED (1)).  `(uint)<float>` uses
  `(uint)fVar15` is the abs bit pattern (FLD/FSTP float ptr
  round-trip), modelled as abs_bits; the dispatch uses the native
  exponent/mantissa field tests (see the note at the decomposition).
- Ghidra's uint*/short* values (local_8, local_28, local_c, local_10,
  local_44, psVar21, param_9 reuse, puVar8/puVar9/puVar19/puVar22 cursors)
  are plain ints; array cursors are indices.
- local_74[k] aliases local_84[4+k] (Ghidra overlap, cf. FUN_00467f60
  UNRESOLVED (4)); translated as local_84[4 + k].
- CONCAT44(hi, lo) and local_20 dword access via _d_from_dwords/_d_lo/_d_hi.
- 32x32->64 multiplies via _mul32 (returns (lo, hi)); ZEXT48 is identity on
  the uint32 value.
- The outer do-true loop and the inner `while (local_28 < 1)` loop use a
  pc-dispatch variable for the gotos into/out of LAB_0046baed (same pattern
  as FUN_00467f60).

UNRESOLVED:
    (1) The x87 computes the 0x35-path scale multiply in 80-bit extended
        precision and stores a DOUBLE (asm 0x46b7b9 FLD/FMUL/FSTP); Python
        binary64 multiply models this except for possible double-rounding
        of the 80-bit intermediate (last-ulp differences).
    (2) The `do { ... } while( true )` outer loop, the inner
        `while (local_28 < 1)` loop and the switch-free digit-loop control
        flow follow the pseudocode; loop exits are the explicit gotos
        (d420/d3ab/d33d/d48c).  The inner-loop retry (rounding reject ->
        local_2c 0x35->0x40->0x80 progression -> LAB_0046baed re-scale) is
        translated literally; for inputs whose exact decimal expansion
        terminates near the requested digit count the retry can re-scale
        more than once (observed for e.g. 14868.5849609375 p3=9) — no
        independent ground truth was available to confirm the native
        digit string in those cases.
    (3) Mixed address-space index arithmetic (buf cursor + string-image
        base, e.g. `_sbyte(cur + 0x48A09D)`) is kept literally per Ghidra.
    (4) Ghidra-rendering divergences resolved in favour of the
        disassembly (all verified instruction-by-instruction via REA):
        (a) the special-value dispatch uses the native exponent/mantissa
            field tests (asm 0x46b516-0x46b570) rather than Ghidra's
            float compares, which diverge for -0.0 and NaN payloads
            < 0x400000;
        (b) the caseD_45 ('E') paths jump DIRECTLY to 0x46d854, past the
            0x46d84d pbVar14=param_1 store (asm-verified);
        (c) the scale-path selection at 0x46b766 is
            `local_40 < 0xf && local_8c <= 0x24 -> 0x35 float path`,
            else local_2c = 0x80 (|local_8c| > 0x159/-0x156) or
            (local_40 <= 0x11 ? 0x40 : 0x80) -> baed; Ghidra's rendered
            guard does not match the instructions;
        (d) the far-else range guard at 0x46c2a3 is
            `(int)local_14 < -0x1b || (int)local_14 > -1` (JL/JG on
            signed ESI), not Ghidra's uint rendering;
        (e) all constant-table copy loops read dwords at DECREASING
            addresses (src cursor retreats by 4 per dword, asm-verified);
        (f) table addressing wraps mod 2**32 (native ModRM arithmetic),
            which the _w() helper models.
    (5) local_20 (Ghidra undefined8) is initialised to 0.0; the CONCAT44
        stores into it inside the baed multiply loops are dead x87
        FILD/FSTP traffic modelling and have no Python effect.


Moved from the flat ``port_sync/FUN_0046b510.py`` to
``pansym/runtime/forrtl/format_float32_to_string.py`` (deep-refactor step 15,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_0046b510.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations

import struct

_IMG = bytes.fromhex(
    "0000008080000000ffffff7f7fffffff00000080800000007e3455cf64a25e77"
    "487ee091b7d1749e9d812a03fe4a3695da9d5876250612c60522f583bddd833a"
    "51c5eed3ae8796f743357972966a92c4523b7544cd14be9a9482170f3c05b775"
    "278a9295009a6dc13863dd128bc62453b12cf7ba8000c9f1035ecaeb16fcf6d3"
    "ee7bda7450a01d9784f5bca61cbbf488ea1a11926408e5bce5326cd0e3e9312b"
    "a56195b67d4a1eeccf9f43622e32ff3a075d1d928eee9293c387d4fab9febe09"
    "49b4a43632aa77b8b4a9897968be2e4c5be14dc4be9495e6100af64b01379d0f"
    "d9acb03af77c1d90948cf39ec18484530fd85c0935dc24b4ba6fb006f2a56528"
    "130eb44b42132ee1d4452e44b7873ff9cb88506f09ccbc8c49d73915a5698ff7"
    "feaa24cb0bffebaf1b4d885a0e4473b5bed5edbdcefee6db313095f8880a6831"
    "97a5b436415f70893d7cba362b0dc2fdfcce61841177ccab4d1b69047690323d"
    "bc427ae5d594bfd610b1c1c2499a3fa6b5696caf05bd3786541d7233dc80cf0f"
    "2384471b47acc5a7a9a44e401361c3d32b6519e25817b7d1e9263108ac1c5a64"
    "3bdf4f8d976e1283a4703d0ad7a3703d0ad7a3703d0ad7a3cdcccccccccccccc"
    "cccccccccccccccca7ffaaffadffb1ffb4ffb7ffbbffbeffc1ffc5ffc8ffcbff"
    "cfffd2ffd5ffd9ffdcffdfffe3ffe6ffe9ffedfff0fff3fff7fffafffdff0000"
    "d504f2e332d332711cd223db32ee499099f6d36b5801a687bdc057daa582a6a2"
    "ccd2eaf2d4122549e42d36344f53aecefccfc3a12381e32dde9fced2c804dda6"
    "5cf9b7f26de5dacaa866304b9fd93dd5df65924d710433f570f810d5f8076a3a"
    "5526ba918c854e9635ecbe00d90db1ca95c925bbce9f6b93aa536b757a07ed0f"
    "63be5a060ba5bcb484d511d7435640401dfac7317f3195ddf3de66251bbd1202"
    "48bac0fdeff03bd4add8c2bf031f34919adf3def829319fe49e0d428cd53018a"
    "be2839ff36be1091b8128a1a9b2766fa03954097a1e44fde62cbbbf1865f03be"
    "f0e8927492e3468850ff9afee0fd29fd72fcc2fb15fb7dfac9f913f9a006a006"
    "a006a006a006a006a006810d810d810d810d810d810d810d8214821482148214"
    "821482148214631b631b631b631b631b631b631b442244224422442244224422"
    "4422e528e528e528e528e528e528662f662f662f662f662f662f662f27352735"
    "2735273527352735e83be83be83be83be83be83bc942c942c942c942c942c942"
    "c942000000000000f95850bc545c65ccc6910ea6aea019e3ce508bf1283d0d65"
    "170c7581867576c952ce9a32ce284da7e45d3dc55d3b8b9e924a4a803f154cc9"
    "9a97208a025260c4a5064a0d941a27356dcf41f7e3b4f4ff6507e2cf504bcfd0"
    "15d49f59f0464bbddeeea7343e8251aa55580d48b97bde25ee3b0480d623ec8a"
    "4bab0cd0b6be0325c8597f124a5e4db54462933b1f756a3d170ab0e76216dab8"
    "23db4d507538ebb29ac6a3e34a79c2a9a23f379572b9d86216fcacfa63f48bdd"
    "ce94da271f139d6aaf1af23ae462e2e12e68d2d4bd9c4278e4a644cc7590d5eb"
    "17cd4204705634a4e9e4fbea8d9b73f0b7006e012502d80292031704ca048405"
    "3406ee06e006e006e006e006e006e006e006e006e006e006e006e006e006e006"
    "c10dc10dc10dc10dc10dc10dc10da214a214a214a214a214a214a214631b631b"
    "631b631b631b631b631b64226422642264226422652765276527652765276527"
    "6527262e262e262e262e262e262e262e273527352735273527352735c83bc83b"
    "c83bc83bc83bc83bc83bc94200000000b071de9d681bd7e90e07ab6221712692"
    "d1c855bb690db0b6063b2b2ac4105ce4e3045b9a7a8ab98e1cc6f14019ed67b2"
    "a3372e915fe801dfc6e2bcba3b31618b781b6ca98a7d39ae5622c753eddcc7d9"
    "75755c5414ea1c88d3927369992424aa8877d0c3bf2dadd4b54a62da973cec84"
    "62ddfad0bd4b27a6ba943945ad1eb1cff5fc434b2cb3ce8132fc145ef75f42a2"
    "3e3b9a35f5f7d2ca0eca0083f2b587fd487ee091b7d1749edb9d5876250612c6"
    "51c5eed3ae8796f7533b7544cd14be9a278a9295009a6dc1b12cf7ba8000c9f1"
    "ef7bda7450a01d97eb1a11926408e5bca56195b67d4a1eec075d1d928eee9293"
    "49b4a43632aa77b85be14dc4be9495e6d9acb03af77c1d900fd85c0935dc24b4"
    "130eb44b42132ee1cc88506f09ccbc8cffaa24cb0bffebafbfd5edbdcefee6db"
    "97a5b436415f7089fdce61841177ccabbc427ae5d594bfd6b6696caf05bd3786"
    "2384471b47acc5a72c6519e25817b7d13bdf4f8d976e12830ad7a3703d0ad7a3"
    "cdcccccccccccccc000000000000008000000000000000a000000000000000c8"
    "00000000000000fa000000000000409c00000000000050c300000000000024f4"
    "0000000000809698000000000020bcbe0000000000286bee0000000000f90295"
    "0000000040b743ba0000000010a5d4e8000000002ae7849100000080f420e6b5"
    "000000a031a95fe300000004bfc91b8e000000c52ebca2b1000040763a6b0bde"
    "0000e8890423c78a000062acc5eb78ad00807a17b726d7d80090ac6e32788687"
    "00b4570a3f1668a900a1edccce1bc2d3a084144061515984c8a51990b9a56fa5"
    "3a0f20f4278fcbce840994f878393f81e50bb936d7078fa1df4e6704cdc9f2c9"
    "96228145407c6ffc9eb5702ba8adc59d05e34c36121937c5c71be0c356df84f6"
    "5c116c3a960b139ab31507c97bce97c020db48bb1ac2bdf0f4880db550997696"
    "31eb50e2a43f14bcfd25e51a8e4f19ebbe37cfd0b8d1ef92ae05030527c6abb7"
    "19c743c6b0b796e5705cea7bce327e8f8cf3e41a82bf5db36f309ea1622f35e0"
    "45de02a59d3d218c64ff68ff6bff6eff72ff75ff78ff7cff7fff82ff86ff89ff"
    "8cff90ff93ff96ff9aff9dffa0ffa3ffa7ffaaffadffb1ffb4ffb7ffbbffbeff"
    "c1ffc5ffc8ffcbffcfffd2ffd5ffd9ffdcffdfffe3ffe6ffe9ffedfff0fff3ff"
    "f7fffafffdff0100040007000a000e001100140018001b001e00220025002800"
    "2c002f003200360039003c004000430046004a004d005000540057005a005e00"
    "6100640067006b006e007100750078007b007f008200850089008c008f009300"
    "960099009d00000051c5eed3ae8796f7e065924d710433f5a3c241ab9067d5f2"
    "cbbbe31706da7ab7b880ffaaa8adb5b5d0ea4e645023bdaf768c0619eeda8dd9"
    "ecbd4db5860853a8030b090b15545dfe22a9d7151914e9fb256f44d2d0e37af9"
    "772c6e250a4448f15ad63b92d653f4ee43ceea2eb33e1ae7b6e542a10e73dfe4"
    "adff50fff3fea7fe4afef7fd9dfd47fdfafc9dfc40fcedfb90fb3dfbe0fa0000"
    "2003200320032003a106a106a106220a220a220a220a030d030d030d84108410"
    "8410a513a513a5130617061706170617471a471a471a281d281d281da920a920"
    "a9202a242a242a242a244b274b274b27cc2acc2acc2aed2ded2ded2d6e316e31"
    "6e316e31000000003a0f20f4278fcbce6607e2cf504bcfd012d9faaf86fe15dd"
    "e153f6c09b5e3ddf955e54d8c91d6ae1959ddf5f76499ce3cebee95453bfdcb7"
    "0c1364701ceea2ed8f948affdc94f3ef737df5631fced4c1074fe8098135b8c3"
    "76e3ccf2292f8481e640691ae4b0ea855a00b70000015d01ba0117027102c702"
    "24037e03db0328047b0400006003600360036003600360036003e106e106e106"
    "a209a209a209a209230d230d230da410a410a410a41025142514251486178617"
    "8617c71ac71ac71ac71a481e481e481ea921a921a921a9212a252a250b280b28"
    "0b280b282c2b0000cebb136de33a2d3661552c24ce446236b96a37ad01d69636"
    "67458518828bcc36614b534f31d70137391e28a3fd4c3637c725f20b3de06b37"
    "9c577727266ca137832d55b12fc7d537e478aa9dfb380b388f8b8a429d034138"
    "722e2d93844475380f7af8b7a595aa38494cfb92879de0385c1fba77e9c41439"
    "33a7a8d523f6493980688965d6398039a0c2ebfe4b48b43947b3a6fe5e5ae939"
    "196050bef6b01f3a103cf2369ace533a14cbaec440c2883ad97ddaf5d0f2be3a"
    "a78ea899c257f33a51b21240b32d283be65e171020395e3b4f9b0e0ab4e3923b"
    "2342920ca19cc73bacd2b64fc983fd3bac43d2d15d72323c97d44646f50e673c"
    "bc89d897b2d29c3c1656e79eaf03d23c9b2ba1869b84063d82764968c2253c3d"
    "11ea2d819997713d956479e17ffda53dbbbdd7d9df7cdb3d95d626e80b2e113e"
    "3a8c30e28e79453e48afbc9af2d77a3e8dedb5a0f7c6b03ef168e388b5f8e43e"
    "2d431cebe2361a3ffca9f1d24d62503f7b14ae47e17a843f9a9999999999b93f"
    "000000000000f03f000000000000244000000000000059400000000000408f40"
    "000000000088c34000000000006af8400000000080842e4100000000d0126341"
    "0000000084d797410000000065cdcd41000000205fa00242000000e876483742"
    "000000a2941a6d42000040e59c30a2420000901ec4bcd64200003426f56b0c43"
    "0080e03779c3414300a0d8855734764300c84e676dc1ab43003d9160e458e143"
    "408cb5781daf154450efe2d6e41a4b4492d54d06cff08044f64ae1c7022db544"
    "b49dd9794378ea449102282c2a8b2045350332b7f4ad54450284fee471d98945"
    "81121f2fe727c04521d7e6fae031f445ea8ca039593e294624b00888ef8d5f46"
    "176e05b5b5b893469cc94622e3a6c846037cd8ea9bd0fe46824dc77261423347"
    "e32079cff91268471b695743b8179e47b1a1162ad3ced247"
)




def _u32(x: int) -> int:
    return x & 0xFFFFFFFF


def _sint32(x: int) -> int:
    x &= 0xFFFFFFFF
    return x - 0x100000000 if x & 0x80000000 else x


def _sint16(x: int) -> int:
    x &= 0xFFFF
    return x - 0x10000 if x & 0x8000 else x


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


def _mul32(a: int, b: int):
    """32x32 -> 64 unsigned multiply (MUL); returns (lo, hi)."""
    p = (a & 0xFFFFFFFF) * (b & 0xFFFFFFFF)
    return p & 0xFFFFFFFF, (p >> 32) & 0xFFFFFFFF


def _w(a: int) -> int:
    # native ModRM address arithmetic wraps mod 2**32
    return a & 0xFFFFFFFF


def _u16(a: int) -> int:
    return struct.unpack_from('<H', _IMG, _w(a) - 0x47BD60)[0]


def _i16(a: int) -> int:
    return _sint16(_u16(a))


def _u32g(a: int) -> int:
    return struct.unpack_from('<I', _IMG, _w(a) - 0x47BD60)[0]


def _f64(a: int) -> float:
    return struct.unpack_from('<d', _IMG, _w(a) - 0x47BD60)[0]


def _f32round(f: float) -> float:
    """(float)<double> -- round a binary64 to binary32 (UNRESOLVED (1))."""
    return struct.unpack('<f', struct.pack('<f', f))[0]


def _f32_from_bits(b: int) -> float:
    """float32 value of a 32-bit pattern (FLD float ptr semantics)."""
    return struct.unpack('<f', struct.pack('<I', b & 0xFFFFFFFF))[0]


def _d_lo(f: float) -> int:
    return struct.unpack('<2I', struct.pack('<d', f))[0]


def _d_hi(f: float) -> int:
    return struct.unpack('<2I', struct.pack('<d', f))[1]


def _d_from_dwords(lo: int, hi: int) -> float:
    return struct.unpack('<d', struct.pack('<II', lo & 0xFFFFFFFF, hi & 0xFFFFFFFF))[0]


def _sbyte(a: int) -> int:
    """Byte read from the string-image area (absolute address, base 0x48a088)."""
    return _IMG_STR[_u32(a) - 0x48A088]


# String-image area: 32 bytes at 0x48a088 ("Infinity", "NaN" variants).
_IMG_STR = bytes.fromhex(
    "496e66696e697479000000004e614e004e614e00496e66696e69747900000000"
)

def format_float32_to_string(param_1: int, param_2: int, param_3: int,
                             param_4: int, buf: bytearray,
                             param_6: list | None, param_7: list | None,
                             param_8: list | None, param_9_out: list | None,
                             param_10: list | None) -> int:
    """Literal translation of format_float32_to_string.

    param_1: uint (float32 bits of the value to format).
    param_2: uint buffer length (used signed).
    param_3: int precision (significant digits / scale, per param_4 flags).
    param_4: uint control flags.
    buf:     output byte buffer (bytearray); param_5's native address is
             modelled as index 0; all char pointers are indices into buf.
    param_6/param_7/param_8/param_10: one-element out-lists (or None).
    param_9_out: one-element out-list (or None) for the *param_9 kind-code
             stores; the write cursor named `param_9` by Ghidra is a local
             int index (Ghidra merges the two roles, see docstring).
    returns local_3c (int index of the string start within buf).
    """
    # stack-frame arrays (Ghidra names kept; sizes padded to cover the
    # highest index each cursor can form, as in FUN_00467f60)
    local_1b0 = [0] * 20        # uint local_1b0 [16]
    local_1e0 = [0] * 20        # uint local_1e0 [12]
    local_570 = [0] * 20        # uint local_570 [16]
    local_530 = [0] * 20        # uint local_530 [16]
    local_84 = [0] * 20         # uint local_84 [4]  (+ local_74[12] alias)
    aiStack_5b0 = [0] * 20      # int  aiStack_5b0 [16]
    aiStack_4f0 = [0] * 20      # int  aiStack_4f0 [16]
    aiStack_4b0 = [0] * 20      # int  aiStack_4b0 [16]
    aiStack_470 = [0] * 20      # int  aiStack_470 [16]
    aiStack_430 = [0] * 20      # int  aiStack_430 [16]
    aiStack_3f0 = [0] * 20      # int  aiStack_3f0 [15]
    aiStack_3b4 = [0] * 20      # int  aiStack_3b4 [17]
    auStack_370 = [0] * 20      # uint auStack_370 [16]
    auStack_330 = [0] * 20      # uint auStack_330 [16]
    auStack_2f0 = [0] * 20      # uint auStack_2f0 [16]
    auStack_2b0 = [0] * 20      # uint auStack_2b0 [16]
    auStack_270 = [0] * 20      # uint auStack_270 [16]
    auStack_230 = [0] * 20      # uint auStack_230 [16]
    auStack_1f0 = [0] * 20      # uint auStack_1f0 [4]
    local_cc = [0] * 20         # uint local_cc [16]

    def L74(k):
        # local_74[k] aliases local_84[4 + k] (Ghidra stack overlap)
        return local_84[4 + k]

    local_40 = param_2 & 0xFFFFFFFF
    param_5 = 0                 # char* param_5 -> buf base index
    local_20 = 0.0              # Ghidra undefined8; the CONCAT44 stores in
                                # the baed multiply loops are dead x87
                                # FILD/FSTP traffic modeling (UNRESOLVED (5))
    local_3c = param_5
    exit_label = None           # 'd420' / 'd3ab' / 'd33d' / 'd48c'
    enter_outer = False         # both finite and zero/denormal paths enter
    uVar11 = 0

    # 0x46b516: if ((int)param_2 < 1) goto LAB_0046d420
    if _sint32(local_40) >= 1:
        # 0x46b525-0x46b553: exponent/sign decomposition (asm TEST/CMP on
        # the exponent field; Ghidra renders the dispatch as float compares
        # fVar19 != 0.0 / != INFINITY / == fVar15, which diverge from the
        # native integer tests for -0.0 and NaN payloads < 0x400000 — the
        # field tests below are the faithful ones):
        #   ESI = param & 0x7f800000  (exponent field)
        #   ESI^EDX = param & 0x007fffff  (mantissa; EDX = sign-cleared bits)
        uVar6 = param_1 & 0x80000000            # sign mask (EAX)
        abs_bits = param_1 & 0x7FFFFFFF         # EDX; "(uint)fVar15"
        expf = param_1 & 0x7F800000             # ESI
        mantf = param_1 & 0x007FFFFF            # ESI ^ EDX
        # fVar15 = |value| as float32 (FLD float ptr of the abs bits);
        # fVar19 = value with mantissa zeroed (kept for reference; the
        # dispatch below uses the native field tests instead)
        fVar15 = _f32_from_bits(abs_bits)
        fVar19 = _f32_from_bits(expf)
        # 0x46b53c-0x46b54e: local_8 = (abs_bits >> 7) - 0x7f0000
        local_8 = _u32(_shr32(abs_bits, 7) - 0x7F0000)

        if expf != 0 and expf != 0x7F800000:
            # 0x46b566-0x46b56c: *param_9 = (-(uint)(uVar6 != 0) & 0xfffffffa)+3
            if param_9_out is not None:
                param_9_out[0] = _u32((_u32(-1 if uVar6 != 0 else 0)
                                       & 0xFFFFFFFA) + 3)
            enter_outer = True
        elif mantf == 0:
            # 0x46b570-0x46b5c9: +/- Infinity (mantissa == 0, expf != 0)
            if expf != 0:
                if param_9_out is not None:
                    param_9_out[0] = _u32((_u32(-1 if uVar6 != 0 else 0)
                                           & 0xFFFFFFF8) + 4)
                param_9 = param_5
                if _sbyte(0x48A09C) != 0:    # s_Infinity_0048a09c[0]
                    cVar5 = _sbyte(0x48A09C)
                    while True:
                        buf[param_9] = cVar5
                        # UNRESOLVED (3): buf index + image base
                        cVar5 = _sbyte(param_9 + (0x48A09C + 1 - param_5))
                        param_9 = param_9 + 1
                        if cVar5 == 0:
                            break
                if param_8 is not None:
                    param_8[0] = param_9 - param_5
                uVar11 = 0
                if (param_4 & 0x40000000) != 0:
                    uVar11 = 0xC
                exit_label = 'd48c'
            else:
                # positive zero/denormal (expf == 0, mantissa == 0):
                # kind 1 (or 0xffffffff for -0.0), -> LAB_0046d3ab
                if param_9_out is not None:
                    param_9_out[0] = _u32((_u32(-1 if uVar6 != 0 else 0)
                                           & 0xFFFFFFFE) + 1)
                exit_label = 'd3ab'
        else:
            # 0x46b5ce-0x46b66f: NaN / negative zero-denormal
            if expf != 0:
                # NaN (expf == 0x7f800000, mantissa != 0)
                if param_9_out is not None:
                    param_9_out[0] = 0
                param_9 = param_5
                if _sbyte(0x48A098) != 0:    # (char)PTR_DAT_0048a098
                    cVar5 = _sbyte(0x48A098)
                    while True:
                        buf[param_9] = cVar5
                        # UNRESOLVED (3): buf index + image base
                        cVar5 = _sbyte(param_9 + (0x48A099 - param_5))
                        param_9 = param_9 + 1
                        if cVar5 == 0:
                            break
                if param_8 is not None:
                    param_8[0] = param_9 - param_5
                uVar11 = 0
                if (param_4 & 0x40000000) != 0:
                    uVar11 = 10
                exit_label = 'd48c'
            else:
                # negative zero/denormal
                if param_9_out is not None:
                    param_9_out[0] = _u32((_u32(-1 if uVar6 != 0 else 0)
                                           & 0xFFFFFFFC) + 2)
                if (param_4 & 0x10000000) == 0:
                    uVar6 = _shr32(abs_bits, 0x17) & 0xFF
                    if uVar6 == 0:
                        iVar7 = 0
                        uVar17 = _u32(param_1 << 9)
                        while _sint32(uVar17) > 0:
                            iVar7 = iVar7 + 1
                            uVar17 = _u32(uVar17 << 1)
                        uVar6 = _u32(-iVar7)
                    else:
                        uVar17 = _u32(param_1 << 8)
                    local_8 = _u32(_u32(_u32(uVar6 - 0x7F) * 0x10000) |
                                     (_shr32(uVar17, 0xF) & 0xFFFF))
                    enter_outer = True          # goto LAB_0046b68c
                else:
                    exit_label = 'd3ab'

    # ==================== outer do-true loop (LAB_0046b68c) ====================
    if enter_outer and exit_label is None:
        iVar7 = 0x4D104D42
        if _sint32(local_8) < 0:
            iVar7 = 0x4D104D43
        # local_10 = high dword of (longlong)(int)local_8 * iVar7
        local_10 = _u32((_sint32(local_8) * _sint32(iVar7)) >> 0x20)
        iVar7 = _sint32(local_10) >> 0x10   # (int)local_10 >> 0x10 (SAR)

        while True:                 # do { ... } while (true)
            # 0x46b6b0: iVar7 = iVar7 + 1; *param_8 = iVar7
            iVar7 = iVar7 + 1
            if param_8 is not None:
                param_8[0] = _sint32(iVar7)
            # 0x46b6c4-0x46b6f1: (param_4 & 2) precision handling
            if (param_4 & 2) != 0:
                if _sint32(param_3) < 0:
                    exit_label = 'd420'
                    break
                local_40 = _u32(iVar7 + param_3)
                if _sint32(param_2) < _sint32(local_40):
                    local_40 = param_2
                elif _sint32(local_40) < 0 or \
                        (local_40 == 0 and (param_4 & 0x400000) != 0):
                    exit_label = 'd3ab'
                    break
            # 0x46b6f3: local_8c = -iVar7
            local_8c = _u32(-iVar7)
            pc = 0
            if local_8c == 0:
                # 0x46b711-0x46b764: direct mantissa extraction
                local_88 = 0
                local_2c = 0x18
                uVar6 = _shr32(abs_bits, 0x17) & 0xFF
                if uVar6 == 0:
                    iVar7 = 0
                    local_1b0[1] = _u32(param_1 << 9)
                    while _sint32(local_1b0[1]) > 0:
                        iVar7 = iVar7 + 1
                        local_1b0[1] = _u32(local_1b0[1] << 1)
                    psVar21 = 1
                    local_28 = _u32(-0x7E - iVar7)
                else:
                    psVar21 = 1
                    local_1b0[1] = _u32(_u32(abs_bits | 0xFF800000) << 8)
                    local_28 = _u32(uVar6 - 0x7E)
            else:
                # 0x46b766-0x46b7b9: scale-path selection (TRUE asm flow;
                # Ghidra's rendered guard `(0xe < local_40) || (iVar7 !=
                # -0x24 && 0x23 < local_8c)` does not match the
                # instructions):
                #   CMP EDI,0xf / JGE 0x46b77a      (EDI = local_40)
                #   CMP EBX,0x24 / JLE 0x46b7b9     (EBX = local_8c, signed)
                #     -> float-scale 0x35 path when local_8c <= 0x24
                #   0x46b77a: CMP EBX,-0x156 / JL; CMP EBX,0x159 / JG
                #     -> local_2c = 0x80            (far range)
                #     else local_2c = (local_40 <= 0x11) ? 0x40 : 0x80
                #     -> goto LAB_0046baed
                local_88 = 1
                if not (_sint32(local_40) < 0x0F and _sint32(local_8c) <= 0x24):
                    if _sint32(local_8c) < -0x156 or _sint32(local_8c) > 0x159:
                        local_2c = 0x80
                    else:
                        local_2c = 0x40 if _sint32(local_40) <= 0x11 else 0x80
                    local_88 = 1 if local_2c != 0x80 else 0
                    pc = 0x0046BAED       # goto LAB_0046baed
                else:
                    # 0x46b7b9-0x46b864: float scale by 10**-iVar7
                    local_2c = 0x35
                    # asm 0x46b7b9: FLD double [10**-iVar7 table];
                    # FLD float [param]; FMUL; FSTP double — the x87
                    # computes in 80-bit and stores a DOUBLE (UNRESOLVED
                    # (1): Python binary64 multiply models this except for
                    # possible double-rounding of 80-bit intermediates)
                    dVar1 = fVar15 * _f64(0x47C980 - iVar7 * 8)
                    local_20 = dVar1
                    uVar6 = _shr32(_d_hi(dVar1), 0x14) & 0x7FF
                    if uVar6 == 0:
                        if _d_hi(dVar1) == 0:
                            local_1b0[2] = 0
                            iVar7 = 0
                            local_1b0[1] = _d_lo(dVar1)
                            while _sint32(local_1b0[1]) > 0:
                                iVar7 = iVar7 + 1
                                local_1b0[1] = _u32(local_1b0[1] << 1)
                            uVar6 = _u32(-iVar7 - 0x14)
                        else:
                            iVar7 = 0
                            hi20 = _u32(_d_hi(dVar1) << 0xC)
                            while _sint32(hi20) > 0:
                                iVar7 = iVar7 + 1
                                hi20 = _u32(hi20 << 1)
                            bVar12 = (iVar7 + 0xC) & 0xFF
                            uVar6 = _u32(-iVar7)
                            local_1b0[1] = _u32(hi20 | _shr32(
                                _d_lo(dVar1), (0x20 - bVar12) & 0x1F))
                            local_1b0[2] = _u32(_d_lo(dVar1) << (bVar12 & 0x1F))
                            local_20 = _d_from_dwords(_d_lo(dVar1), hi20)
                    else:
                        local_1b0[1] = _u32(
                            _u32(_d_hi(dVar1) | 0xFFF00000) << 0xB |
                            _shr32(_d_lo(dVar1), 0x15))
                        local_1b0[2] = _u32(_d_lo(dVar1) << 0xB)
                    psVar21 = (1 if local_1b0[2] != 0 else 0) + 1
                    local_28 = _u32(uVar6 - 0x3FE)
                    local_20 = dVar1

            # ================= inner while ((int)local_28 < 1) =========
            while True:
                if pc == 0x0046BAED:
                    # ================= LAB_0046baed body =================
                    # 0x46baed-0x46bb22: binary exponent of fVar15
                    uVar6 = local_8c
                    uVar17 = _shr32(abs_bits, 0x17) & 0xFF
                    if uVar17 == 0:
                        local_3c = _u32(param_1 << 9)
                        iVar7 = 0
                        if 0 < _sint32(local_3c):
                            while True:
                                local_3c = _u32(local_3c << 1)
                                iVar7 = iVar7 + 1
                                if not (0 < _sint32(local_3c)):
                                    break
                        uVar17 = _u32(-iVar7)
                    else:
                        local_3c = _u32(_u32(abs_bits | 0xFF800000) << 8)
                    local_28 = _u32(uVar17 - 0x7E)
                    local_1b0[1] = local_3c
                    local_14 = local_8c
                    if local_2c == 0x40:
                        # 0x46bb30-0x46c139: medium-range table scaling
                        uVar14 = 2
                        if _sint32(local_8c) < -0x2F or 0x2F < _sint32(local_8c):
                            if _sint32(local_8c) < 0:
                                iVar7 = _sar32(-_sint32(local_8c), 3) & 0xFFFFFFFF
                                iVar7 = _sint32(iVar7)
                                if _sint32(_u16(0x47C6C0 + iVar7 * 2) >> 5) < -_sint32(local_8c):
                                    iVar7 = iVar7 + 1
                                _e = _u16(0x47C6C0 + iVar7 * 2)
                                uVar20 = _e & 0x1F
                                uVar17 = _e >> 5
                                local_38 = _i16(0x47C6A0 + uVar20 * 2)
                                # copy 2 dwords: auStack_1f0[1..2] =
                                #   _u32g(0x47c62c+uVar20*8), _u32g(+4) reversed
                                auStack_1f0[1] = _u32g(0x47C62C + uVar20 * 8)
                                auStack_1f0[2] = _u32g(0x47C62C + uVar20 * 8 - 4)
                            else:
                                iVar7 = _sar32(local_8c, 3) & 0xFFFFFFFF
                                iVar7 = _sint32(iVar7)
                                if _sint32(_u16(0x47C7AE + iVar7 * 2) >> 5) <= _sint32(local_8c):
                                    iVar7 = iVar7 + 1
                                _e = _u16(0x47C7AC + iVar7 * 2)
                                uVar20 = _e & 0x1F
                                uVar17 = _u32(-(_e >> 5))
                                local_38 = _i16(0x47C790 + uVar20 * 2)
                                auStack_1f0[1] = _u32g(0x47C72C + uVar20 * 8)
                                auStack_1f0[2] = _u32g(0x47C72C + uVar20 * 8 - 4)
                            sVar2 = _i16(0x47C5C6 + _u32(uVar17 + uVar6) * 2)
                            local_84[1] = _u32g(0x47C3EC + _u32(uVar17 + uVar6) * 8)
                            local_84[2] = _u32g(0x47C3EC + _u32(uVar17 + uVar6) * 8 - 4)
                            uVar6 = uVar14
                            if local_84[2] == 0:
                                while True:
                                    uVar6 = uVar6 - 1
                                    if local_84[uVar6] != 0:
                                        break
                            uVar17 = local_84[uVar6]
                            iVar7 = uVar6 + 1
                            lo, hi = _mul32(uVar17, auStack_1f0[2])
                            local_f0 = lo
                            local_120 = hi
                            auStack_230[uVar6 + 2] = local_f0
                            uVar14 = auStack_1f0[1]
                            auStack_230[iVar7] = hi
                            local_10 = uVar17
                            aiStack_3b4[uVar6 + 2] = 0
                            local_8 = uVar14
                            lo, hi = _mul32(local_10, uVar14)
                            uVar14 = lo
                            local_124 = uVar14
                            local_12c = hi
                            uVar17 = auStack_230[iVar7]
                            aiStack_3b4[iVar7] = 0
                            auStack_230[iVar7] = _u32(uVar17 + uVar14)
                            auStack_230[uVar6] = _u32(
                                (1 if _u32(uVar17 + uVar14) < uVar14 else 0) + local_12c)
                            uVar17 = uVar6
                            while True:
                                uVar14 = _u32(uVar17 - 1)
                                if not (-1 < _sint32(uVar14)):
                                    break
                                aiStack_3b4[uVar17] = 0
                                auStack_230[uVar14] = 0
                                uVar17 = uVar14
                            local_14 = _u32(uVar6 - 1)
                            while local_14 != 0:
                                puVar8 = 2              # auStack_1f0 + 2
                                iVar18 = 2
                                iVar7 = _sint32(local_14) * 4
                                local_8 = local_14      # local_84 + local_14
                                while True:
                                    local_24 = local_84[local_8]
                                    local_10 = auStack_1f0[puVar8]
                                    lo, hi = _mul32(local_84[local_8],
                                                    auStack_1f0[puVar8])
                                    uVar17 = lo
                                    local_d8 = uVar17
                                    local_15c = hi
                                    _i7 = iVar7 // 4
                                    uVar14 = _u32(auStack_230[_i7 + 2] + uVar17)
                                    auStack_230[_i7 + 2] = uVar14
                                    uVar17 = _u32((1 if uVar14 < uVar17 else 0) + local_15c)
                                    uVar14 = _u32(auStack_230[_i7 + 1] + uVar17)
                                    auStack_230[_i7 + 1] = uVar14
                                    puVar8 = puVar8 - 1
                                    aiStack_3b4[_i7 + 1] = _u32(
                                        aiStack_3b4[_i7 + 1] + (1 if uVar14 < uVar17 else 0))
                                    iVar7 = iVar7 - 4
                                    iVar18 = iVar18 - 1
                                    if iVar18 == 0:
                                        break
                                local_14 = _u32(local_14 - 1)
                            uVar14 = _u32(uVar6 + 2)
                            param_9 = _sint32(_u32(sVar2 + local_38))
                            puVar8 = uVar14           # local_84 + uVar14
                            local_84[puVar8] = auStack_230[uVar6 + 2]
                            uVar17 = 0
                            iVar7 = _sint32(uVar6 + 1)
                            while iVar7 != 0:
                                iVar7 = iVar7 - 1
                                iVar18 = aiStack_3b4[iVar7 + 1]
                                uVar6 = _u32(auStack_230[iVar7] + uVar17 + iVar18)
                                local_84[iVar7] = uVar6
                                uVar17 = 1 if uVar6 < _u32(uVar17 + iVar18) else 0
                            if local_84[puVar8] == 0:
                                while True:
                                    uVar14 = uVar14 - 1
                                    if local_84[uVar14] != 0:
                                        break
                            if 0 < _sint32(local_84[1]):
                                param_9 = param_9 - 1
                                local_84[1] = _u32(local_84[1] << 1)
                                if 1 < uVar14:
                                    puVar8 = 2
                                    iVar7 = _sint32(uVar14) - 1
                                    while True:
                                        local_84[puVar8 - 1] = _u32(
                                            local_84[puVar8 - 1] | _shr32(local_84[puVar8], 0x1F))
                                        local_84[puVar8] = _u32(local_84[puVar8] << 1)
                                        puVar8 = puVar8 + 1
                                        iVar7 = iVar7 - 1
                                        if iVar7 == 0:
                                            break
                            if local_84[uVar14] == 0:
                                uVar14 = uVar14 - 1
                            if 1 < uVar14:
                                uVar14 = 2
                                local_84[2] = _u32(
                                    local_84[2] + (1 if _sint32(local_84[3]) < 0 else 0))
                                if local_84[2] < (1 if _sint32(local_84[3]) < 0 else 0):
                                    local_84[0] = 0
                                    uVar14 = 1
                                    if local_84[1] == 0xFFFFFFFF:
                                        while True:
                                            uVar14 = uVar14 - 1
                                            if local_84[uVar14] != 0xFFFFFFFF:
                                                break
                                        # goto LAB_0046d15f (fall)
                                        if uVar14 != 0:
                                            local_84[uVar14] = _u32(local_84[uVar14] + 1)
                                        else:
                                            uVar14 = 1
                                            param_9 = param_9 + 1
                                            local_84[1] = 0x80000000
                                    else:
                                        local_84[uVar14] = _u32(local_84[uVar14] + 1)
                                elif local_84[2] == 0:
                                    while True:
                                        uVar14 = uVar14 - 1
                                        if local_84[uVar14] != 0:
                                            break
                        else:
                            # 0x46c13e-0x46c16b: small-range direct table
                            param_9 = _i16(0x47C5C6 + local_8c * 2)
                            local_84[1] = _u32g(0x47C3EC + local_8c * 8)
                            local_84[2] = _u32g(0x47C3EC + local_8c * 8 - 4)
                            if local_84[2] == 0:
                                while True:
                                    uVar14 = uVar14 - 1
                                    if local_84[uVar14] != 0:
                                        break
                    else:
                        # 0x46c16e-0x46d15e: far-range bignum scaling
                        uVar6 = 0
                        param_9 = 0
                        local_34 = 4
                        if _sint32(local_8c) < -0x216:
                            # ---- negative far range (10**-1024.. chain) ----
                            local_c = 0x1000
                            local_24 = 0x47BF9C
                            local_44 = 0x47BFA6
                            while True:
                                if _sint32(local_14) <= -_sint32(local_c):
                                    local_14 = _u32(local_14 + _sint32(local_c))
                                    if uVar6 == 0:
                                        uVar6 = 4
                                        local_18 = _i16(local_44)
                                        local_cc[1] = _u32g(local_24)
                                        local_cc[2] = _u32g(local_24 - 4)
                                        local_cc[3] = _u32g(local_24 - 8)
                                        local_cc[4] = _u32g(local_24 - 12)
                                    else:
                                        local_38 = _i16(local_44)
                                        auStack_1f0[1] = _u32g(local_24)
                                        auStack_1f0[2] = _u32g(local_24 + 4)
                                        auStack_1f0[3] = _u32g(local_24 + 8)
                                        auStack_1f0[4] = _u32g(local_24 + 12)
                                        local_8 = local_cc[uVar6]
                                        lo, hi = _mul32(local_8, local_1e0[0])
                                        local_e0 = lo
                                        local_14c = hi
                                        local_10 = local_8
                                        auStack_330[uVar6 + 4] = local_e0
                                        auStack_330[uVar6 + 3] = local_14c
                                        iVar7 = uVar6 + 3
                                        puVar8 = 3              # auStack_1f0 + 3
                                        param_9 = 3
                                        while True:
                                            iVar18 = iVar7
                                            aiStack_4f0[iVar18] = 0
                                            local_8 = auStack_1f0[puVar8]
                                            lo, hi = _mul32(local_10, local_8)
                                            uVar14 = lo
                                            local_e8 = uVar14
                                            local_16c = hi
                                            uVar17 = auStack_330[iVar7]
                                            auStack_330[iVar7] = _u32(uVar17 + uVar14)
                                            puVar8 = puVar8 - 1
                                            iVar7 = iVar18 - 1
                                            auStack_330[iVar7] = _u32(
                                                (1 if _u32(uVar17 + uVar14) < uVar14 else 0)
                                                + local_16c)
                                            param_9 = param_9 - 1
                                            if param_9 == 0:
                                                break
                                        aiStack_4f0[iVar7] = 0
                                        iVar18 = iVar18 - 2
                                        while -1 < _sint32(iVar18):
                                            aiStack_4f0[iVar18] = 0
                                            auStack_330[iVar18] = 0
                                            iVar18 = iVar18 - 1
                                        uVar17 = uVar6
                                        while True:
                                            uVar17 = uVar17 - 1
                                            if uVar17 == 0:
                                                break
                                            puVar8 = 0          # local_1e0 cursor
                                            iVar18 = 4
                                            iVar7 = _sint32(uVar17) * 4
                                            local_8 = uVar17      # local_cc + uVar17
                                            while True:
                                                local_20 = _d_from_dwords(
                                                    _u32(_d_lo(local_20) & 0xFFFFFFFF),
                                                    local_cc[local_8])
                                                local_10 = local_1e0[puVar8]
                                                lo, hi = _mul32(local_cc[local_8],
                                                                local_1e0[puVar8])
                                                uVar14 = lo
                                                local_134 = uVar14
                                                local_f8 = hi
                                                _i7 = iVar7 // 4
                                                uVar20 = _u32(auStack_330[_i7 + 4] + uVar14)
                                                auStack_330[_i7 + 4] = uVar20
                                                uVar14 = _u32(
                                                    (1 if uVar20 < uVar14 else 0) + local_f8)
                                                uVar20 = _u32(auStack_330[_i7 + 3] + uVar14)
                                                iVar3 = aiStack_4f0[_i7 + 2]
                                                auStack_330[_i7 + 3] = uVar20
                                                puVar8 = puVar8 - 1
                                                aiStack_4f0[_i7 + 2] = _u32(
                                                    iVar3 + (1 if uVar20 < uVar14 else 0))
                                                iVar7 = iVar7 - 4
                                                iVar18 = iVar18 - 1
                                                if iVar18 == 0:
                                                    break
                                        uVar14 = _u32(uVar6 + 4)
                                        local_18 = _u32(local_18 + local_38)
                                        puVar8 = uVar14        # local_cc + uVar14
                                        local_cc[puVar8] = auStack_330[uVar6 + 4]
                                        uVar17 = 0
                                        iVar7 = _sint32(uVar6 + 3)
                                        while iVar7 != 0:
                                            iVar7 = iVar7 - 1
                                            uVar6 = _u32(
                                                auStack_330[iVar7] + uVar17 + aiStack_4f0[iVar7])
                                            local_cc[iVar7] = uVar6
                                            uVar17 = 1 if uVar6 < _u32(
                                                uVar17 + aiStack_4f0[iVar7]) else 0
                                        uVar6 = uVar14
                                        if local_cc[puVar8] == 0:
                                            while True:
                                                uVar6 = uVar6 - 1
                                                if local_cc[uVar6] != 0:
                                                    break
                                        if 0 < _sint32(local_cc[1]):
                                            local_cc[1] = _u32(local_cc[1] << 1)
                                            local_18 = local_18 - 1
                                            if 1 < uVar6:
                                                puVar8 = 2
                                                iVar7 = _sint32(uVar6) - 1
                                                while True:
                                                    local_cc[puVar8 - 1] = _u32(
                                                        local_cc[puVar8 - 1]
                                                        | _shr32(local_cc[puVar8], 0x1F))
                                                    local_cc[puVar8] = _u32(local_cc[puVar8] << 1)
                                                    puVar8 = puVar8 + 1
                                                    iVar7 = iVar7 - 1
                                                    if iVar7 == 0:
                                                        break
                                        if local_cc[uVar6] == 0:
                                            uVar6 = uVar6 - 1
                                        uVar17 = 1 if (local_2c & 0x1F) != 0 else 0
                                        uVar14 = _u32(_shr32(local_2c, 5) + uVar17)
                                        if _sint32(uVar14) <= _sint32(uVar6):
                                            if uVar17 == 0:
                                                uVar6 = 1 if _sint32(
                                                    local_cc[uVar14 + 1]) < 0 else 0
                                            else:
                                                uVar6 = _u32(
                                                    1 << ((0x1F - (local_2c & 0x1F)) & 0x1F))
                                            if uVar14 == 0:
                                                local_18 = _u32(local_18 + uVar6)
                                                local_cc[1] = _u32(uVar6 << 0x1F)
                                            else:
                                                puVar8 = uVar14
                                                uVar20 = _u32(local_cc[uVar14] + uVar6)
                                                local_cc[puVar8] = uVar20
                                                if uVar20 < uVar6:
                                                    uVar6 = _u32(uVar14 - 1)
                                                    local_cc[0] = 0
                                                    puVar8 = uVar6
                                                    uVar17 = local_cc[uVar6]
                                                    while uVar17 == 0xFFFFFFFF:
                                                        uVar6 = uVar6 - 1
                                                        uVar17 = local_cc[uVar6]
                                                    if uVar6 == 0:
                                                        uVar6 = 1
                                                        local_cc[1] = 0x80000000
                                                        local_18 = _u32(local_18 + 1)
                                                    else:
                                                        local_cc[uVar6] = _u32(local_cc[uVar6] + 1)
                                                else:
                                                    if uVar17 != 0:
                                                        local_cc[puVar8] = _u32(
                                                            _u32(~_u32(uVar6 * 2 - 1)) & uVar20)
                                                    uVar17 = local_cc[puVar8]
                                                    uVar6 = uVar14
                                                    while uVar17 == 0:
                                                        uVar6 = uVar6 - 1
                                                        uVar17 = local_cc[uVar6]
                                local_44 = local_44 - 1
                                local_c = _shr32(local_c, 1)
                                local_24 = local_24 - 4
                                if not (0x47BF9F < _sint32(local_44)):
                                    break
                        elif 0x216 < _sint32(local_8c):
                            # ---- positive far range (10**+1024.. chain) ----
                            local_44 = 0x1000
                            local_8 = 0x47C124
                            local_10 = 0x47C12E
                            while True:
                                if _sint32(local_44) <= _sint32(local_14):
                                    local_14 = _u32(local_14 - _sint32(local_44))
                                    if uVar6 == 0:
                                        uVar6 = 4
                                        local_18 = _i16(local_10)
                                        param_9 = 4
                                        local_cc[1] = _u32g(local_8)
                                        local_cc[2] = _u32g(local_8 - 4)
                                        local_cc[3] = _u32g(local_8 - 8)
                                        local_cc[4] = _u32g(local_8 - 12)
                                    else:
                                        local_38 = _i16(local_10)
                                        auStack_1f0[1] = _u32g(local_8)
                                        auStack_1f0[2] = _u32g(local_8 + 4)
                                        auStack_1f0[3] = _u32g(local_8 + 8)
                                        auStack_1f0[4] = _u32g(local_8 + 12)
                                        local_20 = _d_from_dwords(local_1e0[0], _d_hi(local_20))
                                        lo, hi = _mul32(local_cc[uVar6], local_1e0[0])
                                        uVar17 = hi
                                        local_138 = lo
                                        local_100 = uVar17
                                        local_c = local_cc[uVar6]
                                        puVar8 = 3             # auStack_1f0 + 3
                                        local_24 = 3
                                        auStack_270[uVar6 + 4] = local_138
                                        auStack_270[uVar6 + 3] = uVar17
                                        iVar7 = uVar6 + 3
                                        while True:
                                            iVar18 = iVar7
                                            aiStack_470[iVar18] = 0
                                            local_20 = _d_from_dwords(
                                                _u32(_d_lo(local_20) & 0xFFFFFFFF),
                                                auStack_1f0[puVar8])
                                            lo, hi = _mul32(local_c, auStack_1f0[puVar8])
                                            uVar14 = lo
                                            local_140 = uVar14
                                            local_108 = hi
                                            uVar17 = auStack_270[iVar7]
                                            auStack_270[iVar7] = _u32(uVar17 + uVar14)
                                            puVar8 = puVar8 - 1
                                            iVar7 = iVar18 - 1
                                            auStack_270[iVar7] = _u32(
                                                (1 if _u32(uVar17 + uVar14) < uVar14 else 0)
                                                + local_108)
                                            local_24 = _u32(local_24 - 1)
                                            if local_24 == 0:
                                                break
                                        aiStack_470[iVar7] = 0
                                        iVar18 = iVar18 - 2
                                        while -1 < _sint32(iVar18):
                                            aiStack_470[iVar18] = 0
                                            auStack_270[iVar18] = 0
                                            iVar18 = iVar18 - 1
                                        local_c = _u32(uVar6 - 1)
                                        while local_c != 0:
                                            puVar8 = 0          # local_1e0 cursor
                                            iVar18 = 4
                                            iVar7 = _sint32(local_c) * 4
                                            puVar9 = local_c    # local_cc + local_c
                                            while True:
                                                local_24 = local_cc[puVar9]
                                                local_20 = _d_from_dwords(
                                                    _u32(_d_lo(local_20) & 0xFFFFFFFF),
                                                    local_1e0[puVar8])
                                                lo, hi = _mul32(local_cc[puVar9],
                                                                local_1e0[puVar8])
                                                uVar6 = lo
                                                local_148 = uVar6
                                                local_110 = hi
                                                _i7 = iVar7 // 4
                                                uVar17 = _u32(auStack_270[_i7 + 4] + uVar6)
                                                auStack_270[_i7 + 4] = uVar17
                                                uVar6 = _u32(
                                                    (1 if uVar17 < uVar6 else 0) + local_110)
                                                uVar17 = _u32(auStack_270[_i7 + 3] + uVar6)
                                                iVar3 = aiStack_470[_i7 + 2]
                                                auStack_270[_i7 + 3] = uVar17
                                                puVar8 = puVar8 - 1
                                                aiStack_470[_i7 + 2] = _u32(
                                                    iVar3 + (1 if uVar17 < uVar6 else 0))
                                                iVar7 = iVar7 - 4
                                                iVar18 = iVar18 - 1
                                                if iVar18 == 0:
                                                    break
                                            local_c = _u32(local_c - 1)
                                        uVar17 = _u32(param_9 + 4)
                                        local_18 = _u32(local_18 + local_38)
                                        puVar8 = uVar17
                                        iVar7 = _sint32(param_9 + 3)
                                        local_cc[puVar8] = auStack_270[uVar17]
                                        uVar6 = 0
                                        while iVar7 != 0:
                                            uVar14 = _u32(
                                                auStack_270[iVar7] + uVar6 + aiStack_470[iVar7])
                                            local_cc[iVar7] = uVar14
                                            uVar6 = 1 if uVar14 < _u32(
                                                uVar6 + aiStack_470[iVar7]) else 0
                                            iVar7 = iVar7 - 1
                                        param_9 = uVar17
                                        if local_cc[puVar8] == 0:
                                            while True:
                                                uVar17 = uVar17 - 1
                                                if local_cc[uVar17] != 0:
                                                    break
                                            param_9 = uVar17
                                        if 0 < _sint32(local_cc[1]):
                                            local_cc[1] = _u32(local_cc[1] << 1)
                                            local_18 = local_18 - 1
                                            if 1 < param_9:
                                                puVar8 = 2
                                                iVar7 = _sint32(param_9) - 1
                                                while True:
                                                    local_cc[puVar8 - 1] = _u32(
                                                        local_cc[puVar8 - 1]
                                                        | _shr32(local_cc[puVar8], 0x1F))
                                                    local_cc[puVar8] = _u32(local_cc[puVar8] << 1)
                                                    puVar8 = puVar8 + 1
                                                    iVar7 = iVar7 - 1
                                                    if iVar7 == 0:
                                                        break
                                        if local_cc[_sint32(param_9)] == 0:
                                            param_9 = _u32(param_9 - 1)
                                        uVar17 = 1 if (local_2c & 0x1F) != 0 else 0
                                        uVar14 = _u32(_shr32(local_2c, 5) + uVar17)
                                        uVar6 = param_9
                                        if _sint32(uVar14) <= _sint32(param_9):
                                            if uVar17 == 0:
                                                uVar6 = 1 if _sint32(
                                                    local_cc[uVar14 + 1]) < 0 else 0
                                            else:
                                                uVar6 = _u32(
                                                    1 << ((0x1F - (local_2c & 0x1F)) & 0x1F))
                                            if uVar14 == 0:
                                                local_18 = _u32(local_18 + uVar6)
                                                local_cc[1] = _u32(uVar6 << 0x1F)
                                                param_9 = uVar6
                                            else:
                                                puVar8 = uVar14
                                                uVar20 = _u32(local_cc[uVar14] + uVar6)
                                                local_cc[puVar8] = uVar20
                                                if uVar20 < uVar6:
                                                    param_9 = _u32(uVar14 - 1)
                                                    local_cc[0] = 0
                                                    puVar8 = param_9
                                                    if local_cc[_sint32(param_9)] == 0xFFFFFFFF:
                                                        while True:
                                                            uVar17 = _u32(param_9 - 1)
                                                            puVar8 = uVar17
                                                            param_9 = uVar17
                                                            if local_cc[uVar17] != 0xFFFFFFFF:
                                                                break
                                                    if param_9 == 0:
                                                        param_9 = 1
                                                        local_18 = _u32(local_18 + 1)
                                                        local_cc[1] = 0x80000000
                                                        uVar6 = 1
                                                    else:
                                                        local_cc[_sint32(param_9)] = _u32(
                                                            local_cc[_sint32(param_9)] + 1)
                                                        uVar6 = param_9
                                                else:
                                                    if uVar17 != 0:
                                                        local_cc[puVar8] = _u32(
                                                            _u32(~_u32(uVar6 * 2 - 1)) & uVar20)
                                                    uVar6 = uVar14
                                                    param_9 = uVar14
                                                    if local_cc[puVar8] == 0:
                                                        while True:
                                                            uVar14 = uVar14 - 1
                                                            puVar8 = uVar14
                                                            if local_cc[uVar14] != 0:
                                                                break
                                                        uVar6 = uVar14
                                                        param_9 = uVar14
                                local_10 = local_10 - 1
                                local_44 = _shr32(local_44, 1)
                                local_8 = local_8 - 4
                                if not (0x47C127 < _sint32(local_10)):
                                    break
                        # 0x46c1a2-0x46c2a0: final per-iteration scale factor
                        # (asm 0x46c2a3: CMP ESI,-0x1b / JL; CMP ESI,-0x1 /
                        # JG -- first branch iff (int)local_14 < -0x1b OR
                        # > -1; Ghidra renders the second test as the uint
                        # compare `local_14 < 0x80000000`, which diverges)
                        if _sint32(local_14) < -0x1B or _sint32(local_14) > -1:
                            if _sint32(local_14) < 0:
                                iVar7 = _sar32(-_sint32(local_14), 3) & 0xFFFFFFFF
                                iVar7 = _sint32(iVar7)
                                if _sint32(_u16(0x47C05C + iVar7 * 2) >> 5) < -_sint32(local_14):
                                    iVar7 = iVar7 + 1
                                uVar14 = _u16(0x47C05C + iVar7 * 2) & 0x1F
                                uVar17 = _u32((_u16(0x47C05C + iVar7 * 2) >> 5) + local_14)
                                iVar7 = 4
                                local_38 = _i16(0x47C048 + uVar14 * 2)
                                auStack_1f0[1] = _u32g(0x47BFB4 + uVar14 * 0x10)
                                auStack_1f0[2] = _u32g(0x47BFB4 + uVar14 * 0x10 - 4)
                                auStack_1f0[3] = _u32g(0x47BFB4 + uVar14 * 0x10 - 8)
                                auStack_1f0[4] = _u32g(0x47BFB4 + uVar14 * 0x10 - 12)
                            elif _sint32(local_14) < 0x37:
                                local_34 = 0
                                uVar17 = local_14
                            else:
                                iVar7 = _sar32(local_14, 3) & 0xFFFFFFFF
                                iVar7 = _sint32(iVar7)
                                if _sint32(_u16(0x47C1E6 + iVar7 * 2) >> 5) <= _sint32(local_14):
                                    iVar7 = iVar7 + 1
                                uVar14 = _u16(0x47C1E4 + iVar7 * 2) & 0x1F
                                uVar17 = _u32(local_14 - (_u16(0x47C1E4 + iVar7 * 2) >> 5))
                                local_38 = _i16(0x47C1D0 + uVar14 * 2)
                                auStack_1f0[1] = _u32g(0x47C13C + uVar14 * 4)
                                auStack_1f0[2] = _u32g(0x47C13C + uVar14 * 4 - 4)
                                auStack_1f0[3] = _u32g(0x47C13C + uVar14 * 4 - 8)
                                auStack_1f0[4] = _u32g(0x47C13C + uVar14 * 4 - 12)
                            if _u32(uVar17) == 0x37:
                                param_9 = _i16(0x47C1D0)
                                uVar14 = 4
                                local_84[1] = _u32g(0x47C13C)
                                local_84[2] = _u32g(0x47C13C - 4)
                                local_84[3] = _u32g(0x47C13C - 8)
                                local_84[4] = _u32g(0x47C13C - 12)
                            else:
                                iVar7 = _sint32(_u32(uVar17 - 0x1B))
                                local_20 = _d_from_dwords(_d_lo(local_20),
                                                          _u32(iVar7))
                                if 0 < iVar7:
                                    iVar18 = 2
                                    local_168 = _i16(0x47C5C6 + iVar7 * 2)
                                    uVar17 = 0x1B
                                    local_30 = 2
                                    local_570[1] = _u32g(0x47C3EC + iVar7 * 8)
                                    local_570[2] = _u32g(0x47C3EC + iVar7 * 8 - 4)
                                    if local_570[2] == 0:
                                        while True:
                                            local_30 = local_30 - 1
                                            if local_570[local_30] != 0:
                                                break
                                param_9 = _i16(0x47C5C6 + _u32(uVar17) * 2)
                                uVar14 = 2
                                local_84[1] = _u32g(0x47C3EC + _u32(uVar17) * 8)
                                local_84[2] = _u32g(0x47C3EC + _u32(uVar17) * 8 - 4)
                                if local_84[2] == 0:
                                    while True:
                                        uVar14 = uVar14 - 1
                                        if local_84[uVar14] != 0:
                                            break
                                if 0 < _sint32(_d_hi(local_20)):
                                    local_8 = local_84[uVar14]
                                    iVar7 = _sint32(_u32(local_30 - 1 + uVar14))
                                    local_20 = _d_from_dwords(_d_lo(local_20),
                                                              local_570[local_30])
                                    lo, hi = _mul32(local_84[uVar14], local_570[local_30])
                                    local_150 = lo
                                    local_118 = hi
                                    auStack_2b0[iVar7 + 1] = local_150
                                    puVar8 = iVar7
                                    auStack_2b0[puVar8] = local_118
                                    if local_30 != 1:
                                        local_10 = local_84[uVar14]
                                        local_c = _u32(local_30 - 1)
                                        local_8 = _u32(local_30 - 1)
                                        while True:
                                            aiStack_3f0[iVar7] = 0
                                            local_20 = _d_from_dwords(
                                                _d_lo(local_20), local_570[local_c])
                                            lo, hi = _mul32(local_10, local_570[local_c])
                                            uVar20 = lo
                                            local_158 = uVar20
                                            local_d0 = hi
                                            uVar17 = auStack_2b0[puVar8]
                                            auStack_2b0[puVar8] = _u32(uVar17 + uVar20)
                                            iVar7 = iVar7 - 1
                                            puVar8 = iVar7
                                            auStack_2b0[puVar8] = _u32(
                                                (1 if _u32(uVar17 + uVar20) < uVar20 else 0)
                                                + local_d0)
                                            local_c = local_c - 1
                                            local_8 = _u32(local_8 - 1)
                                            if local_8 == 0:
                                                break
                                    aiStack_3f0[iVar7] = 0
                                    while True:
                                        iVar7 = iVar7 - 1
                                        if not (-1 < iVar7):
                                            break
                                        aiStack_3f0[iVar7] = 0
                                        auStack_2b0[iVar7] = 0
                                    local_10 = _u32(uVar14 - 1)
                                    if local_10 != 0:
                                        local_c = _u32(local_10)      # local_84 + local_10
                                        local_14 = _u32((_sint32(local_10) + local_30) * 4 - 8)
                                        while True:
                                            if local_30 != 0:
                                                puVar8 = local_30     # local_570 + local_30
                                                local_8 = local_30
                                                uVar17 = local_14
                                                while True:
                                                    local_24 = local_84[local_c]
                                                    local_20 = _d_from_dwords(
                                                        _d_lo(local_20),
                                                        local_570[puVar8])
                                                    lo, hi = _mul32(local_84[local_c],
                                                                    local_570[puVar8])
                                                    uVar20 = lo
                                                    local_160 = uVar20
                                                    local_128 = hi
                                                    _i7 = uVar17 // 4
                                                    uVar16 = _u32(auStack_2b0[_i7 + 2] + uVar20)
                                                    auStack_2b0[_i7 + 2] = uVar16
                                                    uVar20 = _u32(
                                                        (1 if uVar16 < uVar20 else 0) + local_128)
                                                    uVar16 = _u32(auStack_2b0[_i7 + 1] + uVar20)
                                                    iVar7 = aiStack_3f0[_i7]
                                                    auStack_2b0[_i7 + 1] = uVar16
                                                    puVar8 = puVar8 - 1
                                                    aiStack_3f0[_i7] = _u32(
                                                        iVar7 + (1 if uVar16 < uVar20 else 0))
                                                    uVar17 = uVar17 - 4
                                                    local_8 = _u32(local_8 - 1)
                                                    if local_8 == 0:
                                                        break
                                            local_c = local_c - 1
                                            local_10 = _u32(local_10 - 1)
                                            local_14 = _u32(local_14 - 4)
                                            if local_10 == 0:
                                                break
                                    uVar14 = _u32(uVar14 + local_30)
                                    param_9 = _u32(param_9 + local_168)
                                    uVar17 = 0
                                    puVar8 = uVar14
                                    local_84[puVar8] = auStack_2b0[uVar14]
                                    uVar20 = uVar14
                                    while True:
                                        uVar20 = uVar20 - 1
                                        if uVar20 == 0:
                                            break
                                        uVar16 = _u32(
                                            auStack_2b0[uVar20] + uVar17 + aiStack_3f0[uVar20])
                                        local_84[uVar20] = uVar16
                                        uVar17 = 1 if uVar16 < _u32(
                                            uVar17 + aiStack_3f0[uVar20]) else 0
                                    if local_84[puVar8] == 0:
                                        while True:
                                            uVar14 = uVar14 - 1
                                            if local_84[uVar14] != 0:
                                                break
                                    if 0 < _sint32(local_84[1]):
                                        param_9 = _u32(param_9 - 1)
                                        local_84[1] = _u32(local_84[1] << 1)
                                        if 1 < uVar14:
                                            puVar8 = 2
                                            iVar7 = _sint32(uVar14) - 1
                                            while True:
                                                local_84[puVar8 - 1] = _u32(
                                                    local_84[puVar8 - 1]
                                                    | _shr32(local_84[puVar8], 0x1F))
                                                local_84[puVar8] = _u32(local_84[puVar8] << 1)
                                                puVar8 = puVar8 + 1
                                                iVar7 = iVar7 - 1
                                                if iVar7 == 0:
                                                    break
                                    if local_84[uVar14] == 0:
                                        uVar14 = uVar14 - 1
                                    uVar17 = 1 if (local_2c & 0x1F) != 0 else 0
                                    uVar20 = _u32(_shr32(local_2c, 5) + uVar17)
                                    if _sint32(uVar20) <= _sint32(uVar14):
                                        if uVar17 == 0:
                                            uVar14 = 1 if _sint32(local_84[uVar20 + 1]) < 0 else 0
                                        else:
                                            uVar14 = _u32(1 << ((0x1F - (local_2c & 0x1F)) & 0x1F))
                                        if uVar20 == 0:
                                            param_9 = _u32(param_9 + uVar14)
                                            local_84[1] = _u32(uVar14 << 0x1F)
                                        else:
                                            puVar8 = uVar20
                                            uVar16 = _u32(local_84[uVar20] + uVar14)
                                            local_84[puVar8] = uVar16
                                            if uVar16 < uVar14:
                                                uVar14 = _u32(uVar20 - 1)
                                                local_84[0] = 0
                                                puVar8 = uVar14
                                                uVar17 = local_84[uVar14]
                                                while uVar17 == 0xFFFFFFFF:
                                                    uVar14 = uVar14 - 1
                                                    puVar8 = uVar14
                                                    uVar17 = local_84[uVar14]
                                                if uVar14 == 0:
                                                    uVar14 = 1
                                                    param_9 = _u32(param_9 + 1)
                                                    local_84[1] = 0x80000000
                                                else:
                                                    local_84[uVar14] = _u32(local_84[uVar14] + 1)
                                            else:
                                                if uVar17 != 0:
                                                    local_84[puVar8] = _u32(
                                                        _u32(~_u32(uVar14 * 2 - 1)) & uVar16)
                                                uVar17 = local_84[puVar8]
                                                uVar14 = uVar20
                                                while uVar17 == 0:
                                                    uVar14 = uVar14 - 1
                                                    puVar8 = uVar14
                                                    uVar17 = local_84[uVar14]
                        else:
                            # 0x46c2a3-0x46c2d5: tiny-range direct 16-byte record
                            uVar14 = 4
                            param_9 = _i16(0x47BF5E + local_14 * 2)
                            local_84[1] = _u32g(0x47BF34 + local_14 * 0x10)
                            local_84[2] = _u32g(0x47BF34 + local_14 * 0x10 + 4)
                            local_84[3] = _u32g(0x47BF34 + local_14 * 0x10 + 8)
                            local_84[4] = _u32g(0x47BF34 + local_14 * 0x10 + 12)
                            if L74(0) == 0:
                                while True:
                                    uVar14 = uVar14 - 1
                                    if local_84[uVar14] != 0:
                                        break
                        # 0x46c2d8-0x46d15c: accumulate local_cc into local_84
                        if uVar6 != 0:
                            iVar7 = _sint32(_u32(uVar6 - 1 + uVar14))
                            local_8 = local_84[uVar14]
                            local_20 = _d_from_dwords(_d_lo(local_20),
                                                      local_cc[uVar6])
                            lo, hi = _mul32(local_84[uVar14], local_cc[uVar6])
                            local_d4 = lo
                            local_dc = hi
                            auStack_370[iVar7 + 1] = local_d4
                            puVar8 = iVar7
                            auStack_370[puVar8] = local_dc
                            if uVar6 != 1:
                                local_10 = local_84[uVar14]
                                local_c = _u32(uVar6 - 1)
                                local_8 = _u32(uVar6 - 1)
                                while True:
                                    aiStack_4b0[iVar7] = 0
                                    local_20 = _d_from_dwords(
                                        _d_lo(local_20), local_cc[local_c])
                                    lo, hi = _mul32(local_10, local_cc[local_c])
                                    uVar20 = lo
                                    local_e4 = uVar20
                                    local_ec = hi
                                    uVar17 = auStack_370[puVar8]
                                    auStack_370[puVar8] = _u32(uVar17 + uVar20)
                                    iVar7 = iVar7 - 1
                                    puVar8 = iVar7
                                    auStack_370[puVar8] = _u32(
                                        (1 if _u32(uVar17 + uVar20) < uVar20 else 0) + local_ec)
                                    local_c = local_c - 1
                                    local_8 = _u32(local_8 - 1)
                                    if local_8 == 0:
                                        break
                            aiStack_4b0[iVar7] = 0
                            while True:
                                iVar7 = iVar7 - 1
                                if not (-1 < iVar7):
                                    break
                                aiStack_4b0[iVar7] = 0
                                auStack_370[iVar7] = 0
                            local_10 = _u32(uVar14 - 1)
                            if local_10 != 0:
                                local_c = local_10          # local_84 + local_10
                                local_14 = _u32((_sint32(local_10) + uVar6) * 4 - 8)
                                while True:
                                    puVar8 = uVar6            # local_cc + uVar6
                                    local_8 = uVar6
                                    uVar17 = local_14
                                    while True:
                                        local_24 = local_84[local_c]
                                        local_20 = _d_from_dwords(
                                            _d_lo(local_20), local_cc[puVar8])
                                        lo, hi = _mul32(local_84[local_c], local_cc[puVar8])
                                        uVar20 = lo
                                        local_f4 = uVar20
                                        local_fc = hi
                                        _i7 = uVar17 // 4
                                        uVar16 = _u32(auStack_370[_i7 + 2] + uVar20)
                                        auStack_370[_i7 + 2] = uVar16
                                        uVar20 = _u32((1 if uVar16 < uVar20 else 0) + local_fc)
                                        uVar16 = _u32(auStack_370[_i7 + 1] + uVar20)
                                        auStack_370[_i7 + 1] = uVar16
                                        puVar8 = puVar8 - 1
                                        aiStack_4b0[_i7] = _u32(
                                            aiStack_4b0[_i7] + (1 if uVar16 < uVar20 else 0))
                                        uVar17 = uVar17 - 4
                                        local_8 = _u32(local_8 - 1)
                                        if local_8 == 0:
                                            break
                                    local_c = local_c - 1
                                    local_10 = _u32(local_10 - 1)
                                    local_14 = _u32(local_14 - 4)
                                    if local_10 == 0:
                                        break
                            uVar14 = _u32(uVar14 + uVar6)
                            param_9 = _u32(param_9 + local_18)
                            puVar8 = uVar14
                            uVar6 = 0
                            local_84[puVar8] = auStack_370[uVar14]
                            uVar17 = uVar14
                            while True:
                                uVar17 = uVar17 - 1
                                if uVar17 == 0:
                                    break
                                uVar20 = _u32(auStack_370[uVar17] + uVar6 + aiStack_4b0[uVar17])
                                local_84[uVar17] = uVar20
                                uVar6 = 1 if uVar20 < _u32(uVar6 + aiStack_4b0[uVar17]) else 0
                            if local_84[puVar8] == 0:
                                while True:
                                    uVar14 = uVar14 - 1
                                    if local_84[uVar14] != 0:
                                        break
                            if 0 < _sint32(local_84[1]):
                                param_9 = _u32(param_9 - 1)
                                local_84[1] = _u32(local_84[1] << 1)
                                if 1 < uVar14:
                                    puVar8 = 2
                                    iVar7 = _sint32(uVar14) - 1
                                    while True:
                                        local_84[puVar8 - 1] = _u32(
                                            local_84[puVar8 - 1] | _shr32(local_84[puVar8], 0x1F))
                                        local_84[puVar8] = _u32(local_84[puVar8] << 1)
                                        puVar8 = puVar8 + 1
                                        iVar7 = iVar7 - 1
                                        if iVar7 == 0:
                                            break
                            if local_84[uVar14] == 0:
                                uVar14 = uVar14 - 1
                            uVar6 = 1 if (local_2c & 0x1F) != 0 else 0
                            uVar17 = _u32(_shr32(local_2c, 5) + uVar6)
                            if _sint32(uVar17) <= _sint32(uVar14):
                                if uVar6 == 0:
                                    uVar14 = 1 if _sint32(local_84[uVar17 + 1]) < 0 else 0
                                else:
                                    uVar14 = _u32(1 << ((0x1F - (local_2c & 0x1F)) & 0x1F))
                                if uVar17 == 0:
                                    param_9 = _u32(param_9 + uVar14)
                                    local_84[1] = _u32(uVar14 << 0x1F)
                                else:
                                    puVar8 = uVar17
                                    uVar20 = _u32(local_84[uVar17] + uVar14)
                                    local_84[puVar8] = uVar20
                                    if uVar20 < uVar14:
                                        uVar14 = _u32(uVar17 - 1)
                                        local_84[0] = 0
                                        puVar8 = uVar14
                                        uVar6 = local_84[uVar14]
                                        while uVar6 == 0xFFFFFFFF:
                                            uVar14 = uVar14 - 1
                                            puVar8 = uVar14
                                            uVar6 = local_84[uVar14]
                                        if uVar14 == 0:
                                            uVar14 = 1
                                            param_9 = _u32(param_9 + 1)
                                            local_84[1] = 0x80000000
                                        else:
                                            local_84[uVar14] = _u32(local_84[uVar14] + 1)
                                    else:
                                        if uVar6 != 0:
                                            local_84[puVar8] = _u32(
                                                _u32(~_u32(uVar14 * 2 - 1)) & uVar20)
                                        uVar6 = local_84[puVar8]
                                        uVar14 = uVar17
                                        while uVar6 == 0:
                                            uVar14 = uVar14 - 1
                                            puVar8 = uVar14
                                            uVar6 = local_84[uVar14]
                    # 0x46d15f-0x46d420: local_84 -> local_1b0 expansion
                    local_8 = local_3c
                    local_10 = _u32(uVar14 + 1)
                    local_20 = _d_from_dwords(_d_lo(local_20),
                                              local_84[uVar14])
                    lo, hi = _mul32(local_3c, local_84[uVar14])
                    local_104 = lo
                    local_10c = hi
                    local_530[uVar14 + 1] = local_104
                    puVar8 = uVar14
                    local_530[puVar8] = local_10c
                    iVar7 = _sint32(uVar14 - 1)
                    psVar21 = _sint32(uVar14 + 1)
                    if iVar7 != 0:
                        local_8 = local_3c
                        puVar9 = iVar7          # local_84 + iVar7
                        while True:
                            aiStack_5b0[uVar14] = 0
                            local_20 = _d_from_dwords(_d_lo(local_20),
                                                      local_84[puVar9])
                            lo, hi = _mul32(local_3c, local_84[puVar9])
                            uVar17 = lo
                            local_114 = uVar17
                            local_11c = hi
                            uVar6 = local_530[puVar8]
                            local_530[puVar8] = _u32(uVar6 + uVar17)
                            puVar9 = puVar9 - 1
                            uVar14 = uVar14 - 1
                            iVar7 = iVar7 - 1
                            puVar8 = uVar14
                            local_530[puVar8] = _u32(
                                (1 if _u32(uVar6 + uVar17) < uVar17 else 0) + local_11c)
                            if iVar7 == 0:
                                break
                        psVar21 = _sint32(local_10)
                    aiStack_5b0[uVar14] = 0
                    while True:
                        uVar14 = _u32(uVar14 - 1)
                        if not (-1 < _sint32(uVar14)):
                            break
                        aiStack_5b0[uVar14] = 0
                        local_530[uVar14] = 0
                    local_28 = _u32(local_28 + param_9)
                    puVar8 = psVar21            # local_1b0 + psVar21
                    local_1b0[puVar8] = local_530[psVar21]
                    uVar6 = 0
                    uVar17 = _u32(psVar21)
                    while True:
                        uVar17 = _u32(uVar17 - 1)
                        if uVar17 == 0:
                            break
                        uVar14 = _u32(local_530[uVar17] + uVar6 + aiStack_5b0[uVar17])
                        local_1b0[uVar17] = uVar14
                        uVar6 = 1 if uVar14 < _u32(uVar6 + aiStack_5b0[uVar17]) else 0
                    if local_1b0[puVar8] == 0:
                        while True:
                            psVar21 = psVar21 - 1
                            if local_1b0[psVar21] != 0:
                                break
                    if 0 < _sint32(local_1b0[1]):
                        local_1b0[1] = _u32(local_1b0[1] << 1)
                        local_28 = _u32(local_28 - 1)
                        if 1 < psVar21:
                            puVar8 = 2
                            iVar7 = psVar21 - 1
                            while True:
                                local_1b0[puVar8 - 1] = _u32(
                                    local_1b0[puVar8 - 1] | _shr32(local_1b0[puVar8], 0x1F))
                                local_1b0[puVar8] = _u32(local_1b0[puVar8] << 1)
                                puVar8 = puVar8 + 1
                                iVar7 = iVar7 - 1
                                if iVar7 == 0:
                                    break
                    if local_1b0[psVar21] == 0:
                        psVar21 = psVar21 - 1
                    # end of LAB_0046baed body
                    if not (_sint32(local_28) < 1):
                        break          # inner while exits normally
                    pc = 0
                    continue

                # pc == 0: normalize + digit generation + rounding
                # 0x46b864: the while ((int)local_28 < 1) condition is
                # checked at the TOP -- a pc==0 entry with local_28 >= 1
                # skips the whole body and falls to the outer-loop tail
                # (the iVar7 re-probe path, asm 0x46b883 JLE 0x46b6b0)
                if not (_sint32(local_28) < 1):
                    break
                # 0x46b883-0x46b8e3: normalize local_1b0 up by -local_28
                if local_28 != 0:
                    bVar12 = (local_28 + 0x20) & 0xFF
                    local_1b0[psVar21 + 1] = _u32(
                        local_1b0[psVar21] << (bVar12 & 0x1F))
                    bVar13 = _u32(-_sint32(local_28)) & 0xFF
                    param_9 = psVar21 - 1
                    local_1b0[psVar21] = _shr32(local_1b0[psVar21],
                                                bVar13 & 0x1F)
                    if param_9 != 0:
                        k = param_9
                        while True:
                            local_1b0[k + 1] = _u32(
                                local_1b0[k + 1] |
                                _u32(local_1b0[k] << (bVar12 & 0x1F)))
                            param_9 = param_9 - 1
                            local_1b0[k] = _shr32(local_1b0[k],
                                                  bVar13 & 0x1F)
                            k = k - 1
                            if param_9 == 0:
                                break
                    if local_1b0[psVar21 + 1] != 0:
                        psVar21 = psVar21 + 1
                # 0x46b8ef-0x46b921: first digit '0', cursor setup
                local_14 = 0
                buf[param_5] = 0x30             # *param_5 = '0'
                param_9 = param_5 + 1
                local_3c = param_9
                if _sint32(local_40) < 0x25:
                    local_c = local_40
                else:
                    local_c = 0x25
                if local_c != 0:
                    # --- LAB_0046b91a: digit-generation loop ---
                    local_28 = psVar21
                    local_14 = _u32(local_c * 0x35269)
                    while True:
                        puVar8 = local_28
                        local_1b0[0] = 0
                        if psVar21 != 0:
                            uVar6 = local_1b0[local_28]
                            local_1b0[local_28] = 0
                            uVar17 = psVar21
                            while True:
                                uVar14 = local_1b0[puVar8 - 1]
                                local_1b0[puVar8] = _u32(
                                    local_1b0[puVar8] + _u32(uVar6 * 10))
                                uVar20 = local_1b0[puVar8]
                                puVar8 = puVar8 - 1
                                uVar17 = uVar17 - 1
                                _p5 = _u32(uVar6 * 5)
                                _t = _u32(_u32(_shr32(uVar6, 0x1D) & 6) +
                                          _u32((1 if _p5 < uVar6 else 0) * 2))
                                _t = _u32(_t | _shr32(_p5, 0x1F))
                                local_1b0[puVar8] = _u32(
                                    (1 if uVar20 < _u32(uVar6 * 10) else 0) + _t)
                                uVar6 = uVar14
                                if uVar17 == 0:
                                    break
                            if local_1b0[local_28] == 0:
                                psVar21 = psVar21 - 1
                                local_28 = local_28 - 1
                        buf[param_9] = _u32(local_1b0[0] + 0x30) & 0xFF
                        param_9 = param_9 + 1
                        local_c = _u32(local_c - 1)
                        if local_c != 0:
                            continue
                        break

                # 0x46b9b6-0x46ba4d: rounding-bit computation
                uVar17 = _u32(local_2c + 0x1F) & 0xFFFFFFE0
                uVar14 = _u32(_u32(_shr32(_u32(local_14 + 0xFFFF), 0x10)
                                   - local_2c) + uVar17)
                uVar6 = _u32(local_1b0[1] + 0x80000000)
                uVar20 = _u32(local_88 << (uVar14 & 0x1F))
                if uVar6 == 0:
                    local_c = local_1b0[0] & 1
                else:
                    local_c = 1 if 0 < _sint32(uVar6) else 0
                bVar23 = _u32(uVar6 + uVar20) <= _u32(uVar20 * 2)
                if 0x1F < _u32(uVar17 - uVar14):
                    if _u32(local_1b0[1] + 0x80000001) < 2:
                        # 0x46ba54-0x46ba80: wide-rounding path
                        uVar20 = _u32(local_88 << (uVar14 & 0x1F))
                        local_8 = _u32(_shr32(_u32(local_2c + 0x1F), 5) -
                                       _shr32(uVar14, 5))
                        local_c = uVar20
                        uVar17 = uVar20
                        if 1 < _sint32(local_8):
                            local_28 = _u32(_sint32(local_8) - 1)
                            puVar8 = local_8            # local_1b0 + local_8
                            local_8 = _u32(local_8 - local_28)
                            while True:
                                uVar14 = local_1b0[puVar8]
                                uVar6 = _u32(uVar6 | (1 if uVar14 != 0 else 0))
                                uVar17 = 1 if _u32(uVar17 + uVar14) < uVar14 else 0
                                local_c = 1 if uVar14 < _u32(
                                    uVar14 - _sint32(local_c)) else 0
                                puVar8 = puVar8 - 1
                                local_28 = _u32(local_28 - 1)
                                if local_28 == 0:
                                    break
                        bVar23 = _sint32(_u32(
                            _u32(local_1b0[local_8] - _sint32(local_c)) ^
                            _u32(uVar17 + local_1b0[local_8]))) < 0
                        if uVar6 == 0:
                            local_c = local_1b0[0] & 1
                        else:
                            local_c = 1 if 0 < _sint32(uVar6) else 0
                        # goto LAB_0046bab8 (fall through)
                    else:
                        exit_label = 'd33d'
                        break
                # LAB_0046bab8:
                if (not bVar23) or uVar20 == 0:
                    exit_label = 'd33d'
                    break
                if 0x7F < local_2c:
                    local_c = local_1b0[0] & 1
                    exit_label = 'd33d'
                    break
                local_2c = _u32((_u32(-1 if local_2c < 0x40 else 0)
                                 & 0xFFFFFFC0) + 0x80)
                pc = 0x0046BAED
                continue

            if exit_label is not None:
                break
            # 0x46d4a3: iVar7 = -local_8c (outer loop tail)
            iVar7 = _sint32(-local_8c)
            continue
        # end outer do-true loop

    # ======================= exit blocks =======================
    if exit_label == 'd33d':
        # LAB_0046d33d
        uVar6 = local_40
        to_d3ab = False
        goto446 = False
        if (param_4 & 0x400000) != 0:
            goto446 = True
        elif local_c != 0:
            # 0x46d34d-0x46d443: decimal carry propagation ('9' -> '0')
            cVar5 = buf[param_9 - 1]
            while cVar5 == 0x39:
                param_9 = param_9 - 1
                cVar5 = buf[param_9 - 1]
            buf[param_9 - 1] = (buf[param_9 - 1] + 1) & 0xFF
            if param_9 == local_3c:
                local_3c = local_3c - 1
                if param_8 is not None:
                    param_8[0] = param_8[0] + 1
                if (param_4 & 2) != 0:
                    uVar6 = _u32(local_40 + 1)
                    if _sint32(param_2) < _sint32(_u32(local_40 + 1)):
                        uVar6 = param_2
            goto446 = True
        elif local_40 != 0:
            goto446 = True
        else:
            local_40 = 0
            to_d3ab = True
        if goto446:
            # LAB_0046d446: zero-fill to width or strip trailing zeros
            if (param_4 & 0x80) == 0:
                pcVar10 = _sint32(local_3c + _u32(uVar6 - param_9))
                if 0 < pcVar10:
                    uVar6 = _shr32(pcVar10, 2)
                    pcVar22 = param_9
                    while uVar6 != 0:
                        uVar6 = uVar6 - 1
                        buf[pcVar22:pcVar22 + 4] = b"0000"   # strncpy "0000",4
                        pcVar22 = pcVar22 + 4
                    uVar6 = pcVar10 & 3
                    while uVar6 != 0:
                        buf[pcVar22] = 0x30
                        pcVar22 = pcVar22 + 1
                        uVar6 = uVar6 - 1
                    param_9 = param_9 + pcVar10
            else:
                cVar5 = buf[param_9 - 1]
                while cVar5 == 0x30:
                    param_9 = param_9 - 1
                    cVar5 = buf[param_9 - 1]
            uVar11 = 0
            exit_label = 'd48c'
        if to_d3ab:
            exit_label = 'd3ab'

    if exit_label == 'd3ab':
        # LAB_0046d3ab
        want_d420 = False
        if (param_4 & 0x80) == 0:
            if (param_4 & 2) != 0:
                local_40 = _u32(param_3 + 1)
                if _sint32(param_2) < _sint32(local_40):
                    local_40 = param_2
                elif _sint32(local_40) < 1:
                    want_d420 = True
        else:
            local_40 = 1
        if not want_d420:
            param_9 = param_5
            if local_40 != 0:
                uVar6 = _shr32(local_40, 2)
                pcVar10 = param_5
                while uVar6 != 0:
                    uVar6 = uVar6 - 1
                    buf[pcVar10:pcVar10 + 4] = b"0000"       # strncpy "0000",4
                    pcVar10 = pcVar10 + 4
                uVar6 = local_40 & 3
                while uVar6 != 0:
                    buf[pcVar10] = 0x30
                    pcVar10 = pcVar10 + 1
                    uVar6 = uVar6 - 1
                param_9 = param_5 + local_40
            uVar11 = 0
            if param_8 is not None:
                param_8[0] = 1
            local_3c = param_5
            if (param_4 & 0x40000000) != 0:
                uVar11 = 0xB
            exit_label = 'd48c'
        else:
            exit_label = 'd420'

    if exit_label == 'd420':
        # LAB_0046d420
        buf[param_5] = 0x30                  # *param_5 = '0'
        param_9 = param_5 + 1
        if param_8 is not None:
            param_8[0] = 1
        uVar11 = 6
        local_3c = param_5

    # LAB_0046d48c: epilogue
    buf[param_9] = 0                          # *(char *)param_9 = '\0'
    if param_6 is not None:
        param_6[0] = local_3c - param_5
    if param_7 is not None:
        param_7[0] = param_9 - param_5
    if param_10 is not None:
        param_10[0] = uVar11
    return local_3c


FUN_0046b510 = format_float32_to_string
