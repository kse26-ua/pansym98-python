"""parse_decimal_string_to_double (0x0046a250..0x0046b3e7) -- literal Python translation.

Native signature (Ghidra):
    float10 FUN_0046a250(byte *param_1, uint *param_2, uint param_3,
                         uint *param_4, uint param_5, int *param_6,
                         uint *param_7, char param_8)
Callers: 0x00462ee0
Callees: -
Body: 4503 addresses, 353 basic blocks. strtod-class FPU string-to-floating
parser with multi-precision (bignum) decimal scaling for hard cases.

Globals touched (all reads unless noted):
    0x0047ace0: _DAT_0047ace0  double 0.0 (initial ST0 value)
    0x0047bbc8: _DAT_0047bbc8  double -1.0 (sign flip for "-0" no-digit path)
    0x0047bf00..0x0047d120: constant tables, embedded verbatim below as _IMG
        (the double 10**n table at 0x0047c980 is read with native wrap-around
        addressing beyond its -47..+47 extent, so the surrounding image is
        embedded as-is):
        0x0047c3ec: 8-byte records (dword pairs, read with a -4 byte back-
                    reference by the rescale block)
        0x0047c5c6: short table (scaled-ten exponents)
        0x0047c62c: 8-byte records (mul factors, negative-exponent side)
        0x0047c6a0: short table (shift counts, negative side)
        0x0047c6c0: ushort ceil(log2) table, negative side
        0x0047c72c: 8-byte records (mul factors, positive side)
        0x0047c790: short table (shift counts, positive side)
        0x0047c7ac/0x0047c7ae: ushort tables, positive side
        0x0047c980: double 10.0**n table (indexed -47..+47 by *8)
        0x0047c9c8: double 1e10 (bignum digit-combine factor)
        0x0047cca8: uint32 10**n table (indexed by *4)
        0x0047cccc: uint32 1000000000 (1e9)
        0x0047cce8/0x0047ccf0: double +0.0 / -0.0 (underflow results)
        0x0047ccf8/0x0047cd00: double quiet NaN (NaN token, sign variants)
        0x0047cd08/0x0047cd10: double +inf / -inf (overflow results)
    0x0048a088: s_Infinity_0048a088  "Infinity" (compared case-insensitively)
    0x0048a094: DAT_0048a094          "NaN"      (compared case-insensitively)
    0x0046b3e8/0x0046b41c: switch jump/dispatch tables of the first char scan
    0x0046b488/0x0046b4b0: switch jump/dispatch tables of the exponent scan

Modelling:
- param_1 is a byte buffer (bytes or list of ints); char pointers are integer
  indices into it.  String cursors for "Infinity"/"NaN" are ABSOLUTE offsets
  into _IMG_STR (base 0x48a088) so Ghidra's raw pointer-difference expressions
  (e.g. `(int)pcVar9 - (int)pbVar18`) translate literally.
- Ghidra's `param_2` merges two distinct native values: the remaining-length
  counter (register EBX) and, from 0x46a30b on, a pointer into the local_f8
  stack array ([EBP+0xc] slot, `param_2 = local_f8`).  These are modelled as
  `param_2` (int length) and `param_2p` (index into local_f8).
- Ghidra's `param_5` similarly merges input param_5 with the bignum word-count
  local ([EBP+0x18] slot reused at 0x46a856); a single int variable carries
  both, exactly as Ghidra does.
- float10 (x87 80-bit) is modelled as Python binary64 float; every site where
  the binary computes in 80-bit extended precision is flagged with a comment
  (UNRESOLVED (2)).
- uint32 semantics: all dword arithmetic wraps via _u32; signed comparisons
  via _sint32; 32x32->64 multiplies via _mul32 (returns (lo, hi)).
- `CONCAT44(hi, lo)` is bit-exact via _f64_from_dwords.

UNRESOLVED:
    (1) The two switch dispatches are translated as if/elif chains following
        the PSEUDOCODE case lists; the underlying jump tables (embedded in
        _IMG_JT) were resolved by Ghidra and are not re-driven in Python.
    (2) All x87 operations (FLD/FMUL/FDIV/FADDP/FILD/FCHS and the float10
        casts) run in 80-bit extended precision natively; Python binary64 is
        used, so 80-bit-vs-64-bit intermediate rounding differences are
        possible (notably the digit-combine loop at LAB_0046a7ca and the
        final scale multiply/divide at the 0x46aafb..0x46ab12 tail).
    (3) `(int)pcVar9 - (int)pbVar18` and `(int)pbVar13 - (int)pbVar18`
        (Infinity/NaN mismatch paths) are raw differences between indices in
        DIFFERENT address spaces in the Python model (string-image offsets
        vs param_1 buffer offsets); they are kept literally per Ghidra.
    (4) `param_4` is an input pointer that Ghidra reuses as a loop index
        (`param_4 = local_c`, 0x46a9b0 area, asm [EBP+0x14]); modelled as a
        plain int index, shadowing the input value after that point (the
        input value is no longer live there).


Moved from the flat ``port_sync/FUN_0046a250.py`` to
``pansym/runtime/forrtl/parse_decimal_string_to_double.py`` (deep-refactor step 15,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_0046a250.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations

import struct

_IMG_JT = bytes.fromhex(
    "2ca3460046a3460007a446003da5460043a546005da3460091a34600f9a34600"
    "bde546001ba44600b9a4460039a346004ca54600000c0c0c0c0c0c0c0c0c0c0c"
    "0c0c0c0c0c0c0c0c0c0c0c010c0c0c0c0c0c0c0c0c0c020302040c0506060606"
    "060606060c0c0c0c0c0c0c0c0c0c07080c0c0c090c0c0c0c0a0c0c070c0c0c"
    "0c0c0c0c0c0c0c0c0c0c0c0b0c0c0c0c07080c0c0c090c0c0c0c0a0c0c078d4900"
    "aea54600fca5460045a64600e4a546003ca6460034a6460012a646001ea64600"
    "f0a546009ba64600000909090909090909090909090909090909090909090901"
    "0909090909090909090902030405090607070707070707070709090909090909"
    "0909090909090909090909090909090909090909090909090909090909090890"
    "9090909090909090"
)

_IMG = bytes.fromhex(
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
    "e32079cff91268471b695743b8179e47b1a1162ad3ced2471d4a9cf487820748"
    "a55cc3f129633d48e7191a37fa5d724861a0e0c478f5a64879c818f6d6b2dc48"
    "4c7dcf59c6ef11499e5c43f0b76b4649c63354eca5067c495ca0b4b32784b149"
    "e65e171020395e3bb96a37ad01d69636f2509510bff53a32a60bf4c7bcdd482e"
    "16c5f6dd447cb729c2deb7814554912575943f6ae72fca20c8ae829d53c9031c"
    "64983e3fd0d81b192d0a0e7d2baf29151309e74ddd124212cd12b27eeb4f7b0d"
    "5cd1ecfff1a2b4088e481a7a5c2fef03753525c5c5169c0091f750379e786600"
    "0dc6402c18fa3100c002c002c002a105a105a105420842084208a30aa30a640d"
    "640d640de50fe50fc612c612c612a715a715a71568176817c919c9198a1b8a1b"
    "6b1e6b1e6b1e4c214c214c212d242d242d242e262e264f267026000000000000"
    "92d54d06cff0804479c818f6d6b2dc4872f88fe3c4626e4d7a35c1abdfbcc951"
    "cb10d29f26089156a33b2f949c8a565bedb7cb4557d51d6056e0bc665996af64"
    "1473544ed3d84e650c56c842ae69146ae6e392bb16549c6de3d77ade3432c371"
    "2f4ec8eee5678976db973a35ebcf507b3374ac3c1f7bac7fc002c002c002c002"
    "c002c00261056105610522082208c30ac30ac30aa40da40da40d851085108510"
    "661366136613271688168816691969198a1b8a1b0b1e0b1e0b1eec20ec20ec20"
    "cd23cd23cd236e26010000000a00000064000000e803000010270000a0860100"
    "40420f008096980000e1f50500ca9a3b00000000000000800000c0ff0000c0ff"
    "0000807f000080ff00000000000000000000000000000080000000000000f8ff"
    "000000000000f8ff000000000000f07f000000000000f0ff000000000000a03c"
    "ffffffefffffef47000000f0ffff0f3801000000000090360000000000000000"
    "0000000000000000000000000000000000000000000000800000000000000000"
    "000000000080ffff0000000000000000000000000080ffff0000000000000000"
    "000000000000ff7f0000000000000000000000000000ffffffffffff50e04600"
    "64e04600496c6c6567616c20627974652073657175656e636500000044697265"
    "63746f7279206e6f7420656d7074790046756e6374696f6e206e6f7420696d70"
    "6c656d656e746564000000004e6f206c6f636b7320617661696c61626c650000"
    "46696c656e616d6520746f6f206c6f6e670000005265736f7572636520646561"
    "646c6f636b2061766f69646564000000526573756c7420746f6f206c61726765"
    "00000000446f6d61696e206572726f720000000042726f6b656e207069706500"
    "546f6f206d616e79206c696e6b730000526561642d6f6e6c792066696c652073"
    "797374656d000000496e76616c6964207365656b000000004e6f207370616365"
    "206c656674206f6e206465766963650046696c6520746f6f206c617267650000"
    "496e617070726f70726961746520492f4f20636f6e74726f6c206f7065726174"
    "696f6e00546f6f206d616e79206f70656e2066696c657300546f6f206d616e79"
    "206f70656e2066696c657320696e2073797374656d000000496e76616c696420"
    "617267756d656e740000000049732061206469726563746f727900004e6f7420"
    "61206469726563746f7279004e6f2073756368206465766963650000496d7072"
    "6f706572206c696e6b00000046696c6520657869737473005265736f75726365"
    "2064657669636500556e6b6e6f776e206572726f720000004261642061646472"
    "657373005065726d697373696f6e2064656e6965640000004e6f7420656e6f75"
    "6768207370616365000000005265736f757263652074656d706f726172696c79"
    "20756e617661696c61626c65000000004e6f206368696c642070726f63657373"
    "657300004261642066696c652064657363726970746f72004578656320666f72"
    "6d6174206572726f72000000417267206c69737420746f6f206c6f6e67000000"
    "4e6f207375636820646576696365206f722061646472657373000000496e7075"
    "742f6f7574707574206572726f720000496e7465727275707465642066756e63"
    "74696f6e2063616c6c0000004e6f20737563682070726f63657373004e6f2073"
    "7563682066696c65206f72206469726563746f72790000004f7065726174696f"
    "6e206e6f74207065726d6974746564004e6f206572726f720000000072756e74"
    "696d65206572726f722000000d0a0000544c4f5353206572726f720d0a000000"
    "53494e47206572726f720d0a00000000444f4d41494e206572726f720d0a0000"
)

_IMG_STR = bytes.fromhex(
    "496e66696e697479000000004e614e004e614e00496e66696e69747900000000"
)

_IMG_BASE = 0x47BF00

# globals below the _IMG base (extracted separately):
# 0x0047ace0: double 0.0   0x0047bbc8: double -1.0
_DAT_0047ACE0 = struct.unpack('<d', bytes.fromhex('0000000000000000'))[0]
_DAT_0047BBC8 = struct.unpack('<d', bytes.fromhex('000000000000f0bf'))[0]

_STR_BASE = 0x48A088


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


def _wrap(a: int) -> int:
    # native ModRM address arithmetic wraps mod 2**32
    return _IMG_BASE + _u32(a - _IMG_BASE)


def _u16(a: int) -> int:
    return struct.unpack_from('<H', _IMG, _wrap(a) - _IMG_BASE)[0]


def _i16(a: int) -> int:
    return _sint16(_u16(a))


def _u32g(a: int) -> int:
    return struct.unpack_from('<I', _IMG, _wrap(a) - _IMG_BASE)[0]


def _f64(a: int) -> float:
    return struct.unpack_from('<d', _IMG, _wrap(a) - _IMG_BASE)[0]


def _f64_from_dwords(lo: int, hi: int) -> float:
    """CONCAT44(hi, lo) as an IEEE double (bit-exact)."""
    return struct.unpack('<d', struct.pack('<II', lo & 0xFFFFFFFF, hi & 0xFFFFFFFF))[0]


def _sbyte(a: int) -> int:
    """Byte read from the string-image area (absolute address, base 0x48a088)."""
    return _IMG_STR[_u32(a) - _STR_BASE]


# __BODY__

def parse_decimal_string_to_double(buf, param_2: int, param_3: int,
                                   param_4: int, param_5: int, param_6,
                                   param_7, param_8: int = 0) -> float:
    """Literal translation of parse_decimal_string_to_double (FUN_0046a250).

    buf:     byte buffer for param_1 (byte*); indices model pointers.
    param_2: initial remaining-length (Ghidra uint* used as an int count).
    param_3: uint control flags.
    param_4: uint input (scale offset; live only in the (local_8 & 1) == 0
             arm of LAB_0046a70e; later reused as a loop index, see
             UNRESOLVED (4)).
    param_5: uint input (scale); later reused by Ghidra as the bignum
             word-count local ([EBP+0x18] slot).
    param_6: int* end-pointer out (or None).
    param_7: uint* flags out (or None).
    param_8: char (decimal-point override).
    returns the float10 result (Python float; see UNRESOLVED (2)).
    """
    # stack-frame arrays (Ghidra names and extents kept)
    local_f8 = [0] * 20        # uint local_f8 [16]
    local_b4 = [0] * 20        # uint local_b4 [16]
    local_74 = [0] * 20        # uint local_74 [16]
    aiStack_178 = [0] * 20     # int aiStack_178 [14]
    aiStack_140 = [0] * 20     # int aiStack_140 [18]

    fVar20 = _DAT_0047ACE0    # FLD double ptr [0x0047ace0]  (0.0)
    local_20 = 0
    local_14 = 0
    local_18 = 0
    local_1c = 0
    local_28 = 0
    local_8 = 0
    local_21 = 0x2E            # '.'
    if (param_3 & 0x8010000) != 0:
        local_21 = 0x2C        # ','
        if (param_3 & 0x10000) != 0:
            local_21 = param_8 & 0xFF

    # entry dispatch (asm 0x0046a292 / 0x0046a2a8)
    param_1 = 0                    # initial value of the param_1 cursor
    if _sint32(param_2) < 1:
        local_8 = 0x6000000
        pc = 0x0046B3B9
    else:
        pc = 0x0046A2A8

    while True:
        # ==== 0x0046a2a8: leading-whitespace skip =====================
        if pc == 0x0046A2A8:
            param_1 = 0                    # EDI cursor (index into buf)
            if (param_3 & 0x20) != 0:
                bVar7 = buf[param_1]
                if _s8(bVar7) > 8:         # '\b' < (char)bVar7
                    while _s8(bVar7) < 0x0E or bVar7 == 0x20:
                        param_1 += 1
                        param_2 -= 1
                        if param_2 == 0:
                            break
                        bVar7 = buf[param_1]
                        if _s8(bVar7) < 9:  # (char)bVar7 < '\t'
                            break
            local_34 = param_1
            pc = 0x0046A2F4
            if param_2 != 0:
                if buf[param_1] != 0x2B:   # '+'
                    if buf[param_1] != 0x2D:  # '-'
                        pc = 0x0046A2F4      # goto (already)
                    else:
                        local_8 = 8
                        param_2 -= 1
                        param_1 += 1
                else:
                    param_2 -= 1
                    param_1 += 1

        # ==== 0x0046a2f4: first scan-loop setup =======================
        if pc == 0x0046A2F4:
            local_10 = 0
            local_c = param_1
            if param_2 != 0:
                iVar15 = param_2
                pbVar18 = param_1
                param_2p = 0               # `param_2 = local_f8` (pointer)
                pc = 0x0046A30B
            else:
                pc = 0x0046A57B

        # ==== 0x0046a30b: first char-scan loop ========================
        # dispatch tables: byte table 0x46b41c, dword table 0x46b3e8
        if pc == 0x0046A30B:
            in_switch = True
            iVar8 = _s8(buf[pbVar18])
            a56b = False    # consume-and-continue (LAB_0046a56b)
            a575 = False    # break to LAB_0046a575
            if iVar8 == 9:                      # '\t'
                uVar14 = param_3 & 1
                if uVar14 != 0:
                    a56b = True
            elif iVar8 == 0x20:                 # ' '
                if (param_3 & 2) != 0:
                    a56b = True
                elif (param_3 & 0x40) != 0:
                    iVar8 = 0x30                # treat space as '0'
                    pc = 0x0046A360
            elif iVar8 in (0x2B, 0x2D):         # '+','-'
                local_c = pbVar18 - 1
                if (param_3 & 0x800) == 0:
                    a575 = True
            elif iVar8 == 0x2C:                 # ','
                if (param_3 & 4) != 0:
                    a56b = True
            elif iVar8 == 0x2E:                 # '.'
                uVar14 = param_3 & 8
                if uVar14 != 0:
                    a56b = True
            elif iVar8 == 0x30:                 # '0'
                pc = 0x0046A360
            elif 0x31 <= iVar8 <= 0x39:         # '1'..'9'
                pc = 0x0046A394
            elif iVar8 in (0x44, 0x51, 100, 0x71):    # 'D','Q','d','q'
                if (param_3 & 0x1000) == 0:
                    pc = 'A325_C45'         # -> caseD_45 (like 'E')
            elif iVar8 in (0x45, 0x65):               # 'E','e'
                pc = 'A325_C45'
            elif iVar8 in (0x49, 0x69):               # 'I','i'
                if ((param_3 & 0x80) != 0
                        and ((local_8 & 1) == 0 and local_10 == 0)
                        and local_20 == 0):
                    pcVar9 = 0x48A088           # s_Infinity_0048a088
                    pbVar13 = pbVar18
                    while (iVar15 != 0 and _sbyte(pcVar9) != 0
                           and ((buf[pbVar13] | 0x20) & 0xFF)
                           == ((_sbyte(pcVar9) | 0x20) & 0xFF)):
                        pcVar9 += 1
                        iVar15 -= 1
                        pbVar13 += 1
                    if _sbyte(pcVar9) == 0 or _sbyte(pcVar9 - 1) == 0x66:
                        local_34 = pbVar13
                        dVar4 = _f64(0x47CD08)
                        if (local_8 & 8) != 0:
                            dVar4 = _f64(0x47CD10)
                        fVar20 = dVar4
                        local_8 &= 0xFFFFFFF7
                        pbVar18 = pbVar13
                        if (param_3 & 0x40000000) != 0:
                            local_8 |= 0xC000000
                        a56b = True
                    else:
                        # Ghidra: iVar15 = (int)pcVar9 - (int)pbVar18;
                        # see UNRESOLVED (3): mixed address spaces
                        iVar15 = pcVar9 - pbVar18
            elif iVar8 in (0x4E, 0x6E):               # 'N','n'
                if ((param_3 & 0x80) != 0
                        and ((local_8 & 3) == 0 and local_10 == 0)
                        and local_20 == 0):
                    pc = 0x0046A4D8
            elif iVar8 == 0x5F:                       # '_'
                uVar14 = param_3 & 0x10
                if uVar14 != 0:
                    a56b = True
            # all remaining cases (and the `break` exits of every case)
            # fall to switchD_0046a325_caseD_a below.

            if pc == 0x0046A4D8:
                # 'N'/'n': NaN token compare (DAT_0048a094 = "NaN")
                pbVar13 = 0x48A094
                pbVar17 = pbVar18
                nan_mismatch = False
                while iVar15 != 0 and (bVar7 := _sbyte(pbVar13)) != 0:
                    pbVar13 += 1
                    if ((buf[pbVar17] | 0x20) & 0xFF) != ((bVar7 | 0x20) & 0xFF):
                        pbVar18 = pbVar17
                        nan_mismatch = True
                        break
                    iVar15 -= 1
                    pbVar17 += 1
                if not nan_mismatch:
                    local_34 = pbVar17
                    if _sbyte(pbVar13) == 0:
                        dVar4 = _f64(0x47CCF8)
                        if (local_8 & 8) != 0:
                            dVar4 = _f64(0x47CD00)
                        fVar20 = dVar4
                        local_8 &= 0xFFFFFFF7
                        pbVar18 = pbVar17
                        if (param_3 & 0x40000000) != 0:
                            local_8 |= 0xA000000
                        a56b = True
                    else:
                        # Ghidra: iVar15 = (int)pbVar13 - (int)pbVar18;
                        iVar15 = pbVar13 - pbVar18

            if pc == 'A325_C45':
                # switchD_0046a325_caseD_45: exponent marker
                local_c = pbVar18
                param_1 = pbVar18 + 1
                param_2 = iVar15 - 1
                pc = 0x0046A57B
                in_switch = False
            elif pc == 0x0046A360:
                # case '0' (or space mapped to '0')
                if local_20 != 0:
                    pc = 0x0046A394
                else:
                    local_14 = _u32(local_14 + (local_8 & 1))
                    local_10 = _u32(local_10 + (1 - (local_8 & 1)))
                    local_8 |= 4
                    a56b = True
            if pc == 0x0046A394:
                # digit accumulation
                local_20 += 1
                local_14 = _u32(local_14 + 1)
                local_8 |= 4
                if local_1c == 9:
                    if local_28 < 2:
                        local_28 += 1
                        param_2p += 1
                        local_1c = 1
                        local_f8[param_2p] = local_18
                        local_18 = iVar8 - 0x30
                else:
                    local_1c += 1
                    local_18 = _u32((iVar8 - 0x30) + local_18 * 10)
                a56b = True

            # switchD_0046a325_caseD_a: post-switch default label
            if in_switch and not a56b and not a575:
                if (iVar8 != local_21) or ((local_8 & 1) != 0):
                    local_c = pbVar18
                    param_2 = iVar15
                    param_1 = pbVar18
                    pc = 0x0046A66B
                    in_switch = False
                else:
                    local_14 = 0
                    local_8 |= 1
                    a56b = True

            if in_switch and a56b and not a575:
                # LAB_0046a56b: consume and loop
                iVar15 -= 1
                pbVar18 += 1
                if iVar15 != 0:
                    pc = 0x0046A30B   # back-edge
                else:
                    pc = 0x0046A575
            if in_switch and a575:
                # LAB_0046a575
                param_1 = pbVar18
                param_2 = iVar15
                pc = 0x0046A57B

        # ==== 0x0046a575 (jump target) =================================
        if pc == 0x0046A575:
            param_1 = pbVar18
            param_2 = iVar15
            pc = 0x0046A57B


        # ==== 0x0046a57b: exponent scan loop ==========================
        # pbVar18 doubles as the exponent-digit counter here.
        # dispatch tables: byte table 0x46b4b0, dword table 0x46b488
        if pc == 0x0046A57B:
            pbVar18 = 0
            local_10 = 0
            pc = 0x0046A66B
            if param_2 != 0:
                pc = 0x0046A587

        if pc == 0x0046A587:
            in_sw = True
            uVar14 = local_8
            iVar15 = _s8(buf[param_1])
            local_8 |= 0x10
            # switch(iVar15)
            a655 = False    # consume-and-continue (LAB_0046a655)
            # default of the huge case list -> caseD_a -> a66b
            if iVar15 in (0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F, 0x10, 0x11,
                          0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19,
                          0x1A, 0x1B, 0x1C, 0x1D, 0x1E, 0x1F, 0x21, 0x22,
                          0x23, 0x24, 0x25, 0x26, 0x27, 0x28, 0x29, 0x2A,
                          0x2F, 0x3A, 0x3B, 0x3C, 0x3D, 0x3E, 0x3F, 0x40,
                          0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47, 0x48,
                          0x49, 0x4A, 0x4B, 0x4C, 0x4D, 0x4E, 0x4F, 0x50,
                          0x51, 0x52, 0x53, 0x54, 0x55, 0x56, 0x57, 0x58,
                          0x59, 0x5A, 0x5B, 0x5C, 0x5D, 0x5E):
                pc = 0x0046A668       # caseD_a
            elif iVar15 == 0x20:      # ' '
                if (param_3 & 2) == 0:
                    if (param_3 & 0x40) != 0:
                        iVar15 = 0x30
                        pc = 'A5A7_C30'
                    else:
                        pc = 0x0046A668   # caseD_a
            elif iVar15 == 0x2B:      # '+'
                pc = 'A5A7_C2B'
            elif iVar15 == 0x2C:      # ','
                if (param_3 & 4) == 0:
                    pc = 0x0046A668   # caseD_a
                else:
                    a655 = True
            elif iVar15 == 0x2D:      # '-'
                local_8 = uVar14 | 0x90
                pc = 'A5A7_C2B'
            elif iVar15 == 0x2E:      # '.'
                uVar14 = param_3 & 8
                if uVar14 == 0:
                    pc = 0x0046A668   # caseD_a (joined_r0x0046a5f4)
                else:
                    a655 = True
            elif iVar15 == 0x30:      # '0'
                pc = 'A5A7_C30'
            elif 0x31 <= iVar15 <= 0x39:
                pc = 'A5A7_C31'
            elif iVar15 == 0x5F:      # '_'
                uVar14 = param_3 & 0x10
                if uVar14 == 0:
                    pc = 0x0046A668   # caseD_a (joined_r0x0046a5f4)
                else:
                    a655 = True
            else:
                pc = 'A5A7_DEFAULT'

            if pc == 'A5A7_C2B':
                # caseD_2b: exponent sign
                if (local_8 & 0x20) != 0 or pbVar18 != 0:
                    pc = 0x0046A668   # caseD_a
                else:
                    local_8 |= 0x20
                    a655 = True
            if pc == 'A5A7_C30':
                # caseD_30
                if pbVar18 != 0:
                    pc = 'A5A7_C31'
                else:
                    local_8 = uVar14 | 0x50
                    a655 = True
            if pc == 'A5A7_C31':
                # caseD_31: exponent digit
                pbVar18 = _u32(pbVar18 + 1)
                local_8 = uVar14 | 0x50
                local_10 = _u32((iVar15 - 0x30) + local_10 * 10)
                a655 = True

            # caseD_a body
            if pc == 0x0046A668:
                pc = 0x0046A66B
                in_sw = False

            if in_sw and a655:
                # loop tail: consume char
                param_2 -= 1
                param_1 += 1
                if param_2 != 0:
                    pc = 0x0046A587   # back-edge
                else:
                    pc = 0x0046A66B   # do/while exit -> default -> a66b
            if pc == 'A5A7_DEFAULT':
                pc = 0x0046A66B       # switchD_0046a5a7_default: fall to a66b

        # ==== 0x0046a66b: scan completion =============================
        if pc == 0x0046A66B:
            if (local_8 & 4) != 0:
                local_34 = local_c
            if (local_8 & 0x40) != 0:
                local_34 = param_1
            if (param_2 != 0) and ((param_3 & 0x8000) != 0):
                local_8 |= 0x3000000
                pc = 0x0046B3B9
            elif local_20 == 0:
                if ((local_8 & 0x0C) == 0x0C):
                    # UNRESOLVED (2): 80-bit FMUL, modelled in binary64
                    fVar20 = fVar20 * _DAT_0047BBC8
                if (param_3 & 0x28000) == 0x28000:
                    local_8 |= 0x3000000
                pc = 0x0046B3B9
            elif (local_8 & 0x10) == 0:
                local_10 = _u32(-param_5)
                pc = 0x0046A70E
            elif _u32(pbVar18) < 5:
                if (local_8 & 0x80) != 0:
                    local_10 = _u32(-local_10)
                if (param_3 & 0x400) != 0:
                    local_10 = _u32(local_10 - param_5)
                pc = 0x0046A70E
            else:
                pc = 0x0046B36F

        # ==== 0x0046a70e: exponent merge ==============================
        if pc == 0x0046A70E:
            puVar5 = local_14
            if (local_8 & 1) == 0:
                puVar5 = param_4
            iVar15 = _u32(local_10 - puVar5)
            local_10 = iVar15
            if (-0x144 < _sint32(_u32(iVar15 + local_20))
                    and _sint32(_u32(iVar15 + local_20)) < 0x136):
                if _sint32(_u32(local_20 - 0x1B)) > 0:
                    iVar15 = _u32(iVar15 + (local_20 - 0x1B))
                    local_10 = iVar15
                local_10 = iVar15
                if iVar15 == 0 and local_20 < 0x13:
                    puVar5 = local_14
                    pc = 0x0046A7CA
                else:
                    pc = 0x0046A748
            else:
                pc = 0x0046A748

        # ==== 0x0046a7ca: direct value assembly =======================
        if pc == 0x0046A7CA:
            local_14 = puVar5
            if local_20 < 10:
                # FILD qword (int64 -> 80-bit); UNRESOLVED (2)
                fVar20 = float(local_18)
                local_30 = float(local_18)
            else:
                local_30 = float(local_f8[1])
                fVar20 = float(int(local_30))   # (float10)(longlong)
                if local_28 > 1:
                    puVar5 = 2
                    iVar15 = local_28 - 1
                    while True:
                        local_30 = float(local_f8[puVar5])
                        puVar5 += 1
                        iVar15 -= 1
                        # 80-bit: fadd(fild, fmul); UNRESOLVED (2)
                        fVar20 = float(int(local_30)) + fVar20 * _f64(0x47C9C8)
                        if iVar15 == 0:
                            break
                local_30 = float(local_18)
                fVar20 = (float(int(local_30))
                          + fVar20 * _f64(0x47C980 + local_1c * 8))
                local_30 = float(fVar20)
            pc = 'AAE9_TAIL'

        if pc == 0x0046A748:
            # iVar15 != 0 || local_20 >= 0x13: digit-count adjustment
            local_14 = 0
            if _sint32(iVar15) < 0x17 and _sint32(iVar15) > -0x17:
                local_8 |= 0x100
            if (local_20 < 0x10
                    or (local_20 < 0x11
                        and (local_f8[1] < 0x35AFE535
                             or (local_18 & 1) == 0))):
                puVar5 = 0
                if (local_8 & 0x100) == 0:
                    if _sint32(iVar15) < 0 or _sint32(iVar15 + local_20) > 0x25:
                        pc = 0x0046A841
                    else:
                        local_10 = _u32(0x0F - local_20)
                        puVar5 = _u32(iVar15 - local_10)
                if pc != 0x0046A841:
                    pc = 0x0046A7CA
            else:
                pc = 0x0046A841


        # ==== 0x0046a841: bignum construction =========================
        if pc == 0x0046A841:
            if local_20 < 10:
                iVar15 = 0
                param_5 = 1
                while _sint32(local_18) > 0:
                    iVar15 += 1
                    local_18 = _u32(local_18 << 1)
                param_2 = _u32(0x20 - iVar15)
                local_b4[1] = local_18
            else:
                local_28 = _u32(local_28 + 1)
                uVar14 = 2
                local_f8[local_28] = local_18
                local_74[1] = local_f8[1]
                param_2 = _u32g(0x47CCCC)          # 1000000000
                if local_28 > 1:
                    iVar15 = 0
                    bVar19 = local_28 == 2
                    while True:
                        uVar10 = local_74[1]
                        if bVar19:
                            param_2 = _u32g(0x47CCA8 + local_1c * 4)
                        local_74[1] = 0
                        if _sint32(_u32(uVar14 - 1)) > 0:
                            iVar8 = _u32(uVar14 - 1)
                            puVar5 = 2
                            while True:
                                uVar6, hi = _mul32(param_2, uVar10)
                                local_18 = hi
                                uVar10 = local_74[puVar5]
                                local_74[puVar5 - 1] = _u32(
                                    local_74[puVar5 - 1] + uVar6)
                                iVar8 -= 1
                                local_74[puVar5] = _u32(
                                    (1 if local_74[puVar5 - 1] < uVar6 else 0)
                                    + hi)
                                puVar5 += 1
                                if iVar8 == 0:
                                    break
                        uVar10 = local_f8[(iVar15 >> 2) + 2]
                        local_74[1] = _u32(local_74[1] + uVar10)
                        if local_74[1] < uVar10:
                            local_74[(iVar15 >> 2) + 3] = 0
                            iVar8 = 2
                            if local_74[2] == 0xFFFFFFFF:
                                puVar5 = 2
                                while True:
                                    puVar12 = puVar5 + 1
                                    local_74[puVar5] = 0
                                    iVar8 += 1
                                    puVar5 = puVar12
                                    if local_74[puVar12] != 0xFFFFFFFF:
                                        break
                            local_74[iVar8] = _u32(local_74[iVar8] + 1)
                        uVar14 += 1
                        iVar15 += 4
                        bVar19 = uVar14 == local_28
                        if not (uVar14 <= local_28):
                            break
                param_5 = local_28
                puVar5 = local_28
                if local_74[local_28] == 0:
                    while True:
                        puVar12 = puVar5 - 1
                        puVar5 -= 1
                        local_28 = _u32(local_28 - 1)
                        if local_74[puVar12] != 0:
                            break
                    param_5 = local_28
                uVar14 = local_74[param_5]
                iVar15 = 0
                while _sint32(uVar14) > 0:
                    uVar14 = _u32(local_74[param_5] << 1)
                    iVar15 += 1
                    local_74[param_5] = uVar14
                param_2 = _u32(param_5 * 0x20 - iVar15)
                if iVar15 == 0:
                    if param_5 != 0:
                        puVar5 = param_5
                        puVar12 = 0
                        uVar14 = param_5
                        while True:
                            puVar12 += 1
                            uVar10 = local_74[puVar5]
                            puVar5 -= 1
                            local_b4[puVar12] = uVar10
                            uVar14 -= 1
                            if uVar14 == 0:
                                break
                else:
                    local_c = _u32(param_5 - 1)
                    local_b4[1] = local_74[param_5]
                    if local_c != 0:
                        param_4 = local_c
                        local_1c = _u32(0x20 - iVar15)
                        puVar5 = _u32(param_5 - local_c)
                        while True:
                            uVar14 = local_74[param_4]
                            local_b4[puVar5] = _u32(
                                local_b4[puVar5] | _shr32(uVar14,
                                                          local_1c & 0x1F))
                            local_b4[puVar5 + 1] = _u32(
                                uVar14 << (iVar15 & 0x1F))
                            param_4 -= 1
                            local_c -= 1
                            if local_c == 0:
                                break
                            puVar5 += 1
                puVar5 = param_5
                if local_b4[param_5] == 0:
                    while True:
                        puVar12 = puVar5 - 1
                        puVar5 -= 1
                        param_5 = _u32(param_5 - 1)
                        if local_b4[puVar12] != 0:
                            break
            # line 583: rescale decision
            if (((local_8 & 0x100) == 0)
                    or (param_5 * 0x20 > 0x40)
                    or ((local_b4[2] & 0x7FF) != 0)):
                if local_10 != 0:
                    pc = 0x0046ABBA
                else:
                    pc = 0x0046ABD2
            else:
                pc = 'AAE9_DIRECT'


        # ==== 0x0046abba: pre-round normalize of local_b4 ==============
        if pc == 0x0046ABBA:
            if param_5 > 1:
                uVar14 = 2
                c3neg = 1 if _sint32(local_b4[3]) < 0 else 0
                local_b4[2] = _u32(local_b4[2] + c3neg)
                param_5 = 2
                if local_b4[2] < c3neg:
                    uVar14 = 1
                    local_b4[0] = 0
                    param_5 = 1
                    if local_b4[1] == 0xFFFFFFFF:
                        puVar5 = 1
                        while True:
                            puVar12 = puVar5 - 1
                            puVar5 -= 1
                            uVar14 = _u32(uVar14 - 1)
                            if local_b4[puVar12] != 0xFFFFFFFF:
                                break
                        param_5 = uVar14
                        if uVar14 == 0:
                            param_2 = _u32(param_2 + 1)
                            param_5 = 1
                            local_b4[1] = 0x80000000
                            pc = 0x0046ABD2
                    if pc != 0x0046ABD2:
                        local_b4[param_5] = _u32(local_b4[param_5] + 1)
                elif local_b4[2] == 0:
                    puVar5 = 2
                    while True:
                        puVar12 = puVar5 - 1
                        puVar5 -= 1
                        uVar14 = _u32(uVar14 - 1)
                        if local_b4[puVar12] != 0:
                            break
                    param_5 = uVar14
            pc = 0x0046ABD2

        # ==== 0x0046abd2: rescale lookup + wide multiply ==============
        if pc == 0x0046ABD2:
            uVar14 = 2
            if _sint32(local_10) < -0x2F or _sint32(local_10) > 0x2F:
                if _sint32(local_10) < 0:
                    iVar15 = _sar32(_u32(-local_10), 3)
                    if _shr32(_u16(0x47C6C0 + iVar15 * 2), 5) < _u32(-local_10):
                        iVar15 += 1
                    uVar6 = _u16(0x47C6C0 + iVar15 * 2) & 0x1F
                    uVar10 = _shr32(_u16(0x47C6C0 + iVar15 * 2), 5)
                    local_1c = _i16(0x47C6A0 + uVar6 * 2) & 0xFFFFFFFF
                    piVar11 = 0x47C62C + uVar6 * 8
                    aiStack_140[3] = _u32g(piVar11)
                    aiStack_140[4] = _u32g(piVar11 - 4)
                else:
                    iVar15 = _sar32(local_10, 3)
                    if _shr32(_u16(0x47C7AE + iVar15 * 2), 5) <= local_10:
                        iVar15 += 1
                    uVar6 = _u16(0x47C7AC + iVar15 * 2) & 0x1F
                    uVar10 = _u32(-_shr32(_u16(0x47C7AC + iVar15 * 2), 5))
                    local_1c = _i16(0x47C790 + uVar6 * 2) & 0xFFFFFFFF
                    piVar11 = 0x47C72C + uVar6 * 8
                    aiStack_140[3] = _u32g(piVar11)
                    aiStack_140[4] = _u32g(piVar11 - 4)
                sVar1 = _i16(0x47C5C6 + _u32(uVar10 + local_10) * 2)
                puVar5 = 0x47C3EC + _u32(uVar10 + local_10) * 8
                local_74[1] = _u32g(puVar5)
                local_74[2] = _u32g(puVar5 - 4)
                uVar10 = uVar14
                if local_74[2] == 0:
                    puVar5 = 2
                    while True:
                        puVar12 = puVar5 - 1
                        puVar5 -= 1
                        uVar10 = _u32(uVar10 - 1)
                        if local_74[puVar12] != 0:
                            break
                uVar14 = local_74[uVar10]
                iVar15 = _u32(uVar10 + 1)
                lo, hi = _mul32(uVar14, aiStack_140[4])
                local_f8[uVar10 + 2] = lo
                local_f8[iVar15] = hi
                local_14 = uVar14
                aiStack_178[iVar15] = 0
                local_c = aiStack_140[3]
                uVar6, hi = _mul32(local_14, aiStack_140[3])
                local_18 = uVar6
                local_20 = hi
                uVar14 = local_f8[iVar15]
                aiStack_178[uVar10] = 0
                local_f8[iVar15] = _u32(uVar14 + uVar6)
                local_f8[uVar10] = _u32(
                    (1 if _u32(uVar14 + uVar6) < uVar6 else 0) + local_20)
                uVar14 = uVar10
                while True:
                    uVar14 = _u32(uVar14 - 1)
                    if _sint32(uVar14) < 0:
                        break
                    aiStack_178[uVar14] = 0
                    local_f8[uVar14] = 0
                local_c = _u32(uVar10 - 1)
                while local_c != 0:
                    puVar5 = 4
                    iVar15 = _u32(local_c * 4)
                    iVar8 = 2
                    while True:
                        local_20 = local_74[local_c]
                        local_18 = aiStack_140[puVar5]
                        lo, hi = _mul32(local_20, local_18)
                        local_28 = lo
                        local_10 = hi
                        # full 64-bit product plus f8 word (C: lVar3 =
                        # (ulonglong)lo64 + *(uint*)(f8 + iVar15 + 8))
                        l = (local_20 & 0xFFFFFFFF) * (local_18 & 0xFFFFFFFF)                             + local_f8[(iVar15 >> 2) + 2]
                        local_f8[(iVar15 >> 2) + 2] = _u32(l)
                        uVar14 = _u32(l >> 32)
                        uVar6 = _u32(local_f8[(iVar15 >> 2) + 1] + uVar14)
                        iVar2 = aiStack_178[iVar15 >> 2]
                        local_f8[(iVar15 >> 2) + 1] = uVar6
                        puVar5 -= 1
                        aiStack_178[iVar15 >> 2] = _u32(
                            iVar2 + (1 if uVar6 < uVar14 else 0))
                        iVar15 = _u32(iVar15 - 4)
                        iVar8 -= 1
                        if iVar8 == 0:
                            break
                    local_c = _u32(local_c - 1)
                uVar14 = _u32(uVar10 + 2)
                param_4 = _u32(_sint32(sVar1) + _sint32(local_1c))
                puVar5 = uVar14
                local_74[uVar14] = local_f8[uVar10 + 2]
                uVar6 = 0
                iVar15 = _u32(uVar10 + 1)
                while iVar15 != 0:
                    uVar10b = _u32(local_f8[iVar15] + uVar6
                                   + aiStack_178[iVar15])
                    local_74[iVar15] = uVar10b
                    uVar6 = (1
                             if uVar10b < _u32(uVar6 + aiStack_178[iVar15])
                             else 0)
                    iVar15 = _u32(iVar15 - 1)
                if local_74[uVar14] == 0:
                    while True:
                        puVar12 = puVar5 - 1
                        puVar5 -= 1
                        uVar14 = _u32(uVar14 - 1)
                        if local_74[puVar12] != 0:
                            break
                if _sint32(local_74[1]) > 0:
                    param_4 = _u32(param_4 - 1)
                    local_74[1] = _u32(local_74[1] << 1)
                    if uVar14 > 1:
                        puVar5 = 2
                        iVar15 = _u32(uVar14 - 1)
                        while True:
                            local_74[puVar5 - 1] = _u32(
                                local_74[puVar5 - 1]
                                | _shr32(local_74[puVar5], 0x1F))
                            local_74[puVar5] = _u32(local_74[puVar5] << 1)
                            puVar5 += 1
                            iVar15 -= 1
                            if iVar15 == 0:
                                break
                if local_74[uVar14] == 0:
                    uVar14 = _u32(uVar14 - 1)
                if uVar14 > 1:
                    uVar14 = 2
                    c3neg = 1 if _sint32(local_74[3]) < 0 else 0
                    local_74[2] = _u32(local_74[2] + c3neg)
                    if local_74[2] < c3neg:
                        local_74[0] = 0
                        uVar14 = 1
                        if local_74[1] == 0xFFFFFFFF:
                            puVar5 = 1
                            while True:
                                puVar12 = puVar5 - 1
                                puVar5 -= 1
                                uVar14 = _u32(uVar14 - 1)
                                if local_74[puVar12] != 0xFFFFFFFF:
                                    break
                            if uVar14 == 0:
                                uVar14 = 1
                                param_4 = _u32(param_4 + 1)
                                local_74[1] = 0x80000000
                                pc = 0x0046AF54
                        if pc != 0x0046AF54:
                            local_74[uVar14] = _u32(local_74[uVar14] + 1)
                    elif local_74[2] == 0:
                        puVar5 = 2
                        while True:
                            puVar12 = puVar5 - 1
                            puVar5 -= 1
                            uVar14 = _u32(uVar14 - 1)
                            if local_74[puVar12] != 0:
                                break
            else:
                param_4 = _i16(0x47C5C6 + _u32(local_10) * 2) & 0xFFFFFFFF
                puVar5 = 0x47C3EC + _u32(local_10) * 8
                local_74[1] = _u32g(puVar5)
                local_74[2] = _u32g(puVar5 - 4)
                if local_74[2] == 0:
                    puVar5 = 2
                    while True:
                        puVar12 = puVar5 - 1
                        puVar5 -= 1
                        uVar14 = _u32(uVar14 - 1)
                        if local_74[puVar12] != 0:
                            break
            pc = 0x0046AF54


        # ==== 0x0046af54: bignum x bignum multiply ====================
        if pc == 0x0046AF54:
            iVar15 = _u32(_u32(uVar14 - 1) + param_5)
            local_1c = local_b4[param_5]
            local_c = local_74[uVar14]
            lo, hi = _mul32(local_b4[param_5], local_74[uVar14])
            uVar10 = hi
            local_14 = lo
            local_18 = hi
            local_f8[iVar15 + 1] = lo
            puVar5 = iVar15
            local_f8[iVar15] = hi
            if uVar14 != 1:
                local_18 = local_b4[param_5]
                local_c = _u32(uVar14 - 1)
                local_1c = _u32(uVar14 - 1)
                while True:
                    aiStack_140[iVar15 + 2] = 0
                    local_14 = local_74[local_c]
                    lo, hi = _mul32(local_18, local_74[local_c])
                    uVar6 = lo
                    local_20 = lo
                    local_28 = hi
                    uVar10 = local_f8[puVar5]
                    local_f8[puVar5] = _u32(uVar10 + uVar6)
                    iVar15 = _u32(iVar15 - 1)
                    puVar5 = iVar15
                    local_f8[puVar5] = _u32(
                        (1 if _u32(uVar10 + uVar6) < uVar6 else 0)
                        + local_28)
                    local_c = _u32(local_c - 1)
                    local_1c = _u32(local_1c - 1)
                    if local_1c == 0:
                        break
            aiStack_140[iVar15 + 2] = 0
            while True:
                iVar8 = _u32(iVar15 - 1)
                if _sint32(iVar8) < 0:
                    break
                aiStack_140[iVar15 + 1] = 0
                local_f8[iVar8] = 0
                iVar15 = iVar8
            local_20 = _u32(param_5 - 1)
            if local_20 != 0:
                local_c = local_20
                local_14 = _u32(uVar14 + local_20)
                local_1c = _u32(uVar14 + local_20)
                while True:
                    if uVar14 != 0:
                        puVar5 = uVar14
                        local_18 = uVar14
                        puVar12 = local_14
                        piVar16 = local_1c
                        while True:
                            local_10 = local_b4[local_c]
                            local_28 = local_74[puVar5]
                            l = (local_b4[local_c] & 0xFFFFFFFF) *                                 (local_74[puVar5] & 0xFFFFFFFF)
                            local_b8 = _u32(l)
                            # CONCAT44 into local_30 is a dead spill in the
                            # pseudocode; the dword math below is exact.
                            uVar10 = local_f8[puVar12]
                            local_f8[puVar12] = _u32(l + uVar10)
                            uVar10 = _u32(l + uVar10 >> 32)
                            uVar6 = _u32(local_f8[puVar12 - 1] + uVar10)
                            local_f8[puVar12 - 1] = uVar6
                            puVar5 = _u32(puVar5 - 1)
                            aiStack_140[piVar16] = _u32(
                                aiStack_140[piVar16]
                                + (1 if uVar6 < uVar10 else 0))
                            puVar12 = _u32(puVar12 - 1)
                            piVar16 = _u32(piVar16 - 1)
                            local_18 = _u32(local_18 - 1)
                            if local_18 == 0:
                                break
                    local_20 = _u32(local_20 - 1)
                    local_c = _u32(local_c - 1)
                    local_1c = _u32(local_1c - 1)
                    local_14 = _u32(local_14 - 1)
                    if local_20 == 0:
                        break
            param_5 = _u32(param_5 + uVar14)
            param_2 = _u32(param_2 + param_4)
            uVar14 = 0
            puVar5 = param_5
            local_b4[param_5] = local_f8[param_5]
            uVar10 = param_5
            while True:
                uVar6 = _u32(uVar10 - 1)
                if uVar6 == 0:
                    break
                iVar15 = aiStack_140[uVar10 + 1]
                uVar10b = _u32(local_f8[uVar6] + uVar14 + iVar15)
                local_b4[uVar6] = uVar10b
                uVar14 = (1
                          if uVar10b < _u32(uVar14 + iVar15)
                          else 0)
                uVar10 = uVar6
            if local_b4[param_5] == 0:
                while True:
                    puVar12 = puVar5 - 1
                    puVar5 -= 1
                    param_5 = _u32(param_5 - 1)
                    if local_b4[puVar12] != 0:
                        break
            if _sint32(local_b4[1]) > 0:
                param_2 = _u32(param_2 - 1)
                local_b4[1] = _u32(local_b4[1] << 1)
                if param_5 > 1:
                    puVar5 = 2
                    iVar15 = _u32(param_5 - 1)
                    while True:
                        local_b4[puVar5 - 1] = _u32(
                            local_b4[puVar5 - 1]
                            | _shr32(local_b4[puVar5], 0x1F))
                        local_b4[puVar5] = _u32(local_b4[puVar5] << 1)
                        puVar5 += 1
                        iVar15 -= 1
                        if iVar15 == 0:
                            break
            if local_b4[param_5] == 0:
                param_5 = _u32(param_5 - 1)
            pc = 0x0046B18C

        # ==== 0x0046b18c: sticky-bit rounding to 53 bits =============
        if pc == 0x0046B18C:
            if (param_3 & 0x400000) == 0:
                uVar14 = _u32(param_2 + 0x432)
                if _sint32(uVar14) < 0x36:
                    if _sint32(uVar14) < 0:
                        pc = 0x0046B36F
                else:
                    uVar14 = 0x35
                if pc != 0x0046B36F:
                    uVar6 = 1 if (uVar14 & 0x1F) != 0 else 0
                    uVar10 = _u32(uVar6 + _sar32(uVar14, 5))
                    if uVar10 <= param_5:
                        if uVar6 == 0:
                            param_5 = (1 if _sint32(local_b4[uVar10 + 1]) < 0
                                       else 0)
                        else:
                            param_5 = _u32(
                                1 << ((0x1F - (uVar14 & 0x1F)) & 0x1F))
                        if uVar10 == 0:
                            param_2 = _u32(param_2 + param_5)
                            local_b4[1] = _u32(param_5 << 0x1F)
                        else:
                            puVar5 = uVar10
                            uVar14 = _u32(local_b4[uVar10] + param_5)
                            local_b4[uVar10] = uVar14
                            if uVar14 < param_5:
                                param_5 = _u32(uVar10 - 1)
                                local_b4[0] = 0
                                puVar5 = param_5
                                uVar14 = local_b4[param_5]
                                while uVar14 == 0xFFFFFFFF:
                                    puVar12 = puVar5 - 1
                                    puVar5 -= 1
                                    param_5 = _u32(param_5 - 1)
                                    uVar14 = local_b4[puVar12]
                                if param_5 == 0:
                                    param_5 = 1
                                    param_2 = _u32(param_2 + 1)
                                    local_b4[1] = 0x80000000
                                else:
                                    local_b4[param_5] = _u32(
                                        local_b4[param_5] + 1)
                            else:
                                if uVar6 != 0:
                                    local_b4[uVar10] = _u32(
                                        _u32(~_u32(param_5 * 2 - 1))
                                        & uVar14)
                                uVar14 = local_b4[uVar10]
                                param_5 = uVar10
                                while uVar14 == 0:
                                    puVar12 = puVar5 - 1
                                    puVar5 -= 1
                                    param_5 = _u32(param_5 - 1)
                                    uVar14 = local_b4[puVar12]
            if pc != 0x0046B36F:
                pc = 0x0046B264

        # ==== 0x0046b264: exponent range check + double assembly ======
        if pc == 0x0046B264:
            if _sint32(param_2) < 0x401:
                if _sint32(param_2) < -0x3FD:
                    if (_sint32(param_2) < -0x431
                            or (param_3 & 0x10000000) != 0):
                        pc = 0x0046B36F
                    else:
                        if (param_3 & 0x4000) != 0:
                            local_8 |= 0x9000000
                if pc != 0x0046B36F:
                    # ~-(uint)(param_5 < 2) & local_b4[2]
                    uVar14 = (_u32(~_u32(-(1 if param_5 < 2 else 0)))
                              & local_b4[2])
                    if _sint32(param_2) < -0x3FD:
                        iVar15 = _u32(-param_2 + -0x3F2)
                        if _sint32(iVar15) < 0x20:
                            bVar7 = iVar15 & 0xFF
                            uVar14 = _u32(
                                _u32(local_b4[1] << ((0x20 - bVar7) & 0x1F))
                                | _shr32(uVar14, bVar7))
                            uVar10 = _shr32(local_b4[1], bVar7)
                        else:
                            uVar14 = _shr32(
                                local_b4[1], _u32(-param_2 - 0x12) & 0x1F)
                            uVar10 = 0
                    else:
                        uVar14 = _u32(_shr32(uVar14, 0x0B)
                                      | _u32(local_b4[1] << 0x15))
                        uVar10 = _u32(
                            _u32((param_2 + 0x3FE) * 0x100000)
                            | _shr32(local_b4[1], 0x0B) & 0xFFFFF)
                    if (local_8 & 8) != 0:
                        uVar10 |= 0x80000000
                    local_30 = _f64_from_dwords(uVar14, uVar10)
                    fVar20 = local_30
                    pc = 0x0046B3B9
            else:
                pc = 0x0046B36F

        # ==== direct conversion (implicit else of the line-583 if) ====
        if pc == 'AAE9_DIRECT':
            uVar14 = (_u32(~_u32(-(1 if param_5 < 2 else 0)))
                      & local_b4[2])
            if _sint32(param_2) < -0x3FD:
                iVar15 = _u32(-param_2 + -0x3F2)
                if _sint32(iVar15) < 0x20:
                    bVar7 = iVar15 & 0xFF
                    uVar14 = _u32(
                        _u32(local_b4[1] << ((0x20 - bVar7) & 0x1F))
                        | _shr32(uVar14, bVar7))
                    uVar10 = _shr32(local_b4[1], bVar7)
                else:
                    uVar14 = _shr32(local_b4[1],
                                    _u32(-param_2 - 0x12) & 0x1F)
                    uVar10 = 0
            else:
                uVar14 = _u32(_shr32(uVar14, 0x0B)
                              | _u32(local_b4[1] << 0x15))
                uVar10 = _u32(
                    _u32((param_2 + 0x3FE) * 0x100000)
                    | _shr32(local_b4[1], 0x0B) & 0xFFFFF)
            local_30 = _f64_from_dwords(uVar14, uVar10)
            fVar20 = local_30
            pc = 'AAE9_TAIL'

        # ==== 0x0046aae9 tail: final scale + sign ====================
        if pc == 'AAE9_TAIL':
            if _sint32(local_10) < 0:
                # FDIV by 10**-local_10; UNRESOLVED (2): 80-bit
                fVar20 = fVar20 / _f64(0x47C980 + _u32(local_10 * -8))
                local_30 = fVar20            # LAB_0046ab12
            elif _sint32(local_10) > 0:
                fVar20 = fVar20 * _f64(0x47C980 + _u32(local_10 * 8))
                local_30 = fVar20
                if local_14 != 0:
                    fVar20 = fVar20 * _f64(0x47C980 + _u32(local_14 * 8))
                    local_30 = fVar20        # LAB_0046ab12
            if (local_8 & 8) != 0:
                fVar20 = -local_30
            pc = 0x0046B3B9

        # ==== 0x0046b36f: overflow / underflow ========================
        if pc == 0x0046B36F:
            if (local_8 & 0x80) == 0:
                dVar4 = _f64(0x47CD08)           # +inf
                if (local_8 & 8) != 0:
                    dVar4 = _f64(0x47CD10)       # -inf
                fVar20 = dVar4
                if (param_3 & 0x2000) != 0:
                    local_8 |= 0x8000000
            else:
                dVar4 = _f64(0x47CCE8)           # +0.0
                if (local_8 & 8) != 0:
                    dVar4 = _f64(0x47CCF0)       # -0.0
                fVar20 = dVar4
                if (param_3 & 0x4000) != 0:
                    local_8 |= 0x9000000
            pc = 0x0046B3B9

        # ==== 0x0046b3b9: epilogue ====================================
        if pc == 0x0046B3B9:
            if param_6 is not None:
                if (param_3 & 0x40000) == 0:
                    local_34 = param_1
                # native MOV [param_6], local_34: the polished callers
                # pass {"value": ...} pass-by-reference cells.
                if isinstance(param_6, dict):
                    param_6["value"] = local_34
                else:
                    param_6[0] = local_34
            if param_7 is not None:
                # native MOV [param_7], local_8 >> 24
                if isinstance(param_7, dict):
                    param_7["value"] = _shr32(local_8, 0x18)
                else:
                    param_7[0] = _shr32(local_8, 0x18)
            break

    return fVar20


FUN_0046a250 = parse_decimal_string_to_double
