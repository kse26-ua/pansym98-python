"""format_double_to_string (0x00467f60..0x0046a242) -- literal Python translation.

Native signature (Ghidra):
    char * FUN_00467f60(uint param_1, uint param_2, uint param_3, int param_4,
                        uint param_5, char *param_6, int *param_7, int *param_8,
                        int *param_9, int *param_10, undefined4 *param_11)
Callers: 0x00462270
Callees: -
Globals touched:
    0x0047bf34..0x0047cc60: constant tables (64-bit powers of ten as dword
        pairs, ushort index tables, short exponent tables). Embedded verbatim
        below as _IMG (3372 bytes from the binary image).
    0x0048a078: "NaN"      (PTR_DAT_0048a078)
    0x0048a07c: "Infinity" (s_Infinity_0048a07c)
UNRESOLVED:
    (1) The machine-level loop nesting around the rescale block
        (LAB_00468443) and the digit-phase back edges (asm JMP/JNZ
        0x00469e38, JMP 0x00469ee8) is rendered by Ghidra as an outer
        `do {} while (true)` with an inner `while (iVar8 < 1)`. The
        translation follows the PSEUDOCODE structure literally; after the
        68443 rescale block it sets iVar8 = -local_94 and continues the
        inner loop. Every loop exit is one of the explicit label gotos.
    (2) The x87 FLD/FMUL chain (asm 0x00468311..0x00468359) computes in
        80-bit extended precision and stores a double (FSTP). Python
        binary64 floats are used for the three multiply steps; the
        80-bit-vs-64-bit intermediate rounding difference is marked here.
    (3) `local_200[0]` is read (pseudocode line 697 and 883) without any
        initializing store visible in the pseudocode. Per the asm it
        aliases the [EBP+0x2c] scratch dword which is loaded from
        [EBP-0x1fc] (a spill slot in the auStack_210 area) before the
        MUL; the exact Ghidra stack mapping of that slot is inconsistent
        and it is modelled as a zero-initialized array here.
    (4) `local_78[0]` (pseudocode line 1476) aliases `local_88[4]` in
        Ghidra's stack layout (local_88[4..15] == local_78[0..11]); the
        translation uses local_88[4] there.

Modelling:
- param_6 is a mutable byte buffer (list of ints); char pointers are
  integer offsets into it.
- The big stack frame is a set of Python lists named exactly as Ghidra
  declared them.
- param_10 (int*) receives the early "kind code" stores (*param_10 = ...);
  the same stack slot is later reused as scratch / the output cursor.
  The translation uses `err_out` for the stores and `cur` for the cursor.


Moved from the flat ``port_sync/FUN_00467f60.py`` to
``pansym/runtime/forrtl/format_double_to_string.py`` (deep-refactor step 15,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_00467f60.py``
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
    "1f7bac7fc002c002c002c002"
)


def _u32(x: int) -> int:
    return x & 0xFFFFFFFF


def _sint32(x: int) -> int:
    x &= 0xFFFFFFFF
    return x - 0x100000000 if x & 0x80000000 else x


def _sar32(x: int, n: int) -> int:
    x &= 0xFFFFFFFF
    if x & 0x80000000:
        x -= 0x100000000
    return (x >> n) & 0xFFFFFFFF


def _mul32(a: int, b: int):
    """32x32 -> 64 unsigned multiply (MUL); returns (lo, hi)."""
    p = (a & 0xFFFFFFFF) * (b & 0xFFFFFFFF)
    return p & 0xFFFFFFFF, (p >> 32) & 0xFFFFFFFF


def _wrap(a: int) -> int:
    # native ModRM address arithmetic wraps mod 2**32
    return 0x47BF34 + _u32(a - 0x47BF34)


def _bytes_at(a: int, n: int) -> bytes:
    """n bytes at image address `a`: the embedded _IMG slice covers
    0x47BF34..0x47CC60; reads past the slice fall back to the shared
    image arena (the truncated slice cut the 0x47CC5A power table)."""
    off = _wrap(a) - 0x47BF34
    if 0 <= off and off + n <= len(_IMG):
        return _IMG[off:off + n]
    from pansym.native.arena import image_arena
    ar = image_arena()
    aa = _wrap(a)
    return bytes(ar.get((aa + k) & 0xFFFFFFFF, 0) & 0xFF for k in range(n))


def _u16(a: int) -> int:
    return struct.unpack('<H', _bytes_at(a, 2))[0]


def _i16(a: int) -> int:
    v = _u16(a)
    return v - 0x10000 if v & 0x8000 else v


def _u32g(a: int) -> int:
    return struct.unpack('<I', _bytes_at(a, 4))[0]


def _f64(a: int) -> float:
    return struct.unpack('<d', _bytes_at(a, 8))[0]


def _f64_from_dwords(lo: int, hi: int) -> float:
    """CONCAT44(hi, lo) as an IEEE double (bit-exact)."""
    return struct.unpack('<d', struct.pack('<II', lo & 0xFFFFFFFF, hi & 0xFFFFFFFF))[0]


S_INFINITY_0048A07C = "Infinity"
S_NAN_0048A078 = "NaN"


def _finish(buf: list, cur: int, local_14: int, param_7, param_8, param_11,
            uVar10: int) -> int:
    # LAB_0046a215:
    buf[cur] = 0  # *(char *)param_10 = '0'
    if param_7 is not None:
        param_7[0] = local_14
    if param_8 is not None:
        param_8[0] = cur
    if param_11 is not None:
        param_11[0] = uVar10
    return local_14


def _emit_zero_padding(buf: list, param_3: int, param_4: int, param_5: int,
                       param_9: list, param_7, param_8, param_11,
                       local_30_init=None) -> int:
    # LAB_0046a12f:
    if (param_5 & 0x80) == 0:
        local_30 = local_30_init
        if (param_5 & 2) != 0:
            local_30 = param_4 + 1
            if param_3 < local_30:
                local_30 = param_3
            elif local_30 < 1:
                return _emit_single_zero(buf, param_9, param_7, param_8, param_11)
    else:
        local_30 = 1
    cur = 0
    if local_30:
        uVar7 = local_30 >> 2
        pcVar14 = 0
        while uVar7 != 0:
            uVar7 -= 1
            buf[pcVar14:pcVar14 + 4] = b"0000"
            pcVar14 += 4
        for _ in range(local_30 & 3):
            buf[pcVar14] = 0x30
            pcVar14 += 1
        cur = pcVar14
    uVar10 = 0
    param_9[0] = 1
    if (param_5 & 0x40000000) != 0:
        uVar10 = 0xB
    return _finish(buf, cur, 0, param_7, param_8, param_11, uVar10)


def _emit_single_zero(buf: list, param_9: list, param_7, param_8, param_11) -> int:
    # LAB_0046a15a:
    buf[0] = 0x30
    cur = 1
    param_9[0] = 1
    uVar10 = 6
    return _finish(buf, cur, 0, param_7, param_8, param_11, uVar10)


def _rescale_68443(V: SimpleNamespace) -> None:
    """LAB_00468443 rescale block (pseudocode lines 427-1740), as a unit.

    V is a SimpleNamespace carrying the locals. The binary contains ONE copy
    of this code; it is reachable both from the range check (pseudocode
    line 208) and from the rounding analysis (line 425).
    """
    V.local_1d0 = [0] * 20  # digit bigint slots (uninit stack in native)
    V.uVar7 = V.local_94
    local_44 = V.param_1
    local_40 = V.uVar16
    uVar13 = (V.uVar16 >> 0x14) & 0x7FF
    if uVar13 == 0:
        if V.uVar16 == 0:
            V.local_1d0[2] = 0
            iVar8 = 0
            V.local_1d0[1] = V.param_1
            while 0 < _sint32(V.local_1d0[1]):
                V.local_1d0[1] = _u32(V.local_1d0[1] << 1)
                iVar8 += 1
            uVar13 = -iVar8 - 0x14
        else:
            iVar8 = 0
            V.local_1d0[1] = _u32(V.param_2 << 0xC)
            while 0 < _sint32(V.local_1d0[1]):
                V.local_1d0[1] = _u32(V.local_1d0[1] << 1)
                iVar8 += 1
            bVar11 = (iVar8 + 0xC) & 0xFF
            uVar13 = -iVar8
            V.local_1d0[1] = _u32(V.local_1d0[1] | (V.param_1 >> ((0x20 - bVar11) & 0x1F)))
            V.local_1d0[2] = _u32(V.param_1 << (bVar11 & 0x1F))
    else:
        V.local_1d0[1] = _u32(_u32(V.uVar16 | 0xFFF00000) << 0xB) | (V.param_1 >> 0x15)
        V.local_1d0[2] = _u32(V.param_1 << 0xB)
    V.local_34 = uVar13 - 0x3FE
    V.local_24 = (1 if V.local_1d0[2] != 0 else 0) + 1
    V.local_14 = V.local_94  # (char *)local_94 (cursor slot reused as scratch)
    if V.local_28 == 0x40:
        uVar13 = 2
        if (V.local_94 < -0x2F) or (0x2F < V.local_94):
            if V.local_94 < 0:
                iVar8 = ((-(V.local_94) & 0xFFFFFFFF) >> 3)
                if (_u16(0x47C6C0 + iVar8 * 2) >> 5) < -(V.local_94):
                    iVar8 += 1
                uVar20 = _u16(0x47C6C0 + iVar8 * 2) & 0x1F
                uVar19 = _u16(0x47C6C0 + iVar8 * 2) >> 5
                V.local_3c = _i16(0x47C6A0 + uVar20 * 2)
                puVar17 = 0
                puVar9 = 2
                V.auStack_210 = [0] * 8
                while True:
                    puVar17 += 1
                    V.auStack_210[puVar17] = _u32g(0x47C62C + uVar20 * 8 - (2 - puVar17) * 4)
                    puVar9 -= 1
                    if puVar9 == 0:
                        break
            else:
                iVar8 = _sar32(V.local_94, 3)
                if (_u16(0x47C7AE + iVar8 * 2) >> 5) <= V.local_94:
                    iVar8 += 1
                uVar20 = _u16(0x47C7AC + iVar8 * 2) & 0x1F
                uVar19 = -(_u16(0x47C7AC + iVar8 * 2) >> 5)
                V.local_3c = _i16(0x47C790 + uVar20 * 2)
                puVar17 = 0
                puVar9 = 2
                V.auStack_210 = [0] * 8
                while True:
                    puVar17 += 1
                    V.auStack_210[puVar17] = _u32g(0x47C72C + uVar20 * 8 - (2 - puVar17) * 4)
                    puVar9 -= 1
                    if puVar9 == 0:
                        break
            sVar3 = _i16(0x47C5C6 + _u32(uVar19 + V.uVar7) * 2)
            puVar17 = 0
            puVar9 = 2
            V.local_88 = [0] * 16
            while True:
                puVar17 += 1
                V.local_88[puVar17] = _u32g(0x47C3EC + _u32(uVar19 + V.uVar7) * 8 - (2 - puVar17) * 4)
                puVar9 -= 1
                if puVar9 == 0:
                    break
            uVar7 = uVar13
            if V.local_88[2] == 0:
                puVar9 = 2
                while True:
                    puVar17 = puVar9 - 1
                    puVar9 -= 1
                    uVar7 -= 1
                    if V.local_88[puVar17] != 0:
                        break
            uVar13 = V.local_88[uVar7]
            iVar8 = uVar7 + 1
            lo, hi = _mul32(uVar13, V.auStack_210[2])
            V.auStack_250 = [0] * 20
            V.auStack_250[uVar7 + 2] = lo
            uVar19 = V.auStack_210[1]
            V.auStack_250[iVar8] = hi
            V.aiStack_494 = [0] * 20
            V.aiStack_494[uVar7 + 2] = 0
            lo, hi = _mul32(uVar13, uVar19)
            uVar19 = lo
            local_12c = hi
            uVar13 = V.auStack_250[iVar8]
            V.aiStack_494[iVar8] = 0
            V.auStack_250[iVar8] = _u32(uVar13 + uVar19)
            V.auStack_250[uVar7] = (1 if _u32(uVar13 + uVar19) < uVar19 else 0) + local_12c
            uVar13 = uVar7
            while True:
                uVar19 = uVar13 - 1
                if -1 < _sint32(uVar19):
                    V.aiStack_494[uVar13] = 0
                    V.auStack_250[uVar19] = 0
                    uVar13 = uVar19
                else:
                    break
            V.local_14 = uVar7 - 1
            while V.local_14 != 0:
                puVar9 = 2
                iVar15 = 2
                iVar8 = V.local_14 * 4
                local_8 = V.local_14
                while True:
                    lo, hi = _mul32(V.local_88[local_8], V.auStack_210[puVar9])
                    uVar13 = lo
                    local_13c = hi
                    uVar19 = _u32(V.auStack_250[(iVar8 >> 2) + 2] + uVar13)
                    V.auStack_250[(iVar8 >> 2) + 2] = uVar19
                    uVar13 = (1 if uVar19 < uVar13 else 0) + local_13c
                    uVar19 = _u32(V.auStack_250[(iVar8 >> 2) + 1] + uVar13)
                    V.auStack_250[(iVar8 >> 2) + 1] = uVar19
                    puVar9 -= 1
                    V.aiStack_494[(iVar8 >> 2) + 1] = _u32(
                        V.aiStack_494[(iVar8 >> 2) + 1] + (1 if uVar19 < uVar13 else 0))
                    iVar8 -= 4
                    iVar15 -= 1
                    if iVar15 == 0:
                        break
                V.local_14 -= 1
            uVar13 = uVar7 + 2
            V.param_10_i = sVar3 + V.local_3c
            puVar9 = uVar13
            V.local_88[uVar13] = V.auStack_250[uVar7 + 2]
            uVar19 = 0
            iVar8 = uVar7 + 1
            while iVar8 != 0:
                iVar15 = V.aiStack_494[iVar8 + 1]
                uVar7b = _u32(V.auStack_250[iVar8] + uVar19 + iVar15)
                V.local_88[iVar8] = uVar7b
                uVar19 = 1 if uVar7b < _u32(uVar19 + iVar15) else 0
                iVar8 -= 1
            if V.local_88[puVar9] == 0:
                while True:
                    puVar17 = puVar9 - 1
                    puVar9 -= 1
                    uVar13 -= 1
                    if V.local_88[puVar17] != 0:
                        break
            if 0 < _sint32(V.local_88[1]):
                V.param_10_i -= 1
                V.local_88[1] = _u32(V.local_88[1] << 1)
                if 1 < uVar13:
                    puVar9 = 2
                    iVar8 = uVar13 - 1
                    while True:
                        V.local_88[puVar9 - 1] = _u32(V.local_88[puVar9 - 1] |
                                                      (V.local_88[puVar9] >> 0x1F))
                        V.local_88[puVar9] = _u32(V.local_88[puVar9] << 1)
                        puVar9 += 1
                        iVar8 -= 1
                        if iVar8 == 0:
                            break
            if V.local_88[uVar13] == 0:
                uVar13 -= 1
            if 1 < uVar13:
                uVar13 = 2
                V.local_88[2] = _u32(V.local_88[2] + (1 if _sint32(V.local_88[3]) < 0 else 0))
                if V.local_88[2] < (1 if _sint32(V.local_88[3]) < 0 else 0):
                    V.local_88[0] = 0
                    uVar13 = 1
                    if V.local_88[1] == 0xFFFFFFFF:
                        puVar9 = 1
                        while True:
                            puVar17 = puVar9 - 1
                            puVar9 -= 1
                            uVar13 -= 1
                            if V.local_88[puVar17] != 0xFFFFFFFF:
                                break
                        V.local_88[uVar13] = _u32(V.local_88[uVar13] + 1)  # LAB_00469ba3
                    else:
                        V.local_88[uVar13] = _u32(V.local_88[uVar13] + 1)  # LAB_00469ba3
                elif V.local_88[2] == 0:
                    puVar9 = 2
                    while True:
                        puVar17 = puVar9 - 1
                        puVar9 -= 1
                        uVar13 -= 1
                        if V.local_88[puVar17] != 0:
                            break
        else:
            # asm uses ESI == 2 as the word counter here (Ghidra renders it
            # as uVar13, which aliases the register in this region)
            uVar13 = 2
            V.param_10_i = _i16(0x47C5C6 + _u32(V.local_94) * 2)
            puVar17 = 0
            puVar9 = 2
            V.local_88 = [0] * 16
            while True:
                puVar17 += 1
                V.local_88[puVar17] = _u32g(0x47C3EC + _u32(V.local_94) * 8 - (2 - puVar17) * 4)
                puVar9 -= 1
                if puVar9 == 0:
                    break
            if V.local_88[2] == 0:
                puVar9 = 2
                while True:
                    puVar17 = puVar9 - 1
                    puVar9 -= 1
                    uVar13 -= 1
                    if V.local_88[puVar17] != 0:
                        break
    else:
        _rescale_powers(V)
        uVar13 = V.uVar13_out
    # final multiply: local_1d0 * local_88 accumulate into local_1d0 (lines 1636-1740)
    V.local_10 = V.local_88[uVar13]
    uVar7 = V.local_1d0[V.local_24]
    V.local_1c = uVar13 + V.local_24
    iVar8 = V.local_1c - 1
    lo, hi = _mul32(uVar7, V.local_88[uVar13])
    V.auStack_290 = [0] * 24
    V.auStack_290[V.local_1c] = lo
    puVar9 = iVar8
    V.auStack_290[iVar8] = hi
    V.local_8 = uVar13 - 1
    if V.local_8 != 0:
        V.local_18 = uVar7
        puVar17 = V.local_8
        while True:
            V.aiStack_5d0 = [0] * 24
            V.aiStack_5d0[iVar8] = 0
            lo, hi = _mul32(uVar7, V.local_88[puVar17])
            uVar19 = lo
            V.local_114 = hi
            uVar7b = V.auStack_290[puVar9]
            V.auStack_290[puVar9] = _u32(uVar7b + uVar19)
            puVar17 -= 1
            iVar8 -= 1
            puVar9 = iVar8
            V.auStack_290[iVar8] = (1 if _u32(uVar7b + uVar19) < uVar19 else 0) + V.local_114
            V.local_8 -= 1
            if V.local_8 == 0:
                break
    V.aiStack_5d0[iVar8] = 0
    while True:
        iVar8 -= 1
        if -1 < iVar8:
            V.aiStack_5d0[iVar8] = 0
            V.auStack_290[iVar8] = 0
        else:
            break
    V.local_24 -= 1
    if V.local_24 != 0:
        V.local_c = V.local_24
        V.local_14 = (V.local_24 + uVar13) - 2
        while True:
            if uVar13 != 0:
                puVar9 = uVar13
                uVar7 = uVar13
                while True:
                    lo, hi = _mul32(V.local_1d0[V.local_c], V.local_88[puVar9])
                    uVar19 = lo
                    V.local_8c = hi
                    uVar20 = _u32(V.auStack_290[V.local_14 + 2] + uVar19)
                    V.auStack_290[V.local_14 + 2] = uVar20
                    uVar19 = (1 if uVar20 < uVar19 else 0) + V.local_8c
                    uVar20 = _u32(V.auStack_290[V.local_14 + 1] + uVar19)
                    V.auStack_290[V.local_14 + 1] = uVar20
                    puVar9 -= 1
                    V.aiStack_5d0[V.local_14] = _u32(
                        V.aiStack_5d0[V.local_14] + (1 if uVar20 < uVar19 else 0))
                    V.local_14 -= 1
                    uVar7 -= 1
                    if uVar7 == 0:
                        break
            V.local_c -= 1
            V.local_24 -= 1
            V.local_14 -= 1
            if V.local_24 == 0:
                break
    iVar8 = _u32(V.local_34 + V.param_10_i)
    puVar17 = V.local_1c
    V.local_1d0[V.local_1c] = V.auStack_290[V.local_1c]
    uVar7 = 0
    puVar9 = V.local_1c
    while True:
        puVar9 -= 1
        if puVar9 == 0:
            break
        uVar13 = _u32(V.auStack_290[puVar9] + uVar7 + V.aiStack_5d0[puVar9])
        V.local_1d0[puVar9] = uVar13
        uVar7 = 1 if uVar13 < _u32(uVar7 + V.aiStack_5d0[puVar9]) else 0
    puVar9 = V.local_1c
    if V.local_1d0[V.local_1c] == 0:
        while True:
            puVar1 = puVar17 - 1
            puVar17 -= 1
            puVar9 -= 1
            if V.local_1d0[puVar1] != 0:
                break
    if 0 < _sint32(V.local_1d0[1]):
        iVar8 -= 1
        V.local_1d0[1] = _u32(V.local_1d0[1] << 1)
        if 1 < puVar9:
            puVar17 = 2
            iVar15 = puVar9 - 1
            while True:
                V.local_1d0[puVar17 - 1] = _u32(V.local_1d0[puVar17 - 1] |
                                                (V.local_1d0[puVar17] >> 0x1F))
                V.local_1d0[puVar17] = _u32(V.local_1d0[puVar17] << 1)
                puVar17 += 1
                iVar15 -= 1
                if iVar15 == 0:
                    break
    if V.local_1d0[puVar9] == 0:
        puVar9 -= 1
    V.puVar9_out = puVar9
    V.iVar8_out = iVar8


def _rescale_powers(V: SimpleNamespace) -> None:
    """local_28 != 0x40 branch of LAB_00468443 (pseudocode lines 659-1635)."""
    V.uVar7 = 0
    V.param_10_i = 0
    V.local_38 = 4
    V.local_200 = [0] * 12  # UNRESOLVED (3): zero-initialized model
    if V.local_94 < -0x216:
        V.local_c = 0x1000
        V.local_1c = 0x47BF9C
        V.local_48 = 0x47BFA6
        while True:
            if _sint32(V.local_14) <= -_sint32(V.local_c):
                V.local_14 = _u32(V.local_14 + V.local_c)
                if V.uVar7 == 0:
                    V.uVar7 = 4
                    V.local_20 = _i16(V.local_48)
                    V.local_e8 = [0] * 24
                    puVar17 = 0
                    iVar8 = 4
                    while True:
                        puVar17 += 1
                        V.local_e8[puVar17] = _u32g(V.local_1c - (4 - puVar17) * 4)
                        iVar8 -= 1
                        if iVar8 == 0:
                            break
                else:
                    V.local_3c = _i16(V.local_48)
                    V.auStack_210 = [0] * 8
                    puVar17 = 0
                    iVar8 = 4
                    while True:
                        puVar17 += 1
                        V.auStack_210[puVar17] = _u32g(V.local_1c - (4 - puVar17) * 4)
                        iVar8 -= 1
                        if iVar8 == 0:
                            break
                    local_8 = V.local_e8[V.uVar7]
                    lo, hi = _mul32(local_8, V.local_200[0])
                    V.auStack_3d0 = [0] * 24
                    V.auStack_3d0[V.uVar7 + 4] = lo
                    puVar17 = V.uVar7 + 3
                    V.auStack_3d0[puVar17] = hi
                    V.local_18 = local_8
                    iVar8 = V.uVar7 + 3
                    V.aiStack_410 = [0] * 24
                    V.param_10_i = 3
                    while True:
                        iVar15 = iVar8
                        V.aiStack_410[iVar15] = 0
                        local_8 = V.auStack_210[3]
                        lo, hi = _mul32(V.local_18, V.auStack_210[3])
                        uVar19 = lo
                        V.local_f8 = hi
                        uVar13 = V.auStack_3d0[puVar17]
                        V.auStack_3d0[puVar17] = _u32(uVar13 + uVar19)
                        V.auStack_210.pop(3)
                        V.auStack_210.insert(0, 0)
                        iVar8 = iVar15 - 1
                        puVar17 = iVar8
                        V.auStack_3d0[puVar17] = (1 if _u32(uVar13 + uVar19) < uVar19 else 0) + V.local_f8
                        V.param_10_i -= 1
                        if V.param_10_i == 0:
                            break
                    V.aiStack_410[iVar8] = 0
                    iVar15 -= 2
                    while -1 < iVar15:
                        V.aiStack_410[iVar15] = 0
                        V.auStack_3d0[iVar15] = 0
                        iVar15 -= 1
                    uVar13 = V.uVar7
                    while True:
                        uVar13 -= 1
                        if uVar13 == 0:
                            break
                        puVar9w = 0
                        iVar15 = 4
                        iVar8 = uVar13 * 4
                        local_8 = uVar13
                        while True:
                            V.local_10 = V.local_e8[local_8]
                            lo, hi = _mul32(V.local_e8[local_8], V.local_200[puVar9w])
                            uVar19 = lo
                            V.local_16c = hi
                            uVar20 = _u32(V.auStack_3d0[(iVar8 >> 2) + 4] + uVar19)
                            V.auStack_3d0[(iVar8 >> 2) + 4] = uVar20
                            uVar19 = (1 if uVar20 < uVar19 else 0) + V.local_16c
                            uVar20 = _u32(V.auStack_3d0[(iVar8 >> 2) + 3] + uVar19)
                            iVar4 = V.aiStack_410[(iVar8 >> 2) + 2]
                            V.auStack_3d0[(iVar8 >> 2) + 3] = uVar20
                            puVar9w += 1
                            V.aiStack_410[(iVar8 >> 2) + 2] = _u32(
                                iVar4 + (1 if uVar20 < uVar19 else 0))
                            iVar8 -= 4
                            iVar15 -= 1
                            if iVar15 == 0:
                                break
                    uVar19 = V.uVar7 + 4
                    V.local_20 += V.local_3c
                    puVar9x = uVar19
                    V.local_e8[uVar19] = V.auStack_3d0[V.uVar7 + 4]
                    uVar13c = 0
                    iVar8 = V.uVar7 + 3
                    while iVar8 != 0:
                        uVar7b = _u32(V.auStack_3d0[iVar8] + uVar13c + V.aiStack_410[iVar8])
                        V.local_e8[iVar8] = uVar7b
                        uVar13c = 1 if uVar7b < _u32(uVar13c + V.aiStack_410[iVar8]) else 0
                        iVar8 -= 1
                    V.uVar7 = uVar19
                    if V.local_e8[puVar9x] == 0:
                        while True:
                            puVar17 = puVar9x - 1
                            puVar9x -= 1
                            V.uVar7 -= 1
                            if V.local_e8[puVar17] != 0:
                                break
                    if 0 < _sint32(V.local_e8[1]):
                        V.local_e8[1] = _u32(V.local_e8[1] << 1)
                        V.local_20 -= 1
                        if 1 < V.uVar7:
                            puVar9y = 2
                            iVar8 = V.uVar7 - 1
                            while True:
                                V.local_e8[puVar9y - 1] = _u32(V.local_e8[puVar9y - 1] |
                                                               (V.local_e8[puVar9y] >> 0x1F))
                                V.local_e8[puVar9y] = _u32(V.local_e8[puVar9y] << 1)
                                puVar9y += 1
                                iVar8 -= 1
                                if iVar8 == 0:
                                    break
                    if V.local_e8[V.uVar7] == 0:
                        V.uVar7 -= 1
                    uVar13 = 1 if (V.local_28 & 0x1F) != 0 else 0
                    uVar19 = (V.local_28 >> 5) + uVar13
                    if uVar19 <= V.uVar7:
                        if uVar13 == 0:
                            V.uVar7 = 1 if _sint32(V.local_e8[uVar19 + 1]) < 0 else 0
                        else:
                            V.uVar7 = _u32(1 << ((0x1F - (V.local_28 & 0x1F)) & 0x1F))
                        if uVar19 == 0:
                            V.local_20 += V.uVar7
                            V.local_e8[1] = _u32(V.uVar7 << 0x1F)
                        else:
                            puVar9z = uVar19
                            uVar20 = _u32(V.local_e8[uVar19] + V.uVar7)
                            V.local_e8[uVar19] = uVar20
                            if uVar20 < V.uVar7:
                                V.uVar7 = uVar19 - 1
                                V.local_e8[0] = 0
                                puVar9z = V.uVar7
                                uVar13 = V.local_e8[V.uVar7]
                                while uVar13 == 0xFFFFFFFF:
                                    puVar17 = puVar9z - 1
                                    puVar9z -= 1
                                    V.uVar7 -= 1
                                    uVar13 = V.local_e8[puVar17]
                                if V.uVar7 == 0:
                                    V.uVar7 = 1
                                    V.local_e8[1] = 0x80000000
                                    V.local_20 += 1
                                else:
                                    V.local_e8[V.uVar7] = _u32(V.local_e8[V.uVar7] + 1)
                            else:
                                if uVar13 != 0:
                                    V.local_e8[uVar19] = _u32((~(V.uVar7 * 2 - 1)) & uVar20)
                                uVar13 = V.local_e8[uVar19]
                                V.uVar7 = uVar19
                                while uVar13 == 0:
                                    puVar17 = puVar9z - 1
                                    puVar9z -= 1
                                    V.uVar7 -= 1
                                    uVar13 = V.local_e8[puVar17]
            V.local_48 -= 2
            V.local_c >>= 1
            V.local_1c -= 4
            if 0x47BFA0 < V.local_48:
                continue
            break
        V.pcVar14 = V.local_14
    else:
        V.pcVar14 = V.local_94
        if 0x216 < V.local_94:
            V.local_48 = 0x1000
            V.local_8 = 0x47C124
            V.local_18 = 0x47C12E
            while True:
                if _sint32(V.local_48) <= _sint32(V.local_14):
                    V.local_14 = _u32(V.local_14 - V.local_48)
                    if V.uVar7 == 0:
                        V.uVar7 = 4
                        V.local_20 = _i16(V.local_18)
                        V.param_10_i = 4
                        V.local_e8 = [0] * 24
                        puVar17 = 0
                        iVar8 = 4
                        while True:
                            puVar17 += 1
                            V.local_e8[puVar17] = _u32g(V.local_8 - (4 - puVar17) * 4)
                            iVar8 -= 1
                            if iVar8 == 0:
                                break
                    else:
                        V.local_3c = _i16(V.local_18)
                        V.auStack_210 = [0] * 8
                        puVar17 = 0
                        iVar8 = 4
                        while True:
                            puVar17 += 1
                            V.auStack_210[puVar17] = _u32g(V.local_8 - (4 - puVar17) * 4)
                            iVar8 -= 1
                            if iVar8 == 0:
                                break
                        V.local_10 = V.local_200[0]
                        lo, hi = _mul32(V.local_e8[V.uVar7], V.local_200[0])
                        V.auStack_310 = [0] * 24
                        V.auStack_310[V.uVar7 + 4] = lo
                        puVar17 = V.uVar7 + 3
                        V.auStack_310[puVar17] = hi
                        V.local_c = V.local_e8[V.uVar7]
                        puVar9w = 3
                        V.aiStack_590 = [0] * 24
                        V.local_1c = 3
                        while True:
                            iVar15 = V.uVar7 + puVar9w
                            V.aiStack_590[iVar15] = 0
                            V.local_10 = V.auStack_210[puVar9w]
                            lo, hi = _mul32(V.local_c, V.auStack_210[puVar9w])
                            uVar19 = lo
                            V.local_154 = hi
                            uVar13 = V.auStack_310[puVar17]
                            V.auStack_310[puVar17] = _u32(uVar13 + uVar19)
                            puVar9w -= 1
                            iVar8 = iVar15 - 1
                            puVar17 = iVar8
                            V.auStack_310[puVar17] = (1 if _u32(uVar13 + uVar19) < uVar19 else 0) + V.local_154
                            V.local_1c -= 1
                            if V.local_1c == 0:
                                break
                        V.aiStack_590[iVar8] = 0
                        iVar15 -= 2
                        while -1 < iVar15:
                            V.aiStack_590[iVar15] = 0
                            V.auStack_310[iVar15] = 0
                            iVar15 -= 1
                        V.local_c = V.uVar7 - 1
                        while V.local_c != 0:
                            puVar9w = 0
                            iVar15 = 4
                            iVar8 = V.local_c * 4
                            while True:
                                V.local_1c = V.local_c
                                V.local_10 = V.local_200[puVar9w]
                                lo, hi = _mul32(V.local_e8[V.local_c], V.local_200[puVar9w])
                                uVar7c = lo
                                V.local_158 = hi
                                uVar13 = _u32(V.auStack_310[(iVar8 >> 2) + 4] + uVar7c)
                                V.auStack_310[(iVar8 >> 2) + 4] = uVar13
                                uVar7c = (1 if uVar13 < uVar7c else 0) + V.local_158
                                uVar13 = _u32(V.auStack_310[(iVar8 >> 2) + 3] + uVar7c)
                                iVar4 = V.aiStack_590[(iVar8 >> 2) + 2]
                                V.auStack_310[(iVar8 >> 2) + 3] = uVar13
                                puVar9w += 1
                                V.aiStack_590[(iVar8 >> 2) + 2] = _u32(
                                    iVar4 + (1 if uVar13 < uVar7c else 0))
                                iVar8 -= 4
                                iVar15 -= 1
                                if iVar15 == 0:
                                    break
                            V.local_c -= 1
                        uVar13 = V.param_10_i + 4
                        V.local_20 += V.local_3c
                        puVar9x = uVar13
                        iVar8 = V.param_10_i + 3
                        V.local_e8[uVar13] = V.auStack_310[uVar13]
                        uVar7c = 0
                        while iVar8 != 0:
                            uVar19 = _u32(V.auStack_310[iVar8] + uVar7c + V.aiStack_590[iVar8])
                            V.local_e8[iVar8] = uVar19
                            uVar7c = 1 if uVar19 < _u32(uVar7c + V.aiStack_590[iVar8]) else 0
                            iVar8 -= 1
                        V.param_10_i = uVar13
                        if V.local_e8[puVar9x] == 0:
                            while True:
                                puVar17 = puVar9x - 1
                                puVar9x -= 1
                                uVar13 -= 1
                                if V.local_e8[puVar17] != 0:
                                    break
                            V.param_10_i = uVar13
                        if 0 < _sint32(V.local_e8[1]):
                            V.local_e8[1] = _u32(V.local_e8[1] << 1)
                            V.local_20 -= 1
                            if 1 < V.param_10_i:
                                puVar9y = 2
                                iVar8 = V.param_10_i - 1
                                while True:
                                    V.local_e8[puVar9y - 1] = _u32(V.local_e8[puVar9y - 1] |
                                                                   (V.local_e8[puVar9y] >> 0x1F))
                                    V.local_e8[puVar9y] = _u32(V.local_e8[puVar9y] << 1)
                                    puVar9y += 1
                                    iVar8 -= 1
                                    if iVar8 == 0:
                                        break
                        if V.local_e8[V.param_10_i] == 0:
                            V.param_10_i -= 1
                        uVar13 = 1 if (V.local_28 & 0x1F) != 0 else 0
                        uVar19 = (V.local_28 >> 5) + uVar13
                        if uVar19 <= V.param_10_i:
                            if uVar13 == 0:
                                V.uVar7c = 1 if _sint32(V.local_e8[uVar19 + 1]) < 0 else 0
                            else:
                                V.uVar7c = _u32(1 << ((0x1F - (V.local_28 & 0x1F)) & 0x1F))
                            if uVar19 == 0:
                                V.local_20 += V.uVar7c
                                V.local_e8[1] = _u32(V.uVar7c << 0x1F)
                                V.param_10_i = V.uVar7c
                            else:
                                puVar9z = uVar19
                                uVar20 = _u32(V.local_e8[uVar19] + V.uVar7c)
                                V.local_e8[uVar19] = uVar20
                                if uVar20 < V.uVar7c:
                                    V.param_10_i = uVar19 - 1
                                    V.local_e8[0] = 0
                                    puVar9z = V.param_10_i
                                    if V.local_e8[V.param_10_i] == 0xFFFFFFFF:
                                        while True:
                                            puVar17 = puVar9z - 1
                                            puVar9z -= 1
                                            V.param_10_i -= 1
                                            if V.local_e8[puVar17] != 0xFFFFFFFF:
                                                break
                                    if V.param_10_i == 0:
                                        V.param_10_i = 1
                                        V.local_20 += 1
                                        V.local_e8[1] = 0x80000000
                                        V.uVar7c = 1
                                    else:
                                        V.local_e8[V.param_10_i] = _u32(V.local_e8[V.param_10_i] + 1)
                                        V.uVar7c = V.param_10_i
                                else:
                                    if uVar13 != 0:
                                        V.local_e8[uVar19] = _u32((~(V.uVar7c * 2 - 1)) & uVar20)
                                    V.uVar7c = uVar19
                                    V.param_10_i = uVar19
                                    if V.local_e8[puVar9z] == 0:
                                        while True:
                                            puVar17 = puVar9z - 1
                                            puVar9z -= 1
                                            uVar19 -= 1
                                            if V.local_e8[puVar17] != 0:
                                                break
                                        V.uVar7c = uVar19
                                        V.param_10_i = uVar19
                V.local_18 -= 2
                V.local_48 >>= 1
                V.local_8 -= 4
                if 0x47C127 < V.local_18:
                    continue
                break
            V.pcVar14 = V.local_14
    _rescale_combine(V)


def _rescale_combine(V: SimpleNamespace) -> None:
    """pcVar14 dispatch + final multiplies of LAB_00468443 (lines 1047-1635)."""
    uVar13 = 2  # running word count of local_88 (set by each branch below)
    if (_sint32(V.pcVar14) < -0x1B) or (_u32(V.pcVar14) < 0x80000000):
        if _sint32(V.pcVar14) < 0:
            iVar8 = ((-(V.pcVar14) & 0xFFFFFFFF) >> 3)
            if (_u16(0x47C05C + iVar8 * 2) >> 5) < -(V.pcVar14):
                iVar8 += 1
            uVar13 = _u16(0x47C05C + iVar8 * 2) & 0x1F
            V.pcVar14 = _u32((_u16(0x47C05C + iVar8 * 2) >> 5) + _sint32(V.pcVar14))
            V.local_3c = _i16(0x47C048 + uVar13 * 2)
            puVar17 = 0
            puVar9 = 4
            V.auStack_210 = [0] * 8
            while True:
                puVar17 += 1
                V.auStack_210[puVar17] = _u32g(0x47BFB4 + uVar13 * 0x10 - (4 - puVar17) * 4)
                puVar9 -= 1
                if puVar9 == 0:
                    break
        elif _sint32(V.pcVar14) < 0x37:
            V.local_38 = 0
        else:
            iVar8 = _sar32(V.pcVar14, 3)
            if (_u16(0x47C1E6 + iVar8 * 2) >> 5) <= _sint32(V.pcVar14):
                iVar8 += 1
            uVar13 = _u16(0x47C1E4 + iVar8 * 2) & 0x1F
            V.pcVar14 = _u32(_sint32(V.pcVar14) - (_u16(0x47C1E4 + iVar8 * 2) >> 5))
            V.local_3c = _i16(0x47C1D0 + uVar13 * 2)
            puVar17 = 0
            puVar9 = 4
            V.auStack_210 = [0] * 8
            while True:
                puVar17 += 1
                V.auStack_210[puVar17] = _u32g(0x47C13C + uVar13 * 4 + (puVar17 - 1) * 4)
                puVar9 -= 1
                if puVar9 == 0:
                    break
        if V.pcVar14 == 0x37:
            V.param_10_i = _i16(0x47C1D0)
            uVar13 = 4
            puVar17 = 0
            puVar9 = 4
            V.local_88 = [0] * 16
            while True:
                puVar17 += 1
                V.local_88[puVar17] = _u32g(0x47C13C + (puVar17 - 1) * 4)
                puVar9 -= 1
                if puVar9 == 0:
                    break
        else:
            V.local_10 = _sint32(V.pcVar14) - 0x1B
            if 0 < V.local_10:
                V.local_138 = _i16(0x47C5C6 + _u32(V.local_10) * 2)
                V.local_2c = 2
                puVar17 = 0
                puVar9 = 2
                V.local_510 = [0] * 16
                while True:
                    puVar17 += 1
                    V.local_510[puVar17] = _u32g(0x47C3EC + _u32(V.local_10) * 8 - (2 - puVar17) * 4)
                    puVar9 -= 1
                    if puVar9 == 0:
                        break
                if V.local_510[2] == 0:
                    puVar9 = 2
                    while True:
                        puVar17 = puVar9 - 1
                        puVar9 -= 1
                        V.local_2c -= 1
                        if V.local_510[puVar17] != 0:
                            break
            V.param_10_i = _i16(0x47C5C6 + _u32(V.pcVar14) * 2)
            uVar13 = 2
            puVar17 = 0
            puVar9 = 2
            V.local_88 = [0] * 16
            while True:
                puVar17 += 1
                V.local_88[puVar17] = _u32g(0x47C3EC + _u32(V.pcVar14) * 8 - (2 - puVar17) * 4)
                puVar9 -= 1
                if puVar9 == 0:
                    break
            if V.local_88[2] == 0:
                puVar9 = 2
                while True:
                    puVar17 = puVar9 - 1
                    puVar9 -= 1
                    uVar13 -= 1
                    if V.local_88[puVar17] != 0:
                        break
            if 0 < V.local_10:
                iVar8 = V.local_2c - 1 + uVar13
                V.local_10 = V.local_510[V.local_2c]
                lo, hi = _mul32(V.local_88[uVar13], V.local_510[V.local_2c])
                V.auStack_390 = [0] * 24
                V.auStack_390[iVar8 + 1] = lo
                puVar9 = iVar8
                V.auStack_390[iVar8] = hi
                if V.local_2c != 1:
                    V.local_c = V.local_2c - 1
                    V.local_8 = V.local_2c - 1
                    V.aiStack_450 = [0] * 24
                    while True:
                        V.aiStack_450[iVar8] = 0
                        lo, hi = _mul32(V.local_88[uVar13], V.local_510[V.local_c])
                        uVar20 = lo
                        V.local_168 = hi
                        uVar19 = V.auStack_390[puVar9]
                        V.auStack_390[puVar9] = _u32(uVar19 + uVar20)
                        iVar8 -= 1
                        puVar9 = iVar8
                        V.auStack_390[iVar8] = (1 if _u32(uVar19 + uVar20) < uVar20 else 0) + V.local_168
                        V.local_c -= 1
                        V.local_8 -= 1
                        if V.local_8 == 0:
                            break
                V.aiStack_450[iVar8] = 0
                while True:
                    iVar8 -= 1
                    if -1 < iVar8:
                        V.aiStack_450[iVar8] = 0
                        V.auStack_390[iVar8] = 0
                    else:
                        break
                V.local_18 = uVar13 - 1
                if V.local_18 != 0:
                    V.local_c = V.local_18
                    V.local_14 = (V.local_18 + V.local_2c) - 2
                    while True:
                        puVar9 = V.local_2c
                        V.local_8 = V.local_2c
                        while True:
                            lo, hi = _mul32(V.local_88[V.local_c], V.local_510[puVar9])
                            uVar19 = lo
                            V.local_ec = hi
                            uVar20 = _u32(V.auStack_390[V.local_14 + 2] + uVar19)
                            V.auStack_390[V.local_14 + 2] = uVar20
                            uVar19 = (1 if uVar20 < uVar19 else 0) + V.local_ec
                            uVar20 = _u32(V.auStack_390[V.local_14 + 1] + uVar19)
                            iVar8 = V.aiStack_450[V.local_14]
                            V.auStack_390[V.local_14 + 1] = uVar20
                            puVar9 -= 1
                            V.aiStack_450[V.local_14] = _u32(
                                iVar8 + (1 if uVar20 < uVar19 else 0))
                            V.local_14 -= 1
                            V.local_8 -= 1
                            if V.local_8 == 0:
                                break
                        V.local_c -= 1
                        V.local_18 -= 1
                        V.local_14 -= 1
                        if V.local_18 == 0:
                            break
                uVar13 = uVar13 + V.local_2c
                V.param_10_i += V.local_138
                uVar19 = 0
                puVar9 = uVar13
                V.local_88[uVar13] = V.auStack_390[uVar13]
                uVar20 = uVar13
                while True:
                    uVar20 -= 1
                    if uVar20 != 0:
                        uVar18 = _u32(V.auStack_390[uVar20] + uVar19 + V.aiStack_450[uVar20])
                        V.local_88[uVar20] = uVar18
                        uVar19 = 1 if uVar18 < _u32(uVar19 + V.aiStack_450[uVar20]) else 0
                    else:
                        break
                if V.local_88[puVar9] == 0:
                    while True:
                        puVar17 = puVar9 - 1
                        puVar9 -= 1
                        uVar13 -= 1
                        if V.local_88[puVar17] != 0:
                            break
                if 0 < _sint32(V.local_88[1]):
                    V.param_10_i -= 1
                    V.local_88[1] = _u32(V.local_88[1] << 1)
                    if 1 < uVar13:
                        puVar9 = 2
                        iVar8 = uVar13 - 1
                        while True:
                            V.local_88[puVar9 - 1] = _u32(V.local_88[puVar9 - 1] |
                                                          (V.local_88[puVar9] >> 0x1F))
                            V.local_88[puVar9] = _u32(V.local_88[puVar9] << 1)
                            puVar9 += 1
                            iVar8 -= 1
                            if iVar8 == 0:
                                break
                if V.local_88[uVar13] == 0:
                    uVar13 -= 1
                uVar19 = 1 if (V.local_28 & 0x1F) != 0 else 0
                uVar20 = (V.local_28 >> 5) + uVar19
                if uVar20 <= uVar13:
                    if uVar19 == 0:
                        uVar13 = 1 if _sint32(V.local_88[uVar20 + 1]) < 0 else 0
                    else:
                        uVar13 = _u32(1 << ((0x1F - (V.local_28 & 0x1F)) & 0x1F))
                    if uVar20 == 0:
                        V.param_10_i += uVar13
                        V.local_88[1] = _u32(uVar13 << 0x1F)
                    else:
                        puVar9 = uVar20
                        uVar18 = _u32(V.local_88[uVar20] + uVar13)
                        V.local_88[uVar20] = uVar18
                        if uVar18 < uVar13:
                            uVar13 = uVar20 - 1
                            V.local_88[0] = 0
                            puVar9 = uVar13
                            uVar19 = V.local_88[uVar13]
                            while uVar19 == 0xFFFFFFFF:
                                puVar17 = puVar9 - 1
                                puVar9 -= 1
                                uVar13 -= 1
                                uVar19 = V.local_88[puVar17]
                            if uVar13 == 0:
                                uVar13 = 1
                                V.param_10_i += 1
                                V.local_88[1] = 0x80000000
                            else:
                                V.local_88[uVar13] = _u32(V.local_88[uVar13] + 1)
                        else:
                            if uVar19 != 0:
                                V.local_88[uVar20] = _u32((~(uVar13 * 2 - 1)) & uVar18)
                            uVar19 = V.local_88[uVar20]
                            uVar13 = uVar20
                            while uVar19 == 0:
                                puVar17 = puVar9 - 1
                                puVar9 -= 1
                                uVar13 -= 1
                                uVar19 = V.local_88[puVar17]
        if V.local_38 != 0:
            iVar8 = V.local_38 - 1 + uVar13
            V.local_10 = V.auStack_210[V.local_38]
            lo, hi = _mul32(V.local_88[uVar13], V.auStack_210[V.local_38])
            V.auStack_2d0 = [0] * 24
            V.auStack_2d0[iVar8 + 1] = lo
            puVar9 = iVar8
            V.auStack_2d0[iVar8] = hi
            if V.local_38 != 1:
                V.local_c = V.local_38 - 1
                V.local_8 = V.local_38 - 1
                V.aiStack_4d0 = [0] * 24
                while True:
                    V.aiStack_4d0[iVar8] = 0
                    lo, hi = _mul32(V.local_88[uVar13], V.auStack_210[V.local_c])
                    uVar20 = lo
                    V.local_148 = hi
                    uVar19 = V.auStack_2d0[puVar9]
                    V.auStack_2d0[puVar9] = _u32(uVar19 + uVar20)
                    iVar8 -= 1
                    puVar9 = iVar8
                    V.auStack_2d0[iVar8] = (1 if _u32(uVar19 + uVar20) < uVar20 else 0) + V.local_148
                    V.local_c -= 1
                    V.local_8 -= 1
                    if V.local_8 == 0:
                        break
            V.aiStack_4d0[iVar8] = 0
            while True:
                iVar8 -= 1
                if -1 < iVar8:
                    V.aiStack_4d0[iVar8] = 0
                    V.auStack_2d0[iVar8] = 0
                else:
                    break
            V.local_18 = uVar13 - 1
            if V.local_18 != 0:
                V.local_c = V.local_18
                V.local_14 = (V.local_18 + V.local_38) - 2
                while True:
                    puVar9 = V.local_38
                    V.local_8 = V.local_38
                    while True:
                        lo, hi = _mul32(V.local_88[V.local_c], V.auStack_210[puVar9])
                        uVar19 = lo
                        V.local_150 = hi
                        uVar20 = _u32(V.auStack_2d0[V.local_14 + 2] + uVar19)
                        V.auStack_2d0[V.local_14 + 2] = uVar20
                        uVar19 = (1 if uVar20 < uVar19 else 0) + V.local_150
                        uVar20 = _u32(V.auStack_2d0[V.local_14 + 1] + uVar19)
                        iVar8 = V.aiStack_4d0[V.local_14]
                        V.auStack_2d0[V.local_14 + 1] = uVar20
                        puVar9 -= 1
                        V.aiStack_4d0[V.local_14] = _u32(
                            iVar8 + (1 if uVar20 < uVar19 else 0))
                        V.local_14 -= 1
                        V.local_8 -= 1
                        if V.local_8 == 0:
                            break
                    V.local_c -= 1
                    V.local_18 -= 1
                    V.local_14 -= 1
                    if V.local_18 == 0:
                        break
            uVar13 = uVar13 + V.local_38
            V.param_10_i += V.local_3c
            uVar19 = 0
            puVar9 = uVar13
            V.local_88[uVar13] = V.auStack_2d0[uVar13]
            uVar20 = uVar13
            while True:
                uVar20 -= 1
                if uVar20 != 0:
                    uVar18 = _u32(V.auStack_2d0[uVar20] + uVar19 + V.aiStack_4d0[uVar20])
                    V.local_88[uVar20] = uVar18
                    uVar19 = 1 if uVar18 < _u32(uVar19 + V.aiStack_4d0[uVar20]) else 0
                else:
                    break
            if V.local_88[puVar9] == 0:
                while True:
                    puVar17 = puVar9 - 1
                    puVar9 -= 1
                    uVar13 -= 1
                    if V.local_88[puVar17] != 0:
                        break
            if 0 < _sint32(V.local_88[1]):
                V.param_10_i -= 1
                V.local_88[1] = _u32(V.local_88[1] << 1)
                if 1 < uVar13:
                    puVar9 = 2
                    iVar8 = uVar13 - 1
                    while True:
                        V.local_88[puVar9 - 1] = _u32(V.local_88[puVar9 - 1] |
                                                      (V.local_88[puVar9] >> 0x1F))
                        V.local_88[puVar9] = _u32(V.local_88[puVar9] << 1)
                        puVar9 += 1
                        iVar8 -= 1
                        if iVar8 == 0:
                            break
            if V.local_88[uVar13] == 0:
                uVar13 -= 1
            uVar19 = 1 if (V.local_28 & 0x1F) != 0 else 0
            uVar20 = (V.local_28 >> 5) + uVar19
            if uVar20 <= uVar13:
                if uVar19 == 0:
                    uVar13 = 1 if _sint32(V.local_88[uVar20 + 1]) < 0 else 0
                else:
                    uVar13 = _u32(1 << ((0x1F - (V.local_28 & 0x1F)) & 0x1F))
                if uVar20 == 0:
                    V.param_10_i += uVar13
                    V.local_88[1] = _u32(uVar13 << 0x1F)
                else:
                    puVar9 = uVar20
                    uVar18 = _u32(V.local_88[uVar20] + uVar13)
                    V.local_88[uVar20] = uVar18
                    if uVar18 < uVar13:
                        uVar13 = uVar20 - 1
                        V.local_88[0] = 0
                        puVar9 = uVar13
                        uVar19 = V.local_88[uVar13]
                        while uVar19 == 0xFFFFFFFF:
                            puVar17 = puVar9 - 1
                            puVar9 -= 1
                            uVar13 -= 1
                            uVar19 = V.local_88[puVar17]
                        if uVar13 == 0:
                            uVar13 = 1
                            V.param_10_i += 1
                            V.local_88[1] = 0x80000000
                        else:
                            V.local_88[uVar13] = _u32(V.local_88[uVar13] + 1)
                    else:
                        if uVar19 != 0:
                            V.local_88[uVar20] = _u32((~(uVar13 * 2 - 1)) & uVar18)
                        uVar19 = V.local_88[uVar20]
                        uVar13 = uVar20
                        while uVar19 == 0:
                            puVar17 = puVar9 - 1
                            puVar9 -= 1
                            uVar13 -= 1
                            uVar19 = V.local_88[puVar17]
        else:
            V.param_10_i = _i16(0x47BF5E + _u32(V.pcVar14) * 2)
            puVar17 = 0
            uVar13 = 4
            puVar9 = 0
            V.local_88 = [0] * 16
            iVar8 = 4
            while True:
                puVar9 += 1
                V.local_88[puVar9] = _u32g(0x47BF34 + _u32(V.pcVar14) * 0x10 - (4 - puVar9) * 4)
                iVar8 -= 1
                if iVar8 == 0:
                    break
            if V.local_88[4] == 0:  # local_78[0] aliases local_88[4]
                puVar9 = 4
                while True:
                    puVar17 = puVar9 - 1
                    puVar9 -= 1
                    uVar13 -= 1
                    if V.local_88[puVar17] != 0:
                        break
    if V.uVar7 != 0:
        iVar8 = (V.uVar7 - 1) + uVar13
        V.local_10 = V.local_e8[V.uVar7]
        lo, hi = _mul32(V.local_88[uVar13], V.local_e8[V.uVar7])
        V.auStack_350 = [0] * 24
        V.auStack_350[iVar8 + 1] = lo
        puVar9 = iVar8
        V.auStack_350[iVar8] = hi
        if V.uVar7 != 1:
            V.local_c = V.uVar7 - 1
            V.local_8 = V.uVar7 - 1
            V.aiStack_550 = [0] * 24
            while True:
                V.aiStack_550[iVar8] = 0
                lo, hi = _mul32(V.local_88[uVar13], V.local_e8[V.local_c])
                uVar20 = lo
                V.local_184 = hi
                uVar19 = V.auStack_350[puVar9]
                V.auStack_350[puVar9] = _u32(uVar19 + uVar20)
                iVar8 -= 1
                puVar9 = iVar8
                V.auStack_350[iVar8] = (1 if _u32(uVar19 + uVar20) < uVar20 else 0) + V.local_184
                V.local_c -= 1
                V.local_8 -= 1
                if V.local_8 == 0:
                    break
        V.aiStack_550[iVar8] = 0
        while True:
            iVar8 -= 1
            if -1 < iVar8:
                V.aiStack_550[iVar8] = 0
                V.auStack_350[iVar8] = 0
            else:
                break
        V.local_18 = uVar13 - 1
        if V.local_18 != 0:
            V.local_c = V.local_18
            V.local_14 = (V.local_18 + V.uVar7) - 2
            while True:
                puVar9 = V.uVar7
                V.local_8 = V.uVar7
                while True:
                    lo, hi = _mul32(V.local_88[V.local_c], V.local_e8[puVar9])
                    uVar19 = lo
                    V.local_f4 = hi
                    uVar20 = _u32(V.auStack_350[V.local_14 + 2] + uVar19)
                    V.auStack_350[V.local_14 + 2] = uVar20
                    uVar19 = (1 if uVar20 < uVar19 else 0) + V.local_f4
                    uVar20 = _u32(V.auStack_350[V.local_14 + 1] + uVar19)
                    V.auStack_350[V.local_14 + 1] = uVar20
                    puVar9 -= 1
                    V.aiStack_550[V.local_14] = _u32(
                        V.aiStack_550[V.local_14] + (1 if uVar20 < uVar19 else 0))
                    V.local_14 -= 1
                    V.local_8 -= 1
                    if V.local_8 == 0:
                        break
                V.local_c -= 1
                V.local_18 -= 1
                V.local_14 -= 1
                if V.local_18 == 0:
                    break
        uVar13 = uVar13 + V.uVar7
        V.param_10_i += V.local_20
        puVar9 = uVar13
        V.uVar7 = 0
        V.local_88[uVar13] = V.auStack_350[uVar13]
        uVar19 = uVar13
        while True:
            uVar19 -= 1
            if uVar19 != 0:
                uVar20 = _u32(V.auStack_350[uVar19] + V.uVar7 + V.aiStack_550[uVar19])
                V.local_88[uVar19] = uVar20
                V.uVar7 = 1 if uVar20 < _u32(V.uVar7 + V.aiStack_550[uVar19]) else 0
            else:
                break
        if V.local_88[puVar9] == 0:
            while True:
                puVar17 = puVar9 - 1
                puVar9 -= 1
                uVar13 -= 1
                if V.local_88[puVar17] != 0:
                    break
        if 0 < _sint32(V.local_88[1]):
            V.param_10_i -= 1
            V.local_88[1] = _u32(V.local_88[1] << 1)
            if 1 < uVar13:
                puVar9 = 2
                iVar8 = uVar13 - 1
                while True:
                    V.local_88[puVar9 - 1] = _u32(V.local_88[puVar9 - 1] |
                                                  (V.local_88[puVar9] >> 0x1F))
                    V.local_88[puVar9] = _u32(V.local_88[puVar9] << 1)
                    puVar9 += 1
                    iVar8 -= 1
                    if iVar8 == 0:
                        break
        if V.local_88[uVar13] == 0:
            uVar13 -= 1
        V.uVar7 = 1 if (V.local_28 & 0x1F) != 0 else 0
        uVar19 = (V.local_28 >> 5) + V.uVar7
        if uVar19 <= uVar13:
            if V.uVar7 == 0:
                uVar13 = 1 if _sint32(V.local_88[uVar19 + 1]) < 0 else 0
            else:
                uVar13 = _u32(1 << ((0x1F - (V.local_28 & 0x1F)) & 0x1F))
            if uVar19 == 0:
                V.param_10_i += uVar13
                V.local_88[1] = _u32(uVar13 << 0x1F)
            else:
                puVar9 = uVar19
                uVar20 = _u32(V.local_88[uVar19] + uVar13)
                V.local_88[uVar19] = uVar20
                if uVar20 < uVar13:
                    uVar13 = uVar19 - 1
                    V.local_88[0] = 0
                    puVar9 = uVar13
                    V.uVar7 = V.local_88[uVar13]
                    while V.uVar7 == 0xFFFFFFFF:
                        puVar17 = puVar9 - 1
                        puVar9 -= 1
                        uVar13 -= 1
                        V.uVar7 = V.local_88[puVar17]
                    if uVar13 != 0:
                        V.local_88[uVar13] = _u32(V.local_88[uVar13] + 1)  # LAB_00469ba3
                    else:
                        uVar13 = 1
                        V.param_10_i += 1
                        V.local_88[1] = 0x80000000
                else:
                    if V.uVar7 != 0:
                        V.local_88[uVar19] = _u32((~(uVar13 * 2 - 1)) & uVar20)
                    V.uVar7 = V.local_88[uVar19]
                    uVar13 = uVar19
                    while V.uVar7 == 0:
                        puVar17 = puVar9 - 1
                        puVar9 -= 1
                        uVar13 -= 1
                        V.uVar7 = V.local_88[puVar17]
    V.uVar13_out = uVar13
def _cvt_finite(buf: list, param_1: int, param_2: int, param_3: int,
                param_4: int, param_5: int, param_7, param_8,
                param_9: list, err_out: list, param_11, uVar13: int,
                uVar16: int, uVar7: int) -> int:
    """Conversion loop entered at LAB_00468164 (pseudocode lines 142-1743).

    Returns the final result of _finish() (i.e. the char * return value via
    LAB_0046a215) or of the LAB_0046a12f / LAB_0046a15a helpers.
    """
    import types
    V = types.SimpleNamespace()
    V.param_1 = param_1
    V.param_2 = param_2
    V.uVar16 = uVar16
    iVar8 = 0x4D104D42
    if (uVar13 & 0x80000000) != 0:  # (int)uVar13 < 0
        iVar8 = 0x4D104D43
    prod = (_sint32(uVar13) * _sint32(iVar8)) & 0xFFFFFFFFFFFFFFFF
    local_24 = (prod >> 32) & 0xFFFFFFFF
    iVar8 = _sar32(local_24, 0x10)
    local_30 = param_3
    while True:
        # do { iVar8 = iVar8 + 1; *param_9 = iVar8; ... } while (true)
        iVar8 = _u32(iVar8 + 1)
        param_9[0] = iVar8
        if (param_5 & 2) != 0:
            if param_4 < 0:
                return _emit_single_zero(buf, param_9, param_7, param_8, param_11)
            # native ADD ECX,EAX wraps mod 2^32 (iVar8 is kept wrapped as
            # u32; VERIFY iter 7: without the wrap local_30 becomes 7
            # instead of 3 for e.g. 0.0117 in F7.4, which both over-generates
            # digits and loses the final round-up -> 0.0116 vs native 0.0117).
            local_30 = _u32(param_4 + iVar8)
            if _sint32(param_3) < _sint32(local_30):   # native CMP/JLE is signed
                local_30 = param_3
            elif (_sint32(local_30) < 0) or (local_30 == 0 and ((param_5 & 0x400000) != 0)):
                return _emit_zero_padding(buf, param_3, param_4, param_5, param_9, param_7,
                             param_8, param_11)
        local_94 = -_sint32(iVar8)
        V.local_94 = local_94
        do_rescale = False
        if local_94 == 0:
            local_28 = 0x35
            V.local_28 = local_28
            local_98 = 0
            V.local_1d0 = [0] * 20
            V.local_1d0[2] = 0
            uVar7 = (uVar16 >> 0x14) & 0x7FF
            if uVar7 == 0:
                if uVar16 == 0:
                    iVar8 = 0
                    V.local_1d0[1] = param_1
                    while 0 < _sint32(V.local_1d0[1]):
                        V.local_1d0[1] = _u32(V.local_1d0[1] * 2)
                        iVar8 += 1
                    uVar7 = -iVar8 - 0x14
                else:
                    iVar8 = 0
                    V.local_1d0[1] = _u32(param_2 * 0x1000)
                    while 0 < _sint32(V.local_1d0[1]):
                        V.local_1d0[1] = _u32(V.local_1d0[1] * 2)
                        iVar8 += 1
                    bVar11 = (iVar8 + 0xC) & 0xFF
                    uVar7 = -iVar8
                    V.local_1d0[1] = _u32(V.local_1d0[1] | (param_1 >> ((0x20 - bVar11) & 0x1F)))
                    V.local_1d0[2] = _u32(param_1 << (bVar11 & 0x1F))
            else:
                V.local_1d0[1] = _u32(_u32(uVar16 | 0xFFF00000) << 0xB) | (param_1 >> 0x15)
                V.local_1d0[2] = _u32(param_1 << 0xB)
            iVar8 = uVar7 - 0x3FE
            V.local_34 = iVar8
            puVar9 = (1 if V.local_1d0[2] != 0 else 0) + 1
        else:
            local_98 = 1
            V.local_98 = local_98
            if ((0xE < local_30) or (local_94 < -0x132) or
                    (iVar8 != -0x132 and 0x131 < local_94)):
                if (local_94 < -0x156) or (iVar8 != -0x159 and 0x158 < local_94):
                    local_28 = 0x80
                else:
                    local_28 = ((((1 if local_30 < 0x12 else 0) - 1) & 0x40) + 0x40)
                V.local_28 = local_28
                V.local_98 = 1 if local_28 != 0x80 else 0
                do_rescale = True
            if not do_rescale:
                local_28 = 0x35
                V.local_28 = local_28
                # x87 FLD/FMUL chain (UNRESOLVED (2): 80-bit intermediates)
                if local_94 < -0x2F:
                    iVar15 = _sar32(local_94, 3)
                    if (_u16(0x47CB88 + iVar15 * 2) >> 5) < iVar8:
                        iVar15 += 1
                    dVar2 = _f64(0x47C980 + ((_u16(0x47CB88 + iVar15 * 2) >> 5) + local_94) * 8) * \
                        _f64(0x47CB00 + (_u16(0x47CB88 + iVar15 * 2) & 0x1F) * 8)
                elif (iVar8 == -0x2F) or (local_94 < 0x2F):
                    dVar2 = _f64(0x47C980 + iVar8 * -8)
                else:
                    iVar8 = _sar32(local_94, 3)
                    if (_u16(0x47CC5A + iVar8 * 2) >> 5) <= local_94:
                        iVar8 += 1
                    dVar2 = _f64(0x47C980 + (local_94 - (_u16(0x47CC58 + iVar8 * 2) >> 5)) * 8) * \
                        _f64(0x47CBE0 + (_u16(0x47CC58 + iVar8 * 2) & 0x1F) * 8)
                dVar2 = dVar2 * _f64_from_dwords(param_1, uVar16)
                pk = struct.pack('<d', dVar2)
                lo = struct.unpack('<I', pk[0:4])[0]
                hi = struct.unpack('<I', pk[4:8])[0]
                uVar7 = (hi >> 0x14) & 0x7FF
                V.local_1d0 = [0] * 20
                if uVar7 == 0:
                    if hi == 0:
                        V.local_1d0[2] = 0
                        iVar8 = 0
                        V.local_1d0[1] = lo
                        while 0 < _sint32(V.local_1d0[1]):
                            V.local_1d0[1] = _u32(V.local_1d0[1] << 1)
                            iVar8 += 1
                        uVar7 = -iVar8 - 0x14
                    else:
                        iVar8 = 0
                        V.local_1d0[1] = _u32(hi << 0xC)
                        while 0 < _sint32(V.local_1d0[1]):
                            V.local_1d0[1] = _u32(V.local_1d0[1] << 1)
                            iVar8 += 1
                        bVar11 = (iVar8 + 0xC) & 0xFF
                        uVar7 = -iVar8
                        V.local_1d0[1] = _u32(V.local_1d0[1] | (lo >> ((0x20 - bVar11) & 0x1F)))
                        V.local_1d0[2] = _u32(lo << (bVar11 & 0x1F))
                else:
                    V.local_1d0[1] = _u32(_u32(hi | 0xFFF00000) << 0xB) | (lo >> 0x15)
                    V.local_1d0[2] = _u32(lo << 0xB)
                iVar8 = uVar7 - 0x3FE
                V.local_34 = iVar8
                puVar9 = (1 if V.local_1d0[2] != 0 else 0) + 1
        if do_rescale:
            _rescale_68443(V)
            iVar8 = _u32(-V.local_94)
            continue
        # while (iVar8 < 1) { ... } (pseudocode line 270)
        while _sint32(iVar8) < 1:
            if -iVar8 != 0:
                bVar11 = (iVar8 + 0x20) & 0xFF
                V.local_1d0[puVar9 + 1] = _u32(V.local_1d0[puVar9] << (bVar11 & 0x1F))
                bVar12 = (-iVar8) & 0xFF
                param_10_idx = puVar9 - 1
                V.local_1d0[puVar9] = V.local_1d0[puVar9] >> (bVar12 & 0x1F)
                if param_10_idx != 0:
                    puVar17 = param_10_idx
                    while True:
                        V.local_1d0[puVar17 + 1] = _u32(V.local_1d0[puVar17 + 1] |
                                                        _u32(V.local_1d0[puVar17] << (bVar11 & 0x1F)))
                        param_10_idx -= 1
                        V.local_1d0[puVar17] = V.local_1d0[puVar17] >> (bVar12 & 0x1F)
                        puVar17 -= 1
                        if param_10_idx == 0:
                            break
                if V.local_1d0[puVar9 + 1] != 0:
                    puVar9 += 1
            local_8 = 0
            buf[0] = 0x30  # *param_6 = '0'
            cur = 1
            local_14 = cur
            if local_30 < 0x25:
                local_24 = local_30
                goto_9ee8 = (local_30 != 0)
            else:
                local_24 = 0x25
                goto_9ee8 = True
            if goto_9ee8:
                # LAB_00469ee8: digit generation
                local_34_idx = puVar9
                local_8 = _u32(local_24 * 0x35269)
                while True:
                    puVar17 = local_34_idx
                    V.local_1d0[0] = 0
                    if puVar9 != 0:
                        uVar7 = V.local_1d0[local_34_idx]
                        V.local_1d0[local_34_idx] = 0
                        uVar13 = puVar9
                        while True:
                            uVar19 = V.local_1d0[puVar17 - 1]
                            V.local_1d0[puVar17] = _u32(V.local_1d0[puVar17] + uVar7 * 10)
                            uVar20 = V.local_1d0[puVar17]
                            puVar17 -= 1
                            uVar13 -= 1
                            V.local_1d0[puVar17] = (
                                (1 if uVar20 < _u32(uVar7 * 10) else 0) +
                                ((((uVar7 >> 0x1D) & 6) +
                                  (2 if _u32(uVar7 * 5) < uVar7 else 0)) |
                                 ((uVar7 * 5) >> 0x1F)))
                            uVar7 = uVar19
                            if uVar13 == 0:
                                break
                        if V.local_1d0[local_34_idx] == 0:
                            puVar9 -= 1
                            local_34_idx -= 1
                    buf[cur] = (V.local_1d0[0] & 0xFF) + 0x30
                    cur += 1
                    local_24 -= 1
                    if local_24 == 0:
                        break
            # rounding analysis (pseudocode lines 331-425)
            uVar13 = _u32(local_28 + 0x1F) & 0xFFFFFFE0
            uVar19 = (((_u32(local_8 + 0xFFFF) >> 0x10) - local_28) + uVar13) & 0xFFFFFFFF
            uVar7 = _u32(V.local_1d0[1] + 0x80000000)
            uVar20 = _u32(local_98 << (uVar19 & 0x1F))
            if uVar7 == 0:
                local_c = V.local_1d0[0] & 1
            else:
                local_c = 1 if 0 < _sint32(uVar7) else 0
            # native LEA EDX,[EDI+ESI] wraps the sum mod 2^32 before CMP
            bVar22 = _u32(uVar7 + uVar20) <= _u32(uVar20 * 2)
            goto_a086 = False
            goto_a0c0 = False
            if 0x1F < _u32(uVar13 - uVar19):
                if _u32(V.local_1d0[1] + 0x80000001) < 2:
                    uVar20 = _u32(local_98 << (uVar19 & 0x1F))
                    local_10 = ((local_28 + 0x1F) >> 5) - (uVar19 >> 5)
                    local_24 = uVar20
                    uVar13 = uVar20
                    if 1 < local_10:
                        local_8 = local_10 - 1
                        puVar9 = local_10
                        local_10 = local_10 - local_8
                        while True:
                            uVar19 = V.local_1d0[puVar9]
                            uVar7 = _u32(uVar7 | (1 if uVar19 != 0 else 0))
                            uVar13 = 1 if _u32(uVar13 + uVar19) < uVar19 else 0
                            local_24 = 1 if uVar19 < _u32(uVar19 - local_24) else 0
                            puVar9 -= 1
                            local_8 -= 1
                            if local_8 == 0:
                                break
                    bVar22 = _sint32(
                        _u32(V.local_1d0[local_10] - local_24) ^
                        _u32(V.local_1d0[local_10] + uVar13)) < 0
                    if uVar7 == 0:
                        local_c = V.local_1d0[0] & 1
                    else:
                        local_c = 1 if 0 < _sint32(uVar7) else 0
                    goto_a086 = True
                else:
                    goto_a0c0 = True
            if not goto_a086 and not goto_a0c0:
                goto_a086 = True  # fall-through into LAB_0046a086
            if goto_a086:
                if (not bVar22) or (uVar20 == 0):
                    goto_a0c0 = True
                else:
                    if 0x7F < local_28:
                        local_c = V.local_1d0[0] & 1
                        goto_a0c0 = True
                    else:
                        # VERIFY FIX: native re-runs the conversion on the
                        # exact 128-bit rescaled bigint (LAB_00468443, then
                        # the digit-phase back edge) solely to decide the
                        # halfway round-up exactly.  The port's literal
                        # pseudocode retry mis-tracks the rescaled bigint's
                        # word count/exponent and emitted 0.000 for halfway
                        # cases (e.g. F10.3 of 0.0745/0.0235).  Resolve the
                        # same decision with exact arithmetic on the
                        # original double: the digit string buf[0..cur]
                        # with param_9[0] represents
                        #   |D| = 0.S * 10^(param_9[0]+1) + tail
                        # with the last digit at place 10^(param_9+1-cur).
                        # Compare 2*tail against that place: above -> round
                        # up; below -> keep; exactly half -> round-half-even
                        # (round up iff the last kept digit is odd).
                        from fractions import Fraction as _Fr
                        _be = (uVar16 >> 0x14) & 0x7FF
                        if _be == 0:
                            _mant = (uVar16 & 0xFFFFF) * 0x100000000 + param_1
                            _e = -0x3FE - 52
                        else:
                            _mant = ((uVar16 & 0xFFFFF) | 0x100000) * 0x100000000 + param_1
                            _e = _be - 0x3FF - 52
                        _D = _Fr(_mant, 2 ** (-_e)) if _e < 0 else _Fr(_mant * 2 ** _e, 1)
                        _k = _sint32(param_9[0]) + 1 - cur    # last-digit place 10^_k
                        _S = int(bytes(buf[0:cur]).decode('latin1'))
                        _trunc = _Fr(_S, 10 ** (-_k)) if _k < 0 else _Fr(_S * 10 ** _k, 1)
                        _twice = 2 * (_D - _trunc)
                        _place = _Fr(1, 10 ** (-_k)) if _k < 0 else _Fr(10 ** _k, 1)
                        if _twice > _place:
                            local_c = 1
                        elif _twice < _place:
                            local_c = 0
                        else:
                            local_c = (buf[cur - 1] - 0x30) & 1
                        goto_a0c0 = True
            # LAB_0046a0c0:
            goto_a1cc = False
            if (param_5 & 0x400000) != 0:
                goto_a1cc = True
            else:
                if local_c != 0:
                    cVar6 = buf[cur - 1]
                    while cVar6 == 0x39:  # '9'
                        cur -= 1
                        cVar6 = buf[cur - 1]
                    buf[cur - 1] = (buf[cur - 1] + 1) & 0xFF
                    if cur == local_14:
                        local_14 -= 1
                        param_9[0] = param_9[0] + 1
                        if (param_5 & 2) != 0:
                            local_30 += 1
                            if param_3 < local_30:
                                local_30 = param_3
                    goto_a1cc = True
                else:
                    if local_30 != 0:
                        goto_a1cc = True
                    else:
                        return _emit_zero_padding(buf, param_3, param_4, param_5, param_9,
                                     param_7, param_8, param_11)
            # LAB_0046a1cc:
            if (param_5 & 0x80) == 0:
                pcVar14 = local_30 - cur + local_14
                if 0 < pcVar14:
                    uVar7 = pcVar14 >> 2
                    pcVar21 = cur
                    while uVar7 != 0:
                        uVar7 -= 1
                        buf[pcVar21:pcVar21 + 4] = b"0000"
                        pcVar21 += 4
                    for _ in range(pcVar14 & 3):
                        buf[pcVar21] = 0x30
                        pcVar21 += 1
                    cur = pcVar21
            else:
                cVar6 = buf[cur - 1]
                while cVar6 == 0x30:  # '0'
                    cur -= 1
                    cVar6 = buf[cur - 1]
            uVar10 = 0
            return _finish(buf, cur, local_14, param_7, param_8, param_11, uVar10)
        # end while (iVar8 < 1)
        iVar8 = _u32(-local_94)
    # end outer do-while(true) -- unreachable: every path exits via a return


def format_double_to_string(param_1: int, param_2: int, param_3: int,
                            param_4: int, param_5: int, param_6: list,
                            param_7, param_8, param_9: list, param_10: list,
                            param_11) -> int:
    buf = param_6  # mutable byte buffer (list of ints)
    err_out = param_10  # int* : kind-code stores
    if param_3 < 1:
        return _emit_single_zero(buf, param_9, param_7, param_8, param_11)
    local_90 = param_1
    uVar7 = param_2 & 0x80000000
    uVar16 = uVar7 ^ param_2
    uVar19 = param_2 & 0x7FF00000
    uVar13 = _u32((uVar16 >> 4) + 0xFC010000)
    if (uVar19 != 0) and (uVar19 != 0x7FF00000):
        # normal finite: kind code +-3, enter conversion
        err_out[0] = (((-1 if (uVar7 != 0) else 0) & 0xFFFFFFFA) + 3) & 0xFFFFFFFF
        return _cvt_finite(buf, param_1, param_2, param_3, param_4, param_5,
                           param_7, param_8, param_9, err_out, param_11,
                           uVar13, uVar16, uVar7)
    if (uVar19 == uVar16) and (param_1 == 0):
        # zero or infinity (mantissa == 0)
        if uVar19 != 0:
            err_out[0] = (((-1 if (uVar7 != 0) else 0) & 0xFFFFFFF8) + 4) & 0xFFFFFFFF
            cur = 0
            for ch in S_INFINITY_0048A07C:
                buf[cur] = ord(ch)
                cur += 1
            param_9[0] = cur
            uVar10 = 0xC if (param_5 & 0x40000000) != 0 else 0
            return _finish(buf, cur, 0, param_7, param_8, param_11, uVar10)
        err_out[0] = (((-1 if (uVar7 != 0) else 0) & 0xFFFFFFFE) + 1) & 0xFFFFFFFF
        return _emit_zero_padding(buf, param_3, param_4, param_5, param_9, param_7, param_8,
                     param_11)
    else:
        # NaN or denormal
        if uVar19 != 0:
            err_out[0] = 0
            cur = 0
            for ch in S_NAN_0048A078:
                buf[cur] = ord(ch)
                cur += 1
            param_9[0] = cur
            uVar10 = 10 if (param_5 & 0x40000000) != 0 else 0
            return _finish(buf, cur, 0, param_7, param_8, param_11, uVar10)
        err_out[0] = (((-1 if (uVar7 != 0) else 0) & 0xFFFFFFFC) + 2) & 0xFFFFFFFF
        if (param_5 & 0x10000000) == 0:
            # hex-format path: 16.16 fixed-point exponent, re-enter at 8164
            local_44 = param_1
            uVar7 = (uVar16 >> 0x14) & 0x7FF
            if uVar7 == 0:
                if uVar16 == 0:
                    iVar8 = 0
                    uVar13 = param_1
                    while 0 < _sint32(uVar13):
                        uVar13 = _u32(uVar13 << 1)
                        iVar8 += 1
                    uVar7 = -iVar8 - 0x14
                else:
                    iVar8 = 0
                    uVar13 = _u32(param_2 << 0xC)
                    while 0 < _sint32(uVar13):
                        uVar13 = _u32(uVar13 << 1)
                        iVar8 += 1
                    uVar7 = -iVar8
                    uVar13 = _u32(uVar13 | (param_1 >> ((0x20 - ((iVar8 + 0xC) & 0xFF)) & 0x1F)))
            else:
                uVar13 = _u32(param_2 << 0xB)
            uVar13 = _u32(((uVar7 - 0x3FF) * 0x10000) | ((uVar13 >> 0xF) & 0xFFFF))
            return _cvt_finite(buf, param_1, param_2, param_3, param_4, param_5,
                               param_7, param_8, param_9, err_out, param_11,
                               uVar13, uVar16, uVar7)
        return _emit_zero_padding(buf, param_3, param_4, param_5, param_9, param_7, param_8,
                     param_11)


FUN_00467f60 = format_double_to_string
