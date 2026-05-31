// aes.cj —— 纯仓颉 AES-256 块加密（仅需 decrypt 方向 + encrypt 方向用于 GCM 的 CTR）。
//
// 为什么自实现：Cangjie 的 stdx.crypto.crypto 仅提供 SM4，**没有 AES**。
// UCXE 支持 AES-256-GCM 与 AES-256-CBC，都需要 AES-256 块函数。这里实现标准 AES
// （Rijndael，Nk=8/Nr=14）。GCM/CTR 只用到 encryptBlock；CBC 解密用到 decryptBlock。
//
// 实现为教科书式查表 AES，逐字节正确，未做时序硬化（阅读器场景；MAC 校验前置保护）。
//
// [audit-v2] 安全局限性说明：本文件使用基于查找表的 S-box 实现（AES_SBOX / AES_INV_SBOX），
// 存在 cache-timing 侧信道风险。在纯软件环境中这是基本不可避免的（消除该风险需要
// AES-NI 等硬件指令支持，而仓颉目前无法直接调用）。当前的缓解措施：
//   1. AEAD 标签验证在解密前完成（先验后解），限制了攻击者可触发的解密次数；
//   2. UCXE 阅读器场景下，攻击者通常无法精确测量缓存时序。
// 若未来仓颉支持硬件 AES 指令，应优先迁移至常量时间实现。
package unicodex

// AES S-box（正向替换表）。
let AES_SBOX: Array<Byte> = [
    0x63u8, 0x7cu8, 0x77u8, 0x7bu8, 0xf2u8, 0x6bu8, 0x6fu8, 0xc5u8, 0x30u8, 0x01u8, 0x67u8, 0x2bu8, 0xfeu8, 0xd7u8, 0xabu8, 0x76u8,
    0xcau8, 0x82u8, 0xc9u8, 0x7du8, 0xfau8, 0x59u8, 0x47u8, 0xf0u8, 0xadu8, 0xd4u8, 0xa2u8, 0xafu8, 0x9cu8, 0xa4u8, 0x72u8, 0xc0u8,
    0xb7u8, 0xfdu8, 0x93u8, 0x26u8, 0x36u8, 0x3fu8, 0xf7u8, 0xccu8, 0x34u8, 0xa5u8, 0xe5u8, 0xf1u8, 0x71u8, 0xd8u8, 0x31u8, 0x15u8,
    0x04u8, 0xc7u8, 0x23u8, 0xc3u8, 0x18u8, 0x96u8, 0x05u8, 0x9au8, 0x07u8, 0x12u8, 0x80u8, 0xe2u8, 0xebu8, 0x27u8, 0xb2u8, 0x75u8,
    0x09u8, 0x83u8, 0x2cu8, 0x1au8, 0x1bu8, 0x6eu8, 0x5au8, 0xa0u8, 0x52u8, 0x3bu8, 0xd6u8, 0xb3u8, 0x29u8, 0xe3u8, 0x2fu8, 0x84u8,
    0x53u8, 0xd1u8, 0x00u8, 0xedu8, 0x20u8, 0xfcu8, 0xb1u8, 0x5bu8, 0x6au8, 0xcbu8, 0xbeu8, 0x39u8, 0x4au8, 0x4cu8, 0x58u8, 0xcfu8,
    0xd0u8, 0xefu8, 0xaau8, 0xfbu8, 0x43u8, 0x4du8, 0x33u8, 0x85u8, 0x45u8, 0xf9u8, 0x02u8, 0x7fu8, 0x50u8, 0x3cu8, 0x9fu8, 0xa8u8,
    0x51u8, 0xa3u8, 0x40u8, 0x8fu8, 0x92u8, 0x9du8, 0x38u8, 0xf5u8, 0xbcu8, 0xb6u8, 0xdau8, 0x21u8, 0x10u8, 0xffu8, 0xf3u8, 0xd2u8,
    0xcdu8, 0x0cu8, 0x13u8, 0xecu8, 0x5fu8, 0x97u8, 0x44u8, 0x17u8, 0xc4u8, 0xa7u8, 0x7eu8, 0x3du8, 0x64u8, 0x5du8, 0x19u8, 0x73u8,
    0x60u8, 0x81u8, 0x4fu8, 0xdcu8, 0x22u8, 0x2au8, 0x90u8, 0x88u8, 0x46u8, 0xeeu8, 0xb8u8, 0x14u8, 0xdeu8, 0x5eu8, 0x0bu8, 0xdbu8,
    0xe0u8, 0x32u8, 0x3au8, 0x0au8, 0x49u8, 0x06u8, 0x24u8, 0x5cu8, 0xc2u8, 0xd3u8, 0xacu8, 0x62u8, 0x91u8, 0x95u8, 0xe4u8, 0x79u8,
    0xe7u8, 0xc8u8, 0x37u8, 0x6du8, 0x8du8, 0xd5u8, 0x4eu8, 0xa9u8, 0x6cu8, 0x56u8, 0xf4u8, 0xeau8, 0x65u8, 0x7au8, 0xaeu8, 0x08u8,
    0xbau8, 0x78u8, 0x25u8, 0x2eu8, 0x1cu8, 0xa6u8, 0xb4u8, 0xc6u8, 0xe8u8, 0xddu8, 0x74u8, 0x1fu8, 0x4bu8, 0xbdu8, 0x8bu8, 0x8au8,
    0x70u8, 0x3eu8, 0xb5u8, 0x66u8, 0x48u8, 0x03u8, 0xf6u8, 0x0eu8, 0x61u8, 0x35u8, 0x57u8, 0xb9u8, 0x86u8, 0xc1u8, 0x1du8, 0x9eu8,
    0xe1u8, 0xf8u8, 0x98u8, 0x11u8, 0x69u8, 0xd9u8, 0x8eu8, 0x94u8, 0x9bu8, 0x1eu8, 0x87u8, 0xe9u8, 0xceu8, 0x55u8, 0x28u8, 0xdfu8,
    0x8cu8, 0xa1u8, 0x89u8, 0x0du8, 0xbfu8, 0xe6u8, 0x42u8, 0x68u8, 0x41u8, 0x99u8, 0x2du8, 0x0fu8, 0xb0u8, 0x54u8, 0xbbu8, 0x16u8
]

// 逆 S-box（由正向表生成）。
func buildInvSbox(): Array<Byte> {
    let inv = Array<Byte>(256, repeat: 0)
    var i = 0
    while (i < 256) {
        inv[Int64(AES_SBOX[i])] = UInt8(i)
        i++
    }
    return inv
}
let AES_INV_SBOX: Array<Byte> = buildInvSbox()

// Rcon（轮常量，仅低字节）。
let AES_RCON: Array<Byte> = [
    0x01u8, 0x02u8, 0x04u8, 0x08u8, 0x10u8, 0x20u8, 0x40u8, 0x80u8, 0x1Bu8, 0x36u8,
    0x6Cu8, 0xD8u8, 0xABu8, 0x4Du8
]

// xtime —— GF(2^8) 乘 2（带 0x1B 约简）。
func xtime(b: Byte): Byte {
    let hi = (b & 0x80u8) != 0
    var r = (b << 1) & 0xFFu8
    if (hi) {
        r = r ^ 0x1Bu8
    }
    return r
}

// gmul —— GF(2^8) 一般乘法。
func gmul(a: Byte, b: Byte): Byte {
    var aa = a
    var bb = b
    var p: Byte = 0
    var i = 0
    while (i < 8) {
        if ((bb & 1u8) != 0) {
            p = p ^ aa
        }
        let hi = (aa & 0x80u8) != 0
        aa = (aa << 1) & 0xFFu8
        if (hi) {
            aa = aa ^ 0x1Bu8
        }
        bb = bb >> 1
        i++
    }
    return p
}

// Aes256 —— 持有展开后的轮密钥（Nr=14，共 60 个 32-bit 字 = 240 字节）。
public class Aes256 {
    // roundKeys: 15 个 16 字节轮密钥（含初始轮）。
    let roundKeys: Array<Array<Byte>>

    // init —— 由 32 字节密钥做密钥扩展。
    public init(key: Array<Byte>) {
        if (key.size != 32) {
            throw DecryptionException()
        }
        this.roundKeys = Aes256.expandKey(key)
    }

    // expandKey —— AES-256 密钥扩展，产出 15 个 16 字节轮密钥。
    static func expandKey(key: Array<Byte>): Array<Array<Byte>> {
        let Nk = 8   // 256-bit 密钥 = 8 个字
        let Nr = 14
        let totalWords = 4 * (Nr + 1) // 60
        // w: 60 个 4 字节字。
        let w = Array<Array<Byte>>(totalWords, repeat: Array<Byte>(4, repeat: 0))
        var i = 0
        while (i < Nk) {
            w[i] = [key[4 * i], key[4 * i + 1], key[4 * i + 2], key[4 * i + 3]]
            i++
        }
        i = Nk
        while (i < totalWords) {
            var temp = [w[i - 1][0], w[i - 1][1], w[i - 1][2], w[i - 1][3]]
            if (i % Nk == 0) {
                // RotWord + SubWord + Rcon。
                let t0 = temp[0]
                temp[0] = AES_SBOX[Int64(temp[1])] ^ AES_RCON[(i / Nk) - 1]
                temp[1] = AES_SBOX[Int64(temp[2])]
                temp[2] = AES_SBOX[Int64(temp[3])]
                temp[3] = AES_SBOX[Int64(t0)]
            } else if (i % Nk == 4) {
                // 仅 SubWord。
                temp[0] = AES_SBOX[Int64(temp[0])]
                temp[1] = AES_SBOX[Int64(temp[1])]
                temp[2] = AES_SBOX[Int64(temp[2])]
                temp[3] = AES_SBOX[Int64(temp[3])]
            }
            w[i] = [
                w[i - Nk][0] ^ temp[0],
                w[i - Nk][1] ^ temp[1],
                w[i - Nk][2] ^ temp[2],
                w[i - Nk][3] ^ temp[3]
            ]
            i++
        }
        // 组装 15 个 16 字节轮密钥。
        let rks = Array<Array<Byte>>(Nr + 1, repeat: Array<Byte>(16, repeat: 0))
        var r = 0
        while (r <= Nr) {
            let rk = Array<Byte>(16, repeat: 0)
            var c = 0
            while (c < 4) {
                rk[4 * c] = w[4 * r + c][0]
                rk[4 * c + 1] = w[4 * r + c][1]
                rk[4 * c + 2] = w[4 * r + c][2]
                rk[4 * c + 3] = w[4 * r + c][3]
                c++
            }
            rks[r] = rk
            r++
        }
        return rks
    }

    // encryptBlock —— 加密单个 16 字节块（GCM/CTR 用）。
    public func encryptBlock(input: Array<Byte>): Array<Byte> {
        var state = Array<Byte>(16, repeat: 0)
        var i = 0
        while (i < 16) {
            state[i] = input[i]
            i++
        }
        addRoundKey(state, roundKeys[0])
        var round = 1
        while (round < 14) {
            subBytes(state)
            shiftRows(state)
            mixColumns(state)
            addRoundKey(state, roundKeys[round])
            round++
        }
        subBytes(state)
        shiftRows(state)
        addRoundKey(state, roundKeys[14])
        return state
    }

    // decryptBlock —— 解密单个 16 字节块（CBC 用）。
    public func decryptBlock(input: Array<Byte>): Array<Byte> {
        var state = Array<Byte>(16, repeat: 0)
        var i = 0
        while (i < 16) {
            state[i] = input[i]
            i++
        }
        addRoundKey(state, roundKeys[14])
        var round = 13
        while (round >= 1) {
            invShiftRows(state)
            invSubBytes(state)
            addRoundKey(state, roundKeys[round])
            invMixColumns(state)
            round--
        }
        invShiftRows(state)
        invSubBytes(state)
        addRoundKey(state, roundKeys[0])
        return state
    }
}

// --- 轮函数（state 为列主序 16 字节：state[r + 4*c]）---

func addRoundKey(state: Array<Byte>, rk: Array<Byte>): Unit {
    var i = 0
    while (i < 16) {
        state[i] = state[i] ^ rk[i]
        i++
    }
}

func subBytes(state: Array<Byte>): Unit {
    var i = 0
    while (i < 16) {
        state[i] = AES_SBOX[Int64(state[i])]
        i++
    }
}

func invSubBytes(state: Array<Byte>): Unit {
    var i = 0
    while (i < 16) {
        state[i] = AES_INV_SBOX[Int64(state[i])]
        i++
    }
}

// shiftRows —— 行 r 循环左移 r 列。state 索引：row + 4*col。
func shiftRows(state: Array<Byte>): Unit {
    let t = Array<Byte>(16, repeat: 0)
    var c = 0
    while (c < 4) {
        var r = 0
        while (r < 4) {
            t[r + 4 * c] = state[r + 4 * ((c + r) % 4)]
            r++
        }
        c++
    }
    copyInto(t, state)
}

func invShiftRows(state: Array<Byte>): Unit {
    let t = Array<Byte>(16, repeat: 0)
    var c = 0
    while (c < 4) {
        var r = 0
        while (r < 4) {
            t[r + 4 * c] = state[r + 4 * ((c - r + 4) % 4)]
            r++
        }
        c++
    }
    copyInto(t, state)
}

func mixColumns(state: Array<Byte>): Unit {
    var c = 0
    while (c < 4) {
        let a0 = state[4 * c]
        let a1 = state[4 * c + 1]
        let a2 = state[4 * c + 2]
        let a3 = state[4 * c + 3]
        state[4 * c] = xtime(a0) ^ (xtime(a1) ^ a1) ^ a2 ^ a3
        state[4 * c + 1] = a0 ^ xtime(a1) ^ (xtime(a2) ^ a2) ^ a3
        state[4 * c + 2] = a0 ^ a1 ^ xtime(a2) ^ (xtime(a3) ^ a3)
        state[4 * c + 3] = (xtime(a0) ^ a0) ^ a1 ^ a2 ^ xtime(a3)
        c++
    }
}

func invMixColumns(state: Array<Byte>): Unit {
    var c = 0
    while (c < 4) {
        let a0 = state[4 * c]
        let a1 = state[4 * c + 1]
        let a2 = state[4 * c + 2]
        let a3 = state[4 * c + 3]
        state[4 * c] = gmul(a0, 0x0e) ^ gmul(a1, 0x0b) ^ gmul(a2, 0x0d) ^ gmul(a3, 0x09)
        state[4 * c + 1] = gmul(a0, 0x09) ^ gmul(a1, 0x0e) ^ gmul(a2, 0x0b) ^ gmul(a3, 0x0d)
        state[4 * c + 2] = gmul(a0, 0x0d) ^ gmul(a1, 0x09) ^ gmul(a2, 0x0e) ^ gmul(a3, 0x0b)
        state[4 * c + 3] = gmul(a0, 0x0b) ^ gmul(a1, 0x0d) ^ gmul(a2, 0x09) ^ gmul(a3, 0x0e)
        c++
    }
}

func copyInto(src: Array<Byte>, dst: Array<Byte>): Unit {
    var i = 0
    while (i < src.size) {
        dst[i] = src[i]
        i++
    }
}
