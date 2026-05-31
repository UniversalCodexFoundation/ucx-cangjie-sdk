// chacha20.cj —— ChaCha20-Poly1305 AEAD 认证解密（纯仓颉）。
//
// 为什么自实现：Cangjie 的 stdx.crypto 没有 ChaCha20/Poly1305。
// 实现 RFC 8439：ChaCha20 流密码 + Poly1305 MAC，IETF 12 字节 nonce 变体。
package unicodex

// rotl32 —— 32 位循环左移。
func rotl32(x: UInt32, n: UInt32): UInt32 {
    return (x << n) | (x >> (32u32 - n))
}

// quarterRound —— ChaCha 的 1/4 轮，作用于状态数组 st 的 a,b,c,d 索引。
func quarterRound(st: Array<UInt32>, a: Int64, b: Int64, c: Int64, d: Int64): Unit {
    st[a] = wrappingAddU32(st[a], st[b]); st[d] = rotl32(st[d] ^ st[a], 16)
    st[c] = wrappingAddU32(st[c], st[d]); st[b] = rotl32(st[b] ^ st[c], 12)
    st[a] = wrappingAddU32(st[a], st[b]); st[d] = rotl32(st[d] ^ st[a], 8)
    st[c] = wrappingAddU32(st[c], st[d]); st[b] = rotl32(st[b] ^ st[c], 7)
}

// u32FromLE —— 从 data[off] 读小端 u32。
func u32FromLE(data: Array<Byte>, off: Int64): UInt32 {
    return UInt32(data[off]) | (UInt32(data[off + 1]) << 8) |
        (UInt32(data[off + 2]) << 16) | (UInt32(data[off + 3]) << 24)
}

// chachaBlock —— 生成第 counter 个 64 字节密钥流块。
func chachaBlock(key: Array<Byte>, counter: UInt32, nonce: Array<Byte>): Array<Byte> {
    let st = Array<UInt32>(16, repeat: 0)
    // 常量 "expand 32-byte k"。
    st[0] = 0x61707865u32
    st[1] = 0x3320646Eu32
    st[2] = 0x79622D32u32
    st[3] = 0x6B206574u32
    var i = 0
    while (i < 8) {
        st[4 + i] = u32FromLE(key, i * 4)
        i++
    }
    st[12] = counter
    st[13] = u32FromLE(nonce, 0)
    st[14] = u32FromLE(nonce, 4)
    st[15] = u32FromLE(nonce, 8)

    let working = Array<UInt32>(16, repeat: 0)
    var k = 0
    while (k < 16) {
        working[k] = st[k]
        k++
    }
    // 20 轮 = 10 次 (列轮 + 对角轮)。
    var r = 0
    while (r < 10) {
        quarterRound(working, 0, 4, 8, 12)
        quarterRound(working, 1, 5, 9, 13)
        quarterRound(working, 2, 6, 10, 14)
        quarterRound(working, 3, 7, 11, 15)
        quarterRound(working, 0, 5, 10, 15)
        quarterRound(working, 1, 6, 11, 12)
        quarterRound(working, 2, 7, 8, 13)
        quarterRound(working, 3, 4, 9, 14)
        r++
    }
    let out = Array<Byte>(64, repeat: 0)
    var j = 0
    while (j < 16) {
        let v = wrappingAddU32(working[j], st[j])
        out[j * 4] = UInt8(v & 0xFFu32)
        out[j * 4 + 1] = UInt8((v >> 8) & 0xFFu32)
        out[j * 4 + 2] = UInt8((v >> 16) & 0xFFu32)
        out[j * 4 + 3] = UInt8((v >> 24) & 0xFFu32)
        j++
    }
    return out
}

// chacha20Xor —— 用从 initialCounter 起的密钥流对 data 做 XOR（加解密同一操作）。
func chacha20Xor(key: Array<Byte>, nonce: Array<Byte>, initialCounter: UInt32, data: Array<Byte>): Array<Byte> {
    let out = Array<Byte>(data.size, repeat: 0)
    var counter = initialCounter
    var off = 0
    while (off < data.size) {
        let ks = chachaBlock(key, counter, nonce)
        var i = 0
        while (i < 64 && off + i < data.size) {
            out[off + i] = data[off + i] ^ ks[i]
            i++
        }
        counter = wrappingAddU32(counter, 1u32)
        off += 64
    }
    return out
}

// --- Poly1305 ---
// 采用 130 位整数算法。为避免大整数库依赖，用 5 个 26 位肢体（limb）实现。

// poly1305Mac —— 计算 Poly1305(msg) 标签，key 为 32 字节一次性密钥。
func poly1305Mac(key: Array<Byte>, msg: Array<Byte>): Array<Byte> {
    // r（夹紧）与 s。
    // r 的低 16 字节，按掩码夹紧。
    var r0 = UInt64(u32FromLE(key, 0)) & 0x3ffffff
    var r1 = (UInt64(u32FromLE(key, 3)) >> 2) & 0x3ffff03
    var r2 = (UInt64(u32FromLE(key, 6)) >> 4) & 0x3ffc0ff
    var r3 = (UInt64(u32FromLE(key, 9)) >> 6) & 0x3f03fff
    var r4 = (UInt64(u32FromLE(key, 12)) >> 8) & 0x00fffff

    var h0: UInt64 = 0
    var h1: UInt64 = 0
    var h2: UInt64 = 0
    var h3: UInt64 = 0
    var h4: UInt64 = 0

    let s1 = r1 * 5
    let s2 = r2 * 5
    let s3 = r3 * 5
    let s4 = r4 * 5

    var off = 0
    while (off < msg.size) {
        // 取最多 16 字节块，附加“高位 1”。
        var blockLen = msg.size - off
        if (blockLen > 16) {
            blockLen = 16
        }
        let block = Array<Byte>(17, repeat: 0)
        var c = 0
        while (c < blockLen) {
            block[c] = msg[off + c]
            c++
        }
        block[blockLen] = 1u8 // 附加位（对完整块在第 16 字节，对末块在 blockLen 处）

        // 把 17 字节小端读成 5 个 26 位肢体。
        let t0 = u32FromLE17(block, 0)
        let t1 = u32FromLE17(block, 3)
        let t2 = u32FromLE17(block, 6)
        let t3 = u32FromLE17(block, 9)
        let t4 = u32FromLE17(block, 12)

        h0 += UInt64(t0) & 0x3ffffff
        h1 += (UInt64(t1) >> 2) & 0x3ffffff
        h2 += (UInt64(t2) >> 4) & 0x3ffffff
        h3 += (UInt64(t3) >> 6) & 0x3ffffff
        h4 += (UInt64(t4) >> 8) | (UInt64(block[16]) << 24)

        // h *= r （带 5 的折叠约简）。
        let d0 = h0 * r0 + h1 * s4 + h2 * s3 + h3 * s2 + h4 * s1
        let d1 = h0 * r1 + h1 * r0 + h2 * s4 + h3 * s3 + h4 * s2
        let d2 = h0 * r2 + h1 * r1 + h2 * r0 + h3 * s4 + h4 * s3
        let d3 = h0 * r3 + h1 * r2 + h2 * r1 + h3 * r0 + h4 * s4
        let d4 = h0 * r4 + h1 * r3 + h2 * r2 + h3 * r1 + h4 * r0

        // 进位归约到 26 位肢体。
        var carry = d0 >> 26
        h0 = d0 & 0x3ffffff
        let d1c = d1 + carry
        carry = d1c >> 26
        h1 = d1c & 0x3ffffff
        let d2c = d2 + carry
        carry = d2c >> 26
        h2 = d2c & 0x3ffffff
        let d3c = d3 + carry
        carry = d3c >> 26
        h3 = d3c & 0x3ffffff
        let d4c = d4 + carry
        carry = d4c >> 26
        h4 = d4c & 0x3ffffff
        h0 += carry * 5
        carry = h0 >> 26
        h0 = h0 & 0x3ffffff
        h1 += carry

        off += 16
    }

    // 最终进位归约。
    var carry = h1 >> 26
    h1 = h1 & 0x3ffffff
    h2 += carry
    carry = h2 >> 26
    h2 = h2 & 0x3ffffff
    h3 += carry
    carry = h3 >> 26
    h3 = h3 & 0x3ffffff
    h4 += carry
    carry = h4 >> 26
    h4 = h4 & 0x3ffffff
    h0 += carry * 5
    carry = h0 >> 26
    h0 = h0 & 0x3ffffff
    h1 += carry

    // 计算 h - p（p = 2^130 - 5），若 ≥ p 则用差值。
    var g0 = h0 + 5
    carry = g0 >> 26
    g0 = g0 & 0x3ffffff
    var g1 = h1 + carry
    carry = g1 >> 26
    g1 = g1 & 0x3ffffff
    var g2 = h2 + carry
    carry = g2 >> 26
    g2 = g2 & 0x3ffffff
    var g3 = h3 + carry
    carry = g3 >> 26
    g3 = g3 & 0x3ffffff
    var g4 = wrappingSubU64(h4 + carry, 1u64 << 26)

    // 若 g4 未发生借位（最高位为 0，即 h >= p）则用 g（= h - p），否则用 h。
    // wrappingSubU64 在借位时回绕使最高位变 1，据此判断。
    let useG = (g4 >> 63) == 0
    if (useG) {
        h0 = g0; h1 = g1; h2 = g2; h3 = g3; h4 = g4 & 0x3ffffff
    }

    // 组装 128 位 h，并加 s。
    var f0 = (h0 | (h1 << 26)) & 0xffffffff
    var f1 = ((h1 >> 6) | (h2 << 20)) & 0xffffffff
    var f2 = ((h2 >> 12) | (h3 << 14)) & 0xffffffff
    var f3 = ((h3 >> 18) | (h4 << 8)) & 0xffffffff

    let s0 = UInt64(u32FromLE(key, 16))
    let s0b = UInt64(u32FromLE(key, 20))
    let s0c = UInt64(u32FromLE(key, 24))
    let s0d = UInt64(u32FromLE(key, 28))

    var acc = f0 + s0
    f0 = acc & 0xffffffff
    acc = f1 + s0b + (acc >> 32)
    f1 = acc & 0xffffffff
    acc = f2 + s0c + (acc >> 32)
    f2 = acc & 0xffffffff
    acc = f3 + s0d + (acc >> 32)
    f3 = acc & 0xffffffff

    let tag = Array<Byte>(16, repeat: 0)
    writeU32LE(tag, 0, UInt32(f0 & 0xffffffff))
    writeU32LE(tag, 4, UInt32(f1 & 0xffffffff))
    writeU32LE(tag, 8, UInt32(f2 & 0xffffffff))
    writeU32LE(tag, 12, UInt32(f3 & 0xffffffff))
    return tag
}

// u32FromLE17 —— 从 17 字节缓冲读小端 u32（越界视为 0）。
func u32FromLE17(data: Array<Byte>, off: Int64): UInt32 {
    var v: UInt32 = 0
    var i = 0
    while (i < 4) {
        if (off + i < data.size) {
            v = v | (UInt32(data[off + i]) << (8 * i))
        }
        i++
    }
    return v
}

// writeU32LE —— 把 u32 小端写入 dst[off]。
func writeU32LE(dst: Array<Byte>, off: Int64, v: UInt32): Unit {
    dst[off] = UInt8(v & 0xFFu32)
    dst[off + 1] = UInt8((v >> 8) & 0xFFu32)
    dst[off + 2] = UInt8((v >> 16) & 0xFFu32)
    dst[off + 3] = UInt8((v >> 24) & 0xFFu32)
}

// pad16 —— Poly1305 over AEAD 用：返回长度补到 16 倍数所需的 0 字节数对应的填充。
func poly16Pad(len: Int64): Array<Byte> {
    let rem = len % 16
    if (rem == 0) {
        return Array<Byte>(0, repeat: 0)
    }
    return Array<Byte>(16 - rem, repeat: 0)
}

// u64LE —— u64 小端 8 字节。
func u64LE(v: Int64): Array<Byte> {
    let out = Array<Byte>(8, repeat: 0)
    var i = 0
    while (i < 8) {
        out[i] = UInt8((v >> (8 * i)) & 0xFF)
        i++
    }
    return out
}

// chacha20Poly1305Decrypt —— RFC 8439 AEAD 解密。
//   key: 32 字节；nonce: 12 字节；ciphertext（不含 tag）；tag: 16 字节；aad。
// 认证失败抛 DecryptionException。
public func chacha20Poly1305Decrypt(key: Array<Byte>, nonce: Array<Byte>, ciphertext: Array<Byte>,
    tag: Array<Byte>, aad: Array<Byte>): Array<Byte> {
    if (key.size != 32 || nonce.size != 12 || tag.size != 16) {
        throw DecryptionException()
    }
    // Poly1305 一次性密钥 = ChaCha20 块 0 的前 32 字节。
    let block0 = chachaBlock(key, 0u32, nonce)
    let polyKey = sliceBytes(block0, 0, 32)

    // MAC 输入：aad ‖ pad16 ‖ ciphertext ‖ pad16 ‖ u64le(aadLen) ‖ u64le(ctLen)。
    var macData = concatBytes(aad, poly16Pad(aad.size))
    macData = concatBytes(macData, ciphertext)
    macData = concatBytes(macData, poly16Pad(ciphertext.size))
    macData = concatBytes(macData, u64LE(aad.size))
    macData = concatBytes(macData, u64LE(ciphertext.size))

    let computedTag = poly1305Mac(polyKey, macData)
    if (!constantTimeEqual(computedTag, tag)) {
        throw DecryptionException()
    }
    // 解密：ChaCha20 从 counter=1 起。
    return chacha20Xor(key, nonce, 1u32, ciphertext)
}
