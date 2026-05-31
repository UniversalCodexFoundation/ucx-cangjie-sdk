// gcm.cj —— AES-256-GCM 认证解密（纯仓颉，基于 aes.cj 的 encryptBlock）。
//
// GCM = CTR 加密 + GHASH 认证。我们只需 **decrypt**：先重算认证标签并常量时间比对，
// 通过后再 CTR 解密。这与参考实现「先验后解（AEAD 内建）」语义一致。
//
// 12 字节 nonce 的标准 GCM：J0 = nonce ‖ 0x00000001。
package unicodex

// ghashMul —— GF(2^128) 乘法 X·H（按位、移位约简，多项式 0xE1...）。
// x、h 为 16 字节大端表示的域元素。
func ghashMul(x: Array<Byte>, h: Array<Byte>): Array<Byte> {
    var z = Array<Byte>(16, repeat: 0)
    // v = h 的可变副本。
    var v = Array<Byte>(16, repeat: 0)
    var t = 0
    while (t < 16) {
        v[t] = h[t]
        t++
    }
    var i = 0
    while (i < 128) {
        // 若 x 的第 i 位（从高位起）为 1，则 z ^= v。
        let byteIdx = i / 8
        let bitIdx = 7 - (i % 8)
        let bit = (x[byteIdx] >> UInt8(bitIdx)) & 1u8
        if (bit == 1u8) {
            var k = 0
            while (k < 16) {
                z[k] = z[k] ^ v[k]
                k++
            }
        }
        // v >>= 1（整体 128 位右移）；若移出的最低位为 1，则 v ^= R（R = 0xE1 << 120）。
        let lsb = v[15] & 1u8
        // 右移 1 位。
        var c = 15
        while (c > 0) {
            v[c] = (v[c] >> 1) | ((v[c - 1] & 1u8) << 7)
            c--
        }
        v[0] = v[0] >> 1
        if (lsb == 1u8) {
            v[0] = v[0] ^ 0xE1u8
        }
        i++
    }
    return z
}

// ghash —— 对数据按 16 字节块逐块 GHASH：Y = (Y ^ block) · H。
func ghash(h: Array<Byte>, data: Array<Byte>): Array<Byte> {
    var y = Array<Byte>(16, repeat: 0)
    var off = 0
    while (off < data.size) {
        var block = Array<Byte>(16, repeat: 0)
        var i = 0
        while (i < 16 && off + i < data.size) {
            block[i] = data[off + i]
            i++
        }
        var k = 0
        while (k < 16) {
            y[k] = y[k] ^ block[k]
            k++
        }
        y = ghashMul(y, h)
        off += 16
    }
    return y
}

// incCtr —— 把 16 字节计数块的低 32 位 +1（大端）。
func incCtr(ctr: Array<Byte>): Unit {
    var i = 15
    while (i >= 12) {
        let v = UInt16(ctr[i]) + 1u16
        ctr[i] = UInt8(v & 0xFFu16)
        if (v <= 0xFFu16) {
            return
        }
        i--
    }
}

// gctr —— GCM 的 CTR 模式：从 icb 开始对 input 逐块 XOR 密钥流。
func gctr(aes: Aes256, icb: Array<Byte>, input: Array<Byte>): Array<Byte> {
    let out = Array<Byte>(input.size, repeat: 0)
    let ctr = Array<Byte>(16, repeat: 0)
    var t = 0
    while (t < 16) {
        ctr[t] = icb[t]
        t++
    }
    var off = 0
    while (off < input.size) {
        let ks = aes.encryptBlock(ctr)
        var i = 0
        while (i < 16 && off + i < input.size) {
            out[off + i] = input[off + i] ^ ks[i]
            i++
        }
        incCtr(ctr)
        off += 16
    }
    return out
}

// lenBlock —— GHASH 末块：u64_be(aadBits) ‖ u64_be(ctBits)。
func lenBlock(aadLen: Int64, ctLen: Int64): Array<Byte> {
    let out = Array<Byte>(16, repeat: 0)
    let aadBits = aadLen * 8
    let ctBits = ctLen * 8
    var i = 0
    while (i < 8) {
        out[7 - i] = UInt8((aadBits >> (8 * i)) & 0xFF)
        out[15 - i] = UInt8((ctBits >> (8 * i)) & 0xFF)
        i++
    }
    return out
}

// aesGcmDecrypt —— AES-256-GCM 认证解密。
//   key:        32 字节
//   nonce:      12 字节
//   ciphertext: 密文（不含 tag）
//   tag:        16 字节
//   aad:        附加认证数据
// 认证失败抛 DecryptionException；成功返回明文。
public func aesGcmDecrypt(key: Array<Byte>, nonce: Array<Byte>, ciphertext: Array<Byte>,
    tag: Array<Byte>, aad: Array<Byte>): Array<Byte> {
    if (nonce.size != 12 || tag.size != 16) {
        throw DecryptionException()
    }
    let aes = Aes256(key)
    // H = E_K(0^128)。
    let h = aes.encryptBlock(Array<Byte>(16, repeat: 0))
    // J0 = nonce ‖ 0x00000001（12 字节 nonce 情形）。
    let j0 = Array<Byte>(16, repeat: 0)
    var i = 0
    while (i < 12) {
        j0[i] = nonce[i]
        i++
    }
    j0[15] = 1u8

    // GHASH 输入：AAD（补零到 16）‖ C（补零到 16）‖ len_block。
    let aadPadded = padTo16(aad)
    let ctPadded = padTo16(ciphertext)
    var ghashInput = concatBytes(aadPadded, ctPadded)
    ghashInput = concatBytes(ghashInput, lenBlock(aad.size, ciphertext.size))
    let s = ghash(h, ghashInput)
    // tag' = GCTR(J0, S)。
    let computedTag = gctr(aes, j0, s)
    // 常量时间比对。
    if (!constantTimeEqual(computedTag, tag)) {
        throw DecryptionException()
    }
    // 解密：从 inc32(J0) 起做 CTR。
    let icb = Array<Byte>(16, repeat: 0)
    var j = 0
    while (j < 16) {
        icb[j] = j0[j]
        j++
    }
    incCtr(icb)
    return gctr(aes, icb, ciphertext)
}

// padTo16 —— 末尾补零到 16 的倍数（长度为 0 时返回空，不补整块）。
func padTo16(data: Array<Byte>): Array<Byte> {
    let rem = data.size % 16
    if (rem == 0) {
        return data
    }
    let padded = Array<Byte>(data.size + (16 - rem), repeat: 0)
    var i = 0
    while (i < data.size) {
        padded[i] = data[i]
        i++
    }
    return padded
}
