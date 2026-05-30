// cbc.cj —— AES-256-CBC 解密 + PKCS#7 去填充（纯仓颉，基于 aes.cj 的 decryptBlock）。
//
// UCXE 的 AES-256-CBC 模式采用 Encrypt-then-MAC：HMAC-SHA256 覆盖 header(8)‖iv‖ciphertext，
// HMAC 校验在 ucxe.cj 的解密驱动里**先做**；本文件只负责 CBC 解密本身。
package unicodex

// aesCbcDecrypt —— AES-256-CBC 解密，输入需为 16 字节整数倍。返回去 PKCS#7 填充后的明文。
//   key: 32 字节；iv: 16 字节；ciphertext: 16 的倍数。
// 任何不合规（长度、填充非法）折叠为 DecryptionException。
public func aesCbcDecrypt(key: Array<Byte>, iv: Array<Byte>, ciphertext: Array<Byte>): Array<Byte> {
    if (key.size != 32 || iv.size != 16) {
        throw DecryptionException()
    }
    if (ciphertext.size == 0 || ciphertext.size % 16 != 0) {
        throw DecryptionException()
    }
    let aes = Aes256(key)
    let out = Array<Byte>(ciphertext.size, repeat: 0)
    var prev = Array<Byte>(16, repeat: 0)
    var i = 0
    while (i < 16) {
        prev[i] = iv[i]
        i++
    }
    var off = 0
    while (off < ciphertext.size) {
        let block = sliceBytes(ciphertext, off, off + 16)
        let dec = aes.decryptBlock(block)
        var k = 0
        while (k < 16) {
            out[off + k] = dec[k] ^ prev[k]
            k++
        }
        prev = block
        off += 16
    }
    return pkcs7Unpad(out)
}

// pkcs7Unpad —— 去除 PKCS#7 填充。填充非法折叠为 DecryptionException。
func pkcs7Unpad(data: Array<Byte>): Array<Byte> {
    if (data.size == 0) {
        throw DecryptionException()
    }
    let padLen = Int64(data[data.size - 1])
    if (padLen <= 0 || padLen > 16 || padLen > data.size) {
        throw DecryptionException()
    }
    // 校验所有填充字节都等于 padLen（常量时间不强求；解密驱动已对外折叠错误）。
    var i = data.size - padLen
    while (i < data.size) {
        if (Int64(data[i]) != padLen) {
            throw DecryptionException()
        }
        i++
    }
    return sliceBytes(data, 0, data.size - padLen)
}
