// kdf.cj —— PBKDF2-HMAC-SHA256（纯仓颉，基于 sha256.cj 的 hmacSha256）。
//
// UCXE 口令模式支持 PBKDF2-HMAC-SHA256（KDF id 0x02）。Argon2id 见 argon2.cj。
package unicodex

// pbkdf2Sha256 —— 标准 PBKDF2（PRF = HMAC-SHA256）。
//   password/salt: 字节；iterations: 迭代数；dkLen: 输出长度（32 或 64）。
public func pbkdf2Sha256(password: Array<Byte>, salt: Array<Byte>, iterations: Int64, dkLen: Int64): Array<Byte> {
    let hLen = 32 // HMAC-SHA256 输出长度
    let blocks = (dkLen + hLen - 1) / hLen
    let dk = Array<Byte>(blocks * hLen, repeat: 0)

    var blockIndex = 1
    while (blockIndex <= blocks) {
        // U1 = HMAC(password, salt ‖ INT_BE(blockIndex))。
        let saltBlock = concatBytes(salt, u32BE(blockIndex))
        var u = hmacSha256(password, saltBlock)
        let t = Array<Byte>(hLen, repeat: 0)
        var k = 0
        while (k < hLen) {
            t[k] = u[k]
            k++
        }
        // 后续迭代：Ui = HMAC(password, Ui-1)；T ^= Ui。
        var iter = 1
        while (iter < iterations) {
            u = hmacSha256(password, u)
            var j = 0
            while (j < hLen) {
                t[j] = t[j] ^ u[j]
                j++
            }
            iter++
        }
        let outOff = (blockIndex - 1) * hLen
        var c = 0
        while (c < hLen) {
            dk[outOff + c] = t[c]
            c++
        }
        blockIndex++
    }
    return sliceBytes(dk, 0, dkLen)
}
