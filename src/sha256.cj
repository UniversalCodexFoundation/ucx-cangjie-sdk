// sha256.cj —— SHA-256 与 HMAC-SHA256 封装。
//
// SHA-256 使用官方 stdx.crypto.digest.SHA256（原生、OpenSSL3 后端，确实存在）。
// HMAC-SHA256 则**自行构造**：stdx 的 HMAC 类「当前仅支持 HMAC-SHA512」（见官方
// digest 示例注释），因此不能直接用它做 SHA256-HMAC；我们用标准 ipad/opad 公式，
// 以原生 SHA256 为底层压缩，得到 HMAC-SHA256。PBKDF2-HMAC-SHA256 与 AES-CBC 的
// Encrypt-then-MAC 都依赖它。
package unicodex

import stdx.crypto.digest.*

// sha256 —— 一次性计算输入的 SHA-256 摘要（32 字节）。
public func sha256(input: Array<Byte>): Array<Byte> {
    let h = SHA256()
    // 空输入时 write 会抛异常（stdx 约定 buffer 不可空）；这里特判。
    if (input.size > 0) {
        h.write(input)
    } else {
        // 对空输入：写入 0 字节会抛异常，因此构造时若无 write 直接 finish
        // 也能得到空消息的 SHA-256（OpenSSL EVP 允许零长度）。但 stdx 的 write
        // 拒绝空 buffer，故空输入直接 finish。
    }
    return h.finish()
}

// SHA256_BLOCK —— SHA-256 的分组长度（字节），HMAC 需要。
let SHA256_BLOCK: Int64 = 64

// hmacSha256 —— 标准 HMAC-SHA256：HMAC(K, m) = H((K' ^ opad) ‖ H((K' ^ ipad) ‖ m))。
//   K' = K（若 |K|≤block）或 H(K)（若 |K|>block），再右补 0 到 block 长度。
public func hmacSha256(key: Array<Byte>, message: Array<Byte>): Array<Byte> {
    // 1) 规约密钥到 block 长度。
    var k = key
    if (k.size > SHA256_BLOCK) {
        k = sha256(k)
    }
    let kp = Array<Byte>(SHA256_BLOCK, repeat: 0)
    var i = 0
    while (i < k.size) {
        kp[i] = k[i]
        i++
    }
    // 2) 构造 ipad/opad 块。
    let inner = Array<Byte>(SHA256_BLOCK, repeat: 0)
    let outer = Array<Byte>(SHA256_BLOCK, repeat: 0)
    var j = 0
    while (j < SHA256_BLOCK) {
        inner[j] = kp[j] ^ 0x36
        outer[j] = kp[j] ^ 0x5C
        j++
    }
    // 3) H(outer ‖ H(inner ‖ message))。
    let innerHash = sha256(concatBytes(inner, message))
    return sha256(concatBytes(outer, innerHash))
}
