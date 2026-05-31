// bytes.cj —— 字节操作工具函数（小端/大端整数读写、切片、比较、十六进制）。
//
// 这些是整个 SDK 的底层依赖：ZIP/UCXE 二进制解析、签名块定位、加密原语都用到。
// 全部为纯函数，避免对平台字节序的隐式假设——所有整数读写显式按 LE 或 BE。
package unicodex

// wrappingAddU32 —— 无溢出的 UInt32 加法（mod 2^32，密码学运算必需）。
// Cangjie 默认对溢出抛 OverflowException，但 BLAKE3/ChaCha20 等密码算法的
// 混合函数依赖 mod 2^32 回绕语义，因此用 UInt64 中间值避免溢出。
public func wrappingAddU32(a: UInt32, b: UInt32): UInt32 {
    return UInt32((UInt64(a) + UInt64(b)) & 0xFFFFFFFF)
}

// wrappingAddU64 —— 无溢出的 UInt64 加法（mod 2^64，Blake2b/Argon2 必需）。
// 拆为高低 32 位分别相加并传播进位，结果自然截断到 64 位。
public func wrappingAddU64(a: UInt64, b: UInt64): UInt64 {
    let alo = a & 0xFFFFFFFF
    let ahi = a >> 32
    let blo = b & 0xFFFFFFFF
    let bhi = b >> 32
    let sumlo = alo + blo
    let carry = sumlo >> 32
    let rlo = sumlo & 0xFFFFFFFF
    let rhi = (ahi + bhi + carry) & 0xFFFFFFFF
    return (rhi << 32) | rlo
}

// wrappingSubU64 —— 无溢出的 UInt64 减法（mod 2^64）。
// Cangjie 默认减法下溢抛 OverflowException，但 Poly1305 等需要 mod 2^64 语义。
// 拆为高低 32 位分别相减并传播借位，结果自然截断到 64 位。
public func wrappingSubU64(a: UInt64, b: UInt64): UInt64 {
    if (a >= b) {
        return a - b
    }
    let alo = a & 0xFFFFFFFF
    let ahi = a >> 32
    let blo = b & 0xFFFFFFFF
    let bhi = b >> 32
    var rlo: UInt64
    var borrow: UInt64
    if (alo >= blo) {
        rlo = alo - blo
        borrow = 0u64
    } else {
        rlo = (alo + 0x100000000) - blo
        borrow = 1u64
    }
    let rhi = (ahi + 0x100000000 - bhi - borrow) & 0xFFFFFFFF
    return (rhi << 32) | rlo
}

// sliceBytes —— 返回 data[start, end) 的拷贝（end 独占）。越界即抛 ParseException。
public func sliceBytes(data: Array<Byte>, start: Int64, end: Int64): Array<Byte> {
    if (start < 0 || end > data.size || start > end) {
        throw ParseException("byte slice out of range: [${start}, ${end}) of ${data.size}")
    }
    let out = Array<Byte>(end - start, repeat: 0)
    var i = 0
    while (i < end - start) {
        out[i] = data[start + i]
        i++
    }
    return out
}

// concatBytes —— 拼接两个字节数组。
public func concatBytes(a: Array<Byte>, b: Array<Byte>): Array<Byte> {
    let out = Array<Byte>(a.size + b.size, repeat: 0)
    var i = 0
    while (i < a.size) {
        out[i] = a[i]
        i++
    }
    var j = 0
    while (j < b.size) {
        out[a.size + j] = b[j]
        j++
    }
    return out
}

// concat3 —— 拼接三个字节数组（AAD 构造常用）。
public func concat3(a: Array<Byte>, b: Array<Byte>, c: Array<Byte>): Array<Byte> {
    return concatBytes(concatBytes(a, b), c)
}

// bytesEqual —— 普通相等比较（非常量时间；用于非密码学敏感场景，如 magic 比对）。
public func bytesEqual(a: Array<Byte>, b: Array<Byte>): Bool {
    if (a.size != b.size) {
        return false
    }
    var i = 0
    while (i < a.size) {
        if (a[i] != b[i]) {
            return false
        }
        i++
    }
    return true
}

// constantTimeEqual —— 常量时间相等比较（用于 MAC/tag 校验，防时序攻击）。
// [P1 fix] 长度不等时仍遍历较短数组的全部字节做 XOR，避免提前返回泄露长度信息。
// 虽然当前所有调用方的 tag 长度由算法固定（GCM 16B / Poly1305 16B / HMAC 32B），
// 攻击者无法控制长度不匹配，但函数约定声称"常量时间"就应完全满足此契约。
public func constantTimeEqual(a: Array<Byte>, b: Array<Byte>): Bool {
    // 长度不等时标记结果为不等，但仍遍历较短数组的全部字节。
    var diff: UInt8 = 0
    let minLen = if (a.size < b.size) { a.size } else { b.size }
    var i = 0
    while (i < minLen) {
        diff |= (a[i] ^ b[i])
        i++
    }
    // 长度不匹配 -> 结果一定为不等。
    if (a.size != b.size) {
        diff |= 1
    }
    return diff == 0
}

// readU16LE —— 从 data[off] 读小端 u16。
public func readU16LE(data: Array<Byte>, off: Int64): Int64 {
    return Int64(data[off]) | (Int64(data[off + 1]) << 8)
}

// readU32LE —— 从 data[off] 读小端 u32（返回 Int64 以避免符号问题）。
public func readU32LE(data: Array<Byte>, off: Int64): Int64 {
    return Int64(data[off]) |
        (Int64(data[off + 1]) << 8) |
        (Int64(data[off + 2]) << 16) |
        (Int64(data[off + 3]) << 24)
}

// readU64LE —— 从 data[off] 读小端 u64。返回 Int64（容量足够 16 GiB 级长度）。
public func readU64LE(data: Array<Byte>, off: Int64): Int64 {
    var v: Int64 = 0
    var i = 0
    while (i < 8) {
        v |= (Int64(data[off + i]) << (8 * i))
        i++
    }
    return v
}

// u32LE —— 把 Int64 的低 32 位编码为小端 4 字节。
public func u32LE(v: Int64): Array<Byte> {
    let out = Array<Byte>(4, repeat: 0)
    out[0] = UInt8(v & 0xFF)
    out[1] = UInt8((v >> 8) & 0xFF)
    out[2] = UInt8((v >> 16) & 0xFF)
    out[3] = UInt8((v >> 24) & 0xFF)
    return out
}

// u32BE —— 把 Int64 的低 32 位编码为大端 4 字节（分块 nonce、L2 chunk 计数用）。
public func u32BE(v: Int64): Array<Byte> {
    let out = Array<Byte>(4, repeat: 0)
    out[0] = UInt8((v >> 24) & 0xFF)
    out[1] = UInt8((v >> 16) & 0xFF)
    out[2] = UInt8((v >> 8) & 0xFF)
    out[3] = UInt8(v & 0xFF)
    return out
}

// zeroBytes —— 尽力清零字节数组（密钥/口令材料用完后擦除）。
// 在 GC 语言中无法保证确定性清零（运行时可能保留副本），但 best-effort 清零
// 仍是密码学最佳实践的推荐做法。逐字节写入 0 以避免编译器将清零操作优化掉。
public func zeroBytes(data: Array<Byte>): Unit {
    var i = 0
    while (i < data.size) {
        data[i] = 0
        i++
    }
}

// toHexLower —— 字节数组转小写十六进制字符串（证书指纹用）。
public func toHexLower(data: Array<Byte>): String {
    // 十六进制数字作为 Rune 数组（按半字节索引）。
    let digits: Array<Rune> = [
        r'0', r'1', r'2', r'3', r'4', r'5', r'6', r'7',
        r'8', r'9', r'a', r'b', r'c', r'd', r'e', r'f'
    ]
    let sb = StringBuilder()
    var i = 0
    while (i < data.size) {
        let b = Int64(data[i])
        sb.append(digits[(b >> 4) & 0xF])
        sb.append(digits[b & 0xF])
        i++
    }
    return sb.toString()
}
