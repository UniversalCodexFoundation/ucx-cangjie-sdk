// bytes.cj —— 字节操作工具函数（小端/大端整数读写、切片、比较、十六进制）。
//
// 这些是整个 SDK 的底层依赖：ZIP/UCXE 二进制解析、签名块定位、加密原语都用到。
// 全部为纯函数，避免对平台字节序的隐式假设——所有整数读写显式按 LE 或 BE。
package unicodex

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
public func constantTimeEqual(a: Array<Byte>, b: Array<Byte>): Bool {
    if (a.size != b.size) {
        return false
    }
    var diff: UInt8 = 0
    var i = 0
    while (i < a.size) {
        diff |= (a[i] ^ b[i])
        i++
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
    out[0] = Byte(v & 0xFF)
    out[1] = Byte((v >> 8) & 0xFF)
    out[2] = Byte((v >> 16) & 0xFF)
    out[3] = Byte((v >> 24) & 0xFF)
    return out
}

// u32BE —— 把 Int64 的低 32 位编码为大端 4 字节（分块 nonce、L2 chunk 计数用）。
public func u32BE(v: Int64): Array<Byte> {
    let out = Array<Byte>(4, repeat: 0)
    out[0] = Byte((v >> 24) & 0xFF)
    out[1] = Byte((v >> 16) & 0xFF)
    out[2] = Byte((v >> 8) & 0xFF)
    out[3] = Byte(v & 0xFF)
    return out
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
