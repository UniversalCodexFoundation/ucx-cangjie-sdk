// base64util.cj —— 标准 Base64（带 padding）编解码。
//
// 编码复用 stdx.encoding.base64.toBase64String（RFC 4648 标准字母表，'=' padding），
// 正是 UCX MANIFEST 摘要所需。
//
// 解码使用纯仓颉实现：stdx 1.0.x 的 fromBase64String 在 cjc 1.0.5 下触发
// OverflowException（内部 Byte() 构造与新编译器的溢出检查冲突），因此自实现绕过。
package unicodex

import stdx.encoding.base64.*
import std.collection.*

// toBase64Std —— 字节数组 -> 标准 Base64（padded）字符串。
public func toBase64Std(data: Array<Byte>): String {
    return toBase64String(data)
}

// fromBase64Std —— 标准 Base64 字符串 -> 字节数组。解码失败抛 ParseException。
// 纯仓颉实现，避免 stdx fromBase64String 的溢出问题。
public func fromBase64Std(text: String): Array<Byte> {
    let chars = text.toRuneArray()
    // 去除尾部 padding '='。
    var end = chars.size
    while (end > 0 && chars[end - 1] == r'=') {
        end--
    }
    // 每 4 个 base64 字符 -> 3 字节（末尾可能不足 4 个）。
    var out = ArrayList<UInt8>()
    var i = 0
    while (i < end) {
        let n = end - i
        let a = b64CharToVal(chars[i])
        let b = if (i + 1 < end) { b64CharToVal(chars[i + 1]) } else { 0 }
        let c = if (i + 2 < end) { b64CharToVal(chars[i + 2]) } else { 0 }
        let d = if (i + 3 < end) { b64CharToVal(chars[i + 3]) } else { 0 }
        // 第 1 字节：a<<2 | b>>4。
        out.add(UInt8(((a << 2) | (b >> 4)) & 0xFF))
        // 第 2 字节（仅当输入 >= 3 个字符时）。
        if (n >= 3) {
            out.add(UInt8(((b << 4) | (c >> 2)) & 0xFF))
        }
        // 第 3 字节（仅当输入 >= 4 个字符时）。
        if (n >= 4) {
            out.add(UInt8(((c << 6) | d) & 0xFF))
        }
        i += 4
    }
    return out.toArray()
}

// b64CharToVal —— 单个 base64 字符 -> 6 位值。非法字符抛 ParseException。
func b64CharToVal(c: Rune): Int64 {
    if (c >= r'A' && c <= r'Z') {
        return Int64(UInt32(c) - UInt32(r'A'))
    }
    if (c >= r'a' && c <= r'z') {
        return Int64(UInt32(c) - UInt32(r'a')) + 26
    }
    if (c >= r'0' && c <= r'9') {
        return Int64(UInt32(c) - UInt32(r'0')) + 52
    }
    if (c == r'+') {
        return 62
    }
    if (c == r'/') {
        return 63
    }
    throw ParseException("invalid base64 character")
}
