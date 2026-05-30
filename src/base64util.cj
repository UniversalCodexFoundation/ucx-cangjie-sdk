// base64util.cj —— 标准 Base64（带 padding）编解码封装。
//
// 封装官方 stdx.encoding.base64。stdx 的 toBase64String/fromBase64String 使用
// RFC 4648 标准字母表并带 '=' padding——正是 UCX MANIFEST 摘要所需。
package unicodex

import stdx.encoding.base64.*

// toBase64Std —— 字节数组 → 标准 Base64（padded）字符串。
public func toBase64Std(data: Array<Byte>): String {
    return toBase64String(data)
}

// fromBase64Std —— 标准 Base64 字符串 → 字节数组。解码失败抛 ParseException。
public func fromBase64Std(text: String): Array<Byte> {
    match (fromBase64String(text)) {
        case Some(bytes) => return bytes
        case None => throw ParseException("invalid base64: ${text}")
    }
}
