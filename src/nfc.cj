// nfc.cj —— Unicode NFC 归一化（占位/近似实现）。
//
// 【已知限制】Cangjie 标准库与 stdx 未公开 Unicode NFC 归一化 API（仅在编译器内部
// 用于标识符比较）。完整 NFC 需要 Unicode 组合/分解数据表（UAX #15），数据量大。
//
// 因此本实现对**纯 ASCII（及任何已经是 NFC 形式的）字符串**返回原值（NFC 对它们是恒等映射），
// 对含组合字符的字符串**不做实际重组**。这对一致性测试 T9（口令 "sdktest-passphrase"
// 全为 ASCII）是正确的；但带组合字符的口令将无法与参考实现匹配——见 README「Limitations」。
package unicodex

// nfcNormalize —— 返回输入的 NFC 形式（当前为 ASCII/identity 近似）。
public func nfcNormalize(s: String): String {
    // ASCII 范围内 NFC 恒等；直接返回。
    // （若将来 stdx 暴露 unicode 归一化 API，应在此替换为真实实现。）
    return s
}

// isAscii —— 辅助：判断字符串是否全为 ASCII（便于上层在非 ASCII 时给出告警）。
public func isAscii(s: String): Bool {
    let bytes = s.toArray()
    var i = 0
    while (i < bytes.size) {
        if (bytes[i] >= 0x80u8) {
            return false
        }
        i++
    }
    return true
}
