// errors.cj —— Unicodex 统一错误模型（实现 SDK-API.md §5）。
//
// 仓颉以异常机制建模错误：所有 SDK 异常派生自 UcxException，按类别分子类。
// 关键纪律：解密失败必须折叠为单一**不透明** DecryptionError，
//          不泄露具体原因（防 padding/auth oracle，对齐参考实现）。
package unicodex

// UcxException —— 所有 Unicodex SDK 异常的基类。
open class UcxException <: Exception {
    public init(message: String) {
        super(message)
    }
}

// InvalidFormatException —— 非 ZIP / mimetype 不符 / UCX MAJOR>1 / UCXE magic|version 非法。
public class InvalidFormatException <: UcxException {
    public init(message: String) {
        super(message)
    }
}

// NotFoundException —— 请求的条目/章节不存在。
public class NotFoundException <: UcxException {
    public init(message: String) {
        super(message)
    }
}

// ParseException —— JSON / MANIFEST 解析失败。
public class ParseException <: UcxException {
    public init(message: String) {
        super(message)
    }
}

// UnsupportedException —— 该 SDK 未实现的算法/KDF/能力（对应 §7 未实现项）。
public class UnsupportedException <: UcxException {
    public init(message: String) {
        super(message)
    }
}

// DecryptionException —— 任何解密失败。**不透明**：统一文案，不携带具体原因。
public class DecryptionException <: UcxException {
    public init() {
        super("decryption failed")
    }
}

// IoException —— 文件读写失败（I/O 错误可透传更具体的描述）。
public class IoException <: UcxException {
    public init(message: String) {
        super(message)
    }
}
