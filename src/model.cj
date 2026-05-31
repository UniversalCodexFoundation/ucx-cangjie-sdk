// model.cj —— 数据模型（实现 SDK-API.md §3）。
//
// 这些类是 open()/解析后暴露给调用者的只读视图。可选字段用 Option（?）表达，
// 缺失即 None。每个聚合结构保留一个 raw（原始 JsonValue）以前向兼容未建模字段。
package unicodex

import stdx.encoding.json.*

// --- Codex（metadata/codex.json）---

public class Title {
    public let `main`: String
    public let subtitle: ?String
    public let original: ?String
    public let short: ?String
    init(`main`: String, subtitle: ?String, original: ?String, short: ?String) {
        this.`main` = `main`
        this.subtitle = subtitle
        this.original = original
        this.short = short
    }
}

public class Creator {
    public let name: String
    public let role: String
    public let signatureRef: ?String
    init(name: String, role: String, signatureRef: ?String) {
        this.name = name
        this.role = role
        this.signatureRef = signatureRef
    }
}

public class Identifier {
    public let ucxId: String
    public let isbn: ?String
    public let issn: ?String
    public let doi: ?String
    init(ucxId: String, isbn: ?String, issn: ?String, doi: ?String) {
        this.ucxId = ucxId
        this.isbn = isbn
        this.issn = issn
        this.doi = doi
    }
}

// Description —— 作品描述（codex.json "description"）。
// 包含简介和完整描述，对应规范中的可选嵌套类型。
public class Description {
    public let summary: ?String          // 短摘要
    public let full: ?String             // 完整描述
    init(summary: ?String, full: ?String) {
        this.summary = summary
        this.full = full
    }
}

// Rights —— 版权信息（codex.json "rights"）。
public class Rights {
    public let license: ?String          // 许可证类型（如 "CC-BY-4.0"）
    public let copyrightHolder: ?String  // 版权持有人
    public let statement: ?String        // 版权声明文本
    init(license: ?String, copyrightHolder: ?String, statement: ?String) {
        this.license = license
        this.copyrightHolder = copyrightHolder
        this.statement = statement
    }
}

// Dates —— 日期信息（codex.json "dates"）。
public class Dates {
    public let created: ?String          // 创建日期（ISO 8601）
    public let modified: ?String         // 修改日期
    public let published: ?String        // 出版日期
    init(created: ?String, modified: ?String, published: ?String) {
        this.created = created
        this.modified = modified
        this.published = published
    }
}

// Rating —— 内容分级（codex.json "rating"）。
public class Rating {
    public let system: ?String           // 分级体系（如 "MPAA"）
    public let value: ?String            // 分级值（如 "PG-13"）
    init(system: ?String, value: ?String) {
        this.system = system
        this.value = value
    }
}

// FileVersion —— 文件版本（codex.json "file_version"）。
public class FileVersion {
    public let major: Int64
    public let minor: Int64
    public let patch: ?Int64
    public let label: ?String            // 如 "alpha", "beta", "rc.1"
    init(major: Int64, minor: Int64, patch: ?Int64, label: ?String) {
        this.major = major
        this.minor = minor
        this.patch = patch
        this.label = label
    }
}

// Series —— 系列丛书信息（codex.json "series"）。
public class Series {
    public let name: String              // 系列名称
    public let index: ?Int64             // 本书在系列中的序号
    public let total: ?Int64             // 系列总书数
    init(name: String, index: ?Int64, total: ?Int64) {
        this.name = name
        this.index = index
        this.total = total
    }
}

public class Codex {
    public let ucxId: String             // = identifier.ucxId
    public let title: Title
    public let creators: Array<Creator>  // >= 1
    public let language: String          // BCP-47
    public let status: ?String
    public let wordCount: ?Int64
    public let cover: ?String
    public let identifier: Identifier
    public let schemaVersion: String     // codex.json "version"
    // [P2 fix] 补全缺失的 Codex 类型化字段（对应规范的可选嵌套类型）。
    public let description: ?Description
    public let rights: ?Rights
    public let dates: ?Dates
    public let rating: ?Rating
    public let fileVersion: ?FileVersion
    public let series: ?Series
    public let publisher: ?String        // 出版商名称
    public let genre: ?Array<String>     // 类型/体裁标签列表
    public let tags: ?Array<String>      // 自定义标签列表
    public let raw: JsonValue

    init(ucxId: String, title: Title, creators: Array<Creator>, language: String,
        status: ?String, wordCount: ?Int64, cover: ?String, identifier: Identifier,
        schemaVersion: String, description: ?Description, rights: ?Rights, dates: ?Dates,
        rating: ?Rating, fileVersion: ?FileVersion, series: ?Series, publisher: ?String,
        genre: ?Array<String>, tags: ?Array<String>, raw: JsonValue) {
        this.ucxId = ucxId
        this.title = title
        this.creators = creators
        this.language = language
        this.status = status
        this.wordCount = wordCount
        this.cover = cover
        this.identifier = identifier
        this.schemaVersion = schemaVersion
        this.description = description
        this.rights = rights
        this.dates = dates
        this.rating = rating
        this.fileVersion = fileVersion
        this.series = series
        this.publisher = publisher
        this.genre = genre
        this.tags = tags
        this.raw = raw
    }
}

// --- Structure（content/struct.json）---

public class StructureNode {
    public let title: String              // 唯一必填
    public let file: ?String              // 相对 content/ 的路径（leaf）
    public let children: ?Array<StructureNode>
    public let nodeType: ?String          // JSON key "type"
    public let id: ?String
    public let name: ?String
    public let style: ?String
    public let raw: JsonValue

    init(title: String, file: ?String, children: ?Array<StructureNode>,
        nodeType: ?String, id: ?String, name: ?String, style: ?String, raw: JsonValue) {
        this.title = title
        this.file = file
        this.children = children
        this.nodeType = nodeType
        this.id = id
        this.name = name
        this.style = style
        this.raw = raw
    }

    // isLeaf —— 是否叶子（有 file，无 children）。
    public func isLeaf(): Bool {
        match (file) {
            case Some(_) => return true
            case None => return false
        }
    }
}

public class Structure {
    public let schemaVersion: String      // struct.json "version"
    public let nodes: Array<StructureNode>
    public let raw: JsonValue
    init(schemaVersion: String, nodes: Array<StructureNode>, raw: JsonValue) {
        this.schemaVersion = schemaVersion
        this.nodes = nodes
        this.raw = raw
    }
}

// Chapter —— chapters() 扁平化后的叶子（深度优先，文档顺序）。
public class Chapter {
    public let title: String
    public let file: String   // 相对 content/，如 "chapter-001.md"
    public let path: String   // 归档内绝对路径 "content/{file}"
    init(title: String, file: String, path: String) {
        this.title = title
        this.file = file
        this.path = path
    }
}

// --- Manifest（META-INF/MANIFEST.MF）---

public class ManifestEntry {
    public let name: String       // 归档相对路径
    public let size: Int64        // 存储(密文)字节数
    public let digest: String     // Base64-standard(padded) 原始 BLAKE3；NOT hex
    public let encrypted: Bool
    public let originalSize: ?Int64
    init(name: String, size: Int64, digest: String, encrypted: Bool, originalSize: ?Int64) {
        this.name = name
        this.size = size
        this.digest = digest
        this.encrypted = encrypted
        this.originalSize = originalSize
    }
}

public class Manifest {
    public let manifestVersion: String   // "1.0"
    public let ucxVersion: String        // "1.0"
    public let createdBy: ?String
    public let hashAlgorithm: String     // "BLAKE3"|"SHA256"|"SHA512"
    public let entries: Array<ManifestEntry>
    init(manifestVersion: String, ucxVersion: String, createdBy: ?String,
        hashAlgorithm: String, entries: Array<ManifestEntry>) {
        this.manifestVersion = manifestVersion
        this.ucxVersion = ucxVersion
        this.createdBy = createdBy
        this.hashAlgorithm = hashAlgorithm
        this.entries = entries
    }
}

// --- 校验/验签结果 ---

public class IntegrityEntry {
    public let name: String
    public let expected: String
    public let actual: String
    public let valid: Bool
    init(name: String, expected: String, actual: String, valid: Bool) {
        this.name = name
        this.expected = expected
        this.actual = actual
        this.valid = valid
    }
}

public class IntegrityResult {
    public let valid: Bool                  // 所有条目均通过
    public let entries: Array<IntegrityEntry>
    init(valid: Bool, entries: Array<IntegrityEntry>) {
        this.valid = valid
        this.entries = entries
    }
}

// SignatureStatus —— 验签状态（严格遵循 UCX-FORMAT §6 状态表）。
public enum SignatureStatus {
    | Unsigned
    | Verified
    | ValidWithWarnings
    | Invalid

    public func toString(): String {
        match (this) {
            case Unsigned => return "UNSIGNED"
            case Verified => return "VERIFIED"
            case ValidWithWarnings => return "VALID_WITH_WARNINGS"
            case Invalid => return "INVALID"
        }
    }
}

public class Signer {
    public let signerId: String
    public let subjectCn: ?String
    public let fingerprint: ?String   // lowercase-hex BLAKE3(cert_der)，64 hex
    public let certType: ?String      // "self-signed" | "ca-issued"
    public let layer1Valid: Bool
    public let layer2Valid: Bool
    init(signerId: String, subjectCn: ?String, fingerprint: ?String, certType: ?String,
        layer1Valid: Bool, layer2Valid: Bool) {
        this.signerId = signerId
        this.subjectCn = subjectCn
        this.fingerprint = fingerprint
        this.certType = certType
        this.layer1Valid = layer1Valid
        this.layer2Valid = layer2Valid
    }
}

public class SignatureResult {
    public let status: SignatureStatus
    public let layer1Present: Bool
    public let layer1Valid: Bool
    public let layer2Present: Bool
    public let layer2Valid: Bool
    public let signers: Array<Signer>
    init(status: SignatureStatus, layer1Present: Bool, layer1Valid: Bool,
        layer2Present: Bool, layer2Valid: Bool, signers: Array<Signer>) {
        this.status = status
        this.layer1Present = layer1Present
        this.layer1Valid = layer1Valid
        this.layer2Present = layer2Present
        this.layer2Valid = layer2Valid
        this.signers = signers
    }
}

// Capabilities —— 能力声明（实现 SDK-API.md §7）。
public class Capabilities {
    public let parse: Bool               // 恒 true
    public let integrity: Bool           // BLAKE3 可用
    public let verifySignatures: Bool
    public let decryptDirectKey: Bool
    public let decryptPassphrase: Bool
    public let algorithms: Array<String>
    public let kdfs: Array<String>
    init(parse: Bool, integrity: Bool, verifySignatures: Bool, decryptDirectKey: Bool,
        decryptPassphrase: Bool, algorithms: Array<String>, kdfs: Array<String>) {
        this.parse = parse
        this.integrity = integrity
        this.verifySignatures = verifySignatures
        this.decryptDirectKey = decryptDirectKey
        this.decryptPassphrase = decryptPassphrase
        this.algorithms = algorithms
        this.kdfs = kdfs
    }
}
