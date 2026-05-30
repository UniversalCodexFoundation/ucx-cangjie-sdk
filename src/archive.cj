// archive.cj —— 顶层公开 API：UcxArchive 与模块级操作（实现 SDK-API.md §4）。
//
// open/openBytes → 校验 ZIP magic@0 → 校验 mimetype → 解析 codex/struct/manifest。
// 元数据/结构/manifest 同步可用；章节读取、完整性、验签、解密按需调用。
package unicodex

import std.fs.*
import std.io.*
import std.collection.*

// UcxArchive —— open() 返回的句柄。
public class UcxArchive {
    let zip: ZipArchive
    let rawBytes: Array<Byte>
    public let codex: Codex
    public let structure: Structure
    public let manifest: Manifest
    public let filePath: ?String

    init(zip: ZipArchive, rawBytes: Array<Byte>, codex: Codex, structure: Structure,
        manifest: Manifest, filePath: ?String) {
        this.zip = zip
        this.rawBytes = rawBytes
        this.codex = codex
        this.structure = structure
        this.manifest = manifest
        this.filePath = filePath
    }

    // chapters —— 深度优先扁平化所有 leaf，按文档顺序。
    public func chapters(): Array<Chapter> {
        return flattenChapters(structure)
    }

    // listFiles —— 归档内全部条目名（按 ZIP 顺序）。
    public func listFiles(): Array<String> {
        return zip.names()
    }

    // readChapter —— 读 content/{file} 的原始字节（可能是 UCXE 密文）。
    public func readChapter(file: String): Array<Byte> {
        return zip.readEntry("content/${file}")
    }

    // readChapterText —— 上者的 UTF-8 解码便捷方法。
    public func readChapterText(file: String): String {
        return String.fromUtf8(readChapter(file))
    }

    // isChapterEncrypted —— content/{file} 前 4 字节是否 == UCXE magic。
    public func isChapterEncrypted(file: String): Bool {
        let bytes = readChapter(file)
        return isUcxe(bytes)
    }

    // verifyIntegrity —— 对每个 manifest 条目：BLAKE3(解压字节) → Base64 → 比对 digest。
    public func verifyIntegrity(): IntegrityResult {
        var entries = ArrayList<IntegrityEntry>()
        var allValid = true
        var i = 0
        while (i < manifest.entries.size) {
            let me = manifest.entries[i]
            var actual = ""
            var valid = false
            try {
                let bytes = zip.readEntry(me.name)
                actual = blake3Base64(bytes)
                valid = (actual == me.digest)
            } catch (e: Exception) {
                valid = false
            }
            if (!valid) {
                allValid = false
            }
            entries.append(IntegrityEntry(me.name, me.digest, actual, valid))
            i++
        }
        return IntegrityResult(allValid, entries.toArray())
    }

    // verifySignatures —— 双层 Ed25519 验签。
    public func verifySignatures(): SignatureResult {
        return verifyArchiveSignatures(zip, rawBytes)
    }

    // readChapterDecryptedWithKey —— 便捷：读章节并以直接密钥解密。
    public func readChapterDecryptedWithKey(file: String, key: Array<Byte>): Array<Byte> {
        let bytes = readChapter(file)
        if (!isUcxe(bytes)) {
            return bytes
        }
        return decryptWithKey(bytes, key)
    }

    // readChapterDecryptedWithPassphrase —— 便捷：读章节并以口令解密。
    public func readChapterDecryptedWithPassphrase(file: String, passphrase: String): Array<Byte> {
        let bytes = readChapter(file)
        if (!isUcxe(bytes)) {
            return bytes
        }
        return decryptWithPassphrase(bytes, passphrase)
    }
}

// openBytes —— 从内存字节打开归档。
public func openBytes(data: Array<Byte>): UcxArchive {
    return openInternal(data, None)
}

// open —— 从文件路径打开归档。
public func open(path: String): UcxArchive {
    let data = readFileBytes(path)
    return openInternal(data, path)
}

// openInternal —— 实际解析逻辑。
func openInternal(data: Array<Byte>, filePath: ?String): UcxArchive {
    // 1) ZIP magic@0 检查在 parseZip 内完成。
    let zip = parseZip(data)
    // 2) mimetype：第一个条目须为 mimetype，内容（trim）== MIMETYPE。
    let first = zip.firstName()
    if (first != "mimetype") {
        throw InvalidFormatException("first zip entry must be 'mimetype', got '${first}'")
    }
    let mimeBytes = zip.readEntry("mimetype")
    let mimeStr = String.fromUtf8(mimeBytes).trimAscii()
    if (mimeStr != MIMETYPE) {
        throw InvalidFormatException("bad mimetype: '${mimeStr}'")
    }
    // 3) 解析 manifest / codex / struct。
    let manifestBytes = zip.readEntry("META-INF/MANIFEST.MF")
    let manifest = parseManifest(manifestBytes)
    let codexBytes = zip.readEntry("metadata/codex.json")
    let codex = parseCodex(codexBytes)
    let structBytes = zip.readEntry("content/struct.json")
    let structure = parseStructure(structBytes)

    return UcxArchive(zip, data, codex, structure, manifest, filePath)
}

// readFileBytes —— 读取整个文件为字节数组。
func readFileBytes(path: String): Array<Byte> {
    try {
        return File.readFrom(path)
    } catch (e: Exception) {
        throw IoException("failed to read file: ${path}: ${e.message}")
    }
}

// capabilities —— 返回本 SDK 的能力声明（实现 SDK-API.md §7）。
//
// 本 SDK 以纯仓颉实现补足了 stdlib/stdx 缺失的原语，达到 L3：
//   parse/integrity（BLAKE3）/verifySignatures（Ed25519）/decrypt（AES-GCM/CBC、ChaCha20、Argon2id、PBKDF2）。
// 注意：分块（>64 MiB）解密未实现；NFC 仅 ASCII identity。详见 README。
public func capabilities(): Capabilities {
    return Capabilities(
        true,  // parse
        true,  // integrity（纯仓颉 BLAKE3）
        true,  // verifySignatures（纯仓颉 Ed25519 + DER）
        true,  // decryptDirectKey
        true,  // decryptPassphrase
        ["AES-256-GCM", "AES-256-CBC", "ChaCha20-Poly1305"],
        ["argon2id", "pbkdf2"]
    )
}
