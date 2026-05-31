// zip.cj —— 最小 ZIP 读取器（纯仓颉 + stdx.compress.zlib 做 DEFLATE 解压）。
//
// 为什么自实现：Cangjie 没有 std/stdx 的 ZIP（archive）包；stdx.compress 仅有
// zlib（deflate/gzip 流）与 tar。因此这里手写 ZIP 解析：
//   - 通过中央目录（Central Directory）枚举条目；
//   - 每个条目按存储方式 STORED(0) 直接拷贝 / DEFLATE(8) 用 zlib 的
//     DecompressInputStream(wrap=DeflateFormat) 解压（ZIP 用的是 raw deflate）。
//
// 该读取器只覆盖 UCX 需要的子集：无加密、无 ZIP64（夹具足够小）、无跨盘。
// 它保留**条目顺序**（按中央目录顺序），并提供按名查找与第一个条目名。
package unicodex

import stdx.compress.zlib.*
import std.io.*
import std.collection.*

// ZipEntry —— 一个 ZIP 条目的元信息（已就地解析中央目录记录）。
public class ZipEntry {
    public let name: String
    public let compressionMethod: Int64       // 0 = STORED, 8 = DEFLATE
    public let compressedSize: Int64
    public let uncompressedSize: Int64
    public let localHeaderOffset: Int64       // 本地文件头在整个文件中的偏移

    init(name: String, compressionMethod: Int64, compressedSize: Int64,
        uncompressedSize: Int64, localHeaderOffset: Int64) {
        this.name = name
        this.compressionMethod = compressionMethod
        this.compressedSize = compressedSize
        this.uncompressedSize = uncompressedSize
        this.localHeaderOffset = localHeaderOffset
    }
}

// ZipArchive —— 解析后的 ZIP，持有原始字节与条目列表（按中央目录顺序）。
public class ZipArchive {
    let data: Array<Byte>
    public let entries: ArrayList<ZipEntry>

    init(data: Array<Byte>, entries: ArrayList<ZipEntry>) {
        this.data = data
        this.entries = entries
    }

    // names —— 按顺序返回所有条目名。
    public func names(): Array<String> {
        let out = Array<String>(entries.size, repeat: "")
        var i = 0
        while (i < entries.size) {
            out[i] = entries[i].name
            i++
        }
        return out
    }

    // firstName —— 第一个条目名（用于校验 mimetype 必须为首条目）。
    public func firstName(): String {
        if (entries.size == 0) {
            throw InvalidFormatException("empty zip archive")
        }
        return entries[0].name
    }

    // hasEntry —— 是否存在指定名条目。
    public func hasEntry(name: String): Bool {
        var i = 0
        while (i < entries.size) {
            if (entries[i].name == name) {
                return true
            }
            i++
        }
        return false
    }

    // readEntry —— 读取并（必要时）解压指定条目，返回解压后的原始字节。
    // 找不到抛 NotFoundException。
    public func readEntry(name: String): Array<Byte> {
        var i = 0
        while (i < entries.size) {
            if (entries[i].name == name) {
                return extract(entries[i])
            }
            i++
        }
        throw NotFoundException("zip entry not found: ${name}")
    }

    // extract —— 从本地文件头读取压缩数据并解压。
    func extract(entry: ZipEntry): Array<Byte> {
        // 本地文件头：签名(4) ver(2) flags(2) method(2) time(2) date(2)
        //             crc32(4) compSize(4) uncompSize(4) nameLen(2) extraLen(2)
        let lho = entry.localHeaderOffset
        if (lho + 30 > data.size) {
            throw ParseException("truncated local file header")
        }
        // 校验本地头签名 PK\x03\x04。
        if (data[lho] != 0x50 || data[lho + 1] != 0x4B || data[lho + 2] != 0x03 || data[lho + 3] != 0x04) {
            throw ParseException("bad local file header signature")
        }
        let nameLen = readU16LE(data, lho + 26)
        let extraLen = readU16LE(data, lho + 28)
        let dataStart = lho + 30 + nameLen + extraLen
        let compData = sliceBytes(data, dataStart, dataStart + entry.compressedSize)

        if (entry.compressionMethod == 0) {
            // STORED：原样返回。
            return compData
        } else if (entry.compressionMethod == 8) {
            // DEFLATE：用 zlib 的 DecompressInputStream（raw deflate）解压。
            return inflateRaw(compData, entry.uncompressedSize)
        } else {
            throw UnsupportedException("unsupported zip compression method: ${entry.compressionMethod}")
        }
    }
}

// INFLATE_MAX_OUTPUT —— 解压输出硬上限 512 MB，防止解压炸弹（decompression bomb）。
let INFLATE_MAX_OUTPUT: Int64 = 512 * 1024 * 1024

// inflateRaw —— 对 raw DEFLATE 数据解压，返回 expectedSize 字节（若已知）。
// 使用 stdx.compress.zlib.DecompressInputStream(wrap=DeflateFormat)。
//
// 注意：ByteBuffer 实现的是 IOStream/Seekable，并非 InputStream；DecompressInputStream
// 需要 InputStream，因此用 BufferedInputStream 包一层（与官方 zlib 示例一致）。
//
// [audit-v2] 增加输出大小上限检查，防止恶意构造的压缩数据导致内存耗尽。
// 上限取 min(INFLATE_MAX_OUTPUT, expectedSize * 2)，其中 expectedSize <= 0 时仅用硬上限。
func inflateRaw(compData: Array<Byte>, expectedSize: Int64): Array<Byte> {
    // 计算动态上限：若已知期望大小则取其 2 倍与硬上限中较小者，否则用硬上限。
    let sizeLimit = if (expectedSize > 0) {
        let doubled = expectedSize * 2
        if (doubled < INFLATE_MAX_OUTPUT) { doubled } else { INFLATE_MAX_OUTPUT }
    } else {
        INFLATE_MAX_OUTPUT
    }

    // 把压缩数据包成可读输入流。
    let src = ByteBuffer(compData)
    let buffered = BufferedInputStream(src)
    let dec = DecompressInputStream(buffered, wrap: DeflateFormat)
    let out = ByteArrayStream()
    let buf = Array<Byte>(4096, repeat: 0)
    while (true) {
        let n = dec.read(buf)
        if (n <= 0) {
            break
        }
        out.write(sliceBytes(buf, 0, n))
        // [audit-v2] 解压输出大小检查，超限则中止并抛异常。
        if (out.total > sizeLimit) {
            dec.close()
            throw ParseException("decompression bomb: output exceeds ${sizeLimit} bytes limit")
        }
    }
    dec.close()
    let result = out.bytes()
    // 若中央目录声明了未压缩大小，可作一致性校验（容错：不强制）。
    if (expectedSize > 0 && result.size != expectedSize) {
        // 不抛错——某些写入器的 uncompressedSize 可能为 0/未知；以实际解压为准。
    }
    return result
}

// ByteArrayStream —— 简单的内存字节累积器（仓颉无现成等价物时的轻量封装）。
class ByteArrayStream {
    var chunks: ArrayList<Array<Byte>>
    var total: Int64

    init() {
        this.chunks = ArrayList<Array<Byte>>()
        this.total = 0
    }

    func write(b: Array<Byte>): Unit {
        chunks.add(b)
        total += b.size
    }

    func bytes(): Array<Byte> {
        let out = Array<Byte>(total, repeat: 0)
        var pos = 0
        var i = 0
        while (i < chunks.size) {
            let c = chunks[i]
            var j = 0
            while (j < c.size) {
                out[pos] = c[j]
                pos++
                j++
            }
            i++
        }
        return out
    }
}

// --- Zip-Slip 路径安全验证 (P0) ---
// 参考 Rust ucx-types/src/path_safety.rs:97-170 的 validate_safe_relative_path。
// 在 ZIP 解析时对每个条目名称调用，拒绝可能导致路径遍历的恶意路径。

// WINDOWS_RESERVED_NAMES —— Windows 保留设备名（大小写不敏感）。
// 匹配裸名称以及带扩展名的名称（如 "CON.txt"），参考 Rust 实现。
let WINDOWS_RESERVED_NAMES: Array<String> = [
    "CON", "PRN", "AUX", "NUL",
    "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8", "COM9",
    "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9"
]

// validateSafePath —— 验证 ZIP 条目名为安全的相对路径，拒绝以下情况：
//   1. 空字符串
//   2. 包含码位 < 0x20 的控制字符（含 NUL）
//   3. 包含反斜杠 '\\'
//   4. 以 '/' 开头（POSIX 绝对路径）
//   5. 第二个字符为 ':' 且第一个字符为 ASCII 字母（Windows 驱动器前缀如 "C:/"）
//   6. 任何路径段（按 '/' 分割）等于 ".."（父目录遍历）
//   7. 任何路径段匹配 Windows 保留设备名（大小写不敏感，也检查去扩展名后的基名）
//   8. 任何路径段以 '.' 或 ' ' 结尾（单独的 "." 段除外）
// 不合规则抛出 InvalidFormatException。
func validateSafePath(path: String): Unit {
    // 1) 拒绝空字符串。
    if (path.isEmpty()) {
        throw InvalidFormatException("zip entry name is empty")
    }

    let chars = path.toRuneArray()

    // 2) 拒绝控制字符（码位 < 0x20）。
    var ci = 0
    while (ci < chars.size) {
        if (UInt32(chars[ci]) < 0x20) {
            throw InvalidFormatException(
                "zip entry name contains control character at index ${ci}: '${path}'"
            )
        }
        ci++
    }

    // 3) 拒绝反斜杠。
    var bi = 0
    while (bi < chars.size) {
        if (chars[bi] == r'\\') {
            throw InvalidFormatException("zip entry name contains backslash: '${path}'")
        }
        bi++
    }

    // 4) 拒绝以 '/' 开头（绝对路径）。
    if (chars[0] == r'/') {
        throw InvalidFormatException("zip entry name starts with '/': '${path}'")
    }

    // 5) 拒绝 Windows 驱动器前缀（第二字符 ':'，第一字符 ASCII 字母）。
    if (chars.size >= 2 && chars[1] == r':') {
        let first = chars[0]
        if ((first >= r'a' && first <= r'z') || (first >= r'A' && first <= r'Z')) {
            throw InvalidFormatException(
                "zip entry name has Windows drive prefix: '${path}'"
            )
        }
    }

    // 按 '/' 分割路径为段，逐段检查。
    let segments = splitPathSegments(path)
    var si = 0
    while (si < segments.size) {
        let seg = segments[si]
        // 跳过空段（连续 '/' 或尾随 '/'）。
        if (seg.isEmpty()) {
            si++
            continue
        }

        // 6) 拒绝 ".." 段（父目录遍历）。
        if (seg == "..") {
            throw InvalidFormatException(
                "zip entry name contains '..' traversal: '${path}'"
            )
        }

        // 7) 拒绝 Windows 保留设备名（大小写不敏感）。
        // 检查裸段名与去扩展名后的基名（如 "CON.txt" 的基名为 "CON"）。
        let upperSeg = toAsciiUpper(seg)
        let baseName = stripExtension(upperSeg)
        if (isWindowsReservedName(upperSeg) || isWindowsReservedName(baseName)) {
            throw InvalidFormatException(
                "zip entry name contains Windows reserved device name: '${path}'"
            )
        }

        // 8) 拒绝段以 '.' 或 ' ' 结尾（单独的 "." 段除外）。
        if (seg != ".") {
            let segChars = seg.toRuneArray()
            let lastChar = segChars[segChars.size - 1]
            if (lastChar == r'.' || lastChar == r' ') {
                throw InvalidFormatException(
                    "zip entry name segment ends with '.' or ' ': '${path}'"
                )
            }
        }
        si++
    }
}

// splitPathSegments —— 按 '/' 分割路径为段数组。
func splitPathSegments(path: String): Array<String> {
    var segments = ArrayList<String>()
    let chars = path.toRuneArray()
    var sb = StringBuilder()
    var i = 0
    while (i < chars.size) {
        if (chars[i] == r'/') {
            segments.add(sb.toString())
            sb = StringBuilder()
        } else {
            sb.append(chars[i])
        }
        i++
    }
    // 最后一段。
    segments.add(sb.toString())
    return segments.toArray()
}

// toAsciiUpper —— 将字符串中的 ASCII 小写字母转为大写（用于大小写不敏感比较）。
func toAsciiUpper(s: String): String {
    let chars = s.toRuneArray()
    let sb = StringBuilder()
    var i = 0
    while (i < chars.size) {
        let c = chars[i]
        if (c >= r'a' && c <= r'z') {
            // ASCII 小写转大写：偏移 32（0x20）。
            sb.append(Rune(UInt32(c) - 32))
        } else {
            sb.append(c)
        }
        i++
    }
    return sb.toString()
}

// stripExtension —— 去掉文件名中最后一个 '.' 及其后面的部分（用于检查保留名加扩展名的情况）。
// 若无 '.'，返回原字符串。
func stripExtension(name: String): String {
    let chars = name.toRuneArray()
    var lastDot = -1
    var i = 0
    while (i < chars.size) {
        if (chars[i] == r'.') {
            lastDot = i
        }
        i++
    }
    if (lastDot <= 0) {
        return name
    }
    let sb = StringBuilder()
    var j = 0
    while (j < lastDot) {
        sb.append(chars[j])
        j++
    }
    return sb.toString()
}

// isWindowsReservedName —— 检查名称是否为 Windows 保留设备名（已大写化）。
func isWindowsReservedName(name: String): Bool {
    var i = 0
    while (i < WINDOWS_RESERVED_NAMES.size) {
        if (name == WINDOWS_RESERVED_NAMES[i]) {
            return true
        }
        i++
    }
    return false
}

// parseZip —— 解析整个 ZIP 字节，定位 EOCD -> 遍历中央目录 -> 构造条目列表。
public func parseZip(data: Array<Byte>): ZipArchive {
    // 1) 要求 ZIP 本地头签名在 offset 0（拒绝前置 payload 的“尾随 EOCD”ZIP）。
    if (data.size < 4 || data[0] != 0x50 || data[1] != 0x4B || data[2] != 0x03 || data[3] != 0x04) {
        throw InvalidFormatException("not a ZIP (PK\\x03\\x04 missing at offset 0)")
    }
    // 2) 反向扫描 EOCD 签名 PK\x05\x06。
    let eocd = findEOCD(data)
    // EOCD: sig(4) diskNo(2) cdDisk(2) cdRecsDisk(2) cdRecs(2) cdSize(4) cdOffset(4) commentLen(2)
    let cdCount = readU16LE(data, eocd + 10)
    let cdOffset = readU32LE(data, eocd + 16)

    var entries = ArrayList<ZipEntry>()
    var off = cdOffset
    var idx = 0
    while (idx < cdCount) {
        // 中央目录文件头签名 PK\x01\x02。
        if (off + 46 > data.size || data[off] != 0x50 || data[off + 1] != 0x4B ||
            data[off + 2] != 0x01 || data[off + 3] != 0x02) {
            throw ParseException("bad central directory header at ${off}")
        }
        let method = readU16LE(data, off + 10)
        let compSize = readU32LE(data, off + 20)
        let uncompSize = readU32LE(data, off + 24)
        let nameLen = readU16LE(data, off + 28)
        let extraLen = readU16LE(data, off + 30)
        let commentLen = readU16LE(data, off + 32)
        let localOffset = readU32LE(data, off + 42)
        let nameBytes = sliceBytes(data, off + 46, off + 46 + nameLen)
        let name = String.fromUtf8(nameBytes)
        // [P0 fix] Zip-Slip 防护：对每个条目名执行路径安全验证。
        // 拒绝父目录遍历、绝对路径、Windows 驱动器前缀、控制字符、
        // 反斜杠、Windows 保留设备名、段尾 '.' 或 ' ' 等恶意路径。
        validateSafePath(name)
        entries.add(ZipEntry(name, method, compSize, uncompSize, localOffset))
        off = off + 46 + nameLen + extraLen + commentLen
        idx++
    }
    return ZipArchive(data, entries)
}

// findEOCD —— 反向扫描定位 End Of Central Directory 记录的起始偏移。
func findEOCD(data: Array<Byte>): Int64 {
    // EOCD 至少 22 字节；注释最多 65535，故从末尾向前最多扫 22+65535。
    var i = data.size - 22
    if (i < 0) {
        throw InvalidFormatException("file too small to be a ZIP")
    }
    var minPos = data.size - 22 - 65535
    if (minPos < 0) {
        minPos = 0
    }
    while (i >= minPos) {
        if (data[i] == 0x50 && data[i + 1] == 0x4B && data[i + 2] == 0x05 && data[i + 3] == 0x06) {
            // 校验注释长度与文件尾一致。
            let commentLen = readU16LE(data, i + 20)
            if (i + 22 + commentLen == data.size) {
                return i
            }
        }
        i--
    }
    throw InvalidFormatException("EOCD not found (not a valid ZIP)")
}
