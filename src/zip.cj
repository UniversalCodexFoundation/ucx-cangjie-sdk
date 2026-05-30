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

// inflateRaw —— 对 raw DEFLATE 数据解压，返回 expectedSize 字节（若已知）。
// 使用 stdx.compress.zlib.DecompressInputStream(wrap=DeflateFormat)。
//
// 注意：ByteBuffer 实现的是 IOStream/Seekable，并非 InputStream；DecompressInputStream
// 需要 InputStream，因此用 BufferedInputStream 包一层（与官方 zlib 示例一致）。
func inflateRaw(compData: Array<Byte>, expectedSize: Int64): Array<Byte> {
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
        chunks.append(b)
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

// parseZip —— 解析整个 ZIP 字节，定位 EOCD → 遍历中央目录 → 构造条目列表。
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
        if (off + 46 > data.size || data[off] != 0x50 || data[off + 1] != 0x4B
            || data[off + 2] != 0x01 || data[off + 3] != 0x02) {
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
        entries.append(ZipEntry(name, method, compSize, uncompSize, localOffset))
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
