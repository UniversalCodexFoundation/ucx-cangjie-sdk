// verify.cj —— 双层 Ed25519 签名验证（实现 UCX-FORMAT §6）。
//
// Layer 1（JAR 风格）：META-INF/signatures/{SIGNER}.SF + {SIGNER}.EC（自定义二进制 blob）
//                       + 可选 META-INF/certs/{SIGNER}.cert.pem 交叉校验。
// Layer 2（APK-v2 风格）：本地数据与 CD 之间的 UCX Signing Block。
//
// 状态判定严格遵循 §6 状态表；两层都在→任一失败即 INVALID。
//
// 【证书有效期】参考实现（ucx-sign cert.rs:473-511）用 SystemTime::now() 比对
// notBefore/notAfter。本 SDK 用仓颉 std.time：把 ASN.1 UTCTime/GeneralizedTime
// 解析为 UTC 时区的 DateTime，与 DateTime.nowUTC() 比较，须落在 [notBefore, notAfter]
// 内，否则该签名者判 invalid（过期 / 未生效）。L1 与 L2 均纳入此校验。
package unicodex

import std.collection.*
import std.time.*

// verifyArchiveSignatures —— 对整个归档字节执行双层验签。
public func verifyArchiveSignatures(zip: ZipArchive, rawBytes: Array<Byte>): SignatureResult {
    // --- Layer 1 ---
    let (l1Present, l1Valid, l1Signers) = verifyLayer1(zip)
    // --- Layer 2 ---
    let (l2Present, l2Valid, l2Signers) = verifyLayer2(zip, rawBytes)

    // 合并 signer 信息（按 signerId / fingerprint 简单合并）。
    let signers = mergeSigners(l1Signers, l2Signers)

    // 状态判定（§6 状态表）。
    let status = decideStatus(l1Present, l1Valid, l2Present, l2Valid)
    return SignatureResult(status, l1Present, l1Valid, l2Present, l2Valid, signers)
}

// decideStatus —— §6 状态表。
func decideStatus(l1p: Bool, l1v: Bool, l2p: Bool, l2v: Bool): SignatureStatus {
    if (!l1p && !l2p) {
        return SignatureStatus.Unsigned
    }
    if (l1p && l2p) {
        if (l1v && l2v) {
            return SignatureStatus.Verified
        }
        return SignatureStatus.Invalid
    }
    // 仅一层存在。
    if (l1p && !l2p) {
        if (l1v) {
            return SignatureStatus.ValidWithWarnings
        }
        return SignatureStatus.Invalid
    }
    // 仅 L2。
    if (l2v) {
        return SignatureStatus.ValidWithWarnings
    }
    return SignatureStatus.Invalid
}

// --- Layer 1 ---

// L1SignerResult —— 单签名者的 L1 结果。
class L1SignerResult {
    let signerId: String
    let valid: Bool
    let subjectCn: ?String
    let fingerprint: ?String
    let certType: ?String
    init(signerId: String, valid: Bool, subjectCn: ?String, fingerprint: ?String, certType: ?String) {
        this.signerId = signerId
        this.valid = valid
        this.subjectCn = subjectCn
        this.fingerprint = fingerprint
        this.certType = certType
    }
}

func verifyLayer1(zip: ZipArchive): (Bool, Bool, Array<L1SignerResult>) {
    // 找所有 META-INF/signatures/*.SF。
    var sfNames = ArrayList<String>()
    var i = 0
    while (i < zip.entries.size) {
        let n = zip.entries[i].name
        if (startsWith(n, "META-INF/signatures/") && endsWith(n, ".SF")) {
            sfNames.add(n)
        }
        i++
    }
    if (sfNames.size == 0) {
        return (false, false, Array<L1SignerResult>(0, repeat: dummyL1()))
    }

    // 读 MANIFEST，预算 Base64(BLAKE3(manifest))。
    var manifestDigest = ""
    if (zip.hasEntry("META-INF/MANIFEST.MF")) {
        let mf = zip.readEntry("META-INF/MANIFEST.MF")
        manifestDigest = blake3Base64(mf)
    }

    var results = ArrayList<L1SignerResult>()
    var allValid = true
    var j = 0
    while (j < sfNames.size) {
        let sfName = sfNames[j]
        let signerId = stemOf(sfName) // 文件名去目录与 .SF
        let r = verifyOneL1Signer(zip, signerId, manifestDigest)
        results.add(r)
        if (!r.valid) {
            allValid = false
        }
        j++
    }
    return (true, allValid, results.toArray())
}

func dummyL1(): L1SignerResult {
    return L1SignerResult("", false, None, None, None)
}

// verifyOneL1Signer —— 校验单个 L1 签名者。
func verifyOneL1Signer(zip: ZipArchive, signerId: String, manifestDigest: String): L1SignerResult {
    let sfPath = "META-INF/signatures/${signerId}.SF"
    let ecPath = "META-INF/signatures/${signerId}.EC"
    if (!zip.hasEntry(sfPath) || !zip.hasEntry(ecPath)) {
        return L1SignerResult(signerId, false, None, None, None)
    }
    let sfBytes = zip.readEntry(sfPath)
    let ecBytes = zip.readEntry(ecPath)

    // 1) SF 的 BLAKE3-Digest-Manifest 与重算的 manifestDigest 比对。
    let sfText = String.fromUtf8(sfBytes)
    let sfManifestDigest = extractSfField(sfText, "BLAKE3-Digest-Manifest")
    var digestMatches = false
    match (sfManifestDigest) {
        // [audit-v2] 摘要字符串比较使用常量时间函数，防止时序侧信道泄露摘要内容。
        case Some(d) => digestMatches = constantTimeEqual(d.toArray(), manifestDigest.toArray())
        case None => digestMatches = false
    }

    // 2) 解析 .EC blob：algoId u32LE | sigLen u32LE | sig64 | certLen u32LE | certDER。
    var sigValid = false
    var subjectCn: ?String = None
    var fingerprint: ?String = None
    var certType: ?String = None
    var certTimeValid = true
    try {
        if (ecBytes.size < 12) {
            throw ParseException("EC too short")
        }
        let sigLen = readU32LE(ecBytes, 4)
        if (sigLen != 64) {
            throw ParseException("EC sig length != 64")
        }
        let sig = sliceBytes(ecBytes, 8, 72)
        let certLen = readU32LE(ecBytes, 72)
        let certDer = sliceBytes(ecBytes, 76, 76 + certLen)
        // 从证书取 Ed25519 公钥与有效期。
        let certInfo = parseCertificate(certDer)
        // 3) Ed25519 验签：消息 = 原始 SF 字节。
        sigValid = ed25519Verify(certInfo.publicKey, sfBytes, sig)
        subjectCn = certInfo.subjectCn
        // 指纹 = lowercase-hex BLAKE3(cert_der)。
        fingerprint = toHexLower(blake3(certDer))
        // 证书类型（自签 vs CA）。
        certType = certKind(certInfo)
        // 4) 有效期校验。
        certTimeValid = isCertTimeValid(certInfo)

        // 5) cert PEM 交叉校验（若存在）。
        let pemPath = "META-INF/certs/${signerId}.cert.pem"
        if (zip.hasEntry(pemPath)) {
            let pemBytes = zip.readEntry(pemPath)
            let pemDer = pemDecodeFirst(String.fromUtf8(pemBytes), "CERTIFICATE")
            // [audit-v2] 证书 DER 比较使用常量时间函数，防止时序侧信道。
            if (!constantTimeEqual(pemDer, certDer)) {
                sigValid = false // 交叉校验失败折叠为无效。
            }
        }
    } catch (e: Exception) {
        sigValid = false
    }

    let valid = digestMatches && sigValid && certTimeValid
    return L1SignerResult(signerId, valid, subjectCn, fingerprint, certType)
}

// --- Layer 2 ---

class L2SignerResult {
    let valid: Bool
    let subjectCn: ?String
    let fingerprint: ?String
    let certType: ?String
    init(valid: Bool, subjectCn: ?String, fingerprint: ?String, certType: ?String) {
        this.valid = valid
        this.subjectCn = subjectCn
        this.fingerprint = fingerprint
        this.certType = certType
    }
}

func verifyLayer2(zip: ZipArchive, data: Array<Byte>): (Bool, Bool, Array<L2SignerResult>) {
    // 定位签名块。
    let located = locateL2Block(data)
    match (located) {
        case None => return (false, false, Array<L2SignerResult>(0, repeat: dummyL2()))
        case Some((blockStart, cdOffset)) =>
            try {
                let result = verifyL2Block(data, blockStart, cdOffset)
                return (true, result.valid, [result])
            } catch (e: Exception) {
                return (true, false, [L2SignerResult(false, None, None, None)])
            }
    }
}

func dummyL2(): L2SignerResult {
    return L2SignerResult(false, None, None, None)
}

// locateL2Block —— 返回 (blockStart, cdOffset)，若不存在 L2 返回 None。
func locateL2Block(data: Array<Byte>): ?(Int64, Int64) {
    try {
        let eocd = findEOCD(data)
        let cdOffset = readU32LE(data, eocd + 16)
        // CD 前 16 字节须等于 magic。
        let magicStart = cdOffset - 16
        if (magicStart < 0) {
            return None
        }
        let magic = sliceBytes(data, magicStart, cdOffset)
        if (!bytesEqual(magic, L2_BLOCK_MAGIC)) {
            return None
        }
        // 尾部 size_of_block 在 magicStart - 8。
        let sizeOfBlock = readU64LE(data, magicStart - 8)
        let blockStart = cdOffset - 8 - sizeOfBlock
        if (blockStart < 0) {
            return None
        }
        // 校验首部 size_of_block 一致。
        let leadingSize = readU64LE(data, blockStart)
        if (leadingSize != sizeOfBlock) {
            return None
        }
        return (blockStart, cdOffset)
    } catch (e: Exception) {
        return None
    }
}

// verifyL2Block —— 解析签名块并验证 Ed25519 与受保护内容摘要。
func verifyL2Block(data: Array<Byte>, blockStart: Int64, cdOffset: Int64): L2SignerResult {
    // 块结构：size_of_block(u64) | pair_size(u64) | pair_id(u32) | signers_data | size_of_block(u64) | magic(16)。
    var off = blockStart
    let sizeOfBlock = readU64LE(data, off)
    off += 8
    let pairSize = readU64LE(data, off)
    off += 8
    // [audit-v2] pairSize 下限校验：至少 4 字节（pair_id 占 4 字节），否则 pairSize - 4 会下溢。
    if (pairSize < 4) {
        throw ParseException("L2: pairSize too small")
    }
    // [audit-v2] pairSize 上限校验：readU64LE 返回 Int64，若原始 u64 的 MSB 为 1 则解释为负值。
    // 同时确保 pairSize 不超过数据长度（防止越界读取）。
    if (pairSize < 0 || pairSize > data.size) {
        throw ParseException("L2: pairSize overflow")
    }
    let pairId = UInt32(readU32LE(data, off))
    off += 4
    if (pairId != L2_PAIR_ID) {
        throw ParseException("L2: bad pair id")
    }
    let signersData = sliceBytes(data, off, off + (pairSize - 4))

    // signers_data: signed_data_length(u32) | signed_data | sigAlgoId(u32) | sigLen(u32) | sig64 | pubKeyLen(u32) | pubKey32。
    var so = 0
    let signedDataLen = readU32LE(signersData, so)
    so += 4
    let signedData = sliceBytes(signersData, so, so + signedDataLen)
    so += signedDataLen
    let _sigAlgo = readU32LE(signersData, so)
    so += 4
    let sigLen = readU32LE(signersData, so)
    so += 4
    if (sigLen != 64) {
        throw ParseException("L2: sig length != 64")
    }
    let sig = sliceBytes(signersData, so, so + 64)
    so += 64
    let pubKeyLen = readU32LE(signersData, so)
    so += 4
    if (pubKeyLen != 32) {
        throw ParseException("L2: pubkey length != 32")
    }
    let pubKey = sliceBytes(signersData, so, so + 32)

    // 1) Ed25519 验签：消息 = signed_data。
    let sigValid = ed25519Verify(pubKey, signedData, sig)

    // 2) 解析 signed_data：digestAlgoId(u32) | digest(32) | certLen(u32) | certDER。
    var sd = 0
    let _digestAlgo = readU32LE(signedData, sd)
    sd += 4
    let storedDigest = sliceBytes(signedData, sd, sd + 32)
    sd += 32
    let certLen = readU32LE(signedData, sd)
    sd += 4
    let certDer = sliceBytes(signedData, sd, sd + certLen)

    // 3) 重算受保护内容摘要并比对。
    let blockSize = cdOffset - blockStart
    let computedDigest = computeL2Digest(data, blockStart, cdOffset, blockSize)
    // [audit-v2] 摘要比较使用常量时间函数，防止时序侧信道泄露摘要内容。
    let digestMatches = constantTimeEqual(storedDigest, computedDigest)

    // 证书信息。
    var subjectCn: ?String = None
    var fingerprint: ?String = None
    var certType: ?String = None
    var certTimeValid = true
    try {
        let certInfo = parseCertificate(certDer)
        subjectCn = certInfo.subjectCn
        fingerprint = toHexLower(blake3(certDer))
        certType = certKind(certInfo)
        certTimeValid = isCertTimeValid(certInfo)
    } catch (e: Exception) {
        ()
    }

    let _ = sizeOfBlock
    let valid = sigValid && digestMatches && certTimeValid
    return L2SignerResult(valid, subjectCn, fingerprint, certType)
}

// computeL2Digest —— 重构去掉签名块的 ZIP 并计算分块 BLAKE3 摘要（§6.2.2）。
func computeL2Digest(data: Array<Byte>, blockStart: Int64, cdOffset: Int64, blockSize: Int64): Array<Byte> {
    // entries = data[0..blockStart]；cd_and_eocd = data[cdOffset..end]。
    let entries = sliceBytes(data, 0, blockStart)
    let cdAndEocd = sliceBytes(data, cdOffset, data.size)
    var originalZip = concatBytes(entries, cdAndEocd)

    // 修补 EOCD 的 CD 偏移：在 originalZip 中找 EOCD，把 CD offset 改为 cdOffset - blockSize。
    let newEocd = findEOCD(originalZip)
    let newCdOffset = cdOffset - blockSize
    patchU32LE(originalZip, newEocd + 16, newCdOffset)

    // 分块 BLAKE3。protected = section1(entries) ‖ section3(CD) ‖ section4(EOCD) = 整个 originalZip。
    return chunkedBlake3(originalZip)
}

// chunkedBlake3 —— §6.2.2 的分块摘要。
func chunkedBlake3(protected: Array<Byte>): Array<Byte> {
    // 1 MiB 分块；空输入→一个空块。
    var chunkDigests = ArrayList<Array<Byte>>()
    var off = 0
    if (protected.size == 0) {
        // 一个空块。
        let cd = blake3(concat3([L2_CHUNK_PREFIX], u32LE(0), Array<Byte>(0, repeat: 0)))
        chunkDigests.add(cd)
    } else {
        while (off < protected.size) {
            var endOff = off + CHUNK_SIZE
            if (endOff > protected.size) {
                endOff = protected.size
            }
            let chunk = sliceBytes(protected, off, endOff)
            // chunk_digest = BLAKE3( 0xA5 ‖ u32_le(len) ‖ chunk )。
            var input = concatBytes([L2_CHUNK_PREFIX], u32LE(chunk.size))
            input = concatBytes(input, chunk)
            chunkDigests.add(blake3(input))
            off = endOff
        }
    }
    // top_digest = BLAKE3( 0x5A ‖ u32_le(count) ‖ cd0 ‖ cd1 ‖ ... )。
    var topInput = concatBytes([L2_TOP_PREFIX], u32LE(chunkDigests.size))
    var i = 0
    while (i < chunkDigests.size) {
        topInput = concatBytes(topInput, chunkDigests[i])
        i++
    }
    return blake3(topInput)
}

// patchU32LE —— 就地把 dst[off..off+4] 写为小端 v。
func patchU32LE(dst: Array<Byte>, off: Int64, v: Int64): Unit {
    dst[off] = UInt8(v & 0xFF)
    dst[off + 1] = UInt8((v >> 8) & 0xFF)
    dst[off + 2] = UInt8((v >> 16) & 0xFF)
    dst[off + 3] = UInt8((v >> 24) & 0xFF)
}

// --- 公共辅助 ---

// mergeSigners —— 合并 L1/L2 签名者信息为统一 Signer 列表。
func mergeSigners(l1: Array<L1SignerResult>, l2: Array<L2SignerResult>): Array<Signer> {
    var out = ArrayList<Signer>()
    // 以 L1 为主（有 signerId）；把同指纹的 L2 valid 合并进去。
    var i = 0
    while (i < l1.size) {
        let s1 = l1[i]
        if (s1.signerId.isEmpty()) {
            i++
            continue
        }
        var l2Valid = false
        var fp = s1.fingerprint
        var cn = s1.subjectCn
        var ct = s1.certType
        // 找指纹相同的 L2。
        var j = 0
        while (j < l2.size) {
            let s2 = l2[j]
            if (fpEquals(s1.fingerprint, s2.fingerprint)) {
                l2Valid = s2.valid
                match (cn) { case None => cn = s2.subjectCn; case _ => () }
            }
            j++
        }
        out.add(Signer(s1.signerId, cn, fp, ct, s1.valid, l2Valid))
        i++
    }
    // 若只有 L2（无 L1 signer），也补一个匿名条目。
    if (out.size == 0 && l2.size > 0) {
        var k = 0
        while (k < l2.size) {
            let s2 = l2[k]
            out.add(Signer("", s2.subjectCn, s2.fingerprint, s2.certType, false, s2.valid))
            k++
        }
    }
    return out.toArray()
}

func fpEquals(a: ?String, b: ?String): Bool {
    match ((a, b)) {
        case (Some(x), Some(y)) => return x == y
        case _ => return false
    }
}

// certKind —— "self-signed" 若 subjectCN == issuerCN，否则 "ca-issued"。
func certKind(info: CertInfo): String {
    match ((info.subjectCn, info.issuerCn)) {
        case (Some(s), Some(i)) =>
            if (s == i) {
                return "self-signed"
            }
            return "ca-issued"
        case _ => return "self-signed"
    }
}

// isCertTimeValid —— 比较证书有效期窗口与当前时间（实现 §6.1 步骤4 / §6.3）。
//
// 把 notBefore/notAfter（ASN.1 UTCTime/GeneralizedTime）解析为 UTC DateTime，
// 取 DateTime.nowUTC() 为当前时间：要求 notBefore <= now <= notAfter。
// 任一比较为否（过期 / 未生效）→ 返回 false（该签名者 invalid）。
// 与参考实现 ucx-sign cert.rs:496-509 语义一致：now < notBefore ⇒ NotYetValid；
// now > notAfter ⇒ Expired；否则 Valid。
//
// 解析失败（时间字符串非法）保守判 invalid——证书时间不可解读时不应放行。
func isCertTimeValid(info: CertInfo): Bool {
    let nb = parseCertTime(info.notBefore)
    let na = parseCertTime(info.notAfter)
    match ((nb, na)) {
        case (Some(notBefore), Some(notAfter)) =>
            let now = DateTime.nowUTC()
            // now 须落在 [notBefore, notAfter] 内（含端点）。
            if (now < notBefore) {
                return false // 未生效（notBefore 在未来）。
            }
            if (now > notAfter) {
                return false // 已过期（notAfter 在过去）。
            }
            return true
        case _ =>
            // 时间字段无法解析：不可读时不放行。
            return false
    }
}

// parseCertTime —— 把 ASN.1 时间字符串解析为 UTC 时区的 DateTime。
//
// 支持两种 X.509 格式（均以 'Z' 结尾，UTC）：
//   UTCTime（DER 标签 0x17）:        "YYMMDDHHMMSSZ"   （12 位数字 + Z，共 13 字符）
//   GeneralizedTime（DER 标签 0x18）:"YYYYMMDDHHMMSSZ" （14 位数字 + Z，共 15 字符）
// UTCTime 两位年按 RFC 5280：YY ∈ [00,49] ⇒ 20YY；YY ∈ [50,99] ⇒ 19YY。
// 解析失败返回 None。
func parseCertTime(s: String): ?DateTime {
    let chars = s.toRuneArray()
    // 必须以 'Z' 结尾（参考实现产出的证书时间均为 UTC 'Z' 形式）。
    if (chars.size < 1 || chars[chars.size - 1] != r'Z') {
        return None
    }
    let digits = chars.size - 1
    var year: Int64
    var idx = 0
    if (digits == 12) {
        // UTCTime: YYMMDDHHMMSS。
        let yy = digit2(chars, 0)
        match (yy) {
            case Some(v) =>
                if (v <= 49) {
                    year = 2000 + v
                } else {
                    year = 1900 + v
                }
            case None => return None
        }
        idx = 2
    } else if (digits == 14) {
        // GeneralizedTime: YYYYMMDDHHMMSS。
        let y4 = digit4(chars, 0)
        match (y4) {
            case Some(v) => year = v
            case None => return None
        }
        idx = 4
    } else {
        return None
    }

    let month = digit2(chars, idx)
    let day = digit2(chars, idx + 2)
    let hour = digit2(chars, idx + 4)
    let minute = digit2(chars, idx + 6)
    let second = digit2(chars, idx + 8)
    match ((month, day, hour, minute, second)) {
        case (Some(mo), Some(d), Some(hh), Some(mm), Some(ss)) =>
            // 基本范围校验（DateTime.of 也会校验，但提前拒绝明显非法值）。
            if (mo < 1 || mo > 12 || d < 1 || d > 31 || hh > 23 || mm > 59 || ss > 60) {
                return None
            }
            try {
                // 以 UTC 时区构造，确保与 nowUTC() 可正确比较。
                let dt = DateTime.of(
                    year: year, month: mo, dayOfMonth: d,
                    hour: hh, minute: mm, second: ss,
                    timeZone: TimeZone.UTC)
                return Some(dt)
            } catch (e: Exception) {
                return None
            }
        case _ => return None
    }
}

// digit2 —— 从 chars[off] 起读两位十进制数字，非数字返回 None。
func digit2(chars: Array<Rune>, off: Int64): ?Int64 {
    if (off + 2 > chars.size) {
        return None
    }
    let d0 = runeToDigit(chars[off])
    let d1 = runeToDigit(chars[off + 1])
    match ((d0, d1)) {
        case (Some(a), Some(b)) => return a * 10 + b
        case _ => return None
    }
}

// digit4 —— 从 chars[off] 起读四位十进制数字，非数字返回 None。
func digit4(chars: Array<Rune>, off: Int64): ?Int64 {
    let hi = digit2(chars, off)
    let lo = digit2(chars, off + 2)
    match ((hi, lo)) {
        case (Some(a), Some(b)) => return a * 100 + b
        case _ => return None
    }
}

// runeToDigit —— ASCII '0'..'9' → 0..9，否则 None。
func runeToDigit(c: Rune): ?Int64 {
    if (c >= r'0' && c <= r'9') {
        return Int64(UInt32(c) - UInt32(r'0'))
    }
    return None
}

// --- 字符串辅助（避免依赖未确认的 std API） ---

func startsWith(s: String, prefix: String): Bool {
    if (s.size < prefix.size) {
        return false
    }
    return s[0..prefix.size] == prefix
}

func endsWith(s: String, suffix: String): Bool {
    if (s.size < suffix.size) {
        return false
    }
    return s[(s.size - suffix.size)..s.size] == suffix
}

// stemOf —— 取路径文件名去扩展名（"META-INF/signatures/AUTHOR.SF" → "AUTHOR"）。
func stemOf(path: String): String {
    // 去目录。
    var name = path
    let slash = lastIndexOfChar(path, r'/')
    if (slash >= 0) {
        name = path[(slash + 1)..path.size]
    }
    // 去最后一个 '.' 之后。
    let dot = lastIndexOfChar(name, r'.')
    if (dot >= 0) {
        name = name[0..dot]
    }
    return name
}

func lastIndexOfChar(s: String, ch: Rune): Int64 {
    let chars = s.toRuneArray()
    var byteIdx = 0
    var lastByte = -1
    var i = 0
    while (i < chars.size) {
        if (chars[i] == ch) {
            lastByte = byteIdx
        }
        byteIdx += String([chars[i]]).size
        i++
    }
    return lastByte
}

// extractSfField —— 从 SF 文本提取某字段值（"Key: Value" 行）。
func extractSfField(sfText: String, key: String): ?String {
    let normalized = replaceAll(sfText, "\r\n", "\n")
    let lines = splitLines(normalized)
    var i = 0
    while (i < lines.size) {
        let line = lines[i]
        let prefix = "${key}: "
        if (startsWith(line, prefix)) {
            return line[prefix.size..line.size]
        }
        i++
    }
    return None
}
