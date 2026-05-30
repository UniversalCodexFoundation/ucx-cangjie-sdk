// der.cj —— 极简 DER/X.509 解析（仅取 Ed25519 SPKI 公钥与证书有效期）。
//
// 为什么自实现：stdx.crypto.x509 的 X509Certificate 不支持 Ed25519 公钥类型
// （PublicKeyAlgorithm 仅 RSA/DSA/ECDSA），无法取出 32 字节 Ed25519 原始公钥。
// 我们只需要：从证书 DER 里找 subjectPublicKeyInfo 中 OID 1.3.101.112 的 SPKI，
// 提取其 32 字节 BIT STRING 公钥；并解析 validity 的 notBefore/notAfter。
//
// 这是一个**按需**的轻量解析器，足以覆盖参考实现产出的自签名 Ed25519 证书。
package unicodex

import std.collection.*

// DER 标签常量。
let DER_SEQUENCE: Byte = 0x30
let DER_SET: Byte = 0x31
let DER_INTEGER: Byte = 0x02
let DER_BIT_STRING: Byte = 0x03
let DER_OID: Byte = 0x06
let DER_UTCTIME: Byte = 0x17
let DER_GENERALIZEDTIME: Byte = 0x18

// DerReader —— 在字节缓冲上顺序读取 DER TLV。
class DerReader {
    let data: Array<Byte>
    var pos: Int64
    let end: Int64
    init(data: Array<Byte>, start: Int64, end: Int64) {
        this.data = data
        this.pos = start
        this.end = end
    }

    func atEnd(): Bool {
        return pos >= end
    }

    // readTLV —— 读一个 TLV，返回 (tag, contentStart, contentEnd)。
    func readTLV(): (Byte, Int64, Int64) {
        if (pos >= end) {
            throw ParseException("DER: unexpected end")
        }
        let tag = data[pos]
        pos++
        // 长度。
        var len: Int64 = 0
        let first = Int64(data[pos])
        pos++
        if (first < 0x80) {
            len = first
        } else {
            let numBytes = first - 0x80
            var i = 0
            while (i < numBytes) {
                len = (len << 8) | Int64(data[pos])
                pos++
                i++
            }
        }
        let contentStart = pos
        let contentEnd = pos + len
        if (contentEnd > end) {
            throw ParseException("DER: length exceeds bounds")
        }
        pos = contentEnd
        return (tag, contentStart, contentEnd)
    }
}

// CertInfo —— 解析结果：Ed25519 公钥（32 字节）+ 有效期（ISO 字符串近似）。
public class CertInfo {
    public let publicKey: Array<Byte>     // 32 字节 Ed25519 raw key
    public let notBefore: String          // 形如 "YYMMDDHHMMSSZ" 或 "YYYYMMDDHHMMSSZ"
    public let notAfter: String
    public let subjectCn: ?String
    public let issuerCn: ?String
    init(publicKey: Array<Byte>, notBefore: String, notAfter: String, subjectCn: ?String, issuerCn: ?String) {
        this.publicKey = publicKey
        this.notBefore = notBefore
        this.notAfter = notAfter
        this.subjectCn = subjectCn
        this.issuerCn = issuerCn
    }
}

// Ed25519 OID 的 DER 编码内容（1.3.101.112 = 06 03 2B 65 70）。
let ED25519_OID_BYTES: Array<Byte> = [0x2Bu8, 0x65u8, 0x70u8]
// CN OID 2.5.4.3 = 06 03 55 04 03。
let CN_OID_BYTES: Array<Byte> = [0x55u8, 0x04u8, 0x03u8]

// parseCertificate —— 解析 X.509 证书 DER，提取 Ed25519 公钥与有效期。
public func parseCertificate(der: Array<Byte>): CertInfo {
    // Certificate ::= SEQUENCE { tbsCertificate, signatureAlgorithm, signatureValue }
    let top = DerReader(der, 0, der.size)
    let (tag0, c0s, c0e) = top.readTLV()
    if (tag0 != DER_SEQUENCE) {
        throw ParseException("cert: expected top SEQUENCE")
    }
    // 进入 Certificate 内容，第一个元素 = tbsCertificate SEQUENCE。
    let certInner = DerReader(der, c0s, c0e)
    let (tagTbs, tbsS, tbsE) = certInner.readTLV()
    if (tagTbs != DER_SEQUENCE) {
        throw ParseException("cert: expected tbsCertificate SEQUENCE")
    }

    // 在整张证书里定位 Ed25519 SPKI 公钥与有效期。为稳健，扫描 tbs 子结构。
    let pubKey = findEd25519PublicKey(der, tbsS, tbsE)
    let (nb, na) = findValidity(der, tbsS, tbsE)
    // subject/issuer CN 提取（尽力而为）。
    let subjectCn = findLastCN(der, tbsS, tbsE)
    let issuerCn = findFirstCN(der, tbsS, tbsE)

    return CertInfo(pubKey, nb, na, subjectCn, issuerCn)
}

// findEd25519PublicKey —— 在 [start,end) 内递归找到含 Ed25519 OID 的 SPKI，返回 32 字节公钥。
func findEd25519PublicKey(der: Array<Byte>, start: Int64, end: Int64): Array<Byte> {
    // SubjectPublicKeyInfo ::= SEQUENCE { algorithm SEQUENCE { OID 1.3.101.112 }, subjectPublicKey BIT STRING }
    let reader = DerReader(der, start, end)
    while (!reader.atEnd()) {
        let (tag, cs, ce) = reader.readTLV()
        if (tag == DER_SEQUENCE) {
            // 看这个 SEQUENCE 是否是 SPKI：内含一个 algorithm SEQUENCE（带 Ed25519 OID）与 BIT STRING。
            if (looksLikeEd25519Spki(der, cs, ce)) {
                return extractSpkiKey(der, cs, ce)
            }
            // 递归进入子结构。
            try {
                let inner = findEd25519PublicKey(der, cs, ce)
                if (inner.size == 32) {
                    return inner
                }
            } catch (e: Exception) {
                // 忽略，继续。
            }
        }
    }
    throw ParseException("cert: Ed25519 public key not found")
}

// looksLikeEd25519Spki —— 该 SEQUENCE 内是否第一个元素为含 Ed25519 OID 的 algorithm SEQUENCE。
func looksLikeEd25519Spki(der: Array<Byte>, start: Int64, end: Int64): Bool {
    let reader = DerReader(der, start, end)
    if (reader.atEnd()) {
        return false
    }
    let (tag, cs, ce) = reader.readTLV()
    if (tag != DER_SEQUENCE) {
        return false
    }
    // algorithm SEQUENCE 内应有 OID = Ed25519。
    let algReader = DerReader(der, cs, ce)
    while (!algReader.atEnd()) {
        let (t, os, oe) = algReader.readTLV()
        if (t == DER_OID) {
            if (oidEquals(der, os, oe, ED25519_OID_BYTES)) {
                return true
            }
        }
    }
    return false
}

// extractSpkiKey —— 从 SPKI SEQUENCE 取 BIT STRING 的 32 字节内容（跳过首个 unused-bits 字节）。
func extractSpkiKey(der: Array<Byte>, start: Int64, end: Int64): Array<Byte> {
    let reader = DerReader(der, start, end)
    while (!reader.atEnd()) {
        let (tag, cs, ce) = reader.readTLV()
        if (tag == DER_BIT_STRING) {
            // BIT STRING 首字节是 unused bits 数（应为 0）。
            let keyStart = cs + 1
            let key = sliceBytes(der, keyStart, ce)
            if (key.size != 32) {
                throw ParseException("cert: Ed25519 key length != 32")
            }
            return key
        }
    }
    throw ParseException("cert: SPKI BIT STRING not found")
}

// findValidity —— 找到 Validity SEQUENCE（含两个 Time），返回 (notBefore, notAfter)。
func findValidity(der: Array<Byte>, start: Int64, end: Int64): (String, String) {
    let reader = DerReader(der, start, end)
    while (!reader.atEnd()) {
        let (tag, cs, ce) = reader.readTLV()
        if (tag == DER_SEQUENCE) {
            // 检查是否为 Validity：恰含两个 Time。
            let vr = DerReader(der, cs, ce)
            var times = ArrayList<String>()
            var onlyTimes = true
            while (!vr.atEnd()) {
                let (t, ts, te) = vr.readTLV()
                if (t == DER_UTCTIME || t == DER_GENERALIZEDTIME) {
                    times.append(String.fromUtf8(sliceBytes(der, ts, te)))
                } else {
                    onlyTimes = false
                    break
                }
            }
            if (onlyTimes && times.size == 2) {
                return (times[0], times[1])
            }
            // 递归。
            try {
                return findValidity(der, cs, ce)
            } catch (e: Exception) {
                // 继续。
            }
        }
    }
    throw ParseException("cert: validity not found")
}

// oidEquals —— 比较 OID 内容字节。
func oidEquals(der: Array<Byte>, start: Int64, end: Int64, expected: Array<Byte>): Bool {
    if (end - start != expected.size) {
        return false
    }
    var i = 0
    while (i < expected.size) {
        if (der[start + i] != expected[i]) {
            return false
        }
        i++
    }
    return true
}

// findFirstCN / findLastCN —— 提取 issuer（第一个）与 subject（最后一个）的 CN 字符串值。
// X.509 中 issuer 在 subject 之前，两者都是 RDNSequence；这里以出现顺序近似。
func findFirstCN(der: Array<Byte>, start: Int64, end: Int64): ?String {
    var found = ArrayList<String>()
    collectCNs(der, start, end, found)
    if (found.size >= 1) {
        return found[0]
    }
    return None
}

func findLastCN(der: Array<Byte>, start: Int64, end: Int64): ?String {
    var found = ArrayList<String>()
    collectCNs(der, start, end, found)
    if (found.size >= 1) {
        return found[found.size - 1]
    }
    return None
}

// collectCNs —— 递归收集所有 CN（OID 2.5.4.3）后跟的字符串值。
func collectCNs(der: Array<Byte>, start: Int64, end: Int64, out: ArrayList<String>): Unit {
    let reader = DerReader(der, start, end)
    while (!reader.atEnd()) {
        let (tag, cs, ce) = reader.readTLV()
        // AttributeTypeAndValue ::= SEQUENCE { type OID, value }
        if (tag == DER_SEQUENCE || tag == DER_SET) {
            // 看是否直接含 CN OID + 字符串。
            tryExtractCN(der, cs, ce, out)
            // 递归更深层。
            try {
                collectCNs(der, cs, ce, out)
            } catch (e: Exception) {
                ()
            }
        }
    }
}

func tryExtractCN(der: Array<Byte>, start: Int64, end: Int64, out: ArrayList<String>): Unit {
    let reader = DerReader(der, start, end)
    var sawCnOid = false
    while (!reader.atEnd()) {
        let (tag, cs, ce) = reader.readTLV()
        if (tag == DER_OID && oidEquals(der, cs, ce, CN_OID_BYTES)) {
            sawCnOid = true
        } else if (sawCnOid && (tag == 0x0C || tag == 0x13 || tag == 0x16 || tag == 0x14)) {
            // UTF8String(0x0C)/PrintableString(0x13)/IA5String(0x16)/T61String(0x14)。
            out.append(String.fromUtf8(sliceBytes(der, cs, ce)))
            sawCnOid = false
        }
    }
}

// pemDecodeFirst —— 从 PEM 文本提取第一个指定 label 块的 DER 字节。
// 仅用 Base64 解码 BEGIN/END 之间的内容（忽略行内空白）。
public func pemDecodeFirst(pem: String, label: String): Array<Byte> {
    let beginMarker = "-----BEGIN ${label}-----"
    let endMarker = "-----END ${label}-----"
    let bIdx = indexOfSubstring(pem, beginMarker)
    if (bIdx < 0) {
        throw ParseException("PEM: BEGIN ${label} not found")
    }
    let bodyStart = bIdx + beginMarker.size
    let eIdx = indexOfSubstring(pem, endMarker)
    if (eIdx < 0 || eIdx <= bodyStart) {
        throw ParseException("PEM: END ${label} not found")
    }
    let body = pem[bodyStart..eIdx]
    // 去掉所有空白字符。
    let sb = StringBuilder()
    let chars = body.toRuneArray()
    var i = 0
    while (i < chars.size) {
        let c = chars[i]
        if (c != r'\n' && c != r'\r' && c != r' ' && c != r'\t') {
            sb.append(c)
        }
        i++
    }
    return fromBase64Std(sb.toString())
}
