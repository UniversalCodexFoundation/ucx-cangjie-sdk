// parse.cj —— codex.json / struct.json / MANIFEST.MF 的解析器。
//
// 实现 UCX-FORMAT §3（MANIFEST 文本格式）与 §4（JSON schema）。
// 解析采用宽松策略：未知字段忽略，可选字段缺失返回 None。
package unicodex

import stdx.encoding.json.*
import std.collection.*

// parseCodex —— 解析 metadata/codex.json 字节。
public func parseCodex(bytes: Array<Byte>): Codex {
    let text = String.fromUtf8(bytes)
    let root = jsonParse(text)
    let obj = asObject(root)

    let schemaVersion = objGetString(obj, "version")
    let language = objGetString(obj, "language")

    // identifier（必填，含 ucx_id）。
    let identObj = asObject(objGet(obj, "identifier").getOrThrow())
    let ucxId = objGetString(identObj, "ucx_id")
    let identifier = Identifier(
        ucxId,
        objGetStringOpt(identObj, "isbn"),
        objGetStringOpt(identObj, "issn"),
        objGetStringOpt(identObj, "doi")
    )

    // title（必填，含 main）。
    let titleObj = asObject(objGet(obj, "title").getOrThrow())
    let title = Title(
        objGetString(titleObj, "main"),
        objGetStringOpt(titleObj, "subtitle"),
        objGetStringOpt(titleObj, "original"),
        objGetStringOpt(titleObj, "short")
    )

    // creators（必填，≥1）。
    var creators = ArrayList<Creator>()
    match (objGetArrayOpt(obj, "creators")) {
        case Some(arr) =>
            var i = 0
            while (i < arr.size()) {
                let c = asObject(arr[i])
                creators.add(Creator(
                    objGetString(c, "name"),
                    objGetString(c, "role"),
                    objGetStringOpt(c, "signature_ref")
                ))
                i++
            }
        case None => throw ParseException("codex.creators missing")
    }
    if (creators.size == 0) {
        throw ParseException("codex.creators must have at least one entry")
    }

    // [P2 fix] 解析可选的类型化嵌套字段（description/rights/dates/rating/fileVersion/series 等）。
    let description = parseDescriptionOpt(obj)
    let rights = parseRightsOpt(obj)
    let dates = parseDatesOpt(obj)
    let rating = parseRatingOpt(obj)
    let fileVersion = parseFileVersionOpt(obj)
    let series = parseSeriesOpt(obj)
    let publisher = objGetStringOpt(obj, "publisher")
    let genre = parseStringArrayOpt(obj, "genre")
    let tags = parseStringArrayOpt(obj, "tags")

    return Codex(
        ucxId,
        title,
        creators.toArray(),
        language,
        objGetStringOpt(obj, "status"),
        objGetIntOpt(obj, "word_count"),
        objGetStringOpt(obj, "cover"),
        identifier,
        schemaVersion,
        description,
        rights,
        dates,
        rating,
        fileVersion,
        series,
        publisher,
        genre,
        tags,
        root
    )
}

// parseStructure —— 解析 content/struct.json 字节。
public func parseStructure(bytes: Array<Byte>): Structure {
    let text = String.fromUtf8(bytes)
    let root = jsonParse(text)
    let obj = asObject(root)
    let schemaVersion = objGetString(obj, "version")

    var nodes = ArrayList<StructureNode>()
    match (objGetArrayOpt(obj, "structure")) {
        case Some(arr) =>
            var i = 0
            while (i < arr.size()) {
                nodes.add(parseNode(arr[i]))
                i++
            }
        case None => throw ParseException("struct.structure missing")
    }
    return Structure(schemaVersion, nodes.toArray(), root)
}

// parseNode —— 递归解析一个 StructureNode。
func parseNode(v: JsonValue): StructureNode {
    let obj = asObject(v)
    let title = objGetString(obj, "title")
    let file = objGetStringOpt(obj, "file")

    var children: ?Array<StructureNode> = None
    match (objGetArrayOpt(obj, "children")) {
        case Some(arr) =>
            var kids = ArrayList<StructureNode>()
            var i = 0
            while (i < arr.size()) {
                kids.add(parseNode(arr[i]))
                i++
            }
            children = kids.toArray()
        case None => children = None
    }

    return StructureNode(
        title,
        file,
        children,
        objGetStringOpt(obj, "type"),
        objGetStringOpt(obj, "id"),
        objGetStringOpt(obj, "name"),
        objGetStringOpt(obj, "style"),
        v
    )
}

// flattenChapters —— 深度优先扁平化所有 leaf（有 file 的节点），按文档顺序。
public func flattenChapters(structure: Structure): Array<Chapter> {
    var out = ArrayList<Chapter>()
    var i = 0
    while (i < structure.nodes.size) {
        flattenNode(structure.nodes[i], out)
        i++
    }
    return out.toArray()
}

func flattenNode(node: StructureNode, out: ArrayList<Chapter>): Unit {
    match (node.file) {
        case Some(f) =>
            // 叶子：归档内绝对路径 content/{file}。
            out.add(Chapter(node.title, f, "content/${f}"))
        case None => ()
    }
    match (node.children) {
        case Some(kids) =>
            var i = 0
            while (i < kids.size) {
                flattenNode(kids[i], out)
                i++
            }
        case None => ()
    }
}

// --- MANIFEST.MF 文本解析（UCX-FORMAT §3）---
//
// 文法 RFC-822-ish：段落以空行（\n\n）分隔；每行 "Key: Value"（按首个 ": " 切分）。
// 主段含 Manifest-Version / UCX-Version / Created-By? / Hash-Algorithm。
// 每个文件段含 Name / Size / {ALGO}-Digest，加密条目附 Encrypted / Original-Size。
public func parseManifest(bytes: Array<Byte>): Manifest {
    let text = String.fromUtf8(bytes)
    // 规范化换行：去掉 \r，按 \n 切行。
    let normalized = replaceAll(text, "\r\n", "\n")
    let sections = splitSections(normalized)
    if (sections.size == 0) {
        throw ParseException("empty manifest")
    }

    // 主段。
    let mainAttrs = parseAttrs(sections[0])
    let manifestVersion = mapGetOr(mainAttrs, "Manifest-Version", "")
    let ucxVersion = mapGetOr(mainAttrs, "UCX-Version", "")
    let hashAlgorithm = mapGetOr(mainAttrs, "Hash-Algorithm", "BLAKE3")
    var createdBy: ?String = None
    if (mainAttrs.contains("Created-By")) {
        createdBy = mainAttrs.get("Created-By")
    }
    if (manifestVersion.isEmpty()) {
        throw ParseException("manifest missing Manifest-Version")
    }
    // UCX-Version MAJOR ≤ 1 检查。
    checkUcxMajor(ucxVersion)

    // 文件段。
    var entries = ArrayList<ManifestEntry>()
    var i = 1
    while (i < sections.size) {
        let s = sections[i]
        if (s.trimAscii().isEmpty()) {
            i++
            continue
        }
        let attrs = parseAttrs(s)
        if (!attrs.contains("Name")) {
            i++
            continue
        }
        let name = mapGetOr(attrs, "Name", "")
        let sizeStr = mapGetOr(attrs, "Size", "0")
        let size = parseIntSafe(sizeStr)
        // 摘要键名形如 "BLAKE3-Digest"。
        let digestKey = "${hashAlgorithm}-Digest"
        let digest = mapGetOr(attrs, digestKey, "")
        let encrypted = mapGetOr(attrs, "Encrypted", "") == "true"
        var originalSize: ?Int64 = None
        if (attrs.contains("Original-Size")) {
            originalSize = parseIntSafe(mapGetOr(attrs, "Original-Size", "0"))
        }
        entries.add(ManifestEntry(name, size, digest, encrypted, originalSize))
        i++
    }

    return Manifest(manifestVersion, ucxVersion, createdBy, hashAlgorithm, entries.toArray())
}

// checkUcxMajor —— 解析 UCX-Version 的 MAJOR，> SUPPORTED_UCX_MAJOR 则拒绝。
func checkUcxMajor(version: String): Unit {
    if (version.isEmpty()) {
        return
    }
    // 取第一个 '.' 之前的部分作为 MAJOR。
    let dotIdx = indexOfChar(version, r'.')
    var majorStr = version
    if (dotIdx >= 0) {
        majorStr = version[0..dotIdx]
    }
    let major = parseIntSafe(majorStr)
    if (major > SUPPORTED_UCX_MAJOR) {
        throw InvalidFormatException("unsupported UCX-Version major: ${major}")
    }
}

// --- 文本工具（避免依赖未确认的 std.regex 等）---

// splitSections —— 按空行（连续两个 \n）切分为段落字符串数组。
func splitSections(text: String): Array<String> {
    var out = ArrayList<String>()
    let lines = splitLines(text)
    var cur = StringBuilder()
    var i = 0
    while (i < lines.size) {
        let line = lines[i]
        if (line.isEmpty()) {
            // 段落边界。
            let sec = cur.toString()
            out.add(sec)
            cur = StringBuilder()
        } else {
            cur.append(line)
            cur.append("\n")
        }
        i++
    }
    // 末段。
    let last = cur.toString()
    if (!last.isEmpty()) {
        out.add(last)
    }
    return out.toArray()
}

// splitLines —— 按 '\n' 切行（不含换行符本身）。
func splitLines(text: String): Array<String> {
    var out = ArrayList<String>()
    let chars = text.toRuneArray()
    var sb = StringBuilder()
    var i = 0
    while (i < chars.size) {
        if (chars[i] == r'\n') {
            out.add(sb.toString())
            sb = StringBuilder()
        } else {
            sb.append(chars[i])
        }
        i++
    }
    out.add(sb.toString())
    return out.toArray()
}

// parseAttrs —— 把一段文本解析成 key→value（按首个 ": " 切分）。
func parseAttrs(section: String): HashMap<String, String> {
    let map = HashMap<String, String>()
    let lines = splitLines(section)
    var i = 0
    while (i < lines.size) {
        let line = lines[i]
        if (!line.isEmpty()) {
            let sep = indexOfSubstring(line, ": ")
            if (sep >= 0) {
                let key = line[0..sep]
                let value = line[(sep + 2)..line.size]
                map[key] = value
            }
        }
        i++
    }
    return map
}

// --- Codex 可选嵌套类型解析器（P2 fix：补全数据模型） ---

// parseDescriptionOpt —— 解析可选的 "description" 对象。
func parseDescriptionOpt(obj: JsonObject): ?Description {
    match (objGet(obj, "description")) {
        case Some(v) =>
            match (v.kind()) {
                case JsObject =>
                    let d = (v as JsonObject).getOrThrow()
                    return Description(
                        objGetStringOpt(d, "summary"),
                        objGetStringOpt(d, "full")
                    )
                case _ => return None
            }
        case None => return None
    }
}

// parseRightsOpt —— 解析可选的 "rights" 对象。
func parseRightsOpt(obj: JsonObject): ?Rights {
    match (objGet(obj, "rights")) {
        case Some(v) =>
            match (v.kind()) {
                case JsObject =>
                    let r = (v as JsonObject).getOrThrow()
                    return Rights(
                        objGetStringOpt(r, "license"),
                        objGetStringOpt(r, "copyright_holder"),
                        objGetStringOpt(r, "statement")
                    )
                case _ => return None
            }
        case None => return None
    }
}

// parseDatesOpt —— 解析可选的 "dates" 对象。
func parseDatesOpt(obj: JsonObject): ?Dates {
    match (objGet(obj, "dates")) {
        case Some(v) =>
            match (v.kind()) {
                case JsObject =>
                    let d = (v as JsonObject).getOrThrow()
                    return Dates(
                        objGetStringOpt(d, "created"),
                        objGetStringOpt(d, "modified"),
                        objGetStringOpt(d, "published")
                    )
                case _ => return None
            }
        case None => return None
    }
}

// parseRatingOpt —— 解析可选的 "rating" 对象。
func parseRatingOpt(obj: JsonObject): ?Rating {
    match (objGet(obj, "rating")) {
        case Some(v) =>
            match (v.kind()) {
                case JsObject =>
                    let r = (v as JsonObject).getOrThrow()
                    return Rating(
                        objGetStringOpt(r, "system"),
                        objGetStringOpt(r, "value")
                    )
                case _ => return None
            }
        case None => return None
    }
}

// parseFileVersionOpt —— 解析可选的 "file_version" 对象。
func parseFileVersionOpt(obj: JsonObject): ?FileVersion {
    match (objGet(obj, "file_version")) {
        case Some(v) =>
            match (v.kind()) {
                case JsObject =>
                    let fv = (v as JsonObject).getOrThrow()
                    let major = objGetIntOpt(fv, "major") ?? 0
                    let minor = objGetIntOpt(fv, "minor") ?? 0
                    let patch = objGetIntOpt(fv, "patch")
                    let label = objGetStringOpt(fv, "label")
                    return FileVersion(major, minor, patch, label)
                case _ => return None
            }
        case None => return None
    }
}

// parseSeriesOpt —— 解析可选的 "series" 对象。
func parseSeriesOpt(obj: JsonObject): ?Series {
    match (objGet(obj, "series")) {
        case Some(v) =>
            match (v.kind()) {
                case JsObject =>
                    let s = (v as JsonObject).getOrThrow()
                    let name = objGetStringOpt(s, "name") ?? ""
                    if (name.isEmpty()) {
                        return None
                    }
                    return Series(
                        name,
                        objGetIntOpt(s, "index"),
                        objGetIntOpt(s, "total")
                    )
                case _ => return None
            }
        case None => return None
    }
}

// parseStringArrayOpt —— 解析可选的字符串数组字段（如 "genre", "tags"）。
func parseStringArrayOpt(obj: JsonObject, key: String): ?Array<String> {
    match (objGetArrayOpt(obj, key)) {
        case Some(arr) =>
            var result = ArrayList<String>()
            var i = 0
            while (i < arr.size()) {
                match (arr[i].kind()) {
                    case JsString =>
                        result.add((arr[i] as JsonString).getOrThrow().getValue())
                    case _ => ()
                }
                i++
            }
            if (result.size == 0) {
                return None
            }
            return result.toArray()
        case None => return None
    }
}

func mapGetOr(map: HashMap<String, String>, key: String, def: String): String {
    if (map.contains(key)) {
        return map[key]
    }
    return def
}

// parseIntSafe —— 解析十进制非负整数，失败或溢出返回 0。
// [audit-v2] 增加乘法与加法前的溢出检查，防止超长数字串导致算术溢出崩溃。
// INT64_MAX_DIV10 = 922337203685477580 = 9223372036854775807 / 10（向下取整）。
let PARSE_INT_SAFE_LIMIT: Int64 = 922337203685477580

func parseIntSafe(s: String): Int64 {
    var v: Int64 = 0
    let chars = s.toRuneArray()
    var i = 0
    while (i < chars.size) {
        let c = chars[i]
        if (c >= r'0' && c <= r'9') {
            let digit = Int64(UInt32(c) - UInt32(r'0'))
            // 溢出检查：v * 10 + digit 不得超过 Int64 正范围。
            // 若 v > PARSE_INT_SAFE_LIMIT 则 v * 10 必溢出；
            // 若 v == PARSE_INT_SAFE_LIMIT 则还需判断 digit <= 7（9223372036854775807 的个位）。
            if (v > PARSE_INT_SAFE_LIMIT || (v == PARSE_INT_SAFE_LIMIT && digit > 7)) {
                return 0 // 溢出，返回安全默认值。
            }
            v = v * 10 + digit
        } else {
            break
        }
        i++
    }
    return v
}

// replaceAll —— 把 text 中所有 from 替换为 to。
func replaceAll(text: String, from: String, to: String): String {
    let sb = StringBuilder()
    var i = 0
    let n = text.size
    let fn = from.size
    while (i < n) {
        if (i + fn <= n && text[i..(i + fn)] == from) {
            sb.append(to)
            i += fn
        } else {
            sb.append(text[i..(i + 1)])
            i++
        }
    }
    return sb.toString()
}

// indexOfSubstring —— 返回子串首次出现的字节索引；不存在返回 -1。
func indexOfSubstring(text: String, sub: String): Int64 {
    let n = text.size
    let sn = sub.size
    if (sn == 0) {
        return 0
    }
    var i = 0
    while (i + sn <= n) {
        if (text[i..(i + sn)] == sub) {
            return i
        }
        i++
    }
    return -1
}

// indexOfChar —— 返回字符首次出现的字节索引；不存在返回 -1。
func indexOfChar(text: String, ch: Rune): Int64 {
    let chars = text.toRuneArray()
    var byteIdx = 0
    var i = 0
    while (i < chars.size) {
        if (chars[i] == ch) {
            return byteIdx
        }
        // 单个 Rune 的 UTF-8 字节长度（用 Array<Rune> 构造 String 再取 size）。
        byteIdx += String([chars[i]]).size
        i++
    }
    return -1
}
