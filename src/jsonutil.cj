// jsonutil.cj —— 在 stdx.encoding.json 之上的小型类型化访问助手。
//
// stdx 的 JsonValue 是一组子类（JsonObject/JsonArray/JsonString/JsonInt/...），
// 取值需要先 match kind() 再向下转换。这里封装常用的「可选取字段」操作，
// 实现 SDK-API §1「解析永不失败于未知字段；缺失可选字段返回 None」。
package unicodex

import stdx.encoding.json.*
import std.collection.*

// jsonParse —— 解析 JSON 文本为 JsonValue。失败抛 ParseException。
public func jsonParse(text: String): JsonValue {
    try {
        return JsonValue.fromStr(text)
    } catch (e: Exception) {
        throw ParseException("JSON parse failed: ${e.message}")
    }
}

// asObject —— 把 JsonValue 视为对象；非对象抛 ParseException。
public func asObject(v: JsonValue): JsonObject {
    match (v.kind()) {
        case JsObject => return (v as JsonObject).getOrThrow()
        case _ => throw ParseException("expected JSON object")
    }
}

// objGet —— 取对象字段，缺失返回 None。
public func objGet(obj: JsonObject, key: String): ?JsonValue {
    if (obj.containsKey(key)) {
        return obj.get(key)
    }
    return None
}

// objGetString —— 取对象的字符串字段（必填）；缺失或类型不符抛 ParseException。
public func objGetString(obj: JsonObject, key: String): String {
    match (objGet(obj, key)) {
        case Some(v) =>
            match (v.kind()) {
                case JsString => return (v as JsonString).getOrThrow().getValue()
                case _ => throw ParseException("field '${key}' is not a string")
            }
        case None => throw ParseException("required field missing: ${key}")
    }
}

// objGetStringOpt —— 取对象的可选字符串字段；缺失或非字符串返回 None。
public func objGetStringOpt(obj: JsonObject, key: String): ?String {
    match (objGet(obj, key)) {
        case Some(v) =>
            match (v.kind()) {
                case JsString => return (v as JsonString).getOrThrow().getValue()
                case _ => return None
            }
        case None => return None
    }
}

// objGetIntOpt —— 取对象的可选整数字段；缺失或非整数返回 None。
public func objGetIntOpt(obj: JsonObject, key: String): ?Int64 {
    match (objGet(obj, key)) {
        case Some(v) =>
            match (v.kind()) {
                case JsInt => return (v as JsonInt).getOrThrow().getValue()
                case _ => return None
            }
        case None => return None
    }
}

// objGetArray —— 取对象的数组字段；缺失返回空数组（容错）。
public func objGetArrayOpt(obj: JsonObject, key: String): ?JsonArray {
    match (objGet(obj, key)) {
        case Some(v) =>
            match (v.kind()) {
                case JsArray => return (v as JsonArray).getOrThrow()
                case _ => return None
            }
        case None => return None
    }
}
