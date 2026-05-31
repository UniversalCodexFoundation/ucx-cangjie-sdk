// conformance_test.cj —— 一致性测试 T1–T10（实现 SDK-API.md §8）。
//
// 运行：cjpm test （需本机 Cangjie 工具链 + stdx）。
// 测试数据位于本包同级的 ../testdata/（自包含副本）。测试以工作目录在包根（sdk/cangjie）
// 运行为前提；若工作目录不同，请调整 TESTDATA 常量。
//
// 注意：本文件使用 Cangjie 单元测试框架的 @Test/@TestCase/@Assert 宏。
package unicodex

import std.unittest.*
import std.unittest.testmacro.*
import std.fs.*

// 测试数据目录（相对工作目录）。
let TESTDATA: String = "testdata"

// readFixture —— 读取夹具文件字节。
func readFixture(name: String): Array<Byte> {
    return File.readFrom("${TESTDATA}/${name}")
}

// 直接密钥（base64 "MDE...Zg=="，即 ASCII "0123456789abcdef0123456789abcdef"）。
func directKey(): Array<Byte> {
    return fromBase64Std("MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=")
}

let PLAINTEXT: String = "The quick brown fox jumps over the lazy dog.\n"

@Test
class ConformanceTests {
    // T1 —— open("sample.ucx").codex 关键字段。
    @TestCase
    func t1Codex(): Unit {
        let arc = openBytes(readFixture("sample.ucx"))
        @Assert(arc.codex.ucxId, "urn:ucx:fe944340-2d18-4346-ba19-f291e7b00604")
        @Assert(arc.codex.title.`main`, "Sample Novel")
        @Assert(arc.codex.creators[0].name, "UCX Team")
        @Assert(arc.codex.creators[0].role, "author")
        @Assert(arc.codex.language, "en")
    }

    // T2 —— chapters()。
    @TestCase
    func t2Chapters(): Unit {
        let arc = openBytes(readFixture("sample.ucx"))
        let chs = arc.chapters()
        @Assert(chs.size, 1)
        @Assert(chs[0].title, "第一章")
        @Assert(chs[0].file, "chapter-001.md")
        @Assert(chs[0].path, "content/chapter-001.md")
    }

    // T3 —— readChapterText。
    @TestCase
    func t3ChapterText(): Unit {
        let arc = openBytes(readFixture("sample.ucx"))
        let text = arc.readChapterText("chapter-001.md")
        @Assert(text, "# Chapter One\n\nThe quick brown fox jumps over the lazy dog.\n")
    }

    // T4 —— verifyIntegrity（sample.ucx）。
    @TestCase
    func t4Integrity(): Unit {
        let arc = openBytes(readFixture("sample.ucx"))
        let res = arc.verifyIntegrity()
        @Assert(res.valid, true)
        @Assert(res.entries.size, 3)
        var i = 0
        while (i < res.entries.size) {
            @Assert(res.entries[i].valid, true)
            i++
        }
    }

    // T5 —— verifySignatures（sample-signed.ucx）。
    @TestCase
    func t5Signatures(): Unit {
        let arc = openBytes(readFixture("sample-signed.ucx"))
        let res = arc.verifySignatures()
        @Assert(res.status.toString(), "VERIFIED")
        @Assert(res.layer1Valid, true)
        @Assert(res.layer2Valid, true)
        @Assert(res.signers[0].signerId, "AUTHOR")
        @Assert(res.signers[0].subjectCn ?? "", "UCX Sample Signer")
        @Assert(res.signers[0].fingerprint ?? "",
            "c7eda2f7b775e395c583c220ff171a7b22c1c0ce3c887b9a3db3d74c944219d0")
        // [P1 fix] 断言 certType 为 "self-signed"（来自 expected.json 的 signature.cert_type）。
        @Assert(res.signers[0].certType ?? "", "self-signed")
    }

    // T6 —— verifySignatures（sample.ucx）→ UNSIGNED。
    @TestCase
    func t6Unsigned(): Unit {
        let arc = openBytes(readFixture("sample.ucx"))
        let res = arc.verifySignatures()
        @Assert(res.status.toString(), "UNSIGNED")
    }

    // T7 —— decryptWithKey（plain-aesgcm.ucxe）。
    @TestCase
    func t7AesGcm(): Unit {
        let pt = decryptWithKey(readFixture("plain-aesgcm.ucxe"), directKey())
        @Assert(String.fromUtf8(pt), PLAINTEXT)
    }

    // T8 —— decryptWithKey（plain-chacha.ucxe）。
    @TestCase
    func t8ChaCha(): Unit {
        let pt = decryptWithKey(readFixture("plain-chacha.ucxe"), directKey())
        @Assert(String.fromUtf8(pt), PLAINTEXT)
    }

    // T9 —— decryptWithPassphrase（plain-pass.ucxe，Argon2id）。
    @TestCase
    func t9Passphrase(): Unit {
        let pt = decryptWithPassphrase(readFixture("plain-pass.ucxe"), "sdktest-passphrase")
        @Assert(String.fromUtf8(pt), PLAINTEXT)
    }

    // T10 —— decryptWithKey（翻转字节后）→ DecryptionException。
    @TestCase
    func t10Tampered(): Unit {
        let data = readFixture("plain-aesgcm.ucxe")
        // 翻转最后一个密文/标签字节。
        data[data.size - 1] = data[data.size - 1] ^ 0xFFu8
        var threw = false
        try {
            let _ = decryptWithKey(data, directKey())
        } catch (e: DecryptionException) {
            threw = true
        } catch (e: Exception) {
            // 其它异常不计为通过（应折叠为 DecryptionException）。
            threw = false
        }
        @Assert(threw, true)
    }
}
