English | [中文](README.md)

# Unicodex SDK -- Cangjie

A **read-only reader** SDK for the Unicodex `.ucx` novel container, implemented in [Cangjie programming language](https://cangjie-lang.cn/) introduced by Huawei in 2024.

Capability scope (consistent with the [SDK-API.md](../SDK-API.md) contract):
**parse** + **integrity** (BLAKE3 integrity verification) + **verify** (Ed25519 two-layer signature verification) + **decrypt** (UCXE direct-key & passphrase decryption).
Write / sign / encrypt are not implemented.

> The byte-level format is defined in [UCX-FORMAT.md](../UCX-FORMAT.md).

---

## Versioning

This SDK uses a unified versioning scheme (see [ADR-012](../../docs/memory/decisions.md)):

The version format is **`X.Y.Z`**:

- **`X.Y` (first two parts) = the supported UCX standard version** (major.minor). **Same first two parts => same UCX standard and public API**, so patch upgrades are safe.
- **`Z` (last part) = SDK patch number** (bug fixes only, no public API changes).

**Current version `0.4.1` corresponds to UCX standard `0.4.x`** (the `version` field in the package manifest `cjpm.toml`).

**`0.4.1` patch notes over `0.4.0`** (patch-level, **no public API changes**):
- Implemented **chunked UCXE decryption** (UCX-FORMAT S7.7): plaintext > 64 MiB with header flags bit0=1, AEAD (AES-256-GCM / ChaCha20-Poly1305) containers can now be decrypted with per-chunk tag verification followed by concatenation.
- Implemented **certificate validity window verification** (S6.1 step 4 / S6.3): compares certificate `notBefore`/`notAfter` against current UTC time; expired or not-yet-valid signers are marked invalid; both L1 and L2 are covered.

**Legacy standard lines are not deprecated**: when the UCX standard upgrades to the next minor version (e.g., `0.5`), a new `0.5.x` SDK line will be added, while the old `0.4.x` line **continues to receive patches** (`0.4.1`, `0.4.2`, ...), similar to how Python maintains multiple version series in parallel. Any public API changes must be accompanied by a UCX standard minor version upgrade.

> Cangjie expresses the version via the `version` field in `cjpm.toml`; this SDK is currently set to `0.4.1`.

---

## Integration Guide for Cangjie Developers

### Dependencies and Prerequisites

This SDK depends on:

| Dependency | Purpose | Source |
|------|------|------|
| Cangjie compiler `cjc` + package manager `cjpm` | Build/test | Ships with the Cangjie toolchain (Cangjie 1.0.0 LTS+) |
| `stdx.encoding.json` | JSON parsing | Official stdx extension library (binary package) |
| `stdx.encoding.base64` | Base64 standard encoding/decoding | Same as above |
| `stdx.compress.zlib` | DEFLATE entry decompression within ZIP | Same as above |
| `stdx.crypto.digest` | Native SHA-256 | Same as above (requires OpenSSL 3 dynamic library) |
| OpenSSL 3 (`libcrypto`) | Runtime dependency of `stdx.crypto.digest` | System installation |

> `stdx.crypto.digest` (SHA-256) depends on OpenSSL 3's `libcrypto`. On Windows, you need to add the directory containing `libcrypto-3-x64.dll` to `PATH`, and the directory containing `libcrypto.lib`/`libcrypto.dll.a` to `LIBRARY_PATH` (see the official Cangjie `stdx.crypto.digest` documentation).

**All other cryptographic primitives are pure Cangjie implementations in this repository** (see the Limitations section below for why): BLAKE3, Ed25519, AES-256-GCM/CBC, ChaCha20-Poly1305, Argon2id, PBKDF2-HMAC-SHA256, HMAC-SHA256, and a minimal DER/X.509 parser. They introduce no additional third-party dependencies.

### Installation / Build

1. Install the Cangjie toolchain (including `cjc`, `cjpm`) and the `stdx` binary package.
2. Edit `cjpm.toml` in this directory: point `[target.<platform>.bin-dependencies].path-option` to your local `stdx` installation path.
3. Build:

```bash
cjpm build
```

4. Run conformance tests (T1-T10):

```bash
cjpm test
```

> Tests assume the working directory is `sdk/cangjie` (the package root, containing `testdata/`).

### Usage Example

```cangjie
import unicodex.*

main() {
    // 1) Open an archive (path or in-memory bytes).
    let archive = open("novel.ucx")        // or openBytes(bytes)

    // 2) Metadata and table of contents.
    println(archive.codex.title.main)       // "Sample Novel"
    for (ch in archive.chapters()) {
        println("${ch.title} -> ${ch.path}")
    }

    // 3) Read chapter body text (plaintext).
    let text = archive.readChapterText("chapter-001.md")
    println(text)

    // 4) Integrity verification (BLAKE3 vs MANIFEST).
    let integ = archive.verifyIntegrity()
    println("integrity valid = ${integ.valid}")

    // 5) Two-layer Ed25519 signature verification.
    let sig = archive.verifySignatures()
    println("signature status = ${sig.status.toString()}")  // VERIFIED / UNSIGNED / ...

    // 6) Decrypt UCXE (direct key / passphrase).
    //    key is 32 bytes; passphrase should be NFC-normalized (see Limitations).
    let key: Array<Byte> = fromBase64Std("MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=")
    let plain1 = decryptWithKey(ucxeBytes, key)
    let plain2 = decryptWithPassphrase(ucxeBytes, "sdktest-passphrase")
}
```

Module-level functions: `open` / `openBytes` / `isUcxe` / `decryptWithKey` / `decryptWithPassphrase` / `capabilities`.
`UcxArchive` methods: `chapters` / `listFiles` / `readChapter` / `readChapterText` / `isChapterEncrypted` / `verifyIntegrity` / `verifySignatures` / `readChapterDecryptedWithKey` / `readChapterDecryptedWithPassphrase`.

---

## Capabilities Matrix

`capabilities()` returns:

| Capability | This SDK | Description |
|------|--------|------|
| `parse` | Yes | ZIP (hand-written) + JSON (stdx) + Base64 (stdx) |
| `integrity` | Yes | Pure Cangjie BLAKE3 |
| `verifySignatures` | Yes | Pure Cangjie Ed25519 + minimal DER/X.509 parser; two-layer |
| `decryptDirectKey` | Yes | AES-256-GCM, ChaCha20-Poly1305 (direct key; CBC is rejected in direct-key mode per spec) |
| `decryptPassphrase` | Yes | Argon2id / PBKDF2-HMAC-SHA256 -> AES-GCM/CBC, ChaCha20 |
| `algorithms` | `AES-256-GCM`, `AES-256-CBC`, `ChaCha20-Poly1305` | |
| `kdfs` | `argon2id`, `pbkdf2` | |

Target level: **L3 (decrypt)**.

---

## Limitations (Known Limitations / Honest Disclosure)

This SDK strictly follows the principle of "look it up when uncertain; degrade honestly when a library is missing." The following is the objective situation after hands-on investigation:

### 1. Cryptographic Gaps in the Cangjie Standard Library / stdx (Leading to Extensive Pure Cangjie Implementations)

After reviewing the official [cangjie_stdx documentation](https://github.com/cangjielanguage/cangjie_stdx) (`doc/libs_stdx_en/crypto/*`):

- `stdx.crypto.digest`: Only MD5/SHA1/SHA224/**SHA256**/SHA384/SHA512/SM3 + HMAC (**HMAC currently only supports HMAC-SHA512**). **No BLAKE3**.
- `stdx.crypto.crypto`: Only **SM4** symmetric encryption + SecureRandom. **No AES, no ChaCha20** (although `OperationMode.GCM/CBC` and `PaddingMode.PKCS7` enums are provided, the only cipher class is SM4).
- `stdx.crypto.keys`: Only RSA / SM2 / ECDSA. **No Ed25519**.
- `stdx.crypto.x509`: `X509Certificate` exists, but the `PublicKeyAlgorithm` enum only contains RSA/DSA/ECDSA, **making it impossible to extract Ed25519 raw public keys**.
- No Argon2, no PBKDF2, no BLAKE2b.

Therefore, this SDK **uses pure Cangjie implementations** to fill the gaps: BLAKE3, Ed25519 (using native SHA-512), AES-256 (GCM/CBC), ChaCha20-Poly1305, Argon2id (including BLAKE2b), PBKDF2-HMAC-SHA256, HMAC-SHA256 (based on native SHA-256), and a **minimal DER/X.509 parser that only extracts Ed25519 SPKI public keys and validity periods**. These implementations prioritize **auditable correctness** and do not include side-channel hardening (this is a reader scenario, and AEAD/HMAC tags are verified before decryption).

### 2. NFC Normalization Is an ASCII/Identity Approximation

Cangjie does not expose a Unicode NFC normalization API (it is only used internally by the compiler for identifier comparison). `nfcNormalize` returns the original value for pure ASCII strings (NFC is an identity mapping for ASCII), **but does not recompose passphrases containing combining characters**. The conformance test T9 passphrase `sdktest-passphrase` is pure ASCII and is unaffected; however, passphrases with combining characters will not match the reference implementation.

### 3. Chunked UCXE Decryption -- Implemented (0.4.1)

Chunked UCXE decryption for plaintext > 64 MiB (header flags bit0=1) **is implemented** (UCX-FORMAT S7.7).
Only AEAD (AES-256-GCM / ChaCha20-Poly1305) supports chunking; CBC is never chunked. The header IV field stores a 12-byte base nonce, and the tag field is an all-zero placeholder (unused); the ciphertext field is a serialized chunk stream `[chunk_count:u32 LE]` + repeated `[ct_size:u32 LE][ciphertext][tag:16]`. Per-chunk nonce = `base[0..8] || u32_be(index)` (concatenation, not XOR); each chunk uses the file-level AAD (S7.6) for AEAD decryption with tag verification, concatenated in order; any chunk failure collapses into an opaque `DecryptionException`. The non-chunked path is unaffected.

### 4. Certificate Validity Window Verification -- Implemented (0.4.1)

`isCertTimeValid` **is implemented** (S6.1 step 4 / S6.3): uses Cangjie `std.time` to parse certificate `notBefore`/`notAfter` (ASN.1 UTCTime `YYMMDDHHMMSSZ` / GeneralizedTime `YYYYMMDDHHMMSSZ`; UTCTime two-digit year per RFC 5280: 00-49 => 20YY, 50-99 => 19YY) into a `DateTime` in the UTC timezone, compares with `DateTime.nowUTC()`, requiring `notBefore <= now <= notAfter`; otherwise the signer is marked invalid (expired / not yet valid). Both L1 and L2 signer verification are covered (consistent with the reference implementation `ucx-verify`). Certificate Ed25519 signatures, MANIFEST digest chains, and L2 protected content digests are still **strictly verified**.

### 5. Build Status: Not Compiled and Verified on This Machine

The Windows environment where this SDK was developed **does not have the Cangjie toolchain installed** (`cjc`/`cjpm` are unavailable), and the code has not been tested with the actual compiler. All stdlib/stdx APIs (`File.readFrom`, `String.fromUtf8`/`toArray`/`toRuneArray`/`trimAscii`, `ByteBuffer`+`BufferedInputStream`, `DecompressInputStream(wrap: DeflateFormat)`, `SHA256`, `JsonValue.fromStr`, `toBase64String`/`fromBase64String`, `Option.getOrThrow`, `std.time`'s `DateTime.nowUTC`/`DateTime.of`/`TimeZone.UTC`) have been cross-referenced against the official 1.0.0 documentation, but the pure Cangjie cryptographic implementations and end-to-end flow **need to be verified with `cjpm test` on a machine with the toolchain installed**. Please treat any compilation/test failures as bugs to be fixed.

> The two new logic additions in 0.4.1 (chunked decryption, certificate validity) have been verified via "real Rust CLI + Python port bit-for-bit validation": the chunked path used `ucx encrypt/decrypt` to generate 65 MiB AES-256-GCM/ChaCha20 chunked `.ucxe` files as ground truth, then the Cangjie decryption logic was 1:1 ported to Python for decryption, yielding byte-identical output to the original and correctly rejecting tampered chunks; certificate validity was verified with the real fixture `sample-signed.ucx` (valid, VERIFIED) as the positive case, and synthetic expired/not-yet-valid certificates as negative cases. The Cangjie source code itself still needs to be verified with `cjpm test` on a machine with the toolchain installed.

---

## File Structure

```
sdk/cangjie/
├── cjpm.toml                 # Package manifest (module name: unicodex; stdx bin-dependencies)
├── README.md
├── LICENSE                   # MIT
├── src/
│   ├── constants.cj          # S6 quantified constants
│   ├── errors.cj             # S5 error model
│   ├── bytes.cj              # Byte/integer LE/BE utilities
│   ├── base64util.cj         # stdx base64 wrapper
│   ├── sha256.cj             # Native SHA-256 + custom HMAC-SHA256
│   ├── blake3.cj             # Pure Cangjie BLAKE3
│   ├── zip.cj                # Hand-written ZIP reader (+ zlib DEFLATE)
│   ├── jsonutil.cj           # JSON typed access
│   ├── model.cj              # S3 data model
│   ├── parse.cj              # codex/struct/MANIFEST parsing
│   ├── aes.cj                # Pure Cangjie AES-256 block cipher
│   ├── gcm.cj                # AES-256-GCM decryption
│   ├── cbc.cj                # AES-256-CBC decryption + PKCS#7
│   ├── chacha20.cj           # ChaCha20-Poly1305 decryption
│   ├── kdf.cj                # PBKDF2-HMAC-SHA256
│   ├── argon2.cj             # Argon2id (including BLAKE2b)
│   ├── nfc.cj                # NFC normalization (ASCII/identity approximation)
│   ├── bignum.cj             # Minimal big integer for Ed25519 (mod p / mod L)
│   ├── ed25519.cj            # Pure Cangjie Ed25519 verification + curve/field operations
│   ├── der.cj                # Minimal DER/X.509 + PEM decoding
│   ├── ucxe.cj               # UCXE container parsing + decryption driver
│   ├── verify.cj             # Two-layer signature verification
│   ├── archive.cj            # Top-level UcxArchive API
│   └── conformance_test.cj   # S8 conformance tests T1-T10
└── testdata/                 # Self-contained fixtures (copied from sdk/testdata/)
```
