import Testing
import Foundation
@testable import OQS
internal import Cliboqs

/// Hostile-length verify for every enabled stateful variant, with no key
/// generation. Each variant gets a public key of the right length that is built
/// by hand, so liboqs gets past the key parse and reaches the signature.
///
/// How the key is built, per family (see `Sources/Cliboqs/src/sig_stfl`):
///  - XMSS and XMSS^MT: verify reads the first 4 bytes as a big-endian OID
///    (`xmss_sign_open`, and the variant wrapper rejects an OID that is not its
///    own). The OID of the variant goes in bytes 0..<4. The rest is a fixed
///    non-zero pattern.
///  - LMS and HSS: verify reads `levels(4) || lms_type(4) || lmots_type(4)` from
///    the key (`public_key_levels`, `is_hss_public_key` in `hss_verify_inc.c`).
///    The levels count is the number of `H<n>_W<m>` pairs in the name, the LMS
///    and LM-OTS types are those of the first pair. The rest is the same pattern.
///
/// Every hostile signature is its own exact-size allocation built from a new
/// array, never a slice of a bigger buffer.

/// The names of the enabled stateful variants, as `StatefulParityTests` lists them.
func enabledStatefulNames() -> [String] {
    (0..<OQS_SIG_STFL_alg_count()).compactMap { i in
        guard let id = OQS_SIG_STFL_alg_identifier(Int(i)) else { return nil }
        let name = String(cString: id)
        return OQS_SIG_STFL_alg_is_enabled(name) == 1 ? name : nil
    }
}

/// The OID of an XMSS or XMSS^MT variant, from the liboqs headers.
private let xmssOIDs: [String: UInt32] = [
    "XMSS-SHA2_10_256": UInt32(OQS_SIG_STFL_alg_xmss_sha256_h10_oid),
    "XMSS-SHA2_16_256": UInt32(OQS_SIG_STFL_alg_xmss_sha256_h16_oid),
    "XMSS-SHA2_20_256": UInt32(OQS_SIG_STFL_alg_xmss_sha256_h20_oid),
    "XMSS-SHAKE_10_256": UInt32(OQS_SIG_STFL_alg_xmss_shake128_h10_oid),
    "XMSS-SHAKE_16_256": UInt32(OQS_SIG_STFL_alg_xmss_shake128_h16_oid),
    "XMSS-SHAKE_20_256": UInt32(OQS_SIG_STFL_alg_xmss_shake128_h20_oid),
    "XMSS-SHA2_10_512": UInt32(OQS_SIG_STFL_alg_xmss_sha512_h10_oid),
    "XMSS-SHA2_16_512": UInt32(OQS_SIG_STFL_alg_xmss_sha512_h16_oid),
    "XMSS-SHA2_20_512": UInt32(OQS_SIG_STFL_alg_xmss_sha512_h20_oid),
    "XMSS-SHAKE_10_512": UInt32(OQS_SIG_STFL_alg_xmss_shake256_h10_oid),
    "XMSS-SHAKE_16_512": UInt32(OQS_SIG_STFL_alg_xmss_shake256_h16_oid),
    "XMSS-SHAKE_20_512": UInt32(OQS_SIG_STFL_alg_xmss_shake256_h20_oid),
    "XMSS-SHA2_10_192": UInt32(OQS_SIG_STFL_alg_xmss_sha256_h10_192_oid),
    "XMSS-SHA2_16_192": UInt32(OQS_SIG_STFL_alg_xmss_sha256_h16_192_oid),
    "XMSS-SHA2_20_192": UInt32(OQS_SIG_STFL_alg_xmss_sha256_h20_192_oid),
    "XMSS-SHAKE256_10_192": UInt32(OQS_SIG_STFL_alg_xmss_shake256_h10_192_oid),
    "XMSS-SHAKE256_16_192": UInt32(OQS_SIG_STFL_alg_xmss_shake256_h16_192_oid),
    "XMSS-SHAKE256_20_192": UInt32(OQS_SIG_STFL_alg_xmss_shake256_h20_192_oid),
    "XMSS-SHAKE256_10_256": UInt32(OQS_SIG_STFL_alg_xmss_shake256_h10_256_oid),
    "XMSS-SHAKE256_16_256": UInt32(OQS_SIG_STFL_alg_xmss_shake256_h16_256_oid),
    "XMSS-SHAKE256_20_256": UInt32(OQS_SIG_STFL_alg_xmss_shake256_h20_256_oid),
    "XMSSMT-SHA2_20/2_256": UInt32(OQS_SIG_STFL_alg_xmssmt_sha256_h20_2_oid),
    "XMSSMT-SHA2_20/4_256": UInt32(OQS_SIG_STFL_alg_xmssmt_sha256_h20_4_oid),
    "XMSSMT-SHA2_40/2_256": UInt32(OQS_SIG_STFL_alg_xmssmt_sha256_h40_2_oid),
    "XMSSMT-SHA2_40/4_256": UInt32(OQS_SIG_STFL_alg_xmssmt_sha256_h40_4_oid),
    "XMSSMT-SHA2_40/8_256": UInt32(OQS_SIG_STFL_alg_xmssmt_sha256_h40_8_oid),
    "XMSSMT-SHA2_60/3_256": UInt32(OQS_SIG_STFL_alg_xmssmt_sha256_h60_3_oid),
    "XMSSMT-SHA2_60/6_256": UInt32(OQS_SIG_STFL_alg_xmssmt_sha256_h60_6_oid),
    "XMSSMT-SHA2_60/12_256": UInt32(OQS_SIG_STFL_alg_xmssmt_sha256_h60_12_oid),
    "XMSSMT-SHAKE_20/2_256": UInt32(OQS_SIG_STFL_alg_xmssmt_shake128_h20_2_oid),
    "XMSSMT-SHAKE_20/4_256": UInt32(OQS_SIG_STFL_alg_xmssmt_shake128_h20_4_oid),
    "XMSSMT-SHAKE_40/2_256": UInt32(OQS_SIG_STFL_alg_xmssmt_shake128_h40_2_oid),
    "XMSSMT-SHAKE_40/4_256": UInt32(OQS_SIG_STFL_alg_xmssmt_shake128_h40_4_oid),
    "XMSSMT-SHAKE_40/8_256": UInt32(OQS_SIG_STFL_alg_xmssmt_shake128_h40_8_oid),
    "XMSSMT-SHAKE_60/3_256": UInt32(OQS_SIG_STFL_alg_xmssmt_shake128_h60_3_oid),
    "XMSSMT-SHAKE_60/6_256": UInt32(OQS_SIG_STFL_alg_xmssmt_shake128_h60_6_oid),
    "XMSSMT-SHAKE_60/12_256": UInt32(OQS_SIG_STFL_alg_xmssmt_shake128_h60_12_oid),
]

/// A fixed non-zero byte pattern.
private func pattern(_ count: Int) -> [UInt8] {
    (0..<count).map { UInt8(truncatingIfNeeded: ($0 % 251) + 1) }
}

private func bigEndian(_ v: UInt32) -> [UInt8] {
    [UInt8(v >> 24), UInt8((v >> 16) & 0xFF), UInt8((v >> 8) & 0xFF), UInt8(v & 0xFF)]
}

/// A public key of the right length whose first bytes are the identifier of `name`.
func handBuiltPublicKey(_ name: String, length: Int) throws -> [UInt8] {
    var key = pattern(length)
    if name.hasPrefix("LMS") {
        // LMS_SHA256_H10_W4_H5_W8 -> pairs (10, 4) and (5, 8).
        let parts = name.split(separator: "_").dropFirst(2)
        let heights = parts.filter { $0.hasPrefix("H") }.compactMap { Int($0.dropFirst()) }
        let widths = parts.filter { $0.hasPrefix("W") }.compactMap { Int($0.dropFirst()) }
        let lmsType: [Int: UInt32] = [5: 5, 10: 6, 15: 7, 20: 8, 25: 9]
        let otsType: [Int: UInt32] = [1: 1, 2: 2, 4: 3, 8: 4]
        let top = try #require(lmsType[heights[0]])
        let ots = try #require(otsType[widths[0]])
        key.replaceSubrange(0..<12, with: bigEndian(UInt32(heights.count)) + bigEndian(top) + bigEndian(ots))
    } else {
        let oid = try #require(xmssOIDs[name], "no OID known for \(name)")
        key.replaceSubrange(0..<4, with: bigEndian(oid))
    }
    return key
}

/// Each argument is a new array. `Data(Array(...))` owns its own storage.
private func fresh(_ bytes: [UInt8]) -> Data { Data(bytes) }

@Suite struct StatefulVerifyLengthTests {
    static let names = enabledStatefulNames()

    @Test("the enumeration finds the stateful variants and every XMSS name has an OID", .timeLimit(.minutes(10)))
    func enumerationIsComplete() {
        #expect(Self.names.count >= 60, "only \(Self.names.count) enabled stateful variants")
        for name in Self.names where !name.hasPrefix("LMS") {
            #expect(xmssOIDs[name] != nil, "\(name) has no OID in the table")
        }
    }

    @Test("stateful verify returns false and does not throw for hostile signature lengths",
          .timeLimit(.minutes(10)), arguments: names)
    func hostileLengths(name: String) throws {
        let sig = try #require(OQS_SIG_STFL_new(name))
        defer { OQS_SIG_STFL_free(sig) }
        let pkLen = Int(sig.pointee.length_public_key)
        let sigLen = Int(sig.pointee.length_signature)
        let pk = fresh(try handBuiltPublicKey(name, length: pkLen))
        let message = Data("stateful verify length".utf8)

        var lengths = [0, 1, sigLen - 2, sigLen - 1, sigLen + 1, sigLen + 2, sigLen + 4096]
        lengths = lengths.filter { $0 >= 0 }
        for n in lengths {
            // A new array each time, so the allocation has exactly n bytes.
            let signature = fresh([UInt8](repeating: 0x5A, count: n))
            do {
                let ok = try StatefulSignatureVerifier.verify(
                    algorithm: name, message: message, signature: signature, publicKey: pk)
                #expect(!ok, "\(name): a signature of \(n) bytes was accepted")
            } catch {
                Issue.record("\(name): a signature of \(n) bytes threw \(error)")
            }
        }
        // The same lengths with a signature that starts like a real one.
        for n in [0, 1, sigLen - 1, sigLen + 1] where n >= 0 {
            let signature = fresh(Array(pattern(n)))
            #expect(throws: Never.self) {
                let ok = try StatefulSignatureVerifier.verify(
                    algorithm: name, message: message, signature: signature, publicKey: pk)
                #expect(!ok, "\(name): a patterned signature of \(n) bytes was accepted")
            }
        }
    }

    @Test("a wrong-size public key throws invalidKeySize before the signature is looked at",
          .timeLimit(.minutes(10)), arguments: names)
    func publicKeyLengthIsCheckedFirst(name: String) throws {
        let sig = try #require(OQS_SIG_STFL_new(name))
        defer { OQS_SIG_STFL_free(sig) }
        let pkLen = Int(sig.pointee.length_public_key)
        let sigLen = Int(sig.pointee.length_signature)
        for wrong in [0, 1, pkLen - 1, pkLen + 1] {
            for n in [0, 1, sigLen, sigLen + 1] {
                do {
                    _ = try StatefulSignatureVerifier.verify(
                        algorithm: name, message: Data("m".utf8),
                        signature: fresh([UInt8](repeating: 0x33, count: n)),
                        publicKey: fresh([UInt8](repeating: 1, count: wrong)))
                    Issue.record("\(name): no error for a public key of \(wrong) bytes and a signature of \(n)")
                } catch OQSError.invalidKeySize(let expected, let actual) {
                    #expect(expected == pkLen && actual == wrong, "\(name): got \(expected) and \(actual)")
                } catch {
                    Issue.record("\(name): wrong error \(error)")
                }
            }
        }
    }
}
