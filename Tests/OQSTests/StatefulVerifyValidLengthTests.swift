import Testing
import Foundation
@testable import OQS
internal import Cliboqs

/// Valid-signature length cases for the stateful variants that stateful parity
/// keys (total tree height 16 or less), plus `XMSSMT-SHA2_20/2_256`.
///
/// Each variant makes one key and signs once through the public type. That one
/// signature is then checked through the public `isValidSignature`: the exact
/// length verifies, empty / 1 byte / length-1 / length+1 do not, and a flipped
/// first, middle and last byte do not. Every altered signature is its own
/// exact-size allocation built from a new array.
///
/// The split is by a fixed rule on total tree height, not by measurement:
///  - default run: total height 10 or less, plus `XMSSMT-SHA2_20/2_256`
///  - opt-in run (`OQS_PARITY=1`): total height 11 to 16, which needs minutes of
///    key generation per variant. `OQS_STATEFUL_ALL=1` lifts the height cap, as
///    in `StatefulParityTests`.

/// Total tree height from the liboqs name: `XMSS-SHA2_10_256` is 10,
/// `XMSSMT-SHA2_20/2_256` is 20, `LMS_SHA256_H10_W4_H5_W8` is 10 + 5.
private func totalHeight(_ name: String) -> Int {
    let parts = name.split(separator: "_")
    if name.hasPrefix("LMS") {
        return parts.compactMap { $0.hasPrefix("H") ? Int($0.dropFirst()) : nil }.reduce(0, +)
    }
    return Int(parts[1].prefix(while: \.isNumber)) ?? Int.max
}

private let alwaysDefault = "XMSSMT-SHA2_20/2_256"
private let defaultMaxHeight = 10
private let parityMaxHeight = 16

/// Variants in the default run.
private func defaultNames() -> [String] {
    enabledStatefulNames().filter { $0 == alwaysDefault || totalHeight($0) <= defaultMaxHeight }
}

/// Variants in the opt-in run: the parity selection that is not in the default run.
private func optInNames(all: Bool = ProcessInfo.processInfo.environment["OQS_STATEFUL_ALL"] == "1") -> [String] {
    let inDefault = Set(defaultNames())
    return enabledStatefulNames().filter { name in
        !inDefault.contains(name) && (all || totalHeight(name) <= parityMaxHeight)
    }
}

private struct SignedStateful: Sendable {
    let signature: Data
    let verify: @Sendable (Data) throws -> Bool
}

/// One key, one signature, through the public type of the family.
private func signOnce(_ name: String) throws -> SignedStateful {
    let message = Data("stateful valid length".utf8)
    if let v = XMSSMT.Variant(rawValue: name) {
        let key = try XMSSMT.PrivateKey(v)
        let pub = key.publicKey
        let sig = try key.signature(for: message) { _ in }
        return SignedStateful(signature: sig, verify: { try pub.isValidSignature($0, for: message) })
    } else if let v = XMSS.Variant(rawValue: name) {
        let key = try XMSS.PrivateKey(v)
        let pub = key.publicKey
        let sig = try key.signature(for: message) { _ in }
        return SignedStateful(signature: sig, verify: { try pub.isValidSignature($0, for: message) })
    } else if let v = LMS.Variant(rawValue: name) {
        let key = try LMS.PrivateKey(v)
        let pub = key.publicKey
        let sig = try key.signature(for: message) { _ in }
        return SignedStateful(signature: sig, verify: { try pub.isValidSignature($0, for: message) })
    }
    throw OQSError.algorithmNotAvailable(name)
}

private func fresh(_ bytes: [UInt8]) -> Data { Data(bytes) }

private func checkValidAndAltered(_ name: String) throws {
    guard StatefulSignatureSupport.isKeyGenerationSupported else {
        print("stateful valid length: key generation not supported in this build, skipping \(name)")
        return
    }
    let started = clock()
    let sample = try onLargeStack { try signOnce(name) }
    print("stateful valid length: \(name) keygen+sign cpu \(Double(clock() - started) / Double(CLOCKS_PER_SEC)) s")
    let bytes = [UInt8](sample.signature)
    let n = bytes.count
    let expected = try #require(OQS_SIG_STFL_new(name))
    defer { OQS_SIG_STFL_free(expected) }
    #expect(n == Int(expected.pointee.length_signature), "\(name): signature is not the length liboqs reports")

    #expect(try sample.verify(fresh(bytes)), "\(name): the valid signature was rejected")

    var cases: [(String, [UInt8])] = [
        ("empty", []),
        ("1 byte", [bytes[0]]),
        ("length-1", Array(bytes.dropLast())),
        ("length+1", bytes + [0]),
    ]
    for (label, index) in [("first", 0), ("middle", n / 2), ("last", n - 1)] {
        var flipped = bytes
        flipped[index] ^= 0x01
        cases.append(("flipped \(label) byte", flipped))
    }
    for (label, input) in cases {
        let ok = try sample.verify(fresh(input))
        #expect(!ok, "\(name): \(label) was accepted")
    }
}

@Suite(.serialized) struct StatefulVerifyValidLengthTests {
    static let names = defaultNames()

    @Test("the default run covers XMSS, XMSS^MT and LMS", .timeLimit(.minutes(10)))
    func defaultRunHasEveryFamily() {
        #expect(Self.names.contains(alwaysDefault))
        #expect(Self.names.contains { $0.hasPrefix("XMSS-") })
        #expect(Self.names.contains { $0.hasPrefix("LMS_") })
    }

    @Test("the default and opt-in lists split the parity selection with no gap and no overlap",
          .timeLimit(.minutes(10)))
    func selectionIsSplitCleanly() {
        let parity = Set(enabledStatefulNames().filter { totalHeight($0) <= parityMaxHeight } + [alwaysDefault])
        let normal = Set(defaultNames())
        let tall = Set(optInNames(all: false))
        #expect(normal.isDisjoint(with: tall))
        #expect(normal.union(tall) == parity, "gap: \(parity.subtracting(normal.union(tall)))")
        #expect(!tall.isEmpty)
        print("stateful valid length: \(normal.count) default variants, \(tall.count) opt-in variants")
    }

    @Test("a valid signature verifies and every altered length or byte does not",
          .timeLimit(.minutes(10)), arguments: names)
    func validAndAltered(name: String) throws {
        try checkValidAndAltered(name)
    }
}

/// Total height 11 to 16. Key generation takes minutes per variant.
///
///     OQS_PARITY=1 swift test --no-parallel --filter StatefulVerifyValidLengthOptInTests
@Suite(.serialized, .enabled(if: ProcessInfo.processInfo.environment["OQS_PARITY"] == "1"))
struct StatefulVerifyValidLengthOptInTests {
    static let names = optInNames()

    @Test("a valid signature verifies and every altered length or byte does not (tall trees)",
          .timeLimit(.minutes(10)), arguments: names)
    func validAndAltered(name: String) throws {
        try checkValidAndAltered(name)
    }
}
