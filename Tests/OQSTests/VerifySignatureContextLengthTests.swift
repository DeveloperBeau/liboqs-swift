import Testing
import Foundation
@testable import OQS

/// Verify with a context must never hand liboqs a signature buffer of the wrong
/// size. For some schemes liboqs reads the signature before it checks the
/// length, so an empty or short signature must come back as a plain `false`.
///
/// Every hostile signature is its own exact-size allocation, built from a new
/// array. It is never a slice or a view of a bigger buffer, so a read past its
/// end is a real read past an allocation. Everything goes through the public
/// `isValidSignature(_:for:context:)` of each type.

/// A new `Data` with its own storage that holds exactly `bytes`.
private func fresh(_ bytes: some Collection<UInt8>) -> Data {
    Data(Array(bytes))
}

private let longExtra = 4096
private let message = Data("the quick brown fox".utf8)
private let nonEmptyContext = Data("ctx".utf8)

/// True when `bad` is the valid signature with only trailing zero bytes cut off.
/// Some schemes, such as padded Falcon, end the signature in zero padding, so
/// this is the same signature and not a forgery.
private func isValidWithoutTrailingZeros(_ bad: [UInt8], valid: [UInt8]) -> Bool {
    bad.count <= valid.count && bad + [UInt8](repeating: 0, count: valid.count - bad.count) == valid
}

/// The table entries whose algorithm takes a context, decided by liboqs.
private let contextCases: [ContextForwardCase] = ContextForwardTable.cases.filter {
    (try? sigSupportsContext(algorithm: $0.name)) == true
}

/// Every hostile and valid case for one signer and one context. Returns one
/// line for each case that went wrong, and an empty list when all pass.
private func contextLengthProblems(_ name: String, _ signer: ContextSigner, context: Data) -> [String] {
    var problems: [String] = []
    let tag = "\(name) [context \(context.count) bytes]"
    let valid: [UInt8]
    do {
        valid = Array(try signer.signWithContext(message, context))
    } catch {
        return ["\(tag): signing threw \(error)"]
    }
    let n = valid.count

    func expect(_ label: String, _ signature: Data, accepted: Bool, context: Data = context) {
        do {
            let got = try signer.verifyWithContext(signature, message, context)
            if !accepted, got, context == signCtx, isValidWithoutTrailingZeros(Array(signature), valid: valid) { return }
            if got != accepted { problems.append("\(tag): \(label) gave \(got), expected \(accepted)") }
        } catch {
            problems.append("\(tag): \(label) threw \(error)")
        }
    }
    let signCtx = context

    expect("exact-length valid signature", fresh(valid), accepted: true)

    // Too short, including empty.
    expect("empty signature", fresh([UInt8]()), accepted: false)
    expect("1-byte signature", fresh([0xA5]), accepted: false)
    expect("valid signature minus 1 byte", fresh(valid.dropLast(1)), accepted: false)
    expect("valid signature minus 2 bytes", fresh(valid.dropLast(2)), accepted: false)

    // Too long, up to far past the longest signature.
    expect("valid signature plus 1 byte", fresh(valid + [0]), accepted: false)
    expect("valid signature plus 2 bytes", fresh(valid + [0, 0]), accepted: false)
    expect("valid signature plus \(longExtra) bytes",
           fresh(valid + [UInt8](repeating: 0x5A, count: longExtra)), accepted: false)

    // One flipped byte at the start, middle and end.
    for (label, index) in [("first", 0), ("middle", n / 2), ("last", n - 1)] {
        var flipped = valid
        flipped[index] ^= 0xFF
        expect("valid signature with \(label) byte flipped", fresh(flipped), accepted: false)
    }

    // The right signature under the wrong context.
    let wrong = context.isEmpty ? Data("other".utf8) : Data()
    expect("valid signature with the wrong context", fresh(valid), accepted: false, context: wrong)
    if !context.isEmpty {
        expect("valid signature with a different non-empty context", fresh(valid), accepted: false,
               context: Data("other".utf8))
    }
    return problems
}

@Suite struct VerifySignatureContextLengthTests {

    // MARK: - The set of schemes under test

    @Test("the context schemes under test include ML-DSA-44 and SLH-DSA", .timeLimit(.minutes(10)))
    func testedSetIsNotEmptyAndNamesKeyFamilies() {
        let names = Set(contextCases.map(\.name))
        #expect(!names.isEmpty, "no context-supporting scheme is tested")
        #expect(names.contains(MLDSA44.algorithmName), "ML-DSA-44 is not tested")
        #expect(names.contains("ML-DSA-44"), "ML-DSA-44 name differs from the liboqs name")
        #expect(names.contains(SLHDSAPureSHA2128f.algorithmName), "SLH-DSA SHA2-128f is not tested")
        #expect(names.contains(SLHDSAPureSHAKE128f.algorithmName), "SLH-DSA SHAKE-128f is not tested")
        // CROSS is tested when liboqs gives it a context. In this build it does not,
        // so the check is that every CROSS entry that takes a context is in the tested set.
        for entry in ContextForwardTable.cases where entry.name.lowercased().hasPrefix("cross") {
            if (try? sigSupportsContext(algorithm: entry.name)) == true {
                #expect(names.contains(entry.name), "\(entry.name) takes a context but is not tested")
            }
        }
        #expect(names.contains { $0.uppercased().hasPrefix("SLH") }, "no SLH-DSA scheme is tested")
    }

    @Test("every table entry that takes a context is tested and none that refuses it", .timeLimit(.minutes(10)))
    func testedSetMatchesLiboqs() throws {
        for entry in ContextForwardTable.cases {
            let takes = try sigSupportsContext(algorithm: entry.name)
            #expect(takes == contextCases.contains { $0.name == entry.name }, "\(entry.name)")
        }
    }

    // MARK: - Every scheme that takes a context

    @Test(
        "context verify returns false for empty, short, long, flipped and wrong-context signatures and keeps valid ones",
        .timeLimit(.minutes(10)),
        arguments: contextCases)
    func contextVerifyHandlesEveryLength(_ entry: ContextForwardCase) throws {
        // Some schemes need more stack than a test worker has.
        let problems = try onLargeStack { () -> [String] in
            let signer = try entry.makeSigner()
            return contextLengthProblems(entry.name, signer, context: nonEmptyContext)
                + contextLengthProblems(entry.name, signer, context: Data())
        }
        #expect(problems.isEmpty, "\(problems)")
    }

    // MARK: - Public key check comes first

    @Test("context verify throws invalidKeySize for a wrong-size public key even with an empty signature and context",
          .timeLimit(.minutes(10)))
    func contextPublicKeyCheckRunsFirst() throws {
        for entry in contextCases {
            let pk = try sigExpectedKeyLengths(algorithm: entry.name).publicKey
            for wrong in [0, pk - 1, pk + 1] {
                for context in [Data(), nonEmptyContext] {
                    do {
                        _ = try sigVerify(algorithm: entry.name, message: message, signature: Data(),
                                          context: context,
                                          publicKey: fresh([UInt8](repeating: 1, count: wrong)))
                        Issue.record("\(entry.name): no error for a public key of \(wrong) bytes")
                    } catch OQSError.invalidKeySize(let expected, let actual) {
                        #expect(expected == pk && actual == wrong,
                                "\(entry.name): expected \(pk) actual \(wrong), got \(expected) and \(actual)")
                    } catch {
                        Issue.record("\(entry.name): wrong error \(error)")
                    }
                }
            }
        }
    }
}
