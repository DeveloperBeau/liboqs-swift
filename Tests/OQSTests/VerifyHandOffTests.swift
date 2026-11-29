import Testing
import Foundation
@testable import OQS
internal import Cliboqs

/// Verify must hand liboqs a buffer that the helper owns for a short or empty
/// signature, the caller's own bytes for a full-length one, and nothing at all
/// for a longer one. The Bool alone cannot show this, because liboqs also
/// rejects a bad length. These tests stand in for the liboqs call through the
/// internal `handOff` parameter and look at the pointer and count it gets.
///
/// Every caller signature is a slice of one larger heap `Data`. A small inline
/// `Data` has no stable address, so a slice of a big buffer is what gives the
/// caller a base address that can be compared. The slice and the big buffer
/// report the same base. liboqs is never called, so a slice is safe here.

/// What one stand-in call saw.
private struct HandOff {
    let base: UnsafeRawPointer?
    let count: Int
    let isCallerBase: Bool
    /// The first `length_signature` bytes, read only when the base is not the caller's.
    let snapshot: [UInt8]?
}

/// Records every stand-in call. The stand-in always answers false.
private final class HandOffRecorder {
    private(set) var calls: [HandOff] = []
    let callerBase: UnsafeRawPointer?
    let fullLength: Int

    init(callerBase: UnsafeRawPointer?, fullLength: Int) {
        self.callerBase = callerBase
        self.fullLength = fullLength
    }

    var standIn: (UnsafeRawBufferPointer) -> Bool {
        { [self] buf in
            let isCaller = buf.baseAddress != nil && buf.baseAddress == callerBase
            var snapshot: [UInt8]?
            // An empty slice hands over a dangling pointer, so it is never read.
            if !isCaller, buf.count > 0, let base = buf.baseAddress {
                // The helper owns this buffer and it holds fullLength bytes.
                snapshot = Array(UnsafeRawBufferPointer(start: base, count: fullLength))
            }
            calls.append(HandOff(base: buf.baseAddress, count: buf.count,
                                 isCallerBase: isCaller, snapshot: snapshot))
            return false
        }
    }
}

private let fill: UInt8 = 0xAB

/// Runs every length case against one verify entry point.
/// `verify` gets the signature, the public key and the stand-in.
private func checkHandOffs(
    _ label: String, fullLength L: Int, publicKeyLength: Int,
    verify: (Data, Data, @escaping (UnsafeRawBufferPointer) -> Bool) throws -> Bool
) throws {
    let big = Data(repeating: fill, count: L + 8192)
    let callerBase = big.withUnsafeBytes { $0.baseAddress }
    let pk = Data(repeating: 0x11, count: publicKeyLength)

    func run(_ n: Int) throws -> (Bool, [HandOff]) {
        let recorder = HandOffRecorder(callerBase: callerBase, fullLength: L)
        let sig = big[0..<n]
        let result = try verify(sig, pk, recorder.standIn)
        return (result, recorder.calls)
    }

    // Short and empty: a helper-owned zero-padded copy and the real count.
    for n in [0, 1, L - 1] {
        let (result, calls) = try run(n)
        #expect(!result, "\(label) n=\(n): stand-in answers false")
        #expect(calls.count == 1, "\(label) n=\(n): stand-in called \(calls.count) times")
        guard let call = calls.first else { continue }
        #expect(call.count == n, "\(label) n=\(n): count was \(call.count)")
        #expect(call.base != nil, "\(label) n=\(n): base is nil")
        #expect(!call.isCallerBase, "\(label) n=\(n): caller's own buffer was handed over")
        // The zeroed full-length buffer for an empty signature is checked in VerifySignatureInputTests.
        guard n > 0 else { continue }
        guard let snap = call.snapshot else { Issue.record("\(label) n=\(n): no snapshot"); continue }
        #expect(snap.count == L)
        #expect(snap[0..<n].allSatisfy { $0 == fill }, "\(label) n=\(n): copied bytes differ")
        #expect(snap[n...].allSatisfy { $0 == 0 }, "\(label) n=\(n): padding is not zero")
    }

    // Full length: the caller's own bytes go straight through.
    do {
        let (result, calls) = try run(L)
        #expect(!result)
        #expect(calls.count == 1, "\(label) full: stand-in called \(calls.count) times")
        if let call = calls.first {
            #expect(call.count == L, "\(label) full: count was \(call.count)")
            #expect(call.isCallerBase, "\(label) full: not the caller's base")
            #expect(call.snapshot == nil)
        }
    }

    // Too long: liboqs is never reached.
    for n in [L + 1, L + 4096] {
        let (result, calls) = try run(n)
        #expect(!result, "\(label) n=\(n): too long must be false")
        #expect(calls.isEmpty, "\(label) n=\(n): stand-in called for a too-long signature")
    }

    // Wrong-size public key: throws before the stand-in.
    let recorder = HandOffRecorder(callerBase: callerBase, fullLength: L)
    do {
        _ = try verify(big[0..<L], Data(repeating: 0x11, count: publicKeyLength + 1), recorder.standIn)
        Issue.record("\(label): wrong-size public key did not throw")
    } catch let error as OQSError {
        guard case .invalidKeySize(let expected, let actual) = error else {
            Issue.record("\(label): wrong error \(error)"); return
        }
        #expect(expected == publicKeyLength && actual == publicKeyLength + 1)
    }
    #expect(recorder.calls.isEmpty, "\(label): stand-in called with a wrong-size key")
}

private let message = Data("hand off".utf8)

private let statelessNames: [String] = [
    MLDSA44.algorithmName, SLHDSAPureSHA2128f.algorithmName, Falcon512.algorithmName,
].filter { (try? sigExpectedKeyLengths(algorithm: $0)) != nil }

private let contextNames: [String] = statelessNames.filter {
    (try? sigSupportsContext(algorithm: $0)) == true
}

@Suite struct VerifyHandOffTests {
    @Test("the hand-off tests cover ML-DSA and SLH-DSA for the plain and the context path",
          .timeLimit(.minutes(10)))
    func coversRequiredSchemes() {
        for name in [MLDSA44.algorithmName, SLHDSAPureSHA2128f.algorithmName] {
            #expect(statelessNames.contains(name))
            #expect(contextNames.contains(name))
        }
    }

    @Test("context verify hands liboqs a helper-owned padded buffer for short input, the caller's buffer for full length, and nothing for long input",
          .timeLimit(.minutes(10)), arguments: contextNames)
    func contextVerifyRecordsTheBufferHandedToLiboqs(name: String) throws {
        let lengths = try sigExpectedKeyLengths(algorithm: name)
        for context in [Data("ctx".utf8), Data()] {
            try checkHandOffs("\(name) ctx=\(context.count)", fullLength: lengths.signature,
                              publicKeyLength: lengths.publicKey) { sig, pk, standIn in
                try sigVerify(algorithm: name, message: message, signature: sig,
                              context: context, publicKey: pk, handOff: standIn)
            }
        }
    }

    @Test("plain verify hands liboqs a helper-owned padded buffer for short input, the caller's buffer for full length, and nothing for long input",
          .timeLimit(.minutes(10)), arguments: statelessNames)
    func statelessVerifyRecordsTheBufferHandedToLiboqs(name: String) throws {
        let lengths = try sigExpectedKeyLengths(algorithm: name)
        try checkHandOffs(name, fullLength: lengths.signature,
                          publicKeyLength: lengths.publicKey) { sig, pk, standIn in
            try sigVerify(algorithm: name, message: message, signature: sig,
                          publicKey: pk, handOff: standIn)
        }
    }

    @Test("stateful verify hands liboqs a helper-owned padded buffer for short input, the caller's buffer for full length, and nothing for long input",
          .timeLimit(.minutes(10)),
          arguments: ["XMSS-SHA2_10_256", "XMSSMT-SHA2_20/2_256", "LMS_SHA256_H5_W1"])
    func statefulVerifyRecordsTheBufferHandedToLiboqs(name: String) throws {
        let sig = try #require(OQS_SIG_STFL_new(name))
        defer { OQS_SIG_STFL_free(sig) }
        let pkLen = Int(sig.pointee.length_public_key)
        let sigLen = Int(sig.pointee.length_signature)
        let key = Data(try handBuiltPublicKey(name, length: pkLen))
        try checkHandOffs(name, fullLength: sigLen, publicKeyLength: pkLen) { s, pk, standIn in
            // The right-length hand-built key is used for the valid-size calls.
            let useKey = pk.count == pkLen ? key : Data(repeating: 0x11, count: pk.count)
            return try StatefulSignatureVerifier.verify(
                algorithm: name, message: message, signature: s, publicKey: useKey, handOff: standIn)
        }
    }
}
