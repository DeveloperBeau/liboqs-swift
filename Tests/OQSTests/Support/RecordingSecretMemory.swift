import Foundation
@testable import OQS

/// A double of the secret memory seam. It records the bytes it is given, wipes
/// them through liboqs, then records them again. Equality can be forced to a fixed answer.
final class RecordingSecretMemory: SecretMemoryManaging, @unchecked Sendable {
    private let lock = NSLock()
    private var wiped: [[UInt8]] = []
    private var unwiped: [[UInt8]] = []
    private var compares = 0
    private let real = LiboqsSecretMemory()
    private let forcedEquality: Bool?

    init(forcedEquality: Bool? = nil) {
        self.forcedEquality = forcedEquality
    }

    /// The buffers seen by `wipe`, as they were after the real wipe.
    var wipes: [[UInt8]] { lock.withLock { wiped } }
    /// The buffers seen by `wipe`, as they were before the real wipe.
    var wipesBefore: [[UInt8]] { lock.withLock { unwiped } }
    /// The number of calls to `areEqual`.
    var compareCount: Int { lock.withLock { compares } }

    func wipe(_ bytes: UnsafeMutableRawBufferPointer) {
        let given = Array(bytes)
        real.wipe(bytes)
        let seen = Array(bytes)
        lock.withLock {
            unwiped.append(given)
            wiped.append(seen)
        }
    }

    func areEqual(_ lhs: UnsafeRawBufferPointer, _ rhs: UnsafeRawBufferPointer) -> Bool {
        lock.withLock { compares += 1 }
        return forcedEquality ?? real.areEqual(lhs, rhs)
    }
}

extension SecretBytes {
    /// Builds secret bytes over `memory` that hold `bytes`.
    static func make(_ bytes: [UInt8], memory: any SecretMemoryManaging) -> SecretBytes {
        try! SecretBytes(memory: memory, count: bytes.count) { target in
            for (index, byte) in bytes.enumerated() { target[index] = byte }
        }
    }
}
