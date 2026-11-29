import Testing
import Foundation
@testable import OQS

@Suite struct KEMTests {

    // MARK: - Round-trip

    @Test("ML-KEM-512 round-trip")
    func roundTrip512() throws {
        let privateKey = try MLKEM512.PrivateKey()
        let sealed = try privateKey.publicKey.generateSharedSecret()
        let secret = try privateKey.decryptSharedSecret(sealed.ciphertext)
        #expect(secret.rawRepresentation == sealed.sharedSecret.rawRepresentation)
    }

    @Test("ML-KEM-768 round-trip")
    func roundTrip768() throws {
        let privateKey = try MLKEM768.PrivateKey()
        let sealed = try privateKey.publicKey.generateSharedSecret()
        let secret = try privateKey.decryptSharedSecret(sealed.ciphertext)
        #expect(secret.rawRepresentation == sealed.sharedSecret.rawRepresentation)
    }

    @Test("ML-KEM-1024 round-trip")
    func roundTrip1024() throws {
        let privateKey = try MLKEM1024.PrivateKey()
        let sealed = try privateKey.publicKey.generateSharedSecret()
        let secret = try privateKey.decryptSharedSecret(sealed.ciphertext)
        #expect(secret.rawRepresentation == sealed.sharedSecret.rawRepresentation)
    }

    @Test("HQC-1 round-trip")
    func roundTripHQC1() throws {
        let privateKey = try HQC1.PrivateKey()
        let sealed = try privateKey.publicKey.generateSharedSecret()
        let secret = try privateKey.decryptSharedSecret(sealed.ciphertext)
        #expect(secret.rawRepresentation == sealed.sharedSecret.rawRepresentation)
    }

    @Test("HQC-3 round-trip")
    func roundTripHQC3() throws {
        let privateKey = try HQC3.PrivateKey()
        let sealed = try privateKey.publicKey.generateSharedSecret()
        let secret = try privateKey.decryptSharedSecret(sealed.ciphertext)
        #expect(secret.rawRepresentation == sealed.sharedSecret.rawRepresentation)
    }

    @Test("HQC-5 round-trip")
    func roundTripHQC5() throws {
        let privateKey = try HQC5.PrivateKey()
        let sealed = try privateKey.publicKey.generateSharedSecret()
        let secret = try privateKey.decryptSharedSecret(sealed.ciphertext)
        #expect(secret.rawRepresentation == sealed.sharedSecret.rawRepresentation)
    }

    @Test("Classic McEliece 348864 round-trip")
    func roundTripMcEliece() throws {
        let privateKey = try ClassicMcEliece348864.PrivateKey()
        let sealed = try privateKey.publicKey.generateSharedSecret()
        let secret = try privateKey.decryptSharedSecret(sealed.ciphertext)
        #expect(secret.rawRepresentation == sealed.sharedSecret.rawRepresentation)
    }

    @Test("Classic McEliece 348864f round-trip")
    func roundTripMcEliece348864f() throws {
        let sk = try ClassicMcEliece348864f.PrivateKey()
        let sealed = try sk.publicKey.generateSharedSecret()
        let secret = try sk.decryptSharedSecret(sealed.ciphertext)
        #expect(secret.rawRepresentation == sealed.sharedSecret.rawRepresentation)
    }

    @Test("FrodoKEM-640-AES round-trip")
    func roundTripFrodo640AES() throws {
        let sk = try FrodoKEM640AES.PrivateKey()
        let sealed = try sk.publicKey.generateSharedSecret()
        let secret = try sk.decryptSharedSecret(sealed.ciphertext)
        #expect(secret.rawRepresentation == sealed.sharedSecret.rawRepresentation)
    }

    @Test("FrodoKEM-640-SHAKE round-trip")
    func roundTripFrodo640SHAKE() throws {
        let sk = try FrodoKEM640SHAKE.PrivateKey()
        let sealed = try sk.publicKey.generateSharedSecret()
        let secret = try sk.decryptSharedSecret(sealed.ciphertext)
        #expect(secret.rawRepresentation == sealed.sharedSecret.rawRepresentation)
    }

    @Test("FrodoKEM-976-AES round-trip")
    func roundTripFrodo976AES() throws {
        let sk = try FrodoKEM976AES.PrivateKey()
        let sealed = try sk.publicKey.generateSharedSecret()
        let secret = try sk.decryptSharedSecret(sealed.ciphertext)
        #expect(secret.rawRepresentation == sealed.sharedSecret.rawRepresentation)
    }

    @Test("FrodoKEM-976-SHAKE round-trip")
    func roundTripFrodo976SHAKE() throws {
        let sk = try FrodoKEM976SHAKE.PrivateKey()
        let sealed = try sk.publicKey.generateSharedSecret()
        let secret = try sk.decryptSharedSecret(sealed.ciphertext)
        #expect(secret.rawRepresentation == sealed.sharedSecret.rawRepresentation)
    }

    @Test("FrodoKEM-1344-AES round-trip")
    func roundTripFrodo1344AES() throws {
        let sk = try FrodoKEM1344AES.PrivateKey()
        let sealed = try sk.publicKey.generateSharedSecret()
        let secret = try sk.decryptSharedSecret(sealed.ciphertext)
        #expect(secret.rawRepresentation == sealed.sharedSecret.rawRepresentation)
    }

    @Test("FrodoKEM-1344-SHAKE round-trip")
    func roundTripFrodo1344SHAKE() throws {
        let sk = try FrodoKEM1344SHAKE.PrivateKey()
        let sealed = try sk.publicKey.generateSharedSecret()
        let secret = try sk.decryptSharedSecret(sealed.ciphertext)
        #expect(secret.rawRepresentation == sealed.sharedSecret.rawRepresentation)
    }

    @Test("eFrodoKEM-640-AES round-trip")
    func roundTripEFrodo640AES() throws {
        let sk = try EFrodoKEM640AES.PrivateKey()
        let sealed = try sk.publicKey.generateSharedSecret()
        let secret = try sk.decryptSharedSecret(sealed.ciphertext)
        #expect(secret.rawRepresentation == sealed.sharedSecret.rawRepresentation)
    }

    @Test("eFrodoKEM-640-SHAKE round-trip")
    func roundTripEFrodo640SHAKE() throws {
        let sk = try EFrodoKEM640SHAKE.PrivateKey()
        let sealed = try sk.publicKey.generateSharedSecret()
        let secret = try sk.decryptSharedSecret(sealed.ciphertext)
        #expect(secret.rawRepresentation == sealed.sharedSecret.rawRepresentation)
    }

    @Test("eFrodoKEM-976-AES round-trip")
    func roundTripEFrodo976AES() throws {
        let sk = try EFrodoKEM976AES.PrivateKey()
        let sealed = try sk.publicKey.generateSharedSecret()
        let secret = try sk.decryptSharedSecret(sealed.ciphertext)
        #expect(secret.rawRepresentation == sealed.sharedSecret.rawRepresentation)
    }

    @Test("eFrodoKEM-976-SHAKE round-trip")
    func roundTripEFrodo976SHAKE() throws {
        let sk = try EFrodoKEM976SHAKE.PrivateKey()
        let sealed = try sk.publicKey.generateSharedSecret()
        let secret = try sk.decryptSharedSecret(sealed.ciphertext)
        #expect(secret.rawRepresentation == sealed.sharedSecret.rawRepresentation)
    }

    @Test("eFrodoKEM-1344-AES round-trip")
    func roundTripEFrodo1344AES() throws {
        let sk = try EFrodoKEM1344AES.PrivateKey()
        let sealed = try sk.publicKey.generateSharedSecret()
        let secret = try sk.decryptSharedSecret(sealed.ciphertext)
        #expect(secret.rawRepresentation == sealed.sharedSecret.rawRepresentation)
    }

    @Test("eFrodoKEM-1344-SHAKE round-trip")
    func roundTripEFrodo1344SHAKE() throws {
        let sk = try EFrodoKEM1344SHAKE.PrivateKey()
        let sealed = try sk.publicKey.generateSharedSecret()
        let secret = try sk.decryptSharedSecret(sealed.ciphertext)
        #expect(secret.rawRepresentation == sealed.sharedSecret.rawRepresentation)
    }

    @Test("NTRU-HPS-2048-509 round-trip")
    func roundTripNTRUHPS2048509() throws {
        let sk = try NTRUHPS2048509.PrivateKey()
        let sealed = try sk.publicKey.generateSharedSecret()
        let secret = try sk.decryptSharedSecret(sealed.ciphertext)
        #expect(secret.rawRepresentation == sealed.sharedSecret.rawRepresentation)
    }

    @Test("NTRU-HPS-2048-677 round-trip")
    func roundTripNTRUHPS2048677() throws {
        let sk = try NTRUHPS2048677.PrivateKey()
        let sealed = try sk.publicKey.generateSharedSecret()
        let secret = try sk.decryptSharedSecret(sealed.ciphertext)
        #expect(secret.rawRepresentation == sealed.sharedSecret.rawRepresentation)
    }

    @Test("NTRU-HPS-4096-821 round-trip")
    func roundTripNTRUHPS4096821() throws {
        let sk = try NTRUHPS4096821.PrivateKey()
        let sealed = try sk.publicKey.generateSharedSecret()
        let secret = try sk.decryptSharedSecret(sealed.ciphertext)
        #expect(secret.rawRepresentation == sealed.sharedSecret.rawRepresentation)
    }

    @Test("NTRU-HPS-4096-1229 round-trip")
    func roundTripNTRUHPS40961229() throws {
        let sk = try NTRUHPS40961229.PrivateKey()
        let sealed = try sk.publicKey.generateSharedSecret()
        let secret = try sk.decryptSharedSecret(sealed.ciphertext)
        #expect(secret.rawRepresentation == sealed.sharedSecret.rawRepresentation)
    }

    @Test("NTRU-HRSS-701 round-trip")
    func roundTripNTRUHRSS701() throws {
        let sk = try NTRUHRSS701.PrivateKey()
        let sealed = try sk.publicKey.generateSharedSecret()
        let secret = try sk.decryptSharedSecret(sealed.ciphertext)
        #expect(secret.rawRepresentation == sealed.sharedSecret.rawRepresentation)
    }

    @Test("NTRU-HRSS-1373 round-trip")
    func roundTripNTRUHRSS1373() throws {
        let sk = try NTRUHRSS1373.PrivateKey()
        let sealed = try sk.publicKey.generateSharedSecret()
        let secret = try sk.decryptSharedSecret(sealed.ciphertext)
        #expect(secret.rawRepresentation == sealed.sharedSecret.rawRepresentation)
    }

    @Test("sntrup761 round-trip")
    func roundTripSNTRUP761() throws {
        let sk = try SNTRUP761.PrivateKey()
        let sealed = try sk.publicKey.generateSharedSecret()
        let secret = try sk.decryptSharedSecret(sealed.ciphertext)
        #expect(secret.rawRepresentation == sealed.sharedSecret.rawRepresentation)
    }

    @available(*, deprecated, message: "Exercises deprecated Kyber512 on purpose")
    @Test("Kyber512 round-trip")
    func roundTripKyber512() throws {
        let sk = try Kyber512.PrivateKey()
        let sealed = try sk.publicKey.generateSharedSecret()
        let secret = try sk.decryptSharedSecret(sealed.ciphertext)
        #expect(secret.rawRepresentation == sealed.sharedSecret.rawRepresentation)
    }

    @available(*, deprecated, message: "Exercises deprecated Kyber768 on purpose")
    @Test("Kyber768 round-trip")
    func roundTripKyber768() throws {
        let sk = try Kyber768.PrivateKey()
        let sealed = try sk.publicKey.generateSharedSecret()
        let secret = try sk.decryptSharedSecret(sealed.ciphertext)
        #expect(secret.rawRepresentation == sealed.sharedSecret.rawRepresentation)
    }

    @available(*, deprecated, message: "Exercises deprecated Kyber1024 on purpose")
    @Test("Kyber1024 round-trip")
    func roundTripKyber1024() throws {
        let sk = try Kyber1024.PrivateKey()
        let sealed = try sk.publicKey.generateSharedSecret()
        let secret = try sk.decryptSharedSecret(sealed.ciphertext)
        #expect(secret.rawRepresentation == sealed.sharedSecret.rawRepresentation)
    }

    // MARK: - Key pair uniqueness

    @Test("Key pairs are unique")
    func keyPairUniqueness() throws {
        let a = try MLKEM768.PrivateKey()
        let b = try MLKEM768.PrivateKey()
        #expect(a.publicKey.rawRepresentation != b.publicKey.rawRepresentation)
        #expect(a.rawRepresentation != b.rawRepresentation)
    }

    // MARK: - Multiple encapsulations produce different ciphertexts

    @Test("Multiple shared secret generations differ")
    func multipleGenerations() throws {
        let privateKey = try MLKEM768.PrivateKey()
        let first = try privateKey.publicKey.generateSharedSecret()
        let second = try privateKey.publicKey.generateSharedSecret()
        #expect(first.ciphertext != second.ciphertext)
        #expect(first.sharedSecret.rawRepresentation != second.sharedSecret.rawRepresentation)
    }

    // MARK: - Wrong secret key

    @Test("Decrypt with wrong secret key produces different secret")
    func wrongSecretKey() throws {
        let keyA = try MLKEM768.PrivateKey()
        let keyB = try MLKEM768.PrivateKey()
        let sealed = try keyA.publicKey.generateSharedSecret()

        // liboqs may return a different secret or throw depending on the algorithm
        do {
            let decrypted = try keyB.decryptSharedSecret(sealed.ciphertext)
            #expect(decrypted.rawRepresentation != sealed.sharedSecret.rawRepresentation)
        } catch {
            // acceptable: some algorithms throw on decryption failure
        }
    }

    // MARK: - Key import round-trip

    @Test("Private key import round-trip")
    func privateKeyImport() throws {
        let original = try MLKEM768.PrivateKey()
        let imported = try MLKEM768.PrivateKey(
            rawRepresentation: original.rawRepresentation,
            publicKeyRepresentation: original.publicKey.rawRepresentation
        )
        #expect(imported.rawRepresentation == original.rawRepresentation)
        #expect(imported.publicKey.rawRepresentation == original.publicKey.rawRepresentation)

        // Imported key should still work for decryption
        let sealed = try original.publicKey.generateSharedSecret()
        let secret = try imported.decryptSharedSecret(sealed.ciphertext)
        #expect(secret.rawRepresentation == sealed.sharedSecret.rawRepresentation)
    }

    @Test("Public key import round-trip")
    func publicKeyImport() throws {
        let privateKey = try MLKEM768.PrivateKey()
        let imported = try MLKEM768.PublicKey(rawRepresentation: privateKey.publicKey.rawRepresentation)
        #expect(imported.rawRepresentation == privateKey.publicKey.rawRepresentation)

        // Imported public key should work for generating shared secrets
        let sealed = try imported.generateSharedSecret()
        let secret = try privateKey.decryptSharedSecret(sealed.ciphertext)
        #expect(secret.rawRepresentation == sealed.sharedSecret.rawRepresentation)
    }

    // MARK: - Invalid key sizes

    @Test("Public key import rejects wrong size")
    func publicKeyImportInvalidSize() throws {
        #expect(throws: OQSError.self) {
            try MLKEM768.PublicKey(rawRepresentation: Data([0x00]))
        }
    }

    @Test("Private key import rejects wrong size")
    func privateKeyImportInvalidSize() throws {
        let key = try MLKEM768.PrivateKey()
        #expect(throws: OQSError.self) {
            try MLKEM768.PrivateKey(
                rawRepresentation: SecretBytes(copying: Data([0x00])),
                publicKeyRepresentation: key.publicKey.rawRepresentation
            )
        }
    }

    @Test("Private key import rejects wrong public key size")
    func privateKeyImportInvalidPublicKeySize() throws {
        let key = try MLKEM768.PrivateKey()
        #expect(throws: OQSError.self) {
            try MLKEM768.PrivateKey(
                rawRepresentation: key.rawRepresentation,
                publicKeyRepresentation: Data([0x00])
            )
        }
    }

    // MARK: - Empty inputs

    @Test("Public key import rejects empty data")
    func publicKeyImportEmpty() throws {
        #expect(throws: OQSError.self) {
            try MLKEM768.PublicKey(rawRepresentation: Data())
        }
    }

    @Test("Private key import rejects empty secret key")
    func privateKeyImportEmptySecret() throws {
        #expect(throws: OQSError.self) {
            try MLKEM768.PrivateKey(
                rawRepresentation: SecretBytes(copying: Data()),
                publicKeyRepresentation: Data()
            )
        }
    }

    // MARK: - Cross-algorithm mismatch

    @Test("Cross-algorithm public key is rejected on import")
    func crossAlgorithmMismatch() throws {
        let key512 = try MLKEM512.PrivateKey()
        // ML-KEM-512 public key size != ML-KEM-768 expected size
        #expect(throws: OQSError.self) {
            try MLKEM768.PublicKey(rawRepresentation: key512.publicKey.rawRepresentation)
        }
    }

    // MARK: - Bad secret key

    // The key has the right length, so only the return code of liboqs can fail the call.
    // ML-KEM rejects it because the stored public key hash does not match.
    @Test("Decapsulation with a bad secret key throws decapsulationFailed")
    func decapsulationWithBadSecretKey() throws {
        let privateKey = try MLKEM768.PrivateKey()
        let sealed = try privateKey.publicKey.generateSharedSecret()

        // The same ciphertext decapsulates with the real key.
        let secret = try privateKey.decryptSharedSecret(sealed.ciphertext)
        #expect(secret == sealed.sharedSecret)

        let zeroKey = try MLKEM768.PrivateKey(
            rawRepresentation: SecretBytes(copying: Data(count: 2400)),
            publicKeyRepresentation: privateKey.publicKey.rawRepresentation
        )
        #expect(throws: OQSError.decapsulationFailed) {
            _ = try zeroKey.decryptSharedSecret(sealed.ciphertext)
        }
    }

    // MARK: - Truncated ciphertext

    @Test("Truncated ciphertext is rejected")
    func truncatedCiphertext() throws {
        let privateKey = try MLKEM768.PrivateKey()
        let sealed = try privateKey.publicKey.generateSharedSecret()
        let truncated = sealed.ciphertext.prefix(sealed.ciphertext.count - 1)
        #expect(throws: OQSError.self) {
            try privateKey.decryptSharedSecret(truncated)
        }
    }

    // MARK: - Extended ciphertext

    @Test("Extended ciphertext is rejected")
    func extendedCiphertext() throws {
        let privateKey = try MLKEM768.PrivateKey()
        let sealed = try privateKey.publicKey.generateSharedSecret()
        let extended = sealed.ciphertext + Data([0x00])
        #expect(throws: OQSError.self) {
            try privateKey.decryptSharedSecret(extended)
        }
    }

    @Test("FrodoKEM-640-AES rejects wrong-size key import")
    func frodo640AESInvalidSize() {
        #expect(throws: OQSError.self) {
            try FrodoKEM640AES.PrivateKey(rawRepresentation: SecretBytes(copying: Data([0x00])),
                                          publicKeyRepresentation: Data([0x00]))
        }
        #expect(throws: OQSError.self) {
            _ = try FrodoKEM640AES.PublicKey(rawRepresentation: Data([0x00]))
        }
    }

    @Test("BIKE-L1 round-trip")
    func roundTripBIKEL1() throws {
        let sk = try BIKEL1.PrivateKey()
        let sealed = try sk.publicKey.generateSharedSecret()
        let secret = try sk.decryptSharedSecret(sealed.ciphertext)
        #expect(secret.rawRepresentation == sealed.sharedSecret.rawRepresentation)
    }

    @Test("BIKE-L3 round-trip")
    func roundTripBIKEL3() throws {
        let sk = try BIKEL3.PrivateKey()
        let sealed = try sk.publicKey.generateSharedSecret()
        let secret = try sk.decryptSharedSecret(sealed.ciphertext)
        #expect(secret.rawRepresentation == sealed.sharedSecret.rawRepresentation)
    }

    @Test("BIKE-L5 round-trip")
    func roundTripBIKEL5() throws {
        let sk = try BIKEL5.PrivateKey()
        let sealed = try sk.publicKey.generateSharedSecret()
        let secret = try sk.decryptSharedSecret(sealed.ciphertext)
        #expect(secret.rawRepresentation == sealed.sharedSecret.rawRepresentation)
    }
}
