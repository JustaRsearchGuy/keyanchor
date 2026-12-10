// The wrap's cryptography with software keys standing in for the Secure Enclave keys: the Secure Enclave only
// adds where the private keys live and the Touch ID gate, not the math.
import CryptoKit
import XCTest
@testable import UnlockCore

final class WrapTests: XCTestCase {
    let secret = Data("correct horse battery staple".utf8)

    func testRoundTrip() throws {
        let recipient = P256.KeyAgreement.PrivateKey()
        let (eph, sealed) = try seal(secret, to: recipient.publicKey)
        let opened = try open(sealed, ephPub: eph, recipient: recipient.publicKey.rawRepresentation) {
            try recipient.sharedSecretFromKeyAgreement(with: $0)
        }
        XCTAssertEqual(opened, secret)
    }

    func testAnotherKeyCannotOpen() throws {
        let recipient = P256.KeyAgreement.PrivateKey()
        let stranger = P256.KeyAgreement.PrivateKey()
        let (eph, sealed) = try seal(secret, to: recipient.publicKey)
        XCTAssertThrowsError(try open(sealed, ephPub: eph, recipient: recipient.publicKey.rawRepresentation) {
            try stranger.sharedSecretFromKeyAgreement(with: $0)
        })
    }

    func testTamperedCiphertextOrEphemeralKeyFails() throws {
        let recipient = P256.KeyAgreement.PrivateKey()
        let (eph, sealed) = try seal(secret, to: recipient.publicKey)
        var flipped = sealed
        flipped[flipped.count - 1] ^= 0x01  // last byte of the GCM tag
        XCTAssertThrowsError(try open(flipped, ephPub: eph, recipient: recipient.publicKey.rawRepresentation) {
            try recipient.sharedSecretFromKeyAgreement(with: $0)
        })
        let otherEph = P256.KeyAgreement.PrivateKey().publicKey.rawRepresentation
        XCTAssertThrowsError(try open(sealed, ephPub: otherEph, recipient: recipient.publicKey.rawRepresentation) {
            try recipient.sharedSecretFromKeyAgreement(with: $0)
        })
    }

    func testEverySealUsesAFreshEphemeralKey() throws {
        let recipient = P256.KeyAgreement.PrivateKey()
        let first = try seal(secret, to: recipient.publicKey)
        let second = try seal(secret, to: recipient.publicKey)
        XCTAssertNotEqual(first.ephPub, second.ephPub)
        XCTAssertNotEqual(first.sealed, second.sealed)
    }

    func testFileFormatRoundTripsAndRejectsOtherVersions() throws {
        let file = WrapFile(seKey: Data([1, 2]), sePub: Data([3]), ephPub: Data([4]), sealed: Data([5, 6]))
        let encoded = try file.encoded()
        XCTAssertEqual(try WrapFile.decode(encoded), file)
        XCTAssertEqual(String(data: encoded, encoding: .utf8),  // version 1 bytes stay exactly as 0.3 wrote them
                       #"{"eph_pub":"BA==","se_key":"AQI=","se_pub":"Aw==","sealed":"BQY=","version":1}"#)
        let text = String(data: encoded, encoding: .utf8)!
        for version in ["2", "3", "0"] {  // 2 without its ML-KEM fields is no version 2 file either
            XCTAssertThrowsError(try WrapFile.decode(Data(text.replacingOccurrences(of: "\"version\":1", with: "\"version\":\(version)").utf8)))
        }
        XCTAssertThrowsError(try WrapFile.decode(Data("not json".utf8)))
    }

    func testVersion2FileFormatNeedsEveryField() throws {
        let file = WrapFile(seKey: Data([1]), sePub: Data([2]), ephPub: Data([3]), kemKey: Data([4]), kemPub: Data([5]),
                            kemCiphertext: Data([6]), sealed: Data([7]))
        XCTAssertEqual(file.version, 2)
        XCTAssertEqual(try WrapFile.decode(try file.encoded()), file)
        var fields = try JSONSerialization.jsonObject(with: try file.encoded()) as! [String: Any]
        fields.removeValue(forKey: "kem_ct")
        XCTAssertThrowsError(try WrapFile.decode(try JSONSerialization.data(withJSONObject: fields)))
        fields["kem_ct"] = "Bg=="
        fields["version"] = 1  // a version 1 file carrying ML-KEM fields is not one either
        XCTAssertThrowsError(try WrapFile.decode(try JSONSerialization.data(withJSONObject: fields)))
    }
}

#if compiler(>=6.2) && canImport(CryptoKit, _version: 324)
/// Version 2: P-256 and ML-KEM-768 together. Software MLKEM768 keys stand in for the Secure Enclave ones.
final class HybridWrapTests: XCTestCase {
    let secret = Data("correct horse battery staple".utf8)

    @available(macOS 26.0, *)
    func sealed(_ p256: P256.KeyAgreement.PrivateKey, _ kem: MLKEM768.PrivateKey) throws
        -> (ephPub: Data, kemCiphertext: Data, sealed: Data) {
        try seal(secret, to: p256.publicKey, and: kem.publicKey)
    }

    @available(macOS 26.0, *)
    func opened(_ box: (ephPub: Data, kemCiphertext: Data, sealed: Data), _ p256: P256.KeyAgreement.PrivateKey,
                _ kem: MLKEM768.PrivateKey, recipient: P256.KeyAgreement.PrivateKey? = nil,
                kemRecipient: MLKEM768.PrivateKey? = nil) throws -> Data {
        try open(box.sealed, ephPub: box.ephPub, recipient: (recipient ?? p256).publicKey.rawRepresentation,
                 kemCiphertext: box.kemCiphertext, kemRecipient: (kemRecipient ?? kem).publicKey.rawRepresentation,
                 agree: { try p256.sharedSecretFromKeyAgreement(with: $0) }, decapsulate: { try kem.decapsulate($0) })
    }

    func testRoundTrip() throws {
        guard #available(macOS 26.0, *) else { throw XCTSkip("ML-KEM-768 needs macOS 26 or later") }
        let p256 = P256.KeyAgreement.PrivateKey()
        let kem = try MLKEM768.PrivateKey()
        let box = try sealed(p256, kem)
        XCTAssertEqual(box.kemCiphertext.count, 1088)
        XCTAssertEqual(try opened(box, p256, kem), secret)
        let again = try sealed(p256, kem)  // fresh one-off P-256 key and fresh encapsulation every time
        XCTAssertNotEqual(again.ephPub, box.ephPub)
        XCTAssertNotEqual(again.kemCiphertext, box.kemCiphertext)
    }

    func testBreakingOneHalfIsNotEnough() throws {
        guard #available(macOS 26.0, *) else { throw XCTSkip("ML-KEM-768 needs macOS 26 or later") }
        let p256 = P256.KeyAgreement.PrivateKey()
        let kem = try MLKEM768.PrivateKey()
        let box = try sealed(p256, kem)
        // Someone with the right P-256 key (a quantum computer) but another ML-KEM key, and the other way round.
        XCTAssertThrowsError(try opened(box, p256, try MLKEM768.PrivateKey(), kemRecipient: kem))
        XCTAssertThrowsError(try opened(box, P256.KeyAgreement.PrivateKey(), kem, recipient: p256))
        // Or a key agreement that yields nothing useful for one half.
        XCTAssertThrowsError(try open(box.sealed, ephPub: box.ephPub, recipient: p256.publicKey.rawRepresentation,
                                      kemCiphertext: box.kemCiphertext, kemRecipient: kem.publicKey.rawRepresentation,
                                      agree: { try p256.sharedSecretFromKeyAgreement(with: $0) },
                                      decapsulate: { _ in SymmetricKey(size: .bits256) }))
    }

    func testTamperingWithEitherHalfFails() throws {
        guard #available(macOS 26.0, *) else { throw XCTSkip("ML-KEM-768 needs macOS 26 or later") }
        let p256 = P256.KeyAgreement.PrivateKey()
        let kem = try MLKEM768.PrivateKey()
        let box = try sealed(p256, kem)
        var kemCiphertext = box.kemCiphertext
        kemCiphertext[0] ^= 0x01  // ML-KEM turns a changed ciphertext into another secret
        XCTAssertThrowsError(try opened((box.ephPub, kemCiphertext, box.sealed), p256, kem))
        let otherEph = P256.KeyAgreement.PrivateKey().publicKey.rawRepresentation
        XCTAssertThrowsError(try opened((otherEph, box.kemCiphertext, box.sealed), p256, kem))
        var sealedBytes = box.sealed
        sealedBytes[sealedBytes.count - 1] ^= 0x01
        XCTAssertThrowsError(try opened((box.ephPub, box.kemCiphertext, sealedBytes), p256, kem))
        // The public keys are bound too: a file naming other recipients does not open.
        let otherKEM = try MLKEM768.PrivateKey()
        XCTAssertThrowsError(try open(box.sealed, ephPub: box.ephPub, recipient: p256.publicKey.rawRepresentation,
                                      kemCiphertext: box.kemCiphertext, kemRecipient: otherKEM.publicKey.rawRepresentation,
                                      agree: { try p256.sharedSecretFromKeyAgreement(with: $0) },
                                      decapsulate: { try kem.decapsulate($0) }))
    }

    func testVersion1StillOpensNextToVersion2() throws {
        guard #available(macOS 26.0, *) else { throw XCTSkip("ML-KEM-768 needs macOS 26 or later") }
        let p256 = P256.KeyAgreement.PrivateKey()
        let (eph, v1) = try seal(secret, to: p256.publicKey)
        let file = try WrapFile.decode(try WrapFile(seKey: Data([0]), sePub: p256.publicKey.rawRepresentation,
                                                    ephPub: eph, sealed: v1).encoded())
        XCTAssertEqual(file.version, 1)
        XCTAssertEqual(try open(try file.sealedData(), ephPub: try file.ephPubData(), recipient: try file.sePubData()) {
            try p256.sharedSecretFromKeyAgreement(with: $0)
        }, secret)
        // The two formats use different keys: a version 1 box cannot be passed off as a version 2 one.
        let kem = try MLKEM768.PrivateKey()
        XCTAssertThrowsError(try opened((eph, try kem.publicKey.encapsulate().encapsulated, v1), p256, kem))
    }

    func testRealSecureEnclaveKeysOpenVersion2() throws {
        // The helper's keys, minus the Touch ID requirement so no prompt appears: Macs without a Secure Enclave
        // (CI) skip this.
        guard #available(macOS 26.0, *) else { throw XCTSkip("ML-KEM-768 needs macOS 26 or later") }
        guard SecureEnclave.isAvailable else { throw XCTSkip("no Secure Enclave") }
        let p256 = try SecureEnclave.P256.KeyAgreement.PrivateKey()
        let kem = try SecureEnclave.MLKEM768.PrivateKey()
        let box = try seal(secret, to: p256.publicKey, and: kem.publicKey)
        let reloaded = try SecureEnclave.MLKEM768.PrivateKey(dataRepresentation: kem.dataRepresentation)
        XCTAssertEqual(try open(box.sealed, ephPub: box.ephPub, recipient: p256.publicKey.rawRepresentation,
                                kemCiphertext: box.kemCiphertext, kemRecipient: kem.publicKey.rawRepresentation,
                                agree: { try p256.sharedSecretFromKeyAgreement(with: $0) },
                                decapsulate: { try reloaded.decapsulate($0) }), secret)
    }
}
#endif
