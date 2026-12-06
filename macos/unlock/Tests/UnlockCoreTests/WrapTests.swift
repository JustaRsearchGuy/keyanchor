// The wrap's cryptography with a software P-256 key standing in for the Secure Enclave key: the Secure
// Enclave only adds where the private key lives and the Touch ID gate, not the math.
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
        XCTAssertEqual(try WrapFile.decode(try file.encoded()), file)
        let future = String(data: try file.encoded(), encoding: .utf8)!.replacingOccurrences(of: "\"version\":1", with: "\"version\":2")
        XCTAssertThrowsError(try WrapFile.decode(Data(future.utf8)))
        XCTAssertThrowsError(try WrapFile.decode(Data("not json".utf8)))
    }
}
