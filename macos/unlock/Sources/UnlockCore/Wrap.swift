// The wrap: a passphrase sealed to a P-256 key-agreement key (on a Mac: one held by the Secure Enclave).
// ECDH with a one-off key → HKDF-SHA256 → AES-GCM. Classical P-256 is fine here: the wrap never leaves
// this Mac and is never published (docs/ROADMAP.md §11).
import CryptoKit
import Foundation

public enum UnlockError: Error, CustomStringConvertible {
    case badFile(String)
    case sealFailed

    public var description: String {
        switch self {
        case .badFile(let why): return "unlock file unusable: \(why)"
        case .sealFailed: return "could not seal the passphrase"
        }
    }
}

/// On-disk format, version 1. `seKey` is the Secure Enclave key's opaque handle: only this Mac's Secure
/// Enclave can use it, and only after Touch ID, Apple Watch or the login password.
public struct WrapFile: Codable, Equatable {
    public static let currentVersion = 1
    public let version: Int
    public let seKey: String
    public let sePub: String
    public let ephPub: String
    public let sealed: String

    enum CodingKeys: String, CodingKey {
        case version, seKey = "se_key", sePub = "se_pub", ephPub = "eph_pub", sealed
    }

    public init(seKey: Data, sePub: Data, ephPub: Data, sealed: Data) {
        version = WrapFile.currentVersion
        self.seKey = seKey.base64EncodedString()
        self.sePub = sePub.base64EncodedString()
        self.ephPub = ephPub.base64EncodedString()
        self.sealed = sealed.base64EncodedString()
    }

    public static func decode(_ data: Data) throws -> WrapFile {
        let file: WrapFile
        do {
            file = try JSONDecoder().decode(WrapFile.self, from: data)
        } catch {
            throw UnlockError.badFile("not a keyanchor unlock file")
        }
        guard file.version == currentVersion else { throw UnlockError.badFile("unknown version \(file.version)") }
        return file
    }

    public func encoded() throws -> Data {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys]
        return try encoder.encode(self)
    }

    func bytes(_ field: String, _ value: String) throws -> Data {
        guard let data = Data(base64Encoded: value) else { throw UnlockError.badFile("\(field) is not base64") }
        return data
    }

    public func seKeyData() throws -> Data { try bytes("se_key", seKey) }
    public func sePubData() throws -> Data { try bytes("se_pub", sePub) }
    public func ephPubData() throws -> Data { try bytes("eph_pub", ephPub) }
    public func sealedData() throws -> Data { try bytes("sealed", sealed) }
}

private let salt = Data("keyanchor-unlock-v1".utf8)

private func derive(_ shared: SharedSecret, eph: Data, recipient: Data) -> SymmetricKey {
    shared.hkdfDerivedSymmetricKey(using: SHA256.self, salt: salt, sharedInfo: eph + recipient, outputByteCount: 32)
}

/// Seal `secret` so that only the holder of `recipient`'s private key can open it. Needs no Touch ID.
public func seal(_ secret: Data, to recipient: P256.KeyAgreement.PublicKey) throws -> (ephPub: Data, sealed: Data) {
    let eph = P256.KeyAgreement.PrivateKey()
    let key = derive(try eph.sharedSecretFromKeyAgreement(with: recipient),
                     eph: eph.publicKey.rawRepresentation, recipient: recipient.rawRepresentation)
    guard let combined = try AES.GCM.seal(secret, using: key).combined else { throw UnlockError.sealFailed }
    return (eph.publicKey.rawRepresentation, combined)
}

/// Open a sealed secret. `agree` runs the key agreement with the recipient's private key: with a Secure
/// Enclave key that is the moment macOS asks for Touch ID.
public func open(_ sealed: Data, ephPub: Data, recipient: Data,
                 agree: (P256.KeyAgreement.PublicKey) throws -> SharedSecret) throws -> Data {
    let eph = try P256.KeyAgreement.PublicKey(rawRepresentation: ephPub)
    let key = derive(try agree(eph), eph: ephPub, recipient: recipient)
    return try AES.GCM.open(AES.GCM.SealedBox(combined: sealed), using: key)
}
