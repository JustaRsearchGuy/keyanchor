// The wrap: a passphrase sealed to key-agreement keys (on a Mac: ones held by the Secure Enclave).
// Version 1: P-256 only. ECDH with a one-off key → HKDF-SHA256 → AES-GCM.
// Version 2 (macOS 26 or later): P-256 and ML-KEM-768. ECDH with a one-off key, plus ML-KEM encapsulation;
// both shared secrets go into one HKDF-SHA256, so the AES-GCM key needs both: breaking P-256 (a quantum
// computer) or ML-KEM alone opens nothing (docs/ROADMAP.md §11 and §27).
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

/// On-disk format. `seKey` and `kemKey` are the Secure Enclave keys' opaque handles: only this Mac's Secure
/// Enclave can use them, and only after Touch ID, Apple Watch or the login password. Version 1 files have no
/// `kem_*` fields and encode exactly as before.
public struct WrapFile: Codable, Equatable {
    public static let newestVersion = 2
    public let version: Int
    public let seKey: String
    public let sePub: String
    public let ephPub: String
    public let kemKey: String?
    public let kemPub: String?
    public let kemCiphertext: String?
    public let sealed: String

    enum CodingKeys: String, CodingKey {
        case version, seKey = "se_key", sePub = "se_pub", ephPub = "eph_pub", sealed
        case kemKey = "kem_key", kemPub = "kem_pub", kemCiphertext = "kem_ct"
    }

    /// Version 1: sealed to a P-256 key only.
    public init(seKey: Data, sePub: Data, ephPub: Data, sealed: Data) {
        version = 1
        self.seKey = seKey.base64EncodedString()
        self.sePub = sePub.base64EncodedString()
        self.ephPub = ephPub.base64EncodedString()
        kemKey = nil
        kemPub = nil
        kemCiphertext = nil
        self.sealed = sealed.base64EncodedString()
    }

    /// Version 2: sealed to a P-256 key and an ML-KEM-768 key.
    public init(seKey: Data, sePub: Data, ephPub: Data, kemKey: Data, kemPub: Data, kemCiphertext: Data, sealed: Data) {
        version = 2
        self.seKey = seKey.base64EncodedString()
        self.sePub = sePub.base64EncodedString()
        self.ephPub = ephPub.base64EncodedString()
        self.kemKey = kemKey.base64EncodedString()
        self.kemPub = kemPub.base64EncodedString()
        self.kemCiphertext = kemCiphertext.base64EncodedString()
        self.sealed = sealed.base64EncodedString()
    }

    public static func decode(_ data: Data) throws -> WrapFile {
        let file: WrapFile
        do {
            file = try JSONDecoder().decode(WrapFile.self, from: data)
        } catch {
            throw UnlockError.badFile("not a keyanchor unlock file")
        }
        let hasKEM = [file.kemKey, file.kemPub, file.kemCiphertext].map { $0 != nil }
        switch file.version {
        case 1 where hasKEM == [false, false, false], 2 where hasKEM == [true, true, true]: return file
        case 1, 2: throw UnlockError.badFile("version \(file.version) with the wrong fields")
        default: throw UnlockError.badFile("unknown version \(file.version)")
        }
    }

    public func encoded() throws -> Data {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys]
        return try encoder.encode(self)
    }

    func bytes(_ field: String, _ value: String?) throws -> Data {
        guard let value else { throw UnlockError.badFile("\(field) is missing") }
        guard let data = Data(base64Encoded: value) else { throw UnlockError.badFile("\(field) is not base64") }
        return data
    }

    public func seKeyData() throws -> Data { try bytes("se_key", seKey) }
    public func sePubData() throws -> Data { try bytes("se_pub", sePub) }
    public func ephPubData() throws -> Data { try bytes("eph_pub", ephPub) }
    public func kemKeyData() throws -> Data { try bytes("kem_key", kemKey) }
    public func kemPubData() throws -> Data { try bytes("kem_pub", kemPub) }
    public func kemCiphertextData() throws -> Data { try bytes("kem_ct", kemCiphertext) }
    public func sealedData() throws -> Data { try bytes("sealed", sealed) }
}

private let salt = Data("keyanchor-unlock-v1".utf8)
private let hybridSalt = Data("keyanchor-unlock-v2".utf8)

private func derive(_ shared: SharedSecret, eph: Data, recipient: Data) -> SymmetricKey {
    shared.hkdfDerivedSymmetricKey(using: SHA256.self, salt: salt, sharedInfo: eph + recipient, outputByteCount: 32)
}

/// Version 2's key: HKDF-SHA256 over both shared secrets (P-256's, then ML-KEM's). Its info is every public
/// value of the file (all fixed length), so swapping any of them fails the AES-GCM check.
private func deriveHybrid(_ shared: SharedSecret, _ kemShared: SymmetricKey, eph: Data, recipient: Data,
                          kemCiphertext: Data, kemRecipient: Data) -> SymmetricKey {
    var secret = Data()
    shared.withUnsafeBytes { secret.append(contentsOf: $0) }
    kemShared.withUnsafeBytes { secret.append(contentsOf: $0) }
    defer { secret.resetBytes(in: 0..<secret.count) }
    return HKDF<SHA256>.deriveKey(inputKeyMaterial: SymmetricKey(data: secret), salt: hybridSalt,
                                  info: eph + recipient + kemCiphertext + kemRecipient, outputByteCount: 32)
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

// ML-KEM-768 is in CryptoKit from the macOS 26 SDK (CryptoKit 324, Swift 6.2) on. An older SDK builds a helper
// that writes and opens version 1 only.
#if compiler(>=6.2) && canImport(CryptoKit, _version: 324)
/// Seal `secret` to both a P-256 and an ML-KEM-768 key (version 2). Needs no Touch ID.
@available(macOS 26.0, *)
public func seal(_ secret: Data, to recipient: P256.KeyAgreement.PublicKey,
                 and kemRecipient: MLKEM768.PublicKey) throws -> (ephPub: Data, kemCiphertext: Data, sealed: Data) {
    let eph = P256.KeyAgreement.PrivateKey()
    let encapsulation = try kemRecipient.encapsulate()
    let key = deriveHybrid(try eph.sharedSecretFromKeyAgreement(with: recipient), encapsulation.sharedSecret,
                           eph: eph.publicKey.rawRepresentation, recipient: recipient.rawRepresentation,
                           kemCiphertext: encapsulation.encapsulated, kemRecipient: kemRecipient.rawRepresentation)
    guard let combined = try AES.GCM.seal(secret, using: key).combined else { throw UnlockError.sealFailed }
    return (eph.publicKey.rawRepresentation, encapsulation.encapsulated, combined)
}
#endif

/// Open a version 2 secret. `agree` and `decapsulate` use the two private keys: with Secure Enclave keys that
/// share one authenticated LAContext, Touch ID asks once.
public func open(_ sealed: Data, ephPub: Data, recipient: Data, kemCiphertext: Data, kemRecipient: Data,
                 agree: (P256.KeyAgreement.PublicKey) throws -> SharedSecret,
                 decapsulate: (Data) throws -> SymmetricKey) throws -> Data {
    let eph = try P256.KeyAgreement.PublicKey(rawRepresentation: ephPub)
    let key = deriveHybrid(try agree(eph), try decapsulate(kemCiphertext), eph: ephPub, recipient: recipient,
                           kemCiphertext: kemCiphertext, kemRecipient: kemRecipient)
    return try AES.GCM.open(AES.GCM.SealedBox(combined: sealed), using: key)
}
