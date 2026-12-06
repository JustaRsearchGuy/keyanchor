// keyanchor-unlock: keeps the post-quantum key's passphrase locked in this Mac's Secure Enclave.
//
//   keyanchor-unlock create FILE   passphrase on stdin; new Secure Enclave key; writes FILE (mode 600)
//   keyanchor-unlock reveal FILE   Touch ID, then prints the passphrase (setup check and turning it off)
//   (as SSH_ASKPASS)               KEYANCHOR_UNLOCK_MODE=askpass: ssh-keygen calls it with only its prompt text,
//                                  so the mode comes from the environment; FILE from KEYANCHOR_UNLOCK_WRAP.
//                                  Touch ID, then the passphrase on stdout; only answers an ssh-keygen parent
//
// Exit 0 on success; 1 on any failure (declined Touch ID included) with one line on stderr.
import CryptoKit
import Darwin
import Foundation
import LocalAuthentication
import UnlockCore

func fail(_ message: String) -> Never {
    FileHandle.standardError.write(Data(("keyanchor-unlock: " + message + "\n").utf8))
    exit(1)
}

func readWrap(_ path: String) throws -> WrapFile {
    guard let data = FileManager.default.contents(atPath: path) else { throw UnlockError.badFile("cannot read \(path)") }
    return try WrapFile.decode(data)
}

/// Opens the wrap. Using the Secure Enclave key is what makes macOS show the Touch ID prompt with `reason`.
func unlock(_ path: String, reason: String) throws -> Data {
    let file = try readWrap(path)
    let context = LAContext()
    context.localizedReason = reason
    let key = try SecureEnclave.P256.KeyAgreement.PrivateKey(dataRepresentation: try file.seKeyData(),
                                                             authenticationContext: context)
    guard key.publicKey.rawRepresentation == (try file.sePubData()) else {
        throw UnlockError.badFile("Secure Enclave key does not match its public half")
    }
    return try open(try file.sealedData(), ephPub: try file.ephPubData(), recipient: try file.sePubData()) {
        try key.sharedSecretFromKeyAgreement(with: $0)
    }
}

func create(_ path: String) throws {
    guard SecureEnclave.isAvailable else { fail("this Mac has no Secure Enclave") }
    var passphrase = FileHandle.standardInput.readDataToEndOfFile()
    while passphrase.last == UInt8(ascii: "\n") || passphrase.last == UInt8(ascii: "\r") { passphrase.removeLast() }
    guard !passphrase.isEmpty else { fail("no passphrase on stdin") }
    var error: Unmanaged<CFError>?
    guard let access = SecAccessControlCreateWithFlags(nil, kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
                                                       [.privateKeyUsage, .userPresence], &error) else {
        fail("access control: \(error!.takeRetainedValue())")
    }
    let key = try SecureEnclave.P256.KeyAgreement.PrivateKey(accessControl: access)
    let (ephPub, sealed) = try seal(passphrase, to: key.publicKey)
    let file = WrapFile(seKey: key.dataRepresentation, sePub: key.publicKey.rawRepresentation, ephPub: ephPub, sealed: sealed)
    let temporary = path + ".tmp"
    guard FileManager.default.createFile(atPath: temporary, contents: try file.encoded(),
                                         attributes: [.posixPermissions: 0o600]) else {
        fail("cannot write \(temporary)")
    }
    guard rename(temporary, path) == 0 else { fail("cannot move \(temporary) to \(path)") }
}

/// The parent must be ssh-keygen: another program cannot borrow this helper to get the passphrase printed
/// without the user seeing a signing prompt. Defense in depth only; the Touch ID prompt is the real gate.
func parentIsSshKeygen() -> Bool {
    var buffer = [CChar](repeating: 0, count: Int(MAXPATHLEN) * 4)
    guard proc_pidpath(getppid(), &buffer, UInt32(buffer.count)) > 0 else { return false }
    return URL(fileURLWithPath: String(cString: buffer)).lastPathComponent == "ssh-keygen"
}

let arguments = CommandLine.arguments
let environment = ProcessInfo.processInfo.environment
do {
    if environment["KEYANCHOR_UNLOCK_MODE"] == "askpass" {  // the argument is ssh-keygen's prompt text: ignored
        guard parentIsSshKeygen() else { fail("askpass only answers ssh-keygen") }
        guard let path = environment["KEYANCHOR_UNLOCK_WRAP"] else { fail("KEYANCHOR_UNLOCK_WRAP not set") }
        let secret = try unlock(path, reason: environment["KEYANCHOR_UNLOCK_REASON"] ?? "sign with your keyanchor post-quantum key")
        FileHandle.standardOutput.write(secret + Data("\n".utf8))
        exit(0)
    }
    switch (arguments.count, arguments.count > 1 ? arguments[1] : "") {
    case (3, "create"):
        try create(arguments[2])
    case (3, "reveal"):
        let secret = try unlock(arguments[2], reason: "show your keyanchor key's passphrase")
        FileHandle.standardOutput.write(secret + Data("\n".utf8))
    default:
        fail("usage: keyanchor-unlock create FILE | reveal FILE  (as SSH_ASKPASS: KEYANCHOR_UNLOCK_MODE=askpass)")
    }
} catch let error as LAError where error.code == .userCancel || error.code == .appCancel || error.code == .systemCancel {
    fail("Touch ID was cancelled")
} catch {
    fail("\(error)")
}
