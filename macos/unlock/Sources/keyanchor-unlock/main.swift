// keyanchor-unlock: keeps the post-quantum key's passphrase locked in this Mac's Secure Enclave.
//
//   keyanchor-unlock create FILE   passphrase on stdin; new Secure Enclave keys; writes FILE (mode 600):
//                                  version 2 (ML-KEM-768 + P-256) on macOS 26 or later, else version 1 (P-256)
//   keyanchor-unlock reveal FILE   Touch ID, then prints the passphrase (setup check, turning it off, backups)
//   keyanchor-unlock lock-version  prints the version `create` writes on this Mac: 2 or 1
//   (as SSH_ASKPASS)               KEYANCHOR_UNLOCK_MODE=askpass: ssh-keygen calls it with only its prompt text,
//                                  so the mode comes from the environment; FILE from KEYANCHOR_UNLOCK_WRAP.
//                                  Touch ID (the prompt says what is signed and which app asked), then the
//                                  passphrase on stdout and a notification; only answers an ssh-keygen parent
//
// Exit 0 on success; 1 on any failure (declined Touch ID included) with one line on stderr.
import CryptoKit
import Darwin
import Foundation
import LocalAuthentication
import UnlockCore
import UserNotifications

func fail(_ message: String) -> Never {
    FileHandle.standardError.write(Data(("keyanchor-unlock: " + message + "\n").utf8))
    exit(1)
}

func readWrap(_ path: String) throws -> WrapFile {
    guard let data = FileManager.default.contents(atPath: path) else { throw UnlockError.badFile("cannot read \(path)") }
    return try WrapFile.decode(data)
}

/// Opens the wrap. Using a Secure Enclave key is what makes macOS show the Touch ID prompt with `reason`;
/// a version 2 file uses two keys through the same LAContext, so the prompt comes once.
func unlock(_ path: String, reason: String) throws -> Data {
    let file = try readWrap(path)
    let context = LAContext()
    context.localizedReason = reason
    let key = try SecureEnclave.P256.KeyAgreement.PrivateKey(dataRepresentation: try file.seKeyData(),
                                                             authenticationContext: context)
    guard key.publicKey.rawRepresentation == (try file.sePubData()) else {
        throw UnlockError.badFile("Secure Enclave key does not match its public half")
    }
    if file.version == 1 {
        return try open(try file.sealedData(), ephPub: try file.ephPubData(), recipient: try file.sePubData()) {
            try key.sharedSecretFromKeyAgreement(with: $0)
        }
    }
    #if compiler(>=6.2) && canImport(CryptoKit, _version: 324)
    guard #available(macOS 26.0, *) else { throw UnlockError.badFile("version 2 needs macOS 26 or later") }
    let kem = try SecureEnclave.MLKEM768.PrivateKey(dataRepresentation: try file.kemKeyData(), authenticationContext: context)
    guard kem.publicKey.rawRepresentation == (try file.kemPubData()) else {
        throw UnlockError.badFile("Secure Enclave ML-KEM key does not match its public half")
    }
    return try open(try file.sealedData(), ephPub: try file.ephPubData(), recipient: try file.sePubData(),
                    kemCiphertext: try file.kemCiphertextData(), kemRecipient: try file.kemPubData(),
                    agree: { try key.sharedSecretFromKeyAgreement(with: $0) }, decapsulate: { try kem.decapsulate($0) })
    #else
    throw UnlockError.badFile("version 2 needs a helper built with the macOS 26 SDK (Xcode 26) or later")
    #endif
}

#if compiler(>=6.2) && canImport(CryptoKit, _version: 324)
/// A Secure Enclave ML-KEM-768 key, or nil where macOS or the chip has none.
@available(macOS 26.0, *)
func kemKey(_ access: SecAccessControl?) -> SecureEnclave.MLKEM768.PrivateKey? {
    if let access { return try? SecureEnclave.MLKEM768.PrivateKey(accessControl: access) }
    return try? SecureEnclave.MLKEM768.PrivateKey()  // probe only: no Touch ID needed, the key is thrown away
}
#endif

/// The version `create` writes here: 2 where the Secure Enclave makes ML-KEM-768 keys, else 1.
func lockVersion() -> Int {
    #if compiler(>=6.2) && canImport(CryptoKit, _version: 324)
    if #available(macOS 26.0, *), SecureEnclave.isAvailable, kemKey(nil) != nil { return 2 }
    #endif
    return 1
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
    var file: WrapFile?
    #if compiler(>=6.2) && canImport(CryptoKit, _version: 324)
    if #available(macOS 26.0, *), let kem = kemKey(access) {
        let (ephPub, kemCiphertext, sealed) = try seal(passphrase, to: key.publicKey, and: kem.publicKey)
        file = WrapFile(seKey: key.dataRepresentation, sePub: key.publicKey.rawRepresentation, ephPub: ephPub,
                        kemKey: kem.dataRepresentation, kemPub: kem.publicKey.rawRepresentation,
                        kemCiphertext: kemCiphertext, sealed: sealed)
    }
    #endif
    if file == nil {
        let (ephPub, sealed) = try seal(passphrase, to: key.publicKey)
        file = WrapFile(seKey: key.dataRepresentation, sePub: key.publicKey.rawRepresentation, ephPub: ephPub, sealed: sealed)
    }
    let temporary = path + ".tmp"
    guard FileManager.default.createFile(atPath: temporary, contents: try file!.encoded(),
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

/// A notification after each use of the key. Best effort: it never delays signing for long and never fails it.
/// Inside an app bundle the helper posts it with UserNotifications (a denied permission just means none).
/// The Homebrew helper is a bare program, which UserNotifications refuses (asking for its notification center
/// aborts the process), so there `osascript` shows it, started and left to finish on its own.
func notify(_ text: String) {
    if Bundle.main.bundleURL.pathExtension == "app", Bundle.main.bundleIdentifier != nil {
        let center = UNUserNotificationCenter.current()
        let done = DispatchSemaphore(value: 0)
        center.requestAuthorization(options: [.alert]) { granted, _ in
            guard granted else {
                done.signal()
                return
            }
            let content = UNMutableNotificationContent()
            content.title = "keyanchor"
            content.body = text
            center.add(UNNotificationRequest(identifier: UUID().uuidString, content: content, trigger: nil)) { _ in
                done.signal()
            }
        }
        _ = done.wait(timeout: .now() + 2)
        return
    }
    let arguments = ["/usr/bin/osascript", "-e", "on run argv", "-e",
                     "display notification (item 1 of argv) with title \"keyanchor\"", "-e", "end run", text]
    var actions: posix_spawn_file_actions_t?
    var attributes: posix_spawnattr_t?
    posix_spawn_file_actions_init(&actions)
    posix_spawnattr_init(&attributes)
    defer {
        posix_spawn_file_actions_destroy(&actions)
        posix_spawnattr_destroy(&attributes)
    }
    for fd: Int32 in 0...2 {  // nothing of ssh-keygen's pipes: it must not wait for osascript
        posix_spawn_file_actions_addopen(&actions, fd, "/dev/null", fd == 0 ? O_RDONLY : O_WRONLY, 0)
    }
    posix_spawnattr_setflags(&attributes, Int16(POSIX_SPAWN_CLOEXEC_DEFAULT))
    let argv = arguments.map { strdup($0) } + [nil]
    defer { argv.forEach { free($0) } }
    var pid: pid_t = 0
    _ = posix_spawn(&pid, arguments[0], &actions, &attributes, argv, environ)
}

let arguments = CommandLine.arguments
let environment = ProcessInfo.processInfo.environment
do {
    if environment["KEYANCHOR_UNLOCK_MODE"] == "askpass" {  // the argument is ssh-keygen's prompt text: ignored
        guard parentIsSshKeygen() else { fail("askpass only answers ssh-keygen") }
        guard let path = environment["KEYANCHOR_UNLOCK_WRAP"] else { fail("KEYANCHOR_UNLOCK_WRAP not set") }
        let parent = getppid()
        let what = purpose(namespace: liveArguments(parent).flatMap(signingNamespace))
        let program = askingProgram(from: parent, lookup: liveProcess)
        let fallback = environment["KEYANCHOR_UNLOCK_REASON"] ?? "sign with your keyanchor post-quantum key"
        let secret = try unlock(path, reason: signingReason(what, program: program, fallback: fallback))
        FileHandle.standardOutput.write(secret + Data("\n".utf8))
        notify(notificationText(what, program: program))
        exit(0)
    }
    switch (arguments.count, arguments.count > 1 ? arguments[1] : "") {
    case (3, "create"):
        try create(arguments[2])
    case (3, "reveal"):
        let program = askingProgram(from: getppid(), lookup: liveProcess)
        let secret = try unlock(arguments[2], reason: signingReason(nil, program: program,
                                                                    fallback: "show your keyanchor key's passphrase"))
        FileHandle.standardOutput.write(secret + Data("\n".utf8))
    case (2, "lock-version"):
        print(lockVersion())
    default:
        fail("usage: keyanchor-unlock create FILE | reveal FILE | lock-version  (as SSH_ASKPASS: KEYANCHOR_UNLOCK_MODE=askpass)")
    }
} catch let error as LAError where error.code == .userCancel || error.code == .appCancel || error.code == .systemCancel {
    fail("Touch ID was cancelled")
} catch {
    fail("\(error)")
}
