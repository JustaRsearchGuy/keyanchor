// Who asks for the key, and for what. The helper runs as ssh-keygen's askpass: ssh-keygen's own arguments say
// what it signs, and the process tree above it says which program or app started the signing. Both only add
// words to the Touch ID prompt and the notification; when a lookup fails the text stays generic, never wrong,
// and signing goes on.
import Darwin
import Foundation

/// One row of the process table: the parent's pid and the executable's path (the short process name when
/// macOS does not give the path).
public struct ProcessEntry: Equatable {
    public let parent: pid_t
    public let path: String

    public init(parent: pid_t, path: String) {
        self.parent = parent
        self.path = path
    }
}

public typealias ProcessLookup = (pid_t) -> ProcessEntry?

/// Programs that only pass a request along: ssh-keygen, keyanchor, Python, shells and launchers.
private let passThrough: Set<String> = [
    "ssh-keygen", "keyanchor", "keyanchor-unlock",
    "sh", "bash", "zsh", "fish", "dash", "ksh", "mksh", "tcsh", "csh", "nu", "xonsh",
    "login", "sudo", "su", "env", "nohup", "nice", "time", "arch", "caffeinate", "script", "xargs",
    "uv", "uvx", "pipx",
]

/// System programs whose own name means nothing to a user.
private let knownNames = ["WorkflowServiceRunner": "a Quick Action"]

/// Program names come from files anyone can name: no control characters, no line breaks, at most 64 characters.
func printable(_ text: String) -> String {
    var scalars = String.UnicodeScalarView()
    scalars.append(contentsOf: text.unicodeScalars.filter {
        !CharacterSet.controlCharacters.contains($0) && !CharacterSet.newlines.contains($0)  // U+2028, U+2029 too
    }.prefix(64))
    return String(scalars)
}

/// What to call the program at `path`: an app (or XPC service) by its outermost bundle, so a helper process
/// inside "Visual Studio Code.app" is "Visual Studio Code"; any other program by its file name ("git").
public func programName(_ path: String) -> String {
    let file = (path as NSString).lastPathComponent
    guard path.contains(".app/Contents/MacOS/") || path.contains(".xpc/Contents/MacOS/"),
          let bundle = path.split(separator: "/").first(where: { $0.hasSuffix(".app") || $0.hasSuffix(".xpc") })
    else { return knownNames[file] ?? file }
    let name = String(bundle.dropLast(4))
    return knownNames[name] ?? name
}

func passesThrough(_ path: String) -> Bool {
    let file = (path as NSString).lastPathComponent
    return passThrough.contains(file) || file.lowercased().hasPrefix("python")
}

/// The first program from `pid` upward that is not ssh-keygen, keyanchor, Python, a shell or a launcher:
/// usually the app the user works in (Terminal, an editor), or the program that ran ssh-keygen itself
/// ("git"). nil when the walk reaches launchd or a lookup fails.
public func askingProgram(from pid: pid_t, lookup: ProcessLookup) -> String? {
    var current = pid
    var seen = Set<pid_t>()
    while current > 1, seen.count < 64, seen.insert(current).inserted {
        guard let entry = lookup(current) else { return nil }
        if !passesThrough(entry.path) {
            let name = printable(programName(entry.path))
            return name.isEmpty ? nil : name
        }
        current = entry.parent
    }
    return nil
}

/// argv out of a KERN_PROCARGS2 buffer: argc (Int32), the executable path, NUL padding, then argc strings.
public func parseProcessArguments(_ raw: [UInt8]) -> [String]? {
    guard raw.count >= 4 else { return nil }
    let argc = Int(raw.withUnsafeBytes { $0.loadUnaligned(as: Int32.self) })
    guard argc >= 0 else { return nil }
    var index = 4
    while index < raw.count && raw[index] != 0 { index += 1 }
    while index < raw.count && raw[index] == 0 { index += 1 }
    var arguments: [String] = []
    while arguments.count < argc {
        guard let end = raw[index...].firstIndex(of: 0) else { return nil }
        arguments.append(String(decoding: raw[index..<end], as: UTF8.self))
        index = end + 1
    }
    return arguments
}

/// ssh-keygen's options (its getopt string); those followed by ":" take a value.
private let sshKeygenFlags = Set("ABHKLQUXceghiklopquvy")
private let sshKeygenValued = Set("CDEFIMNOPRVYZabfgmnrstwz")

/// The namespace that `ssh-keygen -Y sign` signs for, read the way ssh-keygen's getopt reads its arguments
/// (the last -n wins, options end at the first operand). nil for anything else or anything unexpected.
public func signingNamespace(_ argv: [String]) -> String? {
    var operation: String?
    var namespace: String?
    var index = 1
    scan: while index < argv.count {
        let argument = argv[index]
        if argument == "--" || !argument.hasPrefix("-") || argument == "-" { break }
        let letters = Array(argument.dropFirst())
        for (position, letter) in letters.enumerated() {
            if sshKeygenFlags.contains(letter) { continue }
            guard sshKeygenValued.contains(letter) else { return nil }
            let value: String
            if position + 1 < letters.count {
                value = String(letters[(position + 1)...])
            } else {
                index += 1
                guard index < argv.count else { return nil }
                value = argv[index]
            }
            if letter == "Y" { operation = value }
            if letter == "n" { namespace = value }
            index += 1
            continue scan
        }
        index += 1
    }
    return operation == "sign" ? namespace : nil
}

/// What a signature is for, in two forms: `action` completes macOS' "keyanchor-unlock is trying to …" in the
/// Touch ID prompt, `subject` names it in the notification.
public struct Purpose: Equatable {
    public let action: String
    public let subject: String
}

/// keyanchor's namespaces are `keyanchor-v1-<statement type>` (docs/SPEC.md); any other is shown as it is.
public func purpose(namespace: String?) -> Purpose? {
    switch namespace {
    case "keyanchor-v1-binding"?: return Purpose(action: "sign your key binding", subject: "key binding")
    case "keyanchor-v1-rotation"?: return Purpose(action: "sign a key rotation", subject: "key rotation")
    case "keyanchor-v1-revocation"?: return Purpose(action: "sign a key revocation", subject: "key revocation")
    case "keyanchor-v1-countersign"?:
        return Purpose(action: "countersign a release or file", subject: "release or file countersignature")
    case let other?:
        let shown = printable(other)
        return Purpose(action: "sign \"\(shown)\" data", subject: "\"\(shown)\" signature")
    case nil: return nil
    }
}

/// The Touch ID prompt's reason. `fallback` is the text used when ssh-keygen's arguments were not readable.
public func signingReason(_ purpose: Purpose?, program: String?, fallback: String) -> String {
    let base = purpose.map { "\($0.action) with your keyanchor post-quantum key" } ?? fallback
    return program.map { "\(base), started from \($0)" } ?? base
}

/// The notification after each use: "keyanchor key used: key binding by Terminal".
public func notificationText(_ purpose: Purpose?, program: String?) -> String {
    "keyanchor key used: \(purpose?.subject ?? "signature")" + (program.map { " by \($0)" } ?? "")
}

/// This Mac's process table, one pid at a time (sysctl KERN_PROC_PID and proc_pidpath).
public func liveProcess(_ pid: pid_t) -> ProcessEntry? {
    var info = kinfo_proc()
    var size = MemoryLayout<kinfo_proc>.stride
    var mib: [Int32] = [CTL_KERN, KERN_PROC, KERN_PROC_PID, pid]
    guard sysctl(&mib, u_int(mib.count), &info, &size, nil, 0) == 0, size > 0 else { return nil }
    var buffer = [UInt8](repeating: 0, count: Int(MAXPATHLEN) * 4)
    let path: String
    if proc_pidpath(pid, &buffer, UInt32(buffer.count)) > 0 {
        path = String(decoding: buffer.prefix { $0 != 0 }, as: UTF8.self)
    } else {
        path = withUnsafeBytes(of: info.kp_proc.p_comm) { String(decoding: $0.prefix { $0 != 0 }, as: UTF8.self) }
    }
    return ProcessEntry(parent: info.kp_eproc.e_ppid, path: path)
}

/// A process's argv (sysctl KERN_PROCARGS2; macOS allows it for the user's own processes).
public func liveArguments(_ pid: pid_t) -> [String]? {
    var mib: [Int32] = [CTL_KERN, KERN_PROCARGS2, pid]
    var size = 0
    guard sysctl(&mib, u_int(mib.count), nil, &size, nil, 0) == 0, size > 0 else { return nil }
    var raw = [UInt8](repeating: 0, count: size)
    guard sysctl(&mib, u_int(mib.count), &raw, &size, nil, 0) == 0 else { return nil }
    return parseProcessArguments(Array(raw.prefix(size)))
}
