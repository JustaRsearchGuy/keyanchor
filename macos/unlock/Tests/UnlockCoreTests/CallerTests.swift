// Naming who asks and for what, with a made-up process table: the Touch ID prompt and the notification must
// name the app or program behind a signature, and fall back to plain text when a lookup fails.
import Darwin
import XCTest
@testable import UnlockCore

final class CallerTests: XCTestCase {
    let terminal = "/System/Applications/Utilities/Terminal.app/Contents/MacOS/Terminal"
    let python = "/opt/homebrew/Cellar/python@3.13/3.13.1/Frameworks/Python.framework/Versions/3.13/Resources/Python.app/Contents/MacOS/Python"

    func table(_ rows: [pid_t: (pid_t, String)]) -> ProcessLookup {
        { pid in rows[pid].map { ProcessEntry(parent: $0.0, path: $0.1) } }
    }

    func testKeyanchorInTerminalIsTerminal() {
        // helper ← ssh-keygen (10) ← Python running keyanchor (9) ← zsh (8) ← login (7) ← Terminal (6) ← launchd
        let lookup = table([10: (9, "/opt/homebrew/opt/openssh/bin/ssh-keygen"), 9: (8, python), 8: (7, "/bin/zsh"),
                            7: (6, "/usr/bin/login"), 6: (1, terminal)])
        XCTAssertEqual(askingProgram(from: 10, lookup: lookup), "Terminal")
    }

    func testAProgramThatRunsSshKeygenItselfIsNamed() {
        let lookup = table([10: (9, "/usr/bin/ssh-keygen"), 9: (8, "/opt/homebrew/bin/git"), 8: (7, "/bin/zsh"), 7: (1, terminal)])
        XCTAssertEqual(askingProgram(from: 10, lookup: lookup), "git")
        let hidden = table([10: (9, "/usr/bin/ssh-keygen"), 9: (8, "/Users/someone/.cache/x"), 8: (1, terminal)])
        XCTAssertEqual(askingProgram(from: 10, lookup: hidden), "x")  // not Terminal: the program that asked
    }

    func testAppsAreNamedByTheirOutermostBundle() {
        let vscode = "/Applications/Visual Studio Code.app/Contents/Frameworks/Code Helper (Plugin).app/Contents/MacOS/Code Helper (Plugin)"
        let lookup = table([10: (9, "/usr/bin/ssh-keygen"), 9: (8, "/usr/local/bin/keyanchor"), 8: (7, "/opt/homebrew/bin/fish"),
                            7: (1, vscode)])
        XCTAssertEqual(askingProgram(from: 10, lookup: lookup), "Visual Studio Code")
        // Xcode's own Python lives inside Xcode.app but is still Python, so it is passed over.
        let xcodePython = "/Applications/Xcode.app/Contents/Developer/Library/Frameworks/Python3.framework/Versions/3.9/Resources/Python.app/Contents/MacOS/Python"
        XCTAssertEqual(askingProgram(from: 9, lookup: table([9: (8, xcodePython), 8: (1, "/Applications/Ghostty.app/Contents/MacOS/ghostty")])),
                       "Ghostty")
        XCTAssertEqual(programName("/Applications/Xcode.app/Contents/Developer/usr/bin/git"), "git")  // a tool, not Xcode
        XCTAssertEqual(programName("/System/Library/Frameworks/AppKit.framework/Versions/C/XPCServices/WorkflowServiceRunner.xpc/Contents/MacOS/WorkflowServiceRunner"),
                       "a Quick Action")
    }

    func testNothingToNameGivesNil() {
        // Only pass-through programs up to launchd, a missing row, a loop, and names that are all control characters.
        XCTAssertNil(askingProgram(from: 10, lookup: table([10: (9, "/usr/bin/ssh-keygen"), 9: (1, "/bin/sh")])))
        XCTAssertNil(askingProgram(from: 10, lookup: table([10: (9, "/usr/bin/ssh-keygen")])))
        XCTAssertNil(askingProgram(from: 10, lookup: table([10: (9, "/usr/bin/ssh-keygen"), 9: (10, "/bin/bash")])))
        XCTAssertNil(askingProgram(from: 10, lookup: table([10: (9, "/usr/bin/ssh-keygen"), 9: (1, "/tmp/\n\t")])))
        XCTAssertNil(askingProgram(from: 0, lookup: table([:])))
    }

    func testNamesCannotBreakThePromptText() {
        let lookup = table([10: (9, "/usr/bin/ssh-keygen"), 9: (1, "/tmp/evil\nkeyanchor\u{2028}wants\u{2029}nothing" + String(repeating: "x", count: 200))])
        let name = askingProgram(from: 10, lookup: lookup)!
        XCTAssertFalse(name.unicodeScalars.contains { CharacterSet.newlines.contains($0) })
        XCTAssertEqual(name.count, 64)
    }

    func testNamespaceIsReadLikeSshKeygenReadsIt() {
        let keyanchor = ["ssh-keygen", "-Y", "sign", "-f", "/k/pq", "-n", "keyanchor-v1-countersign"]
        XCTAssertEqual(signingNamespace(keyanchor), "keyanchor-v1-countersign")
        XCTAssertEqual(signingNamespace(["ssh-keygen", "-Ysign", "-qnfile", "-f", "k"]), "file")  // joined options
        XCTAssertEqual(signingNamespace(["ssh-keygen", "-Y", "sign", "-n", "a", "-n", "git"]), "git")  // the last one counts
        // A value that looks like -n is the value of the option before it, and options end at the first operand.
        XCTAssertEqual(signingNamespace(["ssh-keygen", "-Y", "sign", "-O", "-n", "-n", "git", "file"]), "git")
        XCTAssertNil(signingNamespace(["ssh-keygen", "-Y", "sign", "file", "-n", "keyanchor-v1-binding"]))
        XCTAssertNil(signingNamespace(["ssh-keygen", "-Y", "verify", "-n", "keyanchor-v1-binding"]))  // not signing
        XCTAssertNil(signingNamespace(["ssh-keygen", "-Y", "sign", "-n"]))  // missing value
        XCTAssertNil(signingNamespace(["ssh-keygen", "-Y", "sign", "-%", "-n", "x"]))  // an option it does not know
        XCTAssertNil(signingNamespace([]))
    }

    func testPromptAndNotificationText() {
        let release = purpose(namespace: "keyanchor-v1-countersign")
        XCTAssertEqual(signingReason(release, program: "Terminal", fallback: "unused"),
                       "countersign a release or file with your keyanchor post-quantum key, started from Terminal")
        XCTAssertEqual(notificationText(release, program: "Terminal"),
                       "keyanchor key used: release or file countersignature by Terminal")
        XCTAssertEqual(notificationText(purpose(namespace: "keyanchor-v1-binding"), program: nil), "keyanchor key used: key binding")
        XCTAssertEqual(signingReason(purpose(namespace: "git"), program: "git", fallback: "unused"),
                       "sign \"git\" data with your keyanchor post-quantum key, started from git")
        // Lookups failed: exactly the text from before.
        XCTAssertEqual(signingReason(nil, program: nil, fallback: "sign with your keyanchor post-quantum key"),
                       "sign with your keyanchor post-quantum key")
        XCTAssertEqual(notificationText(nil, program: nil), "keyanchor key used: signature")
    }

    func testProcessArgumentsBuffer() {
        var raw: [UInt8] = [3, 0, 0, 0]  // argc 3
        raw += Array("/usr/bin/ssh-keygen".utf8) + [0, 0, 0]
        for argument in ["ssh-keygen", "-n", "keyanchor-v1-binding"] { raw += Array(argument.utf8) + [0] }
        raw += Array("HOME=/x".utf8) + [0]  // the environment follows; it is not argv
        XCTAssertEqual(parseProcessArguments(raw), ["ssh-keygen", "-n", "keyanchor-v1-binding"])
        XCTAssertNil(parseProcessArguments(Array(raw.prefix(30))))  // cut short
        XCTAssertNil(parseProcessArguments([1, 0]))
        XCTAssertNil(parseProcessArguments([0xff, 0xff, 0xff, 0xff]))  // negative argc
    }

    func testThisMacsProcessTable() throws {
        // The live lookups read this very test process: its argv and its parent chain up to launchd.
        XCTAssertEqual(liveArguments(getpid()), CommandLine.arguments)
        let me = try XCTUnwrap(liveProcess(getpid()))
        XCTAssertEqual(me.parent, getppid())
        XCTAssertNil(liveProcess(-5))
    }
}
