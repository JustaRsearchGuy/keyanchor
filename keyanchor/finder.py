"""Finder right-click on macOS (roadmap item 16): *Sign with keyanchor* and *Verify with keyanchor* on any file.

`keyanchor finder on` writes two Quick Actions (Automator .workflow bundles, generated here with plistlib) to
~/Library/Services. Each runs this install of keyanchor with `finder sign` or `finder verify` and the selected
files. Both are thin layers over the usual commands, so the verdicts are the CLI's:

- sign: `countersign --file` with the newest local post-quantum key of the proof chosen at `finder on`, stamp,
  then a proof next to each file, `<file>.keyanchor`: a release bundle (SPEC §8) holding the key chain and this
  file's countersignature only. Signing a file that is already signed sends nothing new: it fetches what
  Bitcoin has by now and writes the proof again, so "Sign again later" refreshes a waiting proof.
- verify: `verify --bundle <file>.keyanchor --file <file>`.

Finder gives no terminal: with Touch ID on (`keyanchor unlock on`) the helper asks for the fingerprint, else a
macOS password dialog asks for the key's passphrase. Results show as a notification; anything not verified or
signed shows as an alert."""
from __future__ import annotations

import argparse
import contextlib
import io
import json
import os
import plistlib
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
import uuid
from typing import Dict, Iterator, List, Optional, Sequence, Tuple

from . import cli, render, setup, unlock
from .cli import CliError, _home
from .gitmanifest import file_digest
from .store import Store, make_bundle
from .verify import EXIT_CODES, PENDING, REFUTED, UNVERIFIABLE, VERIFIED, verify_store, worst

SUFFIX = ".keyanchor"
TITLES = {"sign": "Sign with keyanchor", "verify": "Verify with keyanchor"}
MARK = "KeyanchorFinderAction"  # in each Info.plist: `off` removes only bundles keyanchor made
FILE_TYPES = ["public.data"]  # regular files of any kind; folders cannot be countersigned
PBS = "/System/Library/CoreServices/pbs"  # makes Finder pick up added or removed Quick Actions at once
# Settings the actions need from the shell that ran `finder on`: Finder starts them with an empty environment.
CARRIED = ("PATH", "XDG_CONFIG_HOME", "KEYANCHOR_SSH_KEYGEN", "KEYANCHOR_UNLOCK_HELPER", "KEYANCHOR_TSA",
           "KEYANCHOR_TRUST_TSA", "KEYANCHOR_CALENDARS", "KEYANCHOR_OPENSSL")


def run(args: argparse.Namespace) -> int:
    if args.action == "sign":
        return sign(_find_store(args), args.files)
    if args.action == "verify":
        return verify(args.files)
    if args.files:
        raise CliError(f"`keyanchor finder {args.action}` takes no files")
    if sys.platform != "darwin":
        raise CliError("Finder actions need macOS; elsewhere sign with `keyanchor countersign --file` and check "
                       "with `keyanchor verify --bundle`")
    if args.action == "on":
        return _on(_find_store(args))
    if args.action == "off":
        return _off()
    return _status()


# ---- install --------------------------------------------------------------------------------------------------

def services_dir() -> str:
    return os.path.join(os.path.expanduser("~"), "Library", "Services")


def bundle_path(action: str) -> str:
    return os.path.join(services_dir(), TITLES[action] + ".workflow")


def _find_store(args: argparse.Namespace) -> str:
    """--dir, else .keyanchor/ here, else the proof the guided setup remembers; it must hold a binding."""
    candidates = [args.dir] if args.dir_given else [args.dir, setup._recall()]
    for folder in candidates:
        if folder and setup._has_binding(Store(folder)):
            return os.path.abspath(folder)
    where = _home(os.path.abspath(args.dir)) if args.dir_given else "here"
    raise CliError(f"no keyanchor proof {where}: run it in the project that holds .keyanchor/, or pass --dir")


def _stable(path: str) -> str:
    """Homebrew keeps each version under Cellar/NAME/VERSION; its opt/NAME link survives `brew upgrade`."""
    match = re.match(r"^(.*)/Cellar/([^/]+)/[^/]+/(.*)$", path)
    if match:
        linked = f"{match[1]}/opt/{match[2]}/{match[3]}"
        if os.path.exists(linked):
            return linked
    return path


def script(action: str, store: Optional[str] = None) -> str:
    """The shell script a Quick Action runs: this Python and this keyanchor, by absolute path."""
    package_parent = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    lines = [f"export {name}={shlex.quote(os.environ[name])}" for name in CARRIED if os.environ.get(name)]
    lines.append(f"export PYTHONPATH={shlex.quote(_stable(package_parent))}")
    where = f" --dir {shlex.quote(store)}" if store else ""
    lines.append(f"exec {shlex.quote(_stable(sys.executable))} -m keyanchor{where} finder {action} \"$@\"")
    return "\n".join(lines) + "\n"


def info_plist(action: str) -> dict:
    return {"NSServices": [{
        "NSBackgroundColorName": "background",
        "NSIconName": "NSActionTemplate",
        "NSMenuItem": {"default": TITLES[action]},
        "NSMessage": "runWorkflowAsService",
        "NSRequiredContext": {"NSApplicationIdentifier": "com.apple.finder"},
        "NSSendFileTypes": FILE_TYPES,
    }], MARK: action}


def document(command: str) -> dict:
    """An Automator Quick Action with one Run Shell Script action, the selected files passed as arguments."""
    ids = [str(uuid.uuid4()).upper() for _ in range(3)]
    strings = {"Container": "List", "Types": ["com.apple.cocoa.string"]}
    parameters = {"COMMAND_STRING": command, "CheckedForUserDefaultShell": True, "inputMethod": 1,
                  "shell": "/bin/sh", "source": ""}
    arguments = {str(i): {"default value": default, "name": name, "required": "0", "type": "0", "uuid": str(i)}
                 for i, (name, default) in enumerate((("inputMethod", 0), ("CheckedForUserDefaultShell", False),
                                                      ("source", ""), ("COMMAND_STRING", ""), ("shell", "/bin/sh")))}
    action = {
        "AMAccepts": {**strings, "Optional": True},
        "AMActionVersion": "2.0.3",
        "AMApplication": ["Automator"],
        "AMParameterProperties": {name: {} for name in parameters},
        "AMProvides": strings,
        "ActionBundlePath": "/System/Library/Automator/Run Shell Script.action",
        "ActionName": "Run Shell Script",
        "ActionParameters": parameters,
        "BundleIdentifier": "com.apple.RunShellScript",
        "CFBundleVersion": "2.0.3",
        "CanShowSelectedItemsWhenRun": False,
        "CanShowWhenRun": True,
        "Category": ["AMCategoryUtilities"],
        "Class Name": "RunShellScriptAction",
        "InputUUID": ids[0],
        "Keywords": ["Shell", "Script", "Command", "Run", "Unix"],
        "OutputUUID": ids[1],
        "UUID": ids[2],
        "UnlocalizedApplications": ["Automator"],
        "arguments": arguments,
        "isViewVisible": 1,
        "location": "309.000000:253.000000",
        "nibPath": "/System/Library/Automator/Run Shell Script.action/Contents/Resources/Base.lproj/main.nib",
    }
    return {
        "AMApplicationBuild": "523",
        "AMApplicationVersion": "2.10",
        "AMDocumentVersion": "2",
        "actions": [{"action": action, "isViewVisible": 1}],
        "connectors": {},
        "workflowMetaData": {
            "applicationBundleID": "com.apple.finder",
            "applicationBundleIDsByPath": {"/System/Library/CoreServices/Finder.app": "com.apple.finder"},
            "applicationPath": "/System/Library/CoreServices/Finder.app",
            "applicationPaths": ["/System/Library/CoreServices/Finder.app"],
            "inputTypeIdentifier": "com.apple.Automator.fileSystemObject",
            "outputTypeIdentifier": "com.apple.Automator.nothing",
            "presentationMode": 15,
            "processesInput": False,
            "serviceApplicationBundleID": "com.apple.finder",
            "serviceApplicationPath": "/System/Library/CoreServices/Finder.app",
            "serviceInputTypeIdentifier": "com.apple.Automator.fileSystemObject",
            "serviceOutputTypeIdentifier": "com.apple.Automator.nothing",
            "serviceProcessesInput": False,
            "systemImageName": "NSActionTemplate",
            "useAutomaticInputType": False,
            "workflowTypeIdentifier": "com.apple.Automator.servicesMenu",
        },
    }


def _ours(action: str) -> Optional[bool]:
    """None: nothing installed under that name; True: keyanchor's own bundle; False: someone else's."""
    path = bundle_path(action)
    if not os.path.lexists(path):
        return None
    try:
        with open(os.path.join(path, "Contents", "Info.plist"), "rb") as fh:
            return plistlib.load(fh).get(MARK) == action
    except (OSError, plistlib.InvalidFileException, ValueError, AttributeError):
        return False


def _command(action: str) -> str:
    with open(os.path.join(bundle_path(action), "Contents", "document.wflow"), "rb") as fh:
        return plistlib.load(fh)["actions"][0]["action"]["ActionParameters"]["COMMAND_STRING"]


def is_on() -> bool:
    return all(_ours(action) for action in TITLES)


def _refresh() -> None:
    if os.access(PBS, os.X_OK):
        subprocess.run([PBS, "-flush"], capture_output=True, stdin=subprocess.DEVNULL, timeout=30)


def _on(store: str) -> int:
    foreign = [TITLES[action] for action in TITLES if _ours(action) is False]
    if foreign:
        raise CliError(f"a Quick Action named {foreign[0]!r} is already in {_home(services_dir())} and keyanchor did "
                       "not make it; rename or remove it first")
    for action in TITLES:
        contents = os.path.join(bundle_path(action), "Contents")
        if _ours(action):
            shutil.rmtree(bundle_path(action))  # from an earlier `finder on`: written fresh
        os.makedirs(contents)
        with open(os.path.join(contents, "Info.plist"), "wb") as fh:
            plistlib.dump(info_plist(action), fh)
        with open(os.path.join(contents, "document.wflow"), "wb") as fh:
            plistlib.dump(document(script(action, store if action == "sign" else None)), fh)
    _refresh()
    render.say(sys.stdout, VERIFIED, "added Sign with keyanchor and Verify with keyanchor to Finder")
    render.say(sys.stdout, None, f"signing adds to {_home(store)}/ and writes FILE{SUFFIX} next to each file")
    key = setup._local_pq(Store(store))
    if key and not unlock.is_on(key):
        render.say(sys.stdout, None, "signing asks for the key's passphrase in a dialog; `keyanchor unlock on` "
                                     "signs with Touch ID instead")
    render.say(sys.stdout, None, "use: right-click a file → Quick Actions → Sign with keyanchor")
    render.say(sys.stdout, None, "not there? System Settings → Keyboard → Keyboard Shortcuts → Services → "
                                 "Files and Folders: tick both")
    return 0


def _off() -> int:
    removed = 0
    for action in TITLES:
        state = _ours(action)
        if state:
            shutil.rmtree(bundle_path(action))
            removed += 1
        elif state is False:
            render.say(sys.stdout, UNVERIFIABLE, f"left {TITLES[action]!r} alone: keyanchor did not make it")
    if removed:
        _refresh()
    render.say(sys.stdout, VERIFIED if removed else None,
               "removed the Finder actions" if removed else "the Finder actions are not installed")
    return 0


def _status() -> int:
    for action in TITLES:
        state = _ours(action)
        text = {None: "off", True: "on", False: "off (a Quick Action of that name is not keyanchor's)"}[state]
        render.say(sys.stdout, VERIFIED if state else None, f"{TITLES[action]}: {text}")
    if _ours("sign"):
        try:
            words = shlex.split(_command("sign").splitlines()[-1])
            render.say(sys.stdout, None, f"signs into {_home(words[words.index('--dir') + 1])}/")
        except (OSError, KeyError, IndexError, ValueError, plistlib.InvalidFileException):
            render.say(sys.stdout, UNVERIFIABLE, "the sign action is damaged: `keyanchor finder on` writes it again")
    return 0


# ---- what Finder runs -----------------------------------------------------------------------------------------

def _osascript(lines: Sequence[str], argv: Sequence[str]) -> None:
    """Show something on the Mac; text travels as arguments, so file names never need AppleScript quoting.
    Without osascript (not a Mac) the terminal output is all there is."""
    tool = shutil.which("osascript")
    if not tool:
        return
    code = [part for line in ("on run argv", *lines, "end run") for part in ("-e", line)]
    try:
        subprocess.run([tool, *code, *argv], capture_output=True, stdin=subprocess.DEVNULL, timeout=660)
    except (OSError, subprocess.TimeoutExpired):
        pass


def notify(title: str, message: str) -> None:
    _osascript(['display notification (item 2 of argv) with title "keyanchor" subtitle (item 1 of argv)'],
               [title, message])


def alert(title: str, message: str, critical: bool = False) -> None:
    kind = "critical" if critical else "warning"
    _osascript([f"display alert (item 1 of argv) message (item 2 of argv) as {kind} giving up after 600"],
               [title, message])


def _pair(path: str) -> Tuple[str, str]:
    """(file, its proof) for a selected file; selecting the proof itself means the file next to it."""
    path = os.path.abspath(path)
    if path.endswith(SUFFIX) and os.path.isfile(path[:-len(SUFFIX)]):
        return path[:-len(SUFFIX)], path
    return path, path + SUFFIX


@contextlib.contextmanager
def _dialog_askpass() -> Iterator[None]:
    """Without a terminal ssh-keygen cannot ask for the passphrase, so a macOS password dialog does. Touch ID,
    when on, wins: its environment (unlock.signing_env) replaces this one for the signature."""
    tool = shutil.which("osascript")
    if sys.stdin.isatty() or not tool:
        yield
        return
    dialog = ('text returned of (display dialog (item 1 of argv) default answer "" with hidden answer '
              'with title "keyanchor" with icon caution)')
    with tempfile.TemporaryDirectory() as tmp:
        askpass = os.path.join(tmp, "askpass")
        with open(askpass, "w", encoding="utf-8") as fh:
            fh.write(f"#!/bin/sh\nexec {shlex.quote(tool)} -e 'on run argv' -e {shlex.quote(dialog)} -e 'end run' \"$1\"\n")
        os.chmod(askpass, 0o700)
        saved = {name: os.environ.get(name) for name in ("SSH_ASKPASS", "SSH_ASKPASS_REQUIRE")}
        os.environ.update({"SSH_ASKPASS": askpass, "SSH_ASKPASS_REQUIRE": "force"})
        try:
            yield
        finally:
            for name, value in saved.items():
                if value is None:
                    os.environ.pop(name, None)
                else:
                    os.environ[name] = value


def _covering(store: Store, digests: Sequence[str]) -> Dict[str, str]:
    """sha256 → address of a countersignature in this store that covers it and has not failed (offline check:
    signatures and rules). One already in Bitcoin is preferred."""
    report = verify_store(store, None)
    found: Dict[str, str] = {}
    for address, status in report.countersigns.items():
        item = report.loaded[address]
        if status == REFUTED or item.problems:
            continue
        for entry in item.statement["items"]:
            digest = entry.get("sha256")
            if entry.get("kind") == "file" and digest in digests:
                if digest not in found or (setup._in_bitcoin(item) and not setup._in_bitcoin(report.loaded[found[digest]])):
                    found[digest] = address
    return found


def proof(store: Store, address: str) -> bytes:
    """A bundle with the key chain (bindings, rotations, revocations), the stored block headers and this one
    countersignature: the names and digests of other files you signed stay out of it."""
    keep = {a for a, item in store.load_all().items() if not item.problems and item.type != "countersign"}
    keep.add(address)
    with tempfile.TemporaryDirectory() as tmp:
        part = Store(tmp)
        os.makedirs(part.dir)
        for name in os.listdir(store.dir):
            if name[:64] in keep and name[64:65] == ".":
                shutil.copyfile(os.path.join(store.dir, name), os.path.join(part.dir, name))
        for name in store.header_names():
            os.makedirs(part.headers_dir, exist_ok=True)
            shutil.copyfile(os.path.join(store.headers_dir, name), os.path.join(part.headers_dir, name))
        return make_bundle(part)


def _is_proof(path: str) -> bool:
    try:
        with open(path, "rb") as fh:
            doc = json.loads(fh.read(1 << 20).decode("utf-8"))
        return isinstance(doc, dict) and str(doc.get("format", "")).startswith("keyanchor-bundle/")
    except (OSError, ValueError):
        return False


def _names(paths: Sequence[str]) -> str:
    return os.path.basename(paths[0]) if len(paths) == 1 else f"{len(paths)} files"


def sign(store_dir: str, files: Sequence[str]) -> int:
    try:
        return _sign(store_dir, files)
    except (*cli.HANDLED_ERRORS, OSError) as exc:
        message = f"{exc.strerror}: {exc.filename}" if isinstance(exc, OSError) and exc.filename else str(exc)
        render.say(sys.stderr, REFUTED, f"keyanchor: {message}")
        alert("Not signed", message)
        return 2


def _sign(store_dir: str, files: Sequence[str]) -> int:
    subjects: List[str] = []
    for path in files:
        subject = _pair(path)[0]
        if not os.path.isfile(subject):
            raise CliError(f"{os.path.basename(subject)} is not a file; keyanchor signs files, not folders")
        if subject not in subjects:
            subjects.append(subject)
    if not subjects:
        raise CliError("no file to sign")
    for subject in subjects:
        if os.path.lexists(subject + SUFFIX) and not _is_proof(subject + SUFFIX):
            raise CliError(f"{os.path.basename(subject)}{SUFFIX} exists and is not a keyanchor proof; nothing signed")
    store = Store(store_dir)
    if not setup._has_binding(store):
        raise CliError(f"no keyanchor proof in {_home(store_dir)}/; run `keyanchor finder on` in your project again")
    if setup._state(store) == "revoked":
        raise CliError("every post-quantum key in this proof is revoked: this identity has ended")
    key = setup._local_pq(store)
    if not key:
        raise CliError(f"none of the post-quantum keys in {_home(store_dir)}/ is in ~/.ssh; put it back with "
                       "`keyanchor restore`")
    digests = {subject: file_digest(subject)[0] for subject in subjects}
    earlier = _covering(store, list(digests.values()))
    new = [subject for subject in subjects if digests[subject] not in earlier]
    if new:
        with _dialog_askpass():
            cli.cmd_countersign(argparse.Namespace(dir=store_dir, pq=key, ref=None, history=None, file=new, repo=".",
                                                   no_stamp=True, hints=False))
    unstamped = [item.address for item in setup._valid(store) if item.ots is None]
    unsent = cli._stamp(store, unstamped) if unstamped else 0
    if len(new) < len(subjects):  # signed before: fetch what Bitcoin has by now
        cli._upgrade_all(store, loud=False)
    covering = _covering(store, list(digests.values()))
    if any(digest not in covering for digest in digests.values()):
        raise CliError("the new signature does not check out; run `keyanchor verify` in your project")
    for subject in subjects:
        unlock.write_checked(subject + SUFFIX, proof(store, covering[digests[subject]]))
        render.say(sys.stdout, None, f"proof: {_home(subject + SUFFIX)}")
    name = _names(subjects)
    if unsent:
        alert(f"Signed {name}, but not sent to Bitcoin",
              "The Bitcoin calendars did not answer (no internet?). Choose Sign with keyanchor again later: it sends "
              f"the signature and updates the {SUFFIX} proof.")
        return EXIT_CODES[UNVERIFIABLE]
    if all(setup._in_bitcoin(store.load(covering[digests[subject]])) for subject in subjects):
        render.say(sys.stdout, VERIFIED, f"{name}: signed and in Bitcoin")
        notify(f"✔ Signed {name}", f"In Bitcoin. Send the {SUFFIX} file along with it.")
    else:
        render.say(sys.stdout, PENDING, f"{name}: signed, waiting for Bitcoin (usually 1-3 hours)")
        notify(f"◷ Signed {name}", "Bitcoin confirms it in 1-3 hours. Then choose Sign with keyanchor again to "
                                   f"update the {SUFFIX} proof.")
    return 0


def _run_cli(argv: List[str]) -> Tuple[int, str, str]:
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = cli.main(argv)
    return code, out.getvalue(), err.getvalue()


def verify(files: Sequence[str]) -> int:
    if not files:
        raise CliError("no file to verify")
    statuses: List[str] = []
    for path in files:
        statuses.append(_verify_one(*_pair(path)))
    return EXIT_CODES[worst(*statuses)]


def _verify_one(subject: str, bundle: str) -> str:
    """`keyanchor verify --bundle <file>.keyanchor --file <file>`, shown on the Mac."""
    name = os.path.basename(subject)
    if not os.path.isfile(bundle):
        message = f"There is no {name}{SUFFIX} next to it. The signer makes it with Sign with keyanchor."
        render.say(sys.stderr, UNVERIFIABLE, f"{name}: {message}")
        alert(f"No keyanchor proof for {name}", message)
        return UNVERIFIABLE
    code, out, err = _run_cli(["verify", "--bundle", bundle, "--file", subject, "--format", "json"])
    try:
        doc = json.loads(out)
        overall, rows = doc["overall"], doc["rows"]
    except (ValueError, KeyError, TypeError):  # a usage error: no verdict, only the message
        message = err.strip().split("keyanchor: ", 1)[-1] or f"keyanchor verify stopped with exit code {code}"
        render.say(sys.stderr, UNVERIFIABLE, f"{name}: {message}")
        alert(f"Could not check {name}", message)
        return UNVERIFIABLE
    identities = [row["title"] for row in rows if row["kind"] == "Identity"]
    if len(identities) > 1:  # §10: one signer per proof; with several, nothing ties the file to one of them
        message = (f"The proof holds {len(identities)} identities, so it cannot show who signed {name}. "
                   "Do not rely on it; ask the signer for a new proof.")
        render.say(sys.stderr, UNVERIFIABLE, f"{name}: {message}")
        alert(f"? {name} is UNVERIFIABLE", message)
        return UNVERIFIABLE
    signer = identities[0] if identities else "the signer"
    checked = next((row for row in rows if row["kind"] == "Checked"), {"details": []})
    detail = checked["details"][0].split(" · ", 1)[-1] if checked["details"] else ""
    render.say(sys.stdout, overall, f"{name}: {overall}" + (f" · {detail}" if detail else ""))
    if overall == VERIFIED:
        notify(f"✔ {name} is verified", f"Signed by {signer} · {detail}")
    elif overall == PENDING:
        notify(f"◷ {name}: waiting for Bitcoin", f"The signature by {signer} is valid so far. Bitcoin confirms it in "
                                                 f"1-3 hours; then the signer updates the {SUFFIX} file.")
    else:
        problems = [f"{name if row['kind'] == 'Checked' else row['kind'] + ' ' + row['title']}: "
                    + ("; ".join(row["details"]) or row["status"]) for row in rows if row["status"] == overall]
        headline = render.HEADLINES[overall].split("  ", 1)[1]
        alert(f"{'✘' if overall == REFUTED else '?'} {name} is {overall.upper()}",
              headline[0].upper() + headline[1:] + ".\n\n" + "\n".join(problems)[:800], critical=overall == REFUTED)
    return overall
