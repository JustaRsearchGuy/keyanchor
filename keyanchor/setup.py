"""The guided setup: a first run that walks through onboarding, then a menu for everything after (status,
releases, bundles, backup, replacing and revoking the post-quantum key). Every step calls the same
commands people can type, with their `next:` hints turned off so only one next step is ever shown."""
from __future__ import annotations

import argparse
import glob
import os
import subprocess
import sys
import time
from typing import Callable, List, Optional

from . import __version__, cli, ots, render
from .cli import (DEFAULT_PQ_KEY, HANDLED_ERRORS, CliError, _home, _upgrade_all, cmd_backup, cmd_bundle,
                  cmd_countersign, cmd_init, cmd_revoke, cmd_rotate, cmd_verify)
from .prompt import Cancelled, ask, choose, confirm
from .ssh import SshError, parse_public_key
from .store import Loaded, Store
from .verify import PENDING, REFUTED, UNVERIFIABLE, VERIFIED, verify_store

AGAIN = "next: run `keyanchor` again in a few hours and choose Check my status"


def run(args: argparse.Namespace) -> int:
    render.show_banner(sys.stdout, __version__)
    # Started outside any project (no --dir, no .keyanchor/ here, not inside a git repository): open the
    # proof set up earlier. Inside another repository the user is about to set that one up instead.
    if not args.dir_given and not _has_binding(Store(args.dir)) and not _in_git_repo(os.getcwd()):
        remembered = _recall()
        if remembered and _has_binding(Store(remembered)):
            args.dir = remembered
    store = Store(args.dir)
    try:
        if not _has_binding(store):
            return _onboard(args, store)
        _remember(args.dir)
        return _menu(args, store)
    except (Cancelled, KeyboardInterrupt):
        print()
        render.say(sys.stdout, None, "cancelled")
        return 130


def _valid(store: Store) -> List[Loaded]:
    return [item for item in store.load_all().values() if not item.problems]


def _has_binding(store: Store) -> bool:
    return any(item.type == "binding" for item in _valid(store))


def _memory_file() -> str:
    """Where the guided setup remembers the user's proof folder (a local path, nothing else)."""
    base = os.environ.get("XDG_CONFIG_HOME") or os.path.join(os.path.expanduser("~"), ".config")
    return os.path.join(base, "keyanchor", "store")


def _remember(store_dir: str) -> None:
    """Best effort: the note only saves typing --dir later, so an unwritable config folder must not stop the menu."""
    folder = os.path.abspath(store_dir)
    if _recall() == folder:
        return
    path = _memory_file()
    try:
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(folder + "\n")
    except OSError:
        pass


def _recall() -> Optional[str]:
    try:
        with open(_memory_file(), encoding="utf-8") as fh:
            return fh.read().strip() or None
    except OSError:
        return None


def _in_git_repo(folder: str) -> bool:
    proc = subprocess.run(["git", "rev-parse", "--is-inside-work-tree"], cwd=folder, capture_output=True, text=True)
    return proc.returncode == 0 and proc.stdout.strip() == "true"


def _onboard(args: argparse.Namespace, store: Store) -> int:
    where = render.style(sys.stdout, "36", _home(os.path.abspath(args.dir)) + "/")
    lines = ["Links your existing GitHub SSH key to a new post-quantum key. A Bitcoin",
             "timestamp proves you chose it first, before quantum computers can forge keys.",
             "",
             render.style(sys.stdout, "2", "~2 min · saves to ") + where]
    # The proof belongs in a repository people can see; a first run elsewhere is usually a wrong folder.
    if os.path.exists(os.path.expanduser(DEFAULT_PQ_KEY)):
        lines.append(render.style(sys.stdout, "33", f"⚠ you already have {DEFAULT_PQ_KEY}: "
                                                    "run keyanchor in the project you set it up in"))
    if not _in_git_repo(os.path.dirname(os.path.abspath(args.dir))):
        lines.append(render.style(sys.stdout, "33", "⚠ not a git repository: run keyanchor inside the repository "
                                                    "you publish"))
    render.rail(sys.stdout, lines)
    print()
    if not confirm("Start?"):
        raise Cancelled()
    user = ""
    while not user:
        user = ask("Your GitHub username").lstrip("@")
    pq_path = os.path.expanduser(DEFAULT_PQ_KEY)
    existing = os.path.exists(pq_path) and confirm(f"Use your existing post-quantum key {DEFAULT_PQ_KEY}?")
    if os.path.exists(pq_path) and not existing:
        pq_path = _new_key_path()
    if not existing:
        render.say(sys.stdout, None, "a new post-quantum key is created; choose a passphrase you will not forget")
    print()
    cmd_init(argparse.Namespace(dir=args.dir, github=user, github_source="auto", classical=None,
                                pq=pq_path if existing else None, gen_pq=None if existing else pq_path,
                                comment=None, claim=None, no_stamp=False, banner=False, hints=False))
    _remember(args.dir)
    if not existing:
        print()
        if confirm("Back up the new key in your password manager now?", default=True):
            cmd_backup(argparse.Namespace(key=pq_path, manual=False))
    print()
    render.say(sys.stdout, PENDING, "done for now: Bitcoin confirms your link in a few hours")
    render.say(sys.stdout, None, "keep .keyanchor/ with your project (commit it) so anyone can verify you")
    render.say(sys.stdout, None, AGAIN)
    return 0


ACTIONS = ("Check my status", "Sign a release", "Make a release bundle", "Back up my key",
           "Replace my key", "Revoke my key", "Quit")
REVOKE, QUIT = 5, 6


def _menu(args: argparse.Namespace, store: Store) -> int:
    steps: List[Callable[[argparse.Namespace, Store], None]] = [_status, _sign, _bundle, _backup, _replace, _revoke]
    first = True
    while True:
        if not first:
            print()
        first = False
        _header(args, store)
        try:
            pick = choose("What do you want to do?", ACTIONS, danger=(REVOKE,), silent=(QUIT,))
        except Cancelled:  # q or Esc on the menu itself: just leave
            return 0
        if pick == QUIT:
            return 0
        print()
        try:
            steps[pick](args, store)
        except (Cancelled, KeyboardInterrupt):  # a step given up halfway: back to the menu, nothing written
            print()
            render.say(sys.stdout, None, "cancelled · back to the menu")
        except HANDLED_ERRORS as exc:
            render.say(sys.stderr, REFUTED, str(exc))
        except OSError as exc:
            render.say(sys.stderr, REFUTED, f"{exc.strerror}: {exc.filename}")


def _state(store: Store) -> str:
    """From local files only (no network): 'revoked', 'pending' (newest key not in Bitcoin yet) or 'anchored'."""
    valid = _valid(store)
    revoked = {item.statement["revokes"] for item in valid if item.type == "revocation"}
    holders = [item for item in valid if item.type in ("binding", "rotation")]
    active = [item for item in holders if item.address not in revoked]
    if holders and not active:
        return "revoked"
    newest = max(active, key=lambda item: int(item.statement.get("created_at", 0)))
    return "anchored" if _in_bitcoin(newest) else "pending"


def _in_bitcoin(item: Loaded) -> bool:
    if item.ots is None:
        return False
    try:
        return any(a.tag == ots.TAG_BITCOIN for _, a in ots.read_detached(item.ots).all_attestations())
    except ots.OtsError:
        return False


def _header(args: argparse.Namespace, store: Store) -> None:
    state = _state(store)
    count = len(store.addresses())
    label = {"pending": render.style(sys.stdout, "33", "◷ waiting for Bitcoin"),
             "anchored": render.style(sys.stdout, "32", "✔ in Bitcoin"),
             "revoked": render.style(sys.stdout, "31", "✘ key revoked")}[state]
    where = render.style(sys.stdout, "2", f"{_home(os.path.abspath(args.dir))}/ · {count} statement{'s' * (count != 1)} · ")
    render.rail(sys.stdout, [where + label])
    print()


def _status(args: argparse.Namespace, store: Store) -> None:
    # Set up or signed while offline: nothing reached a calendar, so nothing would ever arrive. Send it now.
    unstamped = [item.address for item in _valid(store) if item.ots is None]  # never stray or broken files
    if unstamped:
        cli._stamp(store, unstamped)
    fetched = _upgrade_all(store, loud=False)[2]
    if fetched:
        render.say(sys.stdout, VERIFIED, f"fetched {fetched} new Bitcoin proof{'s' * (fetched != 1)}; commit .keyanchor/")
    cmd_verify(argparse.Namespace(dir=args.dir, offline=False, explorer=ots.DEFAULT_EXPLORER, live_github=False,
                                  file=None, ref=None, repo=".", bundle=None, format="text", details=False,
                                  next_step=AGAIN))


def _git(folder: str, *argv: str) -> Optional[str]:
    proc = subprocess.run(["git", *argv], cwd=folder, capture_output=True, text=True)
    return proc.stdout.strip() if proc.returncode == 0 and proc.stdout.strip() else None


def _new_key_path() -> str:
    """Where a new private key goes. Any name or relative path lands under ~/.ssh (never the repository being
    published); a bare number is almost always a menu choice typed into the wrong question, so it is refused."""
    while True:
        answer = ask("Where to create the new key", f"{DEFAULT_PQ_KEY}_{time.strftime('%Y')}")
        if answer.isdigit():
            render.say(sys.stdout, REFUTED, f"{answer!r} looks like a menu number; type a file name, or Enter for the default")
            continue
        path = os.path.expanduser(answer)
        if not os.path.isabs(path):
            path = os.path.join(os.path.expanduser("~"), ".ssh", path)
        taken = [p for p in (path, path + ".pub") if os.path.exists(p)]
        if taken:
            render.say(sys.stdout, REFUTED, f"{_home(taken[0])} already exists; choose another name")
            continue
        return path


def _sign(args: argparse.Namespace, store: Store) -> None:
    pq = _current_pq(store)
    repo = os.path.dirname(os.path.abspath(args.dir))
    latest = _git(repo, "describe", "--tags", "--abbrev=0") or ""
    while True:
        ref = ask("Git tag to sign", latest, "- to skip" if latest else "Enter to skip")
        if ref in ("", "-"):
            ref = ""
            break
        commit = _git(repo, "rev-parse", "--verify", "--quiet", f"{ref}^{{commit}}")
        if not commit:
            render.say(sys.stdout, REFUTED, f"no tag or commit {ref!r} here, try again")
            continue
        earlier = _signed_commit(store, commit)
        if earlier:
            render.say(sys.stdout, None, f"{ref} is already signed ({earlier[:12]})")
            if not confirm("Sign it again?", default=False):
                ref = ""
        break
    files: List[str] = []
    while True:
        path = ask("File to sign", hint="Enter when done")
        if not path:
            break
        full = os.path.abspath(os.path.expanduser(path))
        if os.path.isfile(full):
            files.append(full)
            render.say(sys.stdout, VERIFIED, os.path.basename(full))
        else:
            render.say(sys.stdout, REFUTED, f"{path} not found, try again")
    if not ref and not files:
        render.say(sys.stdout, None, "nothing to sign")
        return
    cmd_countersign(argparse.Namespace(dir=args.dir, pq=pq, ref=[ref] if ref else None, file=files or None,
                                       repo=repo, no_stamp=False, hints=False))
    render.say(sys.stdout, None, "next: once Check my status shows it in Bitcoin, choose Make a release bundle")


def _signed_commit(store: Store, commit: str) -> Optional[str]:
    """Address of a release signature that already covers this commit and has not failed verification.
    A refuted one (bad signature, signer not in force) does not count: signing again is the fix."""
    candidates = [item.address for item in _valid(store) if item.type == "countersign"
                  and any(part.get("commit") == commit for part in item.statement["items"])]
    if not candidates:
        return None
    report = verify_store(store, None)  # offline: signatures and rules only, Bitcoin is not needed here
    return next((address for address in candidates if report.countersigns.get(address) != REFUTED), None)


def _bundle(args: argparse.Namespace, store: Store) -> None:
    signed = [item for item in _valid(store) if item.type == "countersign"]
    if not signed:
        render.say(sys.stdout, None, "nothing to bundle yet: choose Sign a release first")
        return
    if not all(_in_bitcoin(item) for item in signed):
        render.say(sys.stdout, UNVERIFIABLE, "a signed release is not in Bitcoin yet: downloaders would see ◷ waiting")
        if not confirm("Make the bundle anyway?", default=False):
            return
    project = os.path.dirname(os.path.abspath(args.dir))  # next to .keyanchor/, wherever keyanchor was started
    output = ask("Bundle file", _home(os.path.join(project, "keyanchor-bundle.json")))
    output = os.path.expanduser(output)
    cmd_bundle(argparse.Namespace(dir=args.dir, output=output if os.path.isabs(output) else os.path.join(project, output)))


def _backup(args: argparse.Namespace, store: Store) -> None:
    cmd_backup(argparse.Namespace(key=_current_pq(store), manual=False))


def _replace(args: argparse.Namespace, store: Store) -> None:
    old = _current_pq(store)
    if _state(store) == "pending":  # verifiers reject a rotation anchored in the same block as its predecessor
        render.say(sys.stdout, UNVERIFIABLE, "your current key is not in Bitcoin yet; replacing it now can land in "
                                             "the same block, and verifiers then reject the replacement")
        render.say(sys.stdout, None, "best: wait until Check my status shows ✔ (usually 1-3 hours)")
        if not confirm("Replace it anyway?", default=False):
            return
    new = _new_key_path()
    render.say(sys.stdout, None, "the old key signs the hand-over, then you choose a passphrase for the new one")
    cmd_rotate(argparse.Namespace(dir=args.dir, old_pq=old, new_pq=None, gen_pq=new, comment=None, no_stamp=False,
                                  hints=False))
    print()
    if confirm("Back up the new key in your password manager now?", default=True):
        cmd_backup(argparse.Namespace(key=new, manual=False))


def _revoke(args: argparse.Namespace, store: Store) -> None:
    pq = _current_pq(store)
    reason = ("compromised", "retired")[choose("Why?", ("It was stolen or leaked", "I no longer use it"))]
    render.say(sys.stdout, UNVERIFIABLE, f"{_home(pq)} stops counting from the Bitcoin block of this revocation; "
                                         "it cannot be undone")
    if not confirm("Revoke it now?", default=False):
        render.say(sys.stdout, None, "not revoked")
        return
    cmd_revoke(argparse.Namespace(dir=args.dir, pq=pq, reason=reason, no_stamp=False, hints=False))


def _current_pq(store: Store) -> str:
    """The newest post-quantum key of this store whose private half is in ~/.ssh; asked for when not found."""
    if _state(store) == "revoked":
        raise CliError("every post-quantum key in this store is revoked: this identity has ended")
    valid = _valid(store)
    revoked = {item.statement["revokes"] for item in valid if item.type == "revocation"}
    holders = sorted((item for item in valid if item.type in ("binding", "rotation") and item.address not in revoked),
                     key=lambda item: int(item.statement.get("created_at", 0)))
    local = {}
    for pub in glob.glob(os.path.join(os.path.expanduser("~"), ".ssh", "*.pub")):
        try:
            with open(pub, encoding="ascii") as fh:
                local[parse_public_key(fh.read())] = pub[:-4]
        except (OSError, UnicodeDecodeError, SshError):
            continue
    for item in reversed(holders):
        path = local.get(item.statement["pq_key"])
        if path and os.path.exists(path):
            render.say(sys.stdout, None, f"using your post-quantum key {_home(path)}")
            return path
    path = os.path.expanduser(ask("Path to your post-quantum private key", hint="restore it from your backup first"))
    if not path:
        raise CliError("no post-quantum key given")
    return path
