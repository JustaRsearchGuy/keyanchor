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

from . import __version__, automation, cli, finder, ots, render, unlock
from .cli import (DEFAULT_PQ_KEY, HANDLED_ERRORS, CliError, _home, _upgrade_all, cmd_backup, cmd_bundle,
                  cmd_countersign, cmd_finder, cmd_init, cmd_revoke, cmd_rotate, cmd_unlock, cmd_verify)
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
    return os.path.join(unlock.config_dir(), "store")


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
    cmd_init(argparse.Namespace(dir=args.dir, github=user, forge=None, github_source="auto", classical=None,
                                pq=pq_path if existing else None, gen_pq=None if existing else pq_path,
                                comment=None, claim=None, no_stamp=False, banner=False, hints=False))
    _remember(args.dir)
    if not existing:
        print()
        _offer_backup(pq_path)
        if unlock.helper() and confirm("Sign with Touch ID instead of typing the passphrase?", default=True):
            try:
                cmd_unlock(argparse.Namespace(key=pq_path, action="on"))
            except HANDLED_ERRORS as exc:  # the binding is done; Touch ID can be turned on later
                render.say(sys.stderr, UNVERIFIABLE, f"Touch ID not turned on: {exc}")
                render.say(sys.stdout, None, "later: `keyanchor` → Touch ID unlock")
    _offer_automation(args)
    print()
    render.say(sys.stdout, PENDING, "done for now: Bitcoin confirms your link in a few hours")
    render.say(sys.stdout, None, "keep .keyanchor/ with your project (commit it) so anyone can verify you")
    render.say(sys.stdout, None, AGAIN)
    return 0


ACTIONS = ("Check my status", "Sign a release", "Make a release bundle", "Back up my key",
           "Replace my key", "Revoke my key")
REVOKE = 5


def _menu(args: argparse.Namespace, store: Store) -> int:
    steps: List[Callable[[argparse.Namespace, Store], None]] = [_status, _sign, _bundle, _backup, _replace, _revoke]
    first = True
    while True:
        if not first:
            print()
        first = False
        _header(args, store)
        actions, handlers = list(ACTIONS), list(steps)
        touch = _touch_key(store)
        if touch:  # macOS with the helper only, last before Quit, so every other number is the same everywhere
            actions.append(f"Touch ID unlock ({'on' if unlock.is_on(touch) else 'off'})")
            handlers.append(_touch_id)
            actions.append(f"Finder right-click ({'on' if finder.is_on() else 'off'})")
            handlers.append(_finder)
        repo = automation.find(args.dir)
        if repo:  # only where keyanchor can write the files: a GitHub or GitLab origin, after the Mac items
            actions.append(f"{repo.kind} automation ({'on' if automation.present(repo) else 'off'})")
            handlers.append(_automation)
        actions.append("Quit")
        try:
            pick = choose("What do you want to do?", actions, danger=(REVOKE,), silent=(len(handlers),))
        except Cancelled:  # q or Esc on the menu itself: just leave
            return 0
        if pick == len(handlers):
            return 0
        print()
        try:
            handlers[pick](args, store)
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
    key = _local_pq(store) if state != "revoked" else None
    touch = render.style(sys.stdout, "2", " · Touch ID on") if key and unlock.is_on(key) else ""
    render.rail(sys.stdout, [where + label + touch])
    print()


def _status(args: argparse.Namespace, store: Store) -> None:
    # Set up or signed while offline: nothing reached a calendar, so nothing would ever arrive. Send it now.
    unstamped = [item.address for item in _valid(store) if item.ots is None]  # never stray or broken files
    if unstamped:
        cli._stamp(store, unstamped)
    fetched = _upgrade_all(store, loud=False)[2]
    if fetched:
        render.say(sys.stdout, VERIFIED, f"fetched {fetched} new Bitcoin proof{'s' * (fetched != 1)}; commit .keyanchor/")
    cmd_verify(argparse.Namespace(dir=args.dir, offline=False, explorer=None, live_github=False,
                                  file=None, ref=None, history=None, repo=".", bundle=None, format="text", details=False,
                                  next_step=AGAIN, no_fetch=True))  # the calendars were asked just above
    touch = _touch_key(store)
    if touch:  # local to this Mac, so never part of `verify`, which is only about the proof
        render.say(sys.stdout, None, f"this Mac: Touch ID {'on' if unlock.is_on(touch) else 'off'}")


def _touch_key(store: Store) -> Optional[str]:
    """The local key Touch ID can apply to, or None where Touch ID is not offered (no helper, no key, revoked)."""
    if unlock.helper() is None or _state(store) == "revoked":
        return None
    return _local_pq(store)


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
    ref = ""
    in_git = _git(repo, "rev-parse", "--is-inside-work-tree") == "true"
    if not in_git:
        render.say(sys.stdout, None, f"{_home(repo)} is not a Git repository: no tags to sign, release files only")
    latest = (_git(repo, "describe", "--tags", "--abbrev=0") or "") if in_git else ""
    while in_git:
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
        render.say(sys.stdout, None, "nothing signed: no tag or file was chosen")
        return
    cmd_countersign(argparse.Namespace(dir=args.dir, pq=pq, ref=[ref] if ref else None, history=None,
                                       file=files or None, repo=repo, no_stamp=False, hints=False))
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
    cmd_bundle(argparse.Namespace(dir=args.dir, output=output if os.path.isabs(output) else os.path.join(project, output),
                                  v1=False))


def _backup(args: argparse.Namespace, store: Store) -> None:
    _back_up(_current_pq(store))


BACKUP_WAYS = ("Copy the key text, to paste into any password manager",
               "Save a copy to a folder or USB stick",
               "Show the key file, with the steps")


def _back_up(key: str) -> None:
    """Where the backup goes is the user's choice; the same for every password manager (1Password's own
    upload only via `backup --1password`)."""
    pick = choose("Where should the backup go?", BACKUP_WAYS)
    folder = None
    while pick == 1 and not folder:
        folder = os.path.expanduser(ask("Folder", hint="USB stick or other disk, e.g. /Volumes/USB"))
        if folder and not os.path.isdir(folder):
            render.say(sys.stdout, REFUTED, f"no folder {folder}, try again")
            folder = None
        elif folder and os.path.lexists(os.path.join(folder, os.path.basename(key))):
            render.say(sys.stdout, REFUTED, f"{os.path.basename(key)} is already in {folder}; pick another folder")
            folder = None
    cmd_backup(argparse.Namespace(key=key, onepassword=False, copy=pick == 0, to=folder))


def _offer_backup(key: str) -> None:
    """Right after a new key is signed in: a backup given up or failed must not skip the steps after it."""
    if not confirm("Back up the new key now?", default=True):
        return
    try:
        _back_up(key)
    except (Cancelled, *HANDLED_ERRORS) as exc:
        render.say(sys.stdout, UNVERIFIABLE, "no backup made" + (f": {exc}" if str(exc) else ""))
        render.say(sys.stdout, None, "later: `keyanchor` → Back up my key")


def _touch_id(args: argparse.Namespace, store: Store) -> None:
    key = _current_pq(store)
    if not unlock.is_on(key):
        cmd_unlock(argparse.Namespace(key=key, action="on"))
        return
    render.say(sys.stdout, None, "turning it off: the key gets a passphrase you choose, and signing asks for it again")
    if not confirm("Turn Touch ID off?", default=False):
        render.say(sys.stdout, None, "Touch ID stays on")
        return
    cmd_unlock(argparse.Namespace(key=key, action="off"))


def _finder(args: argparse.Namespace, store: Store) -> None:
    """Sign with keyanchor and Verify with keyanchor in Finder, signing into this proof."""
    if not finder.is_on():
        cmd_finder(argparse.Namespace(action="on", files=[], dir=args.dir, dir_given=True))
        return
    if not confirm("Remove Sign with keyanchor and Verify with keyanchor from Finder?", default=False):
        render.say(sys.stdout, None, "the Finder actions stay")
        return
    cmd_finder(argparse.Namespace(action="off", files=[], dir=args.dir, dir_given=True))


GITHUB_WAYS = ("Yes: finished proofs come as a pull request you review and merge",
               "Yes: finished proofs are committed directly (the workflow gets write access to your code)",
               "No, not now")


def _offer_automation(args: argparse.Namespace) -> None:
    """Asked once in the first run, only where keyanchor can write the files; the menu has it for later. Given
    up or failed, it must not hide the steps after it: the binding is already done."""
    repo = automation.find(args.dir)
    if not repo:
        return
    print()
    try:
        _add_automation(repo)
        return
    except (Cancelled, KeyboardInterrupt):
        print()
    except OSError as exc:
        render.say(sys.stderr, REFUTED, f"{exc.strerror}: {exc.filename}")
    render.say(sys.stdout, None, f"later: `keyanchor` → {repo.kind} automation")


def _automation(args: argparse.Namespace, store: Store) -> None:
    repo = automation.find(args.dir)
    if repo:
        _add_automation(repo)


def _add_automation(repo: automation.Repo) -> None:
    """Writes the workflows (GitHub) or .gitlab-ci.yml (GitLab), pinned to this keyanchor; never replaces a file
    without asking. Then the steps only the user can do on the host."""
    if repo.kind == automation.GITHUB:
        pick = choose("Add GitHub workflows? They check every push and collect finished Bitcoin proofs", GITHUB_WAYS)
        if pick == len(GITHUB_WAYS) - 1:
            render.say(sys.stdout, None, "no workflows added")
            return
        auto_commit = pick == 1
    else:
        if not confirm(f"Add {automation.GITLAB_CI}? It collects finished Bitcoin proofs every 4 hours and commits them"):
            render.say(sys.stdout, None, f"no {automation.GITLAB_CI} added")
            return
        auto_commit = True
    files = automation.files_for(repo, __version__, auto_commit)
    written, kept = automation.write(repo, files, lambda path: confirm(f"{path} already exists. Replace it?",
                                                                       default=False))
    for path, _ in files:
        if path in written:
            render.say(sys.stdout, VERIFIED, f"wrote {path} (keyanchor {__version__})")
        elif path in kept:
            render.say(sys.stdout, None, f"kept your {path}; the keyanchor version is in the guide")
        else:
            render.say(sys.stdout, None, f"{path} is already up to date")
    if repo.kind == automation.GITHUB:
        _github_steps(repo, auto_commit)
    else:
        _gitlab_steps(repo)


def _github_steps(repo: automation.Repo, auto_commit: bool) -> None:
    base = f"https://github.com/{repo.slug}" if repo.slug.count("/") == 1 else ""
    if auto_commit:
        render.say(sys.stdout, None, "finished proofs are committed by github-actions[bot]; a protected branch must "
                                     "allow GitHub Actions to push")
    else:
        render.say(sys.stdout, None, "once: Settings → Actions → General → Workflow permissions → tick \"Allow GitHub "
                                     "Actions to create and approve pull requests\""
                                     + (f" ({base}/settings/actions)" if base else ""))
    if base:
        render.say(sys.stdout, None, "badge for your README:")
        print(f"  [![keyanchor]({base}/actions/workflows/keyanchor.yml/badge.svg)]"
              f"({base}/actions/workflows/keyanchor.yml)")
    render.say(sys.stdout, None, "next: commit .github/workflows/ and push")


def _gitlab_steps(repo: automation.Repo) -> None:
    """The schedule and the token are settings keyanchor cannot make: print them as numbered steps."""
    base = f"https://{repo.host}/{repo.slug}/-" if repo.slug else ""
    steps = [
        "Settings → Access tokens: add a project access token, role Maintainer, scope write_repository"
        + (f" ({base}/settings/access_tokens)" if base else ""),
        "Settings → CI/CD → Variables: add that token as KEYANCHOR_TOKEN, masked"
        + (f" ({base}/settings/ci_cd)" if base else ""),
        f"Build → Pipeline schedules → New schedule: \"{automation.SCHEDULE}\" (every 4 hours), your default branch"
        + (f" ({base}/pipeline_schedules)" if base else ""),
        f"commit {automation.GITLAB_CI} and push",
    ]
    render.say(sys.stdout, None, "then, in GitLab (keyanchor cannot do these for you):")
    for number, step in enumerate(steps, 1):
        print(f"  {number}. {step}")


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
    _offer_backup(new)
    if unlock.helper() and confirm("Sign with Touch ID for the new key too?", default=unlock.is_on(old)):
        try:
            cmd_unlock(argparse.Namespace(key=new, action="on"))
        except HANDLED_ERRORS as exc:  # the replacement is done; Touch ID can be turned on later
            render.say(sys.stderr, UNVERIFIABLE, f"Touch ID not turned on: {exc}")
            render.say(sys.stdout, None, "later: `keyanchor` → Touch ID unlock")


def _revoke(args: argparse.Namespace, store: Store) -> None:
    pq = _current_pq(store)
    reason = ("compromised", "retired")[choose("Why?", ("It was stolen or leaked", "I no longer use it"))]
    render.say(sys.stdout, UNVERIFIABLE, f"{_home(pq)} stops counting from the Bitcoin block of this revocation; "
                                         "it cannot be undone")
    if not confirm("Revoke it now?", default=False):
        render.say(sys.stdout, None, "not revoked")
        return
    cmd_revoke(argparse.Namespace(dir=args.dir, pq=pq, reason=reason, no_stamp=False, hints=False))


def _local_pq(store: Store) -> Optional[str]:
    """The newest post-quantum key of this store whose private half is in ~/.ssh, or None. Prints nothing."""
    valid = _valid(store)
    revoked = {item.statement["revokes"] for item in valid if item.type == "revocation"}
    holders = sorted((item for item in valid if item.type in ("binding", "rotation") and item.address not in revoked),
                     key=lambda item: int(item.statement.get("created_at", 0)))
    local = {}
    for pub in glob.glob(os.path.join(os.path.expanduser("~"), ".ssh", "*.pub")):
        try:
            with open(pub, encoding="utf-8", errors="replace") as fh:  # comments may be non-ASCII
                local[parse_public_key(fh.read())] = pub[:-4]
        except (OSError, SshError):
            continue
    for item in reversed(holders):
        path = local.get(item.statement["pq_key"])
        if path and os.path.exists(path):
            return path
    return None


def _current_pq(store: Store) -> str:
    """The newest post-quantum key of this store whose private half is in ~/.ssh; asked for when not found."""
    if _state(store) == "revoked":
        raise CliError("every post-quantum key in this store is revoked: this identity has ended")
    path = _local_pq(store)
    if path:
        render.say(sys.stdout, None, f"using your post-quantum key {_home(path)}")
        return path
    path = os.path.expanduser(ask("Path to your post-quantum private key", hint="restore it from your backup first"))
    if not path:
        raise CliError("no post-quantum key given")
    return path
