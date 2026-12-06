"""keyanchor command line."""
from __future__ import annotations

import argparse
import os
import shutil
import subprocess
import sys
import tempfile
import time
from typing import Dict, List, Optional, Tuple
from urllib.parse import urlsplit

from . import __version__, keys, ots, render
from .canon import canonical
from .github import GithubError, fetch_keys
from .gitmanifest import GitError, file_digest, tree_manifest
from .ssh import (CLASSICAL_KEY_TYPES, EXPERIMENTAL_PQ_KEY_TYPE, PQ_KEY_TYPES, SshError, generate_pq_key, key_type,
                  public_key_of, sign)
from .ssh import verify as ssh_verify
from .store import MAX_BUNDLE, SCHEMA, Store, make_bundle, namespace, unpack_bundle
from .verify import (EXIT_CODES, PENDING, REFUTED, UNVERIFIABLE, VERIFIED, Report, check_subjects, format_report,
                     verify_store, worst)


class CliError(Exception):
    pass


HANDLED_ERRORS = (CliError, SshError, GithubError, GitError, ots.OtsError, FileExistsError, ValueError)


def cmd_setup(args: argparse.Namespace) -> int:
    from .setup import run  # the wizard builds on the commands below
    return run(args)


def cmd_completions(args: argparse.Namespace) -> int:
    from .completions import script
    print(script(build_parser(), args.shell), end="")
    return 0


def _open_store(path: str) -> Store:
    """Open an existing store; an empty or missing one is a usage error, never a silent success."""
    store = Store(path)
    if not store.addresses():
        raise CliError(f"no keyanchor statements in {store.dir}/; "
                       "run inside the project that holds .keyanchor/ or pass --dir")
    return store


def _pq_key(path: str) -> str:
    public = public_key_of(path)
    if key_type(public) == EXPERIMENTAL_PQ_KEY_TYPE:
        raise CliError(f"{path} is an experimental pre-10.6 post-quantum key that OpenSSH 10.6+ rejects; "
                       f"make a new one with OpenSSH >= 10.6 (macOS: `brew install openssh`)")
    if key_type(public) not in PQ_KEY_TYPES:
        raise CliError(f"{path}: {key_type(public)} is not a post-quantum key type")
    return public


def _signed(statement: dict, signers: Dict[str, str], agents: Optional[Dict[str, str]] = None) -> Dict[str, bytes]:
    """Sign the canonical bytes once per role and check each signature before anything is written."""
    raw = canonical(statement)
    ns = namespace(statement["type"])
    sigs: Dict[str, bytes] = {}
    for role, key_path in signers.items():
        sig = sign(key_path, ns, raw, agent=(agents or {}).get(role))
        if not ssh_verify(public_key_of(key_path), ns, raw, sig):
            raise CliError(f"{role} signature by {key_path} did not verify")
        sigs[role] = sig
    return sigs


SIGNED_BY = {
    "binding": "classical + post-quantum key",
    "rotation": "old + new post-quantum key",
    "revocation": "the revoked key",
    "countersign": "post-quantum key",
}
NEXT_AFTER_STAMP = "next: commit .keyanchor/ · `keyanchor upgrade` in a few hours"


def _write_and_stamp(store: Store, statement: dict, signers: Dict[str, str], no_stamp: bool,
                     agents: Optional[Dict[str, str]] = None, hints: bool = True) -> str:
    """hints=False: the guided setup prints its own single next step."""
    address = store.write(statement, _signed(statement, signers, agents))
    render.say(sys.stdout, VERIFIED, f"signed {statement['type']} {address[:12]} · {SIGNED_BY[statement['type']]}")
    if not no_stamp and _stamp(store, [address]):
        raise CliError("signed but not timestamped; run `keyanchor stamp` later")
    render.say(sys.stdout, None, f"saved {_home(os.path.join(store.dir, address[:12]))}…")
    if hints and not no_stamp:
        render.say(sys.stdout, None, NEXT_AFTER_STAMP)
    return address


def _home(path: str) -> str:
    home = os.path.expanduser("~")
    return "~" + path[len(home):] if path.startswith(home + os.sep) else path


DEFAULT_PQ_KEY = "~/.ssh/id_mldsa44_ed25519"


def _key_saved(path: str, hints: bool = True) -> None:
    """After generating a post-quantum key: where it is, and the one command that backs it up."""
    full = os.path.abspath(os.path.expanduser(path))
    render.say(sys.stdout, VERIFIED, f"new post-quantum key {_home(full)}")
    if hints:
        backup = "keyanchor backup" if full == os.path.expanduser(DEFAULT_PQ_KEY) else f"keyanchor backup --key {_home(full)}"
        render.say(sys.stdout, None, f"next: `{backup}`; without a copy you can never rotate or revoke")


def _stamp(store: Store, addresses: List[str]) -> int:
    """Stamp each address independently; return how many failed."""
    failed = 0
    total = len(ots.DEFAULT_CALENDARS)
    for address in addresses:
        try:
            proof, errors = ots.stamp(bytes.fromhex(address))
        except ots.OtsError as exc:
            render.say(sys.stderr, REFUTED, f"{address[:12]} not timestamped: {exc}")
            failed += 1
            continue
        store.write_ots(address, ots.write_detached(proof))
        render.say(sys.stdout, PENDING, f"timestamped · {total - len(errors)}/{total} Bitcoin calendars")
    return failed


def _find_holder(store: Store, pq_public: str) -> str:
    holders = [
        item for item in store.load_all().values()
        if not item.problems and item.type in ("binding", "rotation") and item.statement.get("pq_key") == pq_public
    ]
    if not holders:
        raise CliError("no binding or rotation in this store holds that PQ key")
    holders.sort(key=lambda item: int(item.statement.get("created_at", 0)))
    return holders[-1].address


def cmd_init(args: argparse.Namespace) -> int:
    if args.banner:
        render.show_banner(sys.stdout, __version__)
    if not args.pq and not args.gen_pq:
        raise CliError("give --pq KEY or --gen-pq PATH")
    if not args.classical and not args.github:
        raise CliError("give --github USER to find your key automatically, or --classical KEY")
    published = _github_published(args) if args.github else []  # fail before creating a key
    with tempfile.TemporaryDirectory() as tmp:
        agents: Dict[str, str] = {}
        prompt: Optional[str] = None  # what the user must do while the classical key signs
        if args.classical:
            classical, classical_path = public_key_of(args.classical), args.classical
        else:
            chosen = _pick_github_key(args.github, published)
            classical = chosen.public
            render.say(sys.stdout, VERIFIED, f"found your GitHub key {render.describe_key(classical)} in {chosen.source}")
            hardware = key_type(classical).startswith("sk-")  # YubiKey or other FIDO2 key: touch to sign
            if chosen.source in keys.APPROVING_AGENTS:
                prompt = f"approve the signature in {chosen.source}"
            elif not hardware:
                render.say(sys.stdout, None, "tip: keep this key in a password manager's SSH agent or on a YubiKey "
                                             "to approve each signature")
            if chosen.agent:  # sign through the agent holding it; ssh-keygen only needs the public half on disk
                classical_path = os.path.join(tmp, "classical.pub")
                with open(classical_path, "w", encoding="ascii") as fh:
                    fh.write(classical + "\n")
                agents["classical"] = chosen.agent
            else:
                classical_path = chosen.private or ""
        if key_type(classical) not in CLASSICAL_KEY_TYPES:
            raise CliError(f"{key_type(classical)} is not a supported classical key type")
        identity = _identity(args.github, classical, published) if args.github else None
        if args.gen_pq:
            generate_pq_key(args.gen_pq, comment=args.comment or "keyanchor")
            args.pq = args.gen_pq
        pq = _pq_key(args.pq)
        statement: dict = {
            "schema": SCHEMA,
            "type": "binding",
            "created_at": int(time.time()),
            "classical_key": classical,
            "pq_key": pq,
        }
        if identity:
            statement["identity"] = identity
        claims = {}
        for claim in args.claim or []:
            name, sep, value = claim.partition("=")
            if not sep or not name:
                raise CliError(f"--claim needs NAME=VALUE, got {claim!r}")
            claims[name] = value
        if claims:
            statement["claims"] = claims
        if key_type(classical).startswith("sk-"):
            prompt = "touch your security key (YubiKey) when it blinks"
        if prompt:
            render.say(sys.stdout, None, prompt)
        _write_and_stamp(Store(args.dir), statement, {"classical": classical_path, "pq": args.pq}, args.no_stamp, agents,
                         args.hints)
    if args.gen_pq:
        _key_saved(args.gen_pq, args.hints)
    return 0


def _github_published(args: argparse.Namespace) -> List[keys.GithubKeys]:
    sources = ["signing", "auth"] if args.github_source == "auto" else [args.github_source]
    return [keys.GithubKeys(source, *fetch_keys(args.github, source)) for source in sources]


def _identity(user: str, classical: str, published: List[keys.GithubKeys]) -> dict:
    for entry in published:
        if classical in entry.keys:
            if entry.source == "auth":
                render.say(sys.stderr, UNVERIFIABLE, "GitHub has this as a login key; a signing key is stronger")
            return {"github": {"user": user, "source": entry.source, "url": entry.url,
                               "fetched_at": int(time.time()), "keys": entry.keys}}
    raise CliError(f"this key is not published on GitHub for @{user}")


def _pick_github_key(user: str, published: List[keys.GithubKeys]) -> keys.LocalKey:
    local = keys.discover()
    hits, _ = keys.match(local, published)
    if len({hit.public for hit in hits}) == 1:
        return hits[0]
    role = {"signing": "commit-signing key", "auth": "login key"}
    lines = []
    if hits:
        lines.append(f"several of your keys are published on GitHub for @{user}; choose one with --classical:")
        lines += [f"  {render.describe_key(hit.public)}  ({hit.source})" for hit in hits]
    else:
        lines.append(f"none of your keys is published on GitHub for @{user}")
        shown = {}
        for entry in published:
            for public in entry.keys:
                shown.setdefault(public, role[entry.source])
        lines += [f"  GitHub has  {render.describe_key(p)}  ({r})" for p, r in shown.items()] or ["  GitHub has  no keys"]
        lines += [f"  you have    {render.describe_key(k.public)}  ({k.source})" for k in local] or ["  you have    no keys"]
        lines.append("  fix: add one of your keys at https://github.com/settings/keys (as a Signing Key), or pass --classical")
    raise CliError("\n".join(lines))


def cmd_rotate(args: argparse.Namespace) -> int:
    store = _open_store(args.dir)
    old = _pq_key(args.old_pq)
    if args.gen_pq:
        generate_pq_key(args.gen_pq, comment=args.comment or "keyanchor")
        args.new_pq = args.gen_pq
    if not args.new_pq:
        raise CliError("give --new-pq KEY or --gen-pq PATH")
    new = _pq_key(args.new_pq)
    if new == old:
        raise CliError("new PQ key equals the old one")
    statement = {
        "schema": SCHEMA, "type": "rotation", "created_at": int(time.time()),
        "predecessor": _find_holder(store, old), "pq_key": new,
    }
    _write_and_stamp(store, statement, {"predecessor": args.old_pq, "self": args.new_pq}, args.no_stamp, hints=args.hints)
    if args.gen_pq:
        _key_saved(args.gen_pq, args.hints)
    return 0


def cmd_revoke(args: argparse.Namespace) -> int:
    store = _open_store(args.dir)
    statement = {
        "schema": SCHEMA, "type": "revocation", "created_at": int(time.time()),
        "revokes": _find_holder(store, _pq_key(args.pq)), "reason": args.reason,
    }
    _write_and_stamp(store, statement, {"authority": args.pq}, args.no_stamp, hints=args.hints)
    return 0


def cmd_countersign(args: argparse.Namespace) -> int:
    store = _open_store(args.dir)
    items: List[dict] = []
    for ref in args.ref or []:
        commit, tree_sha256, count = tree_manifest(args.repo, ref)
        items.append({"kind": "git-tree", "ref": ref, "commit": commit, "tree_sha256": tree_sha256, "files": count})
    for path in args.file or []:
        digest, size = file_digest(path)
        # Base name only: a local path would leak the signer's directory layout into a public record.
        items.append({"kind": "file", "name": os.path.basename(path), "sha256": digest, "size": size})
    if not items:
        raise CliError("nothing to countersign: give --ref and/or --file")
    statement = {
        "schema": SCHEMA, "type": "countersign", "created_at": int(time.time()),
        "signer": _find_holder(store, _pq_key(args.pq)), "items": items,
    }
    _write_and_stamp(store, statement, {"signer": args.pq}, args.no_stamp, hints=args.hints)
    return 0


def cmd_stamp(args: argparse.Namespace) -> int:
    store = _open_store(args.dir)
    todo = [a for a, item in store.load_all().items() if item.ots is None and not item.problems]
    if not todo:
        render.say(sys.stdout, VERIFIED, "every statement already has a timestamp")
    return EXIT_CODES["unverifiable"] if _stamp(store, todo) else 0


def _upgrade_all(store: Store, loud: bool) -> Tuple[int, int, int]:
    """Fetch Bitcoin proofs where calendars have them. Returns (anchored, still pending, newly anchored now)."""
    still_pending = anchored = fetched = 0
    for address, item in store.load_all().items():
        if item.ots is None:
            if loud:
                render.say(sys.stdout, PENDING, f"{address[:12]} has no timestamp yet; run `keyanchor stamp`")
            still_pending += 1
            continue
        try:
            proof = ots.read_detached(item.ots)
        except ots.OtsError as exc:
            render.say(sys.stderr, REFUTED, f"{address[:12]} timestamp unreadable: {exc}")
            still_pending += 1
            continue
        if any(a.tag == ots.TAG_BITCOIN for _, a in proof.all_attestations()):
            anchored += 1  # complete; leftover calendar promises add nothing
            continue
        upgraded, _ = ots.upgrade(proof)  # one calendar failing is normal; the others answer
        if upgraded:
            store.write_ots(address, ots.write_detached(proof))
            height = min(a.height() for _, a in proof.all_attestations() if a.tag == ots.TAG_BITCOIN)
            if loud:
                render.say(sys.stdout, VERIFIED, f"{address[:12]} anchored in Bitcoin block {height:,}")
            anchored += 1
            fetched += 1
        else:
            still_pending += 1
            if loud:
                render.say(sys.stdout, PENDING, f"{address[:12]} still waiting for Bitcoin")
    return anchored, still_pending, fetched


def cmd_upgrade(args: argparse.Namespace) -> int:
    store = _open_store(args.dir)
    _, still_pending, _ = _upgrade_all(store, loud=True)
    if still_pending:
        render.say(sys.stdout, None, "next: run `keyanchor upgrade` again later")
        return EXIT_CODES["pending"]
    # Celebrate only what `verify` accepts: signatures, key types and the Bitcoin block headers themselves.
    report = _verify_online(store, ots.DEFAULT_EXPLORER)
    safe = render.quantum_safe(report)
    if safe:
        print(render.panel(safe, render.use_color(sys.stdout), render.use_unicode(sys.stdout)))
    else:
        render.say(sys.stdout, report.overall,
                   f"all Bitcoin proofs fetched, but verification says {report.overall}: run `keyanchor verify`")
    render.say(sys.stdout, None, "next: commit .keyanchor/")
    return 0


def cmd_backup(args: argparse.Namespace) -> int:
    """Copy the post-quantum key into a password manager; no manager's SSH agent can hold it yet."""
    path = os.path.abspath(os.path.expanduser(args.key))
    if not os.path.isfile(path):
        raise CliError(f"no key at {_home(path)}; pass --key PATH")
    title = f"keyanchor post-quantum key {render.fingerprint(_pq_key(path))}"
    op = None if args.manual else shutil.which("op")
    failed = False  # 1Password CLI present but no backup made: show it in the exit code
    if op and not _op_connected(op):
        render.say(sys.stdout, UNVERIFIABLE, "the 1Password CLI is not signed in yet")
        render.say(sys.stdout, None, "run `op signin` once (1Password asks for Touch ID), then `keyanchor backup` again")
        render.say(sys.stdout, None, "if op asks to add an account manually, first turn on 1Password → Settings → "
                                     "Developer → Integrate with 1Password CLI")
        op, failed = None, True
    if op:
        render.say(sys.stdout, None, "1Password will ask you to unlock or approve")
        try:  # stdin closed: op must never wait for typed input behind our captured output
            proc = subprocess.run([op, "document", "create", path, "--title", title, "--file-name", os.path.basename(path)],
                                  stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=180, env=_op_env())
        except subprocess.TimeoutExpired:
            proc = subprocess.CompletedProcess([], 1, "", "no approval within 3 minutes")
        if proc.returncode == 0:
            render.say(sys.stdout, VERIFIED, f"saved in 1Password: {title}")
            render.say(sys.stdout, None, "also save the key's passphrase there; it is not inside the file")
            return 0
        render.say(sys.stderr, UNVERIFIABLE, f"1Password CLI failed: {proc.stderr.strip()[:200]}")
        failed = True
    _guide_manual_backup(path, title)
    return EXIT_CODES["unverifiable"] if failed else 0


def _guide_manual_backup(path: str, title: str) -> None:
    """Steps for any password manager. On a Mac terminal, also reveal the hidden file in Finder (drag it in)
    and put the title on the clipboard, the two parts people get stuck on."""
    helped = sys.platform == "darwin" and sys.stdout.isatty()
    copied = False
    if helped:
        subprocess.run(["open", "-R", path], capture_output=True)
        copied = subprocess.run(["pbcopy"], input=title, text=True, capture_output=True).returncode == 0
    render.say(sys.stdout, PENDING, "save it in your password manager (about 2 minutes):")
    render.say(sys.stdout, None, '1. New Item → Document (not an "SSH Key" item: those cannot hold this key type)')
    render.say(sys.stdout, None, f"2. drag in {_home(path)}" + ("   ← Finder is showing it" if helped else ""))
    render.say(sys.stdout, None, f"3. title: {title}" + ("   (copied: just paste)" if copied else ""))
    render.say(sys.stdout, None, "4. put the key's passphrase in the notes, then save")


def _op_env() -> Dict[str, str]:
    """macOS 27 blocks op from reading 1Password's settings file, so op wrongly reports the app integration off.
    This documented switch makes op ask the app directly (Touch ID); a user's own setting wins."""
    return {"OP_BIOMETRIC_UNLOCK_ENABLED": "true", **os.environ}


def _op_connected(op: str) -> bool:
    """True when the 1Password CLI has an account (normally via the desktop app integration)."""
    try:
        proc = subprocess.run([op, "account", "list", "--format", "json"], stdin=subprocess.DEVNULL,
                              capture_output=True, text=True, timeout=20, env=_op_env())
    except subprocess.TimeoutExpired:
        return False
    return proc.returncode == 0 and proc.stdout.strip() not in ("", "[]", "null")


def cmd_bundle(args: argparse.Namespace) -> int:
    store = _open_store(args.dir)
    with open(args.output, "wb") as fh:
        fh.write(make_bundle(store))
    count = len(store.addresses())
    render.say(sys.stdout, VERIFIED, f"wrote {args.output} · {count} statement{'s' * (count != 1)}, signatures, Bitcoin proofs")
    render.say(sys.stdout, None, f"next: attach it to your release, e.g. `gh release upload v1.0 {args.output}`")
    return 0


def cmd_verify(args: argparse.Namespace) -> int:
    if not args.bundle:
        return _verify(args, _open_store(args.dir), args.dir)
    try:
        with open(args.bundle, "rb") as fh:
            data = fh.read(MAX_BUNDLE + 1)
    except FileNotFoundError:
        raise CliError(f"no bundle at {args.bundle}; a release's bundle is created with `keyanchor bundle`") from None
    with tempfile.TemporaryDirectory() as tmp:
        return _verify(args, unpack_bundle(data, tmp), os.path.basename(args.bundle))


def _verify_online(store: Store, explorer: str) -> Report:
    """verify_store against an explorer, with a 'please wait' line: each block is a few seconds of HTTPS."""
    with render.waiting(sys.stderr, f"checking Bitcoin blocks at {urlsplit(explorer).hostname or explorer}"):
        return verify_store(store, ots.esplora_lookup(explorer))


def _verify(args: argparse.Namespace, store: Store, label: str) -> int:
    if not store.addresses():
        raise CliError(f"{label} holds no keyanchor statements")
    report = verify_store(store, None) if args.offline else _verify_online(store, args.explorer)
    subjects = check_subjects(report, args.file or [], args.ref or [], args.repo) if args.file or args.ref else []
    overall = worst(report.overall, *(s.status for s in subjects))
    local = not args.bundle  # a downloaded bundle's reader cannot stamp the publisher's statements
    if args.format == "json":
        print(render.as_json(report, subjects, overall, local))
    elif args.format == "markdown":
        print(render.markdown(report, subjects, overall, local))
    else:
        hint = render.NEXT_STEP_BUNDLE if args.bundle else args.next_step
        print(render.text(report, subjects, overall, label, render.use_color(sys.stdout), render.use_unicode(sys.stdout),
                          hint, local))
    if args.details:
        print("\n" + format_report(report))
    if args.live_github:  # informational, never changes the verdict; stderr keeps json/markdown clean
        for item in report.loaded.values():
            github = item.statement.get("identity", {}).get("github") if not item.problems else None
            if item.type != "binding" or not github:
                continue
            try:
                _, keys = fetch_keys(github["user"], github["source"])
            except GithubError as exc:
                render.say(sys.stderr, UNVERIFIABLE, f"live GitHub @{github['user']}: check failed: {exc}")
                continue
            listed = item.statement["classical_key"] in keys
            render.say(sys.stderr, None if listed else UNVERIFIABLE,
                       f"live GitHub @{github['user']}: classical key {'still listed' if listed else 'NO LONGER listed'} (informational)")
    return EXIT_CODES[overall]


OVERVIEW = """\
Bind your SSH identity key to a post-quantum key and anchor the binding in Bitcoin,
so verifiers can compare successor keys if the original SSH key is later compromised.
"""
FLOW = """\
typical flow:
  keyanchor setup                         # new here? start with this: guided, step by step
  keyanchor init --github YOU --gen-pq ~/.ssh/id_mldsa44_ed25519   # finds your GitHub key itself
  keyanchor upgrade                       # a few hours later: fetch the Bitcoin proofs
  keyanchor countersign --pq ~/.ssh/id_mldsa44_ed25519 --ref v1.0
  keyanchor verify --ref v1.0             # anyone, any time

exit codes: 0 verified, 1 refuted, 2 unverifiable or usage error, 3 pending
"""
EXAMPLES = {
    "setup": "keyanchor setup        # first time: guided onboarding; afterwards: a menu",
    "completions": "keyanchor completions fish > ~/.config/fish/completions/keyanchor.fish\n"
                   "eval \"$(keyanchor completions zsh)\"    # in ~/.zshrc; bash: the same in ~/.bashrc",
    "init": "keyanchor init --github YOU --gen-pq ~/.ssh/id_mldsa44_ed25519   # key from agent, 1Password or ~/.ssh\n"
            "keyanchor init --classical ~/.ssh/id_ed25519 --pq ~/.ssh/id_mldsa44_ed25519",
    "rotate": "keyanchor rotate --old-pq ~/.ssh/id_mldsa44_ed25519 --gen-pq ~/.ssh/id_mldsa44_ed25519_2026",
    "revoke": "keyanchor revoke --pq ~/.ssh/id_mldsa44_ed25519 --reason compromised",
    "countersign": "keyanchor countersign --pq ~/.ssh/id_mldsa44_ed25519 --ref v1.0 --file dist/app.tar.gz",
    "stamp": "keyanchor stamp",
    "upgrade": "keyanchor upgrade && git commit -m 'keyanchor: bitcoin proofs' .keyanchor",
    "backup": "keyanchor backup                      # into 1Password when its CLI (op) is installed\n"
              "keyanchor backup --manual             # steps for any other password manager",
    "bundle": "keyanchor bundle && gh release upload v1.0 keyanchor-bundle.json",
    "verify": "keyanchor verify\n"
              "keyanchor verify --ref v1.0 --file app.tar.gz\n"
              "keyanchor verify --bundle keyanchor-bundle.json --file app.tar.gz   # a download, no clone\n"
              "keyanchor verify --format markdown >> \"$GITHUB_STEP_SUMMARY\"",
}


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="keyanchor", description=OVERVIEW, epilog=FLOW,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--version", action="version", version=f"keyanchor {__version__}")
    parser.add_argument("--dir", default=None, help="statement store (default .keyanchor)")
    # --dir also after the command; SUPPRESS keeps the top-level value when it is not repeated there.
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--dir", default=argparse.SUPPRESS, help="statement store (default .keyanchor)")
    sub = parser.add_subparsers(dest="command", required=True, title="commands", metavar="COMMAND")

    def add(name: str, help_text: str) -> argparse.ArgumentParser:
        examples = "examples:\n" + "\n".join(f"  {line}" for line in EXAMPLES[name].splitlines())
        return sub.add_parser(name, help=help_text, description=help_text[0].upper() + help_text[1:] + ".",
                              epilog=examples, parents=[common], formatter_class=argparse.RawDescriptionHelpFormatter)

    p = add("setup", "guided setup, then a menu: status, releases, backup, replace or revoke your key")
    p.set_defaults(func=cmd_setup)

    p = add("completions", "print Tab completions for bash, zsh or fish")
    p.add_argument("shell", choices=("bash", "zsh", "fish"))
    p.set_defaults(func=cmd_completions)

    p = add("init", "bind your classical SSH key to a post-quantum key")
    p.add_argument("--classical", help="classical private key (or .pub held by an agent); "
                                       "optional with --github, which finds it automatically")
    p.add_argument("--pq", help="existing mldsa44-ed25519 private key")
    p.add_argument("--gen-pq", metavar="PATH", help="generate a new post-quantum key at PATH")
    p.add_argument("--comment", help="comment for a generated key")
    p.add_argument("--github", metavar="USER", help="embed and check the user's published GitHub keys")
    p.add_argument("--github-source", choices=("auto", "signing", "auth"), default="auto")
    p.add_argument("--claim", action="append", metavar="NAME=VALUE", help="extra identity claim, e.g. dns=_keyanchor.example.com")
    p.add_argument("--no-stamp", action="store_true", help="sign only; timestamp later with `stamp`")
    p.set_defaults(func=cmd_init, banner=True, hints=True)

    p = add("rotate", "hand authority from your post-quantum key to a new one")
    p.add_argument("--old-pq", required=True, help="current post-quantum private key")
    p.add_argument("--new-pq", help="existing new post-quantum private key")
    p.add_argument("--gen-pq", metavar="PATH", help="generate the new key at PATH")
    p.add_argument("--comment", help="comment for a generated key")
    p.add_argument("--no-stamp", action="store_true", help="sign only; timestamp later with `stamp`")
    p.set_defaults(func=cmd_rotate, hints=True)

    p = add("revoke", "end a post-quantum key's authority")
    p.add_argument("--pq", required=True, help="the post-quantum private key to revoke (it signs its own revocation)")
    p.add_argument("--reason", default="unspecified")
    p.add_argument("--no-stamp", action="store_true", help="sign only; timestamp later with `stamp`")
    p.set_defaults(func=cmd_revoke, hints=True)

    p = add("countersign", "vouch for git trees and release files")
    p.add_argument("--pq", required=True, help="your post-quantum private key")
    p.add_argument("--ref", action="append", help="git ref (tag, branch, commit); repeatable")
    p.add_argument("--file", action="append", help="release artifact; repeatable")
    p.add_argument("--repo", default=".", help="repository for --ref (default .)")
    p.add_argument("--no-stamp", action="store_true", help="sign only; timestamp later with `stamp`")
    p.set_defaults(func=cmd_countersign, hints=True)

    p = add("stamp", "timestamp statements that never reached a calendar")
    p.set_defaults(func=cmd_stamp)

    p = add("upgrade", "fetch the Bitcoin proofs for pending timestamps")
    p.set_defaults(func=cmd_upgrade)

    p = add("backup", "save your post-quantum key in your password manager")
    p.add_argument("--key", default=DEFAULT_PQ_KEY, help=f"post-quantum private key (default {DEFAULT_PQ_KEY})")
    p.add_argument("--manual", action="store_true", help="only show the steps, do not call the 1Password CLI")
    p.set_defaults(func=cmd_backup)

    p = add("bundle", "write the whole proof into one file to attach to a release")
    p.add_argument("-o", "--output", default="keyanchor-bundle.json", help="bundle file (default keyanchor-bundle.json)")
    p.set_defaults(func=cmd_bundle)

    p = add("verify", "check signatures, anchors, key chain and content")
    p.add_argument("--offline", action="store_true", help="skip Bitcoin block lookups")
    p.add_argument("--explorer", default=ots.DEFAULT_EXPLORER, help="Esplora API base URL")
    p.add_argument("--live-github", action="store_true", help="also report whether GitHub still lists the key")
    p.add_argument("--file", action="append", help="check that a valid countersignature covers this file; repeatable")
    p.add_argument("--ref", action="append", help="check that a valid countersignature covers this git ref's tree; repeatable")
    p.add_argument("--repo", default=".", help="repository for --ref (default .)")
    p.add_argument("--bundle", metavar="FILE", help="verify a release bundle instead of a .keyanchor/ store")
    p.add_argument("--format", choices=("text", "markdown", "json"), default="text",
                   help="text for people (default), markdown for GitHub job summaries, json for scripts")
    p.add_argument("--details", action="store_true", help="also print the per-statement technical report")
    p.set_defaults(func=cmd_verify, next_step=render.NEXT_STEP)
    return parser


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    argv = sys.argv[1:] if argv is None else argv
    if not argv:
        if sys.stdin.isatty() and sys.stdout.isatty():  # a person at a terminal: start the guided setup or menu
            return main(["setup"])
        render.show_banner(sys.stdout, __version__)  # pipes and scripts: the overview, never a question
        parser.print_help()
        return 0
    args = parser.parse_args(argv)
    args.dir_given = args.dir is not None  # the guided setup only falls back to a remembered store without it
    args.dir = args.dir or ".keyanchor"
    try:
        return int(args.func(args))
    except HANDLED_ERRORS as exc:
        render.say(sys.stderr, REFUTED, f"keyanchor: {exc}")
        return 2
    except OSError as exc:  # unreadable or missing files the user named: a message, never a traceback
        render.say(sys.stderr, REFUTED, f"keyanchor: {exc.strerror}: {exc.filename}")
        return 2
