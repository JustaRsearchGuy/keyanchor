"""keyanchor command line."""
from __future__ import annotations

import argparse
import base64
import getpass
import os
import shutil
import subprocess
import sys
import tempfile
import time
from typing import Dict, List, Optional, Sequence, Tuple
from urllib.parse import urlsplit

from . import __version__, forge, headers, history, keys, ots, render, tsa, unlock
from .canon import canonical
from .github import GithubError, fetch_keys
from .gitmanifest import GitError, file_digest, tree_manifest
from .prompt import Cancelled, ask
from .ssh import (CLASSICAL_KEY_TYPES, EXPERIMENTAL_PQ_KEY_TYPE, PQ_KEY_TYPES, SshError, generate_pq_key, key_type,
                  parse_public_key, public_key_of, sign)
from .ssh import verify as ssh_verify
from .store import MAX_BUNDLE, SCHEMA, Loaded, Store, make_bundle, namespace, unpack_bundle, write_bundle
from .verify import (EXIT_CODES, PENDING, PROVISIONAL, REFUTED, UNVERIFIABLE, VERIFIED, Report, check_subjects,
                     format_report, verify_store, worst)


class CliError(Exception):
    pass


HANDLED_ERRORS = (CliError, SshError, GithubError, GitError, ots.OtsError, unlock.UnlockError, tsa.TsaError,
                  FileExistsError, ValueError)


def cmd_setup(args: argparse.Namespace) -> int:
    from .setup import run  # the wizard builds on the commands below
    return run(args)


def cmd_finder(args: argparse.Namespace) -> int:
    from .finder import run  # Finder right-click actions on macOS, a thin layer over countersign and verify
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
        sig = sign(key_path, ns, raw, agent=(agents or {}).get(role), unlock=unlock.signing_env(key_path))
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
                     agents: Optional[Dict[str, str]] = None, hints: bool = True,
                     calendars: Optional[Sequence[str]] = None, time_servers: Sequence[str] = ()) -> str:
    """hints=False: the guided setup prints its own single next step. calendars: as for _stamp."""
    address = store.write(statement, _signed(statement, signers, agents))
    try:
        render.say(sys.stdout, VERIFIED, f"signed {statement['type']} {address[:12]} · {SIGNED_BY[statement['type']]}")
        failed = not no_stamp and _stamp(store, [address], calendars)
        if not no_stamp:  # a time server is extra evidence: it never holds up the Bitcoin timestamp
            for url in time_servers:
                _time_stamp(store, address, url)
    finally:
        write_bundle(store)
    if failed:
        raise CliError("signed but not timestamped; run `keyanchor stamp` later")
    render.say(sys.stdout, None, f"saved {_home(os.path.join(store.dir, address[:12]))}…")
    if hints and not no_stamp:
        render.say(sys.stdout, None, NEXT_AFTER_STAMP)
    return address


def _time_servers(args: argparse.Namespace) -> List[str]:
    """--tsa URLs, else KEYANCHOR_TSA (space-separated). The guided setup and Finder pass no --tsa: the variable."""
    urls = getattr(args, "tsa", None) or os.environ.get("KEYANCHOR_TSA", "").split()
    return [tsa.check_url(url) for url in urls]  # refuse a plain-http URL before anything is signed


def _time_stamp(store: Store, address: str, url: str, held: Sequence[str] = ()) -> Optional[str]:
    """Ask one time server for a token; warn (never fail) when it cannot give one. Returns the server's id; a token
    whose server is in `held` (this statement's tokens) is a duplicate and not stored."""
    host = urlsplit(url).hostname or url
    try:
        token = tsa.request_token(url, bytes.fromhex(address))
    except tsa.TsaError as exc:
        render.say(sys.stderr, UNVERIFIABLE, f"{address[:12]} no time-stamp token from {host}: {exc}")
        return None
    if token.signer_id not in held:
        store.write_token(address, token.raw)
        render.say(sys.stdout, PROVISIONAL, f"time-stamped by {token.signer} ({token.algorithm_name}) · "
                                            f"{render.utc(token.gen_time)}")
    return token.signer_id


def _add_tokens(store: Store, items: List[Loaded], url: str) -> bool:
    """Give every statement a token from this server unless it holds one already. Which tokens are this server's is
    known after its first answer, so statements without any token go first. False when the server failed."""
    server: Optional[str] = None
    added = 0
    for item in sorted(items, key=lambda it: (bool(it.tokens), it.address)):
        held = []
        for name, raw in item.tokens.items():
            try:
                held.append(tsa.parse_token(raw).signer_id)
            except tsa.TsaError as exc:  # a planted or broken file: never stops stamping, never counts
                render.say(sys.stderr, UNVERIFIABLE, f"{item.address[:12]} ignoring time-stamp token {name[65:81]}: {exc}")
        if server is not None and server in held:
            continue
        server = _time_stamp(store, item.address, url, held)
        if server is None:
            return False  # down or refusing: do not ask again for every statement
        added += server not in held
    if not added:
        render.say(sys.stdout, VERIFIED, f"every statement already has a time-stamp token from {urlsplit(url).hostname}")
    return True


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


CALENDARS_ENV = "KEYANCHOR_CALENDARS"


def _calendars(args: Optional[argparse.Namespace] = None) -> List[str]:
    """Calendar servers the user named: --calendar, else $KEYANCHOR_CALENDARS (comma-separated); [] means the
    public ones. The guided setup and Finder call commands with arguments of their own, without --calendar."""
    given = getattr(args, "calendar", None) or os.environ.get(CALENDARS_ENV, "").split(",")
    return list(dict.fromkeys(ots.calendar_url(url) for url in given if url.strip()))


def _tls_warning(errors: Sequence[ots.OtsError]) -> None:
    """One line when Apple's Python lost calendars to TLS 1.3 (roadmap item 22): otherwise they vanish silently."""
    hosts = ots.tls_skipped(errors)
    if hosts:
        render.say(sys.stderr, UNVERIFIABLE, f"Apple's Python cannot use TLS 1.3, so {', '.join(hosts)} "
                                             f"{'was' if len(hosts) == 1 else 'were'} skipped; Homebrew's Python fixes "
                                             "it (`brew install python`)")


def _stamp(store: Store, addresses: List[str], calendars: Optional[Sequence[str]] = None) -> int:
    """Stamp each address independently; return how many failed. calendars: the user's own servers, which replace
    the public ones ([]: the public ones; None: $KEYANCHOR_CALENDARS, else the public ones)."""
    chosen = list((_calendars() if calendars is None else calendars) or ots.DEFAULT_CALENDARS)
    failed = 0
    lost: List[ots.OtsError] = []
    for address in addresses:
        try:
            proof, errors = ots.stamp(bytes.fromhex(address), chosen, min_ok=min(2, len(chosen)))
        except ots.CalendarsFailed as exc:
            render.say(sys.stderr, REFUTED, f"{address[:12]} not timestamped: {exc}")
            lost += exc.errors
            failed += 1
            continue
        lost += errors
        store.write_ots(address, ots.write_detached(proof))
        render.say(sys.stdout, PENDING, f"timestamped · {len(chosen) - len(errors)}/{len(chosen)} Bitcoin calendars")
    _tls_warning(lost)
    write_bundle(store)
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
    if args.github and args.forge:
        raise CliError("give --github USER or --forge URL, not both")
    if not args.classical and not args.github and not args.forge:
        raise CliError("give --github USER (or --forge https://HOST/USER) to find your key automatically, "
                       "or --classical KEY")
    time_servers = _time_servers(args)
    published = _github_published(args) if args.github else []  # fail before creating a key
    calendars = _calendars(args)
    forge_found = forge.fetch_keys(args.forge) if args.forge else None
    with tempfile.TemporaryDirectory() as tmp:
        agents: Dict[str, str] = {}
        prompt: Optional[str] = None  # what the user must do while the classical key signs
        if args.classical:
            classical, classical_path = public_key_of(args.classical), args.classical
        else:
            chosen = _pick_github_key(args.github, published) if args.github else _pick_forge_key(forge_found)
            classical = chosen.public
            host = "GitHub" if args.github else forge_found.host
            render.say(sys.stdout, VERIFIED, f"found your {host} key {render.describe_key(classical)} in {chosen.source}")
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
        identity = (_identity(args.github, classical, published) if args.github
                    else _forge_identity(forge_found, classical) if forge_found else None)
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
                         args.hints, calendars, time_servers)
    if args.gen_pq:
        _key_saved(args.gen_pq, args.hints)
    return 0


def _forge_identity(found: forge.ForgeKeys, classical: str) -> dict:
    if classical not in found.keys:
        raise CliError(f"this key is not published at {found.url}")
    return {"forge": {"host": found.host, "user": found.user, "url": found.url,
                      "fetched_at": int(time.time()), "keys": found.keys}}


def _pick_forge_key(found: forge.ForgeKeys) -> keys.LocalKey:
    local = keys.discover()
    hits = [k for k in local if k.public in found.keys]
    if len({hit.public for hit in hits}) == 1:
        return hits[0]
    if hits:
        lines = [f"several of your keys are published at {found.url}; choose one with --classical:"]
        lines += [f"  {render.describe_key(hit.public)}  ({hit.source})" for hit in hits]
    else:
        lines = [f"none of your keys is published at {found.url}"]
        lines += [f"  {found.host} has  {render.describe_key(p)}" for p in found.keys] or [f"  {found.host} has  no keys"]
        lines += [f"  you have    {render.describe_key(k.public)}  ({k.source})" for k in local] or ["  you have    no keys"]
        lines.append(f"  fix: add one of your keys in your {found.host} settings (SSH keys), or pass --classical")
    raise CliError("\n".join(lines))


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
    calendars = _calendars(args)  # a mistyped URL fails before a new key is made
    time_servers = _time_servers(args)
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
    _write_and_stamp(store, statement, {"predecessor": args.old_pq, "self": args.new_pq}, args.no_stamp, hints=args.hints,
                     calendars=calendars, time_servers=time_servers)
    if args.gen_pq:
        _key_saved(args.gen_pq, args.hints)
    return 0


def cmd_revoke(args: argparse.Namespace) -> int:
    store = _open_store(args.dir)
    calendars = _calendars(args)
    time_servers = _time_servers(args)
    statement = {
        "schema": SCHEMA, "type": "revocation", "created_at": int(time.time()),
        "revokes": _find_holder(store, _pq_key(args.pq)), "reason": args.reason,
    }
    _write_and_stamp(store, statement, {"authority": args.pq}, args.no_stamp, hints=args.hints, calendars=calendars,
                     time_servers=time_servers)
    return 0


def cmd_countersign(args: argparse.Namespace) -> int:
    store = _open_store(args.dir)
    calendars = _calendars(args)
    time_servers = _time_servers(args)  # before hashing a whole history
    items: List[dict] = []
    for ref in args.ref or []:
        commit, tree_sha256, count = tree_manifest(args.repo, ref)
        items.append({"kind": "git-tree", "ref": ref, "commit": commit, "tree_sha256": tree_sha256, "files": count})
    for ref in args.history or []:
        with render.waiting(sys.stderr, f"hashing every commit of {ref}"):
            items.append(history.item(history.walk(args.repo, ref)))
    for path in args.file or []:
        digest, size = file_digest(path)
        # Base name only: a local path would leak the signer's directory layout into a public record.
        items.append({"kind": "file", "name": os.path.basename(path), "sha256": digest, "size": size})
    if not items:
        raise CliError("nothing to countersign: give --ref, --history and/or --file")
    statement = {
        "schema": SCHEMA, "type": "countersign", "created_at": int(time.time()),
        "signer": _find_holder(store, _pq_key(args.pq)), "items": items,
    }
    _write_and_stamp(store, statement, {"signer": args.pq}, args.no_stamp, hints=args.hints, calendars=calendars,
                     time_servers=time_servers)
    return 0


def cmd_stamp(args: argparse.Namespace) -> int:
    store = _open_store(args.dir)
    time_servers = _time_servers(args)
    items = [item for item in store.load_all().values() if not item.problems]
    todo = [item.address for item in items if item.ots is None]
    if not todo:
        render.say(sys.stdout, VERIFIED, "every statement already has a Bitcoin timestamp")
    try:
        failed = _stamp(store, todo, _calendars(args))
        for url in time_servers:  # after the Bitcoin calendars: a slow or failing time server never holds them up
            failed += not _add_tokens(store, items, url)
    finally:
        write_bundle(store)
    return EXIT_CODES[UNVERIFIABLE] if failed else 0


def _upgrade_all(store: Store, loud: bool, calendars: Optional[Sequence[str]] = None) -> Tuple[int, int, int]:
    """Fetch Bitcoin proofs where calendars have them, and the anchoring blocks' headers for offline checks.
    calendars: the user's own servers, asked besides the public ones (None: $KEYANCHOR_CALENDARS).
    Returns (anchored, still pending, newly anchored now)."""
    own = _calendars() if calendars is None else calendars
    still_pending = anchored = fetched = 0
    header_of = ots.esplora_header(ots.DEFAULT_EXPLORER)
    header_errors: List[str] = []
    lost: List[ots.OtsError] = []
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
            _save_headers(store, proof, header_of, header_errors, loud)
            continue
        upgraded, errors = ots.upgrade(proof, calendars=own)  # one calendar failing is normal; the others answer
        lost += errors
        if upgraded:
            store.write_ots(address, ots.write_detached(proof))
            height = min(a.height() for _, a in proof.all_attestations() if a.tag == ots.TAG_BITCOIN)
            if loud:
                render.say(sys.stdout, VERIFIED, f"{address[:12]} anchored in Bitcoin block {height:,}")
            anchored += 1
            fetched += 1
            _save_headers(store, proof, header_of, header_errors, loud)
        else:
            still_pending += 1
            if loud:
                render.say(sys.stdout, PENDING, f"{address[:12]} still waiting for Bitcoin")
    if loud:
        _tls_warning(lost)
    if header_errors and loud:  # never fatal: online checks do not need headers; the next upgrade retries
        render.say(sys.stderr, UNVERIFIABLE, f"block header not saved ({header_errors[0]}); `keyanchor upgrade` "
                                             "retries, only offline checks need it")
    write_bundle(store)  # also for a store from before bundle.json existed: plain-file hosts serve it from now on
    return anchored, still_pending, fetched


def _save_headers(store: Store, proof: ots.Timestamp, header_of: ots.HeaderSource, errors: List[str],
                  loud: bool) -> None:
    """Store the header of each block this proof is anchored in, once it is known to carry the proof's Merkle
    root: a header for another block would only make offline checks fail later."""
    for msg, attestation in proof.all_attestations():
        if attestation.tag != ots.TAG_BITCOIN:
            continue
        height = attestation.height()
        if store.header(height) is not None:
            continue
        try:
            raw = header_of(height)
        except ots.OtsError as exc:
            errors.append(str(exc))
            continue
        if raw is None:
            errors.append(f"no header for block {height}")
            continue
        if headers.merkle_root(raw) != msg:
            errors.append(f"the explorer's block {height} does not carry this proof")
            continue
        store.write_header(height, raw)
        if loud:
            render.say(sys.stdout, VERIFIED, f"saved the header of Bitcoin block {height:,} for offline checks")


def cmd_upgrade(args: argparse.Namespace) -> int:
    store = _open_store(args.dir)
    _, still_pending, _ = _upgrade_all(store, loud=True, calendars=_calendars(args))
    if still_pending:
        render.say(sys.stdout, None, "next: run `keyanchor upgrade` again later")
        return EXIT_CODES["pending"]
    # Celebrate only what `verify` accepts: signatures, key types and the Bitcoin block headers themselves.
    try:
        report = _verify_online(store, None)
    except SshError as exc:  # the proofs are stored; only this machine (a CI image, say) cannot check signatures
        render.say(sys.stdout, None, f"all Bitcoin proofs fetched; not verified here: {exc}")
        render.say(sys.stdout, None, "next: commit .keyanchor/")
        return 0
    safe = render.quantum_safe(report)
    if safe:
        print(render.panel(safe, render.use_color(sys.stdout), render.use_unicode(sys.stdout)))
    else:
        render.say(sys.stdout, report.overall,
                   f"all Bitcoin proofs fetched, but verification says {report.overall}: run `keyanchor verify`")
    render.say(sys.stdout, None, "next: commit .keyanchor/")
    return 0


def cmd_backup(args: argparse.Namespace) -> int:
    """Back up the post-quantum key: as text for any password manager, to a folder, or by the steps."""
    path = os.path.abspath(os.path.expanduser(args.key))
    if not os.path.isfile(path):
        raise CliError(f"no key at {_home(path)}; pass --key PATH")
    title = f"keyanchor post-quantum key {render.fingerprint(_pq_key(path))}"
    dest = _backup_dest(path, args.to) if args.to else None  # a missing USB stick fails before any question
    op = shutil.which("op") if args.onepassword else None
    if args.onepassword and not op:  # also before any question or copy
        raise CliError("the 1Password CLI (op) is not installed; without --1password keyanchor shows the steps "
                       "for any password manager")
    touch = unlock.is_on(path)
    chosen = _backup_passphrase() if touch else ""  # the file itself opens only with this Mac's Touch ID
    secret = "the backup passphrase you just chose" if touch else "the key's passphrase"
    if dest:
        return _backup_to_folder(path, dest, chosen, secret)
    if args.copy:
        return _backup_as_text(path, title, chosen, secret)
    source = unlock.backup_copy(path, chosen) if touch else path
    keep = False  # a temporary copy survives only for the manual steps, which tell the user to delete it
    try:
        failed = False  # --1password asked for but no backup made: show it in the exit code
        if op and not _op_connected(op):
            render.say(sys.stdout, UNVERIFIABLE, "the 1Password CLI is not signed in yet")
            render.say(sys.stdout, None, "run `op signin` once (1Password asks for Touch ID), then `keyanchor backup` again")
            render.say(sys.stdout, None, "if op asks to add an account manually, first turn on 1Password → Settings → "
                                         "Developer → Integrate with 1Password CLI")
            op, failed = None, True
        if op:
            render.say(sys.stdout, None, "1Password will ask you to unlock or approve")
            try:  # stdin closed: op must never wait for typed input behind our captured output
                proc = subprocess.run([op, "document", "create", source, "--title", title, "--file-name",
                                       os.path.basename(path)], stdin=subprocess.DEVNULL, capture_output=True,
                                      text=True, timeout=180, env=_op_env())
            except subprocess.TimeoutExpired:
                proc = subprocess.CompletedProcess([], 1, "", "no approval within 3 minutes")
            if proc.returncode == 0:
                render.say(sys.stdout, VERIFIED, f"saved in 1Password: {title}")
                render.say(sys.stdout, None, f"also save {secret} there; it is not inside the file")
                return 0
            render.say(sys.stderr, UNVERIFIABLE, f"1Password CLI failed: {proc.stderr.strip()[:200]}")
            failed = True
        _guide_manual_backup(source, title, secret)
        if source != path:
            render.say(sys.stdout, None, f"5. then delete {_home(source)}: it is only for this backup")
            keep = True
        return EXIT_CODES["unverifiable"] if failed else 0
    finally:  # never a second copy of the key lying around: after an upload, an error or Ctrl+C
        if source != path and not keep and os.path.exists(source):
            os.remove(source)


def _backup_passphrase() -> str:
    render.say(sys.stdout, None, "Touch ID is on: this key file opens only on this Mac, so the backup gets its "
                                 "own passphrase")
    chosen = getpass.getpass("  Passphrase for the backup: ")
    if not chosen or chosen != getpass.getpass("  Same passphrase again: "):
        raise CliError("the passphrases were empty or did not match; no backup made")
    render.say(sys.stdout, None, "Touch ID will ask once, to unlock the key for the copy")
    return chosen


def _backup_dest(path: str, folder: str) -> str:
    folder = os.path.abspath(os.path.expanduser(folder))
    if not os.path.isdir(folder):
        raise CliError(f"no folder {_home(folder)}; plug in the USB stick or pick another folder")
    dest = os.path.join(folder, os.path.basename(path))
    if os.path.lexists(dest):
        raise CliError(f"{_home(dest)} already exists; keyanchor never overwrites a key, pick another folder")
    return dest


def _backup_to_folder(path: str, dest: str, chosen: str, secret: str) -> int:
    """Straight to the folder: with Touch ID on, the checked copy is written there; otherwise the file is copied
    and read back. Nothing is left anywhere else."""
    if chosen:
        unlock.backup_copy(path, chosen, dest)
    else:
        with open(path, "rb") as fh:
            unlock.write_checked(dest, fh.read())
    render.say(sys.stdout, VERIFIED, f"saved {_home(dest)} (checked)")
    render.say(sys.stdout, None, f"keep {secret} somewhere else, e.g. your password manager: it is not in the file")
    render.say(sys.stdout, None, f"to restore: `keyanchor restore --from {_home(dest)}`")
    return 0


def _backup_as_text(path: str, title: str, chosen: str, secret: str) -> int:
    """The locked key as text on the clipboard, for a note in any password manager (also those without file
    uploads). With Touch ID on, the temporary copy is gone before the text is shown anywhere."""
    source = unlock.backup_copy(path, chosen) if chosen else path
    try:
        with open(source, encoding="ascii") as fh:
            text = fh.read()
    finally:
        if source != path:
            os.remove(source)
    lines = len(text.splitlines())
    copied = _clipboard_set(text)
    if copied:
        render.say(sys.stdout, VERIFIED, f"the key text is on the clipboard ({lines} lines, still locked by {secret})")
    else:
        render.say(sys.stdout, UNVERIFIABLE, "no clipboard tool found: select and copy these lines yourself")
        print(text, end="")
    render.say(sys.stdout, PENDING, "save it in your password manager:")
    render.say(sys.stdout, None, "1. add a new note (or secure note) item")
    render.say(sys.stdout, None, "2. paste the key text into it" + ("   (Cmd+V or Ctrl+V)" if copied else ""))
    render.say(sys.stdout, None, f"3. title: {title}")
    render.say(sys.stdout, None, f"4. add {secret} to the item, then save")
    if copied:
        try:
            ask("Saved?", hint="Enter clears the clipboard")
        except Cancelled:
            pass
        finally:
            cleared = _clipboard_clear(text)
        render.say(sys.stdout, None, "clipboard cleared" if cleared else "clipboard left alone: it holds something else now")
    render.say(sys.stdout, None, "to restore: `keyanchor restore`, then paste the text")
    return 0


def _clipboard_tools() -> Tuple[Optional[List[str]], Optional[List[str]]]:
    """(copy, paste) commands of this system's clipboard; None where there is none."""
    if sys.platform == "darwin":
        return ["pbcopy"], ["pbpaste"]
    if sys.platform == "win32":
        return ["clip"], ["powershell", "-NoProfile", "-Command", "Get-Clipboard -Raw"]
    if os.environ.get("WAYLAND_DISPLAY") and shutil.which("wl-copy"):
        return ["wl-copy"], ["wl-paste", "--no-newline"]
    if os.environ.get("DISPLAY") and shutil.which("xclip"):
        return ["xclip", "-selection", "clipboard"], ["xclip", "-selection", "clipboard", "-o"]
    return None, None


def _clipboard_set(text: str) -> bool:
    copy = _clipboard_tools()[0]
    if not copy or not shutil.which(copy[0]):
        return False
    try:  # no pipes held open: wl-copy and xclip stay running in the background to serve the clipboard
        return subprocess.run(copy, input=text.encode(), stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                              timeout=10).returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False


def _clipboard_get() -> Optional[str]:
    paste = _clipboard_tools()[1]
    if not paste or not shutil.which(paste[0]):
        return None
    try:
        proc = subprocess.run(paste, capture_output=True, timeout=10)
    except (OSError, subprocess.TimeoutExpired):
        return None
    return proc.stdout.decode(errors="replace") if proc.returncode == 0 else None


def _clipboard_clear(text: str) -> bool:
    """Clear the clipboard only while it still holds `text`: never wipe what the user copied since."""
    current = _clipboard_get()
    if current is None or "".join(current.split()) != "".join(text.split()):  # line endings differ per paste tool
        return False
    return _clipboard_set("")


_ARMOR = "OPENSSH " + "PRIVATE KEY"
KEY_BEGIN, KEY_END = f"-----BEGIN {_ARMOR}-----", f"-----END {_ARMOR}-----"


def _clean_key_text(text: str) -> str:
    """The key text as OpenSSH writes it, from whatever a notes app made of it: other line breaks, indents,
    re-wrapped lines, non-breaking spaces. Only whitespace is ever changed."""
    start, end = text.find(KEY_BEGIN), text.find(KEY_END)
    if start < 0 or end < start:
        raise CliError(f"no key text found: it runs from {KEY_BEGIN} to {KEY_END}")
    body = "".join(text[start + len(KEY_BEGIN):end].split())
    try:
        base64.b64decode(body, validate=True)
    except ValueError:
        raise CliError("the key text is damaged: it has characters a key never contains; copy it again") from None
    return KEY_BEGIN + "\n" + "\n".join(body[i:i + 70] for i in range(0, len(body), 70)) + "\n" + KEY_END + "\n"


def cmd_restore(args: argparse.Namespace) -> int:
    """Put a backed-up post-quantum key back: pasted text or a file, checked with its passphrase, never over a key."""
    dest = os.path.abspath(os.path.expanduser(args.key))
    for existing in (dest, dest + ".pub"):
        if os.path.lexists(existing):
            raise CliError(f"{_home(existing)} already exists; keyanchor never overwrites a key (pass --key NEW_PATH)")
    if args.source:
        with open(os.path.expanduser(args.source), encoding="utf-8", errors="replace") as fh:
            text = fh.read()
    else:
        render.say(sys.stdout, None, "paste the key text (all its lines, BEGIN to END), then press Enter")
        lines = []
        for line in sys.stdin:
            lines.append(line)
            if KEY_END in line:
                break
        text = "".join(lines)
    key = _clean_key_text(text)
    os.makedirs(os.path.dirname(dest), mode=0o700, exist_ok=True)
    handle, trial = tempfile.mkstemp(dir=os.path.dirname(dest), prefix=".keyanchor-", suffix=".tmp")
    try:
        with os.fdopen(handle, "w", encoding="ascii") as fh:  # mkstemp: mode 600, as ssh-keygen requires
            fh.write(key)
        public = unlock.public_with(trial, getpass.getpass("  Passphrase of the backup: ") if unlock.is_encrypted(trial)
                                    else "")
        if not public:
            raise CliError("that passphrase does not open it, or the key text is damaged; nothing restored")
        public = parse_public_key(public)
        os.replace(trial, dest)
    finally:
        if os.path.exists(trial):
            os.remove(trial)
    with open(dest + ".pub", "w", encoding="ascii") as fh:
        fh.write(public + "\n")
    render.say(sys.stdout, VERIFIED, f"restored {_home(dest)} · {render.fingerprint(public)}")
    stale = unlock.wrap_file(public)
    if os.path.exists(stale):  # a lock from before the loss: it opens the old file's random passphrase, not this one
        os.remove(stale)
        render.say(sys.stdout, None, "Touch ID was turned off for this key; `keyanchor unlock on` to use it again")
    bound = {item.statement.get("pq_key") for item in Store(args.dir).load_all().values()
             if not item.problems} if os.path.isdir(args.dir) else set()
    if public in bound:
        render.say(sys.stdout, VERIFIED, f"it is a post-quantum key of {args.dir}/")
    elif bound:
        render.say(sys.stdout, UNVERIFIABLE, f"it is not one of the post-quantum keys in {args.dir}/: wrong backup?")
    return 0


def _guide_manual_backup(path: str, title: str, secret: str) -> None:
    """Steps for any password manager. On a Mac terminal, also reveal the hidden file in Finder (drag it in)
    and put the title on the clipboard, the two parts people get stuck on."""
    helped = sys.platform == "darwin" and sys.stdout.isatty()
    copied = False
    if helped:
        subprocess.run(["open", "-R", path], capture_output=True)
        copied = subprocess.run(["pbcopy"], input=title, text=True, capture_output=True).returncode == 0
    render.say(sys.stdout, PENDING, "save it in your password manager (about 2 minutes):")
    render.say(sys.stdout, None, "1. add a new item that holds a file (a document, attachment or secure note; "
                                 'an "SSH Key" item cannot hold this key type)')
    render.say(sys.stdout, None, f"2. drag in {_home(path)}" + ("   ← Finder is showing it" if helped else ""))
    render.say(sys.stdout, None, f"3. title: {title}" + ("   (copied: just paste)" if copied else ""))
    render.say(sys.stdout, None, f"4. put {secret} in the notes, then save")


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


def cmd_unlock(args: argparse.Namespace) -> int:
    """Touch ID for the post-quantum key (macOS): on, off, or status."""
    path = os.path.abspath(os.path.expanduser(args.key))
    if not os.path.isfile(path):
        raise CliError(f"no key at {_home(path)}; pass --key PATH")
    _pq_key(path)
    tool = unlock.helper()
    if args.action == "status":
        on = unlock.is_on(path)
        render.say(sys.stdout, VERIFIED if on else None, f"Touch ID is {'on' if on else 'off'} for {_home(path)}")
        if on:
            version = unlock.lock_version(path)
            render.say(sys.stdout, None, f"lock: {unlock.describe_lock(version)}")
            if version == 1:
                render.say(sys.stdout, None, "`keyanchor unlock on` moves it to ML-KEM-768 + P-256" if unlock.newest_lock() >= 2
                           else "the post-quantum lock (ML-KEM-768 + P-256) needs macOS 26 or later")
        render.say(sys.stdout, None, f"helper: {_home(tool)}" if tool else
                   "helper: not installed (macOS only; Homebrew installs it)")
        return 0
    if sys.platform != "darwin":
        raise CliError("Touch ID unlock needs macOS; elsewhere the key keeps its passphrase")
    if args.action == "on":
        if unlock.is_on(path):
            version, newest = unlock.lock_version(path), unlock.newest_lock()
            if version is not None and version < newest:  # an older lock: re-lock, the key itself stays the same
                render.say(sys.stdout, None, f"moving the lock to {unlock.describe_lock(newest)}; any backup you have "
                                             "stays valid")
                render.say(sys.stdout, None, "Touch ID will ask twice: to open the old lock, then to test the new one")
                render.say(sys.stdout, VERIFIED, f"lock: {unlock.describe_lock(unlock.upgrade_lock(path))}")
                return 0
            render.say(sys.stdout, VERIFIED, f"Touch ID is already on for this key · lock: {unlock.describe_lock(version)}")
            return 0
        current = _current_passphrase(path)
        render.say(sys.stdout, None, "any backup you have (key file + this passphrase) stays valid")
        render.say(sys.stdout, None, "Touch ID will ask once, to test the lock before the key is changed")
        unlock.enable(path, current)
        render.say(sys.stdout, VERIFIED, "Touch ID is on: signing asks for your fingerprint instead of the passphrase")
        render.say(sys.stdout, None, f"lock: {unlock.describe_lock(unlock.lock_version(path))}")
        return 0
    new = getpass.getpass("  New passphrase for the key: ")
    if not new or new != getpass.getpass("  Same passphrase again: "):
        raise CliError("the passphrases were empty or did not match; nothing changed")
    unlock.disable(path, new)
    render.say(sys.stdout, VERIFIED, "Touch ID is off: the key uses the passphrase you just chose")
    return 0


def _current_passphrase(path: str) -> str:
    """The key's passphrase today, checked on the spot (3 tries); "" for a key without one."""
    if not unlock.is_encrypted(path):
        return ""
    for attempt in range(3):
        typed = getpass.getpass("  Current passphrase of the key: ")
        if unlock.opens(path, typed):
            return typed
        render.say(sys.stdout, REFUTED, "that passphrase does not open the key" + (", try again" if attempt < 2 else ""))
    raise CliError("the key's passphrase was not accepted; nothing changed")


def cmd_bundle(args: argparse.Namespace) -> int:
    store = _open_store(args.dir)
    with open(args.output, "wb") as fh:
        fh.write(make_bundle(store, with_headers=not args.v1, with_tokens=not args.v1))
    count = len(store.addresses())
    extra = ", block headers (offline checks)" if store.header_names() and not args.v1 else ""
    tokens = 0 if args.v1 else sum(1 for name in os.listdir(store.dir) if tsa.TOKEN_NAME.fullmatch(name))
    extra += f", {tokens} time-stamp token{'s' * (tokens != 1)}" if tokens else ""
    render.say(sys.stdout, VERIFIED, f"wrote {args.output} · {count} statement{'s' * (count != 1)}, signatures, "
                                     f"Bitcoin proofs{extra}")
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


def _verify_online(store: Store, explorers: Optional[Sequence[str]], trust: Optional[tsa.Trust] = None) -> Report:
    """verify_store against block explorers that must agree (default: two independent ones), with a 'please
    wait' line: each block is a few seconds of HTTPS per explorer."""
    bases = list(explorers or ots.DEFAULT_EXPLORERS)
    names = [urlsplit(base).hostname or base for base in bases]
    with render.waiting(sys.stderr, f"checking Bitcoin blocks at {' and '.join(names)}"):
        return verify_store(store, ots.agreeing([(name, ots.esplora_lookup(base)) for name, base in zip(names, bases)]),
                            trust)


def _trusted_time_servers(args: argparse.Namespace) -> Optional[tsa.Trust]:
    """--trust-tsa PEM files, else KEYANCHOR_TRUST_TSA (separated like PATH); None when the verifier trusts none."""
    paths = getattr(args, "trust_tsa", None) or [p for p in os.environ.get("KEYANCHOR_TRUST_TSA", "").split(os.pathsep) if p]
    if not paths:
        return None
    trust = tsa.load_trust(paths)
    for note in trust.notes:  # stderr keeps json and markdown output clean
        render.say(sys.stderr, UNVERIFIABLE, note)
    if tsa.find_openssl()[0] is None:
        render.say(sys.stderr, UNVERIFIABLE, tsa.find_openssl()[1])
    return trust


class _FetchedProofs(Store):
    """A store as loaded once, with finished proofs fetched from the calendars held in memory: one verification
    uses them, while the files (and a bundle) stay exactly as they are. Only `upgrade` writes proofs."""

    def __init__(self, store: Store, loaded: Dict[str, Loaded]) -> None:
        super().__init__(store.root)
        self.loaded = loaded

    def load(self, address: str, token_names: Optional[List[str]] = None) -> Loaded:
        return self.loaded[address]


def _promise_only(item: Loaded) -> Optional[ots.Timestamp]:
    """The item's proof while it holds calendar promises only (nothing in Bitcoin yet), else None."""
    if item.ots is None:
        return None
    try:
        proof = ots.read_detached(item.ots)
    except ots.OtsError:  # verification reports it
        return None
    tags = {attestation.tag for _, attestation in proof.all_attestations()}
    return proof if proof.msg.hex() == item.address and ots.TAG_PENDING in tags and ots.TAG_BITCOIN not in tags else None


def _fetch_finished(store: Store, calendars: Sequence[str]) -> Tuple[Store, List[str]]:
    """Roadmap item 21: ask the calendars for the finished Bitcoin proof of each statement that is still a promise.
    Returns the store to verify (fetched proofs in memory only) and the addresses whose proof was fetched."""
    loaded = store.load_all()
    promises = {address: proof for address, proof in ((a, _promise_only(item)) for a, item in loaded.items())
                if proof is not None}
    fetched: List[str] = []
    lost: List[ots.OtsError] = []
    if promises:
        with render.waiting(sys.stderr, "asking the calendars for finished Bitcoin proofs"):
            for address, proof in promises.items():
                upgraded, errors = ots.upgrade(proof, calendars=calendars)
                lost += errors
                if upgraded:
                    loaded[address].ots = ots.write_detached(proof)
                    fetched.append(address)
    _tls_warning(lost)
    return _FetchedProofs(store, loaded), fetched


def _fetched_notes(report: Report, fetched: Sequence[str]) -> List[str]:
    return [f"{report.statements[address].type} {address[:12]}: finished Bitcoin proof fetched from the calendar for "
            "this check only; the publisher should run `keyanchor upgrade` to store it" for address in fetched]


def _verify(args: argparse.Namespace, store: Store, label: str) -> int:
    if not store.addresses():
        raise CliError(f"{label} holds no keyanchor statements")
    trust = _trusted_time_servers(args)
    fetched: List[str] = []
    if args.offline:
        report = verify_store(store, None, trust)
    else:
        if not args.no_fetch:
            store, fetched = _fetch_finished(store, _calendars(args))
        report = _verify_online(store, args.explorer, trust)
    subjects = check_subjects(report, args.file or [], args.ref or [], args.repo) if args.file or args.ref else []
    if args.history:
        with render.waiting(sys.stderr, "hashing every commit"):
            subjects += history.check(report, args.history, args.repo)
    overall = worst(report.overall, *(s.status for s in subjects))
    local = not args.bundle  # a downloaded bundle's reader cannot stamp the publisher's statements
    notes = _fetched_notes(report, fetched)
    if args.format == "json":
        print(render.as_json(report, subjects, overall, local, fetched))
    elif args.format == "markdown":
        print(render.markdown(report, subjects, overall, local, notes))
    else:
        hint = render.NEXT_STEP_BUNDLE if args.bundle else args.next_step
        print(render.text(report, subjects, overall, label, render.use_color(sys.stdout), render.use_unicode(sys.stdout),
                          hint, local))
        for note in notes:
            render.say(sys.stdout, None, note)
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
  new here? guided, step by step:
    keyanchor setup
  or by hand, once (finds your GitHub key itself):
    keyanchor init --github YOUR_GITHUB_USERNAME --gen-pq ~/.ssh/id_mldsa44_ed25519
  a few hours later, fetch the Bitcoin proofs:
    keyanchor upgrade
  for each release:
    keyanchor countersign --pq ~/.ssh/id_mldsa44_ed25519 --ref v1.0
  anyone, any time:
    keyanchor verify --ref v1.0

exit codes: 0 verified, 1 refuted, 2 unverifiable or usage error, 3 pending, 4 provisional
"""
# Each example: an optional "what it does:" line, then the command indented below it. No "#" comments:
# a pasted comment breaks zsh, the default macOS shell.
EXAMPLES = {
    "setup": "first time a guided setup, afterwards a menu:\n"
             "  keyanchor setup",
    "completions": "fish:\n"
                   "  keyanchor completions fish > ~/.config/fish/completions/keyanchor.fish\n"
                   "zsh (add to ~/.zshrc; bash: the same in ~/.bashrc):\n"
                   "  eval \"$(keyanchor completions zsh)\"",
    "init": "key found in your agent, 1Password or ~/.ssh:\n"
            "  keyanchor init --github YOUR_GITHUB_USERNAME --gen-pq ~/.ssh/id_mldsa44_ed25519\n"
            "GitLab, Codeberg, Forgejo, Gitea, SourceHut (https://sr.ht/~YOU) or Launchpad (https://launchpad.net/~YOU):\n"
            "  keyanchor init --forge https://codeberg.org/YOUR_USERNAME --gen-pq ~/.ssh/id_mldsa44_ed25519\n"
            "without a host check:\n"
            "  keyanchor init --classical ~/.ssh/id_ed25519 --pq ~/.ssh/id_mldsa44_ed25519",
    "rotate": "keyanchor rotate --old-pq ~/.ssh/id_mldsa44_ed25519 --gen-pq ~/.ssh/id_mldsa44_ed25519_2026",
    "revoke": "keyanchor revoke --pq ~/.ssh/id_mldsa44_ed25519 --reason compromised",
    "countersign": "keyanchor countersign --pq ~/.ssh/id_mldsa44_ed25519 --ref v1.0 --file dist/app.tar.gz\n"
                   "freeze every commit of a branch:\n"
                   "  keyanchor countersign --pq ~/.ssh/id_mldsa44_ed25519 --history main",
    "stamp": "keyanchor stamp\n"
             "with your own calendar server:\n"
             "  keyanchor stamp --calendar https://ots.example.com\n"
             "a time-stamp token from your own time server for every statement:\n"
             "  keyanchor stamp --tsa http://127.0.0.1:3180/",
    "upgrade": "keyanchor upgrade && git commit -m 'keyanchor: bitcoin proofs' .keyanchor",
    "backup": "key text to the clipboard, to paste into any password manager:\n"
              "  keyanchor backup --copy\n"
              "a checked copy on a USB stick or in a folder:\n"
              "  keyanchor backup --to /Volumes/USB\n"
              "show the key file, with the steps:\n"
              "  keyanchor backup\n"
              "optional, save it with the 1Password CLI (op):\n"
              "  keyanchor backup --1password",
    "restore": "paste the key text from your password manager:\n"
               "  keyanchor restore\n"
               "from a folder backup:\n"
               "  keyanchor restore --from /Volumes/USB/id_mldsa44_ed25519",
    "unlock": "macOS, sign with Touch ID instead of the passphrase:\n"
              "  keyanchor unlock on\n"
              "  keyanchor unlock status\n"
              "back to a passphrase you choose:\n"
              "  keyanchor unlock off",
    "finder": "add Sign with keyanchor and Verify with keyanchor to Finder's right-click menu (macOS):\n"
              "  keyanchor finder on\n"
              "show whether they are there and which proof signing adds to:\n"
              "  keyanchor finder status\n"
              "remove both again:\n"
              "  keyanchor finder off",
    "bundle": "keyanchor bundle && gh release upload v1.0 keyanchor-bundle.json",
    "verify": "keyanchor verify\n"
              "keyanchor verify --ref v1.0 --file app.tar.gz\n"
              "check the whole commit history:\n"
              "  keyanchor verify --history main\n"
              "a download, without cloning the repository:\n"
              "  keyanchor verify --bundle keyanchor-bundle.json --file app.tar.gz\n"
              "no internet, with the stored block headers:\n"
              "  keyanchor verify --offline\n"
              "only your own Esplora server:\n"
              "  keyanchor verify --explorer http://mynode:3002/api\n"
              "a GitHub job summary:\n"
              "  keyanchor verify --format markdown >> \"$GITHUB_STEP_SUMMARY\"\n"
              "count a time server you trust until Bitcoin confirms:\n"
              "  keyanchor verify --trust-tsa tsa-root.pem",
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

    def stamps_with(p: argparse.ArgumentParser) -> None:
        p.add_argument("--calendar", action="append", metavar="URL",
                       help=f"calendar server to stamp with, repeatable; replaces the {len(ots.DEFAULT_CALENDARS)} "
                            f"public calendars (default: ${CALENDARS_ENV}, comma-separated). https://HOST, or "
                            "http://localhost:PORT for a server on this machine")

    def fetches_from(p: argparse.ArgumentParser) -> None:
        p.add_argument("--calendar", action="append", metavar="URL",
                       help="also fetch finished proofs from this calendar server, repeatable (default: "
                            f"${CALENDARS_ENV}, comma-separated); the public calendars are always allowed")

    def time_server(p: argparse.ArgumentParser, which: str = "") -> None:
        p.add_argument("--tsa", action="append", metavar="URL",
                       help=f"also get an RFC 3161 time-stamp token from this time server{which} (https://, or "
                            "http:// to this computer; post-quantum signatures only); repeatable; default: "
                            "$KEYANCHOR_TSA, space-separated. Verifiers who trust it see a provisional result "
                            "until Bitcoin confirms. The server sees the statement's 32-byte address")

    p = add("setup", "guided setup, then a menu: status, releases, backup, Touch ID, replace or revoke your key")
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
    p.add_argument("--forge", metavar="URL", help="the same for another host: your profile page, e.g. "
                                                  "https://codeberg.org/YOUR_USERNAME, "
                                                  "https://gitlab.example.com/YOUR_USERNAME, "
                                                  "https://sr.ht/~YOUR_USERNAME or https://launchpad.net/~YOUR_USERNAME")
    p.add_argument("--github-source", choices=("auto", "signing", "auth"), default="auto",
                   help="which GitHub key list to check: signing keys, login (auth) keys, "
                        "or auto: signing keys first, then login keys")
    p.add_argument("--claim", action="append", metavar="NAME=VALUE", help="extra identity claim, e.g. dns=_keyanchor.example.com")
    p.add_argument("--no-stamp", action="store_true", help="sign only; timestamp later with `stamp`")
    stamps_with(p)
    time_server(p)
    p.set_defaults(func=cmd_init, banner=True, hints=True)

    p = add("rotate", "hand authority from your post-quantum key to a new one")
    p.add_argument("--old-pq", required=True, help="current post-quantum private key")
    p.add_argument("--new-pq", help="existing new post-quantum private key")
    p.add_argument("--gen-pq", metavar="PATH", help="generate the new key at PATH")
    p.add_argument("--comment", help="comment for a generated key")
    p.add_argument("--no-stamp", action="store_true", help="sign only; timestamp later with `stamp`")
    stamps_with(p)
    time_server(p)
    p.set_defaults(func=cmd_rotate, hints=True)

    p = add("revoke", "end a post-quantum key's authority")
    p.add_argument("--pq", required=True, help="the post-quantum private key to revoke (it signs its own revocation)")
    p.add_argument("--reason", default="unspecified",
                   help="short reason stored in the revocation, e.g. compromised, lost or superseded")
    p.add_argument("--no-stamp", action="store_true", help="sign only; timestamp later with `stamp`")
    stamps_with(p)
    time_server(p)
    p.set_defaults(func=cmd_revoke, hints=True)

    p = add("countersign", "vouch for git trees, whole commit histories and release files")
    p.add_argument("--pq", required=True, help="your post-quantum private key")
    p.add_argument("--ref", action="append", help="git ref (tag, branch, commit); repeatable")
    p.add_argument("--file", action="append", help="release artifact; repeatable")
    p.add_argument("--history", action="append", metavar="REF",
                   help="every commit reachable from this git ref, in one SHA-256 digest; repeatable")
    p.add_argument("--repo", default=".", help="repository for --ref and --history (default .)")
    p.add_argument("--no-stamp", action="store_true", help="sign only; timestamp later with `stamp`")
    stamps_with(p)
    time_server(p)
    p.set_defaults(func=cmd_countersign, hints=True)

    p = add("stamp", "timestamp statements that never reached a calendar; with --tsa, also at a time server")
    stamps_with(p)
    time_server(p, " for every statement that has none from this server yet")
    p.set_defaults(func=cmd_stamp)

    p = add("upgrade", "fetch the Bitcoin proofs for pending timestamps")
    fetches_from(p)
    p.set_defaults(func=cmd_upgrade)

    p = add("backup", "back up your post-quantum key: as text for any password manager, or to a folder")
    p.add_argument("--key", default=DEFAULT_PQ_KEY, help=f"post-quantum private key (default {DEFAULT_PQ_KEY})")
    how = p.add_mutually_exclusive_group()
    how.add_argument("--copy", action="store_true",
                     help="copy the locked key text to the clipboard, to paste into any password manager")
    how.add_argument("--to", metavar="FOLDER", help="save a checked copy to a folder or USB stick")
    how.add_argument("--1password", dest="onepassword", action="store_true",
                     help="optional: save it with the 1Password CLI (op)")
    p.set_defaults(func=cmd_backup)

    p = add("restore", "put a backed-up post-quantum key back, from pasted text or a file")
    p.add_argument("--from", dest="source", metavar="FILE", help="backup file (default: paste the key text)")
    p.add_argument("--key", default=DEFAULT_PQ_KEY,
                   help=f"where to put it (default {DEFAULT_PQ_KEY}); an existing key is never overwritten")
    p.set_defaults(func=cmd_restore)

    p = add("unlock", "Touch ID instead of the passphrase for your post-quantum key (macOS)")
    p.add_argument("action", choices=("on", "off", "status"))
    p.add_argument("--key", default=DEFAULT_PQ_KEY, help=f"post-quantum private key (default {DEFAULT_PQ_KEY})")
    p.set_defaults(func=cmd_unlock)

    p = add("finder", "right-click any file in Finder: Sign with keyanchor, Verify with keyanchor (macOS)")
    p.add_argument("action", choices=("on", "off", "status", "sign", "verify"),
                   help="on, off, status; sign and verify are what the Finder actions run")
    p.add_argument("files", nargs="*", metavar="FILE", help="for sign and verify: the selected files")
    p.set_defaults(func=cmd_finder)

    p = add("bundle", "write the whole proof into one file to attach to a release")
    p.add_argument("-o", "--output", default="keyanchor-bundle.json", help="bundle file (default keyanchor-bundle.json)")
    p.add_argument("--v1", action="store_true",
                   help="old format without block headers and time-stamp tokens, for verifiers older than 0.2.0 "
                        "(no offline Bitcoin check)")
    p.set_defaults(func=cmd_bundle)

    p = add("verify", "check signatures, anchors, key chain and content")
    p.add_argument("--offline", action="store_true",
                   help="no network: Bitcoin is checked by the stored block headers' proof-of-work")
    p.add_argument("--explorer", action="append", metavar="URL",
                   help="Esplora API base URL, repeatable; all must agree (default: blockstream.info and "
                        "mempool.space)")
    p.add_argument("--live-github", action="store_true", help="also report whether GitHub still lists the key")
    p.add_argument("--file", action="append", help="check that a valid countersignature covers this file; repeatable")
    p.add_argument("--ref", action="append", help="check that a valid countersignature covers this git ref's tree; repeatable")
    p.add_argument("--history", action="append", metavar="REF",
                   help="check that a valid countersignature covers this ref's commit history; repeatable")
    p.add_argument("--repo", default=".", help="repository for --ref and --history (default .)")
    p.add_argument("--bundle", metavar="FILE", help="verify a release bundle instead of a .keyanchor/ store")
    p.add_argument("--format", choices=("text", "markdown", "json"), default="text",
                   help="text for people (default), markdown for GitHub job summaries, json for scripts")
    p.add_argument("--details", action="store_true", help="also print the per-statement technical report")
    fetches_from(p)
    p.add_argument("--no-fetch", action="store_true",
                   help="do not ask the calendars for finished proofs of pending statements (online checks ask them "
                        "and use what they get for this check only, never writing it)")
    p.add_argument("--trust-tsa", action="append", metavar="PEM",
                   help="trust time-stamp tokens that lead to this certificate (a time server's root or intermediate, "
                        "PEM, post-quantum keys only); repeatable; default: $KEYANCHOR_TRUST_TSA, separated by "
                        f"'{os.pathsep}'. Statements still waiting for Bitcoin then count as provisional where no "
                        "order of key events depends on them. Needs OpenSSL 3.5 or newer")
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
