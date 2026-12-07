"""Verify statements, anchors and the key chain.

Rules (adapted from ERC-8373 to SSH keys):
- A binding needs signatures by both the classical key and the PQ key.
- Per classical key, the binding with the earliest proven anchor wins; later ones are ignored.
- A rotation extends the chain only if signed by the current PQ key and the new one, anchored strictly
  after its predecessor and before any revocation of it.
- A revocation (signed by the revoked key) ends that key's authority from its own anchor.
- A countersignature counts only if its signer was the in-force key at the countersignature's anchor.
Order always uses the anchoring Bitcoin block height, never the self-declared created_at and never block
header time (header times are not monotonic: a later block may carry an earlier timestamp).
Time-stamp tokens from servers the verifier trusts (SPEC §5.2) can only make a statement that is still waiting
for Bitcoin provisional, and only where no order between key events depends on it.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Callable, Dict, List, Optional, Sequence

from . import ots, tsa
from .gitmanifest import GitError, file_digest, tree_manifest
from .ssh import CLASSICAL_KEY_TYPES, EXPERIMENTAL_PQ_KEY_TYPE, PQ_KEY_TYPES, SshError, key_type, parse_public_key
from .ssh import verify as ssh_verify
from .store import Loaded, Store, namespace

VERIFIED, PROVISIONAL, PENDING, UNVERIFIABLE, REFUTED = "verified", "provisional", "pending", "unverifiable", "refuted"
_RANK = {VERIFIED: 0, PROVISIONAL: 1, PENDING: 2, UNVERIFIABLE: 3, REFUTED: 4}
EXIT_CODES = {VERIFIED: 0, REFUTED: 1, UNVERIFIABLE: 2, PENDING: 3, PROVISIONAL: 4}


@dataclass
class StatementResult:
    address: str
    type: str
    signatures: str = VERIFIED
    anchor: ots.AnchorResult = field(default_factory=lambda: ots.AnchorResult("missing"))
    notes: List[str] = field(default_factory=list)
    tokens: List[tsa.TokenCheck] = field(default_factory=list)
    provisional: bool = False  # waiting for Bitcoin, but a time server the verifier trusts vouches for it (§5.2)

    def refute(self, note: str) -> None:
        self.signatures = REFUTED
        self.notes.append(note)

    def trusted_time(self) -> Optional[int]:
        """Earliest time a server the verifier trusts put on this statement; None without such a token."""
        times = [token.gen_time for token in self.tokens if token.status == tsa.TRUSTED and token.gen_time is not None]
        return min(times) if times else None


@dataclass
class ChainMember:
    address: str
    pq_key: str
    height: int
    time: int
    revoked_height: Optional[int] = None
    offline: bool = False  # anchor proven by a stored header's proof-of-work only


@dataclass
class Chain:
    classical_key: str
    members: List[ChainMember] = field(default_factory=list)
    status: str = VERIFIED
    notes: List[str] = field(default_factory=list)
    order_offline: bool = False  # several key events, heights only claimed offline: the order is not decided

    def in_force(self, height: int) -> Optional[ChainMember]:
        governing = None
        for member in self.members:
            if member.height <= height:
                governing = member
        if governing is None or (governing.revoked_height is not None and governing.revoked_height <= height):
            return None
        return governing


@dataclass
class Report:
    statements: Dict[str, StatementResult]
    chains: List[Chain]
    countersigns: Dict[str, str]
    overall: str
    loaded: Dict[str, Loaded] = field(default_factory=dict)


@dataclass
class Subject:
    """A file or git ref a verifier asks about: is it covered by a valid countersignature?"""
    label: str
    status: str
    notes: List[str] = field(default_factory=list)


def worst(*statuses: str) -> str:
    return max(statuses, key=lambda s: _RANK[s])


def _pq_key_of(loaded: Optional[Loaded]) -> Optional[str]:
    if loaded is None or loaded.problems or loaded.type not in ("binding", "rotation"):
        return None
    return loaded.statement.get("pq_key")


def _check_signatures(item: Loaded, all_statements: Dict[str, Loaded], result: StatementResult) -> None:
    s = item.statement
    ns = namespace(item.type)

    def check(role: str, public_key: Optional[str], allowed_types: frozenset) -> None:
        if not public_key:
            result.refute(f"{role}: no key to verify against")
            return
        try:
            public_key = parse_public_key(public_key)
        except SshError as exc:
            result.refute(f"{role}: {exc}")
            return
        if key_type(public_key) == EXPERIMENTAL_PQ_KEY_TYPE:
            result.refute(f"{role}: experimental pre-10.6 post-quantum key; OpenSSH 10.6+ cannot verify it")
            return
        if key_type(public_key) not in allowed_types:
            result.refute(f"{role}: key type {key_type(public_key)} not allowed here")
            return
        if not ssh_verify(public_key, ns, item.raw, item.signatures.get(role, b"")):
            result.refute(f"{role}: signature does not verify")

    if item.type == "binding":
        check("classical", s.get("classical_key"), CLASSICAL_KEY_TYPES)
        check("pq", s.get("pq_key"), PQ_KEY_TYPES)
        github = (s.get("identity") or {}).get("github")
        if github and s.get("classical_key") not in github.get("keys", []):
            result.refute("identity: classical key is not in the embedded GitHub key snapshot")
        forge = (s.get("identity") or {}).get("forge")
        if forge and s.get("classical_key") not in forge.get("keys", []):
            result.refute(f"identity: classical key is not in the embedded {forge.get('host')} key snapshot")
    elif item.type == "rotation":
        predecessor = all_statements.get(str(s.get("predecessor")))
        if _pq_key_of(predecessor) is None:
            result.refute("predecessor statement missing or holds no PQ key")
            return
        check("predecessor", _pq_key_of(predecessor), PQ_KEY_TYPES)
        check("self", s.get("pq_key"), PQ_KEY_TYPES)
    elif item.type == "revocation":
        target = all_statements.get(str(s.get("revokes")))
        if _pq_key_of(target) is None:
            result.refute("revoked statement missing or holds no PQ key")
            return
        check("authority", _pq_key_of(target), PQ_KEY_TYPES)
    elif item.type == "countersign":
        signer = all_statements.get(str(s.get("signer")))
        if _pq_key_of(signer) is None:
            result.refute("signer statement missing or holds no PQ key")
            return
        check("signer", _pq_key_of(signer), PQ_KEY_TYPES)


def _check_anchor(item: Loaded, lookup: Optional[ots.BlockLookup], header: Optional[ots.HeaderSource]) -> ots.AnchorResult:
    if item.ots is None:  # never reached a calendar: only stamping helps, waiting does not
        return ots.AnchorResult("unstamped", detail="no .ots proof; `keyanchor stamp` sends it")
    try:
        ts = ots.read_detached(item.ots)
    except ots.OtsError as exc:
        return ots.AnchorResult("refuted", detail=f"proof unreadable: {exc}")
    if ts.msg.hex() != item.address:
        return ots.AnchorResult("refuted", detail="proof covers a different digest")
    return ots.check_anchor(ts, lookup, header)


def _anchor_status(anchor: ots.AnchorResult) -> str:
    return {"anchored": VERIFIED, "pending": PENDING, "missing": PENDING, "unstamped": PENDING,
            "refuted": REFUTED}.get(anchor.status, UNVERIFIABLE)


def _waiting(result: StatementResult) -> bool:
    """Valid signatures and a Bitcoin anchor that is only pending (not unverifiable, not refuted)."""
    return result.signatures == VERIFIED and result.anchor.status != "anchored" and _anchor_status(result.anchor) == PENDING


def _named_by_key_events(statements: Dict[str, Loaded], results: Dict[str, StatementResult]) -> set:
    """Addresses that a rotation or revocation with valid signatures names, whatever its anchor: for these keys
    the order of events matters, so a time server never decides anything about them (§5.2)."""
    named = set()
    for address, item in statements.items():
        if results[address].signatures == VERIFIED and item.type in ("rotation", "revocation"):
            named.add(item.statement["predecessor" if item.type == "rotation" else "revokes"])
    return named


def _resolve_chains(statements: Dict[str, Loaded], results: Dict[str, StatementResult], named: set) -> List[Chain]:
    def usable(address: str) -> bool:
        r = results[address]
        return r.signatures == VERIFIED and r.anchor.status == "anchored"

    def unresolved(address: str) -> bool:  # valid signatures, anchor not yet provable
        r = results[address]
        return r.signatures == VERIFIED and r.anchor.status != "anchored" and _anchor_status(r.anchor) != REFUTED

    by_type: Dict[str, List[Loaded]] = {}
    for item in statements.values():
        by_type.setdefault(item.type, []).append(item)

    bindings_by_key: Dict[str, List[Loaded]] = {}
    for item in by_type.get("binding", []):
        if results[item.address].signatures == VERIFIED:
            bindings_by_key.setdefault(item.statement["classical_key"], []).append(item)

    def height(item: Loaded) -> int:
        return results[item.address].anchor.height  # type: ignore[return-value]  # set when usable

    def member(item: Loaded) -> ChainMember:
        anchor = results[item.address].anchor
        return ChainMember(item.address, item.statement["pq_key"], height(item), anchor.time or 0, offline=anchor.offline)

    chains: List[Chain] = []
    for classical_key, bindings in sorted(bindings_by_key.items()):
        chain = Chain(classical_key=classical_key)
        chains.append(chain)
        anchored = sorted((b for b in bindings if usable(b.address)), key=height)
        if not anchored:
            # Waiting for Bitcoin only when an anchor is really pending; an anchor that could not be checked
            # (offline, explorer down) is unverifiable, never "come back in a few hours".
            chain.status = PENDING if any(unresolved(b.address) and _anchor_status(results[b.address].anchor) == PENDING
                                          for b in bindings) else UNVERIFIABLE
            chain.notes.append("no binding with a proven Bitcoin anchor yet")
            only = results[bindings[0].address]
            if chain.status == PENDING and len(bindings) == 1 and _waiting(only) and only.trusted_time() is not None \
                    and only.address not in named:
                chain.status = PROVISIONAL  # §5.2: the only binding for this key, no key events that need an order
                only.provisional = True
                chain.notes[-1] = "provisional: a time server you trust vouches for it until Bitcoin confirms it"
            continue
        first = anchored[0]
        if len(anchored) > 1 and height(anchored[1]) == height(first):
            chain.status = UNVERIFIABLE
            chain.notes.append("two bindings anchored in the same block: earliest cannot be decided")
            continue
        for later in anchored[1:]:
            results[later.address].notes.append(f"ignored: binding {first.address[:12]} for the same key was anchored earlier")
        for other in bindings:
            if other is not first and unresolved(other.address):
                results[other.address].notes.append("not yet anchored; cannot displace the anchored binding")
        chain.members.append(member(first))

        revocations = [r for r in by_type.get("revocation", []) if usable(r.address)]

        def revoked_at(address: str) -> Optional[int]:
            heights = [height(r) for r in revocations if r.statement.get("revokes") == address]
            return min(heights) if heights else None

        chain.members[0].revoked_height = revoked_at(first.address)
        while True:
            tip = chain.members[-1]
            successors = [r for r in by_type.get("rotation", []) if r.statement.get("predecessor") == tip.address]
            admissible = []
            for rotation in successors:
                result = results[rotation.address]
                if not usable(rotation.address):
                    if unresolved(rotation.address):
                        status = _anchor_status(result.anchor)
                        chain.status = worst(chain.status, status)
                        result.notes.append("rotation not yet anchored" if status == PENDING else result.anchor.detail)
                    continue
                h = height(rotation)
                if h <= tip.height:
                    result.refute("rotation anchored before or with its predecessor")
                elif tip.revoked_height is not None and h >= tip.revoked_height:
                    result.refute("rotation anchored after its predecessor was revoked")
                else:
                    admissible.append(rotation)
            if not admissible:
                break
            admissible.sort(key=height)
            if len(admissible) > 1 and height(admissible[1]) == height(admissible[0]):
                chain.status = worst(chain.status, UNVERIFIABLE)
                chain.notes.append("two rotations anchored in the same block: successor cannot be decided")
                break
            for loser in admissible[1:]:
                results[loser.address].notes.append("ignored: competing rotation anchored later")
            nxt = member(admissible[0])
            nxt.revoked_height = revoked_at(nxt.address)
            chain.members.append(nxt)
    return chains


def _provisional_countersign(item: Loaded, results: Dict[str, StatementResult], statements: Dict[str, Loaded],
                             chains: List[Chain], named: set) -> bool:
    """§5.2: a countersignature waiting for Bitcoin is provisional when a trusted server vouches for it, its signer is
    a binding that is verified or provisional, that binding is the only one for its classical key, and no rotation or
    revocation names it. Then the signer is the chain's only key, and only its holder can countersign: an earlier
    or later Bitcoin anchor would change no one's authority."""
    when = results[item.address].trusted_time()
    signer = statements.get(str(item.statement.get("signer")))
    if when is None or not _waiting(results[item.address]) or signer is None or signer.type != "binding" \
            or results[signer.address].signatures != VERIFIED or signer.address in named:
        return False
    key = signer.statement["classical_key"]
    if sum(1 for other in statements.values() if other.type == "binding" and not other.problems
           and other.statement["classical_key"] == key and results[other.address].signatures == VERIFIED) != 1:
        return False
    if results[signer.address].provisional:
        return results[signer.address].trusted_time() <= when  # type: ignore[operator]  # set when provisional
    return any(chain.status == VERIFIED and [m.address for m in chain.members] == [signer.address] for chain in chains)


def verify_store(store: Store, lookup: Optional[ots.BlockLookup], trust: Optional[tsa.Trust] = None) -> Report:
    """lookup=None: offline; anchors are then proven by the store's block headers where it has them.
    trust: certificates of time servers the verifier trusts (§5.2); None counts no time-stamp token."""
    statements = store.load_all()
    results: Dict[str, StatementResult] = {}
    for address, item in statements.items():
        result = StatementResult(address=address, type=item.type)
        results[address] = result
        for problem in item.problems:
            result.refute(problem)
        if result.signatures == VERIFIED:
            _check_signatures(item, statements, result)
        result.anchor = _check_anchor(item, lookup, store.header if lookup is None else None)
        result.tokens = [tsa.check_token(name, raw, address, trust) for name, raw in sorted(item.tokens.items())]

    named = _named_by_key_events(statements, results)
    chains = _resolve_chains(statements, results, named)
    if any(r.anchor.offline for r in results.values()):
        _undecided_offline(statements, results, chains)
    members = {m.address: chain for chain in chains for m in chain.members}
    chain_of_key = {chain.classical_key: chain for chain in chains}

    def root_binding(address: str) -> Optional[Loaded]:
        """Follow rotation predecessors back to the binding (bounded: every hop is a distinct statement)."""
        item = statements.get(address)
        for _ in range(len(statements)):
            if item is None or item.problems or item.type == "binding":
                return None if item is None or item.problems else item
            if item.type != "rotation":
                return None
            item = statements.get(item.statement["predecessor"])
        return None

    countersigns: Dict[str, str] = {}
    for item in statements.values():
        if item.type != "countersign":
            continue
        result = results[item.address]
        if result.signatures != VERIFIED:
            countersigns[item.address] = REFUTED
            continue
        signer = str(item.statement.get("signer"))
        chain = members.get(signer)
        if result.anchor.status != "anchored":
            countersigns[item.address] = worst(PENDING, _anchor_status(result.anchor))
            if _provisional_countersign(item, results, statements, chains, named):
                countersigns[item.address] = PROVISIONAL
                result.provisional = True
            continue
        if chain is None:
            root = root_binding(signer)
            undecided = chain_of_key.get(root.statement["classical_key"]) if root else None
            if signer in results and results[signer].signatures == VERIFIED and results[signer].anchor.status != "anchored":
                # SPEC §6.5: the countersignature takes the undecided signer's status (pending, or unverifiable
                # when the signer's anchor cannot be checked), never better.
                countersigns[item.address] = worst(PENDING, _anchor_status(results[signer].anchor))
            elif undecided is not None and undecided.status != VERIFIED:
                countersigns[item.address] = undecided.status  # chain stopped at an open question
                result.notes.append("signer's key chain is not resolved yet")
            else:
                countersigns[item.address] = REFUTED
                result.notes.append("signer is not part of any resolved key chain")
            continue
        if chain.order_offline:
            countersigns[item.address] = UNVERIFIABLE
            result.notes.append("signer's key chain has several key events: verify online to decide their order")
            continue
        governing = chain.in_force(result.anchor.height)  # type: ignore[arg-type]  # anchored here
        if governing is None or governing.address != signer:
            countersigns[item.address] = REFUTED
            result.notes.append("signer key was not in force at the countersignature's anchor time")
        else:
            countersigns[item.address] = VERIFIED

    statuses = [VERIFIED]
    for result in results.values():
        statuses.append(result.signatures)
        statuses.append(PROVISIONAL if result.provisional else _anchor_status(result.anchor))
    statuses.extend(chain.status for chain in chains)
    statuses.extend(countersigns.values())
    if not statements:
        statuses.append(UNVERIFIABLE)
    return Report(results, chains, countersigns, worst(*statuses), statements)


def _undecided_offline(statements: Dict[str, Loaded], results: Dict[str, StatementResult], chains: List[Chain]) -> None:
    """Offline, an anchor's height is only the proof's claim: headers do not carry it and the proof does not cover
    it, so anyone can relabel a real anchor to another height of the same difficulty period (or past the table).
    Proof-of-work still proves that each anchor exists; which of several key events came first (earliest binding,
    rotations, revocations) is left to an online check. Events whose anchor could not be checked offline count
    too: they might be the earlier ones."""
    def counts(address: str) -> bool:
        return results[address].signatures == VERIFIED and results[address].anchor.status in ("anchored", "unverifiable")

    events = [a for a, item in statements.items() if item.type in ("rotation", "revocation") and counts(a)]
    for chain in chains:
        bindings = [a for a, item in statements.items() if item.type == "binding" and not item.problems
                    and item.statement["classical_key"] == chain.classical_key and counts(a)]
        if len(bindings) + len(events) > 1:
            chain.order_offline = True
            chain.status = worst(chain.status, UNVERIFIABLE)
            chain.notes.append("several key events checked offline only: verify online to decide their order")


def covering_subject(report: Report, label: str, kind: str, matches: Callable[[dict], bool]) -> Subject:
    """Best status among countersignatures with an item of this kind that matches; refuted if none does."""
    covering: List[str] = []
    names: List[str] = []
    for address, status in report.countersigns.items():
        loaded = report.loaded[address]
        for entry in [] if loaded.problems else loaded.statement["items"]:
            if entry.get("kind") == kind and matches(entry):
                covering.append(status)
                anchor = report.statements[address].anchor
                name = entry.get("name") or entry.get("ref")
                if status == VERIFIED:
                    names.append(f"matches countersigned {name} · vouched in Bitcoin block {anchor.height:,}")
                elif status == PROVISIONAL:
                    names.append(f"matches countersigned {name} · provisional: a time server you trust vouches for "
                                 "it until Bitcoin confirms it")
                else:
                    names.append(f"matches countersigned {name} · countersignature {status}")
    if not covering:
        return Subject(label, REFUTED, ["no countersignature in this store covers this exact content"])
    return Subject(label, min(covering, key=lambda s: _RANK[s]), names)


def check_subjects(report: Report, files: Sequence[str], refs: Sequence[str], repo: str) -> List[Subject]:
    """Match local content against countersigned digests: SHA-256 of files, keyanchor-tree-v1 of git refs."""
    subjects: List[Subject] = []
    for path in files:
        label = f"file {path}"
        try:
            digest, _ = file_digest(path)
        except OSError as exc:
            subjects.append(Subject(label, UNVERIFIABLE, [f"cannot read: {exc.strerror or exc}"]))
            continue
        subjects.append(covering_subject(report, label, "file", lambda entry: entry.get("sha256") == digest))
    for ref in refs:
        try:
            commit, tree_sha256, _ = tree_manifest(repo, ref)
        except GitError as exc:
            subjects.append(Subject(f"ref {ref}", UNVERIFIABLE, [str(exc)]))
            continue
        # Matched by SHA-256 tree content, never by the SHA-1 commit id.
        subjects.append(covering_subject(report, f"ref {ref} · commit {commit[:12]}", "git-tree",
                                         lambda entry: entry.get("tree_sha256") == tree_sha256))
    return subjects


def format_report(report: Report) -> str:
    lines: List[str] = []
    for chain in report.chains:
        lines.append(f"chain for {chain.classical_key.split(' ')[0]} …{chain.classical_key[-12:]}: {chain.status}")
        for member in chain.members:
            revoked = f", revoked at block {member.revoked_height}" if member.revoked_height is not None else ""
            lines.append(f"  {member.address[:12]} {member.pq_key.split(' ')[0]} block {member.height} (t={member.time}){revoked}")
        lines.extend(f"  note: {note}" for note in chain.notes)
    for address, result in sorted(report.statements.items(), key=lambda kv: kv[1].type):
        extra = f" [countersign: {report.countersigns[address]}]" if address in report.countersigns else ""
        anchor = result.anchor.status + (f" @block {result.anchor.height}" if result.anchor.height is not None else "")
        lines.append(f"{result.type:<11} {address[:12]}  signatures: {result.signatures:<9} anchor: {anchor}{extra}")
        if result.anchor.detail and result.anchor.status != "anchored":
            lines.append(f"            anchor: {result.anchor.detail}")
        lines.extend(f"            {note}" for note in result.notes)
        for token in result.tokens:
            lines.append(f"            time-stamp token {token.name[65:81]}: {token.status}, {token.signer or '?'} "
                         f"t={token.gen_time}" + (f" ({token.note})" if token.note else ""))
    lines.append(f"overall: {report.overall}")
    return "\n".join(lines)
