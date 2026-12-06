"""Freeze a whole commit history in one SHA-256 digest (SPEC §3.2, `keyanchor-commit-v1`).

Every commit gets a leaf: SHA-256 over the canonical JSON of its headers, message, the SHA-256 manifest of its
tree and the leaves of its parents. Like git's own ids this is a hash chain, so the tip's leaf covers every
commit below it, but it rests on SHA-256 only. Git's ids are used to find objects, never signed or matched.
"""
from __future__ import annotations

import base64
import hashlib
import time
from dataclasses import dataclass
from typing import Dict, List, Optional, Sequence, Set, Tuple

from .canon import canonical
from .gitmanifest import GitError, GitObjects, _git, resolve_commit
from .verify import UNVERIFIABLE, Report, Subject, covering_subject

FORMAT = "keyanchor-commit-v1"
KIND = "git-history"
PREFIX = 12  # hex digits per commit in an item's `leaves`: enough to point at a commit, never to decide


@dataclass
class History:
    ref: str
    commit: str  # the tip's git id: informational, and how the verifier finds commits
    order: List[str]  # every reachable commit, parents before children
    leaves: Dict[str, str]  # git id -> keyanchor-commit-v1 leaf
    parents: Dict[str, List[str]]


def _text(value: bytes) -> object:
    """Bytes as a JSON value: the string when they are UTF-8, else {"base64": ...} (git stores any bytes)."""
    try:
        return value.decode("utf-8")
    except UnicodeDecodeError:
        return {"base64": base64.b64encode(value).decode()}


def parse_commit(raw: bytes) -> Tuple[bytes, List[bytes], List[Tuple[bytes, bytes]], bytes]:
    """(tree id, parent ids, other headers in stored order, message) of a raw commit object. Continuation
    lines of a multi-line header (gpgsig, mergetag) are joined with \\n, without their leading space."""
    head, blank, message = raw.partition(b"\n\n")
    if not blank and head.endswith(b"\n"):  # a commit without a message line
        head = head[:-1]
    headers: List[List[bytes]] = []
    for line in head.split(b"\n"):
        if line.startswith(b" ") and headers:
            headers[-1][1] += b"\n" + line[1:]
        else:
            name, _, value = line.partition(b" ")
            headers.append([name, value])
    # Git reads `tree` first and only the `parent` lines right after it; anything else is not the commit git
    # shows (a `parent` further down would be hashed as a parent but hidden from git log).
    names = [name for name, _ in headers]
    count = 0
    while 1 + count < len(names) and names[1 + count] == b"parent":
        count += 1
    if not names or names[0] != b"tree" or b"tree" in names[1:] or b"parent" in names[1 + count:]:
        raise GitError("malformed commit: it must start with one tree line, directly followed by its parent lines")
    parents = [value for _, value in headers[1:1 + count]]
    return headers[0][1], parents, [(n, v) for n, v in headers[1 + count:]], message


def commit_leaf(tree_sha256: str, parent_leaves: Sequence[str], headers: Sequence[Tuple[bytes, bytes]], message: bytes) -> str:
    return hashlib.sha256(canonical({
        "format": FORMAT, "tree_sha256": tree_sha256, "parents": list(parent_leaves),
        "headers": [[_text(name), _text(value)] for name, value in headers], "message": _text(message),
    })).hexdigest()


def walk(repo: str, ref: str) -> History:
    """Leaves of every commit reachable from ref. Parents come from the stored objects themselves, so grafts
    and replacement refs cannot change what is hashed."""
    if _git(repo, "rev-parse", "--is-shallow-repository").strip() == b"true":
        raise GitError("this is a shallow clone, so older commits are missing: run `git fetch --unshallow` first")
    try:
        tip = resolve_commit(repo, ref)
    except GitError:
        raise GitError(f"{ref} names no commit here (an unknown ref, or a repository without commits)") from None
    leaves: Dict[str, str] = {}
    parents: Dict[str, List[str]] = {}
    order: List[str] = []
    parsed: Dict[str, Tuple[bytes, List[bytes], List[Tuple[bytes, bytes]], bytes]] = {}
    with GitObjects(repo) as objects:
        stack = [tip]
        while stack:  # depth-first, iterative: histories are far deeper than Python's recursion limit
            oid = stack[-1]
            if oid in leaves:
                stack.pop()
                continue
            if oid not in parsed:
                parsed[oid] = parse_commit(objects.read(oid.encode(), b"commit"))
            tree, parent_ids, headers, message = parsed[oid]
            todo = [p.decode() for p in parent_ids if p.decode() not in leaves]
            if todo:
                stack.extend(reversed(todo))  # first parent first
                continue
            del parsed[oid]
            stack.pop()
            parents[oid] = [p.decode() for p in parent_ids]
            leaves[oid] = commit_leaf(objects.tree_sha256(tree)[0], [leaves[p] for p in parents[oid]], headers, message)
            order.append(oid)
    return History(ref, tip, order, leaves, parents)


def item(history: History) -> dict:
    return {"kind": KIND, "ref": history.ref, "commit": history.commit, "commits": len(history.order),
            "history_sha256": history.leaves[history.commit],
            "leaves": "".join(sorted(leaf[:PREFIX] for leaf in history.leaves.values()))}


def _ancestors(history: History, oid: str) -> int:
    seen = {oid}
    stack = [oid]
    while stack:
        for parent in history.parents[stack.pop()]:
            if parent not in seen:
                seen.add(parent)
                stack.append(parent)
    return len(seen)


def _signed_prefixes(entry: dict) -> Optional[Set[str]]:
    leaves = entry.get("leaves")
    if not isinstance(leaves, str) or not leaves or len(leaves) % PREFIX:
        return None
    return {leaves[i:i + PREFIX] for i in range(0, len(leaves), PREFIX)}


def _describe(repo: str, oid: str) -> str:
    """'<id> from <author date> "<subject>"' for a report line; only the id if the commit reads oddly."""
    try:
        _, _, headers, message = parse_commit(_git(repo, "cat-file", "commit", oid))
        author = next(value for name, value in headers if name == b"author")
        stamp = time.strftime("%Y-%m-%d", time.gmtime(int(author.rsplit(b" ", 2)[1])))
    except (GitError, StopIteration, IndexError, ValueError, OverflowError, OSError):
        return oid[:12]
    subject = message.split(b"\n", 1)[0].decode("utf-8", errors="replace").strip()
    subject = subject if len(subject) <= 60 else subject[:57] + "..."
    return f'{oid[:12]} from {stamp} "{subject}"'


def _explain(report: Report, history: History, repo: str) -> List[str]:
    """Where a history no longer matches: compare its leaves with the closest countersigned history's prefixes
    (most commits in common, then the same ref name). Informational only: the verdict rests on the full tip leaf."""
    best: Optional[Tuple[Tuple[int, bool], dict, Set[str]]] = None
    for address in report.countersigns:
        loaded = report.loaded[address]
        for entry in [] if loaded.problems else loaded.statement["items"]:
            signed = _signed_prefixes(entry) if entry.get("kind") == KIND else None
            if signed is None:
                continue
            score = (sum(leaf[:PREFIX] in signed for leaf in history.leaves.values()), entry.get("ref") == history.ref)
            if best is None or score > best[0]:
                best = (score, entry, signed)
    if best is None or best[0] == (0, False):
        return []
    _, entry, signed = best
    name = entry.get("ref")
    changed = [oid for oid in history.order if history.leaves[oid][:PREFIX] not in signed]
    if not changed:
        missing = len(signed) - len(history.order)
        return [f"{history.ref} is older than the countersigned {name}: "
                f"{missing if missing > 0 else 'some'} countersigned commits are not here"]
    # Parents come before children in history.order, so the first changed commit has unchanged parents only:
    # its own content (message, author, files, parent order) differs from what was countersigned.
    return [f"first changed commit: {_describe(repo, changed[0])}",
            f"{len(changed)} of {len(history.order)} commits {'differs' if len(changed) == 1 else 'differ'} "
            f"from the countersigned {name}"]


def check(report: Report, refs: Sequence[str], repo: str) -> List[Subject]:
    """Is each ref's history covered? Yes when a countersigned history's tip leaf is the leaf of the ref or
    of one of its ancestors: newer commits on top are allowed, any change below the signed tip is not."""
    subjects: List[Subject] = []
    for ref in refs:
        try:
            history = walk(repo, ref)
        except GitError as exc:
            subjects.append(Subject(f"history {ref}", UNVERIFIABLE, [str(exc)]))
            continue
        tips = {leaf: oid for oid, leaf in history.leaves.items()}
        found: List[Tuple[str, str]] = []  # (signed tip leaf, status of the countersignature carrying it)

        def matches(entry: dict) -> bool:
            value = entry.get("history_sha256")
            return isinstance(value, str) and value in tips

        label = f"history {ref} · {len(history.order)} commits · tip {history.commit[:12]}"
        subject = covering_subject(report, label, KIND, matches)
        for address, status in report.countersigns.items():
            loaded = report.loaded[address]
            for entry in [] if loaded.problems else loaded.statement["items"]:
                if entry.get("kind") == KIND and matches(entry):
                    found.append((entry["history_sha256"], status))
        if found:
            newer = len(history.order) - max(_ancestors(history, tips[leaf]) for leaf, status in found
                                              if status == subject.status)
            if newer:
                subject.notes.append(f"{newer} newer commit{'s' if newer != 1 else ''} on top "
                                     f"{'are' if newer != 1 else 'is'} not countersigned yet")
        else:
            subject.notes.extend(_explain(report, history, repo))
        subjects.append(subject)
    return subjects
