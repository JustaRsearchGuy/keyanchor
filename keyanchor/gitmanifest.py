"""SHA-256 digests of git tree contents and files, so countersignatures never rest on git's SHA-1 ids."""
from __future__ import annotations

import hashlib
import subprocess
from typing import Dict, List, Tuple


class GitError(Exception):
    pass


def _git(repo: str, *args: str, data: bytes = b"") -> bytes:
    proc = subprocess.run(["git", "-C", repo, *args], input=data, capture_output=True)
    if proc.returncode != 0:
        raise GitError(f"git {' '.join(args)}: {proc.stderr.decode(errors='replace').strip()}")
    return proc.stdout


def _blob_sha256(repo: str, shas: List[bytes]) -> Dict[bytes, str]:
    """Hash blobs one at a time through `git cat-file --batch`, so memory stays bounded on large repos."""
    out: Dict[bytes, str] = {}
    if not shas:
        return out
    proc = subprocess.Popen(["git", "-C", repo, "cat-file", "--batch"], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
    assert proc.stdin is not None and proc.stdout is not None
    try:
        for sha in shas:
            proc.stdin.write(sha + b"\n")
            proc.stdin.flush()  # without --buffer, git flushes after each object
            header = proc.stdout.readline().rstrip(b"\n").split(b" ")
            if len(header) != 3 or header[0] != sha or header[1] != b"blob":
                raise GitError(f"unexpected cat-file header for {sha.decode()}")
            remaining = int(header[2])
            h = hashlib.sha256()
            while remaining:
                chunk = proc.stdout.read(min(remaining, 1 << 20))
                if not chunk:
                    raise GitError(f"truncated cat-file output for {sha.decode()}")
                h.update(chunk)
                remaining -= len(chunk)
            if proc.stdout.read(1) != b"\n":
                raise GitError(f"malformed cat-file output for {sha.decode()}")
            out[sha] = h.hexdigest()
    finally:
        proc.stdin.close()
        proc.stdout.close()
        proc.wait()
    return out


def tree_manifest(repo: str, ref: str) -> Tuple[str, str, int]:
    """Return (commit id, SHA-256 over the sorted per-file SHA-256 manifest, file count) for ref."""
    commit = _git(repo, "rev-parse", "--verify", "--end-of-options", f"{ref}^{{commit}}").decode().strip()
    listing = _git(repo, "ls-tree", "-r", "-z", "--full-tree", commit)
    entries: List[Tuple[bytes, bytes, bytes, bytes]] = []
    for record in listing.split(b"\0"):
        if not record:
            continue
        meta, path = record.split(b"\t", 1)
        mode, kind, sha = meta.split(b" ")
        entries.append((path, mode, kind, sha))
    blob_hashes = _blob_sha256(repo, sorted({sha for _, _, kind, sha in entries if kind == b"blob"}))
    lines: List[bytes] = []
    for path, mode, kind, sha in sorted(entries):
        if kind == b"blob":
            lines.append(mode + b" blob " + blob_hashes[sha].encode() + b" " + path)
        else:  # submodule: only its SHA-1 commit id exists
            lines.append(mode + b" " + kind + b" sha1:" + sha + b" " + path)
    manifest = b"keyanchor-tree-v1\n" + b"".join(line + b"\n" for line in lines)
    return commit, hashlib.sha256(manifest).hexdigest(), len(entries)


def file_digest(path: str) -> Tuple[str, int]:
    h = hashlib.sha256()
    size = 0
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
            size += len(chunk)
    return h.hexdigest(), size
