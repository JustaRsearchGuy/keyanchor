"""SHA-256 digests of git tree contents and files, so countersignatures never rest on git's SHA-1 ids."""
from __future__ import annotations

import hashlib
import os
import subprocess
from typing import Dict, Iterator, List, Tuple

# Replacement refs (`git replace`) would show other objects than the ones stored; hash what is stored.
_ENV = {**os.environ, "GIT_NO_REPLACE_OBJECTS": "1"}


class GitError(Exception):
    pass


def _git(repo: str, *args: str, data: bytes = b"") -> bytes:
    proc = subprocess.run(["git", "-C", repo, *args], input=data, capture_output=True, env=_ENV)
    if proc.returncode != 0:
        raise GitError(f"git {' '.join(args)}: {proc.stderr.decode(errors='replace').strip()}")
    return proc.stdout


def resolve_commit(repo: str, ref: str) -> str:
    return _git(repo, "rev-parse", "--verify", "--end-of-options", f"{ref}^{{commit}}").decode().strip()


class GitObjects:
    """One `git cat-file --batch` process for a whole run. SHA-256 results are cached by object id: one
    repository never holds two different objects under the same id."""

    def __init__(self, repo: str) -> None:
        self._proc = subprocess.Popen(["git", "-C", repo, "cat-file", "--batch"], stdin=subprocess.PIPE,
                                      stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, env=_ENV)
        assert self._proc.stdin is not None and self._proc.stdout is not None
        self._in, self._out = self._proc.stdin, self._proc.stdout
        self._blobs: Dict[bytes, str] = {}
        self._trees: Dict[bytes, Tuple[str, int]] = {}

    def __enter__(self) -> "GitObjects":
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    def close(self) -> None:
        self._in.close()
        self._out.close()
        self._proc.wait()

    def _header(self, oid: bytes, kind: bytes) -> int:
        self._in.write(oid + b"\n")
        self._in.flush()  # without --buffer, git flushes after each object
        header = self._out.readline().rstrip(b"\n").split(b" ")
        if header == [oid, b"missing"]:
            raise GitError(f"object {oid.decode()} is missing from the repository")
        if len(header) != 3 or header[0] != oid or header[1] != kind or not header[2].isdigit():
            raise GitError(f"unexpected cat-file header for {oid.decode()}")
        return int(header[2])

    def _chunks(self, oid: bytes, remaining: int) -> Iterator[bytes]:
        while remaining:
            chunk = self._out.read(min(remaining, 1 << 20))
            if not chunk:
                raise GitError(f"truncated cat-file output for {oid.decode()}")
            remaining -= len(chunk)
            yield chunk
        if self._out.read(1) != b"\n":
            raise GitError(f"malformed cat-file output for {oid.decode()}")

    def read(self, oid: bytes, kind: bytes) -> bytes:
        """The raw content of a commit or tree (small objects; blobs are hashed in chunks instead)."""
        return b"".join(self._chunks(oid, self._header(oid, kind)))

    def blob_sha256(self, oid: bytes) -> str:
        digest = self._blobs.get(oid)
        if digest is None:
            h = hashlib.sha256()
            for chunk in self._chunks(oid, self._header(oid, b"blob")):
                h.update(chunk)
            digest = self._blobs[oid] = h.hexdigest()
        return digest

    def tree_sha256(self, oid: bytes) -> Tuple[str, int]:
        """(keyanchor-tree-v1 digest, file count) of a tree object (SPEC §3.1)."""
        cached = self._trees.get(oid)
        if cached is None:
            entries: List[Tuple[bytes, bytes, bytes, bytes]] = []
            self._collect(oid, b"", len(oid) // 2, entries)
            lines: List[bytes] = []
            for path, mode, kind, sha in sorted(entries):
                if kind == b"blob":
                    lines.append(mode + b" blob " + self.blob_sha256(sha).encode() + b" " + path)
                else:  # submodule: only its SHA-1 commit id exists
                    lines.append(mode + b" " + kind + b" sha1:" + sha + b" " + path)
            manifest = b"keyanchor-tree-v1\n" + b"".join(line + b"\n" for line in lines)
            cached = self._trees[oid] = (hashlib.sha256(manifest).hexdigest(), len(entries))
        return cached

    def _collect(self, oid: bytes, prefix: bytes, id_len: int, out: List[Tuple[bytes, bytes, bytes, bytes]]) -> None:
        """Every non-tree entry below a tree, with modes canonicalized as `git ls-tree` prints them."""
        data = self.read(oid, b"tree")
        pos = 0
        while pos < len(data):
            space = data.find(b" ", pos)
            nul = data.find(b"\0", space + 1)
            if space < 0 or nul < 0 or nul + 1 + id_len > len(data):
                raise GitError(f"malformed tree {oid.decode()}")
            try:
                mode = int(data[pos:space], 8)
            except ValueError:
                raise GitError(f"malformed tree {oid.decode()}") from None
            path = prefix + data[space + 1:nul]
            child = data[nul + 1:nul + 1 + id_len].hex().encode()
            pos = nul + 1 + id_len
            kind = mode & 0o170000
            if kind == 0o040000:
                self._collect(child, path + b"/", id_len, out)
            elif kind == 0o120000:
                out.append((path, b"120000", b"blob", child))
            elif kind == 0o100000:
                out.append((path, b"100755" if mode & 0o100 else b"100644", b"blob", child))
            else:  # git treats every other mode as a submodule (gitlink)
                out.append((path, b"160000", b"commit", child))


def tree_manifest(repo: str, ref: str) -> Tuple[str, str, int]:
    """Return (commit id, SHA-256 over the sorted per-file SHA-256 manifest, file count) for ref."""
    commit = resolve_commit(repo, ref)
    with GitObjects(repo) as objects:
        first = objects.read(commit.encode(), b"commit").split(b"\n", 1)[0]
        if not first.startswith(b"tree "):
            raise GitError(f"malformed commit {commit}")
        tree_sha256, count = objects.tree_sha256(first[5:])
    return commit, tree_sha256, count


def file_digest(path: str) -> Tuple[str, int]:
    h = hashlib.sha256()
    size = 0
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
            size += len(chunk)
    return h.hexdigest(), size
