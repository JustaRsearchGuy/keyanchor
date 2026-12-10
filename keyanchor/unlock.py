"""Touch ID unlock for the post-quantum key on macOS (roadmap item 11).

The key stays an OpenSSH key file. Its passphrase becomes a long random value that nobody types; the
`keyanchor-unlock` helper keeps it locked by Secure Enclave keys and hands it to `ssh-keygen` (as
SSH_ASKPASS) only after Touch ID, Apple Watch or the login password. Signatures do not change at all.
The lock is version 2 (ML-KEM-768 + P-256, roadmap item 27) on macOS 26 or later, else version 1 (P-256).

Turning it on never puts the key at risk: the random passphrase is locked and Touch ID is tested before
the key file is re-encrypted, and the existing backup (file + current passphrase) stays valid, because
re-encrypting changes the file's wrapping, not the key."""
from __future__ import annotations

import hashlib
import json
import os
import secrets
import shlex
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
from typing import Dict, List, Optional

from .ssh import SshError, public_key_of, ssh_keygen

HELPER = "keyanchor-unlock"
_DEV_HELPER = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                           "macos", "unlock", ".build", "release", HELPER)


class UnlockError(Exception):
    pass


def config_dir() -> str:
    """keyanchor's local settings: never published, never inside a repository."""
    base = os.environ.get("XDG_CONFIG_HOME") or os.path.join(os.path.expanduser("~"), ".config")
    return os.path.join(base, "keyanchor")


def helper() -> Optional[str]:
    """The helper binary: KEYANCHOR_UNLOCK_HELPER, PATH (Homebrew installs it), or a checkout's own build."""
    if sys.platform != "darwin":
        return None
    for candidate in (os.environ.get("KEYANCHOR_UNLOCK_HELPER"), shutil.which(HELPER), _DEV_HELPER):
        if candidate and os.access(candidate, os.X_OK):
            return candidate
    return None


def wrap_file(public_key: str) -> str:
    """Where the locked passphrase of this post-quantum key lives (one file per key, mode 600)."""
    return os.path.join(config_dir(), "unlock", hashlib.sha256(public_key.encode()).hexdigest()[:32] + ".json")


def _private_key_public(key_path: str) -> Optional[str]:
    """Public key of a private key file; None for a .pub (signed by an agent) or a missing key."""
    if key_path.endswith(".pub") or not os.path.exists(key_path + ".pub"):
        return None
    try:
        return public_key_of(key_path)
    except SshError:
        return None


def is_on(key_path: str) -> bool:
    public = _private_key_public(key_path)
    return bool(public and os.path.exists(wrap_file(public)))


LOCKS = {1: "P-256 only (version 1, classical)", 2: "ML-KEM-768 + P-256 (version 2, post-quantum)"}


def lock_version(key_path: str) -> Optional[int]:
    """Version of this key's lock, read from the lock file itself (no Touch ID); None when Touch ID is off or the
    file is not a lock file."""
    public = _private_key_public(key_path)
    if not public:
        return None
    try:
        with open(wrap_file(public), encoding="utf-8") as fh:
            version = json.load(fh).get("version")
    except (OSError, ValueError, AttributeError):
        return None
    return version if type(version) is int else None


def describe_lock(version: Optional[int]) -> str:
    if version is None:
        return "unreadable lock file"
    return LOCKS.get(version, f"version {version}, unknown to this keyanchor")


def newest_lock() -> int:
    """The lock version the helper writes on this Mac: 2 where the Secure Enclave has ML-KEM-768 (macOS 26 or
    later), else 1. A helper older than version 2 has no `lock-version` and counts as 1."""
    try:
        answer = _run_helper(["lock-version"]).strip()
    except UnlockError:
        return 1
    return int(answer) if answer.isdigit() else 1


def signing_env(key_path: str) -> Optional[Dict[str, str]]:
    """Extra environment for `ssh-keygen -Y sign` when Touch ID is on for this key, else None."""
    public = _private_key_public(key_path)
    tool = helper()
    if not public or not tool or not os.path.exists(wrap_file(public)):
        return None
    return {"SSH_ASKPASS": tool, "SSH_ASKPASS_REQUIRE": "force", "KEYANCHOR_UNLOCK_MODE": "askpass",
            "KEYANCHOR_UNLOCK_WRAP": wrap_file(public), "KEYANCHOR_UNLOCK_REASON": "sign with your keyanchor post-quantum key"}


def _run_helper(args: List[str], stdin: Optional[str] = None) -> str:
    tool = helper()
    if not tool:
        raise UnlockError(f"{HELPER} is not installed: Homebrew installs it on macOS (`brew install "
                          "JustaRsearchGuy/tap/keyanchor`); in a checkout run `swift build -c release "
                          "--package-path macos/unlock`")
    try:
        proc = subprocess.run([tool, *args], input=stdin, capture_output=True, text=True, timeout=120)
    except subprocess.TimeoutExpired:
        raise UnlockError("no Touch ID answer within 2 minutes; nothing changed") from None
    if proc.returncode != 0:
        raise UnlockError(proc.stderr.strip().replace(f"{HELPER}: ", "") or f"{HELPER} failed")
    return proc.stdout


def is_encrypted(key_path: str) -> bool:
    """True when the key file has a passphrase (an empty one is no passphrase)."""
    proc = subprocess.run([ssh_keygen(), "-y", "-P", "", "-f", key_path], capture_output=True, stdin=subprocess.DEVNULL)
    return proc.returncode != 0


_ASKPASS = """import os, socket, sys
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
s.connect(os.environ["KEYANCHOR_ANSWER_SOCKET"])
data = b""
while True:
    chunk = s.recv(4096)
    if not chunk:
        break
    data += chunk
sys.stdout.buffer.write(data)
"""


def _answered(args: List[str], answers: List[str]) -> subprocess.CompletedProcess:
    """Run ssh-keygen without a terminal and without secrets in argv, environment or files: every prompt runs a
    tiny askpass that connects to a socket in a private temporary folder and gets exactly one answer. A prompt
    beyond the expected ones gets an empty answer, so ssh-keygen fails instead of waiting forever."""
    with tempfile.TemporaryDirectory() as tmp:
        os.chmod(tmp, 0o700)
        address = os.path.join(tmp, "answer.sock")
        script = os.path.join(tmp, "askpass")
        with open(script, "w", encoding="utf-8") as fh:
            fh.write(f"#!/bin/sh\nexec {shlex.quote(sys.executable)} -c {shlex.quote(_ASKPASS)}\n")
        os.chmod(script, 0o700)
        server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        server.bind(address)
        server.listen(4)
        server.settimeout(0.1)
        done = threading.Event()

        def serve() -> None:
            pending = list(answers)
            while not done.is_set():
                try:
                    conn, _ = server.accept()
                except socket.timeout:
                    continue
                with conn:  # one connection, one answer: no two prompts can ever share one
                    conn.sendall((pending.pop(0) + "\n").encode() if pending else b"")

        answerer = threading.Thread(target=serve, daemon=True)
        answerer.start()
        env = {**os.environ, "SSH_ASKPASS": script, "SSH_ASKPASS_REQUIRE": "force", "KEYANCHOR_ANSWER_SOCKET": address}
        try:
            return subprocess.run([ssh_keygen(), *args], env=env, stdin=subprocess.DEVNULL, capture_output=True, timeout=60)
        finally:
            done.set()
            answerer.join()
            server.close()


def opens(key_path: str, passphrase: str) -> bool:
    """True when `passphrase` decrypts the key file ("" for a key without one)."""
    if not is_encrypted(key_path):
        return passphrase == ""
    return _answered(["-y", "-f", key_path], [passphrase]).returncode == 0


def public_with(key_path: str, passphrase: str) -> Optional[str]:
    """The public key line of a private key file opened with `passphrase`, or None when it does not open."""
    proc = _answered(["-y", "-f", key_path], [passphrase] if is_encrypted(key_path) else [])
    return proc.stdout.decode(errors="replace").strip() if proc.returncode == 0 else None


def reencrypt(key_path: str, old: str, new: str, into: Optional[str] = None) -> None:
    """Change the key's passphrase from `old` to `new` without ever risking the key: ssh-keygen works on a private
    copy next to it, the copy must open with `new`, and only then does it replace the key file (atomic rename).
    With `into`, the checked copy is written there instead (write_checked) and the key file stays as it is.
    ssh-keygen only ever sees the key's own folder: it refuses keys on disks without permissions (FAT, exFAT)."""
    handle, trial = tempfile.mkstemp(dir=os.path.dirname(os.path.abspath(key_path)), prefix=".keyanchor-", suffix=".tmp")
    try:
        with open(key_path, "rb") as original, os.fdopen(handle, "wb") as copy:  # mkstemp: mode 600
            copy.write(original.read())
        proc = _answered(["-p", "-f", trial], ([old] if is_encrypted(trial) else []) + [new, new])
        if proc.returncode != 0:
            raise UnlockError(f"could not change the key's passphrase: {proc.stderr.decode(errors='replace').strip()}")
        if not opens(trial, new):
            raise UnlockError(f"the key did not accept the new passphrase ({len(new)} characters); nothing changed")
        if into:
            with open(trial, "rb") as fh:
                write_checked(into, fh.read())
        else:
            os.replace(trial, key_path)
    finally:
        if os.path.exists(trial):
            os.remove(trial)


def write_checked(dest: str, data: bytes) -> None:
    """Write `data` to `dest` through a private file next to it: on disk (fsync, a USB stick may be pulled right
    after), read back, then renamed into place. Nothing half-written is ever left."""
    handle, trial = tempfile.mkstemp(dir=os.path.dirname(os.path.abspath(dest)), prefix=".keyanchor-", suffix=".tmp")
    try:
        with os.fdopen(handle, "wb") as out:
            out.write(data)
            out.flush()
            os.fsync(out.fileno())
        with open(trial, "rb") as fh:
            if fh.read() != data:
                raise UnlockError(f"the copy in {os.path.dirname(dest)} reads back differently; nothing written")
        os.replace(trial, dest)
    finally:
        if os.path.exists(trial):
            os.remove(trial)


def _opens_quietly(key_path: str, passphrase: str) -> bool:
    """opens() for cleanup paths: any failure, even a second Ctrl+C, counts as 'does not open'."""
    try:
        return opens(key_path, passphrase)
    except BaseException:
        return False


def enable(key_path: str, current: str) -> None:
    """Turn Touch ID on. Order matters: nothing touches the key file until the lock and Touch ID work.
    `current` is the key's passphrase today ("" for none). Raises UnlockError; the key is unchanged then."""
    public = public_key_of(key_path)
    target = wrap_file(public)
    if os.path.exists(target):
        raise UnlockError("Touch ID is already on for this key")
    if not opens(key_path, current):  # before any lock exists: a typo must not get halfway
        raise UnlockError("that passphrase does not open the key; nothing changed")
    os.makedirs(os.path.dirname(target), mode=0o700, exist_ok=True)
    random = secrets.token_urlsafe(32)  # 256 bits; nobody types it
    _run_helper(["create", target], stdin=random)
    try:
        if _run_helper(["reveal", target]).rstrip("\n") != random:  # first Touch ID: the lock really opens
            raise UnlockError("the locked passphrase did not come back unchanged")
        reencrypt(key_path, current, random)
    except BaseException:  # the lock goes only while the key still opens without it (Ctrl+C can land anywhere)
        if _opens_quietly(key_path, current):
            os.remove(target)
        raise


def upgrade_lock(key_path: str) -> Optional[int]:
    """Move this key's lock to the newest version the helper writes here (1 → 2: ML-KEM-768 + P-256). The new lock
    holds a fresh random passphrase, so nothing the old lock protected opens the key file afterwards. Same order as
    enable(): the new lock must open before the key file changes. Touch ID asks twice (old lock, then the new one).
    Returns the lock version now in place."""
    target = wrap_file(public_key_of(key_path))
    if not os.path.exists(target):
        raise UnlockError("Touch ID is not on for this key")
    old = _run_helper(["reveal", target]).rstrip("\n")
    fresh = target + ".new"
    if os.path.exists(fresh) and not opens(key_path, old):
        # An earlier move was cut off after the key file changed: the lock left beside is the one that opens it.
        if not opens(key_path, _run_helper(["reveal", fresh]).rstrip("\n")):
            raise UnlockError("neither lock opens the key; nothing changed (restore the key from your backup)")
        os.replace(fresh, target)
        return lock_version(key_path)
    random = secrets.token_urlsafe(32)
    try:
        _run_helper(["create", fresh], stdin=random)
        if _run_helper(["reveal", fresh]).rstrip("\n") != random:  # the new lock really opens
            raise UnlockError("the new lock did not give the passphrase back unchanged; the old lock stays")
        reencrypt(key_path, old, random)
        os.replace(fresh, target)
    except BaseException:  # keep the lock that opens the key; when that is unclear, keep both (Ctrl+C can land anywhere)
        if _opens_quietly(key_path, old):
            if os.path.exists(fresh):
                os.remove(fresh)
        elif _opens_quietly(key_path, random):
            os.replace(fresh, target)
        raise
    return lock_version(key_path)


def disable(key_path: str, new: str) -> None:
    """Turn Touch ID off: one Touch ID to get the random passphrase, re-encrypt with `new`, forget the lock."""
    target = wrap_file(public_key_of(key_path))
    if not os.path.exists(target):
        raise UnlockError("Touch ID is not on for this key")
    random = _run_helper(["reveal", target]).rstrip("\n")
    done = False
    try:
        reencrypt(key_path, random, new)
        done = True
    finally:  # a stale lock would claim Touch ID is on for a key it can no longer open
        if done or _opens_quietly(key_path, new):
            os.remove(target)


def backup_copy(key_path: str, passphrase: str, dest: Optional[str] = None) -> str:
    """With Touch ID on, the key file opens only on this Mac. One Touch ID writes a copy locked with `passphrase`
    and checked to open with it: to `dest`, or to `<key>.backup` for the caller to save and then delete."""
    target = wrap_file(public_key_of(key_path))
    if not os.path.exists(target):
        raise UnlockError("Touch ID is not on for this key")
    copy = dest or key_path + ".backup"
    reencrypt(key_path, _run_helper(["reveal", target]).rstrip("\n"), passphrase, into=copy)
    return copy
