"""SSH keys and signatures through the system `ssh-keygen -Y` (OpenSSH SSHSIG). No crypto of our own."""
from __future__ import annotations

import base64
import binascii
import os
import struct
import subprocess
import tempfile
from typing import Dict, Optional

PQ_KEY_TYPES = frozenset({"ssh-mldsa44-ed25519"})  # OpenSSH >= 10.6, the only post-quantum signature type
# OpenSSH 10.4-10.5 made keys under this experimental name; 10.6+ cannot verify them, so neither do we.
EXPERIMENTAL_PQ_KEY_TYPE = "ssh-mldsa44-ed25519@openssh.com"
UPGRADE_OPENSSH = ("your ssh-keygen is older than OpenSSH 10.6 and makes experimental post-quantum keys "
                   "that OpenSSH 10.6+ rejects; install OpenSSH >= 10.6 next to your system one "
                   "(macOS: `brew install openssh && brew unlink openssh`; keyanchor finds it by itself) "
                   "or point KEYANCHOR_SSH_KEYGEN at its ssh-keygen")
# Homebrew's OpenSSH, found even when unlinked (so the system `ssh` and its Keychain support stay in charge).
HOMEBREW_SSH_KEYGEN = ("/opt/homebrew/opt/openssh/bin/ssh-keygen", "/usr/local/opt/openssh/bin/ssh-keygen",
                       "/home/linuxbrew/.linuxbrew/opt/openssh/bin/ssh-keygen")
CLASSICAL_KEY_TYPES = frozenset({
    "ssh-ed25519",
    "sk-ssh-ed25519@openssh.com",
    "ecdsa-sha2-nistp256",
    "ecdsa-sha2-nistp384",
    "ecdsa-sha2-nistp521",
    "sk-ecdsa-sha2-nistp256@openssh.com",
    "ssh-rsa",
})


class SshError(Exception):
    pass


def ssh_keygen() -> str:
    """KEYANCHOR_SSH_KEYGEN, else Homebrew's OpenSSH (newer than the system one on macOS), else PATH."""
    chosen = os.environ.get("KEYANCHOR_SSH_KEYGEN")
    return chosen or next((path for path in HOMEBREW_SSH_KEYGEN if os.access(path, os.X_OK)), "ssh-keygen")


def parse_public_key(text: str) -> str:
    """Normalize 'type base64 [comment]' to 'type base64'; check the blob names the same type."""
    parts = text.strip().split()
    if len(parts) < 2:
        raise SshError(f"not an SSH public key: {text.strip()[:40]!r}")
    key_type, b64 = parts[0], parts[1]
    try:
        blob = base64.b64decode(b64, validate=True)
        (length,) = struct.unpack(">I", blob[:4])
        inner = blob[4 : 4 + length].decode("ascii")
    except (binascii.Error, struct.error, UnicodeDecodeError) as exc:
        raise SshError(f"malformed SSH public key blob ({key_type})") from exc
    if inner != key_type:
        raise SshError(f"key type {key_type} does not match blob type {inner}")
    return f"{key_type} {b64}"


def key_type(public_key: str) -> str:
    return public_key.split(" ", 1)[0]


def public_key_of(path: str) -> str:
    pub = path if path.endswith(".pub") else path + ".pub"
    try:  # only type and base64 count; the comment may be any UTF-8 (Secretive: "x@secretive.Ann’s-MacBook.local")
        with open(pub, encoding="utf-8", errors="replace") as fh:
            return parse_public_key(fh.read())
    except OSError as exc:
        raise SshError(f"cannot read public key {pub}: {exc}") from exc


def sign(key_path: str, namespace: str, data: bytes, agent: Optional[str] = None,
         unlock: Optional[Dict[str, str]] = None) -> bytes:
    """Sign data. key_path may be a private key, or a .pub whose private half is held by an ssh-agent
    (agent: that agent's socket, e.g. 1Password's; None uses SSH_AUTH_SOCK). unlock: environment that makes
    ssh-keygen ask the Touch ID helper for the passphrase (keyanchor.unlock.signing_env)."""
    env = {**os.environ, **({"SSH_AUTH_SOCK": agent} if agent else {}), **(unlock or {})} if agent or unlock else None
    proc = subprocess.run([ssh_keygen(), "-Y", "sign", "-f", key_path, "-n", namespace], input=data, capture_output=True, env=env)
    if proc.returncode != 0 or b"BEGIN SSH SIGNATURE" not in proc.stdout:
        if b"agent refused operation" in proc.stderr:  # ssh-add -c / password-manager approval was declined
            raise SshError(f"signing with {os.path.basename(key_path)} was not approved (the SSH agent refused)")
        if unlock and b"passphrase" in proc.stderr:  # the helper said no: Touch ID declined or failed
            raise SshError("Touch ID was cancelled or failed; nothing was signed (`keyanchor unlock status` shows the setup)")
        raise SshError(f"ssh-keygen -Y sign failed for {key_path}: {proc.stderr.decode(errors='replace').strip()}")
    return proc.stdout


CANNOT_CHECK_PQ = ("this ssh-keygen cannot check post-quantum signatures, so nothing can be verified here: install "
                   "OpenSSH >= 10.6 next to your system one (macOS: `brew install openssh && brew unlink openssh`; "
                   "keyanchor finds it by itself) or point KEYANCHOR_SSH_KEYGEN at its ssh-keygen")
_checks_pq: Dict[str, bool] = {}  # per ssh-keygen: asked once, and only after a post-quantum check failed


def verify(public_key: str, namespace: str, data: bytes, signature: bytes) -> bool:
    """False: the signature is not valid. SshError: this ssh-keygen cannot tell, because it is older than
    OpenSSH 10.6 and rejects every post-quantum signature; that must never read as a forgery."""
    with tempfile.TemporaryDirectory() as tmp:
        allowed = os.path.join(tmp, "allowed_signers")
        sig_path = os.path.join(tmp, "data.sig")
        with open(allowed, "w", encoding="ascii") as fh:
            fh.write(f'keyanchor namespaces="{namespace}" {public_key}\n')
        with open(sig_path, "wb") as fh:
            fh.write(signature)
        try:
            proc = subprocess.run(
                [ssh_keygen(), "-Y", "verify", "-f", allowed, "-I", "keyanchor", "-n", namespace, "-s", sig_path],
                input=data,
                capture_output=True,
            )
        except OSError as exc:
            raise SshError(f"cannot run {ssh_keygen()} ({exc.strerror}); keyanchor needs OpenSSH >= 10.6") from exc
    if proc.returncode != 0 and key_type(public_key) in PQ_KEY_TYPES:
        tool = ssh_keygen()
        if tool not in _checks_pq:
            _checks_pq[tool] = pq_key_type_made() in PQ_KEY_TYPES
        if not _checks_pq[tool]:
            raise SshError(CANNOT_CHECK_PQ)
    return proc.returncode == 0


def pq_key_type_made() -> Optional[str]:
    """Key type this ssh-keygen writes for mldsa44-ed25519 (None: no post-quantum support at all)."""
    with tempfile.TemporaryDirectory() as tmp:
        probe = os.path.join(tmp, "probe")
        proc = subprocess.run([ssh_keygen(), "-q", "-t", "mldsa44-ed25519", "-N", "", "-f", probe], capture_output=True)
        return key_type(public_key_of(probe)) if proc.returncode == 0 else None


def generate_pq_key(path: str, comment: str) -> str:
    """Create an ML-DSA-44+Ed25519 hybrid key; ssh-keygen prompts for the passphrase on the terminal.
    Checked first with a throwaway key, so nobody types a passphrase for a key that would be rejected."""
    made = pq_key_type_made()
    if made is None:
        raise SshError("ssh-keygen cannot make post-quantum keys; " + UPGRADE_OPENSSH.split("; ", 1)[1])
    if made not in PQ_KEY_TYPES:
        raise SshError(UPGRADE_OPENSSH)
    proc = subprocess.run([ssh_keygen(), "-t", "mldsa44-ed25519", "-f", path, "-C", comment])
    if proc.returncode != 0:
        raise SshError("ssh-keygen could not create the mldsa44-ed25519 key")
    return public_key_of(path)
