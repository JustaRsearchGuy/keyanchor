"""Find the user's classical SSH keys (ssh-agent, 1Password's agent, ~/.ssh) and match them to GitHub.

So `init --github USER` needs no key path: the key GitHub publishes for USER is found by its public key,
and signing goes through whichever agent holds it (1Password then asks for Touch ID).
"""
from __future__ import annotations

import glob
import os
import subprocess
from dataclasses import dataclass
from typing import Dict, List, Optional, Sequence, Tuple

from .ssh import CLASSICAL_KEY_TYPES, SshError, key_type, parse_public_key

# Password-manager SSH agents (documented socket paths, macOS and Linux). Checked even when SSH_AUTH_SOCK
# points elsewhere, and before the plain ssh-agent, because these ask the user to approve each signature.
KNOWN_AGENTS: Tuple[Tuple[str, str], ...] = (
    ("1Password", "~/Library/Group Containers/2BUA8C4S2C.com.1password/t/agent.sock"),
    ("1Password", "~/.1password/agent.sock"),
    ("Bitwarden", "~/.bitwarden-ssh-agent.sock"),
    ("Bitwarden", "~/Library/Containers/com.bitwarden.desktop/Data/.bitwarden-ssh-agent.sock"),
    ("Secretive", "~/Library/Containers/com.maxgoedjen.Secretive.SecretAgent/Data/socket.ssh"),
    ("Strongbox", "~/.strongbox/agent.sock"),
    ("Strongbox", "~/Library/Group Containers/group.strongbox.mac.mcguill/agent.sock"),
    ("Proton Pass", "~/.ssh/proton-pass-ssh-agent.sock"),
    ("Proton Pass", "~/.ssh/proton-pass-agent.sock"),
)
APPROVING_AGENTS = frozenset(label for label, _ in KNOWN_AGENTS)


@dataclass
class LocalKey:
    public: str                 # normalized "type base64"
    source: str                 # where it was found, for people: "1Password", "ssh-agent", "~/.ssh/id_ed25519"
    agent: Optional[str] = None     # socket to sign through, when held by an agent
    private: Optional[str] = None   # private key file, when one exists on disk


def _agent_keys(sock: str) -> List[str]:
    proc = subprocess.run(["ssh-add", "-L"], env={**os.environ, "SSH_AUTH_SOCK": sock}, capture_output=True, text=True)
    if proc.returncode != 0:  # 1: agent has no keys, 2: no agent there
        return []
    keys = []
    for line in proc.stdout.splitlines():
        try:
            keys.append(parse_public_key(line))
        except SshError:
            continue
    return keys


def configured_agent(host: str = "github.com") -> Optional[str]:
    """The IdentityAgent the user's ~/.ssh/config sets for host (any manager we do not know by name)."""
    try:
        proc = subprocess.run(["ssh", "-G", host], capture_output=True, text=True, timeout=10)
    except (OSError, subprocess.TimeoutExpired):
        return None
    for line in proc.stdout.splitlines():
        name, _, value = line.partition(" ")
        if name == "identityagent" and value not in ("", "none", "SSH_AUTH_SOCK"):
            return os.path.expanduser(os.path.expandvars(value.strip('"')))
    return None


def discover(home: str = "~", env_sock: Optional[str] = None, configured: Optional[str] = None) -> List[LocalKey]:
    """Every classical key the user can sign with: password-manager agents first (they ask for approval),
    then the agent ~/.ssh/config names, then SSH_AUTH_SOCK, then key files in ~/.ssh."""
    found: Dict[str, LocalKey] = {}
    env_sock = os.environ.get("SSH_AUTH_SOCK") if env_sock is None else env_sock
    if configured is None and home == "~":
        configured = configured_agent()
    known = [(os.path.expanduser(path.replace("~", home, 1)), label) for label, path in KNOWN_AGENTS]

    def label_of(sock: str) -> str:
        real = os.path.realpath(sock)
        return next((label for path, label in known if os.path.realpath(path) == real), "ssh-agent")

    sockets: List[Tuple[str, str]] = [(path, label) for path, label in known if os.path.exists(path)]
    for sock in (configured, env_sock):
        if sock and os.path.exists(sock) and all(os.path.realpath(sock) != os.path.realpath(s) for s, _ in sockets):
            sockets.append((sock, label_of(sock)))
    for sock, label in sockets:
        for public in _agent_keys(sock):
            found.setdefault(public, LocalKey(public, label, agent=sock))
    for pub_path in sorted(glob.glob(os.path.join(os.path.expanduser(home), ".ssh", "*.pub"))):
        try:
            with open(pub_path, encoding="utf-8", errors="replace") as fh:  # comments may be non-ASCII
                public = parse_public_key(fh.read())
        except (OSError, SshError):
            continue
        private = pub_path[:-4] if os.path.exists(pub_path[:-4]) else None
        key = found.setdefault(public, LocalKey(public, "~/.ssh/" + os.path.basename(pub_path)[:-4]))
        key.private = key.private or private
    return [k for k in found.values() if key_type(k.public) in CLASSICAL_KEY_TYPES]


@dataclass
class GithubKeys:
    source: str       # "signing" or "auth"
    url: str
    keys: List[str]


def match(local: Sequence[LocalKey], github: Sequence[GithubKeys]) -> Tuple[List[LocalKey], Optional[GithubKeys]]:
    """Local keys GitHub publishes, from the first source (signing before auth) that has any."""
    for published in github:
        hits = [k for k in local if k.public in published.keys]
        if hits:
            return hits, published
    return [], None
