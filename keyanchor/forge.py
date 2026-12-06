"""Published SSH keys on other code hosts (roadmap item 20): GitLab, Codeberg, Forgejo, Gitea, also
self-hosted. They all serve a user's keys at `<profile URL>.keys`, the format github.com/USER.keys uses."""
from __future__ import annotations

import re
from dataclasses import dataclass
from typing import List
from urllib.parse import urlsplit

from .github import Get, GithubError, _get
from .ssh import SshError, parse_public_key

_USER = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9._-]{0,98}[A-Za-z0-9_])?$")
_HOST = re.compile(r"^[A-Za-z0-9.-]+(:[0-9]{1,5})?$")


@dataclass
class ForgeKeys:
    host: str
    user: str
    url: str
    keys: List[str]


def keys_url(profile: str) -> ForgeKeys:
    """https://HOST[/PATH]/USER -> where its keys are; no keys fetched yet. HTTPS only: the key list is what
    vouches for the SSH key."""
    parts = urlsplit(profile.strip().rstrip("/"))
    segments = [s for s in parts.path.split("/") if s]
    if parts.scheme != "https" or not _HOST.match(parts.netloc) or not segments or parts.query or parts.fragment:
        raise GithubError(f"give the profile page as https://HOST/USER, e.g. https://codeberg.org/you, not {profile!r}")
    user = segments[-1]
    if not _USER.match(user):
        raise GithubError(f"invalid user name in {profile!r}")
    base = "/".join(segments[:-1])
    url = f"https://{parts.netloc}/{base + '/' if base else ''}{user}.keys"
    return ForgeKeys(parts.netloc.lower(), user, url, [])


def fetch_keys(profile: str, get: Get = _get) -> ForgeKeys:
    found = keys_url(profile)
    body = get(found.url, "text/plain")
    if body is None:
        raise GithubError(f"{found.user} not found on {found.host}")
    for line in body.decode(errors="replace").splitlines():
        try:
            found.keys.append(parse_public_key(line))
        except SshError:
            continue  # comments, blank lines, key types we do not know
    found.keys = sorted(set(found.keys))
    return found
