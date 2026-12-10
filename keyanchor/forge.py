"""Published SSH keys on other code hosts (roadmap items 20, 26): GitLab, Codeberg, Forgejo, Gitea, also
self-hosted, serve a user's keys at `<profile URL>.keys`, the format github.com/USER.keys uses. SourceHut
(`~USER`) serves the same list from meta.sr.ht; Launchpad (`~USER`) at `<profile URL>/+sshkeys`."""
from __future__ import annotations

import re
from dataclasses import dataclass
from typing import List
from urllib.parse import urlsplit

from .github import Get, GithubError, _get
from .ssh import SshError, parse_public_key

_USER = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9._-]{0,98}[A-Za-z0-9_])?$")
# SourceHut names may start with `_`, Launchpad names may hold `+`; neither can leave its path segment.
_TILDE_USER = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9+._-]{0,99}$")
_HOST = re.compile(r"^[A-Za-z0-9.-]+(:[0-9]{1,5})?$")


@dataclass
class ForgeKeys:
    host: str
    user: str
    url: str
    keys: List[str]


def keys_url(profile: str) -> ForgeKeys:
    """https://HOST[/PATH]/USER -> where its keys are; no keys fetched yet. HTTPS only: the key list is what
    vouches for the SSH key. SourceHut and Launchpad profiles are https://sr.ht/~USER (or meta.sr.ht) and
    https://launchpad.net/~USER; the stored user is the name without `~`."""
    usage = f"give the profile page as https://HOST/USER, e.g. https://codeberg.org/you, not {profile!r}"
    try:
        parts = urlsplit(profile.strip().rstrip("/"))
    except ValueError:  # e.g. an unclosed [IPv6] host
        raise GithubError(usage) from None
    segments = [s for s in parts.path.split("/") if s]
    if parts.scheme != "https" or not _HOST.match(parts.netloc) or not segments or parts.query or parts.fragment:
        raise GithubError(usage)
    host = parts.netloc.lower()
    last = segments[-1]
    if last.endswith(".keys"):  # the key list's own address pasted: USER.keys.keys would be "not found"
        raise GithubError(f"give the profile page, without .keys at the end, not {profile!r}")
    tilde = last.startswith("~")
    user = last[1:] if tilde else last
    name = host.split(":")[0].rstrip(".")
    sourcehut = name == "sr.ht" or name.endswith(".sr.ht")
    launchpad = name == "launchpad.net" or name.endswith(".launchpad.net")  # code., bugs.: the same account
    if not (_TILDE_USER if sourcehut or launchpad else _USER).match(user):
        raise GithubError(f"invalid user name in {profile!r}")
    if (sourcehut or launchpad) and not (tilde and len(segments) == 1):
        raise GithubError(f"give the profile page as https://{name}/~USER, not {profile!r}")
    if sourcehut:  # every sr.ht service links the same account; meta.sr.ht holds its keys
        return ForgeKeys("meta.sr.ht", user, f"https://meta.sr.ht/~{user}.keys", [])
    if launchpad:
        return ForgeKeys("launchpad.net", user, f"https://launchpad.net/~{user}/+sshkeys", [])
    base = "/".join(segments[:-1])
    url = f"https://{parts.netloc}/{base + '/' if base else ''}{last}.keys"  # self-hosted SourceHut keeps its ~
    return ForgeKeys(host, user, url, [])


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
