"""Fetch a user's published SSH keys from GitHub (signing keys API, or authentication keys)."""
from __future__ import annotations

import json
import re
import urllib.error
import urllib.request
from typing import Callable, List, Optional, Tuple

from . import __version__
from .ssh import SshError, parse_public_key

USER_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,37}[A-Za-z0-9])?$")
Get = Callable[[str, str], Optional[bytes]]


class GithubError(Exception):
    pass


def _get(url: str, accept: str) -> Optional[bytes]:
    request = urllib.request.Request(url, headers={"Accept": accept, "User-Agent": f"keyanchor/{__version__}"})
    try:
        with urllib.request.urlopen(request, timeout=20) as response:
            return response.read(1 << 20)
    except urllib.error.HTTPError as exc:
        if exc.code == 404:
            return None
        raise GithubError(f"{url}: HTTP {exc.code}") from exc
    except (urllib.error.URLError, OSError) as exc:
        raise GithubError(f"{url}: {exc}") from exc


def signing_keys_url(user: str) -> str:
    return f"https://api.github.com/users/{user}/ssh_signing_keys"


def auth_keys_url(user: str) -> str:
    return f"https://github.com/{user}.keys"


def fetch_keys(user: str, source: str, get: Get = _get) -> Tuple[str, List[str]]:
    """source: 'signing' (commit-signing keys) or 'auth' (login keys). Returns (url, normalized keys)."""
    if not USER_RE.match(user):
        raise GithubError(f"invalid GitHub username: {user!r}")
    if source == "signing":
        url = signing_keys_url(user)
        body = get(url, "application/vnd.github+json")
        if body is None:
            raise GithubError(f"GitHub user {user} not found")
        raw = [entry["key"] for entry in json.loads(body.decode())]
    elif source == "auth":
        url = auth_keys_url(user)
        body = get(url, "text/plain")
        if body is None:
            raise GithubError(f"GitHub user {user} not found")
        raw = [line for line in body.decode().splitlines() if line.strip()]
    else:
        raise GithubError(f"unknown key source {source!r}")
    keys: List[str] = []
    for line in raw:
        try:
            keys.append(parse_public_key(line))
        except SshError:
            continue
    return url, sorted(set(keys))
