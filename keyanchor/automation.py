"""The automation the guided setup can add to a repository (roadmap items 24, 25): GitHub workflows that check
every push and collect finished Bitcoin proofs, or a GitLab CI job that collects them on a schedule. The text is
the same as in docs/GUIDE.md, pinned to the installed keyanchor."""
from __future__ import annotations

import json
import os
import re
import subprocess
from typing import Callable, List, Optional, Tuple
from urllib.parse import urlsplit

ACTION = "JustaRsearchGuy/keyanchor"
DEFAULT_DIR = ".keyanchor"
GITHUB, GITLAB = "GitHub", "GitLab"
VERIFY_WORKFLOW = ".github/workflows/keyanchor.yml"
UPGRADE_WORKFLOW = ".github/workflows/keyanchor-upgrade.yml"
GITLAB_CI = ".gitlab-ci.yml"
SCHEDULE = "17 */4 * * *"

_SCP = re.compile(r"^(?:[^@/:]+@)?([^/:]+):(?!//)(.*)$")  # git@github.com:owner/repo.git


def remote_host(url: str) -> Tuple[str, str]:
    """('github.com', 'owner/repo') from any git remote URL (https, ssh://, scp-like); ('', '') for local paths."""
    url = url.strip()
    if "://" in url:
        try:
            parts = urlsplit(url)
            host = (parts.hostname or "").lower()
        except ValueError:
            return "", ""
        path = parts.path
    else:
        match = _SCP.match(url)
        if not match:
            return "", ""
        host, path = match.group(1).lower(), match.group(2)
    path = path.strip("/")
    return host, path[:-4] if path.endswith(".git") else path


def kind_of(host: str) -> Optional[str]:
    """Which automation fits the host: GitHub for github.com (ssh.github.com is its SSH-over-443 name), GitLab
    for gitlab.com and gitlab.* hosts."""
    if host in ("github.com", "ssh.github.com"):
        return GITHUB
    if host == "gitlab.com" or host.startswith("gitlab."):
        return GITLAB
    return None


def _git(folder: str, *argv: str) -> Optional[str]:
    try:
        proc = subprocess.run(["git", *argv], cwd=folder, capture_output=True, text=True)
    except OSError:  # no git, or the folder is gone
        return None
    return proc.stdout.strip() if proc.returncode == 0 and proc.stdout.strip() else None


class Repo:
    """The repository around a proof folder: where the files go and what its origin is."""

    def __init__(self, root: str, store: str, kind: str, host: str, slug: str) -> None:
        self.root, self.store, self.kind, self.host, self.slug = root, store, kind, host, slug


def find(store_dir: str) -> Optional[Repo]:
    """The repository holding store_dir, when its origin is on GitHub or GitLab; None otherwise (no git, no
    origin, another host, or the proof folder outside the repository)."""
    folder = os.path.dirname(os.path.abspath(store_dir))
    if not os.path.isdir(folder):
        return None
    root = _git(folder, "rev-parse", "--show-toplevel")
    origin = _git(folder, "remote", "get-url", "origin")
    if not root or not origin:
        return None
    host, slug = remote_host(origin)
    kind = kind_of(host)
    store = os.path.relpath(os.path.realpath(store_dir), os.path.realpath(root))
    if kind is None or store == os.curdir or store.split(os.sep)[0] == os.pardir:
        return None
    return Repo(root, store.replace(os.sep, "/"), kind, host, slug)


def _dir_input(store: str) -> str:
    return json.dumps(store, ensure_ascii=False)  # a YAML double-quoted string: any path stays one value


def _script_item(command: str) -> str:
    """One entry of a GitLab `script:` list. A plain YAML scalar ends at ': ' or ' #' and may not start with
    an indicator character, so such a command is single-quoted ('' stands for one quote)."""
    plain = not re.search(r": | #|:$|^[^A-Za-z0-9./$]|\s$", command)
    return "    - " + (command if plain else "'" + command.replace("'", "''") + "'")


def verify_workflow(version: str, store: str = DEFAULT_DIR) -> str:
    """.github/workflows/keyanchor.yml: a check on every push."""
    lines = ["# .github/workflows/keyanchor.yml",
             "name: keyanchor",
             "on: [push]",
             "jobs:",
             "  verify:",
             "    runs-on: ubuntu-24.04",
             "    steps:",
             "      - uses: actions/checkout@v7",
             f"      - uses: {ACTION}@v{version}"]
    if store == DEFAULT_DIR:
        lines.append("        # with:")
    else:
        lines += ["        with:", f"          dir: {_dir_input(store)}"]
    lines += ["        #   refs: HEAD               # also require this commit's tree to be countersigned",
              "        #   files: dist/app.tar.gz   # or these release files"]
    return "\n".join(lines) + "\n"


def upgrade_workflow(version: str, auto_commit: bool = False, store: str = DEFAULT_DIR) -> str:
    """.github/workflows/keyanchor-upgrade.yml: collects finished Bitcoin proofs as a pull request, or with
    auto_commit as a commit on the branch (write access only, no pull requests)."""
    lines = ["# .github/workflows/keyanchor-upgrade.yml",
             "name: keyanchor upgrade",
             "on:",
             "  schedule:",
             f'    - cron: "{SCHEDULE}"   # every 4 hours',
             "  workflow_dispatch:         # plus a \"Run workflow\" button",
             "permissions:"]
    if auto_commit:
        lines.append("  contents: write            # commit the proofs to the branch")
    else:
        lines += ["  contents: write            # push the proof branch",
                  "  pull-requests: write       # open the pull request"]
    lines += ["jobs:",
              "  upgrade:",
              "    runs-on: ubuntu-24.04",
              "    steps:",
              "      - uses: actions/checkout@v7",
              f"      - uses: {ACTION}@v{version}",
              "        with:",
              "          mode: upgrade"]
    if auto_commit:
        lines.append("          auto-commit: true")
    if store != DEFAULT_DIR:
        lines.append(f"          dir: {_dir_input(store)}")
    return "\n".join(lines) + "\n"


def gitlab_ci(version: str, store: str = DEFAULT_DIR) -> str:
    """.gitlab-ci.yml: a scheduled job that runs `keyanchor upgrade` and commits finished proofs. It pushes with a
    project access token in the KEYANCHOR_TOKEN variable; the schedule is made in GitLab's settings."""
    if store.startswith("-"):  # never read as an option by keyanchor or git
        store = "./" + store
    folder = store if re.match(r"^[A-Za-z0-9._/-]+$", store) else "'" + store.replace("'", "'\\''") + "'"
    script = [
        'if [ -z "$CI_COMMIT_BRANCH" ]; then echo "run the pipeline schedule on a branch, not on a tag"; exit 1; fi',
        f'pip install --quiet "keyanchor=={version}"',
        f"code=0; keyanchor --dir {folder} upgrade || code=$?",
        'if [ "$code" != 0 ] && [ "$code" != 3 ]; then echo "upgrade did not finish (exit $code), '
        'the next run tries again"; exit 75; fi',
        f"git add -A -- {folder}",
        'if git diff --cached --quiet; then echo "no new Bitcoin proofs"; exit 0; fi',
        'git -c user.name="$GITLAB_USER_NAME" -c user.email="$GITLAB_USER_EMAIL" commit -q '
        '-m "keyanchor: add Bitcoin proofs"',
        'remote="$CI_SERVER_PROTOCOL://keyanchor:$KEYANCHOR_TOKEN@${CI_REPOSITORY_URL#*@}"',
        'if git push -o ci.skip "$remote" "HEAD:$CI_COMMIT_BRANCH"; then exit 0; fi',
        'if git fetch -q "$remote" "$CI_COMMIT_BRANCH" && [ "$(git rev-parse FETCH_HEAD)" != "$CI_COMMIT_SHA" ]; '
        'then echo "$CI_COMMIT_BRANCH moved during the run, the next run tries again"; exit 75; fi',
        'echo "cannot push to $CI_COMMIT_BRANCH; KEYANCHOR_TOKEN needs the Maintainer role and write_repository, '
        'and a protected branch must allow it"; exit 1',
    ]
    return "\n".join([
        "# .gitlab-ci.yml",
        "# keyanchor: collect finished Bitcoin proofs on a schedule and commit them.",
        "# Needs a pipeline schedule and a KEYANCHOR_TOKEN CI/CD variable; see the keyanchor guide.",
        "keyanchor-upgrade:",
        "  image: python:3.13",
        "  rules:",
        '    - if: $CI_PIPELINE_SOURCE == "schedule"',
        "  script:",
        *map(_script_item, script),
        "  allow_failure:",
        "    exit_codes: [75]       # a calendar was down or the branch moved: a warning, the next run retries",
    ]) + "\n"


def files_for(repo: Repo, version: str, auto_commit: bool = False) -> List[Tuple[str, str]]:
    """(path relative to the repository, text) of each file the automation needs."""
    if repo.kind == GITHUB:
        return [(VERIFY_WORKFLOW, verify_workflow(version, repo.store)),
                (UPGRADE_WORKFLOW, upgrade_workflow(version, auto_commit, repo.store))]
    return [(GITLAB_CI, gitlab_ci(version, repo.store))]


def _read(path: str) -> Optional[str]:
    try:
        with open(path, encoding="utf-8") as fh:
            return fh.read()
    except (OSError, UnicodeDecodeError):  # missing, a folder, unreadable, not text
        return None


def present(repo: Repo) -> bool:
    """Every file of this repository's automation is there and runs keyanchor (the user may have edited it; an
    unrelated .gitlab-ci.yml does not count)."""
    return all("keyanchor" in (_read(os.path.join(repo.root, path)) or "") for path, _ in files_for(repo, "0"))


def write(repo: Repo, files: List[Tuple[str, str]], replace: Callable[[str], bool]) -> Tuple[List[str], List[str]]:
    """Writes each file that is missing; an existing file with other text only when replace(path) says yes.
    Returns (paths written, paths kept although their text differs)."""
    written: List[str] = []
    kept: List[str] = []
    for path, text in files:
        full = os.path.join(repo.root, path)
        if os.path.lexists(full):
            if _read(full) == text:
                continue
            if not replace(path):
                kept.append(path)
                continue
            if os.path.islink(full):  # replace the link itself, never the file it points to
                os.remove(full)
        os.makedirs(os.path.dirname(full), exist_ok=True)
        with open(full, "w", encoding="utf-8") as fh:
            fh.write(text)
        written.append(path)
    return written, kept
