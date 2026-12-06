#!/usr/bin/env python3
"""Builds the one-page website into site/dist/: python3 site/build.py [--offline]

Cloudflare Pages: build command `python3 site/build.py`, output directory `site/dist`.
GitHub stars and the latest release are read once, here, at build time; visitors' browsers never call
GitHub. --offline (or an unreachable API) uses the checkout's version and leaves the star count out."""
import argparse
import base64
import datetime
import glob
import hashlib
import html
import importlib.util
import json
import os
import secrets
import shutil
import sys
import urllib.request

SITE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(SITE)
SRC = os.path.join(SITE, "src")
DIST = os.path.join(SITE, "dist")
sys.path.insert(0, ROOT)

from keyanchor import __version__  # noqa: E402
from keyanchor.render import fingerprint  # noqa: E402

REPO = "JustaRsearchGuy/keyanchor"
STAR_THRESHOLD = 50  # below this the star count reads as weak, so the stats line leaves it out
JS_BUDGET = 10 * 1024
COPIED_DOCS = ("logo.svg", "demo.svg")


def _diagram_block() -> str:
    """The maintainer's anchoring block, from the same constant the README diagram uses."""
    spec = importlib.util.spec_from_file_location("diagram_svg", os.path.join(ROOT, "scripts", "diagram-svg.py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module.ANCHOR_BLOCK


def _binding_fingerprint() -> str:
    for path in sorted(glob.glob(os.path.join(ROOT, ".keyanchor", "statements", "*.json"))):
        with open(path, encoding="utf-8") as f:
            statement = json.load(f)
        if statement.get("type") == "binding":
            return fingerprint(statement["pq_key"])
    raise SystemExit("no binding statement in .keyanchor/statements")


def _github(path: str) -> dict:
    request = urllib.request.Request(
        f"https://api.github.com/repos/{REPO}{path}",
        headers={"Accept": "application/vnd.github+json", "User-Agent": "keyanchor-site-build"},
    )
    with urllib.request.urlopen(request, timeout=10) as response:
        return json.load(response)


def _stats(offline: bool) -> tuple:
    """(stars or None, release tag)."""
    if offline:
        return None, f"v{__version__}"
    try:
        stars = _github("")["stargazers_count"]
        tag = _github("/releases/latest")["tag_name"]
    except (OSError, ValueError, KeyError) as exc:
        print(f"warning: GitHub API unavailable ({exc}); building without stars", file=sys.stderr)
        return None, f"v{__version__}"
    return stars, tag


def _stats_line(stars, tag: str, today: str) -> str:
    items = []
    if stars is not None and stars >= STAR_THRESHOLD:
        items.append(f'<a href="https://github.com/{REPO}/stargazers">★ {stars:,}</a>')
    items.append(f'<a href="https://github.com/{REPO}/releases/tag/{html.escape(tag)}">{html.escape(tag)}</a>')
    items += ["Apache-2.0", "0 Python dependencies", f'<span class="muted">as of {today}</span>']
    return "".join(f"<li>{item}</li>" for item in items)


def _fake_fingerprint() -> str:
    """Placeholder for the forger's key when scripts are off; the page script draws a new one each view."""
    return "SHA256:" + base64.b64encode(hashlib.sha256(secrets.token_bytes(32)).digest()).decode().rstrip("=")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--offline", action="store_true", help="skip the GitHub API")
    args = parser.parse_args()

    stars, tag = _stats(args.offline)
    today = datetime.date.today().isoformat()
    values = {
        "stats": _stats_line(stars, tag, today),
        "block": html.escape(_diagram_block()),
        "pq_fingerprint": html.escape(_binding_fingerprint()),
        "forged_fingerprint": _fake_fingerprint(),
    }

    shutil.rmtree(DIST, ignore_errors=True)
    shutil.copytree(SRC, DIST)
    for name in COPIED_DOCS:
        shutil.copy(os.path.join(ROOT, "docs", name), os.path.join(DIST, "assets", name))

    index = os.path.join(DIST, "index.html")
    with open(index, encoding="utf-8") as f:
        page = f.read()
    for key, value in values.items():
        page = page.replace("{{" + key + "}}", value)
    if "{{" in page:
        raise SystemExit("index.html: unfilled placeholder")
    with open(index, "w", encoding="utf-8") as f:
        f.write(page)

    js_size = os.path.getsize(os.path.join(DIST, "assets", "site.js"))
    if js_size > JS_BUDGET:
        raise SystemExit(f"site.js is {js_size} bytes, budget {JS_BUDGET}")
    shown = f"{stars} stars, " if stars is not None else ""
    print(f"built {os.path.relpath(DIST)} ({shown}{tag}, site.js {js_size} bytes)")


if __name__ == "__main__":
    main()
