#!/usr/bin/env python3
"""Writes docs/fingerprint.svg: python3 scripts/fingerprint-svg.py > docs/fingerprint.svg

Top: after Q-Day, a forger's key fingerprint scrambles and lands on a fake, marked FORGED (loops).
Bottom: this project's real post-quantum key, read from its binding in .keyanchor/statements; it never
moves. Viewers that ask for reduced motion, or cannot animate, see the forged key already settled."""
import base64
import glob
import hashlib
import importlib.util
import json
import os
import random
import sys
from html import escape

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
from keyanchor.render import fingerprint  # noqa: E402

WIDTH, HEIGHT = 880, 176
PAD = 28
STORM, CYAN, GREEN, ORANGE = "#c084fc", "#22d3ee", "#4ade80", "#f7931a"
SANS = "-apple-system, BlinkMacSystemFont, 'Segoe UI', Helvetica, Arial, sans-serif"
MONO = "Menlo, Consolas, 'DejaVu Sans Mono', monospace"
FRAMES, FRAME_S, CYCLE_S = 12, 0.09, 7.0


def _anchor_block() -> str:
    """The maintainer's anchoring block, from the same constant as the README diagram."""
    spec = importlib.util.spec_from_file_location("diagram_svg", os.path.join(ROOT, "scripts", "diagram-svg.py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module.ANCHOR_BLOCK


ANCHOR_BLOCK = _anchor_block()


def _binding_fingerprint() -> str:
    for path in sorted(glob.glob(os.path.join(ROOT, ".keyanchor", "statements", "*.json"))):
        with open(path, encoding="utf-8") as f:
            statement = json.load(f)
        if statement.get("type") == "binding":
            return fingerprint(statement["pq_key"])
    raise SystemExit("no binding statement in .keyanchor/statements")


def _fake(rnd: random.Random) -> str:
    digest = hashlib.sha256(rnd.getrandbits(256).to_bytes(32, "big")).digest()
    return "SHA256:" + base64.b64encode(digest).decode().rstrip("=")


def _pct(seconds: float) -> str:
    return f"{100 * seconds / CYCLE_S:.2f}%"


def main() -> None:
    rnd = random.Random(978942)  # fixed seed: regenerating gives the same file
    fakes = [_fake(rnd) for _ in range(FRAMES)]
    settle = FRAMES * FRAME_S
    fade = CYCLE_S - 0.5

    rules = []
    for i in range(FRAMES - 1):  # scramble frames: each visible for one slot
        on, off = _pct(i * FRAME_S), _pct((i + 1) * FRAME_S)
        rules.append(f"@keyframes f{i}{{0%,{on}{{opacity:0}}{on},{off}{{opacity:1}}{off},100%{{opacity:0}}}}"
                     f".f{i}{{animation:f{i} {CYCLE_S}s step-end infinite}}")
    last = FRAMES - 1
    rules.append(f"@keyframes f{last}{{0%,{_pct(settle - FRAME_S)}{{opacity:0}}"
                 f"{_pct(settle - FRAME_S + 0.01)},{_pct(fade)}{{opacity:1}}100%{{opacity:0}}}}"
                 f".f{last},.tag{{animation:f{last} {CYCLE_S}s ease-out infinite}}")
    rules.append(f"@keyframes flash{{0%,{_pct(settle - FRAME_S)}{{fill:{STORM}}}"
                 f"{_pct(settle)}{{fill:#f1f5f9}}{_pct(settle + 0.6)},100%{{fill:{STORM}}}}}"
                 f".tag rect{{animation:flash {CYCLE_S}s ease-out infinite}}")
    rules.append(f".f{{opacity:0}}.f{last}{{opacity:1}}"
                 "@media (prefers-reduced-motion:reduce){.f,.tag,.tag rect{animation:none}}")

    code_y = 72
    frames = "".join(
        f'<text class="f f{i}" x="{PAD}" y="{code_y}" fill="{STORM}" font-family="{MONO}" font-size="16">'
        f"{escape(text)}</text>"
        for i, text in enumerate(fakes)
    )
    tag_x = PAD + 520
    tag = (f'<g class="tag"><rect x="{tag_x}" y="{code_y - 15}" width="78" height="22" rx="4" fill="{STORM}"/>'
           f'<text x="{tag_x + 39}" y="{code_y}" fill="#0a0f1a" font-family="{SANS}" font-size="11" font-weight="800" '
           'letter-spacing="1.4" text-anchor="middle">FORGED</text></g>')
    real = escape(_binding_fingerprint())
    aria = ("After Q-Day a forger can produce a valid-looking key fingerprint, but it is forged. This project's "
            f"post-quantum key {real} is anchored in Bitcoin block {ANCHOR_BLOCK} and does not change.")
    print(
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {WIDTH} {HEIGHT}" width="{WIDTH}" height="{HEIGHT}" '
        f'role="img" aria-label="{aria}">\n'
        '<defs><linearGradient id="bg" x1="0" y1="0" x2="0" y2="1">'
        '<stop offset="0" stop-color="#140f2e"/><stop offset=".5" stop-color="#0b1426"/>'
        '<stop offset="1" stop-color="#0e1a2e"/></linearGradient></defs>\n'
        f"<style>{''.join(rules)}</style>\n"
        f'<rect width="{WIDTH}" height="{HEIGHT}" rx="14" fill="url(#bg)" stroke="#1e3a5f"/>\n'
        f'<text x="{PAD}" y="40" fill="{STORM}" font-family="{SANS}" font-size="11" font-weight="700" '
        "letter-spacing=\"1.2\">AFTER Q-DAY · A FORGER'S KEY</text>\n"
        f"{frames}{tag}\n"
        f'<line x1="{PAD}" y1="98" x2="{WIDTH - PAD}" y2="98" stroke="#1e3a5f"/>\n'
        f'<text x="{PAD}" y="126" fill="{CYAN}" font-family="{SANS}" font-size="11" font-weight="700" '
        f'letter-spacing="1.2">TODAY · THIS PROJECT\'S POST-QUANTUM KEY · '
        f'<tspan fill="{ORANGE}">BITCOIN BLOCK {ANCHOR_BLOCK}</tspan></text>\n'
        f'<text x="{PAD}" y="154" fill="{CYAN}" font-family="{MONO}" font-size="16" font-weight="700">{real}</text>\n'
        f'<text x="{tag_x}" y="154" fill="{GREEN}" font-family="{SANS}" font-size="13" font-weight="700">'
        "✔ earliest, so it wins</text>\n"
        "</svg>"
    )


if __name__ == "__main__":
    main()
