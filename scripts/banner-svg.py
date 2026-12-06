#!/usr/bin/env python3
"""Writes docs/banner.svg, the README header: python3 scripts/banner-svg.py > docs/banner.svg

Every pixel of the logo starts scattered across the banner as a violet storm particle, swirls once and
settles into the anchor in the logo's gradient. It plays once; the text never moves. Viewers that ask for
reduced motion, or cannot animate, get the finished logo."""
import os
import random
import sys
from html import escape

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from keyanchor.render import _GRADIENT, _PIXELS, _WIDTH  # noqa: E402

WIDTH, HEIGHT = 880, 220
CELL = 12
LOGO_X, LOGO_Y = 48, 52
DIVIDER_X = 236
TEXT_X = 264
STORM = "#c084fc"
# The system UI face (SF Pro on Apple, Segoe UI Variable on Windows); SVG images cannot load web fonts.
SANS = "-apple-system, BlinkMacSystemFont, 'Segoe UI Variable Display', 'Segoe UI', Inter, Helvetica, Arial, sans-serif"
MONO = "ui-monospace, Menlo, Consolas, 'DejaVu Sans Mono', monospace"
DURATION_S = 3.2


def _colour(t: float) -> str:
    """The logo gradient at t in [0, 1]."""
    segment = min(int(t * (len(_GRADIENT) - 1)), len(_GRADIENT) - 2)
    local = t * (len(_GRADIENT) - 1) - segment
    a, b = _GRADIENT[segment], _GRADIENT[segment + 1]
    return "#%02x%02x%02x" % tuple(round(a[i] + (b[i] - a[i]) * local) for i in range(3))


def main() -> None:
    rnd = random.Random(978942)  # fixed seed: regenerating gives the same file
    cells = []
    for y, row in enumerate(_PIXELS):
        for x, pixel in enumerate(row):
            if pixel != "#":
                continue
            px, py = LOGO_X + x * CELL, LOGO_Y + y * CELL
            # Three storm positions, as offsets from the cell's home.
            hops = [(rnd.uniform(0, WIDTH) - px, rnd.uniform(0, HEIGHT) - py) for _ in range(3)]
            style = ";".join(f"--x{i}:{dx:.0f}px;--y{i}:{dy:.0f}px" for i, (dx, dy) in enumerate(hops))
            delay = x * 0.05 + rnd.uniform(0, 0.25)
            cells.append(
                f'<rect x="{px}" y="{py}" width="{CELL}" height="{CELL}" fill="{_colour(x / (_WIDTH - 1))}" '
                f'style="{style};animation-delay:{delay:.2f}s"/>'
            )

    css = (
        "g.p rect{transform-box:fill-box;transform-origin:center;"
        f"animation:settle {DURATION_S}s cubic-bezier(.3,.1,.2,1) backwards}}"
        "@keyframes settle{"
        f"0%{{transform:translate(var(--x0),var(--y0)) scale(.35);fill:{STORM};opacity:.5}}"
        f"30%{{transform:translate(var(--x1),var(--y1)) scale(.35);fill:{STORM};opacity:.7}}"
        f"55%{{transform:translate(var(--x2),var(--y2)) scale(.5);fill:{STORM};opacity:.8}}"
        "100%{transform:none;opacity:1}}"
        "@media (prefers-reduced-motion:reduce){g.p rect{animation:none}}"
    )
    line1, line2 = "Link your SSH key to a post-quantum key", "before anyone can fake it."
    sub = "A Bitcoin timestamp proves your new key came first."
    aria = f"keyanchor: {line1} — {line2} {sub}"
    stops = "".join(f'<stop offset="{i / (len(_GRADIENT) - 1):g}" stop-color="{_colour(i / (len(_GRADIENT) - 1))}"/>'
                    for i in range(len(_GRADIENT)))
    print(
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {WIDTH} {HEIGHT}" width="{WIDTH}" height="{HEIGHT}" '
        f'role="img" aria-label="{escape(aria)}">\n'
        '<defs><linearGradient id="bg" x1="0" y1="0" x2="1" y2="1">'
        '<stop offset="0" stop-color="#140f2e"/><stop offset=".55" stop-color="#0b1426"/>'
        '<stop offset="1" stop-color="#0a0f1a"/></linearGradient>'
        f'<linearGradient id="ink" gradientUnits="userSpaceOnUse" x1="{TEXT_X}" y1="0" x2="{TEXT_X + 340}" y2="0">'
        f"{stops}</linearGradient></defs>\n"
        f"<style>{css}</style>\n"
        f'<rect width="{WIDTH}" height="{HEIGHT}" rx="14" fill="url(#bg)" stroke="#1e3a5f"/>\n'
        f'<g class="p">{"".join(cells)}</g>\n'
        f'<line x1="{DIVIDER_X}" y1="52" x2="{DIVIDER_X}" y2="172" stroke="#1e3a5f"/>\n'
        f'<text x="{TEXT_X}" y="62" fill="#22d3ee" font-family="{MONO}" font-size="12" font-weight="700" '
        'letter-spacing="2.4">KEYANCHOR</text>\n'
        f'<text x="{TEXT_X + 112}" y="62" fill="#64748b" font-family="{MONO}" font-size="12" letter-spacing="2.4">'
        "· POST-QUANTUM IDENTITY</text>\n"
        f'<text x="{TEXT_X}" y="108" fill="#f8fafc" font-family="{SANS}" font-size="28" font-weight="700" '
        f'letter-spacing="-0.6">{escape(line1)}</text>\n'
        f'<text x="{TEXT_X}" y="142" fill="url(#ink)" font-family="{SANS}" font-size="28" font-weight="700" '
        f'letter-spacing="-0.6">{escape(line2)}</text>\n'
        f'<text x="{TEXT_X}" y="176" fill="#94a3b8" font-family="{SANS}" font-size="15" letter-spacing="0.1">'
        f"{escape(sub)}</text>\n"
        "</svg>"
    )


if __name__ == "__main__":
    main()
