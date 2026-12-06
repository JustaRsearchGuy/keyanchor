#!/usr/bin/env python3
"""Writes docs/banner.svg, the README header: python3 scripts/banner-svg.py > docs/banner.svg

Every pixel of the logo starts scattered across the banner as a violet storm particle, swirls once and
settles into the anchor in the logo's gradient. Afterwards the anchor stays calm but alive: a soft glint
sweeps across it every few seconds, and now and then a few edge pixels flicker violet and snap back (the
storm keeps trying, the anchor holds). The text never moves. Viewers that ask for reduced motion, or cannot
animate, get the finished logo."""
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
SETTLED_S = 4.0  # settle plus the longest start delay: the loops begin after it
SHINE_S, SHINE_W = 6.0, 36  # glint: one sweep per cycle, then a pause
TREMOR_S, TREMOR_PIXELS = 15.0, 6  # a few pixels jump out and back once per cycle


def _colour(t: float) -> str:
    """The logo gradient at t in [0, 1]."""
    segment = min(int(t * (len(_GRADIENT) - 1)), len(_GRADIENT) - 2)
    local = t * (len(_GRADIENT) - 1) - segment
    a, b = _GRADIENT[segment], _GRADIENT[segment + 1]
    return "#%02x%02x%02x" % tuple(round(a[i] + (b[i] - a[i]) * local) for i in range(3))


def main() -> None:
    rnd = random.Random(978942)  # fixed seed: regenerating gives the same file
    homes = [(x, LOGO_X + x * CELL, LOGO_Y + y * CELL)
             for y, row in enumerate(_PIXELS) for x, pixel in enumerate(row) if pixel == "#"]
    tremor = set(rnd.sample(range(len(homes)), TREMOR_PIXELS))
    cells, clip = [], []
    for i, (x, px, py) in enumerate(homes):
        # Three storm positions, as offsets from the cell's home.
        hops = [(rnd.uniform(0, WIDTH) - px, rnd.uniform(0, HEIGHT) - py) for _ in range(3)]
        style = ";".join(f"--x{h}:{dx:.0f}px;--y{h}:{dy:.0f}px" for h, (dx, dy) in enumerate(hops))
        delay = f"{x * 0.05 + rnd.uniform(0, 0.25):.2f}s"
        css_class = ""
        if i in tremor:  # a short jump outwards, then back home
            style += f";--tx:{rnd.choice((-1, 1)) * rnd.uniform(5, 12):.0f}px;--ty:{rnd.uniform(-10, 4):.0f}px"
            delay += f",{SETTLED_S + 4 + rnd.uniform(0, 0.4):.2f}s"
            css_class = ' class="t"'
        cells.append(f'<rect{css_class} x="{px}" y="{py}" width="{CELL}" height="{CELL}" '
                     f'fill="{_colour(x / (_WIDTH - 1))}" style="{style};animation-delay:{delay}"/>')
        clip.append(f'<rect x="{px}" y="{py}" width="{CELL}" height="{CELL}"/>')

    logo_w, logo_h = _WIDTH * CELL, len(_PIXELS) * CELL
    sweep = logo_w + 3 * SHINE_W + 80  # from left of the anchor to past its right edge, skew included

    css = (
        "g.p rect{transform-box:fill-box;transform-origin:center;"
        f"animation:settle {DURATION_S}s cubic-bezier(.3,.1,.2,1) backwards}}"
        f"g.p rect.t{{animation:settle {DURATION_S}s cubic-bezier(.3,.1,.2,1) backwards,"
        f"tremor {TREMOR_S}s ease-in-out infinite}}"
        "@keyframes settle{"
        f"0%{{transform:translate(var(--x0),var(--y0)) scale(.35);fill:{STORM};opacity:.5}}"
        f"30%{{transform:translate(var(--x1),var(--y1)) scale(.35);fill:{STORM};opacity:.7}}"
        f"55%{{transform:translate(var(--x2),var(--y2)) scale(.5);fill:{STORM};opacity:.8}}"
        "100%{transform:none;opacity:1}}"
        "@keyframes tremor{0%,90%,100%{transform:none}"
        f"92%{{transform:translate(var(--tx),var(--ty)) scale(.6);fill:{STORM};opacity:.6}}"
        f"94%{{transform:translate(calc(var(--tx) * -.3),calc(var(--ty) * -.3));fill:{STORM}}}"
        "96%{transform:none}}"
        f".shine{{animation:shine {SHINE_S}s ease-in-out {SETTLED_S:.1f}s infinite}}"
        f"@keyframes shine{{0%{{transform:none}}25%,100%{{transform:translateX({sweep}px)}}}}"
        "@media (prefers-reduced-motion:reduce){g.p rect,g.p rect.t{animation:none}.shine{display:none}}"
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
        f"{stops}</linearGradient>"
        '<linearGradient id="glint" x1="0" y1="0" x2="1" y2="0"><stop offset="0" stop-color="#fff" stop-opacity="0"/>'
        '<stop offset=".5" stop-color="#fff" stop-opacity=".55"/><stop offset="1" stop-color="#fff" stop-opacity="0"/>'
        f'</linearGradient><clipPath id="anchor">{"".join(clip)}</clipPath></defs>\n'
        f"<style>{css}</style>\n"
        f'<rect width="{WIDTH}" height="{HEIGHT}" rx="14" fill="url(#bg)" stroke="#1e3a5f"/>\n'
        f'<g class="p">{"".join(cells)}</g>\n'
        f'<g clip-path="url(#anchor)"><g class="shine"><rect x="{LOGO_X - 2 * SHINE_W}" y="{LOGO_Y - 20}" '
        f'width="{SHINE_W}" height="{logo_h + 40}" fill="url(#glint)" transform="skewX(-18)"/></g></g>\n'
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
