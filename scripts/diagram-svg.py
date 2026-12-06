#!/usr/bin/env python3
"""Writes docs/how-it-works.svg: python3 scripts/diagram-svg.py > docs/how-it-works.svg

The diagram is data (PARTICIPANTS, STEPS below); layout and animation are computed, so moving or adding an
element is a one-line change. The story plays step by step and loops; viewers that ask for reduced motion,
and renderers that cannot animate, see the finished diagram."""
from html import escape

ANCHOR_BLOCK = "978,942"  # the maintainer's real binding
FG, DIM, BG, BG2 = "#e2e8f0", "#7c8aa5", "#0b1426", "#101d36"
CYAN, ORANGE, RED, GREEN = "#22d3ee", "#f7931a", "#f87171", "#4ade80"
FILL = {CYAN: "#0e2a3d", ORANGE: "#2a1d0e", RED: "#2d1418", GREEN: "#0f2a1c", DIM: "#1a2338"}

# name, colour; columns are spread evenly across the width
PARTICIPANTS = [("You", CYAN), ("Bitcoin", ORANGE), ("Forger", RED), ("Verifier", GREEN)]

# The story, top to bottom. ("msg", from, to, colour, label lines, dashed, bold) or ("note", over, colour, lines)
STEPS = [
    ("msg", "You", "Bitcoin", FG, ["2026: your key K + post-", "quantum key P both sign", '"K hands over to P"'], False, False),
    ("note", "Bitcoin", ORANGE, [f"block {ANCHOR_BLOCK}", "cannot be backdated"]),
    ("msg", "Forger", "Bitcoin", RED, ["Later: obtains old key K,", 'signs "K hands over to F"'], False, False),
    ("note", "Bitcoin", DIM, ["a much later block"]),
    ("msg", "Verifier", "Bitcoin", FG, ["compare both valid proofs"], False, False),
    ("msg", "Bitcoin", "Verifier", GREEN, ["earlier block → trust P, ignore F"], True, True),
]

WIDTH, MARGIN, BOX_W, BOX_H, LINE, CHAR = 900, 60, 120, 42, 18, 8.4
STEP_S, HOLD_S = 1.2, 3.0  # seconds between steps; how long the finished story stays before it restarts


def layout():
    span = (WIDTH - 2 * MARGIN - BOX_W) / (len(PARTICIPANTS) - 1)
    x = {name: MARGIN + BOX_W / 2 + i * span for i, (name, _) in enumerate(PARTICIPANTS)}
    y, parts = 100.0, []
    for step in STEPS:
        if step[0] == "msg":
            _, src, dst, colour, lines, dashed, bold = step
            label_y = [y + i * LINE for i in range(len(lines))]
            arrow_y = y + len(lines) * LINE - 6
            parts.append(_message(x[src], x[dst], arrow_y, label_y, colour, lines, dashed, bold))
            y = arrow_y + 24
        else:
            _, over, colour, lines = step
            width = max(len(s) for s in lines) * CHAR + 40
            height = 10 + len(lines) * 16
            parts.append(_note(x[over], y - 4, width, height, colour, lines))
            y += height + 26
    return x, parts, y + 10


def _message(x1, x2, arrow_y, label_y, colour, lines, dashed, bold):
    end = x2 - 4 if x2 > x1 else x2 + 4
    marker = "a" + colour[1:]  # one arrowhead per colour, defined in main()
    dash = ' stroke-dasharray="6 4"' if dashed else ""
    weight = ' font-weight="bold"' if bold else ""
    text = "".join(f'<text x="{(x1 + x2) / 2:.0f}" y="{ly:.0f}" fill="{colour}"{weight}>{escape(s)}</text>'
                   for ly, s in zip(label_y, lines))
    return (f'{text}<line x1="{x1:.0f}" y1="{arrow_y:.0f}" x2="{end:.0f}" y2="{arrow_y:.0f}" stroke="{colour}" '
            f'stroke-width="1.5"{dash} marker-end="url(#{marker})"/>')


def _note(cx, top, width, height, colour, lines):
    text = "".join(f'<text x="{cx:.0f}" y="{top + 17 + i * 16:.0f}" fill="{colour}" font-size="{13 - min(i, 1)}">'
                   f'{escape(s)}</text>' for i, s in enumerate(lines))
    return (f'<rect x="{cx - width / 2:.0f}" y="{top:.0f}" width="{width:.0f}" height="{height}" rx="6" '
            f'fill="{FILL.get(colour, FILL[DIM])}" stroke="{colour}"/>{text}')


def animation(count):
    """Step i fades in at i*STEP_S, everything holds, then all fade out together and the loop restarts."""
    cycle = count * STEP_S + HOLD_S + 1.0
    rules = []
    for i in range(count):
        start = 100 * i * STEP_S / cycle
        shown = 100 * (i * STEP_S + 0.5) / cycle
        fade = 100 * (cycle - 0.8) / cycle
        rules.append(f"@keyframes s{i}{{0%,{start:.1f}%{{opacity:0;transform:translateY(6px)}}"
                     f"{shown:.1f}%,{fade:.1f}%{{opacity:1;transform:none}}100%{{opacity:0}}}}"
                     f".s{i}{{animation:s{i} {cycle:.1f}s ease-out infinite}}")
    return "".join(rules) + "@media (prefers-reduced-motion:reduce){g[class^=s]{animation:none}}"


def main() -> None:
    x, parts, height = layout()
    top, bottom = 72, height - 25
    heads = "".join(
        f'<line x1="{x[n]:.0f}" y1="{top}" x2="{x[n]:.0f}" y2="{bottom:.0f}" stroke="{c}" stroke-opacity=".35" stroke-width="1.5"/>'
        f'<rect x="{x[n] - BOX_W / 2:.0f}" y="30" width="{BOX_W}" height="{BOX_H}" rx="8" fill="{FILL[c]}" stroke="{c}"/>'
        f'<text x="{x[n]:.0f}" y="56" fill="{c}" font-weight="bold">{escape(n)}</text>'
        for n, c in PARTICIPANTS)
    colours = sorted({step[3] for step in STEPS if step[0] == "msg"})
    markers = "".join(f'<marker id="a{c[1:]}" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="8" markerHeight="8" '
                      f'orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="{c}"/></marker>' for c in colours)
    steps = "".join(f'<g class="s{i}">{p}</g>' for i, p in enumerate(parts))
    print(f'''<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {WIDTH} {height:.0f}" width="{WIDTH}" height="{height:.0f}" role="img" aria-label="How keyanchor works: your binding is anchored in Bitcoin first, a forger's later binding loses">
<defs><linearGradient id="bg" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="{BG2}"/><stop offset="1" stop-color="{BG}"/></linearGradient>
{markers}</defs>
<style>{animation(len(parts))}</style>
<rect width="{WIDTH}" height="{height:.0f}" rx="14" fill="url(#bg)" stroke="#1e3a5f"/>
<g font-family="Menlo, Consolas, 'DejaVu Sans Mono', monospace" font-size="14" text-anchor="middle">{heads}{steps}</g>
</svg>''')


if __name__ == "__main__":
    main()
