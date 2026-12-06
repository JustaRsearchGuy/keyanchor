"""Render captured ANSI terminal output (from `script`) as a terminal-window SVG for the README.

Usage: ansi2svg.py CAPTURE.ansi OUT.svg [TITLE] [--animate]. Used by scripts/demo.sh and scripts/showcase.sh;
stdlib only. With --animate the session replays: each `$ command` types itself out, its output follows line by
line, the end holds, then it starts again. Reduced motion, or a viewer without CSS animation, shows the end state.
"""
import html
import re
import sys

# A blue-leaning dark theme; the terminal's theme decides these shades for real users.
PALETTE = {"31": "#f87171", "32": "#4ade80", "33": "#facc15", "34": "#60a5fa", "35": "#e879f9", "36": "#22d3ee",
           "93": "#f7931a", "96": "#67e8f9"}
FG, DIM, TOP, BOTTOM, BAR = "#e2e8f0", "#7c8aa5", (0x11, 0x1b, 0x33), (0x0a, 0x10, 0x1f), "#0b1222"
SGR = re.compile(r"\x1b\[([0-9;]*)m")
MONO = "ui-monospace, Menlo, Consolas, &quot;DejaVu Sans Mono&quot;, monospace"
SANS = "-apple-system, BlinkMacSystemFont, &quot;Segoe UI&quot;, Helvetica, Arial, sans-serif"
TYPE_S, LINE_S, GAP_S, HOLD_S, FADE_S = 0.8, 0.05, 0.5, 8.0, 0.6  # replay timing

args = [a for a in sys.argv[1:] if a != "--animate"]
animate = "--animate" in sys.argv
raw = open(args[0], encoding="utf-8").read().replace("\r\n", "\n")
# A carriage return rewrites the line (progress messages): keep what the terminal finally shows.
raw = "\n".join(line.split("\r")[-1] for line in raw.split("\n"))
# Drop every control sequence except colours (SGR, "m"): cursor moves, erase-line, titles.
raw = re.sub(r"\x1b\[[0-9;?]*[A-Za-ln-z]|\x1b\][^\x07]*\x07", "", raw)
raw = re.sub(r"[\x00-\x08\x0b-\x1a\x1c-\x1f]", "", raw).replace("^D", "")
lines = raw.rstrip("\n").split("\n")
title = args[2] if len(args) > 2 else "keyanchor"

cw, lh, pad, top = 8.4, 21, 24, 62
width = int(max(80, max(len(SGR.sub("", l)) for l in lines)) * cw + 2 * pad)
height = top + len(lines) * lh + pad


def background_at(y: float) -> str:
    """The window gradient's colour at height y, so a typing cover blends into it."""
    t = y / height
    return "#%02x%02x%02x" % tuple(round(a + (b - a) * t) for a, b in zip(TOP, BOTTOM))


BLOCKS = {"█": (0, 1), "▀": (0, .5), "▄": (.5, .5)}  # (top, height) as parts of the cell


def spans(line: str, row_top: float) -> tuple:
    """Coloured tspans for the line; block characters (the logo) become exact rects, since a font's glyphs leave
    gaps between rows at this line height."""
    parts, cells, color, bold, dim, pos, col = [], [], FG, False, False, 0, 0
    for m in list(SGR.finditer(line)) + [None]:
        chunk = line[pos:m.start() if m else len(line)]
        if chunk:
            fill = DIM if dim and color == FG else color
            weight = ' font-weight="bold"' if bold else ""
            for k, ch in enumerate(chunk):
                if ch in BLOCKS:
                    off, part = BLOCKS[ch]
                    cells.append(f'<rect x="{pad + (col + k) * cw:.1f}" y="{row_top + off * lh:.1f}" width="{cw + .2:.1f}" '
                                 f'height="{part * lh + .2:.1f}" fill="{fill}"/>')
            text = "".join(" " if ch in BLOCKS else ch for ch in chunk)
            parts.append(f'<tspan fill="{fill}"{weight}>{html.escape(text)}</tspan>')
            col += len(chunk)
        if not m:
            break
        pos = m.end()
        codes = (m.group(1) or "0").split(";")
        if codes[:2] == ["38", "2"] and len(codes) == 5:  # full colour, e.g. the logo's gradient
            color = "#{:02x}{:02x}{:02x}".format(*map(int, codes[2:]))
            continue
        for code in codes:
            if code in ("0", ""):
                color, bold, dim = FG, False, False
            elif code == "1":
                bold = True
            elif code == "2":
                dim = True
            elif code in PALETTE:
                color = PALETTE[code]
    return "".join(cells), "".join(parts)


# Replay schedule: a command line types for TYPE_S; output lines follow LINE_S apart.
starts, clock = [], 0.0
for line in lines:
    is_command = SGR.sub("", line).startswith("$ ")
    if is_command and starts:
        clock += GAP_S
    starts.append((clock, is_command))
    clock += TYPE_S if is_command else LINE_S
cycle = clock + HOLD_S + FADE_S


def pct(seconds: float) -> str:
    return f"{100 * seconds / cycle:.2f}%"


css, body = [], []
fade = pct(cycle - FADE_S)
for i, line in enumerate(lines):
    y = top + i * lh + 15
    start, is_command = starts[i]
    blocks, inner = spans(line, top + i * lh)
    text = f'{blocks}<text x="{pad}" y="{y}" xml:space="preserve">{inner}</text>'
    if not animate:
        body.append(text)
        continue
    css.append(f"@keyframes l{i}{{0%,{pct(start)}{{opacity:0}}{pct(start + 0.01)},{fade}{{opacity:1}}100%{{opacity:0}}}}"
               f".l{i}{{animation:l{i} {cycle:.2f}s linear infinite}}")
    cover = ""
    if is_command:  # a background-coloured block slides off the command, as if typed
        length = len(SGR.sub("", line)) * cw + 4
        css.append(f"@keyframes w{i}{{0%,{pct(start)}{{transform:none}}"
                   f"{pct(start + TYPE_S)},100%{{transform:translateX({length:.0f}px)}}}}"
                   f".w{i}{{transform:translateX({length:.0f}px);"  # at rest: slid away, command visible
                   f"animation:w{i} {cycle:.2f}s steps({max(1, int(length / cw))}) infinite}}")
        cover = (f'<rect class="w{i} c" x="{pad + 2 * cw}" y="{y - 15}" width="{length + 10:.0f}" height="{lh}" '
                 f'fill="{background_at(y - 6)}"/>')
    body.append(f'<g class="l{i}">{text}{cover}</g>')
if animate:
    css.append("@media (prefers-reduced-motion:reduce){g{animation:none!important}.c{display:none}}")

out = [f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {width} {height}" width="{width}" height="{height}" '
       f'font-family="{MONO}" font-size="14">',
       '<defs><linearGradient id="bg" x1="0" y1="0" x2="0" y2="1">'
       f'<stop offset="0" stop-color="#{"%02x%02x%02x" % TOP}"/><stop offset="1" stop-color="#{"%02x%02x%02x" % BOTTOM}"/>'
       f'</linearGradient><clipPath id="window"><rect width="{width}" height="{height}" rx="14"/></clipPath></defs>',
       f"<style>{''.join(css)}</style>" if css else "",
       f'<g clip-path="url(#window)"><rect width="{width}" height="{height}" fill="url(#bg)"/>'
       f'<rect width="{width}" height="40" fill="{BAR}"/>'
       f'<line x1="0" y1="40" x2="{width}" y2="40" stroke="#1e3a5f"/></g>',
       f'<rect x=".5" y=".5" width="{width - 1}" height="{height - 1}" rx="14" fill="none" stroke="#1e3a5f"/>',
       '<circle cx="24" cy="20" r="6" fill="#ff5f57"/><circle cx="44" cy="20" r="6" fill="#febc2e"/>'
       '<circle cx="64" cy="20" r="6" fill="#28c840"/>',
       f'<text x="{width / 2}" y="25" fill="{DIM}" text-anchor="middle" font-family="{SANS}" font-size="12.5" '
       f'letter-spacing="0.3">{html.escape(title)}</text>',
       *body, "</svg>"]
open(args[1], "w", encoding="utf-8").write("\n".join(o for o in out if o))
