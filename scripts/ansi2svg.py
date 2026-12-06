"""Render captured ANSI terminal output (from `script`) as a terminal-window SVG for the README.

Usage: ansi2svg.py CAPTURE.ansi OUT.svg [TITLE]. Used by scripts/demo.sh; stdlib only.
"""
import html
import re
import sys

# A blue-leaning dark theme; the terminal's theme decides these shades for real users.
PALETTE = {"31": "#f87171", "32": "#4ade80", "33": "#facc15", "34": "#60a5fa", "35": "#e879f9", "36": "#22d3ee",
           "93": "#f7931a", "96": "#67e8f9"}
FG, DIM, BG, BG2 = "#e2e8f0", "#7c8aa5", "#0b1426", "#101d36"
SGR = re.compile(r"\x1b\[([0-9;]*)m")

raw = open(sys.argv[1], encoding="utf-8").read().replace("\r\n", "\n").replace("\r", "")
raw = re.sub(r"\x1b\[\?[0-9;]*[a-zA-Z]|\x1b\][^\x07]*\x07", "", raw)
raw = re.sub(r"[\x00-\x08\x0b-\x1a\x1c-\x1f]", "", raw).replace("^D", "")
lines = raw.rstrip("\n").split("\n")
title = sys.argv[3] if len(sys.argv) > 3 else "keyanchor"

cw, lh, pad, top = 8.4, 20, 22, 48
width = int(max(80, max(len(SGR.sub("", l)) for l in lines)) * cw + 2 * pad)
height = top + len(lines) * lh + pad
out = [f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {width} {height}" width="{width}" height="{height}" '
       f'font-family="Menlo, Consolas, &quot;DejaVu Sans Mono&quot;, monospace" font-size="14">',
       f'<defs><linearGradient id="bg" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="{BG2}"/>'
       f'<stop offset="1" stop-color="{BG}"/></linearGradient></defs>',
       f'<rect width="{width}" height="{height}" rx="12" fill="url(#bg)" stroke="#1e3a5f"/>',
       '<circle cx="22" cy="20" r="6" fill="#ff5f57"/><circle cx="42" cy="20" r="6" fill="#febc2e"/>'
       '<circle cx="62" cy="20" r="6" fill="#28c840"/>',
       f'<text x="{width / 2}" y="25" fill="{DIM}" text-anchor="middle" font-size="12">{html.escape(title)}</text>']
for i, line in enumerate(lines):
    y = top + i * lh + 14
    parts, color, bold, dim, pos = [], FG, False, False, 0
    for m in list(SGR.finditer(line)) + [None]:
        chunk = line[pos:m.start() if m else len(line)]
        if chunk:
            fill = DIM if dim and color == FG else color
            weight = ' font-weight="bold"' if bold else ""
            parts.append(f'<tspan fill="{fill}"{weight}>{html.escape(chunk)}</tspan>')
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
    out.append(f'<text x="{pad}" y="{y}" xml:space="preserve">{"".join(parts)}</text>')
out.append("</svg>")
open(sys.argv[2], "w", encoding="utf-8").write("\n".join(out))
