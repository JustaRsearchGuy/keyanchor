#!/usr/bin/env python3
"""Writes docs/how-it-works.svg: python3 scripts/diagram-svg.py > docs/how-it-works.svg

Compact 3-card horizontal timeline (01 · TODAY -> 02 · LATER -> 03 · VERIFY); card 01, the earliest block,
glows as the winner.
Pure CSS keyframes fade each step in and loop; reduced-motion and static viewers see all three cards."""
from html import escape

ANCHOR_BLOCK = "978,942"  # the maintainer's real binding

BG, BG2, BORDER = "#0b1426", "#101d36", "#1e3a5f"
CYAN, ORANGE, RED, GREEN = "#22d3ee", "#f7931a", "#f87171", "#4ade80"
ARROW_COLOR = "#64748b"

WIDTH, HEIGHT = 880, 230
CARD_W, CARD_H, CARD_Y = 248, 178, 26
PAD, GAP = 28, 40

SANS = "-apple-system, BlinkMacSystemFont, 'Segoe UI', Helvetica, Arial, sans-serif"
MONO = "Menlo, Consolas, 'DejaVu Sans Mono', monospace"

STEP_S, HOLD_S = 1.4, 3.8


def _card(x: int, fill: str, stroke: str, eyebrow: str, title: str, body: list[str], extra: str) -> str:
    tx = x + 18
    body_svg = "".join(
        f'<text x="{tx}" y="{102 + i * 19}" fill="#cbd5e1" font-family="{SANS}" font-size="13">{escape(line)}</text>'
        for i, line in enumerate(body)
    )
    return (
        f'<rect x="{x}" y="{CARD_Y}" width="{CARD_W}" height="{CARD_H}" rx="10" fill="{fill}" stroke="{stroke}"/>'
        f'<text x="{tx}" y="52" fill="{stroke}" font-family="{SANS}" font-size="11" font-weight="700" '
        f'letter-spacing="1.2">{escape(eyebrow)}</text>'
        f'<text x="{tx}" y="77" fill="#f1f5f9" font-family="{SANS}" font-size="15" font-weight="700">{escape(title)}</text>'
        f'{body_svg}{extra}'
    )


def _pill(x: int, fill: str, stroke: str, line1: str, line1_color: str, line2: str, line2_color: str) -> str:
    px, py, pw, ph = x + 16, 146, 216, 40
    cx = x + CARD_W // 2
    return (
        f'<rect x="{px}" y="{py}" width="{pw}" height="{ph}" rx="8" fill="{fill}" stroke="{stroke}"/>'
        f'<text x="{cx}" y="163" fill="{line1_color}" font-family="{MONO}" font-size="12" font-weight="700" '
        f'text-anchor="middle">{escape(line1)}</text>'
        f'<text x="{cx}" y="179" fill="{line2_color}" font-family="{SANS}" font-size="11" '
        f'text-anchor="middle">{escape(line2)}</text>'
    )


def _verdict_row(x: int, y: int, fill: str, stroke: str, opacity: str, text_color: str, text: str, bold: bool) -> str:
    px, pw, ph = x + 16, 216, 28
    weight = ' font-weight="700"' if bold else ""
    return (
        f'<rect x="{px}" y="{y}" width="{pw}" height="{ph}" rx="6" fill="{fill}" stroke="{stroke}" '
        f'stroke-opacity="{opacity}"/>'
        f'<text x="{x + 28}" y="{y + 18}" fill="{text_color}" font-family="{MONO}" font-size="12"{weight}>'
        f'{escape(text)}</text>'
    )


def _arrow(x1: int, x2: int) -> str:
    y = CARD_Y + CARD_H // 2
    return (
        f'<line x1="{x1}" y1="{y}" x2="{x2}" y2="{y}" stroke="{ARROW_COLOR}" stroke-width="2" '
        f'marker-end="url(#arrow)"/>'
    )


def animation(count: int) -> str:
    cycle = count * STEP_S + HOLD_S + 1.0  # 3*1.4 + 3.8 + 1.0 = 9.0s
    rules = []
    for i in range(count):
        start = 100 * i * STEP_S / cycle
        shown = 100 * (i * STEP_S + 0.5) / cycle
        fade = 100 * (cycle - 0.8) / cycle
        rules.append(
            f"@keyframes s{i}{{0%,{start:.1f}%{{opacity:0;transform:translateY(5px)}}"
            f"{shown:.1f}%,{fade:.1f}%{{opacity:1;transform:none}}100%{{opacity:0}}}}"
            f".s{i}{{animation:s{i} {cycle:.1f}s ease-out infinite}}"
        )
    return "".join(rules) + "@media (prefers-reduced-motion:reduce){g[class^=s]{animation:none}}"


def main() -> None:
    xs = [PAD + i * (CARD_W + GAP) for i in range(3)]  # 28, 316, 604

    glow = (
        f'<rect x="{xs[0]}" y="{CARD_Y}" width="{CARD_W}" height="{CARD_H}" rx="10" fill="none" stroke="{CYAN}" '
        f'stroke-width="3" filter="url(#glow)"/>'
    )
    card1 = glow + _card(
        xs[0],
        fill="#0e2a3d",
        stroke=CYAN,
        eyebrow="01 · TODAY",
        title="You sign the hand-over",
        body=["Old SSH key + new PQ key", "both sign the link."],
        extra=_pill(xs[0], "#2a1d0e", ORANGE, f"Bitcoin block {ANCHOR_BLOCK}", ORANGE, "earliest, so it wins", "#fdba74"),
    )

    card2 = _arrow(282, 310) + _card(
        xs[1],
        fill="#2d1418",
        stroke=RED,
        eyebrow="02 · LATER",
        title="Forger breaks old key",
        body=["Signs a fake hand-over", "to their own key."],
        extra=_pill(xs[1], "#1a2338", "#64748b", "Much later block", "#94a3b8", "valid sig, too late", "#94a3b8"),
    )

    rows = (
        _verdict_row(xs[2], 122, "#0c3522", GREEN, "0.7", GREEN, "✔  Trust your PQ key", bold=True)
        + _verdict_row(xs[2], 158, "#36171d", RED, "0.6", "#fca5a5", "✘  Ignore forger's key", bold=False)
    )
    card3 = _arrow(570, 598) + _card(
        xs[2],
        fill="#0f2a1c",
        stroke=GREEN,
        eyebrow="03 · VERIFY",
        title="Earliest block wins",
        body=["Anyone checks both proofs:"],
        extra=rows,
    )

    groups = "".join(f'<g class="s{i}">{content}</g>' for i, content in enumerate((card1, card2, card3)))
    aria = (
        "How keyanchor works: 1. Today you and your post-quantum key sign a hand-over anchored in Bitcoin. "
        "2. Later a forger breaks your old key and anchors a fake hand-over in a much later block. "
        "3. Anyone verifying trusts the earliest block: your post-quantum key wins."
    )
    print(
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {WIDTH} {HEIGHT}" width="{WIDTH}" height="{HEIGHT}" '
        f'role="img" aria-label="{escape(aria)}">\n'
        f'<defs><linearGradient id="bg" x1="0" y1="0" x2="0" y2="1">'
        f'<stop offset="0" stop-color="{BG2}"/><stop offset="1" stop-color="{BG}"/></linearGradient>'
        f'<marker id="arrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="7" markerHeight="7" '
        f'orient="auto-start-reverse"><path d="M0,1 L9,5 L0,9 z" fill="{ARROW_COLOR}"/></marker>'
        f'<filter id="glow" x="-20%" y="-20%" width="140%" height="140%"><feGaussianBlur stdDeviation="5"/>'
        f'</filter></defs>\n'
        f'<style>{animation(3)}</style>\n'
        f'<rect width="{WIDTH}" height="{HEIGHT}" rx="14" fill="url(#bg)" stroke="{BORDER}"/>\n'
        f'{groups}\n'
        f'</svg>'
    )


if __name__ == "__main__":
    main()
