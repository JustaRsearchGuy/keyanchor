"""What people see after `verify`: terminal text, GitHub Markdown (job summaries) and JSON.

Rendering is pure: it turns a Report into rows, then rows into text. Keys are shown as the SHA256
fingerprints that `ssh-keygen -l` and GitHub's key settings display, so people can match them by eye.
"""
from __future__ import annotations

import base64
import contextlib
import hashlib
import json
import os
import re
import time
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from typing import Dict, Iterator, List, Optional, Sequence, TextIO

from .ots import AnchorResult
from .tsa import REJECTED, TRUSTED, UNTRUSTED
from .verify import PENDING, PROVISIONAL, REFUTED, UNVERIFIABLE, VERIFIED, Report, StatementResult, Subject

KEY_NAMES = {
    "ssh-ed25519": "Ed25519",
    "sk-ssh-ed25519@openssh.com": "Ed25519 security key",
    "ecdsa-sha2-nistp256": "ECDSA P-256",
    "ecdsa-sha2-nistp384": "ECDSA P-384",
    "ecdsa-sha2-nistp521": "ECDSA P-521",
    "sk-ecdsa-sha2-nistp256@openssh.com": "ECDSA P-256 security key",
    "ssh-rsa": "RSA",
    "ssh-mldsa44-ed25519": "ML-DSA-44 + Ed25519",
    "ssh-mldsa44-ed25519@openssh.com": "ML-DSA-44 + Ed25519 (experimental, rejected)",
}
GITHUB_SOURCES = {"signing": "as a commit-signing key", "auth": "as a login key"}
HEADLINES = {
    VERIFIED: "VERIFIED  every signature, Bitcoin anchor and rule checks out",
    PROVISIONAL: "PROVISIONAL  valid so far, vouched for by a time server you trust until Bitcoin confirms it",
    PENDING: "PENDING  valid so far, waiting for Bitcoin confirmation",
    UNVERIFIABLE: "UNVERIFIABLE  some checks could not run",
    REFUTED: "REFUTED  something is forged, tampered or not covered",
}
ICONS = {VERIFIED: "✔", PROVISIONAL: "◑", PENDING: "◷", UNVERIFIABLE: "?", REFUTED: "✘"}
ASCII_ICONS = {VERIFIED: "+", PROVISIONAL: "o", PENDING: "~", UNVERIFIABLE: "?", REFUTED: "x"}
MD_ICONS = {VERIFIED: "✅", PROVISIONAL: "⏳", PENDING: "⏳", UNVERIFIABLE: "⚠️", REFUTED: "❌"}
COLORS = {VERIFIED: "32", PROVISIONAL: "36", PENDING: "33", UNVERIFIABLE: "33", REFUTED: "31"}
BRAND = "1;96"  # bold bright cyan for the name and row labels; standard colours only, so the theme decides the shade
# Things people compare or look up get their own colour: key fingerprints, GitHub users, Bitcoin blocks.
ACCENTS = ((re.compile(r"SHA256:[A-Za-z0-9+/]{43}"), "36"),
           (re.compile(r"@[A-Za-z0-9][A-Za-z0-9-]*"), "35"),
           (re.compile(r"Bitcoin block [0-9,]+"), "93"))
_ASCII = str.maketrans({"·": "-", "…": "...", "→": "->", "←": "<-", "✔": "+", "✘": "x", "◷": "~", "◆": "*", "│": "|",
                        "—": "-", "⚠": "!", "◑": "o"})
WAITING = "waiting for Bitcoin confirmation"
NEXT_STEP = "next: run `keyanchor upgrade` in a few hours, then verify again"
NEXT_STEP_BUNDLE = "next: this bundle predates the Bitcoin confirmation; get a newer one from the publisher"
NOT_SENT = "not sent to Bitcoin yet"
STAMP_HINT = ": run `keyanchor stamp` (or Check my status in the menu)"


def _not_yet(anchor: AnchorResult, local: bool) -> str:
    """Why an anchor is not there yet. Only the owner of a local store can stamp; a bundle's reader cannot."""
    if anchor.status == "unstamped":
        return NOT_SENT + (STAMP_HINT if local else "")
    if anchor.status == "missing":
        return "timestamp proof holds no attestations"
    return WAITING


@dataclass
class Row:
    status: str
    kind: str
    title: str
    details: List[str] = field(default_factory=list)


def fingerprint(public_key: str) -> str:
    blob = base64.b64decode(public_key.split(" ")[1])
    return "SHA256:" + base64.b64encode(hashlib.sha256(blob).digest()).decode().rstrip("=")


def describe_key(public_key: str) -> str:
    kind = public_key.split(" ", 1)[0]
    return f"{KEY_NAMES.get(kind, kind)}  {fingerprint(public_key)}"


def utc(time: int) -> str:
    return datetime.fromtimestamp(time, timezone.utc).strftime("%Y-%m-%d %H:%M UTC")


def _block(height: Optional[int], time: Optional[int], offline: bool = False) -> str:
    when = utc(time) if time else "time unknown"
    if height is None:
        return "no Bitcoin block yet"
    return f"Bitcoin block {height:,} · {when}" + (f" · {OFFLINE_POW}" if offline else "")


OFFLINE_POW = "proof-of-work checked offline"


FIELD = 17  # label column width in identity details
LABELS = ("GitHub key", "Classical key", "Post-quantum key", "Rotated to", "Signatures", "Bitcoin proof", "Time server",
          "Revoked", "")  # "": a value's second line, e.g. the fingerprint under its key type


def _field(label: str, value: str) -> str:
    return f"{label:<{FIELD}} {value}"


def _key_fields(label: str, public_key: str, suffix: str = "") -> List[str]:
    """Key type on the label line, fingerprint on its own line: never split mid-hash at 80 columns."""
    kind = public_key.split(" ", 1)[0]
    return [_field(label, KEY_NAMES.get(kind, kind) + suffix), _field("", fingerprint(public_key))]


def _token_lines(result: StatementResult) -> List[str]:
    """One line per time-stamp token: which server says when, and what that counts for with this verifier (§5.2).
    Once Bitcoin has the statement, a trusted token is only extra evidence."""
    lines = []
    for token in result.tokens:
        said = f"{token.signer} · {utc(token.gen_time)}" if token.gen_time is not None else ""
        if token.status == REJECTED:
            text = f"✘ ignored: {token.note}" + (f" ({said})" if said else "")
        elif token.status == TRUSTED:
            text = f"✔ also timestamped by {said}" if result.anchor.status == "anchored" else f"✔ {said} · trusted by you"
        else:  # UNTRUSTED, or not checked (no OpenSSL 3.5)
            text = f"? {said} · {token.note}" if token.status == UNTRUSTED else f"? {said} · not checked: {token.note}"
        lines.append(_field("Time server", text))
    return lines


def _github_user(statement: dict) -> Optional[dict]:
    return statement.get("identity", {}).get("github")


def _forge_user(statement: dict) -> Optional[dict]:
    return statement.get("identity", {}).get("forge")


def rows(report: Report, subjects: Sequence[Subject] = (), local: bool = True) -> List[Row]:
    """local: the store is the reader's own (.keyanchor/), not a downloaded bundle; only then suggest stamping."""
    out: List[Row] = []
    for chain in report.chains:
        bindings = [(address, item) for address, item in report.loaded.items() if item.type == "binding"
                    and not item.problems and item.statement["classical_key"] == chain.classical_key]
        first = (report.loaded[chain.members[0].address].statement if chain.members
                 else bindings[0][1].statement if bindings else {})
        github, forge = _github_user(first), _forge_user(first)
        title = f"@{github['user']}" if github else f"{forge['user']} on {forge['host']}" if forge else "SSH key"
        row = Row(chain.status, "Identity", title)
        out.append(row)
        where = (f" ({GITHUB_SOURCES.get(github['source'], github['source']).replace('as a ', '')} on GitHub)" if github
                 else f" (published on {forge['host']})" if forge else "")
        row.details += _key_fields("GitHub key" if github else "Classical key", chain.classical_key, where)
        if chain.members:
            for index, member in enumerate(chain.members):
                row.details += _key_fields("Post-quantum key" if index == 0 else "Rotated to", member.pq_key)
                row.details.append(_field("Bitcoin proof", "✔ " + _block(member.height, member.time, member.offline)))
                row.details += _token_lines(report.statements[member.address])
                if member.revoked_height is not None:
                    row.details.append(_field("Revoked", f"✘ in Bitcoin block {member.revoked_height:,}"))
        else:  # nothing anchored yet: show what is waiting, and that the signatures already check out
            for address, item in bindings:
                result = report.statements[address]
                row.details += _key_fields("Post-quantum key", item.statement["pq_key"])
                row.details.append(_field("Signatures", "✔ both keys signed the link" if result.signatures == VERIFIED
                                          else "✘ " + "; ".join(result.notes)))
                waiting = "waiting, usually 1-3 hours" if result.anchor.status == "pending" else _not_yet(result.anchor, local)
                row.details.append(_field("Bitcoin proof", "◷ " + waiting if chain.status in (PENDING, PROVISIONAL)
                                          else result.anchor.detail))
                row.details += _token_lines(result)
        if chain.status != PENDING:
            row.details.extend(chain.notes)

    # Asked about specific content? Show only that; the store's other countersignatures are noise then.
    # Oldest first, by Bitcoin block (the only sound order); not yet anchored ones last.
    by_height = sorted(report.countersigns.items(),
                       key=lambda pair: (report.statements[pair[0]].anchor.height or float("inf"), pair[0]))
    for address, status in () if subjects else by_height:
        item = report.loaded[address]
        result = report.statements[address]
        if status == VERIFIED:
            detail = f"vouched by the post-quantum key · {_block(result.anchor.height, result.anchor.time, result.anchor.offline)}"
        elif status == PROVISIONAL:
            detail = f"signature valid · vouched for by a time server you trust · {_not_yet(result.anchor, local)}"
        elif status == PENDING:
            detail = f"signature valid · {_not_yet(result.anchor, local)}"
        else:
            detail = "; ".join(result.notes + ([result.anchor.detail] if result.anchor.status != "anchored" else []))
        details = [detail] + _token_lines(result)
        entries = [] if item.problems else item.statement["items"]
        for entry in entries or [{}]:
            if entry.get("kind") == "git-tree":
                out.append(Row(status, "Release", f"{entry.get('ref')} · commit {str(entry.get('commit'))[:12]}", list(details)))
            elif entry.get("kind") == "git-history":
                out.append(Row(status, "History", f"{entry.get('ref')} · {entry.get('commits')} commits · "
                                                  f"tip {str(entry.get('commit'))[:12]}", list(details)))
            elif entry.get("kind") == "file":
                out.append(Row(status, "File", str(entry.get("name")), list(details)))
            else:
                out.append(Row(status, "Countersign", address[:12], list(details)))

    for address, result in report.statements.items():
        if address in report.countersigns:
            continue
        if result.signatures == REFUTED or result.anchor.status == "refuted":
            details = result.notes + ([result.anchor.detail] if result.anchor.status == "refuted" else [])
            out.append(Row(REFUTED, result.type.capitalize() if result.type != "?" else "Statement", address[:12], details))

    for subject in subjects:
        out.append(Row(subject.status, "Checked", subject.label, list(subject.notes)))
    return out


def use_color(stream: TextIO) -> bool:
    return stream.isatty() and "NO_COLOR" not in os.environ and os.environ.get("TERM") != "dumb"


def use_unicode(stream: TextIO) -> bool:
    return "utf" in (getattr(stream, "encoding", "") or "").lower()


_ANCHOR = ("     ○", "   ──┼──", "     │", " ╰───┴───╯")  # plain terminals (no Unicode blocks)
_ASCII_ART = str.maketrans({"○": "o", "─": "-", "┼": "+", "│": "|", "┴": "+", "╰": "\\", "╯": "/"})
# The anchor as pixels; two pixel rows share one terminal line through half blocks, so pixels stay square.
_PIXELS = (
    ".....###.....",
    ".....#.#.....",
    ".....###.....",
    "..#########..",
    "......#......",
    "#.....#.....#",
    "##....#....##",
    ".##...#...##.",
    "..###.#.###..",
    ".....###.....",
)
_WIDTH = len(_PIXELS[0])
_GRADIENT = ((59, 130, 246), (34, 211, 238), (217, 70, 239))  # blue → cyan → magenta, left to right


def _gradient(t: float) -> tuple:
    t = t % 2.0
    t = 2.0 - t if t > 1.0 else t  # beyond the right end, bounce back (the shimmer while it animates)
    lo = min(int(t * (len(_GRADIENT) - 1)), len(_GRADIENT) - 2)
    f = t * (len(_GRADIENT) - 1) - lo
    return tuple(round(a + (b - a) * f) for a, b in zip(_GRADIENT[lo], _GRADIENT[lo + 1]))


def _pixel_color(rgb: tuple) -> str:
    """Exact colour in full-colour terminals, the nearest of 256 otherwise, the theme's blue as last resort."""
    if os.environ.get("COLORTERM", "").lower() in ("truecolor", "24bit"):
        return "38;2;{};{};{}".format(*rgb)
    if "256" in os.environ.get("TERM", ""):
        r, g, b = (round(v / 255 * 5) for v in rgb)
        return f"38;5;{16 + 36 * r + 6 * g + b}"
    return BRAND


def _pixel_art(color: bool, reveal: int = _WIDTH, phase: float = 0.0) -> List[str]:
    lines = []
    for top, bottom in zip(_PIXELS[::2], _PIXELS[1::2]):
        cells = []
        for x in range(_WIDTH):
            up, down = top[x] == "#" and x < reveal, bottom[x] == "#" and x < reveal
            cell = "█" if up and down else "▀" if up else "▄" if down else " "
            if color and cell != " ":
                cell = f"\033[{_pixel_color(_gradient(x / (_WIDTH - 1) + phase))}m{cell}\033[0m"
            cells.append(cell)
        lines.append("".join(cells))
    return lines


def _banner_lines(version: str, color: bool, unicode: bool, reveal: int = _WIDTH, phase: float = 0.0) -> List[str]:
    def paint(code: str, s: str) -> str:
        return f"\033[{code}m{s}\033[0m" if color else s

    side = ["",
            paint("1;96", "keyanchor") + paint("2", f" {version}"),  # brightest thing on screen: the name
            "your SSH identity, made quantum-safe",
            "anchored in Bitcoin, verifiable by anyone",
            paint("2", "by ") + paint("35", "@JustaRsearchGuy") + paint("2", " · github.com/JustaRsearchGuy/keyanchor")]
    if not unicode:
        art = [paint(BRAND, line.ljust(_WIDTH)) for line in ("",) + _ANCHOR]
        return [f"  {a}  {s}".rstrip().translate(_ASCII_ART).translate(_ASCII) for a, s in zip(art, side)]
    return [f"  {a}  {s}".rstrip() for a, s in zip(_pixel_art(color, reveal, phase), side)]


def banner(stream: TextIO, version: str) -> Optional[str]:
    """Anchor + name + credit for people starting keyanchor in a terminal; None for pipes, CI and scripts."""
    if not stream.isatty():
        return None
    return "\n" + "\n".join(_banner_lines(version, use_color(stream), use_unicode(stream))) + "\n"


def show_banner(stream: TextIO, version: str) -> None:
    """Print the banner; in a colour terminal the anchor first builds up left to right with a colour shimmer
    (about half a second). KEYANCHOR_NO_ANIMATION=1 or CI turns the animation off."""
    text = banner(stream, version)
    if text is None:
        return
    if not (use_color(stream) and use_unicode(stream)) or os.environ.get("KEYANCHOR_NO_ANIMATION") or os.environ.get("CI"):
        print(text, file=stream)
        return
    frames = 16
    stream.write("\n\033[?25l")
    try:
        for k in range(frames):
            lines = _banner_lines(version, True, True, reveal=min(_WIDTH, round(_WIDTH * (k + 1) / (frames - 5))),
                                  phase=0.9 * (frames - 1 - k) / (frames - 1))
            if k:
                stream.write(f"\033[{len(lines)}A")
            stream.write("".join(f"\r\033[2K{line}\n" for line in lines))
            stream.flush()
            time.sleep(0.035)
    finally:
        stream.write("\033[?25h\n")
        stream.flush()


def _accent(s: str, base: str = "") -> str:
    """Colour fingerprints, @users and Bitcoin blocks inside s, returning to the surrounding style after each."""
    back = f"\033[0m\033[{base}m" if base else "\033[0m"
    for pattern, code in ACCENTS:
        s = pattern.sub(lambda m: f"\033[0m\033[{code}m{m.group(0)}{back}", s)
    return s


def style(stream: TextIO, code: str, s: str) -> str:
    return f"\033[{code}m{s}\033[0m" if use_color(stream) else s


def rail(stream: TextIO, lines: Sequence[str]) -> None:
    """Intro text on a dim left rail, aligned with the logo's left edge."""
    bar = style(stream, "2", "│")
    for line in lines:
        out = f"  {bar} {line}".rstrip()
        print(out if use_unicode(stream) else out.translate(_ASCII), file=stream)


def say(stream: TextIO, status: Optional[str], message: str) -> None:
    """One progress line in the same look as `verify`: status icon + message; status None = dim hint."""
    color, unicode = use_color(stream), use_unicode(stream)
    if not color:
        line = f"     {message}" if status is None else f"  {(ICONS if unicode else ASCII_ICONS)[status]}  {message}"
    elif status is None:
        line = f"\033[2m     {_accent(message, '2')}\033[0m"
    else:
        icon = (ICONS if unicode else ASCII_ICONS)[status]
        line = f"  \033[{COLORS[status]}m{icon}\033[0m  {_accent(message)}"
    print(line if unicode else line.translate(_ASCII), file=stream)


@contextlib.contextmanager
def waiting(stream: TextIO, message: str) -> Iterator[None]:
    """A dim 'please wait' line while the network is slow, erased afterwards; terminals only, never in piped output."""
    live = stream.isatty() and os.environ.get("TERM") != "dumb"
    if live:  # one row only: \r\033[K cannot erase a line that wrapped
        dots = "…" if use_unicode(stream) else "..."
        try:
            width = os.get_terminal_size(stream.fileno()).columns - 1  # the stream we write to, not stdout
        except OSError:
            width = 79
        line = f"     {message} {dots}"
        stream.write(style(stream, "2", line if len(line) <= width else line[:max(width - len(dots), 0)] + dots))
        stream.flush()
    try:
        yield
    finally:
        if live:
            stream.write("\r\033[K")
            stream.flush()


_SGR = re.compile(r"\x1b\[[0-9;]*m")
_ASCII_BOX = str.maketrans({"╭": "+", "╮": "+", "╰": "+", "╯": "+", "─": "-", "│": "|"})


def panel(lines: Sequence[str], color: bool, unicode: bool) -> str:
    """A green box around the good news. First line is the title."""
    def green(s: str) -> str:
        return f"\033[32m{s}\033[0m" if color else s

    body = [(f"\033[1;32m{lines[0]}\033[0m" if color else lines[0])] + [(_accent(l) if color else l) for l in lines[1:]]
    width = max(len(_SGR.sub("", l)) for l in body) + 4
    out = [green("  ╭" + "─" * width + "╮")]
    out += [green("  │") + "  " + l + " " * (width - 2 - len(_SGR.sub("", l))) + green("│") for l in body]
    out.append(green("  ╰" + "─" * width + "╯"))
    text_ = "\n".join(out)
    return text_ if unicode else text_.translate(_ASCII_BOX).translate(_ASCII)


def quantum_safe(report: Report) -> Optional[List[str]]:
    """Panel lines when verification fully succeeded for an anchored key chain."""
    if report.overall != VERIFIED or not any(chain.members for chain in report.chains):
        return None
    lines = ["✔  QUANTUM-SAFE"]
    for chain in report.chains:
        if not chain.members:
            continue
        root = chain.members[0]
        identity = report.loaded[root.address].statement.get("identity", {})
        github, forge = identity.get("github"), identity.get("forge")
        who = (f"@{github['user']}'s SSH key" if github else f"{forge['user']} on {forge['host']}: the SSH key"
               if forge else "this SSH key")
        lines.append(f"{who} hands over to a post-quantum key")
        lines.append(f"proven since {_block(root.height, root.time, False)}")
        if root.offline:  # its own line: the panel stays within 80 columns
            lines.append(OFFLINE_POW)
    return lines


def text(report: Report, subjects: Sequence[Subject], overall: str, store: str, color: bool, unicode: bool,
         next_step: str = NEXT_STEP, local: bool = True) -> str:
    icons = ICONS if unicode else ASCII_ICONS

    def paint(code: str, s: str) -> str:
        return f"\033[{code}m{_accent(s, code)}\033[0m" if color else s

    count = len(report.statements)
    lines = ["  " + paint("1;96", "keyanchor") + paint("2", f"  {store} · {count} statement{'s' * (count != 1)}"), ""]
    shown = rows(report, subjects, local)
    for row in shown:
        title = _accent(row.title) if color else row.title
        lines.append(f"  {paint(COLORS[row.status], icons[row.status])}  {paint(BRAND, f'{row.kind:<9}')} {title}")
        for detail in row.details:
            if detail[:FIELD].rstrip() in LABELS and len(detail) > FIELD:  # labelled fact: dim label, readable value
                lines.append(f"     {paint('2', detail[:FIELD])} {_accent(detail[FIELD + 1:]) if color else detail[FIELD + 1:]}")
            else:
                lines.append(f"     {paint('2', detail)}")
    safe = quantum_safe(report) if overall == VERIFIED else None
    if safe:
        lines += ["", panel(safe, color, unicode)]
    else:
        lines += ["", f"  {paint(COLORS[overall] + ';1', icons[overall] + '  ' + HEADLINES[overall])}"]
    if any(row.status in (PENDING, PROVISIONAL) for row in shown):  # the one next step goes last, under the verdict
        lines += [f"     {paint('2', next_step)}"]
    out = "\n".join(lines)
    return out if unicode else out.translate(_ASCII)


def markdown(report: Report, subjects: Sequence[Subject], overall: str, local: bool = True,
             notes: Sequence[str] = ()) -> str:
    """notes: extra lines under the table, e.g. proofs `verify` fetched from a calendar for this check only."""
    def cell(s: str) -> str:
        return s.replace("|", "\\|")

    headline, sentence = HEADLINES[overall].split("  ", 1)
    lines = [f"### {MD_ICONS[overall]} keyanchor: {headline.lower()}", "", sentence[0].upper() + sentence[1:] + ".", "",
             "| | What | Details |", "|---|---|---|"]
    shown = rows(report, subjects, local)
    for row in shown:
        details = "<br>".join(cell(_markdown_detail(d)) for d in row.details)
        lines.append(f"| {MD_ICONS[row.status]} | **{row.kind}** {cell(row.title)} | {details} |")
    if notes:
        lines += [""] + [f"- {note}" for note in notes]
    if any(row.status in (PENDING, PROVISIONAL) for row in shown):
        lines += ["", NEXT_STEP[0].upper() + NEXT_STEP[1:] + "."]
    lines += ["", "<sub>Verified with [keyanchor](https://github.com/JustaRsearchGuy/keyanchor): "
              "classical SSH identity → post-quantum key, anchored in Bitcoin.</sub>"]
    return "\n".join(lines)


def _markdown_detail(detail: str) -> str:
    """A labelled fact becomes "**Label:** value"; table cells cannot keep the terminal's column padding."""
    if detail[:FIELD].rstrip() in LABELS and len(detail) > FIELD:
        label, value = detail[:FIELD].strip(), detail[FIELD + 1:]
        return f"**{label}:** {value}" if label else value
    return detail.strip()


def as_json(report: Report, subjects: Sequence[Subject], overall: str, local: bool = True,
            fetched: Sequence[str] = ()) -> str:
    """fetched: addresses whose finished proof `verify` fetched from a calendar for this check only (not stored)."""
    payload: Dict[str, object] = {"overall": overall, "rows": [asdict(row) for row in rows(report, subjects, local)],
                                  "bitcoin_checked_offline": any(r.anchor.offline for r in report.statements.values()),
                                  "proofs_fetched": list(fetched)}
    return json.dumps(payload, indent=2, ensure_ascii=False)
