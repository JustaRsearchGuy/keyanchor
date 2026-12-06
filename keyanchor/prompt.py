"""Questions and menus for the guided setup: arrow keys in a terminal, plain numbered answers otherwise
(pipes, tests, terminals without termios). `q`, Esc, Ctrl-D and end of input raise Cancelled."""
from __future__ import annotations

import os
import select
import sys
from typing import Collection, Sequence

from . import render

UP = (b"\x1b[A", b"\x1bOA", b"k", b"K")  # CSI and SS3 arrows (tmux, some terminals), vi keys
DOWN = (b"\x1b[B", b"\x1bOB", b"j", b"J")


class Cancelled(Exception):
    pass


def _style(code: str, s: str) -> str:
    return f"\033[{code}m{s}\033[0m" if render.use_color(sys.stdout) else s


def _mark() -> str:
    """Question marker: blue, so it never looks like the cyan pointer on the chosen option."""
    return _style("1;34", "◆" if render.use_unicode(sys.stdout) else "*")


def _line(question: str, hint: str = "") -> str:
    sys.stdout.write(f"  {_mark()} {_style('1', question)} {hint + ' ' if hint else ''}")
    sys.stdout.flush()
    answer = sys.stdin.readline()
    if not answer or "\x1b" in answer:  # end of input, or Esc / an arrow key: never part of a name or path
        raise Cancelled()
    return answer.strip()


def ask(question: str, default: str = "", hint: str = "") -> str:
    """hint: dim help after the question, e.g. "Enter to skip"; default: used for an empty answer."""
    extra = " · ".join(part for part in (f"default {default}" if default else "", hint) if part)
    return _line(question, _style("2", f"({extra})") if extra else "") or default


def confirm(question: str, default: bool = True) -> bool:
    choice = (_style("2", "(") + _style("1", "Y") + _style("2", "/n)") if default
              else _style("2", "(y/") + _style("1", "N") + _style("2", ")"))
    while True:
        answer = _line(question, choice).lower()
        if not answer:
            return default
        if answer in ("y", "yes", "n", "no"):
            return answer.startswith("y")


def choose(question: str, options: Sequence[str], default: int = 0,
           danger: Collection[int] = (), silent: Collection[int] = ()) -> int:
    """Index of the chosen option. danger: options highlighted red when selected; silent: options that
    leave no answered line behind (e.g. Quit)."""
    if sys.stdin.isatty() and sys.stdout.isatty():
        try:
            import termios  # noqa: F401  (POSIX only)
        except ImportError:
            pass
        else:
            return _arrow_menu(question, options, default, danger, silent)
    print(f"  {_mark()} {_style('1', question)}")
    for number, option in enumerate(options, 1):
        print(f"      {_style('2', str(number))} {option}")
    while True:
        answer = _line(f"choose 1-{len(options)}", _style("2", f"(default {default + 1})"))
        if not answer:
            return default
        if answer.isdigit() and 1 <= int(answer) <= len(options):
            return int(answer) - 1


def _read_key(fd: int) -> bytes:
    """One key press. Escape sequences (arrows, PageDown, F-keys, scroll, mouse) are read whole, so their
    trailing digits are never taken for menu numbers. b"" means the terminal is gone."""
    try:
        key = os.read(fd, 1)
    except OSError:  # EIO after the terminal closed
        return b""
    if key != b"\x1b":
        return key
    seq = b""
    while select.select([fd], [], [], 0.03)[0]:
        seq += os.read(fd, 1)
        if seq == b"[M":  # X10 mouse report: three raw bytes follow, any of which may look like a key
            seq += os.read(fd, 3)
            break
        if len(seq) >= 2 and (seq[-1:].isalpha() or seq[-1:] == b"~"):  # final byte of CSI or SS3
            break
    return key + seq


def _arrow_menu(question: str, options: Sequence[str], index: int,
                danger: Collection[int], silent: Collection[int]) -> int:
    import termios
    import tty

    out, fd, count = sys.stdout, sys.stdin.fileno(), len(options)
    unicode = render.use_unicode(out)
    pointer = "❯" if unicode else ">"
    keys = f"↑↓ or 1-{count} · Enter · q quits" if unicode else f"arrows or 1-{count}, Enter, q quits"
    out.write(f"  {_mark()} {_style('1', question)}  {_style('2', keys)}\n")

    def draw(first: bool) -> None:
        if not first:
            out.write(f"\033[{count}A")
        for i, option in enumerate(options):
            if i == index:
                line = _style("1;31" if i in danger else "1;96", f"    {pointer} {i + 1} {option}")
            else:
                line = f"      {_style('2', str(i + 1))} {option}"
            out.write(f"\r\033[2K{line}\n")
        out.flush()

    def erase() -> None:
        out.write(f"\033[{count + 1}A\r\033[J")

    saved = termios.tcgetattr(fd)
    out.write("\033[?25l")
    try:
        tty.setcbreak(fd)  # keys arrive one by one; Ctrl-C still interrupts
        draw(True)
        while True:
            key = _read_key(fd)
            if key in (b"\r", b"\n"):
                break
            if key in UP:
                index = (index - 1) % count
            elif key in DOWN:
                index = (index + 1) % count
            elif len(key) == 1 and key.isdigit() and 1 <= int(key) <= count:
                index = int(key) - 1
                draw(False)
                break
            elif key == b"":  # terminal closed: stop, never spin on endless empty reads
                raise Cancelled()
            elif key in (b"q", b"Q", b"\x1b", b"\x04"):
                erase()
                raise Cancelled()
            draw(False)  # other keys and escape sequences: ignored
    finally:
        try:
            termios.tcsetattr(fd, termios.TCSADRAIN, saved)
        except (termios.error, OSError):  # the terminal is already gone
            pass
        out.write("\033[?25h")
        out.flush()
    erase()  # fold the menu into one answered line
    if index not in silent:
        print(f"  {_style('32', '✔' if unicode else '+')} {question} {_style('96', options[index])}")
    return index
