"""Shell completion scripts generated from the argument parser, so they never drift from the real CLI."""
from __future__ import annotations

import argparse
from typing import Dict, List, Optional, Tuple

SHELLS = ("bash", "zsh", "fish")
# (long flag, help, choices or None, takes a value)
Option = Tuple[str, str, Optional[List[str]], bool]


def _commands(parser: argparse.ArgumentParser) -> Dict[str, Tuple[str, List[Option]]]:
    sub = next(a for a in parser._actions if isinstance(a, argparse._SubParsersAction))
    helps = {choice.dest: choice.help or "" for choice in sub._choices_actions}
    commands = {}
    for name, command in sub.choices.items():
        options = [(next(s for s in a.option_strings if s.startswith("--")), a.help or "",
                    [str(c) for c in a.choices] if a.choices else None, a.nargs != 0)
                   for a in command._actions if any(s.startswith("--") for s in a.option_strings) and a.dest != "help"]
        commands[name] = (helps.get(name, ""), options)
    return commands


def _fish(commands: Dict[str, Tuple[str, List[Option]]]) -> str:
    def quote(s: str) -> str:
        return "'" + s.replace("\\", "\\\\").replace("'", "\\'") + "'"

    lines = ["# keyanchor completions for fish", "complete -c keyanchor -f"]
    for name, (help_text, options) in commands.items():
        lines.append(f"complete -c keyanchor -n __fish_use_subcommand -a {name} -d {quote(help_text)}")
        for flag, flag_help, choices, value in options:
            rule = f" -xa {quote(' '.join(choices))}" if choices else " -rF" if value else ""
            lines.append(f"complete -c keyanchor -n '__fish_seen_subcommand_from {name}' -l {flag[2:]}{rule} "
                         f"-d {quote(flag_help)}")
    lines.append("complete -c ka -w keyanchor  # the short name completes the same way")
    return "\n".join(lines) + "\n"


def _bash(commands: Dict[str, Tuple[str, List[Option]]]) -> str:
    cases, choice_cases = [], []
    for name, (_, options) in commands.items():
        cases.append(f"    {name}) opts=\"{' '.join(flag for flag, *_ in options)}\" ;;")
        for flag, _, choices, _ in options:
            if choices:
                choice_cases.append(f"    {flag}) COMPREPLY=($(compgen -W \"{' '.join(choices)}\" -- \"$cur\")); return ;;")
    return "\n".join([
        "# keyanchor completions for bash (zsh: loaded through bashcompinit)",
        "_keyanchor() {",
        "  local cur=\"${COMP_WORDS[COMP_CWORD]}\" prev=\"${COMP_WORDS[COMP_CWORD-1]}\" opts=\"\"",
        "  if [ \"$COMP_CWORD\" -eq 1 ]; then",
        f"    COMPREPLY=($(compgen -W \"{' '.join(commands)}\" -- \"$cur\")); return",
        "  fi",
        "  case \"$prev\" in",
        *choice_cases,
        "  esac",
        "  case \"${COMP_WORDS[1]}\" in",
        *cases,
        "  esac",
        "  if [[ \"$cur\" == -* ]]; then COMPREPLY=($(compgen -W \"$opts\" -- \"$cur\")); fi",
        "}",
        "complete -o default -F _keyanchor keyanchor ka",
    ]) + "\n"


def _positionals(parser: argparse.ArgumentParser) -> Dict[str, List[Optional[List[str]]]]:
    """Per command, the choices of each positional argument (None: any value), e.g. completions → shell."""
    sub = next(a for a in parser._actions if isinstance(a, argparse._SubParsersAction))
    return {name: [[str(c) for c in a.choices] if a.choices else None
                   for a in command._actions if not a.option_strings]
            for name, command in sub.choices.items()}


def _zsh(commands: Dict[str, Tuple[str, List[Option]]], positionals: Dict[str, List[Optional[List[str]]]]) -> str:
    """Native zsh completion: works as an fpath file named _keyanchor (Homebrew) and with eval (needs compinit)."""
    def quote(s: str) -> str:
        return "'" + s.replace("'", "'\\''") + "'"

    def spec_help(s: str) -> str:
        return s.replace("\\", "\\\\").replace("[", "\\[").replace("]", "\\]").replace(":", "\\:")

    described = [quote(f"{name}:{help_text}") for name, (help_text, _) in commands.items()]
    cases = []
    for name, (_, options) in commands.items():
        specs = []
        for flag, flag_help, choices, value in options:
            action = f":value:({' '.join(choices)})" if choices else ":value:_files" if value else ""
            specs.append(quote(f"*{flag}[{spec_help(flag_help)}]{action}"))
        for position, choices in enumerate(positionals.get(name, []), 1):
            specs.append(quote(f"{position}:argument:({' '.join(choices)})" if choices else f"{position}:argument:_files"))
        cases.append(f"    {name}) _arguments {' '.join(specs)} ;;")
    return "\n".join([
        "#compdef keyanchor ka",
        "# keyanchor completions for zsh",
        "_keyanchor() {",
        "  local -a commands",
        f"  commands=({' '.join(described)})",
        "  if (( CURRENT == 2 )); then",
        "    _describe -t commands 'keyanchor command' commands",
        "    return",
        "  fi",
        "  local command=$words[2]",
        "  shift words; (( CURRENT-- ))",
        "  case $command in",
        *cases,
        "  esac",
        "}",
        'if [ "$funcstack[1]" = "_keyanchor" ]; then _keyanchor "$@"; else compdef _keyanchor keyanchor ka; fi',
    ]) + "\n"


def script(parser: argparse.ArgumentParser, shell: str) -> str:
    commands = _commands(parser)
    if shell == "fish":
        return _fish(commands)
    if shell == "zsh":
        return _zsh(commands, _positionals(parser))
    return _bash(commands)
