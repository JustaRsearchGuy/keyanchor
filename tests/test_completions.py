"""Completions are checked in the real shells: what a user gets after pressing Tab."""
import shutil
import subprocess
import tempfile
import unittest

from keyanchor import cli
from keyanchor.completions import script


def _run(shell, code):
    return subprocess.run([shell, "-c", code], capture_output=True, text=True, timeout=30)


class CompletionsTest(unittest.TestCase):
    def test_bash_completes_commands_flags_and_choices(self):
        source = script(cli.build_parser(), "bash")
        probe = source + (
            'COMP_WORDS=(keyanchor b); COMP_CWORD=1; _keyanchor; echo "${COMPREPLY[*]}"\n'
            'COMP_WORDS=(keyanchor verify --format ""); COMP_CWORD=3; _keyanchor; echo "${COMPREPLY[*]}"\n'
            'COMP_WORDS=(keyanchor bundle --o); COMP_CWORD=2; _keyanchor; echo "${COMPREPLY[*]}"\n'
            'complete -p ka\n')
        lines = _run("bash", probe).stdout.splitlines()
        self.assertEqual(lines, ["backup bundle", "text markdown json", "--output",
                                 "complete -o default -F _keyanchor ka"])  # the short name completes the same

    @unittest.skipUnless(shutil.which("fish"), "fish not installed")
    def test_fish_completes_commands_and_choices(self):
        with tempfile.NamedTemporaryFile("w", suffix=".fish") as fh:
            fh.write(script(cli.build_parser(), "fish"))
            fh.flush()
            proc = _run("fish", f"source {fh.name}; complete -C 'keyanchor ver'; complete -C 'keyanchor verify --format '; "
                                "echo ---; complete -C 'ka ver'")
        self.assertIn("verify\t", proc.stdout, proc.stderr)
        self.assertIn("verify\t", proc.stdout.split("---")[1], proc.stdout)  # ka, the short name
        self.assertIn("markdown", proc.stdout)

    @unittest.skipUnless(shutil.which("zsh"), "zsh not installed")
    def test_zsh_completes_commands_flags_and_both_names(self):
        # zsh's completion system needs an interactive terminal, so its helpers are replaced by stand-ins that
        # record what the generated function asks them to offer.
        stubs = ('compdef() { print -r -- "registered $*" }\n'
                 '_describe() { print -r -- "${(P)${@[-1]}[1]%%:*}" }\n'
                 '_arguments() { local s; for s in "$@"; do print -r -- "$s"; done }\n')
        probe = stubs + script(cli.build_parser(), "zsh") + (
            "words=(ka ver); CURRENT=2; _keyanchor\n"
            'words=(keyanchor verify --format ""); CURRENT=4; _keyanchor | grep -- --format\n'
            'words=(ka completions ""); CURRENT=3; _keyanchor | grep "^1:"\n')
        lines = _run("zsh", probe).stdout.splitlines()
        self.assertEqual(lines[0], "registered _keyanchor keyanchor ka")
        self.assertEqual(lines[1], "setup")  # the first command offered
        self.assertTrue(lines[2].endswith(":value:(text markdown json)"), lines)
        self.assertEqual(lines[3], "1:argument:(bash zsh fish)")


if __name__ == "__main__":
    unittest.main()
