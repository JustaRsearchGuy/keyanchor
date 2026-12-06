import contextlib
import io
import os
import sys
import subprocess
import tempfile
import unittest
from unittest import mock

from keyanchor import prompt, render
from keyanchor.verify import REFUTED, Report, Subject


def _empty_report(overall):
    return Report(statements={}, chains=[], countersigns={}, overall=overall, loaded={})


class RenderTest(unittest.TestCase):
    def test_fingerprint_matches_ssh_keygen(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "k")
            subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", path], check=True)
            listed = subprocess.run(["ssh-keygen", "-lf", path + ".pub"], check=True, capture_output=True, text=True)
            with open(path + ".pub") as fh:
                public = " ".join(fh.read().split()[:2])
        self.assertEqual(render.fingerprint(public), listed.stdout.split()[1])

    def test_plain_terminals_get_ascii_without_colour(self):
        subjects = [Subject("file evil · copy.tar.gz", REFUTED, ["no countersignature covers this"])]
        out = render.text(_empty_report(REFUTED), subjects, REFUTED, ".keyanchor", color=False, unicode=False)
        self.assertTrue(out.isascii(), out)
        self.assertNotIn("\033[", out)
        self.assertIn("REFUTED", out)

    def test_markdown_escapes_table_cells(self):
        subjects = [Subject("file a|b.txt", REFUTED, ["x|y"])]
        out = render.markdown(_empty_report(REFUTED), subjects, REFUTED)
        row = next(line for line in out.splitlines() if "a\\|b.txt" in line)
        self.assertEqual(row.count("|") - row.count("\\|"), 4)  # 3 columns, pipes in content escaped

    def test_logo_gradient_runs_blue_to_magenta_and_bounces_while_animating(self):
        self.assertEqual(render._gradient(0.0), render._GRADIENT[0])
        self.assertEqual(render._gradient(1.0), render._GRADIENT[-1])
        self.assertEqual(render._gradient(1.25), render._gradient(0.75))  # no jump back to blue mid-shimmer

    def test_logo_degrades_to_plain_text_and_ascii(self):
        plain = render._banner_lines("1.0", color=False, unicode=True)
        self.assertFalse(any("\033" in line for line in plain))
        self.assertEqual(len(plain), len(render._PIXELS) // 2)
        ascii_only = render._banner_lines("1.0", color=False, unicode=False)
        self.assertTrue(all(line.isascii() for line in ascii_only), ascii_only)
        with mock.patch.dict(os.environ, {"COLORTERM": "", "TERM": "xterm"}):
            self.assertEqual(render._pixel_color((1, 2, 3)), render.BRAND)  # 16-colour terminals: the theme's colour

    def test_menu_keys_read_escape_sequences_whole(self):
        # PageDown (ESC [ 6 ~) followed by "5": the 6 must never select menu item 6.
        read_end, write_end = os.pipe()
        try:
            os.write(write_end, b"\x1b[6~" + b"\x1bOA" + b"5")
            self.assertEqual([prompt._read_key(read_end) for _ in range(3)], [b"\x1b[6~", b"\x1bOA", b"5"])
        finally:
            os.close(read_end)
            os.close(write_end)

    def test_mouse_report_bytes_are_not_keys(self):
        read_end, write_end = os.pipe()
        try:
            os.write(write_end, b"\x1b[M !!" + b"5")  # X10 mouse click: ESC [ M + 3 raw bytes
            self.assertEqual([prompt._read_key(read_end) for _ in range(2)], [b"\x1b[M !!", b"5"])
        finally:
            os.close(read_end)
            os.close(write_end)

    def test_escape_in_a_typed_answer_cancels_instead_of_becoming_the_answer(self):
        for typed in ("\x1b\n", "\x1b[A~/.ssh/key\n"):  # Esc then Enter; an arrow key pressed while typing a path
            with mock.patch("sys.stdin", io.StringIO(typed)), contextlib.redirect_stdout(io.StringIO()):
                with self.assertRaises(prompt.Cancelled):
                    prompt.ask("Path?")

    def test_waiting_line_stays_out_of_piped_output(self):
        piped = io.StringIO()
        with render.waiting(piped, "checking Bitcoin blocks"):
            pass
        self.assertEqual(piped.getvalue(), "")  # json/markdown consumers and logs see nothing

    def test_menu_stops_when_its_terminal_closes(self):
        # Before the fix the menu redrew forever once its input terminal went away while output still worked:
        # hang-ups ignored (nohup, multiplexers) and output on another terminal. Every read then returns b"".
        # The child sets up exactly that; it must leave instead of looping.
        import pty
        import time
        code = ("import os, pty, signal\nsignal.signal(signal.SIGHUP, signal.SIG_IGN)\n"
                "out_master, out_slave = pty.openpty()\nos.dup2(out_slave, 1)\n"
                "from keyanchor import prompt\n"
                "try:\n    prompt.choose('?', ['a', 'b'])\nexcept prompt.Cancelled:\n    pass\n")
        pid, master = pty.fork()
        if pid == 0:
            os.environ["PYTHONPATH"] = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
            os.execv(sys.executable, [sys.executable, "-c", code])
        time.sleep(1.0)  # let the menu start reading keys
        os.close(master)  # the input terminal disappears
        deadline = time.time() + 4
        while time.time() < deadline:
            done, _ = os.waitpid(pid, os.WNOHANG)
            if done:
                return
            time.sleep(0.05)
        os.kill(pid, 9)
        os.waitpid(pid, 0)
        self.fail("menu kept running after its terminal closed")


if __name__ == "__main__":
    unittest.main()
