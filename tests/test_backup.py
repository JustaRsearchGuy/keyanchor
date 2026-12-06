"""Backups that work with any password manager (key text, folder) and restoring them."""
import contextlib
import io
import os
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

from keyanchor import cli, render, unlock
from keyanchor.ssh import public_key_of, ssh_keygen
from tests.test_flow import HAVE_PQ
from tests.test_unlock import FAKE_HELPER, _opens_with


@unittest.skipUnless(HAVE_PQ, "ssh-keygen without final mldsa44-ed25519 keys (needs OpenSSH >= 10.6)")
class BackupTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        d = self.tmp.name
        self.keys = os.path.join(d, "ssh")
        os.mkdir(self.keys)
        self.key = os.path.join(self.keys, "pq")
        subprocess.run([ssh_keygen(), "-q", "-t", "mldsa44-ed25519", "-N", "key secret", "-f", self.key], check=True)
        self.usb = os.path.join(d, "usb")
        os.mkdir(self.usb)
        self.helper = os.path.join(d, "keyanchor-unlock")
        with open(self.helper, "w") as fh:
            fh.write(FAKE_HELPER.replace("/usr/bin/env python3", sys.executable))
        os.chmod(self.helper, 0o755)
        self.clipboard = []  # every value the clipboard was set to, in order
        self.patches = [mock.patch.dict(os.environ, {"XDG_CONFIG_HOME": os.path.join(d, "config")}),
                        mock.patch.object(unlock, "helper", return_value=self.helper),
                        mock.patch.object(cli, "_clipboard_set", side_effect=self._set),
                        mock.patch.object(cli, "_clipboard_get", side_effect=lambda: self.clipboard[-1]
                                          if self.clipboard else None)]
        for patch in self.patches:
            patch.start()

    def tearDown(self):
        for patch in reversed(self.patches):
            patch.stop()
        self.tmp.cleanup()

    def _set(self, text):
        self.clipboard.append(text)
        return True

    def run_cli(self, *argv, typed=(), stdin=""):
        out = io.StringIO()
        with mock.patch.object(cli.getpass, "getpass", side_effect=list(typed)), \
                mock.patch("sys.stdin", io.StringIO(stdin)), \
                contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
            code = cli.main(list(argv))
        return code, out.getvalue()

    def leftovers(self, *folders):
        return [name for folder in folders for name in os.listdir(folder)
                if name.startswith(".keyanchor-") or name.endswith(".backup")]

    def test_copy_puts_the_key_text_on_the_clipboard_then_clears_it(self):
        with open(self.key) as fh:
            text = fh.read()
        code, out = self.run_cli("backup", "--key", self.key, "--copy", stdin="\n")
        self.assertEqual(code, 0, out)
        self.assertEqual(self.clipboard, [text, ""])  # the exact key file, then cleared after Enter
        self.assertIn(f"({len(text.splitlines())} lines, still locked by the key's passphrase)", out)
        self.assertIn("clipboard cleared", out)
        self.assertIn("keyanchor restore", out)

    def test_copy_never_clears_what_the_user_copied_since(self):
        def user_copies_something_else():
            self.clipboard.append("a link the user copied")
            return "\n"
        with mock.patch.object(cli, "ask", side_effect=lambda *a, **k: user_copies_something_else()):
            code, out = self.run_cli("backup", "--key", self.key, "--copy")
        self.assertEqual(code, 0, out)
        self.assertEqual(self.clipboard[-1], "a link the user copied")
        self.assertIn("clipboard left alone", out)

    def test_copy_without_a_clipboard_tool_prints_the_text(self):
        with mock.patch.object(cli, "_clipboard_set", return_value=False):
            code, out = self.run_cli("backup", "--key", self.key, "--copy")
        self.assertEqual(code, 0, out)
        self.assertIn("no clipboard tool found", out)
        self.assertIn(cli.KEY_END, out)
        self.assertNotIn("Saved?", out)  # nothing to clear, so no question

    def test_copy_with_touch_id_on_is_locked_with_the_backup_passphrase_and_leaves_no_file(self):
        unlock.enable(self.key, "key secret")
        code, out = self.run_cli("backup", "--key", self.key, "--copy", typed=["backup secret"] * 2, stdin="\n")
        self.assertEqual(code, 0, out)
        pasted = os.path.join(self.tmp.name, "pasted")
        with open(pasted, "w") as fh:
            fh.write(self.clipboard[0])
        os.chmod(pasted, 0o600)
        self.assertTrue(_opens_with(pasted, "backup secret"))
        self.assertIn("still locked by the backup passphrase you just chose", out)
        self.assertEqual(self.leftovers(self.keys), [])  # the temporary copy is gone
        self.assertTrue(unlock.is_on(self.key))

    def test_folder_backup_is_a_checked_copy_and_never_overwrites(self):
        code, out = self.run_cli("backup", "--key", self.key, "--to", self.usb)
        self.assertEqual(code, 0, out)
        copy = os.path.join(self.usb, "pq")
        with open(self.key, "rb") as a, open(copy, "rb") as b:
            self.assertEqual(a.read(), b.read())
        self.assertEqual(os.stat(copy).st_mode & 0o777, 0o600)
        self.assertIn(f"keyanchor restore --from {copy}", out)
        code, out = self.run_cli("backup", "--key", self.key, "--to", self.usb)
        self.assertEqual(code, 2, out)
        self.assertIn("already exists; keyanchor never overwrites a key", out)
        self.assertEqual(self.leftovers(self.keys, self.usb), [])

    def test_folder_backup_with_touch_id_on_goes_straight_to_the_folder(self):
        unlock.enable(self.key, "key secret")
        code, out = self.run_cli("backup", "--key", self.key, "--to", self.usb, typed=["backup secret"] * 2)
        self.assertEqual(code, 0, out)
        self.assertTrue(_opens_with(os.path.join(self.usb, "pq"), "backup secret"))
        self.assertEqual(self.leftovers(self.keys, self.usb), [])  # no temporary copy anywhere

    def test_a_missing_folder_fails_before_any_question(self):
        unlock.enable(self.key, "key secret")
        code, out = self.run_cli("backup", "--key", self.key, "--to", os.path.join(self.tmp.name, "unplugged"))
        self.assertEqual(code, 2, out)  # getpass has no answers: it would raise if asked
        self.assertIn("plug in the USB stick", out)

    def test_restore_repairs_what_a_notes_app_did_to_the_text(self):
        with open(self.key) as fh:
            lines = fh.read().splitlines()
        body = "".join(lines[1:-1])
        rewrapped = "\r\n".join("  " + body[i:i + 40] + "\u00a0" for i in range(0, len(body), 40))
        pasted = f"Notes:\r\n{lines[0]}\r\n{rewrapped}\r\n{lines[-1]}\r\n"
        restored = os.path.join(self.tmp.name, "restored", "pq")
        code, out = self.run_cli("restore", "--key", restored, typed=["key secret"], stdin=pasted)
        self.assertEqual(code, 0, out)
        self.assertTrue(_opens_with(restored, "key secret"))
        self.assertEqual(os.stat(restored).st_mode & 0o777, 0o600)
        with open(restored + ".pub") as fh:
            self.assertEqual(fh.read().split()[:2], public_key_of(self.key).split()[:2])
        self.assertIn(render.fingerprint(public_key_of(self.key)), out)

    def test_restore_refuses_damage_a_wrong_passphrase_and_existing_keys(self):
        restored = os.path.join(self.tmp.name, "pq-restored")
        with open(self.key) as fh:
            text = fh.read()
        lines = text.splitlines()
        damaged = "\n".join(lines[:3] + ["*" + lines[3][1:]] + lines[4:]) + "\n"  # a body line, never the header
        code, out = self.run_cli("restore", "--key", restored, stdin=damaged)
        self.assertEqual(code, 2, out)
        self.assertIn("the key text is damaged", out)
        code, out = self.run_cli("restore", "--key", restored, typed=["wrong"], stdin=text)
        self.assertEqual(code, 2, out)
        self.assertIn("does not open it", out)
        self.assertFalse(os.path.exists(restored))
        self.assertEqual(self.leftovers(self.tmp.name), [])
        code, out = self.run_cli("restore", "--key", self.key, "--from", self.key)
        self.assertEqual(code, 2, out)
        self.assertIn("never overwrites a key", out)

    def test_restore_from_a_folder_backup_says_whether_it_is_the_bound_key(self):
        classical = os.path.join(self.keys, "classical")
        plain = os.path.join(self.keys, "plain")
        for path, kind in ((classical, "ed25519"), (plain, "mldsa44-ed25519")):
            subprocess.run([ssh_keygen(), "-q", "-t", kind, "-N", "", "-f", path], check=True)
        store = os.path.join(self.tmp.name, "store")
        code, out = self.run_cli("init", "--dir", store, "--classical", classical, "--pq", plain, "--no-stamp")
        self.assertEqual(code, 0, out)
        self.run_cli("backup", "--key", plain, "--to", self.usb)
        code, out = self.run_cli("restore", "--dir", store, "--key", os.path.join(self.tmp.name, "a"),
                                 "--from", os.path.join(self.usb, "plain"))
        self.assertEqual(code, 0, out)
        self.assertIn("it is a post-quantum key of", out)
        code, out = self.run_cli("restore", "--dir", store, "--key", os.path.join(self.tmp.name, "b"),
                                 "--from", self.key, typed=["key secret"])
        self.assertEqual(code, 0, out)
        self.assertIn("wrong backup?", out)

    def test_restore_after_losing_a_touch_id_key_drops_the_stale_lock(self):
        # Review finding: the old lock stayed, so Touch ID counted as on for a key it could not open.
        unlock.enable(self.key, "key secret")
        self.run_cli("backup", "--key", self.key, "--to", self.usb, typed=["backup secret"] * 2)
        os.remove(self.key)
        os.remove(self.key + ".pub")
        code, out = self.run_cli("restore", "--key", self.key, "--from", os.path.join(self.usb, "pq"),
                                 typed=["backup secret"])
        self.assertEqual(code, 0, out)
        self.assertIn("Touch ID was turned off for this key", out)
        self.assertFalse(unlock.is_on(self.key))
        unlock.enable(self.key, "backup secret")  # and it can be turned on again
        self.assertTrue(unlock.is_on(self.key))

    def test_ssh_keygen_never_runs_on_the_usb_stick(self):
        # Review finding: on FAT/exFAT sticks every file looks world-readable and ssh-keygen refuses it.
        unlock.enable(self.key, "key secret")
        seen = []
        real = unlock._answered

        def recording(args, answers):
            seen.extend(args)
            return real(args, answers)
        with mock.patch.object(unlock, "_answered", side_effect=recording):
            code, out = self.run_cli("backup", "--key", self.key, "--to", self.usb, typed=["backup secret"] * 2)
        self.assertEqual(code, 0, out)
        self.assertTrue(seen)
        self.assertFalse([arg for arg in seen if arg.startswith(self.usb)], seen)
        self.assertTrue(_opens_with(os.path.join(self.usb, "pq"), "backup secret"))

    def test_1password_missing_is_found_before_any_question_or_copy(self):
        unlock.enable(self.key, "key secret")
        with mock.patch.object(cli.shutil, "which", return_value=None):
            code, out = self.run_cli("backup", "--key", self.key, "--1password")  # getpass would raise if asked
        self.assertEqual(code, 2, out)
        self.assertIn("the 1Password CLI (op) is not installed", out)
        self.assertEqual(self.leftovers(self.keys), [])

    def test_an_interrupted_1password_upload_leaves_no_copy(self):
        unlock.enable(self.key, "key secret")
        real = subprocess.run

        def ctrl_c_during_upload(cmd, *args, **kwargs):
            if cmd[0] == "/usr/bin/op":
                raise KeyboardInterrupt
            return real(cmd, *args, **kwargs)
        with mock.patch.object(cli.shutil, "which", return_value="/usr/bin/op"), \
                mock.patch.object(cli, "_op_connected", return_value=True), \
                mock.patch.object(cli.subprocess, "run", side_effect=ctrl_c_during_upload):
            with self.assertRaises(KeyboardInterrupt):
                self.run_cli("backup", "--key", self.key, "--1password", typed=["backup secret"] * 2)
        self.assertEqual(self.leftovers(self.keys), [])

    def test_clipboard_is_cleared_even_when_line_endings_come_back_different(self):
        with open(self.key) as fh:
            text = fh.read()
        with mock.patch.object(cli, "_clipboard_get", return_value=text.replace("\n", "\r\n")):
            self.assertTrue(cli._clipboard_clear(text))
        self.assertEqual(self.clipboard[-1], "")


if __name__ == "__main__":
    unittest.main()
