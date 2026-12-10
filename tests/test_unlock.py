"""Touch ID unlock (roadmap items 11 and 27) end to end, with a stand-in helper.

The real helper needs a Secure Enclave and a finger; its cryptography is tested in macos/unlock (swift test).
The stand-in keeps the passphrase in its file and answers exactly like the real one, including a declined
Touch ID and the lock version it writes (FAKE_LOCK_VERSION: 1, 2, or "old" for a helper without
`lock-version`), so everything keyanchor and ssh-keygen do around it runs for real, on every platform."""
import contextlib
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

from keyanchor import cli, unlock
from keyanchor.ssh import SshError, public_key_of, sign, ssh_keygen
from keyanchor.ssh import verify as ssh_verify
from tests.test_flow import HAVE_PQ

FAKE_HELPER = r'''#!/usr/bin/env python3
import json, os, sys
lock = os.environ.get("FAKE_LOCK_VERSION", "1")
if sys.argv[1:] == ["lock-version"] and lock != "old":  # no Touch ID needed
    print(lock); sys.exit(0)
if os.environ.get("FAKE_TOUCH_ID") == "decline":
    sys.stderr.write("keyanchor-unlock: Touch ID was cancelled\n"); sys.exit(1)
if os.environ.get("KEYANCHOR_UNLOCK_MODE") == "askpass":  # how ssh-keygen calls it: argv[1] is only the prompt
    with open(os.environ["KEYANCHOR_UNLOCK_WRAP"]) as fh:
        print(json.load(fh)["passphrase"])
    sys.exit(0)
cmd = sys.argv[1]
if cmd == "create":
    with open(sys.argv[2], "w") as fh:
        json.dump({"version": int(lock) if lock.isdigit() else 1, "passphrase": sys.stdin.read().rstrip("\n")}, fh)
    os.chmod(sys.argv[2], 0o600)
elif cmd == "reveal":
    with open(sys.argv[2]) as fh:
        print(json.load(fh)["passphrase"])
else:
    sys.stderr.write("keyanchor-unlock: usage: keyanchor-unlock create FILE | reveal FILE\n"); sys.exit(1)
'''


def _opens_with(key: str, passphrase: str) -> bool:
    return subprocess.run([ssh_keygen(), "-y", "-P", passphrase, "-f", key], capture_output=True).returncode == 0


@unittest.skipUnless(HAVE_PQ, "ssh-keygen without final mldsa44-ed25519 keys (needs OpenSSH >= 10.6)")
class UnlockTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        d = self.tmp.name
        self.key = os.path.join(d, "pq")
        subprocess.run([ssh_keygen(), "-q", "-t", "mldsa44-ed25519", "-N", "old secret", "-f", self.key], check=True)
        self.helper = os.path.join(d, "keyanchor-unlock")
        with open(self.helper, "w") as fh:
            fh.write(FAKE_HELPER.replace("/usr/bin/env python3", sys.executable))
        os.chmod(self.helper, 0o755)
        self.patches = [mock.patch.dict(os.environ, {"XDG_CONFIG_HOME": os.path.join(d, "config")}),
                        mock.patch.object(unlock, "helper", return_value=self.helper)]
        for patch in self.patches:
            patch.start()

    def tearDown(self):
        for patch in reversed(self.patches):
            patch.stop()
        self.tmp.cleanup()

    def wrap(self):
        return unlock.wrap_file(public_key_of(self.key))

    def test_on_signs_without_the_passphrase_and_off_restores_one(self):
        self.assertIsNone(unlock.signing_env(self.key))
        unlock.enable(self.key, "old secret")
        self.assertTrue(unlock.is_on(self.key))
        self.assertFalse(_opens_with(self.key, "old secret"))  # re-encrypted with the locked random passphrase
        self.assertEqual(os.stat(self.wrap()).st_mode & 0o777, 0o600)
        signature = sign(self.key, "test", b"data", unlock=unlock.signing_env(self.key))  # no terminal, no typing
        self.assertTrue(ssh_verify(public_key_of(self.key), "test", b"data", signature))
        unlock.disable(self.key, "chosen again")
        self.assertFalse(unlock.is_on(self.key))
        self.assertFalse(os.path.exists(self.wrap()))
        self.assertTrue(_opens_with(self.key, "chosen again"))

    def test_wrong_current_passphrase_changes_nothing(self):
        with self.assertRaises(unlock.UnlockError):
            unlock.enable(self.key, "not the passphrase")
        self.assertTrue(_opens_with(self.key, "old secret"))
        self.assertFalse(os.path.exists(self.wrap()))  # the lock is removed again

    def test_a_key_without_passphrase_can_be_turned_on(self):
        subprocess.run([ssh_keygen(), "-q", "-p", "-P", "old secret", "-N", "", "-f", self.key], check=True,
                       capture_output=True)
        unlock.enable(self.key, "")
        self.assertFalse(_opens_with(self.key, ""))  # it has a (random) passphrase now
        sign(self.key, "test", b"data", unlock=unlock.signing_env(self.key))

    def test_declined_touch_id_signs_nothing_and_says_why(self):
        unlock.enable(self.key, "old secret")
        with mock.patch.dict(os.environ, {"FAKE_TOUCH_ID": "decline"}):
            with self.assertRaises(SshError) as caught:
                sign(self.key, "test", b"data", unlock=unlock.signing_env(self.key))
        self.assertIn("Touch ID was cancelled", str(caught.exception))

    def test_declined_touch_id_while_turning_on_leaves_the_key_alone(self):
        with mock.patch.dict(os.environ, {"FAKE_TOUCH_ID": "decline"}):
            with self.assertRaises(unlock.UnlockError):
                unlock.enable(self.key, "old secret")
        self.assertTrue(_opens_with(self.key, "old secret"))
        self.assertFalse(os.path.exists(self.wrap()))

    def test_ctrl_c_right_after_the_switch_never_strands_the_key(self):
        # Review finding: turning on deleted the lock even when the key already used its random passphrase.
        real = unlock.reencrypt

        def switch_then_ctrl_c(*args, **kwargs):
            real(*args, **kwargs)
            raise KeyboardInterrupt
        with mock.patch.object(unlock, "reencrypt", side_effect=switch_then_ctrl_c):
            with self.assertRaises(KeyboardInterrupt):
                unlock.enable(self.key, "old secret")
        self.assertTrue(unlock.is_on(self.key))  # the lock stays: it is the only way into the key now
        sign(self.key, "test", b"data", unlock=unlock.signing_env(self.key))
        with mock.patch.object(unlock, "reencrypt", side_effect=switch_then_ctrl_c):
            with self.assertRaises(KeyboardInterrupt):
                unlock.disable(self.key, "new one")
        self.assertFalse(unlock.is_on(self.key))  # no stale lock claiming Touch ID for a key it cannot open
        self.assertTrue(_opens_with(self.key, "new one"))

    def test_a_touch_id_prompt_left_open_is_a_message_not_a_crash(self):
        with mock.patch.object(unlock.subprocess, "run", side_effect=subprocess.TimeoutExpired("helper", 120)):
            with self.assertRaises(unlock.UnlockError) as caught:
                unlock._run_helper(["reveal", self.wrap()])
        self.assertIn("no Touch ID answer within 2 minutes", str(caught.exception))

    def test_command_turns_it_on_and_reports_status(self):
        out = io.StringIO()
        with mock.patch.object(cli.sys, "platform", "darwin"), \
                mock.patch.object(cli.getpass, "getpass", return_value="old secret"), contextlib.redirect_stdout(out):
            code = cli.main(["unlock", "on", "--key", self.key])  # no questions besides the passphrase
        self.assertEqual(code, 0, out.getvalue())
        self.assertIn("any backup you have (key file + this passphrase) stays valid", out.getvalue())
        self.assertIn("Touch ID is on", out.getvalue())
        with contextlib.redirect_stdout(out):
            cli.main(["unlock", "status", "--key", self.key])
        self.assertIn("Touch ID is on for", out.getvalue())

    def _on(self, typed, answers="y\n"):
        out = io.StringIO()
        with mock.patch.object(cli.sys, "platform", "darwin"), \
                mock.patch.object(cli.getpass, "getpass", side_effect=typed), mock.patch("sys.stdin", io.StringIO(answers)), \
                contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
            code = cli.main(["unlock", "on", "--key", self.key])
        return code, out.getvalue()

    def test_a_mistyped_passphrase_is_caught_before_anything_changes(self):
        # Before the fix a typo got as far as re-encrypting and failed there with ssh-keygen's message.
        code, out = self._on(["test", "tset", "nope"])
        self.assertNotEqual(code, 0)
        self.assertEqual(out.count("that passphrase does not open the key"), 3)
        self.assertIn("nothing changed", out)
        self.assertNotIn("Touch ID will ask", out)  # stopped before the lock or Touch ID was ever touched
        self.assertFalse(unlock.is_on(self.key))
        self.assertTrue(_opens_with(self.key, "old secret"))

    def test_a_second_try_with_the_right_passphrase_works(self):
        code, out = self._on(["typo", "old secret"])
        self.assertEqual(code, 0, out)
        self.assertIn("that passphrase does not open the key, try again", out)
        self.assertIn("Touch ID is on", out)

    def test_off_needs_two_matching_passphrases(self):
        unlock.enable(self.key, "old secret")
        out = io.StringIO()
        with mock.patch.object(cli.sys, "platform", "darwin"), \
                mock.patch.object(cli.getpass, "getpass", side_effect=["one", "two"]), \
                contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
            code = cli.main(["unlock", "off", "--key", self.key])
        self.assertNotEqual(code, 0)
        self.assertTrue(unlock.is_on(self.key))  # nothing changed

    def test_off_never_leaves_the_key_locked_with_an_unknown_passphrase(self):
        unlock.enable(self.key, "old secret")
        with open(self.wrap()) as fh:
            locked = json.load(fh)["passphrase"]  # the stand-in keeps it readable; the real helper never does
        with mock.patch.object(unlock, "opens", return_value=False):  # the switch "worked" but the copy won't open
            with self.assertRaises(unlock.UnlockError) as caught:
                unlock.disable(self.key, "new one")
        self.assertIn("nothing changed", str(caught.exception))
        self.assertTrue(unlock.is_on(self.key))  # Touch ID still works
        self.assertTrue(_opens_with(self.key, locked))  # the key file itself was never touched
        self.assertEqual([f for f in os.listdir(os.path.dirname(self.key)) if f.startswith(".keyanchor-")], [])

    def test_published_statements_never_mention_the_lock(self):
        unlock.enable(self.key, "old secret")
        env = unlock.signing_env(self.key)
        self.assertEqual(env["SSH_ASKPASS_REQUIRE"], "force")
        with open(self.wrap()) as fh:
            self.assertNotIn(public_key_of(self.key).split()[1], fh.read())  # file name is a hash, content no key
        self.assertTrue(self.wrap().startswith(unlock.config_dir() + os.sep))  # local settings, not the key's folder

    def _backup(self, typed):
        out = io.StringIO()
        with mock.patch.object(cli.getpass, "getpass", side_effect=typed), \
                contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
            code = cli.main(["backup", "--key", self.key])
        return code, out.getvalue()

    def test_backup_with_touch_id_on_is_a_copy_that_opens_anywhere(self):
        # Before the fix the backup was the key file itself, locked with a passphrase only this Mac's chip knows.
        unlock.enable(self.key, "old secret")
        code, out = self._backup(["backup secret", "backup secret"])
        self.assertEqual(code, 0, out)
        copy = self.key + ".backup"
        self.assertTrue(_opens_with(copy, "backup secret"))
        self.assertIn(f"drag in {copy}", out)
        self.assertIn("put the backup passphrase you just chose in the notes", out)
        self.assertIn("then delete", out)
        self.assertTrue(unlock.is_on(self.key))  # the key itself still opens with Touch ID only
        self.assertFalse(_opens_with(self.key, "backup secret"))

    def test_backup_with_mismatched_passphrases_makes_no_copy(self):
        unlock.enable(self.key, "old secret")
        code, out = self._backup(["one", "two"])
        self.assertNotEqual(code, 0)
        self.assertIn("no backup made", out)
        self.assertFalse(os.path.exists(self.key + ".backup"))

    # Roadmap item 27: version 2 locks the passphrase with ML-KEM-768 + P-256; version 1 (P-256) keeps working.

    def _status(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.assertEqual(cli.main(["unlock", "status", "--key", self.key]), 0)
        return out.getvalue()

    def _on_again(self, lock):
        out = io.StringIO()
        with mock.patch.dict(os.environ, {"FAKE_LOCK_VERSION": lock}), mock.patch.object(cli.sys, "platform", "darwin"), \
                mock.patch.object(cli.getpass, "getpass", side_effect=AssertionError("asked for a passphrase")), \
                contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
            code = cli.main(["unlock", "on", "--key", self.key])
        return code, out.getvalue()

    def _lock_folder(self):
        return sorted(os.listdir(os.path.dirname(self.wrap())))

    def test_status_says_which_lock(self):
        with mock.patch.dict(os.environ, {"FAKE_LOCK_VERSION": "2"}):
            unlock.enable(self.key, "old secret")
            self.assertEqual(unlock.lock_version(self.key), 2)
            status = self._status()
        self.assertIn("lock: ML-KEM-768 + P-256 (version 2, post-quantum)", status)
        self.assertNotIn("unlock on` moves it", status)

    def test_status_of_a_version_1_lock_says_how_to_move_on(self):
        unlock.enable(self.key, "old secret")
        self.assertEqual(unlock.lock_version(self.key), 1)
        status = self._status()
        self.assertIn("lock: P-256 only (version 1, classical)", status)
        self.assertIn("needs macOS 26 or later", status)  # this helper writes version 1 only
        with mock.patch.dict(os.environ, {"FAKE_LOCK_VERSION": "2"}):
            self.assertIn("`keyanchor unlock on` moves it to ML-KEM-768 + P-256", self._status())

    def test_unlock_on_moves_a_version_1_lock_to_version_2(self):
        unlock.enable(self.key, "old secret")
        with open(self.wrap()) as fh:
            old = json.load(fh)["passphrase"]
        code, out = self._on_again("2")
        self.assertEqual(code, 0, out)
        self.assertIn("Touch ID will ask twice", out)
        self.assertIn("lock: ML-KEM-768 + P-256 (version 2, post-quantum)", out)
        self.assertEqual(unlock.lock_version(self.key), 2)
        self.assertFalse(_opens_with(self.key, old))  # nothing the old lock held opens the key any more
        self.assertEqual(self._lock_folder(), [os.path.basename(self.wrap())])
        sign(self.key, "test", b"data", unlock=unlock.signing_env(self.key))
        code, out = self._on_again("2")  # nothing left to move
        self.assertEqual(code, 0, out)
        self.assertIn("Touch ID is already on for this key", out)
        self.assertIn("lock: ML-KEM-768 + P-256 (version 2", out)

    def test_a_helper_without_version_2_leaves_the_lock_alone(self):
        unlock.enable(self.key, "old secret")
        with open(self.wrap()) as fh:
            before = fh.read()
        for lock in ("1", "old"):  # this Mac writes version 1 only; a helper from before `lock-version`
            code, out = self._on_again(lock)
            self.assertEqual(code, 0, out)
            self.assertIn("Touch ID is already on for this key", out)
            self.assertIn("lock: P-256 only (version 1", out)
        with open(self.wrap()) as fh:
            self.assertEqual(fh.read(), before)

    def test_a_declined_touch_id_while_moving_keeps_the_old_lock(self):
        unlock.enable(self.key, "old secret")
        with open(self.wrap()) as fh:
            before = fh.read()
        real = unlock._run_helper

        def decline_the_new_lock(args, stdin=None):
            if args[0] == "reveal" and args[1].endswith(".new"):
                raise unlock.UnlockError("Touch ID was cancelled")
            return real(args, stdin)
        with mock.patch.dict(os.environ, {"FAKE_LOCK_VERSION": "2"}), \
                mock.patch.object(unlock, "_run_helper", side_effect=decline_the_new_lock):
            with self.assertRaises(unlock.UnlockError):
                unlock.upgrade_lock(self.key)
        with open(self.wrap()) as fh:
            self.assertEqual(fh.read(), before)
        self.assertEqual(self._lock_folder(), [os.path.basename(self.wrap())])  # no half-made lock left behind
        sign(self.key, "test", b"data", unlock=unlock.signing_env(self.key))

    def test_ctrl_c_while_moving_the_lock_never_strands_the_key(self):
        unlock.enable(self.key, "old secret")
        real = unlock.reencrypt

        def switch_then_ctrl_c(*args, **kwargs):
            real(*args, **kwargs)
            raise KeyboardInterrupt
        with mock.patch.dict(os.environ, {"FAKE_LOCK_VERSION": "2"}), \
                mock.patch.object(unlock, "reencrypt", side_effect=switch_then_ctrl_c):
            with self.assertRaises(KeyboardInterrupt):
                unlock.upgrade_lock(self.key)
        self.assertEqual(unlock.lock_version(self.key), 2)  # the key uses the new passphrase: the new lock stays
        self.assertEqual(self._lock_folder(), [os.path.basename(self.wrap())])
        sign(self.key, "test", b"data", unlock=unlock.signing_env(self.key))

    def test_a_move_cut_off_after_the_key_changed_is_finished_next_time(self):
        # Killed between the key file's switch and the lock's rename: only the lock left beside opens the key.
        unlock.enable(self.key, "old secret")
        real = unlock.reencrypt

        def switch_then_die(*args, **kwargs):
            real(*args, **kwargs)
            raise KeyboardInterrupt
        with mock.patch.dict(os.environ, {"FAKE_LOCK_VERSION": "2"}):
            with mock.patch.object(unlock, "reencrypt", side_effect=switch_then_die), \
                    mock.patch.object(unlock, "_opens_quietly", return_value=False):
                with self.assertRaises(KeyboardInterrupt):
                    unlock.upgrade_lock(self.key)
            self.assertEqual(unlock.lock_version(self.key), 1)  # the stale lock is still in place
            self.assertEqual(len(self._lock_folder()), 2)
            self.assertEqual(unlock.upgrade_lock(self.key), 2)  # adopted, not overwritten
        self.assertEqual(self._lock_folder(), [os.path.basename(self.wrap())])
        sign(self.key, "test", b"data", unlock=unlock.signing_env(self.key))

    def test_a_damaged_lock_file_is_a_status_line_not_a_crash(self):
        unlock.enable(self.key, "old secret")
        for content in ("not json", "[]", '{"version": "2"}', '{"version": true}', ""):
            with open(self.wrap(), "w") as fh:
                fh.write(content)
            self.assertIsNone(unlock.lock_version(self.key))
            self.assertIn("lock: unreadable lock file", self._status())
        with open(self.wrap(), "w") as fh:
            json.dump({"version": 3}, fh)
        self.assertIn("lock: version 3, unknown to this keyanchor", self._status())


class HelperDiscoveryTest(unittest.TestCase):
    def test_no_helper_outside_macos(self):
        with mock.patch.object(unlock.sys, "platform", "linux"):
            self.assertIsNone(unlock.helper())


if __name__ == "__main__":
    unittest.main()
