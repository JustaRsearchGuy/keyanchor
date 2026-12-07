"""Finder right-click (roadmap item 16): the Quick Actions keyanchor writes, and what they run.

No real Finder, no real dialogs: every test puts a stand-in osascript first in PATH that records what would
have been shown (and answers a passphrase dialog), and HOME is a temporary folder."""
import contextlib
import io
import json
import os
import plistlib
import shlex
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

from keyanchor import cli, finder, ots, unlock
from keyanchor.ssh import ssh_keygen
from keyanchor.store import Store, unpack_bundle
from tests.test_flow import HAVE_PQ, _keygen

FAKE_OSASCRIPT = r'''#!PYTHON
import json, os, sys
with open(os.environ["FAKE_OSASCRIPT_LOG"], "a") as fh:
    fh.write(json.dumps(sys.argv[1:]) + "\n")
if any("display dialog" in arg for arg in sys.argv):
    print(os.environ.get("FAKE_PASSPHRASE", ""))
'''


class FakeMac:
    """A temporary HOME and a recording osascript first in PATH, for one test."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        d = self.tmp.name
        self.home = os.path.join(d, "home")
        os.makedirs(os.path.join(self.home, ".ssh"))
        bin_dir = os.path.join(d, "bin")
        os.makedirs(bin_dir)
        self.log = os.path.join(d, "osascript.log")
        fake = os.path.join(bin_dir, "osascript")
        with open(fake, "w") as fh:
            fh.write(FAKE_OSASCRIPT.replace("PYTHON", sys.executable))
        os.chmod(fake, 0o755)
        env = {"HOME": self.home, "XDG_CONFIG_HOME": os.path.join(self.home, ".config"), "FAKE_OSASCRIPT_LOG": self.log,
               "PATH": bin_dir + os.pathsep + os.environ.get("PATH", "")}
        for patch in (mock.patch.dict(os.environ, env), mock.patch.object(finder, "PBS", os.path.join(d, "no-pbs")),
                      mock.patch("sys.stdin", io.StringIO(""))):  # no terminal, as under Finder
            patch.start()
            self.addCleanup(patch.stop)
        self.assertEqual(shutil.which("osascript"), fake)  # never the real one: no dialog may reach a screen
        self.store_dir = os.path.join(d, "project", ".keyanchor")
        self.store = Store(self.store_dir)

    def run_cli(self, *argv):
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
            code = cli.main(list(argv))
        return code, out.getvalue()

    def shown(self):
        """What the Mac would have shown: (kind, title, message) per osascript call."""
        if not os.path.exists(self.log):
            return []
        calls = []
        with open(self.log) as fh:
            for line in fh:
                argv = json.loads(line)
                code = " ".join(argv[i + 1] for i, a in enumerate(argv) if a == "-e")
                texts = [a for i, a in enumerate(argv) if a != "-e" and (i == 0 or argv[i - 1] != "-e")]
                kind = ("dialog" if "display dialog" in code else "notification" if "display notification" in code
                        else "critical" if "as critical" in code else "alert")
                calls.append((kind, *texts[:2]))
        return calls


class InstallTest(FakeMac, unittest.TestCase):
    def setUp(self):
        super().setUp()
        key = _keygen(self.tmp.name, "classical", "ed25519")
        with open(key + ".pub") as fh:
            public = " ".join(fh.read().split()[:2])
        self.store.write({"schema": "keyanchor/v1", "type": "binding", "created_at": 1, "classical_key": public,
                          "pq_key": public}, {"classical": b"x", "pq": b"x"})  # shape only: install never verifies
        patch = mock.patch("sys.platform", "darwin")
        patch.start()
        self.addCleanup(patch.stop)

    def plist(self, action, name):
        with open(os.path.join(finder.bundle_path(action), "Contents", name), "rb") as fh:
            return plistlib.load(fh)

    def test_on_writes_two_quick_actions_for_files_in_finder(self):
        code, out = self.run_cli("--dir", self.store_dir, "finder", "on")
        self.assertEqual(code, 0, out)
        self.assertEqual(sorted(os.listdir(finder.services_dir())),
                         ["Sign with keyanchor.workflow", "Verify with keyanchor.workflow"])
        for action, title in (("sign", "Sign with keyanchor"), ("verify", "Verify with keyanchor")):
            (service,) = self.plist(action, "Info.plist")["NSServices"]
            self.assertEqual(service["NSMenuItem"], {"default": title})
            self.assertEqual(service["NSSendFileTypes"], ["public.data"])  # files, not folders
            self.assertEqual(service["NSRequiredContext"], {"NSApplicationIdentifier": "com.apple.finder"})
            self.assertEqual(service["NSMessage"], "runWorkflowAsService")
            doc = self.plist(action, "document.wflow")
            self.assertEqual(doc["workflowMetaData"]["workflowTypeIdentifier"], "com.apple.Automator.servicesMenu")
            params = doc["actions"][0]["action"]["ActionParameters"]
            self.assertEqual((params["inputMethod"], params["shell"]), (1, "/bin/sh"))  # files as arguments
            last = shlex.split(params["COMMAND_STRING"].splitlines()[-1])
            where = ["--dir", os.path.abspath(self.store_dir)] if action == "sign" else []
            self.assertEqual(last, ["exec", sys.executable, "-m", "keyanchor", *where, "finder", action, "$@"])
            self.assertIn(f"export PATH={shlex.quote(os.environ['PATH'])}", params["COMMAND_STRING"])

        # The generated script itself, run as Finder runs it: no proof next to the file → an alert, exit 2.
        lonely = os.path.join(self.tmp.name, "lonely.txt")
        with open(lonely, "w") as fh:
            fh.write("x")
        command = self.plist("verify", "document.wflow")["actions"][0]["action"]["ActionParameters"]["COMMAND_STRING"]
        proc = subprocess.run(["/bin/sh", "-c", command, "sh", lonely], capture_output=True, text=True, timeout=60,
                              env={"HOME": self.home, "FAKE_OSASCRIPT_LOG": self.log})
        self.assertEqual(proc.returncode, 2, proc.stderr)
        self.assertEqual(self.shown()[-1][:2], ("alert", "No keyanchor proof for lonely.txt"))

    def test_off_removes_only_its_own_actions(self):
        other = os.path.join(finder.services_dir(), "Other.workflow")
        os.makedirs(other)
        self.assertEqual(self.run_cli("--dir", self.store_dir, "finder", "on")[0], 0)
        self.assertTrue(finder.is_on())
        code, out = self.run_cli("finder", "off")
        self.assertEqual(code, 0, out)
        self.assertEqual(os.listdir(finder.services_dir()), ["Other.workflow"])
        self.assertIn("removed the Finder actions", out)
        self.assertIn("not installed", self.run_cli("finder", "off")[1])

    def test_a_quick_action_of_the_same_name_from_elsewhere_is_never_touched(self):
        foreign = os.path.join(finder.bundle_path("verify"), "Contents")
        os.makedirs(foreign)
        with open(os.path.join(foreign, "Info.plist"), "wb") as fh:
            plistlib.dump({"NSServices": []}, fh)
        code, out = self.run_cli("--dir", self.store_dir, "finder", "on")
        self.assertEqual(code, 2, out)
        self.assertIn("keyanchor did not make it", out)
        self.assertFalse(os.path.exists(finder.bundle_path("sign")))  # nothing half-installed
        code, out = self.run_cli("finder", "off")
        self.assertIn("left 'Verify with keyanchor' alone", out)
        self.assertTrue(os.path.exists(os.path.join(foreign, "Info.plist")))
        self.assertIn("is not keyanchor's", self.run_cli("finder", "status")[1])

    def test_status_shows_both_actions_and_the_proof_signing_adds_to(self):
        code, out = self.run_cli("finder", "status")
        self.assertEqual(code, 0, out)
        self.assertIn("Sign with keyanchor: off", out)
        self.run_cli("--dir", self.store_dir, "finder", "on")
        out = self.run_cli("finder", "status")[1]
        self.assertIn("Sign with keyanchor: on", out)
        self.assertIn("Verify with keyanchor: on", out)
        self.assertIn(f"signs into {os.path.abspath(self.store_dir)}/", out)

    def test_on_needs_a_proof_to_sign_into(self):
        code, out = self.run_cli("--dir", os.path.join(self.tmp.name, "empty"), "finder", "on")
        self.assertEqual(code, 2, out)
        self.assertIn("no keyanchor proof", out)
        self.assertFalse(os.path.exists(finder.services_dir()))

    def test_other_systems_get_a_clear_refusal(self):
        with mock.patch("sys.platform", "linux"):
            for action in ("on", "off", "status"):
                code, out = self.run_cli("--dir", self.store_dir, "finder", action)
                self.assertEqual(code, 2, out)
                self.assertIn("Finder actions need macOS", out)
        self.assertFalse(os.path.exists(finder.services_dir()))

    def test_homebrew_paths_survive_an_upgrade(self):
        prefix = os.path.join(self.tmp.name, "brew")
        python = os.path.join(prefix, "Cellar", "keyanchor", "0.2.0", "libexec", "bin", "python")
        self.assertEqual(finder._stable(python), python)  # no opt link: kept as it is
        os.makedirs(os.path.join(prefix, "opt", "keyanchor", "libexec", "bin"))
        open(os.path.join(prefix, "opt", "keyanchor", "libexec", "bin", "python"), "w").close()
        self.assertEqual(finder._stable(python), os.path.join(prefix, "opt", "keyanchor", "libexec", "bin", "python"))

    def test_time_server_and_calendar_settings_reach_the_quick_actions(self):
        # Finder starts Quick Actions with an empty environment: what `finder on` saw must be written into them.
        settings = {"KEYANCHOR_TSA": "https://tsa.example/ http://127.0.0.1:3180/", "KEYANCHOR_TRUST_TSA": "/a/root.pem",
                    "KEYANCHOR_CALENDARS": "https://ots.example", "KEYANCHOR_OPENSSL": "/opt/openssl"}
        with mock.patch.dict(os.environ, settings):
            text = finder.script("verify")
        for name, value in settings.items():
            self.assertIn(f"export {name}={shlex.quote(value)}", text)


@unittest.skipUnless(HAVE_PQ, "ssh-keygen without final mldsa44-ed25519 keys (needs OpenSSH >= 10.6)")
class SignVerifyTest(FakeMac, unittest.TestCase):
    def setUp(self):
        super().setUp()
        d = self.tmp.name
        classical = _keygen(d, "classical", "ed25519")
        pq = _keygen(d, "pq", "mldsa44-ed25519")
        self.key = os.path.join(self.home, ".ssh", "id_mldsa44_ed25519")
        for suffix in ("", ".pub"):
            shutil.copy(pq + suffix, self.key + suffix)
        self.blocks = {}
        self.calendars = "bitcoin"  # what the stand-in calendars hand back: "bitcoin", "pending" or "down"
        for patch in (mock.patch.object(ots, "esplora_header", return_value=lambda height: None),
                      mock.patch.object(ots, "esplora_lookup", return_value=lambda height: self.blocks[height]),
                      mock.patch.object(cli, "_stamp", self.fake_stamp)):
            patch.start()
            self.addCleanup(patch.stop)
        code, out = self.run_cli("--dir", self.store_dir, "init", "--classical", classical, "--pq", self.key)
        self.assertEqual(code, 0, out)
        self.doc = self.new_file("contract.pdf", b"the contract")

    def new_file(self, name, data):
        path = os.path.join(self.tmp.name, name)
        with open(path, "wb") as fh:
            fh.write(data)
        return path

    def anchor(self, ts, address):
        height = 900_000 + len(self.blocks)
        ts.attestations.append(ots.Attestation.bitcoin(height))
        self.blocks[height] = (bytes.fromhex(address), 1_800_000_000 + height)

    def fake_stamp(self, store, addresses, calendars=None):
        if self.calendars == "down":
            return len(addresses)
        for address in addresses:
            ts = ots.Timestamp(bytes.fromhex(address))
            if self.calendars == "bitcoin":
                self.anchor(ts, address)
            else:
                ts.attestations.append(ots.Attestation.pending("https://a.pool.opentimestamps.org"))
            store.write_ots(address, ots.write_detached(ts))
        return 0

    def sign(self, *files):
        return self.run_cli("--dir", self.store_dir, "finder", "sign", *files)

    def verify(self, *files):
        return self.run_cli("finder", "verify", *files)

    def test_sign_then_verify_and_a_tampered_file_is_refuted(self):
        code, out = self.sign(self.doc)
        self.assertEqual(code, 0, out)
        self.assertEqual(self.shown()[-1][:2], ("notification", "✔ Signed contract.pdf"))
        code, out = self.verify(self.doc + ".keyanchor")  # selecting the proof checks the file next to it
        self.assertEqual(code, 0, out)
        kind, title, message = self.shown()[-1]
        self.assertEqual((kind, title), ("notification", "✔ contract.pdf is verified"))
        self.assertIn("vouched in Bitcoin block 900,001", message)
        same = self.run_cli("verify", "--bundle", self.doc + ".keyanchor", "--file", self.doc)[0]
        self.assertEqual(same, 0)  # the CLI's own verdict

        with open(self.doc, "ab") as fh:
            fh.write(b" and one more clause")
        code, out = self.verify(self.doc)
        self.assertEqual(code, 1, out)
        kind, title, message = self.shown()[-1]
        self.assertEqual((kind, title), ("critical", "✘ contract.pdf is REFUTED"))
        self.assertIn("contract.pdf: no countersignature in this store covers this exact content", message)
        self.assertEqual(self.run_cli("verify", "--bundle", self.doc + ".keyanchor", "--file", self.doc)[0], 1)

    def test_a_proof_with_a_second_identity_names_no_signer(self):
        # An attacker's proof for their file, padded with the victim's public binding: verified as a bundle,
        # but nothing ties the file to the victim, so Finder must not say "Signed by" either of them.
        attacker = os.path.join(self.tmp.name, "attacker", ".keyanchor")
        classical = _keygen(self.tmp.name, "attacker-classical", "ed25519")
        pq = _keygen(self.tmp.name, "attacker-pq", "mldsa44-ed25519")
        self.assertEqual(self.run_cli("--dir", attacker, "init", "--classical", classical, "--pq", pq)[0], 0)
        malware = self.new_file("malware.dmg", b"evil")
        self.assertEqual(self.run_cli("--dir", attacker, "countersign", "--pq", pq, "--file", malware)[0], 0)
        shutil.copytree(self.store_dir, attacker, dirs_exist_ok=True)
        self.assertEqual(self.run_cli("--dir", attacker, "bundle", "-o", malware + ".keyanchor")[0], 0)

        code, out = self.verify(malware)
        self.assertEqual(code, 2, out)
        kind, title, message = self.shown()[-1]
        self.assertEqual((kind, title), ("alert", "? malware.dmg is UNVERIFIABLE"))
        self.assertIn("holds 2 identities", message)
        self.assertNotIn("Signed by", " ".join(" ".join(call[1:]) for call in self.shown()))

    def test_a_proof_names_only_its_own_file(self):
        other = self.new_file("salary.pdf", b"private")
        self.assertEqual(self.sign(other)[0], 0)
        self.assertEqual(self.sign(self.doc)[0], 0)
        with open(self.doc + ".keyanchor", "rb") as fh, tempfile.TemporaryDirectory() as tmp:
            loaded = unpack_bundle(fh.read(), tmp).load_all().values()
            types = sorted(item.type for item in loaded)
            names = [entry["name"] for item in loaded if item.type == "countersign" for entry in item.statement["items"]]
        self.assertEqual((types, names), (["binding", "countersign"], ["contract.pdf"]))
        self.assertEqual(len(self.store.addresses()), 3)  # both signatures are in the project's proof

    def test_signing_again_refreshes_a_waiting_proof_without_a_new_signature(self):
        self.calendars = "pending"
        code, out = self.sign(self.doc)
        self.assertEqual(code, 0, out)
        self.assertEqual(self.shown()[-1][:2], ("notification", "◷ Signed contract.pdf"))
        self.assertEqual(self.verify(self.doc)[0], 3)
        self.assertEqual(self.shown()[-1][:2], ("notification", "◷ contract.pdf: waiting for Bitcoin"))
        before = self.store.addresses()

        def calendar_answers(ts, calendars=()):  # a few hours later: the calendar has the Bitcoin path
            self.anchor(ts, ts.msg.hex())
            return 1, []

        with mock.patch.object(ots, "upgrade", calendar_answers):
            code, out = self.sign(self.doc)
        self.assertEqual(code, 0, out)
        self.assertEqual(self.store.addresses(), before)  # nothing signed twice, no second Touch ID
        self.assertEqual(self.shown()[-1][:2], ("notification", "✔ Signed contract.pdf"))
        self.assertEqual(self.verify(self.doc)[0], 0)

    def test_calendars_down_signs_and_says_to_try_again(self):
        self.calendars = "down"
        code, out = self.sign(self.doc)
        self.assertEqual(code, 2, out)
        self.assertEqual(self.shown()[-1][:2], ("alert", "Signed contract.pdf, but not sent to Bitcoin"))
        self.assertTrue(os.path.exists(self.doc + ".keyanchor"))
        self.calendars = "bitcoin"
        self.assertEqual(self.sign(self.doc)[0], 0)  # again later: sent now, still one signature
        self.assertEqual(len(self.store.addresses()), 2)
        self.assertEqual(self.verify(self.doc)[0], 0)

    def test_without_touch_id_a_password_dialog_asks_for_the_passphrase(self):
        subprocess.run([ssh_keygen(), "-q", "-p", "-P", "", "-N", "key secret", "-f", self.key], check=True,
                       capture_output=True)
        askpass = os.environ.get("SSH_ASKPASS")
        with mock.patch.dict(os.environ, {"FAKE_PASSPHRASE": "wrong"}):
            code, out = self.sign(self.doc)
        self.assertEqual(code, 2, out)
        self.assertEqual(self.shown()[-1][:2], ("alert", "Not signed"))
        self.assertEqual(len(self.store.addresses()), 1)
        with mock.patch.dict(os.environ, {"FAKE_PASSPHRASE": "key secret"}):
            code, out = self.sign(self.doc)
        self.assertEqual(code, 0, out)
        self.assertEqual([kind for kind, *_ in self.shown()].count("dialog"), 2)
        self.assertEqual(os.environ.get("SSH_ASKPASS"), askpass)  # the dialog is only for that one signature

    def test_files_without_a_proof_folders_and_foreign_proof_files(self):
        code, out = self.verify(self.doc)
        self.assertEqual(code, 2, out)
        self.assertEqual(self.shown()[-1][:2], ("alert", "No keyanchor proof for contract.pdf"))
        code, out = self.sign(self.tmp.name)
        self.assertEqual(code, 2, out)
        self.assertIn("keyanchor signs files, not folders", self.shown()[-1][2])
        with open(self.doc + ".keyanchor", "w") as fh:
            fh.write("my own notes")
        code, out = self.sign(self.doc)
        self.assertEqual(code, 2, out)
        self.assertIn("is not a keyanchor proof", self.shown()[-1][2])
        with open(self.doc + ".keyanchor") as fh:
            self.assertEqual(fh.read(), "my own notes")
        self.assertEqual(len(self.store.addresses()), 1)
        code, out = self.verify(self.doc)
        self.assertEqual(code, 2, out)
        self.assertEqual(self.shown()[-1][:2], ("alert", "Could not check contract.pdf"))

    def test_menu_turns_the_finder_actions_on_and_off_on_a_mac(self):
        with mock.patch("sys.platform", "darwin"), mock.patch.object(unlock, "helper", return_value="/usr/bin/true"):
            with mock.patch("sys.stdin", io.StringIO("8\n9\n")):
                code, out = self.run_cli("--dir", self.store_dir, "setup")
            self.assertEqual(code, 0, out)
            self.assertIn("Finder right-click (off)", out)
            self.assertTrue(finder.is_on())
            with mock.patch("sys.stdin", io.StringIO("8\ny\n9\n")):
                out = self.run_cli("--dir", self.store_dir, "setup")[1]
            self.assertIn("Finder right-click (on)", out)
            self.assertFalse(finder.is_on())


if __name__ == "__main__":
    unittest.main()
