"""End-to-end: real ssh-keygen keys and signatures, synthetic Bitcoin anchors via an injected block lookup."""
import base64
import contextlib
import hashlib
import json
import io
import os
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

from keyanchor import cli, forge, headers, keys, ots, render, unlock
from keyanchor.canon import canonical, content_address
from keyanchor.store import BundleError, Store, make_bundle, unpack_bundle
from keyanchor.ssh import ssh_keygen
from keyanchor.verify import check_subjects, verify_store
from tests.test_gitmanifest import git
from tests.test_history import build as build_history
from tests.test_history import git as history_git

keys_discover = keys.discover  # the real one, kept for tests that patch keys.discover to isolate it


def _keygen(directory, name, key_type):
    path = os.path.join(directory, name)
    proc = subprocess.run([ssh_keygen(), "-q", "-t", key_type, "-N", "", "-C", name, "-f", path], capture_output=True)
    return path if proc.returncode == 0 else None


with tempfile.TemporaryDirectory() as _probe:
    _probe_key = _keygen(_probe, "probe", "mldsa44-ed25519")
    HAVE_PQ = False
    if _probe_key:
        with open(_probe_key + ".pub") as _fh:
            HAVE_PQ = _fh.read().startswith("ssh-mldsa44-ed25519 ")  # final name, not the pre-10.6 experiment


@unittest.skipUnless(HAVE_PQ, "ssh-keygen without final mldsa44-ed25519 keys (needs OpenSSH >= 10.6)")
class FlowTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        d = self.tmp.name
        self.store_dir = os.path.join(d, "store")
        self.store = Store(self.store_dir)
        self.classical = _keygen(d, "classical", "ed25519")
        self.pq1 = _keygen(d, "pq1", "mldsa44-ed25519")
        self.pq2 = _keygen(d, "pq2", "mldsa44-ed25519")
        self.artifact = os.path.join(d, "release.tar.gz")
        self.blocks = {}
        self.explorer_headers = {}  # what the stand-in block explorer serves; tests never reach the network
        patch = mock.patch.object(ots, "esplora_header", return_value=lambda height: self.explorer_headers.get(height))
        patch.start()
        self.addCleanup(patch.stop)

    def tearDown(self):
        self.tmp.cleanup()

    def run_cli(self, *argv):
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
            code = cli.main(["--dir", self.store_dir, *argv])
        return code, out.getvalue()

    def new_statement(self, *argv):
        before = set(self.store.addresses())
        code, out = self.run_cli(*argv, "--no-stamp")
        self.assertEqual(code, 0, out)
        (address,) = set(self.store.addresses()) - before
        return address

    def anchor(self, address, block_time, height=None):
        # Heights follow block_time unless given, so tests read in time order; pass height to decouple them.
        height = block_time * 1000 + len(self.blocks) if height is None else height
        ts = ots.Timestamp(bytes.fromhex(address))
        ts.attestations.append(ots.Attestation.bitcoin(height))
        self.store.write_ots(address, ots.write_detached(ts))
        self.blocks[height] = (bytes.fromhex(address), block_time)

    def test_order_is_block_height_not_header_time(self):
        # Header times are not monotonic: block 21 may carry an earlier timestamp than block 20.
        first = self.new_statement("init", "--classical", self.classical, "--pq", self.pq1)
        self.anchor(first, 200, height=20)
        later = self.new_statement("init", "--classical", self.classical, "--pq", self.pq2)
        self.anchor(later, 100, height=21)
        report = self.verify()
        self.assertEqual(report.chains[0].members[0].address, first)
        self.assertEqual(report.overall, "verified")

    def test_experimental_pre_10_6_pq_key_is_refuted_with_reason(self):
        kind = b"ssh-mldsa44-ed25519@openssh.com"
        pq = "ssh-mldsa44-ed25519@openssh.com " + base64.b64encode(struct.pack(">I", len(kind)) + kind + b"\0" * 32).decode()
        with open(self.classical + ".pub") as fh:
            classical = " ".join(fh.read().split()[:2])
        statement = {"schema": "keyanchor/v1", "type": "binding", "created_at": 1, "classical_key": classical, "pq_key": pq}
        address = content_address(canonical(statement))
        self.store.write(statement, {"classical": b"x", "pq": b"x"})
        notes = self.verify().statements[address].notes
        self.assertTrue(any("experimental pre-10.6" in note for note in notes), notes)

    def test_malformed_statement_is_refuted_not_a_crash(self):
        self.bind(self.pq1, 100)
        with open(self.classical + ".pub") as fh:
            classical = " ".join(fh.read().split()[:2])
        for bad in ({"identity": "octo"}, {"identity": {"github": {"keys": [classical]}}}, {"classical_key": 5}, {"claims": ["x"]}):
            statement = {"schema": "keyanchor/v1", "type": "binding", "created_at": 1, "classical_key": classical, "pq_key": classical, **bad}
            raw = canonical(statement)
            address = content_address(raw)
            with open(os.path.join(self.store_dir, "statements", address + ".json"), "wb") as fh:
                fh.write(raw)
            report = self.verify()
            self.assertEqual(report.statements[address].signatures, "refuted", bad)
            self.assertEqual(report.overall, "refuted")
            os.remove(os.path.join(self.store_dir, "statements", address + ".json"))

    def test_content_check_matches_files_and_git_trees_by_sha256(self):
        repo = os.path.join(self.tmp.name, "repo")
        os.makedirs(repo)
        git(repo, "init", "-q")
        with open(os.path.join(repo, "a.txt"), "w") as fh:
            fh.write("alpha\n")
        git(repo, "add", ".")
        git(repo, "commit", "-q", "-m", "one")
        git(repo, "tag", "v1")
        with open(self.artifact, "wb") as fh:
            fh.write(b"release")
        self.bind(self.pq1, 100)
        signed = self.new_statement("countersign", "--pq", self.pq1, "--ref", "v1", "--repo", repo, "--file", self.artifact)

        tampered = self.artifact + ".tampered"
        with open(tampered, "wb") as fh:
            fh.write(b"releasE")
        (pending,) = check_subjects(self.verify(), [self.artifact], [], repo)
        self.assertEqual(pending.status, "pending")  # countersignature not anchored yet

        self.anchor(signed, 200)
        git(repo, "commit", "-q", "--allow-empty", "-m", "same tree, new commit id")
        git(repo, "tag", "same-tree")
        with open(os.path.join(repo, "a.txt"), "w") as fh:
            fh.write("alpha changed\n")
        git(repo, "commit", "-q", "-am", "two")
        subjects = check_subjects(self.verify(), [self.artifact, tampered, tampered + ".missing"], ["v1", "same-tree", "HEAD", "nope"], repo)
        self.assertEqual([s.status for s in subjects], ["verified", "refuted", "unverifiable", "verified", "verified", "refuted", "unverifiable"])
        code, out = self.run_cli("verify", "--offline", "--ref", "v1", "--repo", repo)
        self.assertIn("ref v1", out)
        self.assertEqual(code, 2, out)  # offline: anchors unverifiable

    def test_history_countersignature_end_to_end(self):
        repo = build_history(os.path.join(self.tmp.name, "repo"))
        self.bind(self.pq1, 100)
        signed = self.new_statement("countersign", "--pq", self.pq1, "--history", "main", "--repo", repo)
        self.anchor(signed, 200)
        self.store_headers()
        with self.offline_pow():
            code, out = self.run_cli("verify", "--offline")
            self.assertEqual(code, 0, out)
            self.assertRegex(out, r"History +main . 5 commits . tip ")
            code, out = self.run_cli("verify", "--offline", "--history", "main", "--repo", repo)
            self.assertEqual(code, 0, out)
            history_git(repo, "commit", "-q", "--amend", "-m", "four, reworded")
            code, out = self.run_cli("verify", "--offline", "--history", "main", "--repo", repo)
        self.assertEqual(code, 1, out)
        self.assertIn("first changed commit: " + history_git(repo, "rev-parse", "HEAD")[:12], out)

    def test_countersign_under_undecided_chain_is_unverifiable(self):
        a = self.new_statement("init", "--classical", self.classical, "--pq", self.pq1)
        b = self.new_statement("init", "--classical", self.classical, "--pq", self.pq2)
        # Both bindings in block 50: a Merkle root over the two statement digests.
        root = hashlib.sha256(bytes.fromhex(a) + bytes.fromhex(b)).digest()
        for address, op in ((a, (ots.OP_APPEND, bytes.fromhex(b))), (b, (ots.OP_PREPEND, bytes.fromhex(a)))):
            ts = ots.Timestamp(bytes.fromhex(address))
            ts.add_op(op).add_op((ots.OP_SHA256, None)).attestations.append(ots.Attestation.bitcoin(50))
            self.store.write_ots(address, ots.write_detached(ts))
        self.blocks[50] = (root, 100)
        signed = self.countersign(self.pq1, 300)
        report = self.verify()
        self.assertEqual(report.chains[0].status, "unverifiable")
        self.assertEqual(report.countersigns[signed], "unverifiable")

    def verify(self):
        return verify_store(self.store, lambda height: self.blocks[height])

    def bind(self, pq, t):
        address = self.new_statement("init", "--classical", self.classical, "--pq", pq)
        self.anchor(address, t)
        return address

    def countersign(self, pq, t):
        artifact = f"{self.artifact}.{len(self.blocks)}"
        with open(artifact, "wb") as fh:
            fh.write(artifact.encode())
        address = self.new_statement("countersign", "--pq", pq, "--file", artifact)
        self.anchor(address, t)
        return address

    def header_for(self, height):
        """An 80-byte header carrying this block's Merkle root and time; its proof-of-work is stood in for by
        offline_pow() (the real check is tested against mainnet headers in test_headers)."""
        root, block_time = self.blocks[height]
        return b"\0" * 36 + root + block_time.to_bytes(4, "little") + b"\0" * 8

    def store_headers(self):
        for height in self.blocks:
            self.store.write_header(height, self.header_for(height))

    @contextlib.contextmanager
    def offline_pow(self):
        with mock.patch.object(headers, "check", lambda raw, height, root: (headers.merkle_root(raw) == root, "")):
            yield

    def test_offline_verify_with_stored_headers_is_verified(self):
        self.bind(self.pq1, 100)
        self.countersign(self.pq1, 200)
        self.store_headers()
        with self.offline_pow():
            code, out = self.run_cli("verify", "--offline")
            json_code, json_out = self.run_cli("verify", "--offline", "--format", "json")
        self.assertEqual(code, 0, out)  # before item 15: exit 2, "not checked"
        self.assertIn("proof-of-work checked offline", out)
        self.assertEqual((json_code, json.loads(json_out)["bitcoin_checked_offline"]), (0, True))
        lines = out.splitlines()  # the QUANTUM-SAFE panel says it too, on its own line within 80 columns
        proven = next(i for i, line in enumerate(lines) if "proven since" in line)
        self.assertIn("proof-of-work checked offline", lines[proven + 1])
        self.assertLessEqual(max(len(line) for line in lines if "│" in line or "╭" in line or "|" in line), 80)

    def test_offline_never_decides_the_order_of_several_key_events(self):
        # Offline a block height is only the proof's claim (neither header nor proof covers it): order needs online.
        first = self.bind(self.pq1, 100)
        self.bind(self.pq2, 200)  # a second binding for the same SSH key: earliest wins, but only online
        self.store_headers()
        with self.offline_pow():
            report = verify_store(self.store, None)
        self.assertEqual(report.overall, "unverifiable")
        self.assertIn("verify online to decide their order", report.chains[0].notes[-1])
        online = self.verify()
        self.assertEqual((online.overall, online.chains[0].members[0].address), ("verified", first))

    def test_offline_counts_an_earlier_binding_whose_header_is_missing(self):
        # Review finding: only anchored events counted, so the later binding looked decided offline.
        self.bind(self.pq1, 100)
        later = self.bind(self.pq2, 200)
        (h_later,) = [h for h, (root, _) in self.blocks.items() if root.hex() == later]
        self.store.write_header(h_later, self.header_for(h_later))  # the earlier binding has no header
        with self.offline_pow():
            report = verify_store(self.store, None)
        self.assertEqual(report.chains[0].status, "unverifiable")
        self.assertIn("verify online to decide their order", report.chains[0].notes[-1])

    def test_offline_leaves_a_key_replacement_to_an_online_check(self):
        self.bind(self.pq1, 100)
        rotation = self.new_statement("rotate", "--old-pq", self.pq1, "--new-pq", self.pq2)
        self.anchor(rotation, 200)
        self.store_headers()
        with self.offline_pow():
            report = verify_store(self.store, None)
        self.assertEqual(report.overall, "unverifiable")
        self.assertEqual((self.verify().overall, len(self.verify().chains[0].members)), ("verified", 2))

    def test_offline_with_a_revocation_leaves_countersignatures_to_an_online_check(self):
        self.bind(self.pq1, 100)
        signed = self.countersign(self.pq1, 200)
        revocation = self.new_statement("revoke", "--pq", self.pq1, "--reason", "test")
        self.anchor(revocation, 300)
        self.store_headers()
        with self.offline_pow():
            report = verify_store(self.store, None)
        self.assertEqual(report.countersigns[signed], "unverifiable")
        self.assertIn("verify online", " ".join(report.statements[signed].notes))
        self.assertEqual(self.verify().countersigns[signed], "verified")

    def test_bundles_carry_headers_as_v2_and_v1_on_request(self):
        self.bind(self.pq1, 100)
        signed = self.countersign(self.pq1, 200)
        plain = os.path.join(self.tmp.name, "plain.json")
        self.assertEqual(self.run_cli("bundle", "-o", plain)[0], 0)
        with open(plain) as fh:
            self.assertEqual(json.load(fh)["format"], "keyanchor-bundle/v1")  # no headers yet: old readers still fine
        self.store_headers()
        v2, v1 = os.path.join(self.tmp.name, "v2.json"), os.path.join(self.tmp.name, "v1.json")
        code, out = self.run_cli("bundle", "-o", v2)
        self.assertIn("block headers (offline checks)", out)
        self.assertEqual(self.run_cli("bundle", "-o", v1, "--v1")[0], 0)
        with open(v2, "rb") as fh:
            data = fh.read()
        with open(v1) as fh:
            old = json.load(fh)
        self.assertEqual(old["format"], "keyanchor-bundle/v1")
        self.assertFalse([name for name in old["files"] if name.endswith(".hdr")])
        self.assertEqual(json.loads(data)["format"], "keyanchor-bundle/v2")
        with tempfile.TemporaryDirectory() as elsewhere, self.offline_pow():  # a stranger, no network
            report = verify_store(unpack_bundle(data, elsewhere), None)
        self.assertEqual((report.overall, report.countersigns[signed]), ("verified", "verified"))

    def test_bundle_header_names_are_strict(self):
        entry = base64.b64encode(b"\0" * 80).decode()
        for fmt, name in (("keyanchor-bundle/v1", "100.hdr"), ("keyanchor-bundle/v2", "../100.hdr"),
                          ("keyanchor-bundle/v2", "0100.hdr"), ("keyanchor-bundle/v2", "100.hdr.json")):
            data = json.dumps({"format": fmt, "files": {name: entry}}).encode()
            with tempfile.TemporaryDirectory() as elsewhere, self.assertRaises(BundleError):
                unpack_bundle(data, elsewhere)

    def test_upgrade_saves_only_headers_that_carry_the_proof(self):
        binding = self.bind(self.pq1, 100)
        signed = self.countersign(self.pq1, 200)
        (h_binding,), (h_signed,) = ([h for h, (root, _) in self.blocks.items() if root.hex() == a]
                                     for a in (binding, signed))
        self.explorer_headers = {h_binding: self.header_for(h_binding), h_signed: self.header_for(h_binding)}
        code, out = self._upgrade()
        self.assertEqual(code, 0, out)
        self.assertEqual(self.store.header(h_binding), self.header_for(h_binding))
        self.assertIsNone(self.store.header(h_signed))  # the explorer served another block's header
        self.assertIn("block header not saved", out)

    def test_unanchored_store_is_pending_with_exit_code_3(self):
        self.new_statement("init", "--classical", self.classical, "--pq", self.pq1)
        code, out = self.run_cli("verify", "--offline")
        self.assertEqual(code, 3, out)
        self.assertIn("PENDING", out)
        code, out = self.run_cli("verify", "--offline", "--format", "json")
        self.assertEqual((code, json.loads(out)["overall"]), (3, "pending"))

    def test_rotation_moves_authority_forward_only(self):
        binding = self.bind(self.pq1, 100)
        rotation = self.new_statement("rotate", "--old-pq", self.pq1, "--new-pq", self.pq2)
        self.anchor(rotation, 200)
        early_old = self.countersign(self.pq1, 150)
        late_new = self.countersign(self.pq2, 300)
        late_old = self.countersign(self.pq1, 300)
        report = self.verify()
        self.assertEqual([m.address for m in report.chains[0].members], [binding, rotation])
        self.assertEqual(report.countersigns[early_old], "verified")
        self.assertEqual(report.countersigns[late_new], "verified")
        self.assertEqual(report.countersigns[late_old], "refuted")
        self.assertEqual(report.overall, "refuted")

    def test_countersignatures_are_listed_oldest_block_first(self):
        self.bind(self.pq1, 100)
        signed = {t: self.countersign(self.pq1, t) for t in (400, 200, 500, 300)}  # store order is by hash
        titles = [row.title for row in render.rows(self.verify()) if row.kind == "File"]
        expected = [os.path.basename(self.store.load(signed[t]).statement["items"][0]["name"]) for t in sorted(signed)]
        self.assertEqual(titles, expected)

    def test_earliest_anchored_binding_wins(self):
        self.bind(self.pq1, 200)
        first = self.bind(self.pq2, 100)
        loser_sig = self.countersign(self.pq1, 300)
        report = self.verify()
        self.assertEqual(report.chains[0].members[0].address, first)
        self.assertEqual(report.countersigns[loser_sig], "refuted")

    def test_revocation_ends_authority_from_its_anchor_time(self):
        self.bind(self.pq1, 100)
        before = self.countersign(self.pq1, 120)
        revocation = self.new_statement("revoke", "--pq", self.pq1, "--reason", "test")
        self.anchor(revocation, 150)
        after = self.countersign(self.pq1, 200)
        report = self.verify()
        self.assertEqual(report.countersigns[before], "verified")
        self.assertEqual(report.countersigns[after], "refuted")

    def test_rotation_anchored_before_predecessor_is_refuted(self):
        self.bind(self.pq1, 200)
        rotation = self.new_statement("rotate", "--old-pq", self.pq1, "--new-pq", self.pq2)
        self.anchor(rotation, 100)
        report = self.verify()
        self.assertEqual(report.statements[rotation].signatures, "refuted")
        self.assertEqual(len(report.chains[0].members), 1)

    def test_tampered_statement_is_refuted(self):
        binding = self.bind(self.pq1, 100)
        path = os.path.join(self.store_dir, "statements", binding + ".json")
        with open(path, "rb") as fh:
            raw = fh.read()
        with open(path, "wb") as fh:
            fh.write(raw.replace(b'"created_at":', b'"created_at":1'))
        self.assertEqual(self.verify().overall, "refuted")

    def test_signature_from_wrong_key_is_refuted(self):
        binding = self.bind(self.pq1, 100)
        sig_dir = os.path.join(self.store_dir, "statements")
        other = self.bind(self.pq2, 200)
        with open(os.path.join(sig_dir, other + ".pq.sig"), "rb") as fh:
            foreign = fh.read()
        with open(os.path.join(sig_dir, binding + ".pq.sig"), "wb") as fh:
            fh.write(foreign)
        report = self.verify()
        self.assertEqual(report.statements[binding].signatures, "refuted")

    def test_github_identity_snapshot(self):
        with open(self.classical + ".pub") as fh:
            classical = " ".join(fh.read().split()[:2])
        with mock.patch.object(cli, "fetch_keys", return_value=("https://api.example/keys", [classical])):
            binding = self.new_statement("init", "--classical", self.classical, "--pq", self.pq1, "--github", "octo")
        github = self.store.load(binding).statement["identity"]["github"]
        self.assertEqual((github["user"], github["source"], github["keys"]), ("octo", "signing", [classical]))
        with mock.patch.object(cli, "fetch_keys", return_value=("https://api.example/keys", [])):
            code, out = self.run_cli("init", "--classical", self.classical, "--pq", self.pq2, "--github", "octo", "--no-stamp")
        self.assertEqual(code, 2)
        self.assertIn("not published on GitHub", out)

    def _agent_holding_classical_only(self, sock=None):
        """A real ssh-agent holding the classical key, with the private key file deleted afterwards."""
        sock = sock or os.path.join(self.tmp.name, "agent.sock")
        os.makedirs(os.path.dirname(sock), exist_ok=True)
        started = subprocess.run(["ssh-agent", "-s", "-a", sock], capture_output=True, text=True, check=True)
        pid = int(started.stdout.split("SSH_AGENT_PID=")[1].split(";")[0])
        self.addCleanup(os.kill, pid, 15)
        subprocess.run(["ssh-add", "-q", self.classical], env={**os.environ, "SSH_AUTH_SOCK": sock}, check=True, capture_output=True)
        os.remove(self.classical)
        with open(self.classical + ".pub") as fh:
            return sock, " ".join(fh.read().split()[:2])

    def test_declined_agent_approval_is_reported_and_writes_nothing(self):
        # ssh-add -c: the agent asks a helper (touch2sudo, a password manager…) before every signature.
        askpass, sock = os.path.join(self.tmp.name, "deny.sh"), os.path.join(self.tmp.name, "confirm.sock")
        with open(askpass, "w") as fh:
            fh.write("#!/bin/sh\nexit 1\n")  # the user cancels
        os.chmod(askpass, 0o755)
        env = {**os.environ, "SSH_ASKPASS": askpass, "SSH_ASKPASS_REQUIRE": "force", "DISPLAY": ":0"}
        started = subprocess.run(["ssh-agent", "-s", "-a", sock], env=env, capture_output=True, text=True, check=True)
        self.addCleanup(os.kill, int(started.stdout.split("SSH_AGENT_PID=")[1].split(";")[0]), 15)
        subprocess.run(["ssh-add", "-q", "-c", self.classical], env={**os.environ, "SSH_AUTH_SOCK": sock},
                       check=True, capture_output=True)
        with mock.patch.dict(os.environ, {"SSH_AUTH_SOCK": sock}):
            code, out = self.run_cli("init", "--classical", self.classical + ".pub", "--pq", self.pq1, "--no-stamp")
        self.assertEqual(code, 2, out)
        self.assertIn("was not approved", out)
        self.assertEqual(self.store.addresses(), [])

    def _isolated_discover(self, sock):
        home = os.path.join(self.tmp.name, "home")  # no ~/.ssh, no 1Password socket: only the test agent
        return mock.patch.object(keys, "discover", lambda: keys_discover(home=home, env_sock=sock))

    def _fake_op(self, exit_code, accounts='[{"email": "you@example.com"}]'):
        """A stand-in for the 1Password CLI: answers `account list`, records `document create` arguments."""
        script, record = os.path.join(self.tmp.name, "op"), os.path.join(self.tmp.name, "op.args")
        with open(script, "w") as fh:
            fh.write(f"#!/bin/sh\nif [ \"$1\" = account ]; then echo '{accounts}'; exit 0; fi\n"
                     f"printf '%s\\n' \"$@\" > '{record}'\necho 'not signed in' >&2\nexit {exit_code}\n")
        os.chmod(script, 0o755)
        return script, record

    def test_release_bundle_verifies_a_download_without_the_repo(self):
        self.bind(self.pq1, 100)
        signed = self.countersign(self.pq1, 200)
        artifact = os.path.join(self.tmp.name, "release.tar.gz.1")  # the file countersign() just wrote
        bundle = os.path.join(self.tmp.name, "keyanchor-bundle.json")
        code, out = self.run_cli("bundle", "-o", bundle)
        self.assertEqual(code, 0, out)
        with open(bundle, "rb") as fh:
            data = fh.read()
        with tempfile.TemporaryDirectory() as elsewhere:  # a stranger with only the download and the bundle
            report = verify_store(unpack_bundle(data, elsewhere), lambda h: self.blocks[h])
            (subject,) = check_subjects(report, [artifact], [], ".")
        self.assertEqual((report.overall, report.countersigns[signed], subject.status), ("verified",) * 3)

    def test_store_changes_rewrite_bundle_json_and_verify_never_reads_or_writes_it(self):
        path = os.path.join(self.store_dir, "bundle.json")

        def bundle():
            with open(path, "rb") as fh:
                return fh.read()
        binding = self.new_statement("init", "--classical", self.classical, "--pq", self.pq1)
        self.assertEqual(bundle(), make_bundle(self.store))
        self.assertEqual(json.loads(bundle())["format"], "keyanchor-bundle/v1")
        self.anchor(binding, 100)  # as a calendar would: the copy is stale until a command changes the store
        self.explorer_headers = {h: self.header_for(h) for h in self.blocks}
        self.assertEqual(self._upgrade()[0], 0)
        self.assertEqual(bundle(), make_bundle(self.store))
        self.assertEqual(json.loads(bundle())["format"], "keyanchor-bundle/v2")  # with the block header now
        inode = os.stat(path).st_ino
        self.assertEqual(self._upgrade()[0], 0)
        self.assertEqual(os.stat(path).st_ino, inode)  # nothing changed: not rewritten, no diff to commit
        signed = self.new_statement("countersign", "--pq", self.pq1, "--file", self.classical + ".pub")
        self.assertIn(f"{signed}.json", json.loads(bundle())["files"])
        self.anchor(signed, 200)
        self.store_headers()
        with open(path, "wb") as fh:
            fh.write(b"not a bundle")
        with self.offline_pow():
            code, out = self.run_cli("verify", "--offline")
        self.assertEqual(code, 0, out)
        self.assertEqual(bundle(), b"not a bundle")

    def test_missing_files_give_a_message_not_a_traceback(self):
        missing = os.path.join(self.tmp.name, "nope.json")
        code, out = self.run_cli("verify", "--bundle", missing)
        self.assertEqual(code, 2, out)
        self.assertIn("no bundle at", out)
        self.new_statement("init", "--classical", self.classical, "--pq", self.pq1)
        code, out = self.run_cli("bundle", "-o", os.path.join(self.tmp.name, "no-such-dir", "b.json"))
        self.assertEqual(code, 2, out)
        self.assertIn("No such file or directory", out)

    def _upgrade(self):
        with mock.patch.object(ots, "esplora_lookup", return_value=lambda height: self.blocks[height]):
            return self.run_cli("upgrade")

    def test_upgrade_shows_quantum_safe_only_when_verification_passes(self):
        address = self.new_statement("init", "--classical", self.classical, "--pq", self.pq1)
        self.anchor(address, 100)
        code, out = self._upgrade()
        self.assertEqual(code, 0, out)
        self.assertIn("QUANTUM-SAFE", out)
        shutil.copy(self.store._path(address, ".pq.sig"), self.store._path(address, ".classical.sig"))  # forged
        code, out = self._upgrade()
        self.assertNotIn("QUANTUM-SAFE", out)
        self.assertIn("verification says refuted", out)

    def test_an_ssh_keygen_older_than_10_6_is_never_reported_as_a_forgery(self):
        # Stock macOS and Debian ship older ones: they reject every post-quantum signature. That is "cannot
        # check here", not "refuted"; and `upgrade` (run in CI images) still stores the proofs it fetched.
        address = self.new_statement("init", "--classical", self.classical, "--pq", self.pq1)
        self.anchor(address, 100)
        old = os.path.join(self.tmp.name, "old-ssh-keygen")
        with open(old, "w") as fh:
            fh.write("#!" + sys.executable + "\nimport os, sys\na = sys.argv[1:]\n"
                     "if 'mldsa44-ed25519' in a: sys.exit('unknown key type mldsa44-ed25519')\n"
                     "if a[:2] == ['-Y', 'verify'] and 'ssh-mldsa44-ed25519 ' in open(a[a.index('-f') + 1]).read():\n"
                     "    sys.exit(255)\n"
                     f"os.execv({shutil.which(ssh_keygen())!r}, ['ssh-keygen'] + a)\n")
        os.chmod(old, 0o755)
        with mock.patch.dict(os.environ, {"KEYANCHOR_SSH_KEYGEN": old}):
            with mock.patch.object(ots, "esplora_lookup", return_value=lambda height: self.blocks[height]):
                code, out = self.run_cli("verify")
            self.assertEqual(code, 2, out)
            self.assertIn("cannot check post-quantum signatures", out)
            self.assertNotIn("REFUTED", out)
            self.assertNotIn("does not verify", out)
            code, out = self._upgrade()
            self.assertEqual(code, 0, out)
            self.assertIn("all Bitcoin proofs fetched; not verified here", out)
        code, out = self._upgrade()  # the real one still checks
        self.assertIn("QUANTUM-SAFE", out)

    def test_hostile_bundle_cannot_write_outside_its_folder(self):
        for name in ("../evil.json", "/tmp/evil.json", "a" * 64 + ".json\n", "x.sh"):
            payload = json.dumps({"format": "keyanchor-bundle/v1", "files": {name: "AA=="}}).encode()
            with tempfile.TemporaryDirectory() as dest:
                with self.assertRaises(BundleError, msg=name):
                    unpack_bundle(payload, dest)
                self.assertEqual(os.listdir(os.path.join(dest, "statements")), [], name)
        with tempfile.TemporaryDirectory() as dest, self.assertRaises(BundleError):
            unpack_bundle(b"\x00not json", dest)

    def test_backup_never_starts_op_signin_when_cli_is_not_connected(self):
        script, record = self._fake_op(0, accounts="[]")
        with mock.patch.object(cli.shutil, "which", return_value=script):
            code, out = self.run_cli("backup", "--key", self.pq1, "--1password")
        self.assertEqual(code, 2, out)
        self.assertIn("Integrate with 1Password CLI", out)
        self.assertIn('an "SSH Key" item cannot hold this key type', out)
        self.assertFalse(os.path.exists(record), "document create must not run")

    def test_backup_saves_key_file_in_1password(self):
        script, record = self._fake_op(0)
        with mock.patch.object(cli.shutil, "which", return_value=script):
            code, out = self.run_cli("backup", "--key", self.pq1, "--1password")
        self.assertEqual(code, 0, out)
        with open(record) as fh:
            args = fh.read().splitlines()
        with open(self.pq1 + ".pub") as fh:
            fingerprint = render.fingerprint(" ".join(fh.read().split()[:2]))
        self.assertEqual(args[:3], ["document", "create", self.pq1])
        self.assertIn(f"keyanchor post-quantum key {fingerprint}", args)
        self.assertIn("saved in 1Password", out)

    def test_backup_shows_steps_for_any_password_manager_unless_1password_is_asked_for(self):
        script, record = self._fake_op(1)
        with mock.patch.object(cli.shutil, "which", return_value=script):
            plain, out_plain = self.run_cli("backup", "--key", self.pq1)  # op installed, but nobody asked for it
            self.assertFalse(os.path.exists(record), "op must not run without --1password")
            failed, out_failed = self.run_cli("backup", "--key", self.pq1, "--1password")
        self.assertEqual(plain, 0, out_plain)
        self.assertNotIn("1Password", out_plain)  # before the fix an installed op was used without asking
        self.assertEqual(failed, 2, out_failed)  # asked for, but failed: visible in the exit code
        self.assertIn("not signed in", out_failed)
        for out in (out_plain, out_failed):
            self.assertIn('an "SSH Key" item cannot hold this key type', out)
            self.assertIn("put the key's passphrase in the notes", out)
            self.assertNotIn("Finder is showing it", out)  # not a terminal: no Finder window, no clipboard
        with mock.patch.object(cli.shutil, "which", return_value=None):
            code, out = self.run_cli("backup", "--key", self.pq1, "--1password")
        self.assertEqual(code, 2, out)
        self.assertIn("the 1Password CLI (op) is not installed", out)

    def test_password_manager_agent_is_recognised_and_asks_for_approval(self):
        home = os.path.join(self.tmp.name, "home")
        sock, classical = self._agent_holding_classical_only(os.path.join(home, ".bitwarden-ssh-agent.sock"))
        found = keys_discover(home=home, env_sock="")
        self.assertEqual([(k.public, k.source, k.agent) for k in found], [(classical, "Bitwarden", sock)])
        with mock.patch.object(keys, "discover", lambda: found), \
                mock.patch.object(cli, "fetch_keys", return_value=("https://api.example/keys", [classical])):
            code, out = self.run_cli("init", "--github", "octo", "--pq", self.pq1, "--no-stamp")
        self.assertEqual(code, 0, out)
        self.assertIn("approve the signature in Bitwarden", out)
        self.assertNotIn("tip:", out)

    def test_public_key_with_non_ascii_comment_is_accepted(self):
        # Secretive names keys after the Mac, e.g. "Ann’s MacBook Air": a curly apostrophe in the .pub comment.
        pub = self.classical + ".pub"
        with open(pub, encoding="utf-8") as fh:
            key_type, b64 = fh.read().split()[:2]
        with open(pub, "w", encoding="utf-8") as fh:
            fh.write(f"{key_type} {b64} test@secretive.Ann’s-MacBook-Air.local\n")
        code, out = self.run_cli("init", "--classical", self.classical, "--pq", self.pq1, "--no-stamp")
        self.assertEqual(code, 0, out)
        home = os.path.join(self.tmp.name, "home")
        os.makedirs(os.path.join(home, ".ssh"))
        shutil.copy(pub, os.path.join(home, ".ssh", "id_ed25519.pub"))
        found = keys_discover(home=home, env_sock="", configured="")
        self.assertEqual([k.public for k in found], [f"{key_type} {b64}"])

    def test_init_finds_github_key_in_agent_and_signs_through_it(self):
        sock, classical = self._agent_holding_classical_only()
        with self._isolated_discover(sock), \
                mock.patch.object(cli, "fetch_keys", return_value=("https://api.example/keys", [classical])):
            code, out = self.run_cli("init", "--github", "octo", "--pq", self.pq1, "--no-stamp")
        self.assertEqual(code, 0, out)
        self.assertIn("found your GitHub key", out)
        (address,) = self.store.addresses()
        statement = self.store.load(address).statement
        self.assertEqual((statement["classical_key"], statement["identity"]["github"]["user"]), (classical, "octo"))
        self.anchor(address, 100)
        report = self.verify()
        self.assertEqual(report.overall, "verified")
        shown = render.text(report, [], report.overall, ".keyanchor", color=False, unicode=True)
        self.assertIn("**GitHub key:** Ed25519", render.markdown(report, [], report.overall))  # labels survive tables
        self.assertIn("QUANTUM-SAFE", shown)
        self.assertIn("@octo's SSH key hands over to a post-quantum key", shown)
        box = [line for line in shown.splitlines() if line.lstrip()[:1] in ("╭", "│", "╰")]
        self.assertEqual(len({len(line) for line in box}), 1, box)  # every box line ends at the same column

    def test_init_explains_when_no_local_key_is_on_github(self):
        sock, _ = self._agent_holding_classical_only()
        with open(_keygen(self.tmp.name, "gh", "ed25519") + ".pub") as fh:
            github_key = " ".join(fh.read().split()[:2])  # on "GitHub", but in no local agent or file
        with self._isolated_discover(sock), \
                mock.patch.object(cli, "fetch_keys", return_value=("https://api.example/keys", [github_key])):
            code, out = self.run_cli("init", "--github", "octo", "--pq", self.pq1, "--no-stamp")
        self.assertEqual(code, 2, out)
        self.assertIn("none of your keys is published on GitHub for @octo", out)
        self.assertIn(render.fingerprint(github_key), out)
        self.assertIn("github.com/settings/keys", out)
        self.assertEqual(self.store.addresses(), [])

    def test_init_with_another_host_finds_the_key_and_verify_shows_the_host(self):
        # Roadmap 20: Codeberg, GitLab, Forgejo and Gitea vouch for the SSH key like GitHub does.
        sock, classical = self._agent_holding_classical_only()
        found = forge.ForgeKeys("codeberg.org", "octo", "https://codeberg.org/octo.keys", [classical])
        with self._isolated_discover(sock), mock.patch.object(forge, "fetch_keys", return_value=found):
            code, out = self.run_cli("init", "--forge", "https://codeberg.org/octo", "--pq", self.pq1, "--no-stamp")
        self.assertEqual(code, 0, out)
        self.assertIn("found your codeberg.org key", out)
        (address,) = self.store.addresses()
        recorded = self.store.load(address).statement["identity"]["forge"]
        self.assertEqual((recorded["host"], recorded["user"], recorded["keys"]), ("codeberg.org", "octo", [classical]))
        self.anchor(address, 100)
        report = self.verify()
        self.assertEqual(report.overall, "verified")
        shown = render.text(report, [], report.overall, ".keyanchor", color=False, unicode=True)
        self.assertIn("Identity  octo on codeberg.org", shown)
        self.assertIn("(published on codeberg.org)", shown)

    def test_another_hosts_snapshot_must_hold_the_key(self):
        with open(self.classical + ".pub") as fh:
            classical = " ".join(fh.read().split()[:2])
        with open(_keygen(self.tmp.name, "other", "ed25519") + ".pub") as fh:
            other = " ".join(fh.read().split()[:2])
        with open(self.pq1 + ".pub") as fh:
            pq = " ".join(fh.read().split()[:2])
        found = forge.ForgeKeys("codeberg.org", "octo", "https://codeberg.org/octo.keys", [other])
        with mock.patch.object(forge, "fetch_keys", return_value=found):
            code, out = self.run_cli("init", "--classical", self.classical, "--pq", self.pq1, "--no-stamp",
                                     "--forge", "https://codeberg.org/octo")
        self.assertEqual(code, 2, out)
        self.assertIn("not published at https://codeberg.org/octo.keys", out)
        # A binding whose embedded snapshot lacks the key (hand-made, validly signed) is refuted by verify.
        statement = {"schema": "keyanchor/v1", "type": "binding", "created_at": 1, "classical_key": classical,
                     "pq_key": pq,
                     "identity": {"forge": {"host": "codeberg.org", "user": "octo", "url": found.url,
                                            "fetched_at": 1, "keys": [other]}}}
        address = self.store.write(statement, cli._signed(statement, {"classical": self.classical, "pq": self.pq1}))
        self.anchor(address, 100)
        result = self.verify().statements[address]
        self.assertEqual(result.signatures, "refuted")
        self.assertIn("not in the embedded codeberg.org key snapshot", " ".join(result.notes))
        self.assertEqual(self.run_cli("init", "--github", "octo", "--forge", "https://codeberg.org/octo",
                                      "--pq", self.pq1)[0], 2)  # one host at a time


    def _home_with_pq(self, name="id_mldsa44_ed25519"):
        home = os.path.join(self.tmp.name, "home")
        os.makedirs(os.path.join(home, ".ssh"), exist_ok=True)
        for suffix in ("", ".pub"):
            shutil.copy(self.pq1 + suffix, os.path.join(home, ".ssh", name + suffix))
        return home

    def _setup(self, answers, home, argv=None, helper=None):
        env = {"HOME": home, "XDG_CONFIG_HOME": os.path.join(home, ".config")}  # never the real config
        with mock.patch.dict(os.environ, env), mock.patch("sys.stdin", io.StringIO(answers)), \
                mock.patch.object(cli, "_stamp", return_value=0), \
                mock.patch.object(unlock, "helper", return_value=helper):  # Touch ID only where a test asks for it
            if argv is None:
                return self.run_cli("setup")
            out = io.StringIO()
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
                return cli.main(argv), out.getvalue()

    def test_menu_backup_is_the_same_for_every_password_manager(self):
        self.new_statement("init", "--classical", self.classical, "--pq", self.pq1)
        script, record = self._fake_op(0)
        with mock.patch.object(cli.shutil, "which", return_value=script):  # 1Password installed: still not used
            code, out = self._setup("4\n3\n7\n", self._home_with_pq())  # back up → show the file, with the steps
        self.assertEqual(code, 0, out)
        self.assertNotIn("1Password", out)
        self.assertFalse(os.path.exists(record), "the menu must never call op")
        self.assertIn("save it in your password manager", out)
        for way in ("Copy the key text", "Save a copy to a folder or USB stick", "Show the key file"):
            self.assertIn(way, out)

    def test_menu_backup_to_a_folder_asks_again_for_a_missing_one(self):
        from keyanchor import setup as guided
        self.new_statement("init", "--classical", self.classical, "--pq", self.pq1)
        usb = os.path.join(self.tmp.name, "usb")
        os.mkdir(usb)
        with mock.patch.object(guided, "cmd_backup") as backup:
            code, out = self._setup(f"4\n2\n{usb}-unplugged\n{usb}\n7\n", self._home_with_pq())
        self.assertEqual(code, 0, out)
        self.assertIn("-unplugged, try again", out)
        self.assertEqual((backup.call_args[0][0].to, backup.call_args[0][0].copy), (usb, False))

    def test_touch_id_is_its_own_menu_item_only_with_the_helper(self):
        from keyanchor import setup as guided
        self.new_statement("init", "--classical", self.classical, "--pq", self.pq1)
        home = self._home_with_pq()
        with mock.patch.object(guided, "cmd_backup") as backup, mock.patch.object(guided, "cmd_unlock") as touch:
            code, out = self._setup("4\n3\n7\n", home)  # no helper (Linux, pip): 4 backs up, 7 quits, as before
            self.assertEqual((code, backup.call_count), (0, 1), out)
            self.assertNotIn("Touch ID", out)
            code, out = self._setup("7\n9\n", home, helper="/usr/bin/true")  # a Mac: item 7 turns it on, 9 quits
            self.assertEqual(code, 0, out)
            self.assertIn("Touch ID unlock (off)", out)
            self.assertEqual(touch.call_args[0][0].action, "on")
            with mock.patch.object(unlock, "is_on", return_value=True):
                out = self._setup("7\nn\n9\n", home, helper="/usr/bin/true")[1]  # on: turning off asks first
                self.assertIn("Touch ID unlock (on)", out)
                self.assertIn("Touch ID stays on", out)
                self.assertEqual(touch.call_count, 1)
                self._setup("7\ny\n9\n", home, helper="/usr/bin/true")
            self.assertEqual(touch.call_args[0][0].action, "off")
        self.assertEqual(backup.call_count, 1)

    def test_check_my_status_shows_touch_id_on_this_mac_only(self):
        self.new_statement("init", "--classical", self.classical, "--pq", self.pq1)
        home = self._home_with_pq()
        with mock.patch.object(unlock, "is_on", return_value=True):
            out = self._setup("1\n9\n", home, helper="/usr/bin/true")[1]
        self.assertIn("this Mac: Touch ID on", out)
        out = self._setup("1\n9\n", home, helper="/usr/bin/true")[1]
        self.assertIn("this Mac: Touch ID off", out)
        out = self._setup("1\n7\n", home)[1]  # Linux, Windows, pip install: no Touch ID talk at all
        self.assertNotIn("Touch ID", out)
        code, out = self.run_cli("verify", "--offline")
        self.assertNotIn("Touch ID", out)  # verify is only about the proof

    def test_replace_offers_touch_id_for_the_new_key(self):
        from keyanchor import setup as guided
        self.new_statement("init", "--classical", self.classical, "--pq", self.pq1)
        home = self._home_with_pq()
        new = os.path.join(home, ".ssh", "id_new")
        with mock.patch.object(guided, "_new_key_path", return_value=new), mock.patch.object(guided, "cmd_rotate"), \
                mock.patch.object(guided, "cmd_backup"), mock.patch.object(guided, "cmd_unlock") as touch:
            self._setup("5\ny\nn\n7\n", home)  # no helper: no Touch ID question
            self.assertEqual(touch.call_count, 0)
            code, out = self._setup("5\ny\nn\ny\n9\n", home, helper="/usr/bin/true")  # replace anyway, no backup, yes
        self.assertEqual(code, 0, out)
        self.assertIn("Sign with Touch ID for the new key too?", out)
        self.assertEqual((touch.call_args[0][0].key, touch.call_args[0][0].action), (new, "on"))

    def test_a_backup_given_up_does_not_skip_what_follows(self):
        # Review finding: Esc at "Where should the backup go?" ended Replace before the Touch ID offer.
        from keyanchor import setup as guided
        self.new_statement("init", "--classical", self.classical, "--pq", self.pq1)
        home = self._home_with_pq()
        new = os.path.join(home, ".ssh", "id_new")
        with mock.patch.object(guided, "_new_key_path", return_value=new), mock.patch.object(guided, "cmd_rotate"), \
                mock.patch.object(guided, "cmd_unlock") as touch:
            code, out = self._setup("5\ny\ny\n\x1b\ny\n9\n", home, helper="/usr/bin/true")  # backup yes, then Esc
        self.assertEqual(code, 0, out)
        self.assertIn("no backup made", out)
        self.assertRegex(out, r"later: `keyanchor` \S+ Back up my key")  # → or -> without unicode
        self.assertEqual(touch.call_args[0][0].action, "on")  # the Touch ID offer still came

    def test_offline_verify_of_an_anchored_binding_is_unverifiable_not_waiting(self):
        address = self.new_statement("init", "--classical", self.classical, "--pq", self.pq1)
        self.anchor(address, 100)
        report = verify_store(self.store, None)  # offline, or the explorer is down
        shown = render.text(report, [], report.overall, ".keyanchor", color=False, unicode=True)
        self.assertEqual(report.overall, "unverifiable")
        self.assertNotIn("waiting", shown)  # it is in Bitcoin; only this check could not run
        self.assertIn("not checked", shown)

    def test_setup_in_another_repository_sets_that_one_up(self):
        self.new_statement("init", "--classical", self.classical, "--pq", self.pq1)
        home = self._home_with_pq()
        self._setup("7\n", home)  # remembers the first project
        other = os.path.join(self.tmp.name, "other-repo")
        os.makedirs(other)
        git(other, "init", "-q")
        cwd = os.getcwd()
        os.chdir(other)
        try:
            code, out = self._setup("n\n", home, argv=["setup"])
        finally:
            os.chdir(cwd)
        self.assertIn("Start?", out)  # first-time setup for this repository, not the remembered menu
        self.assertEqual(code, 130, out)

    def test_new_keys_go_under_ssh_and_never_overwrite_a_public_half(self):
        from keyanchor import setup as guided
        home = self._home_with_pq()
        open(os.path.join(home, ".ssh", "taken.pub"), "w").close()  # only the .pub exists
        with mock.patch.dict(os.environ, {"HOME": home}), \
                mock.patch.object(guided, "ask", side_effect=["taken", "keys/next"]), \
                contextlib.redirect_stdout(io.StringIO()) as out:
            path = guided._new_key_path()
        self.assertIn("taken.pub already exists", out.getvalue())
        self.assertEqual(path, os.path.join(home, ".ssh", "keys", "next"))  # relative path: under ~/.ssh

    def test_setup_started_elsewhere_opens_the_remembered_proof(self):
        self.new_statement("init", "--classical", self.classical, "--pq", self.pq1)
        home = self._home_with_pq()
        self._setup("7\n", home)  # menu once in the project: remembers where the proof lives
        elsewhere = os.path.join(self.tmp.name, "elsewhere")
        os.makedirs(elsewhere)
        cwd = os.getcwd()
        os.chdir(elsewhere)
        try:
            code, out = self._setup("7\n", home, argv=["setup"])  # no .keyanchor/ here, no --dir
        finally:
            os.chdir(cwd)
        self.assertEqual(code, 0, out)
        self.assertIn("1 statement", out)  # the menu of the remembered proof, not first-time setup
        self.assertNotIn("Start?", out)
        self.assertFalse(os.path.exists(os.path.join(elsewhere, ".keyanchor")))

    def test_menu_opens_when_the_config_folder_cannot_be_written(self):
        self.new_statement("init", "--classical", self.classical, "--pq", self.pq1)
        home = self._home_with_pq()
        open(os.path.join(home, ".config"), "w").close()  # a file where the folder should be: nothing can go there
        code, out = self._setup("7\n", home)
        self.assertEqual(code, 0, out)
        self.assertIn("1 statement", out)  # the menu, not a crash about the remembered folder

    def test_status_sends_what_never_reached_a_calendar(self):
        # Set up offline: before the fix the menu said "waiting, usually 1-3 hours" forever, with no way to stamp.
        address = self.new_statement("init", "--classical", self.classical, "--pq", self.pq1)
        code, out = self.run_cli("verify", "--offline")
        self.assertIn("not sent to Bitcoin yet: run `keyanchor stamp`", out)
        self.assertNotIn("usually 1-3 hours", out)
        bundle = os.path.join(self.tmp.name, "b.json")
        self.assertEqual(self.run_cli("bundle", "-o", bundle)[0], 0)
        code, out = self.run_cli("verify", "--offline", "--bundle", bundle)
        self.assertIn("not sent to Bitcoin yet", out)
        self.assertNotIn("keyanchor stamp", out)  # a downloader cannot stamp the publisher's statements
        with open(os.path.join(self.store.dir, "notes.json"), "w") as fh:
            fh.write("{}")  # a stray file in the store: never sent to a calendar, never breaks the menu
        home = self._home_with_pq()
        sent = []

        def calendars(store, addresses):  # what a calendar hands back: a pending promise
            sent.extend(addresses)
            for a in addresses:
                ts = ots.Timestamp(bytes.fromhex(a))
                ts.attestations.append(ots.Attestation.pending("https://a.pool.opentimestamps.org"))
                store.write_ots(a, ots.write_detached(ts))
            return 0

        env = {"HOME": home, "XDG_CONFIG_HOME": os.path.join(home, ".config")}
        with mock.patch.dict(os.environ, env), mock.patch("sys.stdin", io.StringIO("1\n7\n")), \
                mock.patch.object(cli, "_stamp", calendars):
            code, out = self.run_cli("setup")
        self.assertEqual(code, 0, out)
        self.assertEqual(sent, [address])
        self.assertIn("waiting, usually 1-3 hours", out)  # now it really is waiting

    def test_signing_a_signed_tag_again_asks_first(self):
        repo = self.tmp.name  # the project around the store: where the menu looks for tags
        git(repo, "init", "-q")
        git(repo, "add", ".")
        git(repo, "-c", "user.name=t", "-c", "user.email=t@t", "commit", "-q", "-m", "one")
        git(repo, "tag", "v1")
        self.new_statement("init", "--classical", self.classical, "--pq", self.pq1)
        self.new_statement("countersign", "--pq", self.pq1, "--ref", "v1", "--repo", repo)
        before = len(self.store.addresses())
        code, out = self._setup("2\n\n\n\n7\n", self._home_with_pq())  # sign, tag v1, "again?" No, no files, quit
        self.assertEqual(code, 0, out)
        self.assertIn("v1 is already signed", out)
        self.assertIn("nothing signed: no tag or file was chosen", out)
        self.assertEqual(len(self.store.addresses()), before)

    def test_sign_outside_git_says_so_and_offers_files_only(self):
        self.new_statement("init", "--classical", self.classical, "--pq", self.pq1)
        code, out = self._setup("2\n\n7\n", self._home_with_pq())  # sign, no files, quit
        self.assertEqual(code, 0, out)
        self.assertIn("is not a Git repository: no tags to sign, release files only", out)
        self.assertNotIn("Git tag to sign", out)  # before the fix it asked for a tag that cannot exist
        self.assertIn("nothing signed", out)

    def test_a_mistyped_tag_can_be_corrected(self):
        repo = self.tmp.name
        git(repo, "init", "-q")
        git(repo, "add", ".")
        git(repo, "-c", "user.name=t", "-c", "user.email=t@t", "commit", "-q", "-m", "one")
        git(repo, "tag", "v1")
        self.new_statement("init", "--classical", self.classical, "--pq", self.pq1)
        code, out = self._setup("2\nv9\nv1\n\n7\n", self._home_with_pq())  # sign, typo, v1, no files, quit
        self.assertEqual(code, 0, out)
        self.assertIn("no tag or commit 'v9' here, try again", out)
        self.assertIn("signed countersign", out)

    def test_a_refuted_earlier_signature_does_not_block_signing_again(self):
        repo = self.tmp.name
        git(repo, "init", "-q")
        git(repo, "add", ".")
        git(repo, "-c", "user.name=t", "-c", "user.email=t@t", "commit", "-q", "-m", "one")
        git(repo, "tag", "v1")
        binding = self.new_statement("init", "--classical", self.classical, "--pq", self.pq1)
        broken = self.new_statement("countersign", "--pq", self.pq1, "--ref", "v1", "--repo", repo)
        shutil.copy(self.store._path(binding, ".pq.sig"), self.store._path(broken, ".signer.sig"))  # wrong signature
        self.assertEqual(verify_store(self.store, None).countersigns[broken], "refuted")
        later = int(cli.time.time()) + 60  # re-signing happens later, so the new statement gets its own address
        with mock.patch.object(cli.time, "time", return_value=later):
            code, out = self._setup("2\n\n\n7\n", self._home_with_pq())  # sign, tag v1, no files, quit
        self.assertEqual(code, 0, out)
        self.assertNotIn("already signed", out)
        self.assertIn("signed countersign", out)
        statuses = verify_store(self.store, None).countersigns
        self.assertEqual(sorted(statuses.values()), ["pending", "refuted"])  # the broken one, and a valid new one

    def test_setup_onboards_a_new_user_step_by_step(self):
        home = self._home_with_pq()
        with open(self.classical + ".pub") as fh:
            classical = " ".join(fh.read().split()[:2])
        found = [keys.LocalKey(classical, "~/.ssh/classical", private=self.classical)]
        with mock.patch.object(keys, "discover", lambda: found), \
                mock.patch.object(cli, "fetch_keys", return_value=("https://api.example/keys", [classical])):
            code, out = self._setup("y\n@octo\ny\n", home)  # start, username (the @ is dropped), use existing key
        self.assertEqual(code, 0, out)
        (address,) = self.store.addresses()
        statement = self.store.load(address).statement
        with open(self.pq1 + ".pub") as fh:
            pq = " ".join(fh.read().split()[:2])
        self.assertEqual((statement["identity"]["github"]["user"], statement["pq_key"]), ("octo", pq))
        self.assertIn("run `keyanchor` again", out)
        self.assertIn("you already have ~/.ssh/id_mldsa44_ed25519", out)  # likely the wrong folder: say so
        self.assertIn("not a git repository", out)

    def test_setup_cancelled_at_any_question_writes_nothing(self):
        code, out = self._setup("y\n", self._home_with_pq())  # input ends at the username question
        self.assertEqual(code, 130, out)
        self.assertEqual(self.store.addresses(), [])

    def test_setup_menu_revokes_only_after_a_yes(self):
        self.new_statement("init", "--classical", self.classical, "--pq", self.pq1)
        home = self._home_with_pq("work_pq")  # any name: the key is found by content
        code, out = self._setup("6\n1\nn\n6\n1\ny\n7\n", home)  # revoke → stolen → no; again → yes; quit
        self.assertEqual(code, 0, out)
        self.assertIn("not revoked", out)
        self.assertIn("using your post-quantum key ~/.ssh/work_pq", out)
        revocations = [a for a in self.store.addresses() if self.store.load(a).type == "revocation"]
        self.assertEqual([self.store.load(a).statement["reason"] for a in revocations], ["compromised"])

    def test_setup_menu_reports_a_missing_key_and_stays_open(self):
        self.new_statement("init", "--classical", self.classical, "--pq", self.pq1)
        empty_home = os.path.join(self.tmp.name, "empty")
        os.makedirs(empty_home)
        code, out = self._setup("5\n\n7\n", empty_home)  # replace → no key path given → back in the menu → quit
        self.assertEqual(code, 0, out)
        self.assertIn("restore it from your backup first", out)
        self.assertIn("no post-quantum key given", out)
        self.assertEqual(len(self.store.addresses()), 1)

    def test_setup_step_given_up_halfway_returns_to_the_menu(self):
        self.new_statement("init", "--classical", self.classical, "--pq", self.pq1)
        code, out = self._setup("2\n", self._home_with_pq())  # sign → input ends at the first question
        self.assertEqual(code, 0, out)  # end of input on the menu itself: leave quietly
        self.assertIn("back to the menu", out)
        self.assertEqual(len(self.store.addresses()), 1)

    def test_setup_replace_waits_for_bitcoin_unless_told_otherwise(self):
        # A rotation anchored in the same block as its binding is refuted, so replacing a pending key asks first.
        self.new_statement("init", "--classical", self.classical, "--pq", self.pq1)
        code, out = self._setup("5\nn\n7\n", self._home_with_pq())  # replace → not in Bitcoin yet → no → quit
        self.assertEqual(code, 0, out)
        self.assertIn("not in Bitcoin yet", out)
        self.assertEqual(len(self.store.addresses()), 1)

    def test_setup_refuses_a_menu_number_as_a_key_file_name(self):
        address = self.new_statement("init", "--classical", self.classical, "--pq", self.pq1)
        self.anchor(address, 100)  # in Bitcoin, so Replace goes straight to the key question
        home = self._home_with_pq()
        code, out = self._setup("5\n6\n", home)  # replace → "6" (meant as a menu choice) → input ends
        self.assertEqual(code, 0, out)
        self.assertIn("looks like a menu number", out)
        self.assertFalse(os.path.exists(os.path.join(home, ".ssh", "6")))


if __name__ == "__main__":
    unittest.main()
