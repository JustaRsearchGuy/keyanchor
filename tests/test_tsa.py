"""RFC 3161 time-stamp tokens (SPEC §5.2): requests, strict DER reading, post-quantum only, OpenSSL checks, storage,
bundles and the CLI. Tokens come from throwaway time servers (contrib/own-tsa and `openssl ts`), never the network."""
import contextlib
import io
import json
import os
import random
import tempfile
import unittest
from unittest import mock

from keyanchor import cli, ots, render, tsa
from keyanchor.store import BundleError, Store, make_bundle, unpack_bundle
from keyanchor.verify import verify_store
from tests.test_flow import HAVE_PQ, _keygen
from tests.tsa_fixture import OPENSSL, ClassicalServer, Server, own_tsa

ADDRESS = "ab" * 32
NEEDS_OPENSSL = unittest.skipUnless(OPENSSL, "needs OpenSSL >= 3.5 (ML-DSA)")


def tamper(raw: bytes, index: int) -> bytes:
    return raw[:index] + bytes([raw[index] ^ 0x01]) + raw[index + 1:]


class OpensslSwitch:
    """Point KEYANCHOR_OPENSSL somewhere for one test; the lookup is cached per process."""

    def __init__(self, path: str) -> None:
        self.patch = mock.patch.dict(os.environ, {"KEYANCHOR_OPENSSL": path})

    def __enter__(self):
        self.patch.start()
        tsa.find_openssl.cache_clear()

    def __exit__(self, *exc):
        self.patch.stop()
        tsa.find_openssl.cache_clear()


class DerTest(unittest.TestCase):
    def test_request_is_what_a_time_server_reads(self):
        request = tsa.build_request(bytes.fromhex(ADDRESS), 0x8000000000000001)
        imprint, nonce, policy, want_certificate = own_tsa.parse_request(request)
        self.assertTrue(imprint.endswith(bytes.fromhex(ADDRESS)))
        self.assertEqual(nonce, b"\x02\x09\x00\x80\x00\x00\x00\x00\x00\x00\x01")  # positive: leading zero byte
        self.assertIsNone(policy)
        self.assertTrue(want_certificate)

    def test_malformed_der_is_a_tsa_error_never_a_crash(self):
        for bad in (b"", b"\x30", b"\x30\x80\x00\x00", b"\x30\x81\x05abcde", b"\x30\x02\x02\x01", b"\x1f\x01\x00",
                    b"\x30\x00\x00", b"\x30\x03\x02\x01", b"\x30\x84\xff\xff\xff\xff"):
            with self.subTest(bad=bad):
                with self.assertRaises(tsa.TsaError):
                    tsa.parse_token(bad)
                with self.assertRaises(tsa.TsaError):
                    tsa.token_of_response(bad)

    def test_refusal_carries_the_servers_words(self):
        refusal = own_tsa.seq(own_tsa.seq(own_tsa.der_int(2), own_tsa.seq(own_tsa.tlv(0x0C, b"only sha256\x1b[31m")),
                                          own_tsa.tlv(0x03, b"\x07\x80")))
        with self.assertRaises(tsa.TsaError) as caught:
            tsa.token_of_response(refusal)
        self.assertIn("rejected the request: only sha256[31m; unsupported algorithm", str(caught.exception))
        with self.assertRaisesRegex(tsa.TsaError, "sent no token"):
            tsa.token_of_response(own_tsa.seq(own_tsa.seq(own_tsa.der_int(0))))

    def test_https_or_loopback_http_only(self):
        for url in ("https://tsa.example.org/", "http://127.0.0.1:3180/", "http://localhost/", "http://[::1]:8/"):
            self.assertEqual(tsa.check_url(url), url)
        for url in ("http://tsa.example.org/", "ftp://127.0.0.1/", "https:///x", "http://127.0.0.1.example.org/"):
            with self.subTest(url=url), self.assertRaises(tsa.TsaError):
                tsa.check_url(url)

    def test_missing_or_old_openssl_means_unchecked(self):
        with tempfile.TemporaryDirectory() as tmp:
            old = os.path.join(tmp, "openssl")
            with open(old, "w") as fh:
                fh.write("#!/bin/sh\necho 'OpenSSL 3.0.13 30 Jan 2024 (Library: OpenSSL 3.0.13 30 Jan 2024)'\n")
            os.chmod(old, 0o755)
            for path in (os.path.join(tmp, "missing"), old):
                with self.subTest(path=path), OpensslSwitch(path):
                    found, why = tsa.find_openssl()
                    self.assertIsNone(found)
                    self.assertIn("OpenSSL 3.5 or newer", why)

    def test_trust_needs_pem_certificates(self):
        with self.assertRaisesRegex(tsa.TsaError, "no PEM certificate"):
            tsa.trust_from([("x.pem", b"hello")])
        with self.assertRaisesRegex(tsa.TsaError, "not base64"):
            tsa.trust_from([("x.pem", b"-----BEGIN CERTIFICATE-----\n!!\n-----END CERTIFICATE-----\n")])
        with self.assertRaisesRegex(tsa.TsaError, "cannot read"):
            tsa.load_trust(["/nonexistent/root.pem"])

    def test_crafted_tokens_raise_only_tsa_error(self):
        # Each of these once escaped as ValueError or IndexError and stopped `verify` for the whole store.
        D = own_tsa
        ml_dsa_65 = D.seq(D.der_oid("2.16.840.1.101.3.4.3.18"))

        def certificate(extensions=None):
            tbs = [D.tlv(0xA0, D.der_int(2)), D.der_int(1), ml_dsa_65, D.seq(), D.seq(), D.seq(),
                   D.seq(ml_dsa_65, D.tlv(0x03, b"\x00"))]
            if extensions is not None:
                tbs.append(D.tlv(0xA3, extensions))
            return D.seq(D.seq(*tbs), ml_dsa_65, D.tlv(0x03, b"\x00"))

        def token(time=b"20261207120000Z", sid=None, cert=None, content_type=D.der_oid(tsa.SIGNED_DATA)):
            tst = D.seq(D.der_int(1), D.der_oid("1.2.3"), D.seq(D.seq(D.der_oid(tsa.SHA256)), D.tlv(0x04, bytes(32))),
                        D.der_int(5), D.tlv(0x18, time))
            info = D.seq(D.der_int(1), sid or D.seq(D.seq(), D.der_int(1)), D.seq(D.der_oid(own_tsa.SHA512)),
                         ml_dsa_65, D.tlv(0x04, b"signature"))
            signed = D.seq(D.der_int(3), D.der_set(), D.seq(D.der_oid(tsa.TST_INFO), D.tlv(0xA0, D.tlv(0x04, tst))),
                           D.tlv(0xA0, cert or certificate()), D.der_set(info))
            return D.seq(content_type, D.tlv(0xA0, signed))

        self.assertEqual(tsa.parse_token(token()).signer_key_algorithm, "2.16.840.1.101.3.4.3.18")  # the base parses
        huge_arc = D.tlv(0x06, b"\x2a" + b"\xff" * 3000 + b"\x7f")
        for label, raw in (("year 0000", token(time=b"00001207120000Z")),
                           ("signer id with 3 parts", token(sid=D.seq(D.seq(), D.der_int(1), D.der_int(2)))),
                           ("empty extensions", token(cert=certificate(b""))),
                           ("3000-byte OID arc", token(content_type=huge_arc))):
            with self.subTest(label):
                with self.assertRaises(tsa.TsaError):
                    tsa.parse_token(raw)
                checked = tsa.check_token(tsa.token_name(ADDRESS, raw), raw, ADDRESS, None)
                self.assertEqual(checked.status, tsa.REJECTED)
                self.assertTrue(checked.note.startswith("unreadable"))

    def test_own_tsa_init_never_reuses_a_folder(self):
        with tempfile.TemporaryDirectory() as tmp:
            err = io.StringIO()
            with contextlib.redirect_stderr(err):
                self.assertEqual(own_tsa.main(["init", tmp]), 2)
        self.assertIn("already exists", err.getvalue())


@NEEDS_OPENSSL
class TokenTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.server = Server(os.path.join(cls.tmp.name, "pq"), "Test TSA")
        cls.other = Server(os.path.join(cls.tmp.name, "other"), "Other TSA")
        cls.classical = ClassicalServer(os.path.join(cls.tmp.name, "ec"), "EC TSA")
        cls.trust = tsa.load_trust([cls.server.root])
        cls.raw = cls.server.token(ADDRESS)
        cls.name = tsa.token_name(ADDRESS, cls.raw)

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def check(self, raw=None, trust="default", address=ADDRESS, name=None):
        raw = self.raw if raw is None else raw
        return tsa.check_token(name or tsa.token_name(address, raw), raw, address,
                               self.trust if trust == "default" else trust)

    def test_token_from_a_post_quantum_server(self):
        token = tsa.request_token("http://127.0.0.1/", bytes.fromhex(ADDRESS), post=self.server.post)
        self.assertEqual((token.algorithm_name, token.signer, token.imprint.hex()), ("ML-DSA-65", "Test TSA", ADDRESS))
        self.assertIsNone(token.classical)
        self.assertEqual(self.check(token.raw).status, tsa.TRUSTED)

    def test_slh_dsa_server(self):
        server = Server(os.path.join(self.tmp.name, "slh"), "SLH TSA", "SLH-DSA-SHA2-128s")
        token = tsa.request_token("http://127.0.0.1/", bytes.fromhex(ADDRESS), post=server.post)
        self.assertEqual(token.algorithm_name, "SLH-DSA-SHA2-128s")
        self.assertEqual(self.check(token.raw, tsa.load_trust([server.root])).status, tsa.TRUSTED)

    def test_replayed_answer_is_refused(self):
        old = self.server.post("", tsa.build_request(bytes.fromhex(ADDRESS), 42))
        with self.assertRaisesRegex(tsa.TsaError, "nonce"):
            tsa.request_token("http://127.0.0.1/", bytes.fromhex(ADDRESS), post=lambda url, body: old)

    def test_token_for_another_digest_is_refused(self):
        def swap(url, body):
            return self.server.post(url, body.replace(bytes.fromhex(ADDRESS), b"\xcd" * 32))
        with self.assertRaisesRegex(tsa.TsaError, "another digest"):
            tsa.request_token("http://127.0.0.1/", bytes.fromhex(ADDRESS), post=swap)

    def test_classical_server_is_refused_at_stamping(self):
        with self.assertRaisesRegex(tsa.TsaError, "ECDSA, which a quantum computer could forge"):
            tsa.request_token("http://127.0.0.1/", bytes.fromhex(ADDRESS), post=self.classical.post)

    def test_classical_token_never_counts(self):
        raw = self.classical.token(ADDRESS)
        trust = tsa.load_trust([self.classical.root, self.server.root])
        self.assertIn("classical ECDSA key", trust.notes[0])
        self.assertEqual(trust.names, ["Test TSA root"])
        result = self.check(raw, trust)
        self.assertEqual((result.status, result.signer), (tsa.REJECTED, "EC TSA"))
        only_classical = tsa.load_trust([self.classical.root])
        self.assertIn("none of your trusted certificates", self.check(self.raw, only_classical).note)

    def test_who_is_trusted_decides(self):
        self.assertEqual(self.check().status, tsa.TRUSTED)
        untrusted = self.check(trust=None)
        self.assertEqual((untrusted.status, untrusted.signer), (tsa.UNTRUSTED, "Test TSA"))
        other = self.check(trust=tsa.load_trust([self.other.root]))
        self.assertEqual(other.status, tsa.UNTRUSTED)
        self.assertIn("none of your certificates", other.note)

    def test_tampered_or_misfiled_token_is_rejected(self):
        signed = tsa.parse_token(self.raw).tst_info
        tampered = self.check(tamper(self.raw, self.raw.find(signed) + len(signed) - 1))  # the nonce's last byte
        self.assertEqual((tampered.status, tampered.note), (tsa.REJECTED, "signature does not verify"))
        self.assertEqual(self.check(name=ADDRESS + ".0000000000000000.tsr").note, "file name does not match its content")
        self.assertEqual(self.check(address="cd" * 32).note, "covers another statement")
        self.assertEqual(self.check(self.raw[:-1]).status, tsa.REJECTED)

    def test_every_truncation_and_many_flips_fail_cleanly(self):
        for end in range(len(self.raw)):
            with self.assertRaises(tsa.TsaError):
                tsa.parse_token(self.raw[:end])
        rng = random.Random(7)
        for _ in range(2000):
            try:
                tsa.parse_token(tamper(self.raw, rng.randrange(len(self.raw))))
            except tsa.TsaError:
                pass

    def test_no_openssl_leaves_tokens_unchecked(self):
        with OpensslSwitch("/nonexistent/openssl"):
            result = self.check()
        self.assertEqual(result.status, tsa.UNCHECKED)
        self.assertIn("OpenSSL 3.5", result.note)

    def test_classical_key_under_a_post_quantum_label_never_counts(self):
        # A P-256 time-stamping certificate issued by the trusted ML-DSA root, its ECDSA token's SignerInfo relabelled
        # ML-DSA-65: OpenSSL verifies with the certificate's key and accepts it, so keyanchor must look at the key.
        ec = ClassicalServer(os.path.join(self.tmp.name, "relabel"), "Relabel TSA",
                             issuer=os.path.join(self.tmp.name, "pq"))
        content_type, wrapper = tsa._parse(ec.token(ADDRESS)).children()
        parts = wrapper.children()[0].children()
        (info,) = parts[-1].children()
        fields = info.children()
        position = 4 if fields[3].tag == 0xA0 else 3
        fields_der = [f.der for f in fields]
        fields_der[position] = tsa._tlv(0x30, tsa._encode_oid("2.16.840.1.101.3.4.3.18"))
        signed = b"".join(p.der for p in parts[:-1]) + tsa._tlv(0x31, tsa._tlv(0x30, b"".join(fields_der)))
        relabelled = tsa._tlv(0x30, content_type.der + tsa._tlv(0xA0, tsa._tlv(0x30, signed)))

        token = tsa.parse_token(relabelled)
        self.assertEqual((token.algorithm_name, token.signer_key_algorithm), ("ML-DSA-65", "1.2.840.10045.2.1"))
        self.assertEqual(set(token.certificate_algorithms), {"2.16.840.1.101.3.4.3.18"})  # issued by the ML-DSA root
        self.assertEqual(tsa._openssl_verify(token, self.trust)[0], tsa.TRUSTED)  # the attack's premise
        result = self.check(relabelled)
        self.assertEqual(result.status, tsa.REJECTED)
        self.assertIn("ECDSA key (labelled ML-DSA-65)", result.note)


@NEEDS_OPENSSL
class StoreBundleTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.store = Store(os.path.join(self.tmp.name, "s"))
        os.makedirs(self.store.dir)
        with open(os.path.join(self.store.dir, ADDRESS + ".json"), "wb") as fh:
            fh.write(b'{"created_at":1,"schema":"keyanchor/v1","type":"binding"}')  # malformed, still loaded

    def test_tokens_are_stored_by_content_and_travel_in_v3_bundles_only(self):
        self.assertEqual(json.loads(make_bundle(self.store))["format"], "keyanchor-bundle/v1")
        name = self.store.write_token(ADDRESS, b"token")
        self.assertEqual(name, tsa.token_name(ADDRESS, b"token"))
        self.assertEqual(self.store.write_token(ADDRESS, b"token"), name)  # same bytes, same file
        self.store.write_token(ADDRESS, b"second")
        self.assertEqual(sorted(self.store.load_all()[ADDRESS].tokens.values()), [b"second", b"token"])
        doc = json.loads(make_bundle(self.store))
        self.assertEqual(doc["format"], "keyanchor-bundle/v3")
        self.assertIn(name, doc["files"])
        self.assertEqual(json.loads(make_bundle(self.store, with_headers=False, with_tokens=False))["format"],
                         "keyanchor-bundle/v1")
        copy = unpack_bundle(make_bundle(self.store), os.path.join(self.tmp.name, "copy"))
        self.assertEqual(len(copy.load_all()[ADDRESS].tokens), 2)

    def test_bundle_token_names_are_strict(self):
        good = ADDRESS + ".0123456789abcdef.tsr"
        for fmt, name in (("keyanchor-bundle/v2", good), ("keyanchor-bundle/v1", good),
                          ("keyanchor-bundle/v3", "../" + good), ("keyanchor-bundle/v3", good.upper()),
                          ("keyanchor-bundle/v3", ADDRESS + ".0123456789abcde.tsr"),
                          ("keyanchor-bundle/v3", good + ".json"), ("keyanchor-bundle/v3", ADDRESS[:-2] + ".tsr")):
            with self.subTest(fmt=fmt, name=name), tempfile.TemporaryDirectory() as tmp:
                with self.assertRaises(BundleError):
                    unpack_bundle(json.dumps({"format": fmt, "files": {name: "AA=="}}).encode(), tmp)
        with tempfile.TemporaryDirectory() as tmp:
            unpack_bundle(json.dumps({"format": "keyanchor-bundle/v3",
                                      "files": {good: "AA==", "975744.hdr": "AA=="}}).encode(), tmp)
            self.assertTrue(os.path.exists(os.path.join(tmp, "statements", good)))


def pending_stamp(digest, *args, **kwargs):
    proof = ots.Timestamp(digest)
    proof.attestations.append(ots.Attestation.pending("https://alice.btc.calendar.opentimestamps.org"))
    return proof, []


@unittest.skipUnless(HAVE_PQ and OPENSSL, "needs OpenSSH >= 10.6 and OpenSSL >= 3.5")
class CliTest(unittest.TestCase):
    URL = "http://127.0.0.1:3180/"

    @classmethod
    def setUpClass(cls):
        cls.servers = tempfile.TemporaryDirectory()
        cls.server = Server(os.path.join(cls.servers.name, "pq"), "Test TSA")
        cls.other = Server(os.path.join(cls.servers.name, "other"), "Other TSA")

    @classmethod
    def tearDownClass(cls):
        cls.servers.cleanup()

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        d = self.tmp.name
        self.store_dir = os.path.join(d, "store")
        self.classical = _keygen(d, "classical", "ed25519")
        self.pq = _keygen(d, "pq", "mldsa44-ed25519")
        self.app = os.path.join(d, "app.tar.gz")
        with open(self.app, "wb") as fh:
            fh.write(b"release\n")
        self.posts = []
        for patch in (mock.patch.dict(os.environ, {"KEYANCHOR_TSA": "", "KEYANCHOR_TRUST_TSA": ""}),
                      mock.patch.object(ots, "stamp", side_effect=pending_stamp),
                      mock.patch.object(tsa, "http_post", side_effect=self.post)):
            patch.start()
            self.addCleanup(patch.stop)
        self.down = False

    def post(self, url, body):
        self.posts.append(url)
        if self.down:
            raise tsa.TsaError(f"{url}: connection refused")
        return self.server.post(url, body)

    def run_cli(self, *argv):
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
            code = cli.main(["--dir", self.store_dir, *argv])
        return code, out.getvalue()

    def tokens(self):
        return sorted(n for n in os.listdir(os.path.join(self.store_dir, "statements")) if n.endswith(".tsr"))

    def test_trusted_token_makes_a_waiting_store_provisional(self):
        self.assertEqual(self.run_cli("init", "--classical", self.classical, "--pq", self.pq, "--tsa", self.URL)[0], 0)
        self.assertEqual(self.run_cli("countersign", "--pq", self.pq, "--file", self.app, "--tsa", self.URL)[0], 0)
        self.assertEqual(len(self.tokens()), 2)
        code, out = self.run_cli("verify", "--offline", "--file", self.app, "--trust-tsa", self.server.root)
        self.assertEqual(code, 4, out)
        self.assertIn("PROVISIONAL", out)
        code, out = self.run_cli("verify", "--offline", "--file", self.app)
        self.assertEqual(code, 3, out)
        self.assertIn("not trusted by you", out)
        code, out = self.run_cli("verify", "--offline", "--trust-tsa", self.other.root, "--format", "json")
        self.assertEqual((code, json.loads(out)["overall"]), (3, "pending"))
        with mock.patch.dict(os.environ, {"KEYANCHOR_TRUST_TSA": self.server.root}):
            self.assertEqual(self.run_cli("verify", "--offline")[0], 4)

    def test_failing_time_server_never_blocks_the_bitcoin_stamp(self):
        self.down = True
        code, out = self.run_cli("init", "--classical", self.classical, "--pq", self.pq, "--tsa", self.URL)
        self.assertEqual(code, 0, out)
        self.assertIn("no time-stamp token from 127.0.0.1", out)
        self.assertEqual(self.tokens(), [])
        (address,) = Store(self.store_dir).addresses()
        self.assertIsNotNone(Store(self.store_dir).load(address).ots)
        self.assertEqual(self.run_cli("stamp", "--tsa", self.URL)[0], 2)  # asked for it explicitly: say it failed

    def test_stamp_adds_missing_tokens_once(self):
        self.assertEqual(self.run_cli("init", "--classical", self.classical, "--pq", self.pq)[0], 0)
        self.assertEqual(self.run_cli("countersign", "--pq", self.pq, "--file", self.app)[0], 0)
        self.assertEqual(self.tokens(), [])
        self.assertEqual(self.run_cli("stamp", "--tsa", self.URL)[0], 0)
        self.assertEqual(len(self.tokens()), 2)
        self.posts.clear()
        code, out = self.run_cli("stamp", "--tsa", self.URL)
        self.assertEqual((code, len(self.tokens())), (0, 2))
        self.assertEqual(len(self.posts), 1)  # one answer tells the server apart; its duplicate is not kept
        self.assertIn("already has a time-stamp token", out)

    def test_plain_http_to_another_computer_is_refused_before_signing(self):
        code, out = self.run_cli("init", "--classical", self.classical, "--pq", self.pq, "--tsa", "http://tsa.example/")
        self.assertEqual(code, 2)
        self.assertIn("use https://", out)
        self.assertFalse(os.path.exists(os.path.join(self.store_dir, "statements")))

    def test_bad_time_server_url_fails_before_a_new_key_is_made(self):
        self.assertEqual(self.run_cli("init", "--classical", self.classical, "--pq", self.pq)[0], 0)
        new = os.path.join(self.tmp.name, "pq-new")
        code, out = self.run_cli("rotate", "--old-pq", self.pq, "--gen-pq", new, "--tsa", "http://tsa.example/")
        self.assertEqual(code, 2, out)
        self.assertFalse(os.path.exists(new))
        for argv in (("revoke", "--pq", self.pq), ("countersign", "--pq", self.pq, "--file", self.app)):
            self.assertEqual(self.run_cli(*argv, "--tsa", "http://tsa.example/")[0], 2)
        self.assertEqual(len(Store(self.store_dir).addresses()), 1)

    def test_planted_broken_tokens_never_stop_verify_or_stamp(self):
        self.assertEqual(self.run_cli("init", "--classical", self.classical, "--pq", self.pq, "--tsa", self.URL)[0], 0)
        (address,) = Store(self.store_dir).addresses()
        statements = os.path.join(self.store_dir, "statements")
        good = os.path.join(statements, self.tokens()[0])
        with open(good, "rb") as fh:
            raw = fh.read()
        signed = tsa.parse_token(raw).tst_info
        year = raw.find(signed) + signed.find(b"\x18\x0f") + 2
        for bad in (raw[:year] + b"0000" + raw[year + 4:], b"\x30\x03\x02\x01"):
            with open(os.path.join(statements, tsa.token_name(address, bad)), "wb") as fh:
                fh.write(bad)
        os.mkdir(os.path.join(statements, address + ".0123456789abcdef.tsr"))  # a folder named like a token
        code, out = self.run_cli("verify", "--offline", "--trust-tsa", self.server.root)
        self.assertEqual(code, 4, out)  # the good token still counts; the broken ones are only ignored
        self.assertIn("ignored: unreadable", out)
        code, out = self.run_cli("stamp", "--tsa", self.URL)
        self.assertEqual(code, 0, out)
        self.assertIn("ignoring time-stamp token", out)

    def test_bitcoin_decides_once_anchored(self):
        self.assertEqual(self.run_cli("init", "--classical", self.classical, "--pq", self.pq, "--tsa", self.URL)[0], 0)
        store = Store(self.store_dir)
        (address,) = store.addresses()
        proof = ots.Timestamp(bytes.fromhex(address))
        proof.attestations.append(ots.Attestation.bitcoin(990000))
        store.write_ots(address, ots.write_detached(proof))
        report = verify_store(store, lambda height: (bytes.fromhex(address), 1796515200),
                              tsa.load_trust([self.server.root]))
        self.assertEqual(report.overall, "verified")
        text = render.text(report, [], report.overall, "store", False, True)
        self.assertIn("also timestamped by Test TSA", text)


if __name__ == "__main__":
    unittest.main()
