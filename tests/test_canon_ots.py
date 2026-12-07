import hashlib
import unittest
from unittest import mock

from keyanchor import ots
from keyanchor.canon import CanonError, canonical, parse_canonical


class CanonTest(unittest.TestCase):
    def test_sorted_compact_utf8(self):
        self.assertEqual(canonical({"b": 1, "a": "é"}), '{"a":"é","b":1}'.encode())

    def test_rejects_floats_booleans_null(self):
        for bad in ({"x": 1.5}, {"x": True}, {"x": None}):
            with self.assertRaises(CanonError):
                canonical(bad)

    def test_parse_rejects_non_canonical_bytes(self):
        with self.assertRaises(CanonError):
            parse_canonical(b'{"b":1, "a":2}')
        self.assertEqual(parse_canonical(b'{"a":2,"b":1}'), {"a": 2, "b": 1})


DIGEST = hashlib.sha256(b"statement").digest()


BACKENDS = {
    "https://a.pool.opentimestamps.org": "https://alice.btc.calendar.opentimestamps.org",
    "https://b.pool.opentimestamps.org": "https://bob.btc.calendar.opentimestamps.org",
    "https://a.pool.eternitywall.com": "https://finney.calendar.eternitywall.com",
    "https://ots.btc.catallaxy.com": "https://btc.calendar.catallaxy.com",
}


def fake_calendar_answer(commitment: bytes, pool_url: str) -> bytes:
    """What a pool returns for /digest: ops to a pending attestation naming its backend calendar."""
    ts = ots.Timestamp(commitment)
    pending = ots.Attestation.pending(BACKENDS[pool_url.rsplit("/digest", 1)[0]])
    ts.add_op((ots.OP_PREPEND, b"\x01" * 4)).add_op((ots.OP_SHA256, None)).attestations.append(pending)
    return ots.write_timestamp(ts)


class OtsTest(unittest.TestCase):
    def test_varuint_roundtrip(self):
        for n in (0, 1, 127, 128, 300, 2**32, 2**60):
            self.assertEqual(ots.Reader(ots.varuint(n)).varuint(), n)

    def test_detached_roundtrip_with_fork(self):
        ts = ots.Timestamp(DIGEST)
        ts.add_op((ots.OP_APPEND, b"n" * 16)).add_op((ots.OP_SHA256, None)).attestations.append(ots.Attestation.bitcoin(800000))
        ts.attestations.append(ots.Attestation.pending("https://a.pool.opentimestamps.org"))
        data = ots.write_detached(ts)
        again = ots.read_detached(data)
        self.assertEqual(ots.write_detached(again), data)
        self.assertEqual({a.tag for _, a in again.all_attestations()}, {ots.TAG_BITCOIN, ots.TAG_PENDING})

    def test_read_rejects_truncation_and_trailing_bytes(self):
        ts = ots.Timestamp(DIGEST)
        ts.attestations.append(ots.Attestation.bitcoin(1))
        data = ots.write_detached(ts)
        with self.assertRaises(ots.OtsError):
            ots.read_detached(data[:-1])
        with self.assertRaises(ots.OtsError):
            ots.read_detached(data + b"\x00")

    def test_stamp_needs_min_calendars_and_blinds_digest(self):
        seen = []

        def post(url, body):
            seen.append(body)
            if "b.pool" in url:
                raise ots.OtsError("down")
            return fake_calendar_answer(body, url)

        proof, errors = ots.stamp(DIGEST, post=post)
        self.assertEqual(len(errors), 1)
        self.assertNotIn(DIGEST, seen)  # calendars see only the nonce-blinded commitment
        pending = [a for _, a in proof.all_attestations() if a.tag == ots.TAG_PENDING]
        self.assertEqual(len(pending), 3)
        with self.assertRaises(ots.OtsError):
            ots.stamp(DIGEST, post=lambda url, body: None)

    def test_upgrade_replaces_pending_with_bitcoin(self):
        proof, _ = ots.stamp(DIGEST, calendars=ots.DEFAULT_CALENDARS[:2], post=lambda url, body: fake_calendar_answer(body, url))
        calls = []

        def get(url):
            calls.append(url)
            if "bob." in url:
                return None  # not yet confirmed
            msg = bytes.fromhex(url.rsplit("/", 1)[1])
            answer = ots.Timestamp(msg)
            answer.add_op((ots.OP_SHA256, None)).attestations.append(ots.Attestation.bitcoin(900000))
            return ots.write_timestamp(answer)

        self.assertEqual(ots.upgrade(proof, get=get), (1, []))
        kinds = [a.tag for _, a in proof.all_attestations()]
        self.assertEqual(kinds.count(ots.TAG_BITCOIN), 1)
        self.assertEqual(kinds.count(ots.TAG_PENDING), 1)
        self.assertEqual(len(calls), 2)

    def test_upgrade_survives_a_failing_calendar(self):
        proof, _ = ots.stamp(DIGEST, calendars=ots.DEFAULT_CALENDARS[:2], post=lambda url, body: fake_calendar_answer(body, url))

        def get(url):
            if "bob." in url:
                raise ots.OtsError("bob: TLS handshake failed")
            msg = bytes.fromhex(url.rsplit("/", 1)[1])
            answer = ots.Timestamp(msg)
            answer.add_op((ots.OP_SHA256, None)).attestations.append(ots.Attestation.bitcoin(900000))
            return ots.write_timestamp(answer)

        upgraded, errors = ots.upgrade(proof, get=get)
        self.assertEqual(upgraded, 1)
        self.assertEqual(len(errors), 1)
        self.assertTrue(any(a.tag == ots.TAG_BITCOIN for _, a in proof.all_attestations()))

    def test_upgrade_refuses_unknown_and_lookalike_calendars(self):
        def get(url):
            raise AssertionError(f"contacted {url}")

        for uri in ("https://evil.example", "https://x.calendar.opentimestamps.org.evil.example"):
            ts = ots.Timestamp(DIGEST)
            ts.attestations.append(ots.Attestation.pending(uri))
            upgraded, errors = ots.upgrade(ts, get=get)
            self.assertEqual(upgraded, 0)
            self.assertIn("not in allow-list", str(errors[0]))

    def test_garbled_calendar_port_skips_only_that_attestation(self):
        # A proof from a stranger may name port 99999: urlsplit raises ValueError there, which must not stop
        # upgrade (or verify) for every statement; the other calendar is still asked.
        ts = ots.Timestamp(DIGEST)
        ts.attestations.append(ots.Attestation.pending("https://bob.btc.calendar.opentimestamps.org:99999"))
        ts.attestations.append(ots.Attestation.pending("https://ots.example.com:99999"))
        ts.attestations.append(ots.Attestation.pending("https://alice.btc.calendar.opentimestamps.org"))
        asked = []
        upgraded, errors = ots.upgrade(ts, get=lambda url: asked.append(url), calendars=["https://ots.example.com"])
        self.assertEqual((upgraded, len(errors)), (0, 2))
        self.assertEqual(asked, [f"https://alice.btc.calendar.opentimestamps.org/timestamp/{DIGEST.hex()}"])
        self.assertIn("malformed calendar URL", str(errors[0]))

    def test_stamp_asks_every_calendar_at_once_and_merges_in_their_order(self):
        # Roadmap 22: in parallel, yet the proof's bytes must not depend on which calendar answered first.
        import threading
        import time
        everyone = threading.Barrier(len(ots.DEFAULT_CALENDARS), timeout=5)  # breaks unless all ask together

        def post(delays):
            def answer(url, body):
                try:
                    everyone.wait()
                except threading.BrokenBarrierError:
                    raise ots.OtsError("calendars were asked one after another") from None
                time.sleep(delays[url.rsplit("/digest", 1)[0]])
                return fake_calendar_answer(body, url)
            return answer

        proofs = []
        with mock.patch.object(ots.os, "urandom", return_value=b"\x07" * 16):
            for delays in ([0.0, 0.05, 0.1, 0.15], [0.15, 0.1, 0.05, 0.0]):
                everyone.reset()
                proof, errors = ots.stamp(DIGEST, post=post(dict(zip(ots.DEFAULT_CALENDARS, delays))))
                self.assertEqual(errors, [])
                proofs.append(ots.write_detached(proof))
        self.assertEqual(proofs[0], proofs[1])
        self.assertEqual(len([a for _, a in ots.read_detached(proofs[0]).all_attestations()]), 4)  # every answer kept

    def test_stamp_with_one_own_calendar_needs_only_that_one(self):
        proof, _ = ots.stamp(DIGEST, ["https://ots.example.com"], post=lambda url, body: fake_calendar_answer(
            body, "https://a.pool.opentimestamps.org/digest"), min_ok=1)
        self.assertEqual(len([a for _, a in proof.all_attestations()]), 1)
        with self.assertRaises(ots.CalendarsFailed) as failed:
            ots.stamp(DIGEST, ["https://ots.example.com"], post=lambda url, body: None, min_ok=1)
        self.assertEqual(len(failed.exception.errors), 1)

    def test_calendar_urls_are_https_or_this_machine(self):
        for good in ("https://ots.example.com", "https://ots.example.com:8443/", " http://127.0.0.1:14788 ",
                     "http://localhost:14788", "http://[::1]:14788"):
            self.assertEqual(ots.calendar_url(good), good.strip().rstrip("/"))
        for bad in ("http://ots.example.com", "ftp://ots.example.com", "https://user@ots.example.com", "https://",
                    "ots.example.com", "https://ots.example.com/?x=1", "https://ots.example.com:0",
                    "https://ots.example.com:99999", "http://[::1", "http://127.0.0.2:14788"):
            with self.assertRaises(ots.OtsError, msg=bad):
                ots.calendar_url(bad)

    def test_upgrade_contacts_named_calendars_exactly_and_nothing_else(self):
        asked = []

        def get(url):
            asked.append(url)
            return None  # still pending

        def proof_naming(uri):
            ts = ots.Timestamp(DIGEST)
            ts.attestations.append(ots.Attestation.pending(uri))
            return ts

        named = ["http://127.0.0.1:14788", "https://ots.example.com"]
        for uri in ("http://127.0.0.1:14788", "https://ots.example.com", "https://ots.example.com:443"):
            self.assertEqual(ots.upgrade(proof_naming(uri), get=get, calendars=named), (0, []), uri)
        self.assertEqual(len(asked), 3)
        for uri in ("http://127.0.0.1:22", "https://127.0.0.1:14788", "http://localhost:14788",
                    "https://ots.example.com:8443", "https://other.example.com", "http://ots.example.com"):
            upgraded, errors = ots.upgrade(proof_naming(uri), get=get, calendars=named)
            self.assertEqual(upgraded, 0)
            self.assertEqual(len(errors), 1, uri)  # not in the allow-list, or (plain HTTP elsewhere) not a calendar URI
        self.assertEqual(len(asked), 3)
        # Without --calendar, a local calendar in a proof is never contacted.
        self.assertIn("not in allow-list", str(ots.upgrade(proof_naming("http://127.0.0.1:14788"), get=get)[1][0]))

    def test_tls_handshake_failure_is_not_retried_and_named_on_libressl_only(self):
        import ssl
        import urllib.error
        alert = urllib.error.URLError(ssl.SSLError(1, "[SSL: SSLV3_ALERT_HANDSHAKE_FAILURE] sslv3 alert handshake failure"))
        slept = []
        with mock.patch.object(ots, "_sleep", slept.append), mock.patch("urllib.request.urlopen", side_effect=[alert]):
            with self.assertRaises(ots.TlsError) as failed:
                ots.http_get("https://alice.btc.calendar.opentimestamps.org/timestamp/00")
        self.assertEqual(slept, [])  # the same Python fails the same way again
        errors = [failed.exception, ots.OtsError("https://b.example: HTTP 500")]
        with mock.patch.object(ots.ssl, "OPENSSL_VERSION", "LibreSSL 2.8.3"):
            self.assertEqual(ots.tls_skipped(errors), ["alice.btc.calendar.opentimestamps.org"])
        with mock.patch.object(ots.ssl, "OPENSSL_VERSION", "OpenSSL 3.5.0 8 Apr 2025"):
            self.assertEqual(ots.tls_skipped(errors), [])
        cert = urllib.error.URLError(ssl.SSLCertVerificationError(1, "certificate verify failed"))
        with mock.patch.object(ots, "_sleep", slept.append), mock.patch("urllib.request.urlopen", side_effect=[cert] * 3):
            with self.assertRaises(ots.OtsError) as failed:
                ots.http_get("https://x.example/a")
        self.assertNotIsInstance(failed.exception, ots.TlsError)
        self.assertEqual(len(slept), 2)

    def test_unreachable_host_is_not_retried_again_in_the_same_run(self):
        import errno
        import urllib.error
        no_route = urllib.error.URLError(OSError(errno.ENETUNREACH, "Network is unreachable"))
        slept = []
        with mock.patch.object(ots, "_unreachable", set()), mock.patch.object(ots, "_sleep", slept.append):
            with mock.patch("urllib.request.urlopen", side_effect=[no_route] * 3) as first:
                with self.assertRaisesRegex(ots.OtsError, "unreachable"):
                    ots.http_get("https://mempool.example/api/block-height/1")
            self.assertEqual((first.call_count, len(slept)), (3, 2))  # the first request still gets its retries
            with mock.patch("urllib.request.urlopen") as later:
                with self.assertRaisesRegex(ots.OtsError, "unreachable earlier in this run"):
                    ots.http_get("https://mempool.example/api/block-height/2")
                later.assert_not_called()
            self.assertEqual(len(slept), 2)  # no more waiting for that host
            ok = mock.MagicMock()
            ok.__enter__.return_value.read.return_value = b"answer"
            with mock.patch("urllib.request.urlopen", side_effect=[ok]):  # other hosts are still asked
                self.assertEqual(ots.http_get("https://blockstream.example/a"), b"answer")
            reset = urllib.error.URLError(ConnectionResetError(errno.ECONNRESET, "reset"))
            with mock.patch("urllib.request.urlopen", side_effect=[reset] * 3):
                with self.assertRaises(ots.OtsError):
                    ots.http_get("https://flaky.example/a")
            self.assertNotIn("flaky.example", ots._unreachable)  # a dropped connection is not "no network"

    def test_check_anchor_matches_merkle_root(self):
        ts = ots.Timestamp(DIGEST)
        leaf = ts.add_op((ots.OP_SHA256, None))
        leaf.attestations.append(ots.Attestation.bitcoin(42))
        good = lambda h: (leaf.msg, 1_700_000_000)
        bad = lambda h: (b"\x00" * 32, 1_700_000_000)
        self.assertEqual(ots.check_anchor(ts, good).status, "anchored")
        self.assertEqual(ots.check_anchor(ts, good).time, 1_700_000_000)
        self.assertEqual(ots.check_anchor(ts, bad).status, "refuted")
        self.assertEqual(ots.check_anchor(ts, None).status, "unverifiable")

    def test_check_anchor_pending_only(self):
        ts = ots.Timestamp(DIGEST)
        ts.attestations.append(ots.Attestation.pending("https://a.pool.opentimestamps.org"))
        self.assertEqual(ots.check_anchor(ts, lambda h: (b"", 0)).status, "pending")

    def test_explorer_get_retries_rate_limits_and_outages_but_never_a_post(self):
        import io
        import urllib.error

        def http_error(code, headers=None):
            return urllib.error.HTTPError("https://x.example/a", code, "busy", headers, io.BytesIO())

        ok = mock.MagicMock()
        ok.__enter__.return_value.read.return_value = b"answer"
        slept = []
        with mock.patch.object(ots, "_sleep", slept.append):
            with mock.patch("urllib.request.urlopen", side_effect=[http_error(429, {"Retry-After": "1"}),
                                                                   OSError("reset"), ok]):
                self.assertEqual(ots.http_get("https://x.example/a"), b"answer")
            self.assertEqual(slept, [1.0, ots.RETRY_DELAYS[1]])  # the server's Retry-After wins when given

            slept.clear()
            with mock.patch("urllib.request.urlopen", side_effect=[http_error(503)] * 3):
                with self.assertRaisesRegex(ots.OtsError, "HTTP 503"):
                    ots.http_get("https://x.example/a")
            self.assertEqual(len(slept), 2)  # three tries in all, then a real failure (unverifiable)

            slept.clear()
            with mock.patch("urllib.request.urlopen", side_effect=[http_error(400)]):
                with self.assertRaises(ots.OtsError):
                    ots.http_get("https://x.example/a")
            with mock.patch("urllib.request.urlopen", side_effect=[http_error(503)]):
                with self.assertRaises(ots.OtsError):
                    ots.http_post("https://x.example/a", b"digest")  # stamping is never sent twice
            self.assertEqual(slept, [])

    def test_explorer_is_asked_once_per_block(self):
        # Calendars often anchor the same proof in the same block twice; each HTTPS round trip costs ~1 s.
        root = "11" * 32
        answers = {"/block-height/42": "ab" * 32, "/block/" + "ab" * 32: '{"merkle_root": "%s", "timestamp": 7}' % root}
        asked = []

        def fake_http(method, url, body=None, accept=""):
            asked.append(url)
            return next(v for k, v in answers.items() if url.endswith(k)).encode()

        with mock.patch.object(ots, "_http", fake_http):
            lookup = ots.esplora_lookup("https://explorer.example/api")
            self.assertEqual([lookup(42), lookup(42)], [(bytes.fromhex(root)[::-1], 7)] * 2)
        self.assertEqual(len(asked), 2)  # block hash + header once, not again for the second attestation

    def test_two_explorers_must_agree(self):
        # Roadmap 14: one lying or broken explorer can make a check unverifiable, never pass a false anchor.
        ts = ots.Timestamp(DIGEST)
        leaf = ts.add_op((ots.OP_SHA256, None))
        leaf.attestations.append(ots.Attestation.bitcoin(42))
        honest = lambda h: (leaf.msg, 1_700_000_000)
        liar = lambda h: (b"\x00" * 32, 1_700_000_000)

        def down(height):
            raise ots.OtsError("explorer returned no block hash for height 42")

        self.assertEqual(ots.check_anchor(ts, ots.agreeing([("a", honest), ("b", honest)])).status, "anchored")
        result = ots.check_anchor(ts, ots.agreeing([("a", honest), ("b", liar)]))
        self.assertEqual((result.status, result.detail), ("unverifiable", "block 42: block explorers disagree about block 42"))
        result = ots.check_anchor(ts, ots.agreeing([("a", honest), ("mempool.space", down)]))
        self.assertEqual(result.status, "unverifiable")
        self.assertIn("mempool.space", result.detail)
        self.assertEqual(ots.check_anchor(ts, ots.agreeing([("a", liar), ("b", liar)])).status, "refuted")

    def test_verify_asks_both_default_explorers(self):
        from keyanchor import cli
        asked = []
        with mock.patch.object(ots, "esplora_lookup", side_effect=lambda base: asked.append(base) or (lambda h: (b"", 0))), \
                mock.patch.object(cli, "verify_store"):
            cli._verify_online(None, None)
            self.assertEqual(asked, list(ots.DEFAULT_EXPLORERS))
            asked.clear()
            cli._verify_online(None, ["http://mynode:3002/api"])  # your own node: only that one
        self.assertEqual(asked, ["http://mynode:3002/api"])

    def fake_explorer(self, block_body, height_body=None, header_body=b""):
        block_hash = "ab" * 32

        def fake_http(method, url, body=None, accept=""):
            if "/block-height/" in url:
                return block_hash.encode() if height_body is None else height_body
            return header_body if url.endswith("/header") else block_body
        return mock.patch.object(ots, "_http", fake_http)

    def test_malformed_explorer_answers_are_unverifiable_never_a_crash(self):
        # Review finding: `[]` or null fields raised TypeError; the Action read the traceback as "refuted".
        ts = ots.Timestamp(DIGEST)
        ts.attestations.append(ots.Attestation.bitcoin(42))
        for body in (b"[]", b"null", b'{"merkle_root": null, "timestamp": 1}', b'{"timestamp": 1}',
                     b'{"merkle_root": "zz", "timestamp": 1}', b'{"merkle_root": "' + b"11" * 32 + b'", "timestamp": "7"}',
                     b"\xff\xfe", b"not json"):
            with self.fake_explorer(body):
                result = ots.check_anchor(ts, ots.agreeing([("x", ots.esplora_lookup("https://x.example/api"))]))
            self.assertEqual(result.status, "unverifiable", body)
        with self.fake_explorer(b"{}", height_body=b"\xff" * 64):
            with self.assertRaises(ots.OtsError):
                ots.esplora_lookup("https://x.example/api")(42)

    def test_a_header_must_hash_to_the_explorers_block_hash(self):
        from tests.test_headers import H978942, H978999
        real = ots.headers.block_hash(H978942)[::-1].hex().encode()
        with self.fake_explorer(b"", height_body=real, header_body=H978942.hex().encode()):
            self.assertEqual(ots.esplora_header("https://x.example/api")(978_942), H978942)
        for body in (H978999.hex().encode(), b"\xff\xfe", b"zz"):  # another block's header, not ASCII, not hex
            with self.fake_explorer(b"", height_body=real, header_body=body), self.assertRaises(ots.OtsError):
                ots.esplora_header("https://x.example/api")(978_942)


if __name__ == "__main__":
    unittest.main()
