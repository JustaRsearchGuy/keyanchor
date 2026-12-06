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
            self.assertIn("not in allow-list", errors[0])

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


if __name__ == "__main__":
    unittest.main()
