"""Offline Bitcoin checks (roadmap item 15) against real mainnet headers: the maintainer's own anchors."""
import hashlib
import unittest

from keyanchor import headers, ots
from keyanchor.difficulty import BITS, FIRST_PERIOD

# Block 978,942 anchors the maintainer's binding, block 978,999 the v0.1.0 countersignature.
H978942 = bytes.fromhex(
    "0000003a571cb30a539675c92df46884d763be0a9c85dc2766bf00000000000000000000a4f521665aac9862f81d0ff0212803a7"
    "471b4ce92a4b6c77bdb60309dec5402c209f146ba3f0011725211cce")
H978999 = bytes.fromhex(
    "00000120a1a8ec9b997a6f81ff6e2b31f78242f579e16e30479601000000000000000000b2c2dff281da5587e2ad1ddbedd2b94a"
    "751b0b251d65fec75e4b57522a8db5386b39156ba3f00117df268d3d")


def with_bits(header: bytes, bits: int) -> bytes:
    return header[:72] + bits.to_bytes(4, "little") + header[76:]


def mine(header: bytes) -> bytes:
    """Find a nonce for an easy target: what a forger can do cheaply."""
    for nonce in range(1 << 20):
        candidate = header[:76] + nonce.to_bytes(4, "little")
        if int.from_bytes(headers.block_hash(candidate), "little") <= headers.target(int.from_bytes(candidate[72:76], "little")):
            return candidate
    raise AssertionError("no nonce found")


class HeaderCheckTest(unittest.TestCase):
    def test_real_headers_pass(self):
        for raw, height in ((H978942, 978_942), (H978999, 978_999)):
            self.assertEqual(headers.check(raw, height, headers.merkle_root(raw)), (True, ""))
        self.assertEqual(headers.block_hash(H978942)[::-1].hex(),
                         "000000000000000000012e6a6f889782bc2ec2b074e7e7c37fccd48ee789a409")

    def test_another_blocks_header_proves_nothing(self):
        ok, why = headers.check(H978942, 978_942, headers.merkle_root(H978999))
        self.assertFalse(ok)
        self.assertIn("belongs to another block", why)

    def test_a_changed_header_has_no_proof_of_work(self):
        tampered = H978942[:76] + bytes([H978942[76] ^ 1]) + H978942[77:]  # one bit of the nonce
        ok, why = headers.check(tampered, 978_942, headers.merkle_root(tampered))
        self.assertFalse(ok)
        self.assertIn("no valid proof-of-work", why)

    def test_a_cheaply_mined_header_is_refused(self):
        # The forger's real attack: any Merkle root, a trivially easy target, a quickly found nonce.
        forged = mine(with_bits(H978942[:36] + hashlib.sha256(b"forged").digest() + H978942[68:], 0x207FFFFF))
        root = headers.merkle_root(forged)
        ok, why = headers.check(forged, 978_942, root)
        self.assertFalse(ok)
        self.assertIn("difficulty is not Bitcoin's at that height", why)
        ok, why = headers.check(forged, (FIRST_PERIOD + len(BITS) + 3) * headers.PERIOD, root)  # past the table
        self.assertFalse(ok)
        self.assertIn("difficulty far below Bitcoin's", why)

    def test_old_heights_are_refused_offline(self):
        # 2014-era difficulty is thousands of times cheaper; keyanchor did not exist then.
        ok, why = headers.check(H978942, headers.EARLIEST - 1, headers.merkle_root(H978942))
        self.assertFalse(ok)
        self.assertIn("older than keyanchor", why)

    def test_the_wrong_period_difficulty_is_refused(self):
        ok, why = headers.check(H978942, FIRST_PERIOD * headers.PERIOD, headers.merkle_root(H978942))  # period 484
        self.assertFalse(ok)
        self.assertIn("difficulty is not Bitcoin's", why)

    def test_after_the_table_real_difficulty_passes_with_a_note(self):
        later = (FIRST_PERIOD + len(BITS) + 1) * headers.PERIOD + 5
        self.assertEqual(headers.check(H978942, later, headers.merkle_root(H978942)),
                         (True, "newer than keyanchor's difficulty table"))

    def test_wrong_sizes_and_invalid_bits(self):
        self.assertFalse(headers.check(H978942[:79], 978_942, headers.merkle_root(H978942))[0])
        self.assertFalse(headers.check(H978942 + b"\0", 978_942, headers.merkle_root(H978942))[0])
        for bits in (0x04800001, 0x03000000, 0x21010000):  # negative, zero mantissa, overflow
            with self.assertRaises(ValueError):
                headers.target(bits)

    def test_the_table_matches_the_headers_it_was_built_from(self):
        self.assertEqual(BITS[978_942 // headers.PERIOD - FIRST_PERIOD], int.from_bytes(H978942[72:76], "little"))


class OfflineAnchorTest(unittest.TestCase):
    def proof(self, raw, height):
        ts = ots.Timestamp(headers.merkle_root(raw))
        ts.attestations.append(ots.Attestation.bitcoin(height))
        return ts

    def test_a_stored_header_anchors_offline(self):
        result = ots.check_anchor(self.proof(H978942, 978_942), None, {978_942: H978942}.get)
        self.assertEqual((result.status, result.height, result.offline), ("anchored", 978_942, True))
        self.assertEqual(result.time, headers.time_of(H978942))
        self.assertIn("proof-of-work checked offline", result.detail)

    def test_without_headers_nothing_changes(self):
        self.assertEqual(ots.check_anchor(self.proof(H978942, 978_942), None).status, "unverifiable")
        result = ots.check_anchor(self.proof(H978942, 978_942), None, {}.get)
        self.assertEqual(result.status, "unverifiable")
        self.assertIn("not checked: no stored block header", result.detail)

    def test_a_bad_header_is_unverifiable_never_refuted(self):
        # Only a block explorer can say an anchor is false; offline a bad file just proves nothing.
        result = ots.check_anchor(self.proof(H978942, 978_942), None, {978_942: H978999}.get)
        self.assertEqual(result.status, "unverifiable")
        self.assertFalse(result.offline)

    def test_online_ignores_stored_headers(self):
        lookup = {978_942: (headers.merkle_root(H978942), 1)}.__getitem__
        result = ots.check_anchor(self.proof(H978942, 978_942), lookup, {978_942: H978999}.get)
        self.assertEqual((result.status, result.offline), ("anchored", False))


if __name__ == "__main__":
    unittest.main()
