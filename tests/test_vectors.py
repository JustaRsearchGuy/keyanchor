"""The conformance vectors in spec/vectors (SPEC §11): this implementation must reach every expected verdict."""
import json
import os
import tempfile
import unittest

from tests.test_flow import HAVE_PQ
from tests.vectors import NeedsOpenssl, run_case

VECTORS = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "spec", "vectors")


@unittest.skipUnless(HAVE_PQ, "ssh-keygen without final mldsa44-ed25519 keys (needs OpenSSH >= 10.6)")
class VectorTest(unittest.TestCase):
    def test_every_vector(self):
        names = sorted(os.listdir(VECTORS))
        self.assertGreater(len(names), 0)
        for name in names:
            with self.subTest(name):
                with open(os.path.join(VECTORS, name, "case.json"), encoding="utf-8") as fh:
                    case = json.load(fh)
                with open(os.path.join(VECTORS, name, "bundle.json"), "rb") as fh:
                    bundle = fh.read()
                with tempfile.TemporaryDirectory() as tmp:
                    try:
                        self.assertEqual(run_case(case, bundle, tmp), [])
                    except NeedsOpenssl as exc:  # time-server cases (SPEC §5.2) only
                        self.skipTest(str(exc))


if __name__ == "__main__":
    unittest.main()
