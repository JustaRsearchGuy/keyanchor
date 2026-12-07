"""Runs one conformance vector (SPEC §11) against this implementation; shared by tests/test_vectors.py and
scripts/make-vectors.py, so the vectors on disk are exactly what the tests check."""
from typing import List

from keyanchor import tsa
from keyanchor.difficulty import BITS, FIRST_PERIOD
from keyanchor.store import BundleError, unpack_bundle
from keyanchor.verify import covering_subject, verify_store

DIGEST_FIELD = {"file": "sha256", "git-tree": "tree_sha256"}


class NeedsOpenssl(Exception):
    """The case trusts time servers (trust_tsa), and checking their tokens needs OpenSSL >= 3.5."""


def run_case(case: dict, bundle: bytes, tmp: str) -> List[str]:
    """Differences between this implementation's verdict and case["expected"]; empty when they agree."""
    expected = case["expected"]
    try:
        store = unpack_bundle(bundle, tmp)
    except BundleError:
        return [] if expected.get("bundle") == "rejected" else ["bundle rejected"]
    if expected.get("bundle") == "rejected":
        return ["bundle accepted"]

    if case["mode"] == "chain":
        chain = {int(height): bytes.fromhex(root) for height, root in case["chain"].items()}

        def lookup(height: int):
            if height not in chain:
                raise KeyError(f"block {height} is not in the chain")
            return chain[height], 0
    else:
        known = {FIRST_PERIOD + i: bits for i, bits in enumerate(BITS)}
        if any(known.get(int(period)) != bits for period, bits in case["difficulty"].items()):
            return ["the case's difficulty table disagrees with keyanchor/difficulty.py"]
        lookup = None

    trust = None
    if "trust_tsa" in case:
        if tsa.find_openssl()[0] is None:
            raise NeedsOpenssl(tsa.find_openssl()[1])
        trust = tsa.trust_from([(f"trust_tsa[{i}]", pem.encode("ascii")) for i, pem in enumerate(case["trust_tsa"])])
    report = verify_store(store, lookup, trust)
    problems = []
    if report.overall != expected["overall"]:
        problems.append(f"overall {report.overall}, expected {expected['overall']}")
    if report.countersigns != expected["countersigns"]:
        problems.append(f"countersigns {report.countersigns}, expected {expected['countersigns']}")
    statuses = []
    for subject in case["subjects"]:
        field = DIGEST_FIELD[subject["kind"]]
        statuses.append(covering_subject(report, subject["kind"], subject["kind"],
                                         lambda entry, digest=subject[field]: entry.get(field) == digest).status)
    if statuses != expected["subjects"]:
        problems.append(f"subjects {statuses}, expected {expected['subjects']}")
    return problems
