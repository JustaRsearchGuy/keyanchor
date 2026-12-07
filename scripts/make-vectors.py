#!/usr/bin/env python3
"""Writes the conformance vectors in spec/vectors/ (SPEC §11): python3 scripts/make-vectors.py

Every case is a release bundle plus the verdict SPEC §5–§8 requires for it. The expected verdicts below
are written by hand from the spec; the script refuses to write a case on which this implementation
disagrees. Chain cases use throwaway keys and synthetic anchors on a small stand-in chain; offline cases use
this repository's own real proofs and Bitcoin block headers; time-server cases (SPEC §5.2) use throwaway
ML-DSA-65 and ECDSA time servers. Needs ssh-keygen with mldsa44-ed25519 (OpenSSH >= 10.6) and OpenSSL >= 3.5.
Keys are new on every run, so regenerating rewrites every chain case."""
import base64
import hashlib
import json
import os
import shutil
import struct
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
from keyanchor import ots, tsa  # noqa: E402
from keyanchor.canon import canonical, content_address  # noqa: E402
from keyanchor.difficulty import BITS, FIRST_PERIOD  # noqa: E402
from keyanchor.ssh import sign, ssh_keygen  # noqa: E402
from keyanchor.store import ROLES, Store, make_bundle, namespace  # noqa: E402
from tests.tsa_fixture import OPENSSL, ClassicalServer, Server  # noqa: E402
from tests.vectors import run_case  # noqa: E402

OUT = os.path.join(ROOT, "spec", "vectors")
V, P, U, R = "verified", "pending", "unverifiable", "refuted"
CALENDAR = "https://alice.btc.calendar.opentimestamps.org"


class Builder:
    """Throwaway keys, signed statements and a stand-in chain shared by all chain cases."""

    def __init__(self, tmp: str) -> None:
        self.tmp = tmp
        self.keys = {name: self._keygen(name, kind) for name, kind in
                     (("c1", "ed25519"), ("c2", "ed25519"), ("p1", "mldsa44-ed25519"), ("p2", "mldsa44-ed25519"),
                      ("p3", "mldsa44-ed25519"), ("e256", "ecdsa -b 256"), ("e384", "ecdsa -b 384"),
                      ("e521", "ecdsa -b 521"), ("rsa", "rsa -b 3072"))}
        self.files = {}  # address -> {suffix: bytes}
        self.chain = {}  # height -> merkle root hex (internal byte order)

    def _keygen(self, name: str, kind: str) -> str:
        path = os.path.join(self.tmp, name)
        subprocess.run([ssh_keygen(), "-q", "-t", *kind.split(), "-N", "", "-C", name, "-f", path], check=True)
        with open(path + ".pub") as fh:
            public = " ".join(fh.read().split()[:2])
        if kind.startswith("mldsa") and not public.startswith("ssh-mldsa44-ed25519 "):
            raise SystemExit("ssh-keygen makes no final mldsa44-ed25519 keys (needs OpenSSH >= 10.6)")
        return path

    def pub(self, name: str) -> str:
        with open(self.keys[name] + ".pub") as fh:
            return " ".join(fh.read().split()[:2])

    def statement(self, fields: dict, signers: dict, raw: bytes = None) -> str:
        """signers: role -> key name. raw overrides the canonical bytes (non-canonical cases)."""
        statement = {"schema": "keyanchor/v1", "created_at": 1796515200, **fields}
        raw = canonical(statement) if raw is None else raw
        address = content_address(raw)
        files = {".json": raw}
        for role in ROLES[statement["type"]]:
            files[f".{role}.sig"] = sign(self.keys[signers[role]], namespace(statement["type"]), raw)
        self.files[address] = files
        return address

    def anchor(self, address: str, height: int) -> None:
        """One SHA-256 step (append a nonce) between the statement and its block, like a real calendar path."""
        ts = ots.Timestamp(bytes.fromhex(address))
        leaf = ts.add_op((ots.OP_APPEND, hashlib.sha256(address.encode()).digest()[:16])).add_op((ots.OP_SHA256, None))
        leaf.attestations.append(ots.Attestation.bitcoin(height))
        self.files[address][".ots"] = ots.write_detached(ts)
        self.chain[height] = leaf.msg.hex()

    def pend(self, address: str) -> None:
        ts = ots.Timestamp(bytes.fromhex(address))
        ts.attestations.append(ots.Attestation.pending(CALENDAR))
        self.files[address][".ots"] = ots.write_detached(ts)

    def shared_anchor(self, first: str, second: str, height: int) -> tuple:
        """Proofs for two statements that meet in one stand-in Merkle root at height, without touching the chain
        the other cases use. Returns (bundle file replacements, root hex)."""
        leaves = {}
        for address in (first, second):
            ts = ots.Timestamp(bytes.fromhex(address))
            leaves[address] = (ts, ts.add_op((ots.OP_APPEND, hashlib.sha256(address.encode()).digest()[:16]))
                               .add_op((ots.OP_SHA256, None)))
        root = hashlib.sha256(leaves[first][1].msg + leaves[second][1].msg).digest()
        files = {}
        for address, op, sibling in ((first, ots.OP_APPEND, second), (second, ots.OP_PREPEND, first)):
            ts, leaf = leaves[address]
            top = leaf.add_op((op, leaves[sibling][1].msg)).add_op((ots.OP_SHA256, None))
            assert top.msg == root
            top.attestations.append(ots.Attestation.bitcoin(height))
            files[address + ".ots"] = ots.write_detached(ts)
        return files, root.hex()

    def bundle(self, addresses, drop: tuple = (), replace: dict = None) -> bytes:
        files = {}
        for address in addresses:
            for suffix, data in self.files[address].items():
                if (address, suffix) not in drop:
                    files[address + suffix] = data
        files.update(replace or {})
        tokens = any(name.endswith(".tsr") for name in files)
        doc = {"format": "keyanchor-bundle/v3" if tokens else "keyanchor-bundle/v1",
               "files": {name: base64.b64encode(data).decode("ascii") for name, data in sorted(files.items())}}
        return json.dumps(doc, indent=1, sort_keys=True).encode("ascii") + b"\n"


def file_item(content: bytes) -> dict:
    return {"kind": "file", "name": "app.tar.gz", "sha256": hashlib.sha256(content).hexdigest(), "size": len(content)}


def flip(data: bytes, index: int) -> bytes:
    return data[:index] + bytes([data[index] ^ 0x01]) + data[index + 1:]


def write_case(name: str, description: str, bundle: bytes, expected: dict, mode: str = "chain",
               chain: dict = None, subjects: list = None, trust_tsa: list = None) -> None:
    case = {"description": description, "mode": mode, "subjects": subjects or [], "expected": expected}
    if mode == "chain":
        case["chain"] = {str(h): root for h, root in sorted((chain or {}).items())}
    else:
        case["difficulty"] = {str(FIRST_PERIOD + i): bits for i, bits in enumerate(BITS)}
    if trust_tsa is not None:
        case["trust_tsa"] = trust_tsa
    with tempfile.TemporaryDirectory() as tmp:
        problems = run_case(case, bundle, tmp)
    if problems:
        raise SystemExit(f"{name}: this implementation disagrees with the expected verdict: {problems}")
    folder = os.path.join(OUT, name)
    os.makedirs(folder)
    with open(os.path.join(folder, "bundle.json"), "wb") as fh:
        fh.write(bundle)
    with open(os.path.join(folder, "case.json"), "w", encoding="utf-8") as fh:
        json.dump(case, fh, indent=1, ensure_ascii=False)
        fh.write("\n")


def chain_cases(b: Builder) -> None:
    app, other = b"release v1.0\n", b"release v1.0\nbackdoor\n"
    c1, c2, p1, p2, p3 = (b.pub(n) for n in ("c1", "c2", "p1", "p2", "p3"))
    file_subject = {"kind": "file", "sha256": hashlib.sha256(app).hexdigest()}
    other_subject = {"kind": "file", "sha256": hashlib.sha256(other).hexdigest()}

    bind1 = b.statement({"type": "binding", "classical_key": c1, "pq_key": p1}, {"classical": "c1", "pq": "p1"})
    b.anchor(bind1, 900100)
    sign1 = b.statement({"type": "countersign", "signer": bind1, "items": [file_item(app)]}, {"signer": "p1"})
    b.anchor(sign1, 900110)
    chain = dict(b.chain)

    write_case("01-binding-verified", "One binding, both signatures valid, anchored in the chain.",
               b.bundle([bind1]), {"overall": V, "countersigns": {}, "subjects": []}, chain=chain)
    write_case("02-file-countersigned", "A countersignature by the bound key covers app.tar.gz; another file is "
               "not covered.", b.bundle([bind1, sign1]),
               {"overall": V, "countersigns": {sign1: V}, "subjects": [V, R]}, chain=chain,
               subjects=[file_subject, other_subject])
    write_case("03-empty-store", "A bundle with no statements.", b.bundle([]),
               {"overall": U, "countersigns": {}, "subjects": [R]}, chain=chain, subjects=[file_subject])

    pending = b.statement({"type": "binding", "classical_key": c2, "pq_key": p3}, {"classical": "c2", "pq": "p3"})
    b.pend(pending)
    write_case("04-binding-pending", "The binding's proof holds only a calendar promise.", b.bundle([pending]),
               {"overall": P, "countersigns": {}, "subjects": []}, chain=chain)
    write_case("05-binding-unstamped", "The binding has no .ots proof at all.",
               b.bundle([pending], drop=((pending, ".ots"),)), {"overall": P, "countersigns": {}, "subjects": []},
               chain=chain)

    sig = b.files[bind1][".classical.sig"]
    body = base64.b64decode(b"".join(sig.splitlines()[1:-1]))
    bad_sig = b"\n".join([sig.splitlines()[0], base64.b64encode(flip(body, len(body) - 5)), sig.splitlines()[-1]]) + b"\n"
    write_case("06-classical-signature-tampered", "One byte of the classical signature is changed.",
               b.bundle([bind1], replace={bind1 + ".classical.sig": bad_sig}),
               {"overall": R, "countersigns": {}, "subjects": []}, chain=chain)
    wrong_ns = sign(b.keys["p1"], "keyanchor-v1-countersign", b.files[bind1][".json"])
    write_case("07-signature-wrong-namespace", "The post-quantum signature is valid but made for another "
               "statement type's namespace.", b.bundle([bind1], replace={bind1 + ".pq.sig": wrong_ns}),
               {"overall": R, "countersigns": {}, "subjects": []}, chain=chain)

    loose = canonical({"schema": "keyanchor/v1", "created_at": 1796515200, "type": "binding",
                       "classical_key": c2, "pq_key": p2}).replace(b",", b", ", 1)
    noncanon = b.statement({"type": "binding", "classical_key": c2, "pq_key": p2}, {"classical": "c2", "pq": "p2"},
                           raw=loose)
    b.anchor(noncanon, 900120)
    write_case("08-non-canonical-bytes", "Statement bytes contain a space, so they are not their canonical form; "
               "signatures and anchor are otherwise valid.", b.bundle([noncanon]),
               {"overall": R, "countersigns": {}, "subjects": []}, chain=dict(b.chain))

    wrong_root = {**chain, 900100: "00" * 32}
    write_case("09-merkle-root-mismatch", "The chain's block 900100 has another Merkle root than the proof "
               "commits to.", b.bundle([bind1]), {"overall": R, "countersigns": {}, "subjects": []},
               chain=wrong_root)
    write_case("10-block-unknown", "The anchoring block is not in the chain the verifier can read.",
               b.bundle([bind1]), {"overall": U, "countersigns": {}, "subjects": []}, chain={})

    # Earliest binding wins: a later binding of the same classical key to p2 is ignored.
    late = b.statement({"type": "binding", "classical_key": c1, "pq_key": p2}, {"classical": "c1", "pq": "p2"})
    b.anchor(late, 900200)
    by_late = b.statement({"type": "countersign", "signer": late, "items": [file_item(other)]}, {"signer": "p2"})
    b.anchor(by_late, 900210)
    write_case("11-earliest-binding-wins", "Two bindings of the same classical key: the one in the lower block is "
               "the chain; a countersignature by the later binding's key is refuted.",
               b.bundle([bind1, sign1, late, by_late]),
               {"overall": R, "countersigns": {sign1: V, by_late: R}, "subjects": [V, R]}, chain=dict(b.chain),
               subjects=[file_subject, other_subject])

    tie = b.statement({"type": "binding", "classical_key": c1, "pq_key": p3}, {"classical": "c1", "pq": "p3"})
    tie_files, root = b.shared_anchor(bind1, tie, 900100)
    write_case("12-binding-tie", "Two bindings of the same classical key in the same block: the chain is "
               "undecidable.", b.bundle([bind1, tie], replace=tie_files),
               {"overall": U, "countersigns": {}, "subjects": []}, chain={**b.chain, 900100: root})

    # Rotation p1 -> p3 at 900300; countersignatures before and after it.
    rot = b.statement({"type": "rotation", "predecessor": bind1, "pq_key": p3}, {"predecessor": "p1", "self": "p3"})
    b.anchor(rot, 900300)
    old_after = b.statement({"type": "countersign", "signer": bind1, "items": [file_item(other)]}, {"signer": "p1"})
    b.anchor(old_after, 900310)
    new_after = b.statement({"type": "countersign", "signer": rot, "items": [file_item(app)]}, {"signer": "p3"})
    b.anchor(new_after, 900320)
    write_case("13-rotation", "Authority moves from p1 to p3 at block 900300: p1's earlier countersignature "
               "stays verified, p1's later one is refuted, p3's later one is verified.",
               b.bundle([bind1, sign1, rot, old_after, new_after]),
               {"overall": R, "countersigns": {sign1: V, old_after: R, new_after: V}, "subjects": [V, R]},
               chain=dict(b.chain), subjects=[file_subject, other_subject])

    early_rot = b.statement({"type": "rotation", "predecessor": bind1, "pq_key": p2}, {"predecessor": "p1", "self": "p2"})
    b.anchor(early_rot, 900050)
    write_case("14-rotation-before-predecessor", "A rotation anchored in a lower block than the binding it "
               "replaces is refuted.", b.bundle([bind1, early_rot]),
               {"overall": R, "countersigns": {}, "subjects": []}, chain=dict(b.chain))

    revoke = b.statement({"type": "revocation", "revokes": bind1, "reason": "key lost"}, {"authority": "p1"})
    b.anchor(revoke, 900150)
    write_case("15-revocation", "p1 is revoked at block 900150: its countersignature in block 900110 stays "
               "verified, the one in block 900310 is refuted.",
               b.bundle([bind1, sign1, revoke, old_after]),
               {"overall": R, "countersigns": {sign1: V, old_after: R}, "subjects": [V, R]},
               chain=dict(b.chain), subjects=[file_subject, other_subject])

    kind = b"ssh-mldsa44-ed25519@openssh.com"
    experimental = "ssh-mldsa44-ed25519@openssh.com " + base64.b64encode(struct.pack(">I", len(kind)) + kind + b"\0" * 32).decode()
    exp_raw = canonical({"schema": "keyanchor/v1", "created_at": 1796515200, "type": "binding",
                         "classical_key": c2, "pq_key": experimental})
    exp_addr = content_address(exp_raw)
    b.files[exp_addr] = {".json": exp_raw, ".classical.sig": sign(b.keys["c2"], namespace("binding"), exp_raw),
                         ".pq.sig": b.files[bind1][".pq.sig"]}
    b.anchor(exp_addr, 900400)
    write_case("16-experimental-pq-key-type", "The post-quantum key is the experimental pre-10.6 type "
               "ssh-mldsa44-ed25519@openssh.com, which must be refuted.", b.bundle([exp_addr]),
               {"overall": R, "countersigns": {}, "subjects": []}, chain=dict(b.chain))

    ident = b.statement({"type": "binding", "classical_key": c2, "pq_key": p2,
                         "identity": {"github": {"user": "octo", "source": "auth", "url": "https://github.com/octo.keys",
                                                 "fetched_at": 1796515100, "keys": [c1]}}},
                        {"classical": "c2", "pq": "p2"})
    b.anchor(ident, 900500)
    write_case("17-identity-lacks-classical-key", "The binding's GitHub key snapshot does not list its own "
               "classical key.", b.bundle([ident]), {"overall": R, "countersigns": {}, "subjects": []},
               chain=dict(b.chain))

    doc = json.loads(b.bundle([bind1]))
    doc["files"]["../" + bind1 + ".json"] = doc["files"][bind1 + ".json"]
    write_case("18-bundle-path-name", "A bundle entry name contains a path: the bundle must be rejected.",
               json.dumps(doc, indent=1, sort_keys=True).encode() + b"\n", {"bundle": "rejected"}, chain=chain)
    write_case("19-bundle-unknown-format", "An unknown bundle format must be rejected.",
               b.bundle([bind1]).replace(b"keyanchor-bundle/v1", b"keyanchor-bundle/v9"), {"bundle": "rejected"},
               chain=chain)

    others = []
    for i, name in enumerate(("e256", "e384", "e521", "rsa")):
        address = b.statement({"type": "binding", "classical_key": b.pub(name), "pq_key": p1},
                              {"classical": name, "pq": "p1"})
        b.anchor(address, 900600 + i)
        others.append(address)
    write_case("20-classical-key-types", "Bindings from ECDSA P-256, P-384, P-521 and RSA (rsa-sha2-512) classical "
               "keys, each its own chain.", b.bundle(others), {"overall": V, "countersigns": {}, "subjects": []},
               chain=dict(b.chain))

    garbled = b.statement({"type": "binding", "classical_key": c2, "pq_key": p1}, {"classical": "c2", "pq": "p1"})
    ts = ots.Timestamp(bytes.fromhex(garbled))
    ts.attestations.append(ots.Attestation(ots.TAG_BITCOIN, b"\x80"))  # block number cut off after one byte
    b.files[garbled][".ots"] = ots.write_detached(ts)
    write_case("21-garbled-block-number", "The Bitcoin attestation's block number is truncated: the proof is "
               "unreadable, so the binding is refuted (never a crash or a usage error).", b.bundle([garbled]),
               {"overall": R, "countersigns": {}, "subjects": []}, chain=dict(b.chain))


def offline_cases() -> None:
    real = Store(os.path.join(ROOT, ".keyanchor"))
    bundle = make_bundle(real)
    doc = json.loads(bundle)
    statements = {name[:-5]: json.loads(base64.b64decode(data)) for name, data in doc["files"].items()
                  if name.endswith(".json")}
    countersigns = sorted(a for a, s in statements.items() if s["type"] == "countersign")
    trees = [{"kind": "git-tree", "tree_sha256": item["tree_sha256"]}
             for a in countersigns for item in statements[a]["items"] if item["kind"] == "git-tree"]
    missing = {"kind": "git-tree", "tree_sha256": "00" * 32}
    write_case("22-offline-real-proofs", "This repository's real binding (block 978,942) and release "
               "countersignatures, with their stored Bitcoin headers, checked offline by proof-of-work.",
               bundle, {"overall": V, "countersigns": {a: V for a in countersigns}, "subjects": [V] * len(trees) + [R]},
               mode="offline", subjects=trees + [missing])

    # Without a checkable binding anchor the key chain is undecided: SPEC §6.5 gives its countersignatures,
    # and so the content they cover, the chain's status.
    undecided = {"overall": U, "countersigns": {a: U for a in countersigns}, "subjects": [U] * len(trees)}
    header = sorted(n for n in doc["files"] if n.endswith(".hdr"))[0]
    raw = base64.b64decode(doc["files"][header])
    tampered = dict(doc, files=dict(doc["files"], **{header: base64.b64encode(flip(raw, 0)).decode()}))
    write_case("23-offline-header-tampered", f"One byte of the stored header {header} (the binding's block) is "
               "changed, so its proof-of-work fails: offline this is unverifiable, never refuted.",
               json.dumps(tampered, indent=1, sort_keys=True).encode() + b"\n", undecided, mode="offline",
               subjects=trees)

    no_headers = make_bundle(real, with_headers=False)
    write_case("24-offline-no-headers", "The same proofs without block headers: offline nothing can be checked.",
               no_headers, undecided, mode="offline", subjects=trees)


def tsa_cases(b: Builder) -> None:
    """SPEC §5.2: tokens from a throwaway ML-DSA-65 time server the case trusts (trust_tsa), another one it does
    not, and an ECDSA one."""
    if OPENSSL is None:
        raise SystemExit(tsa.find_openssl()[1])
    app = b"release v1.0\n"
    subject = {"kind": "file", "sha256": hashlib.sha256(app).hexdigest()}
    c1, c2, p1, p2, p3 = (b.pub(n) for n in ("c1", "c2", "p1", "p2", "p3"))
    trusted = Server(os.path.join(b.tmp, "tsa-trusted"), "Vector TSA")
    other = Server(os.path.join(b.tmp, "tsa-other"), "Other TSA")
    classical = ClassicalServer(os.path.join(b.tmp, "tsa-classical"), "Classical TSA")
    pem = {}
    for server in (trusted, other, classical):
        with open(server.root) as fh:
            pem[server] = fh.read()

    def stamp(address: str, server=trusted) -> str:
        raw = server.token(address)
        name = tsa.token_name(address, raw)
        b.files[address][name[64:]] = raw
        return name

    # claims keep these statements apart from the chain cases' ones (same keys, other addresses)
    bind = b.statement({"type": "binding", "classical_key": c2, "pq_key": p2, "claims": {"case": "time server"}},
                       {"classical": "c2", "pq": "p2"})
    b.pend(bind)
    sign = b.statement({"type": "countersign", "signer": bind, "items": [file_item(app)]}, {"signer": "p2"})
    b.pend(sign)
    bind_token = stamp(bind)
    stamp(sign)
    pair = b.bundle([bind, sign])
    write_case("25-tsa-provisional", "A binding and its countersignature wait for Bitcoin; each carries an ML-DSA-65 "
               "token from a time server the verifier trusts, and nothing else names the binding: both are "
               "provisional.", pair, {"overall": "provisional", "countersigns": {sign: "provisional"},
                                     "subjects": ["provisional"]},
               chain=b.chain, subjects=[subject], trust_tsa=[pem[trusted]])
    write_case("26-tsa-not-trusted", "The same bundle, but the verifier trusts no time server: tokens change "
               "nothing.", pair, {"overall": P, "countersigns": {sign: P}, "subjects": [P]}, chain=b.chain,
               subjects=[subject])
    write_case("27-tsa-other-root", "The same bundle; the verifier trusts only another time server's root.", pair,
               {"overall": P, "countersigns": {sign: P}, "subjects": [P]}, chain=b.chain, subjects=[subject],
               trust_tsa=[pem[other]])

    raw = b.files[bind][bind_token[64:]]
    signed = tsa.parse_token(raw).tst_info
    tampered = flip(raw, raw.find(signed) + len(signed) - 1)  # the last byte of the signed nonce
    write_case("28-tsa-tampered-token", "The binding's token has one changed byte in its signed content (and a file "
               "name matching the changed bytes): its signature fails, so it is ignored and the binding stays "
               "pending, never refuted.",
               b.bundle([bind], drop=((bind, bind_token[64:]),), replace={tsa.token_name(bind, tampered): tampered}),
               {"overall": P, "countersigns": {}, "subjects": []}, chain=b.chain, trust_tsa=[pem[trusted]])

    ecdsa = tsa.token_of_response(classical.post("", tsa.build_request(bytes.fromhex(bind), 1)))
    write_case("29-tsa-classical-token", "The binding's only token is signed with ECDSA by a time server whose root "
               "the verifier lists: classical signatures and certificates never count.",
               b.bundle([bind], drop=((bind, bind_token[64:]),), replace={tsa.token_name(bind, ecdsa): ecdsa}),
               {"overall": P, "countersigns": {}, "subjects": []}, chain=b.chain,
               trust_tsa=[pem[classical], pem[trusted]])

    rival = b.statement({"type": "binding", "classical_key": c2, "pq_key": p3, "claims": {"case": "time server"}},
                        {"classical": "c2", "pq": "p3"})
    b.pend(rival)
    stamp(rival)
    write_case("30-tsa-conflicting-bindings", "Two bindings of the same classical key wait for Bitcoin, both with "
               "trusted tokens: which one is earliest only Bitcoin decides, so the chain stays pending.",
               b.bundle([bind, rival]), {"overall": P, "countersigns": {}, "subjects": []}, chain=b.chain,
               trust_tsa=[pem[trusted]])

    root = b.statement({"type": "binding", "classical_key": c1, "pq_key": p1, "claims": {"case": "time server"}},
                       {"classical": "c1", "pq": "p1"})
    b.anchor(root, 900700)
    stamp(root)
    anchored_sign = b.statement({"type": "countersign", "signer": root, "items": [file_item(app)]}, {"signer": "p1"})
    b.anchor(anchored_sign, 900710)
    stamp(anchored_sign)
    write_case("31-tsa-anchored-stays-verified", "Binding and countersignature are in Bitcoin and carry trusted "
               "tokens: Bitcoin decides, the tokens are extra evidence.", b.bundle([root, anchored_sign]),
               {"overall": V, "countersigns": {anchored_sign: V}, "subjects": [V]}, chain=b.chain,
               subjects=[subject], trust_tsa=[pem[trusted]])

    later = b.statement({"type": "countersign", "signer": root, "items": [file_item(b"release v1.1\n")]},
                        {"signer": "p1"})
    b.pend(later)
    stamp(later)
    write_case("32-tsa-countersign-provisional", "The binding is in Bitcoin; a later countersignature waits for it "
               "with a trusted token: provisional.", b.bundle([root, later]),
               {"overall": "provisional", "countersigns": {later: "provisional"}, "subjects": []}, chain=b.chain,
               trust_tsa=[pem[trusted]])

    rotation = b.statement({"type": "rotation", "predecessor": root, "pq_key": p3}, {"predecessor": "p1", "self": "p3"})
    b.pend(rotation)
    stamp(rotation)
    write_case("33-tsa-rotation-stays-pending", "A rotation and a countersignature by the old key wait for Bitcoin, "
               "both with trusted tokens: their order decides the countersignature, so neither is provisional.",
               b.bundle([root, rotation, later]), {"overall": P, "countersigns": {later: P}, "subjects": []},
               chain=b.chain, trust_tsa=[pem[trusted]])


def main() -> None:
    shutil.rmtree(OUT, ignore_errors=True)
    os.makedirs(OUT)
    with tempfile.TemporaryDirectory() as tmp:
        builder = Builder(tmp)
        chain_cases(builder)
        tsa_cases(builder)
    offline_cases()
    print(f"wrote {len(os.listdir(OUT))} cases to {os.path.relpath(OUT, ROOT)}")


if __name__ == "__main__":
    main()
