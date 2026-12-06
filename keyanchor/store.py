"""On-disk layout: <root>/statements/<content-address>.json, .<role>.sig, .ots."""
from __future__ import annotations

import base64
import binascii
import json
import os
import re
from dataclasses import dataclass, field
from typing import Callable, Dict, List, Optional

from .canon import CanonError, canonical, content_address, parse_canonical
from .ssh import SshError, parse_public_key

SCHEMA = "keyanchor/v1"
TYPES = ("binding", "rotation", "revocation", "countersign")
# Roles whose signatures each statement type must carry.
ROLES = {
    "binding": ("classical", "pq"),
    "rotation": ("predecessor", "self"),
    "revocation": ("authority",),
    "countersign": ("signer",),
}


def namespace(statement_type: str) -> str:
    return f"keyanchor-v1-{statement_type}"


_ADDRESS = re.compile(r"^[0-9a-f]{64}$")


def _is_str(value: object) -> bool:
    return isinstance(value, str)


def _is_int(value: object) -> bool:
    return isinstance(value, int)


def _is_address(value: object) -> bool:
    return isinstance(value, str) and bool(_ADDRESS.match(value))


def _is_key(value: object) -> bool:
    """A public key in the normalized 'type base64' form the CLI writes (chains are keyed by it)."""
    if not isinstance(value, str):
        return False
    try:
        return parse_public_key(value) == value
    except SshError:
        return False


_FIELDS: Dict[str, Dict[str, Callable[[object], bool]]] = {
    "binding": {"created_at": _is_int, "classical_key": _is_key, "pq_key": _is_key},
    "rotation": {"created_at": _is_int, "predecessor": _is_address, "pq_key": _is_key},
    "revocation": {"created_at": _is_int, "revokes": _is_address, "reason": _is_str},
    "countersign": {"created_at": _is_int, "signer": _is_address, "items": lambda v: bool(v) and isinstance(v, list) and all(isinstance(i, dict) for i in v)},
}
_GITHUB_FIELDS: Dict[str, Callable[[object], bool]] = {
    "user": _is_str, "source": _is_str, "url": _is_str, "fetched_at": _is_int,
    "keys": lambda v: isinstance(v, list) and all(_is_key(k) for k in v),
}


def field_problems(statement: dict) -> List[str]:
    """Shape checks, so verification never meets a field of the wrong type. Assumes a known type."""
    problems: List[str] = []

    def check(where: str, obj: dict, fields: Dict[str, Callable[[object], bool]]) -> None:
        for name, ok in fields.items():
            if name not in obj:
                problems.append(f"missing field {where}{name}")
            elif not ok(obj[name]):
                problems.append(f"malformed field {where}{name}")

    check("", statement, _FIELDS[statement["type"]])
    if statement["type"] == "binding":
        identity = statement.get("identity", {})
        if not isinstance(identity, dict):
            problems.append("malformed field identity")
        elif "github" in identity:
            if isinstance(identity["github"], dict):
                check("identity.github.", identity["github"], _GITHUB_FIELDS)
            else:
                problems.append("malformed field identity.github")
        claims = statement.get("claims", {})
        if not isinstance(claims, dict) or not all(isinstance(v, str) for v in claims.values()):
            problems.append("malformed field claims")
    return problems


@dataclass
class Loaded:
    address: str
    raw: bytes
    statement: dict
    signatures: Dict[str, bytes] = field(default_factory=dict)
    ots: Optional[bytes] = None
    problems: List[str] = field(default_factory=list)

    @property
    def type(self) -> str:
        return str(self.statement.get("type", "?"))


class Store:
    def __init__(self, root: str) -> None:
        self.root = root
        self.dir = os.path.join(root, "statements")

    def _path(self, address: str, suffix: str) -> str:
        return os.path.join(self.dir, address + suffix)

    def write(self, statement: dict, signatures: Dict[str, bytes]) -> str:
        if statement.get("type") not in TYPES:
            raise ValueError(f"unknown statement type {statement.get('type')!r}")
        problems = field_problems(statement)
        if problems:
            raise ValueError("; ".join(problems))
        missing = set(ROLES[statement["type"]]) - set(signatures)
        if missing:
            raise ValueError(f"missing signatures: {sorted(missing)}")
        raw = canonical(statement)
        address = content_address(raw)
        os.makedirs(self.dir, exist_ok=True)
        path = self._path(address, ".json")
        if os.path.exists(path):
            raise FileExistsError(f"statement {address} already exists")
        with open(path, "wb") as fh:
            fh.write(raw)
        for role, sig in signatures.items():
            with open(self._path(address, f".{role}.sig"), "wb") as fh:
                fh.write(sig)
        return address

    def write_ots(self, address: str, data: bytes) -> None:
        tmp = self._path(address, ".ots.tmp")
        with open(tmp, "wb") as fh:
            fh.write(data)
        os.replace(tmp, self._path(address, ".ots"))

    def addresses(self) -> List[str]:
        if not os.path.isdir(self.dir):
            return []
        return sorted(name[:-5] for name in os.listdir(self.dir) if name.endswith(".json"))

    def load(self, address: str) -> Loaded:
        with open(self._path(address, ".json"), "rb") as fh:
            raw = fh.read()
        loaded = Loaded(address=address, raw=raw, statement={})
        if content_address(raw) != address:
            loaded.problems.append("file name does not match SHA-256 of its bytes")
        try:
            loaded.statement = parse_canonical(raw)
        except CanonError as exc:
            loaded.problems.append(str(exc))
            return loaded
        if loaded.statement.get("schema") != SCHEMA:
            loaded.problems.append(f"unknown schema {loaded.statement.get('schema')!r}")
        if loaded.type not in TYPES:
            loaded.problems.append(f"unknown statement type {loaded.type!r}")
            return loaded
        loaded.problems.extend(field_problems(loaded.statement))
        for role in ROLES[loaded.type]:
            path = self._path(address, f".{role}.sig")
            if os.path.exists(path):
                with open(path, "rb") as fh:
                    loaded.signatures[role] = fh.read()
            else:
                loaded.problems.append(f"missing {role} signature")
        ots_path = self._path(address, ".ots")
        if os.path.exists(ots_path):
            with open(ots_path, "rb") as fh:
                loaded.ots = fh.read()
        return loaded

    def load_all(self) -> Dict[str, Loaded]:
        return {address: self.load(address) for address in self.addresses()}


# A release bundle: the whole store in one JSON file, so a downloaded artifact can travel with its proof.
BUNDLE_FORMAT = "keyanchor-bundle/v1"
MAX_BUNDLE = 16 << 20
_BUNDLE_NAME = re.compile(r"[0-9a-f]{64}\.(json|ots|(classical|pq|predecessor|self|authority|signer)\.sig)")


class BundleError(ValueError):
    pass


def make_bundle(store: Store) -> bytes:
    files = {}
    for name in sorted(os.listdir(store.dir)):
        if _BUNDLE_NAME.fullmatch(name):
            with open(os.path.join(store.dir, name), "rb") as fh:
                files[name] = base64.b64encode(fh.read()).decode("ascii")
    return json.dumps({"format": BUNDLE_FORMAT, "files": files}, indent=1, sort_keys=True).encode("ascii") + b"\n"


def unpack_bundle(data: bytes, root: str) -> Store:
    """Write a bundle's files into root/statements. Bundles come from strangers: only exact proof file
    names are accepted (no paths), sizes are capped, and verification still judges every byte."""
    if len(data) > MAX_BUNDLE:
        raise BundleError("bundle larger than 16 MiB")
    try:
        doc = json.loads(data.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise BundleError(f"not a keyanchor bundle: {exc}") from exc
    if not isinstance(doc, dict) or doc.get("format") != BUNDLE_FORMAT or not isinstance(doc.get("files"), dict):
        raise BundleError(f"not a keyanchor bundle (expected format {BUNDLE_FORMAT})")
    store = Store(root)
    os.makedirs(store.dir, exist_ok=True)
    for name, encoded in doc["files"].items():
        if not isinstance(name, str) or not _BUNDLE_NAME.fullmatch(name) or not isinstance(encoded, str):
            raise BundleError(f"unexpected bundle entry {str(name)[:80]!r}")
        try:
            content = base64.b64decode(encoded, validate=True)
        except binascii.Error as exc:
            raise BundleError(f"bundle entry {name} is not base64") from exc
        with open(os.path.join(store.dir, name), "wb") as fh:
            fh.write(content)
    return store
