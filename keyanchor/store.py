"""On-disk layout: <root>/statements/<content-address>.json, .<role>.sig, .ots, .<token id>.tsr."""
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
from .tsa import MAX_TOKEN, TOKEN_NAME, token_name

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
_FORGE_FIELDS: Dict[str, Callable[[object], bool]] = {
    "host": _is_str, "user": _is_str, "url": _is_str, "fetched_at": _is_int,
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
        else:
            for name, fields in (("github", _GITHUB_FIELDS), ("forge", _FORGE_FIELDS)):
                if name not in identity:
                    continue
                if isinstance(identity[name], dict):
                    check(f"identity.{name}.", identity[name], fields)
                else:
                    problems.append(f"malformed field identity.{name}")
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
    tokens: Dict[str, bytes] = field(default_factory=dict)  # file name -> RFC 3161 time-stamp token (SPEC §5.2)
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

    def write_token(self, address: str, data: bytes) -> str:
        """Store a time-stamp token next to its statement; named by its own SHA-256, so it is never overwritten."""
        name = token_name(address, data)
        path = os.path.join(self.dir, name)
        if not os.path.exists(path):
            with open(path + ".tmp", "wb") as fh:
                fh.write(data)
            os.replace(path + ".tmp", path)
        return name

    def addresses(self) -> List[str]:
        if not os.path.isdir(self.dir):
            return []
        return sorted(name[:-5] for name in os.listdir(self.dir) if name.endswith(".json"))

    def load(self, address: str, token_names: Optional[List[str]] = None) -> Loaded:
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
        if token_names is None:
            token_names = [n for n in os.listdir(self.dir) if n.startswith(address) and TOKEN_NAME.fullmatch(n)]
        for name in token_names:
            path = os.path.join(self.dir, name)
            if not os.path.isfile(path):  # a folder named like a token is no token
                continue
            with open(path, "rb") as fh:
                loaded.tokens[name] = fh.read(MAX_TOKEN + 1)  # never read a planted large file whole
        return loaded

    def load_all(self) -> Dict[str, Loaded]:
        tokens: Dict[str, List[str]] = {}
        for name in os.listdir(self.dir) if os.path.isdir(self.dir) else ():
            if TOKEN_NAME.fullmatch(name):
                tokens.setdefault(name[:64], []).append(name)
        return {address: self.load(address, sorted(tokens.get(address, []))) for address in self.addresses()}

    @property
    def headers_dir(self) -> str:
        return os.path.join(self.root, "headers")

    def header(self, height: int) -> Optional[bytes]:
        """The stored 80-byte header of the block at `height` (for offline checks), or None."""
        path = os.path.join(self.headers_dir, f"{height}.hdr")
        if not os.path.isfile(path):
            return None
        with open(path, "rb") as fh:
            return fh.read(HEADER_READ_LIMIT)

    def write_header(self, height: int, raw: bytes) -> None:
        os.makedirs(self.headers_dir, exist_ok=True)
        path = os.path.join(self.headers_dir, f"{height}.hdr")
        with open(path + ".tmp", "wb") as fh:
            fh.write(raw)
        os.replace(path + ".tmp", path)

    def header_names(self) -> List[str]:
        if not os.path.isdir(self.headers_dir):
            return []
        return sorted(name for name in os.listdir(self.headers_dir) if _HEADER_NAME.fullmatch(name))


HEADER_READ_LIMIT = 1024  # a real header is 80 bytes; never read a planted large file whole

# A release bundle: the whole store in one JSON file, so a downloaded artifact can travel with its proof.
# v2 adds the anchoring blocks' headers (offline proof-of-work checks), v3 time-stamp tokens; each is written only
# when there are such files, so other stores stay readable by older verifiers.
BUNDLE_FORMAT = "keyanchor-bundle/v1"
BUNDLE_FORMAT_V2 = "keyanchor-bundle/v2"
BUNDLE_FORMAT_V3 = "keyanchor-bundle/v3"
MAX_BUNDLE = 16 << 20
_BUNDLE_NAME = re.compile(r"[0-9a-f]{64}\.(json|ots|(classical|pq|predecessor|self|authority|signer)\.sig)")
_HEADER_NAME = re.compile(r"(0|[1-9][0-9]{0,7})\.hdr")


class BundleError(ValueError):
    pass


def make_bundle(store: Store, with_headers: bool = True, with_tokens: bool = True) -> bytes:
    files = {}
    tokens = False
    for name in sorted(os.listdir(store.dir)):
        token = with_tokens and bool(TOKEN_NAME.fullmatch(name))
        if (token or _BUNDLE_NAME.fullmatch(name)) and os.path.isfile(os.path.join(store.dir, name)):
            tokens = tokens or token  # a folder named like a proof file is none (as Store.load)
            with open(os.path.join(store.dir, name), "rb") as fh:
                files[name] = base64.b64encode(fh.read()).decode("ascii")
    names = store.header_names() if with_headers else []
    for name in names:
        with open(os.path.join(store.headers_dir, name), "rb") as fh:
            files[name] = base64.b64encode(fh.read()).decode("ascii")
    doc = {"format": BUNDLE_FORMAT_V3 if tokens else BUNDLE_FORMAT_V2 if names else BUNDLE_FORMAT, "files": files}
    return json.dumps(doc, indent=1, sort_keys=True).encode("ascii") + b"\n"


BUNDLE_FILE = "bundle.json"


def write_bundle(store: Store) -> bool:
    """(Re)write <store>/bundle.json: the whole store as one bundle (§8), so a host that serves only plain files
    serves the proof in one request. A convenience copy: verifying the store never reads it. Written only when its
    content changes, so an unchanged store leaves no diff; never for a store without statements. True: written."""
    if not store.addresses():
        return False
    data = make_bundle(store)
    path = os.path.join(store.root, BUNDLE_FILE)
    try:
        with open(path, "rb") as fh:
            if fh.read(len(data) + 1) == data:
                return False
    except FileNotFoundError:
        pass
    with open(path + ".tmp", "wb") as fh:
        fh.write(data)
    os.replace(path + ".tmp", path)
    return True


def unpack_bundle(data: bytes, root: str) -> Store:
    """Write a bundle's files into root/statements (and root/headers for v2 and v3). Bundles come from strangers:
    only exact proof file names are accepted (no paths), sizes are capped, and verification still judges
    every byte."""
    if len(data) > MAX_BUNDLE:
        raise BundleError("bundle larger than 16 MiB")
    try:
        doc = json.loads(data.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise BundleError(f"not a keyanchor bundle: {exc}") from exc
    formats = (BUNDLE_FORMAT, BUNDLE_FORMAT_V2, BUNDLE_FORMAT_V3)
    if not isinstance(doc, dict) or doc.get("format") not in formats or not isinstance(doc.get("files"), dict):
        raise BundleError(f"not a keyanchor bundle (expected format {', '.join(formats)})")
    headers = doc["format"] in (BUNDLE_FORMAT_V2, BUNDLE_FORMAT_V3)
    tokens = doc["format"] == BUNDLE_FORMAT_V3
    store = Store(root)
    os.makedirs(store.dir, exist_ok=True)
    for name, encoded in doc["files"].items():
        is_header = headers and isinstance(name, str) and bool(_HEADER_NAME.fullmatch(name))
        is_token = tokens and isinstance(name, str) and bool(TOKEN_NAME.fullmatch(name))
        if not isinstance(name, str) or not (is_header or is_token or _BUNDLE_NAME.fullmatch(name)) \
                or not isinstance(encoded, str):
            raise BundleError(f"unexpected bundle entry {str(name)[:80]!r}")
        try:
            content = base64.b64decode(encoded, validate=True)
        except binascii.Error as exc:
            raise BundleError(f"bundle entry {name} is not base64") from exc
        folder = store.headers_dir if is_header else store.dir
        os.makedirs(folder, exist_ok=True)
        with open(os.path.join(folder, name), "wb") as fh:
            fh.write(content)
    return store
