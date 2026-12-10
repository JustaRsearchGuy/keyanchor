"""OpenTimestamps proofs, stdlib only: parse, serialize, stamp, upgrade, verify against Bitcoin.

Format follows python-opentimestamps (detached `.ots` files, SHA-256 file digest). A fresh stamp holds only
calendar promises (pending attestations); `upgrade` must run hours later to fetch the Bitcoin path, or the
proof dies with the calendar.
"""
from __future__ import annotations

import errno
import fnmatch
import hashlib
import json
import os
import re
import socket
import ssl
import time
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import urlsplit
from dataclasses import dataclass
from typing import Callable, Dict, Iterator, List, Optional, Sequence, Set, Tuple

from . import __version__, headers

HEADER_MAGIC = b"\x00OpenTimestamps\x00\x00Proof\x00\xbf\x89\xe2\xe8\x84\xe8\x92\x94"
FILE_VERSION = 1
TAG_PENDING = bytes.fromhex("83dfe30d2ef90c8e")
TAG_BITCOIN = bytes.fromhex("0588960d73d71901")

OP_SHA1 = 0x02
OP_RIPEMD160 = 0x03
OP_SHA256 = 0x08
OP_KECCAK256 = 0x67
OP_APPEND = 0xF0
OP_PREPEND = 0xF1
OP_REVERSE = 0xF2
OP_HEXLIFY = 0xF3
BINARY_OPS = frozenset({OP_APPEND, OP_PREPEND})
UNARY_OPS = frozenset({OP_SHA1, OP_RIPEMD160, OP_SHA256, OP_KECCAK256, OP_REVERSE, OP_HEXLIFY})

MAX_MSG = 4096
MAX_PAYLOAD = 8192
MAX_DEPTH = 256
MAX_RESPONSE = 1 << 20

DEFAULT_CALENDARS: Tuple[str, ...] = (
    "https://a.pool.opentimestamps.org",
    "https://b.pool.opentimestamps.org",
    "https://a.pool.eternitywall.com",
    "https://ots.btc.catallaxy.com",
)
# Pending attestations name backend calendars (e.g. bob.btc.calendar.opentimestamps.org), not the pool
# URLs above; upgrade only contacts hosts matching these patterns (same set as the official client), plus the
# calendar servers the user names (`--calendar`), so a proof can never make keyanchor fetch arbitrary URLs.
CALENDAR_HOST_PATTERNS: Tuple[str, ...] = (
    "*.calendar.opentimestamps.org",
    "*.calendar.eternitywall.com",
    "*.calendar.catallaxy.com",
)
DEFAULT_EXPLORER = "https://blockstream.info/api"
# Independent operators; online verification needs both to report the same block (roadmap item 14).
DEFAULT_EXPLORERS = (DEFAULT_EXPLORER, "https://mempool.space/api")
USER_AGENT = f"keyanchor/{__version__}"
_URI_RE = re.compile(r"^https://[A-Za-z0-9.\-]+(:[0-9]+)?(/[A-Za-z0-9._\-/]*)?$")
# A calendar server on this machine (a test server, or otsd before its reverse proxy) may use plain HTTP.
LOOPBACK = ("localhost", "127.0.0.1", "::1")
_LOCAL_URI_RE = re.compile(r"^http://(localhost|127\.0\.0\.1|\[::1\])(:[0-9]+)?(/[A-Za-z0-9._\-/]*)?$")

Op = Tuple[int, Optional[bytes]]
Post = Callable[[str, bytes], Optional[bytes]]
Get = Callable[[str], Optional[bytes]]
BlockLookup = Callable[[int], Tuple[bytes, int]]
HeaderSource = Callable[[int], Optional[bytes]]  # height -> stored 80-byte block header, or None


class OtsError(Exception):
    pass


class TlsError(OtsError):
    """A TLS handshake failed (not a certificate problem): retrying the same Python never helps."""

    def __init__(self, url: str, detail: object) -> None:
        super().__init__(f"{url}: TLS handshake failed: {detail}")
        self.host = urlsplit(url).hostname or url


class CalendarsFailed(OtsError):
    """Too few calendars answered a stamp; `errors` holds each failure."""

    def __init__(self, message: str, errors: List[OtsError]) -> None:
        super().__init__(message)
        self.errors = errors


class Reader:
    def __init__(self, data: bytes) -> None:
        self.data = data
        self.pos = 0

    def byte(self) -> int:
        if self.pos >= len(self.data):
            raise OtsError("truncated proof")
        value = self.data[self.pos]
        self.pos += 1
        return value

    def take(self, n: int) -> bytes:
        if self.pos + n > len(self.data):
            raise OtsError("truncated proof")
        value = self.data[self.pos : self.pos + n]
        self.pos += n
        return value

    def varuint(self) -> int:
        value = 0
        shift = 0
        while True:
            b = self.byte()
            value |= (b & 0x7F) << shift
            if not b & 0x80:
                return value
            shift += 7
            if shift > 63:
                raise OtsError("varuint too long")

    def varbytes(self, max_len: int) -> bytes:
        n = self.varuint()
        if n > max_len:
            raise OtsError(f"field longer than {max_len} bytes")
        return self.take(n)

    def at_end(self) -> bool:
        return self.pos == len(self.data)


def varuint(n: int) -> bytes:
    out = bytearray()
    while True:
        b = n & 0x7F
        n >>= 7
        if n:
            out.append(b | 0x80)
        else:
            out.append(b)
            return bytes(out)


def varbytes(b: bytes) -> bytes:
    return varuint(len(b)) + b


def apply_op(op: Op, msg: bytes) -> bytes:
    tag, arg = op
    if tag == OP_SHA256:
        result = hashlib.sha256(msg).digest()
    elif tag == OP_SHA1:
        result = hashlib.sha1(msg).digest()
    elif tag == OP_RIPEMD160:
        try:
            result = hashlib.new("ripemd160", msg).digest()
        except ValueError as exc:
            raise OtsError("ripemd160 unavailable in this Python build") from exc
    elif tag == OP_KECCAK256:
        raise OtsError("keccak256 operations are not supported")
    elif tag == OP_APPEND:
        result = msg + (arg or b"")
    elif tag == OP_PREPEND:
        result = (arg or b"") + msg
    elif tag == OP_REVERSE:
        result = msg[::-1]
    elif tag == OP_HEXLIFY:
        result = msg.hex().encode("ascii")
    else:
        raise OtsError(f"unknown operation 0x{tag:02x}")
    if len(result) > MAX_MSG:
        raise OtsError("operation result too long")
    return result


@dataclass(frozen=True)
class Attestation:
    tag: bytes
    payload: bytes

    @staticmethod
    def pending(uri: str) -> "Attestation":
        return Attestation(TAG_PENDING, varbytes(uri.encode("ascii")))

    @staticmethod
    def bitcoin(height: int) -> "Attestation":
        return Attestation(TAG_BITCOIN, varuint(height))

    def uri(self) -> str:
        uri = Reader(self.payload).varbytes(1000).decode("ascii", "replace")
        if not (_URI_RE.match(uri) or _LOCAL_URI_RE.match(uri)):
            raise OtsError(f"calendar URI not allowed: {uri!r}")
        return uri

    def height(self) -> int:
        return Reader(self.payload).varuint()


class Timestamp:
    def __init__(self, msg: bytes) -> None:
        self.msg = msg
        self.attestations: List[Attestation] = []
        self.ops: List[Tuple[Op, "Timestamp"]] = []

    def add_op(self, op: Op) -> "Timestamp":
        for existing, child in self.ops:
            if existing == op:
                return child
        child = Timestamp(apply_op(op, self.msg))
        self.ops.append((op, child))
        return child

    def merge(self, other: "Timestamp") -> None:
        if other.msg != self.msg:
            raise OtsError("cannot merge timestamps for different messages")
        for attestation in other.attestations:
            if attestation not in self.attestations:
                self.attestations.append(attestation)
        for op, child in other.ops:
            self.add_op(op).merge(child)

    def walk(self) -> Iterator["Timestamp"]:
        yield self
        for _, child in self.ops:
            yield from child.walk()

    def all_attestations(self) -> Iterator[Tuple[bytes, Attestation]]:
        for node in self.walk():
            for attestation in node.attestations:
                yield node.msg, attestation


def read_timestamp(reader: Reader, msg: bytes, depth: int = 0) -> Timestamp:
    if depth > MAX_DEPTH:
        raise OtsError("proof nested too deeply")
    ts = Timestamp(msg)

    def item(tag: int) -> None:
        if tag == 0x00:
            ts.attestations.append(Attestation(reader.take(8), reader.varbytes(MAX_PAYLOAD)))
            return
        if tag in BINARY_OPS:
            op: Op = (tag, reader.varbytes(MAX_MSG))
        elif tag in UNARY_OPS:
            op = (tag, None)
        else:
            raise OtsError(f"unknown operation 0x{tag:02x}")
        ts.ops.append((op, read_timestamp(reader, apply_op(op, msg), depth + 1)))

    tag = reader.byte()
    while tag == 0xFF:
        item(reader.byte())
        tag = reader.byte()
    item(tag)
    return ts


def write_timestamp(ts: Timestamp) -> bytes:
    items = [b"\x00" + a.tag + varbytes(a.payload) for a in sorted(ts.attestations, key=lambda a: (a.tag, a.payload))]
    for (tag, arg), child in ts.ops:
        encoded_arg = varbytes(arg or b"") if tag in BINARY_OPS else b""
        items.append(bytes([tag]) + encoded_arg + write_timestamp(child))
    if not items:
        raise OtsError("timestamp has no attestations or operations")
    return b"".join(b"\xff" + item for item in items[:-1]) + items[-1]


def write_detached(ts: Timestamp) -> bytes:
    if len(ts.msg) != 32:
        raise OtsError("detached proofs cover a 32-byte SHA-256 digest")
    return HEADER_MAGIC + varuint(FILE_VERSION) + bytes([OP_SHA256]) + ts.msg + write_timestamp(ts)


def read_detached(data: bytes) -> Timestamp:
    reader = Reader(data)
    if reader.take(len(HEADER_MAGIC)) != HEADER_MAGIC:
        raise OtsError("not an OpenTimestamps proof")
    if reader.varuint() != FILE_VERSION:
        raise OtsError("unsupported proof version")
    if reader.byte() != OP_SHA256:
        raise OtsError("only SHA-256 file digests are supported")
    ts = read_timestamp(reader, reader.take(32))
    if not reader.at_end():
        raise OtsError("trailing bytes after proof")
    return ts


# Public explorers and calendars rate-limit shared machines (CI runners) and have brief outages: a GET that
# fails with 429, a 5xx or a network error is tried again after these pauses before it counts as a failure.
RETRY_DELAYS = (2.0, 6.0)
MAX_RETRY_AFTER = 30.0
_sleep = time.sleep  # tests replace it
# Hosts that could not be reached at all (no route, no DNS, timed out) after all retries, in this run. Later
# requests to them fail at once instead of retrying again: without a network, verifying a long history would
# otherwise wait out every retry of every request (a CI runner once took 49 minutes to say "unverifiable").
_unreachable: Set[str] = set()
_NO_ROUTE = {errno.ENETUNREACH, errno.EHOSTUNREACH, errno.ETIMEDOUT}


def _no_route(exc: BaseException) -> bool:
    reason = getattr(exc, "reason", exc)
    return (isinstance(reason, (socket.gaierror, socket.timeout, TimeoutError))
            or (isinstance(reason, OSError) and reason.errno in _NO_ROUTE))


def _retry_after(exc: urllib.error.HTTPError, default: float) -> float:
    value = exc.headers.get("Retry-After") if exc.headers else None
    return min(float(value), MAX_RETRY_AFTER) if value and value.strip().isdigit() else default


def _http(method: str, url: str, body: Optional[bytes] = None, accept: str = "application/vnd.opentimestamps.v1") -> Optional[bytes]:
    parts = urlsplit(url)
    local = parts.scheme == "http" and parts.hostname in LOOPBACK
    if parts.scheme != "https" and not local:
        raise OtsError(f"refusing non-HTTPS URL {url}")
    if parts.hostname in _unreachable:
        raise OtsError(f"{url}: {parts.hostname} was unreachable earlier in this run")
    request = urllib.request.Request(url, data=body, method=method, headers={"Accept": accept, "User-Agent": USER_AGENT})
    delays = RETRY_DELAYS if method == "GET" else ()  # a POST (stamping) is never sent twice
    for attempt in range(len(delays) + 1):
        try:
            with urllib.request.urlopen(request, timeout=20) as response:
                data = response.read(MAX_RESPONSE + 1)
            break
        except urllib.error.HTTPError as exc:
            if exc.code == 404:
                return None
            if attempt == len(delays) or not (exc.code == 429 or exc.code >= 500):
                raise OtsError(f"{url}: HTTP {exc.code}") from exc
            _sleep(_retry_after(exc, delays[attempt]))
        except (urllib.error.URLError, OSError) as exc:
            # A TLS protocol failure (a plain SSLError: an alert such as "handshake failure") repeats on every
            # try with this Python; certificate errors, timeouts and dropped connections keep the retries.
            if type(getattr(exc, "reason", exc)) is ssl.SSLError:
                raise TlsError(url, getattr(exc, "reason", exc)) from exc
            if attempt == len(delays):
                if _no_route(exc) and parts.hostname:
                    _unreachable.add(parts.hostname)
                raise OtsError(f"{url}: {exc}") from exc
            _sleep(delays[attempt])
    if len(data) > MAX_RESPONSE:
        raise OtsError(f"{url}: response too large")
    return data


def http_post(url: str, body: bytes) -> Optional[bytes]:
    return _http("POST", url, body)


def http_get(url: str) -> Optional[bytes]:
    return _http("GET", url)


def calendar_url(url: str) -> str:
    """A calendar server URL the user named: HTTPS, or plain HTTP to this machine. Without a trailing slash."""
    url = url.strip().rstrip("/")
    try:
        parts = urlsplit(url)
        usable = bool(parts.hostname) and parts.port != 0 and not (parts.username or parts.password or parts.query
                                                                    or parts.fragment) \
            and (parts.scheme == "https" or (parts.scheme == "http" and parts.hostname in LOOPBACK))
    except ValueError:  # unbalanced IPv6 brackets, a port that is no number in range
        usable = False
    if not usable:
        raise OtsError(f"not a calendar server URL: {url!r} (give https://HOST, or http://localhost:PORT for a "
                       "server on this machine)")
    return url


def _origin(url: str) -> Tuple[str, str, int]:
    """(scheme, host, port); a URL from a proof may be garbled (port 99999, broken brackets): OtsError, never a crash."""
    try:
        parts = urlsplit(url)
        return parts.scheme, (parts.hostname or ""), parts.port or (443 if parts.scheme == "https" else 80)
    except ValueError as exc:
        raise OtsError(f"malformed calendar URL {url[:80]!r}: {exc}") from exc


def stamp(digest: bytes, calendars: Sequence[str] = DEFAULT_CALENDARS, post: Post = http_post,
          min_ok: int = 2) -> Tuple[Timestamp, List[OtsError]]:
    """Submit a blinded commitment to all calendars at once. Returns the proof and per-calendar errors.

    Every answer is kept (more calendars, a sturdier proof) and merged in the calendars' order, so the proof's
    bytes do not depend on which calendar answered first. Each request keeps its own 20 s timeout."""
    root = Timestamp(digest)
    commitment = root.add_op((OP_APPEND, os.urandom(16))).add_op((OP_SHA256, None))
    urls = [calendar.rstrip("/") for calendar in calendars]

    def ask(url: str) -> Timestamp:
        body = post(url + "/digest", commitment.msg)
        if not body:
            raise OtsError(f"{url}: empty response")
        reader = Reader(body)
        answer = read_timestamp(reader, commitment.msg)
        if not reader.at_end():
            raise OtsError(f"{url}: trailing bytes in calendar response")
        return answer

    errors: List[OtsError] = []
    ok = 0
    with ThreadPoolExecutor(max_workers=len(urls)) as pool:
        for future in [pool.submit(ask, url) for url in urls]:
            try:
                commitment.merge(future.result())
                ok += 1
            except OtsError as exc:
                errors.append(exc)
    if ok < min_ok:
        raise CalendarsFailed(f"only {ok} calendar(s) answered, need {min_ok}: " + "; ".join(map(str, errors)), errors)
    return root, errors


def upgrade(ts: Timestamp, get: Get = http_get, allowed_hosts: Sequence[str] = CALENDAR_HOST_PATTERNS,
            calendars: Sequence[str] = ()) -> Tuple[int, List[OtsError]]:
    """Replace pending attestations with complete Bitcoin paths where calendars have them.

    Only calendars on HTTPS hosts matching allowed_hosts are contacted, plus `calendars` (servers the user named,
    matched exactly by scheme, host and port). Returns (upgraded count, per-calendar errors). One unreachable or
    misbehaving calendar never blocks the others: proofs usually carry several pending attestations.
    """
    named = {_origin(url) for url in calendars}
    upgraded = 0
    errors: List[OtsError] = []
    for node in list(ts.walk()):
        for attestation in list(node.attestations):
            if attestation.tag != TAG_PENDING:
                continue
            try:
                uri = attestation.uri().rstrip("/")
                origin = _origin(uri)
                listed = origin[0] == "https" and any(fnmatch.fnmatchcase(origin[1], pattern)
                                                      for pattern in allowed_hosts)
                if not listed and origin not in named:
                    raise OtsError(f"calendar not in allow-list: {uri}")
                body = get(f"{uri}/timestamp/{node.msg.hex()}")
                if body is None:
                    continue
                reader = Reader(body)
                answer = read_timestamp(reader, node.msg)
                if not reader.at_end():
                    raise OtsError(f"{uri}: trailing bytes in calendar response")
            except OtsError as exc:
                errors.append(exc)
                continue
            if any(a.tag == TAG_BITCOIN for _, a in answer.all_attestations()):
                node.merge(answer)
                node.attestations.remove(attestation)
                upgraded += 1
    return upgraded, errors


def tls_skipped(errors: Sequence[OtsError]) -> List[str]:
    """Calendar hosts lost to a failed TLS handshake when this Python is built on LibreSSL (Apple's
    /usr/bin/python3), which cannot speak TLS 1.3; empty elsewhere."""
    if not ssl.OPENSSL_VERSION.startswith("LibreSSL"):
        return []
    return sorted({error.host for error in errors if isinstance(error, TlsError)})


def _block_hash_at(base: str, height: int) -> str:
    raw = _http("GET", f"{base}/block-height/{height}", accept="text/plain") or b""
    block_hash = raw.decode("ascii", "replace").strip()
    if not re.fullmatch(r"[0-9a-f]{64}", block_hash):
        raise OtsError(f"explorer returned no block hash for height {height}")
    return block_hash


def esplora_lookup(base: str = DEFAULT_EXPLORER) -> BlockLookup:
    """Merkle root and time of the block at a height. Explorers are untrusted input: any malformed answer is an
    OtsError (unverifiable), never a crash that a CI job would read as a failed check."""
    seen: Dict[int, Tuple[bytes, int]] = {}  # one proof often has several attestations for the same block

    def lookup(height: int) -> Tuple[bytes, int]:
        if height in seen:
            return seen[height]
        block_hash = _block_hash_at(base, height)
        try:
            block = json.loads((_http("GET", f"{base}/block/{block_hash}", accept="application/json") or b"{}")
                               .decode("utf-8"))
            root, block_time = block["merkle_root"], block["timestamp"]
            if not isinstance(root, str) or not isinstance(block_time, int) or len(root) != 64:
                raise ValueError("unexpected field types")
            seen[height] = (bytes.fromhex(root)[::-1], block_time)
        except (ValueError, KeyError, TypeError) as exc:  # JSON, UTF-8 and hex errors are ValueErrors
            raise OtsError(f"explorer returned an unusable answer for block {height}: {exc}") from None
        return seen[height]

    return lookup


def agreeing(lookups: Sequence[Tuple[str, BlockLookup]]) -> BlockLookup:
    """One lookup over several explorers that must all answer, and answer alike: a single lying or broken
    explorer can then make a check unverifiable, never make a false anchor look valid."""
    def lookup(height: int) -> Tuple[bytes, int]:
        answers = []
        for name, single in lookups:
            try:
                answers.append(single(height))
            except (OtsError, KeyError, ValueError, TypeError) as exc:
                raise OtsError(f"{name}: {exc}") from None
        if len({root for root, _ in answers}) > 1:
            raise OtsError(f"block explorers disagree about block {height}")
        return answers[0]

    return lookup


def esplora_header(base: str = DEFAULT_EXPLORER) -> HeaderSource:
    """The 80-byte header of the block at a height; it must hash to the block hash the explorer names."""
    def header(height: int) -> Optional[bytes]:
        block_hash = _block_hash_at(base, height)
        try:
            raw = bytes.fromhex((_http("GET", f"{base}/block/{block_hash}/header", accept="text/plain") or b"")
                                .decode("ascii"))
        except ValueError:  # not ASCII, not hex
            raise OtsError(f"explorer returned no header for block {height}") from None
        if headers.block_hash(raw)[::-1].hex() != block_hash:
            raise OtsError(f"explorer's header for block {height} does not hash to its block hash")
        return raw

    return header


@dataclass
class AnchorResult:
    status: str  # anchored | pending | missing | unstamped | refuted | unverifiable
    time: Optional[int] = None  # block header time: display only, not monotonic across blocks
    height: Optional[int] = None  # block height: the only sound order between anchors
    detail: str = ""
    offline: bool = False  # anchored by stored headers' proof-of-work, not confirmed by a block explorer


def check_anchor(ts: Timestamp, lookup: Optional[BlockLookup], header: Optional[HeaderSource] = None) -> AnchorResult:
    """Earliest Bitcoin block proven for the digest. lookup=None means offline; then stored headers
    (header(height) -> 80 bytes or None) can still prove it by proof-of-work."""
    try:
        bitcoin = [(msg, a.height()) for msg, a in ts.all_attestations() if a.tag == TAG_BITCOIN]
    except OtsError as exc:  # a garbled block number is a broken proof, not a failed check
        return AnchorResult("refuted", detail=f"proof unreadable: {exc}")
    pending = [a for _, a in ts.all_attestations() if a.tag == TAG_PENDING]
    if not bitcoin:
        if pending:
            return AnchorResult("pending", detail="calendar promise only; run `keyanchor upgrade`")
        return AnchorResult("missing", detail="no attestations")
    for msg, height in bitcoin:
        if len(msg) != 32:
            return AnchorResult("refuted", detail=f"block {height}: attested message is not 32 bytes")
    if lookup is None:
        return _check_offline(bitcoin, header)
    blocks: List[Tuple[int, int]] = []
    for msg, height in bitcoin:
        try:
            merkle_root, block_time = lookup(height)
        except (OtsError, KeyError, ValueError) as exc:
            return AnchorResult("unverifiable", detail=f"block {height}: {exc}")
        if merkle_root != msg:
            return AnchorResult("refuted", detail=f"block {height}: merkle root mismatch")
        blocks.append((height, block_time))
    height, block_time = min(blocks)
    return AnchorResult("anchored", time=block_time, height=height, detail=f"Bitcoin block {height}")


def _check_offline(bitcoin: List[Tuple[bytes, int]], header: Optional[HeaderSource]) -> AnchorResult:
    """Every attested block needs its stored header to pass headers.check; a header that fails proves
    nothing either way (only a block explorer can refute), so the result is then unverifiable."""
    heights = ", ".join(str(h) for _, h in bitcoin)
    if header is None:
        return AnchorResult("unverifiable", detail=f"offline; Bitcoin block(s) {heights} not checked")
    blocks: List[Tuple[int, int]] = []
    notes = set()
    for msg, height in bitcoin:
        raw = header(height)
        if raw is None:
            return AnchorResult("unverifiable", detail=f"offline; Bitcoin block {height} not checked: no stored block "
                                                       "header (`keyanchor upgrade` saves it)")
        ok, note = headers.check(raw, height, msg)
        if not ok:
            return AnchorResult("unverifiable", detail=f"offline; {note}")
        blocks.append((height, headers.time_of(raw)))
        notes.update([note] if note else [])
    height, block_time = min(blocks)
    detail = f"Bitcoin block {height} · proof-of-work checked offline" + (f" ({'; '.join(sorted(notes))})" if notes else "")
    return AnchorResult("anchored", time=block_time, height=height, detail=detail, offline=True)
