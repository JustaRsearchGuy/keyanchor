"""RFC 3161 time-stamp tokens from time servers the user chooses (SPEC §5.2). No crypto of our own.

Stamping asks a time server to sign "this 32-byte statement address existed at time T". keyanchor builds the
request and reads the answer with a small DER reader; it never checks a signature itself. Verifiers who
trust a server's certificate (`verify --trust-tsa`) have the system's OpenSSL >= 3.5 check the token's
signature and certificate chain. Only post-quantum signatures (ML-DSA, SLH-DSA) count: a classical token
could be forged once quantum computers break RSA and ECDSA, exactly when keyanchor matters most. Tokens only
add evidence; Bitcoin alone orders statements.
"""
from __future__ import annotations

import base64
import binascii
import calendar
import functools
import hashlib
import ipaddress
import os
import re
import secrets
import shutil
import subprocess
import tempfile
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from typing import Callable, List, Optional, Sequence, Tuple
from urllib.parse import urlsplit

from .ots import USER_AGENT


class TsaError(Exception):
    pass


SHA256 = "2.16.840.1.101.3.4.2.1"
SIGNED_DATA = "1.2.840.113549.1.7.2"
TST_INFO = "1.2.840.113549.1.9.16.1.4"
_COMMON_NAME, _ORGANIZATION = "2.5.4.3", "2.5.4.10"
_SUBJECT_KEY_ID = "2.5.29.14"
# Pure ML-DSA (RFC 9881) and SLH-DSA (RFC 9909) under NIST's sigAlgs arc 2.16.840.1.101.3.4.3.
POST_QUANTUM = {
    "2.16.840.1.101.3.4.3.17": "ML-DSA-44",
    "2.16.840.1.101.3.4.3.18": "ML-DSA-65",
    "2.16.840.1.101.3.4.3.19": "ML-DSA-87",
    "2.16.840.1.101.3.4.3.20": "SLH-DSA-SHA2-128s",
    "2.16.840.1.101.3.4.3.21": "SLH-DSA-SHA2-128f",
    "2.16.840.1.101.3.4.3.22": "SLH-DSA-SHA2-192s",
    "2.16.840.1.101.3.4.3.23": "SLH-DSA-SHA2-192f",
    "2.16.840.1.101.3.4.3.24": "SLH-DSA-SHA2-256s",
    "2.16.840.1.101.3.4.3.25": "SLH-DSA-SHA2-256f",
    "2.16.840.1.101.3.4.3.26": "SLH-DSA-SHAKE-128s",
    "2.16.840.1.101.3.4.3.27": "SLH-DSA-SHAKE-128f",
    "2.16.840.1.101.3.4.3.28": "SLH-DSA-SHAKE-192s",
    "2.16.840.1.101.3.4.3.29": "SLH-DSA-SHAKE-192f",
    "2.16.840.1.101.3.4.3.30": "SLH-DSA-SHAKE-256s",
    "2.16.840.1.101.3.4.3.31": "SLH-DSA-SHAKE-256f",
}
CLASSICAL = {  # names for messages only; anything not post-quantum is refused
    "1.2.840.113549.1.1.1": "RSA", "1.2.840.113549.1.1.10": "RSA-PSS", "1.2.840.113549.1.1.11": "RSA",
    "1.2.840.113549.1.1.12": "RSA", "1.2.840.113549.1.1.13": "RSA", "1.2.840.10045.2.1": "ECDSA",
    "1.2.840.10045.4.3.2": "ECDSA", "1.2.840.10045.4.3.3": "ECDSA", "1.2.840.10045.4.3.4": "ECDSA",
    "1.3.101.112": "Ed25519", "1.3.101.113": "Ed448",
}
MAX_TOKEN = 256 << 10  # SLH-DSA-256f signs with 49,856 bytes; a token with a few such certificates still fits
MAX_RESPONSE = MAX_TOKEN + (4 << 10)
TIMEOUT = 20
OPENSSL_MIN = (3, 5)  # first OpenSSL with ML-DSA and SLH-DSA
HOMEBREW_OPENSSL = ("/opt/homebrew/opt/openssl@3/bin/openssl", "/usr/local/opt/openssl@3/bin/openssl",
                    "/home/linuxbrew/.linuxbrew/opt/openssl@3/bin/openssl")
TOKEN_NAME = re.compile(r"[0-9a-f]{64}\.[0-9a-f]{16}\.tsr")

# Results of check_token, from the verifier's point of view.
TRUSTED, UNTRUSTED, REJECTED, UNCHECKED = "trusted", "untrusted", "rejected", "unverifiable"


# --- DER: just enough to build a request and read the answer; strict, so odd encodings never slip through ---

@dataclass
class _El:
    tag: int
    data: bytes
    head: int
    start: int
    end: int

    @property
    def body(self) -> bytes:
        return self.data[self.start:self.end]

    @property
    def der(self) -> bytes:
        return self.data[self.head:self.end]

    def children(self) -> List["_El"]:
        if not self.tag & 0x20:
            raise TsaError(f"DER tag 0x{self.tag:02x} is not constructed")
        out, pos = [], self.start
        while pos < self.end:
            child = _element(self.data, pos, self.end)
            out.append(child)
            pos = child.end
        return out


def _element(data: bytes, pos: int, end: int) -> _El:
    """One DER element at pos: definite, minimal lengths and single-byte tags only."""
    if pos + 2 > end:
        raise TsaError("truncated DER")
    tag, first = data[pos], data[pos + 1]
    if tag & 0x1F == 0x1F:
        raise TsaError("unsupported DER tag")
    start = pos + 2
    if first < 0x80:
        length = first
    else:
        n = first & 0x7F
        if n == 0 or n > 4:
            raise TsaError("indefinite or oversized DER length")
        if start + n > end:
            raise TsaError("truncated DER")
        length = int.from_bytes(data[start:start + n], "big")
        if data[start] == 0 or length < 0x80:
            raise TsaError("non-minimal DER length")
        start += n
    if start + length > end:
        raise TsaError("truncated DER")
    return _El(tag, data, pos, start, start + length)


def _parse(data: bytes) -> _El:
    el = _element(data, 0, len(data))
    if el.end != len(data):
        raise TsaError("trailing bytes after DER")
    return el


def _want(el: _El, tag: int, what: str) -> _El:
    if el.tag != tag:
        raise TsaError(f"{what}: unexpected DER tag 0x{el.tag:02x}")
    return el


def _seq(el: _El, what: str, least: int = 0) -> List[_El]:
    items = _want(el, 0x30, what).children()
    if len(items) < least:
        raise TsaError(f"{what}: too few elements")
    return items


def _int(el: _El, what: str) -> int:
    body = _want(el, 0x02, what).body
    if not body or (len(body) > 1 and (body[0] == 0 and body[1] < 0x80 or body[0] == 0xFF and body[1] >= 0x80)):
        raise TsaError(f"{what}: malformed integer")
    return int.from_bytes(body, "big", signed=True)


def _oid(el: _El, what: str) -> str:
    body = _want(el, 0x06, what).body
    if not body or body[-1] & 0x80:
        raise TsaError(f"{what}: malformed object identifier")
    arcs, value, size = [], 0, 0
    for byte in body:
        if size == 0 and byte == 0x80:
            raise TsaError(f"{what}: non-minimal object identifier")
        value = (value << 7) | (byte & 0x7F)
        size += 1
        if size > 20:  # 140 bits: room for 2.25.<UUID> (128-bit) arcs, and int-to-text stays small and linear
            raise TsaError(f"{what}: object identifier arc too large")
        if not byte & 0x80:
            arcs.append(value)
            value, size = 0, 0
    first = min(arcs[0] // 40, 2)
    return ".".join(str(a) for a in [first, arcs[0] - 40 * first] + arcs[1:])


_GENERALIZED = re.compile(r"(\d{4})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})(\.\d*[1-9])?Z")


def _time(el: _El, what: str) -> int:
    """GeneralizedTime (DER: UTC, 'Z', no trailing zeros in fractions) as Unix seconds, fraction dropped."""
    match = _GENERALIZED.fullmatch(_want(el, 0x18, what).body.decode("ascii", "replace"))
    if not match:
        raise TsaError(f"{what}: malformed time")
    year, month, day, hour, minute, second = (int(g) for g in match.groups()[:6])
    if not (1 <= year and 1 <= month <= 12 and 1 <= day <= 31 and hour < 24 and minute < 60 and second < 60):
        raise TsaError(f"{what}: impossible time")
    return calendar.timegm((year, month, day, hour, minute, second, 0, 0, 0))


def _tlv(tag: int, body: bytes) -> bytes:
    n = len(body)
    if n < 0x80:
        return bytes([tag, n]) + body
    size = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([tag, 0x80 | len(size)]) + size + body


def _encode_int(n: int) -> bytes:
    return _tlv(0x02, n.to_bytes(n.bit_length() // 8 + 1, "big", signed=True))


def _encode_oid(oid: str) -> bytes:
    arcs = [int(a) for a in oid.split(".")]
    out = bytearray()
    for arc in [40 * arcs[0] + arcs[1]] + arcs[2:]:
        chunk = [arc & 0x7F]
        arc >>= 7
        while arc:
            chunk.append(0x80 | (arc & 0x7F))
            arc >>= 7
        out += bytes(reversed(chunk))
    return _tlv(0x06, bytes(out))


def _clean(text: str) -> str:
    """Certificate names come from strangers and end up in terminals: printable characters only, short."""
    text = "".join(ch for ch in text if ch.isprintable()).strip()
    return text[:80] or "unnamed"


def _name(el: _El) -> str:
    """'CN (O)' of an X.501 Name, for people."""
    found = {}
    for rdn in _seq(el, "name"):
        for atv in _want(rdn, 0x31, "name").children():
            kind, value = _seq(atv, "name", 2)[:2]
            oid = _oid(kind, "name")
            if oid in (_COMMON_NAME, _ORGANIZATION) and oid not in found:
                codec = {0x1E: "utf-16-be", 0x14: "latin-1"}.get(value.tag, "utf-8")
                found[oid] = value.body.decode(codec, "replace")
    cn, org = found.get(_COMMON_NAME), found.get(_ORGANIZATION)
    return _clean(f"{cn} ({org})" if cn and org and org not in cn else cn or org or "")


@dataclass
class Certificate:
    der: bytes
    issuer: bytes  # DER of the issuer Name
    serial: int
    subject: bytes  # DER of the subject Name
    name: str  # for people
    key_algorithm: str
    signature_algorithm: str
    key_id: Optional[bytes] = None  # subjectKeyIdentifier


def _certificate(el: _El) -> Certificate:
    tbs, algorithm = _seq(el, "certificate", 3)[:2]
    parts = _seq(tbs, "certificate", 6)
    if parts[0].tag == 0xA0:
        parts = parts[1:]
    if len(parts) < 6:
        raise TsaError("certificate: too few elements")
    serial, issuer, subject, spki = _int(parts[0], "certificate serial"), parts[2], parts[4], parts[5]
    key_algorithm = _oid(_seq(_seq(spki, "public key", 2)[0], "public key", 1)[0], "public key")
    cert = Certificate(el.der, _want(issuer, 0x30, "issuer").der, serial, _want(subject, 0x30, "subject").der,
                       _name(subject), key_algorithm, _oid(_seq(algorithm, "certificate", 1)[0], "certificate"))
    for extra in parts[6:]:
        if extra.tag != 0xA3:
            continue
        wrapped = extra.children()
        if len(wrapped) != 1:
            raise TsaError("certificate: malformed extensions")
        for extension in _seq(wrapped[0], "extensions"):
            fields = _seq(extension, "extension", 2)
            if _oid(fields[0], "extension") == _SUBJECT_KEY_ID:
                cert.key_id = _want(_parse(_want(fields[-1], 0x04, "extension").body), 0x04, "key id").body
    return cert


def _pem_certificates(text: bytes) -> List[bytes]:
    blocks = re.findall(rb"-----BEGIN CERTIFICATE-----(.*?)-----END CERTIFICATE-----", text, re.S)
    try:
        return [base64.b64decode(b"".join(block.split()), validate=True) for block in blocks]
    except binascii.Error as exc:
        raise TsaError(f"certificate is not base64: {exc}") from exc


# --- requests and tokens ---

def build_request(digest: bytes, nonce: int) -> bytes:
    """TimeStampReq v1: SHA-256 imprint of the 32-byte statement address, our nonce, and the signer's certificate."""
    algorithm = _tlv(0x30, _encode_oid(SHA256) + b"\x05\x00")
    imprint = _tlv(0x30, algorithm + _tlv(0x04, digest))
    return _tlv(0x30, _encode_int(1) + imprint + _encode_int(nonce) + b"\x01\x01\xff")


_STATUS = {2: "rejected the request", 3: "asked to wait", 4: "warned of a revocation", 5: "reported a revocation"}
_FAILURES = {0: "unsupported algorithm", 2: "bad request", 5: "bad data format", 14: "time not available",
             15: "policy not accepted", 16: "extension not accepted", 17: "information not available",
             25: "system failure"}


def token_of_response(data: bytes) -> bytes:
    """The token (CMS ContentInfo) in a TimeStampResp; TsaError with the server's own words when it refused."""
    parts = _seq(_parse(data), "response", 1)
    info = _seq(parts[0], "response status", 1)
    status = _int(info[0], "response status")
    words: List[str] = []
    for extra in info[1:]:
        if extra.tag == 0x30:  # PKIFreeText: UTF8Strings
            words += [_clean(s.body.decode("utf-8", "replace")) for s in extra.children() if s.tag == 0x0C]
        elif extra.tag == 0x03 and len(extra.body) > 1:  # PKIFailureInfo bits, most significant first
            bits = extra.body[1:]
            words += [name for bit, name in _FAILURES.items()
                      if bit // 8 < len(bits) and bits[bit // 8] & (0x80 >> bit % 8)]
    if status not in (0, 1):
        detail = f": {'; '.join(words)}" if words else ""
        raise TsaError(f"the time server {_STATUS.get(status, f'answered status {status}')}{detail}")
    if len(parts) < 2:
        raise TsaError("the time server granted the request but sent no token")
    return parts[1].der


@dataclass
class Token:
    raw: bytes
    tst_info: bytes  # the signed TSTInfo bytes (eContent)
    policy: str
    imprint_algorithm: str
    imprint: bytes
    serial: int
    gen_time: int  # Unix seconds
    nonce: Optional[int]
    signature_algorithm: str
    signer: str  # the signing certificate's name, as the token claims it
    signer_id: str  # stable id of the signing certificate's issuer and subject: one per time server
    certificate_algorithms: List[str] = field(default_factory=list)
    signer_key_algorithm: str = ""  # the signing certificate's public key algorithm

    @property
    def algorithm_name(self) -> str:
        oid = self.signature_algorithm
        return POST_QUANTUM.get(oid) or CLASSICAL.get(oid) or oid

    @property
    def classical(self) -> Optional[str]:
        """What makes the token forgeable by a quantum computer, or None if nothing does: a classical signature
        (its own or a certificate's), or a signer key that is classical or not the algorithm the signature names.
        OpenSSL verifies with the certificate's key whatever the SignerInfo calls it, so the key decides."""
        for oid in [self.signature_algorithm] + self.certificate_algorithms:
            if oid not in POST_QUANTUM:
                return CLASSICAL.get(oid, oid)
        key = self.signer_key_algorithm
        if key not in POST_QUANTUM:
            return f"{CLASSICAL.get(key, key)} key (labelled {self.algorithm_name})"
        if key != self.signature_algorithm:
            return f"{POST_QUANTUM[key]} key labelled {self.algorithm_name}"
        return None


def parse_token(raw: bytes) -> Token:
    """Read a time-stamp token: CMS SignedData with exactly one signer over a TSTInfo. Checks nothing cryptographic."""
    if len(raw) > MAX_TOKEN:
        raise TsaError("token larger than 256 KiB")
    content = _seq(_parse(raw), "token", 2)
    if _oid(content[0], "token") != SIGNED_DATA:
        raise TsaError("not a CMS SignedData token")
    wrapped = _want(content[1], 0xA0, "token").children()
    if len(wrapped) != 1:
        raise TsaError("token: malformed content")
    signed = _seq(wrapped[0], "signed data", 4)
    encapsulated = _seq(signed[2], "signed content", 2)
    if _oid(encapsulated[0], "content type") != TST_INFO:
        raise TsaError("the token does not sign a TSTInfo")
    inner = _want(encapsulated[1], 0xA0, "signed content").children()
    if len(inner) != 1:
        raise TsaError("signed content: malformed")
    tst_info = _want(inner[0], 0x04, "signed content").body  # primitive only: DER, never BER chunks
    certificates: List[Certificate] = []
    for extra in signed[3:-1]:
        if extra.tag == 0xA0:
            certificates = [_certificate(c) for c in extra.children() if c.tag == 0x30]
        elif extra.tag != 0xA1:
            raise TsaError(f"signed data: unexpected DER tag 0x{extra.tag:02x}")
    signers = _want(signed[-1], 0x31, "signer infos").children()
    if len(signers) != 1:
        raise TsaError(f"a token needs exactly one signer, this one has {len(signers)}")
    info = _seq(signers[0], "signer info", 5)
    sid = info[1]
    position = 4 if info[3].tag == 0xA0 else 3
    signature_algorithm = _oid(_seq(info[position], "signature algorithm", 1)[0], "signature algorithm")
    if sid.tag == 0x30:
        parts = _seq(sid, "signer id")
        if len(parts) != 2:
            raise TsaError("signer id: malformed")
        issuer_der, serial_number = _want(parts[0], 0x30, "signer id").der, _int(parts[1], "signer id")
        signer = next((c for c in certificates if c.issuer == issuer_der and c.serial == serial_number), None)
    elif sid.tag == 0x80:
        signer = next((c for c in certificates if c.key_id == sid.body), None)
    else:
        raise TsaError("signer id: unexpected DER tag")
    if signer is None:
        raise TsaError("the token does not carry its signer's certificate")

    fields = _seq(_parse(tst_info), "TSTInfo", 5)
    if _int(fields[0], "TSTInfo version") != 1:
        raise TsaError("TSTInfo: unknown version")
    imprint = _seq(fields[2], "message imprint", 2)
    nonce = next((_int(f, "nonce") for f in fields[5:] if f.tag == 0x02), None)
    return Token(raw=raw, tst_info=tst_info, policy=_oid(fields[1], "policy"),
                 imprint_algorithm=_oid(_seq(imprint[0], "message imprint", 1)[0], "message imprint"),
                 imprint=_want(imprint[1], 0x04, "message imprint").body, serial=_int(fields[3], "serial number"),
                 gen_time=_time(fields[4], "time"), nonce=nonce, signature_algorithm=signature_algorithm,
                 signer=signer.name, signer_id=hashlib.sha256(signer.issuer + signer.subject).hexdigest()[:16],
                 certificate_algorithms=[c.signature_algorithm for c in certificates],
                 signer_key_algorithm=signer.key_algorithm)


def check_url(url: str) -> str:
    """HTTPS, or plain http to this computer only (your own server for tests); the URL back, else TsaError."""
    parts = urlsplit(url)
    host = parts.hostname or ""
    try:
        loopback = host == "localhost" or ipaddress.ip_address(host).is_loopback
    except ValueError:
        loopback = False
    if parts.scheme == "https" and host or parts.scheme == "http" and loopback:
        return url
    raise TsaError(f"time server {url!r}: use https:// (plain http only to this computer)")


def http_post(url: str, body: bytes) -> bytes:
    request = urllib.request.Request(check_url(url), data=body, method="POST", headers={
        "Content-Type": "application/timestamp-query", "Accept": "application/timestamp-reply",
        "User-Agent": USER_AGENT})
    try:
        with urllib.request.urlopen(request, timeout=TIMEOUT) as response:  # never retried: a POST is sent once
            data = response.read(MAX_RESPONSE + 1)
    except urllib.error.HTTPError as exc:
        raise TsaError(f"{url}: HTTP {exc.code}") from exc
    except (urllib.error.URLError, OSError) as exc:
        raise TsaError(f"{url}: {getattr(exc, 'reason', exc)}") from exc
    if len(data) > MAX_RESPONSE:
        raise TsaError(f"{url}: answer too large")
    return data


Post = Callable[[str, bytes], bytes]


def request_token(url: str, digest: bytes, post: Optional[Post] = None) -> Token:
    """Ask a time server to timestamp digest (a statement address); keep only a post-quantum token that covers
    exactly this digest and echoes our fresh nonce."""
    nonce = secrets.randbits(64)
    token = parse_token(token_of_response((post or http_post)(url, build_request(digest, nonce))))
    if token.imprint_algorithm != SHA256 or token.imprint != digest:
        raise TsaError("the token covers another digest than the one sent")
    if token.nonce != nonce:
        raise TsaError("the token does not echo the request's nonce (an old or foreign answer)")
    if token.classical:
        raise TsaError(f"the server signs with {token.classical}, which a quantum computer could forge; "
                       "keyanchor keeps only ML-DSA or SLH-DSA tokens")
    return token


def token_name(address: str, raw: bytes) -> str:
    return f"{address}.{hashlib.sha256(raw).hexdigest()[:16]}.tsr"


# --- checking a stored token for a verifier ---

@functools.lru_cache(maxsize=None)
def find_openssl() -> Tuple[Optional[str], str]:
    """(path, "") of an OpenSSL >= 3.5: KEYANCHOR_OPENSSL, else PATH, else Homebrew's (macOS's own is LibreSSL).
    (None, why) when there is none."""
    chosen = os.environ.get("KEYANCHOR_OPENSSL")
    candidates = [chosen] if chosen else [shutil.which("openssl"), *HOMEBREW_OPENSSL]
    seen: List[str] = []
    for path in dict.fromkeys(p for p in candidates if p):
        if not os.access(path, os.X_OK):
            continue
        try:
            out = subprocess.run([path, "version"], capture_output=True, text=True, timeout=10).stdout.strip()
        except (OSError, subprocess.SubprocessError):
            continue
        match = re.match(r"OpenSSL (\d+)\.(\d+)", out)
        if match and (int(match.group(1)), int(match.group(2))) >= OPENSSL_MIN:
            return path, ""
        seen.append(f"{path} is {' '.join(out.split()[:2]) or 'not OpenSSL'}")
    found = f" ({'; '.join(seen)})" if seen else ""
    return None, (f"checking time-stamp tokens needs OpenSSL 3.5 or newer{found}; install it (macOS: "
                  "`brew install openssl@3`) or point KEYANCHOR_OPENSSL at it")


@dataclass
class Trust:
    """Certificates a verifier trusts for time-stamp tokens (roots or intermediates), post-quantum keys only."""
    pem: bytes
    names: List[str]
    notes: List[str] = field(default_factory=list)


def trust_from(sources: Sequence[Tuple[str, bytes]]) -> Trust:
    """sources: (label, PEM text). Certificates with a classical key are left out with a note."""
    trust = Trust(b"", [])
    for label, text in sources:
        blobs = _pem_certificates(text)
        if not blobs:
            raise TsaError(f"{label}: no PEM certificate in it")
        for blob in blobs:
            cert = _certificate(_parse(blob))
            if cert.key_algorithm in POST_QUANTUM:
                trust.pem += b"-----BEGIN CERTIFICATE-----\n" + base64.encodebytes(blob) + b"-----END CERTIFICATE-----\n"
                trust.names.append(cert.name)
            else:
                trust.notes.append(f"{label}: {cert.name} has a classical "
                                   f"{CLASSICAL.get(cert.key_algorithm, cert.key_algorithm)} key, which a quantum "
                                   "computer could forge; not trusted")
    return trust


def load_trust(paths: Sequence[str]) -> Trust:
    sources = []
    for path in paths:
        try:
            with open(path, "rb") as fh:
                sources.append((path, fh.read(MAX_TOKEN)))
        except OSError as exc:
            raise TsaError(f"cannot read trusted certificate {path}: {exc.strerror or exc}") from exc
    return trust_from(sources)


@dataclass
class TokenCheck:
    name: str
    status: str  # trusted | untrusted | rejected | unverifiable
    signer: str = ""
    gen_time: Optional[int] = None
    note: str = ""


def check_token(name: str, raw: bytes, address: str, trust: Optional[Trust]) -> TokenCheck:
    """What a stored token is worth to this verifier. Only TRUSTED counts (SPEC §5.2); nothing here refutes."""
    if name != token_name(address, raw):
        return TokenCheck(name, REJECTED, note="file name does not match its content")
    try:
        token = parse_token(raw)
    except TsaError as exc:
        return TokenCheck(name, REJECTED, note=f"unreadable: {exc}")
    result = TokenCheck(name, UNTRUSTED, token.signer, token.gen_time)
    if token.imprint_algorithm != SHA256 or token.imprint != bytes.fromhex(address):
        result.status, result.note = REJECTED, "covers another statement"
    elif token.classical:
        result.status, result.note = REJECTED, f"{token.classical} signature, forgeable by a quantum computer"
    elif trust is None:
        result.note = "not trusted by you (--trust-tsa)"
    elif not trust.names:
        result.note = "not trusted by you: none of your trusted certificates has a post-quantum key"
    else:
        result.status, result.note = _openssl_verify(token, trust)
    return result


def _openssl_verify(token: Token, trust: Trust) -> Tuple[str, str]:
    """OpenSSL checks the signature and the chain to a trusted certificate at the token's own time, for the
    time-stamping purpose (critical extended key usage). `openssl ts -verify` cannot read ML-DSA tokens, so
    this uses `openssl cms`; its verified content must be exactly the TSTInfo read here."""
    openssl = find_openssl()[0]
    if openssl is None:  # the full reason, find_openssl()[1], is the CLI's to show once
        return UNCHECKED, "needs OpenSSL 3.5 or newer"
    with tempfile.TemporaryDirectory() as tmp:
        token_path, roots, out = (os.path.join(tmp, n) for n in ("token.der", "trusted.pem", "tstinfo.der"))
        with open(token_path, "wb") as fh:
            fh.write(token.raw)
        with open(roots, "wb") as fh:
            fh.write(trust.pem)
        try:
            proc = subprocess.run([openssl, "cms", "-verify", "-inform", "DER", "-in", token_path, "-binary",
                                   "-CAfile", roots, "-no-CApath", "-no-CAstore", "-partial_chain",
                                   "-purpose", "timestampsign", "-attime", str(token.gen_time), "-out", out],
                                  capture_output=True, text=True, timeout=60)
        except (OSError, subprocess.SubprocessError) as exc:
            return UNCHECKED, f"openssl did not run: {exc}"
        if proc.returncode != 0:
            reason = re.search(r"Verify error: ?(.+)", proc.stderr)
            if "certificate verify error" in proc.stderr:
                why = reason.group(1).strip() if reason else ""
                why = "it leads to none of your certificates" if not why or "local issuer" in why else why
                return UNTRUSTED, f"not trusted by you: {why}"
            return REJECTED, "signature does not verify"
        with open(out, "rb") as fh:
            verified = fh.read()
    if verified != token.tst_info:
        return REJECTED, "OpenSSL verified other content than keyanchor read"
    return TRUSTED, ""
