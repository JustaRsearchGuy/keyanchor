#!/usr/bin/env python3
"""Your own free post-quantum time server (RFC 3161), for keyanchor's `--tsa`. Python 3.9+ stdlib + OpenSSL >= 3.5.

  python3 own_tsa.py init DIR                 make a root certificate and a time-stamping certificate (ML-DSA-65)
  python3 own_tsa.py serve DIR [--port 3180]  answer time-stamp requests on http://127.0.0.1:3180/

Verifiers who trust you run `keyanchor verify --trust-tsa DIR/root.pem`. Keep DIR/root.key offline once the
time-stamping certificate exists; the server needs only tsa.pem and tsa.key. For other computers, put the server
behind HTTPS (keyanchor sends plain http only to 127.0.0.1).

`openssl ts -reply` cannot sign with ML-DSA (OpenSSL 3.5 to 4.1 stop with "signing not supported for this key
type"), so this script writes the token's DER itself and lets `openssl pkeyutl` make the one signature. The
token is a standard RFC 3161 token with an RFC 5816 signing-certificate-v2 attribute, signed per RFC 9882.
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import http.server
import json
import os
import re
import secrets
import shutil
import subprocess
import sys
import tempfile
import time
import uuid
from typing import List, Optional, Tuple

ALGORITHMS = ("ML-DSA-44", "ML-DSA-65", "ML-DSA-87", "SLH-DSA-SHA2-128s", "SLH-DSA-SHA2-128f", "SLH-DSA-SHA2-192s",
              "SLH-DSA-SHA2-192f", "SLH-DSA-SHA2-256s", "SLH-DSA-SHA2-256f", "SLH-DSA-SHAKE-128s",
              "SLH-DSA-SHAKE-128f", "SLH-DSA-SHAKE-192s", "SLH-DSA-SHAKE-192f", "SLH-DSA-SHAKE-256s",
              "SLH-DSA-SHAKE-256f")
SIGNATURE_OID = {name: f"2.16.840.1.101.3.4.3.{17 + i}" for i, name in enumerate(ALGORITHMS)}  # RFC 9881, RFC 9909
SHA256, SHA384, SHA512 = "2.16.840.1.101.3.4.2.1", "2.16.840.1.101.3.4.2.2", "2.16.840.1.101.3.4.2.3"
IMPRINT_SIZES = {SHA256: 32, SHA384: 48, SHA512: 64}
SIGNED_DATA, TST_INFO = "1.2.840.113549.1.7.2", "1.2.840.113549.1.9.16.1.4"
CONTENT_TYPE, MESSAGE_DIGEST = "1.2.840.113549.1.9.3", "1.2.840.113549.1.9.4"
SIGNING_CERTIFICATE_V2 = "1.2.840.113549.1.9.16.2.47"
MAX_REQUEST = 4096
HOMEBREW_OPENSSL = ("/opt/homebrew/opt/openssl@3/bin/openssl", "/usr/local/opt/openssl@3/bin/openssl",
                    "/home/linuxbrew/.linuxbrew/opt/openssl@3/bin/openssl")


class Refused(Exception):
    """A request this server will not stamp; failure_bit as in RFC 3161 PKIFailureInfo."""

    def __init__(self, text: str, failure_bit: int) -> None:
        super().__init__(text)
        self.failure_bit = failure_bit


def find_openssl() -> str:
    for path in [os.environ.get("KEYANCHOR_OPENSSL"), shutil.which("openssl"), *HOMEBREW_OPENSSL]:
        if path and os.access(path, os.X_OK):
            out = subprocess.run([path, "version"], capture_output=True, text=True).stdout
            match = re.match(r"OpenSSL (\d+)\.(\d+)", out)
            if match and (int(match.group(1)), int(match.group(2))) >= (3, 5):
                return path
    raise SystemExit("needs OpenSSL 3.5 or newer (macOS: brew install openssl@3; or set KEYANCHOR_OPENSSL)")


# --- DER ---

def tlv(tag: int, body: bytes) -> bytes:
    n = len(body)
    if n < 0x80:
        return bytes([tag, n]) + body
    size = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([tag, 0x80 | len(size)]) + size + body


def der_int(n: int) -> bytes:
    return tlv(0x02, n.to_bytes(n.bit_length() // 8 + 1, "big", signed=True))


def der_oid(oid: str) -> bytes:
    arcs = [int(a) for a in oid.split(".")]
    out = bytearray()
    for arc in [40 * arcs[0] + arcs[1]] + arcs[2:]:
        chunk = [arc & 0x7F]
        arc >>= 7
        while arc:
            chunk.append(0x80 | (arc & 0x7F))
            arc >>= 7
        out += bytes(reversed(chunk))
    return tlv(0x06, bytes(out))


def seq(*items: bytes) -> bytes:
    return tlv(0x30, b"".join(items))


def der_set(*items: bytes) -> bytes:
    return tlv(0x31, b"".join(sorted(items)))  # DER: SET OF elements sorted by their encoding


def read(data: bytes, pos: int = 0) -> Tuple[int, bytes, int]:
    """(tag, body, end) of the DER element at pos; definite lengths only."""
    if pos + 2 > len(data):
        raise ValueError("truncated")
    tag, first, start = data[pos], data[pos + 1], pos + 2
    if first & 0x80:
        n = first & 0x7F
        if not 1 <= n <= 4:
            raise ValueError("bad length")
        length, start = int.from_bytes(data[start:start + n], "big"), start + n
    else:
        length = first
    if start + length > len(data):
        raise ValueError("truncated")
    return tag, data[start:start + length], start + length


def children(body: bytes) -> List[Tuple[int, bytes, bytes]]:
    """(tag, body, whole encoding) of each element in a constructed body."""
    out, pos = [], 0
    while pos < len(body):
        tag, inner, end = read(body, pos)
        out.append((tag, inner, body[pos:end]))
        pos = end
    return out


def decode_oid(body: bytes) -> str:
    arcs, value = [], 0
    for byte in body:
        value = (value << 7) | (byte & 0x7F)
        if not byte & 0x80:
            arcs.append(value)
            value = 0
    first = min(arcs[0] // 40, 2)
    return ".".join(str(a) for a in [first, arcs[0] - 40 * first] + arcs[1:])


def pem_to_der(path: str) -> bytes:
    with open(path, "rb") as fh:
        text = fh.read()
    body = text.split(b"-----BEGIN CERTIFICATE-----")[1].split(b"-----END CERTIFICATE-----")[0]
    return base64.b64decode(b"".join(body.split()))


def certificate_parts(der: bytes) -> Tuple[bytes, bytes, str]:
    """(issuer Name, serial INTEGER encoding, public key algorithm OID) of a certificate."""
    tbs = children(read(der)[1])[0][1]
    fields = children(tbs)
    if fields[0][0] == 0xA0:
        fields = fields[1:]
    key_algorithm = decode_oid(children(children(fields[5][1])[0][1])[0][1])
    return fields[2][2], fields[0][2], key_algorithm


# --- the time server ---

class TimeServer:
    def __init__(self, folder: str, openssl: str) -> None:
        with open(os.path.join(folder, "tsa.json")) as fh:
            config = json.load(fh)
        self.policy = config["policy"]
        self.key = os.path.join(folder, "tsa.key")
        self.certificate = pem_to_der(os.path.join(folder, "tsa.pem"))
        self.issuer, self.serial, key_algorithm = certificate_parts(self.certificate)
        self.signature_oid = next((oid for oid in SIGNATURE_OID.values() if oid == key_algorithm), None)
        if self.signature_oid is None:
            raise SystemExit("tsa.pem holds no ML-DSA or SLH-DSA key")
        self.openssl = openssl

    def reply(self, request: bytes) -> bytes:
        """A TimeStampResp: granted with a token, or rejected with a reason."""
        try:
            token = self.token(*parse_request(request))
        except Refused as exc:
            bits = bytearray((exc.failure_bit // 8) + 1)
            bits[exc.failure_bit // 8] |= 0x80 >> exc.failure_bit % 8
            unused = 7 - exc.failure_bit % 8
            status = seq(der_int(2), seq(tlv(0x0C, str(exc).encode())), tlv(0x03, bytes([unused]) + bytes(bits)))
            return seq(status)
        return seq(seq(der_int(0)), token)

    def token(self, imprint: bytes, nonce: Optional[bytes], policy: Optional[str], want_certificate: bool) -> bytes:
        if policy not in (None, self.policy):
            raise Refused(f"only policy {self.policy}", 15)
        now = time.gmtime()
        tst_info = seq(der_int(1), der_oid(self.policy), imprint, der_int(secrets.randbits(127)),
                       tlv(0x18, time.strftime("%Y%m%d%H%M%SZ", now).encode()), seq(der_int(1)),  # accuracy: 1 s
                       *([nonce] if nonce else []))
        digest_algorithm = seq(der_oid(SHA512))  # RFC 9882: SHA-512 suits every ML-DSA set; no parameters
        attributes = [
            seq(der_oid(CONTENT_TYPE), der_set(der_oid(TST_INFO))),
            seq(der_oid(MESSAGE_DIGEST), der_set(tlv(0x04, hashlib.sha512(tst_info).digest()))),
            # RFC 5816: names the signing certificate (SHA-256 is the default hash, so it is left out)
            seq(der_oid(SIGNING_CERTIFICATE_V2),
                der_set(seq(seq(seq(tlv(0x04, hashlib.sha256(self.certificate).digest())))))),
        ]
        signed_attributes = der_set(*attributes)
        signature = self.sign(signed_attributes)
        signer_info = seq(der_int(1), seq(self.issuer, self.serial), digest_algorithm,
                          b"\xa0" + signed_attributes[1:], seq(der_oid(self.signature_oid)), tlv(0x04, signature))
        content = seq(der_oid(TST_INFO), tlv(0xA0, tlv(0x04, tst_info)))
        signed_data = seq(der_int(3), der_set(digest_algorithm), content,
                          *([tlv(0xA0, self.certificate)] if want_certificate else []), der_set(signer_info))
        return seq(der_oid(SIGNED_DATA), tlv(0xA0, signed_data))

    def sign(self, message: bytes) -> bytes:
        """Pure ML-DSA / SLH-DSA over the DER signed attributes (RFC 9882 / RFC 9814), by OpenSSL."""
        with tempfile.TemporaryDirectory() as tmp:
            source, target = os.path.join(tmp, "in"), os.path.join(tmp, "out")
            with open(source, "wb") as fh:
                fh.write(message)
            proc = subprocess.run([self.openssl, "pkeyutl", "-sign", "-rawin", "-inkey", self.key, "-in", source,
                                   "-out", target], capture_output=True, text=True)
            if proc.returncode != 0:
                raise Refused("signing failed", 25)
            with open(target, "rb") as fh:
                return fh.read()


def parse_request(data: bytes) -> Tuple[bytes, Optional[bytes], Optional[str], bool]:
    """(MessageImprint encoding, nonce encoding, policy, certReq) of a TimeStampReq."""
    try:
        tag, body, end = read(data)
        if tag != 0x30 or end != len(data):
            raise ValueError("not a sequence")
        fields = children(body)
        if fields[0][2] != der_int(1):
            raise ValueError("version")
        imprint = fields[1]
        algorithm, digest = children(imprint[1])[:2]
        hash_oid = decode_oid(children(algorithm[1])[0][1])
        if hash_oid not in IMPRINT_SIZES:
            raise Refused("unsupported hash algorithm", 0)
        if digest[0] != 0x04 or len(digest[1]) != IMPRINT_SIZES[hash_oid]:
            raise ValueError("digest size")
        nonce = policy = None
        want_certificate = False
        for tag, inner, whole in fields[2:]:
            if tag == 0x06:
                policy = decode_oid(inner)
            elif tag == 0x02:
                nonce = whole
            elif tag == 0x01:
                want_certificate = inner == b"\xff"
            elif tag == 0xA0:
                raise Refused("extensions not supported", 16)
        return imprint[2], nonce, policy, want_certificate
    except (ValueError, IndexError) as exc:
        raise Refused(f"bad request ({exc})", 2) from exc


class Handler(http.server.BaseHTTPRequestHandler):
    server_version = "own-tsa/1"
    time_server: TimeServer

    def do_POST(self) -> None:  # noqa: N802 (http.server's name)
        length = int(self.headers.get("Content-Length") or 0)
        if self.headers.get_content_type() != "application/timestamp-query" or not 0 < length <= MAX_REQUEST:
            self.send_error(400, "expects an application/timestamp-query of at most 4 KiB")
            return
        body = self.time_server.reply(self.rfile.read(length))
        self.send_response(200)
        self.send_header("Content-Type", "application/timestamp-reply")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


# --- init: the certificates ---

def run(openssl: str, *args: str) -> None:
    print("  openssl " + " ".join(args))
    proc = subprocess.run([openssl, *args], capture_output=True, text=True)
    if proc.returncode != 0:
        raise SystemExit(f"openssl {args[0]} failed:\n{proc.stderr}")


def init(folder: str, name: str, algorithm: str, days: int, openssl: str) -> None:
    os.makedirs(folder, exist_ok=False)
    os.chmod(folder, 0o700)
    path = lambda n: os.path.join(folder, n)  # noqa: E731
    with open(path("tsa.cnf"), "w") as fh:
        fh.write("basicConstraints = critical, CA:FALSE\nkeyUsage = critical, digitalSignature\n"
                 "extendedKeyUsage = critical, timeStamping\nsubjectKeyIdentifier = hash\n"
                 "authorityKeyIdentifier = keyid\n")
    print(f"making a {algorithm} time server in {folder}:")
    run(openssl, "genpkey", "-algorithm", algorithm, "-out", path("root.key"))
    run(openssl, "req", "-new", "-x509", "-key", path("root.key"), "-subj", f"/CN={name} root", "-days", str(days),
        "-addext", "basicConstraints=critical,CA:TRUE", "-addext", "keyUsage=critical,keyCertSign,cRLSign",
        "-out", path("root.pem"))
    run(openssl, "genpkey", "-algorithm", algorithm, "-out", path("tsa.key"))
    run(openssl, "req", "-new", "-key", path("tsa.key"), "-subj", f"/CN={name}", "-out", path("tsa.csr"))
    run(openssl, "x509", "-req", "-in", path("tsa.csr"), "-CA", path("root.pem"), "-CAkey", path("root.key"),
        "-set_serial", str(secrets.randbits(63)), "-days", str(days), "-extfile", path("tsa.cnf"),
        "-out", path("tsa.pem"))
    for n in ("tsa.csr", "tsa.cnf"):
        os.remove(path(n))
    with open(path("tsa.json"), "w") as fh:  # a policy OID of your own: 2.25.<UUID> (ITU-T X.667), no registration
        json.dump({"policy": f"2.25.{uuid.uuid4().int}", "algorithm": algorithm}, fh)
        fh.write("\n")
    for n in ("root.key", "tsa.key"):
        os.chmod(path(n), 0o600)
    print(f"done. Verifiers trust it with: keyanchor verify --trust-tsa {path('root.pem')}\n"
          f"Move {path('root.key')} offline; `serve` needs only tsa.pem, tsa.key and tsa.json.")


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Your own post-quantum RFC 3161 time server for keyanchor.")
    sub = parser.add_subparsers(dest="command", required=True)
    p = sub.add_parser("init", help="make the root and time-stamping certificates in a new folder")
    p.add_argument("folder")
    p.add_argument("--name", default="keyanchor time server", help="certificate name verifiers see")
    p.add_argument("--algorithm", choices=ALGORITHMS, default="ML-DSA-65", help="signature algorithm (default ML-DSA-65)")
    p.add_argument("--days", type=int, default=3650, help="certificate lifetime in days (default 3650)")
    p = sub.add_parser("serve", help="answer time-stamp requests")
    p.add_argument("folder")
    p.add_argument("--host", default="127.0.0.1", help="address to listen on (default 127.0.0.1)")
    p.add_argument("--port", type=int, default=3180, help="port (default 3180)")
    args = parser.parse_args(argv)
    if args.command == "init" and os.path.lexists(args.folder):
        print(f"own_tsa.py: {args.folder} already exists; init makes a new folder and never overwrites keys",
              file=sys.stderr)
        return 2
    openssl = find_openssl()
    if args.command == "init":
        init(args.folder, args.name, args.algorithm, args.days, openssl)
        return 0
    Handler.time_server = TimeServer(args.folder, openssl)
    server = http.server.ThreadingHTTPServer((args.host, args.port), Handler)
    print(f"time server on http://{args.host}:{server.server_address[1]}/ (Ctrl-C stops it)", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    return 0


if __name__ == "__main__":
    sys.exit(main())
