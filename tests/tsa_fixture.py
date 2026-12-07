"""Throwaway time servers for tests and the spec vectors: post-quantum ones from contrib/own-tsa, and a classical
(ECDSA P-256) one answered by `openssl ts -reply`, which can sign with classical keys only. Needs OpenSSL >= 3.5."""
import contextlib
import io
import os
import subprocess
import sys
import tempfile

from keyanchor import tsa

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "contrib", "own-tsa"))
import own_tsa  # noqa: E402

OPENSSL = tsa.find_openssl()[0]


class Server:
    """A post-quantum time server made by `own_tsa.py init`, answering in-process."""

    def __init__(self, folder: str, name: str, algorithm: str = "ML-DSA-65") -> None:
        with contextlib.redirect_stdout(io.StringIO()):
            own_tsa.init(folder, name, algorithm, 3650, OPENSSL)
        self.root = os.path.join(folder, "root.pem")
        self.time_server = own_tsa.TimeServer(folder, OPENSSL)

    def post(self, url: str, body: bytes) -> bytes:
        return self.time_server.reply(body)

    def token(self, address: str) -> bytes:
        return tsa.request_token("http://127.0.0.1/", bytes.fromhex(address), post=self.post).raw


class ClassicalServer:
    """ECDSA time-stamping certificate, by default under an ECDSA root; tokens from `openssl ts -reply`.
    issuer: a folder with root.pem and root.key to sign the certificate instead (e.g. a post-quantum root)."""

    def __init__(self, folder: str, name: str, issuer: str = "") -> None:
        os.makedirs(folder)
        self.folder = folder
        self.root = os.path.join(issuer, "root.pem") if issuer else self.path("root.pem")
        root_key = os.path.join(issuer, "root.key") if issuer else self.path("root.key")
        with open(self.path("tsa.cnf"), "w") as fh:
            fh.write("basicConstraints = critical, CA:FALSE\nkeyUsage = critical, digitalSignature\n"
                     "extendedKeyUsage = critical, timeStamping\n")
        with open(self.path("serial"), "w") as fh:
            fh.write("01\n")
        with open(self.path("ts.cnf"), "w") as fh:
            fh.write(f"[ tsa ]\ndefault_tsa = config\n[ config ]\nserial = {self.path('serial')}\n"
                     f"signer_cert = {self.path('tsa.pem')}\ncerts = {self.path('tsa.pem')}\n"
                     f"signer_key = {self.path('tsa.key')}\nsigner_digest = sha256\ndefault_policy = 1.2.3.4.1\n"
                     "digests = sha256\naccuracy = secs:1\ness_cert_id_alg = sha256\n")
        if not issuer:
            self.run("genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256", "-out", root_key)
            self.run("req", "-new", "-x509", "-key", root_key, "-subj", f"/CN={name} root", "-days", "3650",
                     "-addext", "basicConstraints=critical,CA:TRUE", "-addext", "keyUsage=critical,keyCertSign",
                     "-out", self.root)
        self.run("genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256", "-out", self.path("tsa.key"))
        self.run("req", "-new", "-key", self.path("tsa.key"), "-subj", f"/CN={name}", "-out", self.path("tsa.csr"))
        self.run("x509", "-req", "-in", self.path("tsa.csr"), "-CA", self.root, "-CAkey", root_key,
                 "-set_serial", "7", "-days", "3650", "-extfile", self.path("tsa.cnf"), "-out", self.path("tsa.pem"))

    def path(self, name: str) -> str:
        return os.path.join(self.folder, name)

    def run(self, *args: str) -> None:
        subprocess.run([OPENSSL, *args], check=True, capture_output=True)

    def post(self, url: str, body: bytes) -> bytes:
        with tempfile.TemporaryDirectory() as tmp:
            query, reply = os.path.join(tmp, "q"), os.path.join(tmp, "r")
            with open(query, "wb") as fh:
                fh.write(body)
            self.run("ts", "-reply", "-config", self.path("ts.cnf"), "-queryfile", query, "-out", reply)
            with open(reply, "rb") as fh:
                return fh.read()

    def token(self, address: str) -> bytes:
        return tsa.token_of_response(self.post("", tsa.build_request(bytes.fromhex(address), 1)))
